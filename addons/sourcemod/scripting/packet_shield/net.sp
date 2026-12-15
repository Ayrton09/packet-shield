// Packet Shield: network module (DHooks detours on the engine).
// RF1, RF2, RF3, RF4, RF5, RF6, RF10, RF11, RF13.
//
// - NET_ReceiveDatagram (post): attributes strikes, drops packets from blocked IPs (returning false
//   makes the engine read the next packet), counts packets per second.
// - COM_GetUncompressedSize (post): impossible declared size -> -1, so the engine drops the packet
//   without allocating memory or printing anything.
// - COM_BufferToBufferDecompress (pre/post): same check for netchan fragments, and strikes on failure.
// - CNetChan::ProcessPacketHeader (post): -1 means the header was rejected. Only a wrong checksum counts:
//   duplicates, out-of-order and stale packets (bad connections, multipath tools) are dropped silently.

#define PS_NA_IP 3

ConVar g_CvNetEnabled;
ConVar g_CvBadStrikes;
ConVar g_CvBadWindow;
ConVar g_CvHdrStrikes;
ConVar g_CvHdrWindow;
ConVar g_CvPpsLimit;

bool g_NetAvailable;			// gamedata and the main detour are usable
bool g_HdrAvailable;
bool g_SizeAvailable;
bool g_DecompAvailable;

DynamicDetour g_DtReceive;
DynamicDetour g_DtSize;
DynamicDetour g_DtDecomp;
DynamicDetour g_DtHeader;
DynamicDetour g_DtSetName;		// used by connections.sp (RF16), independent of the network module

int g_OffFromType = 0;
int g_OffFromIp = 4;
int g_OffFromPort = 8;
int g_OffData = 24;
int g_OffWiresize = 56;
int g_OffSize = 52;
int g_OffMessage = 28;

// Cached cvar values (read on every packet).
int g_BadStrikes;
int g_BadWindowMs;
int g_HdrStrikes;
// RF4: the plugin's checksum is checked against packets the engine accepted (their checksum is right).
// If one of them does not match, the header rule stops striking until the plugin reloads.
#define PS_CKS_UNKNOWN 0
#define PS_CKS_VERIFIED 1
#define PS_CKS_FAILED 2
#define PS_CKS_TO_VERIFY 16		// accepted packets that must match before "verified"
#define PS_CKS_RECHECK_SECONDS 10.0
#define PS_CKS_MAX_BYTES 65536		// a UDP datagram is smaller; only a packet the engine reassembled
								// or decompressed beyond this is not checked, and it strikes
#define PS_CKS_RIGHT 0
#define PS_CKS_WRONG 1
#define PS_CKS_CANNOT 2
#define PS_CKS_TOO_LARGE 3
int g_CksState = PS_CKS_UNKNOWN;
int g_CksMatches;
float g_CksNextCheck;
int g_HdrWindowMs;
int g_PpsLimit;

// Strike attribution (RF3, see PS_AttributeBad). No engine pointer is kept between calls: the packet
// pointer is only used between the pre-hook and the post-hook of the same NET_ReceiveDatagram call.
bool g_InReceive;			// inside a NET_ReceiveDatagram call
Address g_CurrentPacket;	// that call's netpacket_t (only valid while g_InReceive)
bool g_ReceiveLoopOpen;		// the last call returned a packet that the engine is now processing
int g_LastFromIp;			// that packet's sender
int g_LastFromPort;
bool g_DecompHandled;		// Detour_Decomp_Pre already handled this call (the post-hook still runs)
bool g_DHooksUsable = true;	// false when nothing may be hooked (64-bit servers, no DHooks, no platform)

void Net_Init()
{
	g_CvNetEnabled = CreateConVar("sm_packetshield_net", "1", "Network protection: drop malformed packets, block attacking IPs.", _, true, 0.0, true, 1.0);
	g_CvBadStrikes = CreateConVar("sm_packetshield_malformed_strikes", "3", "Malformed packets from one IP that trigger a block.", _, true, 1.0, true, 1000.0);
	g_CvBadWindow = CreateConVar("sm_packetshield_malformed_window", "10", "Seconds in which malformed packets are counted.", _, true, 1.0, true, 10.0);
	g_CvHdrStrikes = CreateConVar("sm_packetshield_header_strikes", "50", "Packets with a bad checksum from one connection (ip:port) that trigger a block. Duplicated and out-of-order packets never count.", _, true, 5.0, true, 100000.0);
	g_CvHdrWindow = CreateConVar("sm_packetshield_header_window", "10", "Seconds in which packets with a bad checksum are counted.", _, true, 1.0, true, 10.0);
	g_CvPpsLimit = CreateConVar("sm_packetshield_pps_limit", "3000", "Packets per second from one IP that count as a flood (0 = off).", _, true, 0.0, true, 200000.0);

	g_CvNetEnabled.AddChangeHook(Net_OnEnabledChanged);
	g_CvBadStrikes.AddChangeHook(Net_OnCvarChanged);
	g_CvBadWindow.AddChangeHook(Net_OnCvarChanged);
	g_CvHdrStrikes.AddChangeHook(Net_OnCvarChanged);
	g_CvHdrWindow.AddChangeHook(Net_OnCvarChanged);
	g_CvPpsLimit.AddChangeHook(Net_OnCvarChanged);
	Net_CacheCvars();

	Net_Setup();
}

void Net_CacheCvars()
{
	g_BadStrikes = g_CvBadStrikes.IntValue;
	g_BadWindowMs = RoundToFloor(g_CvBadWindow.FloatValue * 1000.0);
	g_HdrStrikes = g_CvHdrStrikes.IntValue;
	g_HdrWindowMs = RoundToFloor(g_CvHdrWindow.FloatValue * 1000.0);
	g_PpsLimit = g_CvPpsLimit.IntValue;
}

void Net_OnCvarChanged(ConVar convar, const char[] oldValue, const char[] newValue)
{
	Net_CacheCvars();
}

void Net_OnEnabledChanged(ConVar convar, const char[] oldValue, const char[] newValue)
{
	Net_SetActive(convar.BoolValue);
}

int Net_ReadOffsetChecked(GameData gd, const char[] name, int fallback, bool &ok)
{
	int value = gd.GetOffset(name);
	if (value == -1)
	{
		ok = false;
		return fallback;
	}
	return value;
}

void Net_Off(const char[] reason)
{
	strcopy(g_NetOffReason, sizeof(g_NetOffReason), reason);
	PS_StartupLog("Network protection off: %s The other modules keep working.", reason);
	if (!g_StartupPhase)
	{
		LogError("Network protection off: %s The other modules keep working.", reason);
	}
}

void Net_Setup()
{
	// new GameData() throws if the file is missing, so check first (RF11).
	char path[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), "gamedata/packet_shield.games.txt");
	GameData gd = FileExists(path) ? new GameData("packet_shield.games") : null;
	if (gd == null)
	{
		g_DHooksUsable = false;
		Net_Off("gamedata packet_shield.games.txt is missing.");
		return;
	}

	int platform = gd.GetOffset("packet_shield::platform");
	g_Platform = platform > 0 ? platform : PS_PLATFORM_UNKNOWN;
	// RF32: platform and package first, then what is active.
	char platformName[32];
	PS_PlatformName(g_Platform, platformName, sizeof(platformName));

	// RF29: on 64-bit servers nothing is hooked. SourceMod has no 64-bit DHooks for Linux, and its
	// 64-bit DHooks for Windows returns wrong values from detoured functions and passes callbacks a
	// wrong second argument (tested: it hangs or crashes the server).
	if (PS_Is64Bit(g_Platform))
	{
		delete gd;
		g_DHooksUsable = false;
		Net_Off("64-bit servers are not supported yet: SourceMod's 64-bit DHooks is missing on Linux and passes wrong values on Windows, so Packet Shield hooks nothing.");
		return;
	}

	// Without a known platform the gamedata cannot say which layout applies: hook nothing.
	if (g_Platform == PS_PLATFORM_UNKNOWN)
	{
		delete gd;
		g_DHooksUsable = false;
		Net_Off("the gamedata does not say which platform this server is (packet_shield::platform).");
		return;
	}

	// RF30: without DHooks nothing can be hooked (for example Linux 64-bit with the official SourceMod).
	if (GetFeatureStatus(FeatureType_Native, "DynamicDetour.FromConf") != FeatureStatus_Available)
	{
		delete gd;
		g_DHooksUsable = false;
		Net_Off("the DHooks extension is not loaded.");
		return;
	}

	bool offsetsOk = true;
	g_OffFromType = Net_ReadOffsetChecked(gd, "netpacket_t::from_type", g_OffFromType, offsetsOk);
	g_OffFromIp = Net_ReadOffsetChecked(gd, "netpacket_t::from_ip", g_OffFromIp, offsetsOk);
	g_OffFromPort = Net_ReadOffsetChecked(gd, "netpacket_t::from_port", g_OffFromPort, offsetsOk);
	g_OffData = Net_ReadOffsetChecked(gd, "netpacket_t::data", g_OffData, offsetsOk);
	g_OffWiresize = Net_ReadOffsetChecked(gd, "netpacket_t::wiresize", g_OffWiresize, offsetsOk);
	g_OffSize = Net_ReadOffsetChecked(gd, "netpacket_t::size", g_OffSize, offsetsOk);
	g_OffMessage = Net_ReadOffsetChecked(gd, "netpacket_t::message", g_OffMessage, offsetsOk);

	g_DtReceive = DynamicDetour.FromConf(gd, "NET_ReceiveDatagram");
	g_DtSize = DynamicDetour.FromConf(gd, "COM_GetUncompressedSize");
	g_DtDecomp = DynamicDetour.FromConf(gd, "COM_BufferToBufferDecompress");
	g_DtHeader = DynamicDetour.FromConf(gd, "CNetChan::ProcessPacketHeader");
	g_DtSetName = DynamicDetour.FromConf(gd, "CBaseClient::SetName");

	delete gd;
	if (!offsetsOk)
	{
		Net_Off("the gamedata has no netpacket_t offsets for this platform.");
		return;
	}

	// RF11: all or nothing, never half a protection.
	char missing[160];
	if (g_DtReceive == null) StrCat(missing, sizeof(missing), " NET_ReceiveDatagram");
	if (g_DtSize == null) StrCat(missing, sizeof(missing), " COM_GetUncompressedSize");
	if (g_DtDecomp == null) StrCat(missing, sizeof(missing), " COM_BufferToBufferDecompress");
	if (g_DtHeader == null) StrCat(missing, sizeof(missing), " CNetChan::ProcessPacketHeader");
	if (missing[0] != '\0')
	{
		char reason[192];
		FormatEx(reason, sizeof(reason), "not found for this server version or platform:%s.", missing);
		Net_Off(reason);
		return;
	}
	g_NetAvailable = true;
	g_SizeAvailable = true;
	g_DecompAvailable = true;
	g_HdrAvailable = true;

	Net_SetActive(g_CvNetEnabled.BoolValue);
}

void Net_SetActive(bool active)
{
	if (!g_NetAvailable)
	{
		if (active && g_NetOffReason[0] != '\0' && !g_StartupPhase)
		{
			PS_Log("Network protection stays off: %s", g_NetOffReason);
		}
		return;
	}
	if (active == g_NetActive)
	{
		return;
	}

	if (active)
	{
		Net_ResetState();
		bool recvPre = g_DtReceive.Enable(Hook_Pre, Detour_Receive_Pre);
		bool ok = recvPre && g_DtReceive.Enable(Hook_Post, Detour_Receive_Post);
		if (recvPre && !ok)
		{
			g_DtReceive.Disable(Hook_Pre, Detour_Receive_Pre);
		}
		if (ok && g_SizeAvailable && !g_DtSize.Enable(Hook_Post, Detour_Size_Post))
		{
			PS_Log("Warning: could not enable the COM_GetUncompressedSize detour.");
			g_SizeAvailable = false;
		}
		if (ok && g_DecompAvailable)
		{
			bool pre = g_DtDecomp.Enable(Hook_Pre, Detour_Decomp_Pre);
			if (!pre || !g_DtDecomp.Enable(Hook_Post, Detour_Decomp_Post))
			{
				if (pre)
				{
					g_DtDecomp.Disable(Hook_Pre, Detour_Decomp_Pre);
				}
				PS_Log("Warning: could not enable the COM_BufferToBufferDecompress detour.");
				g_DecompAvailable = false;
			}
		}
		if (ok && g_HdrAvailable && !g_DtHeader.Enable(Hook_Post, Detour_Header_Post))
		{
			PS_Log("Warning: could not enable the CNetChan::ProcessPacketHeader detour.");
			g_HdrAvailable = false;
		}
		if (!ok || !g_SizeAvailable || !g_DecompAvailable || !g_HdrAvailable)
		{
			// RF11: never half a protection.
			if (ok)
			{
				g_DtReceive.Disable(Hook_Post, Detour_Receive_Post);
				g_DtReceive.Disable(Hook_Pre, Detour_Receive_Pre);
			}
			if (ok && g_SizeAvailable)
			{
				g_DtSize.Disable(Hook_Post, Detour_Size_Post);
			}
			if (ok && g_DecompAvailable)
			{
				g_DtDecomp.Disable(Hook_Pre, Detour_Decomp_Pre);
				g_DtDecomp.Disable(Hook_Post, Detour_Decomp_Post);
			}
			if (ok && g_HdrAvailable)
			{
				g_DtHeader.Disable(Hook_Post, Detour_Header_Post);
			}
			g_NetAvailable = false;
			Net_Off("a detour could not be enabled.");
			return;
		}
		g_NetActive = true;
		PS_StartupLog("Network protection on (size check: %s, decompress check: %s, header check: %s).",
			g_SizeAvailable ? "yes" : "no", g_DecompAvailable ? "yes" : "no", g_HdrAvailable ? "yes" : "no");
	}
	else
	{
		g_DtReceive.Disable(Hook_Post, Detour_Receive_Post);
		g_DtReceive.Disable(Hook_Pre, Detour_Receive_Pre);
		if (g_SizeAvailable)
		{
			g_DtSize.Disable(Hook_Post, Detour_Size_Post);
		}
		if (g_DecompAvailable)
		{
			g_DtDecomp.Disable(Hook_Pre, Detour_Decomp_Pre);
			g_DtDecomp.Disable(Hook_Post, Detour_Decomp_Post);
		}
		if (g_HdrAvailable)
		{
			g_DtHeader.Disable(Hook_Post, Detour_Header_Post);
		}
		g_NetActive = false;
		Net_ResetState();
		PS_StartupLog("Network protection off (sm_packetshield_net 0).");
	}
}

void Net_ResetState()
{
	g_InReceive = false;
	g_CurrentPacket = Address_Null;
	g_ReceiveLoopOpen = false;
	g_LastFromIp = 0;
	g_LastFromPort = 0;
	g_DecompHandled = false;
}

// RF1, RF2: a malformed packet or failed decompression, struck right away against its sender.
void Net_MarkBad()
{
	float now = GetEngineTime();
	switch (PS_AttributeBad(g_InReceive, g_ReceiveLoopOpen))
	{
		case PS_ATTR_CURRENT:
		{
			// The sender is filled in right after recvfrom, before any decompression.
			if (g_CurrentPacket != Address_Null && PS_Load32(PS_Ptr(g_CurrentPacket, g_OffFromType)) == PS_NA_IP)
			{
				int ip = PS_IpFromNetBytes(PS_Load32(PS_Ptr(g_CurrentPacket, g_OffFromIp)));
				int port = PS_PortFromNetBytes(PS_Load16(PS_Ptr(g_CurrentPacket, g_OffFromPort)));
				Net_StrikeMalformed(ip, port, now);
			}
		}
		case PS_ATTR_LAST:
		{
			Net_StrikeMalformed(g_LastFromIp, g_LastFromPort, now);
		}
		default:
		{
			PS_LogCapped("A failed decompression outside the packet loop was not tied to any sender: no strike");
		}
	}
}

// RF1, RF2, RF3: one malformed strike for an IP.
void Net_StrikeMalformed(int ip, int port, float now)
{
	if (ip == 0 || PS_IsExempt(ip))
	{
		return;
	}
	int slot = PS_IpSlot(ip, now, true);
	if (slot == -1 || PS_IsBlocked(slot, now))
	{
		return;
	}
	int count = PS_RateAdd(PS_NowMs(now), g_BadWindowMs, g_IpBadBucket[slot], g_IpBadCur[slot], g_IpBadPrev[slot], 1);
	if (count >= g_BadStrikes)
	{
		char detail[64];
		FormatEx(detail, sizeof(detail), "%d malformed packets in %d s", count, g_BadWindowMs / 1000);
		PS_BlockIp(slot, ip, port, PS_REASON_MALFORMED, g_CvBlockMinutes.FloatValue * 60.0, detail);
	}
}

public MRESReturn Detour_Receive_Pre(DHookReturn hReturn, DHookParam hParams)
{
	PS_RecvEnter(g_InReceive);
	g_CurrentPacket = hParams.GetAddress(2);
	return MRES_Ignored;
}

public MRESReturn Detour_Receive_Post(DHookReturn hReturn, DHookParam hParams)
{
	g_CurrentPacket = Address_Null;
	bool received = hReturn.Value;
	Address packet = hParams.GetAddress(2);
	if (!received || packet == Address_Null)
	{
		PS_RecvLeave(g_InReceive, g_ReceiveLoopOpen, false);
		return MRES_Ignored;
	}
	if (PS_Load32(PS_Ptr(packet, g_OffFromType)) != PS_NA_IP)
	{
		// Not from an IPv4 sender (loopback): the engine processes it, but it belongs to no IP.
		g_LastFromIp = 0;
		g_LastFromPort = 0;
		PS_RecvLeave(g_InReceive, g_ReceiveLoopOpen, true);
		return MRES_Ignored;
	}

	int ip = PS_IpFromNetBytes(PS_Load32(PS_Ptr(packet, g_OffFromIp)));
	int port = PS_PortFromNetBytes(PS_Load16(PS_Ptr(packet, g_OffFromPort)));
	float now = GetEngineTime();
	if (now >= g_NextExpiryScan)
	{
		PS_Maintenance(now);
	}

	if (Net_ShouldDrop(packet, ip, port, now))
	{
		PS_RecvLeave(g_InReceive, g_ReceiveLoopOpen, false);
		hReturn.Value = false;
		return MRES_Override;
	}
	g_LastFromIp = ip;
	g_LastFromPort = port;
	PS_RecvLeave(g_InReceive, g_ReceiveLoopOpen, true);
	return MRES_Ignored;
}

// RF5, RF6, RF14, RF16: whether a received packet must be dropped before the engine sees it.
bool Net_ShouldDrop(Address packet, int ip, int port, float now)
{
	int slot = PS_IpSlot(ip, now, true);
	if (slot == -1)
	{
		return false;
	}

	// RF6: drop everything from a blocked IP before the netchan or the query handler sees it.
	if (g_IpBlockUntil[slot] > now)
	{
		g_IpDropMin[slot]++;
		g_IpDropTotal[slot]++;
		return true;
	}

	// RF14, RF16: connect packets
	if (Connections_OnPacket(packet, slot, ip, port, now))
	{
		return true;
	}

	// RF5
	if (g_PpsLimit > 0)
	{
		int rate = PS_RateAdd(PS_NowMs(now), 1000, g_IpRateBucket[slot], g_IpRateCur[slot], g_IpRatePrev[slot], 1);
		if (rate > g_PpsLimit && !PS_IsExempt(ip))
		{
			char detail[64];
			FormatEx(detail, sizeof(detail), "%d packets in the last second", rate);
			PS_BlockIp(slot, ip, port, PS_REASON_FLOOD, g_CvFloodBlockSeconds.FloatValue, detail);
			return true;
		}
	}
	return false;
}

/**
 * RF6: whether src is the payload of the datagram being read right now and its sender is blocked.
 * The engine decompresses inside NET_ReceiveDatagram, before the post-hook can drop the packet,
 * so blocked senders are also cut off here (no allocation, no console line).
 */
bool Net_IsFromBlockedSender(Address src)
{
	if (!g_InReceive || g_CurrentPacket == Address_Null || src != PS_Ptr(PS_LoadPtr(PS_Ptr(g_CurrentPacket, g_OffData)), 4) || PS_Load32(PS_Ptr(g_CurrentPacket, g_OffFromType)) != PS_NA_IP)
	{
		return false;
	}
	float now = GetEngineTime();
	int slot = PS_IpSlot(PS_IpFromNetBytes(PS_Load32(PS_Ptr(g_CurrentPacket, g_OffFromIp))), now, false);
	if (slot == -1 || g_IpBlockUntil[slot] <= now)
	{
		return false;
	}
	g_IpDropMin[slot]++;
	g_IpDropTotal[slot]++;
	return true;
}

public MRESReturn Detour_Size_Post(DHookReturn hReturn, DHookParam hParams)
{
	int declared = hReturn.Value;
	int len = hParams.Get(2);
	if (declared == 0 || len < 4)
	{
		return MRES_Ignored;
	}
	Address src = hParams.GetAddress(1);
	if (src == Address_Null)
	{
		return MRES_Ignored;
	}
	if (Net_IsFromBlockedSender(src))
	{
		hReturn.Value = -1;
		return MRES_Override;
	}
	if (PS_IsImpossibleCompressedSize(PS_Load32(src), declared, len))
	{
		Net_MarkBad();
		hReturn.Value = -1;
		return MRES_Override;
	}
	return MRES_Ignored;
}

public MRESReturn Detour_Decomp_Pre(DHookReturn hReturn, DHookParam hParams)
{
	g_DecompHandled = false;
	Address src = hParams.GetAddress(3);
	int len = hParams.Get(4);
	if (src == Address_Null || len < 8)
	{
		return MRES_Ignored;
	}
	if (Net_IsFromBlockedSender(src))
	{
		g_DecompHandled = true;
		hReturn.Value = false;
		return MRES_Supercede;
	}
	int magic = PS_Load32(src);
	int declared = 0;
	if (magic == PS_MAGIC_LZSS)
	{
		declared = PS_Load32(PS_Ptr(src, 4));
	}
	else if (magic == PS_MAGIC_SNAP)
	{
		int bytes[5];
		int n = len - 4;
		if (n > 5)
		{
			n = 5;
		}
		for (int i = 0; i < n; i++)
		{
			bytes[i] = PS_Load8(PS_Ptr(src, 4 + i));
		}
		if (!PS_ReadSnappyVarint(bytes, n, declared))
		{
			return MRES_Ignored;
		}
	}
	else
	{
		return MRES_Ignored;
	}

	if (PS_IsImpossibleCompressedSize(magic, declared, len))
	{
		Net_MarkBad();
		g_DecompHandled = true;
		hReturn.Value = false;
		return MRES_Supercede;
	}
	return MRES_Ignored;
}

public MRESReturn Detour_Decomp_Post(DHookReturn hReturn, DHookParam hParams)
{
	// A call the pre-hook already handled (blocked sender or impossible size) is not counted twice.
	if (g_DecompHandled)
	{
		g_DecompHandled = false;
		return MRES_Ignored;
	}
	if (!hReturn.Value)
	{
		Net_MarkBad();
	}
	return MRES_Ignored;
}

// RF4
/**
 * RF4: checks the header checksum of a packet the way the engine does.
 * Returns PS_CKS_RIGHT, PS_CKS_WRONG, PS_CKS_TOO_LARGE, or PS_CKS_CANNOT (too short or unreadable).
 */
int Net_CheckPacketChecksum(Address packet, int &bytes)
{
	Address msg = PS_Ptr(packet, g_OffMessage);
	Address data = PS_LoadPtr(msg);
	bytes = PS_Load32(PS_Ptr(msg, 4));
	if (data == Address_Null || bytes < PS_HDR_SIZE)
	{
		return PS_CKS_CANNOT;
	}
	if (bytes > PS_CKS_MAX_BYTES)
	{
		return PS_CKS_TOO_LARGE;
	}
	PS_CrcInit();
	int stored = PS_Load16(PS_Ptr(data, PS_HDR_CHECKSUM_AT)) & 0xFFFF;
	int crc = 0xFFFFFFFF;
	int i = PS_HDR_SIZE;
	while (i + 4 <= bytes)
	{
		int w = PS_Load32(PS_Ptr(data, i));
		crc = PS_CrcByte(crc, w & 0xFF);
		crc = PS_CrcByte(crc, (w >>> 8) & 0xFF);
		crc = PS_CrcByte(crc, (w >>> 16) & 0xFF);
		crc = PS_CrcByte(crc, (w >>> 24) & 0xFF);
		i += 4;
	}
	while (i < bytes)
	{
		crc = PS_CrcByte(crc, PS_Load8(PS_Ptr(data, i)));
		i++;
	}
	return PS_CrcFold(~crc) == stored ? PS_CKS_RIGHT : PS_CKS_WRONG;
}

// RF4: an accepted packet confirms (or disproves) that the plugin reads checksums like the engine.
void Net_VerifyAccepted(Address packet)
{
	if (g_CksState == PS_CKS_FAILED)
	{
		return;
	}
	float now = GetEngineTime();
	if (g_CksState == PS_CKS_VERIFIED && now < g_CksNextCheck)
	{
		return;
	}
	int bytes;
	int result = Net_CheckPacketChecksum(packet, bytes);
	if (result == PS_CKS_CANNOT || result == PS_CKS_TOO_LARGE)
	{
		return;
	}
	if (result == PS_CKS_WRONG)
	{
		g_CksState = PS_CKS_FAILED;
		PS_Log("Warning: packet checksums could not be verified (an accepted %d-byte packet did not match; the engine may have changed): the header check no longer blocks anyone until the plugin reloads.", bytes);
		LogError("Packet checksums could not be verified: the header check no longer blocks anyone until the plugin reloads.");
		return;
	}
	if (g_CksState == PS_CKS_UNKNOWN && ++g_CksMatches >= PS_CKS_TO_VERIFY)
	{
		g_CksState = PS_CKS_VERIFIED;
	}
	g_CksNextCheck = now + PS_CKS_RECHECK_SECONDS;
}

stock void Net_ChecksumStateName(char[] out, int maxlen)
{
	switch (g_CksState)
	{
		case PS_CKS_VERIFIED: strcopy(out, maxlen, "checksums verified");
		case PS_CKS_FAILED: strcopy(out, maxlen, "off, checksums could not be verified");
		default: strcopy(out, maxlen, "checksums not verified yet");
	}
}

public MRESReturn Detour_Header_Post(DHookReturn hReturn, DHookParam hParams)
{
	Address packet = hParams.GetAddress(1);
	if (packet == Address_Null || PS_Load32(PS_Ptr(packet, g_OffFromType)) != PS_NA_IP)
	{
		return MRES_Ignored;
	}
	if (hReturn.Value != -1)
	{
		Net_VerifyAccepted(packet);
		return MRES_Ignored;
	}
	if (g_CksState == PS_CKS_FAILED)
	{
		return MRES_Ignored;
	}
	int ip = PS_IpFromNetBytes(PS_Load32(PS_Ptr(packet, g_OffFromIp)));
	// Only a wrong checksum is an attack: the engine prints a console line for each one.
	// Every packet up to 64 KB is checked, so a strike always means a proven bad checksum.
	// The cost is bounded: 50 strikes block the IP and its packets are then dropped before the engine.
	int bytes;
	if (PS_IsExempt(ip))
	{
		return MRES_Ignored;
	}
	int check = Net_CheckPacketChecksum(packet, bytes);
	if (check != PS_CKS_WRONG && check != PS_CKS_TOO_LARGE)
	{
		return MRES_Ignored;
	}
	int port = PS_PortFromNetBytes(PS_Load16(PS_Ptr(packet, g_OffFromPort)));
	float now = GetEngineTime();

	int conn = PS_ConnSlot(ip, port, now, true);
	if (conn == -1)
	{
		return MRES_Ignored;
	}
	int count = PS_RateAdd(PS_NowMs(now), g_HdrWindowMs, g_ConnHdrBucket[conn], g_ConnHdrCur[conn], g_ConnHdrPrev[conn], 1);
	if (count >= g_HdrStrikes)
	{
		int slot = PS_IpSlot(ip, now, true);
		if (slot != -1 && !PS_IsBlocked(slot, now))
		{
			char detail[64];
			FormatEx(detail, sizeof(detail), "%d packets with a bad checksum in %d s on port %d", count, g_HdrWindowMs / 1000, port);
			PS_BlockIp(slot, ip, port, PS_REASON_HEADER, g_CvBlockMinutes.FloatValue * 60.0, detail);
		}
	}
	return MRES_Ignored;
}
