// Packet Shield: connections module.
// RF11 (fallback blocking), RF14, RF15, RF16 (at connect and on renames).
//
// With the network module on, connect packets ('k') are inspected inside NET_ReceiveDatagram:
// clients that never finish connecting (like the attacker in the log) never reach OnClientConnect,
// so counting there would miss them. The name in the packet is cleaned before the engine prints it.
// Without the network module, OnClientConnect does the counting and the blocked-IP check.

#define PS_C2S_CONNECT 'k'
#define PS_CONNECT_NAME_OFFSET 21	// -1 header (4) + 'k' (1) + protocol, auth, challenge, client challenge (16)

ConVar g_CvConnEnabled;
ConVar g_CvConnLimit;
ConVar g_CvConnWindow;
ConVar g_CvMaxPerIp;

int g_ConnLimit;
int g_ConnWindowMs;
ArrayList g_MaxPerIpQueue;		// IPs to check on the next frame (RF15)
bool g_MaxPerIpQueued;

void Connections_Init()
{
	g_CvConnEnabled = CreateConVar("sm_packetshield_connections", "1", "Connection protection: connection floods per IP, maximum clients per IP, names at connect.", _, true, 0.0, true, 1.0);
	g_CvConnLimit = CreateConVar("sm_packetshield_connect_limit", "10", "New connections from one IP within the window before its connections are refused (0 = off).", _, true, 0.0, true, 1000.0);
	g_CvConnWindow = CreateConVar("sm_packetshield_connect_window", "10", "Seconds in which new connections are counted.", _, true, 1.0, true, 10.0);
	g_CvMaxPerIp = CreateConVar("sm_packetshield_max_per_ip", "0", "Maximum clients connected at once from one IP (0 = off, recommended for internet cafes).", _, true, 0.0, true, 64.0);

	g_MaxPerIpQueue = new ArrayList();
	g_CvConnLimit.AddChangeHook(Connections_OnCvarChanged);
	g_CvConnWindow.AddChangeHook(Connections_OnCvarChanged);
	Connections_CacheCvars();

	PS_Log("Connection protection %s (sm_packetshield_connections).", g_CvConnEnabled.BoolValue ? "on" : "off");
	// RF16: clean names inside the engine, before they are applied and announced.
	if (g_DtSetName != null && g_DHooksUsable && g_DtSetName.Enable(Hook_Pre, Detour_SetName_Pre))
	{
		PS_Log("Name cleaning in the engine on.");
	}
	else
	{
		PS_Log("Name cleaning after the fact: CBaseClient::SetName could not be hooked, so names are cleaned right after they are applied and the game may announce a dirty name once.");
	}
}

void Connections_CacheCvars()
{
	g_ConnLimit = g_CvConnLimit.IntValue;
	g_ConnWindowMs = RoundToFloor(g_CvConnWindow.FloatValue * 1000.0);
}

void Connections_OnCvarChanged(ConVar convar, const char[] oldValue, const char[] newValue)
{
	Connections_CacheCvars();
}

/**
 * RF14: counts one new connection for an IP. Returns true if the connection must be refused.
 */
bool Connections_CountConnect(int slot, int ip, int port, float now)
{
	if (g_ConnLimit <= 0 || PS_IsExempt(ip))
	{
		return false;
	}
	if (g_IpConnRejectUntil[slot] > now)
	{
		return true;
	}
	int count = PS_RateAdd(PS_NowMs(now), g_ConnWindowMs, g_IpConnBucket[slot], g_IpConnCur[slot], g_IpConnPrev[slot], 1);
	if (count > g_ConnLimit)
	{
		g_IpConnRejectUntil[slot] = now + g_CvFloodBlockSeconds.FloatValue;
		char ipStr[16];
		PS_IpToString(ip, ipStr, sizeof(ipStr));
		PS_LogCapped("Refusing connections from %s:%d for %.0f s (%d connections in %d s)", ipStr, port, g_CvFloodBlockSeconds.FloatValue, count, g_ConnWindowMs / 1000);
		return true;
	}
	return false;
}

/**
 * Called from NET_ReceiveDatagram for every received packet that is not dropped.
 * Returns true if the packet must be dropped.
 */
bool Connections_OnPacket(Address packet, int slot, int ip, int port, float now)
{
	if (!g_CvConnEnabled.BoolValue)
	{
		return false;
	}
	Address data = PS_LoadPtr(PS_Ptr(packet, g_OffData));
	if (data == Address_Null || PS_Load32(data) != -1)
	{
		return false;
	}
	int size = PS_Load32(PS_Ptr(packet, g_OffSize));
	if (size <= PS_CONNECT_NAME_OFFSET || PS_Load8(PS_Ptr(data, 4)) != PS_C2S_CONNECT)
	{
		return false;
	}

	if (Connections_CountConnect(slot, ip, port, now))
	{
		return true;
	}
	Connections_CleanPacketName(packet, data, size);

	// RF15: the new client only exists after this packet is processed; check on the next frame,
	// all IPs of that frame with a single "status".
	if (g_CvMaxPerIp.IntValue > 0 && !PS_IsExempt(ip) && g_MaxPerIpQueue.FindValue(ip) == -1 && g_MaxPerIpQueue.Length < PS_MAX_PENDING)
	{
		g_MaxPerIpQueue.Push(ip);
		if (!g_MaxPerIpQueued)
		{
			g_MaxPerIpQueued = true;
			RequestFrame(Frame_CheckMaxPerIp);
		}
	}
	return false;
}

void Frame_CheckMaxPerIp(any unused)
{
	g_MaxPerIpQueued = false;
	int maxPerIp = g_CvMaxPerIp.IntValue;
	if (maxPerIp <= 0 || g_MaxPerIpQueue.Length == 0)
	{
		g_MaxPerIpQueue.Clear();
		return;
	}
	static int userids[MAXPLAYERS + 1], ips[MAXPLAYERS + 1];
	static char names[MAXPLAYERS + 1][MAX_NAME_LENGTH];
	static char uids[MAXPLAYERS + 1][32];
	int n = PS_EngineClients(userids, ips, names, uids, sizeof(userids));

	int queued = g_MaxPerIpQueue.Length;
	for (int q = 0; q < queued; q++)
	{
		Connections_EnforceMaxPerIp(g_MaxPerIpQueue.Get(q), maxPerIp, userids, ips, n);
	}
	g_MaxPerIpQueue.Clear();
}

void Connections_EnforceMaxPerIp(int ip, int maxPerIp, const int[] userids, const int[] ips, int n)
{
	int mine[MAXPLAYERS + 1];
	int count = 0;
	for (int i = 0; i < n; i++)
	{
		int client = GetClientOfUserId(userids[i]);
		if (ips[i] == ip && (client == 0 || (!IsFakeClient(client) && !IsClientInKickQueue(client))))
		{
			mine[count++] = userids[i];
		}
	}
	if (count <= maxPerIp)
	{
		return;
	}

	// Keep the oldest connections (lowest userids), kick the newest ones.
	SortIntegers(mine, count, Sort_Ascending);
	char ipStr[16];
	PS_IpToString(ip, ipStr, sizeof(ipStr));
	for (int i = maxPerIp; i < count; i++)
	{
		PS_LogCapped("Kicked userid %d from %s: %d clients from this IP (max %d)", mine[i], ipStr, count, maxPerIp);
		PS_KickUserId(mine[i], "Reject Max Per IP", maxPerIp);
	}
}

/**
 * RF16 at connect: removes control characters from the name inside the connect packet, shifting the
 * rest of the packet left and fixing its size, so the engine never prints or stores them.
 */
void Connections_CleanPacketName(Address packet, Address data, int size)
{
	int nameStart = PS_CONNECT_NAME_OFFSET;
	int nameEnd = nameStart;
	while (nameEnd < size && PS_Load8(PS_Ptr(data, nameEnd)) != 0)
	{
		nameEnd++;
		if (nameEnd - nameStart > 255)
		{
			return; // not a normal name: let the engine reject it
		}
	}
	if (nameEnd >= size)
	{
		return;
	}

	char name[260];
	int len = nameEnd - nameStart;
	for (int i = 0; i < len; i++)
	{
		name[i] = view_as<char>(PS_Load8(PS_Ptr(data, nameStart + i)));
	}
	name[len] = '\0';
	if (!PS_HasControlChars(name))
	{
		return;
	}

	char clean[260];
	strcopy(clean, sizeof(clean), name);
	int o = PS_CleanPacketName(clean, len);

	int removed = len - o;
	for (int k = 0; k < o; k++)
	{
		PS_Store8(PS_Ptr(data, nameStart + k), clean[k]);
	}
	// Shift everything after the old name (its terminator included) left by `removed` bytes.
	for (int k = nameEnd; k < size; k++)
	{
		PS_Store8(PS_Ptr(data, k - removed), PS_Load8(PS_Ptr(data, k)));
	}
	PS_Store32(PS_Ptr(packet, g_OffSize), size - removed);
	PS_LogCapped("Cleaned a connecting name: %d byte(s) removed", removed);
}

// Fallback and RF15. Runs for clients that reach the game.
public bool OnClientConnect(int client, char[] rejectmsg, int maxlen)
{
	if (IsFakeClient(client) || !g_CvConnEnabled.BoolValue)
	{
		return true;
	}
	int ip = PS_ClientIp(client);
	if (ip == 0 || PS_IsExempt(ip))
	{
		return true;
	}

	float now = GetEngineTime();
	int slot = PS_IpSlot(ip, now, true);
	if (slot != -1)
	{
		if (PS_IsBlocked(slot, now))
		{
			FormatEx(rejectmsg, maxlen, "%T", "Reject Blocked", client, RoundToCeil((g_IpBlockUntil[slot] - now) / 60.0));
			return false;
		}
		// With the network module on, connect packets were already counted (and refused) there.
		if (!g_NetActive && Connections_CountConnect(slot, ip, 0, now))
		{
			FormatEx(rejectmsg, maxlen, "%T", "Reject Connect Flood", client, RoundToCeil(g_IpConnRejectUntil[slot] - now));
			return false;
		}
	}

	// With the network module on, RF15 is enforced on the engine's client list (Frame_CheckMaxPerIp).
	int maxPerIp = g_CvMaxPerIp.IntValue;
	if (maxPerIp > 0 && !g_NetActive)
	{
		int count = 0;
		for (int other = 1; other <= MaxClients; other++)
		{
			if (other != client && IsClientConnected(other) && !IsFakeClient(other) && PS_ClientIp(other) == ip)
			{
				count++;
			}
		}
		if (count >= maxPerIp)
		{
			FormatEx(rejectmsg, maxlen, "%T", "Reject Max Per IP", client, maxPerIp);
			char ipStr[16];
			PS_IpToString(ip, ipStr, sizeof(ipStr));
			PS_LogCapped("Refused a client from %s: %d already connected (max %d)", ipStr, count, maxPerIp);
			return false;
		}
	}
	return true;
}

// ---------------------------------------------------------------- RF16 in the engine
// CBaseClient::SetName is where the engine applies every name: on connect, on a client rename and on
// SetClientName from admins and plugins. Cleaning the parameter here means the dirty name is never
// stored, announced in chat or logged.

public MRESReturn Detour_SetName_Pre(DHookParam hParams)
{
	if (!g_CvConnEnabled.BoolValue || hParams.IsNull(1))
	{
		return MRES_Ignored;
	}
	char name[MAX_NAME_LENGTH];
	hParams.GetString(1, name, sizeof(name));
	if (name[0] == '\0' || !PS_HasControlChars(name))
	{
		return MRES_Ignored;
	}
	char clean[MAX_NAME_LENGTH];
	PS_StripControlChars(name, clean, sizeof(clean));
	if (clean[0] == '\0' || PS_HasControlChars(clean))
	{
		strcopy(clean, sizeof(clean), PS_DEFAULT_NAME);
	}
	hParams.SetString(1, clean);
	PS_LogCapped("Cleaned a name before the engine applied it: now %s", clean);
	return MRES_ChangedHandled;
}

// ---------------------------------------------------------------- RF16 after joining (fallback)
// The engine allows one client rename every 30 s and does not strip control characters, so a
// modified client could still put a newline in its name and fake a line in the console or logs.
// Only cleaned, never counted or kicked: admins and plugins rename players too.

bool g_CleaningName[MAXPLAYERS + 1];

public void OnClientPutInServer(int client)
{
	Connections_CleanClientName(client);
}

public void OnClientSettingsChanged(int client)
{
	Connections_CleanClientName(client);
}

void Connections_CleanClientName(int client)
{
	if (client <= 0 || g_CleaningName[client] || !g_CvConnEnabled.BoolValue || !IsClientInGame(client) || IsFakeClient(client))
	{
		return;
	}
	char name[MAX_NAME_LENGTH];
	GetClientName(client, name, sizeof(name));
	if (name[0] != '\0' && !PS_HasControlChars(name))
	{
		return;
	}

	char clean[MAX_NAME_LENGTH];
	PS_StripControlChars(name, clean, sizeof(clean));
	if (clean[0] == '\0' || PS_HasControlChars(clean))
	{
		strcopy(clean, sizeof(clean), PS_DEFAULT_NAME);
	}
	// SetClientName fires OnClientSettingsChanged again; the flag stops the recursion.
	g_CleaningName[client] = true;
	SetClientName(client, clean);
	g_CleaningName[client] = false;
	char desc[128];
	PS_ClientDesc(client, desc, sizeof(desc));
	PS_LogCapped("Cleaned a name with control characters: now %s", desc);
}
