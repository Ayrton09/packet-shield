// Packet Shield: blocking, kicking, banning, whitelist and admin commands.
// RF3, RF4 (kick), RF7, RF8, RF9, RF10, RF12, RF13 (early release log), RF22, RF25 (via attackers.sp).

#define PS_WHITELIST_FILE "configs/packet_shield/whitelist.txt"
#define PS_ACTION_KICK 0
#define PS_ACTION_BAN 1
#define PS_KICK_ONLY -2		// pending entry that only kicks (ban and log already done)

ConVar g_CvAction;
ConVar g_CvBanMinutes;

ArrayList g_Whitelist;			// pairs: net, mask
ArrayList g_Pending;			// blocks: ip, port, reason, kick (0/1), ban minutes (-1 = no ban), block minutes
ArrayList g_PendingDetail;		// strings, same order as g_Pending
bool g_FrameQueued;
float g_TimeBase;

void Block_Init()
{
	g_CvBlockMinutes = CreateConVar("sm_packetshield_block_minutes", "30", "With sm_packetshield_action 0: minutes an IP stays blocked (in memory) for malformed packets or bad packet checksums.", _, true, 1.0, true, 10080.0);
	g_CvFloodBlockSeconds = CreateConVar("sm_packetshield_flood_block_seconds", "120", "Seconds an IP stays blocked for packet floods, and seconds new connections are refused after a connection flood.", _, true, 10.0, true, 86400.0);
	g_CvAction = CreateConVar("sm_packetshield_action", "1", "What to do with an IP that sends malformed packets or packets with a bad checksum: 0 = kick and block it in memory for sm_packetshield_block_minutes, 1 = kick and ban it for sm_packetshield_ban_minutes. Floods never ban.", _, true, 0.0, true, 1.0);
	g_CvBanMinutes = CreateConVar("sm_packetshield_ban_minutes", "30", "Ban length in minutes with sm_packetshield_action 1 (0 = permanent, stored in banned_ip.cfg).", _, true, 0.0, true, 525600.0);

	g_Whitelist = new ArrayList(2);
	g_Pending = new ArrayList(7);
	g_PendingDetail = new ArrayList(ByteCountToCells(128));
	g_TimeBase = GetEngineTime();
	PS_TableReset();
	char error[128];
	Block_LoadWhitelist(false, error, sizeof(error));

	RegAdminCmd("sm_packetshield_list", Cmd_List, ADMFLAG_BAN, "List IPs blocked by Packet Shield");
	RegAdminCmd("sm_packetshield_block", Cmd_Block, ADMFLAG_BAN, "sm_packetshield_block <ip> [minutes] - Block an IP in memory and kick its clients");
	RegAdminCmd("sm_packetshield_unblock", Cmd_Unblock, ADMFLAG_BAN, "sm_packetshield_unblock <ip> - Remove a Packet Shield block and its ban");
	RegAdminCmd("sm_packetshield_history", Cmd_History, ADMFLAG_BAN, "sm_packetshield_history <ip> - Attacks recorded from an IP");
	RegAdminCmd("sm_packetshield_reload", Cmd_Reload, ADMFLAG_CONFIG, "Reload the Packet Shield whitelist");

	CreateTimer(5.0, Timer_Maintenance, _, TIMER_REPEAT);
}

int PS_NowMs(float now)
{
	float d = (now - g_TimeBase) * 1000.0;
	if (d > 2000000000.0 || d < 0.0)
	{
		// About 23 days of uptime: start counting again. Windows restart, blocks (float times) are kept.
		g_TimeBase = now;
		d = 0.0;
	}
	return RoundToFloor(d);
}

void PS_ReasonName(int reason, char[] out, int maxlen)
{
	switch (reason)
	{
		case PS_REASON_MALFORMED: strcopy(out, maxlen, "malformed packets");
		case PS_REASON_HEADER: strcopy(out, maxlen, "bad packet checksums");
		case PS_REASON_FLOOD: strcopy(out, maxlen, "packet flood");
		case PS_REASON_MANUAL: strcopy(out, maxlen, "admin");
		default: strcopy(out, maxlen, "unknown");
	}
}

/**
 * RF10: writes the commented whitelist file when it does not exist. The release zip does not carry
 * it, so an update never replaces the owner's list.
 */
void Block_CreateWhitelistFile(const char[] path)
{
	char dir[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, dir, sizeof(dir), "configs/packet_shield");
	if (!DirExists(dir))
	{
		CreateDirectory(dir, 511);
	}
	File f = OpenFile(path, "w");
	if (f == null)
	{
		LogError("Could not create %s", path);
		return;
	}
	f.WriteLine("// Packet Shield whitelist.");
	f.WriteLine("// IPs listed here never get strikes and are never blocked or banned by Packet Shield.");
	f.WriteLine("// Impossible compressed packets from them are still dropped (they cannot be legitimate).");
	f.WriteLine("// One entry per line: a single IPv4 address (203.0.113.7) or a CIDR range (203.0.113.0/24).");
	f.WriteLine("// Lines starting with // or # are comments. Loopback (127.0.0.0/8) is always exempt.");
	f.WriteLine("// Reload with: sm_packetshield_reload");
	delete f;
}

/**
 * RF10: reads the whitelist into a new list and only then replaces the active one. On the first load
 * a missing file is a new install: the commented file is created. On a reload, a missing or unreadable
 * file keeps the active list and returns false with the reason. A readable file with no entries (only
 * comments, or empty) clears the list on purpose. Invalid lines are skipped with LogError.
 */
bool Block_LoadWhitelist(bool reload, char[] error, int maxlen)
{
	error[0] = '\0';
	char path[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), PS_WHITELIST_FILE);
	if (!FileExists(path))
	{
		if (reload)
		{
			FormatEx(error, maxlen, "%s is missing", PS_WHITELIST_FILE);
			LogError("%s: the previous whitelist (%d entries) is kept", error, g_Whitelist.Length);
			return false;
		}
		Block_CreateWhitelistFile(path);
		return true;
	}
	File f = OpenFile(path, "r");
	if (f == null)
	{
		FormatEx(error, maxlen, "%s cannot be read", PS_WHITELIST_FILE);
		LogError("%s: the previous whitelist (%d entries) is kept", error, g_Whitelist.Length);
		return false;
	}
	ArrayList list = new ArrayList(2);
	char line[128];
	int lineNo = 0;
	while (f.ReadLine(line, sizeof(line)))
	{
		lineNo++;
		if (lineNo == 1 && line[0] == 0xEF && line[1] == 0xBB && line[2] == 0xBF)
		{
			// UTF-8 byte order mark written by some Windows editors.
			strcopy(line, sizeof(line), line[3]);
		}
		TrimString(line);
		if (line[0] == '\0' || line[0] == '#' || (line[0] == '/' && line[1] == '/'))
		{
			continue;
		}
		int net, mask;
		if (!PS_ParseCidr(line, net, mask))
		{
			LogError("%s line %d: not an IPv4 address or CIDR range: %s", PS_WHITELIST_FILE, lineNo, line);
			continue;
		}
		int idx = list.Push(net);
		list.Set(idx, mask, 1);
	}
	delete f;
	delete g_Whitelist;
	g_Whitelist = list;
	return true;
}

/**
 * RF10: releases the in-memory block (never a ban) of IPs that the whitelist now covers.
 */
int Block_ReleaseExempt()
{
	int released = 0;
	float now = GetEngineTime();
	for (int i = 0; i < PS_IP_SLOTS; i++)
	{
		int ip = g_IpKey[i];
		if (ip != 0 && (g_IpBlockUntil[i] > 0.0 || g_IpConnRejectUntil[i] > now) && PS_IsExempt(ip) && PS_Unblock(ip))
		{
			char ipStr[16];
			PS_IpToString(ip, ipStr, sizeof(ipStr));
			PS_Log("Released %s: it is whitelisted now (its ban, if any, is not touched)", ipStr);
			released++;
		}
	}
	return released;
}

bool PS_IsExempt(int ip)
{
	if (PS_IsLoopback(ip))
	{
		return true;
	}
	int n = g_Whitelist.Length;
	for (int i = 0; i < n; i++)
	{
		if (PS_IpInCidr(ip, g_Whitelist.Get(i, 0), g_Whitelist.Get(i, 1)))
		{
			return true;
		}
	}
	return false;
}

/**
 * Blocks an IP and schedules the follow-up (kick, ban, attacker log) for the next frame.
 * Safe to call from inside the engine's packet loop.
 *
 * @param slot     IP table slot (from PS_IpSlot).
 * @param seconds  Block length for floods and manual blocks; malformed/header blocks use the action cvars.
 * @param detail   Counters for the log lines.
 */
int g_NewBlocksSecond;
int g_NewBlocksThisSecond;

void PS_BlockIp(int slot, int ip, int port, int reason, float seconds, const char[] detail)
{
	// A spoofed-IP flood can create thousands of blocks a second: past the limit, new IPs are not
	// blocked (their impossible packets are still dropped) and the count goes to the minute summary.
	int second = RoundToFloor(GetEngineTime());
	if (second != g_NewBlocksSecond)
	{
		g_NewBlocksSecond = second;
		g_NewBlocksThisSecond = 0;
	}
	// Header strikes need an established netchan, so they cannot come from spoofed IPs: never capped.
	if (reason != PS_REASON_MANUAL && reason != PS_REASON_HEADER && g_NewBlocksThisSecond >= PS_MAX_NEW_BLOCKS_PER_SECOND)
	{
		g_BlocksSkipped++;
		return;
	}
	g_NewBlocksThisSecond++;

	bool exploit = reason == PS_REASON_MALFORMED || reason == PS_REASON_HEADER;
	int banMinutes = -1;
	if (exploit)
	{
		if (g_CvAction.IntValue == PS_ACTION_BAN)
		{
			banMinutes = g_CvBanMinutes.IntValue;
			seconds = banMinutes == 0 ? PS_PERMANENT_SECONDS : float(banMinutes) * 60.0;
		}
		else
		{
			seconds = g_CvBlockMinutes.FloatValue * 60.0;
		}
	}

	float now = GetEngineTime();
	if (g_IpBlockUntil[slot] > 0.0 && g_IpBlockUntil[slot] <= now)
	{
		// Blocked again before the 5-second expiry scan saw the old block end.
		PS_EndExpiredBlock(slot);
	}
	int freed = PS_Block(slot, now, seconds, reason);
	g_IpDropTotal[slot] = 0;

	char ipStr[16], why[32];
	PS_IpToString(ip, ipStr, sizeof(ipStr));
	PS_ReasonName(reason, why, sizeof(why));
	PS_LogCapped("Blocked %s:%d for %.0f s, reason: %s (%s)", ipStr, port, seconds, why, detail);

	if (freed != 0)
	{
		char freedStr[16];
		PS_IpToString(freed, freedStr, sizeof(freedStr));
		PS_LogCapped("Block list full (%d): released %s early", PS_MAX_BLOCKED, freedStr);
	}

	// RF7: floods do not kick on purpose. Without the network module (RF11), blocking means kicking.
	bool kick = reason != PS_REASON_FLOOD || !g_NetActive;
	int blockMinutes = RoundToCeil(seconds / 60.0);

	if (g_Hibernating)
	{
		// No clients to kick, and no frame will run until the server wakes up: do everything now.
		PS_FinishBlock(ip, port, reason, kick, banMinutes, blockMinutes, detail, "", "", 0);
		if (!kick)
		{
			return;
		}
		// The server may be waking up in this same frame (packets are read before the hibernation
		// state changes): queue a kick-only entry so a client that connected just now is removed.
		banMinutes = PS_KICK_ONLY;
	}

	if (g_Pending.Length >= PS_MAX_PENDING)
	{
		// No kick, ban or log line will follow: never leave a long (or permanent) block behind.
		g_PendingDropped++;
		float shortBlock = g_CvBlockMinutes.FloatValue * 60.0;
		if (seconds > shortBlock && reason != PS_REASON_MANUAL)
		{
			g_IpBlockUntil[slot] = now + shortBlock;
		}
		return;
	}
	int idx = g_Pending.Push(ip);
	g_Pending.Set(idx, port, 1);
	g_Pending.Set(idx, reason, 2);
	g_Pending.Set(idx, kick ? 1 : 0, 3);
	g_Pending.Set(idx, banMinutes, 4);
	g_Pending.Set(idx, blockMinutes, 5);
	g_Pending.Set(idx, g_IpBlockId[slot], 6);
	g_PendingDetail.PushString(detail);
	if (!g_FrameQueued)
	{
		g_FrameQueued = true;
		RequestFrame(Frame_ProcessBlocks);
	}
}

/**
 * Ban (RF9) and attacker log line (RF25) for one block.
 */
void PS_FinishBlock(int ip, int port, int reason, bool kick, int banMinutes, int blockMinutes, const char[] detail, const char[] clients, const char[] firstSteam, int visibleUserId)
{
	bool banned = false;
	if (banMinutes >= 0)
	{
		banned = Bans_Add(ip, banMinutes, reason, visibleUserId);
	}
	if (reason == PS_REASON_MANUAL)
	{
		return;
	}

	char action[64];
	if (banned && banMinutes > 0)
	{
		FormatEx(action, sizeof(action), "kick + ban %d min", banMinutes);
	}
	else if (banned)
	{
		strcopy(action, sizeof(action), "kick + permanent ban");
	}
	else if (banMinutes >= 0)
	{
		// Not banned (limit reached or BanIdentity failed): keep a normal in-memory block instead.
		int minutes = g_CvBlockMinutes.IntValue;
		int slot = PS_IpSlot(ip, GetEngineTime(), false);
		if (slot != -1 && g_IpBlockUntil[slot] > 0.0)
		{
			g_IpBlockUntil[slot] = GetEngineTime() + float(minutes) * 60.0;
		}
		FormatEx(action, sizeof(action), "kick + block %d min (not banned)", minutes);
	}
	else if (kick)
	{
		FormatEx(action, sizeof(action), "kick + block %d min", blockMinutes);
	}
	else
	{
		strcopy(action, sizeof(action), "packets ignored");
	}
	Attackers_RecordBlock(ip, port, reason, detail, action, clients, firstSteam);
}

/**
 * "name<userid><steamid>" with the name cleaned of control characters, for log lines.
 * %L would write the raw name, and a newline in it could forge a line in the log.
 */
void PS_ClientDesc(int client, char[] out, int maxlen)
{
	if (client <= 0 || !IsClientConnected(client))
	{
		strcopy(out, maxlen, "Console");
		return;
	}
	char name[MAX_NAME_LENGTH], clean[MAX_NAME_LENGTH], steam[32];
	GetClientName(client, name, sizeof(name));
	PS_StripControlChars(name, clean, sizeof(clean));
	if (!GetClientAuthId(client, AuthId_Steam2, steam, sizeof(steam), false))
	{
		strcopy(steam, sizeof(steam), "unknown");
	}
	FormatEx(out, maxlen, "%s<%d><%s>", clean, GetClientUserId(client), steam);
}

int PS_ClientIp(int client)
{
	char s[32];
	if (!GetClientIP(client, s, sizeof(s), true))
	{
		return 0;
	}
	int ip;
	return PS_ParseIPv4(s, ip) ? ip : 0;
}

void Frame_ProcessBlocks(any unused)
{
	g_FrameQueued = false;
	if (g_Pending.Length == 0)
	{
		return;
	}
	// Take the queue first, so an error below can never leave it full and replay old blocks.
	ArrayList pending = g_Pending;
	ArrayList details = g_PendingDetail;
	g_Pending = new ArrayList(7);
	g_PendingDetail = new ArrayList(ByteCountToCells(128));
	int n = pending.Length;

	// One "status" for every block of this frame.
	static int userids[MAXPLAYERS + 1], ips[MAXPLAYERS + 1];
	static char names[MAXPLAYERS + 1][MAX_NAME_LENGTH];
	static char uids[MAXPLAYERS + 1][32];
	int count = PS_EngineClients(userids, ips, names, uids, sizeof(userids));

	for (int i = 0; i < n; i++)
	{
		int ip = pending.Get(i, 0);
		int port = pending.Get(i, 1);
		int reason = pending.Get(i, 2);
		bool kick = pending.Get(i, 3) != 0;
		int banMinutes = pending.Get(i, 4);
		int blockMinutes = pending.Get(i, 5);
		{
			// RF22: an action of a block that was lifted, ended or replaced by a newer block of the same
			// IP before this frame does nothing (no kick, ban or log line).
			int slot = PS_IpSlot(ip, GetEngineTime(), false);
			if (!PS_BlockIsCurrent(slot, pending.Get(i, 6), GetEngineTime()))
			{
				continue;
			}
		}
		char detail[128];
		details.GetString(i, detail, sizeof(detail));

		char phrase[32];
		switch (reason)
		{
			case PS_REASON_MALFORMED: strcopy(phrase, sizeof(phrase), "Kick Malformed");
			case PS_REASON_HEADER: strcopy(phrase, sizeof(phrase), "Kick Header");
			case PS_REASON_MANUAL: strcopy(phrase, sizeof(phrase), "Kick Manual");
			default: strcopy(phrase, sizeof(phrase), "Kick Header");
		}

		char ipStr[16];
		PS_IpToString(ip, ipStr, sizeof(ipStr));
		char clients[512];
		char firstSteam[32];
		int visibleUserId = 0;	// a client of this IP that SourceMod sees, for SourceBans++ (RF9)
		for (int k = 0; k < count; k++)
		{
			if (ips[k] != ip)
			{
				continue;
			}
			int client = GetClientOfUserId(userids[k]);
			if (visibleUserId == 0 && client > 0 && IsClientConnected(client) && !IsFakeClient(client))
			{
				visibleUserId = userids[k];
			}
			char steam[32];
			strcopy(steam, sizeof(steam), uids[k]);
			if (client > 0 && IsClientAuthorized(client))
			{
				GetClientAuthId(client, AuthId_Steam2, steam, sizeof(steam), false);
			}
			if (firstSteam[0] == '\0')
			{
				strcopy(firstSteam, sizeof(firstSteam), steam);
			}
			char cleanName[MAX_NAME_LENGTH];
			PS_StripControlChars(names[k], cleanName, sizeof(cleanName));
			Format(clients, sizeof(clients), "%s%s%s (%s)", clients, clients[0] != '\0' ? ", " : "", cleanName, steam);

			if (!kick || (client > 0 && IsClientInKickQueue(client)))
			{
				continue;
			}
			if (client > 0 && IsClientConnected(client) && !IsFakeClient(client))
			{
				char desc[128];
				PS_ClientDesc(client, desc, sizeof(desc));
				PS_LogCapped("Kicked %s from %s", desc, ipStr);
				KickClient(client, "%T", phrase, client);
			}
			else if (client == 0)
			{
				// Still in the engine's connecting stage: invisible to SourceMod.
				PS_LogCapped("Kicked userid %d (%s) from %s (engine)", userids[k], steam, ipStr);
				PS_KickUserId(userids[k], phrase);
			}
		}

		if (banMinutes != PS_KICK_ONLY)
		{
			PS_FinishBlock(ip, port, reason, kick, banMinutes, blockMinutes, detail, clients, firstSteam, visibleUserId);
		}
	}
	delete pending;
	delete details;
}

char g_StatusBuf[16384];

/**
 * Lists every client the engine has (SourceMod only sees those that reached the game) by parsing
 * "status". Call it from a frame or a command, never from inside the engine's packet loop.
 *
 * @return   Number of clients written.
 */
int PS_EngineClients(int[] userids, int[] ips, char[][] names, char[][] uids, int maxClients)
{
	ServerCommandEx(g_StatusBuf, sizeof(g_StatusBuf), "status");

	static char lines[MAXPLAYERS + 32][256];
	int n = ExplodeString(g_StatusBuf, "\n", lines, sizeof(lines), sizeof(lines[]));
	int found = 0;
	for (int i = 0; i < n && found < maxClients; i++)
	{
		int userid, ip;
		if (PS_ParseStatusLine(lines[i], userid, names[found], MAX_NAME_LENGTH, uids[found], 32, ip))
		{
			userids[found] = userid;
			ips[found] = ip;
			found++;
		}
	}
	return found;
}

void PS_KickUserId(int userid, const char[] phrase, any arg = 0)
{
	char reason[128];
	FormatEx(reason, sizeof(reason), "%T", phrase, LANG_SERVER, arg);
	ReplaceString(reason, sizeof(reason), "\"", "'");
	ServerCommand("kickid %d \"%s\"", userid, reason);
}

float g_NextExpiryScan;

// RF8, RF26: closes an expired block and logs how many packets were dropped during it.
void PS_EndExpiredBlock(int i)
{
	char ipStr[16];
	PS_IpToString(g_IpKey[i], ipStr, sizeof(ipStr));
	PS_LogCapped("Block expired: %s (%d packets dropped while blocked)", ipStr, g_IpDropTotal[i]);
	int reason = g_IpBlockReason[i];
	if (reason == PS_REASON_MALFORMED || reason == PS_REASON_HEADER || reason == PS_REASON_FLOOD)
	{
		PS_AttackLogCapped("Block ended for %s: %d packets dropped while blocked", ipStr, g_IpDropTotal[i]);
	}
	g_IpBlockUntil[i] = 0.0;
	g_IpBlockReason[i] = PS_REASON_NONE;
	g_IpBadCur[i] = 0;
	g_IpBadPrev[i] = 0;
	g_IpDropMin[i] = 0;
	g_IpDropTotal[i] = 0;
	g_BlockedCount--;
}

public Action Timer_Maintenance(Handle timer)
{
	PS_Maintenance(GetEngineTime());
	return Plugin_Continue;
}

/**
 * Expires blocks (RF8) and runs the once-a-minute work (RF26, RF28). Cheap when there is nothing
 * to do, so the network detour can call it too: timers do not run while the server hibernates.
 */
void PS_Maintenance(float now)
{
	if (now >= g_NextExpiryScan)
	{
		g_NextExpiryScan = now + 5.0;
		for (int i = 0; i < PS_IP_SLOTS; i++)
		{
			if (g_IpKey[i] != 0 && g_IpBlockUntil[i] > 0.0 && g_IpBlockUntil[i] <= now)
			{
				PS_EndExpiredBlock(i);
			}
		}
	}
	Attackers_Tick(now);
}

public Action Cmd_List(int client, int args)
{
	// RF32: the status that the log shows only when it changes.
	char platformName[32];
	PS_PlatformName(g_Platform, platformName, sizeof(platformName));
	ReplyToCommand(client, "[Packet Shield] %s on %s. Network protection: %s. Connection protection: %s. Name cleaning: %s.",
		PLUGIN_VERSION, platformName, g_NetActive ? "on" : "off", g_CvConnEnabled.BoolValue ? "on" : "off",
		!g_CvConnEnabled.BoolValue ? "off" : (g_NameCleaningInEngine ? "in the engine" : "after the fact"));
	if (!g_NetActive && g_NetOffReason[0] != '\0')
	{
		ReplyToCommand(client, "[Packet Shield] Network protection is off: %s", g_NetOffReason);
	}
	if (g_NetActive)
	{
		char cks[64];
		Net_ChecksumStateName(cks, sizeof(cks));
		ReplyToCommand(client, "[Packet Shield] Header check: %s.", cks);
	}
	float now = GetEngineTime();
	int total = 0;
	for (int i = 0; i < PS_IP_SLOTS; i++)
	{
		if (g_IpKey[i] != 0 && g_IpBlockUntil[i] > now)
		{
			// At most 50 lines: a long list overflows an in-game admin's console.
			if (total < 50)
			{
				char ipStr[16], why[32];
				PS_IpToString(g_IpKey[i], ipStr, sizeof(ipStr));
				PS_ReasonName(g_IpBlockReason[i], why, sizeof(why));
				ReplyToCommand(client, "[Packet Shield] %s  %s  %d s left", ipStr, why, RoundToCeil(g_IpBlockUntil[i] - now));
			}
			total++;
		}
	}
	if (total > 50)
	{
		ReplyToCommand(client, "[Packet Shield] ... and %d more.", total - 50);
	}
	ReplyToCommand(client, "[Packet Shield] %d blocked IP(s). Network protection: %s.", total, g_NetActive ? "on" : "off");
	return Plugin_Handled;
}

public Action Cmd_Block(int client, int args)
{
	if (args < 1)
	{
		ReplyToCommand(client, "[Packet Shield] Usage: sm_packetshield_block <ip> [minutes]");
		return Plugin_Handled;
	}
	char arg[32];
	GetCmdArg(1, arg, sizeof(arg));
	int ip;
	if (!PS_ParseIPv4(arg, ip) || ip == 0)
	{
		ReplyToCommand(client, "[Packet Shield] Not a valid IPv4 address: %s", arg);
		return Plugin_Handled;
	}
	int minutes = g_CvBlockMinutes.IntValue;
	if (args >= 2)
	{
		char m[16];
		GetCmdArg(2, m, sizeof(m));
		minutes = StringToInt(m);
		if (minutes < 1)
		{
			ReplyToCommand(client, "[Packet Shield] Minutes must be 1 or more.");
			return Plugin_Handled;
		}
	}
	if (PS_IsExempt(ip))
	{
		ReplyToCommand(client, "[Packet Shield] %s is whitelisted (or loopback): it cannot be blocked.", arg);
		return Plugin_Handled;
	}
	int slot = PS_IpSlot(ip, GetEngineTime(), true);
	if (slot == -1)
	{
		ReplyToCommand(client, "[Packet Shield] Could not track %s: the table is full of blocked IPs.", arg);
		return Plugin_Handled;
	}
	char desc[128], detail[160];
	PS_ClientDesc(client, desc, sizeof(desc));
	FormatEx(detail, sizeof(detail), "by %s", desc);
	// Never shorten a longer block that is already running (for example a ban).
	float seconds = float(minutes) * 60.0;
	float left = g_IpBlockUntil[slot] - GetEngineTime();
	if (left > seconds)
	{
		seconds = left;
		minutes = RoundToCeil(left / 60.0);
	}
	PS_BlockIp(slot, ip, 0, PS_REASON_MANUAL, seconds, detail);
	ReplyToCommand(client, "[Packet Shield] Blocked %s for %d minutes.", arg, minutes);
	return Plugin_Handled;
}

public Action Cmd_Unblock(int client, int args)
{
	if (args < 1)
	{
		ReplyToCommand(client, "[Packet Shield] Usage: sm_packetshield_unblock <ip>");
		return Plugin_Handled;
	}
	char arg[32];
	GetCmdArg(1, arg, sizeof(arg));
	int ip;
	if (!PS_ParseIPv4(arg, ip))
	{
		ReplyToCommand(client, "[Packet Shield] Not a valid IPv4 address: %s", arg);
		return Plugin_Handled;
	}
	// RF22: the ban flag lifts Packet Shield's block, connection refusal and pending actions (memory only).
	bool unblocked = PS_Unblock(ip);
	char desc[128];
	PS_ClientDesc(client, desc, sizeof(desc));
	ReplyToCommand(client, "[Packet Shield] %s %s.", arg, unblocked ? "unblocked" : "was not blocked");

	// Removing a ban (engine, banned_ip.cfg, SourceBans++) needs the unban permission, as in SourceMod.
	if (!CheckCommandAccess(client, "sm_unban", ADMFLAG_UNBAN))
	{
		PS_Log("Unblocked %s by %s (%s; its IP ban was not touched: no unban permission)", arg, desc, unblocked ? "was blocked" : "was not blocked");
		ReplyToCommand(client, "[Packet Shield] Its IP ban, if any, was not touched: removing bans needs the unban permission.");
		return Plugin_Handled;
	}
	bool sourceBans = Bans_Remove(ip, client);
	PS_Log("Unblocked %s by %s (%s; IP ban removal requested through SourceMod%s)", arg, desc, unblocked ? "was blocked" : "was not blocked", sourceBans ? " and SourceBans" : "");
	ReplyToCommand(client, "[Packet Shield] Removal of its IP ban, if any, was requested through SourceMod%s. A ban plugin can handle or refuse it.", sourceBans ? " and SourceBans" : "");
	return Plugin_Handled;
}

public Action Cmd_Reload(int client, int args)
{
	char error[128];
	if (!Block_LoadWhitelist(true, error, sizeof(error)))
	{
		ReplyToCommand(client, "[Packet Shield] Not reloaded: %s. The previous whitelist (%d entries) is kept.", error, g_Whitelist.Length);
		return Plugin_Handled;
	}
	int released = Block_ReleaseExempt();
	ReplyToCommand(client, "[Packet Shield] Reloaded: %d whitelist entries, %d blocked IP(s) released.", g_Whitelist.Length, released);
	return Plugin_Handled;
}
