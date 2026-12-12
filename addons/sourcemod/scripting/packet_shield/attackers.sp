// Packet Shield: attacker log, "still sending" summary, history, daily log files (RF25 to RF28).

#define PS_HISTORY_FILE "data/packet_shield/history.txt"
#define PS_ATTACK_LINES_PER_MINUTE 60
#define PS_SUMMARY_TOP 10
#define PS_GENERAL_PREFIX "packet_shield_"
#define PS_ATTACKER_PREFIX "packet_shield_attackers_"

ConVar g_CvLogDays;

int g_AttackLinesThisMinute;
int g_AttackLinesSuppressed;
int g_GeneralLinesThisMinute;
int g_GeneralLinesSuppressed;
#define PS_GENERAL_LINES_PER_MINUTE 120
// Daily limits keep a whole day of attacks within a few MB per file.
#define PS_GENERAL_LINES_PER_DAY 5000
#define PS_ATTACK_LINES_PER_DAY 5000
int g_GeneralLinesToday;
int g_AttackLinesToday;
int g_LogDay;
float g_NextMinute;
int g_LastCleanupDay;
bool g_ConfigsReady;	// log cleanup waits for packet_shield.cfg (sm_packetshield_log_days)
bool g_HistoryReadFailed;

void Attackers_Init()
{
	g_CvLogDays = CreateConVar("sm_packetshield_log_days", "14", "Days Packet Shield keeps its daily log files.", _, true, 1.0, true, 365.0);
	char dir[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, dir, sizeof(dir), "data/packet_shield");
	if (!DirExists(dir))
	{
		CreateDirectory(dir, 511);
	}
	PS_HistoryReset();
	Attackers_LoadHistory();
	g_NextMinute = GetEngineTime() + 60.0;
	g_LogDay = PS_TodayDays();
}

public void OnConfigsExecuted()
{
	g_ConfigsReady = true;
	PS_StartupFlush();
	Attackers_CleanupLogs();
}

void PS_LogPath(const char[] prefix, char[] path, int maxlen)
{
	char date[16];
	FormatTime(date, sizeof(date), "%Y%m%d");
	char rel[PLATFORM_MAX_PATH];
	FormatEx(rel, sizeof(rel), "logs/%s%s.log", prefix, date);
	BuildPath(Path_SM, path, maxlen, rel);
}

void PS_Log(const char[] fmt, any ...)
{
	char buffer[512];
	VFormat(buffer, sizeof(buffer), fmt, 2);
	char path[PLATFORM_MAX_PATH];
	PS_LogPath(PS_GENERAL_PREFIX, path, sizeof(path));
	LogToFileEx(path, "%s", buffer);
}

// RF32: the startup status (platform and what is on) is built once, after the configs ran, from the
// real state, and written to the log only the first time and when it changes, so servers that
// restart often do not repeat it. sm_packetshield_list shows the same status.
#define PS_STARTUP_FILE "data/packet_shield/startup.txt"
bool g_StartupPhase = true;		// from plugin load until the first OnConfigsExecuted

// Status messages while loading are not logged: the status built at the end replaces them.
void PS_StartupLog(const char[] fmt, any ...)
{
	if (g_StartupPhase)
	{
		return;
	}
	char buffer[512];
	VFormat(buffer, sizeof(buffer), fmt, 2);
	PS_Log("%s", buffer);
}

void PS_BuildStatus(char[] out, int maxlen)
{
	char platformName[32], line[384];
	PS_PlatformName(g_Platform, platformName, sizeof(platformName));
	FormatEx(out, maxlen, "Packet Shield %s on %s.\n", PLUGIN_VERSION, platformName);
	if (g_NetActive)
	{
		strcopy(line, sizeof(line), "Network protection on (size check: yes, decompress check: yes, header check: yes).");
	}
	else if (g_NetOffReason[0] != '\0')
	{
		FormatEx(line, sizeof(line), "Network protection off: %s The other modules keep working.", g_NetOffReason);
	}
	else
	{
		strcopy(line, sizeof(line), "Network protection off (sm_packetshield_net 0).");
	}
	StrCat(out, maxlen, line);
	StrCat(out, maxlen, "\n");
	bool conn = g_CvConnEnabled.BoolValue;
	StrCat(out, maxlen, conn ? "Connection protection on (sm_packetshield_connections).\n" : "Connection protection off (sm_packetshield_connections 0).\n");
	if (conn)
	{
		StrCat(out, maxlen, g_NameCleaningInEngine ? "Name cleaning in the engine on.\n"
			: "Name cleaning after the fact: CBaseClient::SetName could not be hooked, so names are cleaned right after they are applied and the game may announce a dirty name once.\n");
	}
}

void PS_StartupFlush()
{
	if (!g_StartupPhase)
	{
		return;
	}
	g_StartupPhase = false;
	char status[1024];
	PS_BuildStatus(status, sizeof(status));

	char path[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), PS_STARTUP_FILE);
	char previous[1024];
	File f = OpenFile(path, "r");
	if (f != null)
	{
		char line[256];
		while (f.ReadLine(line, sizeof(line)))
		{
			StrCat(previous, sizeof(previous), line);
		}
		delete f;
	}
	if (StrEqual(previous, status))
	{
		return;
	}

	char lines[8][256];
	int n = ExplodeString(status, "\n", lines, sizeof(lines), sizeof(lines[]));
	for (int i = 0; i < n; i++)
	{
		if (lines[i][0] != '\0')
		{
			PS_Log("%s", lines[i]);
		}
	}
	if (g_NetOffReason[0] != '\0')
	{
		LogError("Network protection off: %s The other modules keep working.", g_NetOffReason);
	}
	f = OpenFile(path, "w");
	if (f != null)
	{
		f.WriteString(status, false);
		delete f;
	}
}

// RF28: general log lines about blocks, kicks and bans, at most PS_GENERAL_LINES_PER_MINUTE a minute.
void PS_LogCapped(const char[] fmt, any ...)
{
	if (g_GeneralLinesThisMinute >= PS_GENERAL_LINES_PER_MINUTE || g_GeneralLinesToday >= PS_GENERAL_LINES_PER_DAY)
	{
		g_GeneralLinesSuppressed++;
		return;
	}
	g_GeneralLinesThisMinute++;
	g_GeneralLinesToday++;
	char buffer[512];
	VFormat(buffer, sizeof(buffer), fmt, 2);
	PS_Log("%s", buffer);
}

// RF28: attacker log lines share the PS_ATTACK_LINES_PER_MINUTE limit.
void PS_AttackLogCapped(const char[] fmt, any ...)
{
	if (g_AttackLinesThisMinute >= PS_ATTACK_LINES_PER_MINUTE || g_AttackLinesToday >= PS_ATTACK_LINES_PER_DAY)
	{
		g_AttackLinesSuppressed++;
		return;
	}
	g_AttackLinesThisMinute++;
	g_AttackLinesToday++;
	char buffer[1024];
	VFormat(buffer, sizeof(buffer), fmt, 2);
	PS_AttackLog("%s", buffer);
}

void PS_AttackLog(const char[] fmt, any ...)
{
	char buffer[1024];
	VFormat(buffer, sizeof(buffer), fmt, 2);
	char path[PLATFORM_MAX_PATH];
	PS_LogPath(PS_ATTACKER_PREFIX, path, sizeof(path));
	LogToFileEx(path, "%s", buffer);
}

int PS_TodayDays()
{
	char date[16];
	FormatTime(date, sizeof(date), "%Y%m%d");
	int v = StringToInt(date);
	return PS_DaysFromCivil(v / 10000, (v / 100) % 100, v % 100);
}

// RF28: deletes Packet Shield daily logs older than sm_packetshield_log_days.
void Attackers_CleanupLogs()
{
	if (!g_ConfigsReady)
	{
		return;
	}
	int today = PS_TodayDays();
	if (today == g_LastCleanupDay)
	{
		return;
	}
	g_LastCleanupDay = today;

	char dirPath[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, dirPath, sizeof(dirPath), "logs");
	DirectoryListing dir = OpenDirectory(dirPath);
	if (dir == null)
	{
		return;
	}
	int keep = g_CvLogDays.IntValue;
	char file[PLATFORM_MAX_PATH];
	FileType type;
	int deleted = 0;
	while (dir.GetNext(file, sizeof(file), type))
	{
		if (type != FileType_File)
		{
			continue;
		}
		// The attacker prefix also starts with the general prefix; the 8-digit date check tells them apart.
		if (PS_IsLogTooOld(file, PS_GENERAL_PREFIX, today, keep) || PS_IsLogTooOld(file, PS_ATTACKER_PREFIX, today, keep))
		{
			char full[PLATFORM_MAX_PATH];
			FormatEx(full, sizeof(full), "%s/%s", dirPath, file);
			if (DeleteFile(full))
			{
				deleted++;
			}
		}
	}
	delete dir;
	if (deleted > 0)
	{
		PS_Log("Deleted %d log file(s) older than %d days", deleted, keep);
	}
}

// ---------------------------------------------------------------- history (RF27)

void Attackers_LoadHistory()
{
	char path[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), PS_HISTORY_FILE);
	if (!PS_RecoverTmp(path))
	{
		// A complete copy is still in the .tmp or .bak file: never overwrite it with a new save.
		g_HistoryReadFailed = true;
		LogError("Could not recover %s: history will not be saved until the plugin is reloaded", path);
		return;
	}
	File f = OpenFile(path, "r");
	if (f == null)
	{
		if (FileExists(path))
		{
			// Never overwrite a history that exists but could not be read this time.
			g_HistoryReadFailed = true;
			LogError("Could not read %s: history will not be saved until the plugin is reloaded", path);
		}
		return;
	}
	int now = GetTime();
	char line[256];
	while (f.ReadLine(line, sizeof(line)))
	{
		TrimString(line);
		if (line[0] != '\0')
		{
			PS_HistoryParseLine(line, now);
		}
	}
	delete f;
	// Entries that expired while the server was off are removed from the file at the next save.
	g_HistDirty = false;
	PS_HistoryPrune(GetTime());
}

void Attackers_SaveHistory()
{
	if (!g_HistDirty || g_HistoryReadFailed)
	{
		return;
	}
	char path[PLATFORM_MAX_PATH], tmp[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), PS_HISTORY_FILE);
	FormatEx(tmp, sizeof(tmp), "%s.tmp", path);
	File f = OpenFile(tmp, "w");
	if (f == null)
	{
		LogError("Could not write %s", tmp);
		return;
	}
	char line[256];
	bool written = true;
	for (int i = 0; i < g_HistUsed && written; i++)
	{
		PS_HistoryFormatLine(i, line, sizeof(line));
		written = f.WriteLine("%s", line);
	}
	written = written && f.Flush();
	delete f;
	if (!written)
	{
		// A full disk: keep the old file instead of replacing it with a truncated one.
		DeleteFile(tmp);
		LogError("Could not write %s: the history was not saved", tmp);
		return;
	}
	if (PS_ReplaceFile(tmp, path))
	{
		g_HistDirty = false;
	}
}

public Action Cmd_History(int client, int args)
{
	if (args < 1)
	{
		ReplyToCommand(client, "[Packet Shield] Usage: sm_packetshield_history <ip>");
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
	int i = PS_HistoryFind(ip);
	if (i == -1)
	{
		ReplyToCommand(client, "[Packet Shield] No attacks recorded from %s.", arg);
		return Plugin_Handled;
	}
	char first[32], last[32];
	FormatTime(first, sizeof(first), "%Y-%m-%d %H:%M", g_HistFirst[i]);
	FormatTime(last, sizeof(last), "%Y-%m-%d %H:%M", g_HistLast[i]);
	ReplyToCommand(client, "[Packet Shield] %s: %d attack(s), first %s, last %s, SteamIDs: %s",
		arg, g_HistCount[i], first, last, g_HistSteam[i][0] != '\0' ? g_HistSteam[i] : "none seen");
	return Plugin_Handled;
}

// ---------------------------------------------------------------- attack lines (RF25)

/**
 * Writes the attacker log line for a block and records it in the history.
 *
 * @param clients   "name (steamid), ..." or "" when no client was found.
 * @param steamid   First SteamID seen for that IP, or "".
 */
void Attackers_RecordBlock(int ip, int port, int reason, const char[] detail, const char[] action, const char[] clients, const char[] steamid)
{
	int number = PS_HistoryAdd(ip, GetTime(), steamid);

	if (g_AttackLinesThisMinute >= PS_ATTACK_LINES_PER_MINUTE || g_AttackLinesToday >= PS_ATTACK_LINES_PER_DAY)
	{
		g_AttackLinesSuppressed++;
		return;
	}
	g_AttackLinesThisMinute++;
	g_AttackLinesToday++;

	char ipStr[16], why[32];
	PS_IpToString(ip, ipStr, sizeof(ipStr));
	PS_ReasonName(reason, why, sizeof(why));
	PS_AttackLog("Attack %d from %s:%d | reason: %s (%s) | action: %s | clients: %s",
		number, ipStr, port, why, detail, action, clients[0] != '\0' ? clients : "no client");
}

// ---------------------------------------------------------------- once a minute (RF26, RF28)

/**
 * Cheap check, safe to call often (also from the network detour, because timers do not run while
 * the server hibernates).
 */
void Attackers_Tick(float now)
{
	if (now < g_NextMinute)
	{
		return;
	}
	g_NextMinute = now + 60.0;
	// OnConfigsExecuted also runs for late loads; this is only a fallback after the first minute.
	g_ConfigsReady = true;

	// RF26: one summary line for every blocked IP that kept sending.
	int top[PS_SUMMARY_TOP];
	int n = PS_TopN(g_IpDropMin, PS_IP_SLOTS, PS_SUMMARY_TOP, top);
	if (n > 0)
	{
		int ips = 0;
		int total = 0;
		for (int i = 0; i < PS_IP_SLOTS; i++)
		{
			if (g_IpDropMin[i] > 0)
			{
				ips++;
				total += g_IpDropMin[i];
			}
		}
		char list[640];
		char ipStr[16];
		for (int k = 0; k < n; k++)
		{
			PS_IpToString(g_IpKey[top[k]], ipStr, sizeof(ipStr));
			Format(list, sizeof(list), "%s%s%s=%d", list, k > 0 ? ", " : "", ipStr, g_IpDropMin[top[k]]);
		}
		if (ips > n)
		{
			PS_AttackLog("Still sending while blocked (last minute): %s (+%d more IPs, %d packets dropped in total)", list, ips - n, total);
		}
		else
		{
			PS_AttackLog("Still sending while blocked (last minute): %s", list);
		}
		for (int i = 0; i < PS_IP_SLOTS; i++)
		{
			g_IpDropMin[i] = 0;
		}
	}

	// After the daily limit, these summaries are the only lines left: at most one a minute each.
	if (g_AttackLinesSuppressed > 0)
	{
		PS_AttackLog("%d more line(s) in the last minute were not written (limit %d per minute, %d per day)", g_AttackLinesSuppressed, PS_ATTACK_LINES_PER_MINUTE, PS_ATTACK_LINES_PER_DAY);
	}
	if (g_GeneralLinesSuppressed > 0)
	{
		PS_Log("%d more block, kick or ban line(s) in the last minute were not written (limit %d per minute, %d per day)", g_GeneralLinesSuppressed, PS_GENERAL_LINES_PER_MINUTE, PS_GENERAL_LINES_PER_DAY);
	}
	if (g_BlocksSkipped > 0)
	{
		PS_AttackLog("%d block attempt(s) were skipped: more than %d new blocked IPs per second (probably spoofed)", g_BlocksSkipped, PS_MAX_NEW_BLOCKS_PER_SECOND);
	}
	if (g_BansSkipped > 0)
	{
		PS_AttackLog("%d IP(s) were only blocked in memory, not banned: ban limit reached (%d active, %d new per minute)", g_BansSkipped, PS_MAX_BANS, PS_MAX_NEW_BANS_PER_MINUTE);
	}
	if (g_PendingDropped > 0)
	{
		PS_AttackLog("%d block(s) were not followed up (kick, ban, log): more than %d in one frame", g_PendingDropped, PS_MAX_PENDING);
	}
	g_AttackLinesThisMinute = 0;
	g_AttackLinesSuppressed = 0;
	g_GeneralLinesThisMinute = 0;
	g_GeneralLinesSuppressed = 0;
	g_BansSkipped = 0;
	g_BlocksSkipped = 0;
	g_NewBansThisMinute = 0;
	int today = PS_TodayDays();
	if (today != g_LogDay)
	{
		g_LogDay = today;
		g_GeneralLinesToday = 0;
		g_AttackLinesToday = 0;
	}
	g_PendingDropped = 0;

	PS_HistoryPrune(GetTime());
	Attackers_SaveHistory();
	Bans_Expire();
	Attackers_CleanupLogs();
}

// Saving at most once a minute (RF28) would lose the last attacks on a restart or plugin reload.
public void OnMapEnd()
{
	Attackers_SaveHistory();
	// RF3: a map change is outside any packet loop.
	Net_ResetState();
}

public void OnPluginEnd()
{
	Attackers_SaveHistory();
}

public void OnServerEnterHibernation()
{
	g_Hibernating = true;
}

public void OnServerExitHibernation()
{
	g_Hibernating = false;
}
