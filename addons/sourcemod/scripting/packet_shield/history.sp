// Packet Shield: per-IP attack history (RF27, RF28). Pure logic; file I/O lives in attackers.sp.
// Times are Unix timestamps (GetTime()).

#if defined _packet_shield_history_included
	#endinput
#endif
#define _packet_shield_history_included

#define PS_HIST_MAX 5000
#define PS_HIST_MAX_AGE 15552000	// 180 days
#define PS_HIST_STEAM_LEN 96
#define PS_HIST_STEAM_KEEP 3

int g_HistIp[PS_HIST_MAX];
int g_HistCount[PS_HIST_MAX];
int g_HistFirst[PS_HIST_MAX];
int g_HistLast[PS_HIST_MAX];
char g_HistSteam[PS_HIST_MAX][PS_HIST_STEAM_LEN];
int g_HistUsed;
bool g_HistDirty;

stock void PS_HistoryReset()
{
	g_HistUsed = 0;
	g_HistDirty = false;
}

stock int PS_HistoryCount()
{
	return g_HistUsed;
}

stock int PS_HistoryFind(int ip)
{
	for (int i = 0; i < g_HistUsed; i++)
	{
		if (g_HistIp[i] == ip)
		{
			return i;
		}
	}
	return -1;
}

// Puts steamid first in a comma list, removes a duplicate, keeps PS_HIST_STEAM_KEEP entries.
stock void PS_HistoryPushSteam(int i, const char[] steamid)
{
	if (steamid[0] == '\0')
	{
		return;
	}
	char parts[PS_HIST_STEAM_KEEP][32];
	int n = ExplodeString(g_HistSteam[i], ",", parts, sizeof(parts), sizeof(parts[]));
	char out[PS_HIST_STEAM_LEN];
	strcopy(out, sizeof(out), steamid);
	int kept = 1;
	for (int k = 0; k < n && kept < PS_HIST_STEAM_KEEP; k++)
	{
		if (parts[k][0] == '\0' || StrEqual(parts[k], steamid))
		{
			continue;
		}
		Format(out, sizeof(out), "%s,%s", out, parts[k]);
		kept++;
	}
	strcopy(g_HistSteam[i], sizeof(g_HistSteam[]), out);
}

/**
 * Records one attack from ip at time now. Returns the attack number for that IP.
 */
stock int PS_HistoryAdd(int ip, int now, const char[] steamid)
{
	int i = PS_HistoryFind(ip);
	if (i == -1)
	{
		if (g_HistUsed < PS_HIST_MAX)
		{
			i = g_HistUsed++;
		}
		else
		{
			// Full: evict the IP seen longest ago, preferring IPs with a single attack, so a flood of
			// spoofed IPs cannot push out the history of repeat offenders.
			int oldOnce = -1;
			int oldAny = 0;
			for (int k = 0; k < g_HistUsed; k++)
			{
				if (g_HistCount[k] <= 1 && (oldOnce == -1 || g_HistLast[k] < g_HistLast[oldOnce]))
				{
					oldOnce = k;
				}
				if (g_HistLast[k] < g_HistLast[oldAny])
				{
					oldAny = k;
				}
			}
			i = oldOnce != -1 ? oldOnce : oldAny;
		}
		g_HistIp[i] = ip;
		g_HistCount[i] = 0;
		g_HistFirst[i] = now;
		g_HistSteam[i][0] = '\0';
	}
	g_HistCount[i]++;
	g_HistLast[i] = now;
	PS_HistoryPushSteam(i, steamid);
	g_HistDirty = true;
	return g_HistCount[i];
}

stock void PS_HistoryRemoveAt(int i)
{
	int last = g_HistUsed - 1;
	if (i != last)
	{
		g_HistIp[i] = g_HistIp[last];
		g_HistCount[i] = g_HistCount[last];
		g_HistFirst[i] = g_HistFirst[last];
		g_HistLast[i] = g_HistLast[last];
		strcopy(g_HistSteam[i], sizeof(g_HistSteam[]), g_HistSteam[last]);
	}
	g_HistUsed--;
	g_HistDirty = true;
}

stock void PS_HistoryPrune(int now)
{
	for (int i = g_HistUsed - 1; i >= 0; i--)
	{
		if (now - g_HistLast[i] > PS_HIST_MAX_AGE)
		{
			PS_HistoryRemoveAt(i);
		}
	}
}

// Line format: <ip> <count> <first> <last> <steamids or ->
stock void PS_HistoryFormatLine(int i, char[] out, int maxlen)
{
	char ipStr[16];
	PS_IpToString(g_HistIp[i], ipStr, sizeof(ipStr));
	FormatEx(out, maxlen, "%s %d %d %d %s", ipStr, g_HistCount[i], g_HistFirst[i], g_HistLast[i], g_HistSteam[i][0] != '\0' ? g_HistSteam[i] : "-");
}

/**
 * Parses a saved history line. Rejects IP 0, IPs already loaded, and dates more than a day ahead
 * of now (a hand-edited or corrupted file).
 */
stock bool PS_HistoryParseLine(const char[] line, int now)
{
	char parts[5][PS_HIST_STEAM_LEN];
	if (ExplodeString(line, " ", parts, sizeof(parts), sizeof(parts[])) != 5)
	{
		return false;
	}
	int ip;
	if (!PS_ParseIPv4(parts[0], ip) || ip == 0 || g_HistUsed >= PS_HIST_MAX || PS_HistoryFind(ip) != -1)
	{
		return false;
	}
	int count = StringToInt(parts[1]);
	int first = StringToInt(parts[2]);
	int last = StringToInt(parts[3]);
	if (count <= 0 || first <= 0 || last < first || last > now + 86400)
	{
		return false;
	}
	TrimString(parts[4]);
	int i = g_HistUsed++;
	g_HistIp[i] = ip;
	g_HistCount[i] = count;
	g_HistFirst[i] = first;
	g_HistLast[i] = last;
	strcopy(g_HistSteam[i], sizeof(g_HistSteam[]), StrEqual(parts[4], "-") ? "" : parts[4]);
	return true;
}

/**
 * Moves a fully written temporary file over the real one without ever losing a complete copy.
 * Linux (and Windows when there is no file yet) replaces it in one rename. Otherwise the current file
 * is first renamed to <path>.bak, the new one takes its place, and only then the .bak is deleted; if
 * the second rename fails the .bak is put back. Returns false (keeping the .tmp) on any failure.
 */
stock bool PS_ReplaceFile(const char[] tmp, const char[] path)
{
	if (RenameFile(path, tmp))
	{
		return true;
	}
	char bak[PLATFORM_MAX_PATH];
	FormatEx(bak, sizeof(bak), "%s.bak", path);
	if (FileExists(bak) && !DeleteFile(bak))
	{
		LogError("Could not replace %s: %s cannot be deleted", path, bak);
		return false;
	}
	if (FileExists(path) && !RenameFile(bak, path))
	{
		LogError("Could not replace %s: it cannot be renamed to %s", path, bak);
		return false;
	}
	if (!RenameFile(path, tmp))
	{
		if (FileExists(bak) && !RenameFile(path, bak))
		{
			LogError("Could not rename %s to %s, nor put %s back: both copies are kept", tmp, path, bak);
		}
		else
		{
			LogError("Could not rename %s to %s: the previous file is kept", tmp, path);
		}
		return false;
	}
	if (FileExists(bak))
	{
		DeleteFile(bak);
	}
	return true;
}

/**
 * When the real file is missing, a save was cut in the middle of PS_ReplaceFile: the complete copy is
 * the .tmp (written and flushed before any rename) or else the .bak (the previous file). Returns false
 * if such a copy exists but could not be renamed back, so the caller does not overwrite it.
 */
stock bool PS_RecoverTmp(const char[] path)
{
	if (FileExists(path))
	{
		return true;
	}
	char tmp[PLATFORM_MAX_PATH], bak[PLATFORM_MAX_PATH];
	FormatEx(tmp, sizeof(tmp), "%s.tmp", path);
	FormatEx(bak, sizeof(bak), "%s.bak", path);
	if (FileExists(tmp) && RenameFile(path, tmp))
	{
		LogError("Recovered %s from %s", path, tmp);
		return true;
	}
	if (FileExists(bak) && RenameFile(path, bak))
	{
		LogError("Recovered %s from %s", path, bak);
		return true;
	}
	return !FileExists(tmp) && !FileExists(bak);
}
