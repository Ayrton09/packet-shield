// Packet Shield: IP bans through SourceMod (RF9, RF22).
// Bans go through BanIdentity, which makes an engine IP ban (addip). The engine keeps permanent IP
// bans in banned_ip.cfg; timed ones live in the engine until they expire or the server restarts.
// SourceBans++ does not listen to BanIdentity: when it is loaded (and sm_packetshield_sourcebans is
// on), the ban is also recorded with its sm_banip, which needs a client that SourceMod sees (RF9).
// Packet Shield keeps no ban file of its own: the list below only lives for this session, to avoid
// banning the same IP twice and to limit bans during a spoofed-IP flood (RF13).

ArrayList g_Bans;	// bans made this session: ip, expiry (unix, 0 = permanent)
ConVar g_CvSourceBans;

void Bans_Init()
{
	g_Bans = new ArrayList(2);
	g_CvSourceBans = CreateConVar("sm_packetshield_sourcebans", "1", "With SourceBans++ loaded: 1 = also record bans in SourceBans (when SourceMod sees a client of that IP) and remove them there on sm_packetshield_unblock, 0 = never use SourceBans.", _, true, 0.0, true, 1.0);
}

bool Bans_UseSourceBans()
{
	return g_CvSourceBans.BoolValue && LibraryExists("sourcebans++");
}

int Bans_Find(int ip)
{
	return g_Bans.FindValue(ip, 0);
}

/**
 * Bans an IP through SourceMod (an engine IP ban).
 *
 * @param minutes   0 = permanent.
 * @param userid    A client of that IP that SourceMod sees (0 = none), to record the ban in SourceBans++.
 * @return          False if the ban was skipped because a limit was reached or it failed.
 */
bool Bans_Add(int ip, int minutes, int reason, int userid)
{
	int idx = Bans_Find(ip);
	if (idx != -1 && PS_BanCovers(g_Bans.Get(idx, 1), GetTime(), minutes))
	{
		// Already banned at least this long: no need to ban again.
		return true;
	}
	if (idx == -1 && (g_Bans.Length >= PS_MAX_BANS || g_NewBansThisMinute >= PS_MAX_NEW_BANS_PER_MINUTE))
	{
		// Probably a spoofed flood: keep only the in-memory block, summarized once a minute.
		g_BansSkipped++;
		return false;
	}

	char ipStr[16], why[32], banReason[64];
	PS_IpToString(ip, ipStr, sizeof(ipStr));
	PS_ReasonName(reason, why, sizeof(why));
	FormatEx(banReason, sizeof(banReason), "Packet Shield: %s", why);

	// SourceBans++ stores IP bans only through its own command, which needs the client connected. It
	// runs first: the engine IP ban below drops every client of that IP at once.
	bool sourceBans = false;
	if (userid > 0 && GetClientOfUserId(userid) > 0 && Bans_UseSourceBans())
	{
		ServerCommand("sm_banip #%d %d %s", userid, minutes, banReason);
		ServerExecute();
		sourceBans = true;
	}

	if (!BanIdentity(ipStr, minutes, BANFLAG_IP, banReason, "sm_packetshield"))
	{
		PS_LogCapped("Could not ban %s", ipStr);
		return false;
	}
	g_NewBansThisMinute++;
	if (minutes == 0)
	{
		ServerCommand("writeip");
	}

	int expiry = PS_BanExpiry(GetTime(), minutes);
	if (idx == -1)
	{
		idx = g_Bans.Push(ip);
	}
	g_Bans.Set(idx, expiry, 1);

	if (minutes == 0)
	{
		PS_LogCapped("Banned %s permanently (%s)%s", ipStr, why, sourceBans ? ", also sent to SourceBans" : "");
	}
	else
	{
		PS_LogCapped("Banned %s for %d min (%s)%s", ipStr, minutes, why, sourceBans ? ", also sent to SourceBans" : "");
	}
	return true;
}

/**
 * RF22: asks SourceMod's RemoveBan to remove the IP ban of an IP, whoever made it. Ban plugins can
 * handle or refuse the request through OnRemoveBan; when none does, SourceMod runs removeip and writeip
 * itself. RemoveBan returns true for IP bans even when a plugin handled the request, and SourceMod has
 * no way to read the engine's ban list back, so the result cannot be confirmed: callers report a
 * request, never a removal. SourceBans++ does not use OnRemoveBan, so it is asked with its own
 * sm_unban (it applies its own rules). The caller checks the unban permission.
 *
 * @param source    Client that asked (0 = console), passed to the ban plugins.
 * @return          True if SourceBans++ was asked too.
 */
bool Bans_Remove(int ip, int source)
{
	char ipStr[16];
	PS_IpToString(ip, ipStr, sizeof(ipStr));
	RemoveBan(ipStr, BANFLAG_IP, "sm_packetshield", source);
	// Forget this session's record: if a ban plugin kept the ban, banning the IP again later only
	// repeats an addip (harmless), while a stale record would skip a needed ban.
	int idx = Bans_Find(ip);
	if (idx != -1)
	{
		g_Bans.Erase(idx);
	}
	if (Bans_UseSourceBans())
	{
		ServerCommand("sm_unban %s Packet Shield unblock", ipStr);
		return true;
	}
	return false;
}

/**
 * Forgets bans of this session that already expired. The engine expires its own addip entries.
 */
void Bans_Expire()
{
	int nowUnix = GetTime();
	for (int i = g_Bans.Length - 1; i >= 0; i--)
	{
		int expiry = g_Bans.Get(i, 1);
		if (expiry != 0 && expiry <= nowUnix)
		{
			g_Bans.Erase(i);
		}
	}
}
