// Packet Shield: fixed-size tracking tables (no natives except for clearing).
// IP table: open addressing, PS_IP_PROBES slots checked from the home slot. When there is no free slot,
// the entry seen longest ago that is not blocked is evicted. Blocked entries are never evicted.
// Connection table (ip + port): same scheme, used for header strikes.
// Times: `now` is GetEngineTime() seconds (float); windows use integer milliseconds (see logic.sp).

#if defined _packet_shield_tables_included
	#endinput
#endif
#define _packet_shield_tables_included

#define PS_IP_SLOTS 4096
#define PS_IP_PROBES 16
#define PS_CONN_SLOTS 1024
#define PS_CONN_PROBES 16
#define PS_MAX_BLOCKED 1024

#define PS_REASON_NONE 0
#define PS_REASON_MALFORMED 1
#define PS_REASON_HEADER 2
#define PS_REASON_FLOOD 3
#define PS_REASON_MANUAL 4

// IP table
int g_IpKey[PS_IP_SLOTS];				// 0 = empty slot (0.0.0.0 never sends packets)
float g_IpSeen[PS_IP_SLOTS];
float g_IpBlockUntil[PS_IP_SLOTS];		// 0.0 = not blocked
float g_IpBlockSince[PS_IP_SLOTS];
int g_IpBlockReason[PS_IP_SLOTS];
int g_IpBlockId[PS_IP_SLOTS];			// identifies one block, from its start until it ends (RF22)
int g_NextBlockId = 1;
int g_IpRateBucket[PS_IP_SLOTS];		// packets per second (RF5)
int g_IpRateCur[PS_IP_SLOTS];
int g_IpRatePrev[PS_IP_SLOTS];
int g_IpBadBucket[PS_IP_SLOTS];			// malformed strikes (RF1, RF2)
int g_IpBadCur[PS_IP_SLOTS];
int g_IpBadPrev[PS_IP_SLOTS];
int g_IpConnBucket[PS_IP_SLOTS];		// new connections (RF14)
int g_IpConnCur[PS_IP_SLOTS];
int g_IpConnPrev[PS_IP_SLOTS];
float g_IpConnRejectUntil[PS_IP_SLOTS];
int g_IpDropMin[PS_IP_SLOTS];			// packets dropped while blocked, this minute (RF26)
int g_IpDropTotal[PS_IP_SLOTS];			// packets dropped during the current block
int g_BlockedCount;

// Connection table
int g_ConnIp[PS_CONN_SLOTS];
int g_ConnPort[PS_CONN_SLOTS];			// 0 = empty slot
float g_ConnSeen[PS_CONN_SLOTS];
int g_ConnHdrBucket[PS_CONN_SLOTS];		// header strikes (RF4)
int g_ConnHdrCur[PS_CONN_SLOTS];
int g_ConnHdrPrev[PS_CONN_SLOTS];

int g_IpHashSeed;	// random per load, so nobody can pick IPs that collide on purpose

// murmur3 finalizer: every input bit affects every output bit.
stock int PS_IpHash(int ip)
{
	int h = ip ^ g_IpHashSeed;
	h ^= h >>> 16;
	h *= 0x85EBCA6B;
	h ^= h >>> 13;
	h *= 0xC2B2AE35;
	h ^= h >>> 16;
	return h;
}

stock void PS_TableReset()
{
	for (int i = 0; i < PS_IP_SLOTS; i++)
	{
		g_IpKey[i] = 0;
		g_IpBlockUntil[i] = 0.0;
	}
	for (int i = 0; i < PS_CONN_SLOTS; i++)
	{
		g_ConnPort[i] = 0;
	}
	g_BlockedCount = 0;
}

stock void PS_IpInit(int slot, int ip, float now)
{
	if (g_IpKey[slot] != 0 && g_IpBlockUntil[slot] > 0.0)
	{
		// Only expired blocks are evicted; keep the count right.
		g_BlockedCount--;
	}
	g_IpKey[slot] = ip;
	g_IpSeen[slot] = now;
	g_IpBlockUntil[slot] = 0.0;
	g_IpBlockSince[slot] = 0.0;
	g_IpBlockReason[slot] = PS_REASON_NONE;
	g_IpRateBucket[slot] = -1;
	g_IpRateCur[slot] = 0;
	g_IpRatePrev[slot] = 0;
	g_IpBadBucket[slot] = -1;
	g_IpBadCur[slot] = 0;
	g_IpBadPrev[slot] = 0;
	g_IpConnBucket[slot] = -1;
	g_IpConnCur[slot] = 0;
	g_IpConnPrev[slot] = 0;
	g_IpConnRejectUntil[slot] = 0.0;
	g_IpDropMin[slot] = 0;
	g_IpDropTotal[slot] = 0;
}

/**
 * Finds the slot of an IP. With create, adds it (evicting if needed).
 * Updates the last-seen time of the slot.
 *
 * @return   Slot index, or -1 if not found (or no slot could be freed).
 */
stock int PS_IpSlot(int ip, float now, bool create)
{
	if (ip == 0)
	{
		return -1; // 0 marks an empty slot
	}
	int home = PS_IpHash(ip) & (PS_IP_SLOTS - 1);
	int freeSlot = -1;
	int oldSlot = -1;
	float oldSeen = 0.0;

	for (int p = 0; p < PS_IP_PROBES; p++)
	{
		int s = (home + p) & (PS_IP_SLOTS - 1);
		int key = g_IpKey[s];
		if (key == ip)
		{
			g_IpSeen[s] = now;
			return s;
		}
		if (key == 0)
		{
			if (freeSlot == -1)
			{
				freeSlot = s;
			}
			continue;
		}
		if (g_IpBlockUntil[s] > now)
		{
			continue;
		}
		if (oldSlot == -1 || g_IpSeen[s] < oldSeen)
		{
			oldSlot = s;
			oldSeen = g_IpSeen[s];
		}
	}

	if (!create)
	{
		return -1;
	}
	int slot = (freeSlot != -1) ? freeSlot : oldSlot;
	if (slot == -1)
	{
		return -1;
	}
	PS_IpInit(slot, ip, now);
	return slot;
}

stock bool PS_IsBlocked(int slot, float now)
{
	return slot >= 0 && g_IpBlockUntil[slot] > now;
}

/**
 * Releases blocks that already expired so they stop counting towards PS_MAX_BLOCKED.
 */
stock void PS_ExpireBlocks(float now)
{
	for (int i = 0; i < PS_IP_SLOTS; i++)
	{
		if (g_IpKey[i] != 0 && g_IpBlockUntil[i] > 0.0 && g_IpBlockUntil[i] <= now)
		{
			g_IpBlockUntil[i] = 0.0;
			g_IpBlockReason[i] = PS_REASON_NONE;
			g_BlockedCount--;
		}
	}
}

/**
 * Blocks the IP in a slot. If PS_MAX_BLOCKED IPs are already blocked, the block that started
 * first is released.
 *
 * @return   The IP whose block was released early, or 0.
 */
stock int PS_Block(int slot, float now, float seconds, int reason)
{
	int freed = 0;
	if (g_IpBlockUntil[slot] <= 0.0)
	{
		if (g_BlockedCount >= PS_MAX_BLOCKED)
		{
			PS_ExpireBlocks(now);
		}
		if (g_BlockedCount >= PS_MAX_BLOCKED)
		{
			int oldest = -1;
			for (int i = 0; i < PS_IP_SLOTS; i++)
			{
				if (i != slot && g_IpKey[i] != 0 && g_IpBlockUntil[i] > 0.0
					&& (oldest == -1 || g_IpBlockSince[i] < g_IpBlockSince[oldest]))
				{
					oldest = i;
				}
			}
			if (oldest != -1)
			{
				freed = g_IpKey[oldest];
				g_IpBlockUntil[oldest] = 0.0;
				g_IpBlockReason[oldest] = PS_REASON_NONE;
				g_BlockedCount--;
			}
		}
		g_BlockedCount++;
	}
	if (g_IpBlockUntil[slot] <= 0.0)
	{
		// A new block (not an extension of a running one) gets a new id: actions queued for an earlier
		// block of the same IP no longer match it.
		g_IpBlockId[slot] = g_NextBlockId;
		g_NextBlockId = g_NextBlockId >= 0x7FFFFFFF ? 1 : g_NextBlockId + 1;
	}
	g_IpBlockSince[slot] = now;
	g_IpBlockUntil[slot] = now + seconds;
	g_IpBlockReason[slot] = reason;
	return freed;
}

/**
 * RF22: whether the block identified by `id` (from g_IpBlockId when it was queued) is still the
 * running block of this slot. False after an unblock, an expiry, or a new block of the same IP.
 */
stock bool PS_BlockIsCurrent(int slot, int id, float now)
{
	return slot >= 0 && PS_IsBlocked(slot, now) && g_IpBlockId[slot] == id;
}

// RF22: header strike counters of every connection of an IP (unblock starts them from zero).
stock void PS_ClearConnCounters(int ip)
{
	for (int i = 0; i < PS_CONN_SLOTS; i++)
	{
		if (g_ConnPort[i] != 0 && g_ConnIp[i] == ip)
		{
			g_ConnHdrCur[i] = 0;
			g_ConnHdrPrev[i] = 0;
		}
	}
}

stock bool PS_Unblock(int ip)
{
	int home = PS_IpHash(ip) & (PS_IP_SLOTS - 1);
	for (int p = 0; p < PS_IP_PROBES; p++)
	{
		int s = (home + p) & (PS_IP_SLOTS - 1);
		if (g_IpKey[s] == ip)
		{
			// RF22: a block and a connection refusal (RF14) are both lifted.
			bool blocked = g_IpBlockUntil[s] > 0.0;
			if (!blocked && g_IpConnRejectUntil[s] <= 0.0)
			{
				return false;
			}
			if (blocked)
			{
				g_IpBlockUntil[s] = 0.0;
				g_IpBlockReason[s] = PS_REASON_NONE;
				g_BlockedCount--;
			}
			g_IpBadCur[s] = 0;
			g_IpBadPrev[s] = 0;
			g_IpRateCur[s] = 0;
			g_IpRatePrev[s] = 0;
			g_IpConnCur[s] = 0;
			g_IpConnPrev[s] = 0;
			g_IpConnRejectUntil[s] = 0.0;
			PS_ClearConnCounters(ip);
			return true;
		}
	}
	return false;
}

stock int PS_BlockedCount()
{
	return g_BlockedCount;
}

stock int PS_ConnSlot(int ip, int port, float now, bool create)
{
	if (ip == 0)
	{
		return -1;
	}
	if (port == 0)
	{
		port = 0x10000; // keep 0 as the empty marker
	}
	int home = PS_IpHash(ip ^ (port * 0x45D9F3B)) & (PS_CONN_SLOTS - 1);
	int freeSlot = -1;
	int oldSlot = -1;
	float oldSeen = 0.0;

	for (int p = 0; p < PS_CONN_PROBES; p++)
	{
		int s = (home + p) & (PS_CONN_SLOTS - 1);
		if (g_ConnPort[s] == port && g_ConnIp[s] == ip)
		{
			g_ConnSeen[s] = now;
			return s;
		}
		if (g_ConnPort[s] == 0)
		{
			if (freeSlot == -1)
			{
				freeSlot = s;
			}
			continue;
		}
		if (oldSlot == -1 || g_ConnSeen[s] < oldSeen)
		{
			oldSlot = s;
			oldSeen = g_ConnSeen[s];
		}
	}

	if (!create)
	{
		return -1;
	}
	int slot = (freeSlot != -1) ? freeSlot : oldSlot;
	g_ConnIp[slot] = ip;
	g_ConnPort[slot] = port;
	g_ConnSeen[slot] = now;
	g_ConnHdrBucket[slot] = -1;
	g_ConnHdrCur[slot] = 0;
	g_ConnHdrPrev[slot] = 0;
	return slot;
}
