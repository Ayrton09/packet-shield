// Packet Shield: pure logic. No game natives here, so it can be tested on its own.
// IPs are ints in host order: 203.0.113.79 = (203 << 24) | (0 << 16) | (113 << 8) | 79.

#if defined _packet_shield_logic_included
	#endinput
#endif
#define _packet_shield_logic_included

#define PS_MAGIC_LZSS 0x53535A4C	// "LZSS" read as a little-endian int
#define PS_MAGIC_SNAP 0x50414E53	// "SNAP" read as a little-endian int

// Highest count a rate window keeps. Keeps cur * windowMs inside int range for windows up to 10 s.
#define PS_RATE_CAP 200000

// RF3: who a failed decompression belongs to. The engine reads datagrams in a loop: inside one
// NET_ReceiveDatagram call everything concerns that datagram (its sender is already known); between
// a call that returned a packet and the next call, the netchan processes that packet; after a call
// that returned nothing (or a packet Packet Shield dropped) nothing of a sender is processed.
#define PS_ATTR_NONE 0		// outside the packet loop: no strike
#define PS_ATTR_CURRENT 1	// during the receive call: the datagram being read
#define PS_ATTR_LAST 2		// between calls: the last packet the engine accepted

stock int PS_AttributeBad(bool inReceive, bool loopOpen)
{
	if (inReceive)
	{
		return PS_ATTR_CURRENT;
	}
	return loopOpen ? PS_ATTR_LAST : PS_ATTR_NONE;
}

stock void PS_RecvEnter(bool &inReceive)
{
	inReceive = true;
}

// passed: the call returned a packet and Packet Shield let it through to the engine.
stock void PS_RecvLeave(bool &inReceive, bool &loopOpen, bool passed)
{
	inReceive = false;
	loopOpen = passed;
}

/**
 * Whether a compressed buffer declares a decompressed size that its format cannot reach.
 * LZSS turns at most 17 input bytes into 128 output bytes (about 7.5:1); Snappy reaches about 21.4:1.
 * The limits used are 8x+256 for LZSS and 22x+64 for Snappy.
 *
 * @param magic      First 4 bytes of the buffer as a little-endian int.
 * @param declared   Declared decompressed size. 0 is left to the engine; negative (2^31 or more) is impossible for LZSS and Snappy.
 * @param wireLen    Size of the compressed buffer, header included.
 */
stock bool PS_IsImpossibleCompressedSize(int magic, int declared, int wireLen)
{
	if (declared == 0)
	{
		return false;
	}
	if (declared < 0)
	{
		// 2^31 bytes or more (or the engine's -1): impossible for a known format.
		return magic == PS_MAGIC_LZSS || magic == PS_MAGIC_SNAP;
	}
	if (wireLen < 0)
	{
		wireLen = 0;
	}

	int limit;
	if (magic == PS_MAGIC_LZSS)
	{
		limit = wireLen * 8 + 256;
	}
	else if (magic == PS_MAGIC_SNAP)
	{
		limit = wireLen * 22 + 64;
	}
	else
	{
		return false;
	}
	return declared > limit;
}

/**
 * Reads a Snappy length varint (little-endian base 128, at most 5 bytes).
 * Values above int max are clamped to int max.
 *
 * @param bytes   Bytes as ints in 0..255.
 * @param len     Number of bytes available.
 * @param value   Receives the value.
 * @return        False if the varint is truncated or longer than 5 bytes.
 */
stock bool PS_ReadSnappyVarint(const int[] bytes, int len, int &value)
{
	int result = 0;
	for (int i = 0; i < 5; i++)
	{
		if (i >= len)
		{
			return false;
		}
		int b = bytes[i] & 0xFF;
		int part = b & 0x7F;
		if (i == 4)
		{
			// Bits 28..34: anything above bit 30 does not fit in a positive int.
			if (part > 0x07)
			{
				value = 0x7FFFFFFF;
				return (b & 0x80) == 0;
			}
		}
		result |= part << (7 * i);
		if ((b & 0x80) == 0)
		{
			value = result;
			return true;
		}
	}
	return false;
}

/**
 * Parses a dotted IPv4 address. Leading and trailing spaces are ignored.
 */
stock bool PS_ParseIPv4(const char[] text, int &ip)
{
	int len = strlen(text);
	int start = 0;
	while (start < len && IsCharSpace(text[start]))
	{
		start++;
	}
	int end = len;
	while (end > start && IsCharSpace(text[end - 1]))
	{
		end--;
	}
	if (end <= start)
	{
		return false;
	}

	int octets = 0;
	int value = 0;
	int digits = 0;
	int result = 0;
	for (int i = start; i <= end; i++)
	{
		int c = (i == end) ? 46 : view_as<int>(text[i]); // 46 = '.'
		if (c >= '0' && c <= '9')
		{
			value = value * 10 + (c - '0');
			digits++;
			if (digits > 3 || value > 255)
			{
				return false;
			}
		}
		else if (c == '.')
		{
			if (digits == 0 || octets >= 4)
			{
				return false;
			}
			result = (result << 8) | value;
			octets++;
			value = 0;
			digits = 0;
		}
		else
		{
			return false;
		}
	}
	if (octets != 4)
	{
		return false;
	}
	ip = result;
	return true;
}

/**
 * Parses "a.b.c.d" (same as /32) or "a.b.c.d/n". Host bits are masked out of net.
 */
stock bool PS_ParseCidr(const char[] text, int &net, int &mask)
{
	char buf[64];
	strcopy(buf, sizeof(buf), text);
	TrimString(buf);

	int slash = FindCharInString(buf, '/');
	int prefix = 32;
	if (slash != -1)
	{
		buf[slash] = '\0';
		char p[8];
		strcopy(p, sizeof(p), buf[slash + 1]);
		int plen = strlen(p);
		if (plen == 0 || plen > 2)
		{
			return false;
		}
		prefix = 0;
		for (int i = 0; i < plen; i++)
		{
			if (p[i] < '0' || p[i] > '9')
			{
				return false;
			}
			prefix = prefix * 10 + (p[i] - '0');
		}
		if (prefix > 32)
		{
			return false;
		}
	}

	int ip;
	if (!PS_ParseIPv4(buf, ip))
	{
		return false;
	}
	mask = PS_PrefixToMask(prefix);
	net = ip & mask;
	return true;
}

stock int PS_PrefixToMask(int prefix)
{
	if (prefix <= 0)
	{
		return 0;
	}
	if (prefix >= 32)
	{
		return -1;
	}
	return ~((1 << (32 - prefix)) - 1);
}

stock bool PS_IpInCidr(int ip, int net, int mask)
{
	return (ip & mask) == net;
}

stock bool PS_IsLoopback(int ip)
{
	return (ip >>> 24) == 127;
}

/**
 * Converts netadr_t::ip[4] read as a little-endian int into a host-order IP.
 */
stock int PS_IpFromNetBytes(int raw)
{
	return ((raw & 0xFF) << 24) | (((raw >>> 8) & 0xFF) << 16) | (((raw >>> 16) & 0xFF) << 8) | ((raw >>> 24) & 0xFF);
}

/**
 * Converts netadr_t::port (network order) read as a little-endian 16-bit value into a port number.
 */
stock int PS_PortFromNetBytes(int raw)
{
	return ((raw & 0xFF) << 8) | ((raw >>> 8) & 0xFF);
}

stock void PS_IpToString(int ip, char[] out, int maxlen)
{
	FormatEx(out, maxlen, "%d.%d.%d.%d", (ip >>> 24) & 0xFF, (ip >>> 16) & 0xFF, (ip >>> 8) & 0xFF, ip & 0xFF);
}

#define PS_DEFAULT_NAME "jugador"

// Lead byte plus up to `max` continuation bytes (0x80-0xBF) that follow it.
stock int PS_MalformedLen(const char[] text, int i, int len, int max)
{
	int n = 1;
	while (n <= max && i + n < len && (text[i + n] & 0xC0) == 0x80)
	{
		n++;
	}
	return n;
}

/**
 * Length in bytes of a control sequence starting at text[i], or 0 if there is none.
 * Control: bytes 0x00-0x1F and 0x7F, the bidi controls U+202A..U+202E and U+2066..U+2069, and
 * malformed UTF-8 that lenient decoders can read as a control character: overlong encodings
 * (C0, C1, E0 80..9F, F0 80..8F), UTF-16 surrogates (ED A0..BF) and code points above U+10FFFF
 * (F4 90..BF, F5..FF). A sequence cut at the end of the text is not control (names get truncated).
 */
stock int PS_ControlLenAt(const char[] text, int i, int len)
{
	int b = text[i] & 0xFF;
	if (b < 0x20 || b == 0x7F)
	{
		return 1;
	}
	if (b == 0xC0 || b == 0xC1)
	{
		return PS_MalformedLen(text, i, len, 1);
	}
	if (b >= 0xF5)
	{
		return PS_MalformedLen(text, i, len, 3);
	}
	if ((b == 0xE0 || b == 0xED || b == 0xF0 || b == 0xF4) && i + 1 < len)
	{
		int c = text[i + 1] & 0xFF;
		if ((b == 0xE0 && c >= 0x80 && c <= 0x9F) || (b == 0xED && c >= 0xA0 && c <= 0xBF))
		{
			return PS_MalformedLen(text, i, len, 2);
		}
		if ((b == 0xF0 && c >= 0x80 && c <= 0x8F) || (b == 0xF4 && c >= 0x90 && c <= 0xBF))
		{
			return PS_MalformedLen(text, i, len, 3);
		}
	}
	if (b == 0xE2 && i + 2 < len)
	{
		int b1 = text[i + 1] & 0xFF;
		int b2 = text[i + 2] & 0xFF;
		if (b1 == 0x80 && b2 >= 0xAA && b2 <= 0xAE)
		{
			return 3;
		}
		if (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9)
		{
			return 3;
		}
	}
	return 0;
}

stock bool PS_HasControlChars(const char[] text)
{
	int len = strlen(text);
	for (int i = 0; i < len; i++)
	{
		if (PS_ControlLenAt(text, i, len) > 0)
		{
			return true;
		}
	}
	return false;
}

/**
 * Copies text without control characters and trims spaces at both ends.
 * Only complete, valid UTF-8 sequences are copied; broken or stray bytes are dropped.
 * Never cuts a UTF-8 character in half when out is too small.
 */
stock void PS_StripControlChars(const char[] text, char[] out, int maxlen)
{
	int len = strlen(text);
	int o = 0;
	int i = 0;
	while (i < len)
	{
		int skip = PS_ControlLenAt(text, i, len);
		if (skip > 0)
		{
			i += skip;
			continue;
		}

		int b = text[i] & 0xFF;
		int seq = 1;
		if (b >= 0xF0 && b <= 0xF4)
		{
			seq = 4;
		}
		else if (b >= 0xE0 && b <= 0xEF)
		{
			seq = 3;
		}
		else if (b >= 0xC2 && b <= 0xDF)
		{
			seq = 2;
		}
		else if (b >= 0x80)
		{
			// Stray continuation byte or invalid lead byte: drop it, so the pieces around a removed
			// control character can never join into a new character (for example U+202E).
			i++;
			continue;
		}
		bool valid = i + seq <= len;
		for (int k = 1; valid && k < seq; k++)
		{
			int c = text[i + k] & 0xFF;
			valid = c >= 0x80 && c <= 0xBF;
		}
		if (!valid)
		{
			i++;
			continue;
		}
		if (o + seq > maxlen - 1)
		{
			break;
		}
		for (int k = 0; k < seq; k++)
		{
			out[o++] = text[i + k];
		}
		i += seq;
	}
	out[o] = '\0';
	TrimString(out);
}

/**
 * RF16 for the connect packet: removes control sequences from name[0..len) in place (removal only,
 * no trimming), repeating while a removal makes a new one appear (for example "\xE2\x80\n\xAE"
 * becoming U+202E). If nothing is left and the default name fits in the old length, writes it.
 *
 * @return   The new length (never more than len).
 */
stock int PS_CleanPacketName(char[] name, int len)
{
	name[len] = '\0';
	int o = len;
	// Each pass removes at least one byte, so this ends after at most len passes.
	while (PS_HasControlChars(name))
	{
		int n = 0;
		int i = 0;
		while (i < o)
		{
			int skip = PS_ControlLenAt(name, i, o);
			if (skip > 0)
			{
				i += skip;
				continue;
			}
			name[n++] = name[i++];
		}
		name[n] = '\0';
		o = n;
	}
	if (o == 0 && len >= strlen(PS_DEFAULT_NAME))
	{
		strcopy(name, len + 1, PS_DEFAULT_NAME);
		o = strlen(PS_DEFAULT_NAME);
	}
	return o;
}

#define PS_MAX_UNIX 2147483646

/**
 * Unix expiry of a ban of `minutes` starting at now (0 = permanent), clamped so it never overflows.
 */
stock int PS_BanExpiry(int now, int minutes)
{
	if (minutes <= 0)
	{
		return 0;
	}
	if (minutes > (PS_MAX_UNIX - now) / 60)
	{
		return PS_MAX_UNIX;
	}
	return now + minutes * 60;
}

/**
 * True if an existing ban (expiry 0 = permanent) already lasts at least as long as a new ban of
 * `minutes` (0 = permanent) starting at now.
 */
stock bool PS_BanCovers(int existingExpiry, int now, int minutes)
{
	if (existingExpiry == 0)
	{
		return true;
	}
	if (existingExpiry <= now || minutes <= 0)
	{
		return false;
	}
	return existingExpiry >= PS_BanExpiry(now, minutes);
}

/**
 * Adds to a two-bucket sliding window and returns the estimated count over the last window.
 * The previous bucket counts in proportion to how much of it still overlaps the window.
 *
 * @param nowMs      Current time in milliseconds (never negative).
 * @param windowMs   Window length in milliseconds (1..10000).
 * @param bucket     Index of the current bucket; start with -1.
 * @param cur        Count in the current bucket.
 * @param prev       Count in the previous bucket.
 * @param add        Amount to add (may be 0 to only read).
 */
stock int PS_RateAdd(int nowMs, int windowMs, int &bucket, int &cur, int &prev, int add)
{
	int idx = nowMs / windowMs;
	if (idx != bucket)
	{
		prev = (idx == bucket + 1) ? cur : 0;
		cur = 0;
		bucket = idx;
	}

	if (add > 0)
	{
		cur = (add >= PS_RATE_CAP - cur) ? PS_RATE_CAP : cur + add;
	}

	int elapsed = nowMs - idx * windowMs;
	int total = cur + prev * (windowMs - elapsed) / windowMs;
	return total;
}

/**
 * Parses one player line of the "status" command:
 *   #<userid> "<name>" <uniqueid> <connected> <ping> <loss> <state> <ip>:<port>
 * Counts tokens from the right, so names with spaces or quotes are fine.
 *
 * @return   False for headers, bots and anything without an address.
 */
stock bool PS_ParseStatusLine(const char[] line, int &userid, char[] name, int nameLen, char[] uniqueid, int uidLen, int &ip)
{
	int len = strlen(line);
	while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\r' || line[len - 1] == '\n'))
	{
		len--;
	}
	if (len < 4 || line[0] != '#')
	{
		return false;
	}

	int i = 1;
	while (i < len && line[i] == ' ')
	{
		i++;
	}
	int id = 0;
	int digits = 0;
	while (i < len && line[i] >= '0' && line[i] <= '9')
	{
		id = id * 10 + (line[i] - '0');
		i++;
		digits++;
	}
	if (digits == 0)
	{
		return false;
	}
	int nameStart = FindCharInString(line[i], '"');
	if (nameStart == -1)
	{
		return false;
	}
	nameStart += i + 1;

	// Six tokens from the right: uniqueid connected ping loss state adr.
	int tokStart[6];
	int tokEnd[6];
	int pos = len;
	for (int t = 0; t < 6; t++)
	{
		while (pos > nameStart && line[pos - 1] == ' ')
		{
			pos--;
		}
		int e = pos;
		while (pos > nameStart && line[pos - 1] != ' ')
		{
			pos--;
		}
		if (e == pos)
		{
			return false;
		}
		tokStart[t] = pos;
		tokEnd[t] = e;
	}

	// tokens: 0 adr, 1 state, 2 loss, 3 ping, 4 connected, 5 uniqueid
	char adr[32];
	int adrLen = tokEnd[0] - tokStart[0];
	if (adrLen >= sizeof(adr))
	{
		return false;
	}
	for (int k = 0; k < adrLen; k++)
	{
		adr[k] = line[tokStart[0] + k];
	}
	adr[adrLen] = '\0';
	int colon = FindCharInString(adr, ':');
	if (colon == -1)
	{
		return false;
	}
	adr[colon] = '\0';
	int parsedIp;
	if (!PS_ParseIPv4(adr, parsedIp))
	{
		return false;
	}

	// The name ends at the last quote before the uniqueid token.
	int nameEnd = tokStart[5] - 1;
	while (nameEnd > nameStart && line[nameEnd] != '"')
	{
		nameEnd--;
	}
	if (nameEnd < nameStart || line[nameEnd] != '"')
	{
		return false;
	}
	if (line[nameEnd] != '"')
	{
		return false;
	}

	int n = nameEnd - nameStart;
	if (n > nameLen - 1)
	{
		n = nameLen - 1;
	}
	for (int k = 0; k < n; k++)
	{
		name[k] = line[nameStart + k];
	}
	name[n] = '\0';

	int u = tokEnd[5] - tokStart[5];
	if (u > uidLen - 1)
	{
		u = uidLen - 1;
	}
	for (int k = 0; k < u; k++)
	{
		uniqueid[k] = line[tokStart[5] + k];
	}
	uniqueid[u] = '\0';

	userid = id;
	ip = parsedIp;
	return true;
}

/**
 * Indexes of the n largest positive values, largest first.
 *
 * @return   How many indexes were written (values of 0 or less are skipped).
 */
stock int PS_TopN(const int[] values, int count, int n, int[] outIdx)
{
	int found = 0;
	for (int i = 0; i < count; i++)
	{
		int v = values[i];
		if (v <= 0)
		{
			continue;
		}
		int pos = found < n ? found : n;
		if (pos == n && v <= values[outIdx[n - 1]])
		{
			continue;
		}
		if (pos == n)
		{
			pos = n - 1;
		}
		while (pos > 0 && values[outIdx[pos - 1]] < v)
		{
			outIdx[pos] = outIdx[pos - 1];
			pos--;
		}
		outIdx[pos] = i;
		if (found < n)
		{
			found++;
		}
	}
	return found;
}

/**
 * Days since 1970-01-01 for a calendar date (proleptic Gregorian).
 */
stock int PS_DaysFromCivil(int y, int m, int d)
{
	if (m <= 2)
	{
		y--;
	}
	int era = (y >= 0 ? y : y - 399) / 400;
	int yoe = y - era * 400;
	int mp = (m + 9) % 12;
	int doy = (153 * mp + 2) / 5 + d - 1;
	int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + doe - 719468;
}

/**
 * Whether a log file named <prefix>YYYYMMDD.log is older than keepDays.
 * Files that do not match the pattern exactly are never old.
 */
stock bool PS_IsLogTooOld(const char[] file, const char[] prefix, int todayDays, int keepDays)
{
	int plen = strlen(prefix);
	if (strlen(file) != plen + 12 || strncmp(file, prefix, plen) != 0 || !StrEqual(file[plen + 8], ".log"))
	{
		return false;
	}
	int value = 0;
	for (int i = 0; i < 8; i++)
	{
		int c = file[plen + i];
		if (c < '0' || c > '9')
		{
			return false;
		}
		value = value * 10 + (c - '0');
	}
	int y = value / 10000;
	int m = (value / 100) % 100;
	int d = value % 100;
	if (m < 1 || m > 12 || d < 1 || d > 31)
	{
		return false;
	}
	return todayDays - PS_DaysFromCivil(y, m, d) > keepDays;
}

// RF4: the engine's packet checksum (CNetChan::ProcessPacketHeader). It is the standard CRC32
// (zlib) of the bytes after the 11-byte header (sequence, ack, flags, checksum), folded to 16 bits
// as low ^ high. A rejected header whose checksum is right was a duplicate, out-of-order or
// stale packet, which the engine drops silently; only a wrong checksum is printed to the console.
#define PS_HDR_SIZE 11
#define PS_HDR_CHECKSUM_AT 9

int g_CrcTable[256];
bool g_CrcReady;

stock void PS_CrcInit()
{
	if (g_CrcReady)
	{
		return;
	}
	for (int n = 0; n < 256; n++)
	{
		int c = n;
		for (int k = 0; k < 8; k++)
		{
			c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
		}
		g_CrcTable[n] = c;
	}
	g_CrcReady = true;
}

stock int PS_CrcByte(int crc, int b)
{
	return g_CrcTable[(crc ^ b) & 0xFF] ^ (crc >>> 8);
}

// Folds a finished CRC32 (already inverted) to the 16-bit packet checksum.
stock int PS_CrcFold(int crc)
{
	return (crc & 0xFFFF) ^ ((crc >>> 16) & 0xFFFF);
}

// Packet checksum of bytes[from..to), for the tests and for buffers already in memory.
stock int PS_PacketChecksum(const int[] bytes, int from, int to)
{
	PS_CrcInit();
	int crc = 0xFFFFFFFF;
	for (int i = from; i < to; i++)
	{
		crc = PS_CrcByte(crc, bytes[i] & 0xFF);
	}
	return PS_CrcFold(~crc);
}
