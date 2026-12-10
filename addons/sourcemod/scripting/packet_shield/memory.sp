// Packet Shield: memory access and platform detection (RF29, RF32).
// The release is built with SourceMod 1.12, where Address is 32 bits. Built with SourceMod 1.13
// includes, Address is a 64-bit integer; both compile, and on 64-bit servers nothing is hooked (RF29).

#if SOURCEMOD_V_MAJOR > 1 || SOURCEMOD_V_MINOR >= 13
	#define PS_ADDR64
#endif

// Values of the "packet_shield::platform" offset in the gamedata.
#define PS_PLATFORM_UNKNOWN 0
#define PS_PLATFORM_WIN32 1
#define PS_PLATFORM_LINUX32 2
#define PS_PLATFORM_WIN64 3
#define PS_PLATFORM_LINUX64 4

int g_Platform = PS_PLATFORM_UNKNOWN;

stock void PS_PlatformName(int platform, char[] out, int maxlen)
{
	switch (platform)
	{
		case PS_PLATFORM_WIN32: strcopy(out, maxlen, "Windows 32-bit");
		case PS_PLATFORM_LINUX32: strcopy(out, maxlen, "Linux 32-bit");
		case PS_PLATFORM_WIN64: strcopy(out, maxlen, "Windows 64-bit");
		case PS_PLATFORM_LINUX64: strcopy(out, maxlen, "Linux 64-bit");
		default: strcopy(out, maxlen, "unknown platform");
	}
}

stock bool PS_Is64Bit(int platform)
{
	return platform == PS_PLATFORM_WIN64 || platform == PS_PLATFORM_LINUX64;
}

stock Address PS_Ptr(Address base, int offset)
{
	return base + view_as<Address>(offset);
}

stock int PS_Load8(Address a)
{
	return LoadFromAddress(a, NumberType_Int8) & 0xFF;
}

stock int PS_Load16(Address a)
{
	return LoadFromAddress(a, NumberType_Int16);
}

stock int PS_Load32(Address a)
{
	return LoadFromAddress(a, NumberType_Int32);
}

stock void PS_Store8(Address a, int value)
{
	StoreToAddress(a, value, NumberType_Int8);
}

stock void PS_Store32(Address a, int value)
{
	StoreToAddress(a, value, NumberType_Int32);
}

// Reads a pointer stored in memory (4 or 8 bytes, as the server).
stock Address PS_LoadPtr(Address a)
{
#if defined PS_ADDR64
	return LoadAddressFromAddress(a);
#else
	return view_as<Address>(LoadFromAddress(a, NumberType_Int32));
#endif
}

// a - b in bytes, or -1 if a is before b or the distance does not fit an int.
stock int PS_PtrDiff(Address a, Address b)
{
#if defined PS_ADDR64
	if (a < b || a - b > view_as<Address>(0x7FFFFFFF))
	{
		return -1;
	}
	return view_as<int>(a - b);
#else
	// 32-bit addresses can be above 2 GB (negative as an int): subtract with wrap-around.
	int d = view_as<int>(a) - view_as<int>(b);
	return d >= 0 ? d : -1;
#endif
}
