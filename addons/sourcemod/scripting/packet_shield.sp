// Packet Shield: blocks malformed packet floods and connection abuse on CS:S.
// Copyright (C) 2026 Ayrton09. Licensed under the GNU General Public License v3.0 (see LICENSE).

#include <sourcemod>
#include <sdktools>
// DHooks is optional: without it the plugin runs with the network protection off (RF11, RF30).
#undef REQUIRE_EXTENSIONS
#include <dhooks>
#define REQUIRE_EXTENSIONS

#pragma semicolon 1
#pragma newdecls required

#define PLUGIN_VERSION "1.0.1"

public Plugin myinfo =
{
	name = "Packet Shield",
	author = "Ayrton09",
	description = "Blocks malformed packet floods and connection abuse",
	version = PLUGIN_VERSION,
	url = "https://github.com/Ayrton09/packet-shield"
};

// Shared between modules.
bool g_NetActive;					// network detours are enabled right now (RF11)
char g_NetOffReason[192];			// why the network protection is unavailable (RF32)
bool g_NameCleaningInEngine;		// the CBaseClient::SetName detour is on (RF16, RF32)
ConVar g_CvConnEnabled;
ConVar g_CvBlockMinutes;
ConVar g_CvFloodBlockSeconds;
bool g_Hibernating;
#define PS_PERMANENT_SECONDS 315360000.0	// 10 years: "permanent" in the in-memory table
#define PS_MAX_PENDING 256					// blocks waiting for the next frame (kick, ban, log)
#define PS_MAX_BANS 1024					// active Packet Shield bans (RF13: spoofed IPs must not grow it forever)
#define PS_MAX_NEW_BANS_PER_MINUTE 60
int g_PendingDropped;
int g_BansSkipped;
int g_BlocksSkipped;
#define PS_MAX_NEW_BLOCKS_PER_SECOND 200	// beyond this (a spoofed-IP flood) new IPs are not blocked
int g_NewBansThisMinute;

#include "packet_shield/memory.sp"
#include "packet_shield/logic.sp"
#include "packet_shield/tables.sp"
#include "packet_shield/history.sp"
#include "packet_shield/attackers.sp"
#include "packet_shield/bans.sp"
#include "packet_shield/block.sp"
#include "packet_shield/net.sp"
#include "packet_shield/connections.sp"

public void OnPluginStart()
{
	LoadTranslations("packet_shield.phrases");
	CreateConVar("sm_packetshield_version", PLUGIN_VERSION, "Packet Shield version", FCVAR_NOTIFY | FCVAR_DONTRECORD);

	g_IpHashSeed = GetURandomInt();
	Block_Init();
	Attackers_Init();
	Bans_Init();
	Net_Init();
	Connections_Init();

	AutoExecConfig(true, "packet_shield");
}
