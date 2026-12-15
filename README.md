# Packet Shield

![Version](https://img.shields.io/badge/version-1.0.2-blue)
![SourceMod](https://img.shields.io/badge/SourceMod-1.12%2B-orange)
![Games](https://img.shields.io/badge/games-CS%3AS-lightgrey)
![License](https://img.shields.io/badge/license-GPLv3-green)

SourceMod plugin for Counter-Strike: Source that stops malformed packet floods, packet floods and connection abuse that lag or fill a server.

It was written after a real attack: a fake client connected and sent thousands of 340-byte packets that claimed to decompress to 288000 bytes, plus packets with a broken checksum. Every packet made the server allocate memory and print two console lines (`NET_BufferToBufferDecompress: header said 288000 bytes would be decompressed, but we LZSS decompressed 0` and `corrupted packet`), until the server lagged. With Packet Shield the same attack is blocked on its third packet, the fake client is kicked, and the console shows at most a couple of lines.

## Contents

- [Features](#features)
- [What it does not cover](#what-it-does-not-cover)
- [Requirements](#requirements)
- [Installation](#installation)
- [Commands](#commands)
- [Cvars](#cvars)
- [Bans](#bans)
- [Whitelist](#whitelist)
- [How it works](#how-it-works)
- [Log](#log)
- [Building from source](#building-from-source)
- [Changelog](#changelog)
- [License](#license)

## Features

**Network** (needs the gamedata; see [How it works](#how-it-works))
- Drops compressed packets that declare a size their format cannot reach (LZSS more than 8:1, Snappy more than 22:1) before the engine allocates memory or prints anything.
- Counts malformed packets (impossible sizes and failed decompressions) per IP: 3 in 10 seconds block the IP.
- Counts packets with a broken checksum per connection: 50 in 10 seconds block the IP. The plugin checks the checksum the way the engine does, so duplicated, out-of-order and stale packets (a bad connection, Wi-Fi, or multipath tools like ExitLag) never count: the engine drops those silently and they do no harm. Counting per connection keeps players behind the same NAT from adding up.
- Packet floods: more than 3000 packets per second from one IP block it for 2 minutes.
- While an IP is blocked, its packets are dropped the moment they arrive, before the netchan or the query handler sees them, without a console line per packet.
- Malformed packets or broken checksums: every client from that IP is kicked, including clients still in the connecting stage that SourceMod cannot see, and the IP is banned for 30 minutes (or only kicked and blocked in memory, if you prefer). Bans are engine IP bans made through SourceMod (`BanIdentity`); see [Bans](#bans).
- Flood blocks do not kick on purpose (an internet cafe could share the IP); the packets are just ignored.

**Connections**
- More than 10 new connections in 10 seconds from one IP: its new connections are refused for 2 minutes. Players already in stay.
- Optional maximum of clients at once per IP (off by default).
- Names with control characters, text-direction tricks or malformed UTF-8 (for example an "overlong" newline) are cleaned inside the engine, before the name is applied: on a client rename and on renames by admins or plugins, so a dirty name is never announced in chat, stored or logged, and a name with a newline cannot fake a chat or log line. With the network protection on, the name in the connect packet is also cleaned before the engine prints the "connected" line. Leading and trailing spaces are trimmed, and a name left empty becomes `jugador`. Nobody is kicked for a name, and accents and emoji are kept.

**Attacker log and history**
- A separate daily log with one line per attack: IP, port, reason, action, and the name and SteamID of every client from that IP (also the ones stuck connecting), plus "Attack N" for that IP.
- While blocked IPs keep sending, one summary line per minute with the 10 IPs that sent the most, so you can see whether an attacker is still at it.
- A history per IP (number of attacks, first and last date, last SteamIDs) that survives restarts: `sm_packetshield_history <ip>`.
- Logs stay small: one file per day, files older than 14 days are deleted, at most 60 detailed attack lines per minute and 5000 per day (120 and 5000 for the general log); past that, one summary line per minute says how many were left out.

Every module can be turned on or off with its cvar without a restart. Packet Shield never changes engine cvars: those stay up to each server.

## What it does not cover

- Volumetric DDoS or floods from spoofed IPs: that needs the host's firewall or DDoS protection. Packet Shield keeps working during one (its tables have a fixed size) but cannot stop it.
- Cheats (aimbot, wallhack, backtrack, speedhack): use an anti-cheat.
- Voice spam, chat colors and console commands sent by clients (the dangerous ones are already admin-only in the game).
- Custom spray files.
- A spoofed packet can carry a real player's IP. Someone who spoofs it could get that player blocked, or make their new connections be refused for 2 minutes (connect packets are counted before the engine checks them). Add trusted IPs to the [whitelist](#whitelist) if that is a concern.
- If your host puts every player behind a few DDoS-protection proxy IPs, add those IPs to the [whitelist](#whitelist): 32 players coming from one IP can go over the 3000 packets per second flood limit.
- Under a flood from many spoofed IPs, at most 200 new IPs are blocked per second, and bans are limited to 1024 active and 60 new per minute; past that, IPs are only blocked in memory (or not at all) and the attacker log says how many. Their impossible packets are still dropped.
- With the unban permission, `sm_packetshield_unblock` asks SourceMod to remove the IP ban of that IP even if someone else made it. A ban plugin can keep it.
- The connection limit counts connect packets per IP. Many players behind one IP (a LAN or an internet cafe) rejoining at the same time after a restart can go over 10 in 10 seconds: raise `sm_packetshield_connect_limit` if that is your case.
- Time windows use the engine clock, which loses precision after several weeks of uptime. Restart the server at least once a month.
- The "N in 10 seconds" limits are counted with a two-part sliding window: the count is an estimate that can be a little lower, or rarely higher, than the exact number of events in the last 10 seconds. A failed decompression that cannot be tied to the packet that caused it adds no strike to anyone.

## Requirements

- SourceMod 1.12 or newer (DHooks is included). Tested on Windows and Linux with SourceMod 1.12, and on Windows with SourceMod 1.13.
- Counter-Strike: Source dedicated server, 32-bit, Windows or Linux. Checked against build 25338297 (December 2026).
- On 64-bit servers the plugin loads but hooks nothing: the network protection stays off, names are cleaned right after they are applied, and the connection module, bans and logs work. SourceMod has no 64-bit DHooks for Linux yet, and its 64-bit DHooks for Windows returns wrong values from hooked functions (it hangs or crashes the server). CS:S dedicated servers run 32-bit unless the owner copies a 64-bit launcher from another game.
- On other games the plugin loads with the network protection off and the connection module on.
- With the network protection off, a block refuses new connections only from clients that SourceMod sees (`OnClientConnect`). Clients that stay in the connecting stage, are kicked when the block starts but can connect again: only the network protection keeps them out.

## Installation

1. Download the latest release and extract it into your `cstrike` folder. It contains `addons/sourcemod/...`.
2. Restart the server or change the map.
3. Check `addons/sourcemod/logs/packet_shield_YYYYMMDD.log`. The first time the plugin loads it names the platform, for example `Packet Shield 1.0.2 on Linux 32-bit.`, followed by `Network protection on (size check: yes, decompress check: yes, header check: yes)` or the reason it is off. These lines are written again only when something in them changes (a new version, a protection that turns off), not on every restart. `sm_packetshield_list` shows the same status at any time.

The cvars are written to `cfg/sourcemod/packet_shield.cfg` the first time the plugin loads.

The zip does not include the whitelist file, so extracting a new version over an old install keeps your list.

Kick and reject messages are translated in `addons/sourcemod/translations/packet_shield.phrases.txt` (English and Spanish).

## Commands

| Command | Access | Description |
|---|---|---|
| `sm_packetshield_list` | ban | Shows the status (platform, what is on, and whether packet checksums are verified) and lists the blocked IPs, the reason and the time left (first 50). |
| `sm_packetshield_block <ip> [minutes]` | ban | Blocks an IP in memory (default: `sm_packetshield_block_minutes`) and kicks its clients. Never shortens a longer block. |
| `sm_packetshield_unblock <ip>` | ban | Lifts Packet Shield's block of that IP, its connection refusal, its strike counters and any kick or ban still waiting for the next frame. With the unban permission it also asks SourceMod (`RemoveBan`) to remove the IP ban of that IP, whoever made it, and with SourceBans++ asks SourceBans too. A ban plugin can handle or refuse that request, and SourceMod gives no way to read the engine's ban list back, so the command reports a request, not a confirmed removal (check with `listip`). |
| `sm_packetshield_history <ip>` | ban | Attacks recorded from an IP: count, first and last date, last SteamIDs. |
| `sm_packetshield_reload` | config | Reloads the whitelist. |

## Cvars

| Cvar | Default | Range | Description |
|---|---|---|---|
| `sm_packetshield_version` | `1.0.2` | | Plugin version (read only). |
| `sm_packetshield_net` | `1` | 0 to 1 | Network protection: drop malformed packets, block attacking IPs. |
| `sm_packetshield_malformed_strikes` | `3` | 1 to 1000 | Malformed packets from one IP that trigger a block. |
| `sm_packetshield_malformed_window` | `10` | 1 to 10 | Seconds in which malformed packets are counted. |
| `sm_packetshield_header_strikes` | `50` | 5 to 100000 | Packets with a broken checksum from one connection (ip:port) that trigger a block. Duplicated and out-of-order packets never count. |
| `sm_packetshield_header_window` | `10` | 1 to 10 | Seconds in which packets with a broken checksum are counted. |
| `sm_packetshield_pps_limit` | `3000` | 0 to 200000 | Packets per second from one IP that count as a flood (0 = off). |
| `sm_packetshield_action` | `1` | 0 to 1 | What to do with an IP that sends malformed packets or packets with a broken checksum: `0` = kick and block in memory for `sm_packetshield_block_minutes`, `1` = kick and ban for `sm_packetshield_ban_minutes`. |
| `sm_packetshield_ban_minutes` | `30` | 0 to 525600 | Ban length with action `1`; 0 = permanent, stored in `banned_ip.cfg`. A longer ban replaces a shorter one for the same IP. Avoid 0 if your server gets floods from spoofed IPs: those IPs would stay banned. |
| `sm_packetshield_block_minutes` | `30` | 1 to 10080 | Block length with action `0`. The block lives in memory: a restart clears it. |
| `sm_packetshield_flood_block_seconds` | `120` | 10 to 86400 | Seconds an IP stays blocked for a packet flood, and seconds new connections are refused after a connection flood. |
| `sm_packetshield_connections` | `1` | 0 to 1 | Connection protection: connection floods, maximum clients per IP, name cleaning. |
| `sm_packetshield_connect_limit` | `10` | 0 to 1000 | New connections from one IP within the window before its connections are refused (0 = off). |
| `sm_packetshield_connect_window` | `10` | 1 to 10 | Seconds in which new connections are counted. |
| `sm_packetshield_max_per_ip` | `0` | 0 to 64 | Maximum clients at once from one IP (0 = off). |
| `sm_packetshield_log_days` | `14` | 1 to 365 | Days the daily log files are kept. |
| `sm_packetshield_sourcebans` | `1` | 0 to 1 | With SourceBans++ loaded, also record bans in SourceBans and remove them there on unblock (0 = never use SourceBans). See [Bans](#bans). |

## Bans

Packet Shield bans with SourceMod's `BanIdentity`, which makes an engine IP ban (`addip`). It keeps no ban file of its own. Permanent bans are written to `banned_ip.cfg`; timed bans last until they expire or the server restarts. An attacker who comes back after a restart is blocked again after 3 malformed packets. Floods never ban.

If SourceBans++ is loaded, the ban is also recorded in SourceBans as an IP ban (with `sm_banip`), so it shows in its panel. SourceBans++ can only ban a client that SourceMod sees, so this works when the attacker (or anyone from that IP) is in the server. When the attacker never gets past the connecting stage, only the engine IP ban is made. `sm_packetshield_unblock` also removes the ban from SourceBans when the admin has the unban permission. Set `sm_packetshield_sourcebans 0` to never use SourceBans. Without SourceBans++ nothing needs to be configured.

An engine IP ban also refuses RCON from that IP: whitelist your own IP if you test from it.

## Whitelist

`addons/sourcemod/configs/packet_shield/whitelist.txt`: one IPv4 address or CIDR range per line (`203.0.113.7`, `203.0.113.0/24`). Packet Shield creates the file the first time it loads, and the release zip does not carry it, so an update never replaces your list. Whitelisted IPs never get strikes and are never blocked or banned, and `sm_packetshield_block` refuses them. Impossible compressed packets from them are still dropped, because they can never be legitimate. Loopback (`127.0.0.0/8`) is always exempt.

Reload with `sm_packetshield_reload`. IPs that the new list covers are released from their block (a ban is not touched). On a reload, a missing or unreadable file keeps the previous list; a readable file with no entries clears it.

## How it works

Packet Shield hooks five engine functions with DHooks on 32-bit servers. On Linux they are found by their symbols (SourceMod reads the binary's symbol table); on Windows, by byte signatures. DHooks is optional: without it the plugin loads with the network protection off.

| Function | What Packet Shield does |
|---|---|
| `NET_ReceiveDatagram` | After each packet is read: drops it if its IP is blocked (the engine then reads the next one), counts packets per second, inspects connect packets. |
| `COM_GetUncompressedSize` | Returns -1 for an impossible declared size, so the engine drops the packet without allocating memory or printing. |
| `COM_BufferToBufferDecompress` | Same check for compressed netchan fragments, and a strike when a decompression fails. |
| `CNetChan::ProcessPacketHeader` | When the engine rejects a header, a strike for the connection only if the checksum is wrong. The plugin first checks its own checksum against packets the engine accepted; if they ever differ (an engine change), this check stops blocking anyone until the plugin reloads, and the log says so. |
| `CBaseClient::SetName` | Cleans a name before the engine applies it (connection module; works even with the network protection off). |

If any of the four network functions cannot be hooked (another game version, no DHooks, a 64-bit server), the log says why, the whole network module stays off (never half of it) and the rest keeps working. Without `CBaseClient::SetName`, names are cleaned right after they are applied, so the game may announce a dirty name once. After a Valve update that breaks the Windows signatures, update the plugin.

## Log

Log files are daily and deleted after `sm_packetshield_log_days` (14). Never one line per packet. Log lines are in English.

- `addons/sourcemod/logs/packet_shield_YYYYMMDD.log`: blocks, expiries, kicks, bans, cleaned names.
- `addons/sourcemod/logs/packet_shield_attackers_YYYYMMDD.log`: one line per attack and the per-minute summary, for example:

```
Attack 2 from 181.42.x.x:8785 | reason: malformed packets (3 malformed packets in 10 s) | action: kick + ban 30 min | clients: dddddddd (STEAM_0:1:12345)
Still sending while blocked (last minute): 181.42.x.x=304641
Block ended for 181.42.x.x: 52410 packets dropped while blocked
```

- `addons/sourcemod/data/packet_shield/history.txt`: the history per IP (at most 5000 IPs, forgotten after 180 days without attacks).

## Building from source

Compile with the SourceMod 1.12 compiler; only the includes that ship with SourceMod are needed:

```text
spcomp addons/sourcemod/scripting/packet_shield.sp -o packet_shield.smx
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

GPLv3. See [LICENSE](LICENSE).
