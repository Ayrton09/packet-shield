# Changelog

## [1.0.0] - 2026-12-10

First version.

### Added
- Drops compressed packets that declare an impossible size before the engine allocates memory or prints anything, and blocks the IP after 3 malformed packets.
- Blocks connections that send packets with rejected headers, and IPs that flood packets.
- Drops every packet from a blocked IP as soon as it arrives.
- Kicks every client of a blocked IP, including clients still connecting that SourceMod cannot see.
- Bans for 30 minutes by default (configurable, or kick only), as engine IP bans made through SourceMod, also recorded in SourceBans++ when it is loaded.
- Attacker log with IP, SteamID and attack number, a per-minute summary of blocked IPs that keep sending, and a history per IP (`sm_packetshield_history`).
- Daily log files with per-minute and per-day line limits, deleted after 14 days (configurable).
- Fixed-size tables and limits for floods of spoofed IPs: at most 200 new blocked IPs per second, 1024 active bans and 60 new bans per minute.
- Connection protection: connection floods per IP, an optional maximum of clients per IP, and names with control characters, text-direction tricks or malformed UTF-8 cleaned inside the engine before they are applied (on connect and on renames by clients, admins and plugins), so they never reach the chat or the logs.
- Whitelist of IPs and CIDR ranges, admin commands to list, block and unblock IPs, and a cvar to turn each module on or off without a restart.
- Windows and Linux, 32-bit CS:S. On 64-bit servers nothing is hooked: the network protection stays off and the rest keeps working.
- On other games the network protection turns off and the rest keeps working.
