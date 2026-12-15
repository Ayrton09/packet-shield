# Changelog

## [1.0.2] - 2026-12-15

### Fixed
- A player with a bad connection could be kicked and banned for "invalid packet headers": duplicated, out-of-order and stale packets (Wi-Fi, packet loss, multipath tools like ExitLag) counted like an attack. Only packets with a broken checksum count now, checked the way the engine does. The engine drops the other rejected packets silently, so they do no harm.
- If the plugin's checksum ever differs from the engine's on a packet the engine accepted (an engine change), the header check stops blocking anyone until the plugin reloads and the log says so. `sm_packetshield_list` shows whether checksums are verified.

## [1.0.1] - 2026-12-12

### Changed
- The startup status (platform and what is on) is written to the log only the first time the plugin loads and when it changes, not on every server restart or map change.
- `sm_packetshield_list` shows that status in its first line.
- Removing an IP ban with `sm_packetshield_unblock` needs the unban permission; with only the ban permission it lifts Packet Shield's block. The ban removal goes through SourceMod's `RemoveBan`, so a ban plugin can handle or refuse it, and the command reports it as a request.
- The release zip no longer carries `whitelist.txt`: the plugin creates it when it is missing, so an update keeps your list.

### Fixed
- `sm_packetshield_reload` releases IPs that the whitelist now covers, and keeps the previous list if the file is missing or cannot be read (a readable file with no entries clears it). `sm_packetshield_block` refuses whitelisted IPs.
- `sm_packetshield_unblock` also lifts a connection refusal on an IP that was not blocked and clears its strike counters. A kick, ban or log line still waiting for the next frame only runs if its own block is still the running one (not after an unblock, an expiry, or a newer block of the same IP).
- Malformed-packet strikes are tied to their sender exactly: a failed decompression while a datagram is read counts for that datagram's sender, one while the engine processes the last accepted packet counts for that packet's sender, and one outside the packet loop counts for nobody. No engine pointer is kept between calls.
- The maximum of clients per IP is not enforced when the connection module is off.
- History entries that expired while the server was off are removed from the file.
- Saving the history never deletes the previous file before the new one is in place: on Windows the old file is kept as `.bak` until the replace succeeds, and a cut save is recovered from the `.tmp` or the `.bak` at the next load.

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
