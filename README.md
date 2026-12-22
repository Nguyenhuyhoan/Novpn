# ldprobe

## TLDR

`ldprobe` is a research note and diagnostic PoC: a normal sandboxed iOS app on iOS 26.4+ / 27 can reach its own `lockdownd` (TCP 62078) **without any loopback VPN**, as long as a locally deliverable, non-loopback, non-point-to-point IPv4 interface exists.

Tested on iOS 27.0 and 27.0.1. The `lockdownd` peer/source-address check that motivates the iOS 26.4+ range applies from iOS 26.4, but iOS 26.4–26.x and earlier builds were not tested here.

The technique combines an IPv4-mapped IPv6 destination on a dual-stack socket with `IPV6_BOUND_IF = lo0` (to bypass the sandbox's local port-62078 rule), sourced from a local interface address that `lockdownd`'s iOS 26.4+ peer check accepts. `QueryType` returns `com.apple.mobile.lockdown`.

It works in two practical zero-VPN wireless setups:

- **Wi-Fi (`en0`)**.
- **Wi-Fi-free cellular**: with **Personal Hotspot** enabled, iOS creates `bridge100` (`172.20.10.1/28`) even with zero tethered clients; the same path works on cellular with no Wi-Fi.

It does **not** work in pure cellular without Personal Hotspot (`pdp_ip0` is point-to-point and does not loop back locally) or in Airplane Mode / fully offline (no suitable IPv4 interface; native IPv6 is sandbox-blocked; apps cannot create interfaces). `QueryType` is unauthenticated: this does not bypass pairing or grant privileged services, which still need a valid Classic pairing record.

## About SideKite

The transport is already implemented in **SideKite**, an on-device iOS signing and app-management tool with Apple ID signing and automatic renewal, certificate signing, IPA handling, JIT, plugin management, and device-mode installation/app management.

- Official website: <https://sidekite.zhosix.com/>
- GitHub: <https://github.com/zhosix/sidekite>
- Companion desktop tool (SideKite Pair): <https://github.com/zhosix/sidekitepair>

## PoC

`poc/LDProbe` is a self-contained iOS diagnostic app (UIKit, iOS 17+) that reproduces the interface, loopback, sandbox and `QueryType` checks. It contains no pairing records, credentials, or route/address-modification code.

- Xcode: open `poc/LDProbe.xcodeproj`, select your team and bundle ID, run on a device.
- CLI: `SKIP_CODESIGN=1 ./poc/build.sh`, or pass `BUNDLE_ID`, `CODESIGN_IDENTITY`, and `PROVISIONING_PROFILE` to build a signed app.
- Output: shown on screen and written to `Documents/probe.txt`; look for `SUMMARY directReachable=...`.

Implementation and diagnostic checks are in [`poc/LDProbe/ProbeApp.swift`](poc/LDProbe/ProbeApp.swift).

## License

**GNU Affero General Public License v3.0** (`AGPL-3.0-only`) — see [`LICENSE`](LICENSE). Copyright (c) 2026 zhosix.
