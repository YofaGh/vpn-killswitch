# DNS leak check — design

## Why
"Just to be safe": the IP check can be green while site names are still looked up by the
ISP's DNS servers. The app should catch that and react the same way it reacts to the VPN
dropping.

## Goals
- Detect DNS leaks using ipleak.net, the same service the user already trusts.
- A confirmed leak kills the listed programs, exactly like "VPN OFF".
- No false kills from DNS providers rotating their server IPs.

## Non-goals / anti-goals
- Not a firewall and not a DNS changer: the app never touches Windows DNS settings.
- A failed or slow test must never kill (only a confirmed untrusted resolver kills).
- A fresh install (nothing trusted yet) must never kill because of DNS.

## Approaches considered
1. **Trust by provider (chosen).** The user trusts the providers (AS numbers) of the DNS
   servers seen while the VPN is on; a resolver from any other provider is a leak.
   Survives anycast IP rotation (observed: resolver IPs changed between two tests,
   provider stayed Cloudflare AS13335).
2. Trust exact resolver IPs. Rejected: IPs rotate between tests, so it would kill constantly.
3. Compare with the user's real ISP. Rejected: the app never sees the real IP while the VPN is on.

## How the test works (ipleak.net)
1. Make a random 40-char session id (lowercase letters and digits).
2. Resolve `<session>-1.ipleak.net` … `<session>-5.ipleak.net` with the **system
   resolver** (`ToSocketAddrs`), never through the proxy: that is the path a leak takes.
   Lookup errors for individual names are ignored.
3. Fetch `https://<session>-6.ipleak.net/dnsdetection/` (through the system proxy, like
   the IP check). Response: `{"session": "...", "ip": {"<resolver ip>": count, ...}}`.
4. For each resolver IP, get its provider from `https://ipleak.net/json/<ip>`
   (`as_number`, `isp_name`). Cache ip → provider in memory for the session.

## Decision
- Runs on its own thread every 30 s; the 3 s IP loop is unchanged.
- DNS verdicts:
  - **Idle**: no trusted providers, or no IP whitelist. Never kills.
  - **Ok**: every resolver's AS number is trusted.
  - **Leak(provider, ip)**: at least one resolver with an untrusted AS number. Kills.
  - **Warn(reason)**: the test failed (no resolvers seen, fetch failed, provider lookup
    failed). Never starts a kill. If the previous verdict was Leak, it stays Leak: a leak
    only clears after a clean (Ok) test, so killing continues meanwhile.
- The kill loop kills when the IP verdict says kill **or** the latest DNS verdict is Leak.
  Protection off pauses both.
- Status line: IP status as today, plus `· DNS OK` / `· DNS leak: <isp> (<ip>)` /
  `· DNS check failed`. A leak turns the status red. Log lines on DNS state changes.

## Settings
- `config.json` gets `dns_check: bool` (default false: opt-in) and
  `trusted_dns: [{ "asn": 13335, "name": "Cloudflare, Inc." }]` (default empty). Old files load.
- DNS check off, or no trusted providers: the DNS part is Idle and never kills.

## UI (user decision, 2026-12-08)
- The theme icon in the title bar is replaced by a **Settings** (gear) button. It swaps the
  main content for a settings page; the gear (or a back arrow) returns.
- Settings page:
  - **Theme**: Auto / Light / Dark.
  - **DNS leak check** switch.
  - (my call) **Trusted DNS** list, one row per provider (`Cloudflare, Inc. · AS13335`, ×),
    and a **Trust current DNS** button: runs a test now and shows "Trust Cloudflare, Inc.?"
    with Add / Cancel, like the IP add. Only allowed while the IP check is green, so the
    user can't trust the ISP's DNS by accident.
- Main window: status line gets `· DNS OK` / `· DNS leak: <isp> (<ip>)` /
  `· DNS check failed` when the check is on.

## Left to the builder
- Exact layout heights inside the compact window; module name (`dnsleak.rs` suggested).
- Parsing and verdict logic are pure functions with unit tests; network code stays thin.
