# Phase 2: IP location and timing settings — design

Part of the four-phase wishlist (see `2026-12-08-phase1-quick-wins-design.md`). This phase
covers wishlist #1 (country flag/name + city), #6 (ipleak.net timeout) and #7 (configurable
timeouts and intervals). #6 is folded into #7: the timeout already exists (3 s, then the
ipify fallback); the user wants it adjustable, "maybe someone wants to change it".

## Why
- See at a glance *where* the current IP is, not just the number.
- Let users tune how fast the app checks and how patient it is with slow lookups.

## Goals
- Status line shows a flag, the country and the city of the current IP.
- Five timing values become settings, each limited to a safe range, with a reset button.

## Non-goals
- No location for whitelist rows (only the current IP).
- No flag in the tray (tooltips are text only); the tooltip gets the place as text.
- No new dependencies.

## Anti-goals
- A timing setting must never be able to switch protection off in effect (hence the ranges).
- No extra network request for the location or the flag: the location comes from the ipleak.net
  reply the app already fetches; flags are embedded in the exe.

## Approaches
**Flags.** Chosen: ~250 small PNGs (32×24, drawn at 16×12 so they stay sharp at 200 %), from
Flagpedia/flagcdn (public domain), committed to the repo and embedded at build time, decoded by
Slint's built-in PNG support. Rejected: SVG flags from `flag-icons` (MIT): sharp at any size but
~1–2 MB and slow first render for detailed coats of arms. Rejected: fetching flags at runtime:
an extra request per IP change, and fails exactly when the network is down.

**Timing input.** Number fields (Slint `SpinBox`, already in std-widgets) in a new Settings
section. Only one sensible way.

## Design
### Location (#1)
- ipleak.net's JSON already carries `country_code`, `country_name`, `city_name`. `lookup`
  returns them with the IP; any missing/empty field is just absent.
- The ipify fallback has no location: then only the IP shows (no flag, no place).
- Status text: `VPN OK (185.12.34.56) · Germany, Frankfurt`; no city → country only.
  *(My call:)* the place also shows on `VPN OFF: IP … not in whitelist`, since seeing where the
  unexpected IP is located helps. Paused and warning states keep their current text.
- The flag sits left of the status text in the window. Unknown or missing code → no flag.
- Tray tooltip: same text (still cut at Windows' 127-character limit).
- Flags: `assets/flags/<lowercase ISO code>.png`. `build.rs` generates a lookup from code to
  embedded bytes; Rust turns the bytes into a `slint::Image` and caches it per code.
  README gets a one-line credit for the flag source.

### Timing (#6, #7)
New `Config.timing` (serde default, so old files load with today's values):

| Setting | Default | Range |
|---|---|---|
| Check IP every | 3 s | 1–60 s |
| IP lookup timeout (each of ipleak.net and ipify) | 3 s | 1–30 s |
| Failed checks before kill | 2 | 1–5 |
| Leak checks every | 30 s | 10–600 s |
| Leak check timeout (DNS and IPv6 tests) | 5 s | 1–30 s |

- Values outside the range (hand-edited file) are clamped on load; the UI can't go outside.
- With "failed checks before kill" at 1, the first failed lookup kills (no warning step).
- Changes apply on the next check, no restart. Changing the leak interval or timeout wakes the
  leak watcher so it doesn't wait out the old interval.
- "Reset to defaults" restores all five and logs it. Each change is logged once
  (e.g. "Check IP every 5 s").

## Left to the builder
- Exact layout of the Timing section and the flag's spacing in the status line.
- How the Decider gets the fail limit (constructor arg or per-step arg).
- Tests: location parsing (full, no city, no location fields, empty strings), ipify path gives
  no place, status text with/without place, clamping of each timing value, fail limit 1 and 3,
  old config without `timing` loads defaults.
