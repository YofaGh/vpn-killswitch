# VPN Kill Switch: Design

Date: 2026-12-08

## Intent

The user runs v2rayN or Happ, in TUN mode or system-proxy mode, and checks their
IP on ipleak.net. If the VPN drops, some programs must not keep running on the
real connection. This app is a small Windows tray tool that watches the public IP
and kills chosen programs when that IP isn't one of the known VPN exit IPs.

## Goals

1. Keep a whitelist of VPN exit IPs (the IP ipleak.net shows while the VPN is on).
2. Keep a list of program names (for example `telegram.exe`).
3. Check the public IP every 3 seconds. If it isn't whitelisted, or the lookup
   fails, kill every running process whose name is on the list. Keep doing this
   on every check, so a program reopened while the VPN is off gets killed again.
4. Native GUI in Rust with low idle RAM and CPU. It keeps running in the tray when
   the window is closed.

## Non-goals (for now)

- Starting with Windows, notifications.
- Firewall-level blocking. Killing processes leaves a gap of up to about 3 s
  before a leaking program dies. That's accepted for this version.
- macOS and Linux. Windows 11 only.

## Anti-goals

- A false "VPN OK". Whenever the app can't prove the IP is whitelisted, it treats
  the VPN as off (fail closed).
- Noticeable idle CPU or RAM.

## Approaches considered (GUI)

| Library | Trade-off |
|---|---|
| **Slint** (chosen by user) | Lowest idle RAM, with a software renderer available. Polished look. UI is written in the `.slint` markup language. |
| egui | All plain Rust and the fastest to build. Looks more like a tool than an app. |
| iced | Elm-style. More RAM with wgpu. API changes between versions. |
| Rune, GPUI | Promising but pre-release, or new on Windows. Too risky for a tool that has to be reliable. |

## How it works

### Public IP lookup
- Primary: `https://ipleak.net/json/` (the `ip` field). Fallback: `https://api.ipify.org`.
  The result is treated as a failure only if both lookups fail. Each request has
  about a 3 s timeout.
- **Proxy mode matters:** in v2rayN proxy mode only proxy-aware apps go through the
  VPN, so a direct lookup would always see the real IP. The lookup therefore goes
  through the Windows system proxy when one is enabled. It reads
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
  (`ProxyEnable`, `ProxyServer`) on every check, because v2rayN changes it at
  runtime. `ProxyServer` can be `host:port` or `http=host:port;https=...`.
  Prefer the `https=` or `http=` entry, otherwise use the plain value. With no
  proxy enabled (TUN mode, or VPN off), the lookup goes direct.
- If v2rayN dies while the system proxy still points at it, the lookup fails,
  which counts as "VPN off" and is intended.
- PAC mode (`AutoConfigURL`) isn't supported: the lookup goes direct and will
  likely see the real IP and kill. That's acceptable as fail-closed.

- **IPv4 and IPv6 (my call):** compare whatever address the lookup returns. If the
  VPN tunnels only IPv4 and the real IPv6 shows through, that's a real leak, so
  killing is correct.
- **Scope (my call):** the check proves that traffic going through the system path
  (TUN, or the system proxy) is on the VPN. A program that ignores the system
  proxy isn't covered in proxy mode. That's the same thing ipleak in a browser
  tells you.
- **Timing and debounce (my call):** checks run one after another, with 3 s between
  the end of one check and the start of the next, never overlapping. A
  non-whitelisted IP triggers a kill immediately. A lookup failure (both services
  down) triggers a kill only after 2 failures in a row, so one network blip
  doesn't kill programs and lose unsaved work.

### Kill
- Match running process executable names against the list, case-insensitively,
  and kill the matches. Names are stored as typed. Adding `.exe` when it's missing
  is the builder's call.
- Entries match whole names by default. **Added 2026-12-08 (user request):** `*`
  patterns (`tele*` starts with, `*gram` ends with, `*telegram*` contains), tried
  on the name with and without `.exe`. A pattern needs at least 3 letters, and no
  entry may match a core Windows process (explorer, svchost, csrss, ...); this is
  checked when adding and again before every kill. Each entry has an enabled
  switch and a "children" option that also kills its process tree (a child must
  have started after its parent, since Windows reuses PIDs). The app never kills
  itself. Each row shows how many processes it would kill right now.
- A global **Protection** switch (saved, on by default): when off the app keeps
  checking and shows "Paused · ..." in grey, but never kills.
- The app runs without admin rights. A kill that fails (for example on an elevated
  process) is shown in the status line, not hidden.
- If the whitelist is empty, the app doesn't kill anything. The status shows
  "Add an IP to start watching". This is my call, so an empty first run doesn't
  kill everything.

### Adding a whitelist IP
- **"Add my current IP"** button: looks up the public IP and asks
  "Add 1.2.3.4 to the whitelist?" before adding it **(my call)**, so a click while
  the VPN is off doesn't silently whitelist the real IP.
- **Typing an IP (decided by the user):** the app looks up the current public IP
  and adds the typed IP only if the two match. Otherwise it shows "Your current IP
  is X, not Y" and adds nothing. This is the "resolve" step from the original
  request.
- **Exact IPs only (confirmed by the user):** each exit IP stays the same, so there
  are no ranges.
- Entries are validated as IPv4 or IPv6, and duplicates are ignored.

### UI
One window, two lists, and a status line:

```
┌ Kill Switch ───────────── ● VPN OK  (185.x.x.x) ┐
│ Whitelist IPs          │ Programs to kill        │
│  185.12.34.56     [x]  │  telegram.exe     [x]   │
│  [ type IP ][Add]      │  [ name.exe ][Add]      │
│  [Add my current IP]   │                         │
└──────────────────────────────────────────────────┘
```

- The status shows OK, VPN OFF, or lookup failed, plus the current IP, and the
  last kill (names and time).
- Closing the window hides it to the tray. The tray menu has Show and Quit. Slint
  has no tray support, so use the `tray-icon` crate.

### App lifecycle (my calls)
- It ships as a single portable exe with no console window and no installer.
- Only one copy can run. Launching it again just shows the window of the one
  already running.
- Quit from the tray stops protection. The status and the tray tooltip make it
  clear that the app is the protection.

### Storage
`%APPDATA%\vpn-killswitch\config.json` **(my call; next to the exe could be
unwritable)**, holding `{ "whitelist": [...], "programs": [...] }`.
It's saved on every change. A missing or corrupt file means empty lists, and a
corrupt file is renamed to `config.json.bad` rather than overwritten silently.

## Constraints
- Rust, Slint, Windows 11.
- The watcher runs on a background thread, not the UI thread. A slow lookup must
  never freeze the window.
- Idle RAM target: tens of MB. Prefer Slint's software renderer if it holds up.

## Left to the builder
- Crate choices for HTTP (a small blocking client with proxy support, such as
  `ureq`), process listing and killing (such as `sysinfo`), and the tray.
- Exact layout and styling.
- Unit tests at minimum for: `ProxyServer` string parsing, the whitelist decision
  (including fail-closed on lookup error and no kill on an empty whitelist), and
  case-insensitive process-name matching.
