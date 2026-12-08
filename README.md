<p align="center">
  <img src="docs/banner.svg" alt="VPN Kill Switch: your VPN drops, your chosen apps stop" width="100%">
</p>

<p align="center">
  <a href="https://github.com/YofaGh/vpn-killswitch/actions/workflows/ci.yml"><img src="https://github.com/YofaGh/vpn-killswitch/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/YofaGh/vpn-killswitch/releases/latest"><img src="https://img.shields.io/github/v/release/YofaGh/vpn-killswitch?color=2e9d4d" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011-0078d4" alt="Windows 11">
  <img src="https://img.shields.io/badge/made%20with-Rust%20%2B%20Slint-dea584" alt="Rust and Slint">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/YofaGh/vpn-killswitch?color=blue" alt="Apache 2.0 license"></a>
</p>

A small Windows tray app that watches your public IP. When it isn't one of your VPN's exit IPs (the VPN dropped, the tunnel died, the proxy got switched off), it closes the programs you chose **before they keep talking on your real connection**.

It works with any VPN client, including v2rayN and Happ in TUN or system-proxy mode, because it checks the same thing you'd check on [ipleak.net](https://ipleak.net): the IP the world sees.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshot-light.png">
    <img src="docs/screenshot-dark.png" alt="The VPN Kill Switch window: status, whitelisted IPs, programs to kill, and a log" width="760">
  </picture>
</p>

## Features

- **Watches every 3 seconds** and kills matching programs right away when the IP isn't whitelisted. A program reopened while the VPN is down gets killed again.
- **Fails closed.** If the IP can't be checked twice in a row, that counts as "VPN off".
- **Patterns.** `telegram.exe` matches exactly; `tele*` starts with, `*gram` ends with, `*telegram*` contains. Case doesn't matter, and `.exe` is optional.
- **Whole process trees.** Tick *children* to also kill everything a program started.
- **Safe by design.** Patterns need at least 3 letters, nothing can match core Windows processes (Explorer, svchost, …), and the app never kills itself. Each row shows how many processes it would kill *right now*.
- **DNS leak check** (Settings, opt-in). Every 30 seconds it runs ipleak.net's DNS test the way Windows resolves names. If a DNS server belongs to a provider you didn't trust, that's a leak and the programs are killed. Trust your VPN's DNS providers with one click while the VPN is on; they're matched by network (AS number), so providers that rotate server IPs don't cause false alarms.
- **IPv6 leak check** (Settings, opt-in). The IP check is IPv4-only, so every 30 seconds the app also tries to reach `ipv6.ipleak.net` directly. If IPv6 works and comes from a different provider than your VPN's IPv4 exit, your real IPv6 is leaking and the programs are killed. No IPv6 at all counts as safe.
- **Protection switch** to pause killing while still watching, plus an on/off switch per program.
- **Log** of kills, VPN drops and reconnects, and your changes.
- **Pin on top**, a **settings page** with light, dark or auto theme, and a compact custom title bar.
- **Light on resources:** one small native exe, about 30 MB of RAM and near 0% CPU. No installer, no admin rights, no telemetry: the only network calls are the IP checks.

## Download

Get `VPNKillSwitch.exe` from the [latest release](https://github.com/YofaGh/vpn-killswitch/releases/latest) and run it. It's portable: put it anywhere.

> Windows SmartScreen may warn about an unsigned app. Choose **More info → Run anyway**, or build it yourself (below).

## Quick start

1. Turn your VPN on.
2. Click **My IP** and confirm. Repeat for each server you use.
3. Add the programs that must never run without the VPN, e.g. `telegram.exe` or `*torrent*`.
4. Optional: open **Settings** (gear) and turn on the **DNS leak** and **IPv6 leak** checks. For DNS, click **Trust current DNS** while the VPN is on.
5. Close the window. The app keeps protecting you from the tray; the tray icon is green, red, amber or grey like the status dot. **Quit** from the tray stops protection.

You can also type an IP. The app only accepts it when it's the IP you have right now, so a typo can't whitelist the wrong address.

## How it decides

| Situation | What happens |
|---|---|
| Your IP is whitelisted | 🟢 VPN OK, nothing is killed |
| Your IP isn't whitelisted | 🔴 VPN OFF, programs are killed immediately |
| One failed IP check | 🟡 Warning, checks again |
| Two failed checks in a row | 🔴 Treated as VPN off |
| Whitelist is empty | ⚪ Idle, never kills (so a fresh install can't kill anything) |
| DNS server from an untrusted provider | 🔴 DNS leak, programs are killed until a clean test |
| IPv6 works outside the VPN's provider | 🔴 IPv6 leak, programs are killed until a clean test |
| DNS or IPv6 test fails | 🟡 Warning only, never kills |
| Protection switched off | ⚪ "Paused": still shows the IP, never kills |

The IP is looked up over IPv4 at `ipv4.ipleak.net`, with `api.ipify.org` as a fallback. When Windows has a system proxy enabled (v2rayN's proxy mode), the check goes through that proxy, the same way your browser does.

**Limits worth knowing:** killing a process is not a firewall. A program can leak for up to about 3 seconds before it's closed. Programs running as administrator can't be killed unless you run this app as administrator too; the log shows "could not kill" when that happens.

## Settings

Saved to `%APPDATA%\vpn-killswitch\config.json` after every change. A damaged file is set aside as `config.json.bad` instead of being overwritten.

## Build from source

Needs [Rust](https://rustup.rs) (stable) on Windows.

```powershell
git clone https://github.com/YofaGh/vpn-killswitch
cd vpn-killswitch
cargo test
cargo build --release   # target\release\VPNKillSwitch.exe
```

## Releasing

Push a tag that starts with `v`:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

GitHub Actions runs the tests, builds `VPNKillSwitch.exe`, and publishes a release with the exe and its SHA-256 checksum. Every push and pull request also runs formatting, clippy, the tests, and a release build.

## License

[Apache License 2.0](LICENSE)
