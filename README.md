<p align="center">
  <img src="docs/banner.svg" alt="VPN Kill Switch: your VPN drops, your chosen apps stop" width="100%">
</p>

<p align="center">
  <a href="https://github.com/YofaGh/vpn-killswitch/actions/workflows/ci.yml"><img src="https://github.com/YofaGh/vpn-killswitch/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/YofaGh/vpn-killswitch/releases/latest"><img src="https://img.shields.io/github/v/release/YofaGh/vpn-killswitch?color=2e9d4d" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20%7C%20Linux-0078d4" alt="Windows 11 and Linux">
  <img src="https://img.shields.io/badge/made%20with-Rust%20%2B%20Slint-dea584" alt="Rust and Slint">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/YofaGh/vpn-killswitch?color=blue" alt="Apache 2.0 license"></a>
</p>

A small tray app for Windows and Linux that watches your public IP. When it isn't one of your VPN's exit IPs (the VPN dropped, the tunnel died, the proxy got switched off), it closes the programs you chose **before they keep talking on your real connection**.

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
- **Whole process trees.** Tick *children* to also kill everything a program started. On Windows that includes processes Windows starts for the app, like the COM Surrogate behind its Explorer menu.
- **Safe by design.** Patterns need at least 3 letters, nothing can match core system processes (Explorer, svchost, systemd, gnome-shell, plasmashell, …), and the app never kills itself. Each row shows how many processes it would kill *right now*.
- **DNS leak check** (Settings, opt-in). Every 30 seconds it runs ipleak.net's DNS test the way your system resolves names. If a DNS server belongs to a provider you didn't trust, that's a leak and the programs are killed. Trust your VPN's DNS providers with one click while the VPN is on; they're matched by network (AS number), so providers that rotate server IPs don't cause false alarms.
- **IPv6 leak check** (Settings, opt-in). The IP check is IPv4-only, so every 30 seconds the app also tries to reach `ipv6.ipleak.net` directly. If IPv6 works and comes from a different provider than your VPN's IPv4 exit, your real IPv6 is leaking and the programs are killed. No IPv6 at all counts as safe.
- **Protection switch** to pause killing while still watching, plus an on/off switch per program.
- **Log** of kills, VPN drops and reconnects, and your changes.
- **Notification** when the VPN drops (a Windows notification; `notify-send` on Linux). Turn it off per app in the system's notification settings.
- **Pin on top**, a **settings page** with light, dark or auto theme, and a compact custom title bar.
- **Light on resources:** one small native exe, about 30 MB of RAM and near 0% CPU. No admin rights needed to run it (an MSI installer and the admin helper are optional), and no telemetry. The network calls are the IP checks and a daily update check and download from GitHub, which you can turn off.

## Install

Everything is on the [latest release](https://github.com/YofaGh/vpn-killswitch/releases/latest) page. Every file there has a `.sha256` checksum next to it.

### Windows

Pick one:

- **Installer:** download and run `VPNKillSwitch.msi`. It installs to Program Files and adds a Start menu entry. It asks for admin rights once, to install; the app itself runs without them. The app updates itself (see Settings below), or run a newer MSI by hand. Uninstall from **Settings → Apps**.
- **One command, no admin rights:** in PowerShell, run

  ```powershell
  irm https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.ps1 | iex
  ```

  It puts the app in `%LOCALAPPDATA%\Programs\VPNKillSwitch`, checks its checksum, and adds a Start menu shortcut. Run it again to update. To uninstall:

  ```powershell
  & ([scriptblock]::Create((irm https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.ps1))) -Uninstall
  ```

- **Portable:** download `VPNKillSwitch.exe` and run it from anywhere.

SmartScreen may warn about an unsigned app: choose **More info → Run anyway**, or build it yourself (below).

### Linux

x86-64, on GNOME or KDE, X11 or Wayland. Pick one:

- **One command, no root:**

  ```sh
  curl -fsSL https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.sh | sh
  ```

  It puts the app in `~/.local/bin/vpn-killswitch`, checks its checksum, and adds it to your app menu. Run it again to update. To uninstall:

  ```sh
  curl -fsSL https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.sh | sh -s -- --uninstall
  ```

- **Portable:** download `VPNKillSwitch`, then `chmod +x VPNKillSwitch` and run it.

Uninstalling never deletes your settings.

#### Linux notes

- **Tray.** KDE shows the tray icon as is. GNOME needs the AppIndicator extension (Ubuntu has it on by default). Without a tray, closing the window minimizes it instead of hiding it, so protection never runs out of sight.
- **Wayland** desktops run the window through XWayland, so **pin on top** works everywhere. On fractional scaling it can look slightly soft.
- **Proxy.** The check follows `https_proxy`, `http_proxy` and `all_proxy`, then GNOME's manual proxy, then KDE's.
- **Process names.** Use the name you see in `ps` or the system monitor, e.g. `telegram-desktop`. Patterns and `.exe` work the same, so one list fits both systems.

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

The IP is looked up over IPv4 at `ipv4.ipleak.net`, with `api.ipify.org` as a fallback. When the system has a proxy set (v2rayN's proxy mode, or a manual proxy on Linux), the check goes through that proxy, the same way your browser does.

**Limits worth knowing:** killing a process is not a firewall. A program can leak for up to about 3 seconds before it's closed. Programs running as administrator can't be killed by the app alone; the log shows "could not kill" when that happens.

**Admin helper (Windows):** to kill those programs, install the admin helper from **Settings → Admin helper** (the app also offers it the first time a kill fails). It is a small Windows service that asks for admin rights once, at install, and then kills only the programs on your list, never system processes. **Remove** in the same place uninstalls it, and uninstalling the MSI removes it too.

## Settings

Saved to `%APPDATA%\vpn-killswitch\config.json` on Windows, or `~/.config/vpn-killswitch/config.json` on Linux, after every change. A damaged file is set aside as `config.json.bad` instead of being overwritten.

**Start with Windows** (**Start at login** on Linux) starts the app at login, hidden in the tray. It adds a `VPN Kill Switch` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, or `~/.config/autostart/vpn-killswitch.desktop` on Linux.

### Updates

The app checks `https://api.github.com/repos/YofaGh/vpn-killswitch/releases/latest` 5 seconds after it starts, then every 24 hours, through the system proxy like the IP checks. Turn this off in **Settings → Updates** ("Check for updates automatically"). The **Check for updates** button there works either way.

A newer release is downloaded in the background and checked against its `.sha256`. Then a bar asks **Install now** or **Later**. Install now closes the app for a few seconds and starts the new version. Programs are not protected during that time. MSI installs update through the MSI, with one Windows admin prompt. Script installs and portable copies replace the exe in place.

Copies you built yourself (without the release workflow) only show "Version X is available" with a link to the releases page. They never replace themselves.

## Build from source

Needs [Rust](https://rustup.rs) (stable). On Linux also install the fontconfig headers, e.g. `sudo apt install libfontconfig1-dev pkg-config` on Ubuntu or Debian.

```powershell
git clone https://github.com/YofaGh/vpn-killswitch
cd vpn-killswitch
cargo test
cargo build --release   # target/release/VPNKillSwitch(.exe)
```

## Releasing

1. Set the new `version` in `Cargo.toml` and commit.
2. Push a tag `v` plus that version:

   ```powershell
   git tag v0.2.0
   git push origin v0.2.0
   ```

GitHub Actions checks that the tag matches `Cargo.toml`, runs the tests, and publishes one release with:

- `VPNKillSwitch.exe` (portable) and `VPNKillSwitch.msi` (installer) for Windows
- `VPNKillSwitch` for Linux
- `install.ps1`, `install.sh` and the icon they use
- a `.sha256` checksum for each build

The workflow builds with `VKS_OFFICIAL=1`. Only those builds can update themselves.

Every push and pull request also runs formatting, clippy, the tests, and a release build on both systems, plus the MSI on Windows. To build the MSI yourself, install [WiX Toolset v3](https://github.com/wixtoolset/wix3/releases) and run `installer\build-msi.ps1` after `cargo build --release`.

## License

[Apache License 2.0](LICENSE)

Country flags come from [flagcdn.com](https://flagcdn.com) (Flagpedia), public domain.
