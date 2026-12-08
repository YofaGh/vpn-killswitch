# Linux support — design

## Why
The user wants the same protection on Linux, on GNOME and KDE, Wayland and X11.

## Decisions (user)
- Support GNOME and KDE, Wayland and X11.
- Run through **XWayland** on Wayland (X11-only winit backend), so pin-on-top works
  everywhere. Cost: can look slightly soft on fractional scaling.

## Approach
Same app, platform edges behind `cfg`:

| Piece | Windows (today) | Linux |
|---|---|---|
| Settings | `%APPDATA%\vpn-killswitch` | `$XDG_CONFIG_HOME` or `~/.config/vpn-killswitch` |
| Clock for the log | `GetLocalTime` | `libc::localtime_r` |
| One copy | named event | abstract Unix socket named with the user id (second launch connects = "show") |
| System proxy | registry `ProxyServer` | env (`https_proxy`, `http_proxy`, `all_proxy`, any case) → GNOME `gsettings org.gnome.system.proxy` (mode manual) → KDE `~/.config/kioslaverc` (ProxyType=1) |
| Protected processes | Windows list | systemd, init, Xorg, Xwayland, gnome-shell, kwin_*, plasmashell, sddm, gdm, dbus-*, sshd, pipewire, … |
| Window border colour | DWM | no-op |
| Tray | tray-icon on UI thread | tray-icon `ksni` backend (D-Bus, no GTK), same code; a tray host is detected with `gdbus` |
| No tray available | — | close minimizes instead of hiding, so protection never runs invisibly |
| Slint backend | winit (default) | `backend-winit-x11` only → XWayland on Wayland |
| exe icon / subsystem | winresource, `windows_subsystem` | skipped |

Process names: sysinfo gives the 15-char kernel name on Linux; match against the full
executable name too (from the exe path), so `telegram-desktop` matches.
`.exe` stays optional in patterns, so one list works on both systems.

## Non-goals
- No native Wayland "always on top" (not possible for apps).
- No packaging (deb/rpm/Flatpak) yet: a plain binary in the release.

## Testing
- Pure parts (proxy parsing for all three sources, protected list, name matching) get unit tests that run on both platforms.
- Build, test and launch in WSL Ubuntu 24.04 (WSLg shows the window).
- CI: Ubuntu job (fmt/clippy/test/build); tag release adds the Linux binary.
- Not testable here: tray and proxy on real GNOME/KDE desktops — user checks.
