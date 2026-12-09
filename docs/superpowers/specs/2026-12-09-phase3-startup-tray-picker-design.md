# Phase 3: start with login, visible tray icon, pick a program's file

Wishlist items #2, #3 and #4. Phase 4 (admin apps, revoke access) is separate.

## Why

- **#2 Start with login.** Protection is only useful if it's running. Today the user has to remember to open the app after every login.
- **#3 Visible tray icon.** The tray icon carries the status colour (green, red, amber, grey). In the hidden-icons area under `^` nobody sees it, so a dropped VPN goes unnoticed.
- **#4 Browse for a program.** A convenience feature: picking the exe saves typing its name. Matching stays by name, exactly as today.

## Goals

- A **Start with Windows** switch in Settings (labelled **Start at login** on Linux), off by default.
- When started at login the app opens **hidden in the tray**, with protection in whatever state the config says.
- On Windows 11 the tray icon puts itself on the taskbar **once**, the first time it can, and then respects where the user puts it.
- A **Browse** button next to the program field opens the system file picker. The picked file's name is added to the list.

## Non-goals

- No matching by full path. Picking `C:\Apps\Telegram.exe` adds `Telegram.exe`, which also matches any other `Telegram.exe`, the same as typing it.
- No tray promotion on Linux (no hidden area there) or Windows 10 (a different, binary storage format).
- No "Keep tray icon visible" setting.
- No start-minimized option for normal launches. Only login starts are hidden.

## Anti-goals

- The startup switch must never show "on" while nothing would start, or the other way round. The OS entry is the truth, not a config field.
- Once promoted, the app must never move the tray icon again, even if the user hides it.
- Browse must not freeze the protection loop. It runs on the UI thread, which is fine because checking and killing run on their own threads.

## Approaches (picked: A, A, A)

**File picker.** A, the pick: Win32 `GetOpenFileNameW` through `windows-sys` (add feature `Win32_UI_Controls_Dialogs`). On Linux, run `zenity --file-selection` or `kdialog --getopenfilename` on a worker thread and hide the button when neither is on `PATH`. No new crates. B, rejected: the `rfd` crate, which pulls in a second large Windows binding and on Linux needs a portal or GTK, which the app avoids.

**Start with login.** A, the pick: our own code. On Windows, a `REG_SZ` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` written with `winreg` (already a dependency). On Linux, a `.desktop` file in `~/.config/autostart`. B, rejected: the `auto-launch` crate, one more dependency for about 30 lines.

**Tray promotion.** A, the pick: set `IsPromoted = 1` (DWORD) on this app's own subkey of `HKCU\Control Panel\NotifyIconSettings`, once. B, rejected: show a "drag the icon to the taskbar" hint. That doesn't do what was asked.

## Design

### Start with login

- A new module `src/autostart.rs` with `is_enabled() -> bool`, `enable() -> Result<(), String>` and `disable() -> Result<(), String>`. Each OS gets its own `#[cfg]` body.
- **Windows:** value name `VPN Kill Switch`, data `"<current exe path>" --hidden`, with the path in quotes. `is_enabled` is true when the value exists. `disable` deletes it, and a missing value counts as success.
- **Linux:** the file `~/.config/autostart/vpn-killswitch.desktop` (use `$XDG_CONFIG_HOME` when set), containing `[Desktop Entry]`, `Type=Application`, `Name=VPN Kill Switch`, `Exec="<exe path>" --hidden` and `X-GNOME-Autostart-enabled=true`. `is_enabled` is true when the file exists.
- The string-building parts (Run value data, desktop file text) are pure functions with unit tests. Paths with spaces must survive.
- **UI:** a switch in Settings under Updates, labelled "Start with Windows" on Windows and "Start at login" on Linux (a Slint property set from Rust). On start, its state comes from `is_enabled()`. Toggling it calls `enable` or `disable`. If that fails, the switch goes back to its previous state, the message bar shows why, and the log gets a line. On success the log gets "Start with Windows on/off" (or "Start at login on/off").
- **Stale path:** a portable copy may be moved after enabling. On each start, if the entry is enabled and points to a different exe than the running one, rewrite it to the current exe. The running copy is the one the user is using.
- **`--hidden`:** `main` checks for it. With a working tray, the window is not shown at start (the event loop runs without a visible window, the same as close-to-tray today). Without a tray, the window is shown minimized, so it can always be found. A later second launch (single-instance signal) shows the window as it does today.

### Tray icon on the taskbar, once

- A new config field `tray_promoted: bool` (default `false`, `#[serde(default)]`), so old configs load.
- Windows only, and only while `tray_promoted` is false: after the tray icon is built, a background thread looks for this app's subkey under `HKCU\Control Panel\NotifyIconSettings` once a second for up to 15 seconds. Explorer creates the subkey shortly after the icon first appears.
- **Finding the subkey:** each subkey has an `ExecutablePath` string. Windows may write it with a known-folder GUID prefix instead of the drive path, e.g. `{6D809377-6AF0-444B-8957-A3773F02200E}\VPN Kill Switch\VPNKillSwitch.exe` for Program Files. Expand these prefixes before comparing: ProgramFiles `{6D809377-6AF0-444B-8957-A3773F02200E}`, ProgramFilesX86 `{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}`, System `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}`, Windows `{F38BF404-1D43-42F2-9305-67DE0B28FC23}`. Expand them with the matching environment variables (`ProgramW6432` (falling back to `ProgramFiles`), `ProgramFiles(x86)`, `SystemRoot\System32`, `SystemRoot`). Compare case-insensitively with the current exe path. The expand-and-compare step is a pure function with unit tests.
- **Found:** set `IsPromoted` to 1, set `tray_promoted = true` and save. Log "Tray icon pinned to the taskbar". If the subkey already has `IsPromoted` = 1, just mark it done.
- **`NotifyIconSettings` doesn't exist** (Windows 10): mark it done without writing anything, so it isn't tried on every start.
- **Not found within 15 s, or a registry error:** leave `tray_promoted` false and try again next start. Log nothing, because this is not something the user can act on.
- If Explorer doesn't pick up the change until it restarts, that's acceptable. The setting is permanent.

### Browse for a program

- A folder-style `IconButton` (Segoe Fluent Icons `\u{E8E5}` OpenFile, or the closest glyph) between the program field and `+`, with the accessible label "Browse for a program".
- **Windows:** `GetOpenFileNameW` with the main window as owner, filter `Programs (*.exe)` / `*.exe` plus `All files` / `*.*`, and flags `OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR`. Run it on the UI thread. The dialog is modal and the watcher threads keep running.
- **Linux:** spawn `zenity --file-selection --title=...`, or `kdialog --getopenfilename`, on a worker thread. Read the path from stdout. A non-zero exit means cancelled. Post the result back with `upgrade_in_event_loop`. Check for either tool once at start; if neither is found, the button is hidden (`can-browse` property).
- **Result:** take the file name only (`Path::file_name`) and send it through the same path as typing a name and pressing `+`: validate, skip duplicates (case-insensitive), log "Added program X". Cancel does nothing. Share this code instead of copying it: pull the body of `on_add_program` into a function both use.

## Left to the builder

- Exact glyph for the Browse button, if `\u{E8E5}` looks wrong next to `+`.
- Module layout for the tray-promotion code (its own module or inside `autostart.rs`).
- How the Linux tool check is done (`which`-style PATH scan or trying to spawn).

## Testing

- Unit tests: Run value data quoting; desktop file text; known-folder expansion and path comparison (GUID prefix, plain path, other case, a different exe that must not match); picked path → file name; `tray_promoted` defaults to false on an old config.
- Manual, on the user's machine: toggle the switch and check `HKCU\...\Run`; log out and in to confirm a hidden start; confirm the icon leaves the `^` area on first run and stays put after being dragged back; Browse adds a picked exe.
