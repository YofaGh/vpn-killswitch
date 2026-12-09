# Phase 3: Start at Login, Visible Tray Icon, Browse Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Settings switch that starts the app hidden at login, a one-time move of the tray icon out of the hidden area on Windows 11, and a Browse button that adds a program by picking its exe.

**Architecture:** Two new modules, `src/autostart.rs` (Run key / `.desktop` file) and `src/trayvis.rs` (NotifyIconSettings promotion). Each has pure, tested string and path helpers plus thin OS bodies. Browse lives in `src/main.rs` next to the existing add-program code, which it shares.

**Tech Stack:** Rust 2024, Slint 1.19.1, `winreg` 0.56, `windows-sys` 0.101 (add feature `Win32_UI_Controls_Dialogs`), no new crates.

**Spec:** `docs/superpowers/specs/2026-12-09-phase3-startup-tray-picker-design.md`

## Global Constraints

- No new crates. `windows-sys` gains only the `Win32_UI_Controls_Dialogs` feature.
- Run value name `VPN Kill Switch`, data `"<exe>" --hidden`, under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
- Linux autostart file `<config_base>/autostart/vpn-killswitch.desktop`, where `config_base` is the existing `config::config_base` (it already handles `XDG_CONFIG_HOME` / `HOME`).
- Switch label: "Start with Windows" on Windows, "Start at login" on Linux. Log lines: "<label> on" / "<label> off".
- The OS entry is the truth for the switch. There is no config field for it.
- New config field `tray_promoted: bool`, default `false`, `#[serde(default)]`.
- Tray log line: "Tray icon pinned to the taskbar". Browse accessible label: "Browse for a program".
- CI: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` on Windows and Linux. All OS-specific code sits behind `#[cfg]`, and the pure helpers compile and get tested on both.

## Review Focus

1. An exe path with spaces (`C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe`) → the Run value and the `Exec=` line keep it as one quoted argument (Task 1 tests `run_value_quotes_path`, `desktop_entry_quotes_exec`).
2. A portable copy moved after enabling → the next start rewrites the entry to the running exe (Task 1 test `needs_rewrite_only_for_other_exe`).
3. `ExecutablePath` stored with a known-folder GUID prefix and different letter case → still matches. A different exe with the same file name in another folder → no match (Task 2 test `matches_known_folder_and_case`).
4. A picked path whose file name fails `kill::validate`, or a duplicate in another case → same message or no-op as typing it (Task 3 test `picked_path_to_name`; the shared add function keeps the existing checks).
5. `--hidden` with no tray → window shown minimized, never invisible (Task 1, manual check; code reuses `TRAY_OK`).

---

### Task 1: Start at login

**Files:**
- Create: `src/autostart.rs`
- Modify: `src/main.rs` (`mod autostart`, `--hidden` handling in `main`, callback `set-autostart`, startup rewrite), `ui/app.slint` (switch under Updates), `README.md` (one line under Settings)

**Interfaces:**
- Produces: `autostart::run_value(exe: &Path) -> String`; `autostart::desktop_entry(exe: &Path) -> String`; `autostart::needs_rewrite(current: Option<&str>, exe: &Path) -> bool`; `autostart::current() -> Option<String>` (the stored command, or None); `autostart::enable(exe: &Path) -> Result<(), String>`; `autostart::disable() -> Result<(), String>`; `autostart::LABEL: &str`. Slint: `in-out property <bool> autostart; in property <string> autostart-label; callback set-autostart(bool);`.

- [ ] **Step 1: Write the failing tests** in `src/autostart.rs`:

```rust
#[test]
fn run_value_quotes_path() {
    let exe = Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe");
    assert_eq!(run_value(exe), r#""C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe" --hidden"#);
}
#[test]
fn desktop_entry_quotes_exec() {
    let text = desktop_entry(Path::new("/opt/my apps/VPNKillSwitch"));
    assert!(text.starts_with("[Desktop Entry]\n"));
    assert!(text.contains("\nType=Application\n"));
    assert!(text.contains("\nName=VPN Kill Switch\n"));
    assert!(text.contains("\nExec=\"/opt/my apps/VPNKillSwitch\" --hidden\n"));
    assert!(text.contains("\nX-GNOME-Autostart-enabled=true\n"));
}
#[test]
fn needs_rewrite_only_for_other_exe() {
    let exe = Path::new(r"C:\Apps\VPNKillSwitch.exe");
    assert!(!needs_rewrite(None, exe));
    assert!(!needs_rewrite(Some(&run_value(exe)), exe));
    assert!(needs_rewrite(Some(r#""C:\Old\VPNKillSwitch.exe" --hidden"#), exe));
}
```
On Linux `needs_rewrite` compares against the `Exec=` line the same way: `current()` returns the full `Exec=` value there, which equals `run_value(exe)`. So `run_value` is the command string on both OSes, and `desktop_entry` embeds it.

- [ ] **Step 2: Run** `cargo test autostart` — Expected: compile error (functions missing).

- [ ] **Step 3: Implement** the Interfaces.
  - Windows `current`/`enable`/`disable` use `winreg` on the Run key. Linux uses `config::config_base(|k| std::env::var_os(k)).join("autostart/vpn-killswitch.desktop")`: `enable` creates the folder and writes the file, `disable` removes it (missing counts as success), and `current` reads the `Exec=` line.
  - `LABEL` is `"Start with Windows"` / `"Start at login"`.
  - `main`:
    - `let hidden = args.iter().any(|a| a == "--hidden");`
    - Replace the final `ui.show()?` with: show unless `hidden && TRAY_OK`. When `hidden` and there's no tray, show and then `set_minimized(true)`.
    - Keep `blend_titlebar_soon` only on the shown path. If it must also run when the window is first shown later, check that `show_window` already handles it.
  - On start, after loading the config: if `needs_rewrite(current().as_deref(), &exe)`, call `enable(&exe)` and ignore errors. Then `ui.set_autostart(current().is_some())` and `ui.set_autostart_label(LABEL.into())`.
  - `on_set_autostart(on)`: call `enable`/`disable`. On `Err(e)`, `ui.set_autostart(!on)`, `ui.set_message(e)`, `log_event(&e)`. On `Ok`, log `"{LABEL} on"` / `"{LABEL} off"`.
  - Slint: a row in the Updates section with the same shape as "Check for updates automatically", placed above it.
  - README: one line under `## Settings`.

- [ ] **Step 4: Run** `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` → all clean.

- [ ] **Step 5: Manual check** with a test copy, throwaway `APPDATA` and `VKS_INSTANCE`:
  - Toggling the switch adds and removes the `VPN Kill Switch` value. Check with `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "VPN Kill Switch"`.
  - Starting with `--hidden` shows no window but does show the tray icon.
  - Remove the value afterwards: the test copy must not stay registered.

- [ ] **Step 6: Commit** — `git commit -m "feat(startup): start at login, hidden in the tray"`

---

### Task 2: Tray icon out of the hidden area, once

**Files:**
- Create: `src/trayvis.rs`
- Modify: `src/config.rs` (`tray_promoted`), `src/main.rs` (`mod trayvis`, start the promote thread after the tray is built)

**Interfaces:**
- Produces:
  - `trayvis::expand_known_folder(stored: &str, get: impl Fn(&str) -> Option<String>) -> String`
  - `trayvis::same_exe(stored: &str, exe: &Path, get: impl Fn(&str) -> Option<String>) -> bool`
  - `enum trayvis::Outcome { Promoted, AlreadyPromoted, Unsupported, NotYet }`
  - `trayvis::promote_once(exe: &Path) -> Outcome` (Windows only; it polls once a second for up to 15 s)
  - `config::Config.tray_promoted: bool`

- [ ] **Step 1: Write the failing tests.** In `src/trayvis.rs`:

```rust
fn env(k: &str) -> Option<String> {
    match k {
        "ProgramW6432" => Some(r"C:\Program Files".into()),
        "ProgramFiles(x86)" => Some(r"C:\Program Files (x86)".into()),
        "SystemRoot" => Some(r"C:\Windows".into()),
        _ => None,
    }
}
#[test]
fn expands_known_folders() {
    assert_eq!(expand_known_folder(r"{6D809377-6AF0-444B-8957-A3773F02200E}\VPN Kill Switch\VPNKillSwitch.exe", env), r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe");
    assert_eq!(expand_known_folder(r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\x.exe", env), r"C:\Program Files (x86)\x.exe");
    assert_eq!(expand_known_folder(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\x.exe", env), r"C:\Windows\System32\x.exe");
    assert_eq!(expand_known_folder(r"{F38BF404-1D43-42F2-9305-67DE0B28FC23}\x.exe", env), r"C:\Windows\x.exe");
    assert_eq!(expand_known_folder(r"D:\Apps\x.exe", env), r"D:\Apps\x.exe");
}
#[test]
fn matches_known_folder_and_case() {
    let exe = Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe");
    assert!(same_exe(r"{6d809377-6af0-444b-8957-a3773f02200e}\vpn kill switch\vpnkillswitch.exe", exe, env));
    assert!(same_exe(r"C:\PROGRAM FILES\VPN Kill Switch\VPNKillSwitch.exe", exe, env));
    assert!(!same_exe(r"D:\Other\VPNKillSwitch.exe", exe, env));
}
```
The GUID match is case-insensitive. `ProgramW6432` falls back to `ProgramFiles`.

In `src/config.rs`: `old_file_has_tray_not_promoted` loads `{"whitelist":[],"programs":[]}` and asserts `!cfg.tray_promoted`.

- [ ] **Step 2: Run** `cargo test trayvis` and `cargo test old_file_has_tray` — Expected: compile errors.

- [ ] **Step 3: Implement.**
  - `promote_once` (`#[cfg(windows)]`):
    - Open `HKCU\Control Panel\NotifyIconSettings`. If it's missing, return `Unsupported`.
    - Up to 15 times, one second apart: for each subkey, read `ExecutablePath`. On `same_exe`: if `IsPromoted` is 1, return `AlreadyPromoted`; otherwise write `IsPromoted = 1u32` (open the subkey with `KEY_READ | KEY_SET_VALUE`) and return `Promoted`. A write error returns `NotYet`.
    - If no subkey matched after 15 tries, return `NotYet`.
  - In `main`, Windows only: when `TRAY_OK` is set and `!cfg.tray_promoted`, spawn a thread that calls `promote_once(&exe)`. On `Promoted`, `AlreadyPromoted` or `Unsupported`, set `tray_promoted = true` and save through the existing `Shared` and `config::save` path, the same way other background updates persist. On `Promoted` only, also log "Tray icon pinned to the taskbar" via `upgrade_in_event_loop`. On `NotYet`, do nothing.
  - Add `tray_promoted` to `Config` and `Default`.

- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

- [ ] **Step 5: Manual check:**
  - Before running anything, record `IsPromoted` from the user's own install's subkey, if one exists, so it can be put back.
  - Then run a test copy. The test copy's exe path differs, so it gets its own subkey, and only that subkey is changed.
  - Confirm that subkey's `IsPromoted` becomes 1 and the log line appears.
  - Delete the test copy's subkey afterwards with `reg delete`, after showing its exact key name.

- [ ] **Step 6: Commit** — `git commit -m "feat(tray): move the tray icon out of the hidden area once"`

---

### Task 3: Browse for a program

**Files:**
- Modify: `Cargo.toml` (feature `Win32_UI_Controls_Dialogs`), `src/main.rs` (extract `add_program`, `picked_name`, `pick_program`, `can_browse`, callback `browse-program`), `ui/app.slint` (button, `can-browse`, `Icons.open`)

**Interfaces:**
- Produces:
  - `fn add_program(ui: &AppWindow, shared: &Shared, text: &str)`: the current `on_add_program` body, unchanged in behaviour.
  - `fn picked_name(path: &str) -> Option<String>`: trims a trailing newline and returns the file name.
  - `fn pick_program(ui: &AppWindow, then: impl FnOnce(AppWindow, Option<String>) + 'static)`: Windows runs the dialog synchronously; Linux uses a worker thread plus `upgrade_in_event_loop`, so `then` must be `Send` there.
  - `fn can_browse() -> bool`: always true on Windows; on Linux true when `zenity` or `kdialog` is on `PATH`.
  - Slint: `in property <bool> can-browse; callback browse-program();`.

- [ ] **Step 1: Write the failing test** in `src/main.rs` tests:

```rust
#[test]
fn picked_path_to_name() {
    assert_eq!(picked_name(r"C:\Program Files\Telegram Desktop\Telegram.exe").as_deref(), Some("Telegram.exe"));
    assert_eq!(picked_name("/opt/apps/firefox\n").as_deref(), Some("firefox"));
    assert_eq!(picked_name(""), None);
    assert_eq!(picked_name("\n"), None);
}
```
On Linux, `Path::file_name` doesn't split on `\`. Make the test pass on both OSes by splitting on both `\` and `/` (`rsplit(['\\', '/'])`) instead of using `Path`.

- [ ] **Step 2: Run** `cargo test picked_path` — Expected: compile error.

- [ ] **Step 3: Implement.**
  - Move the `on_add_program` body into `add_program`, and have `on_add_program` call it.
  - Windows dialog: `GetOpenFileNameW` with an `OPENFILENAMEW` holding:
    - `hwndOwner` from the window's raw handle, obtained the same way `titlebar.rs` does
    - filter `"Programs (*.exe)\0*.exe\0All files\0*.*\0\0"` as UTF-16
    - a buffer of 32768 u16
    - flags `OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR`
    - title "Choose a program"
  - Linux: try `zenity --file-selection --title=Choose a program`, else `kdialog --getopenfilename`. Treat a non-zero exit as `None`.
  - `on_browse_program`: `pick_program(&ui, |ui, path| if let Some(name) = path.and_then(|p| picked_name(&p)) { add_program(&ui, &shared, &name) })`.
  - Slint:
    - `Icons.open: "\u{E8E5}"` (OpenFile).
    - `if can-browse: IconButton { glyph: Icons.open; label: "Browse for a program"; outlined: true; size: 32px; clicked => { browse-program(); } }` between the program field and `+`, matching the `+` button's size and style.
    - Set `can-browse` from `can_browse()` at start.

- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

- [ ] **Step 5: Manual check** (screenshot): the button sits in line with `+`. Picking `C:\Windows\notepad.exe` in a test copy adds `notepad.exe`, with protection off and no other programs, in the throwaway config.

- [ ] **Step 6: Commit** — `git commit -m "feat(programs): browse for a program's exe"`

---

### Task 4: Release build

- [ ] Check that no copy of VPNKillSwitch is running (otherwise ask the user to quit it), then run `cargo build --release` → `Finished release`.
