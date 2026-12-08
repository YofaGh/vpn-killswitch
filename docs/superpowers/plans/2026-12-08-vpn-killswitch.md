# VPN Kill Switch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Windows tray app (Rust and Slint) that checks the public IP every 3 s and kills the listed programs when that IP isn't on the whitelist of VPN exit IPs.

**Architecture:** There's one binary crate. The pure logic lives in small modules that can each be tested: config, proxy parsing, lookup body parsing, the decision state machine, and process-name matching. `main.rs` wires them up: a Slint window, a background watcher thread that pushes status to the UI with `slint::invoke_from_event_loop`, and a tray icon.

**Tech Stack:** Rust 1.100 (stable MSVC), `slint` 1.x (winit backend + software renderer), `tray-icon`, `ureq` 3 (blocking HTTP with proxy support), `sysinfo`, `winreg`, `serde`/`serde_json`, `windows-sys` (FindWindowW/ShowWindow).

**Spec:** `docs/superpowers/specs/2026-12-08-vpn-killswitch-design.md`

## Global Constraints

- Windows 11 only. Build a single portable exe, with `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` so no console appears.
- Check interval: 3 s, measured from the end of one check to the start of the next. Checks never overlap.
- Lookup: primary `https://ipleak.net/json/` (the `ip` field), fallback `https://api.ipify.org` (plain text body). Each request has a 3 s timeout. A lookup fails only if both requests fail.
- A non-whitelisted IP triggers a kill right away. Lookup failure triggers a kill only on the 2nd consecutive failure, and on every failure after that.
- An empty whitelist means never kill. The status reads `Add an IP to start watching`.
- Whitelist comparison is exact `IpAddr` equality. There are no ranges.
- Config lives at `%APPDATA%\vpn-killswitch\config.json` with shape `{ "whitelist": [...], "programs": [...] }`. It's saved on every change. A corrupt file is renamed to `config.json.bad`.
- The app runs without admin rights. A kill that fails is shown in the status line.
- Window title: `VPN Kill Switch`. Closing the window hides it. Tray Quit exits.
- Prefer Slint's software renderer, for low idle RAM.

## Review Focus

1. **`ProxyServer` formats** v2rayN or the user may produce: `127.0.0.1:10809`, `http=127.0.0.1:10809;https=127.0.0.1:10809`, `socks=127.0.0.1:10808`, with surrounding spaces. Each should give a usable proxy URL. `ProxyEnable=1` with an empty `ProxyServer` should go direct. Tests are in Task 2.
2. **IPv6 written differently** (`2001:DB8::1` vs `2001:db8::1`), and entries with surrounding spaces, should still match. Comparing parsed `IpAddr` values handles this. Tests are in Task 4.
3. **A program name typed without `.exe` or in different case** (`Telegram`, `TELEGRAM.EXE`) should match `telegram.exe`. Tests are in Task 5.
4. **A corrupt or missing config, or a missing `%APPDATA%\vpn-killswitch` folder**, should not crash or lose data silently. Tests are in Task 1.
5. **A failure, then a success, then a failure** should not kill, because the failure counter resets on any successful lookup. Tests are in Task 4.

---

### Task 1: Scaffold the crate and the config module

**Files:**
- Create: `Cargo.toml`, `build.rs`, `src/main.rs` (stub `fn main() {}` plus `mod` lines), `src/config.rs`, `.gitignore` (`/target`)

**Interfaces:**
- Produces:
  - `#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Debug)] pub struct Config { pub whitelist: Vec<String>, pub programs: Vec<String> }`
  - `pub fn config_path() -> PathBuf`, which gives `%APPDATA%\vpn-killswitch\config.json`
  - `pub fn load(path: &Path) -> Config`. A missing file gives the default. A corrupt file is renamed to `<path>.bad` and the default is returned.
  - `pub fn save(path: &Path, cfg: &Config) -> std::io::Result<()>`. It creates the parent dir, writes `<path>.tmp`, then renames it over `path`.

- [ ] **Step 1:** `git init`, then `cargo init --name vpn-killswitch`. Add the dependencies: `slint = { version = "1", default-features = false, features = ["std", "compat-1-2", "backend-winit", "renderer-software"] }`, `tray-icon`, `ureq` 3, `sysinfo`, `winreg`, `serde` (derive), `serde_json`, `windows-sys` (features `Win32_UI_WindowsAndMessaging`, `Win32_Foundation`), and build-dependency `slint-build = "1"`. Use `dev-dependency tempfile`. Have `build.rs` call `slint_build::compile("ui/app.slint")`. Create a placeholder `ui/app.slint` with `export component AppWindow inherits Window { title: "VPN Kill Switch"; }`.
- [ ] **Step 2: Write the failing tests** in `src/config.rs` (`#[cfg(test)]`, using `tempfile::tempdir()`):
  - `load_missing_returns_default`: `load(dir/"config.json") == Config::default()`
  - `save_then_load_roundtrip`: save `Config{whitelist:vec!["1.2.3.4".into()], programs:vec!["telegram.exe".into()]}` to `dir/"sub"/"config.json"` (the parent doesn't exist yet), then load it. It should be equal.
  - `corrupt_file_renamed_to_bad`: write `"{not json"`, then `load` returns the default, `config.json.bad` exists with content `"{not json"`, and `config.json` no longer exists.
- [ ] **Step 3:** Run `cargo test config`. Expected: FAIL (the functions aren't defined).
- [ ] **Step 4:** Implement the three functions as specified in the Interfaces block.
- [ ] **Step 5:** Run `cargo test config`. Expected: 3 passed.
- [ ] **Step 6:** Commit: `git add -A; git commit -m "feat: scaffold crate and config load/save"`

### Task 2: Read the system proxy

**Files:**
- Create: `src/proxy.rs`

**Interfaces:**
- Produces:
  - `pub fn parse_proxy_server(raw: &str) -> Option<String>` returns a proxy URL for ureq. Prefer the `https=` entry, then `http=` (both as `http://host:port`), then `socks=` (as `socks5://host:port`). A plain value without `=` becomes `http://<value>`. Empty or whitespace gives `None`.
  - `pub fn system_proxy() -> Option<String>` reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`. It returns `None` unless `ProxyEnable` (DWORD) is 1, otherwise `parse_proxy_server(ProxyServer)`. A missing value gives `None`.

- [ ] **Step 1: Write the failing tests**, named `parse_*`:
  - `"127.0.0.1:10809"` gives `Some("http://127.0.0.1:10809")`
  - `"http=127.0.0.1:1;https=127.0.0.1:2"` gives `Some("http://127.0.0.1:2")`
  - `"http=127.0.0.1:1"` gives `Some("http://127.0.0.1:1")`
  - `"socks=127.0.0.1:10808"` gives `Some("socks5://127.0.0.1:10808")`
  - `"  127.0.0.1:10809  "` gives `Some("http://127.0.0.1:10809")`
  - `""` and `"   "` give `None`
- [ ] **Step 2:** Run `cargo test proxy`. Expected: FAIL.
- [ ] **Step 3:** Implement both functions. `system_proxy` uses `winreg::RegKey::predef(HKEY_CURRENT_USER)` and isn't unit-tested.
- [ ] **Step 4:** Run `cargo test proxy`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: read Windows system proxy`

### Task 3: Public IP lookup

**Files:**
- Create: `src/lookup.rs`

**Interfaces:**
- Produces:
  - `pub fn parse_ipleak(body: &str) -> Option<IpAddr>`, which reads the JSON `ip` field
  - `pub fn parse_ipify(body: &str) -> Option<IpAddr>`, which parses the trimmed body
  - `pub fn public_ip(proxy: Option<&str>) -> Result<IpAddr, String>`. It tries ipleak first, then ipify, each with a 3 s global timeout, through `proxy` when it's `Some`. On `Err` it carries a short reason (the last error).

- [ ] **Step 1: Write the failing tests:**
  - `parse_ipleak(r#"{"ip":"185.12.34.56","country_code":"DE"}"#) == Some("185.12.34.56".parse().unwrap())`
  - `parse_ipleak("<html>") == None`, and `parse_ipleak(r#"{"ip":"nope"}"#) == None`
  - `parse_ipify("2001:db8::1\n") == Some("2001:db8::1".parse().unwrap())`
  - `parse_ipify("") == None`
- [ ] **Step 2:** Run `cargo test lookup`. Expected: FAIL.
- [ ] **Step 3:** Implement. Build a `ureq::Agent` per call with `timeout_global(Some(3s))` and `proxy(Proxy::new(url).ok())`. An invalid proxy URL makes the call fail, which is fail-closed. Treat a non-2xx response or an unparseable body as a failure for that service.
- [ ] **Step 4:** Run `cargo test lookup`. Expected: pass. Then do a manual smoke test by adding a temporary `#[ignore]` test, `live_lookup`, that prints `public_ip(proxy::system_proxy().as_deref())`. Run it with `cargo test live_lookup -- --ignored --nocapture`. Expected: your current IP, the same one ipleak.net shows.
- [ ] **Step 5:** Commit: `feat: public IP lookup with fallback`

### Task 4: The decision state machine and typed-IP check

**Files:**
- Create: `src/decide.rs`

**Interfaces:**
- Consumes: none (it takes plain values).
- Produces:
  - `pub fn parse_whitelist(entries: &[String]) -> Vec<IpAddr>`, which trims each entry and skips any that don't parse
  - `#[derive(Debug, PartialEq)] pub enum Verdict { Idle, Ok(IpAddr), Kill(String) /* reason shown to user */, Warn(String) /* first lookup failure */ }`
  - `#[derive(Default)] pub struct Decider { fails: u32 }` with `pub fn step(&mut self, whitelist: &[IpAddr], lookup: Result<IpAddr, String>) -> Verdict`
  - `pub fn check_typed_ip(typed: &str, current: Result<IpAddr, String>) -> Result<IpAddr, String>`

`step` rules, in order:
1. The whitelist is empty: reset `fails` and return `Idle`.
2. `Ok(ip)`: reset `fails`. If `ip` is in the whitelist, return `Ok(ip)`. Otherwise return `Kill(format!("IP {ip} not in whitelist"))`.
3. `Err(e)`: increment `fails`. If `fails >= 2`, return `Kill(format!("IP lookup failed: {e}"))`. Otherwise return `Warn(format!("IP lookup failed, retrying: {e}"))`.

`check_typed_ip` messages (exact copy):
- The text doesn't parse: `Err("Not a valid IP address")`
- The lookup fails: `Err(format!("Could not check your current IP: {e}"))`
- The IPs differ: `Err(format!("Your current IP is {cur}, not {typed}"))`
- They match: `Ok(ip)`

- [ ] **Step 1: Write the failing tests:**
  - `empty_whitelist_is_idle`: `step(&[], Err(..)) == Idle`, called twice, and still `Idle`
  - `whitelisted_ip_ok` and `other_ip_kills_immediately`
  - `ipv6_case_insensitive`: whitelist `parse_whitelist(&[" 2001:DB8::1 ".into()])`, lookup `"2001:db8::1"`, gives `Ok`
  - `one_failure_warns_two_kill`: `Err` gives `Warn`, then `Err` gives `Kill`, then `Err` gives `Kill`
  - `success_resets_failures`: `Err` gives `Warn`, `Ok(white)` gives `Ok`, `Err` gives `Warn` (not `Kill`)
  - `typed_ip_*`: invalid text, lookup error, mismatch, and match, each asserting the exact strings above
- [ ] **Step 2:** Run `cargo test decide`. Expected: FAIL.
- [ ] **Step 3:** Implement the rules above.
- [ ] **Step 4:** Run `cargo test decide`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: watcher decision logic`

### Task 5: Process matching and kill

**Files:**
- Create: `src/kill.rs`

**Interfaces:**
- Produces:
  - `pub fn name_matches(process_name: &str, entry: &str) -> bool` compares case-insensitively and trims `entry`. It also matches when `entry` has no `.exe` and `process_name == entry + ".exe"`. An empty entry never matches.
  - `#[derive(Default, Debug)] pub struct KillReport { pub killed: Vec<String>, pub failed: Vec<String> }`
  - `pub fn kill_matching(sys: &mut sysinfo::System, programs: &[String]) -> KillReport`. It refreshes processes, calls `kill()` on every match, and puts the process name into `killed` or `failed` based on the return value.

- [ ] **Step 1: Write the failing tests:** `name_matches("Telegram.exe", "telegram.exe")`, `("telegram.exe", "Telegram")`, `("telegram.exe", " TELEGRAM.EXE ")` are true. `("telegram.exe", "tele")`, `("telegram.exe", "")`, `("notepad.exe", "telegram")` are false.
- [ ] **Step 2:** Run `cargo test kill`. Expected: FAIL.
- [ ] **Step 3:** Implement. `kill_matching` isn't unit-tested, because it kills real processes.
- [ ] **Step 4:** Run `cargo test kill`. Expected: pass.
- [ ] **Step 5:** Commit: `feat: process name matching and kill`

### Task 6: Window and watcher wiring

**Files:**
- Modify: `ui/app.slint`, `src/main.rs`

**Interfaces:**
- Consumes: everything from Tasks 1–5.
- Produces (`AppWindow` in `ui/app.slint`):
  - `in property <[string]> whitelist; in property <[string]> programs;`
  - `in property <string> status-text; in property <string> status-kind;`, where kind is one of `"ok" | "off" | "idle" | "warn"`, coloured green, red, grey, and amber
  - `in property <string> message;` holds feedback from add actions, such as the `check_typed_ip` errors
  - `in property <string> pending-ip;`. When it's non-empty, a row shows `Add {pending-ip} to the whitelist?  [Yes] [No]`.
  - callbacks: `add-ip(string)`, `add-current-ip()`, `confirm-add()`, `cancel-add()`, `remove-ip(int)`, `add-program(string)`, `remove-program(int)`

Layout follows the spec sketch: a status line at the top, then two columns (Whitelist IPs | Programs to kill), each with a list and `[x]` remove buttons, a text input plus Add, and an `Add my current IP` button under the whitelist. Use std-widgets (`LineEdit`, `Button`, `ListView`).

Wiring in `main.rs`:
- `Arc<Mutex<Config>>`, loaded with `config::load(&config_path())`. Every mutation calls `save`, then pushes both lists to the window. A save error goes into `message` as `Could not save settings: {e}`.
- Watcher thread: `loop { let (wl, progs) = snapshot; let v = decider.step(&parse_whitelist(&wl), public_ip(system_proxy().as_deref())); if Kill → kill_matching; push status via invoke_from_event_loop; sleep(3s) }`.
- Status text:
  - `Idle` gives `Add an IP to start watching`
  - `Ok(ip)` gives `VPN OK ({ip})`
  - `Warn(r)` gives `r`
  - `Kill(r)` gives `VPN OFF: {r}`. If the report is non-empty, it appends ` · killed: a, b` and, for failures, ` · could not kill: c`, plus the time as `HH:MM:SS`. Get the local time from `windows-sys` `GetLocalTime` (add feature `Win32_System_SystemInformation`). Don't add a time crate.
- `add-ip(s)` and `add-current-ip()` run the lookup on a spawned thread, never the UI thread. `add-ip` uses `check_typed_ip`. `add-current-ip` sets `pending-ip` on success, and `confirm-add` adds it. Ignore duplicates, comparing parsed `IpAddr`.
- `add-program(s)` trims the name, ignores empty input, and ignores case-insensitive duplicates.

- [ ] **Step 1:** Build the UI and the wiring, then run `cargo build`. Expected: it compiles with no warnings from our code.
- [ ] **Step 2:** Run `cargo test`. Expected: all earlier tests still pass.
- [ ] **Step 3: Manual check** with `cargo run`:
  - With an empty whitelist, the status shows `Add an IP to start watching`.
  - Type a wrong IP (`1.1.1.1`): you see the message `Your current IP is X, not 1.1.1.1`.
  - Click `Add my current IP`, then Yes: the IP appears and the status turns `VPN OK`.
  - Add `notepad.exe`, open Notepad, then remove the whitelist IP: Notepad is killed within about 3 s and the status shows `killed: notepad.exe`.
  - Restart the app: both lists persist.
- [ ] **Step 4:** Commit: `feat: Slint window and watcher wiring`

### Task 7: Tray, single instance, release build

**Files:**
- Modify: `src/main.rs`

**Interfaces:**
- Consumes: `AppWindow` from Task 6.

- [ ] **Step 1: Single instance.** At the start of `main`, call `CreateMutexW(null, 0, "Local\\vpn-killswitch")`. If `GetLastError() == ERROR_ALREADY_EXISTS`, find the window with `FindWindowW(null, "VPN Kill Switch")`, call `ShowWindow(h, SW_SHOW)` and `SetForegroundWindow(h)`, then return.
- [ ] **Step 2: Tray.** Use `tray_icon::TrayIconBuilder` with a generated 16×16 RGBA icon (solid colour, via `Icon::from_rgba`), tooltip `VPN Kill Switch: protecting`, and a menu with `Show` and `Quit`. Handle `MenuEvent::set_event_handler` and `TrayIconEvent::set_event_handler` (a double-click shows the window) by forwarding to the UI thread with `slint::invoke_from_event_loop`. Show calls `window.show()`. Quit calls `slint::quit_event_loop()`. Build the tray after the window, on the main thread.
- [ ] **Step 3: Keep running when hidden.** Run with `slint::run_event_loop_until_quit()` instead of `window.run()`. Closing the window only hides it, which is Slint's default `CloseRequestResponse::HideWindow`.
- [ ] **Step 4:** Run `cargo build --release`. Expected: `target\release\vpn-killswitch.exe`.
- [ ] **Step 5: Manual check:**
  - Launch the exe: there's no console, and the tray icon appears.
  - Close the window: the tray icon remains, and the Notepad kill from Task 6 still works.
  - Launch the exe again: the existing window comes to the front and no second tray icon appears.
  - Tray Quit exits the process.
  - Task Manager shows idle RAM in the tens of MB and CPU at about 0% between checks. Record the numbers in the commit message.
- [ ] **Step 6:** Commit: `feat: tray icon, single instance, release build`
