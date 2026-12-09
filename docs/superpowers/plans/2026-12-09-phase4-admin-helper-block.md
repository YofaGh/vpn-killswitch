# Phase 4: admin helper and Block Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per-program Kill/Block, with a once-installed admin helper service that kills elevated programs and manages firewall block rules, without prompts.

**Architecture:**
- Pure decision code gets unit tests: rule commands, path and kill checks, the protocol, and the lift gate.
- Windows-only glue (the service, the named pipe, netsh, elevation) is thin and checked by hand.
- The helper is the same exe started with `--helper`, running from `%ProgramData%\VPN Kill Switch\helper\`. The app talks to it in JSON lines over `\\.\pipe\VPNKillSwitchHelper`.

**Tech Stack:** Rust 2024, Slint 1.19, `windows-sys` 0.101, `serde_json`, sysinfo, and `netsh advfirewall`.

**Spec:** docs/superpowers/specs/2026-12-09-phase4-admin-helper-block-design.md

## Global Constraints

- **No new crates.** Add `windows-sys` features only.
- **Windows only:** Block, the helper and its UI. Linux builds compile and lint clean, with the Kill/Block control and Helper row hidden (`#[cfg(windows)]`, Slint `in property <bool>` flags).
- **Names:**
  - Service `VPNKillSwitchHelper`, display name "VPN Kill Switch helper", running as LocalSystem, auto start, restart on failure.
  - Pipe `\\.\pipe\VPNKillSwitchHelper`.
  - Firewall rule name `VPN Kill Switch block`, for both `dir=out` and `dir=in`.
  - Helper exe path `%ProgramData%\VPN Kill Switch\helper\VPNKillSwitch.exe`.
  - Command-line flags `--helper`, `--install-helper`, `--remove-helper`.
- **Defaults and copy:**
  - Protocol version `1`. `Action::Kill` is the default.
  - Helper explanation: "Kills programs that run as admin and blocks internet access, without asking each time".
- **Lift gate:** lift blocks only when `!protection`, or when the IP verdict is `Ok` and no leak verdict is `Leak`. Never on `Warn` or `Idle`.
- **Never blocked:** a path under `%SystemRoot%`, `msedgewebview2.exe`, or any name on `kill::PROTECTED`. Each skip logs "Not blocking {name}: shared by the system".
- **The helper's Kill:** only a process in the client's session, not owned by SYSTEM, LocalService or NetworkService, whose name matches one of the request's `names`, where every name passes `kill::validate`.
- **CI:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, tests, on Windows and Linux.

## Review Focus

1. A program path with spaces or unicode → one rule per direction, and Unblock removes it. Pinned by `rule_args_keep_spaces`.
2. The VPN flaps (`Warn` between `Kill` and `Ok`) → rules stay in place until the status is green. Pinned by `lift_only_on_green_or_off`.
3. A Block program whose child is `cmd.exe` or a WebView2 process → the child is skipped and logged, and its parent is still blocked. Pinned by `block_paths_skip_shared`.
4. The helper is unreachable mid-run (the service stopped or was removed) → a Block program falls back to Kill, and the log says why. Pinned by `block_falls_back_to_kill`.
5. A request asks to kill `lsass.exe`, or carries the name `*` → refused. Pinned by `helper_refuses_protected_kill`.

---

### Task 1: Kill/Block in the config, and exe paths in the snapshot

**Files:**
- Modify: `src/config.rs` (`Program`, `Config`, tests)
- Modify: `src/kill.rs` (`Proc`, `snapshot`, tests)

**Interfaces:**
- Produces:
  - `config::Action { Kill, Block }`, with `#[derive(Default, Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]` and `#[default] Kill`.
  - `Program.action: Action`, with `#[serde(default)]`.
  - `Config.helper_offer_dismissed: bool`.
  - `kill::Proc.exe: Option<std::path::PathBuf>`.

- [ ] **Step 1: Write the failing tests** in `config.rs`:
  - `old_program_is_kill`: loading `{"name":"a.exe","enabled":true,"children":false}` gives `action == Action::Kill`.
  - Extend `save_then_load_roundtrip` with one program set to `action: Action::Block` and `helper_offer_dismissed: true`.
- [ ] **Step 2:** Run `cargo test config`. Expected: compile errors for `Action` and `helper_offer_dismissed`.
- [ ] **Step 3: Implement.**
  - Add the enum and the fields. `Program::new` uses `Action::Kill`.
  - `snapshot` fills `exe` from `p.exe().map(Path::to_path_buf)`. On Windows, add `.with_exe(UpdateKind::OnlyIfNotSet)` to the refresh kind.
  - Fix every `Proc { .. }` literal in the tests with `exe: None`.
- [ ] **Step 4:** Run `cargo test`. Expected: all pass.
- [ ] **Step 5:** Commit `feat(config): per-program kill or block`.

### Task 2: Firewall rules and the block filter (pure, plus netsh)

**Files:**
- Create: `src/firewall.rs` (`mod firewall;` in main, `#[cfg(any(windows, test))]`)

**Interfaces:**
- Produces:
  - `pub const RULE: &str = "VPN Kill Switch block";`
  - `pub fn add_args(path: &Path, dir: &str) -> Vec<String>`: the netsh argument list for one rule.
  - `pub fn delete_args() -> Vec<String>`
  - `pub fn shared_reason(path: &Path, system_root: &Path) -> Option<&'static str>`: `Some("shared by the system")` when the path is blocked from blocking.
  - `pub fn check_block_path(path: &Path, system_root: &Path, exists: impl Fn(&Path) -> bool) -> Result<(), String>`: the path must be absolute, end in `.exe` (any case) and exist, and `shared_reason` must be `None`.
  - Windows: `pub fn block(path: &Path) -> Result<(), String>`, `pub fn unblock_all() -> Result<(), String>`, `pub fn blocked() -> Result<Vec<PathBuf>, String>`. These run `netsh` with `CREATE_NO_WINDOW`. `blocked` parses `netsh advfirewall firewall show rule name="VPN Kill Switch block" verbose` and collects the `Program:` lines, deduplicated. "No rules match" means an empty list.
  - `pub fn parse_programs(show_output: &str) -> Vec<PathBuf>`

- [ ] **Step 1: Write the failing tests.**
  - `rule_args_keep_spaces`: `add_args(Path::new(r"C:\My Apps\Tele gram.exe"), "out")` equals `["advfirewall","firewall","add","rule","name=VPN Kill Switch block","dir=out","action=block",r"program=C:\My Apps\Tele gram.exe","enable=yes"]`. The arguments are passed as separate argv entries, so they need no quotes.
  - `delete_args() == ["advfirewall","firewall","delete","rule","name=VPN Kill Switch block"]`.
  - `block_paths_skip_shared`. With `root = C:\Windows`, these get `Some(..)`:
    - `C:\Windows\System32\cmd.exe`
    - `c:\windows\explorer.exe` (case-insensitive)
    - `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe`
    - `C:\Somewhere\lsass.exe`

    `C:\Apps\Telegram.exe` gets `None`.
  - `check_block_path` refuses `Telegram.exe` (relative), `C:\a\b.txt`, a missing file (`exists` returns false) and `C:\Windows\notepad.exe`. It accepts `C:\Apps\Telegram.EXE`.
  - `parse_programs` on a two-rule sample (copy the real `verbose` output format: `Program:` followed by spaces and the path) returns one deduplicated path, and on `No rules match the specified criteria.` returns empty.
- [ ] **Step 2:** Run `cargo test firewall`. Expected: unresolved names.
- [ ] **Step 3: Implement.** Make `kill::PROTECTED` `pub(crate)` so `shared_reason` can use it, matching file names with `kill::name_matches`.
- [ ] **Step 4:** Run `cargo test`. Expected: all pass.
- [ ] **Step 5:** Commit `feat(firewall): block rules and the shared-exe filter`.

### Task 3: Helper protocol and its safety checks (pure)

**Files:**
- Create: `src/helperproto.rs` (`#[cfg(any(windows, test))]`)

**Interfaces:**
- Consumes: `firewall::check_block_path`, `kill::validate`, `kill::name_matches`.
- Produces:
  - `pub const PROTOCOL: u32 = 1;`
  - `pub enum Request { Hello, Kill { pid: u32, names: Vec<String> }, Block { path: PathBuf }, BlockPid { pid: u32 }, Unblock, Blocked }`
  - `pub struct Envelope { pub protocol: u32, pub request: Request }`
  - `pub enum Reply { Hello { protocol: u32, version: String }, Ok, Blocked { paths: Vec<PathBuf> }, Err { message: String } }`
  - All of these are serde with `#[serde(tag = "type")]`.
  - `pub fn encode<T: Serialize>(v: &T) -> String`: one line, ending in `\n`.
  - `pub fn decode<T: DeserializeOwned>(line: &str) -> Result<T, String>`
  - `pub struct Target { pub name: String, pub session: u32, pub service_owner: bool }`
  - `pub fn kill_allowed(t: &Target, client_session: u32, names: &[String]) -> Result<(), String>`

- [ ] **Step 1: Write the failing tests.**
  - `envelope_roundtrip`: every `Request` variant encodes and decodes, with no `\n` before the end.
  - `helper_refuses_protected_kill`. `kill_allowed` returns `Err` for:
    - `lsass.exe` with names `["lsass.exe"]`
    - any target with names `["*"]` (it fails `validate`)
    - the right name but a different session
    - the right name with `service_owner: true`
    - `notepad.exe` with names `["telegram.exe"]`

    It returns `Ok` for `Telegram.exe` in the client's session with names `["telegram"]`.
- [ ] **Step 2:** Run `cargo test helperproto`. Expected: unresolved names.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `cargo test`. Expected: all pass.
- [ ] **Step 5:** Commit `feat(helper): request protocol and kill checks`.

### Task 4: Helper service, pipe server, install and remove (Windows)

**Files:**
- Create: `src/helper.rs` (`#[cfg(windows)]`)
- Modify: `src/main.rs` (flag dispatch at the top of `main`, before single-instance and the UI)
- Modify: `Cargo.toml` (windows-sys features `Win32_System_Services`, `Win32_System_Pipes`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_UI_Shell`, `Win32_System_RemoteDesktop`, `Win32_System_Diagnostics_ToolHelp`, as needed)

**Interfaces:**
- Consumes: Task 2 `firewall::{block, unblock_all, blocked, check_block_path}` and Task 3 protocol.
- Produces:
  - `pub fn run_service() -> !`, for `--helper`.
  - `pub fn install() -> i32` and `pub fn remove() -> i32`: exit codes for `--install-helper` and `--remove-helper`, run elevated.
  - `pub fn helper_dir() -> PathBuf`, built from `%ProgramData%`.

- [ ] **Step 1: `run_service`.**
  - `StartServiceCtrlDispatcherW` with a handler that answers STOP and SHUTDOWN.
  - The pipe loop: `CreateNamedPipeW`, byte mode, one instance per connection with each connection on a thread. The security descriptor comes from SDDL `D:(A;;GA;;;SY)(A;;GRGW;;;IU)`.
  - On connect, look up the client PID's image name with `GetNamedPipeClientProcessId` and `QueryFullProcessImageNameW`, and drop the connection unless the file name is `VPNKillSwitch.exe` (any case).
  - Read lines and reply with one `Reply` per line. A protocol other than `PROTOCOL` gets `Err{"protocol mismatch"}`, except `Hello`, which always answers.
- [ ] **Step 2: The request handlers.**
  - **Kill:** build `Target` from the process (`ProcessIdToSessionId`, and a token user SID check for `S-1-5-18`, `-19`, `-20`), get the client session the same way, check `kill_allowed`, then `TerminateProcess`.
  - **Block:** `check_block_path` with `%SystemRoot%`, then `firewall::block`.
  - **BlockPid:** resolve the path, then do the same as Block.
  - **Unblock** and **Blocked:** call `firewall` directly.
- [ ] **Step 3: `install()`.**
  - If a service exists, stop it.
  - Copy `current_exe()` to `helper_dir()` (creating it). ProgramData's default ACL lets only admins write into a new subfolder. Check this by hand in Step 6.
  - `CreateServiceW`, or `ChangeServiceConfigW` if it exists, with the binary path `"<helper exe>" --helper`, `SERVICE_AUTO_START`, and failure actions set to restart after 5 s. Then start it.
  - Return 0, or a non-zero code with the error on stderr.
- [ ] **Step 4: `remove()`.** `firewall::unblock_all`, stop and delete the service, then delete `helper_dir()`, retrying the delete for up to 5 s while the exe is still locked. Return 0 or non-zero.
- [ ] **Step 5:** In `main`, dispatch `--helper`, `--install-helper` and `--remove-helper` first, then exit. Run `cargo clippy --all-targets -- -D warnings`. Expected: clean.
- [ ] **Step 6: Manual check.** The user approves the UAC prompt; Claude never clicks it.
  1. From an elevated terminal the user opens, run `target\debug\VPNKillSwitch.exe --install-helper`.
  2. Confirm with `sc query VPNKillSwitchHelper` that it's RUNNING.
  3. Confirm the ACL of `C:\ProgramData\VPN Kill Switch\helper` (`icacls`) has no write access for Users.
  4. Run `--remove-helper`. Expected: the service and the folder are both gone.
- [ ] **Step 7:** Commit `feat(helper): admin service with a guarded pipe`.

### Task 5: Helper client (the app side)

**Files:**
- Create: `src/helperclient.rs` (`#[cfg(windows)]` I/O, pure parts `#[cfg(any(windows, test))]`)

**Interfaces:**
- Consumes: Task 3.
- Produces:
  - `pub enum HelperState { Missing, Ready, NeedsUpdate { helper: String }, Incompatible }`
  - `pub fn state_from(hello: Option<(u32, String)>, app_version: &str) -> HelperState`. `None` gives Missing. A different protocol gives Incompatible. An older version (`update::is_newer(app_version, helper_version)`) gives NeedsUpdate. Anything else gives Ready.
  - `pub fn request(req: Request) -> Result<Reply, String>`: opens the pipe with `CreateFileW`, waits 2 s with `WaitNamedPipeW` (Missing when there's no pipe), writes one line and reads one line.
  - `pub fn state() -> HelperState`
  - `pub fn elevate(flag: &str) -> Result<(), String>`: `ShellExecuteExW` with verb `runas` on `current_exe()` and the flag, `SEE_MASK_NOCLOSEPROCESS`, waits, and gives `Err` on a non-zero exit code or a declined UAC (`ERROR_CANCELLED` → "Helper not installed").

- [ ] **Step 1: Write the failing test** `helper_state_from_hello`:
  - `None` → Missing
  - `(1, "0.4.0")` with app `0.4.0` → Ready
  - `(1, "0.3.0")` with app `0.4.0` → NeedsUpdate
  - `(2, "0.4.0")` → Incompatible
  - `(1, "0.5.0")` with app `0.4.0` → Ready
- [ ] **Step 2:** Run `cargo test helperclient`. Expected: unresolved.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `cargo test`. Expected: all pass.
- [ ] **Step 5:** Commit `feat(helper): app-side client and elevation`.

### Task 6: Block in the protection loop

**Files:**
- Modify: `src/main.rs` (the check loop around `kill_matching`, the Quit and Kill-all paths, the tray, start-up)
- Modify: `src/kill.rs` (split by action)

**Interfaces:**
- Consumes: Tasks 1, 2, 3 and 5.
- Produces:
  - `fn blocks_should_lift(ip: &Verdict, leaks: &[&LeakVerdict], protection: bool) -> bool` in main.
  - `kill::block_paths(procs: &[Proc], programs: &[Program], me: u32, system_root: &Path) -> (Vec<PathBuf>, Vec<String>)`: the paths to block and the skipped names. It covers enabled Block programs only (with their children when `children` is set).
  - `kill_matching` covers only `Action::Kill` programs, plus Block programs when the helper is unusable.
  - `KillReport.blocked: Vec<String>`
  - `fn helper_kill_retry(report: &mut KillReport, failed_pids: ..)`: retries failed kills through the helper when its state is Ready.
  - A thread-local or static `BLOCKED: Mutex<Vec<PathBuf>>`, mirrored to the UI.

- [ ] **Step 1: Write the failing tests.**
  - `lift_only_on_green_or_off`. The result is true for:
    - `(Ok, [], true)`
    - `(Kill, [], false)`

    It is false for:
    - `(Warn, [], true)`
    - `(Idle, [], true)`
    - `(Kill, [], true)`
    - `(Ok, [Leak], true)`
  - `block_paths_skip_shared`: a Block program `telegram` whose child is `C:\Windows\System32\cmd.exe` gives paths `[C:\Apps\Telegram.exe]` and skipped `["cmd.exe"]`. A Kill program gives nothing. A process with `exe: None` falls into a separate `pids` list for `BlockPid`, so the return type grows a third item `Vec<u32>`.
  - `block_falls_back_to_kill`: `kill::split_targets(programs, helper_ready: bool)` puts a Block program in the kill set when `helper_ready` is false.
- [ ] **Step 2:** Run `cargo test`. Expected: unresolved names.
- [ ] **Step 3: Implement in the loop.**
  - **When `should_kill_any`:**
    - Kill programs are killed; failed PIDs are retried through the helper when it's Ready.
    - Block programs: for each path not in `BLOCKED`, send `Block`. For each PID with no path, send `BlockPid`.
    - Log "Blocked {name}" once per newly blocked exe, and log skips once per name per outage.
  - **When `blocks_should_lift` and `BLOCKED` isn't empty:** send `Unblock`, clear `BLOCKED`, and log "Restored internet for {names}".
  - **At start:** fill `BLOCKED` from `Blocked`, if the helper is Ready.
  - **Quit:** `Unblock` before exiting. "Kill all and exit" also kills Block programs (`split_targets` with `helper_ready = false`).
  - **Tray:** a "Restore internet" item, enabled only while `BLOCKED` isn't empty. It sends `Unblock` and logs.
- [ ] **Step 4:** Run `cargo test` and `cargo clippy --all-targets -- -D warnings`. Expected: pass and clean.
- [ ] **Step 5: Manual check.** This needs the helper from Task 4, installed by the user from an elevated terminal.
  1. Run a test copy with `VKS_DEMO_IP` set to a non-whitelisted IP, protection on, and a Block program `notepad.exe` launched from a copy at `%TEMP%\vkstest\notepad.exe`. Copy notepad there first, because System32 is never blocked.
  2. `netsh advfirewall firewall show rule name="VPN Kill Switch block"` shows two rules.
  3. Restart with the whitelisted IP. The rules are gone, and the log shows both lines.
- [ ] **Step 6:** Commit `feat(block): block and restore through the helper`.

### Task 7: UI (Kill/Block, the Helper row, the offer)

**Files:**
- Modify: `ui/app.slint`
- Modify: `src/main.rs` (callbacks and properties)

**Interfaces:**
- Consumes: Tasks 1, 5 and 6.
- Produces:
  - Slint properties `can-block: bool`, `helper-state: string` (`"missing" | "ready" | "update" | "incompatible"`) and `helper-busy: bool`.
  - Callbacks `set-program-action(int, bool /*block*/)`, `helper-install()` and `helper-remove()`.
  - The program model row gains `block: bool` and `blocked: bool`.

- [ ] **Step 1: Program rows.**
  - A two-segment control (Kill | Block) on each row, using the theme's segmented-button style (the Theme selector in Settings), and only when `can-block`.
  - When the row's exe is currently blocked, the count text reads "blocked".
  - The heading changes from "Programs to kill" to "Programs".
- [ ] **Step 2: The Settings "Helper" section** (only when `can-block`):
  - It has the explanation line.
  - Missing → Install. Ready → "Installed" and Remove. update → "Helper needs updating" and Update. incompatible → "Helper is from another version" and Update.
  - While busy, the buttons are disabled.
  - Install and Update call `elevate("--install-helper")` on a worker thread. Remove calls `elevate("--remove-helper")`.
  - Afterwards, refresh the state and log "Helper installed", "Helper removed" or the error.
- [ ] **Step 3: The offer.**
  - Setting a row to Block while the state isn't Ready shows the message bar "Block needs the helper" with the action "Install helper". The row stays Kill unless the install succeeds, after which it's set to Block.
  - The first kill failure while the helper is Missing and `!helper_offer_dismissed` shows "Some programs need admin rights to kill" with the action "Install helper". Closing it sets `helper_offer_dismissed = true`.
  - The message bar has no action button today: add one optional action (`in property <string> message-action`, `callback message-act()`), shown only when the text isn't empty.
  - A NeedsUpdate state seen at start shows "Helper needs updating" with Update, once per app version. Store `helper_update_offered: String` in config.
- [ ] **Step 4:** Run `cargo build`. Take screenshots of the main window and Settings with the test copy (helper Missing). Expected: a row with a Kill|Block control, and a Settings Helper row with Install.
- [ ] **Step 5:** Run `cargo test` and clippy, then commit `feat(ui): kill or block, helper settings and offer`.

### Task 8: Installer and README

**Files:**
- Modify: `installer/VPNKillSwitch.wxs`
- Modify: `README.md`

- [ ] **Step 1: The WiX custom action.**
  - It runs `"[CommonAppDataFolder]VPN Kill Switch\helper\VPNKillSwitch.exe" --remove-helper`, deferred, with `Impersonate="no"` and `Return="ignore"`.
  - It's scheduled before `RemoveFiles`, with the condition `REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE`.
  - The action ignores a missing exe, so an uninstall without a helper succeeds.
  - Build with `installer/build-msi.ps1`. Expected: the MSI builds.
- [ ] **Step 2: README.**
  - Replace "Programs running as administrator can't be killed unless…" with a short Helper paragraph: what it is, when it's offered, and how to remove it.
  - Add Block to the program list section (Windows only, lifted when the VPN is back, survives a crash).
  - Change the "No admin rights needed" line to say that the optional helper asks for admin once.
- [ ] **Step 3:** Commit `docs(readme): helper and block; installer removes the helper`.

### Task 9: Release build

- [ ] Check that no `VPNKillSwitch.exe` is running (ask the user to quit theirs if one is), then run `cargo build --release`. Expected: `Finished release`.
