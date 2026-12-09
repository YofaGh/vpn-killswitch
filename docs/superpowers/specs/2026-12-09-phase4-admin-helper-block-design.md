# Phase 4: admin helper, block a program's internet instead of killing it

> **Amended 2026-12-09:** Block (#13) is dropped. The user decided firewall rules are too complex and might not behave right. Everything below about Block, firewall rules, `exe` paths and lifting blocks no longer applies; the helper only kills.

Wishlist items #12 and #13. The last phase.

## Why

- **#12 Programs that run as admin.** The app runs without admin rights, so it can't kill a program running elevated. The log says "could not kill …" and the program keeps leaking. The user hit this with a program that only died once they ran the app itself as admin.
- **#13 Block instead of kill.** Killing a program can lose unsaved work. The user wants the option to take a program's internet away while the VPN is down and give it back when the VPN returns, with the program still open.

Both need admin rights: killing an elevated process, and changing Windows Firewall rules.

## Goals

- Each program in the list can be set to **Kill** (today's behaviour, the default) or **Block**.
- **Block:** when the app would kill, it instead blocks the program's traffic in both directions with a Windows Firewall rule per exe. When the check sees the VPN again (no kill condition), every block is lifted.
- A **helper**, a Windows service running with admin rights, does the admin work. It is installed once with one UAC prompt, and after that there is never a prompt, including at login and while the user is away.
- The helper is offered only when needed: the first time a program is set to Block, or the first time a kill fails because access was denied. If neither happens, nothing is installed.
- With the helper installed, kills that fail for lack of rights are retried through it, so elevated programs die too.

## Non-goals

- **Linux:** no Block and no helper in this phase. Linux has no clean per-exe firewall rule. On Linux the Kill/Block choice isn't shown. A kill that fails there stays "could not kill" as today.
- Running the whole app as admin. The user ruled it out.
- Blocking by anything other than the exe path (no per-port or per-domain rules).
- A UAC prompt at the moment the VPN drops. Rejected: it can't be approved while the user is away, and the program leaks meanwhile.

## Anti-goals

- The helper must not become a way for any local program to kill arbitrary processes or open the firewall. It only takes requests from this app, and only for the app's own rules and targets.
- Access must never stay revoked with no way back. Blocks lift when the VPN returns, on Quit, on "Kill all and exit", when protection is switched off, and from a tray item.
- A crash of the app must not leak. Firewall rules are persistent, so a block stays in place until the app runs again and lifts it (or the user uses "Restore internet").

## Approaches (picked: A)

**A, the pick: a helper Windows service, installed once.** The same exe, copied to an admin-only folder and registered as a service that runs as LocalSystem. The app talks to it over a named pipe. One UAC prompt to install, then none. It works at login and while the user is away. Cost: a service, a pipe protocol, and install, update and uninstall paths.

**B, rejected: elevate per action.** Start an elevated copy of the app for each kill or block. It's simple, but it prompts at every VPN drop and every restore, and does nothing until the user clicks Yes. That fails exactly when protection matters.

**C, rejected: run the whole app as admin.** The user said no. It would also need a scheduled task instead of the Run key to start at login.

## Design

### Program setting

- `Program` gets `action: Action`, `enum Action { Kill, Block }`, with `#[serde(default)]` = Kill, so old configs load unchanged.
- **UI:** each program row gets a small two-state control, Kill / Block (Windows only, hidden on Linux). The list heading changes from "Programs to kill" to "Programs". The children switch stays and applies to both: Block also blocks the child processes' exes.
- Switching a program to Block without the helper installed opens the helper offer (below). If the user declines, the program stays on Kill.

### What Block does

- The check loop decides "kill" exactly as today (`should_kill_any`). For Kill programs nothing changes. For Block programs it collects the full exe paths of the matching processes (`targets` → `sysinfo` `exe()`), deduplicated, and asks the helper to block each path not blocked yet.
- **System and shared exes are never blocked (my call).** A rule applies to every process running that exe, so the app skips paths under `%SystemRoot%`, WebView2 (`msedgewebview2.exe`), and any name on the existing protected list. Children usually include such exes. Each skipped path gets one log line ("Not blocking cmd.exe: shared by the system").
- A program that starts while blocked is caught on the next check and gets a rule then. This is the same window as a kill today.
- A path that can't be read (the process is elevated and the app can't see its exe): the helper resolves it from the PID.
- **Lifting (my call):** blocks lift only when the IP verdict is `Ok` and no leak check reports a leak (the status is green), or when protection is switched off. They do **not** lift on `Warn` (a failed lookup still under the fail limit) or `Idle`, so a shaky connection doesn't flip rules off and on and leak in the gaps. The first check after start applies the same rule to rules left over from a crash.
- **The status and the log** say "Blocked Telegram.exe" and "Restored internet for Telegram.exe", alongside the existing kill lines. The program row shows "blocked" while its rule exists.
- **Quit and "Kill all and exit":** Quit lifts all blocks before exiting. "Kill all and exit" kills Block programs too: it's the explicit "make it stop" action.
- **Tray:** a "Restore internet" item appears while any block is in place. It lifts all blocks. Blocks come back on the next check if the VPN is still down, so the item is for after the app is quit or the user has turned protection off.

### Firewall rules

- One outbound and one inbound block rule per exe path, made by the helper with `netsh advfirewall firewall add rule name="VPN Kill Switch block" dir=out action=block program="<path>" enable=yes`, and the same with `dir=in`.
- Every rule has the same name, `VPN Kill Switch block`. Removing all of them is one `netsh advfirewall firewall delete rule name="VPN Kill Switch block"`. The helper never touches rules with any other name.
- Firewall rules survive a crash and a reboot. On start, the app asks the helper which of its rules exist and shows them as blocked. The first check then lifts them or keeps them.

### The helper

- **Binary:** the same exe, started with `--helper`. Installing copies the running exe to `%ProgramData%\VPN Kill Switch\helper\VPNKillSwitch.exe`, a folder only admins can write to. The service never runs the user's copy, so the auto-update's in-place exe swap is unaffected, and a non-admin user can't replace the binary the service runs.
- **Service:** name `VPNKillSwitchHelper`, display name "VPN Kill Switch helper", runs as LocalSystem, starts automatically, and restarts on failure. It is written with the `windows-sys` Services API (`StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`), with no new crates.
- **Install:** the app runs `ShellExecuteExW` with the `runas` verb on its own exe, with `--install-helper`. That elevated copy copies the exe, creates and starts the service, and exits with 0 or an error code. The app waits for it and reports the result. If the user declines UAC, the log shows "Helper not installed" and nothing else changes.
- **Uninstall:** a "Remove helper" button in Settings (the same elevation, `--remove-helper`) lifts all blocks, stops and deletes the service, and deletes the folder.
- **MSI (my call):** MSI updates are major upgrades, which run the old product's uninstall, so a plain `ServiceControl Remove="uninstall"` would delete the helper on every update. Instead the MSI runs the helper copy's `--remove-helper` as a custom action only on a real uninstall (`REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE`). Upgrades keep the helper. Uninstalling removes the service, its rules, and `%ProgramData%\VPN Kill Switch\helper`.
- **Pipe:** `\\.\pipe\VPNKillSwitchHelper`. Its security descriptor allows SYSTEM and the interactive user. For each connection the helper checks the client with `GetNamedPipeClientProcessId` and requires the client's image name to be `VPNKillSwitch.exe`. One JSON request per line, one JSON reply per line (serde is already a dependency).
- **Threat model (my call).** The client check stops accidents, not a determined local program: anything can be renamed `VPNKillSwitch.exe`. So the helper enforces its own limits and never trusts the request for safety:
  - **Kill** only a process in the client's own session, never one owned by SYSTEM, LocalService or NetworkService, and only if its name passes `kill::validate` and isn't on the protected list. At worst a renamed program can kill the user's own elevated apps.
  - **Block** only an absolute path to an existing `.exe` outside `%SystemRoot%`, minus the shared exes above. At worst a renamed program can cut one of the user's apps off until the VPN is green again.
- **Requests** (protocol version 1, sent in every request):
  - `Hello` → the helper's protocol version and app version.
  - `Kill { pid }` → kills the PID only if its process image name matches one of the names in `names`, which the request carries. This stops the pipe from becoming a kill-anything service.
  - `Block { path }` → adds the two rules for that exe path. `path` must be an absolute path to an existing `.exe`.
  - `BlockPid { pid }` → the same, with the path resolved by the helper.
  - `Unblock` → deletes all `VPN Kill Switch block` rules.
  - `Blocked` → lists the program paths of the existing rules.
  - Each reply is `Ok` or `Err { message }`.
- **Version mismatch:** after the app updates itself, the helper is the older copy. (My call:) `Hello` returns the helper's app version. If it is older than the app's, Settings shows "Helper needs updating" with an Update button (same elevation, `--install-helper` reinstalls), and the message bar offers it once per new version. Until the user updates, the old helper keeps working as long as the protocol version matches. If the protocol differs, the app stops using the helper and says so in the Helper row.
- **Settings:** a "Helper" row in Settings (Windows only): "Not installed" with an Install button, "Installed" with Remove, or "Needs updating" with Update. One line explains why it's there: "Kills programs that run as admin and blocks internet access, without asking each time".

### The helper offer

- **Triggers:** a program is switched to Block, or a kill fails with access denied. The second is offered once, and the decision is kept in config as `helper_offer_dismissed: bool`.
- It uses the app's existing message bar, with one button, Install helper. Declining just closes it.

### Kill through the helper

- When the helper is installed, a kill that fails in `kill_matching` is retried as `Kill { pid, names }` through the helper. The report then lists it as killed, or as failed with the helper's message.

## Assumed

- One Windows user per machine runs the app (my call). Rules are machine-wide and share one name, so with two users signed in at once, one user's green status would lift the other's blocks. That case is out of scope.

## Left to the builder

- Module layout (e.g. `src/helper.rs` for the service and pipe server, `src/firewall.rs` for netsh, the client in `src/helperclient.rs`), and the exact windows-sys features to add.
- Pipe timeouts and reconnect handling (the helper restarting).
- How the Kill/Block control looks, which the unslop pass will check.
- Which request/response and path checks get pure-function unit tests. At least: request validation (absolute `.exe` path, name match for Kill), and rule command building, with paths containing spaces.
