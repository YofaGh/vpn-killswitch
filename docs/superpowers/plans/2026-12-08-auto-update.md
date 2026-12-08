# Auto-update Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The app checks GitHub for a newer release on start and every 24 h, downloads and verifies it in the background, and installs it after asking; a setting turns automatic checks off and a button checks by hand.

**Architecture:** A new `src/update.rs` holds pure helpers (version compare, release JSON, checksum file, install kind), file operations (swap the running exe) and the network/launch calls. `main.rs` runs one update thread (like `leak_watch`) woken by a channel from the "Check for updates" button, and drives a banner and a settings section in `ui/app.slint`.

**Tech Stack:** Rust 2024, Slint 1.19, `ureq` 3 (existing), `serde_json` (existing), `sha2` (new).

**Spec:** `docs/superpowers/specs/2026-12-08-auto-update-design.md`

## Global Constraints

- Never install without the user clicking **Install now**; never install a file whose SHA-256 doesn't match the release's `.sha256` (first whitespace token, lowercase hex).
- A failed automatic check or download only writes a log line; no message, no red status. The button shows failures in its status line.
- All requests go through `proxy::system_proxy()`, with the proxy set explicitly on the `ureq` agent (same pattern as `lookup::public_ip`).
- Release API: `https://api.github.com/repos/YofaGh/vpn-killswitch/releases/latest`. Releases page: `https://github.com/YofaGh/vpn-killswitch/releases/latest`.
- Assets: `VPNKillSwitch.msi` / `VPNKillSwitch.exe` (Windows), `VPNKillSwitch` (Linux), each with `<name>.sha256`.
- Only builds compiled with `VKS_OFFICIAL` set (any value) download or install; others show a notice with the releases link. Only `target_arch = "x86_64"` checks at all.
- `Config.auto_update` defaults to `true`, also for old config files without the field.
- First check 5 s after start, then every 24 h. Downloads live in `<config dir>/vpn-killswitch/update/`.
- Banner copy (installable): `Version {v} is ready. VPN Kill Switch will close for a few seconds while it updates, so your programs aren't protected during that time.` Buttons **Install now** · **Later**.
- Banner copy (self-built): `Version {v} is available.` Buttons **Open releases page** · **Dismiss**.
- Log lines: `Update v{v} found, downloading`, `Update v{v} ready`, `Update check failed: {e}`.
- Commit locally after each task; never push.

## Review Focus

1. **No network, proxy down, or GitHub rate-limit (HTTP 403)** on the automatic check → one log line, nothing else; next try in 24 h. (Task 4: `check` returns `Err`, Task 6 routes `Err` to the log only when not manual.)
2. **Folder not writable or new file missing** (portable copy in a protected folder) → the original exe is left exactly as it was and the banner shows the error with the releases link. Test `replace_fails_leaves_original` in Task 3.
3. **Leftover or tampered download** from an earlier run → re-hashed against a freshly fetched `.sha256`; mismatch deletes it and downloads again. Test `verify_rejects_mismatch` in Task 3.
4. **Odd tags or missing assets** (`v0.3.0-rc1`, `latest`, release without `.msi`) → "no update", logged; never a crash. Tests `prerelease_tag_is_not_newer` and `missing_asset_is_none` in Task 2.
5. **Install now clicked twice**, or the button pressed during a download → one install, one download. Task 6: the banner buttons are hidden once Install starts; the update thread runs one check at a time (single thread, channel wakes coalesce).

---

### Task 1: `auto_update` setting

**Files:**
- Modify: `src/config.rs` (struct `Config`, `impl Default`, tests)

**Interfaces:**
- Produces: `Config.auto_update: bool`

- [ ] **Step 1: Write the failing tests** in `config.rs` tests:

```rust
#[test]
fn auto_update_defaults_on() {
    assert!(Config::default().auto_update);
    let old: Config = serde_json::from_str(r#"{"protection": true}"#).unwrap();
    assert!(old.auto_update);
}
```

- [ ] **Step 2:** `cargo test auto_update_defaults_on` → FAIL (no field).
- [ ] **Step 3:** Add `pub auto_update: bool` (doc: "Check GitHub for a newer release on start and daily.") and `auto_update: true` in the hand-written `Default`. Fix the roundtrip test's struct literal.
- [ ] **Step 4:** `cargo test` → all PASS.
- [ ] **Step 5:** Commit `feat(update): auto_update setting`.

---

### Task 2: Pure update helpers

**Files:**
- Create: `src/update.rs` (add `mod update;` to `main.rs`)
- Modify: `Cargo.toml` (add `sha2 = "0.10"` to `[dependencies]`)

**Interfaces:**
- Produces:
  - `pub fn parse_version(tag: &str) -> Option<(u32, u32, u32)>` — strips one leading `v`; exactly three numeric parts, anything else `None`.
  - `pub fn is_newer(tag: &str, current: &str) -> bool` — both parse and tag > current.
  - `pub struct Release { pub tag: String, pub assets: Vec<(String, String)> }` (name, `browser_download_url`).
  - `pub fn parse_release(json: &str) -> Option<Release>` — reads `tag_name`, `assets[].name`, `assets[].browser_download_url`.
  - `impl Release { pub fn url(&self, name: &str) -> Option<&str> }`
  - `pub fn parse_sha256(text: &str) -> Option<String>` — first whitespace token, must be 64 hex chars, returned lowercase.
  - `#[derive(Debug, PartialEq, Clone, Copy)] pub enum Kind { Msi, Replace, NoticeOnly }`
  - `pub fn install_kind(official: bool, exe: &Path, program_files: &[PathBuf]) -> Kind` — not official → `NoticeOnly`; Windows and exe under any `program_files` entry (case-insensitive path prefix) → `Msi`; else `Replace`. On Linux `program_files` is always empty.
  - `pub fn asset_name(kind: Kind) -> Option<&'static str>` — `Msi` → `"VPNKillSwitch.msi"`, `Replace` → `"VPNKillSwitch.exe"` on Windows / `"VPNKillSwitch"` on Linux, `NoticeOnly` → `None`.
  - `pub const OFFICIAL: bool = option_env!("VKS_OFFICIAL").is_some();`

- [ ] **Step 1: Write the failing tests** in `update.rs`:

```rust
#[test]
fn versions() {
    assert_eq!(parse_version("v0.3.0"), Some((0, 3, 0)));
    assert_eq!(parse_version("1.10.2"), Some((1, 10, 2)));
    assert!(is_newer("v0.3.0", "0.2.0"));
    assert!(is_newer("v0.10.0", "0.9.9"));
    assert!(!is_newer("v0.2.0", "0.2.0"));
    assert!(!is_newer("v0.1.9", "0.2.0"));
}
#[test]
fn prerelease_tag_is_not_newer() {
    assert_eq!(parse_version("v0.3.0-rc1"), None);
    assert!(!is_newer("v0.3.0-rc1", "0.2.0"));
    assert!(!is_newer("latest", "0.2.0"));
}
#[test]
fn release_json() {
    let r = parse_release(r#"{"tag_name":"v0.3.0","assets":[{"name":"VPNKillSwitch.exe","browser_download_url":"https://x/VPNKillSwitch.exe"}]}"#).unwrap();
    assert_eq!(r.tag, "v0.3.0");
    assert_eq!(r.url("VPNKillSwitch.exe"), Some("https://x/VPNKillSwitch.exe"));
}
#[test]
fn missing_asset_is_none() {
    let r = parse_release(r#"{"tag_name":"v0.3.0","assets":[]}"#).unwrap();
    assert_eq!(r.url("VPNKillSwitch.msi"), None);
    assert!(parse_release("not json").is_none());
}
#[test]
fn sha256_file() {
    let h = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    assert_eq!(parse_sha256(&format!("{h}  VPNKillSwitch.exe\r\n")), Some(h.to_lowercase()));
    assert_eq!(parse_sha256("abc  file"), None);
    assert_eq!(parse_sha256(""), None);
}
#[test]
fn kinds() {
    let pf = [PathBuf::from(r"C:\Program Files")];
    assert_eq!(install_kind(false, Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe"), &pf), Kind::NoticeOnly);
    #[cfg(windows)]
    {
        assert_eq!(install_kind(true, Path::new(r"c:\program files\VPN Kill Switch\VPNKillSwitch.exe"), &pf), Kind::Msi);
        assert_eq!(install_kind(true, Path::new(r"C:\Users\a\AppData\Local\Programs\VPNKillSwitch\VPNKillSwitch.exe"), &pf), Kind::Replace);
        assert_eq!(asset_name(Kind::Replace), Some("VPNKillSwitch.exe"));
    }
    #[cfg(target_os = "linux")]
    assert_eq!(asset_name(Kind::Replace), Some("VPNKillSwitch"));
    assert_eq!(asset_name(Kind::NoticeOnly), None);
}
```

- [ ] **Step 2:** `cargo test update::` → FAIL to compile.
- [ ] **Step 3:** Implement the functions above. Path prefix check: compare `to_string_lossy().to_lowercase()` of exe against each entry + `\`.
- [ ] **Step 4:** `cargo test update::` → PASS. `cargo clippy` → no new warnings (allow `dead_code` on the module until Task 6 wires it).
- [ ] **Step 5:** Commit `feat(update): version, release and checksum parsing`.

---

### Task 3: Hashing and swapping the exe

**Files:**
- Modify: `src/update.rs`

**Interfaces:**
- Produces:
  - `pub fn sha256_file(path: &Path) -> std::io::Result<String>` — lowercase hex, streamed (`sha2::Sha256` + `io::copy`).
  - `pub fn verify(path: &Path, want: &str) -> bool` — file exists and `sha256_file == want`.
  - `pub fn replace_exe(exe: &Path, new: &Path) -> std::io::Result<()>` — copy `new` to `<exe>.new`; on Linux `chmod 755` it; remove a stale `<exe>.old`; rename `exe` → `<exe>.old`; rename `<exe>.new` → `exe`. If the last rename fails, rename `<exe>.old` back and remove `<exe>.new`; return the error. If the copy fails, `exe` is untouched.
  - `pub fn undo_replace(exe: &Path) -> std::io::Result<()>` — rename `<exe>.old` back over `exe` (used when spawning the new copy fails).
  - `pub fn remove_old(exe: &Path)` — delete `<exe>.old`, ignoring errors.

- [ ] **Step 1: Write the failing tests** (use `tempfile::tempdir()`):

```rust
#[test]
fn hash_known() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a");
    std::fs::write(&f, "abc").unwrap();
    assert_eq!(sha256_file(&f).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
#[test]
fn verify_rejects_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a");
    std::fs::write(&f, "abd").unwrap();
    assert!(!verify(&f, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert!(!verify(&d.path().join("missing"), "00"));
}
#[test]
fn replace_swaps_and_keeps_old() {
    let d = tempfile::tempdir().unwrap();
    let (exe, new) = (d.path().join("app"), d.path().join("dl"));
    std::fs::write(&exe, "old").unwrap();
    std::fs::write(&new, "new").unwrap();
    replace_exe(&exe, &new).unwrap();
    assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
    undo_replace(&exe).unwrap();
    assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    replace_exe(&exe, &new).unwrap();
    remove_old(&exe);
    assert!(!d.path().join("app.old").exists());
}
#[test]
fn replace_fails_leaves_original() {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("app");
    std::fs::write(&exe, "old").unwrap();
    assert!(replace_exe(&exe, &d.path().join("missing")).is_err());
    assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    remove_old(&exe); // no .old: must not panic
}
```

- [ ] **Step 2:** `cargo test update::` → FAIL to compile.
- [ ] **Step 3:** Implement. `<exe>.old` / `<exe>.new` = the exe's file name with `.old` / `.new` appended (`OsString::push`).
- [ ] **Step 4:** `cargo test update::` → PASS.
- [ ] **Step 5:** Commit `feat(update): verify and swap the exe`.

---

### Task 4: Network and launching

No unit tests (network and process launch); checked by hand in Task 7.

**Files:**
- Modify: `src/update.rs`

**Interfaces:**
- Consumes: Task 2 and 3 functions, `proxy::system_proxy()`.
- Produces:
  - `pub fn check() -> Result<Release, String>` — GET the API URL (debug builds only: `VKS_UPDATE_API` env var overrides it, for local testing like `VKS_INSTANCE`), header `Accept: application/vnd.github+json`, 15 s global timeout, then `parse_release`.
  - `pub fn update_dir() -> PathBuf` — `config::config_path().parent()` joined with `update`.
  - `pub fn fetch(release: &Release, asset: &str) -> Result<PathBuf, String>` — target `update_dir()/<tag>/<asset>`. Deletes every other folder in `update_dir()`. GETs `<asset>.sha256` (from `release.url`), `parse_sha256`. If the target exists and `verify` passes, returns it. Otherwise streams the asset (`body_mut().as_reader()`, not `read_to_vec`, which caps at 10 MB) to `<asset>.part` with 15 s connect timeout and no global timeout, verifies, renames to the target. Mismatch → delete, `Err("checksum mismatch")`. Missing asset or sha in release → `Err`.
  - `pub fn restart_into(exe: &Path, new: &Path) -> Result<(), String>` — `replace_exe`, then spawn `exe --updated`; if the spawn fails, `undo_replace` and return `Err`. Caller quits the event loop on `Ok`.
  - `#[cfg(windows)] pub fn launch_msi(msi: &Path, exe: &Path) -> Result<(), String>` — spawn `cmd` with `CREATE_NO_WINDOW` (`0x0800_0000`) and, via `CommandExt::raw_arg`, exactly: `/c (msiexec /i "{msi}" /passive && start "" "{exe}") || start "" "{exe}" --update-later`. Caller quits on `Ok`.
  - `pub fn open_releases_page()` — Windows: `cmd /c start "" <url>` with `CREATE_NO_WINDOW`; Linux: `xdg-open <url>`. Errors ignored.

- [ ] **Step 1:** Implement the functions above. The agent setup mirrors `lookup::public_ip` (explicit `.proxy(...)`, broken proxy URL → `Err`).
- [ ] **Step 2:** `cargo build` and `cargo clippy --all-targets` → clean.
- [ ] **Step 3:** Commit `feat(update): check, download and launch`.

---

### Task 5: Start-up flags

**Files:**
- Modify: `src/main.rs` (`main`, top of function)

**Interfaces:**
- Consumes: `update::remove_old`, `instance::claim`.
- Produces: in `main`, `let updated = args.contains("--updated")`, `let later = args.contains("--update-later")` (`later` is consumed by Task 6).

- [ ] **Step 1:** Before `instance::claim()`: read the flags from `std::env::args()`. With `--updated`, retry `claim()` every 200 ms for up to 10 s until it returns `First` (the old copy is still quitting); after that, behave as today. Then, as the first copy, call `update::remove_old(&std::env::current_exe()?)` (ignore a `current_exe` error).
- [ ] **Step 2:** `cargo build`; run the debug build twice by hand: the second still shows the first window and exits; run `VPNKillSwitch.exe --updated` while one is open → it exits after ~10 s without a second window.
- [ ] **Step 3:** Commit `feat(update): wait for the old copy after an update`.

---

### Task 6: Update thread, banner and settings

**Files:**
- Modify: `ui/app.slint`, `src/main.rs`

**Interfaces:**
- Consumes: everything from Tasks 1–5.
- Produces (Slint, on `AppWindow`):
  - `in-out property <bool> auto-update`, `in property <string> update-status` (e.g. `Version 0.2.0 · Up to date`), `in property <string> update-version` (empty = no banner), `in property <bool> update-notice-only`.
  - `callback set-auto-update(bool)`, `callback check-update()`, `callback install-update()`, `callback later-update()`, `callback open-releases()`.

- [ ] **Step 1: UI.** Settings page: an "Updates" `SectionLabel`, a row with text "Check for updates automatically" and a `Switch` bound to `auto-update` (toggled → `set-auto-update`), a `TextButton` "Check for updates" (→ `check-update()`), and `update-status` as secondary text. Main page: when `update-version != ""`, a banner row in the style of the `pending-dns` row, with the exact banner copy from Global Constraints; buttons by `update-notice-only` (Install now / Later, or Open releases page / Dismiss → `later-update()`).
- [ ] **Step 2: Thread.** `fn update_watch(weak, shared, wake: Receiver<bool>, mut quiet: bool)` in `main.rs`, started from `main` next to `leak_watch`, with a static `UPDATE_WAKE: OnceLock<Sender<bool>>` (`true` = manual). Loop: wait 5 s first, then each 24 h via `recv_timeout` (a received `true` runs a manual check). Skip automatic runs when `auto_update` is off or not `x86_64`. Each run: status "Checking…"; `update::check()`; not newer → status "Up to date"; `Err` → log `Update check failed: {e}` and, only if manual, status `Check failed: {e}`. Newer: `install_kind(update::OFFICIAL, current_exe, program_files)` where `program_files` = env `ProgramFiles` and `ProgramW6432` (Windows) or empty. `NoticeOnly` → set the banner (notice). Otherwise log `Update v{v} found, downloading`, status `Downloading v{v}…`, `update::fetch`; `Ok(path)` → log `Update v{v} ready`, store `(Kind, PathBuf)` in a `static READY: Mutex<Option<…>>`, set the banner unless `quiet`; `Err` → log and, if manual, status. After the first run set `quiet = false`. `quiet` starts as Task 5's `later`.
- [ ] **Step 3: Callbacks.** `set-auto-update` → `update(...)` the config. `check-update` → send `true`. `later-update` → clear `update-version`. `open-releases` → `update::open_releases_page()`. `install-update` → clear `update-version` first (no double click), take `READY`; `Replace` → `update::restart_into`; `Msi` → `update::launch_msi`; `Ok` → `slint::quit_event_loop()`; `Err(e)` → `ui.set_message("Couldn't update: {e}. Download it from the releases page.")` and set `update-notice-only = true` and `update-version` back so the banner offers the releases link. Startup: set `auto-update` and `update-status` (`Version {CARGO_PKG_VERSION}`) from config.
- [ ] **Step 4:** `cargo test` and `cargo clippy --all-targets` → clean; `cargo run` → Settings shows the Updates section; toggling the switch survives a restart.
- [ ] **Step 5:** Commit `feat(update): update thread, banner and settings`.

---

### Task 7: Release marker, README, hand check

**Files:**
- Modify: `.github/workflows/release.yml`, `README.md`

- [ ] **Step 1:** In `release.yml`, give both `cargo build --release` steps `env: { VKS_OFFICIAL: "1" }`.
- [ ] **Step 2:** README: replace the "only network calls are the IP checks" claim with one that adds the daily update check to GitHub (off in Settings). Under Settings, describe auto-update, the button, the brief protection gap, and that self-built copies only show a notice.
- [ ] **Step 3: Hand check (Windows).** Build with `$env:VKS_OFFICIAL=1; cargo build`. In a scratch folder, put a copy of the built exe renamed `VPNKillSwitch.exe` plus its `.sha256`, and a `latest.json` with `tag_name` `v9.9.9` whose asset URLs point at `http://127.0.0.1:8765/...`; serve it with `python -m http.server 8765`. Run a second copy of the debug exe from another scratch folder with `VKS_UPDATE_API=http://127.0.0.1:8765/latest.json` and `VKS_INSTANCE=t`. Expected: log shows found → ready, banner appears; **Later** hides it; **Check for updates** brings it back without re-downloading; **Install now** restarts from the swapped file and the `.old` is gone after restart. Then corrupt the `.sha256` → log `checksum mismatch`, no banner. Build without `VKS_OFFICIAL` → notice banner with the releases link.
- [ ] **Step 4:** `cargo build --release` (ask the user to quit their running copy first).
- [ ] **Step 5:** Commit `feat(update): official build marker and docs`.
