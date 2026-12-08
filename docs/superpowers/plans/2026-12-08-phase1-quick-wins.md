# Phase 1: Quick Wins Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Whitelist IPs can be switched on/off, plus "Kill all and exit", a GitHub button and a copy-log button.

**Architecture:** Whitelist entries become `{ip, enabled}` structs with a serde fallback for the old string form (same pattern as `Program`). Everything else is UI wiring in `ui/app.slint` + `src/main.rs` that reuses existing code (`kill::kill_matching`, the URL opener, `EventLog::lines`).

**Tech Stack:** Rust 2024, Slint 1.19, tray-icon 0.28, serde.

**Spec:** `docs/superpowers/specs/2026-12-08-phase1-quick-wins-design.md`

## Global Constraints

- No new dependencies (fallback to `arboard` only if Task 4's built-in copy fails, and say so).
- "Kill all and exit" never kills disabled programs; it runs whether protection is on or off; no confirmation dialog.
- All whitelist IPs switched off behaves like an empty whitelist: no checks, no kills, idle status `All IPs are switched off`.
- Old config files load without losing whitelist entries; old string entries load as enabled.
- Run tests with `cargo test`. Commit locally; never push.

## Review Focus

1. A config file mixing old string entries and new object entries in `whitelist` → all load (Task 1 test `whitelist_mixed_forms_load`).
2. Adding an IP that is already listed but switched off → not added twice (Task 1 test `add_ignores_duplicate_even_if_disabled`).
3. DNS/IPv6 watcher with every IP switched off → stops watching, never kills (Task 2 uses `parse_whitelist` for its `watching` check).
4. "Kill all and exit" while protection is paused → still kills enabled programs (Task 3 manual check).
5. Copy log with the window not focused / log empty → no crash; empty log copies an empty string (Task 4 manual check).

---

### Task 1: Whitelist entries with an on/off flag (data + logic)

**Files:**
- Modify: `src/config.rs` (struct `Config.whitelist`, new `WhitelistEntry`, tests)
- Modify: `src/decide.rs:4-10` (`parse_whitelist`), tests
- Modify: `src/main.rs` (`add_whitelist`, `verdict_status` + its call at ~686 and tests at ~1330, `remove_ip` log line, `refresh` temporarily maps entries to strings so it compiles)

**Interfaces:**
- Produces:
  - `config::WhitelistEntry { pub ip: String, pub enabled: bool }` with `WhitelistEntry::new(ip: impl Into<String>) -> Self` (enabled = true); `Serialize, Deserialize, Clone, PartialEq, Debug`; deserializes from either `"1.2.3.4"` or `{"ip":"1.2.3.4","enabled":false}` (`#[serde(from = ...)]` with an untagged helper, mirroring `ProgramFile`; `enabled` defaults to true).
  - `Config.whitelist: Vec<WhitelistEntry>`
  - `decide::parse_whitelist(entries: &[WhitelistEntry]) -> Vec<IpAddr>` — enabled entries only.
  - `fn verdict_status(verdict: &Verdict, protection: bool, has_entries: bool) -> (&'static str, String)` — `Idle` text is `All IPs are switched off` when `has_entries`, else `Add an IP to start watching`.
  - `fn whitelist_has(entries: &[WhitelistEntry], ip: IpAddr) -> bool` in `src/main.rs` — true if any entry (enabled or not) parses to `ip`.

- [ ] **Step 1: Write the failing tests**

In `src/config.rs` tests:
```rust
#[test]
fn whitelist_mixed_forms_load() {
    let cfg: Config = serde_json::from_str(
        r#"{"whitelist":["1.2.3.4",{"ip":"5.6.7.8","enabled":false},{"ip":"9.9.9.9"}]}"#,
    ).unwrap();
    assert_eq!(cfg.whitelist, vec![
        WhitelistEntry::new("1.2.3.4"),
        WhitelistEntry { ip: "5.6.7.8".into(), enabled: false },
        WhitelistEntry::new("9.9.9.9"),
    ]);
}
```
Update existing tests that use `whitelist: vec!["1.2.3.4".into()]` / compare to `vec!["1.2.3.4".to_string()]` to use `WhitelistEntry::new("1.2.3.4")`; set one entry `enabled: false` in `save_then_load_roundtrip` so the flag round-trips.

In `src/decide.rs` tests:
```rust
#[test]
fn disabled_ips_ignored() {
    let wl = parse_whitelist(&[
        WhitelistEntry::new("1.2.3.4"),
        WhitelistEntry { ip: "5.6.7.8".into(), enabled: false },
    ]);
    assert_eq!(wl, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
}
#[test]
fn all_disabled_is_idle() {
    let wl = parse_whitelist(&[WhitelistEntry { ip: "1.2.3.4".into(), enabled: false }]);
    assert_eq!(Decider::default().step(&wl, Err("x".into())), Verdict::Idle);
}
```
Update the existing `parse_whitelist(&[" 2001:DB8::1 ".into(), "garbage".into()])` test to use `WhitelistEntry::new(...)`.

In `src/main.rs` tests:
```rust
#[test]
fn idle_text_says_why() {
    assert_eq!(verdict_status(&Verdict::Idle, true, false).1, "Add an IP to start watching");
    assert_eq!(verdict_status(&Verdict::Idle, true, true).1, "All IPs are switched off");
}
#[test]
fn add_ignores_duplicate_even_if_disabled() {
    let wl = [WhitelistEntry { ip: "1.2.3.4".into(), enabled: false }];
    assert!(whitelist_has(&wl, "1.2.3.4".parse().unwrap()));
    assert!(!whitelist_has(&wl, "1.2.3.5".parse().unwrap()));
}
```
Add `, false` as third argument to the existing `verdict_status` calls in `paused_never_red_and_says_so`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test`
Expected: compile errors (`WhitelistEntry` not found, `verdict_status` takes 2 arguments).

- [ ] **Step 3: Implement**

Add `WhitelistEntry` + its untagged file form in `src/config.rs`. Change `parse_whitelist` to filter `enabled`. Add `whitelist_has` and the `has_entries` parameter in `src/main.rs`; the watcher call passes `!cfg.whitelist.is_empty()` (read under the same lock as the whitelist). `add_whitelist` uses `whitelist_has` and pushes `WhitelistEntry::new(ip.to_string())`. `remove_ip` logs `removed.ip`. In `leak_watch`, `watching = !decide::parse_whitelist(&c.whitelist).is_empty()`. In `refresh`, map entries to their `ip` strings for now (Task 2 replaces this).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add src/config.rs src/decide.rs src/main.rs
git commit -m "feat(whitelist): entries carry an enabled flag"
```

---

### Task 2: Whitelist on/off switch in the UI

**Files:**
- Modify: `ui/app.slint` (new `IpRow` struct, `whitelist` property type, row layout, new callback)
- Modify: `src/main.rs` (`refresh`, new `on_set_ip_enabled` handler next to `on_remove_ip`)

**Interfaces:**
- Consumes: `config::WhitelistEntry` (Task 1).
- Produces: Slint `export struct IpRow { ip: string, enabled: bool }`; `in property <[IpRow]> whitelist`; `callback set-ip-enabled(int, bool)`.

- [ ] **Step 1: Slint changes**

Each whitelist row gets a `Switch` first (like program rows: `checked: row.enabled`, `accessible-label: (row.enabled ? "Disable " : "Enable ") + row.ip`, `toggled => { set-ip-enabled(i, self.checked); }`), the IP text is `Ink.muted` when disabled, row height 36px to fit the switch, `padding-left: 8px`, `spacing: 8px`. Remove button's label uses `row.ip`.

- [ ] **Step 2: Rust wiring**

`refresh` builds `ModelRc<IpRow>` from `cfg.whitelist`. `on_set_ip_enabled(i, on)` mirrors `on_set_program_enabled`: `update(...)` sets `c.whitelist[i].enabled = on`, then logs `"{ip} enabled"` / `"{ip} disabled"`. Then call `wake_dns()` so the leak watcher drops a stale DNS/IPv6 verdict right away instead of up to 30 s later (otherwise a stale leak verdict could still kill after every IP is switched off).

- [ ] **Step 3: Verify**

Run: `cargo test` → all pass. Run: `cargo run`, then: switch an IP off → row greys out, log line appears, `%APPDATA%\vpn-killswitch\config.json` shows `"enabled": false`. Switch every IP off → status reads `All IPs are switched off` within one check (3 s), tray grey. Switch one back on → checking resumes.

- [ ] **Step 4: Commit**

```bash
git add ui/app.slint src/main.rs
git commit -m "feat(whitelist): switch IPs on and off"
```

---

### Task 3: Kill all and exit (tray + Settings)

**Files:**
- Modify: `src/main.rs` (`build_tray` signature and menu, new `kill_all_and_exit`, callback wiring, `build_tray` call at ~1281)
- Modify: `ui/app.slint` (Settings page button, `callback kill-all-exit()`)

**Interfaces:**
- Produces: `fn kill_all_and_exit(shared: &Shared)` — fresh `sysinfo::System::new()`, `kill::snapshot`, `kill::kill_matching` with the current `programs` (ignores `protection`), then `slint::invoke_from_event_loop(|| { let _ = slint::quit_event_loop(); })`. `fn build_tray(ui: &AppWindow, shared: Shared)`.

- [ ] **Step 1: Implement**

Tray menu order: `Show`, `Kill all and exit`, `Quit (stops protection)`. Settings page: a `Button { text: "Kill all and exit"; }` at the bottom calling `kill-all-exit()`. Rust: `ui.on_kill_all_exit` calls `kill_all_and_exit(&shared)`. No new unit test: it composes `snapshot` and `kill_matching`, which are tested; `kill_matching` already skips disabled programs.

- [ ] **Step 2: Verify**

Run: `cargo test` → all pass. Manual, with `notepad.exe` (enabled) and `mspaint.exe` (disabled) in the list and both running, protection **paused**: tray → Kill all and exit → Notepad closes, Paint stays, app exits. Repeat from the Settings button.

- [ ] **Step 3: Commit**

```bash
git add ui/app.slint src/main.rs
git commit -m "feat: kill all and exit from tray and settings"
```

---

### Task 4: GitHub button and copy log

**Files:**
- Modify: `src/update.rs:339-352` (generalize the opener)
- Modify: `ui/app.slint` (Settings `TextButton "GitHub"`, copy `IconButton` beside the Log label, hidden `TextInput`, `public function copy-text(string)`, new callbacks, `Icons.copy`)
- Modify: `src/main.rs` (wiring)

**Interfaces:**
- Produces: `pub fn open_url(url: &str)` in `src/update.rs` (body of today's `open_releases_page`); `open_releases_page()` becomes `open_url(RELEASES_URL)`. Slint: `callback open-github()`, `callback copy-log()`, `public function copy-text(text: string)`.

- [ ] **Step 1: GitHub button**

`ui.on_open_github(|| update::open_url(env!("CARGO_PKG_REPOSITORY")))`. Button placed in Settings near the version/update row.

- [ ] **Step 2: Copy log**

Slint: an invisible `clip := TextInput { width: 0; height: 0; opacity: 0; }`; `public function copy-text(t: string) { clip.text = t; clip.select-all(); clip.copy(); }`. Copy button: `IconButton { glyph: Icons.copy; label: "Copy log"; clicked => { copy-log(); } }` in the Log header row; `Icons.copy` = `"\u{E8C8}"`. Rust: `ui.on_copy_log` joins `LOG` lines (`log.lines()`, newest first) with `"\n"` and calls `ui.invoke_copy_text(text.into())`.

- [ ] **Step 3: Verify**

Run: `cargo test` → all pass. `cargo run`: GitHub opens `https://github.com/YofaGh/vpn-killswitch`; copy log, then paste into Notepad → same lines as shown, newest first. Try copy right after start-up with nothing focused. If the paste is empty, `copy()` needs focus: add `clip.focus()` before `select-all()` and re-test; if still empty, switch to `arboard` and report it.

- [ ] **Step 4: Commit**

```bash
git add src/update.rs ui/app.slint src/main.rs
git commit -m "feat(settings): GitHub button and copy log"
```

---

### Task 5: Release build

- [ ] Ask the user to quit their running VPNKillSwitch, then run `cargo build --release`. Expected: `Finished release`.
