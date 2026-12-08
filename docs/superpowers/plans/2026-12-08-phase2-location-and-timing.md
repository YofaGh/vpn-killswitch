# Phase 2: IP Location and Timing Settings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show a flag, country and city for the current IP, and make the five check timings user settings.

**Architecture:** `lookup` returns the IP plus the location already in ipleak.net's reply. Flags are PNGs embedded through a `build.rs`-generated match and decoded by Slint. A `Timing` struct in `Config` replaces the hard-coded durations; the loops read it every round.

**Tech Stack:** Rust 2024, Slint 1.19 (`Image::load_from_data`, std-widgets `SpinBox`), ureq, serde.

**Spec:** `docs/superpowers/specs/2026-12-08-phase2-location-and-timing-design.md`

## Global Constraints

- No new dependencies.
- No extra network request at runtime for location or flags.
- Timing defaults and ranges: check IP every 3 s (1–60); IP lookup timeout 3 s (1–30), applied to ipleak.net and ipify each; failed checks before kill 2 (1–5); leak checks every 30 s (10–600); leak check timeout 5 s (1–30).
- Old config files (no `timing`) load with the defaults; out-of-range values are clamped on load.
- Status text form: `VPN OK (185.12.34.56) · Germany, Frankfurt`; no city → `· Germany`; no location → unchanged. Place also on `VPN OFF: IP … not in whitelist`.
- Tray tooltip: same text, no flag.
- Commit locally; never push. Tests: `cargo test`; CI also runs `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.

## Review Focus

1. ipleak.net reply with empty strings (`"city_name": ""`, `"country_code": ""`) → treated as absent, no `· ,` artefacts (Task 3 test `ipleak_empty_fields_absent`).
2. A country code with no flag file (e.g. `XK`, or lowercase/uppercase mix) → text still shows, no flag, no panic (Task 4 test `unknown_code_has_no_flag`).
3. Every embedded flag decodes as a 32×24 image → a broken download can't ship (Task 4 test `all_flags_decode`).
4. Hand-edited config with `"fail_limit": 0` or `"check_secs": 100000` → clamped, never a zero-length sleep or a kill limit of 0 (Task 1 test `timing_clamped_on_load`).
5. Changing the IP interval from 60 s to 1 s → takes effect without waiting out the old 60 s sleep (Task 2: the IP loop waits on a wake channel, not `sleep`).

---

### Task 1: Timing settings in the config and the decider

**Files:**
- Modify: `src/config.rs` (new `Timing`, `Config.timing`, clamp in `load`, tests)
- Modify: `src/decide.rs` (fail limit)
- Modify: `src/main.rs` (new pure fn `apply_timing` + test)

**Interfaces:**
- Produces:
  - `config::Timing { pub check_secs: u64, pub lookup_timeout_secs: u64, pub fail_limit: u32, pub leak_secs: u64, pub leak_timeout_secs: u64 }` — `Serialize, Deserialize, Clone, PartialEq, Debug`, `#[serde(default)]`, hand-written `Default` = 3, 3, 2, 30, 5.
  - `Timing::clamped(self) -> Timing` — clamps each field to its range (Global Constraints).
  - `Config.timing: Timing` (`config::load` returns `cfg` with `timing` clamped).
  - `Decider::set_fail_limit(&mut self, n: u32)`; `Decider` gets a hand-written `Default` with limit 2; `step` kills when `fails >= limit`.
  - `fn apply_timing(t: &mut config::Timing, key: &str, value: i32) -> Option<String>` in `src/main.rs`: keys `"check"`, `"lookup-timeout"`, `"fail-limit"`, `"leak"`, `"leak-timeout"`; sets the clamped value; returns the log line, or `None` when unchanged/unknown key. Log lines: `Check IP every {n} s`, `IP lookup timeout {n} s`, `Kill after {n} failed checks`, `Leak checks every {n} s`, `Leak check timeout {n} s`.

- [ ] **Step 1: Write the failing tests**

`src/config.rs`:
```rust
#[test]
fn old_file_gets_default_timing() {
    let cfg: Config = serde_json::from_str(r#"{"whitelist":[]}"#).unwrap();
    assert_eq!(cfg.timing, Timing::default());
    assert_eq!(
        (cfg.timing.check_secs, cfg.timing.lookup_timeout_secs, cfg.timing.fail_limit,
         cfg.timing.leak_secs, cfg.timing.leak_timeout_secs),
        (3, 3, 2, 30, 5)
    );
}
#[test]
fn timing_clamped_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(&path, r#"{"timing":{"check_secs":0,"lookup_timeout_secs":999,"fail_limit":0,"leak_secs":1,"leak_timeout_secs":100}}"#).unwrap();
    let t = load(&path).unwrap().timing;
    assert_eq!((t.check_secs, t.lookup_timeout_secs, t.fail_limit, t.leak_secs, t.leak_timeout_secs), (1, 30, 1, 10, 30));
}
```
Add `timing` with a non-default value to `save_then_load_roundtrip`.

`src/decide.rs`:
```rust
#[test]
fn fail_limit_one_kills_at_once() {
    let mut d = Decider::default();
    d.set_fail_limit(1);
    assert_eq!(d.step(&[ip("1.2.3.4")], err()), Verdict::Kill("IP lookup failed: timeout".into()));
}
#[test]
fn fail_limit_three_warns_twice() {
    let wl = [ip("1.2.3.4")];
    let mut d = Decider::default();
    d.set_fail_limit(3);
    assert!(matches!(d.step(&wl, err()), Verdict::Warn(_)));
    assert!(matches!(d.step(&wl, err()), Verdict::Warn(_)));
    assert!(matches!(d.step(&wl, err()), Verdict::Kill(_)));
}
```

`src/main.rs`:
```rust
#[test]
fn apply_timing_clamps_and_logs() {
    let mut t = config::Timing::default();
    assert_eq!(apply_timing(&mut t, "check", 5).as_deref(), Some("Check IP every 5 s"));
    assert_eq!(apply_timing(&mut t, "check", 5), None); // unchanged
    assert_eq!(apply_timing(&mut t, "fail-limit", 9).as_deref(), Some("Kill after 5 failed checks"));
    assert_eq!(apply_timing(&mut t, "leak", 1).as_deref(), Some("Leak checks every 10 s"));
    assert_eq!(apply_timing(&mut t, "nope", 1), None);
    assert_eq!((t.check_secs, t.fail_limit, t.leak_secs), (5, 5, 10));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test` — Expected: compile errors (`Timing`, `set_fail_limit`, `apply_timing` not found).

- [ ] **Step 3: Implement** the Interfaces above. Ranges live as consts next to `Timing`, so `clamped` and the UI (Task 2) agree.

- [ ] **Step 4: Run tests** — `cargo test` → all pass.

- [ ] **Step 5: Commit** — `git commit -m "feat(timing): timing settings in config and decider"`

---

### Task 2: Use the timings and edit them in Settings

**Files:**
- Modify: `src/lookup.rs` (`public_ip` timeout param), `src/dnsleak.rs:107` (`run_test` timeout param), `src/ipv6leak.rs:51` (`run_check` timeout param)
- Modify: `src/main.rs` (`current_ip`, `dns_test`, `ipv6_test`, `watch`, `leak_watch`, callbacks, `refresh`)
- Modify: `ui/app.slint` (Timing section)

**Interfaces:**
- Consumes: `Timing`, `apply_timing`, `Decider::set_fail_limit` (Task 1).
- Produces: `lookup::public_ip(proxy: Option<&str>, timeout: Duration)`, `dnsleak::run_test(proxy, cache, timeout: Duration)`, `ipv6leak::run_check(proxy, timeout: Duration)`; `fn current_ip(timeout: Duration)`. Slint: `in-out property <int> check-secs, lookup-timeout-secs, fail-limit, leak-secs, leak-timeout-secs`; `callback set-timing(string, int)`; `callback reset-timing()`.

- [ ] **Step 1: Thread timeouts through.** Each `timeout_global(Some(Duration::from_secs(N)))` takes the new param. `lookup_then` reads the current lookup timeout from `shared` (give it a `&Shared` param). Existing `live_lookup`/`socks_proxy_fails_instead_of_panicking` tests pass `Duration::from_secs(3)`.

- [ ] **Step 2: Loops read timing each round.** `watch` reads `timing` under the same lock as the whitelist: calls `decider.set_fail_limit(t.fail_limit)`, `current_ip(Duration::from_secs(t.lookup_timeout_secs))`, and replaces `std::thread::sleep(CHECK_INTERVAL)` with `ip_wake.recv_timeout(Duration::from_secs(t.check_secs))` on a new `IP_WAKE` channel (same `OnceLock<Sender<()>>` pattern as `DNS_WAKE`, with a `wake_ip()` helper). `leak_watch` uses `t.leak_secs` for its wait and passes `t.leak_timeout_secs` to the tests. Delete `CHECK_INTERVAL` and `DNS_INTERVAL`.

- [ ] **Step 3: Settings UI.** New `SectionLabel { text: "Timing"; }` section after "Leak checks", one row per value: label text, `SpinBox { minimum; maximum; value <=> root.<prop>; edited(v) => { set-timing("<key>", v); } }`, labels `Check IP every (s)`, `IP lookup timeout (s)`, `Failed checks before kill`, `Leak checks every (s)`, `Leak check timeout (s)`. Then `TextButton { text: "Reset to defaults"; }` calling `reset-timing()`. Ranges from Global Constraints. The existing `"Leak checks · ipleak.net, every 30 seconds"` label drops the hard-coded `every 30 seconds`.

- [ ] **Step 4: Rust wiring.** `refresh` sets the five properties from `cfg.timing`. `on_set_timing(key, v)`: `update(...)` with `apply_timing`; log the returned line; then `wake_ip()` for `check`/`lookup-timeout`/`fail-limit`, `wake_dns()` for `leak`/`leak-timeout`. `on_reset_timing`: set `Timing::default()`, log `Timing reset to defaults`, wake both (only if it changed something).

- [ ] **Step 5: Verify** — `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` → clean. `cargo build` succeeds.

- [ ] **Step 6: Commit** — `git commit -m "feat(timing): timing settings in the UI and check loops"`

---

### Task 3: Location from the ipleak.net reply, in status and tooltip

**Files:**
- Modify: `src/lookup.rs` (return type, parser, tests)
- Modify: `src/main.rs` (`current_ip`, `lookup_then`, `watch`, `verdict_status`, tests)

**Interfaces:**
- Produces:
  - `lookup::Located { pub ip: IpAddr, pub country_code: Option<String>, pub place: Option<String> }` (`Debug, Clone, PartialEq`). `place` is `"Country, City"` or `"Country"`; empty strings count as absent.
  - `lookup::parse_ipleak(body: &str) -> Option<Located>`; `lookup::public_ip(...) -> Result<Located, String>` (ipify path gives `country_code: None, place: None`).
  - `fn verdict_status(verdict: &Verdict, protection: bool, has_entries: bool, place: Option<&str>) -> (&'static str, String)` — appends ` · {place}` to the `Ok` and `Kill` texts (before the `Paused · ` prefix logic applies, so paused shows it too).
  - `watch` keeps the `Located` from the lookup, passes `place` (only when the lookup succeeded) and hands `country_code` to Task 4's flag.

- [ ] **Step 1: Write the failing tests** (replace `ipleak_ok` / `ipleak_bad`):

```rust
#[test]
fn ipleak_with_location() {
    let l = parse_ipleak(r#"{"ip":"185.12.34.56","country_code":"DE","country_name":"Germany","city_name":"Frankfurt"}"#).unwrap();
    assert_eq!(l.ip, "185.12.34.56".parse::<IpAddr>().unwrap());
    assert_eq!(l.country_code.as_deref(), Some("DE"));
    assert_eq!(l.place.as_deref(), Some("Germany, Frankfurt"));
}
#[test]
fn ipleak_no_city_is_country_only() {
    let l = parse_ipleak(r#"{"ip":"1.2.3.4","country_code":"DE","country_name":"Germany","city_name":null}"#).unwrap();
    assert_eq!(l.place.as_deref(), Some("Germany"));
}
#[test]
fn ipleak_empty_fields_absent() {
    let l = parse_ipleak(r#"{"ip":"1.2.3.4","country_code":"","country_name":"","city_name":""}"#).unwrap();
    assert_eq!((l.country_code, l.place), (None, None));
}
#[test]
fn ipleak_bad() {
    assert_eq!(parse_ipleak("<html>"), None);
    assert_eq!(parse_ipleak(r#"{"ip":"nope"}"#), None);
}
```
`src/main.rs`:
```rust
#[test]
fn status_shows_place() {
    let ok = Verdict::Ok("1.2.3.4".parse().unwrap());
    assert_eq!(verdict_status(&ok, true, true, Some("Germany, Frankfurt")).1, "VPN OK (1.2.3.4) · Germany, Frankfurt");
    assert_eq!(verdict_status(&ok, true, true, None).1, "VPN OK (1.2.3.4)");
    let off = Verdict::Kill("IP 5.6.7.8 not in whitelist".into());
    assert_eq!(verdict_status(&off, true, true, Some("Iran")).1, "VPN OFF: IP 5.6.7.8 not in whitelist · Iran");
    assert_eq!(verdict_status(&Verdict::Warn("x".into()), true, true, Some("Iran")).1, "x");
}
```
Add `, None` to existing `verdict_status` test calls.

- [ ] **Step 2: Run** `cargo test` — Expected: compile errors (`Located`, 4-arg `verdict_status`).

- [ ] **Step 3: Implement** the Interfaces. `lookup_then` callers keep receiving `Result<IpAddr, String>` (map `.ip`).

- [ ] **Step 4: Run** `cargo test` → all pass; clippy and fmt clean.

- [ ] **Step 5: Commit** — `git commit -m "feat(location): country and city for the current IP"`

---

### Task 4: Flags

**Files:**
- Create: `assets/flags/<code>.png` (lowercase ISO 3166 codes, 32×24), `src/flags.rs`
- Modify: `build.rs` (generate `$OUT_DIR/flags.rs`), `src/main.rs` (`mod flags`, `show_status`, cache), `ui/app.slint` (flag image), `README.md` (credit), `.gitattributes` (`*.png binary` if not covered)

**Interfaces:**
- Consumes: `Located.country_code` (Task 3).
- Produces: `flags::png(code: &str) -> Option<&'static [u8]>` (case-insensitive); `flags::CODES: &[&str]` (all embedded codes, for the test). `fn show_status(ui: &AppWindow, kind: &str, text: &str, flag: Option<&str>)`. Slint: `in property <image> status-flag; in property <bool> has-flag;`.

- [ ] **Step 1: Get the flag set — ASK THE USER FIRST.** State: source `https://flagcdn.com/32x24/<code>.png` for each code in `https://flagcdn.com/en/codes.json` (~255 files, ~150 KB total, public domain per Flagpedia), saved to `assets/flags/`. Only after a clear yes: download with a small script kept in the scratchpad (not the repo), into the empty `assets/flags/`. Skip every code containing `-` (US states, `gb-eng`, `gb-sct`…): ipleak returns two-letter ISO country codes only.

- [ ] **Step 2: Write the failing tests** in `src/flags.rs`:
```rust
#[test]
fn known_code_any_case() {
    assert!(png("de").is_some());
    assert_eq!(png("DE"), png("de"));
}
#[test]
fn unknown_code_has_no_flag() {
    assert_eq!(png("zz"), None);
    assert_eq!(png(""), None);
}
#[test]
fn all_flags_decode() {
    assert!(CODES.len() > 200);
    for code in CODES {
        let img = slint::Image::load_from_data(png(code).unwrap(), Some("png")).unwrap();
        assert_eq!((img.size().width, img.size().height), (32, 24), "{code}");
    }
}
```

- [ ] **Step 3: Run** `cargo test flags` — Expected: compile error (`png` not found).

- [ ] **Step 4: Implement.** `build.rs`: `println!("cargo:rerun-if-changed=assets/flags")`; read the folder, write `pub const CODES: &[&str] = &[...]` and a private `fn embedded(code: &str) -> Option<&'static [u8]>` with one `include_bytes!` arm per file (absolute path from `CARGO_MANIFEST_DIR`). `src/flags.rs`: `include!(concat!(env!("OUT_DIR"), "/flags.rs"));` and `pub fn png(code)` lowercases then calls `embedded`. `show_status`: when `flag` has a PNG, set `status-flag` from a UI-thread `thread_local!` cache `HashMap<String, slint::Image>` and `has-flag: true`; otherwise `has-flag: false`. Slint: `if has-flag: Image { source: status-flag; width: 16px; height: 12px; }` left of the status text. Other `show_status` callers pass `None`. README: one line crediting flagcdn.com / Flagpedia (public domain).

- [ ] **Step 5: Run** `cargo test`, clippy, fmt → clean.

- [ ] **Step 6: Commit** — `git add assets/flags build.rs src/flags.rs src/main.rs ui/app.slint README.md .gitattributes && git commit -m "feat(location): country flag in the status line"`

---

### Task 5: Release build

- [ ] Check no copy of VPNKillSwitch is running (else ask the user to quit it), then `cargo build --release` → `Finished release`.
