#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod config;
mod decide;
mod dnsleak;
mod eventlog;
mod flags;
#[cfg(windows)]
mod helper;
#[cfg(any(windows, test))]
mod helperclient;
#[cfg(any(windows, test))]
mod helperproto;
mod instance;
mod ipv6leak;
mod kill;
mod lookup;
mod proxy;
mod titlebar;
#[cfg(any(windows, test))]
mod trayvis;
mod update;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use config::{Config, Program};
use decide::{Decider, Verdict};
use dnsleak::LeakVerdict;

slint::include_modules!();

type Shared = Arc<Mutex<Config>>;

/// Set when the settings file couldn't be read: saving would overwrite the user's real lists.
static SAVE_BLOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Latest DNS and IPv6 leak verdicts, written by the leak thread, read by the watcher.
static DNS_VERDICT: Mutex<LeakVerdict> = Mutex::new(LeakVerdict::Idle);
static V6_VERDICT: Mutex<LeakVerdict> = Mutex::new(LeakVerdict::Idle);
/// Whether the last IP check was green; "Trust current DNS" needs it.
static IP_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Wakes the leak thread early after a DNS or IPv6 setting changes.
static DNS_WAKE: std::sync::OnceLock<std::sync::mpsc::Sender<()>> = std::sync::OnceLock::new();

/// Wakes the IP check early after a timing setting changes.
static IP_WAKE: std::sync::OnceLock<std::sync::mpsc::Sender<()>> = std::sync::OnceLock::new();

fn wake_ip() {
    if let Some(tx) = IP_WAKE.get() {
        let _ = tx.send(());
    }
}

fn timing(shared: &Shared) -> config::Timing {
    shared
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .timing
        .clone()
}

fn wake_dns() {
    if let Some(tx) = DNS_WAKE.get() {
        let _ = tx.send(());
    }
}

fn to_model(items: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items.iter().map(SharedString::from).collect::<Vec<_>>(),
    ))
}

thread_local! {
    /// Latest "N running" per (lowercase name, children), from the watcher. UI thread only.
    static COUNTS: std::cell::RefCell<HashMap<(String, bool), usize>> = std::cell::RefCell::new(HashMap::new());
}

thread_local! {
    /// Providers found by "Trust current DNS", waiting for Add / Cancel. UI thread only.
    static PENDING_DNS: std::cell::RefCell<Vec<config::Provider>> = const { std::cell::RefCell::new(Vec::new()) };
}

thread_local! {
    static LOG: std::cell::RefCell<eventlog::EventLog> = std::cell::RefCell::new(eventlog::EventLog::default());
}

/// Add a timestamped line to the log panel. UI thread only.
fn log_event(ui: &AppWindow, message: &str) {
    LOG.with(|log| {
        let mut log = log.borrow_mut();
        if log.push(&now_hms(), message) {
            ui.set_log(ModelRc::new(VecModel::from(
                log.lines().map(SharedString::from).collect::<Vec<_>>(),
            )));
        }
    });
}

fn program_rows(programs: &[Program]) -> Vec<ProgramRow> {
    COUNTS.with(|counts| {
        let counts = counts.borrow();
        programs
            .iter()
            .map(|p| ProgramRow {
                name: p.name.as_str().into(),
                enabled: p.enabled,
                children: p.children,
                running: counts
                    .get(&(p.name.to_lowercase(), p.children))
                    .map_or(-1, |&n| n as i32),
            })
            .collect()
    })
}

fn refresh(ui: &AppWindow, cfg: &Config) {
    ui.set_whitelist(ModelRc::new(VecModel::from(
        cfg.whitelist
            .iter()
            .map(|e| IpRow {
                ip: e.ip.as_str().into(),
                enabled: e.enabled,
            })
            .collect::<Vec<_>>(),
    )));
    ui.set_protection(cfg.protection);
    ui.set_dns_check(cfg.dns_check);
    ui.set_ipv6_check(cfg.ipv6_check);
    ui.set_trusted_dns(to_model(
        &cfg.trusted_dns
            .iter()
            .map(|p| format!("{} · AS{}", p.name, p.asn))
            .collect::<Vec<_>>(),
    ));
    refresh_programs(ui, &cfg.programs);
    let t = &cfg.timing;
    ui.set_check_secs(t.check_secs as i32);
    ui.set_lookup_timeout_secs(t.lookup_timeout_secs as i32);
    ui.set_fail_limit(t.fail_limit as i32);
    ui.set_leak_secs(t.leak_secs as i32);
    ui.set_leak_timeout_secs(t.leak_timeout_secs as i32);
}

/// Wake whichever loop a timing key belongs to, so the new value counts now.
/// Timing edits waiting to be saved: the last value per setting, in the order first touched.
#[derive(Default)]
struct TimingEdits(Vec<(String, i32)>);

impl TimingEdits {
    fn push(&mut self, key: &str, value: i32) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some(edit) => edit.1 = value,
            None => self.0.push((key.to_string(), value)),
        }
    }
    fn take(&mut self) -> Vec<(String, i32)> {
        std::mem::take(&mut self.0)
    }
}

thread_local! {
    /// Clicks on a timing stepper are saved, logged and acted on once the user pauses.
    static TIMING_EDITS: std::cell::RefCell<TimingEdits> = std::cell::RefCell::new(TimingEdits::default());
    static TIMING_TIMER: slint::Timer = slint::Timer::default();
}

/// Keeps the last known place while ipleak.net is down and ipify reports the same IP,
/// so the status (and the log) doesn't flip between "with place" and "without".
fn fill_location(last: &mut Option<lookup::Located>, now: lookup::Located) -> lookup::Located {
    if now.place.is_some() {
        *last = Some(now.clone());
        return now;
    }
    match last {
        Some(known) if known.ip == now.ip => known.clone(),
        _ => {
            *last = None;
            now
        }
    }
}

fn wake_for_timing(key: &str) {
    if key.starts_with("leak") {
        wake_dns();
    } else {
        wake_ip();
    }
}

/// Redraw the program rows only. The watcher calls this every check.
fn refresh_programs(ui: &AppWindow, programs: &[Program]) {
    let rows = program_rows(programs);
    let current = ui.get_programs();
    let same_list = current.row_count() == rows.len()
        && current
            .iter()
            .zip(&rows)
            .all(|(old, new)| old.name == new.name);
    if same_list {
        // Update in place: replacing the model every few seconds would reset scrolling and clicks.
        for (i, row) in rows.into_iter().enumerate() {
            if current.row_data(i).as_ref() != Some(&row) {
                current.set_row_data(i, row);
            }
        }
    } else {
        // Added or removed: fresh rows, so no row keeps a switch state from its old neighbour.
        ui.set_programs(ModelRc::new(VecModel::from(rows)));
    }
}

/// Change the config, save it, and redraw the lists.
fn update(ui: &AppWindow, shared: &Shared, change: impl FnOnce(&mut Config)) {
    let cfg = {
        let mut c = shared.lock().unwrap();
        change(&mut c);
        c.clone()
    };
    if SAVE_BLOCKED.load(std::sync::atomic::Ordering::Relaxed) {
        ui.set_message(
            "Settings file could not be read, so changes are not saved. Fix it and restart.".into(),
        );
    } else if let Err(e) = config::save(&config::config_path(), &cfg) {
        ui.set_message(format!("Could not save settings: {e}").into());
    }
    refresh(ui, &cfg);
}

/// Set one timing value (clamped) from the Settings page. Returns the log line if it changed.
fn apply_timing(t: &mut config::Timing, key: &str, value: i32) -> Option<String> {
    let v = value.max(0) as u64;
    let mut next = t.clone();
    let line = match key {
        "check" => {
            next.check_secs = v;
            next = next.clamped();
            format!("Check IP every {} s", next.check_secs)
        }
        "lookup-timeout" => {
            next.lookup_timeout_secs = v;
            next = next.clamped();
            format!("IP lookup timeout {} s", next.lookup_timeout_secs)
        }
        "fail-limit" => {
            next.fail_limit = v.min(u32::MAX as u64) as u32;
            next = next.clamped();
            format!("Kill after {} failed checks", next.fail_limit)
        }
        "leak" => {
            next.leak_secs = v;
            next = next.clamped();
            format!("Leak checks every {} s", next.leak_secs)
        }
        "leak-timeout" => {
            next.leak_timeout_secs = v;
            next = next.clamped();
            format!("Leak check timeout {} s", next.leak_timeout_secs)
        }
        _ => return None,
    };
    if next == *t {
        return None;
    }
    *t = next;
    Some(line)
}

/// Is `ip` listed, switched on or off?
fn whitelist_has(entries: &[config::WhitelistEntry], ip: IpAddr) -> bool {
    entries.iter().any(|e| e.ip.trim().parse() == Ok(ip))
}

fn add_whitelist(ui: &AppWindow, shared: &Shared, ip: IpAddr) {
    let mut added = false;
    update(ui, shared, |c| {
        if !whitelist_has(&c.whitelist, ip) {
            c.whitelist
                .push(config::WhitelistEntry::new(ip.to_string()));
            added = true;
        }
    });
    if added {
        log_event(ui, &format!("Whitelisted {ip}"));
    }
}

/// Look up the public IP off the UI thread, then run `then` back on it.
fn lookup_then(
    ui: &AppWindow,
    timeout: Duration,
    then: impl FnOnce(AppWindow, Result<IpAddr, String>) + Send + 'static,
) {
    ui.set_message("Checking your current IP…".into());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(|| current_ip(timeout).map(|l| l.ip))
            .unwrap_or_else(|_| Err("internal error".into()));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_message(SharedString::new());
            then(ui, result);
        });
    });
}

fn current_ip(timeout: Duration) -> Result<lookup::Located, String> {
    // Debug builds only: README screenshots show a documentation IP, not the real one.
    #[cfg(debug_assertions)]
    if let Some(ip) = std::env::var("VKS_DEMO_IP")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return Ok(lookup::Located {
            ip,
            country_code: Some("DE".into()),
            place: Some("Germany, Frankfurt".into()),
        });
    }
    lookup::public_ip(proxy::system_proxy().as_deref(), timeout)
}

/// One DNS test. Debug builds: `VKS_DEMO_DNS` fakes a Cloudflare-only result for screenshots.
fn dns_test(
    cache: &mut HashMap<IpAddr, config::Provider>,
    timeout: Duration,
) -> Result<Vec<(IpAddr, config::Provider)>, String> {
    #[cfg(debug_assertions)]
    if std::env::var_os("VKS_DEMO_DNS").is_some() {
        let cf = config::Provider {
            asn: 13335,
            name: "Cloudflare, Inc.".into(),
        };
        return Ok(vec![("203.0.113.53".parse().unwrap(), cf)]);
    }
    let proxy = proxy::system_proxy();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dnsleak::run_test(proxy.as_deref(), cache, timeout)
    }))
    .unwrap_or_else(|_| Err("internal error".into()))
}

/// One IPv6 check. Debug builds: `VKS_DEMO_DNS` also fakes "no IPv6 route" for screenshots.
fn ipv6_test(
    timeout: Duration,
) -> (
    Result<config::Provider, String>,
    Option<(IpAddr, config::Provider)>,
) {
    #[cfg(debug_assertions)]
    if std::env::var_os("VKS_DEMO_DNS").is_some() {
        return (Err("demo".into()), None);
    }
    let proxy = proxy::system_proxy();
    std::panic::catch_unwind(|| ipv6leak::run_check(proxy.as_deref(), timeout))
        .unwrap_or_else(|_| (Err("internal error".into()), None))
}

/// Log line for a new leak verdict, `None` for Idle.
fn leak_log_line(label: &str, v: &LeakVerdict) -> Option<String> {
    match v {
        LeakVerdict::Warn(why) => Some(format!("{label} check failed: {why}")),
        other => dnsleak::status_suffix(label, other),
    }
}

/// Stores a new verdict for the watcher and logs it when it changed.
fn publish(
    weak: &slint::Weak<AppWindow>,
    label: &'static str,
    slot: &Mutex<LeakVerdict>,
    prev: &mut LeakVerdict,
    verdict: LeakVerdict,
) {
    let changed = std::mem::discriminant(&verdict) != std::mem::discriminant(prev)
        || matches!(verdict, LeakVerdict::Leak { .. }) && verdict != *prev;
    if let Some(line) = leak_log_line(label, &verdict).filter(|_| changed) {
        let _ = weak.upgrade_in_event_loop(move |ui| log_event(&ui, &line));
    }
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = verdict.clone();
    *prev = verdict;
}

/// Background loop for the DNS and IPv6 checks: every `leak_secs`, or right away when woken.
fn leak_watch(weak: slint::Weak<AppWindow>, shared: Shared, wake: std::sync::mpsc::Receiver<()>) {
    let mut cache = HashMap::new();
    let (mut prev_dns, mut prev_v6) = (LeakVerdict::Idle, LeakVerdict::Idle);
    loop {
        let (dns_on, v6_on, trusted, t) = {
            let c = shared.lock().unwrap_or_else(|p| p.into_inner());
            let watching = !decide::parse_whitelist(&c.whitelist).is_empty();
            (
                c.dns_check && watching,
                c.ipv6_check && watching,
                c.trusted_dns.clone(),
                c.timing.clone(),
            )
        };
        let timeout = Duration::from_secs(t.leak_timeout_secs);
        let dns = if dns_on && !trusted.is_empty() {
            dnsleak::judge(true, &trusted, dns_test(&mut cache, timeout), &prev_dns)
        } else {
            LeakVerdict::Idle
        };
        publish(&weak, "DNS", &DNS_VERDICT, &mut prev_dns, dns);
        let v6 = if v6_on {
            let (vpn, seen) = ipv6_test(timeout);
            ipv6leak::judge(true, vpn, seen, &prev_v6)
        } else {
            LeakVerdict::Idle
        };
        publish(&weak, "IPv6", &V6_VERDICT, &mut prev_v6, v6);
        // Drain extra wakes so several quick changes cause one test.
        if wake.recv_timeout(Duration::from_secs(t.leak_secs)).is_ok() {
            while wake.try_recv().is_ok() {}
        }
    }
}

/// This build's version, shown in the Updates section.
const VERSION: &str = env!("CARGO_PKG_VERSION");
const UPDATE_FIRST: Duration = Duration::from_secs(5);
const UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Wakes the update thread; `true` = a manual check from the button.
static UPDATE_WAKE: std::sync::OnceLock<std::sync::mpsc::Sender<bool>> = std::sync::OnceLock::new();
/// A downloaded, verified update waiting for Install now, with its expected SHA-256.
static READY: Mutex<Option<(update::Kind, PathBuf, String)>> = Mutex::new(None);

/// Program Files folders (Windows), without empty values or trailing slashes.
fn program_files() -> Vec<PathBuf> {
    if !cfg!(windows) {
        return Vec::new();
    }
    ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.trim_end_matches(['\\', '/']).to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// What one update run ended with.
enum UpdateOutcome {
    /// Status text to keep showing.
    Done(String),
    /// Something failed; the text is the error.
    Failed(String),
}

/// One check, and a download when there is something installable. Banner and log
/// lines go to the UI thread; the caller decides what the status line shows at the end.
fn update_run(
    weak: &slint::Weak<AppWindow>,
    status: &impl Fn(String),
    show: bool,
) -> UpdateOutcome {
    let log = |line: String| {
        let _ = weak.upgrade_in_event_loop(move |ui| log_event(&ui, &line));
    };
    let release = match update::check() {
        Ok(r) => r,
        Err(e) => return UpdateOutcome::Failed(e),
    };
    if !update::is_newer(&release.tag, VERSION) {
        // Nothing newer (a release may have been pulled): drop any ready download.
        update::clear_downloads();
        READY.lock().unwrap_or_else(|p| p.into_inner()).take();
        let _ = weak.upgrade_in_event_loop(|ui| ui.set_update_version(SharedString::new()));
        return UpdateOutcome::Done("Up to date".into());
    }
    let v = release
        .tag
        .strip_prefix('v')
        .unwrap_or(&release.tag)
        .to_string();
    let banner = |notice: bool| {
        if show {
            let v = v.clone();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_update_notice_only(notice);
                ui.set_update_version(v.into());
                if !notice {
                    // The banner is on the main page, under the Settings overlay.
                    ui.set_settings_open(false);
                    show_window(&ui); // it may be hidden in the tray
                }
            });
        }
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return UpdateOutcome::Failed(e.to_string()),
    };
    let kind = update::install_kind(update::OFFICIAL, &exe, &program_files());
    let Some(asset) = update::asset_name(kind) else {
        banner(true);
        return UpdateOutcome::Done(format!("Version {v} is available"));
    };
    log(format!("Update v{v} found, downloading"));
    status(format!("Downloading v{v}…"));
    match update::fetch(&release, asset) {
        Ok((path, hash)) => {
            log(format!("Update v{v} ready"));
            *READY.lock().unwrap_or_else(|p| p.into_inner()) = Some((kind, path, hash));
            banner(false);
            UpdateOutcome::Done(format!("Version {v} is ready"))
        }
        Err(e) => UpdateOutcome::Failed(e),
    }
}

/// Background loop for update checks: 5 s after start, then every 24 h, or when the
/// button asks. `quiet` (after a failed install) keeps the first automatic run from
/// showing the banner.
fn update_watch(
    weak: slint::Weak<AppWindow>,
    shared: Shared,
    wake: std::sync::mpsc::Receiver<bool>,
    mut quiet: bool,
) {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;
    let status = |state: String| {
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_update_status(format!("Version {VERSION} · {state}").into());
        });
    };
    let mut next_auto = Instant::now() + UPDATE_FIRST;
    // Status shown when an automatic run fails silently.
    let mut resting: Option<String> = None;
    loop {
        let manual = match wake.recv_timeout(next_auto.saturating_duration_since(Instant::now())) {
            Ok(mut manual) => {
                while let Ok(m) = wake.try_recv() {
                    manual |= m;
                }
                manual
            }
            Err(RecvTimeoutError::Timeout) => {
                next_auto = Instant::now() + UPDATE_INTERVAL;
                false
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let auto_on = shared.lock().unwrap_or_else(|p| p.into_inner()).auto_update;
        if !cfg!(target_arch = "x86_64") || !manual && !auto_on {
            continue;
        }
        status("Checking…".into());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            update_run(&weak, &status, manual || !quiet)
        }))
        .unwrap_or_else(|_| UpdateOutcome::Failed("internal error".into()));
        quiet = false;
        match outcome {
            UpdateOutcome::Done(state) => {
                status(state.clone());
                resting = Some(state);
            }
            UpdateOutcome::Failed(e) => {
                let line = format!("Update check failed: {e}");
                let _ = weak.upgrade_in_event_loop(move |ui| log_event(&ui, &line));
                if manual {
                    status(format!("Check failed: {e}"));
                } else {
                    let resting = resting.clone();
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_update_status(
                            match resting {
                                Some(state) => format!("Version {VERSION} · {state}"),
                                None => format!("Version {VERSION}"),
                            }
                            .into(),
                        );
                    });
                }
            }
        }
    }
}

/// Start the installer for an MSI update. The caller quits on `Ok`.
#[cfg(windows)]
fn run_msi(msi: &std::path::Path, exe: &std::path::Path) -> Result<(), String> {
    update::launch_msi(msi, exe)
}

#[cfg(not(windows))]
fn run_msi(_msi: &std::path::Path, _exe: &std::path::Path) -> Result<(), String> {
    Err("MSI updates are for Windows only".into())
}

/// Install now: swap the exe or run the MSI, then quit. UI thread only.
fn install_update(ui: &AppWindow) {
    let version = ui.get_update_version();
    ui.set_update_version(SharedString::new()); // no second click while this runs
    let ready = READY.lock().unwrap_or_else(|p| p.into_inner()).take();
    let Some((kind, new, hash)) = ready else {
        return;
    };
    // It may have sat in the user-writable update folder for days: check it again.
    let result = if update::verify(&new, &hash) {
        Ok(())
    } else {
        let _ = std::fs::remove_file(&new);
        Err("the download changed since it was checked".to_string())
    };
    let result = result
        .and_then(|()| std::env::current_exe().map_err(|e| e.to_string()))
        .and_then(|exe| match kind {
            update::Kind::Replace => update::restart_into(&exe, &new),
            update::Kind::Msi => run_msi(&new, &exe),
            update::Kind::NoticeOnly => Err("this build can't install updates".into()),
        });
    match result {
        Ok(()) => {
            let _ = slint::quit_event_loop();
        }
        Err(e) => {
            ui.set_message(
                format!("Couldn't update: {e}. Download it from the releases page.").into(),
            );
            ui.set_update_notice_only(true);
            ui.set_update_version(version);
        }
    }
}

#[cfg(windows)]
fn now_hms() -> String {
    let mut t = windows_sys::Win32::Foundation::SYSTEMTIME::default();
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

#[cfg(not(windows))]
fn now_hms() -> String {
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&now, &mut t) };
    format!("{:02}:{:02}:{:02}", t.tm_hour, t.tm_min, t.tm_sec)
}

/// Set once the tray icon is up and something shows it. Without it, close minimizes
/// instead of hiding, so protection never runs with no way back to the window.
static TRAY_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Linux: is a tray host (StatusNotifierWatcher) running? Stock GNOME has none without
/// the AppIndicator extension, and the icon would silently go nowhere.
#[cfg(target_os = "linux")]
fn tray_host_present() -> bool {
    std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.kde.StatusNotifierWatcher",
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("true"))
}

/// "killed a, b; could not kill c", or `None` when nothing matched.
fn kill_summary(report: &kill::KillReport) -> Option<String> {
    let mut parts = Vec::new();
    if !report.killed.is_empty() {
        parts.push(format!("killed {}", report.killed.join(", ")));
    }
    if !report.failed.is_empty() {
        parts.push(format!("could not kill {}", report.failed.join(", ")));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// Status suffix describing a kill, or `None` when nothing matched.
fn kill_note(report: &kill::KillReport, time: &str) -> Option<String> {
    kill_summary(report).map(|s| format!("last kill {time}: {s}"))
}

/// Runs one check; a panic becomes a red status instead of a dead watcher.
fn guarded(check: impl FnOnce() -> (&'static str, String)) -> (&'static str, String) {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)).unwrap_or_else(|panic| {
        let why = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        ("off", format!("Watcher error, retrying: {why}"))
    })
}

/// The one gate in front of every kill.
fn should_kill(verdict: &Verdict, protection: bool) -> bool {
    protection && matches!(verdict, Verdict::Kill(_))
}

/// The kill gate with the leak checks included.
/// With no active IP nothing is watched, so a leak verdict still in flight doesn't count.
fn should_kill_any(ip: &Verdict, leaks: &[&LeakVerdict], protection: bool) -> bool {
    should_kill(ip, protection)
        || protection
            && *ip != Verdict::Idle
            && leaks.iter().any(|v| matches!(v, LeakVerdict::Leak { .. }))
}

/// The IP status plus each leak check's part. A leak turns it red, a failed check amber.
fn combine_status(
    ip: (&'static str, String),
    leaks: &[(&str, &LeakVerdict)],
    protection: bool,
) -> (&'static str, String) {
    let (mut kind, mut text) = ip;
    let ip_ok = kind == "ok";
    for (label, v) in leaks {
        let Some(suffix) = dnsleak::status_suffix(label, v) else {
            continue;
        };
        text = format!("{text}  ·  {suffix}");
        kind = match v {
            LeakVerdict::Leak { .. } if protection => "off",
            LeakVerdict::Warn(_) if protection && ip_ok && kind == "ok" => "warn",
            _ => kind,
        };
    }
    (kind, text)
}

/// Status for one check. With protection off nothing is killed and the status stays grey.
/// `has_entries`: the whitelist lists IPs, even if all are switched off.
/// `place`: where the current IP is, shown after OK and OFF.
fn verdict_status(
    verdict: &Verdict,
    protection: bool,
    has_entries: bool,
    place: Option<&str>,
) -> (&'static str, String) {
    let at = place.map(|p| format!(" · {p}")).unwrap_or_default();
    let (kind, text) = match verdict {
        Verdict::Idle if has_entries => ("idle", "All IPs are switched off".to_string()),
        Verdict::Idle => ("idle", "Add an IP to start watching".to_string()),
        Verdict::Ok(ip) => ("ok", format!("VPN OK ({ip}){at}")),
        Verdict::Warn(reason) => ("warn", reason.clone()),
        Verdict::Kill(reason) => ("off", format!("VPN OFF: {reason}{at}")),
    };
    if protection {
        (kind, text)
    } else {
        ("idle", format!("Paused · {text}"))
    }
}

/// Background loop: check, decide, kill, report. Never overlaps itself.
fn watch(weak: slint::Weak<AppWindow>, shared: Shared, wake: std::sync::mpsc::Receiver<()>) {
    let mut decider = Decider::default();
    let mut sys = match sysinfo::System::new() {
        Ok(sys) => sys,
        Err(e) => {
            // Without a process list nothing can be killed: say so loudly instead of looking protected.
            let _ = weak.upgrade_in_event_loop(move |ui| {
                show_status(
                    &ui,
                    "off",
                    &format!("Cannot watch: failed to read processes ({e})"),
                    None,
                );
            });
            return;
        }
    };
    let mut last_kill: Option<String> = None;
    let mut last_status: Option<(&'static str, String)> = None;
    let mut last_location: Option<lookup::Located> = None;
    let mut last_alert: Option<std::time::Instant> = None;
    loop {
        let t = timing(&shared);
        decider.set_fail_limit(t.fail_limit);
        let mut killed_now: Option<String> = None;
        let mut country: Option<String> = None;
        let (kind, mut text) = guarded(|| {
            let (whitelist, has_entries) = {
                let c = shared.lock().unwrap_or_else(|p| p.into_inner());
                (
                    decide::parse_whitelist(&c.whitelist),
                    !c.whitelist.is_empty(),
                )
            };
            let looked = current_ip(Duration::from_secs(t.lookup_timeout_secs))
                .map(|l| fill_location(&mut last_location, l));
            let place = looked.as_ref().ok().and_then(|l| l.place.clone());
            country = looked.as_ref().ok().and_then(|l| l.country_code.clone());
            let verdict = decider.step(&whitelist, looked.map(|l| l.ip));
            // Read the lists after the (slow) lookup, so a switch flipped meanwhile counts.
            let (programs, protection) = {
                let c = shared.lock().unwrap_or_else(|p| p.into_inner());
                (c.programs.clone(), c.protection)
            };
            IP_OK.store(
                matches!(verdict, Verdict::Ok(_)),
                std::sync::atomic::Ordering::Relaxed,
            );
            let dns = DNS_VERDICT
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let v6 = V6_VERDICT.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let mut procs = kill::snapshot(&mut sys, kill::wants_packages(&programs));
            if should_kill_any(&verdict, &[&dns, &v6], protection) {
                #[allow(unused_mut)]
                let mut report = kill::kill_matching(&sys, &procs, &programs);
                #[cfg(windows)]
                if let Some(state) = helper_retry(&mut report, &programs)
                    && !report.failed.is_empty()
                {
                    let shared = shared.clone();
                    let _ = weak
                        .upgrade_in_event_loop(move |ui| show_helper(&ui, &shared, &state, true));
                }
                if let Some(note) = kill_note(&report, &now_hms()) {
                    last_kill = Some(note);
                }
                killed_now = kill_summary(&report);
                if !report.killed.is_empty() {
                    procs = kill::snapshot(&mut sys, kill::wants_packages(&programs)); // so the counts don't show what just died
                }
            }
            let me = std::process::id();
            let counts: HashMap<(String, bool), usize> = programs
                .iter()
                .map(|p| {
                    (
                        (p.name.to_lowercase(), p.children),
                        kill::targets(&procs, p, me).len(),
                    )
                })
                .collect();
            let shared = shared.clone();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                COUNTS.with(|c| *c.borrow_mut() = counts);
                let programs = shared
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .programs
                    .clone();
                refresh_programs(&ui, &programs);
            });
            combine_status(
                verdict_status(&verdict, protection, has_entries, place.as_deref()),
                &[("DNS", &dns), ("IPv6", &v6)],
                protection,
            )
        });
        let alert = (eventlog::went_off(last_status.as_ref().map(|(k, _)| *k), kind)
            && eventlog::alert_due(last_alert.map(|t| t.elapsed())))
        .then(|| text.clone());
        if alert.is_some() {
            last_alert = Some(std::time::Instant::now());
        }
        let mut events = Vec::new();
        if eventlog::status_changed(
            last_status.as_ref().map(|(k, t)| (*k, t.as_str())),
            kind,
            &text,
        ) {
            events.push(text.clone());
        }
        last_status = Some((kind, text.clone()));
        events.extend(killed_now.map(|s| format!("{}{}", s[..1].to_uppercase(), &s[1..])));
        if let Some(note) = &last_kill {
            text = format!("{text}  ·  {note}");
        }
        let _ = weak.upgrade_in_event_loop(move |ui| {
            show_status(&ui, kind, &text, country.as_deref());
            if let Some(alert) = &alert {
                notify("VPN is off", alert);
            }
            for e in &events {
                log_event(&ui, e);
            }
        });
        // Drain extra wakes so several quick changes cause one check.
        if wake.recv_timeout(Duration::from_secs(t.check_secs)).is_ok() {
            while wake.try_recv().is_ok() {}
        }
    }
}

/// The app's shield in the status colour (as the window's status dot), with a mark of
/// its own for each status, so it reads without colour too. Straight RGBA, `size` square.
fn tray_rgba(kind: &str, size: u32) -> Vec<u8> {
    let (fill, mark) = match kind {
        "ok" => ("#2e9d4d", "M22 32 L29 39 L43 24"),
        "off" => ("#d93a3a", "M25 25 L39 39 M39 25 L25 39"),
        "warn" => ("#e0a020", "M32 20 V33 M32 43 V43.5"),
        _ => ("#8a8a8a", "M23 32 H41"),
    };
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
        <path d="M32 4 L56 13 V30 C56 45 46 56 32 60 C18 56 8 45 8 30 V13 Z" fill="{fill}"/>
        <path d="{mark}" fill="none" stroke="#ffffff" stroke-width="7"
            stroke-linecap="round" stroke-linejoin="round"/></svg>"##
    );
    let tree = resvg::usvg::Tree::from_str(&svg, &resvg::usvg::Options::default())
        .expect("the tray icon's SVG is fixed");
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size).expect("a non-zero size");
    let scale = size as f32 / 64.0;
    resvg::render(
        &tree,
        resvg::tiny_skia::Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    pixmap
        .pixels()
        .iter()
        .flat_map(|p| {
            let c = p.demultiply();
            [c.red(), c.green(), c.blue(), c.alpha()]
        })
        .collect()
}

/// The tray's icon size in pixels, so the icon is drawn sharp at any display scale.
fn tray_size() -> u32 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};
        (unsafe { GetSystemMetrics(SM_CXSMICON) }).clamp(16, 64) as u32
    }
    #[cfg(not(windows))]
    32
}

fn tray_icon_for(kind: &str) -> Result<tray_icon::Icon, tray_icon::BadIcon> {
    let size = tray_size();
    tray_icon::Icon::from_rgba(tray_rgba(kind, size), size, size)
}

/// Windows cuts tray tooltips at 127 characters.
fn tray_tooltip(status: &str) -> String {
    let full = format!("VPN Kill Switch: {status}");
    if full.chars().count() <= 127 {
        return full;
    }
    full.chars().take(126).chain(std::iter::once('…')).collect()
}

thread_local! {
    /// The tray lives on the UI thread (it isn't Send); status updates run there too.
    static TRAY: std::cell::RefCell<Option<tray_icon::TrayIcon>> = const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// Decoded flags, so a check every few seconds doesn't decode the PNG again.
    static FLAGS: std::cell::RefCell<HashMap<String, slint::Image>> = std::cell::RefCell::new(HashMap::new());
}

/// Shows a status in the window and the tray, with the country's flag when known. UI thread only.
fn show_status(ui: &AppWindow, kind: &str, text: &str, flag: Option<&str>) {
    let image = flag.and_then(|code| {
        FLAGS.with(|cache| {
            let mut cache = cache.borrow_mut();
            if let Some(img) = cache.get(code) {
                return Some(img.clone());
            }
            let img = slint::Image::load_from_data(flags::png(code)?, Some("png")).ok()?;
            cache.insert(code.to_string(), img.clone());
            Some(img)
        })
    });
    ui.set_has_flag(image.is_some());
    if let Some(img) = image {
        ui.set_status_flag(img);
    }
    ui.set_status_kind(kind.into());
    ui.set_status_text(text.into());
    TRAY.with(|tray| {
        if let Some(tray) = tray.borrow().as_ref() {
            let _ = tray.set_icon(tray_icon_for(kind).ok());
            let _ = tray.set_tooltip(Some(tray_tooltip(text)));
        }
    });
}

/// A system notification. Windows: a balloon on our tray icon (Windows shows it as a
/// toast). Linux: notify-send, if installed. UI thread only.
#[cfg(windows)]
fn notify(title: &str, body: &str) {
    use windows_sys::Win32::UI::Shell::{
        NIF_INFO, NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    fn fill(dst: &mut [u16], s: &str) {
        let n = dst.len() - 1; // keep the terminating 0
        for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(n)) {
            *d = c;
        }
    }
    TRAY.with(|tray| {
        let Some(tray) = tray.borrow().as_ref().map(|t| t.window_handle()) else {
            return;
        };
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: tray,
            uFlags: NIF_INFO,
            dwInfoFlags: NIIF_WARNING | NIIF_RESPECT_QUIET_TIME,
            ..Default::default()
        };
        fill(&mut data.szInfoTitle, title);
        fill(&mut data.szInfo, body);
        // tray-icon doesn't expose the icon's id (a counter it shares with other ids, so 2
        // today). Its window holds only our icon, and a wrong id is just refused: try a few.
        for id in 1..=16 {
            data.uID = id;
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) } != 0 {
                break;
            }
        }
    });
}

#[cfg(not(windows))]
fn notify(title: &str, body: &str) {
    let mut cmd = std::process::Command::new("notify-send");
    cmd.args([
        "--app-name=VPN Kill Switch",
        "--urgency=critical",
        title,
        body,
    ]);
    // Wait off the UI thread so the child is reaped; a missing notify-send is fine.
    std::thread::spawn(move || cmd.status());
}

/// Show the window with the blended title bar. UI thread only.
fn show_window(ui: &AppWindow) {
    if ui.show().is_ok() {
        blend_titlebar_soon(ui);
    }
}

/// The native window appears a moment after `show()`; retry every 50 ms for up to 2 s.
fn blend_titlebar_soon(ui: &AppWindow) {
    fn attempt(weak: slint::Weak<AppWindow>, tries_left: u32) {
        let Some(ui) = weak.upgrade() else { return };
        if !titlebar::blend(ui.window(), ui.get_background_color(), ui.get_text_color())
            && tries_left > 0
        {
            slint::Timer::single_shot(Duration::from_millis(50), move || {
                attempt(weak, tries_left - 1)
            });
        }
    }
    attempt(ui.as_weak(), 40);
}

/// Minimize once the native window is on screen (Slint creates it when the loop starts).
fn minimize_soon(weak: slint::Weak<AppWindow>, tries_left: u32) {
    use slint::winit_030::WinitWindowAccessor;
    let Some(ui) = weak.upgrade() else { return };
    let shown = ui
        .window()
        .with_winit_window(|w| w.is_visible() == Some(true))
        .unwrap_or(false);
    if shown {
        ui.window().with_winit_window(|w| w.set_minimized(true));
    } else if tries_left > 0 {
        slint::Timer::single_shot(Duration::from_millis(50), move || {
            minimize_soon(weak, tries_left - 1)
        });
    }
}

/// Title bar buttons, dragging and edge resizing for the frameless window.
fn wire_window_controls(ui: &AppWindow) {
    use slint::winit_030::{WinitWindowAccessor, winit::window::ResizeDirection};
    use std::time::Instant;

    fn toggle_maximize(ui: &AppWindow) {
        let max = !ui.window().is_maximized();
        ui.window().set_maximized(max);
        ui.set_maximized(max);
    }

    let w = ui.as_weak();
    let last_press = std::cell::Cell::new(None::<Instant>);
    ui.on_start_drag(move || {
        let ui = w.unwrap();
        // shortcut: fixed 500 ms double-click window, not the user's system setting.
        let double = last_press
            .get()
            .is_some_and(|t| t.elapsed() < Duration::from_millis(500));
        last_press.set(if double { None } else { Some(Instant::now()) });
        if double {
            toggle_maximize(&ui);
        } else {
            ui.window().with_winit_window(|win| win.drag_window());
            // Dragging a maximized window off the top restores it.
            ui.set_maximized(ui.window().is_maximized());
        }
    });

    let w = ui.as_weak();
    ui.on_start_resize(move |edge| {
        let dir = match edge.as_str() {
            "n" => ResizeDirection::North,
            "s" => ResizeDirection::South,
            "w" => ResizeDirection::West,
            "e" => ResizeDirection::East,
            "nw" => ResizeDirection::NorthWest,
            "ne" => ResizeDirection::NorthEast,
            "sw" => ResizeDirection::SouthWest,
            _ => ResizeDirection::SouthEast,
        };
        w.unwrap()
            .window()
            .with_winit_window(|win| win.drag_resize_window(dir));
    });

    let w = ui.as_weak();
    ui.on_minimize(move || w.unwrap().window().set_minimized(true));
    let w = ui.as_weak();
    ui.on_toggle_maximize(move || toggle_maximize(&w.unwrap()));
    // Close hides to the tray, like the native close did; protection keeps running.
    // With no tray it minimizes instead, so the window can always be found again.
    let w = ui.as_weak();
    ui.on_close_window(move || {
        let ui = w.unwrap();
        if TRAY_OK.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = ui.hide();
        } else {
            ui.window().set_minimized(true);
        }
    });
}

/// Adds a program by name, typed or picked. False when the name is rejected.
fn add_program(ui: &AppWindow, shared: &Shared, text: &str) -> bool {
    let name = text.trim().to_string();
    if let Err(why) = kill::validate(&name) {
        ui.set_message(why.into());
        return false;
    }
    ui.set_message(SharedString::new());
    let mut added = false;
    update(ui, shared, |c| {
        if !c
            .programs
            .iter()
            .any(|p| p.name.to_lowercase() == name.to_lowercase())
        {
            c.programs.push(Program::new(name.clone()));
            added = true;
        }
    });
    if added {
        log_event(ui, &format!("Added program {name}"));
    }
    true
}

/// File name of a picked path, from either OS's separators (zenity ends with a newline).
fn picked_name(path: &str) -> Option<String> {
    let name = path
        .trim_end_matches(['\r', '\n'])
        .rsplit(['\\', '/'])
        .next()?;
    (!name.is_empty()).then(|| name.to_string())
}

/// Windows: the standard Open dialog, modal to the window. Runs on the UI thread.
#[cfg(windows)]
fn pick_program(ui: &AppWindow, then: impl FnOnce(AppWindow, Option<String>) + Send + 'static) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let owner = match ui
        .window()
        .window_handle()
        .window_handle()
        .map(|h| h.as_raw())
    {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get() as windows_sys::Win32::Foundation::HWND,
        _ => std::ptr::null_mut(),
    };
    let filter = wide("Programs (*.exe)\0*.exe\0All files\0*.*\0\0");
    let title = wide("Choose a program\0");
    let mut file = vec![0u16; 32768];
    // SAFETY: every pointer outlives the call; the struct is zeroed, then filled per the docs.
    let picked = unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = file.as_mut_ptr();
        ofn.nMaxFile = file.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        GetOpenFileNameW(&mut ofn) != 0
    };
    let path = picked.then(|| {
        let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
        String::from_utf16_lossy(&file[..len])
    });
    then(ui.clone_strong(), path);
}

/// Linux: zenity or kdialog on a worker thread; a non-zero exit is a cancel.
#[cfg(not(windows))]
fn pick_program(ui: &AppWindow, then: impl FnOnce(AppWindow, Option<String>) + Send + 'static) {
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let run = |cmd: &str, args: &[&str]| {
            std::process::Command::new(cmd)
                .args(args)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        let path = if on_path("zenity") {
            run("zenity", &["--file-selection", "--title=Choose a program"])
        } else {
            run("kdialog", &["--getopenfilename"])
        };
        let _ = weak.upgrade_in_event_loop(move |ui| then(ui, path));
    });
}

#[cfg(not(windows))]
fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

/// Windows always has the Open dialog; Linux needs zenity or kdialog.
fn can_browse() -> bool {
    #[cfg(windows)]
    return true;
    #[cfg(not(windows))]
    return on_path("zenity") || on_path("kdialog");
}

/// First run with a tray: move the icon out of the hidden `^` area, then never again.
#[cfg(windows)]
fn promote_tray_once(ui: &AppWindow, shared: &Shared) {
    if shared
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .tray_promoted
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let (weak, shared) = (ui.as_weak(), shared.clone());
    std::thread::spawn(move || {
        let outcome = trayvis::promote_once(&exe);
        if outcome == trayvis::Outcome::NotYet {
            return;
        }
        let _ = weak.upgrade_in_event_loop(move |ui| {
            update(&ui, &shared, |c| c.tray_promoted = true);
            if outcome == trayvis::Outcome::Promoted {
                log_event(&ui, "Tray icon pinned to the taskbar");
            }
        });
    });
}

/// Kills the app couldn't do (the program runs as admin) go to the helper, when it's usable.
/// Returns the helper state it read, or None when nothing failed.
#[cfg(windows)]
fn helper_retry(
    report: &mut kill::KillReport,
    programs: &[Program],
) -> Option<helperclient::HelperState> {
    use helperproto::{Reply, Request};
    if report.failed_pids.is_empty() {
        return None;
    }
    let state = helperclient::state();
    if !state.usable() {
        return Some(state);
    }
    let programs = helper_programs(programs);
    kill::retry_failed(report, |pid| {
        let programs = programs.clone();
        matches!(
            helperclient::request(Request::Kill { pid, programs }),
            Ok(Reply::Ok)
        )
    });
    Some(state)
}

/// The entries the helper may kill by: enabled and valid. The helper refuses a whole
/// request with one bad name, so a stale entry mustn't ride along.
#[cfg(any(windows, test))]
fn helper_programs(programs: &[Program]) -> Vec<Program> {
    programs
        .iter()
        .filter(|p| p.enabled && kill::validate(&p.name).is_ok())
        .cloned()
        .collect()
}

/// The banner offering the helper, if one is due: (text, button).
#[cfg(any(windows, test))]
fn helper_offer(
    state: &helperclient::HelperState,
    kill_failed: bool,
    dismissed: bool,
    offered_for: &str,
) -> Option<(&'static str, &'static str)> {
    use helperclient::HelperState::*;
    match state {
        Missing if kill_failed && !dismissed => Some((
            "Some programs need admin rights to kill. The admin helper kills them without asking each time.",
            "Install helper",
        )),
        NeedsUpdate { .. } | Incompatible if offered_for != VERSION => {
            Some(("The admin helper needs updating.", "Update"))
        }
        _ => None,
    }
}

/// Show the helper's state in Settings, and the offer banner when one is due.
#[cfg(windows)]
fn show_helper(
    ui: &AppWindow,
    shared: &Shared,
    state: &helperclient::HelperState,
    kill_failed: bool,
) {
    use helperclient::HelperState::*;
    ui.set_helper_state(
        match state {
            Missing => "missing",
            Ready => "ready",
            NeedsUpdate { .. } => "update",
            Incompatible => "incompatible",
        }
        .into(),
    );
    let (dismissed, offered) = {
        let c = shared.lock().unwrap_or_else(|p| p.into_inner());
        (c.helper_offer_dismissed, c.helper_update_offered.clone())
    };
    if !ui.get_helper_offer().is_empty() || ui.get_helper_busy() {
        return;
    }
    if let Some((text, action)) = helper_offer(state, kill_failed, dismissed, &offered) {
        ui.set_helper_offer(text.into());
        ui.set_helper_offer_action(action.into());
        if action == "Update" {
            update(ui, shared, |c| c.helper_update_offered = VERSION.into());
        }
    }
}

/// Read the helper's state off the UI thread, then show it.
#[cfg(windows)]
fn refresh_helper(weak: slint::Weak<AppWindow>, shared: Shared, kill_failed: bool) {
    let state = helperclient::state();
    let _ = weak.upgrade_in_event_loop(move |ui| show_helper(&ui, &shared, &state, kill_failed));
}

/// Install or remove the helper (one UAC prompt), then show the new state.
#[cfg(windows)]
fn run_helper_setup(weak: slint::Weak<AppWindow>, shared: Shared, flag: &'static str) {
    let Some(ui) = weak.upgrade() else {
        return;
    };
    ui.set_helper_busy(true);
    ui.set_helper_offer(SharedString::new());
    std::thread::spawn(move || {
        let result = helperclient::elevate(flag);
        let mut state = helperclient::state();
        // The service opens its pipe a moment after it starts.
        for _ in 0..15 {
            if result.is_err()
                || flag != "--install-helper"
                || state != helperclient::HelperState::Missing
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            state = helperclient::state();
        }
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_helper_busy(false);
            match result {
                Ok(()) if flag == "--install-helper" => log_event(&ui, "Admin helper installed"),
                Ok(()) => log_event(&ui, "Admin helper removed"),
                Err(e) => {
                    ui.set_message(e.clone().into());
                    log_event(&ui, &e);
                }
            }
            show_helper(&ui, &shared, &state, false);
        });
    });
}

/// Tray icon with Show / Quit. Must be built on the UI thread and kept alive.
/// Why "Kill all and exit" must not exit: something it was told to kill still runs.
fn kill_all_failure(report: &kill::KillReport) -> Option<String> {
    (!report.failed.is_empty()).then(|| {
        format!(
            "Could not kill {}, so the app stays open",
            report.failed.join(", ")
        )
    })
}

/// Kill every enabled program, protection on or off, then quit. Stays open if a kill failed.
fn kill_all_and_exit(shared: &Shared, weak: slint::Weak<AppWindow>) {
    let programs = shared
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .programs
        .clone();
    let failure = match sysinfo::System::new() {
        Ok(mut sys) => {
            let procs = kill::snapshot(&mut sys, kill::wants_packages(&programs));
            #[allow(unused_mut)]
            let mut report = kill::kill_matching(&sys, &procs, &programs);
            #[cfg(windows)]
            let _ = helper_retry(&mut report, &programs);
            kill_all_failure(&report)
        }
        Err(e) => Some(format!(
            "Could not read processes ({e}), so the app stays open"
        )),
    };
    match failure {
        None => {
            let _ = slint::invoke_from_event_loop(|| {
                let _ = slint::quit_event_loop();
            });
        }
        Some(msg) => {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                show_window(&ui);
                ui.set_message(msg.as_str().into());
                log_event(&ui, &msg);
            });
        }
    }
}

fn build_tray(
    ui: &AppWindow,
    shared: Shared,
) -> Result<tray_icon::TrayIcon, Box<dyn std::error::Error>> {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show = MenuItem::new("Show", true, None);
    let kill_exit = MenuItem::new("Kill all and exit", true, None);
    let quit = MenuItem::new("Quit (stops protection)", true, None);
    let menu = Menu::new();
    menu.append(&show)?;
    menu.append(&kill_exit)?;
    menu.append(&quit)?;
    let (show_id, quit_id) = (show.id().clone(), quit.id().clone());
    let kill_exit_id = kill_exit.id().clone();

    let weak = ui.as_weak();
    let kill_weak = ui.as_weak();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        if e.id == show_id {
            let _ = weak.upgrade_in_event_loop(|ui| {
                show_window(&ui);
            });
        } else if e.id == kill_exit_id {
            kill_all_and_exit(&shared, kill_weak.clone());
        } else if e.id == quit_id {
            let _ = slint::invoke_from_event_loop(|| {
                let _ = slint::quit_event_loop();
            });
        }
    })));
    let weak = ui.as_weak();
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = e
        {
            let _ = weak.upgrade_in_event_loop(|ui| {
                show_window(&ui);
            });
        }
    }));

    // Grey until the first check; show_status recolours it after every check.
    Ok(TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(tray_tooltip("Starting…"))
        .with_icon(tray_icon_for("idle")?)
        .build()?)
}

fn main() -> Result<(), slint::PlatformError> {
    let args: Vec<String> = std::env::args().collect();
    // The admin helper's own modes run before anything else and never show a window.
    #[cfg(windows)]
    if let Some(code) = helper::dispatch(&args) {
        std::process::exit(code);
    }
    let updated = args.iter().any(|a| a == "--updated");
    // Started at login: stay in the tray.
    let hidden = args.iter().any(|a| a == "--hidden");
    // The update thread's initial `quiet`: the install failed, don't ask again right away.
    let later = args.iter().any(|a| a == "--update-later");
    let mut claimed = instance::claim();
    if updated {
        // The old copy is still quitting and holds the name: retry for up to 30 s.
        for _ in 0..150 {
            if matches!(claimed, instance::Instance::First(_)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            claimed = instance::claim();
        }
    }
    let instance::Instance::First(show_signal) = claimed else {
        return Ok(()); // the running copy shows its window
    };
    if let Ok(exe) = std::env::current_exe() {
        update::remove_old(&exe);
    }
    let ui = AppWindow::new()?;
    let cfg = config::load(&config::config_path()).unwrap_or_else(|e| {
        SAVE_BLOCKED.store(true, std::sync::atomic::Ordering::Relaxed);
        ui.set_message(
            format!("{e}. Changes won't be saved until it is fixed and the app restarted.").into(),
        );
        Config::default()
    });
    refresh(&ui, &cfg);
    ui.set_pinned(cfg.pinned);
    ui.set_theme(cfg.theme.as_str().into());
    ui.invoke_apply_theme();
    // Debug builds only: open Settings at start, for screenshots.
    #[cfg(debug_assertions)]
    if std::env::var_os("VKS_DEMO_SETTINGS").is_some() {
        ui.set_settings_open(true);
    }
    ui.set_auto_update(cfg.auto_update);
    // A moved portable copy: point the login entry at the exe that's running now.
    // Release builds only, so a test copy never takes over the real entry.
    #[cfg(not(debug_assertions))]
    if let Ok(exe) = std::env::current_exe()
        && autostart::needs_rewrite(
            autostart::current().as_deref(),
            &exe,
            std::path::Path::exists,
        )
        && autostart::enable(&exe).is_ok()
    {
        log_event(
            &ui,
            &format!("{}: now starts {}", autostart::LABEL, exe.display()),
        );
    }
    ui.set_autostart(autostart::current().is_some());
    ui.set_autostart_label(autostart::LABEL.into());
    ui.set_can_browse(can_browse());
    ui.set_update_status(format!("Version {VERSION}").into());
    let shared: Shared = Arc::new(Mutex::new(cfg));

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_add_ip(move |text| {
        let s = s.clone();
        let text = text.to_string();
        let ui = w.unwrap();
        let timeout = Duration::from_secs(timing(&s).lookup_timeout_secs);
        lookup_then(
            &ui,
            timeout,
            move |ui, current| match decide::check_typed_ip(&text, current) {
                Ok(ip) => {
                    add_whitelist(&ui, &s, ip);
                    ui.set_ip_draft(SharedString::new());
                }
                Err(msg) => ui.set_message(msg.into()),
            },
        );
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_add_current_ip(move || {
        let timeout = Duration::from_secs(timing(&s).lookup_timeout_secs);
        lookup_then(&w.unwrap(), timeout, |ui, current| match current {
            Ok(ip) => ui.set_pending_ip(ip.to_string().into()),
            Err(e) => ui.set_message(format!("Could not check your current IP: {e}").into()),
        });
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_confirm_add(move || {
        let ui = w.unwrap();
        if let Ok(ip) = ui.get_pending_ip().parse() {
            add_whitelist(&ui, &s, ip);
        }
        ui.set_pending_ip(SharedString::new());
    });

    let w = ui.as_weak();
    ui.on_cancel_add(move || w.unwrap().set_pending_ip(SharedString::new()));

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_remove_ip(move |i| {
        let ui = w.unwrap();
        let mut removed = None;
        update(&ui, &s, |c| {
            if (i as usize) < c.whitelist.len() {
                removed = Some(c.whitelist.remove(i as usize));
            }
        });
        if let Some(e) = removed {
            log_event(&ui, &format!("Removed {} from the whitelist", e.ip));
            wake_dns(); // drop a stale DNS/IPv6 verdict now, not up to 30 s later
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_timing(move |key, value| {
        TIMING_EDITS.with(|e| e.borrow_mut().push(&key, value));
        let (s, w) = (s.clone(), w.clone());
        TIMING_TIMER.with(|t| {
            t.start(
                slint::TimerMode::SingleShot,
                Duration::from_millis(700),
                move || {
                    let Some(ui) = w.upgrade() else { return };
                    for (key, value) in TIMING_EDITS.with(|e| e.borrow_mut().take()) {
                        let mut line = None;
                        update(&ui, &s, |c| line = apply_timing(&mut c.timing, &key, value));
                        if let Some(line) = line {
                            log_event(&ui, &line);
                            wake_for_timing(&key);
                        }
                    }
                },
            )
        });
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_reset_timing(move || {
        let ui = w.unwrap();
        // Unsaved clicks would otherwise land after the reset.
        TIMING_TIMER.with(|t| t.stop());
        TIMING_EDITS.with(|e| e.borrow_mut().take());
        let mut changed = false;
        update(&ui, &s, |c| {
            changed = c.timing != config::Timing::default();
            c.timing = config::Timing::default();
        });
        if changed {
            log_event(&ui, "Timing reset to defaults");
            wake_ip();
            wake_dns();
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_ip_enabled(move |i, on| {
        let ui = w.unwrap();
        let mut ip = None;
        update(&ui, &s, |c| {
            if let Some(e) = c.whitelist.get_mut(i as usize) {
                e.enabled = on;
                ip = Some(e.ip.clone());
            }
        });
        if let Some(ip) = ip {
            log_event(
                &ui,
                &format!("{ip} {}", if on { "enabled" } else { "disabled" }),
            );
            wake_dns(); // drop a stale DNS/IPv6 verdict now, not up to 30 s later
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_add_program(move |text| {
        let ui = w.unwrap();
        if add_program(&ui, &s, &text) {
            ui.set_program_draft(SharedString::new());
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_browse_program(move || {
        let s = s.clone();
        pick_program(&w.unwrap(), move |ui, path| {
            if let Some(name) = path.as_deref().and_then(picked_name) {
                add_program(&ui, &s, &name);
            }
        });
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_program_enabled(move |i, on| {
        let ui = w.unwrap();
        let mut name = None;
        update(&ui, &s, |c| {
            if let Some(p) = c.programs.get_mut(i as usize) {
                p.enabled = on;
                name = Some(p.name.clone());
            }
        });
        if let Some(name) = name {
            log_event(
                &ui,
                &format!("{name} {}", if on { "enabled" } else { "disabled" }),
            );
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_program_children(move |i, on| {
        let ui = w.unwrap();
        let mut name = None;
        update(&ui, &s, |c| {
            if let Some(p) = c.programs.get_mut(i as usize) {
                p.children = on;
                name = Some(p.name.clone());
            }
        });
        if let Some(name) = name {
            log_event(
                &ui,
                &format!("{name}: kill children {}", if on { "on" } else { "off" }),
            );
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_protection(move |on| {
        let ui = w.unwrap();
        update(&ui, &s, |c| c.protection = on);
        log_event(
            &ui,
            if on {
                "Protection turned on"
            } else {
                "Protection turned off: nothing will be killed"
            },
        );
        // The next check (a few seconds) brings the full status.
        show_status(
            &ui,
            "idle",
            if on {
                "Protection on · checking…"
            } else {
                "Paused · checking…"
            },
            None,
        );
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_remove_program(move |i| {
        let ui = w.unwrap();
        let mut removed = None;
        update(&ui, &s, |c| {
            if (i as usize) < c.programs.len() {
                removed = Some(c.programs.remove(i as usize).name);
            }
        });
        if let Some(name) = removed {
            log_event(&ui, &format!("Removed program {name}"));
        }
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_pinned(move |on| {
        let ui = w.unwrap();
        update(&ui, &s, |c| c.pinned = on);
        log_event(&ui, if on { "Pinned on top" } else { "Unpinned" });
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_theme(move |theme| {
        let ui = w.unwrap();
        update(&ui, &s, |c| c.theme = theme.to_string());
        blend_titlebar_soon(&ui); // the bar must follow the new background
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_dns_check(move |on| {
        let ui = w.unwrap();
        let mut none_trusted = false;
        update(&ui, &s, |c| {
            c.dns_check = on;
            none_trusted = c.trusted_dns.is_empty();
        });
        log_event(
            &ui,
            if on {
                "DNS leak check turned on"
            } else {
                "DNS leak check turned off"
            },
        );
        if on && none_trusted {
            ui.set_message("With your VPN on, click Trust current DNS to start checking.".into());
        }
        wake_dns();
    });

    let s = shared.clone();
    let s2 = shared.clone();
    let w = ui.as_weak();
    ui.on_set_ipv6_check(move |on| {
        let ui = w.unwrap();
        update(&ui, &s2, |c| c.ipv6_check = on);
        log_event(
            &ui,
            if on {
                "IPv6 leak check turned on"
            } else {
                "IPv6 leak check turned off"
            },
        );
        wake_dns();
    });

    let w = ui.as_weak();
    ui.on_trust_dns(move || {
        let ui = w.unwrap();
        if !IP_OK.load(std::sync::atomic::Ordering::Relaxed) {
            ui.set_message(
                "Turn your VPN on first: the IP check must be green to trust its DNS.".into(),
            );
            return;
        }
        ui.set_message("Testing your DNS…".into());
        let weak = ui.as_weak();
        let s = s.clone();
        std::thread::spawn(move || {
            let timeout = Duration::from_secs(timing(&s).leak_timeout_secs);
            let result = dns_test(&mut HashMap::new(), timeout);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_message(SharedString::new());
                match result {
                    Err(e) => ui.set_message(format!("DNS test failed: {e}").into()),
                    Ok(seen) => {
                        let trusted: Vec<u32> = s
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .trusted_dns
                            .iter()
                            .map(|p| p.asn)
                            .collect();
                        let mut new: Vec<config::Provider> = Vec::new();
                        for (_, p) in seen {
                            if !trusted.contains(&p.asn) && !new.iter().any(|n| n.asn == p.asn) {
                                new.push(p);
                            }
                        }
                        if new.is_empty() {
                            ui.set_message(
                                "Your current DNS providers are already trusted.".into(),
                            );
                        } else {
                            ui.set_pending_dns(
                                new.iter()
                                    .map(|p| format!("{} (AS{})", p.name, p.asn))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                                    .into(),
                            );
                            PENDING_DNS.with(|p| *p.borrow_mut() = new);
                        }
                    }
                }
            });
        });
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_confirm_trust(move || {
        let ui = w.unwrap();
        let new = PENDING_DNS.with(|p| std::mem::take(&mut *p.borrow_mut()));
        let mut added = Vec::new();
        update(&ui, &s, |c| {
            for p in new {
                if !c.trusted_dns.iter().any(|t| t.asn == p.asn) {
                    added.push(format!("{} (AS{})", p.name, p.asn));
                    c.trusted_dns.push(p);
                }
            }
        });
        for a in added {
            log_event(&ui, &format!("Trusted DNS provider {a}"));
        }
        ui.set_pending_dns(SharedString::new());
        wake_dns();
    });

    let w = ui.as_weak();
    ui.on_cancel_trust(move || {
        PENDING_DNS.with(|p| p.borrow_mut().clear());
        w.unwrap().set_pending_dns(SharedString::new());
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_remove_dns(move |i| {
        let ui = w.unwrap();
        let mut removed = None;
        update(&ui, &s, |c| {
            if (i as usize) < c.trusted_dns.len() {
                removed = Some(c.trusted_dns.remove(i as usize));
            }
        });
        if let Some(p) = removed {
            log_event(
                &ui,
                &format!("Stopped trusting DNS provider {} (AS{})", p.name, p.asn),
            );
        }
        wake_dns();
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_set_auto_update(move |on| update(&w.unwrap(), &s, |c| c.auto_update = on));

    let w = ui.as_weak();
    ui.on_set_autostart(move |on| {
        let ui = w.unwrap();
        let result = if on {
            std::env::current_exe()
                .map_err(|e| format!("Could not find the app's exe: {e}"))
                .and_then(|exe| autostart::enable(&exe))
        } else {
            autostart::disable()
        };
        match result {
            Ok(()) => log_event(
                &ui,
                &format!("{} {}", autostart::LABEL, if on { "on" } else { "off" }),
            ),
            Err(e) => {
                ui.set_autostart(!on);
                ui.set_message(e.clone().into());
                log_event(&ui, &e);
            }
        }
    });

    #[cfg(windows)]
    {
        ui.set_can_helper(true);
        let (w, s) = (ui.as_weak(), shared.clone());
        ui.on_helper_install(move || run_helper_setup(w.clone(), s.clone(), "--install-helper"));
        let (w, s) = (ui.as_weak(), shared.clone());
        ui.on_helper_remove(move || run_helper_setup(w.clone(), s.clone(), "--remove-helper"));
        let (w, s) = (ui.as_weak(), shared.clone());
        ui.on_settings_opened(move || {
            let (w, s) = (w.clone(), s.clone());
            std::thread::spawn(move || refresh_helper(w, s, false));
        });
        let (w, s) = (ui.as_weak(), shared.clone());
        ui.on_helper_offer_dismiss(move || {
            let ui = w.unwrap();
            if ui.get_helper_offer_action() == "Install helper" {
                update(&ui, &s, |c| c.helper_offer_dismissed = true);
            }
            ui.set_helper_offer(SharedString::new());
        });
        let (w, s) = (ui.as_weak(), shared.clone());
        std::thread::spawn(move || refresh_helper(w, s, false));
    }

    let w = ui.as_weak();
    ui.on_check_update(move || {
        if !cfg!(target_arch = "x86_64") {
            w.unwrap().set_update_status(
                format!("Version {VERSION} · Updates are published for x86-64 only").into(),
            );
        } else if let Some(tx) = UPDATE_WAKE.get() {
            let _ = tx.send(true);
        }
    });

    let w = ui.as_weak();
    ui.on_later_update(move || w.unwrap().set_update_version(SharedString::new()));
    ui.on_open_releases(update::open_releases_page);
    ui.on_open_github(|| update::open_url(env!("CARGO_PKG_REPOSITORY")));
    let w = ui.as_weak();
    ui.on_copy_log(move || {
        let text = LOG.with(|log| {
            log.borrow()
                .lines()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        });
        w.unwrap().invoke_copy_text(text.into());
    });
    let w = ui.as_weak();
    ui.on_install_update(move || install_update(&w.unwrap()));

    wire_window_controls(&ui);

    let (tx, rx) = std::sync::mpsc::channel();
    let _ = DNS_WAKE.set(tx);
    let weak = ui.as_weak();
    let s = shared.clone();
    std::thread::spawn(move || leak_watch(weak, s, rx));

    let (tx, rx) = std::sync::mpsc::channel();
    let _ = UPDATE_WAKE.set(tx);
    let weak = ui.as_weak();
    let s = shared.clone();
    std::thread::spawn(move || update_watch(weak, s, rx, later));

    let weak = ui.as_weak();
    let s = shared.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = IP_WAKE.set(tx);
    std::thread::spawn(move || watch(weak, s, rx));

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        instance::wait_for_show(show_signal, || {
            weak.upgrade_in_event_loop(|ui| {
                show_window(&ui);
            })
            .is_ok()
        })
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_kill_all_exit(move || kill_all_and_exit(&s, w.clone()));

    // Without a tray the window is the only way back in, so keep going but say so.
    match build_tray(&ui, shared.clone()) {
        Ok(tray) => {
            TRAY.with(|t| *t.borrow_mut() = Some(tray));
            #[cfg(target_os = "linux")]
            let shown = tray_host_present();
            #[cfg(not(target_os = "linux"))]
            let shown = true;
            if shown {
                TRAY_OK.store(true, std::sync::atomic::Ordering::Relaxed);
                #[cfg(windows)]
                promote_tray_once(&ui, &shared);
            } else {
                ui.set_message("No tray on this desktop: close minimizes instead".into());
            }
        }
        Err(e) => ui.set_message(format!("Tray icon failed: {e}. Close minimizes instead").into()),
    }

    // Closing the window only hides it; the loop (and protection) runs until tray Quit.
    // A login start stays in the tray; with no tray it shows minimized so it can be found.
    if !(hidden && TRAY_OK.load(std::sync::atomic::Ordering::Relaxed)) {
        ui.show()?;
        blend_titlebar_soon(&ui);
        if hidden {
            // The native window only exists once the loop runs; minimize it then.
            minimize_soon(ui.as_weak(), 40);
        }
    }
    slint::run_event_loop_until_quit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_programs_skip_bad_entries() {
        let mut off = Program::new("off.exe");
        off.enabled = false;
        let programs = [Program::new("telegram"), Program::new("*e*"), off];
        assert_eq!(helper_programs(&programs), [Program::new("telegram")]);
    }

    #[test]
    fn helper_offer_rules() {
        use helperclient::HelperState::*;
        let need = NeedsUpdate {
            helper: "0.0.1".into(),
        };
        // missing: only after a failed kill, and never once dismissed
        assert_eq!(helper_offer(&Missing, false, false, ""), None);
        assert_eq!(
            helper_offer(&Missing, true, false, "").map(|o| o.1),
            Some("Install helper")
        );
        assert_eq!(helper_offer(&Missing, true, true, ""), None);
        // outdated: once per app version
        assert_eq!(
            helper_offer(&need, false, false, "").map(|o| o.1),
            Some("Update")
        );
        assert_eq!(
            helper_offer(&Incompatible, false, false, "").map(|o| o.1),
            Some("Update")
        );
        assert_eq!(helper_offer(&need, false, false, VERSION), None);
        assert_eq!(helper_offer(&Ready, true, false, ""), None);
    }

    #[test]
    fn panicking_check_turns_red() {
        let (kind, text) = guarded(|| panic!("boom"));
        assert_eq!(kind, "off");
        assert!(text.starts_with("Watcher error"), "{text}");
        assert_eq!(
            guarded(|| ("ok", "fine".into())),
            ("ok", "fine".to_string())
        );
    }

    #[test]
    fn kills_only_when_protected_and_vpn_off() {
        let off = Verdict::Kill("x".into());
        assert!(should_kill(&off, true));
        assert!(!should_kill(&off, false));
        assert!(!should_kill(&Verdict::Ok("1.2.3.4".parse().unwrap()), true));
        assert!(!should_kill(&Verdict::Warn("x".into()), true));
        assert!(!should_kill(&Verdict::Idle, true));
    }

    #[test]
    fn no_active_ip_ignores_stale_leaks() {
        let leak = LeakVerdict::Leak {
            name: "ISP".into(),
            ip: "9.9.9.9".parse().unwrap(),
        };
        assert!(!should_kill_any(&Verdict::Idle, &[&leak], true));
        let ok = Verdict::Ok("1.2.3.4".parse().unwrap());
        assert!(should_kill_any(&ok, &[&leak], true));
    }

    #[test]
    fn kill_all_stays_open_when_a_kill_fails() {
        let ok = kill::KillReport {
            killed: vec!["a.exe".into()],
            failed: vec![],
            ..Default::default()
        };
        assert_eq!(kill_all_failure(&ok), None);
        let bad = kill::KillReport {
            killed: vec![],
            failed: vec!["b.exe".into()],
            ..Default::default()
        };
        assert_eq!(
            kill_all_failure(&bad).as_deref(),
            Some("Could not kill b.exe, so the app stays open")
        );
    }

    #[test]
    fn apply_timing_clamps_and_logs() {
        let mut t = config::Timing::default();
        assert_eq!(
            apply_timing(&mut t, "check", 5).as_deref(),
            Some("Check IP every 5 s")
        );
        assert_eq!(apply_timing(&mut t, "check", 5), None); // unchanged
        assert_eq!(
            apply_timing(&mut t, "fail-limit", 9).as_deref(),
            Some("Kill after 5 failed checks")
        );
        assert_eq!(
            apply_timing(&mut t, "leak", 1).as_deref(),
            Some("Leak checks every 10 s")
        );
        assert_eq!(apply_timing(&mut t, "nope", 1), None);
        assert_eq!((t.check_secs, t.fail_limit, t.leak_secs), (5, 5, 10));
    }

    #[test]
    fn picked_path_to_name() {
        assert_eq!(
            picked_name(r"C:\Program Files\Telegram Desktop\Telegram.exe").as_deref(),
            Some("Telegram.exe")
        );
        assert_eq!(
            picked_name("/opt/apps/firefox\n").as_deref(),
            Some("firefox")
        );
        assert_eq!(picked_name(""), None);
        assert_eq!(picked_name("\n"), None);
    }

    #[test]
    fn timing_edits_coalesce_per_setting() {
        let mut e = TimingEdits::default();
        e.push("check", 6);
        e.push("leak", 40);
        e.push("check", 60);
        assert_eq!(
            e.take(),
            vec![("check".to_string(), 60), ("leak".to_string(), 40)]
        );
        assert!(e.take().is_empty());
    }

    #[test]
    fn location_kept_when_fallback_has_none() {
        let de = |ip: &str| lookup::Located {
            ip: ip.parse().unwrap(),
            country_code: Some("DE".into()),
            place: Some("Germany".into()),
        };
        let bare = |ip: &str| lookup::Located {
            ip: ip.parse().unwrap(),
            country_code: None,
            place: None,
        };
        let mut last = None;
        assert_eq!(fill_location(&mut last, de("1.2.3.4")), de("1.2.3.4"));
        // ipify answered for the same IP: keep the place, so the status doesn't flicker.
        assert_eq!(fill_location(&mut last, bare("1.2.3.4")), de("1.2.3.4"));
        // A different IP never borrows the old place.
        assert_eq!(fill_location(&mut last, bare("5.6.7.8")), bare("5.6.7.8"));
        assert_eq!(fill_location(&mut last, bare("1.2.3.4")), bare("1.2.3.4"));
    }

    #[test]
    fn status_shows_place() {
        let ok = Verdict::Ok("1.2.3.4".parse().unwrap());
        assert_eq!(
            verdict_status(&ok, true, true, Some("Germany, Frankfurt")).1,
            "VPN OK (1.2.3.4) · Germany, Frankfurt"
        );
        assert_eq!(verdict_status(&ok, true, true, None).1, "VPN OK (1.2.3.4)");
        let off = Verdict::Kill("IP 5.6.7.8 not in whitelist".into());
        assert_eq!(
            verdict_status(&off, true, true, Some("Iran")).1,
            "VPN OFF: IP 5.6.7.8 not in whitelist · Iran"
        );
        assert_eq!(
            verdict_status(&Verdict::Warn("x".into()), true, true, Some("Iran")).1,
            "x"
        );
    }

    #[test]
    fn idle_text_says_why() {
        assert_eq!(
            verdict_status(&Verdict::Idle, true, false, None).1,
            "Add an IP to start watching"
        );
        assert_eq!(
            verdict_status(&Verdict::Idle, true, true, None).1,
            "All IPs are switched off"
        );
    }

    #[test]
    fn add_ignores_duplicate_even_if_disabled() {
        let wl = [config::WhitelistEntry {
            ip: "1.2.3.4".into(),
            enabled: false,
        }];
        assert!(whitelist_has(&wl, "1.2.3.4".parse().unwrap()));
        assert!(!whitelist_has(&wl, "1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn paused_never_red_and_says_so() {
        let kill = Verdict::Kill("IP 1.1.1.1 not in whitelist".into());
        assert_eq!(verdict_status(&kill, true, false, None).0, "off");
        let (kind, text) = verdict_status(&kill, false, false, None);
        assert_eq!(kind, "idle");
        assert_eq!(text, "Paused · VPN OFF: IP 1.1.1.1 not in whitelist");
        let ok = Verdict::Ok("1.2.3.4".parse().unwrap());
        assert_eq!(
            verdict_status(&ok, false, false, None),
            ("idle", "Paused · VPN OK (1.2.3.4)".to_string())
        );
        assert_eq!(
            verdict_status(&ok, true, false, None),
            ("ok", "VPN OK (1.2.3.4)".to_string())
        );
    }

    #[test]
    fn leaks_kill_only_when_protected() {
        let leak = LeakVerdict::Leak {
            name: "Home ISP".into(),
            ip: "10.9.8.7".parse().unwrap(),
        };
        let ok = Verdict::Ok("1.2.3.4".parse().unwrap());
        assert!(should_kill_any(&ok, &[&LeakVerdict::Ok, &leak], true));
        assert!(!should_kill_any(&ok, &[&leak], false));
        assert!(!should_kill_any(
            &ok,
            &[&LeakVerdict::Warn("x".into()), &LeakVerdict::Ok],
            true
        ));
        assert!(should_kill_any(
            &Verdict::Kill("x".into()),
            &[&LeakVerdict::Ok],
            true
        ));
    }

    #[test]
    fn combine_status_formats() {
        let ok = || ("ok", "VPN OK (1.2.3.4)".to_string());
        assert_eq!(
            combine_status(
                ok(),
                &[("DNS", &LeakVerdict::Ok), ("IPv6", &LeakVerdict::Ok)],
                true
            ),
            ("ok", "VPN OK (1.2.3.4)  ·  DNS OK  ·  IPv6 OK".to_string())
        );
        assert_eq!(
            combine_status(ok(), &[("DNS", &LeakVerdict::Idle)], true),
            ok()
        );
        let leak = LeakVerdict::Leak {
            name: "Home ISP".into(),
            ip: "2001:db8::7".parse().unwrap(),
        };
        assert_eq!(
            combine_status(ok(), &[("DNS", &LeakVerdict::Idle), ("IPv6", &leak)], true),
            (
                "off",
                "VPN OK (1.2.3.4)  ·  IPv6 leak: Home ISP (2001:db8::7)".to_string()
            )
        );
        let paused = ("idle", "Paused · VPN OK (1.2.3.4)".to_string());
        assert_eq!(combine_status(paused, &[("IPv6", &leak)], false).0, "idle");
    }

    #[test]
    fn tray_icon_is_a_shield_in_the_status_colour() {
        let px = |img: &[u8], size: usize, x: usize, y: usize| {
            let i = (y * size + x) * 4;
            [img[i], img[i + 1], img[i + 2], img[i + 3]]
        };
        for size in [16, 24, 32] {
            for (kind, rgb) in [
                ("ok", [0x2e, 0x9d, 0x4d]),
                ("off", [0xd9, 0x3a, 0x3a]),
                ("warn", [0xe0, 0xa0, 0x20]),
                ("idle", [0x8a, 0x8a, 0x8a]),
            ] {
                let img = tray_rgba(kind, size);
                assert_eq!(img.len(), size as usize * size as usize * 4);
                let s = size as usize;
                // Outside the shield: clear. Its upper left, clear of the mark: the colour.
                assert_eq!(px(&img, s, 0, s - 1)[3], 0, "{kind} {size}");
                assert_eq!(
                    px(&img, s, s / 4, s / 4),
                    [rgb[0], rgb[1], rgb[2], 0xff],
                    "{kind} {size}"
                );
            }
        }
        // Each status has its own mark, not just its own colour.
        let marks: Vec<Vec<u8>> = ["ok", "off", "warn", "idle"]
            .iter()
            .map(|k| {
                tray_rgba(k, 32)
                    .chunks(4)
                    .map(|p| (p[0] == 0xff) as u8)
                    .collect()
            })
            .collect();
        for i in 0..marks.len() {
            for j in i + 1..marks.len() {
                assert_ne!(marks[i], marks[j]);
            }
        }
    }

    #[test]
    fn tray_tooltip_fits_windows_limit() {
        assert_eq!(
            tray_tooltip("VPN OK (1.2.3.4)"),
            "VPN Kill Switch: VPN OK (1.2.3.4)"
        );
        let long = tray_tooltip(&"x".repeat(300));
        assert!(long.chars().count() <= 127 && long.ends_with('…'), "{long}");
    }

    #[test]
    fn kill_summary_formats() {
        assert_eq!(kill_summary(&kill::KillReport::default()), None);
        let r = kill::KillReport {
            killed: vec!["a.exe".into()],
            failed: vec![],
            ..Default::default()
        };
        assert_eq!(kill_summary(&r).as_deref(), Some("killed a.exe"));
    }

    #[test]
    fn kill_note_formats() {
        let empty = kill::KillReport::default();
        assert_eq!(kill_note(&empty, "12:00:00"), None);
        let r = kill::KillReport {
            killed: vec!["a.exe".into(), "b.exe".into()],
            failed: vec!["c.exe".into()],
            ..Default::default()
        };
        assert_eq!(
            kill_note(&r, "12:00:00").as_deref(),
            Some("last kill 12:00:00: killed a.exe, b.exe; could not kill c.exe")
        );
    }
}
