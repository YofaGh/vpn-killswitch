#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod decide;
mod kill;
mod lookup;
mod proxy;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use config::Config;
use decide::{Decider, Verdict};

slint::include_modules!();

type Shared = Arc<Mutex<Config>>;

const CHECK_INTERVAL: Duration = Duration::from_secs(3);

fn to_model(items: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(items.iter().map(SharedString::from).collect::<Vec<_>>()))
}

fn refresh(ui: &AppWindow, cfg: &Config) {
    ui.set_whitelist(to_model(&cfg.whitelist));
    ui.set_programs(to_model(&cfg.programs));
}

/// Change the config, save it, and redraw the lists.
fn update(ui: &AppWindow, shared: &Shared, change: impl FnOnce(&mut Config)) {
    let cfg = {
        let mut c = shared.lock().unwrap();
        change(&mut c);
        c.clone()
    };
    if let Err(e) = config::save(&config::config_path(), &cfg) {
        ui.set_message(format!("Could not save settings: {e}").into());
    }
    refresh(ui, &cfg);
}

fn add_whitelist(ui: &AppWindow, shared: &Shared, ip: IpAddr) {
    update(ui, shared, |c| {
        if !decide::parse_whitelist(&c.whitelist).contains(&ip) {
            c.whitelist.push(ip.to_string());
        }
    });
}

/// Look up the public IP off the UI thread, then run `then` back on it.
fn lookup_then(ui: &AppWindow, then: impl FnOnce(AppWindow, Result<IpAddr, String>) + Send + 'static) {
    ui.set_message("Checking your current IP…".into());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = lookup::public_ip(proxy::system_proxy().as_deref());
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_message(SharedString::new());
            then(ui, result);
        });
    });
}

fn now_hms() -> String {
    let mut t = windows_sys::Win32::Foundation::SYSTEMTIME::default();
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

/// Status suffix describing a kill, or `None` when nothing matched.
fn kill_note(report: &kill::KillReport, time: &str) -> Option<String> {
    let mut parts = Vec::new();
    if !report.killed.is_empty() {
        parts.push(format!("killed {}", report.killed.join(", ")));
    }
    if !report.failed.is_empty() {
        parts.push(format!("could not kill {}", report.failed.join(", ")));
    }
    (!parts.is_empty()).then(|| format!("last kill {time}: {}", parts.join("; ")))
}

/// Background loop: check, decide, kill, report. Never overlaps itself.
fn watch(weak: slint::Weak<AppWindow>, shared: Shared) {
    let mut decider = Decider::default();
    let mut sys = match sysinfo::System::new() {
        Ok(sys) => sys,
        Err(e) => {
            // Without a process list nothing can be killed: say so loudly instead of looking protected.
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_status_kind("off".into());
                ui.set_status_text(format!("Cannot watch: failed to read processes ({e})").into());
            });
            return;
        }
    };
    let mut last_kill: Option<String> = None;
    loop {
        let (whitelist, programs) = {
            let c = shared.lock().unwrap();
            (decide::parse_whitelist(&c.whitelist), c.programs.clone())
        };
        let verdict = decider.step(&whitelist, lookup::public_ip(proxy::system_proxy().as_deref()));
        let (kind, mut text) = match verdict {
            Verdict::Idle => ("idle", "Add an IP to start watching".to_string()),
            Verdict::Ok(ip) => ("ok", format!("VPN OK ({ip})")),
            Verdict::Warn(reason) => ("warn", reason),
            Verdict::Kill(reason) => {
                let report = kill::kill_matching(&mut sys, &programs);
                if let Some(note) = kill_note(&report, &now_hms()) {
                    last_kill = Some(note);
                }
                ("off", format!("VPN OFF: {reason}"))
            }
        };
        if let Some(note) = &last_kill {
            text = format!("{text}  ·  {note}");
        }
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_status_kind(kind.into());
            ui.set_status_text(text.into());
        });
        std::thread::sleep(CHECK_INTERVAL);
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let shared: Shared = Arc::new(Mutex::new(config::load(&config::config_path())));
    refresh(&ui, &shared.lock().unwrap());

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_add_ip(move |text| {
        let s = s.clone();
        let text = text.to_string();
        let ui = w.unwrap();
        lookup_then(&ui, move |ui, current| match decide::check_typed_ip(&text, current) {
            Ok(ip) => {
                add_whitelist(&ui, &s, ip);
                ui.set_ip_draft(SharedString::new());
            }
            Err(msg) => ui.set_message(msg.into()),
        });
    });

    let w = ui.as_weak();
    ui.on_add_current_ip(move || {
        lookup_then(&w.unwrap(), |ui, current| match current {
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
        update(&w.unwrap(), &s, |c| {
            if (i as usize) < c.whitelist.len() {
                c.whitelist.remove(i as usize);
            }
        })
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_add_program(move |text| {
        let ui = w.unwrap();
        let name = text.trim().to_string();
        if name.is_empty() {
            return;
        }
        update(&ui, &s, |c| {
            if !c.programs.iter().any(|p| p.eq_ignore_ascii_case(&name)) {
                c.programs.push(name);
            }
        });
        ui.set_program_draft(SharedString::new());
    });

    let s = shared.clone();
    let w = ui.as_weak();
    ui.on_remove_program(move |i| {
        update(&w.unwrap(), &s, |c| {
            if (i as usize) < c.programs.len() {
                c.programs.remove(i as usize);
            }
        })
    });

    let weak = ui.as_weak();
    std::thread::spawn(move || watch(weak, shared));

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_note_formats() {
        let empty = kill::KillReport::default();
        assert_eq!(kill_note(&empty, "12:00:00"), None);
        let r = kill::KillReport { killed: vec!["a.exe".into(), "b.exe".into()], failed: vec!["c.exe".into()] };
        assert_eq!(
            kill_note(&r, "12:00:00").as_deref(),
            Some("last kill 12:00:00: killed a.exe, b.exe; could not kill c.exe")
        );
    }
}
