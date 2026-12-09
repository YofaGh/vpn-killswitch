use std::collections::HashMap;

use crate::config::Program;

/// System processes no entry may match: killing them breaks the desktop or the session.
/// Windows and Linux names share one list, so a settings file means the same on both.
const PROTECTED: &[&str] = &[
    // Linux
    "systemd",
    "init",
    "kthreadd",
    "Xorg",
    "Xwayland",
    "gnome-shell",
    "gnome-session-binary",
    "kwin_x11",
    "kwin_wayland",
    "plasmashell",
    "ksmserver",
    "sddm",
    "gdm",
    "gdm3",
    "lightdm",
    "dbus-daemon",
    "dbus-broker",
    "sshd",
    "pipewire",
    "wireplumber",
    "pulseaudio",
    "NetworkManager",
    "systemd-logind",
    "polkitd",
    // Windows
    "System",
    "explorer.exe",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "winlogon.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "dwm.exe",
    "sihost.exe",
    "conhost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "fontdrvhost.exe",
    "RuntimeBroker.exe",
    "SearchHost.exe",
    "StartMenuExperienceHost.exe",
    "ShellExperienceHost.exe",
    "TextInputHost.exe",
];

/// `*` matches any run of characters, including none. Both sides already lowercase.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() == 1 {
        return pattern == text;
    }
    if !text.starts_with(first) || text.len() < first.len() + last.len() || !text.ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

/// Case-insensitive. Without `*` the whole name must match (`telegram` also matches
/// `telegram.exe`). With `*` it's a pattern, tried on the name with and without `.exe`,
/// so `*gram` matches `Telegram.exe`.
pub fn name_matches(process_name: &str, entry: &str) -> bool {
    let entry = entry.trim().to_lowercase();
    let name = process_name.to_lowercase();
    if entry.is_empty() {
        return false;
    }
    if !entry.contains('*') {
        return name == entry || name == format!("{entry}.exe");
    }
    glob(&entry, &name)
        || name
            .strip_suffix(".exe")
            .is_some_and(|stem| glob(&entry, stem))
}

/// Why an entry can't be used, or Ok. Checked when adding and again before every kill,
/// so a hand-edited settings file can't get around it.
pub fn validate(entry: &str) -> Result<(), String> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err("Type a program name".into());
    }
    if entry.contains('*') && entry.chars().filter(|c| c.is_alphanumeric()).count() < 3 {
        return Err(format!(
            "\"{entry}\" is too broad: a pattern needs at least 3 letters, like *telegram*"
        ));
    }
    if let Some(hit) = PROTECTED.iter().find(|p| name_matches(p, entry)) {
        return Err(format!(
            "\"{entry}\" would also kill {hit}, a system process"
        ));
    }
    Ok(())
}

/// One running process, as much as matching needs.
#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub parent: Option<u32>,
    /// Seconds since 1970; tells a real child from one whose parent's PID was reused.
    pub start: u64,
    pub name: String,
    /// Linux cuts `name` to 15 characters; this is the full one when it was cut.
    pub long_name: Option<String>,
}

/// The full program name when Linux cut `comm` to 15 characters: the file name of the
/// command's first word, if it starts with `comm`.
pub fn long_name(comm: &str, cmd0: Option<&str>) -> Option<String> {
    if comm.chars().count() != 15 {
        return None;
    }
    let base = std::path::Path::new(cmd0?).file_name()?.to_str()?;
    (base != comm && base.starts_with(comm)).then(|| base.to_string())
}

/// PIDs `program` would kill right now (ignores `enabled`). Never includes `me`.
pub fn targets(procs: &[Proc], program: &Program, me: u32) -> Vec<u32> {
    if validate(&program.name).is_err() {
        return Vec::new();
    }
    let mut found: Vec<&Proc> = procs
        .iter()
        .filter(|p| {
            name_matches(&p.name, &program.name)
                || p.long_name
                    .as_deref()
                    .is_some_and(|n| name_matches(n, &program.name))
        })
        .collect();
    if program.children {
        let mut kids: HashMap<u32, Vec<&Proc>> = HashMap::new();
        for p in procs {
            if let Some(parent) = p.parent.filter(|&parent| parent != p.pid) {
                kids.entry(parent).or_default().push(p);
            }
        }
        let mut i = 0;
        while i < found.len() {
            let parent = found[i];
            for &kid in kids.get(&parent.pid).into_iter().flatten() {
                // Windows reuses PIDs: a "child" older than its parent belongs to a dead process.
                // Start 0 means unknown (process couldn't be opened), so the edge can't be trusted.
                let known = kid.start > 0 && parent.start > 0;
                if known && kid.start >= parent.start && !found.iter().any(|f| f.pid == kid.pid) {
                    found.push(kid);
                }
            }
            i += 1;
        }
    }
    let mut pids: Vec<u32> = found
        .iter()
        .map(|p| p.pid)
        .filter(|&pid| pid != me)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Refresh the process list (names, parents, start times only: cheap) and copy it out.
pub fn snapshot(sys: &mut sysinfo::System) -> Vec<Proc> {
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        // Linux needs the command line for names cut to 15 characters.
        #[cfg(target_os = "linux")]
        sysinfo::ProcessRefreshKind::nothing().with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
        #[cfg(not(target_os = "linux"))]
        sysinfo::ProcessRefreshKind::nothing(),
    );
    sys.processes()
        .values()
        .map(|p| {
            let name = p.name().to_string_lossy().into_owned();
            let cmd0 = p.cmd().first().map(|c| c.to_string_lossy().into_owned());
            Proc {
                pid: p.pid().as_u32(),
                parent: p.parent().map(|pp| pp.as_u32()),
                start: p.start_time(),
                long_name: long_name(&name, cmd0.as_deref()),
                name,
            }
        })
        .collect()
}

#[derive(Default, Debug)]
pub struct KillReport {
    pub killed: Vec<String>,
    pub failed: Vec<String>,
    /// Each process behind `failed`, for a second try through the admin helper.
    pub failed_pids: Vec<(u32, String)>,
}

/// Kill what every enabled program targets in `procs` (from a fresh `snapshot`).
pub fn kill_matching(sys: &sysinfo::System, procs: &[Proc], programs: &[Program]) -> KillReport {
    let me = std::process::id();
    let mut pids: Vec<u32> = programs
        .iter()
        .filter(|p| p.enabled)
        .flat_map(|p| targets(procs, p, me))
        .collect();
    pids.sort_unstable();
    pids.dedup();
    let mut report = KillReport::default();
    for pid in pids {
        let Some(p) = sys.process(sysinfo::Pid::from_u32(pid)) else {
            continue;
        };
        let name = p.name().to_string_lossy().into_owned();
        if p.kill() {
            report.killed.push(name);
        } else {
            report.failed.push(name.clone());
            report.failed_pids.push((pid, name));
        }
    }
    // Apps like Telegram run several processes with one name; show each name once.
    for list in [&mut report.killed, &mut report.failed] {
        list.sort();
        list.dedup();
    }
    report
}

/// Try each failed kill again with `kill` (the admin helper); a name stays failed
/// while any of its processes is still alive.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn retry_failed(report: &mut KillReport, mut kill: impl FnMut(u32) -> bool) {
    let (done, left): (Vec<_>, Vec<_>) = std::mem::take(&mut report.failed_pids)
        .into_iter()
        .partition(|(pid, _)| kill(*pid));
    report.killed.extend(done.into_iter().map(|(_, name)| name));
    report.failed = left.iter().map(|(_, name)| name.clone()).collect();
    report.failed_pids = left;
    for list in [&mut report.killed, &mut report.failed] {
        list.sort();
        list.dedup();
    }
}

#[cfg(test)]
mod tests {
    use super::name_matches as m;
    use super::*;

    #[test]
    fn matches_case_and_exe() {
        assert!(m("Telegram.exe", "telegram.exe"));
        assert!(m("telegram.exe", "Telegram"));
        assert!(m("telegram.exe", " TELEGRAM.EXE "));
    }
    #[test]
    fn no_partial_or_empty() {
        assert!(!m("telegram.exe", "tele"));
        assert!(!m("telegram.exe", ""));
        assert!(!m("notepad.exe", "telegram"));
    }
    #[test]
    fn star_patterns() {
        assert!(m("Telegram.exe", "tele*")); // starts with
        assert!(m("Telegram.exe", "*gram")); // ends with (before .exe)
        assert!(m("Telegram.exe", "*gram.exe"));
        assert!(m("Telegram.exe", "*telegram"));
        assert!(m("MyTelegramHelper.exe", "*TELEGRAM*")); // contains
        assert!(m("ab-cd-ef.exe", "ab*cd*ef"));
        assert!(!m("Telegram.exe", "gram*"));
        assert!(!m("Telegram.exe", "*tele"));
        assert!(!m("abc.exe", "abc*abc"));
    }
    #[test]
    fn linux_desktop_processes_protected() {
        for entry in [
            "systemd",
            "gnome-shell",
            "*plasma*",
            "Xwayland",
            "kwin_wayland",
            "sshd",
        ] {
            assert!(validate(entry).is_err(), "{entry}");
        }
        assert!(validate("telegram-desktop").is_ok());
    }

    #[test]
    fn full_name_used_when_kernel_name_is_cut() {
        // Linux keeps only 15 characters of a process name; the command line has the rest.
        assert_eq!(
            long_name("telegram-deskto", Some("/usr/bin/telegram-desktop")).as_deref(),
            Some("telegram-desktop")
        );
        assert_eq!(long_name("bash", Some("/usr/bin/bash")), None);
        assert_eq!(long_name("telegram-deskto", Some("/usr/bin/other")), None);
        assert_eq!(long_name("telegram-deskto", None), None);
        let p = Proc {
            pid: 5,
            parent: None,
            start: 1,
            name: "telegram-deskto".into(),
            long_name: Some("telegram-desktop".into()),
        };
        assert_eq!(targets(&[p], &Program::new("telegram-desktop"), 1), vec![5]);
    }

    #[test]
    fn helper_retry_moves_kills() {
        let mut r = KillReport {
            killed: vec!["a.exe".into()],
            failed: vec!["b.exe".into(), "c.exe".into()],
            failed_pids: vec![
                (2, "b.exe".into()),
                (3, "b.exe".into()),
                (4, "c.exe".into()),
            ],
        };
        retry_failed(&mut r, |pid| pid != 3);
        assert_eq!(r.killed, ["a.exe", "b.exe", "c.exe"]);
        // one b.exe process is still alive, so b.exe stays failed too
        assert_eq!(r.failed, ["b.exe"]);
        assert_eq!(r.failed_pids, [(3, "b.exe".to_string())]);
    }

    #[test]
    fn broad_or_system_entries_rejected() {
        assert!(validate("*telegram*").is_ok());
        assert!(validate("telegram.exe").is_ok());
        assert!(validate("  ").is_err());
        assert!(validate("*e*").unwrap_err().contains("too broad"));
        assert!(validate("*exe*").unwrap_err().contains("system process"));
        assert!(validate("*.exe").is_err());
        assert!(validate("*host*").is_err());
        assert!(validate("Explorer").unwrap_err().contains("explorer.exe"));
    }

    fn p(pid: u32, parent: u32, start: u64, name: &str) -> Proc {
        Proc {
            pid,
            parent: Some(parent),
            start,
            name: name.into(),
            long_name: None,
        }
    }
    fn prog(name: &str, children: bool) -> Program {
        Program {
            name: name.into(),
            enabled: true,
            children,
        }
    }

    #[test]
    fn tree_kill_follows_children() {
        let procs = [
            p(10, 1, 100, "app.exe"),
            p(11, 10, 101, "helper.exe"),
            p(12, 11, 102, "grandchild.exe"),
            p(20, 1, 100, "other.exe"),
        ];
        assert_eq!(targets(&procs, &prog("app.exe", false), 0), vec![10]);
        assert_eq!(targets(&procs, &prog("app.exe", true), 0), vec![10, 11, 12]);
    }
    #[test]
    fn reused_parent_pid_is_not_a_child() {
        // 30 started before app.exe, so its parent 10 was an older, dead process.
        let procs = [p(10, 1, 100, "app.exe"), p(30, 10, 50, "unrelated.exe")];
        assert_eq!(targets(&procs, &prog("app.exe", true), 0), vec![10]);
    }
    #[test]
    fn unknown_start_time_is_not_a_child() {
        // Start 0 = couldn't open the process (e.g. elevated): the age check can't be trusted.
        let procs = [
            p(10, 1, 0, "app.exe"),
            p(30, 10, 50, "unrelated.exe"),
            p(40, 10, 0, "also.exe"),
        ];
        assert_eq!(targets(&procs, &prog("app.exe", true), 0), vec![10]);
        let procs = [p(10, 1, 100, "app.exe"), p(40, 10, 0, "unknown.exe")];
        assert_eq!(targets(&procs, &prog("app.exe", true), 0), vec![10]);
    }
    #[test]
    fn never_targets_itself_or_invalid_entries() {
        let procs = [
            p(10, 1, 100, "app.exe"),
            p(11, 10, 101, "VPNKillSwitch.exe"),
            p(4, 0, 0, "explorer.exe"),
        ];
        assert_eq!(targets(&procs, &prog("app.exe", true), 11), vec![10]);
        assert!(targets(&procs, &prog("explorer.exe", false), 0).is_empty());
        assert!(targets(&procs, &prog("*e*", false), 0).is_empty());
    }
}

#[cfg(test)]
mod live {
    #[test]
    #[ignore]
    fn live_snapshot() {
        let mut sys = sysinfo::System::new().unwrap();
        let procs = super::snapshot(&mut sys);
        println!(
            "{} processes, e.g. {:?}",
            procs.len(),
            procs.iter().take(3).collect::<Vec<_>>()
        );
    }
}
