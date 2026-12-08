/// Case-insensitive exe-name match; `telegram` also matches `telegram.exe`.
pub fn name_matches(process_name: &str, entry: &str) -> bool {
    let entry = entry.trim();
    !entry.is_empty()
        && (process_name.eq_ignore_ascii_case(entry)
            || process_name.eq_ignore_ascii_case(&format!("{entry}.exe")))
}

#[derive(Default, Debug)]
pub struct KillReport {
    pub killed: Vec<String>,
    pub failed: Vec<String>,
}

pub fn kill_matching(sys: &mut sysinfo::System, programs: &[String]) -> KillReport {
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut report = KillReport::default();
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy();
        if programs.iter().any(|e| name_matches(&name, e)) {
            let list = if p.kill() { &mut report.killed } else { &mut report.failed };
            list.push(name.into_owned());
        }
    }
    // Apps like Telegram run several processes with one name; show each name once.
    for list in [&mut report.killed, &mut report.failed] {
        list.sort();
        list.dedup();
    }
    report
}

#[cfg(test)]
mod tests {
    use super::name_matches as m;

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
}

#[cfg(test)]
mod live {
    #[test]
    #[ignore]
    fn live_kill_ping() {
        let mut sys = sysinfo::System::new().unwrap();
        println!("{:?}", super::kill_matching(&mut sys, &["ping".into()]));
    }
}
