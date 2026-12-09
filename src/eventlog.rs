//! A short in-memory log of what happened: kills, VPN going on and off, setting changes.

use std::collections::VecDeque;

const MAX_LINES: usize = 200;

#[derive(Default)]
pub struct EventLog {
    /// Oldest first, as "HH:MM:SS  message".
    lines: VecDeque<String>,
    last_message: String,
}

impl EventLog {
    /// Adds a line unless it repeats the previous message (e.g. a kill that fails every check).
    /// Returns whether anything was added.
    pub fn push(&mut self, time: &str, message: &str) -> bool {
        if message == self.last_message {
            return false;
        }
        self.last_message = message.to_string();
        self.lines.push_back(format!("{time}  {message}"));
        if self.lines.len() > MAX_LINES {
            self.lines.pop_front();
        }
        true
    }

    pub fn lines(&self) -> impl Iterator<Item = &String> {
        self.lines.iter()
    }
}

/// Whether to tell the system the VPN went off: a change into "off", never the first
/// status (an app started at login before the VPN connects shouldn't pop up).
pub fn went_off(prev: Option<&str>, kind: &str) -> bool {
    kind == "off" && prev.is_some_and(|p| p != "off")
}

/// A VPN that keeps dropping notifies at most once a minute.
pub fn alert_due(since_last: Option<std::time::Duration>) -> bool {
    since_last.is_none_or(|d| d >= std::time::Duration::from_secs(60))
}

/// Whether a new status is worth a log line: the state changed, or the VPN IP changed.
pub fn status_changed(prev: Option<(&str, &str)>, kind: &str, text: &str) -> bool {
    match prev {
        None => true,
        Some((pk, pt)) => pk != kind || (kind == "ok" && pt != text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_last_and_no_repeats() {
        let mut log = EventLog::default();
        assert!(log.push("12:00:00", "VPN OK"));
        assert!(log.push("12:00:03", "killed a.exe"));
        assert!(!log.push("12:00:06", "killed a.exe"));
        assert!(log.push("12:00:09", "VPN OK"));
        let lines: Vec<_> = log.lines().cloned().collect();
        assert_eq!(
            lines,
            [
                "12:00:00  VPN OK",
                "12:00:03  killed a.exe",
                "12:00:09  VPN OK"
            ]
        );
    }

    #[test]
    fn keeps_only_recent_lines() {
        let mut log = EventLog::default();
        for i in 0..MAX_LINES + 50 {
            log.push("t", &i.to_string());
        }
        assert_eq!(log.lines().count(), MAX_LINES);
        assert_eq!(
            log.lines().last().unwrap(),
            &format!("t  {}", MAX_LINES + 49)
        );
    }

    #[test]
    fn notifies_only_when_it_goes_off() {
        assert!(went_off(Some("ok"), "off"));
        assert!(went_off(Some("warn"), "off"));
        assert!(!went_off(Some("off"), "off")); // still off: once is enough
        assert!(!went_off(None, "off")); // started while off: no popup at login
        assert!(!went_off(Some("off"), "ok"));
    }

    #[test]
    fn alerts_at_most_once_a_minute() {
        use std::time::Duration;
        assert!(alert_due(None));
        assert!(!alert_due(Some(Duration::from_secs(20)))); // a flapping VPN
        assert!(alert_due(Some(Duration::from_secs(60))));
    }

    #[test]
    fn logs_state_changes_and_ip_changes_only() {
        assert!(status_changed(None, "ok", "VPN OK (1.2.3.4)"));
        assert!(!status_changed(
            Some(("ok", "VPN OK (1.2.3.4)")),
            "ok",
            "VPN OK (1.2.3.4)"
        ));
        assert!(status_changed(
            Some(("ok", "VPN OK (1.2.3.4)")),
            "ok",
            "VPN OK (5.6.7.8)"
        ));
        assert!(status_changed(
            Some(("ok", "VPN OK (1.2.3.4)")),
            "off",
            "VPN OFF: x"
        ));
        assert!(!status_changed(
            Some(("warn", "retrying: a")),
            "warn",
            "retrying: b"
        ));
    }
}
