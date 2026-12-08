use std::net::IpAddr;

use crate::config::WhitelistEntry;

/// Enabled entries only, compared as parsed addresses, so IPv6 case and spacing don't matter.
pub fn parse_whitelist(entries: &[WhitelistEntry]) -> Vec<IpAddr> {
    entries
        .iter()
        .filter(|e| e.enabled)
        .filter_map(|e| e.ip.trim().parse().ok())
        .collect()
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Idle,
    Ok(IpAddr),
    /// Reason shown to the user; programs get killed.
    Kill(String),
    /// First lookup failure; no kill yet.
    Warn(String),
}

pub struct Decider {
    fails: u32,
    limit: u32,
}

// Hand-written: a derived Default would kill on 0 failures.
impl Default for Decider {
    fn default() -> Self {
        Decider { fails: 0, limit: 2 }
    }
}

impl Decider {
    pub fn set_fail_limit(&mut self, n: u32) {
        self.limit = n.max(1);
    }

    pub fn step(&mut self, whitelist: &[IpAddr], lookup: Result<IpAddr, String>) -> Verdict {
        if whitelist.is_empty() {
            self.fails = 0;
            return Verdict::Idle;
        }
        match lookup {
            Ok(ip) => {
                self.fails = 0;
                if whitelist.contains(&ip) {
                    Verdict::Ok(ip)
                } else {
                    Verdict::Kill(format!("IP {ip} not in whitelist"))
                }
            }
            // Blips below the limit only warn; reaching it kills (fail closed).
            Err(e) => {
                self.fails += 1;
                if self.fails >= self.limit {
                    Verdict::Kill(format!("IP lookup failed: {e}"))
                } else {
                    Verdict::Warn(format!("IP lookup failed, retrying: {e}"))
                }
            }
        }
    }
}

/// A typed IP is accepted only if it is the IP we see right now (the "resolve" step).
pub fn check_typed_ip(typed: &str, current: Result<IpAddr, String>) -> Result<IpAddr, String> {
    let typed: IpAddr = typed
        .trim()
        .parse()
        .map_err(|_| "Not a valid IP address".to_string())?;
    let cur = current.map_err(|e| format!("Could not check your current IP: {e}"))?;
    if cur == typed {
        Ok(typed)
    } else {
        Err(format!("Your current IP is {cur}, not {typed}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn err() -> Result<IpAddr, String> {
        Err("timeout".into())
    }

    #[test]
    fn empty_whitelist_is_idle() {
        let mut d = Decider::default();
        assert_eq!(d.step(&[], err()), Verdict::Idle);
        assert_eq!(d.step(&[], err()), Verdict::Idle);
    }
    #[test]
    fn whitelisted_ip_ok() {
        let mut d = Decider::default();
        assert_eq!(
            d.step(&[ip("1.2.3.4")], Ok(ip("1.2.3.4"))),
            Verdict::Ok(ip("1.2.3.4"))
        );
    }
    #[test]
    fn other_ip_kills_immediately() {
        let mut d = Decider::default();
        assert_eq!(
            d.step(&[ip("1.2.3.4")], Ok(ip("5.6.7.8"))),
            Verdict::Kill("IP 5.6.7.8 not in whitelist".into())
        );
    }
    #[test]
    fn ipv6_case_insensitive() {
        let wl = parse_whitelist(&[
            WhitelistEntry::new(" 2001:DB8::1 "),
            WhitelistEntry::new("garbage"),
        ]);
        assert_eq!(wl, vec![ip("2001:db8::1")]);
        let mut d = Decider::default();
        assert_eq!(
            d.step(&wl, Ok(ip("2001:db8::1"))),
            Verdict::Ok(ip("2001:db8::1"))
        );
    }
    #[test]
    fn disabled_ips_ignored() {
        let wl = parse_whitelist(&[
            WhitelistEntry::new("1.2.3.4"),
            WhitelistEntry {
                ip: "5.6.7.8".into(),
                enabled: false,
            },
        ]);
        assert_eq!(wl, vec![ip("1.2.3.4")]);
    }
    #[test]
    fn all_disabled_is_idle() {
        let wl = parse_whitelist(&[WhitelistEntry {
            ip: "1.2.3.4".into(),
            enabled: false,
        }]);
        assert_eq!(Decider::default().step(&wl, err()), Verdict::Idle);
    }
    #[test]
    fn one_failure_warns_two_kill() {
        let wl = [ip("1.2.3.4")];
        let mut d = Decider::default();
        assert_eq!(
            d.step(&wl, err()),
            Verdict::Warn("IP lookup failed, retrying: timeout".into())
        );
        assert_eq!(
            d.step(&wl, err()),
            Verdict::Kill("IP lookup failed: timeout".into())
        );
        assert_eq!(
            d.step(&wl, err()),
            Verdict::Kill("IP lookup failed: timeout".into())
        );
    }
    #[test]
    fn fail_limit_one_kills_at_once() {
        let mut d = Decider::default();
        d.set_fail_limit(1);
        assert_eq!(
            d.step(&[ip("1.2.3.4")], err()),
            Verdict::Kill("IP lookup failed: timeout".into())
        );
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
    #[test]
    fn success_resets_failures() {
        let wl = [ip("1.2.3.4")];
        let mut d = Decider::default();
        assert!(matches!(d.step(&wl, err()), Verdict::Warn(_)));
        assert_eq!(d.step(&wl, Ok(ip("1.2.3.4"))), Verdict::Ok(ip("1.2.3.4")));
        assert!(matches!(d.step(&wl, err()), Verdict::Warn(_)));
    }
    #[test]
    fn typed_ip_invalid() {
        assert_eq!(
            check_typed_ip("abc", Ok(ip("1.2.3.4"))),
            Err("Not a valid IP address".into())
        );
    }
    #[test]
    fn typed_ip_lookup_error() {
        assert_eq!(
            check_typed_ip("1.2.3.4", err()),
            Err("Could not check your current IP: timeout".into())
        );
    }
    #[test]
    fn typed_ip_mismatch() {
        assert_eq!(
            check_typed_ip("1.1.1.1", Ok(ip("1.2.3.4"))),
            Err("Your current IP is 1.2.3.4, not 1.1.1.1".into())
        );
    }
    #[test]
    fn typed_ip_match() {
        assert_eq!(
            check_typed_ip(" 1.2.3.4 ", Ok(ip("1.2.3.4"))),
            Ok(ip("1.2.3.4"))
        );
    }
}
