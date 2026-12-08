//! DNS leak check through ipleak.net: which DNS servers look up names for us, and who runs them.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use crate::config::Provider;

/// Result of a leak check (DNS or IPv6).
#[derive(Debug, Clone, PartialEq)]
pub enum LeakVerdict {
    /// Check off, nothing trusted yet, or no IP whitelist: never kills.
    Idle,
    Ok,
    /// A resolver from a provider the user didn't trust: kills.
    Leak {
        name: String,
        ip: IpAddr,
    },
    /// The test itself failed: never starts a kill.
    Warn(String),
}

/// 40 random lowercase letters and digits, unique per test.
pub fn session_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let state = std::collections::hash_map::RandomState::new();
    (0..40)
        .map(|i| {
            let mut h = state.build_hasher();
            h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
            h.write_u64(i);
            ALPHABET[(h.finish() % ALPHABET.len() as u64) as usize] as char
        })
        .collect()
}

/// Resolver IPs from `<session>-N.ipleak.net/dnsdetection/`, sorted.
pub fn parse_detection(body: &str) -> Option<Vec<IpAddr>> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut ips: Vec<IpAddr> = v
        .get("ip")?
        .as_object()?
        .keys()
        .filter_map(|k| k.parse().ok())
        .collect();
    ips.sort();
    Some(ips)
}

/// Provider of one IP from `ipleak.net/json/<ip>`.
pub fn parse_provider(body: &str) -> Option<Provider> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    Some(Provider {
        asn: u32::try_from(v.get("as_number")?.as_u64()?).ok()?,
        name: v
            .get("isp_name")
            .and_then(|n| n.as_str())
            .unwrap_or("Unknown")
            .to_string(),
    })
}

/// One test result against the trusted providers. A failed test keeps a latched leak.
pub fn judge(
    active: bool,
    trusted: &[Provider],
    test: Result<Vec<(IpAddr, Provider)>, String>,
    prev: &LeakVerdict,
) -> LeakVerdict {
    if !active || trusted.is_empty() {
        return LeakVerdict::Idle;
    }
    let failed = |why: String| match prev {
        LeakVerdict::Leak { .. } => prev.clone(),
        _ => LeakVerdict::Warn(why),
    };
    match test {
        Err(why) => failed(why),
        Ok(seen) if seen.is_empty() => failed("no DNS servers seen".into()),
        Ok(seen) => seen
            .into_iter()
            .find(|(_, p)| !trusted.iter().any(|t| t.asn == p.asn))
            .map_or(LeakVerdict::Ok, |(ip, p)| LeakVerdict::Leak {
                name: p.name,
                ip,
            }),
    }
}

/// One check's part of the status line, e.g. `DNS OK` or `IPv6 leak: <name> (<ip>)`.
pub fn status_suffix(label: &str, v: &LeakVerdict) -> Option<String> {
    match v {
        LeakVerdict::Idle => None,
        LeakVerdict::Ok => Some(format!("{label} OK")),
        LeakVerdict::Warn(_) => Some(format!("{label} check failed")),
        LeakVerdict::Leak { name, ip } => Some(format!("{label} leak: {name} ({ip})")),
    }
}

/// Runs one test. Names are resolved by Windows itself (the path a leak takes), the
/// results are fetched through `proxy` like the IP check. Any failure is an `Err`, so an
/// unknown provider can never count as a leak.
pub fn run_test(
    proxy: Option<&str>,
    cache: &mut HashMap<IpAddr, Provider>,
    timeout: Duration,
) -> Result<Vec<(IpAddr, Provider)>, String> {
    let session = session_id();
    for n in 1..=5 {
        let _ = (format!("{session}-{n}.ipleak.net"), 443).to_socket_addrs();
    }
    let proxy = match proxy {
        Some(url) => Some(ureq::Proxy::new(url).map_err(|e| format!("bad proxy {url}: {e}"))?),
        None => None,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .proxy(proxy)
        .build()
        .into();
    let get = |url: &str| -> Result<String, String> {
        agent
            .get(url)
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())
    };
    let body = get(&format!("https://{session}-6.ipleak.net/dnsdetection/"))?;
    let ips = parse_detection(&body).ok_or("unexpected DNS test response")?;
    ips.into_iter()
        .map(|ip| {
            if let Some(p) = cache.get(&ip) {
                return Ok((ip, p.clone()));
            }
            let p = parse_provider(&get(&format!("https://ipleak.net/json/{ip}"))?)
                .ok_or_else(|| format!("no provider for {ip}"))?;
            cache.insert(ip, p.clone());
            Ok((ip, p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Provider;

    fn cf() -> Provider {
        Provider {
            asn: 13335,
            name: "Cloudflare, Inc.".into(),
        }
    }
    fn isp() -> Provider {
        Provider {
            asn: 64500,
            name: "Home ISP".into(),
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn session_id_shape() {
        let a = session_id();
        assert_eq!(a.len(), 40);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "{a}"
        );
        assert_ne!(a, session_id());
    }

    #[test]
    fn parses_detection() {
        let body = r#"{"session":"x","ip":{"172.68.24.44":1,"162.158.109.191":2}}"#;
        assert_eq!(
            parse_detection(body),
            Some(vec![ip("162.158.109.191"), ip("172.68.24.44")])
        );
        assert_eq!(parse_detection("<html>"), None);
        assert_eq!(parse_detection(r#"{"ip":{}}"#), Some(vec![]));
    }

    #[test]
    fn parses_provider() {
        assert_eq!(
            parse_provider(r#"{"as_number":13335,"isp_name":"Cloudflare, Inc.","ip":"1.1.1.1"}"#),
            Some(cf())
        );
        assert_eq!(parse_provider(r#"{"isp_name":"x"}"#), None);
    }

    #[test]
    fn judge_idle_cases() {
        let test = Ok(vec![(ip("1.1.1.1"), isp())]);
        assert_eq!(
            judge(false, &[cf()], test.clone(), &LeakVerdict::Ok),
            LeakVerdict::Idle
        );
        assert_eq!(judge(true, &[], test, &LeakVerdict::Ok), LeakVerdict::Idle);
    }

    #[test]
    fn judge_ok_and_leak() {
        let trusted = [cf()];
        assert_eq!(
            judge(
                true,
                &trusted,
                Ok(vec![(ip("162.158.1.1"), cf())]),
                &LeakVerdict::Idle
            ),
            LeakVerdict::Ok
        );
        assert_eq!(
            judge(
                true,
                &trusted,
                Ok(vec![(ip("162.158.1.1"), cf()), (ip("10.9.8.7"), isp())]),
                &LeakVerdict::Ok
            ),
            LeakVerdict::Leak {
                name: "Home ISP".into(),
                ip: ip("10.9.8.7")
            }
        );
    }

    #[test]
    fn judge_empty_list_warns() {
        assert!(matches!(
            judge(true, &[cf()], Ok(vec![]), &LeakVerdict::Ok),
            LeakVerdict::Warn(_)
        ));
    }

    #[test]
    fn judge_error_keeps_leak() {
        let leak = LeakVerdict::Leak {
            name: "Home ISP".into(),
            ip: ip("10.9.8.7"),
        };
        assert_eq!(judge(true, &[cf()], Err("timeout".into()), &leak), leak);
        assert_eq!(
            judge(true, &[cf()], Err("timeout".into()), &LeakVerdict::Ok),
            LeakVerdict::Warn("timeout".into())
        );
    }

    #[test]
    #[ignore = "network: talks to ipleak.net"]
    fn live_test_sees_resolvers() {
        let seen = run_test(None, &mut HashMap::new(), Duration::from_secs(5)).unwrap();
        assert!(!seen.is_empty());
    }

    #[test]
    fn suffixes() {
        assert_eq!(status_suffix("DNS", &LeakVerdict::Idle), None);
        assert_eq!(
            status_suffix("DNS", &LeakVerdict::Ok).as_deref(),
            Some("DNS OK")
        );
        assert_eq!(
            status_suffix("IPv6", &LeakVerdict::Ok).as_deref(),
            Some("IPv6 OK")
        );
        assert_eq!(
            status_suffix("DNS", &LeakVerdict::Warn("x".into())).as_deref(),
            Some("DNS check failed")
        );
        assert_eq!(
            status_suffix(
                "DNS",
                &LeakVerdict::Leak {
                    name: "Home ISP".into(),
                    ip: ip("10.9.8.7")
                }
            )
            .as_deref(),
            Some("DNS leak: Home ISP (10.9.8.7)")
        );
    }
}
