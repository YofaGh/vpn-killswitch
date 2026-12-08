//! IPv6 leak check: can this PC reach the internet over IPv6 outside the VPN?
//!
//! The IPv6 address ipleak.net sees, reached directly (not through the proxy), must come
//! from the same provider (AS number) as the VPN's IPv4 exit. No IPv6 route at all is fine.

use std::net::IpAddr;
use std::time::Duration;

use crate::config::Provider;
use crate::dnsleak::{LeakVerdict, parse_provider};

const V6: &str = "https://ipv6.ipleak.net/json/";
const V4: &str = "https://ipv4.ipleak.net/json/";

/// The IPv6 address and its provider from `ipv6.ipleak.net/json/`.
pub fn parse_v6(body: &str) -> Option<(IpAddr, Provider)> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let ip: IpAddr = v.get("ip")?.as_str()?.parse().ok()?;
    ip.is_ipv6().then_some(())?;
    Some((ip, parse_provider(body)?))
}

/// `vpn`: provider of the IPv4 exit. `v6`: what the direct IPv6 request saw, `None` when
/// there is no IPv6 route. A failed test keeps a latched leak.
pub fn judge(
    active: bool,
    vpn: Result<Provider, String>,
    v6: Option<(IpAddr, Provider)>,
    prev: &LeakVerdict,
) -> LeakVerdict {
    if !active {
        return LeakVerdict::Idle;
    }
    let Some((ip, seen)) = v6 else {
        return LeakVerdict::Ok;
    };
    match vpn {
        Err(why) => match prev {
            LeakVerdict::Leak { .. } => prev.clone(),
            _ => LeakVerdict::Warn(why),
        },
        Ok(vpn) if vpn.asn == seen.asn => LeakVerdict::Ok,
        Ok(_) => LeakVerdict::Leak {
            name: seen.name,
            ip,
        },
    }
}

/// One check: the VPN's provider through `proxy`, then IPv6 directly.
pub fn run_check(
    proxy: Option<&str>,
    timeout: Duration,
) -> (Result<Provider, String>, Option<(IpAddr, Provider)>) {
    let agent = |proxy: Option<ureq::Proxy>| -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .proxy(proxy)
            .build()
            .into()
    };
    let get = |agent: &ureq::Agent, url: &str| -> Result<String, String> {
        agent
            .get(url)
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())
    };
    // Any IPv6 failure (no AAAA, no route, timeout) means no usable IPv6 path.
    let v6 = get(&agent(None), V6).ok().and_then(|b| parse_v6(&b));
    if v6.is_none() {
        return (Err("not needed".into()), None);
    }
    let vpn_agent = match proxy.map(ureq::Proxy::new) {
        None => agent(None),
        Some(Ok(p)) => agent(Some(p)),
        Some(Err(e)) => return (Err(format!("bad proxy: {e}")), v6),
    };
    let vpn = get(&vpn_agent, V4)
        .and_then(|b| parse_provider(&b).ok_or_else(|| "unexpected response".into()));
    (vpn, v6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Provider;

    fn vpn() -> Provider {
        Provider {
            asn: 200000,
            name: "VPN Host".into(),
        }
    }
    fn isp() -> Provider {
        Provider {
            asn: 64500,
            name: "Home ISP".into(),
        }
    }
    fn ip6(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    #[ignore = "network: talks to ipleak.net"]
    fn live_check_runs() {
        let (vpn, v6) = run_check(None, Duration::from_secs(5));
        // Either no IPv6 route, or both sides answered.
        assert!(v6.is_none() || vpn.is_ok(), "{vpn:?}");
    }

    #[test]
    fn parses_v6_answer() {
        let body = r#"{"ip":"2001:db8::7","as_number":64500,"isp_name":"Home ISP"}"#;
        assert_eq!(parse_v6(body), Some((ip6("2001:db8::7"), isp())));
        // An IPv4 answer on the IPv6 host is not an IPv6 route.
        assert_eq!(
            parse_v6(r#"{"ip":"1.2.3.4","as_number":1,"isp_name":"x"}"#),
            None
        );
        assert_eq!(parse_v6("<html>"), None);
    }

    #[test]
    fn inactive_is_idle() {
        assert_eq!(
            judge(
                false,
                Ok(vpn()),
                Some((ip6("2001:db8::7"), isp())),
                &LeakVerdict::Ok
            ),
            LeakVerdict::Idle
        );
    }

    #[test]
    fn no_ipv6_route_is_ok() {
        assert_eq!(
            judge(true, Err("timeout".into()), None, &LeakVerdict::Idle),
            LeakVerdict::Ok
        );
    }

    #[test]
    fn ipv6_through_the_vpn_is_ok() {
        let v6 = Provider {
            asn: 200000,
            name: "VPN Host (v6)".into(),
        };
        assert_eq!(
            judge(
                true,
                Ok(vpn()),
                Some((ip6("2001:db8::1"), v6)),
                &LeakVerdict::Idle
            ),
            LeakVerdict::Ok
        );
    }

    #[test]
    fn ipv6_from_another_provider_leaks() {
        assert_eq!(
            judge(
                true,
                Ok(vpn()),
                Some((ip6("2001:db8::7"), isp())),
                &LeakVerdict::Ok
            ),
            LeakVerdict::Leak {
                name: "Home ISP".into(),
                ip: ip6("2001:db8::7")
            }
        );
    }

    #[test]
    fn unknown_vpn_provider_warns_or_keeps_leak() {
        let seen = Some((ip6("2001:db8::7"), isp()));
        assert_eq!(
            judge(true, Err("timeout".into()), seen.clone(), &LeakVerdict::Ok),
            LeakVerdict::Warn("timeout".into())
        );
        let leak = LeakVerdict::Leak {
            name: "Home ISP".into(),
            ip: ip6("2001:db8::7"),
        };
        assert_eq!(judge(true, Err("timeout".into()), seen, &leak), leak);
    }
}
