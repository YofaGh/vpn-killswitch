use std::net::IpAddr;
use std::time::Duration;

// IPv4-only on purpose: the user whitelists the IPv4 that ipleak.net shows them.
const IPLEAK: &str = "https://ipv4.ipleak.net/json/";
const IPIFY: &str = "https://api.ipify.org";

/// `ip` field of the ipleak.net/json/ response.
pub fn parse_ipleak(body: &str) -> Option<IpAddr> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("ip")?.as_str()?.parse().ok()
}

/// api.ipify.org plain-text body.
pub fn parse_ipify(body: &str) -> Option<IpAddr> {
    body.trim().parse().ok()
}

/// Public IP via ipleak, falling back to ipify; through `proxy` when given.
pub fn public_ip(proxy: Option<&str>, timeout: Duration) -> Result<IpAddr, String> {
    let proxy = match proxy {
        // A broken proxy URL must fail the lookup (fail closed), not silently go direct.
        Some(url) => Some(ureq::Proxy::new(url).map_err(|e| format!("bad proxy {url}: {e}"))?),
        None => None,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .proxy(proxy) // explicit, so ureq never picks up proxy env vars on its own
        .build()
        .into();
    let fetch = |url: &str, parse: fn(&str) -> Option<IpAddr>| -> Result<IpAddr, String> {
        let body = agent
            .get(url)
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        parse(&body).ok_or_else(|| "unexpected response".to_string())
    };
    fetch(IPLEAK, parse_ipleak).or_else(|_| fetch(IPIFY, parse_ipify))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipleak_ok() {
        assert_eq!(
            parse_ipleak(r#"{"ip":"185.12.34.56","country_code":"DE"}"#),
            Some("185.12.34.56".parse().unwrap())
        );
    }
    #[test]
    fn ipleak_bad() {
        assert_eq!(parse_ipleak("<html>"), None);
        assert_eq!(parse_ipleak(r#"{"ip":"nope"}"#), None);
    }
    #[test]
    fn ipify_ok() {
        assert_eq!(
            parse_ipify("2001:db8::1\n"),
            Some("2001:db8::1".parse().unwrap())
        );
    }
    #[test]
    fn ipify_empty() {
        assert_eq!(parse_ipify(""), None);
    }
    #[test]
    fn both_services_are_ipv4_only() {
        // Through the VPN, dual-stack services see the server's IPv6, not the IPv4
        // the user reads on ipleak.net. Both lookups must agree on the family.
        assert_eq!(IPLEAK, "https://ipv4.ipleak.net/json/");
        assert_eq!(IPIFY, "https://api.ipify.org");
    }

    #[test]
    fn socks_proxy_fails_instead_of_panicking() {
        // Nothing listens on port 1: must be a plain Err, never a panic.
        assert!(public_ip(Some("socks5://127.0.0.1:1"), Duration::from_secs(3)).is_err());
    }

    #[test]
    #[ignore]
    fn live_lookup() {
        let proxy = crate::proxy::system_proxy();
        println!(
            "proxy={proxy:?} ip={:?}",
            public_ip(proxy.as_deref(), Duration::from_secs(3))
        );
    }
}
