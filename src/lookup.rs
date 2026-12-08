use std::net::IpAddr;
use std::time::Duration;

// IPv4-only on purpose: the user whitelists the IPv4 that ipleak.net shows them.
const IPLEAK: &str = "https://ipv4.ipleak.net/json/";
const IPIFY: &str = "https://api.ipify.org";

/// The public IP and, when the service says, where it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Located {
    pub ip: IpAddr,
    pub country_code: Option<String>,
    /// "Country, City" or "Country".
    pub place: Option<String>,
}

/// ipleak.net/json/ response: `ip`, plus country and city when present.
pub fn parse_ipleak(body: &str) -> Option<Located> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let ip = v.get("ip")?.as_str()?.parse().ok()?;
    let field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
    };
    let place = match (field("country_name"), field("city_name")) {
        (Some(country), Some(city)) => Some(format!("{country}, {city}")),
        (country, _) => country,
    };
    Some(Located {
        ip,
        country_code: field("country_code"),
        place,
    })
}

/// api.ipify.org plain-text body.
pub fn parse_ipify(body: &str) -> Option<IpAddr> {
    body.trim().parse().ok()
}

/// Public IP via ipleak, falling back to ipify; through `proxy` when given.
pub fn public_ip(proxy: Option<&str>, timeout: Duration) -> Result<Located, String> {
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
    let fetch = |url: &str, parse: fn(&str) -> Option<Located>| -> Result<Located, String> {
        let body = agent
            .get(url)
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        parse(&body).ok_or_else(|| "unexpected response".to_string())
    };
    fetch(IPLEAK, parse_ipleak).or_else(|_| {
        fetch(IPIFY, |body| {
            parse_ipify(body).map(|ip| Located {
                ip,
                country_code: None,
                place: None,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipleak_with_location() {
        let l = parse_ipleak(
            r#"{"ip":"185.12.34.56","country_code":"DE","country_name":"Germany","city_name":"Frankfurt"}"#,
        )
        .unwrap();
        assert_eq!(l.ip, "185.12.34.56".parse::<IpAddr>().unwrap());
        assert_eq!(l.country_code.as_deref(), Some("DE"));
        assert_eq!(l.place.as_deref(), Some("Germany, Frankfurt"));
    }
    #[test]
    fn ipleak_no_city_is_country_only() {
        let l = parse_ipleak(
            r#"{"ip":"1.2.3.4","country_code":"DE","country_name":"Germany","city_name":null}"#,
        )
        .unwrap();
        assert_eq!(l.place.as_deref(), Some("Germany"));
    }
    #[test]
    fn ipleak_empty_fields_absent() {
        let l =
            parse_ipleak(r#"{"ip":"1.2.3.4","country_code":"","country_name":"","city_name":""}"#)
                .unwrap();
        assert_eq!((l.country_code, l.place), (None, None));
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
