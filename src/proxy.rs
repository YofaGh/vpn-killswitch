/// Turns a Windows `ProxyServer` value into a proxy URL for ureq.
/// Formats: `host:port`, or `http=h:p;https=h:p;socks=h:p` (https preferred).
pub fn parse_proxy_server(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Some tools write the scheme themselves; don't add a second one.
    let with_scheme = |v: &str, scheme: &str| {
        if v.contains("://") {
            v.to_string()
        } else {
            format!("{scheme}://{v}")
        }
    };
    if !raw.contains('=') {
        return Some(with_scheme(raw, "http"));
    }
    let entry = |key: &str| {
        raw.split(';').find_map(|part| {
            let (k, v) = part.split_once('=')?;
            (k.trim().eq_ignore_ascii_case(key) && !v.trim().is_empty())
                .then(|| v.trim().to_string())
        })
    };
    entry("https")
        .or_else(|| entry("http"))
        .map(|v| with_scheme(&v, "http"))
        .or_else(|| entry("socks").map(|v| with_scheme(&v, "socks5")))
}

/// The system proxy URL if Windows has one enabled, else `None` (go direct).
/// Read on every check because v2rayN switches it at runtime.
pub fn system_proxy() -> Option<String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        .ok()?;
    let enabled: u32 = key.get_value("ProxyEnable").ok()?;
    if enabled != 1 {
        return None;
    }
    let server: String = key.get_value("ProxyServer").ok()?;
    parse_proxy_server(&server)
}

#[cfg(test)]
mod tests {
    use super::parse_proxy_server as p;

    #[test]
    fn parse_plain() {
        assert_eq!(
            p("127.0.0.1:10809").as_deref(),
            Some("http://127.0.0.1:10809")
        );
    }
    #[test]
    fn parse_prefers_https() {
        assert_eq!(
            p("http=127.0.0.1:1;https=127.0.0.1:2").as_deref(),
            Some("http://127.0.0.1:2")
        );
    }
    #[test]
    fn parse_http_only() {
        assert_eq!(p("http=127.0.0.1:1").as_deref(), Some("http://127.0.0.1:1"));
    }
    #[test]
    fn parse_socks() {
        assert_eq!(
            p("socks=127.0.0.1:10808").as_deref(),
            Some("socks5://127.0.0.1:10808")
        );
    }
    #[test]
    fn parse_keeps_existing_scheme() {
        assert_eq!(
            p("http://127.0.0.1:10809").as_deref(),
            Some("http://127.0.0.1:10809")
        );
        assert_eq!(
            p("https=socks5://127.0.0.1:2").as_deref(),
            Some("socks5://127.0.0.1:2")
        );
    }
    #[test]
    fn parse_trims() {
        assert_eq!(
            p("  127.0.0.1:10809  ").as_deref(),
            Some("http://127.0.0.1:10809")
        );
    }
    #[test]
    fn parse_empty() {
        assert_eq!(p(""), None);
        assert_eq!(p("   "), None);
    }
}
