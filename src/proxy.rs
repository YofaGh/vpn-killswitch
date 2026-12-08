/// Turns a Windows `ProxyServer` value into a proxy URL for ureq.
/// Formats: `host:port`, or `http=h:p;https=h:p;socks=h:p` (https preferred).
#[cfg_attr(not(windows), allow(dead_code))]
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

/// A proxy URL as ureq wants it: scheme added when missing, `socks`/`socks5h` read as socks5.
fn normalize(raw: &str) -> Option<String> {
    let v = raw.trim().trim_end_matches('/');
    if v.is_empty() {
        return None;
    }
    for old in ["socks5h://", "socks://"] {
        if let Some(rest) = v.strip_prefix(old) {
            return Some(format!("socks5://{rest}"));
        }
    }
    Some(if v.contains("://") {
        v.to_string()
    } else {
        format!("http://{v}")
    })
}

/// Proxy from the usual environment variables, https first.
#[cfg_attr(windows, allow(dead_code))]
pub fn proxy_from_env(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    [
        "https_proxy",
        "HTTPS_PROXY",
        "http_proxy",
        "HTTP_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ]
    .iter()
    .find_map(|k| get(k).and_then(|v| normalize(&v)))
}

/// GNOME's manual proxy. `get(schema, key)` returns what `gsettings get` prints.
#[cfg_attr(windows, allow(dead_code))]
pub fn gnome_proxy(get: impl Fn(&str, &str) -> Option<String>) -> Option<String> {
    let unquote = |v: String| v.trim().trim_matches('\'').to_string();
    if get("org.gnome.system.proxy", "mode").map(unquote)? != "manual" {
        return None;
    }
    [("https", "http"), ("http", "http"), ("socks", "socks5")]
        .iter()
        .find_map(|(kind, scheme)| {
            let schema = format!("org.gnome.system.proxy.{kind}");
            let host = get(&schema, "host").map(unquote)?;
            let port: u16 = get(&schema, "port")?.trim().parse().ok()?;
            (!host.is_empty() && port > 0).then(|| format!("{scheme}://{host}:{port}"))
        })
}

/// KDE's manual proxy from the text of `~/.config/kioslaverc`.
#[cfg_attr(windows, allow(dead_code))]
pub fn kde_proxy(text: &str) -> Option<String> {
    let mut section = "";
    let mut keys = std::collections::HashMap::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if section == "[Proxy Settings]"
            && let Some((k, v)) = line.split_once('=')
        {
            keys.insert(k.trim(), v.trim());
        }
    }
    if keys.get("ProxyType") != Some(&"1") {
        return None;
    }
    ["httpsProxy", "httpProxy", "socksProxy"]
        .iter()
        .find_map(|k| {
            // KDE writes "http://host port"; older versions "http://host:port".
            let v = keys.get(k)?.trim();
            let v = match v.rsplit_once(' ') {
                Some((host, port)) => format!("{host}:{port}"),
                None => v.to_string(),
            };
            normalize(&v)
        })
}

/// The system proxy URL if Linux has one set (environment, then GNOME, then KDE).
#[cfg(not(windows))]
pub fn system_proxy() -> Option<String> {
    proxy_from_env(|k| std::env::var(k).ok())
        .or_else(|| {
            gnome_proxy(|schema, key| {
                let out = std::process::Command::new("gsettings")
                    .args(["get", schema, key])
                    .output()
                    .ok()?;
                out.status
                    .success()
                    .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
            })
        })
        .or_else(|| {
            let rc = crate::config::config_base(|k| std::env::var_os(k)).join("kioslaverc");
            kde_proxy(&std::fs::read_to_string(rc).ok()?)
        })
}

/// The system proxy URL if Windows has one enabled, else `None` (go direct).
/// Read on every check because v2rayN switches it at runtime.
#[cfg(windows)]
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
mod linux_tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn env_proxy_order_and_schemes() {
        assert_eq!(proxy_from_env(env(&[])), None);
        assert_eq!(
            proxy_from_env(env(&[
                ("http_proxy", "127.0.0.1:1"),
                ("HTTPS_PROXY", "http://127.0.0.1:2/")
            ]))
            .as_deref(),
            Some("http://127.0.0.1:2")
        );
        assert_eq!(
            proxy_from_env(env(&[("all_proxy", "socks5h://127.0.0.1:10808")])).as_deref(),
            Some("socks5://127.0.0.1:10808")
        );
        assert_eq!(proxy_from_env(env(&[("https_proxy", "  ")])), None);
    }

    fn gsettings(
        mode: &'static str,
        kind: &'static str,
        port: &'static str,
    ) -> impl Fn(&str, &str) -> Option<String> {
        move |schema, key| {
            let wanted = format!("org.gnome.system.proxy.{kind}");
            Some(match key {
                "mode" if schema == "org.gnome.system.proxy" => mode.to_string(),
                "host" if schema == wanted => "'127.0.0.1'".into(),
                "port" if schema == wanted => port.into(),
                "host" => "''".into(),
                "port" => "0".into(),
                _ => return None,
            })
        }
    }

    #[test]
    fn gnome_manual_proxy() {
        assert_eq!(
            gnome_proxy(gsettings("'manual'", "https", "10809")).as_deref(),
            Some("http://127.0.0.1:10809")
        );
        assert_eq!(
            gnome_proxy(gsettings("'manual'", "socks", "10808")).as_deref(),
            Some("socks5://127.0.0.1:10808")
        );
        assert_eq!(gnome_proxy(gsettings("'none'", "https", "10809")), None);
    }

    #[test]
    fn kde_manual_proxy() {
        let rc = "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 10809\nhttpsProxy=http://127.0.0.1 10809\nsocksProxy=socks://127.0.0.1 10808\n";
        assert_eq!(kde_proxy(rc).as_deref(), Some("http://127.0.0.1:10809"));
        let socks = "[Proxy Settings]\nProxyType=1\nsocksProxy=socks://127.0.0.1:10808\n";
        assert_eq!(
            kde_proxy(socks).as_deref(),
            Some("socks5://127.0.0.1:10808")
        );
        let off = "[Proxy Settings]\nProxyType=0\nhttpsProxy=http://127.0.0.1 10809\n";
        assert_eq!(kde_proxy(off), None);
        let other = "[Other]\nProxyType=1\nhttpsProxy=http://1.2.3.4 1\n";
        assert_eq!(kde_proxy(other), None);
    }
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
