use std::path::{Path, PathBuf};

/// True only for release builds made by the project's CI (`VKS_OFFICIAL` set at compile time).
pub const OFFICIAL: bool = option_env!("VKS_OFFICIAL").is_some();

/// "v1.2.3" or "1.2.3" -> (1, 2, 3). Pre-release tags and anything else -> None.
pub fn parse_version(tag: &str) -> Option<(u32, u32, u32)> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// True when both versions parse and `tag` is strictly newer than `current`.
pub fn is_newer(tag: &str, current: &str) -> bool {
    match (parse_version(tag), parse_version(current)) {
        (Some(t), Some(c)) => t > c,
        _ => false,
    }
}

/// A GitHub release: its tag and `(asset name, download url)` pairs.
pub struct Release {
    pub tag: String,
    pub assets: Vec<(String, String)>,
}

impl Release {
    pub fn url(&self, name: &str) -> Option<&str> {
        self.assets
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, u)| u.as_str())
    }
}

/// `tag_name` and `assets[]` of the GitHub releases API response.
pub fn parse_release(json: &str) -> Option<Release> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = v.get("tag_name")?.as_str()?.to_string();
    let assets = v
        .get("assets")?
        .as_array()?
        .iter()
        .filter_map(|a| {
            let name = a.get("name")?.as_str()?;
            let url = a.get("browser_download_url")?.as_str()?;
            Some((name.to_string(), url.to_string()))
        })
        .collect();
    Some(Release { tag, assets })
}

/// First token of a `.sha256` file, if it is 64 hex chars; lowercased.
pub fn parse_sha256(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| token.to_ascii_lowercase())
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind {
    Msi,
    Replace,
    NoticeOnly,
}

/// How this install can be updated: unofficial builds only get a notice, installs under
/// Program Files go through the MSI, anything else swaps the executable.
pub fn install_kind(official: bool, exe: &Path, program_files: &[PathBuf]) -> Kind {
    if !official {
        return Kind::NoticeOnly;
    }
    if cfg!(windows) {
        let exe = exe.to_string_lossy().to_lowercase();
        let under_pf = program_files
            .iter()
            .any(|pf| exe.starts_with(&format!("{}\\", pf.to_string_lossy().to_lowercase())));
        if under_pf {
            return Kind::Msi;
        }
    }
    Kind::Replace
}

/// Release asset to download for `kind`.
pub fn asset_name(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Msi => Some("VPNKillSwitch.msi"),
        Kind::Replace if cfg!(windows) => Some("VPNKillSwitch.exe"),
        Kind::Replace => Some("VPNKillSwitch"),
        Kind::NoticeOnly => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_version("1.10.2"), Some((1, 10, 2)));
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("v0.2.0", "0.2.0"));
        assert!(!is_newer("v0.1.9", "0.2.0"));
    }
    #[test]
    fn prerelease_tag_is_not_newer() {
        assert_eq!(parse_version("v0.3.0-rc1"), None);
        assert!(!is_newer("v0.3.0-rc1", "0.2.0"));
        assert!(!is_newer("latest", "0.2.0"));
    }
    #[test]
    fn release_json() {
        let r = parse_release(r#"{"tag_name":"v0.3.0","assets":[{"name":"VPNKillSwitch.exe","browser_download_url":"https://x/VPNKillSwitch.exe"}]}"#).unwrap();
        assert_eq!(r.tag, "v0.3.0");
        assert_eq!(
            r.url("VPNKillSwitch.exe"),
            Some("https://x/VPNKillSwitch.exe")
        );
    }
    #[test]
    fn missing_asset_is_none() {
        let r = parse_release(r#"{"tag_name":"v0.3.0","assets":[]}"#).unwrap();
        assert_eq!(r.url("VPNKillSwitch.msi"), None);
        assert!(parse_release("not json").is_none());
    }
    #[test]
    fn sha256_file() {
        let h = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert_eq!(
            parse_sha256(&format!("{h}  VPNKillSwitch.exe\r\n")),
            Some(h.to_lowercase())
        );
        assert_eq!(parse_sha256("abc  file"), None);
        assert_eq!(parse_sha256(""), None);
    }
    #[test]
    fn kinds() {
        let pf = [PathBuf::from(r"C:\Program Files")];
        assert_eq!(
            install_kind(
                false,
                Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe"),
                &pf
            ),
            Kind::NoticeOnly
        );
        #[cfg(windows)]
        {
            assert_eq!(
                install_kind(
                    true,
                    Path::new(r"c:\program files\VPN Kill Switch\VPNKillSwitch.exe"),
                    &pf
                ),
                Kind::Msi
            );
            assert_eq!(
                install_kind(
                    true,
                    Path::new(r"C:\Users\a\AppData\Local\Programs\VPNKillSwitch\VPNKillSwitch.exe"),
                    &pf
                ),
                Kind::Replace
            );
            assert_eq!(asset_name(Kind::Replace), Some("VPNKillSwitch.exe"));
        }
        #[cfg(target_os = "linux")]
        assert_eq!(asset_name(Kind::Replace), Some("VPNKillSwitch"));
        assert_eq!(asset_name(Kind::NoticeOnly), None);
    }
}
