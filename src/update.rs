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

/// Lowercase hex SHA-256 of a file, streamed.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// True when the file exists and its SHA-256 equals `want`.
pub fn verify(path: &Path, want: &str) -> bool {
    sha256_file(path).is_ok_and(|h| h == want)
}

/// `<exe>` with `.old` / `.new` appended to its file name.
fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Swap `new` in as `exe`, keeping the previous one as `<exe>.old`. Works on a running
/// executable: it is renamed away, never deleted or overwritten.
pub fn replace_exe(exe: &Path, new: &Path) -> std::io::Result<()> {
    let (old, staged) = (sibling(exe, ".old"), sibling(exe, ".new"));
    if let Err(e) = stage(new, &staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(exe, &old) {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&staged, exe) {
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    Ok(())
}

fn stage(new: &Path, staged: &Path) -> std::io::Result<()> {
    std::fs::copy(new, staged)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Put `<exe>.old` back over `exe` (the new copy could not be started).
pub fn undo_replace(exe: &Path) -> std::io::Result<()> {
    std::fs::rename(sibling(exe, ".old"), exe)
}

/// Delete `<exe>.old`, ignoring errors.
pub fn remove_old(exe: &Path) {
    let _ = std::fs::remove_file(sibling(exe, ".old"));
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
    fn sha256_text_parse() {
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
    #[test]
    fn hash_known() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a");
        std::fs::write(&f, "abc").unwrap();
        assert_eq!(
            sha256_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn verify_rejects_mismatch() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a");
        std::fs::write(&f, "abd").unwrap();
        assert!(!verify(
            &f,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ));
        assert!(!verify(&d.path().join("missing"), "00"));
    }
    #[test]
    fn replace_swaps_and_keeps_old() {
        let d = tempfile::tempdir().unwrap();
        let (exe, new) = (d.path().join("app"), d.path().join("dl"));
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(&new, "new").unwrap();
        replace_exe(&exe, &new).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
        undo_replace(&exe).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        replace_exe(&exe, &new).unwrap();
        remove_old(&exe);
        assert!(!d.path().join("app.old").exists());
    }
    #[test]
    fn replace_fails_leaves_original() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("app");
        std::fs::write(&exe, "old").unwrap();
        assert!(replace_exe(&exe, &d.path().join("missing")).is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        remove_old(&exe); // no .old: must not panic
    }
}
