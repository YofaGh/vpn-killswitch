use std::path::{Path, PathBuf};
use std::time::Duration;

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
        let _ = std::fs::remove_file(&staged);
        if let Err(u) = std::fs::rename(&old, exe) {
            return Err(std::io::Error::other(format!(
                "{e}; restoring the old version also failed: {u}; it is now at {}",
                old.display()
            )));
        }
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

const API_URL: &str = "https://api.github.com/repos/YofaGh/vpn-killswitch/releases/latest";
const RELEASES_URL: &str = "https://github.com/YofaGh/vpn-killswitch/releases/latest";

/// Agent routed explicitly through the system proxy (a broken proxy URL is an Err, never a
/// silent direct connection). `global` is the whole-request timeout; downloads pass None
/// and are bounded by a 60 s stall limit per read instead.
fn agent(global: Option<Duration>) -> Result<ureq::Agent, String> {
    let proxy = match crate::proxy::system_proxy() {
        Some(url) => Some(ureq::Proxy::new(&url).map_err(|e| format!("bad proxy {url}: {e}"))?),
        None => None,
    };
    Ok(ureq::Agent::config_builder()
        .timeout_global(global)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .timeout_recv_body(Some(Duration::from_secs(3 * 60 * 60)))
        .proxy(proxy)
        .build()
        .into())
}

/// Latest release from the GitHub API.
pub fn check() -> Result<Release, String> {
    #[allow(unused_mut)]
    let mut url = API_URL.to_string();
    #[cfg(debug_assertions)]
    if let Ok(over) = std::env::var("VKS_UPDATE_API") {
        url = over;
    }
    let body = agent(Some(Duration::from_secs(15)))?
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())?;
    parse_release(&body).ok_or_else(|| "unexpected response".to_string())
}

/// `<config dir>/vpn-killswitch/update`.
pub fn update_dir() -> PathBuf {
    crate::config::config_path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
        .join("update")
}

/// Delete everything inside `update_dir()`, ignoring errors.
pub fn clear_downloads() {
    if let Ok(entries) = std::fs::read_dir(update_dir()) {
        for e in entries.flatten() {
            let p = e.path();
            let _ = if p.is_dir() {
                std::fs::remove_dir_all(p)
            } else {
                std::fs::remove_file(p)
            };
        }
    }
}

/// Download `asset` of `release` into `update_dir()/<tag>/`, checked against the release's
/// `.sha256`. A copy that is already there and verifies is reused. Returns the file and
/// its expected hash, to check again right before installing.
pub fn fetch(release: &Release, asset: &str) -> Result<(PathBuf, String), String> {
    let dir = update_dir();
    // The tag names a folder: refuse anything that could climb out of the update dir.
    if release.tag.is_empty() || release.tag.contains(['/', '\\']) || release.tag.contains("..") {
        return Err("bad release tag".into());
    }
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if e.file_name() != release.tag.as_str() {
                let p = e.path();
                let _ = if p.is_dir() {
                    std::fs::remove_dir_all(p)
                } else {
                    std::fs::remove_file(p)
                };
            }
        }
    }
    let sum_name = format!("{asset}.sha256");
    let asset_url = release
        .url(asset)
        .ok_or(format!("{asset} not in release"))?;
    let sum_url = release
        .url(&sum_name)
        .ok_or(format!("{sum_name} not in release"))?;
    let sum_text = agent(Some(Duration::from_secs(15)))?
        .get(sum_url)
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())?;
    let want = parse_sha256(&sum_text).ok_or("bad checksum file")?;

    let folder = dir.join(&release.tag);
    let target = folder.join(asset);
    if verify(&target, &want) {
        return Ok((target, want));
    }
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let part = folder.join(format!("{asset}.part"));
    let download = || -> Result<(), String> {
        let mut resp = agent(None)?
            .get(asset_url)
            .call()
            .map_err(|e| e.to_string())?;
        let mut file = std::fs::File::create(&part).map_err(|e| e.to_string())?;
        std::io::copy(&mut resp.body_mut().as_reader(), &mut file).map_err(|e| e.to_string())?;
        Ok(())
    };
    if let Err(e) = download() {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    if !verify(&part, &want) {
        let _ = std::fs::remove_file(&part);
        let _ = std::fs::remove_file(&target); // an older copy that no longer matches
        return Err("checksum mismatch".into());
    }
    std::fs::rename(&part, &target).map_err(|e| e.to_string())?;
    Ok((target, want))
}

/// Swap `new` in as `exe` and start it with `--updated`; puts the old one back if it
/// cannot start. The caller quits on `Ok`.
pub fn restart_into(exe: &Path, new: &Path) -> Result<(), String> {
    replace_exe(exe, new).map_err(|e| e.to_string())?;
    if let Err(e) = std::process::Command::new(exe).arg("--updated").spawn() {
        return Err(match undo_replace(exe) {
            Ok(()) => e.to_string(),
            Err(u) => format!("{e}; restoring the old version also failed: {u}"),
        });
    }
    Ok(())
}

/// Command line for `cmd`: run the installer, then start the app (the new one, or the old
/// one with `--update-later` if the install failed or was cancelled). `if errorlevel`
/// reads msiexec's exit code; `&&`/`||` after `start` would only see that it launched.
#[cfg(windows)]
fn msi_cmdline(msi: &Path, exe: &Path) -> String {
    let (msi, exe) = (msi.display(), exe.display());
    format!(
        r#"/c start "" /wait msiexec /i "{msi}" /passive /norestart & if errorlevel 1 (start "" "{exe}" --update-later) else (start "" "{exe}")"#
    )
}

/// Run the MSI in a detached `cmd`. The caller quits on `Ok`.
#[cfg(windows)]
pub fn launch_msi(msi: &Path, exe: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("cmd")
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .raw_arg(msi_cmdline(msi, exe))
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Open the releases page in the default browser. Errors are ignored.
pub fn open_releases_page() {
    open_url(RELEASES_URL);
}

/// Open `url` in the default browser. Errors are ignored.
pub fn open_url(url: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .args(["/c", "start", "", url])
            .spawn();
    }
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn msi_cmdline_exact() {
        assert_eq!(
            msi_cmdline(Path::new(r"C:\u\a.msi"), Path::new(r"C:\p\App.exe")),
            r#"/c start "" /wait msiexec /i "C:\u\a.msi" /passive /norestart & if errorlevel 1 (start "" "C:\p\App.exe" --update-later) else (start "" "C:\p\App.exe")"#
        );
    }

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
