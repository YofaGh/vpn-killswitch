//! Windows 11 tucks new tray icons under `^`. Once, move ours onto the taskbar.

use std::path::Path;

/// Known-folder GUIDs Windows writes in place of a path prefix, and where they point.
fn known_folder(guid: &str, get: &impl Fn(&str) -> Option<String>) -> Option<String> {
    let windows = || get("SystemRoot");
    match guid.to_ascii_uppercase().as_str() {
        "{6D809377-6AF0-444B-8957-A3773F02200E}" => {
            get("ProgramW6432").or_else(|| get("ProgramFiles"))
        }
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}" => get("ProgramFiles(x86)"),
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" => windows().map(|w| format!(r"{w}\System32")),
        "{F38BF404-1D43-42F2-9305-67DE0B28FC23}" => windows(),
        _ => None,
    }
}

/// `{GUID}\rest` -> `<folder>\rest`; anything else unchanged.
pub fn expand_known_folder(stored: &str, get: impl Fn(&str) -> Option<String>) -> String {
    if let Some(end) = stored.strip_prefix('{').and_then(|_| stored.find('}'))
        && let Some(base) = known_folder(&stored[..=end], &get)
    {
        return format!("{base}{}", &stored[end + 1..]);
    }
    stored.to_string()
}

/// The tray entry's stored path is this exe (Windows paths ignore case).
pub fn same_exe(stored: &str, exe: &Path, get: impl Fn(&str) -> Option<String>) -> bool {
    expand_known_folder(stored, get).eq_ignore_ascii_case(&exe.to_string_lossy())
}

#[cfg(windows)]
#[derive(Debug, PartialEq)]
pub enum Outcome {
    Promoted,
    AlreadyPromoted,
    /// No `NotifyIconSettings` (Windows 10): nothing to do, ever.
    Unsupported,
    /// Explorer hasn't listed the icon yet, or the write failed: try next start.
    NotYet,
}

/// Explorer lists a new icon a moment after it appears, so look for up to 15 s.
#[cfg(windows)]
pub fn promote_once(exe: &Path) -> Outcome {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE},
    };
    let env = |k: &str| std::env::var(k).ok();
    let Ok(root) =
        RegKey::predef(HKEY_CURRENT_USER).open_subkey(r"Control Panel\NotifyIconSettings")
    else {
        return Outcome::Unsupported;
    };
    for _ in 0..15 {
        for name in root.enum_keys().flatten() {
            let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | KEY_SET_VALUE) else {
                continue;
            };
            let Ok(path) = key.get_value::<String, _>("ExecutablePath") else {
                continue;
            };
            if !same_exe(&path, exe, env) {
                continue;
            }
            if key.get_value::<u32, _>("IsPromoted").ok() == Some(1) {
                return Outcome::AlreadyPromoted;
            }
            return match key.set_value("IsPromoted", &1u32) {
                Ok(()) => Outcome::Promoted,
                Err(_) => Outcome::NotYet,
            };
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Outcome::NotYet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(k: &str) -> Option<String> {
        match k {
            "ProgramW6432" => Some(r"C:\Program Files".into()),
            "ProgramFiles(x86)" => Some(r"C:\Program Files (x86)".into()),
            "SystemRoot" => Some(r"C:\Windows".into()),
            _ => None,
        }
    }
    #[test]
    fn expands_known_folders() {
        assert_eq!(
            expand_known_folder(
                r"{6D809377-6AF0-444B-8957-A3773F02200E}\VPN Kill Switch\VPNKillSwitch.exe",
                env
            ),
            r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe"
        );
        assert_eq!(
            expand_known_folder(r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\x.exe", env),
            r"C:\Program Files (x86)\x.exe"
        );
        assert_eq!(
            expand_known_folder(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\x.exe", env),
            r"C:\Windows\System32\x.exe"
        );
        assert_eq!(
            expand_known_folder(r"{F38BF404-1D43-42F2-9305-67DE0B28FC23}\x.exe", env),
            r"C:\Windows\x.exe"
        );
        assert_eq!(expand_known_folder(r"D:\Apps\x.exe", env), r"D:\Apps\x.exe");
    }
    #[test]
    fn program_files_falls_back() {
        let only_pf = |k: &str| (k == "ProgramFiles").then(|| r"C:\PF".to_string());
        assert_eq!(
            expand_known_folder(r"{6D809377-6AF0-444B-8957-A3773F02200E}\x.exe", only_pf),
            r"C:\PF\x.exe"
        );
    }
    #[test]
    fn matches_known_folder_and_case() {
        let exe = Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe");
        assert!(same_exe(
            r"{6d809377-6af0-444b-8957-a3773f02200e}\vpn kill switch\vpnkillswitch.exe",
            exe,
            env
        ));
        assert!(same_exe(
            r"C:\PROGRAM FILES\VPN Kill Switch\VPNKillSwitch.exe",
            exe,
            env
        ));
        assert!(!same_exe(r"D:\Other\VPNKillSwitch.exe", exe, env));
    }
}
