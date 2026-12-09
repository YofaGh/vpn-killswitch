//! Start at login: a Run value on Windows, an autostart `.desktop` file on Linux.

use std::path::Path;

#[cfg(windows)]
pub const LABEL: &str = "Start with Windows";
#[cfg(not(windows))]
pub const LABEL: &str = "Start at login";

/// The command the OS runs at login: the exe, quoted, then `--hidden`.
pub fn run_value(exe: &Path) -> String {
    format!("\"{}\" --hidden", exe.display())
}

/// The autostart file for Linux desktops.
#[cfg(any(test, not(windows)))]
pub fn desktop_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=VPN Kill Switch\nExec={}\nX-GNOME-Autostart-enabled=true\n",
        run_value(exe)
    )
}

/// The login entry exists but starts another exe (a portable copy was moved).
pub fn needs_rewrite(current: Option<&str>, exe: &Path) -> bool {
    current.is_some_and(|c| c != run_value(exe))
}

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_NAME: &str = "VPN Kill Switch";

/// The stored login command, or None when the app doesn't start at login.
#[cfg(windows)]
pub fn current() -> Option<String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .ok()?
        .get_value(RUN_NAME)
        .ok()
}

#[cfg(windows)]
pub fn enable(exe: &Path) -> Result<(), String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("Could not open the startup list: {e}"))?;
    key.set_value(RUN_NAME, &run_value(exe))
        .map_err(|e| format!("Could not add to startup: {e}"))
}

#[cfg(windows)]
pub fn disable() -> Result<(), String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER, enums::KEY_SET_VALUE};
    let key = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)
    {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Could not open the startup list: {e}")),
    };
    match key.delete_value(RUN_NAME) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("Could not remove from startup: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
fn desktop_path() -> std::path::PathBuf {
    crate::config::config_base(|k| std::env::var_os(k))
        .join("autostart")
        .join("vpn-killswitch.desktop")
}

#[cfg(not(windows))]
pub fn current() -> Option<String> {
    let text = std::fs::read_to_string(desktop_path()).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("Exec="))
        .map(str::to_string)
}

#[cfg(not(windows))]
pub fn enable(exe: &Path) -> Result<(), String> {
    let path = desktop_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    }
    std::fs::write(&path, desktop_entry(exe))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))
}

#[cfg(not(windows))]
pub fn disable() -> Result<(), String> {
    match std::fs::remove_file(desktop_path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("Could not remove the autostart file: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_value_quotes_path() {
        let exe = Path::new(r"C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe");
        assert_eq!(
            run_value(exe),
            r#""C:\Program Files\VPN Kill Switch\VPNKillSwitch.exe" --hidden"#
        );
    }
    #[test]
    fn desktop_entry_quotes_exec() {
        let text = desktop_entry(Path::new("/opt/my apps/VPNKillSwitch"));
        assert!(text.starts_with("[Desktop Entry]\n"));
        assert!(text.contains("\nType=Application\n"));
        assert!(text.contains("\nName=VPN Kill Switch\n"));
        assert!(text.contains("\nExec=\"/opt/my apps/VPNKillSwitch\" --hidden\n"));
        assert!(text.contains("\nX-GNOME-Autostart-enabled=true\n"));
    }
    /// Touches the real login entry (adds, then removes it). Run by hand only.
    #[test]
    #[ignore]
    fn live_enable_disable() {
        assert_eq!(current(), None, "an entry already exists; not touching it");
        let exe = Path::new(r"C:\Fake Dir\VPNKillSwitch.exe");
        enable(exe).unwrap();
        assert_eq!(current().as_deref(), Some(run_value(exe).as_str()));
        disable().unwrap();
        assert_eq!(current(), None);
        disable().unwrap(); // already gone still counts as success
    }
    #[test]
    fn needs_rewrite_only_for_other_exe() {
        let exe = Path::new(r"C:\Apps\VPNKillSwitch.exe");
        assert!(!needs_rewrite(None, exe));
        assert!(!needs_rewrite(Some(&run_value(exe)), exe));
        assert!(needs_rewrite(
            Some(r#""C:\Old\VPNKillSwitch.exe" --hidden"#),
            exe
        ));
    }
}
