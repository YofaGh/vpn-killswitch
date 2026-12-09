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

/// The exe a stored login command starts: the quoted part `run_value` wrote.
#[cfg_attr(debug_assertions, allow(dead_code))] // used by release builds only
pub fn stored_exe(command: &str) -> Option<std::path::PathBuf> {
    let rest = command.strip_prefix('"')?;
    Some(rest[..rest.find('"')?].into())
}

/// The login entry starts an exe that no longer exists (a portable copy was moved).
/// Another copy that still exists keeps its entry.
#[cfg_attr(debug_assertions, allow(dead_code))] // used by release builds only
pub fn needs_rewrite(current: Option<&str>, exe: &Path, exists: impl Fn(&Path) -> bool) -> bool {
    current.is_some_and(|c| c != run_value(exe) && stored_exe(c).is_none_or(|old| !exists(&old)))
}

/// Task Manager's Startup tab turns an entry off in StartupApproved: bit 0 of the first byte.
#[cfg(any(test, windows))]
pub fn approved_off(value: &[u8]) -> bool {
    value.first().is_some_and(|b| b & 1 == 1)
}

/// The Exec line of an autostart file, or None when the desktop has switched it off.
#[cfg(any(test, not(windows)))]
pub fn desktop_exec(text: &str) -> Option<String> {
    let off = text
        .lines()
        .any(|l| l.trim() == "Hidden=true" || l.trim() == "X-GNOME-Autostart-enabled=false");
    if off {
        return None;
    }
    text.lines()
        .find_map(|l| l.strip_prefix("Exec="))
        .map(str::to_string)
}

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_NAME: &str = "VPN Kill Switch";
#[cfg(windows)]
const APPROVED_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// The stored login command, or None when the app doesn't start at login
/// (no entry, or turned off in Task Manager's Startup tab).
#[cfg(windows)]
pub fn current() -> Option<String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let command = hkcu.open_subkey(RUN_KEY).ok()?.get_value(RUN_NAME).ok()?;
    let off = hkcu
        .open_subkey(APPROVED_KEY)
        .and_then(|k| k.get_raw_value(RUN_NAME))
        .is_ok_and(|v| approved_off(&v.bytes));
    (!off).then_some(command)
}

#[cfg(windows)]
pub fn enable(exe: &Path) -> Result<(), String> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("Could not open the startup list: {e}"))?;
    key.set_value(RUN_NAME, &run_value(exe))
        .map_err(|e| format!("Could not add to startup: {e}"))?;
    // Clear a Task Manager "Disabled", or Windows would still skip it.
    if let Ok(approved) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(APPROVED_KEY, winreg::enums::KEY_SET_VALUE)
    {
        let _ = approved.delete_value(RUN_NAME);
    }
    Ok(())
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
    desktop_exec(&std::fs::read_to_string(desktop_path()).ok()?)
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
    fn needs_rewrite_only_when_stored_exe_is_gone() {
        let exe = Path::new(r"C:\Apps\VPNKillSwitch.exe");
        let old = r#""C:\Old\VPNKillSwitch.exe" --hidden"#;
        let gone = |_: &Path| false;
        let there = |_: &Path| true;
        assert!(!needs_rewrite(None, exe, gone));
        assert!(!needs_rewrite(Some(&run_value(exe)), exe, gone));
        assert!(needs_rewrite(Some(old), exe, gone));
        // another copy that still exists keeps its entry
        assert!(!needs_rewrite(Some(old), exe, there));
    }
    #[test]
    fn stored_exe_reads_quoted_path() {
        assert_eq!(
            stored_exe(r#""C:\My Apps\VPNKillSwitch.exe" --hidden"#),
            Some(std::path::PathBuf::from(r"C:\My Apps\VPNKillSwitch.exe"))
        );
        assert_eq!(stored_exe("garbage"), None);
    }
    #[test]
    fn startup_approved_disabled_bit() {
        assert!(!approved_off(&[]));
        assert!(!approved_off(&[2, 0, 0, 0]));
        assert!(!approved_off(&[6, 0, 0, 0]));
        assert!(approved_off(&[3, 0, 0, 0]));
        assert!(approved_off(&[7, 0, 0, 0]));
    }
    #[test]
    fn desktop_exec_respects_off_switches() {
        let on = "[Desktop Entry]\nExec=\"/a\" --hidden\nX-GNOME-Autostart-enabled=true\n";
        assert_eq!(desktop_exec(on).as_deref(), Some("\"/a\" --hidden"));
        assert_eq!(
            desktop_exec(&on.replace("enabled=true", "enabled=false")),
            None
        );
        assert_eq!(desktop_exec(&format!("{on}Hidden=true\n")), None);
        assert!(desktop_exec(&format!("{on}Hidden=false\n")).is_some());
    }
}
