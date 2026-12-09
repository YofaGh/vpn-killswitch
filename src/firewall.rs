//! Windows Firewall rules that cut a program's internet (run by the admin helper).
#![allow(dead_code)] // until the helper uses it (Task 4)

use std::path::{Path, PathBuf};

/// Every rule the app makes has this name; nothing else is ever touched.
pub const RULE: &str = "VPN Kill Switch block";

/// netsh arguments for one block rule; `dir` is "out" or "in". Separate argv entries,
/// so a path with spaces needs no quotes.
pub fn add_args(path: &Path, dir: &str) -> Vec<String> {
    [
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={RULE}"),
        &format!("dir={dir}"),
        "action=block",
        &format!("program={}", path.display()),
        "enable=yes",
    ]
    .map(String::from)
    .to_vec()
}

/// netsh arguments that delete every rule the app made.
pub fn delete_args() -> Vec<String> {
    [
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={RULE}"),
    ]
    .map(String::from)
    .to_vec()
}

fn lower(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// Why this exe must never be blocked: a rule hits every process running it.
pub fn shared_reason(path: &Path, system_root: &Path) -> Option<&'static str> {
    let root = lower(system_root);
    let full = lower(path);
    let in_windows = full
        .strip_prefix(root.trim_end_matches('\\'))
        .is_some_and(|rest| rest.starts_with('\\'));
    // Split by hand: a Windows path in a test on Linux has no `file_name`.
    let name = full.rsplit(['\\', '/']).next().unwrap_or_default();
    let shared = in_windows
        || name == "msedgewebview2.exe"
        || crate::kill::PROTECTED
            .iter()
            .any(|p| crate::kill::name_matches(name, p));
    shared.then_some("shared by the system")
}

/// The helper blocks only an absolute path to an existing `.exe` that isn't shared.
pub fn check_block_path(
    path: &Path,
    system_root: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Result<(), String> {
    let shown = path.display();
    if !path.is_absolute() && !lower(path).get(1..3).is_some_and(|s| s == ":\\") {
        return Err(format!("{shown} is not a full path"));
    }
    if !lower(path).ends_with(".exe") {
        return Err(format!("{shown} is not a program"));
    }
    if !exists(path) {
        return Err(format!("{shown} does not exist"));
    }
    if let Some(why) = shared_reason(path, system_root) {
        return Err(format!("{shown} is {why}"));
    }
    Ok(())
}

/// Programs of the rules in `netsh ... show rule ... verbose` output. The labels are
/// translated on non-English Windows, so any value that is a full `.exe` path counts.
pub fn parse_programs(show_output: &str) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for line in show_output.lines() {
        let Some((_, value)) = line.split_once(": ") else {
            continue;
        };
        let value = value.trim();
        let is_path = value.get(1..3) == Some(":\\") && value.to_lowercase().ends_with(".exe");
        if is_path && !paths.iter().any(|p| p.as_os_str() == value) {
            paths.push(value.into());
        }
    }
    paths
}

/// Runs netsh: Ok((succeeded, stdout)), or Err when netsh couldn't run at all.
#[cfg(windows)]
fn netsh_raw(args: &[String]) -> Result<(bool, String), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not run netsh: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

#[cfg(windows)]
fn netsh(args: &[String]) -> Result<String, String> {
    match netsh_raw(args)? {
        (true, text) => Ok(text),
        (false, text) => Err(text.trim().to_string()),
    }
}

/// Block `path` in both directions.
#[cfg(windows)]
pub fn block(path: &Path) -> Result<(), String> {
    for dir in ["out", "in"] {
        netsh(&add_args(path, dir))?;
    }
    Ok(())
}

/// Delete every rule the app made. None existing counts as success.
#[cfg(windows)]
pub fn unblock_all() -> Result<(), String> {
    if blocked()?.is_empty() {
        return Ok(());
    }
    netsh(&delete_args()).map(|_| ())
}

/// The programs that have a rule now.
#[cfg(windows)]
pub fn blocked() -> Result<Vec<PathBuf>, String> {
    let args = [
        "advfirewall",
        "firewall",
        "show",
        "rule",
        &format!("name={RULE}"),
        "verbose",
    ]
    .map(String::from);
    // netsh exits 1 when no rule matches; the text is still parseable.
    netsh_raw(&args).map(|(_, text)| parse_programs(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new(r"C:\Windows")
    }

    #[test]
    fn rule_args_keep_spaces() {
        assert_eq!(
            add_args(Path::new(r"C:\My Apps\Tele gram.exe"), "out"),
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=VPN Kill Switch block",
                "dir=out",
                "action=block",
                r"program=C:\My Apps\Tele gram.exe",
                "enable=yes",
            ]
        );
        assert_eq!(
            delete_args(),
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=VPN Kill Switch block"
            ]
        );
    }

    #[test]
    fn block_paths_skip_shared() {
        for shared in [
            r"C:\Windows\System32\cmd.exe",
            r"c:\windows\explorer.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe",
            r"C:\Somewhere\lsass.exe",
        ] {
            assert!(
                shared_reason(Path::new(shared), root()).is_some(),
                "{shared}"
            );
        }
        assert_eq!(
            shared_reason(Path::new(r"C:\Apps\Telegram.exe"), root()),
            None
        );
        // a folder that only starts like the Windows folder isn't it
        assert_eq!(
            shared_reason(Path::new(r"C:\WindowsApps\x\Tool.exe"), root()),
            None
        );
    }

    #[test]
    fn check_block_path_rules() {
        let yes = |_: &Path| true;
        assert!(check_block_path(Path::new("Telegram.exe"), root(), yes).is_err());
        assert!(check_block_path(Path::new(r"C:\a\b.txt"), root(), yes).is_err());
        assert!(check_block_path(Path::new(r"C:\a\b.exe"), root(), |_| false).is_err());
        assert!(check_block_path(Path::new(r"C:\Windows\notepad.exe"), root(), yes).is_err());
        assert!(check_block_path(Path::new(r"C:\Apps\Telegram.EXE"), root(), yes).is_ok());
    }

    #[test]
    fn parses_rule_programs() {
        let out = "\r\nRule Name:                            VPN Kill Switch block\r\n\
            ----------------------------------------------------------------------\r\n\
            Enabled:                              Yes\r\n\
            Direction:                            Out\r\n\
            Program:                              C:\\My Apps\\Tele gram.exe\r\n\
            Action:                               Block\r\n\r\n\
            Rule Name:                            VPN Kill Switch block\r\n\
            Direction:                            In\r\n\
            Programm:                             C:\\My Apps\\Tele gram.exe\r\n\
            Ok.\r\n";
        assert_eq!(
            parse_programs(out),
            vec![PathBuf::from(r"C:\My Apps\Tele gram.exe")]
        );
        assert!(parse_programs("\r\nNo rules match the specified criteria.\r\n").is_empty());
    }
}
