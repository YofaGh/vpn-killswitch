use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Config {
    /// Off means: keep checking and showing the IP, but never kill.
    pub protection: bool,
    pub whitelist: Vec<WhitelistEntry>,
    pub programs: Vec<Program>,
    /// Window stays above all other windows.
    pub pinned: bool,
    /// "system", "light" or "dark".
    pub theme: String,
    /// Also kill when DNS lookups go to a provider not in `trusted_dns`.
    pub dns_check: bool,
    pub trusted_dns: Vec<Provider>,
    /// Also kill when IPv6 reaches the internet through another provider than the VPN.
    pub ipv6_check: bool,
    /// Check GitHub for a newer release on start and daily.
    pub auto_update: bool,
    pub timing: Timing,
    /// The tray icon was moved out of the hidden area once (Windows 11); never again.
    pub tray_promoted: bool,
    /// The "install the helper" offer after a kill failed was closed; don't offer again.
    pub helper_offer_dismissed: bool,
}

/// How often and how patiently the app checks. Ranges keep protection from being tuned away.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Timing {
    pub check_secs: u64,
    /// Per service: ipleak.net, then the ipify fallback.
    pub lookup_timeout_secs: u64,
    /// Failed lookups in a row before programs are killed.
    pub fail_limit: u32,
    pub leak_secs: u64,
    pub leak_timeout_secs: u64,
}

pub const CHECK_SECS: (u64, u64) = (1, 60);
pub const LOOKUP_TIMEOUT_SECS: (u64, u64) = (1, 30);
pub const FAIL_LIMIT: (u32, u32) = (1, 5);
pub const LEAK_SECS: (u64, u64) = (10, 600);
pub const LEAK_TIMEOUT_SECS: (u64, u64) = (1, 30);

impl Default for Timing {
    fn default() -> Self {
        Timing {
            check_secs: 3,
            lookup_timeout_secs: 3,
            fail_limit: 2,
            leak_secs: 30,
            leak_timeout_secs: 5,
        }
    }
}

impl Timing {
    pub fn clamped(&self) -> Timing {
        Timing {
            check_secs: self.check_secs.clamp(CHECK_SECS.0, CHECK_SECS.1),
            lookup_timeout_secs: self
                .lookup_timeout_secs
                .clamp(LOOKUP_TIMEOUT_SECS.0, LOOKUP_TIMEOUT_SECS.1),
            fail_limit: self.fail_limit.clamp(FAIL_LIMIT.0, FAIL_LIMIT.1),
            leak_secs: self.leak_secs.clamp(LEAK_SECS.0, LEAK_SECS.1),
            leak_timeout_secs: self
                .leak_timeout_secs
                .clamp(LEAK_TIMEOUT_SECS.0, LEAK_TIMEOUT_SECS.1),
        }
    }
}

/// A DNS provider, matched by its network (AS) number; the name is for display.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Provider {
    pub asn: u32,
    pub name: String,
}

// Hand-written: a derived Default would start with protection off (fail open).
impl Default for Config {
    fn default() -> Self {
        Config {
            protection: true,
            whitelist: Vec::new(),
            programs: Vec::new(),
            pinned: false,
            theme: "system".into(),
            dns_check: false,
            trusted_dns: Vec::new(),
            ipv6_check: false,
            auto_update: true,
            timing: Timing::default(),
            tray_promoted: false,
            helper_offer_dismissed: false,
        }
    }
}

/// A whitelisted public IP; switched off, it no longer counts as "VPN on".
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(from = "WhitelistFile")]
pub struct WhitelistEntry {
    pub ip: String,
    pub enabled: bool,
}

impl WhitelistEntry {
    pub fn new(ip: impl Into<String>) -> Self {
        WhitelistEntry {
            ip: ip.into(),
            enabled: true,
        }
    }
}

/// Older versions stored whitelist entries as plain strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum WhitelistFile {
    Ip(String),
    Full {
        ip: String,
        #[serde(default = "yes")]
        enabled: bool,
    },
}

impl From<WhitelistFile> for WhitelistEntry {
    fn from(w: WhitelistFile) -> Self {
        match w {
            WhitelistFile::Ip(ip) => WhitelistEntry::new(ip),
            WhitelistFile::Full { ip, enabled } => WhitelistEntry { ip, enabled },
        }
    }
}

/// A name or `*` pattern to kill, e.g. `telegram.exe` or `*telegram*`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(from = "ProgramFile")]
pub struct Program {
    pub name: String,
    pub enabled: bool,
    /// Also kill everything this program started, and what those started.
    pub children: bool,
    pub action: Action,
}

/// What happens to a program when the VPN drops.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Kill,
    /// Cut its internet with a firewall rule (Windows, through the helper).
    Block,
}

impl Program {
    pub fn new(name: impl Into<String>) -> Self {
        Program {
            name: name.into(),
            enabled: true,
            children: false,
            action: Action::Kill,
        }
    }
}

/// Older versions stored programs as plain strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum ProgramFile {
    Name(String),
    Full {
        name: String,
        #[serde(default = "yes")]
        enabled: bool,
        #[serde(default)]
        children: bool,
        #[serde(default)]
        action: Action,
    },
}

fn yes() -> bool {
    true
}

impl From<ProgramFile> for Program {
    fn from(p: ProgramFile) -> Self {
        match p {
            ProgramFile::Name(name) => Program::new(name),
            ProgramFile::Full {
                name,
                enabled,
                children,
                action,
            } => Program {
                name,
                enabled,
                children,
                action,
            },
        }
    }
}

/// The folder that holds per-user settings: `%APPDATA%` on Windows, the XDG config
/// folder (usually `~/.config`) on Linux, else the current folder.
pub fn config_base(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> PathBuf {
    let set = |k: &str| get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    #[cfg(windows)]
    let base = set("APPDATA");
    #[cfg(not(windows))]
    let base = set("XDG_CONFIG_HOME").or_else(|| set("HOME").map(|h| h.join(".config")));
    base.unwrap_or_else(|| PathBuf::from("."))
}

pub fn config_path() -> PathBuf {
    config_base(|k| std::env::var_os(k))
        .join("vpn-killswitch")
        .join("config.json")
}

/// Missing file -> empty config. Damaged file is set aside as `<name>.bad`.
/// Any other read error is an `Err`: the caller must not save over a file it couldn't read.
pub fn load(path: &Path) -> Result<Config, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(format!("Could not read settings ({e})")),
    };
    // Windows tools (PowerShell 5, old Notepad) may write a UTF-8 BOM.
    let parsed: Option<Config> = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok());
    if let Some(mut cfg) = parsed {
        cfg.timing = cfg.timing.clamped();
        return Ok(cfg);
    }
    let mut bad = path.as_os_str().to_owned();
    bad.push(".bad");
    std::fs::rename(path, bad)
        .map_err(|e| format!("Settings file is damaged and could not be set aside ({e})"))?;
    Ok(Config::default())
}

/// Write to a temp file, then rename, so a crash mid-write never leaves a half file.
pub fn save(path: &Path, cfg: &Config) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(cfg)?)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_folder_per_platform() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        #[cfg(windows)]
        assert_eq!(
            config_base(env(&[("APPDATA", r"C:\Users\a\AppData\Roaming")])),
            PathBuf::from(r"C:\Users\a\AppData\Roaming")
        );
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                config_base(env(&[("XDG_CONFIG_HOME", "/x/cfg"), ("HOME", "/home/a")])),
                PathBuf::from("/x/cfg")
            );
            assert_eq!(
                config_base(env(&[("HOME", "/home/a")])),
                PathBuf::from("/home/a/.config")
            );
        }
        assert_eq!(config_base(env(&[])), PathBuf::from("."));
    }

    #[test]
    fn load_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load(&dir.path().join("config.json")).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.json");
        let cfg = Config {
            protection: false,
            whitelist: vec![
                WhitelistEntry::new("1.2.3.4"),
                WhitelistEntry {
                    ip: "5.6.7.8".into(),
                    enabled: false,
                },
            ],
            programs: vec![Program {
                name: "*tele*".into(),
                enabled: false,
                children: true,
                action: Action::Block,
            }],
            pinned: true,
            theme: "light".into(),
            dns_check: true,
            ipv6_check: true,
            auto_update: false,
            timing: Timing {
                check_secs: 7,
                ..Timing::default()
            },
            tray_promoted: true,
            helper_offer_dismissed: true,
            trusted_dns: vec![Provider {
                asn: 13335,
                name: "Cloudflare, Inc.".into(),
            }],
        };
        save(&path, &cfg).unwrap();
        assert_eq!(load(&path).unwrap(), cfg);
    }

    #[test]
    fn bom_file_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            "\u{feff}{\"whitelist\":[\"1.2.3.4\"],\"programs\":[]}",
        )
        .unwrap();
        assert_eq!(
            load(&path).unwrap().whitelist,
            vec![WhitelistEntry::new("1.2.3.4")]
        );
    }

    #[test]
    fn utf16_file_renamed_to_bad() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend("{}".encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(load(&path).unwrap(), Config::default());
        assert_eq!(
            std::fs::read(dir.path().join("config.json.bad")).unwrap(),
            bytes
        );
    }

    #[test]
    fn auto_update_defaults_on() {
        assert!(Config::default().auto_update);
        let old: Config = serde_json::from_str(r#"{"protection": true}"#).unwrap();
        assert!(old.auto_update);
    }

    #[test]
    fn default_has_protection_on() {
        let cfg = Config::default();
        assert!(cfg.protection && !cfg.pinned);
        assert_eq!(cfg.theme, "system");
    }

    #[test]
    fn old_file_loads_with_protection_and_programs_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"whitelist":["1.2.3.4"],"programs":["telegram.exe"]}"#,
        )
        .unwrap();
        let cfg = load(&path).unwrap();
        assert!(cfg.protection);
        assert_eq!((cfg.pinned, cfg.theme.as_str()), (false, "system"));
        assert_eq!(cfg.programs, vec![Program::new("telegram.exe")]);
        assert!(cfg.programs[0].enabled && !cfg.programs[0].children);
    }

    #[test]
    fn old_file_loads_without_dns_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"whitelist":["1.2.3.4"],"theme":"dark"}"#).unwrap();
        let cfg = load(&path).unwrap();
        assert!(!cfg.dns_check && !cfg.ipv6_check);
        assert!(cfg.trusted_dns.is_empty());
    }

    #[test]
    fn program_missing_fields_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"programs":[{"name":"x.exe"}]}"#).unwrap();
        assert_eq!(load(&path).unwrap().programs, vec![Program::new("x.exe")]);
    }

    #[test]
    fn missing_field_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"whitelist":["1.2.3.4"]}"#).unwrap();
        let cfg = load(&path).unwrap();
        assert_eq!((cfg.whitelist.len(), cfg.programs.len()), (1, 0));
    }

    #[test]
    fn old_program_is_kill() {
        let cfg: Config = serde_json::from_str(
            r#"{"programs":[{"name":"a.exe","enabled":true,"children":false}]}"#,
        )
        .unwrap();
        assert_eq!(cfg.programs[0].action, Action::Kill);
        assert!(!cfg.helper_offer_dismissed);
    }

    #[test]
    fn old_file_has_tray_not_promoted() {
        let cfg: Config = serde_json::from_str(r#"{"whitelist":[],"programs":[]}"#).unwrap();
        assert!(!cfg.tray_promoted);
    }

    #[test]
    fn old_file_gets_default_timing() {
        let cfg: Config = serde_json::from_str(r#"{"whitelist":[]}"#).unwrap();
        assert_eq!(cfg.timing, Timing::default());
        let t = cfg.timing;
        assert_eq!(
            (
                t.check_secs,
                t.lookup_timeout_secs,
                t.fail_limit,
                t.leak_secs,
                t.leak_timeout_secs
            ),
            (3, 3, 2, 30, 5)
        );
    }

    #[test]
    fn timing_clamped_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"timing":{"check_secs":0,"lookup_timeout_secs":999,"fail_limit":0,"leak_secs":1,"leak_timeout_secs":100}}"#,
        )
        .unwrap();
        let t = load(&path).unwrap().timing;
        assert_eq!(
            (
                t.check_secs,
                t.lookup_timeout_secs,
                t.fail_limit,
                t.leak_secs,
                t.leak_timeout_secs
            ),
            (1, 30, 1, 10, 30)
        );
    }

    #[test]
    fn whitelist_mixed_forms_load() {
        let cfg: Config = serde_json::from_str(
            r#"{"whitelist":["1.2.3.4",{"ip":"5.6.7.8","enabled":false},{"ip":"9.9.9.9"}]}"#,
        )
        .unwrap();
        assert_eq!(
            cfg.whitelist,
            vec![
                WhitelistEntry::new("1.2.3.4"),
                WhitelistEntry {
                    ip: "5.6.7.8".into(),
                    enabled: false,
                },
                WhitelistEntry::new("9.9.9.9"),
            ]
        );
    }

    #[test]
    fn unreadable_file_is_error_not_empty() {
        // A directory stands in for a file we can't read (locked, no access).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::create_dir(&path).unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn corrupt_file_renamed_to_bad() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(load(&path).unwrap(), Config::default());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("config.json.bad")).unwrap(),
            "{not json"
        );
        assert!(!path.exists());
    }
}
