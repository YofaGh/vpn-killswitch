use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Config {
    pub whitelist: Vec<String>,
    pub programs: Vec<String>,
}

pub fn config_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("vpn-killswitch").join("config.json")
}

/// Missing file -> empty config. Corrupt file is kept as `<name>.bad` so nothing is lost silently.
pub fn load(path: &Path) -> Config {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Config::default();
    };
    // Windows tools (PowerShell 5, old Notepad) may write a UTF-8 BOM.
    serde_json::from_str(text.trim_start_matches('\u{feff}')).unwrap_or_else(|_| {
        let mut bad = path.as_os_str().to_owned();
        bad.push(".bad");
        let _ = std::fs::rename(path, bad);
        Config::default()
    })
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
    fn load_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&dir.path().join("config.json")), Config::default());
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.json");
        let cfg = Config {
            whitelist: vec!["1.2.3.4".into()],
            programs: vec!["telegram.exe".into()],
        };
        save(&path, &cfg).unwrap();
        assert_eq!(load(&path), cfg);
    }

    #[test]
    fn bom_file_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "\u{feff}{\"whitelist\":[\"1.2.3.4\"],\"programs\":[]}").unwrap();
        assert_eq!(load(&path).whitelist, vec!["1.2.3.4".to_string()]);
    }

    #[test]
    fn corrupt_file_renamed_to_bad() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(load(&path), Config::default());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("config.json.bad")).unwrap(),
            "{not json"
        );
        assert!(!path.exists());
    }
}
