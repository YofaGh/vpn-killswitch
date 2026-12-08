use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Config {
    pub whitelist: Vec<String>,
    pub programs: Vec<String>,
}

pub fn config_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("vpn-killswitch").join("config.json")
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
    let parsed = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok());
    if let Some(cfg) = parsed {
        return Ok(cfg);
    }
    let mut bad = path.as_os_str().to_owned();
    bad.push(".bad");
    std::fs::rename(path, bad).map_err(|e| format!("Settings file is damaged and could not be set aside ({e})"))?;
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
    fn load_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&dir.path().join("config.json")).unwrap(), Config::default());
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
        assert_eq!(load(&path).unwrap(), cfg);
    }

    #[test]
    fn bom_file_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "\u{feff}{\"whitelist\":[\"1.2.3.4\"],\"programs\":[]}").unwrap();
        assert_eq!(load(&path).unwrap().whitelist, vec!["1.2.3.4".to_string()]);
    }

    #[test]
    fn utf16_file_renamed_to_bad() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend("{}".encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(load(&path).unwrap(), Config::default());
        assert_eq!(std::fs::read(dir.path().join("config.json.bad")).unwrap(), bytes);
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
