//! What the app and the admin helper say to each other: one JSON object per line.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::PathBuf;

/// Bumped only when a request or reply changes shape.
pub const PROTOCOL: u32 = 1;
/// The helper's service name.
pub const SERVICE: &str = "VPNKillSwitchHelper";
pub const PIPE: &str = r"\\.\pipe\VPNKillSwitchHelper";
/// The helper only talks to a process running an exe with this name.
pub const EXE_NAME: &str = "VPNKillSwitch.exe";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(tag = "type")]
pub enum Request {
    Hello,
    /// Kill `pid` if its name matches one of `names` (the app's program entries).
    Kill {
        pid: u32,
        names: Vec<String>,
    },
    Block {
        path: PathBuf,
    },
    /// Block the exe `pid` runs, for processes whose path the app can't read.
    BlockPid {
        pid: u32,
    },
    Unblock,
    Blocked,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Envelope {
    pub protocol: u32,
    pub request: Request,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(tag = "type")]
pub enum Reply {
    Hello { protocol: u32, version: String },
    Ok,
    Blocked { paths: Vec<PathBuf> },
    Err { message: String },
}

/// One line of JSON, newline included.
pub fn encode<T: Serialize>(v: &T) -> String {
    // Serializing these plain types can't fail.
    serde_json::to_string(v).unwrap_or_default() + "\n"
}

pub fn decode<T: DeserializeOwned>(line: &str) -> Result<T, String> {
    serde_json::from_str(line.trim()).map_err(|e| format!("Bad message: {e}"))
}

/// The process a Kill request points at, as the helper sees it.
pub struct Target {
    pub name: String,
    pub session: u32,
    /// Runs as SYSTEM, LocalService or NetworkService.
    pub service_owner: bool,
}

/// The helper's own limits on Kill: it never trusts the request for safety.
pub fn kill_allowed(t: &Target, client_session: u32, names: &[String]) -> Result<(), String> {
    if t.session != client_session {
        return Err(format!("{} runs in another session", t.name));
    }
    if t.service_owner {
        return Err(format!("{} is a system service", t.name));
    }
    if names.is_empty() {
        return Err("No program names given".into());
    }
    for name in names {
        crate::kill::validate(name)?;
    }
    if !names.iter().any(|n| crate::kill::name_matches(&t.name, n)) {
        return Err(format!("{} is not in the program list", t.name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn envelope_roundtrip() {
        let all = [
            Request::Hello,
            Request::Kill {
                pid: 7,
                names: vec!["telegram".into()],
            },
            Request::Block {
                path: PathBuf::from(r"C:\My Apps\Tele gram.exe"),
            },
            Request::BlockPid { pid: 9 },
            Request::Unblock,
            Request::Blocked,
        ];
        for request in all {
            let env = Envelope {
                protocol: PROTOCOL,
                request,
            };
            let line = encode(&env);
            assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
            assert_eq!(decode::<Envelope>(&line).unwrap(), env);
        }
        let reply = Reply::Blocked {
            paths: vec![PathBuf::from(r"C:\a.exe")],
        };
        assert_eq!(decode::<Reply>(&encode(&reply)).unwrap(), reply);
        assert!(decode::<Reply>("not json").is_err());
    }

    fn target(name: &str) -> Target {
        Target {
            name: name.into(),
            session: 1,
            service_owner: false,
        }
    }

    #[test]
    fn helper_refuses_protected_kill() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(kill_allowed(&target("lsass.exe"), 1, &names(&["lsass.exe"])).is_err());
        assert!(kill_allowed(&target("Telegram.exe"), 1, &names(&["*"])).is_err());
        assert!(kill_allowed(&target("Telegram.exe"), 2, &names(&["telegram"])).is_err());
        let mut svc = target("Telegram.exe");
        svc.service_owner = true;
        assert!(kill_allowed(&svc, 1, &names(&["telegram"])).is_err());
        assert!(kill_allowed(&target("notepad.exe"), 1, &names(&["telegram.exe"])).is_err());
        assert!(kill_allowed(&target("Telegram.exe"), 1, &names(&["telegram"])).is_ok());
    }
}
