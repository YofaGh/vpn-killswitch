//! What the app and the admin helper say to each other: one JSON object per line.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::config::Program;
use crate::kill::Proc;

/// Bumped only when a request or reply changes shape.
pub const PROTOCOL: u32 = 2;
/// The helper's service name.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SERVICE: &str = "VPNKillSwitchHelper";
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE: &str = r"\\.\pipe\VPNKillSwitchHelper";
/// The name of the helper's own copy of the app.
#[cfg_attr(not(windows), allow(dead_code))]
pub const EXE_NAME: &str = "VPNKillSwitch.exe";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(tag = "type")]
pub enum Request {
    Hello,
    /// Kill `pid` if one of `programs` (the app's entries) would: by name, or as a child
    /// when the entry has Children on.
    Kill {
        pid: u32,
        programs: Vec<Program>,
    },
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
    pub pid: u32,
    pub name: String,
    pub session: u32,
    /// Runs as SYSTEM, LocalService or NetworkService.
    pub service_owner: bool,
}

/// The helper's own limits on Kill: it never trusts the request for safety.
/// `procs` is the helper's own process list, so children are checked, not taken on trust.
pub fn kill_allowed(
    t: &Target,
    client_session: u32,
    programs: &[Program],
    procs: &[Proc],
) -> Result<(), String> {
    if t.session != client_session {
        return Err(format!("{} runs in another session", t.name));
    }
    if t.service_owner {
        return Err(format!("{} is a system service", t.name));
    }
    if programs.is_empty() {
        return Err("No program names given".into());
    }
    for program in programs {
        crate::kill::validate(&program.name)?;
    }
    let me = std::process::id();
    if !programs
        .iter()
        .any(|p| crate::kill::targets(procs, p, me).contains(&t.pid))
    {
        return Err(format!("{} is not in the program list", t.name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let all = [
            Request::Hello,
            Request::Kill {
                pid: 7,
                programs: vec![Program::new("telegram")],
            },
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
        let reply = Reply::Err {
            message: "no".into(),
        };
        assert_eq!(decode::<Reply>(&encode(&reply)).unwrap(), reply);
        assert!(decode::<Reply>("not json").is_err());
    }

    fn proc(pid: u32, parent: u32, name: &str) -> Proc {
        Proc {
            pid,
            parent: Some(parent),
            start: 100,
            name: name.into(),
            long_name: None,
            package: None,
        }
    }
    const PROCS: fn() -> Vec<Proc> = || {
        vec![
            proc(10, 1, "Telegram.exe"),
            proc(11, 10, "updater.exe"),
            proc(20, 1, "lsass.exe"),
            proc(30, 1, "notepad.exe"),
        ]
    };
    fn target(pid: u32) -> Target {
        let name = PROCS().into_iter().find(|p| p.pid == pid).unwrap().name;
        Target {
            pid,
            name,
            session: 1,
            service_owner: false,
        }
    }
    fn progs(n: &[&str]) -> Vec<Program> {
        n.iter().map(|s| Program::new(*s)).collect()
    }

    #[test]
    fn helper_refuses_protected_kill() {
        let procs = PROCS();
        let allowed = |t: &Target, session, programs: &[Program]| {
            kill_allowed(t, session, programs, &procs).is_ok()
        };
        assert!(!allowed(&target(20), 1, &progs(&["lsass.exe"])));
        assert!(!allowed(&target(10), 1, &progs(&["*"])));
        assert!(!allowed(&target(10), 1, &progs(&["telegram", "*"])));
        assert!(!allowed(&target(10), 2, &progs(&["telegram"])));
        let mut svc = target(10);
        svc.service_owner = true;
        assert!(!allowed(&svc, 1, &progs(&["telegram"])));
        assert!(!allowed(&target(30), 1, &progs(&["telegram.exe"])));
        assert!(!allowed(&target(10), 1, &[]));
        assert!(allowed(&target(10), 1, &progs(&["telegram"])));
    }

    #[test]
    fn helper_kills_children_only_when_asked() {
        let procs = PROCS();
        let mut tg = Program::new("telegram");
        assert!(kill_allowed(&target(11), 1, std::slice::from_ref(&tg), &procs).is_err());
        tg.children = true;
        assert!(kill_allowed(&target(11), 1, &[tg], &procs).is_ok());
    }
}
