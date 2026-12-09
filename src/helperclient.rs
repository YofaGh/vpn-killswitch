//! The app's side of the admin helper: ask it things, and install it with one UAC prompt.

use crate::helperproto::PROTOCOL;
#[cfg(windows)]
use crate::helperproto::{Envelope, PIPE, Reply, Request, decode, encode};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HelperState {
    Missing,
    Ready,
    /// Older than the app: offer to update it.
    NeedsUpdate {
        helper: String,
    },
    /// Speaks another protocol: it can't be used until it's updated.
    Incompatible,
}

impl HelperState {
    /// Can it kill now? An older helper still speaks the same protocol.
    pub fn usable(&self) -> bool {
        matches!(self, HelperState::Ready | HelperState::NeedsUpdate { .. })
    }
}

/// What the helper's Hello (protocol, version) means for an app at `app_version`.
pub fn state_from(hello: Option<(u32, String)>, app_version: &str) -> HelperState {
    match hello {
        None => HelperState::Missing,
        Some((protocol, _)) if protocol != PROTOCOL => HelperState::Incompatible,
        Some((_, helper)) if crate::update::is_newer(app_version, &helper) => {
            HelperState::NeedsUpdate { helper }
        }
        Some(_) => HelperState::Ready,
    }
}

/// Send one request and read the reply: up to 2 s for a free pipe, 5 s for the answer,
/// so a stuck helper can't stall the protection loop.
#[cfg(windows)]
pub fn request(request: Request) -> Result<Reply, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(exchange(request));
    });
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .unwrap_or_else(|_| Err("Helper did not answer".into()))
}

#[cfg(windows)]
fn exchange(request: Request) -> Result<Reply, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerSessionId, WaitNamedPipeW};

    let name = crate::helper::wide(PIPE);
    if unsafe { WaitNamedPipeW(name.as_ptr(), 2000) } == 0 {
        return Err("Helper not running".into());
    }
    // Read and write without FILE_CREATE_PIPE_INSTANCE: all the pipe's ACL grants users.
    let pipe = std::fs::OpenOptions::new()
        .access_mode(0x0012_019b)
        .open(PIPE)
        .map_err(|e| format!("Helper: {e}"))?;
    // Only a service runs in session 0: anything else holding the name isn't the helper.
    // (Asks the pipe, not the process: the app can't open a SYSTEM process.)
    let mut session = u32::MAX;
    let real = unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut session) } != 0
        && session == 0;
    if !real {
        return Err("Helper pipe is not the helper".into());
    }
    let line = encode(&Envelope {
        protocol: PROTOCOL,
        request,
    });
    (&pipe)
        .write_all(line.as_bytes())
        .map_err(|e| format!("Helper: {e}"))?;
    let mut reply = String::new();
    BufReader::new(&pipe)
        .take(64 * 1024)
        .read_line(&mut reply)
        .map_err(|e| format!("Helper: {e}"))?;
    decode(&reply)
}

/// Is the helper installed, and usable by this version of the app?
#[cfg(windows)]
pub fn state() -> HelperState {
    let hello = match request(Request::Hello) {
        Ok(Reply::Hello { protocol, version }) => Some((protocol, version)),
        _ => None,
    };
    state_from(hello, env!("CARGO_PKG_VERSION"))
}

/// Run this exe elevated with `flag` (`--install-helper` or `--remove-helper`) and wait.
#[cfg(windows)]
pub fn elevate(flag: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, SW_HIDE};

    let exe = std::env::current_exe().map_err(|e| format!("Finding this program: {e}"))?;
    let (file, verb, params) = (
        crate::helper::wide(&exe),
        crate::helper::wide("runas"),
        crate::helper::wide(flag),
    );
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        // The user just clicked in our window: owning the prompt brings it to the front.
        hwnd: unsafe { GetForegroundWindow() },
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(if unsafe { GetLastError() } == ERROR_CANCELLED {
            "Helper not installed: the admin prompt was declined".into()
        } else {
            format!(
                "Asking for admin rights: {}",
                std::io::Error::last_os_error()
            )
        });
    }
    if info.hProcess.is_null() {
        return Err("Asking for admin rights: no process".into());
    }
    let mut code = 1;
    unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    if code != 0 {
        return Err(setup_error(code));
    }
    Ok(())
}

/// The setup's exit code is a Windows error code when it has one (see helper::exit_code).
#[cfg_attr(not(windows), allow(dead_code))]
fn setup_error(code: u32) -> String {
    if code <= 1 {
        return format!("The helper setup failed (code {code})");
    }
    let reason = std::io::Error::from_raw_os_error(code as i32).to_string();
    let reason = reason.split(" (os error").next().unwrap_or_default().trim();
    format!("The helper setup failed: {reason}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outdated_helper_still_kills() {
        assert!(HelperState::Ready.usable());
        assert!(
            HelperState::NeedsUpdate {
                helper: "0.1.0".into()
            }
            .usable()
        );
        assert!(!HelperState::Missing.usable());
        assert!(!HelperState::Incompatible.usable());
    }

    #[test]
    #[cfg(windows)] // Windows' wording for its error codes; the helper is Windows-only
    fn setup_failure_says_why() {
        assert_eq!(setup_error(5), "The helper setup failed: Access is denied.");
        assert_eq!(setup_error(1), "The helper setup failed (code 1)");
    }

    #[test]
    fn helper_state_from_hello() {
        assert_eq!(state_from(None, "0.4.0"), HelperState::Missing);
        assert_eq!(
            state_from(Some((PROTOCOL, "0.4.0".into())), "0.4.0"),
            HelperState::Ready
        );
        assert_eq!(
            state_from(Some((PROTOCOL, "0.3.0".into())), "0.4.0"),
            HelperState::NeedsUpdate {
                helper: "0.3.0".into()
            }
        );
        assert_eq!(
            state_from(Some((PROTOCOL + 1, "0.4.0".into())), "0.4.0"),
            HelperState::Incompatible
        );
        assert_eq!(
            state_from(Some((PROTOCOL, "0.5.0".into())), "0.4.0"),
            HelperState::Ready
        );
    }
}
