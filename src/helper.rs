//! The admin helper: a LocalSystem service that kills programs the app can't.
//! The app installs it once (one UAC prompt) and asks it over a named pipe.

use crate::config::Program;
use crate::helperproto::{
    EXE_NAME, Envelope, PIPE, PROTOCOL, Reply, Request, SERVICE, Target, decode, encode,
    kill_allowed,
};
use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CALL_NOT_IMPLEMENTED, ERROR_PIPE_CONNECTED, ERROR_SERVICE_ALREADY_RUNNING,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, IsWellKnownSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER, TokenUser, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    TerminateProcess,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows_sys::core::PWSTR;

const DISPLAY: &str = "VPN Kill Switch Helper";
const DESCRIPTION: &str = "Kills programs that need admin rights for VPN Kill Switch.";
/// SYSTEM full; signed-in users read and write but can't create pipe instances
/// (0x12019b is read + write without FILE_CREATE_PIPE_INSTANCE), so they can't
/// stand up a fake helper next to this one.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;0x12019b;;;IU)";
/// The helper's folders: SYSTEM and admins full, users read and run, nothing inherited.
/// ProgramData lets users create files in any subfolder, which a SYSTEM service mustn't load.
const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// Longest request line; anything longer ends the connection.
const MAX_LINE: u64 = 64 * 1024;

/// `--helper`, `--install-helper` and `--remove-helper`: what to exit with, or None for the app.
pub fn dispatch(args: &[String]) -> Option<i32> {
    match args.get(1).map(String::as_str) {
        Some("--helper") => run_service(),
        Some("--install-helper") => Some(install()),
        Some("--remove-helper") => Some(remove()),
        _ => None,
    }
}

pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// The Windows error code behind a failure, so the app (which can't see our output)
/// can say why; 1 when there is none.
fn exit_code(result: Result<(), String>) -> i32 {
    let Err(e) = result else {
        return 0;
    };
    eprintln!("{e}");
    e.rsplit_once("(os error ")
        .and_then(|(_, rest)| rest.strip_suffix(')')?.parse().ok())
        .filter(|&code| code > 1)
        .unwrap_or(1)
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

struct LocalSd(PSECURITY_DESCRIPTOR);
impl Drop for LocalSd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn security_descriptor(sddl: &str) -> Result<LocalSd, String> {
    let text = wide(sddl);
    let mut sd = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error("Security descriptor"));
    }
    Ok(LocalSd(sd))
}

fn attributes(sd: &LocalSd) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    }
}

// ---- the service ----

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static STOP: Mutex<bool> = Mutex::new(false);
static STOPPED: Condvar = Condvar::new();

/// `--helper`: run as the service until Windows stops it.
pub fn run_service() -> ! {
    let mut name = wide(SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    std::process::exit(if ok != 0 { 0 } else { 1 });
}

fn set_state(state: SERVICE_STATUS_CURRENT_STATE) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_STOP_PENDING {
            5000
        } else {
            0
        },
    };
    let handle = STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void;
    unsafe { SetServiceStatus(handle, &status) };
}

fn request_stop() {
    *STOP.lock().unwrap_or_else(|e| e.into_inner()) = true;
    STOPPED.notify_all();
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_state(SERVICE_STOP_PENDING);
            request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = wide(SERVICE);
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), null()) };
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    set_state(SERVICE_RUNNING);
    std::thread::spawn(|| {
        serve();
        // No security descriptor: exit without reporting STOPPED, so Windows sees a
        // failure and restarts us (a clean stop would not be restarted).
        std::process::exit(1);
    });
    let mut stop = STOP.lock().unwrap_or_else(|e| e.into_inner());
    while !*stop {
        stop = STOPPED.wait(stop).unwrap_or_else(|e| e.into_inner());
    }
    drop(stop);
    set_state(SERVICE_STOPPED);
}

// ---- the pipe ----

fn serve() {
    let Ok(sd) = security_descriptor(PIPE_SDDL) else {
        return;
    };
    let sa = attributes(&sd);
    let name = wide(PIPE);
    let create = |first: bool| {
        let flags = PIPE_ACCESS_DUPLEX
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                flags,
                mode,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                &sa,
            )
        };
        (h != INVALID_HANDLE_VALUE).then(|| unsafe { File::from_raw_handle(h) })
    };
    // The first instance must be ours: while another process holds the name, wait.
    let mut next = loop {
        if let Some(pipe) = create(true) {
            break pipe;
        }
        std::thread::sleep(Duration::from_secs(5));
    };
    loop {
        let connected = unsafe { ConnectNamedPipe(next.as_raw_handle(), null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        // Make the next instance before handing this one off, so one always listens.
        let fresh = loop {
            if let Some(pipe) = create(false) {
                break pipe;
            }
            std::thread::sleep(Duration::from_secs(1));
        };
        let current = std::mem::replace(&mut next, fresh);
        // A few clients at once is plenty: the app sends one request at a time. More would
        // let any program pile up idle threads in this service.
        if connected && CLIENTS.fetch_add(1, Ordering::SeqCst) < MAX_CLIENTS {
            std::thread::spawn(move || {
                serve_client(current);
                CLIENTS.fetch_sub(1, Ordering::SeqCst);
            });
        } else if connected {
            CLIENTS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

static CLIENTS: AtomicUsize = AtomicUsize::new(0);
const MAX_CLIENTS: usize = 8;

fn serve_client(pipe: File) {
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return;
    }
    // Any program the user runs may ask: kill_allowed is the limit, not the asker's name.
    let Some(session) = session_of(pid) else {
        return;
    };
    let mut reader = BufReader::new(&pipe);
    loop {
        let mut line = String::new();
        match (&mut reader).take(MAX_LINE).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if !line.ends_with('\n') => break, // too long
            Ok(_) => {}
        }
        if (&pipe)
            .write_all(encode(&answer(&line, session)).as_bytes())
            .is_err()
        {
            break;
        }
    }
}

/// The reply to one request line from a client in `client_session`.
fn answer(line: &str, client_session: u32) -> Reply {
    let env: Envelope = match decode(line) {
        Ok(env) => env,
        Err(message) => return Reply::Err { message },
    };
    if env.request == Request::Hello {
        return Reply::Hello {
            protocol: PROTOCOL,
            version: env!("CARGO_PKG_VERSION").into(),
        };
    }
    if env.protocol != PROTOCOL {
        return Reply::Err {
            message: "protocol mismatch".into(),
        };
    }
    let done = match env.request {
        Request::Hello => Ok(()),
        Request::Kill { pid, programs } => kill(pid, &programs, client_session),
    };
    match done {
        Ok(()) => Reply::Ok,
        Err(message) => Reply::Err { message },
    }
}

// ---- the requests ----

fn open_process(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Option<Handle> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

fn image_path(process: &Handle) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    (ok != 0).then(|| OsString::from_wide(&buf[..len as usize]).into())
}

fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0;
    (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session)
}

/// Runs as SYSTEM, LocalService or NetworkService. Unreadable counts as yes: refuse.
fn service_owner(process: &Handle) -> bool {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return true;
    }
    let token = Handle(token);
    let mut buf = [0u64; 64];
    let mut len = 0;
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        )
    };
    if ok == 0 {
        return true;
    }
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
        .into_iter()
        .any(|kind| unsafe { IsWellKnownSid(sid, kind) } != 0)
}

/// The process list, scanned at most once a second: any program may ask, and a scan
/// reads every process. A scan that doesn't show the target under its name is redone.
fn processes(target: &Target) -> Result<Vec<crate::kill::Proc>, String> {
    static LAST: Mutex<Option<(Instant, Vec<crate::kill::Proc>)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, procs)) = last.as_ref() {
        let listed = procs
            .iter()
            .any(|p| p.pid == target.pid && p.name.eq_ignore_ascii_case(&target.name));
        if listed && at.elapsed() < Duration::from_secs(1) {
            return Ok(procs.clone());
        }
    }
    let mut sys = sysinfo::System::new().map_err(|e| e.to_string())?;
    let procs = crate::kill::snapshot(&mut sys, true);
    *last = Some((Instant::now(), procs.clone()));
    Ok(procs)
}

fn kill(pid: u32, programs: &[Program], client_session: u32) -> Result<(), String> {
    // Holding the handle keeps the pid from being reused between the checks and the kill.
    let process = open_process(pid, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION)
        .ok_or_else(|| last_error(&format!("Opening process {pid}")))?;
    let path = image_path(&process).ok_or_else(|| format!("Can't read process {pid}"))?;
    let target = Target {
        pid,
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        session: session_of(pid).ok_or_else(|| format!("Can't read process {pid}"))?,
        service_owner: service_owner(&process),
    };
    kill_allowed(&target, client_session, programs, &processes(&target)?)?;
    if unsafe { TerminateProcess(process.0, 1) } == 0 {
        return Err(last_error(&format!("Killing {}", target.name)));
    }
    Ok(())
}

// ---- install and remove (run elevated) ----

/// `%ProgramData%\VPN Kill Switch`, from the known-folder API (an environment variable
/// could be pointed at a folder the user can write).
fn helper_root() -> PathBuf {
    let mut raw: PWSTR = null_mut();
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_ProgramData,
            KF_FLAG_DEFAULT as u32,
            null_mut(),
            &mut raw,
        )
    };
    let base = if hr >= 0 && !raw.is_null() {
        let len = (0..).take_while(|&i| unsafe { *raw.add(i) } != 0).count();
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(raw, len)
        }))
    } else {
        PathBuf::from(r"C:\ProgramData")
    };
    unsafe { CoTaskMemFree(raw.cast()) };
    base.join("VPN Kill Switch")
}

/// Where the helper's own copy of the exe lives.
pub fn helper_dir() -> PathBuf {
    helper_root().join("helper")
}

fn open_scm() -> Result<Sc, String> {
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        return Err(last_error("Opening the service manager"));
    }
    Ok(Sc(h))
}

fn open_service(scm: &Sc) -> Option<Sc> {
    let name = wide(SERVICE);
    let h = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    (!h.is_null()).then_some(Sc(h))
}

/// Stop the service and wait up to 10 s for it to stop.
fn stop(service: &Sc) {
    let mut status = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        let ok = unsafe { QueryServiceStatus(service.0, &mut status) };
        if ok == 0 || status.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Delete `dir`, retrying for up to 5 s while a just-stopped exe still holds it.
fn remove_tree(dir: &Path) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if Instant::now() >= end => {
                return Err(format!("Could not delete {}: {e}", dir.display()));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

/// Fresh folders with the locked-down ACL, then a copy of this exe in them.
fn place_exe() -> Result<PathBuf, String> {
    let source = std::env::current_exe().map_err(|e| format!("Finding this program: {e}"))?;
    let root = helper_root();
    if source.starts_with(&root) {
        return Err("Run --install-helper from the installed app, not the helper's copy".into());
    }
    remove_tree(&root)?;
    let sd = security_descriptor(DIR_SDDL)?;
    let sa = attributes(&sd);
    for dir in [&root, &helper_dir()] {
        let path = wide(dir);
        if unsafe { CreateDirectoryW(path.as_ptr(), &sa) } == 0 {
            return Err(last_error(&format!("Creating {}", dir.display())));
        }
    }
    // Open the source first, sharing read only: while we hold it, nobody can rename it
    // and put another file in its place for us to copy into a SYSTEM service.
    // shortcut: a swap before this open (just after the UAC prompt) isn't caught; an exe
    // in a folder only admins write (Program Files, the MSI's) is safe either way.
    let mut from = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(&source)
        .map_err(|e| format!("Opening {}: {e}", source.display()))?;
    let exe = helper_dir().join(EXE_NAME);
    let copied = File::create(&exe).and_then(|mut to| std::io::copy(&mut from, &mut to));
    copied.map_err(|e| format!("Copying to {}: {e}", exe.display()))?;
    Ok(exe)
}

fn configure(service: &Sc) -> Result<(), String> {
    let mut description = wide(DESCRIPTION);
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_mut_ptr(),
    };
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&raw const info).cast(),
        )
    };
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5000,
    }; 3];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let ok = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&raw const failure).cast(),
        )
    };
    if ok == 0 {
        return Err(last_error("Setting the restart rule"));
    }
    Ok(())
}

fn install_service() -> Result<(), String> {
    let scm = open_scm()?;
    let existing = open_service(&scm);
    if let Some(service) = &existing {
        stop(service);
    }
    let exe = place_exe()?;
    let command = wide(format!("\"{}\" --helper", exe.display()));
    let display = wide(DISPLAY);
    let service = match existing {
        Some(service) => {
            let ok = unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    display.as_ptr(),
                )
            };
            if ok == 0 {
                return Err(last_error("Updating the helper service"));
            }
            service
        }
        None => {
            let name = wide(SERVICE);
            let h = unsafe {
                CreateServiceW(
                    scm.0,
                    name.as_ptr(),
                    display.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(), // LocalSystem
                    null(),
                )
            };
            if h.is_null() {
                return Err(last_error("Creating the helper service"));
            }
            Sc(h)
        }
    };
    configure(&service)?;
    let started = unsafe { StartServiceW(service.0, 0, null()) } != 0
        || unsafe { GetLastError() } == ERROR_SERVICE_ALREADY_RUNNING;
    if !started {
        return Err(last_error("Starting the helper service"));
    }
    Ok(())
}

/// `--install-helper`: install or update the service. Run elevated.
pub fn install() -> i32 {
    exit_code(install_service())
}

fn remove_service() -> Result<(), String> {
    let mut errors = Vec::new();
    match open_scm() {
        Ok(scm) => {
            if let Some(service) = open_service(&scm) {
                stop(&service);
                if unsafe { DeleteService(service.0) } == 0 {
                    errors.push(last_error("Deleting the helper service"));
                }
            }
        }
        Err(e) => errors.push(e),
    }
    if let Err(e) = remove_tree(&helper_root()) {
        errors.push(e);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// `--remove-helper`: delete the service and its folder. Run elevated.
pub fn remove() -> i32 {
    exit_code(remove_service())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_carries_os_error() {
        assert_eq!(exit_code(Ok(())), 0);
        let denied = format!("Creating X: {}", std::io::Error::from_raw_os_error(5));
        assert_eq!(exit_code(Err(denied)), 5);
        assert_eq!(exit_code(Err("Run it from the installed app".into())), 1);
    }

    #[test]
    fn helper_lines_answer() {
        let hello = encode(&Envelope {
            protocol: 999,
            request: Request::Hello,
        });
        assert!(matches!(
            answer(&hello, 1),
            Reply::Hello {
                protocol: PROTOCOL,
                ..
            }
        ));
        let old = encode(&Envelope {
            protocol: 999,
            request: Request::Kill {
                pid: 1,
                programs: vec![Program::new("telegram")],
            },
        });
        assert_eq!(
            answer(&old, 1),
            Reply::Err {
                message: "protocol mismatch".into()
            }
        );
        assert!(matches!(answer("garbage", 1), Reply::Err { .. }));
        // our own process isn't in the list: refused, not killed
        let me = encode(&Envelope {
            protocol: PROTOCOL,
            request: Request::Kill {
                pid: std::process::id(),
                programs: vec![Program::new("telegram")],
            },
        });
        let reply = answer(&me, session_of(std::process::id()).unwrap());
        assert!(
            matches!(&reply, Reply::Err { message } if message.contains("not in the program list")),
            "{reply:?}"
        );
    }
}
