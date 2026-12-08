//! One copy at a time: a second launch asks the first to show its window, then exits.

pub enum Instance {
    /// We are the first copy; pass this to `wait_for_show`.
    First(Signal),
    Other,
}

/// The name both copies agree on. Debug builds only: `VKS_INSTANCE` gives a test copy
/// its own name, so it can run next to the user's.
fn name() -> String {
    #[allow(unused_mut)]
    let mut name = String::from("vpn-killswitch-show");
    #[cfg(debug_assertions)]
    if let Ok(tag) = std::env::var("VKS_INSTANCE") {
        name = format!("{name}-{tag}");
    }
    name
}

#[cfg(windows)]
pub use win::*;
#[cfg(windows)]
mod win {
    use super::Instance;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
    };

    /// A named auto-reset event, as usize so it can move to the waiter thread. 0 = none.
    pub type Signal = usize;

    pub fn claim() -> Instance {
        let name = format!("Local\\{}", super::name());
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
        if h.is_null() {
            // shortcut: if the event can't be created we just run without single-instance.
            return Instance::First(0);
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                SetEvent(h);
                CloseHandle(h);
            }
            return Instance::Other;
        }
        Instance::First(h as usize)
    }

    /// Runs `on_signal` every time another launch asks us to show up. Blocks; call on its own thread.
    pub fn wait_for_show(handle: Signal, mut on_signal: impl FnMut() -> bool) {
        if handle == 0 {
            return;
        }
        while unsafe { WaitForSingleObject(handle as _, INFINITE) } == 0 {
            if !on_signal() {
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use unix::*;
#[cfg(target_os = "linux")]
mod unix {
    use super::Instance;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    /// A listening abstract Unix socket (no file to clean up). `None` = none.
    pub type Signal = Option<UnixListener>;

    pub fn claim() -> Instance {
        // Abstract names are shared by all users, so the user id is part of it.
        let name = format!("{}-{}", super::name(), unsafe { libc::getuid() });
        let Ok(addr) = SocketAddr::from_abstract_name(name.as_bytes()) else {
            return Instance::First(None);
        };
        match UnixListener::bind_addr(&addr) {
            Ok(l) => Instance::First(Some(l)),
            // Someone holds the name: connecting is the "show yourself" signal.
            Err(_) if UnixStream::connect_addr(&addr).is_ok() => Instance::Other,
            // shortcut: can't bind or connect, so run without single-instance.
            Err(_) => Instance::First(None),
        }
    }

    /// Runs `on_signal` every time another launch connects. Blocks; call on its own thread.
    pub fn wait_for_show(listener: Signal, mut on_signal: impl FnMut() -> bool) {
        let Some(listener) = listener else { return };
        for conn in listener.incoming() {
            if conn.is_ok() && !on_signal() {
                return;
            }
        }
    }
}
