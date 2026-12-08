//! One copy at a time: a second launch asks the first to show its window, then exits.

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

/// A named auto-reset event: owning it means we are the first copy.
pub enum Instance {
    First(usize), // HANDLE as usize so it can move to the waiter thread
    Other,
}

pub fn claim() -> Instance {
    #[allow(unused_mut)]
    let mut name = String::from("Local\\vpn-killswitch-show");
    // Debug builds only: a separate test copy can run next to the user's own.
    #[cfg(debug_assertions)]
    if let Ok(tag) = std::env::var("VKS_INSTANCE") {
        name = format!("{name}-{tag}");
    }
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
pub fn wait_for_show(handle: usize, mut on_signal: impl FnMut() -> bool) {
    if handle == 0 {
        return;
    }
    while unsafe { WaitForSingleObject(handle as _, INFINITE) } == 0 {
        if !on_signal() {
            return;
        }
    }
}
