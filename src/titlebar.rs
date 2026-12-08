//! Blend the native Windows title bar into the app: same colour, caption text drawn in that colour.
//! The bar itself stays, so snapping, dragging and shortcuts keep working.

/// Win32 COLORREF is 0x00BBGGRR.
pub fn colorref(r: u8, g: u8, b: u8) -> u32 {
    u32::from(r) | u32::from(g) << 8 | u32::from(b) << 16
}

/// Dark backgrounds need white caption buttons (immersive dark mode).
pub fn is_dark(r: u8, g: u8, b: u8) -> bool {
    // Perceived luminance (Rec. 601), 0..255.
    (299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000 < 128
}

/// Paint the title bar in `bg` and hide its caption text.
/// Returns false if the native window doesn't exist yet (try again later).
pub fn blend(window: &slint::Window, bg: slint::Color) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DwmSetWindowAttribute,
    };

    let handle = window.window_handle();
    let Ok(handle) = handle.window_handle() else { return false };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else { return true }; // not Win32: nothing to do
    let hwnd = win32.hwnd.get() as windows_sys::Win32::Foundation::HWND;

    let (r, g, b) = (bg.red(), bg.green(), bg.blue());
    let dark = i32::from(is_dark(r, g, b));
    let colour = colorref(r, g, b);
    // Purely cosmetic: failures (e.g. Windows 10 lacks CAPTION_COLOR) just leave the default bar.
    unsafe {
        let set = |attr: i32, value: *const u32| DwmSetWindowAttribute(hwnd, attr as u32, value.cast(), 4);
        set(DWMWA_USE_IMMERSIVE_DARK_MODE, (&dark as *const i32).cast());
        set(DWMWA_CAPTION_COLOR, &colour);
        set(DWMWA_BORDER_COLOR, &colour);
        // Windows 11 ignores "don't draw caption"; text in the bar's own colour is invisible
        // while the real title stays for the taskbar and Alt+Tab.
        set(DWMWA_TEXT_COLOR, &colour);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colorref_is_bgr() {
        assert_eq!(colorref(0x11, 0x22, 0x33), 0x0033_2211);
    }

    #[test]
    fn dark_detection() {
        assert!(is_dark(0x1c, 0x1c, 0x1c));
        assert!(!is_dark(0xf3, 0xf3, 0xf3));
    }
}
