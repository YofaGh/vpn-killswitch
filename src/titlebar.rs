//! Window chrome for the frameless window: the app draws its own title bar, Windows
//! still draws the border, rounded corners and shadow; this sets their colours.

// The colour helpers only feed Windows' DWM; elsewhere only the tests use them.
#![cfg_attr(not(windows), allow(dead_code))]

/// Win32 COLORREF is 0x00BBGGRR.
pub fn colorref(r: u8, g: u8, b: u8) -> u32 {
    u32::from(r) | u32::from(g) << 8 | u32::from(b) << 16
}

/// Dark backgrounds need white caption buttons (immersive dark mode).
pub fn is_dark(r: u8, g: u8, b: u8) -> bool {
    // Perceived luminance (Rec. 601), 0..255.
    (299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000 < 128
}

/// A hairline: `bg` moved 12% toward `fg`, per channel.
pub fn hairline(bg: (u8, u8, u8), fg: (u8, u8, u8)) -> (u8, u8, u8) {
    let mix = |b: u8, f: u8| (i32::from(b) + (i32::from(f) - i32::from(b)) * 12 / 100) as u8;
    (mix(bg.0, fg.0), mix(bg.1, fg.1), mix(bg.2, fg.2))
}

/// Other systems draw their own frame (or none): nothing to blend.
#[cfg(not(windows))]
pub fn blend(_window: &slint::Window, _bg: slint::Color, _fg: slint::Color) -> bool {
    true
}

/// Dark mode, rounded corners and a hairline border in the app's colours.
/// Returns false if the native window doesn't exist yet (try again later).
#[cfg(windows)]
pub fn blend(window: &slint::Window, bg: slint::Color, fg: slint::Color) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND, DwmSetWindowAttribute,
    };

    let handle = window.window_handle();
    let Ok(handle) = handle.window_handle() else {
        return false;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return true;
    }; // not Win32: nothing to do
    let hwnd = win32.hwnd.get() as windows_sys::Win32::Foundation::HWND;

    let (r, g, b) = (bg.red(), bg.green(), bg.blue());
    let dark = i32::from(is_dark(r, g, b));
    let (lr, lg, lb) = hairline((r, g, b), (fg.red(), fg.green(), fg.blue()));
    let border = colorref(lr, lg, lb);
    let round = DWMWCP_ROUND;
    // Purely cosmetic: failures (e.g. on Windows 10) just leave the defaults.
    unsafe {
        let set = |attr: i32, value: *const u32| {
            DwmSetWindowAttribute(hwnd, attr as u32, value.cast(), 4)
        };
        set(DWMWA_USE_IMMERSIVE_DARK_MODE, (&dark as *const i32).cast());
        set(
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&round as *const i32).cast(),
        );
        set(DWMWA_BORDER_COLOR, &border);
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
    fn hairline_is_a_small_step_toward_text() {
        assert_eq!(
            hairline((0x1c, 0x1c, 0x1c), (0xff, 0xff, 0xff)),
            (0x37, 0x37, 0x37)
        );
        assert_eq!(hairline((0xfa, 0xfa, 0xfa), (0, 0, 0)), (0xdc, 0xdc, 0xdc));
    }

    #[test]
    fn dark_detection() {
        assert!(is_dark(0x1c, 0x1c, 0x1c));
        assert!(!is_dark(0xf3, 0xf3, 0xf3));
    }
}
