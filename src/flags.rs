//! Country flags (32x24 PNG, flagcdn.com, public domain), built into the exe.

include!(concat!(env!("OUT_DIR"), "/flags.rs"));

/// PNG for a two-letter country code, any case.
pub fn png(code: &str) -> Option<&'static [u8]> {
    embedded(&code.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_code_any_case() {
        assert!(png("de").is_some());
        assert_eq!(png("DE"), png("de"));
    }
    #[test]
    fn unknown_code_has_no_flag() {
        assert_eq!(png("zz"), None);
        assert_eq!(png(""), None);
    }
    #[test]
    fn all_flags_decode() {
        assert!(CODES.len() > 200);
        for code in CODES {
            let img = slint::Image::load_from_data(png(code).unwrap(), Some("png")).unwrap();
            assert_eq!((img.size().width, img.size().height), (32, 24), "{code}");
        }
    }
}
