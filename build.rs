fn main() {
    slint_build::compile("ui/app.slint").unwrap();
    embed_flags();
    // Icon and version info shown by Explorer and the taskbar (Windows builds only).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    winresource::WindowsResource::new()
        .set_icon("ui/icon.ico")
        .set("FileDescription", "VPN Kill Switch")
        .set("ProductName", "VPN Kill Switch")
        .compile()
        .unwrap();
}

/// Writes `$OUT_DIR/flags.rs`: every `assets/flags/<code>.png`, embedded.
fn embed_flags() {
    use std::fmt::Write;
    println!("cargo:rerun-if-changed=assets/flags");
    let dir =
        std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("assets/flags");
    let mut files: Vec<(String, std::path::PathBuf)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let path = e.ok()?.path();
            (path.extension()? == "png").then_some(())?;
            Some((path.file_stem()?.to_str()?.to_lowercase(), path))
        })
        .collect();
    files.sort();
    // CODES is only read by the tests.
    let mut out = String::from("#[cfg(test)]\npub const CODES: &[&str] = &[\n");
    for (code, _) in &files {
        writeln!(out, "    {code:?},").unwrap();
    }
    out.push_str("];\n\nfn embedded(code: &str) -> Option<&'static [u8]> {\n    match code {\n");
    for (code, path) in &files {
        writeln!(
            out,
            "        {code:?} => Some(include_bytes!({:?})),",
            path.to_str().unwrap()
        )
        .unwrap();
    }
    out.push_str("        _ => None,\n    }\n}\n");
    let dest = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("flags.rs");
    std::fs::write(dest, out).unwrap();
}
