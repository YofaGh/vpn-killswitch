fn main() {
    slint_build::compile("ui/app.slint").unwrap();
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
