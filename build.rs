fn main() {
    slint_build::compile("ui/app.slint").unwrap();
    // Icon and version info shown by Explorer and the taskbar.
    winresource::WindowsResource::new()
        .set_icon("ui/icon.ico")
        .set("FileDescription", "VPN Kill Switch")
        .set("ProductName", "VPN Kill Switch")
        .compile()
        .unwrap();
}
