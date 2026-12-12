// Compiles the JVM sandbox next to the build output so `cargo build` is the only step.
fn main() {
    println!("cargo:rerun-if-changed=jsbox/JsBox.java");
    let out = std::env::var("OUT_DIR").unwrap();
    let ok = std::process::Command::new("javac")
        .args(["--release", "11", "-cp", "jsbox/rhino.jar", "-d", &out, "jsbox/JsBox.java"])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        println!("cargo:warning=javac failed or not installed: JS files will get static checks only");
    }
    // The GNU toolchain has no import library for wintrust, but its linker can use the DLL itself.
    let windows = std::env::var("SystemRoot").unwrap();
    std::fs::copy(format!("{windows}/System32/wintrust.dll"), format!("{out}/wintrust.dll")).unwrap();
    println!("cargo:rustc-link-search=native={out}");
}
