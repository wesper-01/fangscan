// Compiles the JVM sandbox next to the build output so `cargo build` is the only step.
use std::{env, fs, path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=jsbox/JsBox.java");
    println!("cargo:rerun-if-changed=jsbox/rhino.jar");
    let out = env::var("OUT_DIR").unwrap();
    // Cargo keeps this folder between builds: without the old classes, a failed build can't leave a sandbox that runs.
    let classes = Path::new(&out).join("jsbox");
    if classes.exists() {
        fs::remove_dir_all(&classes).expect("can't delete the old sandbox classes");
    }
    fs::create_dir(&classes).unwrap();
    // Read before javac does: after an edit during the build, the record is older than the file, never newer than the classes.
    let source = fs::read("jsbox/JsBox.java").expect("can't read jsbox/JsBox.java");
    let javac = Command::new("javac").args(["--release", "11", "-cp", "jsbox/rhino.jar", "-d"]).arg(&classes).arg("jsbox/JsBox.java").status();
    match javac {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("the JavaScript sandbox (jsbox/JsBox.java) does not compile: javac ended with {status}"),
        Err(e) => panic!("can't run javac, which compiles the JavaScript sandbox; JDK 17 must be on PATH: {e}"),
    }
    // Last: what these classes were made from. The scanner runs them only while it equals the source (`built_sandbox`).
    fs::write(classes.join("JsBox.java"), source).unwrap();
    // The GNU toolchain has no import library for these, but its linker can use the DLLs themselves.
    let windows = env::var("SystemRoot").unwrap();
    for dll in ["wintrust.dll", "bcryptprimitives.dll"] {
        fs::copy(format!("{windows}/System32/{dll}"), format!("{out}/{dll}")).unwrap();
    }
    println!("cargo:rustc-link-search=native={out}");
}
