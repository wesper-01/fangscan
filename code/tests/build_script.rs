//! Runs the real build.rs with cargo in a small throwaway project: a sandbox that does not compile must stop the build,
//! and classes of an earlier build must never be left for the scanner to run.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, ffi::OsStr, fs, time::SystemTime};

/// Runs the next javac on PATH, then adds a line to the source.
const EDITING_JAVAC: &str = r#"
use std::{env, fs, process::Command};
fn main() {
    let own = env::current_exe().unwrap();
    let path = env::var_os("PATH").unwrap();
    let real = env::split_paths(&path).filter(|d| d != own.parent().unwrap()).map(|d| d.join("javac.exe")).find(|p| p.exists()).unwrap();
    let status = Command::new(real).args(env::args_os().skip(1)).status().unwrap();
    let source = fs::read_to_string("jsbox/JsBox.java").unwrap();
    fs::write("jsbox/JsBox.java", source + "// edited\n").unwrap();
    std::process::exit(status.code().unwrap());
}
"#;

fn build(project: &Path, profile: &[&str], path: &OsStr) -> Output {
    Command::new(env!("CARGO"))
        .args(["build", "--offline"])
        .args(profile)
        .current_dir(project)
        .env("CARGO_TARGET_DIR", project.join("target"))
        .env("PATH", path)
        .output()
        .unwrap()
}

/// Every file called `name` below `dir`.
fn find(dir: &Path, name: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path());
    entries
        .flat_map(|p| {
            if p.is_dir() {
                find(&p, name)
            } else if p.ends_with(name) {
                vec![p]
            } else {
                vec![]
            }
        })
        .collect()
}

fn check(profile: &[&str]) {
    let project = env::temp_dir().join(format!("fangscan-build-{}-{}", std::process::id(), profile.len()));
    let _ = fs::remove_dir_all(&project);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for dir in ["src", "jsbox"] {
        fs::create_dir_all(project.join(dir)).unwrap();
    }
    fs::write(project.join("Cargo.toml"), "[package]\nname = \"small\"\nversion = \"0.0.0\"\nedition = \"2024\"\n[workspace]\n").unwrap();
    fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
    for file in ["build.rs", "jsbox/rhino.jar"] {
        fs::copy(root.join(file), project.join(file)).unwrap();
    }
    let source = project.join("jsbox/JsBox.java");
    let path = env::var_os("PATH").unwrap();
    let no_jdk = env::join_paths(env::split_paths(&path).filter(|d| !d.join("javac.exe").exists())).unwrap();
    let built = |name: &str| find(&project.join("target"), name);
    let made = |name: &str| -> SystemTime { fs::metadata(&built(name)[0]).unwrap().modified().unwrap() };
    let passes = |why: &str| {
        let out = build(&project, profile, &path);
        assert!(out.status.success(), "{why}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(built("JsBox.class").len(), 1, "{why}");
        assert_eq!(fs::read(&built("JsBox.java")[0]).unwrap(), fs::read(&source).unwrap(), "{why}");
    };
    let fails = |why: &str, path: &OsStr, message: &str| {
        let out = build(&project, profile, path);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(message), "{why}: {err}");
        assert!(built("JsBox.class").is_empty() && built("JsBox.java").is_empty(), "{why}: old classes were left");
    };

    fs::write(&source, "class JsBox { static class Old {} }").unwrap();
    passes("clean build");
    let first = made("JsBox.class");
    passes("nothing changed");
    assert_eq!(made("JsBox.class"), first, "compiled again although nothing changed");

    fs::write(&source, "class JsBox { }").unwrap();
    passes("changed source");
    assert!(made("JsBox.class") > first && built("JsBox$Old.class").is_empty(), "classes of the old source were left");

    let before = made("JsBox.class");
    let jar = project.join("jsbox/rhino.jar");
    fs::write(&jar, fs::read(&jar).unwrap()).unwrap();
    passes("rhino.jar written again");
    assert!(made("JsBox.class") > before, "a new rhino.jar did not compile the sandbox again");

    fs::write(&source, "class JsBox { broken").unwrap();
    fails("broken source", &path, "does not compile");
    fails("still broken", &path, "does not compile");
    fs::write(&source, "class JsBox { }").unwrap();
    passes("repaired source");

    // A javac that changes the source once it has compiled it, as an editor could during a build.
    let editor = project.join("editor");
    fs::create_dir(&editor).unwrap();
    fs::write(editor.join("javac.rs"), EDITING_JAVAC).unwrap();
    let rustc = Command::new("rustc").arg("javac.rs").current_dir(&editor).output().unwrap();
    assert!(rustc.status.success(), "{}", String::from_utf8_lossy(&rustc.stderr));
    let edited = env::join_paths([editor.clone()].into_iter().chain(env::split_paths(&path))).unwrap();
    let compiled = "class JsBox { int edited; }";
    fs::write(&source, compiled).unwrap();
    let out = build(&project, profile, &edited);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_ne!(fs::read_to_string(&source).unwrap(), compiled, "the source was not edited during the build");
    assert_eq!(fs::read_to_string(&built("JsBox.java")[0]).unwrap(), compiled, "the classes are recorded as made from a later source");
    passes("build after the edit");

    fs::write(&source, "class JsBox { int x; }").unwrap();
    fails("no JDK", &no_jdk, "can't run javac");
    fs::remove_dir_all(&project).unwrap();
}

#[test]
fn a_debug_build_needs_a_sandbox_that_compiles() {
    check(&[]);
}

#[test]
fn a_release_build_needs_a_sandbox_that_compiles() {
    check(&["--release"]);
}
