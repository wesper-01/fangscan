//! Installs and removes the app, for one Windows account and without administrator rights. The installer is this very
//! program with the packed files behind it (package.ps1 puts them there), so there is only one program to trust.

use super::shield::{self, CURRENT_USER, Shield};
use super::win;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The end of an installer: these letters, after the checksum and the length of the packed files, 8 bytes each.
const END: &[u8; 16] = b"FANGSCAN-PACKED1";
const LISTED: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\fangscan";

fn folder(variable: &str) -> Result<PathBuf, String> {
    std::env::var_os(variable).map(PathBuf::from).filter(|p| p.is_absolute()).ok_or(format!("Windows didn't say where {variable} is"))
}

fn home() -> Result<PathBuf, String> {
    Ok(folder("LOCALAPPDATA")?.join(r"Programs\Fangscan"))
}

fn shortcut() -> Result<PathBuf, String> {
    Ok(folder("APPDATA")?.join(r"Microsoft\Windows\Start Menu\Programs\fangscan.lnk"))
}

/// The packed files behind this program, if it is an installer. An error if they were damaged on the way.
pub fn packed() -> Option<Result<Vec<u8>, String>> {
    find_packed(File::open(std::env::current_exe().ok()?).ok()?)
}

fn find_packed(mut file: File) -> Option<Result<Vec<u8>, String>> {
    let mut end = [0; 32];
    let start = file.seek(SeekFrom::End(-32)).ok()?;
    file.read_exact(&mut end).ok()?;
    if end[16..] != *END {
        return None;
    }
    let number = |at: usize| u64::from_le_bytes(end[at..at + 8].try_into().unwrap());
    let mut files = Vec::new();
    let read = start.checked_sub(number(8)).is_some_and(|at| file.seek(SeekFrom::Start(at)).is_ok() && file.take(number(8)).read_to_end(&mut files).is_ok());
    // Windows' tar unpacks damaged files without a word, so this is checked before.
    let whole = read && shield::sum(&files) == number(0);
    Some(if whole { Ok(files) } else { Err("the download is damaged. Download fangscan again".into()) })
}

/// False if the user changed their mind.
pub fn install(files: Vec<u8>, quiet: bool) -> Result<bool, String> {
    let update = home()?.join("Fangscan.exe").is_file();
    if quiet {
        return put_in_place(&files, update, &|_, _| {}).map(|_| true);
    }
    let words = if update {
        win::Words {
            title: format!("Update to fangscan {VERSION}"),
            text: "Your settings, reports and quarantine stay as they are.",
            note: "",
            button: "Update and open",
        }
    } else {
        win::Words {
            title: format!("Install fangscan {VERSION}"),
            text: "It checks new files in Downloads and Desktop, and starts with Windows. You can change both in its Settings.",
            note: "To remove it later, go to Windows Settings > Apps.",
            button: "Install and open",
        }
    };
    win::set_up(
        &words,
        Box::new(move |step| {
            let program = put_in_place(&files, update, step)?;
            step("Opening fangscan", 100);
            Command::new(&program).current_dir(home()?).spawn().map_err(|e| format!("it is installed, but doesn't start: {e}"))?;
            Ok(())
        }),
    )
}

/// Gives the path of the installed program.
fn put_in_place(files: &[u8], update: bool, step: win::Step) -> Result<PathBuf, String> {
    let home = home()?;
    // Everything is unpacked next to the old version first, so that a full disk or a broken download harms nothing.
    let (new, old) = (home.with_extension("new"), home.with_extension("old"));
    for left in [&new, &old] {
        clear(left)?;
    }
    step("Unpacking", 15);
    fs::create_dir_all(&new).map_err(|e| format!("can't create {}: {e}", new.display()))?;
    if let Err(e) = unpack(files, &new) {
        let _ = clear(&new);
        return Err(e);
    }
    step("Putting the files in place", 65);
    win::close_other();
    let swapped = (|| {
        if home.exists() {
            patiently(|| fs::rename(&home, &old))?;
        }
        patiently(|| fs::rename(&new, &home)).inspect_err(|_| _ = fs::rename(&old, &home))
    })();
    if let Err(e) = swapped {
        let _ = clear(&new);
        return Err(format!("{} is in use. Close fangscan and try again ({e})", home.display()));
    }
    let _ = clear(&old);

    step("Adding it to the Start menu", 85);
    let program = home.join("Fangscan.exe");
    win::make_shortcut(&shortcut()?, &program, "Checks new downloads for malware")?;
    let path = program.to_string_lossy();
    for (name, text) in [
        ("DisplayName", "fangscan"),
        ("DisplayVersion", VERSION),
        ("Publisher", "fangscan"),
        ("DisplayIcon", &path),
        ("InstallLocation", &home.to_string_lossy()),
        ("UninstallString", &format!("\"{path}\" --uninstall")),
        ("QuietUninstallString", &format!("\"{path}\" --uninstall --quiet")),
    ] {
        shield::set(CURRENT_USER, LISTED, name, text)?;
    }
    for (name, number) in [("NoModify", 1), ("NoRepair", 1), ("EstimatedSize", (size(&home) >> 10) as u32)] {
        shield::set_number(CURRENT_USER, LISTED, name, number)?;
    }
    if !update {
        super::start_with_windows(&program, Some(true)); // an update leaves it as the user wants it
    }
    Ok(program)
}

fn unpack(files: &[u8], to: &Path) -> Result<(), String> {
    let tar = folder("SystemRoot")?.join(r"System32\tar.exe");
    let mut child = Command::new(tar)
        .args(["-xzf", "-", "-C"])
        .arg(to)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(super::NO_WINDOW)
        .spawn()
        .map_err(|_| "this needs Windows 10 version 1803 or newer")?;
    let sent = child.stdin.take().unwrap().write_all(files);
    let ok = child.wait().is_ok_and(|s| s.success()) && sent.is_ok();
    if ok && to.join("Fangscan.exe").is_file() && to.join(r"scanner\fangscan.exe").is_file() {
        return Ok(());
    }
    Err("the files couldn't be unpacked. Check that there is 100 MB of free space".into())
}

/// False if the user changed their mind.
pub fn remove(quiet: bool) -> Result<bool, String> {
    let home = home()?;
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    // Never touches a folder it hasn't made, such as an unzipped copy on the desktop.
    let here = program.parent().and_then(|p| p.canonicalize().ok());
    if here.is_none() || here != home.canonicalize().ok() {
        return Err("this copy isn't installed. To remove it, quit it and delete its folder".into());
    }
    if !quiet && !win::sure("Remove fangscan from this PC?\n\nNew downloads are no longer checked.", true) {
        return Ok(false);
    }
    let scanner = home.join(r"scanner\fangscan.exe");
    if !matches!(shield::state(&scanner), Shield::Off | Shield::Absent) {
        // Comes first: without the app, there would be no way left to turn it off.
        if quiet {
            return Err("the PowerShell shield is on. Turn it off in Settings first".into());
        }
        shield::ask(false, &scanner).map_err(|e| format!("the PowerShell shield must be turned off first, but {e}"))?;
    }
    let data = folder("LOCALAPPDATA")?.join("fangscan");
    let locked = Command::new(&scanner)
        .arg("--list-quarantine")
        .creation_flags(super::NO_WINDOW)
        .output()
        .map_or(0, |o| o.stdout.split(|&b| b == b'\n').filter(|l| l.windows(2).any(|w| w == b"  ")).count());
    let question = match locked {
        0 => "Also delete your fangscan settings and reports?".to_string(),
        1 => "Also delete your fangscan settings, reports and the file in quarantine?\n\nYou can't get that file back afterwards.".to_string(),
        n => format!("Also delete your fangscan settings, reports and the {n} files in quarantine?\n\nYou can't get those files back afterwards."),
    };
    let everything = !quiet && win::sure(&question, false);

    win::close_other();
    super::start_with_windows(&program, Some(false));
    let _ = fs::remove_file(shortcut()?);
    let left = if everything { clear(&data).err() } else { None };
    // All but this program itself, which is still running.
    for item in fs::read_dir(&home).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| *p != program) {
        let _ = if item.is_dir() { clear(&item) } else { patiently(|| fs::remove_file(&item)).map_err(|e| e.to_string()) };
    }
    shield::delete(CURRENT_USER, LISTED)?;
    if !quiet {
        win::say(&left.map_or("fangscan is removed.".into(), |e| format!("fangscan is removed, but {e}. You can delete that folder yourself.")));
    }
    // The path goes in by a variable, as a name with a % in it would be read as one. `rd` only takes an empty folder.
    let _ = std::env::set_current_dir(folder("SystemRoot")?);
    let _ = Command::new(folder("SystemRoot")?.join(r"System32\cmd.exe"))
        .env("FANGSCAN_HOME", &home)
        .creation_flags(super::NO_WINDOW)
        .raw_arg(r#"/d /c "ping -n 3 127.0.0.1 >nul & del /q "%FANGSCAN_HOME%\Fangscan.exe" & rd "%FANGSCAN_HOME%"""#)
        .spawn();
    Ok(true)
}

/// Antivirus and programs that are closing hold files for a moment.
fn patiently<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..40 {
        if let Ok(done) = f() {
            return Ok(done);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    f()
}

fn clear(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    patiently(|| fs::remove_dir_all(path)).map_err(|e| format!("{} couldn't be deleted ({e})", path.display()))
}

fn size(path: &Path) -> u64 {
    fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.metadata().map_or(0, |m| if m.is_dir() { size(&e.path()) } else { m.len() })).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_whole_packs() {
        let path = std::env::temp_dir().join(format!("fangscan-packed-{}", std::process::id()));
        let read = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            find_packed(File::open(&path).unwrap())
        };
        let end = |sum: u64, length: u64| [sum.to_le_bytes().as_slice(), &length.to_le_bytes(), END].concat();
        let whole = [b"program".as_slice(), b"files", &end(shield::sum(b"files"), 5)].concat();
        assert_eq!(read(&whole), Some(Ok(b"files".to_vec())));
        assert_eq!(read(&whole[..whole.len() - 1]), None, "cut off");
        assert!(read(&[b"program".as_slice(), b"filed", &end(shield::sum(b"files"), 5)].concat()).unwrap().is_err(), "damaged");
        assert!(read(&[b"x".as_slice(), &end(0, u64::MAX)].concat()).unwrap().is_err(), "impossible length");
        assert_eq!(read(b"short"), None);
        fs::remove_file(&path).unwrap();
    }
}
