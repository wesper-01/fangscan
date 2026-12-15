//! Turns the PowerShell shield on and off. Windows loads its add-on into every PowerShell, also those of administrators,
//! so it has to lie where only administrators can change it, and only they can tell Windows about it. For that the app
//! starts itself once more, and Windows asks the user.

use super::win::wide;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

/// The same as in shield/lib.rs.
const CLASS: &str = r"SOFTWARE\Classes\CLSID\{7D8B2C64-3F0E-4A57-9C1B-FA965CA70002}";
const PLACE: &str = r"SOFTWARE\Classes\CLSID\{7D8B2C64-3F0E-4A57-9C1B-FA965CA70002}\InprocServer32";
const LISTED: &str = r"SOFTWARE\Microsoft\AMSI\Providers\{7D8B2C64-3F0E-4A57-9C1B-FA965CA70002}";
const FOLDER: &str = "fangscan shield";

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub enum Shield {
    #[default]
    Off,
    On,
    /// An older version is at work, or its files are gone.
    Old,
    /// Off, and this copy of fangscan was packed without it (it is experimental, see docs/THREAT-MODEL.md).
    Absent,
}

/// What is needed: the scanner, and the add-on next to it.
fn files(scanner: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let read = |p: &Path| fs::read(p).map_err(|e| format!("can't read {}: {e}", p.display()));
    Ok((read(&scanner.with_file_name("shield.dll"))?, read(scanner)?))
}

/// Each version gets a folder of its own, as programs that are running still use the old files.
fn home(files: &(Vec<u8>, Vec<u8>)) -> Option<PathBuf> {
    Some(all_versions()?.join(format!("{:016x}", sum(files.0.iter().chain(&files.1)))))
}

/// Tells contents apart, but is no protection against someone who wants two to look the same: FNV-1a.
pub fn sum<'a>(bytes: impl IntoIterator<Item = &'a u8>) -> u64 {
    bytes.into_iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
}

fn all_versions() -> Option<PathBuf> {
    Some(Path::new(&std::env::var_os("ProgramFiles")?).join(FOLDER))
}

pub fn state(scanner: &Path) -> Shield {
    if value(LISTED).is_none() {
        return if scanner.with_file_name("shield.dll").is_file() { Shield::Off } else { Shield::Absent };
    }
    let ours = files(scanner).ok().and_then(|f| home(&f)).map(|h| h.join("shield.dll"));
    let used = value(PLACE).map(PathBuf::from).filter(|p| p.is_file());
    if used.is_some() && used == ours { Shield::On } else { Shield::Old }
}

/// Runs with administrator rights, and returns the exit code.
pub fn change(on: bool, scanner: &Path) -> i32 {
    let done = if on { turn_on(scanner) } else { turn_off() };
    i32::from(done.is_err())
}

fn turn_on(scanner: &Path) -> Result<(), String> {
    let files = files(scanner)?;
    let home = home(&files).ok_or("no Program Files")?;
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    for (name, body) in [("shield.dll", &files.0), ("fangscan.exe", &files.1)] {
        let path = home.join(name);
        // The same version can be in use already: then it is fine as it is.
        if fs::read(&path).ok().as_ref() != Some(body) {
            fs::write(&path, body).map_err(|e| e.to_string())?;
        }
    }
    set(LOCAL_MACHINE, CLASS, "", "fangscan")?;
    set(LOCAL_MACHINE, PLACE, "", &home.join("shield.dll").to_string_lossy())?;
    set(LOCAL_MACHINE, PLACE, "ThreadingModel", "Both")?;
    // Last: from here on Windows uses it.
    set(LOCAL_MACHINE, LISTED, "", "fangscan")?;
    clean_up(Some(&home));
    Ok(())
}

fn turn_off() -> Result<(), String> {
    for key in [LISTED, CLASS] {
        delete(LOCAL_MACHINE, key)?;
    }
    clean_up(None);
    Ok(())
}

/// Removes the files of other versions. What a program still uses goes when Windows starts the next time.
fn clean_up(keep: Option<&Path>) {
    let Some(all) = all_versions() else { return };
    let later = |p: &Path| {
        let name: Vec<u16> = wide(&p.to_string_lossy());
        // SAFETY: the text ends with a zero; no second name means "delete".
        unsafe { MoveFileExW(name.as_ptr(), null(), 4) };
    };
    for version in fs::read_dir(&all).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| Some(p.as_path()) != keep) {
        for file in fs::read_dir(&version).into_iter().flatten().flatten().map(|e| e.path()) {
            if fs::remove_file(&file).is_err() {
                later(&file);
            }
        }
        if fs::remove_dir(&version).is_err() {
            later(&version);
        }
    }
    if keep.is_none() && fs::remove_dir(&all).is_err() {
        later(&all);
    }
}

/// Asks Windows for permission, makes the change and waits for it. The error is for the user.
pub fn ask(on: bool, scanner: &Path) -> Result<(), String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let (verb, program, values) =
        (wide("runas"), wide(&program.to_string_lossy()), wide(&format!("--shield {} \"{}\"", if on { "on" } else { "off" }, scanner.display())));
    let mut e = Execute {
        size: size_of::<Execute>() as u32,
        mask: 0x40, // keep the process, to wait for it
        window: null_mut(),
        verb: verb.as_ptr(),
        file: program.as_ptr(),
        values: values.as_ptr(),
        folder: null(),
        show: 0,
        instance: null_mut(),
        list: null_mut(),
        class: null(),
        key: null_mut(),
        hot_key: 0,
        icon: null_mut(),
        process: null_mut(),
    };
    // SAFETY: the texts end with a zero and outlive the call; the process handle is checked and closed.
    let code = unsafe {
        if ShellExecuteExW(&mut e) == 0 {
            return Err(if GetLastError() == 1223 {
                "Windows didn't get your permission, so nothing has changed".into()
            } else {
                "Windows couldn't ask for permission".into()
            });
        }
        if e.process.is_null() {
            return Err("Windows didn't say how it went".into());
        }
        let mut code = 1;
        WaitForSingleObject(e.process, 60_000);
        GetExitCodeProcess(e.process, &mut code);
        CloseHandle(e.process);
        code
    };
    if code == 0 { Ok(()) } else { Err("that didn't work, so it may be only half done. Try again".into()) }
}

/// Writes a text into the registry.
pub fn set(root: Handle, key: &str, name: &str, text: &str) -> Result<(), String> {
    write(root, key, name, 1, &wide(text).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>())
}

pub fn set_number(root: Handle, key: &str, name: &str, number: u32) -> Result<(), String> {
    write(root, key, name, 4, &number.to_le_bytes())
}

fn write(root: Handle, key: &str, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
    let (key, name) = (wide(key), wide(name));
    // SAFETY: both texts end with a zero, and pointer and length describe `data`.
    let status = unsafe { RegSetKeyValueW(root, key.as_ptr(), name.as_ptr(), kind, data.as_ptr().cast(), data.len() as u32) };
    if status == 0 { Ok(()) } else { Err(format!("Windows refused to save it ({status})")) }
}

/// Removes a key with everything in it. Fine if there is none.
pub fn delete(root: Handle, key: &str) -> Result<(), String> {
    // SAFETY: the text ends with a zero.
    let status = unsafe { RegDeleteTreeW(root, wide(key).as_ptr()) };
    if status == 0 || status == NOT_FOUND { Ok(()) } else { Err(format!("Windows refused to remove it ({status})")) }
}

/// The text in a key's main value.
fn value(key: &str) -> Option<String> {
    let mut text = vec![0u16; 1024];
    let mut size = text.len() as u32 * 2;
    // SAFETY: the key ends with a zero, and the buffer is as long as it says.
    let status = unsafe { RegGetValueW(LOCAL_MACHINE, wide(key).as_ptr(), null(), 2, null_mut(), text.as_mut_ptr().cast(), &mut size) };
    (status == 0).then(|| String::from_utf16_lossy(&text[..(size as usize / 2).saturating_sub(1)]))
}

type Handle = *mut c_void;
pub const CURRENT_USER: Handle = 0x8000_0001_u32 as i32 as isize as Handle;
const LOCAL_MACHINE: Handle = 0x8000_0002_u32 as i32 as isize as Handle;
const NOT_FOUND: i32 = 2;

/// SHELLEXECUTEINFOW
#[repr(C)]
struct Execute {
    size: u32,
    mask: u32,
    window: Handle,
    verb: *const u16,
    file: *const u16,
    values: *const u16,
    folder: *const u16,
    show: i32,
    instance: Handle,
    list: Handle,
    class: *const u16,
    key: Handle,
    hot_key: u32,
    icon: Handle,
    process: Handle,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegSetKeyValueW(root: Handle, key: *const u16, name: *const u16, kind: u32, data: *const c_void, size: u32) -> i32;
    fn RegGetValueW(root: Handle, key: *const u16, name: *const u16, flags: u32, kind: *mut u32, data: *mut c_void, size: *mut u32) -> i32;
    fn RegDeleteTreeW(root: Handle, key: *const u16) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteExW(info: *mut Execute) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn WaitForSingleObject(handle: Handle, time: u32) -> u32;
    fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
}
