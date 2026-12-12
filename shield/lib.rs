//! The add-on that Windows loads into PowerShell (an AMSI provider). Windows asks it about every piece of code before that
//! runs, also about code that other code has just unpacked.
//!
//! It runs inside a program that isn't ours, so it does as little as possible: it hands the code to a fangscan process of
//! its own, next to it on disk, and passes the answer on. That process is started for this one program, talks to it
//! through a pipe nobody else can reach, and ends with it. If it is missing, crashes, answers nonsense or takes too long,
//! the code simply runs.
#![allow(non_snake_case)]

use std::ffi::{OsString, c_void};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

/// How long code may be held up. Judging takes a few milliseconds; starting the process, some 20.
const PATIENCE: Duration = Duration::from_millis(700);
/// A process that keeps failing isn't started for ever.
const MAX_STARTS: u32 = 5;
const MAX_CODE: u64 = 7 << 20;
const DETACHED: u32 = 8;

const NOTHING_FOUND: i32 = 1;
const MALWARE: i32 = 32768;

// ---------- asking ----------

struct Helper {
    process: Child,
    questions: Sender<Vec<u8>>,
    answers: Receiver<u8>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[derive(Default)]
struct Line {
    helper: Option<Helper>,
    starts: u32,
}

static LINE: Mutex<Line> = Mutex::new(Line { helper: None, starts: 0 });

fn start() -> Option<Helper> {
    let folder = own_folder()?;
    let mut process = Command::new(folder.join("fangscan.exe"))
        .arg("--shield")
        .current_dir(folder) // not the script's folder, which could then not be moved or deleted
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(DETACHED)
        .spawn()
        .ok()?;
    let (mut to, mut from) = (process.stdin.take()?, process.stdout.take()?);
    let (questions, waiting) = channel::<Vec<u8>>();
    let (send, answers) = channel();
    // On its own thread, as a process that hangs would hold up the writing too.
    std::thread::Builder::new()
        .spawn(move || {
            for question in waiting {
                let mut answer = [0];
                if to.write_all(&question).and_then(|_| to.flush()).and_then(|_| from.read_exact(&mut answer)).is_err() || send.send(answer[0]).is_err() {
                    return;
                }
            }
        })
        .ok()?;
    Some(Helper { process, questions, answers })
}

/// True only if fangscan clearly says so, in time.
fn is_malware(question: Vec<u8>) -> bool {
    let until = Instant::now() + PATIENCE;
    // Another thread of the program may be asking: wait for it, but not for ever.
    let mut line = loop {
        match LINE.try_lock() {
            Ok(line) => break line,
            Err(std::sync::TryLockError::Poisoned(line)) => break line.into_inner(),
            Err(_) if Instant::now() > until => return false,
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    if line.helper.is_none() {
        if line.starts >= MAX_STARTS {
            return false;
        }
        line.starts += 1;
        line.helper = start();
    }
    let Some(helper) = &line.helper else { return false };
    let answer = if helper.questions.send(question).is_ok() { helper.answers.recv_timeout(until.saturating_duration_since(Instant::now())).ok() } else { None };
    if !matches!(answer, Some(0 | 1)) {
        line.helper = None; // it hangs, has ended, or isn't what it should be
    }
    answer == Some(1)
}

/// Where this file is. Windows is also told to keep it loaded, as there is a thread of it running.
fn own_folder() -> Option<PathBuf> {
    static FOLDER: OnceLock<Option<PathBuf>> = OnceLock::new();
    FOLDER
        .get_or_init(|| {
            let mut module = null_mut();
            let mut name = vec![0u16; 1024];
            // SAFETY: the address lies in this file, and the buffer is as long as it says.
            let length = unsafe {
                if GetModuleHandleExW(1 | 4, (own_folder as *const ()).cast(), &mut module) == 0 {
                    return None;
                }
                GetModuleFileNameW(module, name.as_mut_ptr(), name.len() as u32)
            } as usize;
            if length == 0 || length >= name.len() {
                return None;
            }
            PathBuf::from(OsString::from_wide(&name[..length])).parent().map(PathBuf::from)
        })
        .clone()
}

/// Whether PowerShell was started with its orders in disguise: -EncodedCommand, or any beginning of that.
fn orders_in_disguise(arguments: impl Iterator<Item = String>) -> bool {
    arguments.skip(1).any(|a| {
        let a = a.to_ascii_lowercase();
        a.strip_prefix(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']).is_some_and(|a| !a.is_empty() && ("encodedcommand".starts_with(a) || a == "ec"))
    })
}

/// Windows describes what asks as "PowerShell_C:\...". Programs loaded from memory come as "DotNet", from any program.
fn concerns_us(asking: &str, program: &str) -> Option<bool> {
    if asking.starts_with("PowerShell") {
        return Some(false);
    }
    let powershell = ["powershell.exe", "powershell_ise.exe", "pwsh.exe"].iter().any(|p| program.eq_ignore_ascii_case(p));
    (asking.starts_with("DotNet") && powershell).then_some(true)
}

fn judge(stream: &Stream) -> Option<bool> {
    let asking = String::from_utf16_lossy(&stream.text(APP)?);
    let program = std::env::current_exe().ok()?.file_name()?.to_string_lossy().into_owned();
    let is_program = concerns_us(&asking, &program)?;
    let size = stream.number(SIZE).filter(|&s| s > 0 && s <= MAX_CODE)?;
    let name = stream.text(NAME).filter(|n| n.len() < 4096).unwrap_or_default();
    let code = stream.code(size as usize)?;
    static DISGUISED: OnceLock<bool> = OnceLock::new();
    let disguised = *DISGUISED.get_or_init(|| orders_in_disguise(std::env::args_os().map(|a| a.to_string_lossy().into_owned())));
    let mut question = Vec::with_capacity(8 + name.len() * 2 + code.len());
    question.extend(((name.len() * 2 + code.len()) as u32).to_le_bytes());
    question.extend([u8::from(is_program), u8::from(disguised)]);
    question.extend((name.len() as u16).to_le_bytes());
    question.extend(name.iter().flat_map(|c| c.to_le_bytes()));
    question.extend(code);
    Some(is_malware(question))
}

// ---------- what Windows expects ----------

type Result = i32;
const OK: Result = 0;
const BAD_POINTER: Result = 0x8000_4003_u32 as Result;
const NO_SUCH_THING: Result = 0x8000_4002_u32 as Result;
const NO_SUCH_CLASS: Result = 0x8004_0111_u32 as Result;
const NOT_AS_A_PART: Result = 0x8004_0110_u32 as Result;
const NO_MEMORY: Result = 0x8007_000e_u32 as Result;

#[repr(C)]
#[derive(PartialEq, Clone, Copy)]
pub struct Guid(u32, u16, u16, [u8; 8]);
/// {7D8B2C64-3F0E-4A57-9C1B-FA965CA70002}, also in app/shield.rs.
const OURS: Guid = Guid(0x7d8b2c64, 0x3f0e, 0x4a57, [0x9c, 0x1b, 0xfa, 0x96, 0x5c, 0xa7, 0x00, 0x02]);
const ANYTHING: Guid = Guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const FACTORY: Guid = Guid(1, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const PROVIDER: Guid = Guid(0xb2ca_bfe3, 0xfe04, 0x42b1, [0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25]);

const APP: i32 = 0;
const NAME: i32 = 1;
const SIZE: i32 = 2;
const PLACE: i32 = 3;

/// What Windows gives us to read the code from.
#[repr(C)]
struct StreamTable {
    query: usize,
    add: usize,
    release: usize,
    attribute: unsafe extern "system" fn(*const Stream, i32, u32, *mut u8, *mut u32) -> Result,
    read: unsafe extern "system" fn(*const Stream, u64, u32, *mut u8, *mut u32) -> Result,
}

#[repr(C)]
pub struct Stream {
    table: *const StreamTable,
}

impl Stream {
    fn table(&self) -> &StreamTable {
        // SAFETY: Windows hands over a valid object.
        unsafe { &*self.table }
    }

    fn number(&self, which: i32) -> Option<u64> {
        let (mut value, mut got) = (0u64, 0);
        // SAFETY: the buffer is 8 bytes, as it says.
        let done = unsafe { (self.table().attribute)(self, which, 8, (&raw mut value).cast(), &mut got) };
        (done >= 0).then_some(value)
    }

    fn text(&self, which: i32) -> Option<Vec<u16>> {
        let mut text = vec![0u16; 1024];
        let mut got = 0;
        for _ in 0..2 {
            // SAFETY: the buffer is as long as it says.
            if unsafe { (self.table().attribute)(self, which, (text.len() * 2) as u32, text.as_mut_ptr().cast(), &mut got) } >= 0 {
                text.truncate(text.iter().position(|&c| c == 0).unwrap_or(text.len()));
                return Some(text);
            }
            // It says how much it needs.
            let needed = got as usize / 2 + 1;
            if needed <= text.len() || needed > 1 << 16 {
                return None;
            }
            text.resize(needed, 0);
        }
        None
    }

    fn code(&self, size: usize) -> Option<Vec<u8>> {
        let mut code = vec![0u8; size];
        if let Some(place) = self.number(PLACE).filter(|&p| p != 0) {
            // SAFETY: Windows says that `size` bytes of code lie there for as long as it waits for the answer.
            unsafe { std::ptr::copy_nonoverlapping(place as *const u8, code.as_mut_ptr(), size) };
            return Some(code);
        }
        let mut at = 0;
        while at < size {
            let mut got = 0;
            // SAFETY: the buffer has `size - at` bytes left from there.
            let done = unsafe { (self.table().read)(self, at as u64, (size - at) as u32, code[at..].as_mut_ptr(), &mut got) };
            if done < 0 || got == 0 || got as usize > size - at {
                return None;
            }
            at += got as usize;
        }
        Some(code)
    }
}

type Query = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Result;
type Count = extern "system" fn(*mut c_void) -> u32;

#[repr(C)]
struct ProviderTable {
    query: Query,
    add: Count,
    release: Count,
    scan: unsafe extern "system" fn(*mut c_void, *const Stream, *mut i32) -> Result,
    close: extern "system" fn(*mut c_void, u64),
    name: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> Result,
}

#[repr(C)]
struct FactoryTable {
    query: Query,
    add: Count,
    release: Count,
    create: unsafe extern "system" fn(*mut c_void, *mut c_void, *const Guid, *mut *mut c_void) -> Result,
    lock: extern "system" fn(*mut c_void, i32) -> Result,
}

/// Both objects exist once and for as long as the program runs, so there is nothing to count or to free.
#[repr(C)]
struct Object<T: 'static>(&'static T);
static PROVIDER_TABLE: ProviderTable = ProviderTable { query: query_provider, add: one, release: one, scan, close, name };
static FACTORY_TABLE: FactoryTable = FactoryTable { query: query_factory, add: one, release: one, create, lock };
static THE_PROVIDER: Object<ProviderTable> = Object(&PROVIDER_TABLE);
static THE_FACTORY: Object<FactoryTable> = Object(&FACTORY_TABLE);

extern "system" fn one(_: *mut c_void) -> u32 {
    1
}

extern "system" fn lock(_: *mut c_void, _: i32) -> Result {
    OK
}

extern "system" fn close(_: *mut c_void, _: u64) {}

/// SAFETY: `wanted` and `out` come from Windows, and are checked for null.
unsafe fn give(wanted: *const Guid, is: Guid, object: *const c_void, out: *mut *mut c_void) -> Result {
    unsafe {
        if out.is_null() || wanted.is_null() {
            return BAD_POINTER;
        }
        let fits = *wanted == ANYTHING || *wanted == is;
        *out = if fits { object.cast_mut() } else { null_mut() };
        if fits { OK } else { NO_SUCH_THING }
    }
}

unsafe extern "system" fn query_provider(_: *mut c_void, wanted: *const Guid, out: *mut *mut c_void) -> Result {
    unsafe { give(wanted, PROVIDER, (&raw const THE_PROVIDER).cast(), out) }
}

unsafe extern "system" fn query_factory(_: *mut c_void, wanted: *const Guid, out: *mut *mut c_void) -> Result {
    unsafe { give(wanted, FACTORY, (&raw const THE_FACTORY).cast(), out) }
}

unsafe extern "system" fn create(_: *mut c_void, outer: *mut c_void, wanted: *const Guid, out: *mut *mut c_void) -> Result {
    if outer.is_null() { unsafe { give(wanted, PROVIDER, (&raw const THE_PROVIDER).cast(), out) } } else { NOT_AS_A_PART }
}

unsafe extern "system" fn name(_: *mut c_void, out: *mut *mut u16) -> Result {
    let text: Vec<u16> = "fangscan\0".encode_utf16().collect();
    // SAFETY: the memory is asked for in the right size, and checked.
    unsafe {
        let place = CoTaskMemAlloc(text.len() * 2).cast::<u16>();
        if out.is_null() || place.is_null() {
            return NO_MEMORY;
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), place, text.len());
        *out = place;
    }
    OK
}

/// Windows asks: is this malware?
unsafe extern "system" fn scan(_: *mut c_void, stream: *const Stream, result: *mut i32) -> Result {
    static QUIET: Once = Once::new();
    if stream.is_null() || result.is_null() {
        return BAD_POINTER;
    }
    // A mistake in here must never end the program, nor write into its window.
    QUIET.call_once(|| std::panic::set_hook(Box::new(|_| {})));
    // SAFETY: checked above.
    let found = catch_unwind(AssertUnwindSafe(|| judge(unsafe { &*stream }))).ok().flatten();
    unsafe { *result = if found == Some(true) { MALWARE } else { NOTHING_FOUND } };
    OK
}

/// SAFETY: called by Windows, with pointers that are valid or null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(class: *const Guid, wanted: *const Guid, out: *mut *mut c_void) -> Result {
    unsafe {
        if class.is_null() || *class != OURS {
            return NO_SUCH_CLASS;
        }
        give(wanted, FACTORY, (&raw const THE_FACTORY).cast(), out)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> Result {
    1 // no: there may be a thread running
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExW(flags: u32, address: *const c_void, module: *mut *mut c_void) -> i32;
    fn GetModuleFileNameW(module: *mut c_void, name: *mut u16, size: u32) -> u32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemAlloc(size: usize) -> *mut c_void;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_orders_in_disguise() {
        let started = |line: &str| orders_in_disguise(line.split(' ').map(String::from));
        for line in ["powershell -EncodedCommand AA", "powershell -NoP -e AA", "pwsh /enc AA", "powershell -ec AA", "powershell \u{2013}enc AA"] {
            assert!(started(line), "{line}");
        }
        for line in ["powershell", "powershell -ExecutionPolicy Bypass", "powershell -ep Bypass", "-e", "powershell -File e", "powershell - x"] {
            assert!(!started(line), "{line}");
        }
    }

    #[test]
    fn only_listens_to_powershell() {
        assert_eq!(concerns_us("PowerShell_C:\\Windows\\x_10.0", "anything.exe"), Some(false));
        assert_eq!(concerns_us("DotNet", "PowerShell.exe"), Some(true));
        assert_eq!(concerns_us("DotNet", "game.exe"), None);
        assert_eq!(concerns_us("VBScript", "wscript.exe"), None);
    }
}
