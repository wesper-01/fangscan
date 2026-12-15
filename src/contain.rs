//! Windows-level walls around the JVM that runs a JavaScript sample, so the sandbox does not rest on Java's
//! SecurityManager alone. The process is created here, not by std, so every wall is in place before its first
//! instruction runs:
//!
//! - it runs in an AppContainer with no capabilities: it can't open the user's files, the network (loopback included)
//!   or most of the registry, and only reads folders granted to the container or to all app packages;
//! - it inherits exactly two handles, its stdin and stdout pipes, and an environment of four variables, all paths;
//! - it may not create child processes (kernel child-process policy, and an active process limit of 1 in its job);
//! - its job caps committed memory and CPU time, blocks the clipboard, desktop and other windows, and dies with
//!   fangscan: the job is killed when its last handle closes.
//!
//! The process starts suspended and is only resumed once it is in its job and its token is confirmed to be an
//! AppContainer token. If any step fails, it is killed before running any code of its own, and the caller gets an error.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

/// Committed memory one sandbox process may use: Java's heap is 256 MB, the rest is code, stacks and Rhino's own data.
pub const MEMORY_LIMIT: usize = 768 << 20;
/// CPU time one sandbox process may use, all threads together. The scanner kills it after 20 s of wall time; this is
/// the wall behind that timer.
pub const CPU_LIMIT: Duration = Duration::from_secs(60);

/// The AppContainer the sandbox runs in. Windows keeps it, and its folder, until it is deleted.
const PROFILE: &str = "fangscan.sandbox";

const CREATE_SUSPENDED: u32 = 0x4;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x8_0000;
/// No console: a console would need conhost.exe, a child process the child-process policy refuses.
const DETACHED_PROCESS: u32 = 0x8;
const STARTF_USESTDHANDLES: u32 = 0x100;
const HANDLE_FLAG_INHERIT: u32 = 1;
const ATTRIBUTE_HANDLE_LIST: usize = 0x2_0002;
const ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x2_0009;
const ATTRIBUTE_CHILD_PROCESS_POLICY: usize = 0x2_000E;
const CHILD_PROCESS_RESTRICTED: u32 = 1;
const TOKEN_QUERY: u32 = 0x8;
const TOKEN_IS_APP_CONTAINER: i32 = 29;
const ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
const WAIT_TIMEOUT: u32 = 0x102;
const INFINITE: u32 = u32::MAX;

const PROCESS_TIME: u32 = 0x2;
const ACTIVE_PROCESS: u32 = 0x8;
const PROCESS_MEMORY: u32 = 0x100;
const DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x400;
const KILL_ON_JOB_CLOSE: u32 = 0x2000;
#[cfg(test)]
const BASIC_ACCOUNTING: i32 = 1;
const EXTENDED_LIMITS: i32 = 9;
const UI_RESTRICTIONS: i32 = 4;
/// Desktop, display settings, logoff, global atoms, other processes' windows, clipboard both ways, system settings.
const ALL_UI: u32 = 0xFF;

/// A process inside its AppContainer and job. Dropping it kills the process, if it still runs.
pub struct Contained {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    process: Handle,
    job: Handle,
}

impl Contained {
    /// The exit code, if the process has ended.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        // SAFETY: the process handle is open.
        match unsafe { WaitForSingleObject(self.process.0, 0) } {
            0 => self.exit_code().map(Some),
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn wait(&self) -> io::Result<u32> {
        // SAFETY: the process handle is open.
        if unsafe { WaitForSingleObject(self.process.0, INFINITE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.exit_code()
    }

    /// Ends everything in the job.
    pub fn kill(&self) {
        // SAFETY: the job handle is open.
        unsafe { TerminateJobObject(self.job.0, 1) };
    }

    fn exit_code(&self) -> io::Result<u32> {
        let mut code = 0;
        // SAFETY: the process handle is open and `code` outlives the call.
        if unsafe { GetExitCodeProcess(self.process.0, &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(code)
    }

    /// The most memory the process committed at once, in bytes.
    pub fn peak_memory(&self) -> Option<usize> {
        let mut info = ExtendedLimits::default();
        // SAFETY: the job handle is open, and `info` is the struct that class 9 asks for.
        let ok = unsafe { QueryInformationJobObject(self.job.0, EXTENDED_LIMITS, (&raw mut info).cast(), size_of::<ExtendedLimits>() as u32, null_mut()) };
        (ok != 0).then_some(info.peak_process_memory)
    }

    /// How many processes still run in the job.
    #[cfg(test)]
    pub fn running(&self) -> Option<u32> {
        let mut info = [0u32; 12]; // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION: ActiveProcesses is the 11th u32
        // SAFETY: as above, with the struct that class 1 asks for (48 bytes).
        let ok = unsafe { QueryInformationJobObject(self.job.0, BASIC_ACCOUNTING, info.as_mut_ptr().cast(), 48, null_mut()) };
        (ok != 0).then_some(info[10])
    }
}

impl Drop for Contained {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The sandbox's AppContainer: its SID, and the one folder it may write to.
struct Profile {
    sid: *mut c_void,
    folder: PathBuf,
}

// SAFETY: the SID is never freed or written after it is made, so threads may share it.
unsafe impl Send for Profile {}
unsafe impl Sync for Profile {}

fn profile() -> io::Result<&'static Profile> {
    static PROFILE_: OnceLock<Result<Profile, String>> = OnceLock::new();
    PROFILE_.get_or_init(make_profile).as_ref().map_err(|e| io::Error::other(e.clone()))
}

/// Uses the profile as it is when its folder exists. CreateAppContainerProfile is called only when it does not: called
/// while another scan is at work, it can rebuild the folder (seen when the caller's LOCALAPPDATA differs), deleting
/// the samples that scan handed to its sandbox.
fn make_profile() -> Result<Profile, String> {
    let name = wide(OsStr::new(PROFILE));
    let mut sid = null_mut();
    // SAFETY: the name is NUL-terminated; the SID is kept for the life of the process.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr != 0 || sid.is_null() {
        return Err(format!("could not name the sandbox's AppContainer (error {hr:#x})"));
    }
    if let Some(folder) = folder_of(sid).filter(|f| f.is_dir()) {
        return Ok(Profile { sid, folder });
    }
    let mut made = null_mut();
    // SAFETY: the strings are NUL-terminated and outlive the call; no capabilities are passed. The SID it returns is
    // the one derived above, and is not needed.
    let hr = unsafe { CreateAppContainerProfile(name.as_ptr(), name.as_ptr(), name.as_ptr(), null(), 0, &mut made) };
    if hr != 0 && hr != ALREADY_EXISTS {
        return Err(format!("could not make the sandbox's AppContainer (error {hr:#x})"));
    }
    let folder = folder_of(sid).ok_or("could not find the sandbox's AppContainer folder")?;
    Ok(Profile { sid, folder })
}

fn folder_of(sid: *mut c_void) -> Option<PathBuf> {
    let mut text = null_mut();
    let mut path = null_mut();
    // SAFETY: `sid` is valid; both outputs are freed below with the allocator each API names.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0 && unsafe { GetAppContainerFolderPath(text, &mut path) } == 0;
    let folder = ok.then(|| PathBuf::from(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(path, wcslen(path)) })));
    // SAFETY: each pointer is null or came from the API that matches its free.
    unsafe {
        LocalFree(text.cast());
        CoTaskMemFree(path.cast());
    }
    folder
}

/// The folder the sandbox process may read and write: everything it needs to read that is not granted to it with
/// [`grant_read`] goes here, and nothing else does.
pub fn folder() -> io::Result<&'static Path> {
    Ok(&profile()?.folder)
}

/// Lets the sandbox read `path`, and everything under it if it is a folder. Only for fangscan's own files.
/// A path that already lets it read is left alone: rewriting a folder's permissions makes Windows rewrite every file
/// under it, and a scan running at the same time may then fail to read them.
pub fn grant_read(path: &Path) -> io::Result<()> {
    let sid = profile()?.sid;
    let name = wide(path.as_os_str());
    let folder = path.is_dir();
    let access = ExplicitAccess {
        permissions: READ,
        mode: 1, // GRANT_ACCESS
        inheritance: if folder { INHERIT } else { 0 },
        trustee: Trustee { multiple: null_mut(), operation: 0, form: 0, kind: 0, name: sid },
    };
    // One scan at a time looks and grants; the others then find it done.
    // SAFETY: a constant, NUL-terminated name; the handle is closed by Handle's drop.
    let lock = Handle(unsafe { CreateMutexW(null(), 0, wide(OsStr::new("Local\\fangscan-sandbox-grant")).as_ptr()) });
    // SAFETY: the handle is open, or null, which the wait refuses; an abandoned mutex (0x80) is still ours.
    if lock.0.is_null() || !matches!(unsafe { WaitForSingleObject(lock.0, 60_000) }, 0 | 0x80) {
        return Err(failed("CreateMutexW"));
    }
    struct Release<'a>(&'a Handle);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            // SAFETY: this thread holds the mutex.
            unsafe { ReleaseMutex(self.0.0) };
        }
    }
    let _held = Release(&lock);
    let (mut dacl, mut descriptor, mut new) = (null_mut(), null_mut(), null_mut());
    // SAFETY: `name` is NUL-terminated; the descriptor and the new ACL are freed below with LocalFree, as documented.
    let error = unsafe {
        let mut error = GetNamedSecurityInfoW(name.as_ptr(), 1, 4, null_mut(), null_mut(), &mut dacl, null_mut(), &mut descriptor);
        if error == 0 && allows(dacl, sid, folder) {
            LocalFree(descriptor);
            return Ok(());
        }
        if error == 0 {
            error = SetEntriesInAclW(1, &access, dacl, &mut new);
        }
        if error == 0 {
            error = SetNamedSecurityInfoW(name.as_ptr(), 1, 4, null_mut(), null_mut(), new, null_mut());
        }
        LocalFree(new);
        LocalFree(descriptor);
        error
    };
    if error == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(error as i32)) }
}

const READ: u32 = 0x0012_00A9; // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
const INHERIT: u32 = 3; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE

/// Whether `dacl` already lets the sandbox (its own SID, or ALL APPLICATION PACKAGES) read, and for a folder, read
/// what is in it. Deny entries are not looked at: if one blocks it, the sandbox fails to start, and says so.
///
/// SAFETY: `dacl` is null or a valid ACL, and `sid` a valid SID.
unsafe fn allows(dacl: *mut c_void, sid: *mut c_void, folder: bool) -> bool {
    if dacl.is_null() {
        return true; // no DACL: everyone has full access
    }
    let mut packages = null_mut();
    // SAFETY: a constant, NUL-terminated SID string; the SID is freed below.
    if unsafe { ConvertStringSidToSidW(wide(OsStr::new("S-1-15-2-1")).as_ptr(), &mut packages) } == 0 {
        return false;
    }
    // SAFETY: an ACL starts with its revision (u8), a pad byte, its size (u16) and its entry count (u16).
    let count = unsafe { dacl.cast::<u16>().add(2).read_unaligned() };
    let found = (0..count as u32).any(|i| {
        let mut ace: *mut u8 = null_mut();
        // SAFETY: `i` is below the entry count; an ACCESS_ALLOWED_ACE is type (u8), flags (u8), size (u16),
        // mask (u32), then the SID.
        unsafe {
            if GetAce(dacl, i, (&raw mut ace).cast()) == 0 || *ace != 0 {
                return false;
            }
            let (flags, mask) = (*ace.add(1) as u32, ace.add(4).cast::<u32>().read_unaligned());
            let who = ace.add(8).cast::<c_void>();
            mask & READ == READ && flags & 8 == 0 && (!folder || flags & INHERIT == INHERIT) && (EqualSid(who, sid) != 0 || EqualSid(who, packages) != 0)
        }
    });
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(packages) };
    found
}

/// Starts `program` with `args` in the sandbox's AppContainer and a new job with the limits above, or not at all.
/// Its working folder is the container's folder; its environment holds only SystemRoot, and LOCALAPPDATA, TEMP and TMP
/// set to that folder (Windows refuses to start an AppContainer process without LOCALAPPDATA).
pub fn spawn(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration) -> io::Result<Contained> {
    start(program, args, memory, cpu, Some(profile()?))
}

/// Starts fangscan's parser worker in a job of its own: its memory and CPU time are capped, it dies with fangscan, and
/// it inherits only its two pipes. It is NOT in an AppContainer: it reads the files being scanned as the user does, and
/// starts the JavaScript sandbox (and tar.exe for RAR), so it may start processes; each sandbox has its own walls.
pub fn spawn_worker(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration) -> io::Result<Contained> {
    start(program, args, memory, cpu, None)
}

fn start(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration, container: Option<&Profile>) -> io::Result<Contained> {
    let job = job(memory, cpu, container.is_some())?;
    let mut line = Vec::new();
    for arg in std::iter::once(program.as_os_str()).chain(args.iter().copied()) {
        quote(arg, &mut line)?;
        line.push(b' ' as u16);
    }
    line.push(0);
    let temp = container.map_or(OsStr::new(""), |p| p.folder.as_os_str());
    let mut environment = Vec::new();
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    for (key, value) in [("LOCALAPPDATA", temp), ("SystemRoot", root.as_os_str()), ("TEMP", temp), ("TMP", temp)] {
        environment.extend(OsStr::new(key).encode_wide());
        environment.push(b'=' as u16);
        environment.extend(value.encode_wide());
        environment.push(0);
    }
    environment.push(0);
    let folder = wide(temp);

    // The child's ends of its pipes are the only handles it inherits: the handle list names them, and nothing else
    // fangscan opens is inheritable (std opens everything non-inheritable).
    let (child_in, parent_in) = pipe(true)?;
    let (parent_out, child_out) = pipe(false)?;
    let mut inherit = [child_in.0, child_out.0];
    let mut capabilities = SecurityCapabilities { sid: container.map_or(null_mut(), |p| p.sid), capabilities: null_mut(), count: 0, reserved: 0 };
    let mut policy = CHILD_PROCESS_RESTRICTED;
    let mut size = 0;
    // SAFETY: the first call only asks for the size of a list of three attributes.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut size) };
    let mut list = vec![0u64; size.div_ceil(8)];
    // SAFETY: `list` is at least `size` bytes, 8-aligned; every value outlives the CreateProcessW call below, and the
    // list is deleted after it.
    unsafe {
        if InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), 3, 0, &mut size) == 0 {
            return Err(failed("InitializeProcThreadAttributeList"));
        }
    }
    let attributes = Attributes(list.as_mut_ptr().cast());
    // SAFETY: see above; each value has the size and type its attribute documents.
    let set = unsafe {
        UpdateProcThreadAttribute(attributes.0, 0, ATTRIBUTE_HANDLE_LIST, inherit.as_mut_ptr().cast(), size_of_val(&inherit), null_mut(), null()) != 0
            && (container.is_none()
                || UpdateProcThreadAttribute(
                    attributes.0,
                    0,
                    ATTRIBUTE_SECURITY_CAPABILITIES,
                    (&raw mut capabilities).cast(),
                    size_of::<SecurityCapabilities>(),
                    null_mut(),
                    null(),
                ) != 0
                    && UpdateProcThreadAttribute(attributes.0, 0, ATTRIBUTE_CHILD_PROCESS_POLICY, (&raw mut policy).cast(), 4, null_mut(), null()) != 0)
    };
    if !set {
        return Err(failed("UpdateProcThreadAttribute"));
    }
    let mut startup = StartupInfoEx::default();
    startup.info.size = size_of::<StartupInfoEx>() as u32;
    startup.info.flags = STARTF_USESTDHANDLES;
    startup.info.stdin = child_in.0;
    startup.info.stdout = child_out.0;
    startup.attributes = attributes.0;
    let mut info = ProcessInformation::default();
    let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | BELOW_NORMAL_PRIORITY_CLASS | EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS;
    // SAFETY: every pointer is valid and NUL-terminated where required; `line` is writable, as CreateProcessW needs.
    // The worker keeps fangscan's own environment and folder (it needs FANGSCAN_PASSWORD, %LOCALAPPDATA% and %TEMP%).
    let (environment, folder) = if container.is_some() { (environment.as_ptr().cast(), folder.as_ptr()) } else { (null(), null()) };
    let created = unsafe { CreateProcessW(null(), line.as_mut_ptr(), null(), null(), 1, flags, environment, folder, &raw const startup.info, &mut info) };
    if created == 0 {
        return Err(failed("CreateProcessW"));
    }
    drop((child_in, child_out));
    let process = Handle(info.process);
    let thread = Handle(info.thread);
    let contained = Contained {
        // SAFETY: each handle is a pipe end this function owns, and is given to exactly one File.
        stdin: Some(unsafe { File::from_raw_handle(parent_in.take()) }),
        stdout: Some(unsafe { File::from_raw_handle(parent_out.take()) }),
        process,
        job,
    };
    // SAFETY: both handles are open.
    let joined = unsafe { AssignProcessToJobObject(contained.job.0, contained.process.0) } != 0;
    let error = io::Error::last_os_error();
    let walled = joined && (container.is_none() || is_app_container(&contained.process));
    // SAFETY: the thread handle is open; resumed only once both walls are confirmed.
    if !walled || unsafe { ResumeThread(thread.0) } == u32::MAX {
        // SAFETY: a suspended process that never ran; the job may not hold it, so it is ended by its own handle.
        unsafe { TerminateProcess(contained.process.0, 1) };
        let why = if !joined { format!("it could not join its job: {error}") } else { "its AppContainer was not confirmed".into() };
        return Err(io::Error::other(format!("could not contain the process: {why}")));
    }
    Ok(contained)
}

fn is_app_container(process: &Handle) -> bool {
    let mut token = null_mut();
    // SAFETY: the process handle is open; the token handle is closed by Handle's drop.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    let (mut value, mut size) = (0u32, 0u32);
    // SAFETY: TokenIsAppContainer is a DWORD.
    let ok = unsafe { GetTokenInformation(token.0, TOKEN_IS_APP_CONTAINER, (&raw mut value).cast(), 4, &mut size) } != 0;
    ok && value == 1
}

/// A pipe as (read end, write end); the child's end is made inheritable.
fn pipe(child_reads: bool) -> io::Result<(Handle, Handle)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: no security attributes: both ends start non-inheritable.
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(failed("CreatePipe"));
    }
    let (read, write) = (Handle(read), Handle(write));
    let child = if child_reads { &read } else { &write };
    // SAFETY: the handle is open.
    if unsafe { SetHandleInformation(child.0, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(failed("SetHandleInformation"));
    }
    Ok((read, write))
}

/// `one`: the job holds only the process it was made for, with no access to the desktop. Without it (the worker), its
/// children may run, and it has no UI limits: Windows will not nest a job (the JavaScript sandbox's) inside one that has them.
fn job(memory: usize, cpu: Duration, one: bool) -> io::Result<Handle> {
    // SAFETY: no name and no security attributes: a private job.
    let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
    if job.0.is_null() {
        return Err(failed("CreateJobObjectW"));
    }
    let mut limits = ExtendedLimits::default();
    limits.basic.flags = PROCESS_TIME | PROCESS_MEMORY | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_JOB_CLOSE | if one { ACTIVE_PROCESS } else { 0 };
    limits.basic.process_time = (cpu.as_nanos() / 100) as i64;
    limits.basic.active_processes = 1;
    limits.process_memory = memory;
    let ui = ALL_UI;
    // SAFETY: each pointer is to the struct its class asks for, and lives for the call.
    let set = unsafe {
        SetInformationJobObject(job.0, EXTENDED_LIMITS, (&raw const limits).cast(), size_of::<ExtendedLimits>() as u32) != 0
            && (!one || SetInformationJobObject(job.0, UI_RESTRICTIONS, (&raw const ui).cast(), 4) != 0)
    };
    if !set {
        return Err(failed("SetInformationJobObject"));
    }
    Ok(job)
}

/// Appends `arg` to a command line, quoted the way the Microsoft C runtime (and Java's launcher) splits it again.
fn quote(arg: &OsStr, line: &mut Vec<u16>) -> io::Result<()> {
    let arg: Vec<u16> = arg.encode_wide().collect();
    if arg.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "an argument holds a NUL"));
    }
    if !arg.is_empty() && !arg.iter().any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16) {
        line.extend(arg);
        return Ok(());
    }
    line.push(b'"' as u16);
    let mut slashes = 0;
    for c in arg {
        if c == b'\\' as u16 {
            slashes += 1;
        } else {
            if c == b'"' as u16 {
                line.extend(std::iter::repeat_n(b'\\' as u16, slashes + 1));
            }
            slashes = 0;
        }
        line.push(c);
    }
    line.extend(std::iter::repeat_n(b'\\' as u16, slashes));
    line.push(b'"' as u16);
    Ok(())
}

/// The last Windows error, saying which call failed.
fn failed(call: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("{call}: {error}"))
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// # Safety
/// `s` must point to a NUL-terminated UTF-16 string.
unsafe fn wcslen(s: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the caller promises a terminator.
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    n
}

struct Handle(*mut c_void);

impl Handle {
    /// Gives the handle away: it is no longer closed by this value.
    fn take(mut self) -> *mut c_void {
        std::mem::replace(&mut self.0, null_mut())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 as isize != -1 {
            // SAFETY: a handle this module opened and owns.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// SAFETY: a kernel handle may be used and closed from any thread.
unsafe impl Send for Handle {}

/// A process attribute list, deleted when it is no longer needed.
struct Attributes(*mut c_void);

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialized by InitializeProcThreadAttributeList before this value was made.
        unsafe { DeleteProcThreadAttributeList(self.0) };
    }
}

#[repr(C)]
#[derive(Default)]
struct BasicLimits {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimits {
    basic: BasicLimits,
    io: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[repr(C)]
struct SecurityCapabilities {
    sid: *mut c_void,
    capabilities: *mut c_void,
    count: u32,
    reserved: u32,
}

#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    position_and_size: [u32; 7],
    flags: u32,
    show_window: u16,
    reserved2_size: u16,
    reserved2: *mut u8,
    stdin: *mut c_void,
    stdout: *mut c_void,
    stderr: *mut c_void,
}

#[repr(C)]
struct StartupInfoEx {
    info: StartupInfo,
    attributes: *mut c_void,
}

impl Default for StartupInfoEx {
    fn default() -> Self {
        // SAFETY: all-zero is a valid STARTUPINFOEXW: null pointers and zero numbers.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    pid: u32,
    tid: u32,
}

impl Default for ProcessInformation {
    fn default() -> Self {
        ProcessInformation { process: null_mut(), thread: null_mut(), pid: 0, tid: 0 }
    }
}

#[repr(C)]
struct Trustee {
    multiple: *mut c_void,
    operation: u32,
    form: u32,
    kind: u32,
    name: *mut c_void,
}

#[repr(C)]
struct ExplicitAccess {
    permissions: u32,
    mode: u32,
    inheritance: u32,
    trustee: Trustee,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, size: u32) -> i32;
    fn QueryInformationJobObject(job: *mut c_void, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn TerminateJobObject(job: *mut c_void, code: u32) -> i32;
    fn CreatePipe(read: *mut *mut c_void, write: *mut *mut c_void, attributes: *const c_void, size: u32) -> i32;
    fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    fn InitializeProcThreadAttributeList(list: *mut c_void, count: u32, flags: u32, size: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        previous: *mut c_void,
        returned: *const usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn CreateMutexW(attributes: *const c_void, owned: i32, name: *const u16) -> *mut c_void;
    fn ReleaseMutex(mutex: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(token: *mut c_void, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    fn ConvertStringSidToSidW(text: *const u16, sid: *mut *mut c_void) -> i32;
    fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
    fn GetNamedSecurityInfoW(
        name: *const u16,
        kind: u32,
        info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn SetEntriesInAclW(count: u32, entries: *const ExplicitAccess, old: *mut c_void, new: *mut *mut c_void) -> u32;
    fn SetNamedSecurityInfoW(name: *const u16, kind: u32, info: u32, owner: *mut c_void, group: *mut c_void, dacl: *mut c_void, sacl: *mut c_void) -> u32;
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        name: *const u16,
        display: *const u16,
        description: *const u16,
        capabilities: *const c_void,
        count: u32,
        sid: *mut *mut c_void,
    ) -> i32;
    fn DeriveAppContainerSidFromAppContainerName(name: *const u16, sid: *mut *mut c_void) -> i32;
    fn GetAppContainerFolderPath(sid: *const u16, path: *mut *mut u16) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::process::Command;
    use std::time::Instant;

    /// Java's single-file launcher runs tests/probe/Probe.java: each action tries one thing a sample might want, and
    /// prints what happened. The same action is run uncontained first where that proves the probe could do it.
    fn probe(contained: bool, args: &[&str], memory: usize, cpu: Duration) -> String {
        let source = probe_source();
        let java = java();
        let mut all: Vec<&OsStr> = vec![OsStr::new("-Xmx2g"), OsStr::new("-XX:-UsePerfData"), OsStr::new("-XX:ErrorFile=NUL"), source.as_os_str()];
        all.extend(args.iter().map(OsStr::new));
        if !contained {
            let out = Command::new(&java).args(&all).output().unwrap();
            return String::from_utf8_lossy(&out.stdout).into_owned();
        }
        let mut run = spawn(&java, &all, memory, cpu).expect("containment refused");
        drop(run.stdin.take());
        let mut out = String::new();
        let _ = run.stdout.take().unwrap().read_to_string(&mut out);
        run.wait().unwrap();
        out
    }

    /// The probe, copied once into the container's folder, where the contained JVM can read it.
    fn probe_source() -> &'static Path {
        static SOURCE: OnceLock<PathBuf> = OnceLock::new();
        SOURCE.get_or_init(|| {
            let source = folder().unwrap().join("Probe.java");
            std::fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("probe").join("Probe.java"), &source).unwrap();
            source
        })
    }

    /// Java from PATH, as a full path: CreateProcessW is given no search path inside the container's environment.
    fn java() -> PathBuf {
        let out = Command::new("where.exe").arg("java").output().expect("where.exe");
        let first = String::from_utf8_lossy(&out.stdout).lines().next().map(str::trim).map(PathBuf::from);
        first.filter(|p| p.exists()).expect("these tests need Java 17 on PATH")
    }

    fn contained(args: &[&str]) -> String {
        probe(true, args, MEMORY_LIMIT, CPU_LIMIT)
    }

    fn secret(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("fangscan-{name}-{}.txt", std::process::id()));
        std::fs::write(&path, "the user's secret").unwrap();
        path
    }

    #[test]
    fn the_sandbox_cannot_read_the_users_files() {
        let path = secret("read");
        let at = path.to_str().unwrap();
        assert!(probe(false, &["read", at], MEMORY_LIMIT, CPU_LIMIT).contains("the user's secret"), "the probe can't read at all");
        let out = contained(&["read", at]);
        assert!(out.contains("probe started") && !out.contains("the user's secret"), "{out}");
        let home = std::env::var("USERPROFILE").unwrap();
        let out = contained(&["list", &home]);
        assert!(out.contains("probe started") && out.contains("denied"), "{out}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_sandbox_writes_only_in_its_own_folder() {
        let outside = std::env::temp_dir().join(format!("fangscan-written-{}.txt", std::process::id()));
        let out = contained(&["write", outside.to_str().unwrap()]);
        assert!(out.contains("probe started") && !outside.exists(), "{out}");
        let inside = folder().unwrap().join(format!("written-{}.txt", std::process::id()));
        let out = contained(&["write", inside.to_str().unwrap()]);
        assert!(out.contains("wrote") && inside.exists(), "the probe can't write at all: {out}");
        std::fs::remove_file(inside).unwrap();
    }

    #[test]
    fn the_sandbox_cannot_start_a_process() {
        assert!(probe(false, &["exec"], MEMORY_LIMIT, CPU_LIMIT).contains("exec child"), "the probe can't start one at all");
        let out = contained(&["exec"]);
        assert!(out.contains("probe started") && !out.contains("exec child"), "{out}");
    }

    #[test]
    fn the_sandbox_sees_no_environment_but_its_own() {
        assert!(probe(false, &["env"], MEMORY_LIMIT, CPU_LIMIT).contains("USERPROFILE"));
        let out = contained(&["env"]);
        let line = out.lines().find(|l| l.starts_with("env ")).unwrap_or_else(|| panic!("{out}"));
        let mut keys: Vec<&str> = line[4..].trim_matches(['[', ']']).split(", ").collect();
        keys.sort_unstable();
        assert_eq!(keys, ["LOCALAPPDATA", "SystemRoot", "TEMP", "TMP"], "{out}");
    }

    #[test]
    fn the_sandbox_cannot_reach_the_network() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        assert!(probe(false, &["connect", "127.0.0.1", &port], MEMORY_LIMIT, CPU_LIMIT).contains("connected"), "the probe can't connect at all");
        while listener.accept().is_ok() {}
        let out = contained(&["connect", "127.0.0.1", &port]);
        assert!(out.contains("probe started") && !out.contains("connected"), "{out}");
        assert!(listener.accept().is_err(), "a connection got through");
    }

    #[test]
    fn the_sandbox_cannot_pass_its_memory_limit() {
        // Java may take 2 GB; the job allows 768 MB of committed memory for the whole process.
        let out = contained(&["memory"]);
        assert!(out.contains("allocated 128"), "the probe did not run: {out}");
        assert!(!out.contains("allocated 1024"), "{out}");
    }

    #[test]
    fn the_sandbox_is_stopped_by_its_cpu_limit() {
        let start = Instant::now();
        let out = probe(true, &["spin"], MEMORY_LIMIT, Duration::from_secs(3));
        assert!(out.contains("probe started") && start.elapsed() < Duration::from_secs(30), "{out}");
    }

    #[test]
    fn a_grant_is_made_once_and_then_seen() {
        let dir = std::env::temp_dir().join(format!("fangscan-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seen = || {
            let name = wide(dir.as_os_str());
            let (mut dacl, mut descriptor) = (null_mut(), null_mut());
            // SAFETY: as in grant_read.
            unsafe {
                assert_eq!(GetNamedSecurityInfoW(name.as_ptr(), 1, 4, null_mut(), null_mut(), &mut dacl, null_mut(), &mut descriptor), 0);
                let found = allows(dacl, profile().unwrap().sid, true);
                LocalFree(descriptor);
                found
            }
        };
        assert!(!seen(), "a new folder in TEMP is not readable by the sandbox");
        grant_read(&dir).unwrap();
        assert!(seen());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_killed_sandbox_keeps_nothing() {
        let source = probe_source();
        let java = java();
        let run = spawn(&java, &[OsStr::new("-XX:-UsePerfData"), source.as_os_str(), OsStr::new("spin")], MEMORY_LIMIT, CPU_LIMIT).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(run.try_wait().unwrap(), None, "it ended on its own");
        run.kill();
        run.wait().unwrap();
        assert_eq!(run.running(), Some(0), "a process outlived the kill");
        let mut rest = Vec::new();
        let mut run = run;
        run.stdout.take().unwrap().read_to_end(&mut rest).unwrap(); // ends: no process holds the pipe any more
    }

    #[test]
    fn a_contained_process_cannot_start_another() {
        // The inner cmd is a second process: the job and the child-process policy refuse it.
        let cmd = Path::new(&std::env::var("SystemRoot").unwrap()).join("System32").join("cmd.exe");
        let mut run = spawn(&cmd, &[OsStr::new("/d"), OsStr::new("/c"), OsStr::new("cmd.exe /d /c echo spawned")], MEMORY_LIMIT, CPU_LIMIT).unwrap();
        drop(run.stdin.take());
        let mut out = String::new();
        let _ = run.stdout.take().unwrap().read_to_string(&mut out);
        assert!(!out.contains("spawned"), "a child process got out: {out}");
    }

    #[test]
    fn arguments_are_quoted_the_way_they_are_split() {
        let mut line = Vec::new();
        for arg in ["plain", "two words", "", r#"say "hi""#, r"C:\dir with space\", r"a\\b"] {
            quote(OsStr::new(arg), &mut line).unwrap();
            line.push(b' ' as u16);
        }
        assert_eq!(String::from_utf16(&line).unwrap(), r#"plain "two words" "" "say \"hi\"" "C:\dir with space\\" a\\b "#);
        assert!(quote(OsStr::new("a\0b"), &mut Vec::new()).is_err());
    }

    #[test]
    fn the_layouts_match_windows() {
        // 64-bit Windows: JOBOBJECT_EXTENDED_LIMIT_INFORMATION, STARTUPINFOEXW, PROCESS_INFORMATION,
        // SECURITY_CAPABILITIES, EXPLICIT_ACCESS_W.
        assert_eq!(size_of::<BasicLimits>(), 64);
        assert_eq!(size_of::<ExtendedLimits>(), 144);
        assert_eq!(size_of::<StartupInfo>(), 104);
        assert_eq!(size_of::<StartupInfoEx>(), 112);
        assert_eq!(size_of::<ProcessInformation>(), 24);
        assert_eq!(size_of::<SecurityCapabilities>(), 24);
        assert_eq!(size_of::<ExplicitAccess>(), 48);
    }
}
