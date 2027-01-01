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
//! Windows puts the process in its job as it creates it, so it ends with fangscan even if fangscan is killed at that
//! moment. It starts suspended and is only resumed once it is confirmed to be in its job, with an AppContainer token.
//! If any step fails, it is killed before running any code of its own, and the caller gets an error.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

/// Committed memory one sandbox process may use: Java's heap is 256 MB, the rest is code, stacks and Rhino's own data.
pub const MEMORY_LIMIT: usize = 768 << 20;
/// CPU time one sandbox process may use, all threads together. The scanner kills it after 20 s of wall time (a
/// TypeScript rewrite after 60 s); this is the wall behind that timer.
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
const ATTRIBUTE_JOB_LIST: usize = 0x2_000D;
const ATTRIBUTE_CHILD_PROCESS_POLICY: usize = 0x2_000E;
const CHILD_PROCESS_RESTRICTED: u32 = 1;
const TOKEN_QUERY: u32 = 0x8;
const TOKEN_IS_APP_CONTAINER: i32 = 29;
/// The worker's token: duplicated (2), assignable to a process (1), read (8) and its default ACL set (0x80).
const TOKEN_FOR_WORKER: u32 = 0x1 | 0x2 | 0x8 | 0x80;
const TOKEN_DEFAULT_DACL: i32 = 6;
const DISABLE_MAX_PRIVILEGE: u32 = 0x1;
const WRITE_RESTRICTED: u32 = 0x8;
const TOKEN_PRIVILEGES: i32 = 3;
const TOKEN_RESTRICTED_SIDS: i32 = 11;
const TOKEN_LOGON_SID: i32 = 28;
/// NT AUTHORITY\RESTRICTED: a write-restricted token may write only where this SID, the logon session's or
/// Everyone's may too (Windows needs the last two to start the process). The user's own files, folders and registry
/// keys let none of them; the folders fangscan makes for the worker let this one.
pub const RESTRICTED: &str = "S-1-5-12";
const EVERYONE: &str = "S-1-1-0";
const ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
const WAIT_TIMEOUT: u32 = 0x102;
const INFINITE: u32 = u32::MAX;

const PROCESS_TIME: u32 = 0x2;
const ACTIVE_PROCESS: u32 = 0x8;
const PROCESS_MEMORY: u32 = 0x100;
const JOB_MEMORY: u32 = 0x200;
const WORKER_JOB_MEMORY: usize = 3 << 30;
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
    PROFILE_.get_or_init(|| make_profile(PROFILE)).as_ref().map_err(|e| io::Error::other(e.clone()))
}

/// Uses the profile as it is when its folder exists. CreateAppContainerProfile is called only when it does not: called
/// while another scan is at work, it can rebuild the folder (seen when the caller's LOCALAPPDATA differs), deleting
/// the samples that scan handed to its sandbox.
fn make_profile(name: &str) -> Result<Profile, String> {
    let name = wide(OsStr::new(name));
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
/// [`grant_read`] goes here, and nothing else does. (Samples reach it through its stdin instead: see `detonate`.)
#[cfg(test)]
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
            error = SetEntriesInAclW(1, &raw const access, dacl, &mut new);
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

/// A new, empty folder for one parser worker's temporary files, the one place its write-restricted token may write:
/// [`RESTRICTED`] gets full control of it and of everything made in it.
pub fn worker_folder() -> io::Result<PathBuf> {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fangscan-worker-{}-{n}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let mut sid = null_mut();
    // SAFETY: a NUL-terminated constant; the SID is freed with LocalFree below.
    if unsafe { ConvertStringSidToSidW(wide(OsStr::new(RESTRICTED)).as_ptr(), &mut sid) } == 0 {
        return Err(failed("ConvertStringSidToSidW"));
    }
    let access = ExplicitAccess {
        permissions: 0x001F_01FF, // FILE_ALL_ACCESS
        mode: 1,                  // GRANT_ACCESS
        inheritance: INHERIT,
        trustee: Trustee { multiple: null_mut(), operation: 0, form: 0, kind: 0, name: sid },
    };
    let name = wide(dir.as_os_str());
    let (mut dacl, mut descriptor, mut new) = (null_mut(), null_mut(), null_mut());
    // SAFETY: as in grant_read; every allocation is freed with LocalFree, as documented.
    let error = unsafe {
        let mut error = GetNamedSecurityInfoW(name.as_ptr(), 1, 4, null_mut(), null_mut(), &mut dacl, null_mut(), &mut descriptor);
        if error == 0 {
            error = SetEntriesInAclW(1, &raw const access, dacl, &mut new);
        }
        if error == 0 {
            error = SetNamedSecurityInfoW(name.as_ptr(), 1, 4, null_mut(), null_mut(), new, null_mut());
        }
        LocalFree(new);
        LocalFree(descriptor);
        LocalFree(sid);
        error
    };
    if error == 0 { Ok(dir) } else { Err(io::Error::from_raw_os_error(error as i32)) }
}

const READ: u32 = 0x0012_00A9; // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
const INHERIT: u32 = 3; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE

/// Whether `dacl` already lets the sandbox read (its own SID, or ALL APPLICATION PACKAGES).
/// For a readable folder, its ACE must also cover children. Deny entries are not checked: a blocked launch fails closed.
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
/// Its working folder is the container's folder. Its environment contains a short PATH, SystemRoot,
/// and LOCALAPPDATA, TEMP and TMP set to that folder (Windows requires LOCALAPPDATA).
pub fn spawn(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration) -> io::Result<Contained> {
    start(program, args, memory, cpu, Some(profile()?), None)
}

/// The RAR reader gets a separate AppContainer without the JVM's grants.
pub fn spawn_tar(archive: &File) -> io::Result<Contained> {
    static TAR: OnceLock<Result<Profile, String>> = OnceLock::new();
    let container = TAR.get_or_init(|| make_profile("fangscan.rar")).as_ref().map_err(|e| io::Error::other(e.clone()))?;
    let root = std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
    let tar = Path::new(&root).join("System32").join("tar.exe");
    // Only one helper runs per worker. Leave the parser its 2 GiB within the old 3 GiB combined process budget.
    start(&tar, &[OsStr::new("-xOf"), OsStr::new("-")], 1 << 30, CPU_LIMIT, Some(container), Some(archive))
}

/// The parser keeps the user's read access and a write-restricted token. Both the job
/// and the child process policy forbid it from launching processes, including helpers.
pub fn spawn_worker(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration) -> io::Result<Contained> {
    start(program, args, memory, cpu, None, None)
}

fn start(program: &Path, args: &[&OsStr], memory: usize, cpu: Duration, container: Option<&Profile>, archive: Option<&File>) -> io::Result<Contained> {
    let job = job(memory, cpu, container.is_some())?;
    let mut line = Vec::new();
    for arg in std::iter::once(program.as_os_str()).chain(args.iter().copied()) {
        quote(arg, &mut line)?;
        line.push(b' ' as u16);
    }
    line.push(0);
    // A scanner started from a shell or build agent may have unrelated credentials in its
    // environment. Build both child environments from an allowlist before the first instruction.
    let local = match container {
        Some(profile) => profile.folder.clone(),
        None => std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or_else(|| io::Error::other("missing worker settings folder"))?,
    };
    let mut environment = Vec::new();
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let system = Path::new(&root).join("System32");
    // Java's launcher and its DLL dependencies need a search path. Keep it to the executable's own directory and
    // Windows system binaries; never inherit the caller's PATH into the sandbox.
    let path = match container.and_then(|_| program.parent()).filter(|parent| !parent.as_os_str().is_empty()) {
        Some(parent) => std::env::join_paths([parent, system.as_path()]),
        None => std::env::join_paths([system.as_path()]),
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let mut add = |key: &str, value: &OsStr| {
        environment.extend(OsStr::new(key).encode_wide());
        environment.push(b'=' as u16);
        environment.extend(value.encode_wide());
        environment.push(0);
    };
    if container.is_none()
        && let Some(password) = std::env::var_os("FANGSCAN_PASSWORD")
    {
        add("FANGSCAN_PASSWORD", &password);
    }
    add("LOCALAPPDATA", local.as_os_str());
    add("PATH", &path);
    add("SystemRoot", &root);
    if let Some(profile) = container {
        add("TEMP", profile.folder.as_os_str());
        add("TMP", profile.folder.as_os_str());
    }
    // The debug-only write probe must actually attempt a write to the user's home.
    #[cfg(debug_assertions)]
    if container.is_none()
        && let Some(home) = std::env::var_os("USERPROFILE")
    {
        add("USERPROFILE", &home);
    }
    environment.push(0);
    // Relative scan paths still resolve against the scanner's folder. worker::serve sets
    // TEMP and TMP to the worker's own scratch directory before processing any requests.
    let folder = container.map(|profile| wide(profile.folder.as_os_str()));

    // Allow exactly stdin and stdout. For RAR, stdin is a read-only duplicate of a private file.
    let (child_in, parent_in) = if let Some(file) = archive {
        // Windows tar needs seekable stdin for RAR4. Inherit only a read handle to the scanner's private copy.
        let mut read = null_mut();
        // FILE_GENERIC_READ, without write or delete access.
        let current = -1isize as *mut c_void;
        // SAFETY: both pseudo-handles refer to this process. The file is open and the output pointer is valid.
        if unsafe { DuplicateHandle(current, file.as_raw_handle(), current, &mut read, 0x0012_0089, 1, 0) } == 0 {
            return Err(failed("DuplicateHandle"));
        }
        (Handle(read), None)
    } else {
        let (read, write) = pipe(true)?;
        (read, Some(write))
    };
    let (parent_out, child_out) = pipe(false)?;
    let mut inherit = [child_in.0, child_out.0];
    let mut capabilities = SecurityCapabilities { sid: container.map_or(null_mut(), |p| p.sid), capabilities: null_mut(), count: 0, reserved: 0 };
    let mut policy = CHILD_PROCESS_RESTRICTED;
    let mut jobs = [job.0];
    let mut size = 0;
    // SAFETY: the first call only asks for the size of a list of four attributes.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 4, 0, &mut size) };
    let mut list = vec![0u64; size.div_ceil(8)];
    // SAFETY: `list` is at least `size` bytes, 8-aligned; every value outlives the CreateProcessW call below, and the
    // list is deleted after it.
    unsafe {
        if InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), 4, 0, &mut size) == 0 {
            return Err(failed("InitializeProcThreadAttributeList"));
        }
    }
    let attributes = Attributes(list.as_mut_ptr().cast());
    // SAFETY: see above; each value has the size and type its attribute documents.
    let set = unsafe {
        UpdateProcThreadAttribute(attributes.0, 0, ATTRIBUTE_HANDLE_LIST, inherit.as_mut_ptr().cast(), size_of_val(&inherit), null_mut(), null()) != 0
            && UpdateProcThreadAttribute(attributes.0, 0, ATTRIBUTE_JOB_LIST, jobs.as_mut_ptr().cast(), size_of_val(&jobs), null_mut(), null()) != 0
            && (container.is_none()
                || UpdateProcThreadAttribute(
                    attributes.0,
                    0,
                    ATTRIBUTE_SECURITY_CAPABILITIES,
                    (&raw mut capabilities).cast(),
                    size_of::<SecurityCapabilities>(),
                    null_mut(),
                    null(),
                ) != 0)
            && UpdateProcThreadAttribute(attributes.0, 0, ATTRIBUTE_CHILD_PROCESS_POLICY, (&raw mut policy).cast(), 4, null_mut(), null()) != 0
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
    let environment = environment.as_ptr().cast();
    let folder = folder.as_ref().map_or(null(), |dir| dir.as_ptr());
    let created = match container {
        Some(_) => unsafe { CreateProcessW(null(), line.as_mut_ptr(), null(), null(), 1, flags, environment, folder, &raw const startup.info, &mut info) },
        None => {
            let token = restricted_token()?;
            // SAFETY: as above; the token is a restricted copy of fangscan's own, which needs no privilege to assign.
            unsafe {
                CreateProcessAsUserW(token.0, null(), line.as_mut_ptr(), null(), null(), 1, flags, environment, folder, &raw const startup.info, &mut info)
            }
        }
    };
    if created == 0 {
        return Err(failed("CreateProcessW"));
    }
    drop((child_in, child_out));
    let process = Handle(info.process);
    let thread = Handle(info.thread);
    let contained = Contained {
        // SAFETY: each handle is a pipe end this function owns, and is given to exactly one File.
        stdin: parent_in.map(|handle| unsafe { File::from_raw_handle(handle.take()) }),
        stdout: Some(unsafe { File::from_raw_handle(parent_out.take()) }),
        process,
        job,
    };
    let mut joined = 0;
    // SAFETY: both handles are open and `joined` outlives the call.
    let joined = unsafe { IsProcessInJob(contained.process.0, contained.job.0, &mut joined) } != 0 && joined != 0;
    let walled = joined && if container.is_some() { is_app_container(&contained.process) } else { is_write_restricted(&contained.process) };
    // SAFETY: the thread handle is open; resumed only once both walls are confirmed.
    if !walled || unsafe { ResumeThread(thread.0) } == u32::MAX {
        // SAFETY: a suspended process that never ran; the job may not hold it, so it is ended by its own handle.
        unsafe { TerminateProcess(contained.process.0, 1) };
        let why = if !joined {
            "it is not in its job"
        } else if container.is_some() {
            "its AppContainer was not confirmed"
        } else {
            "its restricted token was not confirmed"
        };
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

/// A copy of fangscan's own token with every privilege removed (but the one to pass through folders), that may
/// write only where [`RESTRICTED`] may.
fn restricted_token() -> io::Result<Handle> {
    let (mut own, mut restricted) = (null_mut(), null_mut());
    // SAFETY: the pseudo-handle of this process; each token handle is closed by Handle's drop.
    if unsafe { OpenProcessToken(-1isize as *mut c_void, TOKEN_FOR_WORKER, &mut own) } == 0 {
        return Err(failed("OpenProcessToken"));
    }
    let own = Handle(own);
    let mut sid = null_mut();
    // SAFETY: a NUL-terminated constant; the SID is freed with LocalFree, as documented.
    if unsafe { ConvertStringSidToSidW(wide(OsStr::new(RESTRICTED)).as_ptr(), &mut sid) } == 0 {
        return Err(failed("ConvertStringSidToSidW"));
    }
    // TOKEN_GROUPS holding the logon SID: a count, then one SID_AND_ATTRIBUTES that points into the same buffer.
    let mut logon = [0u64; 16];
    let mut size = 0;
    // SAFETY: 128 bytes, 8-aligned, hold the one group and its SID.
    if unsafe { GetTokenInformation(own.0, TOKEN_LOGON_SID, logon.as_mut_ptr().cast(), 128, &mut size) } == 0 || logon[0] as u32 != 1 {
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(sid) };
        return Err(failed("GetTokenInformation(TokenLogonSid)"));
    }
    // Two SID_AND_ATTRIBUTES, with no attributes.
    // Everyone too: without it Windows can't start the process (it dies in DLL start-up, 0xC0000142). The user's own
    // files and keys don't let Everyone write; shared places such as C:\Users\Public may (see docs/THREAT-MODEL.md).
    let mut everyone = null_mut();
    // SAFETY: a NUL-terminated constant; the SID is freed with LocalFree below.
    if unsafe { ConvertStringSidToSidW(wide(OsStr::new(EVERYONE)).as_ptr(), &mut everyone) } == 0 {
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(sid) };
        return Err(failed("ConvertStringSidToSidW"));
    }
    // Three SID_AND_ATTRIBUTES, with no attributes.
    let restrict = [sid as usize, 0, logon[1] as usize, 0, everyone as usize, 0];
    // SAFETY: three restricting SIDs, valid for the call; no SIDs disabled and no privileges listed:
    // DISABLE_MAX_PRIVILEGE removes them all.
    let made =
        unsafe { CreateRestrictedToken(own.0, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED, 0, null(), 0, null(), 3, restrict.as_ptr().cast(), &mut restricted) }
            != 0;
    // SAFETY: allocated by ConvertStringSidToSidW; the new token holds its own copy.
    unsafe { LocalFree(everyone) };
    let mut error = if made { None } else { Some(failed("CreateRestrictedToken")) };
    let restricted = Handle(restricted);
    // What the worker makes for itself (its threads, its sections) gets the token's default ACL, which names only the
    // user: unless the restricting SIDs are added, it could not write to its own objects and dies starting up.
    if error.is_none() {
        let mut buffer = [0u64; 128];
        let grant = |name| ExplicitAccess {
            permissions: 0x1000_0000, // GENERIC_ALL
            mode: 1,                  // GRANT_ACCESS
            inheritance: 0,
            trustee: Trustee { multiple: null_mut(), operation: 0, form: 0, kind: 0, name },
        };
        let entries = [grant(sid), grant(logon[1] as *mut c_void)];
        let mut new = null_mut();
        // SAFETY: 1 KB, 8-aligned, holds TOKEN_DEFAULT_DACL and the ACL it points to; the new ACL is freed below.
        let set = unsafe {
            GetTokenInformation(restricted.0, TOKEN_DEFAULT_DACL, buffer.as_mut_ptr().cast(), 1024, &mut size) != 0
                && SetEntriesInAclW(2, entries.as_ptr(), buffer[0] as *mut c_void, &mut new) == 0
                && SetTokenInformation(restricted.0, TOKEN_DEFAULT_DACL, (&raw const new).cast(), size_of::<usize>() as u32) != 0
        };
        if !set {
            error = Some(failed("SetTokenInformation(TokenDefaultDacl)"));
        }
        // SAFETY: null, or allocated by SetEntriesInAclW.
        unsafe { LocalFree(new) };
    }
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(sid) };
    match error {
        None => Ok(restricted),
        Some(error) => Err(error),
    }
}

/// Whether a process's token is write-restricted to [`RESTRICTED`], a logon SID and Everyone alone, and holds no privilege but the one to pass
/// through folders (SeChangeNotifyPrivilege, LUID 23).
fn is_write_restricted(process: &Handle) -> bool {
    let mut token = null_mut();
    // SAFETY: the process handle is open; the token handle is closed by Handle's drop.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    let mut buffer = [0u64; 64];
    let mut size = 0;
    // SAFETY: 512 bytes, 8-aligned. TOKEN_GROUPS: a count, then SID_AND_ATTRIBUTES pointing into the buffer.
    let restricted = unsafe {
        GetTokenInformation(token.0, TOKEN_RESTRICTED_SIDS, buffer.as_mut_ptr().cast(), 512, &mut size) != 0 && buffer[0] as u32 == 3 && {
            let text = |sid: u64| {
                let mut text = null_mut();
                let ok = ConvertSidToStringSidW(sid as *mut c_void, &mut text) != 0;
                let found = if ok { String::from_utf16_lossy(std::slice::from_raw_parts(text, wcslen(text))) } else { String::new() };
                LocalFree(text.cast());
                found
            };
            text(buffer[1]) == RESTRICTED && text(buffer[3]).starts_with("S-1-5-5-") && text(buffer[5]) == EVERYONE
        }
    };
    // SAFETY: as above. TOKEN_PRIVILEGES: a u32 count, then 12-byte LUID_AND_ATTRIBUTES.
    let privileges = unsafe { GetTokenInformation(token.0, TOKEN_PRIVILEGES, buffer.as_mut_ptr().cast(), 512, &mut size) } != 0 && {
        let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), 512) };
        let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        count <= 40 && (0..count).all(|i| u32::from_le_bytes(bytes[4 + 12 * i..8 + 12 * i].try_into().unwrap()) == 23)
    };
    restricted && privileges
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

/// Every job allows one process. AppContainer helpers also have desktop restrictions.
fn job(memory: usize, cpu: Duration, app_container: bool) -> io::Result<Handle> {
    // SAFETY: no name and no security attributes: a private job.
    let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
    if job.0.is_null() {
        return Err(failed("CreateJobObjectW"));
    }
    let mut limits = ExtendedLimits::default();
    limits.basic.flags = PROCESS_TIME | PROCESS_MEMORY | ACTIVE_PROCESS | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_JOB_CLOSE;
    limits.basic.process_time = (cpu.as_nanos() / 100) as i64;
    limits.basic.active_processes = 1;
    limits.process_memory = memory;
    if !app_container {
        limits.basic.flags |= JOB_MEMORY;
        limits.job_memory = WORKER_JOB_MEMORY;
    }
    let ui = ALL_UI;
    // SAFETY: each pointer is to the struct its class asks for, and lives for the call.
    let set = unsafe {
        SetInformationJobObject(job.0, EXTENDED_LIMITS, (&raw const limits).cast(), size_of::<ExtendedLimits>() as u32) != 0
            && (!app_container || SetInformationJobObject(job.0, UI_RESTRICTIONS, (&raw const ui).cast(), 4) != 0)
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
    fn IsProcessInJob(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32;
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
    fn DuplicateHandle(source: *mut c_void, handle: *mut c_void, target: *mut c_void, copy: *mut *mut c_void, access: u32, inherit: i32, options: u32) -> i32;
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
    fn CreateRestrictedToken(
        token: *mut c_void,
        flags: u32,
        disable_count: u32,
        disable: *const c_void,
        delete_count: u32,
        delete: *const c_void,
        restrict_count: u32,
        restrict: *const c_void,
        new: *mut *mut c_void,
    ) -> i32;
    fn SetTokenInformation(token: *mut c_void, class: i32, info: *const c_void, size: u32) -> i32;
    fn CreateProcessAsUserW(
        token: *mut c_void,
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

    /// Runs tests/probe/Probe.java: each action tries one thing a sample might want, and
    /// prints what happened. The same action is run uncontained first where that proves the probe could do it.
    fn probe(contained: bool, args: &[&str], memory: usize, cpu: Duration) -> String {
        // Match the production setup: sandbox() grants the AppContainer access to the selected Java runtime and
        // classpath before spawn. Hosted CI keeps Java under hostedtoolcache, which is not readable by default.
        if contained {
            crate::sandbox().expect("these tests need the Java sandbox");
        }
        let classes = probe_classes();
        let java = java();
        let mut all: Vec<&OsStr> = vec![
            OsStr::new("-Xmx2g"),
            OsStr::new("-XX:-UsePerfData"),
            OsStr::new("-XX:ErrorFile=NUL"),
            OsStr::new("-cp"),
            classes.as_os_str(),
            OsStr::new("Probe"),
        ];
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

    /// The folder with the probe, compiled once into the container's folder, where the contained JVM can read it. Compiled
    /// here and not by the JVM under test: that used up the CPU limit before the probe began.
    fn probe_classes() -> &'static Path {
        static CLASSES: OnceLock<PathBuf> = OnceLock::new();
        CLASSES.get_or_init(|| {
            let classes = folder().unwrap().join("probe");
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("probe").join("Probe.java");
            let javac = Command::new("javac").args(["--release", "11", "-d"]).arg(&classes).arg(source).output().expect("these tests need javac on PATH");
            assert!(javac.status.success(), "{}", String::from_utf8_lossy(&javac.stderr));
            classes
        })
    }

    /// Java from PATH, as a full path: CreateProcessW is given no search path inside the container's environment.
    fn java() -> PathBuf {
        let out = Command::new("where.exe").arg("java").output().expect("where.exe");
        let first = String::from_utf8_lossy(&out.stdout).lines().next().map(str::trim).map(PathBuf::from);
        first.filter(|p| p.exists()).expect("these tests need Java 17 on PATH")
    }

    fn contained(args: &[&str]) -> String {
        // No more at once than in a real scan: these JVMs run below normal priority, and too many starve each other.
        let _slot = crate::slot();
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

    /// Runs a program of Windows the way the parser worker is started, and returns its exit code. Started directly, not
    /// through cmd.exe: the worker has no console, so a program that cmd starts gets a new one, on the user's screen.
    fn as_worker(program: &str, args: &[&str]) -> u32 {
        let program = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32").join(program);
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let mut run = spawn_worker(&program, &args, 256 << 20, Duration::from_secs(20)).unwrap();
        drop(run.stdin.take());
        std::io::copy(&mut run.stdout.take().unwrap(), &mut std::io::sink()).unwrap();
        run.wait().unwrap()
    }

    #[test]
    fn worker_starts_without_the_callers_shell_environment() {
        // Cargo sets this in the test runner. Check for its presence without printing any values.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(as_worker("cmd.exe", &["/d", "/c", "if defined CARGO_MANIFEST_DIR exit 1"]), 0);
        assert_eq!(as_worker("cmd.exe", &["/d", "/c", "if not defined LOCALAPPDATA exit 1"]), 0);
    }

    #[test]
    fn worker_cannot_start_a_child() {
        // The shell itself starts successfully. Its external child must fail.
        assert_eq!(as_worker("cmd.exe", &["/d", "/c", "exit 0"]), 0);
        assert_ne!(as_worker("cmd.exe", &["/d", "/c", "cmd.exe /d /c exit 0"]), 0);
    }

    #[test]
    fn worker_job_bounds_the_whole_process_tree() {
        let cmd = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32").join("cmd.exe");
        let run = spawn_worker(&cmd, &[OsStr::new("/d"), OsStr::new("/k")], 256 << 20, Duration::from_secs(20)).unwrap();
        let mut limits = ExtendedLimits::default();
        // SAFETY: the open job handle and the class 9 output buffer live throughout the query.
        let ok = unsafe { QueryInformationJobObject(run.job.0, EXTENDED_LIMITS, (&raw mut limits).cast(), size_of::<ExtendedLimits>() as u32, null_mut()) };
        assert_ne!(ok, 0);
        let required = ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE;
        assert_eq!(limits.basic.flags & required, required);
        assert_eq!(limits.basic.active_processes, 1);
        assert_eq!(limits.process_memory, 256 << 20);
        assert_eq!(limits.job_memory, 3 << 30);
    }

    #[test]
    fn the_worker_token_is_write_restricted_without_privileges() {
        let cmd = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32").join("cmd.exe");
        let run = spawn_worker(&cmd, &[OsStr::new("/c"), OsStr::new("exit")], 256 << 20, Duration::from_secs(20)).unwrap();
        assert!(is_write_restricted(&run.process));
        // and the check is not one that passes anything: fangscan's own token fails it
        let own = Handle(-1isize as *mut c_void);
        assert!(!is_write_restricted(&own));
        std::mem::forget(own); // a pseudo-handle, not to be closed
        run.wait().unwrap();
    }

    #[test]
    fn the_worker_cannot_write_to_the_users_files() {
        let id = std::process::id();
        let home = PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
        let outside = std::env::temp_dir().join(format!("fangscan-worker-wrote-{id}.txt"));
        let documents = home.join(format!("fangscan-worker-wrote-{id}.txt"));
        for path in [&outside, &documents] {
            as_worker("cmd.exe", &["/c", &format!("echo x>{}", path.display())]);
            assert!(!path.exists(), "the worker wrote {}", path.display());
        }
        let own = worker_folder().unwrap();
        let inside = own.join("written.txt");
        as_worker("cmd.exe", &["/c", &format!("echo x>{}", inside.display())]);
        assert!(inside.exists(), "the test proves nothing: it can't write even in its own folder");
        std::fs::remove_dir_all(own).unwrap();
        // Nor change the user's registry. A key of this run's own, so one left by anything else proves nothing.
        let key = format!(r"HKCU\Software\fangscan-worker-test-{id}");
        assert_eq!(as_worker("reg.exe", &["query", r"HKCU\Environment"]), 0, "the test proves nothing: reg can't run at all");
        let code = as_worker("reg.exe", &["add", &key, "/f"]);
        // Deletes the key, which works only if the worker did make it.
        let made = Command::new("reg").args(["delete", &key, "/f"]).output().unwrap();
        assert!(code == 1 && !made.status.success(), "the worker changed the registry (reg add ended with {code})");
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
        assert_eq!(keys, ["LOCALAPPDATA", "PATH", "SystemRoot", "TEMP", "TMP"], "{out}");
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
        let _slot = crate::slot();
        let start = Instant::now();
        let out = probe(true, &["spin"], MEMORY_LIMIT, Duration::from_secs(3));
        assert!(out.contains("probe started") && start.elapsed() < Duration::from_secs(30), "{out}");
    }

    /// Stop ends the scanner at any moment, also while it is starting a process. That process must end with it, even if
    /// it never ran. This test starts itself again as that scanner, and kills it while it starts one after the other.
    #[test]
    fn nothing_outlives_a_scanner_killed_while_it_starts_processes() {
        const ROLE: &str = "FANGSCAN_TEST_STARTS_PROCESSES";
        if std::env::var_os(ROLE).is_some() {
            let cmd = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32").join("cmd.exe");
            let args = [OsStr::new("/c"), OsStr::new("exit")];
            let end = Instant::now() + Duration::from_secs(20); // in case nobody kills it
            std::thread::scope(|s| {
                for n in 0..8 {
                    let (cmd, args) = (&cmd, &args);
                    s.spawn(move || {
                        while Instant::now() < end {
                            let start = if n % 2 == 0 { spawn } else { spawn_worker };
                            drop(start(cmd, args, 256 << 20, Duration::from_secs(20)).unwrap());
                        }
                    });
                }
            });
            return;
        }
        let mut killed = Vec::new();
        for round in 0..10 {
            let name = "contain::tests::nothing_outlives_a_scanner_killed_while_it_starts_processes";
            let mut scanner =
                Command::new(std::env::current_exe().unwrap()).args([name, "--exact"]).env(ROLE, "1").stdout(std::process::Stdio::null()).spawn().unwrap();
            std::thread::sleep(Duration::from_millis(700 + 13 * round));
            assert!(scanner.try_wait().unwrap().is_none(), "the test proves nothing: the scanner ended by itself");
            scanner.kill().unwrap();
            scanner.wait().unwrap();
            killed.push(scanner.id().to_string());
        }
        std::thread::sleep(Duration::from_secs(1));
        // Lists what is left, and ends it, so that a failure leaves nothing behind either.
        let script = format!(
            "Get-CimInstance Win32_Process | Where-Object {{ $_.ParentProcessId -in {} }} | ForEach-Object {{ \"$($_.ProcessId) $($_.CommandLine)\"; Stop-Process -Id $_.ProcessId -Force }}; 'listed'",
            killed.join(",")
        );
        let out = Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "listed", "left behind");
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
        crate::sandbox().expect("these tests need the Java sandbox"); // lets the sandbox read Java, as in a real scan
        let java = java();
        let args = [OsStr::new("-XX:-UsePerfData"), OsStr::new("-cp"), probe_classes().as_os_str(), OsStr::new("Probe"), OsStr::new("spin")];
        let run = spawn(&java, &args, MEMORY_LIMIT, CPU_LIMIT).unwrap();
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
