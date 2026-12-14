//! Windows-level walls around the JVM that runs a JavaScript sample, so the sandbox does not rest on Java's
//! SecurityManager alone. The process starts suspended, joins a job object, and only then runs:
//!
//! - it can't start another process (active process limit 1);
//! - its memory is capped (committed memory of the whole process, not only Java's heap);
//! - it dies with fangscan, as the job is killed when its last handle closes;
//! - it can't touch the clipboard, the desktop, other windows or system settings (UI restrictions).
//!
//! What this does NOT do: it does not lower the process's privileges. The JVM still runs as the user, with the
//! user's file and network access; only the SecurityManager stops a script from using that. A restricted token or an
//! AppContainer would close that gap and is a release blocker (docs/THREAT-MODEL.md).

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::ptr::null;

/// Committed memory one sandbox process may use: Java's heap is 256 MB, the rest is code, stacks and Rhino's own data.
pub const MEMORY_LIMIT: usize = 768 << 20;

const CREATE_SUSPENDED: u32 = 0x4;
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ACTIVE_PROCESS: u32 = 0x8;
const PROCESS_MEMORY: u32 = 0x100;
const DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x400;
const KILL_ON_JOB_CLOSE: u32 = 0x2000;
const EXTENDED_LIMITS: i32 = 9;
const UI_RESTRICTIONS: i32 = 4;
/// Desktop, display settings, logoff, global atoms, other processes' windows, clipboard both ways, system settings.
const ALL_UI: u32 = 0xFF;

/// A process inside its job. Dropping it kills the process, if it still runs.
pub struct Contained {
    pub child: Child,
    /// Held for its drop: closing the last handle kills whatever still runs in the job.
    _job: Handle,
}

impl Contained {
    /// The most memory the process committed at once, in bytes.
    pub fn peak_memory(&self) -> Option<usize> {
        let mut info = ExtendedLimits::default();
        // SAFETY: the job handle is open, and `info` is the struct that class 9 asks for.
        let ok = unsafe {
            QueryInformationJobObject(self._job.0, EXTENDED_LIMITS, (&raw mut info).cast(), size_of::<ExtendedLimits>() as u32, null::<u32>() as *mut u32)
        };
        (ok != 0).then_some(info.peak_process_memory)
    }
}

/// Starts `command` inside a new job with the limits above, or not at all: a process that could not be contained
/// is killed before it runs any code of its own.
pub fn spawn(command: &mut Command, memory: usize) -> io::Result<Contained> {
    let job = job(memory)?;
    let mut child = command.creation_flags(CREATE_SUSPENDED | BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW).spawn()?;
    // SAFETY: both handles are open for the call.
    let joined = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } != 0;
    if !joined || !resume(child.id()) {
        let error = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(error.kind(), format!("could not contain the process: {error}")));
    }
    Ok(Contained { child, _job: job })
}

fn job(memory: usize) -> io::Result<Handle> {
    // SAFETY: no name and no security attributes: a private job.
    let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
    if job.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut limits = ExtendedLimits::default();
    limits.basic.flags = ACTIVE_PROCESS | PROCESS_MEMORY | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_JOB_CLOSE;
    limits.basic.active_processes = 1;
    limits.process_memory = memory;
    let ui = ALL_UI;
    // SAFETY: each pointer is to the struct its class asks for, and lives for the call.
    let set = unsafe {
        SetInformationJobObject(job.0, EXTENDED_LIMITS, (&raw const limits).cast(), size_of::<ExtendedLimits>() as u32) != 0
            && SetInformationJobObject(job.0, UI_RESTRICTIONS, (&raw const ui).cast(), 4) != 0
    };
    if !set {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// Lets the threads of a process that was started suspended run. std keeps the thread handle to itself, so they are
/// found by process id; a new process has only its first thread.
fn resume(pid: u32) -> bool {
    // SAFETY: a snapshot of all threads; the handle is closed by Handle's drop.
    let snapshot = Handle(unsafe { CreateToolhelp32Snapshot(0x4, 0) }); // TH32CS_SNAPTHREAD
    if snapshot.0 as isize == -1 {
        return false;
    }
    let mut entry = ThreadEntry { size: size_of::<ThreadEntry>() as u32, ..ThreadEntry::default() };
    let mut resumed = false;
    // SAFETY: `entry` has its size set, as the API requires.
    let mut more = unsafe { Thread32First(snapshot.0, &mut entry) } != 0;
    while more {
        if entry.owner == pid {
            // SAFETY: OpenThread with THREAD_SUSPEND_RESUME; the handle is closed by Handle's drop.
            let thread = Handle(unsafe { OpenThread(0x2, 0, entry.id) });
            resumed |= !thread.0.is_null() && unsafe { ResumeThread(thread.0) } != u32::MAX;
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(snapshot.0, &mut entry) } != 0;
    }
    resumed
}

struct Handle(*mut c_void);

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
#[derive(Default)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    id: u32,
    owner: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, size: u32) -> i32;
    fn QueryInformationJobObject(job: *mut c_void, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Thread32First(snapshot: *mut c_void, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: *mut c_void, entry: *mut ThreadEntry) -> i32;
    fn OpenThread(access: u32, inherit: i32, id: u32) -> *mut c_void;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn a_contained_process_cannot_start_another() {
        // The inner cmd is a second process: the job must refuse it, so "spawned" is never printed.
        let mut command = Command::new("cmd.exe");
        command.args(["/d", "/c", "cmd.exe /d /c echo spawned"]).stdout(Stdio::piped()).stderr(Stdio::piped());
        let run = spawn(&mut command, MEMORY_LIMIT).expect("job object refused");
        let out = run.child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("spawned"), "a child process got out: {text}");
    }

    #[test]
    fn the_layouts_match_windows() {
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION and THREADENTRY32 on 64-bit Windows.
        assert_eq!(size_of::<BasicLimits>(), 64);
        assert_eq!(size_of::<ExtendedLimits>(), 144);
        assert_eq!(size_of::<ThreadEntry>(), 28);
    }
}
