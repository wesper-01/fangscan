//! The Windows functions the app needs: the taskbar icon with its menu and messages, file pickers, folder watching, and
//! keeping to one copy of the app. The installer's window is in win/setup_window.rs.

mod setup_window;
pub use setup_window::{Step, Words, set_up};

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering::Relaxed};

type Handle = *mut c_void;

const CLASS: &str = "fangscan-taskbar";
const WM_TRAY: u32 = 0x8001; // something happened on the icon
const WM_REFRESH: u32 = 0x8002; // the icon or its text should change
const WM_OPEN: u32 = 0x8003; // another copy of the app was started

/// What the icon shows and does.
pub trait Tray: Sync {
    /// The icon to show and the text when pointing at it.
    fn look(&self) -> (Icon, String);
    /// A message waiting to be shown: title and text.
    fn message(&self) -> Option<(String, String)>;
    /// Menu lines: (id, text). Id 0 is plain text, an empty text is a divider.
    fn menu(&self) -> Vec<(u32, String)>;
    fn chosen(&self, id: u32);
    fn open(&self);
}

#[derive(Clone, Copy)]
pub enum Icon {
    On,
    Alert,
    Paused,
}

static WINDOW: AtomicIsize = AtomicIsize::new(0);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static TRAY: OnceLock<&'static dyn Tray> = OnceLock::new();

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn fill(to: &mut [u16], text: &str) {
    let room = to.len() - 1;
    for (slot, c) in to[..room].iter_mut().zip(text.encode_utf16()) {
        *slot = c;
    }
}

/// True if this is the only copy running. Otherwise the running one is told to open its window.
pub fn only_copy() -> bool {
    // SAFETY: the names end with a zero. The mutex is kept until the program ends, on purpose.
    unsafe {
        CreateMutexW(null(), 0, wide("Local\\fangscan-app").as_ptr());
        if GetLastError() != 183 {
            return true;
        }
        let other = FindWindowW(wide(CLASS).as_ptr(), null());
        if !other.is_null() {
            PostMessageW(other, WM_OPEN, 0, 0);
        }
        false
    }
}

/// Asks the icon to update itself and show a waiting message. Works from any thread.
pub fn refresh() {
    // SAFETY: posting to a window that is gone does nothing.
    unsafe { PostMessageW(WINDOW.load(Relaxed) as Handle, WM_REFRESH, 0, 0) };
}

/// Shows the icon and handles it until quit() is called.
pub fn run(tray: &'static dyn Tray) {
    let _ = TRAY.set(tray);
    // SAFETY: plain window set-up; the class name outlives the window and `on_message` has the right signature.
    unsafe {
        let class = wide(CLASS);
        let mut info: WndClass = zeroed();
        info.on_message = Some(on_message);
        info.name = class.as_ptr();
        RegisterClassW(&info);
        TASKBAR_CREATED.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()), Relaxed);
        let window = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), null_mut(), null_mut());
        WINDOW.store(window as isize, Relaxed);
        show(window, true);
        let mut message: Msg = zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
        Shell_NotifyIconW(2, &icon_data(window));
    }
}

/// Ends the copy that is running, if any, and waits until it is gone.
pub fn close_other() {
    // SAFETY: a window that is gone has no process; the handle is checked and closed once.
    unsafe {
        let window = FindWindowW(wide(CLASS).as_ptr(), null());
        let mut id = 0;
        if window.is_null() || GetWindowThreadProcessId(window, &mut id) == 0 {
            return;
        }
        let process = OpenProcess(0x10_0000, 0, id); // only to wait for it
        PostMessageW(window, 0x10, 0, 0);
        if !process.is_null() {
            WaitForSingleObject(process, 10_000);
            CloseHandle(process);
        }
    }
}

pub fn quit() {
    // SAFETY: as in refresh().
    unsafe { PostMessageW(WINDOW.load(Relaxed) as Handle, 0x10, 0, 0) };
}

unsafe extern "system" fn on_message(window: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(tray) = TRAY.get() else { return unsafe { DefWindowProcW(window, message, w, l) } };
    match message {
        WM_TRAY => match l as u32 & 0xffff {
            0x202 | 0x405 => tray.open(), // a click on the icon or on a message
            0x205 => unsafe { popup(window, *tray) },
            _ => {}
        },
        WM_OPEN => tray.open(),
        WM_REFRESH => unsafe { show(window, false) },
        0x10 | 0x2 => unsafe { PostQuitMessage(0) },                                        // close, destroy
        m if m != 0 && m == TASKBAR_CREATED.load(Relaxed) => unsafe { show(window, true) }, // Explorer restarted
        _ => return unsafe { DefWindowProcW(window, message, w, l) },
    }
    0
}

/// SAFETY: `window` must be this thread's window.
unsafe fn icon_data(window: Handle) -> NotifyIcon {
    let mut d: NotifyIcon = unsafe { zeroed() };
    d.size = size_of::<NotifyIcon>() as u32;
    d.window = window;
    d.id = 1;
    d
}

unsafe fn show(window: Handle, new: bool) {
    let Some(tray) = TRAY.get() else { return };
    let (icon, text) = tray.look();
    unsafe {
        let mut d = icon_data(window);
        d.flags = 1 | 2 | 4; // message, icon, tip
        d.callback = WM_TRAY;
        d.icon = load(icon);
        fill(&mut d.tip, &text);
        Shell_NotifyIconW(if new { 0 } else { 1 }, &d);
        if let Some((title, text)) = tray.message() {
            d.flags = 0x10;
            d.info_flags = 2; // warning
            fill(&mut d.info_title, &title);
            fill(&mut d.info, &text);
            Shell_NotifyIconW(1, &d);
        }
    }
}

fn load(icon: Icon) -> Handle {
    static ICONS: OnceLock<[isize; 3]> = OnceLock::new();
    let all = ICONS.get_or_init(|| {
        let pictures: [&[u8]; 3] = [include_bytes!("on.png"), include_bytes!("alert.png"), include_bytes!("paused.png")];
        // SAFETY: pointer and length describe the PNG, which Windows reads as a 32 x 32 icon.
        pictures.map(|p| unsafe { CreateIconFromResourceEx(p.as_ptr(), p.len() as u32, 1, 0x30000, 32, 32, 0) as isize })
    });
    all[icon as usize] as Handle
}

unsafe fn popup(window: Handle, tray: &dyn Tray) {
    let mut at = Point { x: 0, y: 0 };
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        for (id, text) in tray.menu() {
            let kind = if text.is_empty() {
                0x800
            } else if id == 0 {
                0x2
            } else {
                0
            }; // divider, greyed out
            AppendMenuW(menu, kind, id as usize, wide(&text).as_ptr());
        }
        GetCursorPos(&mut at);
        SetForegroundWindow(window); // or the menu won't close when clicking elsewhere
        let id = TrackPopupMenu(menu, 0x100, at.x, at.y, 0, window, null());
        DestroyMenu(menu);
        id
    };
    if chosen > 0 {
        tray.chosen(chosen as u32);
    }
}

/// Opens a web address in the usual browser.
pub fn open_address(address: &str) -> bool {
    // SAFETY: both texts end with a zero. Values above 32 mean it worked.
    unsafe { ShellExecuteW(null_mut(), wide("open").as_ptr(), wide(address).as_ptr(), null(), null(), 1) as isize > 32 }
}

/// Brings the app's browser window to the front. False if it isn't open.
pub fn focus(title: &str) -> bool {
    // SAFETY: the title ends with a zero and the handle is checked.
    unsafe {
        let window = FindWindowW(null(), wide(title).as_ptr());
        if window.is_null() {
            return false;
        }
        ShowWindow(window, 9);
        SetForegroundWindow(window);
        true
    }
}

/// Windows' own window for choosing files. Empty if cancelled.
pub fn pick_files() -> Vec<PathBuf> {
    let mut names = vec![0u16; 64 << 10];
    // SAFETY: the buffer and its length belong together; unused fields are zero, as the function expects.
    let ok = unsafe {
        let title = wide("Choose files to check");
        let mut d: OpenFile = zeroed();
        d.size = size_of::<OpenFile>() as u32;
        d.owner = GetForegroundWindow(); // so it appears on top of the app
        d.file = names.as_mut_ptr();
        d.max_file = names.len() as u32;
        d.title = title.as_ptr();
        d.flags = 0x80000 | 0x200 | 0x1000 | 0x8; // new style, several files, must exist, keep the current folder
        GetOpenFileNameW(&mut d) != 0
    };
    if !ok {
        return Vec::new();
    }
    // One full path, or a folder followed by names; two zeros end the list.
    let parts: Vec<PathBuf> = names.split(|&c| c == 0).take_while(|p| !p.is_empty()).map(|p| std::ffi::OsString::from_wide(p).into()).collect();
    match parts.as_slice() {
        [folder, files @ ..] if !files.is_empty() => files.iter().map(|f| folder.join(f)).collect(),
        one => one.to_vec(),
    }
}

/// Windows' own window for choosing a folder.
pub fn pick_folder() -> Option<PathBuf> {
    let mut path = [0u16; 260];
    // SAFETY: the buffer has the 260 letters the function may write, and the returned list is freed once.
    unsafe {
        OleInitialize(null_mut());
        let title = wide("Choose a folder to check");
        let mut d: BrowseInfo = zeroed();
        d.owner = GetForegroundWindow();
        d.title = title.as_ptr();
        d.flags = 0x1 | 0x40; // real folders only, new style
        let list = SHBrowseForFolderW(&d);
        let ok = !list.is_null() && SHGetPathFromIDListW(list, path.as_mut_ptr()) != 0;
        CoTaskMemFree(list);
        OleUninitialize();
        ok.then(|| text(&path).into())
    }
}

fn text(buffer: &[u16]) -> std::ffi::OsString {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    std::ffi::OsString::from_wide(&buffer[..end])
}

/// Where Windows really keeps Downloads and Desktop, also after OneDrive or the user moved them.
pub fn usual_folders() -> Vec<PathBuf> {
    let ids = [
        Guid(0x374DE290, 0x123F, 0x4565, [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B]),
        Guid(0xB4BFCC3A, 0xDB2C, 0x424C, [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41]),
    ];
    let find = |id: &Guid| {
        let mut path: *mut u16 = null_mut();
        // SAFETY: on success `path` is a zero-terminated text that must be freed here, once.
        unsafe {
            let ok = SHGetKnownFolderPath(id, 0, null_mut(), &mut path) == 0;
            let found = ok.then(|| {
                let length = (0..).take_while(|&i| *path.add(i) != 0).count();
                PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(path, length)))
            });
            CoTaskMemFree(path.cast());
            found
        }
    };
    ids.iter().filter_map(find).filter(|p| p.is_dir()).collect()
}

/// Reports every new or changed file under a folder, until the folder is gone: (path, whether it is new).
/// When Windows can't keep up it reports the folder itself.
pub fn watch(folder: &Path, changed: impl Fn(PathBuf, bool)) {
    let name: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the name ends with a zero; the handle is checked and closed.
    let handle = unsafe { CreateFileW(name.as_ptr(), 1, 7, null(), 3, 0x0200_0000, null_mut()) };
    if handle as isize == -1 {
        return;
    }
    let mut buffer = vec![0u32; 16 << 10]; // whole numbers, as the records must be aligned
    loop {
        let mut size = 0u32;
        // SAFETY: the buffer's size is given in bytes, and nothing else uses it during the call.
        let ok = unsafe { ReadDirectoryChangesW(handle, buffer.as_mut_ptr().cast(), 64 << 10, 1, 0x1 | 0x2 | 0x8 | 0x10, &mut size, null_mut(), null_mut()) };
        if ok == 0 {
            break;
        }
        if size == 0 {
            changed(folder.to_path_buf(), true);
            continue;
        }
        let mut at = 0;
        loop {
            // Each record: offset of the next, what happened, length of the name in bytes, the name.
            let (next, action, length) = (buffer[at], buffer[at + 1], buffer[at + 2] as usize / 2);
            // SAFETY: Windows wrote `length` letters there, inside the buffer.
            let name = unsafe { std::slice::from_raw_parts(buffer[at + 3..].as_ptr().cast::<u16>(), length.min((buffer.len() - at - 3) * 2)) };
            if matches!(action, 1 | 3 | 5) {
                changed(folder.join(std::ffi::OsString::from_wide(name)), action != 3); // added, changed, renamed to
            }
            if next == 0 {
                break;
            }
            at += next as usize / 4;
        }
    }
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(handle) };
}

/// A secret nobody can guess, as letters.
pub fn secret() -> String {
    let mut bytes = [0u8; 24];
    // SAFETY: pointer and length describe `bytes`.
    let ok = unsafe { ProcessPrng(bytes.as_mut_ptr(), bytes.len()) };
    assert_ne!(ok, 0, "Windows gave no random numbers");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Puts a program into the Start menu.
pub fn make_shortcut(at: &Path, program: &Path, about: &str) -> Result<(), String> {
    if let Some(menu) = at.parent() {
        std::fs::create_dir_all(menu).map_err(|e| e.to_string())?;
    }
    let [at, program, home, about] = [at, program, program.parent().unwrap_or(program), Path::new(about)].map(|p| wide(&p.to_string_lossy()));
    // SAFETY: the numbers are the places of the functions in IShellLinkW and IPersistFile, which Windows never changes.
    // All texts end with a zero, and every object is released once.
    let saved = unsafe {
        OleInitialize(null_mut());
        let (mut link, mut file): (Object, Object) = (null_mut(), null_mut());
        let mut status = CoCreateInstance(&Guid(0x21401, 0, 0, COM), null_mut(), 1, &Guid(0x214F9, 0, 0, COM), &mut link);
        if status >= 0 {
            let set = |place: usize, text: &[u16]| {
                let f: unsafe extern "system" fn(Object, *const u16) -> i32 = std::mem::transmute(*(*link).add(place));
                f(link, text.as_ptr())
            };
            let query: unsafe extern "system" fn(Object, *const Guid, *mut Object) -> i32 = std::mem::transmute(*(*link));
            status = set(20, &program).min(set(9, &home)).min(set(7, &about)).min(query(link, &Guid(0x10B, 0, 0, COM), &mut file));
            if status >= 0 {
                let save: unsafe extern "system" fn(Object, *const u16, i32) -> i32 = std::mem::transmute(*(*file).add(6));
                status = save(file, at.as_ptr(), 1);
                release(file);
            }
            release(link);
        }
        OleUninitialize();
        status >= 0
    };
    if saved { Ok(()) } else { Err("the shortcut in the Start menu couldn't be made".into()) }
}

/// SAFETY: `object` must be a live COM object that isn't used afterwards.
unsafe fn release(object: Object) {
    unsafe {
        let f: unsafe extern "system" fn(Object) -> u32 = std::mem::transmute(*(*object).add(2));
        f(object);
    }
}

/// From here on Windows only loads its own libraries, not ones that lie next to this program. Anything can lie in Downloads.
pub fn only_windows_dlls() {
    // SAFETY: takes a number.
    unsafe { SetDefaultDllDirectories(0x800) };
}

/// Asks yes or no. `yes` is what Enter chooses.
pub fn sure(question: &str, yes: bool) -> bool {
    // SAFETY: both texts end with a zero.
    unsafe { MessageBoxW(null_mut(), wide(question).as_ptr(), wide("fangscan").as_ptr(), 0x4 | 0x20 | 0x1_0000 | if yes { 0 } else { 0x100 }) == 6 }
}

/// A plain message window, for problems at the start.
pub fn say(text: &str) {
    // SAFETY: both texts end with a zero.
    unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), wide("fangscan").as_ptr(), 0x30) };
}

// ---------- declarations ----------

/// A COM object: it starts with the address of its list of functions.
type Object = *mut *const *const c_void;
/// How the ids of Windows' oldest objects end.
const COM: [u8; 8] = [0xC0, 0, 0, 0, 0, 0, 0, 0x46];

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    window: Handle,
    message: u32,
    w: usize,
    l: isize,
    time: u32,
    at: Point,
}

#[repr(C)]
struct WndClass {
    style: u32,
    on_message: Option<unsafe extern "system" fn(Handle, u32, usize, isize) -> isize>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu: *const u16,
    name: *const u16,
}

/// NOTIFYICONDATAW
#[repr(C)]
struct NotifyIcon {
    size: u32,
    window: Handle,
    id: u32,
    flags: u32,
    callback: u32,
    icon: Handle,
    tip: [u16; 128],
    state: u32,
    state_mask: u32,
    info: [u16; 256],
    version: u32,
    info_title: [u16; 64],
    info_flags: u32,
    guid: Guid,
    balloon_icon: Handle,
}

/// OPENFILENAMEW
#[repr(C)]
struct OpenFile {
    size: u32,
    owner: Handle,
    instance: Handle,
    filter: *const u16,
    custom_filter: *mut u16,
    max_custom_filter: u32,
    filter_index: u32,
    file: *mut u16,
    max_file: u32,
    file_title: *mut u16,
    max_file_title: u32,
    initial_folder: *const u16,
    title: *const u16,
    flags: u32,
    file_offset: u16,
    extension_offset: u16,
    default_extension: *const u16,
    custom_data: isize,
    hook: *const c_void,
    template: *const u16,
    reserved: *const c_void,
    reserved_too: u32,
    flags_more: u32,
}

/// BROWSEINFOW
#[repr(C)]
struct BrowseInfo {
    owner: Handle,
    root: *const c_void,
    display_name: *mut u16,
    title: *const u16,
    flags: u32,
    callback: *const c_void,
    data: isize,
    image: i32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WndClass) -> u16;
    fn RegisterWindowMessageW(name: *const u16) -> u32;
    fn CreateWindowExW(
        ex: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        data: Handle,
    ) -> Handle;
    fn DefWindowProcW(window: Handle, message: u32, w: usize, l: isize) -> isize;
    fn GetMessageW(message: *mut Msg, window: Handle, from: u32, to: u32) -> i32;
    fn DispatchMessageW(message: *const Msg) -> isize;
    fn PostMessageW(window: Handle, message: u32, w: usize, l: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn FindWindowW(class: *const u16, title: *const u16) -> Handle;
    fn GetWindowThreadProcessId(window: Handle, process: *mut u32) -> u32;
    fn ShowWindow(window: Handle, how: i32) -> i32;
    fn SetForegroundWindow(window: Handle) -> i32;
    fn GetForegroundWindow() -> Handle;
    fn GetCursorPos(at: *mut Point) -> i32;
    fn CreatePopupMenu() -> Handle;
    fn AppendMenuW(menu: Handle, flags: u32, id: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(menu: Handle, flags: u32, x: i32, y: i32, reserved: i32, window: Handle, rect: *const c_void) -> i32;
    fn DestroyMenu(menu: Handle) -> i32;
    fn CreateIconFromResourceEx(bits: *const u8, size: u32, icon: i32, version: u32, w: i32, h: i32, flags: u32) -> Handle;
    fn MessageBoxW(window: Handle, text: *const u16, title: *const u16, kind: u32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(action: u32, data: *const NotifyIcon) -> i32;
    fn ShellExecuteW(window: Handle, verb: *const u16, file: *const u16, values: *const u16, folder: *const u16, show: i32) -> Handle;
    fn SHBrowseForFolderW(info: *const BrowseInfo) -> *mut c_void;
    fn SHGetPathFromIDListW(list: *const c_void, path: *mut u16) -> i32;
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: Handle, path: *mut *mut u16) -> i32;
}

#[link(name = "comdlg32")]
unsafe extern "system" {
    fn GetOpenFileNameW(info: *mut OpenFile) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn OleInitialize(reserved: *mut c_void) -> i32;
    fn OleUninitialize();
    fn CoCreateInstance(class: *const Guid, outer: Handle, place: u32, wanted: *const Guid, object: *mut Object) -> i32;
    fn CoTaskMemFree(memory: *mut c_void);
}

// Rust's own library needs this one too, so it adds none that could be planted next to the installer.
#[link(name = "bcryptprimitives")]
unsafe extern "system" {
    fn ProcessPrng(buffer: *mut u8, size: usize) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(security: *const c_void, owned: i32, name: *const u16) -> Handle;
    fn GetLastError() -> u32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const c_void, how: u32, flags: u32, template: Handle) -> Handle;
    fn OpenProcess(access: u32, inherit: i32, id: u32) -> Handle;
    fn WaitForSingleObject(handle: Handle, time: u32) -> u32;
    fn SetDefaultDllDirectories(flags: u32) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn ReadDirectoryChangesW(
        folder: Handle,
        buffer: *mut c_void,
        size: u32,
        deep: i32,
        filter: u32,
        written: *mut u32,
        overlapped: *mut c_void,
        done: *mut c_void,
    ) -> i32;
}
