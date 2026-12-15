//! The installer's window: the logo, what is about to happen, and one button. The fangs fill with green as the work gets
//! done. Drawn with Windows' own functions, as the installer has to work before anything is installed.

use super::{CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, ShowWindow};
use super::{Handle, Icon, Msg, Point, WndClass, load, wide};
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

/// What is said before the work starts.
pub struct Words {
    pub title: String,
    pub text: &'static str,
    pub note: &'static str,
    pub button: &'static str,
}

/// Says what is being done now, and how much is done after it, in percent.
pub type Step<'a> = &'a dyn Fn(&'static str, u32);
pub type Work = Box<dyn FnOnce(Step) -> Result<(), String> + Send>;

const WM_STEP: u32 = 0x8001; // w: percent; the text is in STATUS
const WM_DONE: u32 = 0x8002;
/// The same numbers as in Windows' own message windows.
const TEXT: usize = 0xffff;
const YES: usize = 6;
const NO: usize = 7;

// As in app.html.
const GROUND: u32 = 0x0a0d0c;
const LINE: u32 = 0x27302c;
const EDGE: u32 = 0x64756d;
const WHITE: u32 = 0xeef4f1;
const SOFT: u32 = 0xbcc8c2;
const MUTE: u32 = 0x93a19a;
const GREEN: u32 = 0x14e07e;
const INK: u32 = 0x05130c;

const SIZE: (i32, i32) = (580, 290);
const LOGO: (i32, i32, i32, i32) = (40, 50, 110, 90);

static STATUS: Mutex<&str> = Mutex::new("");
static RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

thread_local! { // the window belongs to one thread
    static WORK: RefCell<Option<Work>> = const { RefCell::new(None) };
    static DPI: Cell<i32> = const { Cell::new(96) };
    static CONTROLS: Cell<[Handle; 5]> = const { Cell::new([null_mut(); 5]) }; // title, text, note, yes, no
    static DONE: Cell<(u32, u32)> = const { Cell::new((100, 100)) }; // percent shown and percent reached
}

fn px(n: i32) -> i32 {
    n * DPI.get() / 96
}

/// Windows wants blue first.
fn color(rgb: u32) -> u32 {
    rgb.swap_bytes() >> 8
}

/// Shows the window and does the work once the user says yes. False if they changed their mind.
pub fn set_up(words: &Words, work: Work) -> Result<bool, String> {
    WORK.set(Some(work));
    // SAFETY: plain window set-up on one thread. The texts end with a zero and are copied by Windows during the calls.
    unsafe {
        DPI.set(GetDpiForSystem() as i32);
        let class = wide("fangscan-setup");
        let mut info: WndClass = zeroed();
        info.on_message = Some(on_message);
        info.icon = load(Icon::On);
        info.cursor = LoadCursorW(null_mut(), 32512 as *const u16);
        info.background = CreateSolidBrush(color(GROUND));
        info.name = class.as_ptr();
        RegisterClassW(&info);
        let (w, h) = (px(SIZE.0), px(SIZE.1));
        let (x, y) = ((GetSystemMetrics(0) - w) / 2, (GetSystemMetrics(1) - h) / 2);
        // In the taskbar, without a title bar; it is dragged by any empty place.
        let window =
            CreateWindowExW(0x4_0000, class.as_ptr(), wide("fangscan setup").as_ptr(), 0x8208_0000, x, y, w, h, null_mut(), null_mut(), null_mut(), null_mut());
        if window.is_null() {
            return Err("Windows couldn't open the setup window".into());
        }
        let font = |size: i32, weight: i32, face: &str| CreateFontW(-px(size), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, wide(face).as_ptr());
        let (head, body, small) = (font(32, 600, "Bahnschrift"), font(16, 400, "Segoe UI"), font(13, 400, "Segoe UI"));
        let add = |kind: &str, text: &str, style: u32, (x, y, w, h): (i32, i32, i32, i32), id: usize, font: Handle| {
            let control = CreateWindowExW(
                0,
                wide(kind).as_ptr(),
                wide(text).as_ptr(),
                0x5000_0000 | style,
                px(x),
                px(y),
                px(w),
                px(h),
                window,
                id as Handle,
                null_mut(),
                null_mut(),
            );
            SendMessageW(control, 0x30, font as usize, 1);
            control
        };
        let button = 0x1_0000 | 0xB; // reached with Tab, drawn here
        CONTROLS.set([
            add("STATIC", &words.title, 0, (186, 40, 360, 42), 1000, head),
            add("STATIC", words.text, 0, (186, 90, 354, 72), TEXT, body),
            add("STATIC", words.note, 0, (186, 166, 354, 22), 1001, small),
            add("BUTTON", words.button, button, (186, 210, 180, 44), YES, body),
            add("BUTTON", "Cancel", button, (378, 210, 100, 44), NO, body),
        ]);
        ShowWindow(window, 5);
        SetForegroundWindow(window);
        SetFocus(CONTROLS.get()[3]);
        let mut message: Msg = zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &mut message) == 0 {
                DispatchMessageW(&message);
            }
        }
        DestroyWindow(window);
    }
    RESULT.lock().unwrap().take().map_or(Ok(false), |done| done.map(|()| true))
}

unsafe extern "system" fn on_message(window: Handle, message: u32, w: usize, l: isize) -> isize {
    let controls = CONTROLS.get();
    // SAFETY: called by Windows for this thread's window, with the values each message promises.
    unsafe {
        match message {
            0x111 => match w & 0xffff {
                YES => start(window),
                1 if GetFocus() != controls[4] => start(window), // Enter
                NO | 1 | 2 => close(),                           // 2: Escape
                _ => {}
            },
            0x10 => close(),
            WM_STEP => {
                DONE.set((DONE.get().0, w as u32));
                SetWindowTextW(controls[1], wide(*STATUS.lock().unwrap()).as_ptr());
            }
            WM_DONE => {
                if matches!(*RESULT.lock().unwrap(), Some(Ok(()))) {
                    SetTimer(window, 2, 900, null()); // long enough to see that it worked
                } else {
                    PostQuitMessage(0);
                }
            }
            0x113 if w == 2 => PostQuitMessage(0),
            0x113 => {
                let (shown, reached) = DONE.get();
                if shown < reached {
                    DONE.set((if moves() { shown + (reached - shown).div_ceil(8) } else { reached }, reached));
                    let (x, y, w, h) = LOGO;
                    InvalidateRect(window, &Rect { x: px(x), y: px(y), right: px(x + w), bottom: px(y + h) }, 0);
                }
            }
            0x84 if DefWindowProcW(window, message, w, l) == 1 => return 2, // empty places drag the window like a title bar
            0x138 => {
                // A text is about to be drawn.
                let rgb = if l as Handle == controls[0] {
                    WHITE
                } else if l as Handle == controls[2] {
                    MUTE
                } else {
                    SOFT
                };
                SetTextColor(w as Handle, color(rgb));
                SetBkColor(w as Handle, color(GROUND));
                SetDCBrushColor(w as Handle, color(GROUND));
                return GetStockObject(18) as isize;
            }
            0x2B => draw_button(&*(l as *const DrawItem)),
            0xF => {
                let mut paint: Paint = zeroed();
                let dc = BeginPaint(window, &mut paint);
                frame(dc, Rect { x: 0, y: 0, right: px(SIZE.0), bottom: px(SIZE.1) }, LINE, 1);
                draw_logo(dc, DONE.get().0);
                EndPaint(window, &paint);
            }
            _ => return DefWindowProcW(window, message, w, l),
        }
    }
    0
}

/// Does nothing while the work is going on: half an installation helps nobody.
fn close() {
    if WORK.with_borrow(|w| w.is_some()) {
        // SAFETY: takes a number.
        unsafe { PostQuitMessage(0) };
    }
}

/// SAFETY: `window` must be this thread's setup window.
unsafe fn start(window: Handle) {
    let Some(work) = WORK.take() else { return };
    DONE.set((0, 0));
    let to = window as isize;
    unsafe {
        for control in &CONTROLS.get()[2..] {
            ShowWindow(*control, 0);
        }
        InvalidateRect(window, null(), 1);
        SetTimer(window, 1, 15, null());
    }
    std::thread::spawn(move || {
        // SAFETY: posting to a window that is gone does nothing.
        let tell = |message, percent: u32| unsafe { _ = PostMessageW(to as Handle, message, percent as usize, 0) };
        let done = work(&|text, percent| {
            *STATUS.lock().unwrap() = text;
            tell(WM_STEP, percent);
        });
        *RESULT.lock().unwrap() = Some(done);
        tell(WM_DONE, 0);
    });
}

/// False if the user turned animations off in Windows.
fn moves() -> bool {
    let mut on = 1i32;
    // SAFETY: writes one whole number.
    unsafe { SystemParametersInfoW(0x1042, 0, (&raw mut on).cast(), 0) };
    on != 0
}

unsafe fn fill(dc: Handle, area: Rect, rgb: u32) {
    unsafe {
        SetDCBrushColor(dc, color(rgb));
        FillRect(dc, &area, GetStockObject(18));
    }
}

unsafe fn frame(dc: Handle, area: Rect, rgb: u32, width: i32) {
    let Rect { x, y, right, bottom } = area;
    let n = px(width);
    for side in [(x, y, right, y + n), (x, bottom - n, right, bottom), (x, y, x + n, bottom), (right - n, y, right, bottom)] {
        unsafe { fill(dc, Rect { x: side.0, y: side.1, right: side.2, bottom: side.3 }, rgb) };
    }
}

unsafe fn draw_button(item: &DrawItem) {
    let (main, pressed, focused) = (item.id as usize == YES, item.state & 1 != 0, item.state & 0x10 != 0);
    let (back, text) = match (main, pressed) {
        (true, false) => (GREEN, INK),
        (true, true) => (WHITE, INK),
        (false, false) => (GROUND, WHITE),
        (false, true) => (LINE, WHITE),
    };
    unsafe {
        fill(item.dc, item.area, back);
        if !main {
            frame(item.dc, item.area, EDGE, 1);
        }
        if focused {
            let n = px(4);
            let Rect { x, y, right, bottom } = item.area;
            frame(item.dc, Rect { x: x + n, y: y + n, right: right - n, bottom: bottom - n }, text, 1);
        }
        let mut name = [0u16; 40];
        let length = GetWindowTextW(item.window, name.as_mut_ptr(), 40);
        SetBkMode(item.dc, 1);
        SetTextColor(item.dc, color(text));
        DrawTextW(item.dc, name.as_ptr(), length, &mut { item.area }, 0x1 | 0x4 | 0x20); // in the middle, on one line
    }
}

/// The fangs of docs/images/logo.svg, green from the tips up to `percent`. Drawn four times as large and then shrunk, which
/// gives smooth edges.
unsafe fn draw_logo(to: Handle, percent: u32) {
    const SHAPE: [(u8, i32, i32); 17] = [
        (6, 2, 4),
        (2, 24, 4),
        (4, 24, 7),
        (4, 22, 8),
        (4, 20, 9),
        (2, 17, 22),
        (4, 16, 16),
        (4, 15, 12),
        (4, 13, 12),
        (4, 11, 12),
        (4, 10, 16),
        (4, 9, 22),
        (2, 6, 9),
        (4, 4, 8),
        (4, 2, 7),
        (4, 2, 4),
        (3, 2, 4),
    ]; // 6 start, 2 line, 4 curve, 3 last line
    let (x, y, w, h) = (px(LOGO.0), px(LOGO.1), px(LOGO.2), px(LOGO.3));
    let (wide, high) = (w * 4, h * 4);
    let points = SHAPE.map(|(_, x, y)| Point { x: (x - 2) * wide / 22, y: (y - 4) * high / 18 });
    let kinds = SHAPE.map(|(kind, ..)| kind);
    // SAFETY: both lists have the length given, and everything made here is deleted here.
    unsafe {
        let dc = CreateCompatibleDC(to);
        let picture = CreateCompatibleBitmap(to, wide, high);
        let before = SelectObject(dc, picture);
        fill(dc, Rect { x: 0, y: 0, right: wide, bottom: high }, GROUND);
        SelectObject(dc, GetStockObject(18));
        for (rgb, from) in [(LINE, 0), (GREEN, high - high * percent as i32 / 100)] {
            IntersectClipRect(dc, 0, from, wide, high);
            SetDCBrushColor(dc, color(rgb));
            BeginPath(dc);
            PolyDraw(dc, points.as_ptr(), kinds.as_ptr(), points.len() as i32);
            EndPath(dc);
            FillPath(dc);
        }
        SetStretchBltMode(to, 4);
        StretchBlt(to, x, y, w, h, dc, 0, 0, wide, high, 0xCC_0020);
        SelectObject(dc, before);
        DeleteObject(picture);
        DeleteDC(dc);
    }
}

// ---------- declarations ----------

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    x: i32,
    y: i32,
    right: i32,
    bottom: i32,
}

/// DRAWITEMSTRUCT
#[repr(C)]
struct DrawItem {
    kind: u32,
    id: u32,
    item: u32,
    action: u32,
    state: u32,
    window: Handle,
    dc: Handle,
    area: Rect,
    data: usize,
}

/// PAINTSTRUCT
#[repr(C)]
struct Paint {
    dc: Handle,
    erase: i32,
    area: Rect,
    restore: i32,
    update: i32,
    reserved: [u8; 32],
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDpiForSystem() -> u32;
    fn GetSystemMetrics(what: i32) -> i32;
    fn SystemParametersInfoW(what: u32, n: u32, value: *mut c_void, flags: u32) -> i32;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn DestroyWindow(window: Handle) -> i32;
    fn IsDialogMessageW(window: Handle, message: *mut Msg) -> i32;
    fn SendMessageW(window: Handle, message: u32, w: usize, l: isize) -> isize;
    fn SetTimer(window: Handle, id: usize, time: u32, call: *const c_void) -> usize;
    fn SetFocus(window: Handle) -> Handle;
    fn GetFocus() -> Handle;
    fn SetWindowTextW(window: Handle, text: *const u16) -> i32;
    fn GetWindowTextW(window: Handle, text: *mut u16, size: i32) -> i32;
    fn InvalidateRect(window: Handle, area: *const Rect, erase: i32) -> i32;
    fn BeginPaint(window: Handle, paint: *mut Paint) -> Handle;
    fn EndPaint(window: Handle, paint: *const Paint) -> i32;
    fn FillRect(dc: Handle, area: *const Rect, brush: Handle) -> i32;
    fn DrawTextW(dc: Handle, text: *const u16, length: i32, area: *mut Rect, how: u32) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    fn CreateFontW(
        h: i32,
        w: i32,
        slant: i32,
        turn: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike: u32,
        letters: u32,
        precision: u32,
        clip: u32,
        quality: u32,
        family: u32,
        face: *const u16,
    ) -> Handle;
    fn GetStockObject(what: i32) -> Handle;
    fn SetDCBrushColor(dc: Handle, color: u32) -> u32;
    fn SetTextColor(dc: Handle, color: u32) -> u32;
    fn SetBkColor(dc: Handle, color: u32) -> u32;
    fn SetBkMode(dc: Handle, mode: i32) -> i32;
    fn CreateCompatibleDC(dc: Handle) -> Handle;
    fn CreateCompatibleBitmap(dc: Handle, w: i32, h: i32) -> Handle;
    fn SelectObject(dc: Handle, object: Handle) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
    fn DeleteDC(dc: Handle) -> i32;
    fn IntersectClipRect(dc: Handle, x: i32, y: i32, right: i32, bottom: i32) -> i32;
    fn BeginPath(dc: Handle) -> i32;
    fn PolyDraw(dc: Handle, points: *const Point, kinds: *const u8, count: i32) -> i32;
    fn EndPath(dc: Handle) -> i32;
    fn FillPath(dc: Handle) -> i32;
    fn SetStretchBltMode(dc: Handle, mode: i32) -> i32;
    fn StretchBlt(to: Handle, x: i32, y: i32, w: i32, h: i32, from: Handle, fx: i32, fy: i32, fw: i32, fh: i32, how: u32) -> i32;
}
