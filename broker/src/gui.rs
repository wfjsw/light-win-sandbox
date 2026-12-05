//! Desktop hosting for a worker whose windows must stay off the user's screen.
//!
//! A desktop is not a security boundary the way the token is: all desktops live
//! in `WinSta0`, the clipboard is station-wide and a handle is enough to reach a
//! window on another desktop. What it does buy is that the worker's windows never
//! land on `Default`, which is also what makes the *switch* coherent: the user
//! either sees their own desktop or the worker's, never a mix.
//!
//! The broker's only way in is `FindWindowW`: it searches the calling thread's
//! desktop, so the posting thread binds the private desktop first
//! (`SetThreadDesktop` happens once per thread and before any user32 call the
//! thread makes). That is the seed for input forwarding — there is no hidden
//! hWnd table anywhere; the window class is the contract.
//!
//! `CreateDesktopW` runs in the caller's window station, i.e. in the broker's
//! `WinSta0`, from a process already on `Default`. Nothing else is needed: the
//! new desktop's DACL comes from the broker's default DACL, which grants the
//! user, and the user SID is in every restricted list.

use std::ffi::c_void;

#[link(name = "advapi32")]
extern "system" {
    fn ImpersonateLoggedOnUser(t: *mut c_void) -> i32;
    fn RevertToSelf() -> i32;
    fn SetSecurityInfo(h: *mut c_void, t: u32, i: u32, o: *mut c_void, g: *mut c_void,
        d: *mut c_void, s: *mut c_void) -> u32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(s: *const u16, v: u32,
        sd: *mut *mut c_void, len: *mut u32) -> i32;
    fn GlobalAlloc(f: u32, n: usize) -> *mut c_void;
    fn GlobalLock(m: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(m: *mut c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn CreateDesktopW(name: *const u16, device: *const u16, devmode: *const c_void, flags: u32,
        access: u32, sa: *const c_void) -> *mut c_void;
    fn CloseDesktop(desk: *mut c_void) -> i32;
    fn GetUserObjectInformationW(obj: *mut c_void, index: i32, buf: *mut c_void, len: u32,
        need: *mut u32) -> i32;
    fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> *mut c_void;
    fn OpenDesktopW(name: *const u16, flags: u32, inherit: i32, access: u32) -> *mut c_void;
    fn SetThreadDesktop(desk: *mut c_void) -> i32;
    fn SwitchDesktop(desk: *mut c_void) -> i32;
    fn FindWindowW(class: *const u16, title: *const u16) -> *mut c_void;
    fn EnumDesktopWindows(desk: *mut c_void, cb: usize, lp: isize) -> i32;
    fn GetClassNameW(win: *mut c_void, buf: *mut u16, len: i32) -> i32;
    fn PostMessageW(win: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn CreateWindowExW(ex: u32, class: *const u16, title: *const u16, style: u32, x: i32, y: i32,
        w: i32, h: i32, parent: *mut c_void, menu: *mut c_void, inst: *mut c_void,
        param: *mut c_void) -> *mut c_void;
    fn DestroyWindow(win: *mut c_void) -> i32;
    fn IsWindow(win: *mut c_void) -> i32;
    fn SendMessageW(win: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize;
    fn ScreenToClient(win: *mut c_void, pt: *mut Point) -> i32;
    fn SetCapture(win: *mut c_void) -> *mut c_void;
    fn ReleaseCapture() -> i32;
    fn GetCursorPos(pt: *mut Point) -> i32;
    fn GetWindowLongW(win: *mut c_void, idx: i32) -> i32;
    fn IsZoomed(win: *mut c_void) -> i32;
    fn RegisterClassW(c: *const WndClass) -> u16;
    fn DefWindowProcW(win: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize;
    fn ShowWindow(win: *mut c_void, cmd: i32) -> i32;
    fn SetWindowPos(win: *mut c_void, after: *mut c_void, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn GetClientRect(win: *mut c_void, r: *mut Rect) -> i32;
    fn GetWindowRect(win: *mut c_void, r: *mut Rect) -> i32;
    fn ClientToScreen(win: *mut c_void, pt: *mut Point) -> i32;
    fn AdjustWindowRectEx(r: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetDC(win: *mut c_void) -> *mut c_void;
    fn ReleaseDC(win: *mut c_void, dc: *mut c_void) -> i32;
    fn PeekMessageW(msg: *mut Msg, win: *mut c_void, lo: u32, hi: u32, remove: u32) -> i32;
    fn GetWindowThreadProcessId(win: *mut c_void, pid: *mut u32) -> u32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn OpenClipboard(owner: *mut c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(format: u32) -> *mut c_void;
    fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn GetClipboardOwner() -> *mut c_void;
    fn PrintWindow(win: *mut c_void, dc: *mut c_void, flags: u32) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmRegisterThumbnail(dst: *mut c_void, src: *mut c_void, out: *mut *mut c_void) -> i32;
    fn DwmUpdateThumbnailProperties(thumb: *mut c_void, props: *const ThumbProps) -> i32;
    fn DwmUnregisterThumbnail(thumb: *mut c_void) -> i32;
    fn DwmGetWindowAttribute(win: *mut c_void, attr: u32, out: *mut c_void, len: u32) -> i32;
}

/// `DWM_TNP_*` flags and the thumbnail property block. The compositor draws the
/// source window straight into the destination window, so no pixel ever crosses
/// a desktop boundary and there is nothing to copy per frame.
const TNP_RECTDESTINATION: u32 = 0x1;
const TNP_RECTSOURCE: u32 = 0x2;
const TNP_OPACITY: u32 = 0x4;
const TNP_VISIBLE: u32 = 0x8;
const TNP_SOURCECLIENTAREAONLY: u32 = 0x10;
/// `DWMWA_EXTENDED_FRAME_BOUNDS`: where the window's visible frame actually is.
/// `GetWindowRect` reports the *invisible* resize border too, so a crop built on
/// it keeps a strip of the worker's own title bar inside the proxy.
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;

#[repr(C)]
struct ThumbProps {
    flags: u32,
    dst: Rect,
    src: Rect,
    opacity: u8,
    visible: i32,
    client_only: i32,
}

#[link(name = "gdi32")]
extern "system" {
    fn BitBlt(dst: *mut c_void, x: i32, y: i32, w: i32, h: i32, src: *mut c_void, sx: i32, sy: i32,
        rop: u32) -> i32;
}


extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(h: *mut c_void, n: *const u8) -> *mut c_void;
    fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
    fn SetProcessDPIAware() -> i32;
    fn GetCurrentThreadId() -> u32;
    fn GetThreadDesktop(tid: u32) -> *mut c_void;
    fn GetProcessWindowStation() -> *mut c_void;
}

/// `UOI_NAME` for [`name_of`].
pub const UOI_NAME: i32 = 2;
/// `DESKTOP_ALL_ACCESS`: the broker creates with everything so the handle keeps
/// working for `SwitchDesktop` after the worker is gone.
pub const DESKTOP_ALL: u32 = 0x000F_01FF;
/// `DESKTOP_SWITCHDESKTOP | READ_CONTROL`: what the input desktop is opened with.
pub const SWITCH_RIGHTS: u32 = 0x0100 | 0x0002_0000;
/// The message the broker posts into a worker window (`WM_APP + 1`).
pub const WM_POSTED: u32 = 0x8000 + 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Absolute DACL + Low label for a new desktop. The default DACL a Medium
/// broker token produces is enough for a Medium child; a Low restricted child
/// needs the label at least as low as its own token *and* a restricted SID that
/// the open can satisfy (`S-1-5-12`, in every restricted list).
const SDDL: &str = "D:(A;;0xF01FF;;;WD)(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;0xF01FF;;;S-1-5-12)S:(ML;;NW;;;LW)";

/// Create a desktop, with the token the worker will run under impersonated so the
/// object is created at Low integrity (a Medium object would deny the write-up).
pub fn create(name: &str, token: *mut c_void) -> Result<*mut c_void, String> {
    let sd_text = wide(SDDL);
    let mut sd: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sd_text.as_ptr(), 1, &mut sd, &mut len) } == 0 {
        return Err(format!("SDDL: {}", std::io::Error::last_os_error()));
    }
    // Layout of SECURITY_DESCRIPTOR on x64: rev, sbz1, control, owner, group, sacl, dacl.
    #[repr(C)]
    struct Sd { rev: u8, sbz: u8, ctl: u16, owner: usize, group: usize, sacl: usize, dacl: usize }
    let sdp = sd as *const Sd;
    let mut sa = [std::ptr::null_mut::<c_void>(); 3]; // SECURITY_ATTRIBUTES {len, sd, inherit}
    sa[0] = std::mem::size_of::<[usize; 3]>() as *mut c_void;
    sa[1] = sd;
    let w = wide(name);
    let impersonated = !token.is_null() && unsafe { ImpersonateLoggedOnUser(token) } != 0;
    let desk = unsafe {
        CreateDesktopW(w.as_ptr(), std::ptr::null(), std::ptr::null(), 0, DESKTOP_ALL,
            sa.as_ptr() as *const c_void)
    };
    if impersonated { unsafe { RevertToSelf() }; }
    let err = std::io::Error::last_os_error();
    if desk.is_null() {
        unsafe { LocalFreeSd(sd) };
        return Err(format!("CreateDesktop({name}): {err}"));
    }
    // The SACL in a create is only applied when the caller may write SACLs; do it
    // again afterwards so the label sticks either way (ignored when it fails).
    unsafe {
        SetSecurityInfo(desk, 1 /*SE_WINDOW_OBJECT*/, 0x2 /*SACL*/, std::ptr::null_mut(),
            std::ptr::null_mut(), std::ptr::null_mut(), (*sdp).sacl as *mut c_void);
        LocalFreeSd(sd);
    }
    Ok(desk)
}

unsafe fn LocalFreeSd(sd: *mut c_void) {
    extern "system" { fn LocalFree(p: *mut c_void) -> *mut c_void; }
    LocalFree(sd);
}

/// The object name (`UOI_NAME`) of a desktop or window station.
pub fn name_of(obj: *mut c_void) -> Option<String> {
    let mut buf = [0u16; 128];
    let mut need = 0u32;
    let ok = unsafe {
        GetUserObjectInformationW(obj, UOI_NAME, buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 2) as u32, &mut need)
    };
    if ok == 0 || need == 0 {
        return None;
    }
    let units = ((need as usize) / 2).min(buf.len());
    let text = String::from_utf16_lossy(&buf[..units]);
    Some(text.trim_end_matches('\0').to_string())
}

/// The desktop the user currently sees (`Default`, or the worker's while a run
/// holds the switch).
pub fn input() -> Option<*mut c_void> {
    let desk = unsafe { OpenInputDesktop(0, 0, SWITCH_RIGHTS) };
    if desk.is_null() { None } else { Some(desk) }
}

/// Bind the calling thread to the desktop. One-way and permanent per thread.
pub fn bind(desk: *mut c_void) -> bool {
    let r = unsafe { SetThreadDesktop(desk) };
    if r == 0 { eprintln!("[gui] SetThreadDesktop err={}", std::io::Error::last_os_error()); }
    r != 0
}

/// Open a desktop by name in the broker's station (used to heal a session that
/// a killed run left on a dead private desktop).
pub fn open_by_name(name: &str) -> Option<*mut c_void> {
    let w = wide(name);
    let desk = unsafe { OpenDesktopW(w.as_ptr(), 0, 0, DESKTOP_ALL) };
    if desk.is_null() {
        eprintln!("[gui] OpenDesktopW({name}) err={}", std::io::Error::last_os_error());
        None
    } else {
        Some(desk)
    }
}

pub fn switch_to(desk: *mut c_void) -> Result<(), String> {
    if unsafe { SwitchDesktop(desk) } == 0 {
        return Err(format!("SwitchDesktop: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Bind this thread to `desk` and wait up to `ms` for a window of `class`, then
/// post [`WM_POSTED`] into it. Returns the window (the caller logs it).
///
/// The bind is one-way and permanent for the thread, so the caller has to spend a
/// dedicated thread on it.
pub fn post_when_found(desk: *mut c_void, class: &str, ms: u64) -> Option<*mut c_void> {
    let t0 = std::time::Instant::now();
    if unsafe { SetThreadDesktop(desk) } == 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("[gui] SetThreadDesktop: {err}");
        return None;
    }
    let class_w = wide(class);
    let until = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    loop {
        let win = unsafe { FindWindowW(class_w.as_ptr(), std::ptr::null()) };
        if !win.is_null() {
            unsafe { PostMessageW(win, WM_POSTED, 1, 2) };
            eprintln!("[gui] find took {:?}", t0.elapsed());
            return Some(win);
        }
        if std::time::Instant::now() >= until {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

pub fn close(desk: *mut c_void) {
    if !desk.is_null() {
        unsafe { CloseDesktop(desk) };
    }
}

/// `CF_UNICODETEXT`.
const CF_TEXT: u32 = 13;

/// The clipboard as text, on the calling thread's desktop. Both desktops of a
/// station have their own clipboard: that is exactly why this has to be relayed.
/// `NtUserGetClipboardData` straight out of win32u.
///
/// `user32!GetClipboardData` jumps through a win32u stub that turned out to be
/// unmapped in this process after a worker spawn; the export is resolved from the
/// module base instead of the import table.
unsafe fn get_clip_data(fmt: u32) -> *mut c_void {
    let hm = GetModuleHandleW(wide("win32u.dll").as_ptr());
    if hm.is_null() {
        return GetClipboardData(fmt);
    }
    let p = GetProcAddress(hm, b"NtUserGetClipboardData\0".as_ptr());
    if p.is_null() {
        return GetClipboardData(fmt);
    }
    let f: unsafe extern "system" fn(u32, *mut *mut c_void) -> *mut c_void = std::mem::transmute(p);
    let mut out: *mut c_void = std::ptr::null_mut();
    let r = f(fmt, &mut out);
    if out.is_null() { r } else { out }
}

pub fn clip_text() -> Option<String> {
    let tr = std::env::var("SBX_TRACE_CLIP").is_ok();
    unsafe {
        if tr { eprintln!("[clip] open"); }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        if tr { eprintln!("[clip] avail"); }
        if IsClipboardFormatAvailable(CF_TEXT) == 0 {
            CloseClipboard();
            return None;
        }
        if tr { eprintln!("[clip] getdata"); }
        if tr {
            let own = GetClipboardOwner();
            let mut opid = 0u32;
            let mut cn = [0u16; 96];
            let cl = if own.is_null() { 0 } else { GetClassNameW(own, cn.as_mut_ptr(), 96) };
            if !own.is_null() { GetWindowThreadProcessId(own, &mut opid); }
            eprintln!("[clip] owner={own:p} pid={opid} me={} class={}", std::process::id(), String::from_utf16_lossy(&cn[..cl.max(0) as usize]));
        }
        let mem = get_clip_data(CF_TEXT);
        if tr { eprintln!("[clip] mem={mem:p}"); }
        if mem.is_null() {
            CloseClipboard();
            return None;
        }
        let p = GlobalLock(mem) as *const u16;
        let mut v = Vec::new();
        let mut q = p;
        while !q.is_null() && *q != 0 && v.len() < 32_768 {
            v.push(*q);
            q = q.add(1);
        }
        GlobalUnlock(mem);
        CloseClipboard();
        Some(String::from_utf16_lossy(&v))
    }
}

/// Replace the clipboard text on the calling thread's desktop.
pub fn clip_set(text: &str) -> bool {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        let w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        EmptyClipboard();
        let mem = GlobalAlloc(0x0042 /*GMEM_MOVEABLE|GMEM_ZEROINIT*/, w.len() * 2);
        if mem.is_null() {
            CloseClipboard();
            return false;
        }
        let dst = GlobalLock(mem);
        std::ptr::copy_nonoverlapping(w.as_ptr(), dst as *mut u16, w.len());
        GlobalUnlock(mem);
        SetClipboardData(CF_TEXT, mem);
        CloseClipboard();
        true
    }
}

// ---------------------------------------------------------------- proxy window

/// Class of the proxy window the broker keeps on `Default`.
pub const PROXY_CLASS: &str = "sbxproxy";
/// The worker window the proxy forwards to (0 until the mirror found it).
pub static FORWARD_TO: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Frames copied so far; the exit path reports it.
pub static FRAMES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `SBX_GUI_TRACE=1` turns on the window-side breadcrumbs (`[gui] …`). The
/// per-message line is unusably loud without it, and the frame counter prints
/// only on its own cadence.
struct WndTrace;
impl WndTrace {
    fn on() -> bool { trace_on() }
}

/// Whether the GUI breadcrumbs are on (`SBX_GUI_TRACE=1`). The session's own
/// loop uses this too, so one switch covers both sides.
pub fn trace_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("SBX_GUI_TRACE").is_ok())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect { left: i32, top: i32, right: i32, bottom: i32 }
#[repr(C)]
#[derive(Clone, Copy)]
struct Point { x: i32, y: i32 }

/// `MAKELPARAM` for a signed point.
fn pack(x: i32, y: i32) -> isize {
    ((y & 0xffff) << 16 | (x & 0xffff)) as u32 as i32 as isize
}

/// Take per-monitor-v2 DPI awareness.
///
/// `DwmUpdateThumbnailProperties` measures its rectangles in physical pixels
/// while a DPI-unaware process sees virtualised ones, so on a scaled monitor the
/// thumbnail would land in a corner at 2/3 scale. Must run before the first
/// window exists: changing awareness later only affects windows created after.
pub fn become_dpi_aware() {
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0 {
            return;
        }
        // Pre-1809 fallback; the scaled-monitor behaviour is worse but correct
        // enough on a 100% display.
        SetProcessDPIAware();
    }
}

/// `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` (handles use -4, -3, -2).
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

/// `WS_POPUP`: the proxy brings no frame of its own. The worker's own title bar
/// is composited by the thumbnail, so exactly one title bar exists — the real
/// one, with the real buttons; its clicks are translated back to non-client
/// messages for the worker.
const PROXY_STYLE: u32 = 0x8000_0000;
#[repr(C)]
struct WndClass { style: u32, proc_: usize, extra: i32, extra_w: i32, inst: *mut c_void,
    icon: *mut c_void, cursor: *mut c_void, br: *mut c_void, menu: *const u16, name: *const u16 }
#[repr(C)]
struct Msg { hwnd: *mut c_void, msg: u32, w: usize, l: isize, time: u32, pt: [i32; 2] }

/// Live move/resize state.
///
/// The proxy has no frame of its own: the worker's title bar and resize borders
/// are pixels composited by DWM, not windows of this process. `DefWindowProc`'s
/// own caption/resize loops follow a capture the worker would have to own, and
/// that capture does not reach across the desktop, so the proxy runs both loops
/// itself and never forwards `HTCAPTION` or the border hit codes.
struct Gesture {
    /// `0` idle, `1` moving, `2` resizing.
    kind: u8,
    /// Hit code of a resize (`HTLEFT`…`HTBOTTOMRIGHT`).
    hit: i32,
    /// Cursor position at the grab, screen coordinates.
    from: Point,
    /// The proxy's own rectangle at the grab: moves drive it.
    win: Rect,
    /// The worker's rectangle at the grab: resizes drive that.
    src: Rect,
}
static mut GESTURE: Gesture = Gesture {
    kind: 0, hit: 0,
    from: Point { x: 0, y: 0 },
    win: Rect { left: 0, top: 0, right: 0, bottom: 0 },
    src: Rect { left: 0, top: 0, right: 0, bottom: 0 },
};

/// Whether a move/resize gesture is running; the tick keeps its hands off while
/// it is, because both loops would otherwise fight over the same window.
pub fn gesturing() -> bool {
    unsafe { GESTURE.kind != 0 }
}

/// Resize border, in pixels, of the frameless proxy.
const EDGE: i32 = 6;
const MIN_W: i32 = 160;
const MIN_H: i32 = 120;
const WS_THICKFRAME: i32 = 0x0004_0000;

/// The worker's non-client offset: where its client area sits inside its own
/// window, in pixels. The proxy's client origin is the worker's window origin, so
/// anything above/left of this is non-client and belongs to the caption.
unsafe fn nonclient_offset(fwd: *mut c_void) -> Point {
    let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    let mut org = Point { x: 0, y: 0 };
    if GetWindowRect(fwd, &mut wr) == 0 || ClientToScreen(fwd, &mut org) == 0 {
        return Point { x: 0, y: 0 };
    }
    Point { x: org.x - wr.left, y: org.y - wr.top }
}

/// Map a proxy-screen point into the worker's own screen coordinates. The two
/// windows live on different desktops at different origins, so handing the proxy
/// coordinates straight to the worker lands the hit test in the wrong place.
unsafe fn to_worker(win: *mut c_void, fwd: *mut c_void, pt: Point) -> Point {
    let mut pr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    GetWindowRect(win, &mut pr);
    GetWindowRect(fwd, &mut wr);
    Point { x: pt.x - pr.left + wr.left, y: pt.y - pr.top + wr.top }
}

/// `HT*` for the proxy's own edges and the worker's caption, computed locally.
///
/// Asking the worker with `SendMessageW(WM_NCHITTEST)` would mean a synchronous
/// round trip across desktops from inside this window procedure; the caption's
/// geometry is known here (`nonclient_offset`), so everything is decided without
/// touching the worker. That also keeps hover feedback instant.
unsafe fn hit_test(win: *mut c_void, fwd: *mut c_void, pt: Point) -> i32 {
    let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    GetWindowRect(win, &mut r);
    let (l, rr) = (pt.x < r.left + EDGE, pt.x >= r.right - EDGE);
    let (t, b) = (pt.y < r.top + EDGE, pt.y >= r.bottom - EDGE);
    match (l, rr, t, b) {
        (true, _, true, _) => return 13,  // HTTOPLEFT
        (_, true, true, _) => return 14,  // HTTOPRIGHT
        (true, _, _, true) => return 16,  // HTBOTTOMLEFT
        (_, true, _, true) => return 17,  // HTBOTTOMRIGHT
        (true, _, _, _) => return 10,     // HTLEFT
        (_, true, _, _) => return 11,     // HTRIGHT
        (_, _, true, _) => return 12,     // HTTOP
        (_, _, _, true) => return 15,     // HTBOTTOM
        _ => {}
    }
    if fwd.is_null() {
        return 1;
    }
    let off = nonclient_offset(fwd);
    if pt.y - r.top >= off.y {
        return 1; // HTCLIENT
    }
    // The caption's buttons sit right-aligned in system metrics order:
    // close, maximise, minimise. Sizing them off the caption height tracks the
    // DPI without another system call.
    let bw = (off.y * 3 / 2).max(16);
    let from_right = r.right - pt.x;
    if from_right < bw { 20 /*HTCLOSE*/ }
    else if from_right < bw * 2 { 9 /*HTMAXBUTTON*/ }
    else if from_right < bw * 3 { 8 /*HTMINBUTTON*/ }
    else { 2 /*HTCAPTION*/ }
}

/// The worker's client origin offset in *proxy* client coordinates. `off` is the
/// worker's own non-client offset and the proxy's client origin is the worker's
/// window origin, so the two coincide.
unsafe fn client_point(pr: Rect, off: Point, pt: Point) -> Point {
    Point { x: pt.x - pr.left - off.x, y: pt.y - pr.top - off.y }
}

unsafe extern "system" fn proxy_proc(win: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    if WndTrace::on() { eprintln!("[gui] proc msg={msg:#x}"); }
    let fwd = FORWARD_TO.load(std::sync::atomic::Ordering::SeqCst) as *mut c_void;

    // A gesture takes every mouse message before the forwarding below it.
    if GESTURE.kind != 0 {
        // `window origin + client point` is the cursor's screen position for a
        // real drag, and the intended one for a synthetic drag that never moves
        // the pointer. `GetCursorPos` only knows the real one, which is on
        // whatever monitor the user left it.
        // `WM_MOUSEMOVE` packs two 16-bit values; proxy/synthetic senders leave
        // junk in the upper half of the 64-bit LPARAM, so a message with any of it
        // set is a sample that must not be used as a position.
        if (lp as u64) >> 32 != 0 {
            return 0;
        }
        let mut c = Point { x: (lp as u32 & 0xffff) as i16 as i32,
                            y: ((lp as u32 >> 16) & 0xffff) as i16 as i32 };
        unsafe {
            let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            GetWindowRect(win, &mut wr);
            c.x += wr.left;
            c.y += wr.top;
        }
        let (dx, dy) = (c.x - GESTURE.from.x, c.y - GESTURE.from.y);
        if WndTrace::on() {
            eprintln!("[gui] lp=({},{}) raw={lp:#x}", (lp as u32 & 0xffff) as i16, ((lp as u32 >> 16) & 0xffff) as i16);
            eprintln!("[gui] gest kind={} cur=({},{}) from=({},{}) d=({dx},{dy}) at=({},{})",
                GESTURE.kind, c.x, c.y, GESTURE.from.x, GESTURE.from.y,
                GESTURE.win.left, GESTURE.win.top);
        }
        match msg {
            0x0200 /*WM_MOUSEMOVE*/ => {
                if GESTURE.kind == 1 {
                    if WndTrace::on() {
                        let mut real = Point { x: 0, y: 0 };
                        unsafe { GetCursorPos(&mut real) };
                        eprintln!("[gui] move d=({dx},{dy}) real=({},{})", real.x, real.y);
                    }
                    let (x, y) = (GESTURE.win.left + dx, GESTURE.win.top + dy);
                    unsafe {
                        SetWindowPos(win, std::ptr::null_mut(), x, y, 0, 0,
                            0x0001 /*NOSIZE*/ | 0x0010 /*NOACTIVATE*/ | 0x0004 /*NOZORDER*/);
                        SetWindowPos(fwd, std::ptr::null_mut(), x, y, 0, 0,
                            0x0001 /*NOSIZE*/ | 0x0010 /*NOACTIVATE*/ | 0x0004 /*NOZORDER*/);
                    }
                } else {
                    // Resize the worker, not the proxy: the tick sizes the proxy
                    // from the worker window every frame, so one source of truth.
                    let (mut l, mut t) = (GESTURE.src.left, GESTURE.src.top);
                    let (mut r, mut b) = (GESTURE.src.right, GESTURE.src.bottom);
                    if matches!(GESTURE.hit, 10 | 13 | 16) { l += dx; }
                    if matches!(GESTURE.hit, 11 | 14 | 17) { r += dx; }
                    if matches!(GESTURE.hit, 12 | 13 | 14) { t += dy; }
                    if matches!(GESTURE.hit, 15 | 16 | 17) { b += dy; }
                    let (l, r) = if r - l < MIN_W { (l, l + MIN_W) } else { (l, r) };
                    let (t, b) = if b - t < MIN_H { (t, t + MIN_H) } else { (t, b) };
                    unsafe {
                        SetWindowPos(fwd, std::ptr::null_mut(), l, t, r - l, b - t,
                            0x0010 /*NOACTIVATE*/ | 0x0004 /*NOZORDER*/);
                    }
                }
                0
            }
            0x0202 /*WM_LBUTTONUP*/ => {
                GESTURE.kind = 0;
                unsafe { ReleaseCapture() };
                0
            }
            _ => unsafe { DefWindowProcW(win, msg, wp, lp) },
        }
    } else {
        match msg {
            // Edges, caption and its buttons are decided here; the answer is
            // only used for the cursor and for the press handling below.
            0x0084 /*WM_NCHITTEST*/ => {
                let pt = Point { x: (lp as u32 & 0xffff) as i16 as i32,
                                 y: ((lp as u32 >> 16) & 0xffff) as i16 as i32 };
                unsafe { hit_test(win, fwd, pt) as isize }
            }
            0x0200 /*MOUSEMOVE*/ | 0x0201 /*LBUTTONDOWN*/ | 0x0202 /*LBUTTONUP*/
            | 0x0203 /*DBLCLK*/ => {
                if fwd.is_null() {
                    return 0;
                }
                let mut pt = Point { x: (lp as u32 & 0xffff) as i16 as i32,
                                     y: ((lp as u32 >> 16) & 0xffff) as i16 as i32 };
                unsafe { ClientToScreen(win, &mut pt) };
                let own = unsafe { hit_test(win, fwd, pt) };
                let off = unsafe { nonclient_offset(fwd) };
                let mut pr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                unsafe { GetWindowRect(win, &mut pr) };
                // Borders and caption are ours to drive; the buttons, the client
                // area and the caption's double-click go to the worker.
                let mut start_found = false;
                // 10..=17 are the borders; 8/9/20 are the caption's buttons,
                // which the worker handles itself.
                let edge = (10..=17).contains(&own);
                if msg == 0x0201 && (own == 2 || edge) {
                    let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                    unsafe { GetWindowRect(fwd, &mut wr) };
                    if own == 2 {
                        GESTURE.kind = 1;
                    } else if unsafe { GetWindowLongW(fwd, -16 /*GWL_STYLE*/) } & WS_THICKFRAME != 0 {
                        GESTURE.kind = 2;
                        GESTURE.hit = own;
                    }
                    if GESTURE.kind != 0 {
                        GESTURE.from = pt;
                        GESTURE.src = wr;
                        GESTURE.win = pr;
                        unsafe { SetCapture(win) };
                        start_found = true;
                    }
                }
                if WndTrace::on() && msg != 0x0200 {
                    let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                    unsafe { GetWindowRect(fwd, &mut wr) };
                    eprintln!("[gui] press msg={msg:#x} own={own} gesture={} worker=({},{}) proxy=({},{}) pt=({},{})",
                        GESTURE.kind, wr.left, wr.top, pr.left, pr.top, pt.x, pt.y);
                }
                if start_found {
                    return 0;
                }
                let w = unsafe { to_worker(win, fwd, pt) };
                unsafe {
                    // Caption buttons: issue the system command directly. The
                    // worker's own non-client tracking would also need a mouse
                    // capture that reaches across the desktop.
                    if own == 20 /*HTCLOSE*/ || own == 8 /*HTMINBUTTON*/ || own == 9 /*HTMAXBUTTON*/ {
                        if msg == 0x0201 {
                            const WM_SYSCOMMAND: u32 = 0x0112;
                            let cmd = match own {
                                20 => 0xF060,                              // SC_CLOSE
                                8 => 0xF020,                               // SC_MINIMIZE
                                _ if IsZoomed(fwd) != 0 => 0xF120,         // SC_RESTORE
                                _ => 0xF030,                               // SC_MAXIMIZE
                            };
                            let r = PostMessageW(fwd, WM_SYSCOMMAND, cmd, 0);
                            eprintln!("[gui] syscmd own={own} cmd={cmd:#x} post={r} fwd={fwd:p} err={}",
                                std::io::Error::last_os_error());
                        }
                        return 0;
                    }
                    if own == 1 /*HTCLIENT*/ {
                        let c = unsafe { client_point(pr, off, pt) };
                        PostMessageW(fwd, msg, wp, pack(c.x, c.y));
                    } else if msg != 0x0200 {
                        // WM_MOUSEMOVE 0x200 -> WM_NCMOUSEMOVE 0xA0 is -0x160
                        PostMessageW(fwd, msg - 0x160, own as usize, pack(w.x, w.y));
                    }
                }
                0
            }
            // Keys and characters: the worker's top window takes them.
            0x0100 | 0x0101 | 0x0102 | 0x0104 | 0x0105 | 0x0106 => {
                if !fwd.is_null() {
                    unsafe { PostMessageW(fwd, msg, wp, lp) };
                }
                0
            }
            _ => unsafe { DefWindowProcW(win, msg, wp, lp) },
        }
    }
}


/// Diagnostic: print the first exception that reaches the top of a callback.
pub unsafe extern "system" fn veh(info: *mut u32) -> i32 {
    // EXCEPTION_POINTERS { ExceptionRecord, ContextRecord }
    let rec = *(info as *mut *mut u32);
    let code = *rec;
    let addr = *(rec.add(4) as *mut usize); // ExceptionAddress on x64: +16
    let ctx = *(info as *mut *mut u8).add(1);
    if !ctx.is_null() {
        let rip = *(ctx.add(0xf8) as *const usize);
        let rsp = *(ctx.add(0x98) as *const usize);
        let rax = *(ctx.add(0x78) as *const usize);
        let rcx = *(ctx.add(0x80) as *const usize);
        let rdx = *(ctx.add(0x88) as *const usize);
        let nparams = *(rec.add(6) as *const usize);
        let i0 = *(rec.add(8) as *const usize);
        let i1 = *(rec.add(10) as *const usize);
        eprintln!("[veh] ctx rip={rip:#x} rsp={rsp:#x} rax={rax:#x} rcx={rcx:#x} rdx={rdx:#x} nparams={nparams} info=[{i0:#x},{i1:#x}]");
        let mut words = [0usize; 14];
        for (i, w) in words.iter_mut().enumerate() { *w = *((rsp as *const usize).add(i)); }
        eprintln!("[veh] stack {:x?}", words);
    }
    eprintln!("[veh] code={code:#x} addr={addr:#x}");
    let mut hdr: *mut c_void = std::ptr::null_mut();
    RtlPcToFileHeader(addr as *const c_void, &mut hdr);
    let mut hb = [0u16; 260];
    let hn = if hdr.is_null() { 0 } else { GetModuleFileNameW(hdr, hb.as_mut_ptr(), 260) };
    eprintln!("[veh] pc-header={hdr:p} {} off={:#x}",
        if hn > 0 { String::from_utf16_lossy(&hb[..hn as usize]) } else { String::from("?") },
        addr.wrapping_sub(hdr as usize));
    eprintln!("[veh] proc_ptr={:#x} dwp={:#x}", proxy_proc as usize, DefWindowProcW as usize);
    let mut mods = [std::ptr::null_mut::<c_void>(); 256];
    let mut need = 0u32;
    let me = GetCurrentProcess();
    if EnumProcessModules(me, mods.as_mut_ptr(), (mods.len() * 8) as u32, &mut need) != 0 {
        let n = (need as usize / 8).min(mods.len());
        for i in 0..n {
            let mut base = 0usize;
            let mut sz = 0u32;
            if GetModuleInformation(me, mods[i], &mut base, 8, &mut sz) == 0 { continue; }
            let b = base;
            let e = b + sz as usize;
            if addr >= b && addr < e {
                let mut buf = [0u16; 260];
                let len = GetModuleFileNameW(mods[i], buf.as_mut_ptr(), 260);
                eprintln!("[veh] in {} + {:#x} (size {sz:#x})",
                    String::from_utf16_lossy(&buf[..len as usize]), addr - b);
            }
        }
    }
    {
        let mut mbi = [0usize; 8];
        let r = VirtualQuery(addr as *const c_void, mbi.as_mut_ptr() as *mut c_void, 48);
        eprintln!("[veh] vq={r} base={:#x} allocbase={:#x} prot={:#x} size={:#x} state={:#x} prot2={:#x} type={:#x}",
            mbi[0], mbi[1], mbi[2] & 0xffff_ffff, mbi[3], mbi[4] & 0xffff_ffff, mbi[4] >> 32, mbi[5]);
        let cand = addr & !0xffffusize;
        let mut mb = [0usize; 8];
        VirtualQuery(cand as *const c_void, mb.as_mut_ptr() as *mut c_void, 48);
        let mut nb = [0u16; 260];
        let nc = GetMappedFileNameW(GetCurrentProcess(), cand as *const c_void, nb.as_mut_ptr(), 260);
        { let mut a = 0x10000usize; let mut hit = String::new();
          while a < 0x7fff_ffff_f000usize {
            let mut m = [0usize; 8];
            if VirtualQuery(a as *const c_void, m.as_mut_ptr() as *mut c_void, 48) == 0 { break; }
            let st = m[4] & 0xffff_ffff; let ty = m[5]; let sz = m[3];
            if ty == 0x1000000 && (st == 0x1000 || st == 0x2000) {
              let b = m[0]; let e = b + sz;
              if addr >= b.saturating_sub(0x100000) && addr < e + 0x100000 {
                let mut nb = [0u16; 260];
                let n = GetMappedFileNameW(GetCurrentProcess(), b as *const c_void, nb.as_mut_ptr(), 260);
                hit.push_str(&format!("
  img {b:#x}+{sz:#x} {}{}", if n>0 { String::from_utf16_lossy(&nb[..n as usize]) } else { "?".into() }, if addr >= b && addr < e { " <== CONTAINS" } else { "" }));
              }
            }
            if sz == 0 { break; } a = m[0] + sz;
          }
          let mut all = String::new();
          let mut a2 = 0x10000usize; let mut k = 0;
          while a2 < 0x7fff_ffff_f000usize && k < 400 {
            let mut m = [0usize; 8];
            if VirtualQuery(a2 as *const c_void, m.as_mut_ptr() as *mut c_void, 48) == 0 { break; }
            let st = m[4] & 0xffff_ffff; let ty = m[5]; let sz = m[3];
            if ty == 0x1000000 && sz > 0 && (st == 0x1000 || st == 0x2000) {
              let b = m[0];
              let mut nb = [0u16; 260];
              let n = GetMappedFileNameW(GetCurrentProcess(), b as *const c_void, nb.as_mut_ptr(), 260);
              let nm = if n > 0 { String::from_utf16_lossy(&nb[..n as usize]) } else { "?".into() };
              let nm = nm.rsplit('\\').next().unwrap_or("?").to_string();
              all.push_str(&format!(" {b:x}:{sz:x}:{nm}"));
              k += 1;
            }
            if sz == 0 { break; } a2 = m[0] + sz;
          }
          eprintln!("[veh] images near:{hit}");
          eprintln!("[veh] allmods:{all}"); }
        eprintln!("[veh] cand={cand:#x} vqbase={:#x} state={:#x} type={:#x} name={}", mb[0], mb[4] & 0xffff_ffff, mb[5], if nc > 0 { String::from_utf16_lossy(&nb[..nc as usize]) } else { "?".into() });
        let nn = GetMappedFileNameW(GetCurrentProcess(), addr as *const c_void, nb.as_mut_ptr(), 260);
        if nn > 0 { eprintln!("[veh] mapped={}", String::from_utf16_lossy(&nb[..nn as usize])); }
    }
    {
        let hm = GetModuleHandleW(wide("win32u.dll").as_ptr());
        eprintln!("[veh] win32u_base={hm:p} base+0x5a20={:#x} addr={addr:#x} delta={:#x}",
            hm as usize + 0x5a20, (addr as isize) - (hm as isize + 0x5a20));
    }
    let mut bytes = [0u8; 8];
    std::ptr::copy_nonoverlapping(addr as *const u8, bytes.as_mut_ptr(), 8);
    eprintln!("[veh] bytes {:02x?}", bytes);
    let mut frames = [0usize; 24];
    let n = RtlCaptureStackBackTrace(0, 24, frames.as_mut_ptr(), std::ptr::null_mut());
    for i in 0..n as usize {
        let a = frames[i];
        let mut m: *mut c_void = std::ptr::null_mut();
        GetModuleHandleExW(6, a as *const u16, &mut m);
        let mut buf = [0u16; 260];
        let nn = if m.is_null() { 0 } else { GetModuleFileNameW(m, buf.as_mut_ptr(), 260) };
        let name = if nn > 0 { String::from_utf16_lossy(&buf[..nn as usize]) } else { String::from("?") };
        eprintln!("[veh] #{i} {name}+{:#x}", a.wrapping_sub(m as usize));
    }
    0 /* continue */
}

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(first: u32, h: usize) -> *mut c_void;
    fn GetModuleFileNameW(m: *mut c_void, buf: *mut u16, len: u32) -> u32;
    fn GetModuleHandleExW(flags: u32, addr: *const u16, out: *mut *mut c_void) -> i32;
    fn RtlCaptureStackBackTrace(skip: u32, depth: u32, frames: *mut usize, hash: *mut u32) -> u16;
    fn RtlPcToFileHeader(pc: *const c_void, base: *mut *mut c_void) -> *mut c_void;
    fn VirtualQuery(addr: *const c_void, out: *mut c_void, len: usize) -> usize;
    fn GetCurrentProcess() -> *mut c_void;
    fn EnumProcessModules(p: *mut c_void, mods: *mut *mut c_void, len: u32, need: *mut u32) -> i32;
    fn GetModuleInformation(p: *mut c_void, m: *mut c_void, base: *mut usize, len: u32, size: *mut u32) -> i32;
    fn GetMappedFileNameW(p: *mut c_void, a: *const c_void, b: *mut u16, n: u32) -> u32;
}

#[link(name = "psapi")]
extern "system" {}

/// Create the proxy window on the calling thread's desktop (`Default`).
pub fn create_proxy() -> Option<*mut c_void> {
    eprintln!("[gui] proxy: enter");
    if std::env::var("SBX_VEH").is_ok() {
        unsafe { AddVectoredExceptionHandler(1, veh as usize) };
    }
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
    unsafe {
        let t = GetCurrentThreadId();
        let d = GetThreadDesktop(t);
        let w = GetProcessWindowStation();
        eprintln!("[gui] ctx tid={t} desk={:p}({:?}) winsta={:p}({:?})", d, name_of(d), w, name_of(w));
    }
    let class = wide(PROXY_CLASS);
    let wc = WndClass { style: 0, proc_: if std::env::var("SBX_RAWPROC").is_ok() { DefWindowProcW as usize } else { proxy_proc as usize }, extra: 0, extra_w: 0, inst,
        icon: std::ptr::null_mut(), cursor: std::ptr::null_mut(), br: std::ptr::null_mut(),
        menu: std::ptr::null(), name: class.as_ptr() };
    let a = unsafe { RegisterClassW(&wc) };
    eprintln!("[gui] proxy: reg={a}");
    let title = wide("sandbox");
    if std::env::var("SBX_PROXY_STATIC").is_ok() {
        let st = wide("STATIC");
        let probe = unsafe {
            CreateWindowExW(0, st.as_ptr(), st.as_ptr(), 0x00CF_0000 /*OVERLAPPEDWINDOW*/,
                10, 10, 100, 100, std::ptr::null_mut(), std::ptr::null_mut(), inst, std::ptr::null_mut())
        };
        eprintln!("[gui] static window {probe:p} err={}", std::io::Error::last_os_error());
    }
    let win = unsafe {
        CreateWindowExW(0, class.as_ptr(), title.as_ptr(), PROXY_STYLE, 120, 120, 420, 320,
            std::ptr::null_mut(), std::ptr::null_mut(), inst, std::ptr::null_mut())
    };
    if win.is_null() {
        eprintln!("[gui] proxy: {}", std::io::Error::last_os_error());
        return None;
    }
    eprintln!("[gui] proxy: created {win:p}");
    unsafe { ShowWindow(win, 1) };
    eprintln!("[gui] proxy: shown");
    Some(win)
}

/// Pump the proxy's messages; called from the broker's wait loop.
pub fn pump() {
    let mut msg: Msg = unsafe { std::mem::zeroed() };
    unsafe {
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 1) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Mirror the worker window into `proxy` until `run` drops: find the window on
/// the worker desktop, follow its size, blit it, and point the input path at it.
/// The window the worker opened, found on `desk` without binding this thread:
/// `EnumDesktopWindows` takes the desktop handle, so the per-thread desktop
/// problem (`SetThreadDesktop` answered ERROR_INVALID_HANDLE here, and opening
/// the desktop by name from this thread answered ERROR_FILE_NOT_FOUND) drops out
/// entirely. `GetDC`/`BitBlt` then work on the foreign window because GDI DCs are
/// not desktop-scoped.
struct FindSlot { class: String, win: *mut c_void }

unsafe extern "system" fn find_by_class(win: *mut c_void, lp: isize) -> i32 {
    let slot = &mut *(lp as *mut FindSlot);
    let mut buf = [0u16; 128];
    let n = GetClassNameW(win, buf.as_mut_ptr(), buf.len() as i32);
    if n > 0 && String::from_utf16_lossy(&buf[..n as usize]) == slot.class {
        slot.win = win;
        return 0;
    }
    1
}

/// One mirror tick, driven by the broker's main thread (the same thread that
/// created the proxy window and that pumps it). Running the enumeration on a
/// second thread answered ERROR_INVALID_HANDLE for the desktop handle there,
/// while the creating thread enumerates it fine — so the loop lives here.
pub struct Mirror {
    pub desk: *mut c_void,
    pub class: String,
    pub proxy: *mut c_void,
    pub src: *mut c_void,
    /// `DwmRegisterThumbnail` handle; null once registration failed (the
    /// `PrintWindow` path is used then).
    pub thumb: *mut c_void,
    /// Size already presented. `SetWindowPos` and a thumbnail update both cost a
    /// recomposite, so they only run when the worker actually changed size.
    sized: Option<(i32, i32)>,
}

impl Mirror {
    pub fn new(desk: *mut c_void, class: &str, proxy: *mut c_void) -> Self {
        Mirror { desk, class: class.to_string(), proxy, src: std::ptr::null_mut(), thumb: std::ptr::null_mut(), sized: None }
    }

    /// Find the worker window if needed, follow its size and blit one frame.
    /// Returns whether a frame was copied.
    pub fn tick(&mut self) -> bool {
        if WndTrace::on() { eprintln!("[gui] tick"); }
        if self.src.is_null() {
            let mut slot = FindSlot { class: self.class.clone(), win: std::ptr::null_mut() };
            if WndTrace::on() { eprintln!("[gui] tick desk={:p} class={}", self.desk, self.class); }
            let n = unsafe { EnumDesktopWindows(self.desk, find_by_class as usize, &mut slot as *mut _ as isize) };
            let e = std::io::Error::last_os_error();
            self.src = slot.win;
            if let Ok(p) = std::env::var("SBX_TRACE_FIND") {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                    let _ = writeln!(f, "desk={:p} n={n} win={:p} err={e}", self.desk, self.src);
                }
            }
            if self.src.is_null() {
                return false;
            }
            FORWARD_TO.store(self.src as usize, std::sync::atomic::Ordering::SeqCst);
            unsafe { ShowWindow(self.proxy, 5 /*SW_SHOW*/) };
        }
        // The proxy is frameless and mirrors the *whole* worker window, its title
        // bar included, so it has to be exactly as big as that window.
        let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        if WndTrace::on() { eprintln!("[gui] step windowrect"); }
        if unsafe { GetWindowRect(self.src, &mut r) } == 0
            || r.right - r.left <= 0 || r.bottom - r.top <= 0
        {
            if unsafe { IsWindow(self.src) } == 0 {
                // The worker window is gone: drop the thumbnail (it would keep a
                // dangling handle) and hide the proxy, so no stale frame is left
                // behind on the user's desktop.
                self.release();
                unsafe { ShowWindow(self.proxy, 0 /*SW_HIDE*/) };
            }
            return false;
        }
        let size = (r.right - r.left, r.bottom - r.top);
        if gesturing() {
            // The gesture loop owns the geometry right now; a size write here
            // would land between two of its mouse messages.
            return true;
        }
        if self.sized != Some(size) {
            unsafe {
                SetWindowPos(self.proxy, std::ptr::null_mut(), 0, 0, size.0, size.1,
                    0x0002 | 0x0004);
            }
            self.sized = Some(size);
        }
        // Keep the worker window on the proxy's origin. Its own non-client code
        // tracks the pointer in screen coordinates, which only line up when both
        // windows sit in the same place.
        {
            let mut pr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            unsafe { GetWindowRect(self.proxy, &mut pr); GetWindowRect(self.src, &mut wr) };
            if pr.left != wr.left || pr.top != wr.top {
                unsafe {
                    SetWindowPos(self.src, std::ptr::null_mut(), pr.left, pr.top, 0, 0,
                        0x0001 /*NOSIZE*/ | 0x0004 /*NOZORDER*/ | 0x0010 /*NOACTIVATE*/);
                }
            }
        }
        unsafe { self.paint(r) }
    }

    /// Present one frame. The compositor copies the source window, so no pixel
    /// crosses a desktop boundary. `GetDC` on a window of another desktop answers
    /// a DC whose `BitBlt` fails with `ERROR_INVALID_HANDLE`, so the DC fallback
    /// goes `PrintWindow` first and `BitBlt` last.
    unsafe fn paint(&mut self, r: Rect) -> bool {
        if self.thumb.is_null() {
            let hr = DwmRegisterThumbnail(self.proxy, self.src, &mut self.thumb);
            if hr != 0 {
                if WndTrace::on() { eprintln!("[gui] thumb register hr={hr:#x} src={:p} proxy={:p}", self.src, self.proxy); }
                self.thumb = std::ptr::null_mut();
                return self.paint_fallback(r);
            }
            if WndTrace::on() { eprintln!("[gui] thumb={:p}", self.thumb); }
        }
        let mut cr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(self.proxy, &mut cr);
        // Frameless proxy: its client area *is* the whole proxy, and the source
        // rectangle is the worker's whole window, so both rects are the same
        // size and start at zero. No crop, and the one title bar on screen is
        // the worker's own.
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        if WndTrace::on() {
            let mut pr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            let mut pc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            GetWindowRect(self.proxy, &mut pr);
            GetClientRect(self.proxy, &mut pc);
            eprintln!("[gui] geom src={w}x{h} at ({},{}) proxywin={}x{} proxyclient={}x{}",
                r.left, r.top, pr.right - pr.left, pr.bottom - pr.top, pc.right, pc.bottom);
        }
        let props = ThumbProps {
            flags: TNP_RECTDESTINATION | TNP_RECTSOURCE | TNP_OPACITY | TNP_VISIBLE,
            dst: Rect { left: 0, top: 0, right: w, bottom: h },
            src: Rect { left: 0, top: 0, right: w, bottom: h },
            opacity: 255,
            visible: 1,
            client_only: 0,
        };
        if self.sized == Some((w, h)) && !self.thumb.is_null() { /* props unchanged */ }
        let hr = DwmUpdateThumbnailProperties(self.thumb, &props);
        if hr == 0 {
            let n = FRAMES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n % 40 == 1 { eprintln!("[gui] frames={n} thumb ok"); }
            return true;
        }
        eprintln!("[gui] thumb update hr={hr:#x}");
        DwmUnregisterThumbnail(self.thumb);
        self.thumb = std::ptr::null_mut();
        self.paint_fallback(r)
    }

    unsafe fn paint_fallback(&mut self, r: Rect) -> bool {
        let dst = GetDC(self.proxy);
        if dst.is_null() {
            return false;
        }
        let mut ok = PrintWindow(self.src, dst, 2 /*PW_RENDERFULLCONTENT*/) != 0;
        if !ok && WndTrace::on() { eprintln!("[gui] printwindow err={}", std::io::Error::last_os_error()); }
        if !ok {
            let from = GetDC(self.src);
            if !from.is_null() {
                ok = BitBlt(dst, 0, 0, r.right - r.left, r.bottom - r.top, from, 0, 0, 0x00CC_0020) != 0;
                ReleaseDC(self.src, from);
            }
        }
        ReleaseDC(self.proxy, dst);
        if ok { FRAMES.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
        ok
    }
}

impl Mirror {
    /// Drop the thumbnail and forget the source window, so the next tick looks
    /// for it again. Safe to call twice.
    pub fn release(&mut self) {
        unsafe {
            if !self.thumb.is_null() {
                DwmUnregisterThumbnail(self.thumb);
                self.thumb = std::ptr::null_mut();
            }
        }
        FORWARD_TO.store(0, std::sync::atomic::Ordering::SeqCst);
        self.src = std::ptr::null_mut();
        self.sized = None;
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        self.release();
    }
}

/// Destroy the proxy window (called from the broker's teardown).
pub fn destroy_proxy(win: *mut c_void) {
    unsafe {
        FORWARD_TO.store(0, std::sync::atomic::Ordering::SeqCst);
        DestroyWindow(win);
    }
}
