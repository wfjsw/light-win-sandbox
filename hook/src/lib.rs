//! Injected into every worker. Forwards the calls a lowbox process cannot make
//! for itself to the broker and installs the same DLL into its children.
//!
//! Rule followed throughout: **the hook is not the boundary**. Every stub calls
//! the real API when it is unsure, and the real token keeps being applied.

#![cfg(windows)]
#![allow(clippy::missing_safety_doc)]

mod ipc;

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::sync::Mutex;

type HANDLE = *mut c_void;
type NtStatus = i32;

const STATUS_SUCCESS: NtStatus = 0;
const CREATE_SUSPENDED: u32 = 0x4;
const STARTF_USESTDHANDLES: u32 = 0x100;
#[allow(dead_code)]
const CREATE_NEW_CONSOLE: u32 = 0x10;
/// A reparented child must get a console of its own (its std handles point at
/// the broker's duplicates, and without a console the CRT console setup failed),
/// but `CREATE_NEW_CONSOLE` puts a visible window on the desktop for every child.
/// `CREATE_NO_WINDOW` gives the same private console with the window hidden; the
/// two cannot be combined.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Set only after the handshake succeeded; before that every stub passes through.
static ARMED: AtomicBool = AtomicBool::new(false);
/// `wait_loader` gave up: the worker armed into a loader that never published
/// `Peb.Ldr`. Set by `SbxInit`, and every hit line carries it from then on, so a
/// worker armed into a half-initialised loader is visible in the trace.
static LOADER_LATE: AtomicBool = AtomicBool::new(false);
static IN_HIT: AtomicBool = AtomicBool::new(false);
/// Last cross-process create was `NtCreateProcessEx` (no handle inheritance), so
/// the child needs its std handles cleared. `CreateProcess` children inherited
/// theirs and keep them — clearing a WOW64 child killed it.
static LAST_NATIVE_PID: AtomicU32 = AtomicU32::new(0);
static ORIG_FORK: AtomicUsize = AtomicUsize::new(0);
static TOKEN_PTR: AtomicUsize = AtomicUsize::new(0);
static NOTE_COOKIE: AtomicUsize = AtomicUsize::new(0);

// Set while a stub is itself inside the broker round trip.
// Per-thread, not global: the bootstrap thread logs by opening the log file, and a
// process-wide flag made the application.s own calls look nested while that open was
// in flight. `Cell` needs no allocation, so it is safe under the loader lock.
thread_local! {
    static IN_CALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn in_call() -> bool {
    IN_CALL.with(|c| c.get())
}

static ORIG_OPEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_EX: AtomicUsize = AtomicUsize::new(0);
static ORIG_CPW: AtomicUsize = AtomicUsize::new(0);
static ORIG_RESUME: AtomicUsize = AtomicUsize::new(0);
static ORIG_ID_FULL: AtomicUsize = AtomicUsize::new(0);
static ORIG_ID_FAMILY: AtomicUsize = AtomicUsize::new(0);
static ORIG_ID_AUMID: AtomicUsize = AtomicUsize::new(0);
static ORIG_SET_INFO_TOKEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_KNOWN_FOLDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_FOLDER_PATH: AtomicUsize = AtomicUsize::new(0);
#[repr(C)]
struct Guid { d1: u32, d2: u16, d3: u16, d4: [u8; 8] }
type PfnKnownFolder = unsafe extern "system" fn(*const Guid, u32, *mut c_void, *mut *mut u16) -> i32;
type PfnFolderPath = unsafe extern "system" fn(*mut c_void, i32, *mut c_void, u32, *mut u16) -> i32;
type PfnIdent = unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> i32;
type PfnSetInfoToken = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> NtStatus;

/// Children created with a forced CREATE_SUSPENDED that still need adopting.

type PfnCreateThreadEx = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, HANDLE, *mut c_void, *mut c_void, u32, usize, usize, usize, *mut c_void) -> NtStatus;
/// Nothing happens to a child while `NtCreateUserProcess` is on the stack: both
/// the round trip and the remote-thread injection make kernelbase's own
/// post-processing of that child fail with STATUS_ACCESS_DENIED (measured). The
/// work is deferred to `NtResumeThread`, kernelbase's last act on the child, and
/// a child is therefore never resumed before its hook is armed.

type PfnOpenProcess =
    unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, *mut ClientId) -> NtStatus;
type PfnCreateProcessEx = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut c_void,
    HANDLE,
    u32,
    HANDLE,
    *mut c_void,
    *mut c_void,
    u8,
) -> NtStatus;

#[repr(C)]
pub struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *mut u16,
}

#[repr(C)]
pub struct ObjectAttributes {
    length: u32,
    root: HANDLE,
    name: *mut c_void,
    attributes: u32,
    security_descriptor: *mut c_void,
    qos: *mut c_void,
}

#[repr(C)]
pub struct ClientId {
    unique_process: HANDLE,
    unique_thread: HANDLE,
}

/// `THREADENTRY32` from `tlhelp32.h`, verbatim. The trailing `dwFlags` matters:
/// `Thread32First` compares `dwSize` against the full 28 bytes and answers
/// ERROR_BAD_LENGTH when the struct is short, so a truncated copy silently
/// enrols no thread at all (`enlist_threads` then returns an empty list and the
/// detour transaction only ever holds the caller).
#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    tid: u32,
    owner: u32,
    base_pri: i32,
    pri_delta: i32,
    flags: u32,
}

// Layout pins. Every one of these is handed to the kernel as raw bytes, so a
// field added or dropped changes an ABI silently instead of failing to build.
// The values are the win32/ntdll ones for each width (36-bit: nothing here is
// spelled `usize` by accident).
const _: () = assert!(std::mem::size_of::<ThreadEntry32>() == 28);
const _: () = assert!(std::mem::size_of::<UnicodeString>() == if WIDTH_64 { 16 } else { 8 });
const _: () = assert!(std::mem::size_of::<ObjectAttributes>() == if WIDTH_64 { 48 } else { 24 });

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn IsBadWritePtr(p: *mut c_void, n: usize) -> i32;
    fn VirtualProtect(at: *mut c_void, len: usize, protect: u32, old: *mut u32) -> i32;
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetCurrentThread() -> HANDLE;
    fn GetCurrentThreadId() -> u32;
    fn GetProcessId(process: HANDLE) -> u32;
    fn ResumeThread(thread: HANDLE) -> u32;
    fn TerminateProcess(process: HANDLE, code: u32) -> i32;
    fn CreateThread(
        attr: *mut c_void,
        stack: usize,
        start: *mut c_void,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> HANDLE;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn CloseHandle(h: HANDLE) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Thread32First(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn OpenThread(access: u32, inherit: i32, tid: u32) -> HANDLE;
    fn GetLastError() -> u32;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, len: u32) -> u32;
    fn GetCurrentProcess() -> HANDLE;
    fn DuplicateHandle(src: HANDLE, h: HANDLE, dst: HANDLE, out: *mut HANDLE, access: u32, inherit: i32, options: u32) -> i32;
    fn SetLastError(code: u32);
    fn ReadProcessMemory(process: HANDLE, at: *const c_void, into: *mut c_void, size: usize, read: *mut usize) -> i32;
    fn WriteProcessMemory(process: HANDLE, at: *mut c_void, from: *const c_void, size: usize, written: *mut usize) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sec: *mut c_void,
        disp: u32,
        flags: u32,
        template: *mut c_void,
    ) -> HANDLE;
    fn WriteFile(h: HANDLE, buf: *const c_void, len: u32, wrote: *mut u32, overlapped: *mut c_void) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationThread(
        thread: *mut c_void,
        class: u32,
        info: *mut c_void,
        size: u32,
        ret: *mut u32,
    ) -> NtStatus;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        size: u32,
        ret: *mut u32,
    ) -> NtStatus;
    fn NtOpenProcessToken(process: HANDLE, access: u32, out: *mut HANDLE) -> NtStatus;
}

// kernelbase.lib is not shipped by every SDK (absent from 10.0.22621.0 here),
// so the one function we need from it is resolved at runtime instead of linked.
type CompareFn = unsafe extern "system" fn(HANDLE, HANDLE) -> i32;

fn compare_object_handles(a: HANDLE, b: HANDLE) -> i32 {
    use std::sync::OnceLock;
    static PTR: OnceLock<usize> = OnceLock::new();
    let addr = *PTR.get_or_init(|| unsafe {
        let kb = GetModuleHandleW(protocol::wide("kernelbase.dll").as_ptr());
        if kb.is_null() {
            return 0;
        }
        GetProcAddress(kb, b"CompareObjectHandles\0".as_ptr()) as usize
    });
    if addr == 0 {
        return 0;
    }
    unsafe { std::mem::transmute::<usize, CompareFn>(addr)(a, b) }
}

// ------------------------------------------------------------------ lifecycle

/// Loader notification: one line per DLL, emitted *before* its init routine
/// runs. The last line before `STATUS_DLL_INIT_FAILED` names the DLL whose
/// `DllMain` returned false — the one thing the loader will not tell us itself.
unsafe extern "system" fn dll_note(reason: u32, data: *const c_void, _ctx: *mut c_void) {
    // `LDR_DLL_NOTIFICATION_REASON_LOADED` only; unloads are noise here.
    if reason != 1 || data.is_null() {
        return;
    }
    // `LDR_DLL_LOADED_NOTIFICATION_DATA { FullDllName, BaseDllName, Flags }` —
    // the base name is the second pointer on both widths.
    let base = *(data as *const *const UnicodeString).add(1);
    if base.is_null() {
        return;
    }
    let us = std::ptr::read_unaligned(base);
    if us.buffer.is_null() || us.length == 0 {
        return;
    }
    let name = String::from_utf16_lossy(std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize));
    tel(&format!("dll+ {name}"));
    if name.eq_ignore_ascii_case("kernel.appcore.dll") && std::env::var("SBX_NODISABLE").is_err() {
        disable_init(us.buffer, (us.length / 2) as usize);
    }
}

/// Overwrite a DLL's entry point with `mov eax,1; ret`: its `DllMain` then
/// answers TRUE without running, and the module stays mapped for its exports.
/// The load notification fires *before* the module's init routines, which is the
/// only point early enough to do this.
///
/// This is how appcore is taken out: on the adopted lowbox child its init gives
/// up (`STATUS_DLL_INIT_FAILED`) and takes the process with it, and nothing in a
/// desktop sandbox needs what it sets up (identity, package namespace, boundary
/// descriptors).
unsafe fn disable_init(name: *const u16, chars: usize) {
    let mut wide = [0u16; 96];
    let n = chars.min(wide.len() - 1);
    std::ptr::copy_nonoverlapping(name, wide.as_mut_ptr(), n);
    wide[n] = 0;
    let base = GetModuleHandleW(wide.as_ptr()) as usize;
    if base == 0 {
        return;
    }
    let dos = base as *const u8;
    if *(dos as *const u16) != 0x5a4d {
        return;
    }
    let nt = base + *(dos.add(0x3c) as *const u32) as usize;
    if *(nt as *const u32) != 0x0000_4550 {
        return;
    }
    // `AddressOfEntryPoint` sits at `OptionalHeader + 0x10`, i.e. NT + 0x28 on
    // both widths (the optional header starts at NT + 0x18).
    let entry = *((nt + 0x28) as *const u32) as usize;
    if entry == 0 {
        return;
    }
    let p = (base + entry) as *mut u8;
    let mut old = 0u32;
    if VirtualProtect(p as *mut c_void, 6, 0x40 /* RWX */, &mut old) != 0 {
        std::ptr::copy_nonoverlapping([0xB8u8, 1, 0, 0, 0, 0xC3].as_ptr(), p, 6);
        let mut back = 0u32;
        VirtualProtect(p as *mut c_void, 6, old, &mut back);
        tel(&format!("init disabled: {:?}", String::from_utf16_lossy(&wide[..n])));
    }
}

/// The loader resolves the entry point by this exact export name; without
/// `#[no_mangle]` the symbol is mangled and `DllMain` is simply never called —
/// the DLL maps as inert data and every hook stays unarmed.
#[no_mangle]
pub extern "system" fn DllMain(_module: HANDLE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == 1 {
        tel("dllmain");
        dbg("entry");
        // What UCRT saw a few instructions ago: this DLL is the first import.
        let peb = unsafe { current_peb() };
        if peb != 0 {
            let poff = if WIDTH_64 { 0x20 } else { 0x10 };
            let params = unsafe { std::ptr::read_unaligned((peb + poff) as *const usize) };
            if params != 0 {
                let (a, b) = if WIDTH_64 { (0x28usize, 0x30usize) } else { (0x1c, 0x20) };
                let so = unsafe { std::ptr::read_unaligned((params + a) as *const usize) };
                let se = unsafe { std::ptr::read_unaligned((params + b) as *const usize) };
                tel(&format!("dll peb={peb:#x} params={params:#x} so={so:#x} se={se:#x}"));
            } else {
                tel(&format!("dll peb={peb:#x} params=0"));
            }
        }
        // Which identity calls does this token satisfy? appcore asks exactly these,
        // and they are kernelbase exports (not in kernel32.lib) - looked up here.
        unsafe {
            let full_fn: unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> i32 =
                std::mem::transmute(find_export(b"kernelbase.dll\0", b"GetPackageFullNameFromToken\0"));
            let aumid_fn: unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> i32 =
                std::mem::transmute(find_export(b"kernelbase.dll\0", b"GetApplicationUserModelIdFromToken\0"));
            let mut tok: HANDLE = std::ptr::null_mut();
            if full_fn as usize != 0
                && aumid_fn as usize != 0
                && NtOpenProcessToken(GetCurrentProcess(), 0x8 /* TOKEN_QUERY */, &mut tok) >= 0
            {
                let mut buf = [0u16; 128];
                let mut len = buf.len() as u32;
                let full = full_fn(tok, &mut len, buf.as_mut_ptr());
                let mut len2 = buf.len() as u32;
                let aumid = aumid_fn(tok, &mut len2, buf.as_mut_ptr());
                tel(&format!("pkg full={full} aumid={aumid}"));
                CloseHandle(tok);
            }
        }
        // Name every DLL before its init runs: the loader reports only
        // `STATUS_DLL_INIT_FAILED`, never which module said no.
        let reg = find_export(b"ntdll.dll\0", b"LdrRegisterDllNotification\0");
        if !reg.is_null() {
            unsafe {
                let f: unsafe extern "system" fn(u32, *const c_void, *mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(reg);
                let mut cookie = std::ptr::null_mut();
                f(0, dll_note as *const c_void, std::ptr::null_mut(), &mut cookie);
                NOTE_COOKIE.store(cookie as usize, Ordering::SeqCst);
            }
        }
        // DllMain rule: no locking work here. The reconnect is deliberately done
        // because the loader lock is held while we run; everything that looks up
        // exports or touches the heap happens on the bootstrap thread.
        // Two ways to be told where the channel is: the broker names itself in the
        // environment (a CreateProcessInternalW child), or it leaves the address in
        // a Detours payload (a native NtCreateProcessEx child — no environment
        // block exists there, and the loader maps us before its first
        // instruction). The payload wins; it cannot be spoofed by the child.
        let planted = native_payload();
        // A child of a child (depth >= 2) dies with `STATUS_DLL_INIT_FAILED`
        // before this function if the loader lock is held for the whole
        // bootstrap, so the broker clears the flag for it and `SbxInit` runs the
        // bootstrap on a thread of its own instead.
        let inline_ok = planted != 0
            && unsafe {
                *((planted + std::mem::offset_of!(protocol::transport::InitBlock, flags))
                    as *const u64)
            } & protocol::transport::INIT_INLINE_BOOT
                != 0;
        if planted != 0 {
            INIT_BLOCK.store(planted, Ordering::SeqCst);
        }
        let noboot = std::env::var_os("SBX_NOBOOT").is_some();
        if inline_ok && !noboot {
            // Inline, on the thread that already holds the loader lock. A bootstrap
            // thread is useless here: a new thread's `LdrInitializeThunk` needs that
            // same lock, so it cannot start before this function returns — waiting
            // for it in DllMain could only ever end in a timeout, and the app then
            // ran ungated. Bootstrapping here also means the hooks exist before the
            // loader lets the image run a single instruction.
            if !BOOTED.swap(true, Ordering::SeqCst) {
                bootstrap();
            }
            tel("dllmain boot done");
        } else if planted != 0 && !noboot && !BOOTED.swap(true, Ordering::SeqCst) {
            // The broker cleared the inline bit: a child built by hand out of
            // `NtCreateSection` + `NtCreateProcessEx`. There the loader lock is not
            // in the state the inline bootstrap needs and the child dies with
            // STATUS_DLL_INIT_FAILED inside its own loader before any of the image
            // runs. The bootstrap is still wanted before the entry point, so it is
            // started here and simply blocks on the loader lock until this function
            // returns — the child's own entry runs after it.
            unsafe {
                let mut id = 0u32;
                CreateThread(
                    std::ptr::null_mut(),
                    0,
                    SbxInit as *mut c_void,
                    planted as *mut c_void,
                    0,
                    &mut id,
                );
            }
        }
        // Else there is no payload (a child the broker could not plant into): the
        // broker calls SbxInit on a remote thread once the module is mapped. Do not
        // wait for it here — the new thread needs the loader lock this function
        // holds, so waiting only burns a timeout and lets the image run ungated;
        // the broker waits for ARMED before it resumes.
    }
    1
}

/// True for the 64-bit hook build. A `const` too, so layout pins can be
/// per-width without a `cfg` pair around every one of them.
const WIDTH_64: bool = std::mem::size_of::<usize>() == 8;

/// `Peb.Ldr` inside the PEB. The PEB is a 32-bit-shaped structure on i686, so
/// `Ldr` sits at 0x0C there and at 0x18 on x64.
const PEB_LDR_OFF: usize = if WIDTH_64 { 0x18 } else { 0x0C };

/// How long `wait_loader` blocks. Orders of magnitude above the real cost; giving
/// up late is better than letting an application run ungated, and it reports
/// loudly when it does give up.
const LOADER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Current TEB / PEB through the segment register that actually holds them:
/// `gs` on x64, `fs` on i686. Reading `gs:` unconditionally does not fault in a
/// 32-bit worker — it just yields a garbage pointer (or 0), which is why the
/// fault only showed up as a child dying in the loader.
#[cfg(target_pointer_width = "64")]
unsafe fn current_teb() -> usize {
    let teb: usize;
    std::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, preserves_flags));
    teb
}

#[cfg(target_pointer_width = "64")]
unsafe fn current_peb() -> usize {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    peb
}

#[cfg(target_pointer_width = "32")]
unsafe fn current_teb() -> usize {
    let teb: usize;
    std::arch::asm!("mov {}, fs:[0x18]", out(reg) teb, options(nostack, preserves_flags));
    teb
}

#[cfg(target_pointer_width = "32")]
unsafe fn current_peb() -> usize {
    let peb: usize;
    std::arch::asm!("mov {}, fs:[0x30]", out(reg) peb, options(nostack, preserves_flags));
    peb
}

/// `Peb.Ldr`, or 0 while the loader has not published it yet.
fn peb_ldr() -> usize {
    unsafe {
        let peb = unsafe { current_peb() };
        if peb == 0 {
            return 0;
        }
        *(peb as *const usize).add(PEB_LDR_OFF / std::mem::size_of::<usize>())
    }
}

/// Block until the loader has published `Peb.Ldr`. Arming before that point
/// kills the child with STATUS_DLL_INIT_FAILED.
///
/// Returns whether the loader became ready. A `false` is not fatal (the caller
/// arms anyway) but it is recorded: a worker that armed into a half-initialised
/// loader used to be indistinguishable from a healthy one.
fn wait_loader() -> bool {
    // Monotonic, not a spin count: 3000 iterations was 3 s on an idle machine and
    // unbounded (or ~10 ms) on a loaded one.
    let start = std::time::Instant::now();
    while start.elapsed() < LOADER_WAIT {
        if peb_ldr() != 0 {
            tel("loader ready");
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    tel("loader never ready");
    false
}

fn native_payload() -> usize {
    let (d1, d2, d3, d4) = protocol::NATIVE_PAYLOAD;
    let guid = detours_sys::GUID { Data1: d1, Data2: d2, Data3: d3, Data4: d4 };
    let mut cb = 0u32;
    let p = unsafe { detours_sys::DetourFindPayloadEx(&guid, &mut cb) };
    // The broker plants a fixed 8-byte u64 (`DetourCopyPayloadToProcess`), not a
    // pointer-sized value: `size_of::<usize>()` accepted 4 bytes on i686 and then
    // read 8, i.e. four bytes past the payload. Require the full width and shrink
    // explicitly.
    if p.is_null() || (cb as usize) < 8 {
        tel(&format!("payload unusable cb={cb}"));
        return 0;
    }
    let raw = unsafe { *(p as *const u64) };
    match usize::try_from(raw) {
        Ok(v) => v,
        Err(_) => {
            tel(&format!("payload {raw:#x} does not fit usize"));
            0
        }
    }
}

/// Where the broker's init block lives in this process. DllMain spawns
/// `bootstrap` before the broker can possibly have created the thread that
/// calls `SbxInit`, so the two are joined by this word, not by a race.
static INIT_BLOCK: AtomicUsize = AtomicUsize::new(0);

/// Entry point the broker starts a remote thread on once the DLL is mapped. It
/// hands over the section and both event handles; nothing is looked up by name.
#[no_mangle]
pub extern "system" fn SbxInit(block: *const protocol::transport::InitBlock) -> u32 {
    tel("sbxinit");
    INIT_BLOCK.store(block as usize, Ordering::SeqCst);
    // The broker's argument is the authoritative block (the payload only carries
    // native children to it), so the flags are read from here.
    // A relayed child gets this thread while its loader is still initialising
    // (`Peb.Ldr` is still null), and neither LoadLibrary nor the detour
    // transaction survives that: the child dies with STATUS_DLL_INIT_FAILED.
    // A timeout does not abort the arm — it is recorded, and every hit line from
    // then on carries `[loader-late]`.
    if !wait_loader() {
        LOADER_LATE.store(true, Ordering::SeqCst);
        tel("arming into unready loader");
    }
    // The broker calls this on a remote thread once the module is mapped. DllMain
    // normally got there first (import load), but a worker created before the
    // environment block is visible would otherwise never start the bootstrap.
    if !BOOTED.swap(true, Ordering::SeqCst) {
        // Synchronous: this already runs on a thread of its own, and a thread
        // created from inside DllMain has proven unreliable here.
        bootstrap();
    }
    0
}

static BOOTED: AtomicBool = AtomicBool::new(false);

/// Diagnostic: report the first-chance exception of a dying bootstrap thread.
/// (A bare `AddVectoredExceptionHandler` block lived here before; nothing ever
/// called it, and a handler that is only *resolved* never reports. The live crash
/// logger is `watch_crashes` + `ExceptionRecord` below.)
fn bootstrap() {
    tel(&format!("connecting pid={} tid={}", std::process::id(), unsafe { GetCurrentThreadId() }));
    let mut spins = 0u32;
    let mut block = 0usize;
    // (debug) handle values as planted by the broker
    while block == 0 {
        block = INIT_BLOCK.load(Ordering::SeqCst);
        if block != 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        spins += 1;
        if spins > 10_000 {
            tel("no init block");
            return;
        }
    }
    unsafe {
        let b = &*(block as *const protocol::transport::InitBlock);
        tel(&format!(
            "init block section={:x} in={:x} out={:x} rules={:x} broker={:x}",
            b.section, b.ev_in, b.ev_out, b.rules, b.broker
        ));
    }
    if let Err(e) = ipc::attach(block as *const protocol::transport::InitBlock) {
        tel(&format!("attach failed: {e}"));
        return;
    }
    tel("handshake ok");
    // The log handle is taken here, with the loader still untouched: from now on
    // no trace line needs a file open (and therefore no broker decision). The
    // `armed` line still comes after the detours, so the ordering rule below
    // ("nothing may be logged before ARMED") holds — an open is not a logged line.
    log_open_once();
    tel(&format!("net gate={} flags=0x{:x}", protocol::client::net_gated(), unsafe { (*(block as *const protocol::transport::InitBlock)).flags }));
    // Give the early module the same trace handle. After arming it owns the six
    // file stubs, so a dead broker there would otherwise pass through silently.
    unsafe {
        let init = &*(block as *const protocol::transport::InitBlock);
        let lh = LOG_HANDLE.load(Ordering::SeqCst);
        if init.early != 0 {
            // `early` is u64 in the block; a 32-bit function pointer is not.
            let set: unsafe extern "system" fn(HANDLE) = std::mem::transmute(init.early as usize);
            set(lh as HANDLE);
        }
    }
    unsafe { watch_crashes() };
    tel("watch done");
    // Diagnostics: connect and handshake but skip the Detours transaction.
    if std::env::var("SBX_NOINSTALL").is_err() && std::env::var_os("SBX_NOINSTALL").is_none() {
        if let Err(e) = install() {
            tel(&format!("install failed: {e}"));
            return;
        }
    } else {
        tel("install skipped");
    }
    let token = find_export(b"ntdll.dll\0", b"NtOpenProcessToken\0");
    TOKEN_PTR.store(token as usize, Ordering::SeqCst);
    let _ = compare_object_handles(std::ptr::null_mut(), std::ptr::null_mut());
    ARMED.store(true, Ordering::SeqCst);
    // Tell the broker the detours are live. This must not be preceded by any
    // logging: the broker.s armed wait drops frames that are not ARMED, so a log
    // open posted first would lose its reply and block this very thread.
    if let Err(e) = ipc::armed() {
        tel(&format!("armed notify failed: {e}"));
        note_dead(&e);
    }
    tel("armed");

    // Self-test: this call goes kernel32!OpenProcess -> ntdll!NtOpenProcess. If
    // the detour took effect, the stub logs an OPEN line for our own pid.
    let pid = unsafe { GetCurrentProcessId() };
    let _self_handle = unsafe { OpenProcess(0x1000, 0, pid) };
}

/// Enrol every other thread of this process in the detour transaction. A thread
/// suspended inside a target function is otherwise resumed into a half-rewritten
/// prologue — during early process init the main thread is inside ntdll almost
/// always, so this is not a rare shape. Handles are closed by the caller after the
/// commit.
unsafe fn enlist_threads() -> Vec<HANDLE> {
    const SNAPTHREAD: u32 = 0x4;
    const ACCESS: u32 = 0x2 | 0x8 | 0x10; // SUSPEND_RESUME | GET_CONTEXT | SET_CONTEXT

    let mut out = Vec::new();
    let snap = CreateToolhelp32Snapshot(SNAPTHREAD, 0);
    if snap as isize == -1 {
        tel(&format!("enlist: snapshot failed err={}", GetLastError()));
        return out;
    }
    let mut entry: ThreadEntry32 = std::mem::zeroed();
    entry.size = std::mem::size_of::<ThreadEntry32>() as u32;
    let me = GetCurrentProcessId();
    // Our own thread is enrolled by `install` through the pseudo-handle: it is
    // inside DetourTransactionBegin, never inside a target, so it is not listed
    // here a second time.
    let me_tid = GetCurrentThreadId();
    let (mut seen, mut skipped) = (0u32, 0u32);
    if Thread32First(snap, &mut entry) == 0 {
        tel(&format!("enlist: Thread32First failed err={}", GetLastError()));
    } else {
        loop {
            if entry.owner == me && entry.tid != me_tid {
                seen += 1;
                let t = OpenThread(ACCESS, 0, entry.tid);
                // A thread that vanished, or that refuses the access set, is not a
                // reason to give up the whole enlist: it only means one thread is
                // not pinned by the transaction. Counted, so the trace says so.
                if t.is_null() || detours_sys::DetourUpdateThread(t as *mut _) != 0 {
                    if !t.is_null() {
                        CloseHandle(t);
                    }
                    skipped += 1;
                } else {
                    out.push(t);
                }
            }
            if Thread32Next(snap, &mut entry) == 0 {
                break;
            }
        }
    }
    CloseHandle(snap);
    tel(&format!("enlist: enrolled={} skipped={skipped} of {seen}", out.len()));
    out
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSASetLastError(code: i32);
}

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
    fn LoadLibraryW(path: *const u16) -> *mut c_void;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
}


// ------------------------------------------------------------- network hooks
//
// The broker decides every outbound target and name lookup. A restricted token
// carries no package SID for the kernel to filter on, so the decision point is
// here, like the file stubs: a denied call never reaches the stack. Every stub
// is a passthrough until `INIT_NET` arms it; a dead broker denies.

const WSAECONNREFUSED: i32 = 10061;
const EAI_NONAME: i32 = 11001;
const EAI_AGAIN: i32 = 11002;
const DNS_ERROR_RCODE_NAME_ERROR: i32 = 9003;
const DNS_ERROR_RCODE_SERVER_FAILURE: i32 = 9002;
const NAME_TTL_MS: u64 = 60_000;
const NAME_MAX: usize = 256;

static ORIG_CONNECT: AtomicUsize = AtomicUsize::new(0);
static ORIG_WSA_CONNECT: AtomicUsize = AtomicUsize::new(0);
static ORIG_SENDTO: AtomicUsize = AtomicUsize::new(0);
static ORIG_WSA_SENDTO: AtomicUsize = AtomicUsize::new(0);
static ORIG_GAI: AtomicUsize = AtomicUsize::new(0);
static ORIG_GAIW: AtomicUsize = AtomicUsize::new(0);
static ORIG_DNS_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_DNS_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_DNS_UTF8: AtomicUsize = AtomicUsize::new(0);

/// Addresses the broker allowed for a name, with the rule's port (0 = any).
static NAMES: Mutex<Vec<(String, u16, u64)>> = Mutex::new(Vec::new());

fn net_gate() -> bool {
    protocol::client::net_gated()
}

fn deny_connect() -> i32 {
    unsafe { WSASetLastError(WSAECONNREFUSED) };
    -1
}

fn loopback(v6: bool, ip: &str) -> bool {
    if v6 { ip == "::1" } else { ip.starts_with("127.") }
}

/// Sockaddr -> (is_v6, canonical text, port). Only the two INET families.
unsafe fn sock_target(sa: *const u8, len: i32) -> Option<(bool, String, u16)> {
    if sa.is_null() || len < 8 {
        return None;
    }
    let family = (sa as *const u16).read_unaligned();
    let port = u16::from_be((sa as *const u16).add(1).read_unaligned());
    match family as i32 {
        2 => {
            let mut a = [0u8; 4];
            std::ptr::copy_nonoverlapping(sa.add(4), a.as_mut_ptr(), 4);
            Some((false, std::net::Ipv4Addr::from(a).to_string(), port))
        }
        23 if len >= 28 => {
            let mut a = [0u8; 16];
            std::ptr::copy_nonoverlapping(sa.add(8), a.as_mut_ptr(), 16);
            Some((true, std::net::Ipv6Addr::from(a).to_string(), port))
        }
        _ => None,
    }
}

fn cached(ip: &str, port: u16) -> bool {
    let now = unsafe { GetTickCount64() };
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    names.retain(|(_, _, until)| *until > now);
    names.iter().any(|(addr, rule_port, _)| addr == ip && (*rule_port == 0 || *rule_port == port))
}

fn remember(ip: &str, port: u16) {
    let now = unsafe { GetTickCount64() };
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    if names.len() >= NAME_MAX {
        names.remove(0);
    }
    names.push((ip.to_string(), port, now + NAME_TTL_MS));
}

unsafe fn wstr(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let n = (0..).take_while(|i| *p.add(*i) != 0).count();
    Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
}

unsafe fn cstr(p: *const u8) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let n = (0..).take_while(|i| *p.add(*i) != 0).count();
    Some(String::from_utf8_lossy(std::slice::from_raw_parts(p, n)).into_owned())
}

unsafe fn service_port(p: *const u16) -> u16 {
    wstr(p).and_then(|s| s.parse().ok()).unwrap_or(0)
}

unsafe fn service_port_a(p: *const u8) -> u16 {
    cstr(p).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// `Some((allow, rule_port))`; `None` = the broker could not answer (deny).
fn decide(kind: u32, value: &str, port: u16) -> Option<(bool, u16, Vec<String>)> {
    protocol::client::net(kind, value, port).ok().map(|r| {
        let addrs = r.addrs.split('\n').filter(|a| !a.is_empty()).map(str::to_string).collect();
        (r.action == protocol::ACT_ALLOW, r.port as u16, addrs)
    })
}

fn allow_target(v6: bool, ip: &str, port: u16) -> bool {
    if loopback(v6, ip) || cached(ip, port) {
        return true;
    }
    match decide(protocol::OPEN_NET_ADDR, ip, port) {
        Some((true, rule_port, _)) => {
            remember(ip, rule_port);
            true
        }
        _ => false,
    }
}

#[repr(C)]
struct AddrInfo {
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    addrlen: usize,
    canon: *mut c_void,
    addr: *const u8,
    next: *mut AddrInfo,
}

unsafe fn remember_addrs(mut p: *mut AddrInfo, rule_port: u16) {
    let mut n = 0;
    while !p.is_null() && n < 64 {
        if !(*p).addr.is_null() {
            if let Some((_, ip, _)) = sock_target((*p).addr, (*p).addrlen as i32) {
                remember(&ip, rule_port);
            }
        }
        p = (*p).next;
        n += 1;
    }
}

const EAI_FAIL: i32 = 11003;

/// Minimal `addrinfo` chain for addresses the broker resolved. `FreeAddrInfoW`
/// frees with `HeapFree(GetProcessHeap(), ...)`, so these allocations match.
unsafe fn synth_addrs(addrs: &[String], port: u16, out: *mut *mut AddrInfo) -> i32 {
    if out.is_null() {
        return EAI_FAIL;
    }
    let heap = GetProcessHeap();
    let mut head: *mut AddrInfo = std::ptr::null_mut();
    let mut tail: *mut AddrInfo = std::ptr::null_mut();
    for addr in addrs {
        let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() else { continue };
        let node = HeapAlloc(heap, 8 /* zeroed */, std::mem::size_of::<AddrInfo>()) as *mut AddrInfo;
        let sa = HeapAlloc(heap, 8, 16) as *mut u8;
        if node.is_null() || sa.is_null() {
            break;
        }
        (*node).family = 2;
        (*node).socktype = 1;
        (*node).protocol = 6;
        (*node).addrlen = 16;
        (*node).addr = sa;
        (sa as *mut u16).write_unaligned(2);
        (sa.add(2) as *mut u16).write_unaligned(u16::to_be(port));
        std::ptr::copy_nonoverlapping(ip.octets().as_ptr(), sa.add(4), 4);
        if tail.is_null() {
            head = node;
        } else {
            (*tail).next = node;
        }
        tail = node;
    }
    if head.is_null() {
        return EAI_FAIL;
    }
    *out = head;
    0
}

/// `DNS_RECORD` head: the union with the address data sits behind the header.
const DNS_TYPE_OFF: usize = if cfg!(target_pointer_width = "64") { 16 } else { 8 };
const DNS_DATA_OFF: usize = if cfg!(target_pointer_width = "64") { 32 } else { 24 };

unsafe fn remember_dns(mut p: *mut u8, rule_port: u16) {
    let mut n = 0;
    while !p.is_null() && n < 64 {
        let next = p.cast::<*mut u8>().read_unaligned();
        let rtype = p.add(DNS_TYPE_OFF).cast::<u16>().read_unaligned();
        match rtype {
            1 => {
                let a = std::slice::from_raw_parts(p.add(DNS_DATA_OFF), 4);
                remember(&std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]).to_string(), rule_port);
            }
            28 => {
                let a: [u8; 16] = std::slice::from_raw_parts(p.add(DNS_DATA_OFF), 16).try_into().unwrap();
                remember(&std::net::Ipv6Addr::from(a).to_string(), rule_port);
            }
            _ => {}
        }
        p = next;
        n += 1;
    }
}

unsafe extern "system" fn stub_connect(s: usize, name: *const u8, namelen: i32) -> i32 {
    let orig: unsafe extern "system" fn(usize, *const u8, i32) -> i32 =
        std::mem::transmute(ORIG_CONNECT.load(Ordering::SeqCst));
    let Some((v6, ip, port)) = sock_target(name, namelen) else {
        return orig(s, name, namelen);
    };
    if !net_gate() || !enter() {
        return orig(s, name, namelen);
    }
    let ok = allow_target(v6, &ip, port);
    leave();
    if ok { orig(s, name, namelen) } else { deny_connect() }
}

unsafe extern "system" fn stub_wsa_connect(
    s: usize,
    name: *const u8,
    namelen: i32,
    caller: *mut c_void,
    calldata: *mut c_void,
) -> i32 {
    let orig: unsafe extern "system" fn(usize, *const u8, i32, *mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(ORIG_WSA_CONNECT.load(Ordering::SeqCst));
    let Some((v6, ip, port)) = sock_target(name, namelen) else {
        return orig(s, name, namelen, caller, calldata);
    };
    if !net_gate() || !enter() {
        return orig(s, name, namelen, caller, calldata);
    }
    let ok = allow_target(v6, &ip, port);
    leave();
    if ok { orig(s, name, namelen, caller, calldata) } else { deny_connect() }
}

unsafe extern "system" fn stub_sendto(
    s: usize,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const u8,
    tolen: i32,
) -> i32 {
    let orig: unsafe extern "system" fn(usize, *const u8, i32, i32, *const u8, i32) -> i32 =
        std::mem::transmute(ORIG_SENDTO.load(Ordering::SeqCst));
    let Some((v6, ip, port)) = sock_target(to, tolen) else {
        return orig(s, buf, len, flags, to, tolen);
    };
    if !net_gate() || !enter() {
        return orig(s, buf, len, flags, to, tolen);
    }
    let ok = allow_target(v6, &ip, port);
    leave();
    if ok { orig(s, buf, len, flags, to, tolen) } else { deny_connect() }
}

unsafe extern "system" fn stub_wsa_sendto(
    s: usize,
    bufs: *const c_void,
    count: u32,
    sent: *mut u32,
    flags: u32,
    to: *const u8,
    tolen: i32,
    ov: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    let orig: unsafe extern "system" fn(
        usize, *const c_void, u32, *mut u32, u32, *const u8, i32, *mut c_void, *mut c_void,
    ) -> i32 = std::mem::transmute(ORIG_WSA_SENDTO.load(Ordering::SeqCst));
    let Some((v6, ip, port)) = sock_target(to, tolen) else {
        return orig(s, bufs, count, sent, flags, to, tolen, ov, comp);
    };
    if !net_gate() || !enter() {
        return orig(s, bufs, count, sent, flags, to, tolen, ov, comp);
    }
    let ok = allow_target(v6, &ip, port);
    leave();
    if ok { orig(s, bufs, count, sent, flags, to, tolen, ov, comp) } else { deny_connect() }
}

/// One name lookup verdict; `Err` carries the code the caller returns.
unsafe fn name_verdict(host: &str, port: u16) -> Result<(bool, u16, Vec<String>), i32> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok((true, 0, Vec::new()));
    }
    match decide(protocol::OPEN_NET_NAME, host, port) {
        Some(v) => Ok(v),
        None => Err(EAI_AGAIN),
    }
}

unsafe extern "system" fn stub_gai_w(
    node: *const u16,
    service: *const u16,
    hints: *const c_void,
    out: *mut *mut AddrInfo,
) -> i32 {
    let orig: unsafe extern "system" fn(*const u16, *const u16, *const c_void, *mut *mut AddrInfo) -> i32 =
        std::mem::transmute(ORIG_GAIW.load(Ordering::SeqCst));
    let Some(host) = wstr(node) else {
        return orig(node, service, hints, out);
    };
    if !net_gate() || !enter() {
        return orig(node, service, hints, out);
    }
    let verdict = name_verdict(&host, service_port(service));
    leave();
    match verdict {
        Ok((true, rule_port, addrs)) => {
            for a in &addrs {
                remember(a, rule_port);
            }
            let mut rc = orig(node, service, hints, out);
            if rc == 0 {
                if !out.is_null() {
                    remember_addrs(*out, rule_port);
                }
            } else if !addrs.is_empty() {
                rc = synth_addrs(&addrs, service_port(service), out);
            }
            rc
        }
        Ok((false, _, _)) => EAI_NONAME,
        Err(code) => code,
    }
}

unsafe extern "system" fn stub_gai(
    node: *const u8,
    service: *const u8,
    hints: *const c_void,
    out: *mut *mut AddrInfo,
) -> i32 {
    let orig: unsafe extern "system" fn(*const u8, *const u8, *const c_void, *mut *mut AddrInfo) -> i32 =
        std::mem::transmute(ORIG_GAI.load(Ordering::SeqCst));
    let Some(host) = cstr(node) else {
        return orig(node, service, hints, out);
    };
    if !net_gate() || !enter() {
        return orig(node, service, hints, out);
    }
    let verdict = name_verdict(&host, service_port_a(service));
    leave();
    match verdict {
        Ok((true, rule_port, addrs)) => {
            for a in &addrs {
                remember(a, rule_port);
            }
            let mut rc = orig(node, service, hints, out);
            if rc == 0 {
                if !out.is_null() {
                    remember_addrs(*out, rule_port);
                }
            } else if !addrs.is_empty() {
                rc = synth_addrs(&addrs, service_port_a(service), out);
            }
            rc
        }
        Ok((false, _, _)) => EAI_NONAME,
        Err(code) => code,
    }
}

unsafe fn dns_verdict(host: &str) -> Result<(bool, u16, Vec<String>), i32> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok((true, 0, Vec::new()));
    }
    match decide(protocol::OPEN_NET_NAME, host, 0) {
        Some(v) => Ok(v),
        None => Err(DNS_ERROR_RCODE_SERVER_FAILURE),
    }
}

unsafe extern "system" fn stub_dns_w(
    name: *const u16,
    qtype: u16,
    options: u32,
    servers: *mut c_void,
    out: *mut *mut c_void,
    extra: *mut c_void,
) -> i32 {
    let orig: unsafe extern "system" fn(
        *const u16, u16, u32, *mut c_void, *mut *mut c_void, *mut c_void,
    ) -> i32 = std::mem::transmute(ORIG_DNS_W.load(Ordering::SeqCst));
    let Some(host) = wstr(name) else {
        return orig(name, qtype, options, servers, out, extra);
    };
    if !net_gate() || !enter() {
        return orig(name, qtype, options, servers, out, extra);
    }
    let verdict = dns_verdict(&host);
    leave();
    match verdict {
        Ok((true, rule_port, addrs)) => {
            for a in &addrs {
                remember(a, rule_port);
            }
            let rc = orig(name, qtype, options, servers, out, extra);
            if rc == 0 && !out.is_null() {
                remember_dns(*out as *mut u8, rule_port);
            }
            rc
        }
        Ok((false, _, _)) => DNS_ERROR_RCODE_NAME_ERROR,
        Err(code) => code,
    }
}

unsafe extern "system" fn stub_dns_a(
    name: *const u8,
    qtype: u16,
    options: u32,
    servers: *mut c_void,
    out: *mut *mut c_void,
    extra: *mut c_void,
) -> i32 {
    let orig: unsafe extern "system" fn(
        *const u8, u16, u32, *mut c_void, *mut *mut c_void, *mut c_void,
    ) -> i32 = std::mem::transmute(ORIG_DNS_A.load(Ordering::SeqCst));
    let Some(host) = cstr(name) else {
        return orig(name, qtype, options, servers, out, extra);
    };
    if !net_gate() || !enter() {
        return orig(name, qtype, options, servers, out, extra);
    }
    let verdict = dns_verdict(&host);
    leave();
    match verdict {
        Ok((true, rule_port, addrs)) => {
            for a in &addrs {
                remember(a, rule_port);
            }
            let rc = orig(name, qtype, options, servers, out, extra);
            if rc == 0 && !out.is_null() {
                remember_dns(*out as *mut u8, rule_port);
            }
            rc
        }
        Ok((false, _, _)) => DNS_ERROR_RCODE_NAME_ERROR,
        Err(code) => code,
    }
}

unsafe extern "system" fn stub_dns_utf8(
    name: *const u8,
    qtype: u16,
    options: u32,
    servers: *mut c_void,
    out: *mut *mut c_void,
    extra: *mut c_void,
) -> i32 {
    let orig: unsafe extern "system" fn(
        *const u8, u16, u32, *mut c_void, *mut *mut c_void, *mut c_void,
    ) -> i32 = std::mem::transmute(ORIG_DNS_UTF8.load(Ordering::SeqCst));
    let Some(host) = cstr(name) else {
        return orig(name, qtype, options, servers, out, extra);
    };
    if !net_gate() || !enter() {
        return orig(name, qtype, options, servers, out, extra);
    }
    let verdict = dns_verdict(&host);
    leave();
    match verdict {
        Ok((true, rule_port, addrs)) => {
            for a in &addrs {
                remember(a, rule_port);
            }
            let rc = orig(name, qtype, options, servers, out, extra);
            if rc == 0 && !out.is_null() {
                remember_dns(*out as *mut u8, rule_port);
            }
            rc
        }
        Ok((false, _, _)) => DNS_ERROR_RCODE_NAME_ERROR,
        Err(code) => code,
    }
}

fn install() -> Result<(), String> {
    // Every entry is a funnel, not a convenience API:
    // * `CreateProcessInternalW` (kernelbase) rather than `NtCreateUserProcess`:
    //   its own post-create work has finished when it returns, so the stub is
    //   allowed to block, and every launch flavour funnels into it.
    // * the file/registry pair set is what the loader, msvcrt and `advapi32` all
    //   land on, so a callee cannot reach the object system around them.
    const SLOTS: usize = 40;
    let specs: [(&[u8], &[u8]); SLOTS] = [
        (b"ntdll.dll\0", b"NtOpenProcess\0"),
        (b"kernelbase.dll\0", b"CreateProcessInternalW\0"),
        (b"ntdll.dll\0", b"NtCreateProcessEx\0"),
        (b"ntdll.dll\0", b"NtCreateFile\0"),
        (b"ntdll.dll\0", b"NtOpenFile\0"),
        (b"ntdll.dll\0", b"NtOpenKey\0"),
        (b"ntdll.dll\0", b"NtOpenKeyEx\0"),
        (b"ntdll.dll\0", b"NtCreateKey\0"),
        (b"ntdll.dll\0", b"NtQueryAttributesFile\0"),
        (b"ntdll.dll\0", b"NtQueryFullAttributesFile\0"),
        (b"ntdll.dll\0", b"NtQueryInformationToken\0"),
        (b"ntdll.dll\0", b"NtCreateDirectoryObject\0"),
        (b"ntdll.dll\0", b"NtOpenDirectoryObject\0"),
        (b"ntdll.dll\0", b"NtCreateEvent\0"),
        (b"ntdll.dll\0", b"NtOpenEvent\0"),
        (b"ntdll.dll\0", b"NtSetInformationProcess\0"),
        (b"kernelbase.dll\0", b"CreateBoundaryDescriptorW\0"),
        (b"kernelbase.dll\0", b"AddSIDToBoundaryDescriptor\0"),
        (b"ntdll.dll\0", b"NtCreateSection\0"),
        (b"ntdll.dll\0", b"NtDuplicateToken\0"),
        (b"ntdll.dll\0", b"NtOpenProcessTokenEx\0"),
        (b"ntdll.dll\0", b"NtCreateMutant\0"),
        (b"ntdll.dll\0", b"NtCreateKeyedEvent\0"),
        (b"ntdll.dll\0", b"NtCreateSemaphore\0"),
        (b"ntdll.dll\0", b"NtCreateThreadEx\0"),
        (b"kernelbase.dll\0", b"GetPackageFullNameFromToken\0"),
        (b"kernelbase.dll\0", b"GetPackageFamilyNameFromToken\0"),
        (b"kernelbase.dll\0", b"GetApplicationUserModelIdFromToken\0"),
        (b"ntdll.dll\0", b"NtSetInformationToken\0"),
        (b"shell32.dll\0", b"SHGetKnownFolderPath\0"),
        (b"shell32.dll\0", b"SHGetFolderPathW\0"),
        (b"ws2_32.dll\0", b"connect\0"),
        (b"ws2_32.dll\0", b"WSAConnect\0"),
        (b"ws2_32.dll\0", b"sendto\0"),
        (b"ws2_32.dll\0", b"WSASendTo\0"),
        (b"ws2_32.dll\0", b"getaddrinfo\0"),
        (b"ws2_32.dll\0", b"GetAddrInfoW\0"),
        (b"dnsapi.dll\0", b"DnsQuery_W\0"),
        (b"dnsapi.dll\0", b"DnsQuery_A\0"),
        (b"dnsapi.dll\0", b"DnsQuery_UTF8\0"),
    ];
    let stubs: [*mut c_void; SLOTS] = [
        stub_open as *mut c_void,
        stub_cpw as *mut c_void,
        stub_create_ex as *mut c_void,
        stub_create_file as *mut c_void,
        stub_open_file as *mut c_void,
        stub_open_key as *mut c_void,
        stub_open_key_ex as *mut c_void,
        stub_create_key as *mut c_void,
        stub_query_attributes as *mut c_void,
        stub_query_full_attributes as *mut c_void,
        stub_query_token as *mut c_void,
        stub_create_dir as *mut c_void,
        stub_open_dir as *mut c_void,
        stub_create_event as *mut c_void,
        stub_open_event as *mut c_void,
        stub_set_info as *mut c_void,
        stub_create_boundary as *mut c_void,
        stub_add_sid_boundary as *mut c_void,
        stub_create_section as *mut c_void,
        stub_dup_token as *mut c_void,
        stub_open_proc_token as *mut c_void,
        stub_create_mutant as *mut c_void,
        stub_create_keyed as *mut c_void,
        stub_create_sema as *mut c_void,
        stub_resume_thread as *mut c_void,
        stub_ident_full as *mut c_void,
        stub_ident_family as *mut c_void,
        stub_ident_aumid as *mut c_void,
        stub_set_info_token as *mut c_void,
        stub_known_folder as *mut c_void,
        stub_folder_path as *mut c_void,
        stub_connect as *mut c_void,
        stub_wsa_connect as *mut c_void,
        stub_sendto as *mut c_void,
        stub_wsa_sendto as *mut c_void,
        stub_gai as *mut c_void,
        stub_gai_w as *mut c_void,
        stub_dns_w as *mut c_void,
        stub_dns_a as *mut c_void,
        stub_dns_utf8 as *mut c_void,
    ];
    let slots: [&AtomicUsize; SLOTS] = [
        &ORIG_OPEN,
        &ORIG_CPW,
        &ORIG_CREATE_EX,
        &ORIG_CREATE_FILE,
        &ORIG_OPEN_FILE,
        &ORIG_OPEN_KEY,
        &ORIG_OPEN_KEY_EX,
        &ORIG_CREATE_KEY,
        &ORIG_QUERY_ATTR,
                        &ORIG_QUERY_FULL,
        &ORIG_QUERY_TOKEN,
        &ORIG_CREATE_DIR,
        &ORIG_OPEN_DIR,
        &ORIG_CREATE_EVENT,
        &ORIG_OPEN_EVENT,
        &ORIG_SET_INFO,
        &ORIG_CREATE_BD,
        &ORIG_ADD_SID_BD,
        &ORIG_CREATE_SECTION,
        &ORIG_DUP_TOKEN,
        &ORIG_OPEN_PROC_TOKEN,
        &ORIG_CREATE_MUTANT,
        &ORIG_CREATE_KEYED,
        &ORIG_CREATE_SEMA,
        &ORIG_RESUME,
        &ORIG_ID_FULL,
        &ORIG_ID_FAMILY,
        &ORIG_ID_AUMID,
        &ORIG_SET_INFO_TOKEN,
        &ORIG_KNOWN_FOLDER,
        &ORIG_FOLDER_PATH,
        &ORIG_CONNECT,
        &ORIG_WSA_CONNECT,
        &ORIG_SENDTO,
        &ORIG_WSA_SENDTO,
        &ORIG_GAI,
        &ORIG_GAIW,
        &ORIG_DNS_W,
        &ORIG_DNS_A,
        &ORIG_DNS_UTF8,
    ];

    // Detours writes the trampoline back through the pointer only at commit, so
    // the `ppPointer` slots must outlive the transaction: a loop local would
    // still hold the *target* when it is read, and the stub would call itself.
    // On x64 the early module patched the four file stubs before the loader ran.
    // Attaching Detours again would copy a trampoline over the early jump and
    // relay every call twice. Their slots stay resolved (and used by the 32-bit
    // build unchanged), they are simply not attached.
    let early_owned = |i: usize| {
        WIDTH_64
            && matches!(
                specs[i].1,
                b"NtCreateFile\0"
                    | b"NtOpenFile\0"
                    | b"NtQueryAttributesFile\0"
                    | b"NtQueryFullAttributesFile\0"
            )
    };
    // The last `NET_SLOTS` entries are the socket stubs; without `--net` they
    // stay unattached, so an unrelated worker never pays for patching ws2_32.
    const NET_SLOTS: usize = 9;
    let mut targets: [*mut c_void; SLOTS] = [std::ptr::null_mut(); SLOTS];
    for i in 0..SLOTS {
        if i >= SLOTS - NET_SLOTS && !protocol::client::net_gated() {
            continue;
        }
        targets[i] = find_export(specs[i].0, specs[i].1);
    }
    if targets[0].is_null() || targets[1].is_null() {
        return Err("launch exports missing".into());
    }

    // Driven through `detours_sys` directly: the transaction must contain the
    // calling thread, otherwise the commit cannot fix up an instruction pointer
    // that currently sits inside one of the targets. The crate wrapper drops the
    // return status, which hid exactly this failure.
    unsafe {
        let status = detours_sys::DetourTransactionBegin();
        if status != 0 {
            return Err(format!("DetourTransactionBegin: {status}"));
        }
        // `detours_sys` speaks winapi's `c_void`; ours is `std::ffi::c_void`.
        detours_sys::DetourUpdateThread(GetCurrentThread() as *mut _);
        let enrolled = if std::env::var("SBX_ENLIST").is_ok() { enlist_threads() } else { Vec::new() };
        // Per-attach status matters: a failed attach leaves the pointer at the
        // original function, which then looks like "stub never fires".
        let mut attached = String::new();
        // `SBX_ONLY=0,2,5` (diagnostics): attach only these slots.
        let only: Option<Vec<usize>> = std::env::var("SBX_ONLY")
            .ok()
            .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect());
        for i in 0..SLOTS {
            if let Some(o) = &only {
                if !o.contains(&i) {
                    continue;
                }
            }
            if early_owned(i) {
                attached.push_str(&format!(" {i}:early"));
                continue;
            }
            if targets[i].is_null() {
                attached.push_str(&format!(" {}:missing", i));
                continue;
            }
            let st = detours_sys::DetourAttach(&mut targets[i], stubs[i]);
            attached.push_str(&format!(" {i}:{st}"));
            // Keep the value the attach saw even when it failed, so the stub can
            // still forward instead of jumping to a half-written trampoline.
            if st != 0 {
                targets[i] = find_export(specs[i].0, specs[i].1);
            }
        }
        // The stubs go live the moment the transaction commits, and a call can
        // arrive before the slots are written: an empty slot is a jump to address
        // 0, and the faulting thread then stays there. Originals are stored first,
        // the trampolines after a commit that took effect.
        for i in 0..SLOTS {
            slots[i].store(targets[i] as usize, Ordering::SeqCst);
        }
        tel(&format!("install: attach{attached}"));
        let status = detours_sys::DetourTransactionCommit();
        for t in enrolled {
            CloseHandle(t);
        }
        if status != 0 {
            let err = GetLastError();
            // A failed commit leaves the pointers at the originals stored above,
            // so the stubs keep forwarding instead of jumping to null.
            tel(&format!("install: commit failed {status} err={err}"));
            return Err(format!("DetourTransactionCommit: {status} (last error {err})"));
        }
        for i in 0..SLOTS {
            slots[i].store(targets[i] as usize, Ordering::SeqCst);
        }
    }

    for i in 0..SLOTS {
        slots[i].store(targets[i] as usize, Ordering::SeqCst);
    }
    // Both launch names share one trampoline: `stub_cpw` reads ORIG_CPW, the
    // older ntdll path reads ORIG_FORK.
    ORIG_FORK.store(targets[1] as usize, Ordering::SeqCst);
    // An ORIG that came back null is a stub that jumps to address 0 the first time
    // it takes its pass-through (`None => pass(orig)`): that is the `natex_ex` AV
    // at RIP 0 after a brokered open. Resolve those by name here, so the stub has
    // something to call no matter what the transaction produced.
    let repair: [(usize, &AtomicUsize, (&[u8], &[u8])); 10] = [
        (0, &ORIG_OPEN, specs[0]),
        (1, &ORIG_CPW, specs[1]),
        (2, &ORIG_CREATE_EX, specs[2]),
        (3, &ORIG_CREATE_FILE, specs[3]),
        (4, &ORIG_OPEN_FILE, specs[4]),
        (5, &ORIG_OPEN_KEY, specs[5]),
        (6, &ORIG_OPEN_KEY_EX, specs[6]),
        (7, &ORIG_CREATE_KEY, specs[7]),
        (8, &ORIG_QUERY_ATTR, specs[8]),
        (9, &ORIG_QUERY_FULL, specs[9]),
    ];
    for (_i, slot, spec) in repair {
        if slot.load(Ordering::SeqCst) != 0 {
            continue;
        }
        let p = find_export(spec.0, spec.1) as usize;
        if p != 0 {
            slot.store(p, Ordering::SeqCst);
        }
    }
    // Detours only rewrites the pointer variable when the commit applied the
    // attach; an unchanged value means the transaction did not take effect.
    tel(&format!(
        "install: swapped open={} cpw={} cpex={} cpexptr={:p}/{:p} file={} key={}",
        targets[0] as usize != find_export(specs[0].0, specs[0].1) as usize,
        targets[1] as usize != find_export(specs[1].0, specs[1].1) as usize,
        targets[2] as usize != find_export(specs[2].0, specs[2].1) as usize,
        targets[2],
        find_export(specs[2].0, specs[2].1),
        !targets[3].is_null(),
        !targets[5].is_null()
    ));
    Ok(())
}

fn find_export(module: &[u8], name: &[u8]) -> *mut c_void {
    unsafe {
        // `module` is an ASCII name, so the A variant is the correct lookup;
        // GetProcAddress itself is always ANSI.
        let base = GetModuleHandleA(module.as_ptr());
        if base.is_null() {
            return std::ptr::null_mut();
        }
        GetProcAddress(base, name.as_ptr())
    }
}

// ------------------------------------------------------------------ tracing

fn log_path() -> Option<std::path::PathBuf> {
    static LOG: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    LOG.get_or_init(|| {
        // SBX_HIT_LOG is set by the broker; the temp fallback keeps a worker that was
        // started by hand (or with the variable stripped) traceable.
        let path = std::env::var("SBX_HIT_LOG").map(std::path::PathBuf::from).unwrap_or_else(|_| {
            let mut p = std::env::temp_dir();
            p.push(format!("sbxhook-{}.log", unsafe { GetCurrentProcessId() }));
            p
        });
        Some(path)
    }).clone()
}

/// The log file, opened **once before the detours are installed** and written
/// through the raw handle from then on.
///
/// Reopening the log by path per line made every trace line depend on a brokered
/// `NtCreateFile`: a policy that does not cover the work directory, a broker that
/// died, or a nested relay could all drop lines — including the `armed` marker and
/// the `broker dead` line the cases grep for, and a single dropped `hit(` open
/// left the `IN_HIT` rail set and silenced the whole remaining trace.
static LOG_HANDLE: AtomicUsize = AtomicUsize::new(0);

fn log_open_once() {
    if LOG_HANDLE.load(Ordering::SeqCst) != 0 {
        return;
    }
    let Some(path) = log_path() else { return };
    let mut wide = [0u16; 320];
    let s = path.to_string_lossy();
    let mut n = 0usize;
    for c in s.encode_utf16() {
        if n + 1 >= wide.len() {
            return;
        }
        wide[n] = c;
        n += 1;
    }
    wide[n] = 0;
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x4, // FILE_APPEND_DATA — one handle, append-only, shared
            3,   // FILE_SHARE_READ | FILE_SHARE_WRITE
            std::ptr::null_mut(),
            4, // OPEN_ALWAYS
            0x80,
            std::ptr::null_mut(),
        )
    };
    if h != usize::MAX as *mut c_void && !h.is_null() {
        LOG_HANDLE.store(h as usize, Ordering::SeqCst);
    }
}

/// One line, one `WriteFile`. Append-mode writes of a single call do not
/// interleave, so several threads can share the handle without tearing lines.
fn dbg(what: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open("C:\\Users\\Public\\sbx-dbg.log") {
        let _ = writeln!(f, "{} {}", std::process::id(), what);
    }
}

fn log_write(line: &str) {
    let h = LOG_HANDLE.load(Ordering::SeqCst) as *mut c_void;
    if h.is_null() {
        // Fallback for a worker that never got the handle (open failed at boot).
        let Some(path) = log_path() else { return };
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            use std::io::Write;
            let _ = f.write_all(line.as_bytes());
        }
        return;
    }
    let mut wrote = 0u32;
    unsafe {
        WriteFile(h, line.as_ptr() as *const c_void, line.len() as u32, &mut wrote, std::ptr::null_mut())
    };
}

/// `hit("CF enter")` runs for *every* brokered open, so the line is rendered into
/// a stack buffer instead of a heap `format!` string. Callers that build their own
/// message with `format!` still allocate once — that is theirs, not the logger's.
const LINE_MAX: usize = 512;

struct StackLine<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for StackLine<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.len + s.len() > self.buf.len() {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

/// Renders `args` and writes the result through the raw handle. A line that does
/// not fit (or ends inside a multi-byte character, e.g. in an object name) is
/// rendered again on the heap, so nothing is ever truncated.
fn log_args(args: core::fmt::Arguments<'_>) {
    let mut buf = [0u8; LINE_MAX];
    let mut line = StackLine { buf: &mut buf, len: 0 };
    let written = core::fmt::write(&mut line, args).is_ok();
    let len = line.len;
    drop(line);
    if written {
        if let Ok(s) = core::str::from_utf8(&buf[..len]) {
            log_write(s);
            return;
        }
    }
    log_write(&args.to_string());
}

fn emit(what: &str) {
    log_args(format_args!("{} {} {}\n", unsafe { GetCurrentProcessId() }, unsafe { GetCurrentThreadId() }, what));
}

fn tel(what: &str) {
    emit(what)
}

fn hit(what: &str) {
    // Rail against recursion through the broker: a log write no longer opens a
    // file, but the same thread can still re-enter through an allocation or an
    // `OutputDebugString`-style path.
    if IN_HIT.swap(true, Ordering::SeqCst) {
        return;
    }
    // `[loader-late]` turns "this worker runs behind a loader that was not ready"
    // into a property of every line instead of one early line nobody scrolled
    // back to.
    log_args(format_args!(
        "{} {}{}\n",
        unsafe { GetCurrentProcessId() },
        what,
        if LOADER_LATE.load(Ordering::Relaxed) { " [loader-late]" } else { "" },
    ));
    IN_HIT.store(false, Ordering::SeqCst);}

/// The broker is gone (the protocol client latches it on the first `BROKER_DEAD`
/// round trip). Said once — tests grep the hook log for exactly this string, and
/// every stub is a passthrough from here on, so a per-call line would bury it.
static BROKER_DEAD_SAID: AtomicBool = AtomicBool::new(false);

fn note_dead(why: &str) {
    if ipc::dead() && !BROKER_DEAD_SAID.swap(true, Ordering::SeqCst) {
        tel(&format!("broker dead ({why}) - calls pass through from here"));
    }
}

// ------------------------------------------------------------------ stubs

unsafe extern "system" fn stub_open(
    handle_out: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    client_id: *mut ClientId,
) -> NtStatus {
    let orig: PfnOpenProcess = std::mem::transmute(ORIG_OPEN.load(Ordering::SeqCst));

    // `handle_out` was the member the condition forgot (it tested `client_id`
    // twice), so a call without an out pointer still went down the relay path.
    if client_id.is_null() || object_attributes.is_null() || handle_out.is_null() {
        return orig(handle_out, desired_access, object_attributes, client_id);
    }
    if !armed(orig as usize) {
        return orig(handle_out, desired_access, object_attributes, client_id);
    }

    let pid = (*client_id).unique_process as usize as u32;
    // The mask travels in its own argument; ObjectAttributes.attributes only
    // carries OBJ_* flags, so reading it there yielded 0 for every call.
    let access = desired_access;
    hit(&format!("OPEN pid={pid} access={access:#x}"));

    match ipc::open_process(pid, access) {
        Ok(rep) if rep.ntstatus >= 0 && rep.handle != 0 => {
            if !handle_out.is_null() {
                *handle_out = rep.handle as HANDLE;
            }
            STATUS_SUCCESS
        }
        Ok(rep) => {
            if !handle_out.is_null() {
                *handle_out = std::ptr::null_mut();
            }
            rep.ntstatus
        }
        Err(e) => {
            tel(&format!("open fallback: {e}"));
            note_dead(&e);
            orig(handle_out, desired_access, object_attributes, client_id)
        }
    }
}

unsafe extern "system" fn stub_create_ex(
    process_out: *mut HANDLE,
    desired_access: u32,
    attributes: *mut c_void,
    parent: HANDLE,
    flags: u32,
    section: HANDLE,
    debug_port: *mut c_void,
    exception_port: *mut c_void,
    in_job: u8,
) -> NtStatus {
    let orig: PfnCreateProcessEx = std::mem::transmute(ORIG_CREATE_EX.load(Ordering::SeqCst));
    let pass = |orig: PfnCreateProcessEx| {
        orig(process_out, desired_access, attributes, parent, flags, section, debug_port, exception_port, in_job)
    };
    if !armed(orig as usize) {
        return pass(orig);
    }

    hit("CREATE_PROCESS_EX");
    tel("cpex: enter");

    // The broker performs the call itself from the *section* the caller built:
    // the restricted token is refused by `NtCreateProcessEx` on most images. A
    // broker that could not try answers ACT_PASS and the real call below runs.
    let mut req = protocol::ProcessFromSectionReq {
        section: (section as isize as i64) as u64,
        access: desired_access,
        attributes: 0,
        parent: (parent as isize as i64) as u64,
        flags,
        name: String::new(),
        in_job: in_job as u32,
        debug_port: (debug_port as isize as i64) as u64,
        exception_port: (exception_port as isize as i64) as u64,
    };
    if !attributes.is_null() {
        let oa = &*(attributes as *const ObjectAttributes);
        req.attributes = oa.attributes;
        if !oa.name.is_null() {
            let us = &*(oa.name as *const UnicodeString);
            if !us.buffer.is_null() && us.length > 0 {
                req.name = String::from_utf16_lossy(std::slice::from_raw_parts(
                    us.buffer,
                    (us.length / 2) as usize,
                ));
            }
        }
    }
    match ipc::process_from_section(&req) {
        Ok(r) if r.action == protocol::ACT_ALLOW => {
            tel(&format!("cpex: broker status={:#x} pid={}", r.ntstatus, r.pid));
            if r.ntstatus >= 0 && !process_out.is_null() {
                *process_out = r.process as HANDLE;
                LAST_NATIVE_PID.store(r.pid, Ordering::SeqCst);
            }
            return r.ntstatus;
        }
        Ok(_) => tel("cpex: broker passed"),
        Err(e) => tel(&format!("cpex: relay failed: {e}")),
    }

    // A native child is created from an image section and only gets its first
    // thread afterwards, so there is nothing to suspend: the broker has to patch
    // the mapped image and arm it before we return, or the thread the caller is
    // about to create would run unhooked (DESIGN §7.2). Adoption is still
    // best-effort here: the lowbox token refuses the Ex call itself with
    // STATUS_ACCESS_DENIED on most images, and a failed adopt must not take a
    // child away that the caller could still use.
    let st = pass(orig);
    if st < 0 || process_out.is_null() {
        return st;
    }
    let process = *process_out;
    let pid = GetProcessId(process);
    LAST_NATIVE_PID.store(pid, Ordering::SeqCst);
    match ipc::adopt_as(pid, 1) {
        Ok(r) if r.ntstatus >= 0 => {
            tel(&format!("cpex: adopted pid={pid}"));
            st
        }
        other => {
            let why = match other {
                Ok(r) => format!("status {:#x}", r.ntstatus),
                Err(e) => e,
            };
            tel(&format!("cpex: adopt not possible pid={pid}: {why}"));
            st
        }
    }
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_chars: u32,
    y_chars: u32,
    fill: u32,
    flags: u32,
    show: u16,
    cb_reserved: u16,
    /// `lpReserved2` sits between `cbReserved2` and `hStdInput` and is 8 bytes wide
    /// on x64 — its missing 4-byte padding is what pushed every `hStd*` member one
    /// slot too high, so kernelbase read the three std handles from the wrong
    /// offsets. With the field present `SI_PAD` is 0 on both widths: `hStdInput` is
    /// at 0x50 (x64) / 0x38 (x86) and the tail padding falls out of `repr(C)`.
    reserved2: *mut u8,
    std_in: HANDLE,
    std_out: HANDLE,
    std_err: HANDLE,
    pad: [u8; SI_PAD],
}

const SI_PAD: usize = 0;

const _: () = assert!(std::mem::size_of::<StartupInfoW>() == if WIDTH_64 { 104 } else { 68 });
const _: () = assert!(std::mem::offset_of!(StartupInfoW, std_in) == if WIDTH_64 { 0x50 } else { 0x38 });
const _: () = assert!(std::mem::offset_of!(StartupInfoW, std_out) == if WIDTH_64 { 0x58 } else { 0x3C });
const _: () = assert!(std::mem::offset_of!(StartupInfoW, std_err) == if WIDTH_64 { 0x60 } else { 0x40 });

/// `STARTUPINFOEXW`: the plain structure followed by the attribute-list pointer.
/// Only used to install `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`.
#[repr(C)]
struct StartupInfoExW {
    si: StartupInfoW,
    list: *mut c_void,
}

const EXTENDED_STARTUPINFO: u32 = 0x0008_0000;
const PARENT_PROCESS_ATTR: usize = 0x0002_0000;

/// `PROCESS_INFORMATION` as the caller's `out` block. Spelling it out beats
/// casting to `[usize; 4]`: on i686 `dwProcessId`/`dwThreadId` are 32-bit and sit
/// at 0x08/0x0C, not at the 8-byte stride the array cast assumed (it read the pid
/// out of `dwThreadId|dwProcessId`'s high half).
#[repr(C)]
struct ProcessInformation {
    process: HANDLE,
    thread: HANDLE,
    pid: u32,
    tid: u32,
}

const _: () = assert!(std::mem::size_of::<ProcessInformation>() == if WIDTH_64 { 24 } else { 16 });
const _: () = assert!(std::mem::offset_of!(ProcessInformation, pid) == if WIDTH_64 { 16 } else { 8 });

#[link(name = "kernel32")]
extern "system" {
    fn InitializeProcThreadAttributeList(list: *mut c_void, count: u32, flags: u32, size: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        prev: *mut c_void,
        ret: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
}

type PfnCreateProcessInternalW = unsafe extern "system" fn(
    HANDLE,
    *const u16,
    *mut u16,
    *mut c_void,
    *mut c_void,
    i32,
    u32,
    *mut c_void,
    *const u16,
    *mut StartupInfoW,
    *mut c_void,
    *mut HANDLE,
) -> i32;

/// Copy a NUL-terminated wide string out of the caller's memory.
unsafe fn read_w(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    while *p.add(n) != 0 && n < 32_768 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// `lpApplicationName` is optional: without it the image is the first token of
/// the command line, which is also what the real function would do.
unsafe fn first_token(cmd: *const u16) -> String {
    let full = read_w(cmd);
    let t = full.trim_start();
    if t.starts_with('"') {
        return t[1..].split('"').next().unwrap_or("").to_string();
    }
    t.split_whitespace().next().unwrap_or("").to_string()
}

unsafe extern "system" fn stub_cpw(
    token: HANDLE,
    app_in: *const u16,
    cmd_in: *mut u16,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: i32,
    flags: u32,
    env: *mut c_void,
    cwd_in: *const u16,
    si_in: *mut StartupInfoW,
    pi: *mut c_void,
    new_token: *mut HANDLE,
) -> i32 {
    let orig: PfnCreateProcessInternalW = std::mem::transmute(ORIG_CPW.load(Ordering::SeqCst));
    let pass = |orig: PfnCreateProcessInternalW| {
        orig(
            token, app_in, cmd_in, process_attributes, thread_attributes, inherit, flags, env,
            cwd_in, si_in, pi, new_token,
        )
    };
    if orig as usize == 0 || !armed(orig as usize) {
        return pass(orig);
    }


    // Force the child to come up suspended and let kernelbase run its *whole*
    // post-create sequence before anything touches the new process. That ordering
    // is what the ntdll-level hook could not have: there the stub had to return
    // before kernelbase did its work, so an injection in between broke it
    // (CreateProcessW came back with ACCESS_DENIED).
    let want_resume = flags & CREATE_SUSPENDED == 0;
    // Reparent: the child is created by the *broker* instead of by us. The worker
    // can die without the child losing its parent, and the child stays reachable
    // for the broker even after the worker is gone. A caller that already passed
    // its own attribute list is left alone (merging lists is not worth it here).
    let broker = ipc::broker_handle();
    let mut siex = StartupInfoExW { si: unsafe { std::mem::zeroed() }, list: std::ptr::null_mut() };
    let mut list = [0usize; 8];
    let mut si_use = si_in;
    let mut reparented = false;
    let mut size = std::mem::size_of::<[usize; 8]>();
    let mut ok_init = 0;
    let mut e_init = 0;
    if !broker.is_null() && flags & EXTENDED_STARTUPINFO == 0 && std::env::var_os("SBX_NOREPARENT").is_none() {
        ok_init = InitializeProcThreadAttributeList(list.as_mut_ptr() as *mut c_void, 1, 0, &mut size);
        e_init = unsafe { GetLastError() };
        if ok_init != 0
            && UpdateProcThreadAttribute(
                list.as_mut_ptr() as *mut c_void,
                0,
                PARENT_PROCESS_ATTR,
                &broker as *const HANDLE as *mut c_void,
                std::mem::size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
        {
            if !si_in.is_null() {
                std::ptr::copy_nonoverlapping(
                    si_in as *const u8,
                    &mut siex.si as *mut StartupInfoW as *mut u8,
                    std::mem::size_of::<StartupInfoW>(),
                );
            }
            siex.si.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            siex.list = list.as_mut_ptr() as *mut c_void;
            // The child inherits its handles from the *broker*, not from the
            // caller, so the caller's std handle values are meaningless in it. A
            // grandchild that kept them died in its CRT initialisation
            // (`STATUS_DLL_INIT_FAILED`, cmd.exe as the worst case) before any of
            // our code ran. The broker's own three handles are inheritable and
            // valid in the new process by construction.
            let std = ipc::broker_std();
            if !si_in.is_null() && (!std[1].is_null() || !std[2].is_null()) {
                siex.si.flags |= STARTF_USESTDHANDLES;
                if !std[0].is_null() {
                    siex.si.std_in = std[0];
                }
                if !std[1].is_null() {
                    siex.si.std_out = std[1];
                }
                if !std[2].is_null() {
                    siex.si.std_err = std[2];
                }
            }
            si_use = &mut siex.si;
            reparented = true;
        }
    }
    tel(&format!("reparent={reparented} broker={broker:p} init={ok_init} e={e_init} size={size} tok={token:p} flags={flags:x} si={si_in:p}"));
    // The attribute calls leave their own last-error behind (ERROR_ALREADY_EXISTS),
    // which the caller would attribute to CreateProcessW.
    unsafe { SetLastError(0) };
    let mut flags = flags;
    if reparented {
        flags |= EXTENDED_STARTUPINFO;
    }
    // `EXTENDED_STARTUPINFO_PRESENT` may only be set when `si_use` really is a
    // `STARTUPINFOEXW`. It used to be OR-ed in unconditionally, so a caller that
    // passed a plain `STARTUPINFOW` (cb = 104/68) had kernelbase read the
    // attribute-list pointer from memory behind its own structure.
    let ext = if reparented || flags & EXTENDED_STARTUPINFO != 0 { EXTENDED_STARTUPINFO } else { 0 };
    // A NULL `lpProcessInformation` is legal for CreateProcessW and
    // CreateProcessInternalW then keeps nothing. Without a substitute the stub
    // could not know the pid, so the child came up suspended and simply stayed
    // that way (leaked: no adopt, no resume). Two failures follow from it: the
    // caller's `--` and handles are irrelevant — we create, adopt and resume
    // ourselves and close both handles again.
    let caller_pi_null = pi.is_null();
    let mut local_pi: ProcessInformation = std::mem::zeroed();
    let pi: *mut c_void = if caller_pi_null {
        &mut local_pi as *mut ProcessInformation as *mut c_void
    } else {
        pi
    };
    tel(&format!("cpw: orig enter rep={reparented} inh={inherit} fl={flags:#x}"));
    let mut ok = orig(
        token, app_in, cmd_in, process_attributes, thread_attributes,
        if reparented { 0 } else { inherit },
        flags | CREATE_SUSPENDED | ext
            | if reparented { CREATE_NO_WINDOW } else { 0 },
        env, cwd_in, si_use, pi, new_token,
    );
    tel(&format!("cpw: orig ret ok={ok} err={}", unsafe { GetLastError() }));
    tel(&format!("cpw: A pid={} tid={}", std::process::id(), unsafe { GetCurrentThreadId() }));
    if reparented {
        DeleteProcThreadAttributeList(list.as_mut_ptr() as *mut c_void);
        tel("cpw: B deleted list");
        // The attribute APIs leave their own last-error behind; the caller would
        // read it as the outcome of CreateProcessW.
        if ok != 0 {
            unsafe { SetLastError(0) }
        }
        tel("cpw: B1 lasterr cleared");
        if ok == 0 {
            let e = unsafe { GetLastError() };
            tel(&format!("reparent attempt failed: {e}"));
            eprintln!("[hook] reparent attempt failed: {e}");
            ok = orig(
                token, app_in, cmd_in, process_attributes, thread_attributes, inherit,
                (flags & !EXTENDED_STARTUPINFO) | CREATE_SUSPENDED, env, cwd_in, si_in, pi, new_token,
            );
        }
    }
    if ok == 0 {
        return 0;
    }
    // PROCESS_INFORMATION: hProcess, hThread, dwProcessId, dwThreadId.
    let pi = pi as *mut ProcessInformation;
    let (process, thread, pid) = ((*pi).process, (*pi).thread, (*pi).pid);
    tel(&format!("cpw: C pi p={process:p} pid={pid}"));
    let app = if !app_in.is_null() { read_w(app_in) } else { first_token(cmd_in) };
    tel("cpw: D app read");
    tel(&format!("cpw: E adopt begin tid={}", unsafe { GetCurrentThreadId() }));
    match ipc::adopt(pid) {
        Ok(r) if r.ntstatus >= 0 => {
            tel(&format!("cpw: adopted pid={pid} app={app:?}"));
            tel(&format!("cpw: handles p={process:p} t={thread:p} resume={want_resume}"));
            if want_resume {
                tel("cpw: resuming");
                ResumeThread(thread);
                tel("cpw: resumed");
            }
            tel("cpw: returning 1");
            if caller_pi_null {
                // Nobody else will see these handles; the child keeps running.
                CloseHandle(thread);
                CloseHandle(process);
            }
            // The adopt traffic sets its own last-error; the caller reads it as the
            // outcome of CreateProcessW.
            unsafe { SetLastError(0) };
            1
        }
        other => {
            let why = match other {
                Ok(r) => format!("status {:#x}", r.ntstatus),
                Err(e) => e,
            };
            tel(&format!("cpw: adopt failed pid={pid}: {why}"));
            note_dead(&why);
            eprintln!("[hook] adopt failed: {why}");
            TerminateProcess(process, 1);
            CloseHandle(thread);
            CloseHandle(process);
            SetLastError(5);
            0
        }
    }
}

/// Pre-flight for every stub: armed, a real original pointer, and not already
/// inside a round trip (a stub that calls itself recurses through the broker).
fn armed(orig: usize) -> bool {
    ARMED.load(Ordering::SeqCst) && orig != 0 && !in_call()
}

// Crash reporting: a vectored handler that only names the faulting address, so a
// fault inside a detour is not a blind exit code. First-chance, chained back.
static VEH: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord,
    address: *mut c_void,
    num_params: u32,
    // ULONG_PTR[15] — 4-byte elements on i686, 8-byte on x64, so the whole record
    // is 80 bytes there and 152 here.
    information: [usize; 15],
}

#[repr(C)]
struct ExceptionPointers {
    record: *mut ExceptionRecord,
    context: *mut c_void,
}

const _: () = assert!(std::mem::size_of::<ExceptionRecord>() == if WIDTH_64 { 152 } else { 80 });
const _: () = assert!(std::mem::offset_of!(ExceptionRecord, information) == if WIDTH_64 { 32 } else { 20 });

unsafe extern "system" fn crash_log(info: *mut ExceptionPointers) -> i32 {
    let rec = (*info).record;
    if rec.is_null() {
        return 0;
    }
    // A nested fault (the recorder itself walking a bad stack) must not recurse.
    if CRASHING.swap(true, Ordering::SeqCst) {
        return 0;
    }
    let mut detail = String::new();
    for i in 0..(*rec).num_params.min(4) as usize {
        detail.push_str(&format!(" [{i}]={:#x}", (*rec).information[i]));
    }
    hit(&format!("CRASH code={:#x} at={:p}{detail}", (*rec).code, (*rec).address));
    CRASHING.store(false, Ordering::SeqCst);
    0 // EXCEPTION_CONTINUE_SEARCH
}

static CRASHING: AtomicBool = AtomicBool::new(false);

unsafe fn watch_crashes() {
    let p = find_export(b"kernel32.dll\0", b"AddVectoredExceptionHandler\0");
    if p.is_null() {
        hit("vee missing");
        return;
    }
    let add: unsafe extern "system" fn(u32, *mut c_void) -> *mut c_void = std::mem::transmute(p);
    let h = add(1, crash_log as *mut c_void);
    VEH.store(h as usize, Ordering::SeqCst);
    hit("vee installed");
}
// ------------------------------------------------------- object opens
//
// File and registry opens are the sandbox's substance: the lowbox token alone
// decides them today, and every decision the broker wants to make has to pass
// through here. Two properties keep it safe:
//
// * the stub decides nothing. It sends bytes and takes the answer (allow →
//   handle, deny → status, pass → the real API).
// * a handle arriving from the broker is already valid *in this process*, so
//   nothing has to be re-duplicated on this side.
//
// `NtCreateFile`/`NtOpenFile` are hooked rather than `CreateFileW`: every Win32
// flavour (and msvcrt) ends here, and `NtCreateFile` is also what the loader
// uses for images, so nothing can skip the funnel.

#[repr(C)]
pub struct IoStatusBlock {
    status: NtStatus,
    information: usize,
}

const _: () = assert!(std::mem::size_of::<IoStatusBlock>() == if WIDTH_64 { 16 } else { 8 });
const _: () = assert!(std::mem::offset_of!(IoStatusBlock, information) == if WIDTH_64 { 8 } else { 4 });

type PfnCreateFile = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    *mut i64,
    u32,
    u32,
    u32,
    u32,
    *mut c_void,
    u32,
) -> NtStatus;
type PfnOpenFile =
    unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, *mut IoStatusBlock, u32, u32) -> NtStatus;
type PfnQueryAttributes = unsafe extern "system" fn(*mut ObjectAttributes, *mut c_void) -> NtStatus;
type PfnQueryFullAttributes = PfnQueryAttributes;
type PfnDirObject = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes) -> NtStatus;
type PfnCreateEvent = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u32, u8) -> NtStatus;
type PfnSetInformationProcess = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32) -> NtStatus;
type PfnCreateBoundary = unsafe extern "system" fn(*const u16, u32) -> HANDLE;
type PfnAddSidToBoundary = unsafe extern "system" fn(*mut HANDLE, *mut c_void) -> i32;
type PfnCreateSection = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, *mut i64, u32, u32, HANDLE) -> NtStatus;
type PfnDuplicateToken = unsafe extern "system" fn(HANDLE, u32, *mut ObjectAttributes, u8, u32, *mut HANDLE) -> NtStatus;
type PfnOpenProcessTokenEx = unsafe extern "system" fn(HANDLE, u32, u32, *mut HANDLE) -> NtStatus;
type PfnCreateMutant = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u8) -> NtStatus;
type PfnCreateKeyedEvent = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u32) -> NtStatus;
type PfnCreateSemaphore = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, i32, i32) -> NtStatus;
type PfnQueryInformationToken =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> NtStatus;
type PfnOpenKey = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes) -> NtStatus;
type PfnOpenKeyEx = unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u32) -> NtStatus;
type PfnCreateKey = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut ObjectAttributes,
    u32,
    *mut UnicodeString,
    *mut u32,
) -> NtStatus;

static ORIG_CREATE_FILE: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_FILE: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_KEY: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_KEY_EX: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_KEY: AtomicUsize = AtomicUsize::new(0);
static ORIG_QUERY_ATTR: AtomicUsize = AtomicUsize::new(0);
static ORIG_QUERY_FULL: AtomicUsize = AtomicUsize::new(0);
static ORIG_QUERY_TOKEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DIR: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_DIR: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_EVENT: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_EVENT: AtomicUsize = AtomicUsize::new(0);
static ORIG_SET_INFO: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_BD: AtomicUsize = AtomicUsize::new(0);
static ORIG_ADD_SID_BD: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_SECTION: AtomicUsize = AtomicUsize::new(0);
static ORIG_DUP_TOKEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_PROC_TOKEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_MUTANT: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_KEYED: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_SEMA: AtomicUsize = AtomicUsize::new(0);

/// Re-entrancy rail around everything that talks to the broker. A nested call
/// (logging, the allocator, an open inside the loader) falls through to the real
/// API because `armed()` also checks this flag.
fn enter() -> bool {
    IN_CALL.with(|c| {
        if c.get() {
            false
        } else {
            c.set(true);
            true
        }
    })
}

fn leave() {
    IN_CALL.with(|c| c.set(false));
}

/// Everything one open needs. `attributes`/`root`/`name` stay relative and in NT
/// form on purpose: the broker resolves them with the kernel, not with string
/// surgery here.
#[derive(Default)]
struct OpenArgs {
    kind: u32,
    access: u32,
    oa: *mut ObjectAttributes,
    allocation: u64,
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
    title_index: u32,
    /// 0 = open, 1 = basic attribute query, 2 = full (network open) query.
    query: u32,
    /// Class-specific create arguments and the section file handle.
    arg1: u32,
    arg2: u32,
    arg3: u64,
    aux: u64,
}

/// Send one request and return the broker's answer. `None` means "no decision
/// available" (pass, transport error) and the caller must call the real function.
unsafe fn send_open(a: &OpenArgs) -> Option<protocol::ObjectOpenRep> {
    let oa = &*a.oa;
    let name = if oa.name.is_null() {
        String::new()
    } else {
        let us = &*(oa.name as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            String::new()
        } else {
            String::from_utf16_lossy(std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize))
        }
    };
    let req = protocol::ObjectOpenReq {
        kind: a.kind,
        access: a.access,
        attributes: oa.attributes,
        name,
        // Sign-extended, not zero-extended: a predefined root is a *reserved*
        // handle value (0x8000_0002 for HKEY_LOCAL_MACHINE, and the same form for
        // the file pseudo-roots), and the broker recognises that family by its
        // canonical 64-bit spelling (>= 0xFFFF_FF00_0000_0000). `oa.root as u64`
        // on i686 turned 0x8000_0002 into 0x0000_0000_8000_0002, which the broker
        // took for an ordinary handle, failed to duplicate, and answered with
        // `pass` — so no `reg` deny rule could ever apply to such an open.
        // Through kernelbase the value is a real handle (measured: root=0x114 for
        // `RegOpenKeyExW(HKEY_LOCAL_MACHINE, …)`); this only covers callers that
        // hand the raw HKEY to the NT API.
        root: (oa.root as isize as i64) as u64,
        allocation: a.allocation,
        file_attributes: a.file_attributes,
        share: a.share,
        disposition: a.disposition,
        options: a.options,
        title_index: a.title_index,
        class: String::new(),
        query: a.query,
        arg1: a.arg1,
        arg2: a.arg2,
        arg3: a.arg3,
        aux: a.aux,
    };
    // Per-width segment read; a fixed `gs:[0x30]` reported the wrong pointer (and
    // in a WOW64 worker a WOW64 TEB, not a 32-bit one) for every i686 open.
    let selfp = current_teb();
    tel(&format!(
        "enter teb={selfp:#x} kind={} root={:#x} name={:?}",
        a.kind, req.root, req.name
    ));
    let rep = match ipc::open_object(&req) {
        Ok(r) => r,
        Err(e) => {
            tel(&format!("open relay failed: {e} name={:?}", req.name));
            note_dead(&e);
            return None;
        }
    };
    hit(&format!("OPENOBJ {} q={} action={} -> {:#x}", req.name, a.query, rep.action, rep.ntstatus));
    if rep.action == protocol::ACT_PASS {
        return None;
    }
    Some(rep)
}

/// Answer an open into the caller's out-parameters.
unsafe fn relay_open(a: &OpenArgs, handle_out: *mut HANDLE, iosb: *mut IoStatusBlock) -> Option<NtStatus> {
    let rep = send_open(a)?;
    if !handle_out.is_null() {
        *handle_out = rep.handle as usize as HANDLE;
    }
    if !iosb.is_null() {
        (*iosb).status = rep.ntstatus;
        (*iosb).information = rep.information as usize;
    }
    Some(rep.ntstatus)
}

/// Sizes the two attribute queries answer with, on **both** widths.
///
/// `FILE_BASIC_INFORMATION` (4×`LARGE_INTEGER` + `FileAttributes`) and
/// `FILE_NETWORK_OPEN_INFORMATION` (6×`LARGE_INTEGER` + `FileAttributes`) are the
/// same on x86 only because `LARGE_INTEGER` keeps 8-byte alignment there; nothing
/// in either struct is pointer-sized, so the numbers do not move with the width
/// (unlike every other structure in this file, which does).
///
/// The mirrors below pin that: `size_of::<FileBasicInformation>() == 40` is the
/// exact kernel size, and the network-open one asserts `>= 56`, because 56 is the
/// *wire* size the broker sends back and the real structure rounds up to 64 under
/// 8-byte alignment. Widening the wire format to the real size (so `FileAttributes`
/// is not lost) is a protocol change and deliberately not done here.
const FILE_BASIC_INFO_SIZE: usize = 40;
const FILE_NETWORK_OPEN_INFO_SIZE: usize = 56;

#[repr(C)]
struct FileBasicInformation {
    creation: i64,
    access: i64,
    write: i64,
    change: i64,
    attributes: u32,
}

#[repr(C)]
struct FileNetworkOpenInformation {
    creation: i64,
    access: i64,
    write: i64,
    change: i64,
    allocation: i64,
    eof: i64,
    attributes: u32,
}

const _: () = assert!(std::mem::size_of::<FileBasicInformation>() == FILE_BASIC_INFO_SIZE);
// 52 bytes of fields, padded to 56; the wire carries the full 64-byte slot the
// kernel is allowed to write, so the mirror may be shorter than the constant.
const _: () = assert!(std::mem::size_of::<FileNetworkOpenInformation>() <= FILE_NETWORK_OPEN_INFO_SIZE);
const _: () = assert!(std::mem::size_of::<FileNetworkOpenInformation>() <= 64);

/// Answer an attribute query into the caller's fixed-size structure. A short
/// answer would leave the caller's tail uninitialised, so a size mismatch falls
/// back to the real call.
unsafe fn relay_query(a: &OpenArgs, out: *mut c_void, expect: usize) -> Option<NtStatus> {
    let rep = send_open(a)?;
    if rep.ntstatus >= 0 && rep.data.len() != expect {
        return None;
    }
    if out.is_null() || rep.data.is_empty() {
        return Some(rep.ntstatus);
    }
    std::ptr::copy_nonoverlapping(rep.data.as_ptr(), out as *mut u8, rep.data.len());
    Some(rep.ntstatus)
}

unsafe extern "system" fn stub_query_attributes(oa: *mut ObjectAttributes, out: *mut c_void) -> NtStatus {
    let orig: PfnQueryAttributes = std::mem::transmute(ORIG_QUERY_ATTR.load(Ordering::SeqCst));
    let pass = |orig: PfnQueryAttributes| orig(oa, out);
    if oa.is_null() || out.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    hit("CF entered");
    let args = OpenArgs {
        kind: protocol::OPEN_FILE,
        access: 0,
        oa,
        allocation: 0,
        file_attributes: 0,
        share: 0,
        disposition: 0,
        options: 0,
        title_index: 0,
        query: 1,
        ..OpenArgs::default()
    };
    let res = relay_query(&args, out, FILE_BASIC_INFO_SIZE);
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_query_full_attributes(oa: *mut ObjectAttributes, out: *mut c_void) -> NtStatus {
    let orig: PfnQueryFullAttributes = std::mem::transmute(ORIG_QUERY_FULL.load(Ordering::SeqCst));
    let pass = |orig: PfnQueryFullAttributes| orig(oa, out);
    if oa.is_null() || out.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_FILE,
        access: 0,
        oa,
        allocation: 0,
        file_attributes: 0,
        share: 0,
        disposition: 0,
        options: 0,
        title_index: 0,
        query: 2,
        ..OpenArgs::default()
    };
    let res = relay_query(&args, out, FILE_NETWORK_OPEN_INFO_SIZE);
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

/// Instrumentation for the AppContainer loader: every token query is logged with
/// its class and status, so the step a natively created child dies on is visible
/// without a debugger.
unsafe extern "system" fn stub_query_token(
    token: HANDLE,
    class: u32,
    info: *mut c_void,
    len: u32,
    ret: *mut u32,
) -> NtStatus {
    let orig: PfnQueryInformationToken =
        std::mem::transmute(ORIG_QUERY_TOKEN.load(Ordering::SeqCst));
    let st = orig(token, class, info, len, ret);
    if armed(orig as usize) {
        // class 29 is TokenIsAppContainer, 44 is the less-privileged variant: the
        // *value* is what appcore branches on, not the status.
        if (class == 29 || class == 44) && st >= 0 && !info.is_null() && len >= 4 {
            let value = *(info as *const u32);
            tel(&format!("qit class={class} st=0x{st:08x} value={value}"));
        } else {
            tel(&format!("qit class={class} st=0x{st:08x}"));
        }
    }
    st
}

/// Instrumentation, same investigation as `stub_query_token`: directory-object
/// creates and opens with the name and the status.
unsafe fn dir_name(oa: *mut ObjectAttributes) -> String {
    if oa.is_null() || (*oa).name.is_null() {
        return String::new();
    }
    let us = (*oa).name as *mut UnicodeString;
    if (*us).buffer.is_null() {
        return String::new();
    }
    let chars = ((*us).length / 2) as usize;
    String::from_utf16_lossy(std::slice::from_raw_parts((*us).buffer, chars))
}

unsafe extern "system" fn stub_create_dir(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
) -> NtStatus {
    dir_relay(ORIG_CREATE_DIR.load(Ordering::SeqCst), out, access, oa)
}

unsafe extern "system" fn stub_open_dir(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
) -> NtStatus {
    dir_relay(ORIG_OPEN_DIR.load(Ordering::SeqCst), out, access, oa)
}

/// Shared body of the two directory stubs: brokered like a file open, so the
/// lowbox needs no grant on the namespace (the broker holds it instead).
unsafe fn oa_name(oa: *mut ObjectAttributes) -> String {
    if oa.is_null() || (*oa).name.is_null() {
        return String::new();
    }
    let us = (*oa).name as *mut UnicodeString;
    if (*us).buffer.is_null() {
        return String::new();
    }
    let chars = ((*us).length / 2) as usize;
    String::from_utf16_lossy(std::slice::from_raw_parts((*us).buffer, chars))
}

unsafe fn dir_relay(orig_ptr: usize, out: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> NtStatus {
    let orig: PfnDirObject = std::mem::transmute(orig_ptr);
    let pass = |orig: PfnDirObject| orig(out, access, oa);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs { kind: protocol::OPEN_DIR, access, oa, ..OpenArgs::default() };
    let name = oa_name(oa);
    let result = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match result {
        Some(status) => {
            tel(&format!("dir relay done st=0x{status:08x} {name:?}"));
            status
        }
        None => {
            let st = pass(orig);
            tel(&format!("dir pass st=0x{st:08x} h={out:?} {name:?}"));
            st
        }
    }
}

unsafe extern "system" fn stub_create_event(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    kind: u32,
    initial: u8,
) -> NtStatus {
    let orig: PfnCreateEvent = std::mem::transmute(ORIG_CREATE_EVENT.load(Ordering::SeqCst));
    let pass = |o: PfnCreateEvent| o(out, access, oa, kind, initial);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_EVENT,
        access,
        oa,
        disposition: 1,
        arg1: kind,
        arg2: initial as u32,
        ..OpenArgs::default()
    };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_open_event(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
) -> NtStatus {
    let orig: PfnDirObject = std::mem::transmute(ORIG_OPEN_EVENT.load(Ordering::SeqCst));
    let pass = |o: PfnDirObject| o(out, access, oa);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs { kind: protocol::OPEN_EVENT, access, oa, ..OpenArgs::default() };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_set_info(
    process: HANDLE,
    class: u32,
    info: *mut c_void,
    len: u32,
) -> NtStatus {
    let orig: PfnSetInformationProcess = std::mem::transmute(ORIG_SET_INFO.load(Ordering::SeqCst));
    let st = orig(process, class, info, len);
    if armed(orig as usize) {
        tel(&format!("sip class={class} st=0x{st:08x}"));
    }
    st
}

unsafe extern "system" fn stub_create_boundary(name: *const u16, flags: u32) -> HANDLE {
    let orig: PfnCreateBoundary = std::mem::transmute(ORIG_CREATE_BD.load(Ordering::SeqCst));
    let h = orig(name, flags);
    if armed(orig as usize) {
        let mut n = 0usize;
        if !name.is_null() {
            while *name.add(n) != 0 && n < 256 {
                n += 1;
            }
        }
        let text = if n == 0 {
            String::new()
        } else {
            String::from_utf16_lossy(std::slice::from_raw_parts(name, n))
        };
        tel(&format!("cbd h={h:p} {text:?}"));
    }
    h
}

unsafe extern "system" fn stub_add_sid_boundary(bd: *mut HANDLE, sid: *mut c_void) -> i32 {
    let orig: PfnAddSidToBoundary = std::mem::transmute(ORIG_ADD_SID_BD.load(Ordering::SeqCst));
    let st = orig(bd, sid);
    if armed(orig as usize) {
        tel(&format!("abd st=0x{st:08x}"));
    }
    st
}

unsafe extern "system" fn stub_create_section(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    size: *mut i64,
    protect: u32,
    alloc_attr: u32,
    file: HANDLE,
) -> NtStatus {
    let orig: PfnCreateSection = std::mem::transmute(ORIG_CREATE_SECTION.load(Ordering::SeqCst));
    let pass = |o: PfnCreateSection| o(out, access, oa, size, protect, alloc_attr, file);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_SECTION,
        access,
        oa,
        disposition: 1,
        arg1: protect,
        arg2: alloc_attr,
        arg3: if size.is_null() { 0 } else { *size as u64 },
        aux: file as usize as u64,
        ..OpenArgs::default()
    };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_dup_token(
    tok: HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    effective_only: u8,
    kind: u32,
    out: *mut HANDLE,
) -> NtStatus {
    let orig: PfnDuplicateToken = std::mem::transmute(ORIG_DUP_TOKEN.load(Ordering::SeqCst));
    let st = orig(tok, access, oa, effective_only, kind, out);
    if armed(orig as usize) {
        tel(&format!("dtok st=0x{st:08x} kind={kind}"));
    }
    st
}

unsafe extern "system" fn stub_open_proc_token(process: HANDLE, access: u32, attr: u32, out: *mut HANDLE) -> NtStatus {
    let orig: PfnOpenProcessTokenEx = std::mem::transmute(ORIG_OPEN_PROC_TOKEN.load(Ordering::SeqCst));
    let st = orig(process, access, attr, out);
    if armed(orig as usize) {
        tel(&format!("optok st=0x{st:08x} access=0x{access:x}"));
    }
    st
}

unsafe extern "system" fn stub_create_mutant(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    initial: u8,
) -> NtStatus {
    let orig: PfnCreateMutant = std::mem::transmute(ORIG_CREATE_MUTANT.load(Ordering::SeqCst));
    let pass = |o: PfnCreateMutant| o(out, access, oa, initial);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_MUTANT,
        access,
        oa,
        disposition: 1,
        arg2: initial as u32,
        ..OpenArgs::default()
    };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_create_keyed(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    flags: u32,
) -> NtStatus {
    let orig: PfnCreateKeyedEvent = std::mem::transmute(ORIG_CREATE_KEYED.load(Ordering::SeqCst));
    let pass = |o: PfnCreateKeyedEvent| o(out, access, oa, flags);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_KEYED,
        access,
        oa,
        disposition: 1,
        arg1: flags,
        ..OpenArgs::default()
    };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_create_sema(
    out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    count: i32,
    limit: i32,
) -> NtStatus {
    let orig: PfnCreateSemaphore = std::mem::transmute(ORIG_CREATE_SEMA.load(Ordering::SeqCst));
    let pass = |o: PfnCreateSemaphore| o(out, access, oa, count, limit);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_SEMA,
        access,
        oa,
        disposition: 1,
        arg1: count as u32,
        arg2: limit as u32,
        ..OpenArgs::default()
    };
    let res = relay_open(&args, out, std::ptr::null_mut());
    leave();
    match res {
        Some(status) => status,
        None => pass(orig),
    }
}

/// Zero the three std handles of the process behind `thread`, before it runs.
///
/// A child is created with `RTL_USER_PROCESS_PARAMETERS` that the caller filled
/// from *its own* handle numbers, and `NtCreateProcessEx` inherits no handles at
/// all, so all three name nothing in the child. UCRT's
/// `initialize_stdio_handles_nolock` runs inside *every* DLL attach — the hook's
/// first — asks the kernel about them and raises `STATUS_INVALID_HANDLE`, which
/// takes the whole process down with `0xC0000142` before any of our code runs.
/// `NtCreateThreadEx` is the last point before it starts: the child's thread is
/// created unsuspended (`flags` 0), so no resume ever follows.
/// True when `h` names a live handle *in `process`*: that is the difference
/// between an inherited handle and a stale number from the caller's table.
unsafe fn valid_in(process: HANDLE, h: usize) -> bool {
    let mut tmp: HANDLE = std::ptr::null_mut();
    let ok = DuplicateHandle(process, h as HANDLE, GetCurrentProcess(), &mut tmp, 0, 0, 2 /* DUPLICATE_SAME_ACCESS */);
    if ok != 0 {
        CloseHandle(tmp);
        true
    } else {
        false
    }
}

unsafe fn clear_child_std(process: HANDLE) {
    // Width of the *child*, never of this DLL: a 32-bit WOW64 child keeps its
    // fields at the x86 offsets even when a 64-bit hook is the one asking, and
    // `ProcessWow64Information` hands back the PEB to read them from.
    let hook32 = std::mem::size_of::<usize>() == 4;
    let mut ret = 0u32;
    let mut wow = 0usize;
    NtQueryInformationProcess(process, 26, &mut wow as *mut usize as *mut c_void, std::mem::size_of::<usize>() as u32, &mut ret);
    // A WOW64 child is left alone: this path is unproven there and it killed the
    // 32-bit child in `cross64_32`; a `CreateProcess` child needs no clear anyway.
    if wow != 0 {
        return;
    }
    let is32 = hook32;
    let mut basic = [0u8; 0x30];
    if NtQueryInformationProcess(process, 0, basic.as_mut_ptr() as *mut c_void, basic.len() as u32, &mut ret) >= 0 {
        let peb = if !hook32 && wow != 0 {
            wow
        } else if is32 {
            std::ptr::read_unaligned(basic.as_ptr().add(4) as *const u32) as usize
        } else {
            std::ptr::read_unaligned(basic.as_ptr().add(8) as *const usize)
        };
        if peb != 0 {
            let mut params = 0usize;
            let read = if is32 {
                let mut v = 0u32;
                let r = ReadProcessMemory(process, (peb + 0x10) as *const c_void, &mut v as *mut u32 as *mut c_void, 4, std::ptr::null_mut());
                params = v as usize;
                r
            } else {
                ReadProcessMemory(process, (peb + 0x20) as *const c_void, &mut params as *mut usize as *mut c_void, 8, std::ptr::null_mut())
            };
            tel(&format!("std peb={peb:#x} params={params:#x} read={read}"));
            if read != 0 && params != 0 {
                // Only values that name nothing in the child: a `CreateProcess`
                // child inherits its handles and keeps them, an `NtCreateProcessEx`
                // one inherits none, and zeroing a live handle would cost it its
                // stdio.
                let (offs, size) = if is32 {
                    ([0x18usize, 0x1c, 0x20], 4usize)
                } else {
                    ([0x20usize, 0x28, 0x30], 8usize)
                };
                let mut fixed = 0u32;
                for off in offs {
                    let mut v = 0usize;
                    ReadProcessMemory(process, (params + off) as *const c_void, &mut v as *mut usize as *mut c_void, size, std::ptr::null_mut());
                    if v == 0 || valid_in(process, v) {
                        continue;
                    }
                    let zero = 0usize;
                    WriteProcessMemory(process, (params + off) as *mut c_void, &zero as *const usize as *const c_void, size, std::ptr::null_mut());
                    fixed += 1;
                }
                tel(&format!("std fixed={fixed}"));
            }
        }
    }
}

unsafe extern "system" fn stub_resume_thread(
    thread_out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    process: HANDLE,
    start: *mut c_void,
    arg: *mut c_void,
    flags: u32,
    zero: usize,
    stack: usize,
    max: usize,
    attr: *mut c_void,
) -> NtStatus {
    let orig: PfnCreateThreadEx = std::mem::transmute(ORIG_RESUME.load(Ordering::SeqCst));
    if orig as usize == 0 {
        // Never leave the caller jumping into nothing.
        return -1073741823; // STATUS_INVALID_HANDLE
    }
    // Another process only: a thread of our own already has usable handles.
    let pid = if process.is_null() { 0 } else { GetProcessId(process) };
    if pid != 0 && pid != GetCurrentProcessId() && enter() {
        tel("ctex in");
        // Only an `NtCreateProcessEx` child inherits no handles; a `CreateProcess`
        // child carries its own and must keep them (clearing a WOW64 one killed it).
        if pid == LAST_NATIVE_PID.load(Ordering::SeqCst) && std::env::var("SBX_NOCLEAR").is_err() {
            clear_child_std(process);
        }
        leave();
        tel("ctex out");
    }
    orig(thread_out, access, oa, process, start, arg, flags, zero, stack, max, attr)
}

/// Fill `buf` with `value` and answer like the real API: the needed size with
/// `ERROR_INSUFFICIENT_BUFFER` when the caller's buffer is short, success
/// otherwise. appcore asks these and stops its initialisation on "no package".
unsafe fn ident_reply(value: &str, len: *mut u32, buf: *mut u16) -> i32 {
    let mut wide = [0u16; 96];
    let mut n = 0usize;
    for u in value.encode_utf16() {
        if n + 2 > wide.len() {
            break;
        }
        wide[n] = u;
        n += 1;
    }
    let need = ((n + 1) * 2) as u32;
    if len.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    if buf.is_null() || *len < need {
        *len = need;
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    std::ptr::copy_nonoverlapping(wide.as_ptr(), buf, n + 1);
    *len = need;
    0
}

unsafe extern "system" fn stub_ident_full(_tok: HANDLE, len: *mut u32, buf: *mut u16) -> i32 {
    let st = ident_reply("SandboxBroker.Lowbox_1.0.0.0_x64__abcdefgh", len, buf);
    tel(&format!("id full={st}"));
    st
}

unsafe extern "system" fn stub_ident_family(_tok: HANDLE, len: *mut u32, buf: *mut u16) -> i32 {
    let st = ident_reply("SandboxBroker.Lowbox_abcdefgh", len, buf);
    tel(&format!("id family={st}"));
    st
}

unsafe extern "system" fn stub_ident_aumid(_tok: HANDLE, len: *mut u32, buf: *mut u16) -> i32 {
    let st = ident_reply("SandboxBroker.Lowbox!App", len, buf);
    tel(&format!("id aumid={st}"));
    st
}

unsafe extern "system" fn stub_set_info_token(tok: HANDLE, class: u32, info: *const c_void, len: u32) -> NtStatus {
    let orig: PfnSetInfoToken = std::mem::transmute(ORIG_SET_INFO_TOKEN.load(Ordering::SeqCst));
    let st = if orig as usize == 0 { -1073741823 } else { orig(tok, class, info, len) };
    tel(&format!("sit class={class} st=0x{st:08x}"));
    st
}

#[link(name = "ole32")]
extern "system" {
    fn CoTaskMemAlloc(bytes: usize) -> *mut c_void;
}

/// The variable a known folder stands for in this sandbox. Anything else falls
/// through to the shell - whose answer would be the real user profile.
fn known_var(g: &Guid) -> Option<&'static str> {
    match (g.d1, g.d2, g.d3) {
        (0xF1B32785, 0x6FBA, 0x4FCF) => Some("LOCALAPPDATA"), // FOLDERID_LocalAppData
        (0x3EB685DB, 0x65F9, 0x4CF6) => Some("APPDATA"),      // FOLDERID_RoamingAppData
        (0x5E6C858F, 0x0E22, 0x4760) => Some("USERPROFILE"),  // FOLDERID_Profile
        _ => None,
    }
}

fn env_wide(name: &str) -> Option<Vec<u16>> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut buf = [0u16; 512];
    let n = unsafe { GetEnvironmentVariableW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    let mut out = buf[..n as usize].to_vec();
    out.push(0);
    Some(out)
}

unsafe extern "system" fn stub_known_folder(id: *const Guid, flags: u32, tok: *mut c_void, out: *mut *mut u16) -> i32 {
    let orig: PfnKnownFolder = std::mem::transmute(ORIG_KNOWN_FOLDER.load(Ordering::SeqCst));
    if orig as usize == 0 {
        return -2147024894; // E_FILENOTFOUND, the shell's own code when nothing resolves
    }
    let pass = |o: PfnKnownFolder| o(id, flags, tok, out);
    if id.is_null() || out.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let var = known_var(&*id);
    let st = if let Some(v) = var {
        match env_wide(v) {
            Some(w) => {
                let p = CoTaskMemAlloc(w.len() * 2) as *mut u16;
                if p.is_null() {
                    -2147024882 // E_OUTOFMEMORY
                } else {
                    std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
                    *out = p;
                    tel(&format!("kf {v}"));
                    0
                }
            }
            None => pass(orig),
        }
    } else {
        pass(orig)
    };
    leave();
    st
}

unsafe extern "system" fn stub_folder_path(hwnd: *mut c_void, csidl: i32, tok: *mut c_void, flags: u32, buf: *mut u16) -> i32 {
    let orig: PfnFolderPath = std::mem::transmute(ORIG_FOLDER_PATH.load(Ordering::SeqCst));
    if orig as usize == 0 {
        return -2147024894;
    }
    let pass = |o: PfnFolderPath| o(hwnd, csidl, tok, flags, buf);
    if buf.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let var = match csidl & 0x7fff {
        0x1c => Some("LOCALAPPDATA"),
        0x1a => Some("APPDATA"),
        0x28 => Some("USERPROFILE"),
        _ => None,
    };
    let st = if let Some(v) = var {
        match env_wide(v) {
            Some(w) => {
                std::ptr::copy_nonoverlapping(w.as_ptr(), buf, w.len());
                tel(&format!("fp {v}"));
                0
            }
            None => pass(orig),
        }
    } else {
        pass(orig)
    };
    leave();
    st
}

unsafe extern "system" fn stub_create_file(
    handle_out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    iosb: *mut IoStatusBlock,
    allocation: *mut i64,
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
    ea: *mut c_void,
    ea_length: u32,
) -> NtStatus {
    hit("CF enter");
    let orig: PfnCreateFile = std::mem::transmute(ORIG_CREATE_FILE.load(Ordering::SeqCst));
    let pass = |orig: PfnCreateFile| {
        orig(handle_out, access, oa, iosb, allocation, file_attributes, share, disposition, options, ea, ea_length)
    };
    if oa.is_null() || !armed(orig as usize) || !enter() {
        hit(&format!("CF bail oa={} armed={} in={}", oa.is_null(), armed(orig as usize), in_call()));
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_FILE,
        access,
        oa,
        allocation: if allocation.is_null() { 0 } else { *allocation as u64 },
        file_attributes,
        share,
        disposition,
        options,
        title_index: 0,
        query: 0,
        ..OpenArgs::default()
    };
    let out = relay_open(&args, handle_out, iosb);
    leave();
    hit("CF leave");
    match out {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_open_file(
    handle_out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    iosb: *mut IoStatusBlock,
    share: u32,
    options: u32,
) -> NtStatus {
    hit("OF enter");
    let orig: PfnOpenFile = std::mem::transmute(ORIG_OPEN_FILE.load(Ordering::SeqCst));
    let pass = |orig: PfnOpenFile| orig(handle_out, access, oa, iosb, share, options);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_FILE,
        access,
        oa,
        allocation: 0,
        file_attributes: 0,
        share,
        // `FILE_OPEN` — an open never creates.
        disposition: 1,
        options,
        title_index: 0,
        query: 0,
        ..OpenArgs::default()
    };
    let out = relay_open(&args, handle_out, iosb);
    leave();
    match out {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_open_key(handle_out: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> NtStatus {
    let orig: PfnOpenKey = std::mem::transmute(ORIG_OPEN_KEY.load(Ordering::SeqCst));
    let pass = |orig: PfnOpenKey| orig(handle_out, access, oa);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_KEY,
        access,
        oa,
        allocation: 0,
        file_attributes: 0,
        share: 0,
        disposition: 0,
        options: 0,
        title_index: 0,
        query: 0,
        ..OpenArgs::default()
    };
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    let out = relay_open(&args, handle_out, &mut iosb);
    leave();
    match out {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_open_key_ex(
    handle_out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    options: u32,
) -> NtStatus {
    let orig: PfnOpenKeyEx = std::mem::transmute(ORIG_OPEN_KEY_EX.load(Ordering::SeqCst));
    let pass = |orig: PfnOpenKeyEx| orig(handle_out, access, oa, options);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let args = OpenArgs {
        kind: protocol::OPEN_KEY,
        access,
        oa,
        allocation: 0,
        file_attributes: 0,
        share: 0,
        disposition: 0,
        options,
        title_index: 0,
        query: 0,
        ..OpenArgs::default()
    };
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    let out = relay_open(&args, handle_out, &mut iosb);
    leave();
    match out {
        Some(status) => status,
        None => pass(orig),
    }
}

unsafe extern "system" fn stub_create_key(
    handle_out: *mut HANDLE,
    access: u32,
    oa: *mut ObjectAttributes,
    title_index: u32,
    _class: *mut UnicodeString,
    disposition: *mut u32,
) -> NtStatus {
    let orig: PfnCreateKey = std::mem::transmute(ORIG_CREATE_KEY.load(Ordering::SeqCst));
    let pass = |orig: PfnCreateKey| orig(handle_out, access, oa, title_index, _class, disposition);
    if oa.is_null() || !armed(orig as usize) || !enter() {
        return pass(orig);
    }
    let a = &*(oa as *const ObjectAttributes);
    let cls = if _class.is_null() || (*_class).buffer.is_null() {
        String::new()
    } else {
        let u = &*_class;
        String::from_utf16_lossy(std::slice::from_raw_parts(u.buffer, (u.length / 2) as usize))
    };
    tel(&format!("ck acc={access:#x} attr={:#x} root={:p} cls={cls:?}", a.attributes, a.root));
    let args = OpenArgs {
        kind: protocol::OPEN_KEY,
        access,
        oa,
        allocation: 0,
        file_attributes: 0,
        share: 0,
        // Non-zero on the wire = "create is allowed"; the broker calls NtCreateKey.
        disposition: 1,
        options: 0,
        title_index,
        query: 0,
        ..OpenArgs::default()
    };
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    let out = relay_open(&args, handle_out, &mut iosb);
    leave();
    match out {
        Some(status) => {
            // `disposition` is an OUT parameter (REG_CREATED/REG_OPENED) and the
            // reply carries it in `information`.
            if !disposition.is_null() && status >= 0 {
                // The caller's pointer is not always writable from here (advapi32
                // hands one that is not), so the write is guarded and carries the
                // disposition the broker's own create reported.
                if IsBadWritePtr(disposition as *mut c_void, 4) == 0 {
                    *disposition = iosb.information as u32;
                }
            }
            status
        }
        None => {
            pass(orig)
        }
    }
}

// ------------------------------------------------------------------ detours shim


#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    /// Width of the build under test, spelled once.
    const W: usize = size_of::<usize>();

    /// Layout pins. The same numbers are `const _: () = assert!(…)` at the
    /// definitions, so a wrong field fails to compile; these run them again and
    /// print which width they covered (`cargo test` output names it).
    #[test]
    fn layouts_match_this_width() {
        assert!(W == 8 || W == 4);
        assert_eq!(size_of::<super::ThreadEntry32>(), 28, "THREADENTRY32 is 28 on both widths");
        assert_eq!(size_of::<super::UnicodeString>(), if W == 8 { 16 } else { 8 });
        assert_eq!(size_of::<super::ObjectAttributes>(), if W == 8 { 48 } else { 24 });
        assert_eq!(size_of::<super::IoStatusBlock>(), if W == 8 { 16 } else { 8 });
        assert_eq!(size_of::<super::ProcessInformation>(), if W == 8 { 24 } else { 16 });
        assert_eq!(size_of::<super::StartupInfoW>(), if W == 8 { 104 } else { 68 });
        assert_eq!(size_of::<super::StartupInfoExW>(), if W == 8 { 112 } else { 72 });
    }

    /// The std handles are what `stub_cpw` rewrites; a wrong offset hands the child
    /// the caller's handles from another field entirely. `lpReserved2` is the field
    /// that decides this, so the offsets are checked as addresses.
    #[test]
    fn startup_info_std_handles_sit_after_reserved2() {
        let si: super::StartupInfoW = unsafe { std::mem::zeroed() };
        let base = &si as *const _ as usize;
        let at = |off: usize| base + off;
        assert_eq!(&si.std_in as *const _ as usize, at(if W == 8 { 0x50 } else { 0x38 }));
        assert_eq!(&si.std_out as *const _ as usize, at(if W == 8 { 0x58 } else { 0x3C }));
        assert_eq!(&si.std_err as *const _ as usize, at(if W == 8 { 0x60 } else { 0x40 }));
        assert_eq!(offset_of!(super::StartupInfoW, reserved2), if W == 8 { 0x48 } else { 0x34 });
    }

    /// `Thread32First` wants exactly 28 bytes; a shorter struct answers
    /// ERROR_BAD_LENGTH and `enlist_threads` silently enrols nobody.
    #[test]
    fn thread_entry_is_28_with_flags() {
        assert_eq!(size_of::<super::ThreadEntry32>(), 28);
        assert_eq!(offset_of!(super::ThreadEntry32, flags), 24);
    }

    /// PEB->Ldr moves with the width (0x0C on i686, 0x18 on x64).
    #[test]
    fn peb_ldr_offset_matches_width() {
        assert_eq!(super::PEB_LDR_OFF, if W == 8 { 0x18 } else { 0x0C });
    }

    /// Attribute-query sizes are width-independent; the network-open structure is
    /// larger than what the wire carries (see the comment at the constants).
    #[test]
    fn attribute_query_sizes_are_fixed() {
        assert_eq!(super::FILE_BASIC_INFO_SIZE, 40);
        assert_eq!(size_of::<super::FileBasicInformation>(), 40);
        assert_eq!(super::FILE_NETWORK_OPEN_INFO_SIZE, 56);
        assert!(size_of::<super::FileNetworkOpenInformation>() >= 56);
    }
}

#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<StartupInfoExW>() == 72);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<StartupInfoExW>() == 112);
