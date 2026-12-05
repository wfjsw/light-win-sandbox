//! Broker side of the shared-memory channel.
//!
//! One pagefile section and two auto-reset events per worker, duplicated into
//! that worker before it is allowed to run. Handles rather than names: there is
//! nothing in the object namespace for an unprivileged process to squat, and the
//! section handle the worker holds is the channel itself.

use protocol::transport::{Endpoint, InitBlock, INIT_FIXED, SIZE};
use std::ffi::c_void;

type HANDLE = *mut c_void;

const PAGE_READWRITE: u32 = 0x04;
const SEC_COMMIT: u32 = 0x0800_0000;
const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
const MEM_COMMIT_RESERVE: u32 = 0x0000_3000;
const VIEW_SHARE: u32 = 2;
const SYNCHRONIZE: u32 = 0x0010_0000;
// The hook builds a PROC_THREAD_ATTRIBUTE_PARENT_PROCESS list with this handle, so
// every relayed child is created by the broker, not by the worker.
const PROCESS_CREATE_PROCESS: u32 = 0x0080;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        size: u32,
        ret: *mut u32,
    ) -> i32;
    fn NtCreateSection(
        section: *mut HANDLE,
        access: u32,
        attributes: *mut c_void,
        max_size: *mut i64,
        page_protection: u32,
        allocation: u32,
        file: HANDLE,
    ) -> i32;
    fn NtMapViewOfSection(
        section: HANDLE,
        process: HANDLE,
        base: *mut *mut c_void,
        zero: usize,
        commit: usize,
        offset: *mut i64,
        view_size: *mut usize,
        inherit: u32,
        alloc_type: u32,
        protect: u32,
    ) -> i32;
    fn NtUnmapViewOfSection(process: HANDLE, base: *mut c_void) -> i32;
    fn NtCreateThreadEx(
        thread: *mut HANDLE,
        access: u32,
        attributes: *mut c_void,
        process: HANDLE,
        start: *mut c_void,
        argument: *mut c_void,
        flags: u32,
        zero_bits: usize,
        stack_commit: usize,
        stack_reserve: usize,
        attribute_list: *mut c_void,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetStdHandle(kind: u32) -> HANDLE;
    fn CreateEventW(attributes: *mut c_void, manual: i32, initial: i32, name: *const u16) -> HANDLE;
    fn DuplicateHandle(
        from_process: HANDLE,
        source: HANDLE,
        to_process: HANDLE,
        target: *mut HANDLE,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn VirtualAllocEx(process: HANDLE, at: *mut c_void, size: usize, kind: u32, protect: u32)
        -> *mut c_void;
    fn WriteProcessMemory(
        process: HANDLE,
        at: *mut c_void,
        from: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn ReadProcessMemory(
        process: HANDLE,
        at: *const c_void,
        into: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn WaitForSingleObject(handle: HANDLE, ms: u32) -> u32;
    fn GetExitCodeThread(thread: HANDLE, code: *mut u32) -> i32;
    fn CloseHandle(handle: HANDLE) -> i32;
    fn LoadLibraryW(path: *const u16) -> HANDLE;
    fn GetProcAddress(module: HANDLE, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: HANDLE) -> i32;
}

/// A live channel plus everything needed to tear it down again.
pub struct Chan {
    pub ep: Endpoint,
    pub section: usize,
    pub view: usize,
    pub ev_w2b: usize,
    pub ev_b2w: usize,
    /// Remote address of the `InitBlock` the worker reads from `SbxInit`.
    pub remote: usize,
}

impl Drop for Chan {
    fn drop(&mut self) {
        unsafe {
            if self.view != 0 {
                NtUnmapViewOfSection(GetCurrentProcess(), self.view as *mut c_void);
            }
            for h in [self.section, self.ev_w2b, self.ev_b2w] {
                if h != 0 {
                    CloseHandle(h as HANDLE);
                }
            }
        }
    }
}

/// Offset of `SbxInit` inside the hook image, computed once from the broker's
/// own copy so the child never has to be searched by export name.
fn entry_offset(dll: &str) -> Result<usize, String> {
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        return Err(format!("LoadLibraryW({dll}): {}", unsafe { GetLastError() }));
    }
    let proc = unsafe { GetProcAddress(module, c"SbxInit".as_ptr() as *const u8) };
    let offset = proc as usize - module as usize;
    unsafe { FreeLibrary(module) };
    if proc.is_null() {
        return Err("SbxInit not exported".into());
    }
    Ok(offset)
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

fn native_guid() -> detours_sys::GUID {
    let (d1, d2, d3, d4) = protocol::NATIVE_PAYLOAD;
    detours_sys::GUID { Data1: d1, Data2: d2, Data3: d3, Data4: d4 }
}


/// Plant the InitBlock address into the target as a Detours payload. Works on a
/// suspended child (no thread needed) and is found by the hook in DllMain via
/// `DetourFindPayloadEx`, i.e. before the image runs.
pub fn plant_payload(process: HANDLE, remote: usize) {
    let block = (remote as u64).to_le_bytes();
    unsafe {
        detours_sys::DetourCopyPayloadToProcess(
            process as *mut winapi::ctypes::c_void,
            &native_guid(),
            block.as_ptr() as *const winapi::ctypes::c_void,
            block.len() as u32,
        );
    }
}
/// Arm a child that has no thread yet (created by NtCreateProcessEx).
///
/// Nothing can be resumed and nothing can be waited for: the caller creates the
/// first thread only after `Adopt` returns. Instead the InitBlock address rides a
/// Detours payload and the import patch makes the *loader* map the hook during
/// initialisation — so the DLL arms itself from `DllMain` before a single
/// instruction of the image runs. That is stronger than the x64 spawn path,
/// which arms while the thread is still suspended.
/// The caller builds the child's `RTL_USER_PROCESS_PARAMETERS` from its own
/// handles, and `NtCreateProcessEx` inherits no handles at all: the three std
/// values name nothing in the child. UCRT's `initialize_stdio_handles_nolock`
/// runs inside *every* DLL's CRT attach — the hook's first — asks the kernel
/// about them and raises `STATUS_INVALID_HANDLE`, which takes the whole process
/// down with `0xC0000142` before any of our code runs. Zeroing the three makes
/// UCRT take its null path (`GetStdHandle` then reports nothing).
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

unsafe fn clear_std_handles(process: HANDLE, is32: bool) {
    let mut basic = [0u8; 0x30];
    let mut ret = 0u32;
    if NtQueryInformationProcess(process, 0, basic.as_mut_ptr() as *mut c_void, basic.len() as u32, &mut ret) < 0 {
        return;
    }
    // `PROCESS_BASIC_INFORMATION`: `PebBaseAddress` follows `ExitStatus`.
    let peb = if is32 {
        std::ptr::read_unaligned(basic.as_ptr().add(4) as *const u32) as usize
    } else {
        std::ptr::read_unaligned(basic.as_ptr().add(8) as *const usize)
    };
    if peb == 0 {
        return;
    }
    // `PEB.ProcessParameters`.
    let mut params = 0usize;
    let read = if is32 {
        let mut v = 0u32;
        let r = ReadProcessMemory(process, (peb + 0x10) as *const c_void, &mut v as *mut u32 as *mut c_void, 4, std::ptr::null_mut());
        params = v as usize;
        r
    } else {
        ReadProcessMemory(process, (peb + 0x20) as *const c_void, &mut params as *mut usize as *mut c_void, 8, std::ptr::null_mut())
    };
    if read == 0 || params == 0 {
        eprintln!("[std] peb={peb:#x} params={params:#x} read={read}");
        return;
    }
    let (fields, size) = if is32 {
        ([0x18usize, 0x1c, 0x20], 4usize)
    } else {
        ([0x20usize, 0x28, 0x30], 8usize)
    };
    let mut before = [0usize; 3];
    for (i, off) in fields.iter().enumerate() {
        ReadProcessMemory(process, (params + off) as *const c_void, &mut before[i] as *mut usize as *mut c_void, size, std::ptr::null_mut());
    }
    // Only values that name nothing *in the child* may go. A spawned worker's
    // handles are the pipe this crate just wired, and they are perfectly live
    // there; zeroing them unconditionally cost the worker its whole stdout
    // (measured: `cmd /c type` printed nothing while the file variant worked).
    let mut fixed = 0usize;
    for (i, off) in fields.iter().enumerate() {
        let v = before[i];
        if v == 0 || valid_in(process, v) {
            continue;
        }
        let zero = 0usize;
        let w = WriteProcessMemory(process, (params + off) as *mut c_void, &zero as *const usize as *const c_void, size, std::ptr::null_mut());
        if w != 0 {
            fixed += 1;
        }
        eprintln!("[std] wrote {off:#x} r={w} err={}", unsafe { GetLastError() });
    }
    eprintln!("[std] peb={peb:#x} params={params:#x} was={:x?} fixed={fixed}", before);
}

pub fn start_native(remote: usize, process: HANDLE, dll: &str, image: usize) -> Result<(), String> {
    let is32 = crate::spawn::child_is_32bit(process);
    pin32(is32, "image", image)?;
    pin32(is32, "InitBlock", remote)?;
    // The payload is a fixed *eight* bytes: the address of the block as an u64 LE,
    // which is what the hook reads (`cb >= 8` in its DllMain). On a 32-bit child
    // the high half is zero — still eight bytes, so hook and broker agree on the
    // size regardless of width.
    let block = (remote as u64).to_le_bytes();
    if unsafe {
        detours_sys::DetourCopyPayloadToProcess(
            process as *mut winapi::ctypes::c_void,
            &native_guid(),
            block.as_ptr() as *const winapi::ctypes::c_void,
            block.len() as u32,
        )
    } == 0
    {
        return Err(format!("DetourCopyPayloadToProcess: {}", unsafe { GetLastError() }));
    }
    // Same width split as everywhere else: a 32-bit child cannot be patched by the
    // 64-bit Detours, so the staging helper does it. Nothing else changes — the
    // child has no thread yet, and the payload above is what carries the block in.
    if is32 {
        run_patch32(process, image, dll)?;
        return Ok(());
    }
    if off("SBX_NOPATCH") {
        return Ok(());
    }
    let dll_c = format!("{dll}\0");
    let list = [dll_c.as_ptr()];
    if unsafe {
        detours_sys::DetourUpdateProcessWithDllEx(
            process as *mut winapi::ctypes::c_void,
            image as *mut detours_sys::HINSTANCE__,
            0,
            list.as_ptr() as *mut *const i8,
            1,
        )
    } == 0
    {
        return Err(format!("DetourUpdateProcessWithDllEx: {}", unsafe { GetLastError() }));
    }
    Ok(())
}

/// Create the channel and plant it in `process`, which must still be suspended.
///
/// `rules` is the effective policy file path: it is copied into the worker too
/// (diagnostic only) so a hook log line can name the rules it ran under.
/// Closes whatever `build` already created when it gives up. The four handles
/// only pass to `Chan` on the last line; every `Err` before it used to leak the
/// section, the mapped view and both events — and a still-mapped view keeps the
/// section alive even once its handle is gone.
struct BuildGuard {
    section: HANDLE,
    view: *mut c_void,
    events: [HANDLE; 2],
    armed: bool,
}

impl Drop for BuildGuard {
    fn drop(&mut self) {
        if self.armed {
            return;
        }
        unsafe {
            if !self.view.is_null() {
                NtUnmapViewOfSection(GetCurrentProcess(), self.view);
            }
            for h in [self.section, self.events[0], self.events[1]] {
                if !h.is_null() {
                    CloseHandle(h);
                }
            }
        }
    }
}

pub fn build(process: HANDLE, rules: &str, inline: bool, net: bool) -> Result<Chan, String> {
    unsafe {
        let mut section: HANDLE = std::ptr::null_mut();
        let mut size: i64 = SIZE as i64;
        let status = NtCreateSection(
            &mut section,
            SECTION_ALL_ACCESS,
            std::ptr::null_mut(),
            &mut size,
            PAGE_READWRITE,
            SEC_COMMIT,
            std::ptr::null_mut(),
        );
        if status < 0 {
            return Err(format!("NtCreateSection: 0x{status:08x}"));
        }
        let mut guard = BuildGuard { section, view: std::ptr::null_mut(), events: [std::ptr::null_mut(); 2], armed: false };
        let mut view: *mut c_void = std::ptr::null_mut();
        let mut view_size = SIZE;
        let status = NtMapViewOfSection(
            section,
            GetCurrentProcess(),
            &mut view,
            0,
            0,
            std::ptr::null_mut(),
            &mut view_size,
            VIEW_SHARE,
            0,
            PAGE_READWRITE,
        );
        if status < 0 || view.is_null() {
            return Err(format!("NtMapViewOfSection(broker): 0x{status:08x}"));
        }
        guard.view = view;
        // Broker end: it waits on w2b (the worker writes there) and signals b2w.
        let ev_w2b = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        let ev_b2w = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        if ev_w2b.is_null() || ev_b2w.is_null() {
            return Err("CreateEventW failed".into());
        }
        guard.events = [ev_w2b, ev_b2w];
        // The worker process as the peer: the session must be able to notice a
        // dead worker instead of polling its own event forever.
        let ep = Endpoint::new(view, ev_w2b, ev_b2w, false, process);
        ep.init_header();
        let nonce = (view as usize as u64) ^ ((std::process::id() as u64) << 32) ^ 0x5eed_5eed_5eed;
        ep.set_nonce(nonce);
        eprintln!("[shm] section nonce=0x{nonce:x}");

        // The worker gets its own handle values; the broker's stay private.
        let mut c_section: HANDLE = std::ptr::null_mut();
        let mut c_w2b: HANDLE = std::ptr::null_mut();
        let mut c_b2w: HANDLE = std::ptr::null_mut();
        for (source, target) in
            [(section, &mut c_section), (ev_w2b, &mut c_w2b), (ev_b2w, &mut c_b2w)]
        {
            if DuplicateHandle(
                GetCurrentProcess(),
                source,
                process,
                target,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) == 0
            {
                return Err(format!("DuplicateHandle: {}", GetLastError()));
            }
        }

        let mut c_broker: HANDLE = std::ptr::null_mut();
        if DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentProcess(),
            process,
            &mut c_broker,
            SYNCHRONIZE | PROCESS_CREATE_PROCESS,
            0,
            0,
        ) == 0
        {
            return Err(format!("DuplicateHandle(broker): {}", GetLastError()));
        }

        let remote = VirtualAllocEx(
            process,
            std::ptr::null_mut(),
            INIT_FIXED,
            MEM_COMMIT_RESERVE,
            PAGE_READWRITE,
        );
        if remote.is_null() {
            return Err(format!("VirtualAllocEx: {}", GetLastError()));
        }
        // Diagnostics only: the effective policy path, wide, right after the block.
        let rules_wide: Vec<u16> = rules.encode_utf16().chain(std::iter::once(0)).collect();
        let rules_at = VirtualAllocEx(
            process,
            std::ptr::null_mut(),
            rules_wide.len() * 2,
            MEM_COMMIT_RESERVE,
            PAGE_READWRITE,
        );
        let mut wrote = 0usize;
        if rules_at.is_null()
            || WriteProcessMemory(
                process,
                rules_at,
                rules_wide.as_ptr() as *const c_void,
                rules_wide.len() * 2,
                &mut wrote,
            ) == 0
        {
            return Err(format!("WriteProcessMemory(rules): {}", GetLastError()));
        }
        // Every address in the block is a u64 on both sides, but a 32-bit child
        // can only dereference 32-bit ones: the block address and the rules copy
        // must fit, and the handles must too (a WOW64 handle value is 32-bit by
        // construction, so the high half being zero is the proof that it fits).
        let is32 = crate::spawn::child_is_32bit(process);
        pin32(is32, "InitBlock", remote as usize)?;
        pin32(is32, "rules", rules_at as usize)?;
        for (what, h) in [("section", c_section), ("ev_in", c_b2w), ("ev_out", c_w2b), ("broker", c_broker)] {
            pin32(is32, what, h as usize)?;
        }
        // The worker.s ring direction is the mirror of the broker.s.
        let std = broker_std_dups();
        let block = InitBlock {
            section: c_section as usize as u64,
            ev_in: c_b2w as usize as u64,
            ev_out: c_w2b as usize as u64,
            rules: rules_at as usize as u64,
            broker: c_broker as usize as u64,
            std_in: std[0],
            std_out: std[1],
            std_err: std[2],
            flags: (if inline { protocol::transport::INIT_INLINE_BOOT } else { 0 })
                | (if net { protocol::transport::INIT_NET } else { 0 }),
            early: 0,
            hook_base: 0,
        };
        let mut written = 0usize;
        if WriteProcessMemory(
            process,
            remote,
            &block as *const InitBlock as *const c_void,
            INIT_FIXED,
            &mut written,
        ) == 0
        {
            return Err(format!("WriteProcessMemory: {}", GetLastError()));
        }
        // From here the channel owns all four; the guard must not close them.
        guard.armed = true;
        Ok(Chan {
            ep,
            section: section as usize,
            view: view as usize,
            ev_w2b: ev_w2b as usize,
            ev_b2w: ev_b2w as usize,
            remote: remote as usize,
        })
    }
}

pub fn spawn_thread(process: HANDLE, start: usize, argument: usize) -> Result<HANDLE, String> {
    // Both values are truncated to the child's pointer width by NtCreateThreadEx.
    let is32 = crate::spawn::child_is_32bit(process);
    pin32(is32, "thread start", start)?;
    pin32(is32, "thread argument", argument)?;
    let mut thread: HANDLE = std::ptr::null_mut();
    let status = unsafe {
        NtCreateThreadEx(
            &mut thread,
            0x1F_FFFF,
            std::ptr::null_mut(),
            process,
            start as *mut c_void,
            argument as *mut c_void,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(format!("NtCreateThreadEx: 0x{status:08x}"));
    }
    Ok(thread)
}

// --- WOW64 loading ------------------------------------------------------------
// A WOW64 child cannot be served by the x64 Detours — `DetourUpdateProcessWithDllEx`
// returns `ERROR_INVALID_HANDLE` for a foreign width (vendors/Detours/src/creatwth.cpp:837)
// — so the import patch is appended by an x86 host, `sbxpatch32.exe`. Its 32-bit
// PEB has no module list while it is still suspended, so nothing about the child
// can be searched until its loader has run; that is why the arm waits for the
// loader, and why only the 32-bit path resumes the main thread before ARMED.

/// Runs the 32-bit Detours helper that appends the hook to the child's import
/// table. Detours refuses cross-bitness, so the patching runs in a host of the
/// child's own width.
pub(crate) fn run_patch32(process: HANDLE, image: usize, dll: &str) -> Result<(), String> {
    let helper = std::env::current_exe()
        .map_err(|e| format!("current_exe: {e}"))?
        .parent()
        .ok_or("no exe dir")?
        .join("sbxpatch32.exe");
    if !helper.is_file() {
        return Err(format!("helper missing: {helper:?}"));
    }
    let pid = unsafe { GetProcessId(process) };
    let started = std::time::Instant::now();
    let log = |what: &str| {
        use std::io::Write as _;
        let path = std::env::var("LOCALAPPDATA")
            .map(|d| format!("{d}\\SandboxBroker\\work\\patch32.log"))
            .unwrap_or_else(|_| "patch32.log".into());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{} {:?} {}", std::process::id(), started.elapsed(), what);
        }
    };
    log(&format!("broker pre-spawn pid={pid} image={image:x} dll={dll:?}"));
    // Raw `CreateProcessW`, no handle inheritance and no stdio: `Command::spawn`
    // blocked in this case (a WOW64 child suspended by a 64-bit worker) while the
    // same helper starts fine in the 32-bit-worker cases.
    let mut cmd: Vec<u16> = format!(
        "\"{}\" {} {:x} \"{}\"",
        helper.to_string_lossy(), pid, image, dll
    )
    .encode_utf16()
    .chain(std::iter::once(0))
    .collect();
    let app: Vec<u16> = helper.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    let mut si: crate::spawn::StartupInfoW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<crate::spawn::StartupInfoW>() as u32;
    let mut pi: crate::spawn::ProcessInformation = unsafe { std::mem::zeroed() };
    // The pre-warm canaries these started out as were **not** load-bearing: with
    // `SBX_NOCANARY=1` the case still passes 6/6. They cost ~270 ms per 32-bit
    // adopt, so only their summary stays here.
    log("broker calling CreateProcessW");
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut si,
            &mut pi,
        )
    };
    let err = unsafe { GetLastError() };
    log(&format!("broker CreateProcessW ok={ok} err={err} child={:?}", pi.pid));
    if ok == 0 {
        return Err(format!("CreateProcessW({helper:?}): {err}"));
    }
    let deadline = 8000u32;
    let wait = unsafe { WaitForSingleObject(pi.process, deadline) };
    let mut code = 0u32;
    unsafe { GetExitCodeProcess(pi.process, &mut code) };
    let took = started.elapsed();
    log(&format!("broker helper wait={wait} exit={code:#x} in {took:?}"));
    unsafe {
        CloseHandle(pi.thread);
        CloseHandle(pi.process);
    }
    if wait == WAIT_OBJECT_0 && code == 0 {
        Ok(())
    } else if wait == WAIT_OBJECT_0 {
        Err(format!("patch32 failed: exit {code:#x}"))
    } else {
        unsafe { crate::spawn::terminate(pi.process) };
        Err(format!("patch32 timeout after {took:?} (wait={wait})"))
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateProcessW(
        app: *const u16,
        cmd: *mut u16,
        pa: *mut c_void,
        ta: *mut c_void,
        inherit: i32,
        flags: u32,
        env: *mut c_void,
        cwd: *const u16,
        si: *mut crate::spawn::StartupInfoW,
        pi: *mut crate::spawn::ProcessInformation,
    ) -> i32;
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    tid: u32,
    owner: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Thread32First(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn GetProcessId(process: HANDLE) -> u32;
    fn GetExitCodeProcess(process: HANDLE, code: *mut u32) -> i32;
    fn OpenThread(access: u32, inherit: i32, tid: u32) -> HANDLE;
    fn ResumeThread(thread: HANDLE) -> u32;
}

/// Handle to the child's first (only, while suspended) thread, needed for the
/// 32-bit context that names ntdll.
fn main_thread(process: HANDLE) -> Result<HANDLE, String> {
    unsafe {
        let pid = GetProcessId(process);
        if pid == 0 {
            return Err("GetProcessId".into());
        }
        let snap = CreateToolhelp32Snapshot(0x4, 0); // TH32CS_SNAPTHREAD
        if snap as isize == -1 {
            return Err(format!("snapshot: {}", GetLastError()));
        }
        let mut e = ThreadEntry32 {
            size: std::mem::size_of::<ThreadEntry32>() as u32,
            usage: 0,
            tid: 0,
            owner: 0,
            base_pri: 0,
            delta_pri: 0,
            flags: 0,
        };
        let mut tids: Vec<u32> = Vec::new();
        let mut ok = Thread32First(snap, &mut e);
        while ok != 0 {
            if e.owner == pid {
                tids.push(e.tid);
            }
            ok = Thread32Next(snap, &mut e);
        }
        CloseHandle(snap);
        if tids.is_empty() {
            return Err(format!("no thread in pid {pid}"));
        }
        // Lowest tid first, which is the thread `CreateProcess*` made, then the
        // rest: a tid can be gone again by the time we open it even though the
        // process is alive, and `OpenThread` answers ERROR_INVALID_PARAMETER (87)
        // for exactly that. One dead entry used to fail the whole adoption (measured
        // in `chain`: `OpenThread(45700): 87 pid=46840 exit=0x103`, child killed,
        // `creates=0`).
        tids.sort_unstable();
        let mut last = 0u32;
        for tid in tids {
            // THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION
            let t = OpenThread(0x0002 | 0x0008 | 0x0040, 0, tid);
            if !t.is_null() {
                return Ok(t);
            }
            last = GetLastError();
        }
        Err(format!("OpenThread: none of the threads of pid {pid} openable, last {last}"))
    }
}


/// Append the hook to the target's import directory. The loader maps it during
/// initialisation, i.e. before the image's first instruction, which is the only
/// way to arm a child that is not allowed to run yet.
///
/// Width-aware: the x64 Detours refuses a 32-bit image outright
/// (`vendors/Detours/src/creatwth.cpp:837`, `ERROR_INVALID_HANDLE`), so a WOW64
/// child is patched by `sbxpatch32.exe`, an x86 host of its own width.
pub fn patch_imports(process: HANDLE, image: usize, dll: &str) -> Result<(), String> {
    if image == 0 {
        return Err("image base unknown".into());
    }
    if crate::spawn::child_is_32bit(process) {
        pin32(true, "image", image)?;
        return run_patch32(process, image, dll);
    }
    if off("SBX_NOPATCH") {
        return Ok(());
    }
    let dll_c = format!("{dll}\0");
    let list = [dll_c.as_ptr()];
    let ok = unsafe {
        detours_sys::DetourUpdateProcessWithDllEx(
            process as *mut winapi::ctypes::c_void,
            image as *mut detours_sys::HINSTANCE__,
            0,
            list.as_ptr() as *mut *const i8,
            1,
        )
    } != 0;
    if ok {
        Ok(())
    } else {
        Err(format!("DetourUpdateProcessWithDllEx: {}", unsafe { GetLastError() }))
    }
}

/// One arm stage may take this long before it counts as failed. Generous on
/// purpose: the previous loops were 3000 × 1 ms (3 s) and were regularly
/// exhausted by a loaded machine, which then reported the useless
/// "hook module never appeared" without saying which stage was stuck.
const STAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long the remote arming thread is given while the main thread is still
/// suspended. If it has not landed by then the loader is let go instead (the
/// import patch arms the hook just as early), so nothing has to *wait* for it.
const EARLY_ARM_PROBE: u64 = 150;
const POLL: std::time::Duration = std::time::Duration::from_millis(2);
const PEB64_LDR_OFF: usize = 0x18;
const PEB32_LDR_OFF: usize = 0x0c;
const WAIT_OBJECT_0: u32 = 0;

/// A remote address handed to a 32-bit child must fit 32 bits: `NtCreateThreadEx`
/// truncates the thread start and its argument to the child's pointer width, so
/// an address above `u32::MAX` becomes a jump into nowhere (or, worse, into
/// whatever happens to be mapped at the truncated address).
fn pin32(is32: bool, what: &str, value: usize) -> Result<(), String> {
    if is32 && value > u32::MAX as usize {
        return Err(format!("{what} 0x{value:x} does not fit a 32-bit child"));
    }
    Ok(())
}

/// Tolerant pointer read. `Err(299)` means "the page/field is not there *yet*",
/// which is what every read against a not-yet-initialised child answers.
fn read_soft(process: HANDLE, at: usize, buf: &mut [u8]) -> Result<(), u32> {
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            at as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            &mut got,
        )
    };
    if ok != 0 && got == buf.len() {
        return Ok(());
    }
    Err(unsafe { GetLastError() })
}

/// Has the child's loader published its module list yet?
///
/// Nothing can be found in a child before that: `PEB.Ldr` is written by
/// `LdrpInitializeProcess`, and until it is, the module search below is reading
/// an empty/absent list and every read answers 299. The stage is therefore waited
/// for explicitly — 64-bit reads `PEB64.Ldr` (+0x18) from
/// `ProcessBasicInformation`, a WOW64 child reads `PEB32.Ldr` (+0x0c) from the
/// 32-bit PEB it gets through `ProcessWow64Information` (class 26).
fn ldr_published(process: HANDLE, is32: bool) -> Result<bool, u32> {
    let mut ret = 0u32;
    // `ProcessBasicInformation` is a full PROCESS_BASIC_INFORMATION (6 pointers); a
    // one-pointer buffer would be short of what the kernel writes. The WOW64 class
    // answers with a single PVOID instead.
    let mut pbi = [0usize; 6];
    let mut peb32 = 0usize;
    let (class, buf, len) = if is32 {
        (
            26u32,
            &mut peb32 as *mut usize as *mut c_void,
            std::mem::size_of::<usize>() as u32,
        )
    } else {
        (
            0u32,
            pbi.as_mut_ptr() as *mut c_void,
            std::mem::size_of_val(&pbi) as u32,
        )
    };
    let status = unsafe { NtQueryInformationProcess(process, class, buf, len, &mut ret) };
    let peb = if is32 { peb32 } else { pbi[1] };
    if status < 0 {
        // NTSTATUS, not GetLastError: this went through ntdll directly.
        return Err(status as u32);
    }
    if peb == 0 {
        return Err(unsafe { GetLastError() });
    }
    if is32 {
        let mut ldr = [0u8; 4];
        read_soft(process, peb + PEB32_LDR_OFF, &mut ldr)?;
        Ok(u32::from_le_bytes(ldr) != 0)
    } else {
        let mut ldr = [0u8; 8];
        read_soft(process, peb + PEB64_LDR_OFF, &mut ldr)?;
        Ok(u64::from_le_bytes(ldr) != 0)
    }
}

fn elapsed(deadline: std::time::Instant) -> u128 {
    STAGE_TIMEOUT
        .checked_sub(deadline.saturating_duration_since(std::time::Instant::now()))
        .unwrap_or_default()
        .as_millis()
}

/// Wait until the hook module is mapped in the child, and report which of the two
/// stages got stuck when it is not.
///
/// Both facts are polled together on purpose: the module can only appear once the
/// child's own loader has published `Ldr`, *except* on the 64-bit remote-arm route,
/// where the module is loaded by a remote thread and the child's loader may still
/// be untouched. Polling both keeps that route from stalling on the loader stage,
/// while the timeout message still says whether the loader ever ran at all.
fn wait_module(
    process: HANDLE,
    is32: bool,
    dll: &str,
    deadline: std::time::Instant,
) -> Result<usize, String> {
    let mut loader_seen = false;
    loop {
        let found = if is32 {
            // The 32-bit PEB list, by leaf name.
            unsafe { crate::spawn::wow64_module(process, leaf(dll)) }
        } else {
            module_base(process, dll)
        };
        if let Ok(base) = found {
            if base != 0 {
                return Ok(base);
            }
        }
        if !loader_seen {
            loader_seen = matches!(ldr_published(process, is32), Ok(true));
        }
        if std::time::Instant::now() >= deadline {
            let stage = if loader_seen { "module" } else { "loader" };
            let why = if loader_seen {
                "module never mapped".to_string()
            } else {
                "child never published Ldr".to_string()
            };
            return Err(format!("stage '{stage}' timed out after {} ms ({why})", elapsed(deadline)));
        }
        std::thread::sleep(POLL);
    }
}

fn leaf(dll: &str) -> &str {
    dll.rsplit(['\\', '/']).next().unwrap_or(dll)
}

/// Wait for the module (and, as a diagnosis, for the loader), then hand the block
/// to `SbxInit`. Both widths run exactly this; only the patch and the resume
/// around it differ.
fn arm(
    process: HANDLE,
    is32: bool,
    dll: &str,
    block_addr: usize,
    deadline: std::time::Instant,
) -> Result<(), String> {
    pin32(is32, "InitBlock", block_addr)?;
    let base = wait_module(process, is32, dll, deadline)?;
    let init = if is32 {
        // No export directory walk through our own copy: `SbxInit` is resolved in
        // the child's list, the only place a 32-bit address means anything.
        unsafe { crate::spawn::wow64_export_in(process, base, "SbxInit")? }
    } else {
        base + entry_offset(dll)?
    };
    // A short-lived child can be finished before this: it armed inline in its
    // DllMain (the planted payload makes it do that), so SbxInit has nothing left
    // to do. NtCreateThreadEx then either answers STATUS_PROCESS_IS_TERMINATING
    // (0xC000010A) or the process is already gone. Only a live child stays fatal —
    // otherwise `chain`/`natex` lose the race as soon as the console flag changes
    // the timing (measured: natex 5/5 red with CREATE_NO_WINDOW before this).
    match spawn_thread(process, init, block_addr) {
        Ok(thread) => {
            unsafe { CloseHandle(thread) };
            Ok(())
        }
        Err(e) => {
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(process, &mut code) };
            if code == 259u32 && !e.contains("0xc000010a") {
                return Err(e);
            }
            eprintln!("[shm] SbxInit thread skipped ({e}) exit={code:#x} - child already on its way out");
            Ok(())
        }
    }
}

/// Resume the child's main thread; `Ok(false)` means it was already running.
fn resume_main(process: HANDLE) -> Result<bool, String> {
    // By now the caller has built the parameters (they do not exist yet when the
    // child is created), so the stale std handles can be cleared before the
    // loader's CRT init trips over them.
    unsafe { clear_std_handles(process, crate::spawn::child_is_32bit(process)) };
    let thread = main_thread(process)?;
    let prev = unsafe { ResumeThread(thread) };
    unsafe { CloseHandle(thread) };
    if prev == u32::MAX {
        return Err(format!("ResumeThread: {}", unsafe { GetLastError() }));
    }
    Ok(prev != 0)
}

/// The broker's own stdin/stdout/stderr as *inheritable* duplicates, made once and
/// kept open for the broker's whole life.
///
/// A reparented child inherits its handle table from the broker, so this is the
/// only handle set a child at any depth can actually use. The plain std handles
/// are not usable here: `spawn::InheritGuard` clears their inheritability around
/// every create, and their values belong to whoever started the broker.
pub fn broker_std_dups() -> [u64; 3] {
    use std::sync::OnceLock;
    static DUPS: OnceLock<[u64; 3]> = OnceLock::new();
    *DUPS.get_or_init(|| {
        let mut out = [0u64; 3];
        for (i, kind) in [(-10i32) as u32, (-11i32) as u32, (-12i32) as u32].iter().enumerate() {
            let h = unsafe { GetStdHandle(*kind) };
            if h.is_null() || h as isize == -1 {
                continue;
            }
            let mut dup: HANDLE = std::ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    h,
                    GetCurrentProcess(),
                    &mut dup,
                    0,
                    1, // inheritable: this is what the child has to receive
                    0x2, // DUPLICATE_SAME_ACCESS
                )
            };
            if ok != 0 {
                out[i] = dup as usize as u64;
            }
        }
        out
    })
}

pub fn off(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

/// Start the worker's hook plumbing: wait until the hook module is really mapped
/// (a module that is not there cannot be armed), resolve its `SbxInit`, and run
/// that on a thread of its own.
///
/// Returns `true` when the worker's **main thread has been resumed by this call**
/// — the caller then must not resume it again. That is the case for a WOW64 child
/// only (see below); on x64 it is the exception, when the early remote arm did not
/// land within `EARLY_ARM_PROBE`, and the caller would find `prev == 0` on its own
/// resume otherwise.
pub fn start(
    block_addr: usize,
    process: HANDLE,
    dll: &str,
    image: usize,
) -> Result<bool, String> {
    let is32 = crate::spawn::child_is_32bit(process);
    if image == 0 {
        return Err("image base unknown".into());
    }
    pin32(is32, "image", image)?;
    pin32(is32, "InitBlock", block_addr)?;
    let deadline = std::time::Instant::now() + STAGE_TIMEOUT;
    let resumed;
    if is32 {
        // 32-bit: the import patch was appended by the x86 helper already (the x64
        // Detours cannot do it — creatwth.cpp:837 returns ERROR_INVALID_HANDLE, so
        // calling it first is a guaranteed failure and is not tried any more).
        // The loader that walks that import entry only runs once the main thread is
        // let go, so this width resumes *before* ARMED; the 32-bit hook blocks its
        // own `DllMain` on the handshake, which keeps application code from getting
        // ahead of ARMED regardless.
        resumed = resume_main(process)?;
        if !resumed {
            eprintln!("[shm] wow32 main thread was already running before the arm");
        }
    } else {
        // 64-bit, adopted (or spawned) child that is still suspended at loader
        // stage 0. The caller patched the import table already (`spawn_suspended` /
        // `patch_imports`) and planted the InitBlock payload.
        //
        // Ordering: **release the loader first, then arm**. A remote
        // `LoadLibraryW` thread started while the loader has not published
        // `Peb.Ldr` runs `LdrInitializeThunk` against a loader that is still at
        // stage 0; for a child *of a child* that reliably ends in
        // `STATUS_DLL_INIT_FAILED` (0xC0000142) and takes the whole process with it
        // (measured: 0/5 chain runs, the grandchild dead 20 ms after the thread was
        // created, its own `LoadLibraryW` exit 0xC0000142). Once the loader has
        // published `Ldr` the very same call succeeds (8/8).
        //
        // The arm is still before any application code: the import patch makes the
        // child's *own* loader map the hook, and the payload makes its `DllMain`
        // boot inline there — i.e. during `LdrpInitializeProcess`, after the
        // imports and before the entry point. The SbxInit thread below is the
        // fallback for a child the payload did not reach.
        let wide_dll: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
        resumed = resume_main(process)?;
        let released = std::time::Instant::now();
        while !matches!(ldr_published(process, false), Ok(true)) {
            if std::time::Instant::now() >= deadline {
                return Err(format!(
                    "stage 'loader' timed out after {} ms (child never published Ldr)",
                    elapsed(deadline)
                ));
            }
            if released.elapsed() > std::time::Duration::from_millis(500) {
                // Nothing is loaded yet; the app cannot run, but do not spin blind.
                std::thread::sleep(POLL);
            }
        }
        eprintln!("[shm] loader released, ldr published after {} ms", released.elapsed().as_millis());
        // `Peb.Ldr` is published long before kernel32 is mapped, and the fallback
        // thread below calls `LoadLibraryW` at *our* kernel32 address inside the
        // child. An adopted child can therefore reach the thread with k32 still
        // absent and exit 0xC0000142 in it. Wait until the child has a kernel32,
        // or until its own loader (import patch) has mapped the hook — in that
        // case no fallback thread is needed at all.
        let mut need_fallback = true;
        loop {
            if module_base(process, dll).map(|b| b != 0).unwrap_or(false) {
                need_fallback = false;
                break;
            }
            if module_base(process, "kernel32.dll").map(|b| b != 0).unwrap_or(false)
                || std::time::Instant::now() >= deadline
            {
                break;
            }
            std::thread::sleep(POLL);
        }
        if need_fallback {
        let remote = unsafe {
            VirtualAllocEx(
                process,
                std::ptr::null_mut(),
                wide_dll.len() * 2,
                MEM_COMMIT_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote.is_null() {
            return Err(format!("VirtualAllocEx(path): {}", unsafe { GetLastError() }));
        }
        let mut written = 0usize;
        if unsafe {
            WriteProcessMemory(
                process,
                remote,
                wide_dll.as_ptr() as *const c_void,
                wide_dll.len() * 2,
                &mut written,
            )
        } == 0
        {
            return Err(format!("WriteProcessMemory(path): {}", unsafe { GetLastError() }));
        }
        let k32 = unsafe { GetModuleHandleW(protocol::wide("kernel32.dll").as_ptr()) };
        let load = unsafe { GetProcAddress(k32, c"LoadLibraryW".as_ptr() as *const u8) };
        if load.is_null() {
            return Err("LoadLibraryW unavailable".into());
        }
        // A short-lived child can be finished before this explicit load runs: it
        // armed *inline* in its DllMain (the planted payload makes it do that) and
        // then ran its own code. NtCreateThreadEx then answers
        // STATUS_PROCESS_IS_TERMINATING (0xC000010A) and the whole adopt used to be
        // reported as failed, although everything the adopt exists for had already
        // happened. Only a live process keeps this fatal.
        let thread = match spawn_thread(process, load as usize, remote as usize) {
            Ok(t) => Some(t),
            Err(e) => {
                // Two shapes of "the child is gone": it already exited (exit code
                // set) or it is *terminating* — NtCreateThreadEx then answers
                // STATUS_PROCESS_IS_TERMINATING (0xC000010A) while GetExitCodeProcess
                // still reports STILL_ACTIVE. Both mean the same thing here: it armed
                // inline in DllMain (the planted payload makes it do that), so the
                // explicit load has nothing left to do. A live child stays fatal.
                let mut code = 0u32;
                unsafe { GetExitCodeProcess(process, &mut code) };
                let terminating = e.contains("0xc000010a");
                if code == 259u32 && !terminating {
                    return Err(e);
                }
                eprintln!("[shm] SbxInit thread skipped ({e}) exit={code:#x} - child already on its way out");
                None
            }
        };
        if let Some(thread) = thread {
            let waited = unsafe { WaitForSingleObject(thread, EARLY_ARM_PROBE as u32) };
            let mut code = 0u32;
            if waited == WAIT_OBJECT_0 {
                unsafe { GetExitCodeThread(thread, &mut code) };
            }
            unsafe { CloseHandle(thread) };
            // The loader is already released above, so this only diagnoses the call.
            // `resumed` stays true: the caller must not resume a second time.
            if waited == WAIT_OBJECT_0 && code & 0x8000_0000 != 0 {
                eprintln!("[shm] remote LoadLibraryW exit=0x{code:08x} (patch/payload arms this child)");
            }
        }
        }
    }
    arm(process, is32, dll, block_addr, deadline)?;
    Ok(resumed)
}

#[link(name = "kernel32")]
extern "system" {
    fn EnumProcessModulesEx(
        process: HANDLE,
        modules: *mut HANDLE,
        size: u32,
        needed: *mut u32,
        filter: u32,
    ) -> i32;
    fn GetModuleFileNameExW(process: HANDLE, module: HANDLE, name: *mut u16, size: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> HANDLE;
}

/// Base address of the module named by the final component of `dll` inside
/// `process`. The worker cannot be asked, so the list is walked and names are
/// compared by suffix.
fn module_base(process: HANDLE, dll: &str) -> Result<usize, String> {
    let want = dll.rsplit(['\\', '/']).next().unwrap_or(dll).to_ascii_lowercase();
    let mut list = [std::ptr::null_mut::<c_void>(); 256];
    let mut needed = 0u32;
    if unsafe {
        EnumProcessModulesEx(process, list.as_mut_ptr(), std::mem::size_of_val(&list) as u32, &mut needed, 3)
    } == 0
    {
        return Err(format!("EnumProcessModulesEx: {}", unsafe { GetLastError() }));
    }
    let count = (needed as usize / std::mem::size_of::<HANDLE>()).min(list.len());
    let mut buf = [0u16; 520];
    for module in &list[..count] {
        let n = unsafe { GetModuleFileNameExW(process, *module, buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        let path = String::from_utf16_lossy(&buf[..n as usize]).to_ascii_lowercase();
        if path.ends_with(&want) {
            return Ok(*module as usize);
        }
    }
    let _ = unsafe { GetModuleHandleW(std::ptr::null()) };
    Err(format!("{want} not mapped"))
}
