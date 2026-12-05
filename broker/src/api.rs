//! Exported API (`sbbroker.dll`): `SbxStartW` / `SbxWait` / `SbxClose`.
//!
//! The DLL is a thin, self-contained launcher for `sbbroker.exe`: it writes the
//! caller's spec to a job directory, starts the broker with `--spec` and a
//! control pipe, and reports what the broker said — `OK <pid>` only after the
//! policy and every gate (including WFP) passed, `ERR <code> <text>` otherwise.
//!
//! A failed start leaves nothing running: the broker fails closed before it
//! spawns when a gate fails, and the API removes the job directory either way.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

type HANDLE = *mut c_void;
type BOOL = i32;

const PIPE_ACCESS_INBOUND: u32 = 0x1;
const STARTF_USESTDHANDLES: u32 = 0x100;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const WAIT_OBJECT_0: u32 = 0;

/// Token levels, numeric for the ABI (see `token::Level::from_code`).
pub const SBX_LEVEL_UNTRUSTED: u32 = 0;
pub const SBX_LEVEL_RESTRICTED: u32 = 1;
pub const SBX_LEVEL_LIMITED: u32 = 2;
pub const SBX_LEVEL_INTERACTIVE: u32 = 3;
pub const SBX_LEVEL_NONE: u32 = 4;
/// Network enforcement (`NetMode`).
pub const SBX_NET_OFF: u32 = 0;
pub const SBX_NET_API: u32 = 1;
pub const SBX_NET_WFP: u32 = 2;
pub const SBX_NET_BOTH: u32 = 3;

#[repr(C)]
pub struct SbxSpec {
    /// `size_of::<SbxSpec>()`; a larger caller struct is fine.
    pub size: u32,
    /// One of `SBX_LEVEL_*`.
    pub level: u32,
    /// One of `SBX_NET_*`.
    pub net: u32,
    pub flags: u32,
    pub app: *const u16,
    /// Argument tail, one string.
    pub args: *const u16,
    pub cwd: *const u16,
    /// Policy file; the caller owns it and keeps it alive for the start.
    pub policy: *const u16,
    /// Optional inherited standard handles (all three or none).
    pub std_in: HANDLE,
    pub std_out: HANDLE,
    pub std_err: HANDLE,
}

#[repr(C)]
pub struct SbxJob {
    pub process: HANDLE,
    pub pid: u32,
    /// Job directory, kept for `SbxClose`.
    pub dir: [u16; 260],
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    sd: *mut c_void,
    inherit: BOOL,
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
    reserved2: u16,
    reserved3: *mut u8,
    std_in: HANDLE,
    std_out: HANDLE,
    std_err: HANDLE,
}

#[repr(C)]
struct ProcessInformation {
    process: HANDLE,
    thread: HANDLE,
    pid: u32,
    tid: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(name: *const u16, open: u32, mode: u32, max: u32, out_size: u32, in_size: u32, timeout: u32, sa: *mut SecurityAttributes) -> HANDLE;
    fn ConnectNamedPipe(pipe: HANDLE, ov: *mut c_void) -> BOOL;
    fn CreateEventW(sa: *mut c_void, manual: BOOL, state: BOOL, name: *const u16) -> HANDLE;
    fn CreateProcessW(app: *const u16, cmd: *mut u16, pa: *mut c_void, ta: *mut c_void, inherit: BOOL, flags: u32, env: *mut c_void, cwd: *const u16, si: *mut StartupInfoW, pi: *mut ProcessInformation) -> BOOL;
    fn GetModuleFileNameW(module: HANDLE, out: *mut u16, cap: u32) -> u32;
    fn GetModuleHandleExW(flags: u32, addr: *const c_void, out: *mut HANDLE) -> BOOL;
    fn GetStdHandle(which: u32) -> HANDLE;
    fn ReadFile(h: HANDLE, buf: *mut c_void, len: u32, got: *mut u32, ov: *mut c_void) -> BOOL;
    fn OpenProcess(access: u32, inherit: BOOL, pid: u32) -> HANDLE;
    fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
    fn GetExitCodeProcess(h: HANDLE, code: *mut u32) -> BOOL;
    fn CloseHandle(h: HANDLE) -> BOOL;
    fn GetLastError() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn GetTickCount64() -> u64;
}

unsafe fn wstr(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let n = (0..).take_while(|i| *p.add(*i) != 0).count();
    Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
}

fn wide0(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_err(err: *mut u16, cap: u32, text: &str) {
    if err.is_null() || cap == 0 {
        return;
    }
    let w: Vec<u16> = text.encode_utf16().take(cap as usize - 1).collect();
    unsafe {
        std::ptr::copy_nonoverlapping(w.as_ptr(), err, w.len());
        *err.add(w.len()) = 0;
    }
}

/// The broker exe: `SBX_BROKER`, else next to this DLL, else next to the
/// hosting exe. The DLL-dir layout keeps the hook DLLs beside the broker.
fn broker_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SBX_BROKER") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let mut module: HANDLE = std::ptr::null_mut();
    let addr = SbxStartW as usize as *const c_void;
    if unsafe { GetModuleHandleExW(4, addr, &mut module) } != 0 {
        let mut buf = [0u16; 260];
        let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), 260) } as usize;
        if n > 0 {
            let own = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
            let cand = own.with_file_name("sbbroker.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    std::env::current_exe()
        .ok()
        .map(|p| p.with_file_name("sbbroker.exe"))
        .filter(|p| p.is_file())
}

fn wide_of(buf: &[u16; 260]) -> String {
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// Starts `spec.app` isolated and returns only once the broker confirmed the
/// launch. Thread-safe and re-entrant; each call owns its job directory.
///
/// # Safety
/// The pointers in `spec` must be valid for the duration of the call; `job` and
/// (when non-null) `err` must be writable.
#[no_mangle]
pub unsafe extern "system" fn SbxStartW(spec: *const SbxSpec, job: *mut SbxJob, err: *mut u16, err_cap: u32) -> i32 {
    if spec.is_null() || job.is_null() {
        set_err(err, err_cap, "null spec or job");
        return 87; // ERROR_INVALID_PARAMETER
    }
    let spec = &*spec;
    if (spec.size as usize) < std::mem::size_of::<SbxSpec>() {
        set_err(err, err_cap, "spec.size too small");
        return 87;
    }
    let Some(app) = wstr(spec.app) else {
        set_err(err, err_cap, "spec.app is required");
        return 87;
    };
    let level = match crate::token::Level::from_code(spec.level) {
        Some(l) => l,
        None => {
            set_err(err, err_cap, "unknown level");
            return 87;
        }
    };
    let net = match spec.net {
        0 => crate::NetMode::Off,
        1 => crate::NetMode::Api,
        2 => crate::NetMode::Wfp,
        3 => crate::NetMode::Both,
        _ => {
            set_err(err, err_cap, "unknown net mode");
            return 87;
        }
    };

    let uniq = format!("{}-{}", GetCurrentProcessId(), GetTickCount64());
    let dir = std::env::temp_dir().join(format!("sbx-api-{uniq}"));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        set_err(err, err_cap, &format!("job dir: {e}"));
        return 3;
    }
    let cleanup = |dir: &Path| {
        let _ = std::fs::remove_dir_all(dir);
    };

    // Policy: copy into the job dir so a caller may delete its own right after.
    let mut policy_arg = String::new();
    if let Some(p) = wstr(spec.policy) {
        if !p.is_empty() {
            let src = PathBuf::from(&p);
            let dst = dir.join("policy.txt");
            if let Err(e) = std::fs::copy(&src, &dst) {
                set_err(err, err_cap, &format!("policy: {e}"));
                cleanup(&dir);
                return 2;
            }
            policy_arg = dst.to_string_lossy().into_owned();
        }
    } else {
        // No policy: the broker's own default file (next to the exe) is used.
    }

    let mut spec_text = String::new();
    spec_text.push_str(&format!("app={app}\n"));
    if let Some(a) = wstr(spec.args) {
        spec_text.push_str(&format!("args={a}\n"));
    }
    if let Some(c) = wstr(spec.cwd) {
        if !c.is_empty() {
            spec_text.push_str(&format!("cwd={c}\n"));
        }
    }
    spec_text.push_str(&format!("level={}\n", level.name()));
    spec_text.push_str(&format!("net={}\n", net.name()));
    if !policy_arg.is_empty() {
        spec_text.push_str(&format!("policy={policy_arg}\n"));
    }
    let spec_path = dir.join("spec.txt");
    if let Err(e) = std::fs::write(&spec_path, spec_text) {
        set_err(err, err_cap, &format!("spec: {e}"));
        cleanup(&dir);
        return 4;
    }

    let Some(exe) = broker_exe() else {
        set_err(err, err_cap, "sbbroker.exe not found (set SBX_BROKER)");
        cleanup(&dir);
        return 5;
    };

    let pipe_name = format!("sbxapi-{uniq}");
    let pipe_w = wide0(&format!("\\\\.\\pipe\\{pipe_name}"));
    let mut sa = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, sd: std::ptr::null_mut(), inherit: 1 };
    let pipe = CreateNamedPipeW(pipe_w.as_ptr(), PIPE_ACCESS_INBOUND, 0, 1, 0, 4096, 0, &mut sa);
    if pipe.is_null() || pipe as isize == -1 {
        let e = GetLastError();
        set_err(err, err_cap, &format!("CreateNamedPipe: {e}"));
        cleanup(&dir);
        return if e == 0 { 6 } else { e as i32 };
    }

    let mut si: StartupInfoW = std::mem::zeroed();
    si.cb = std::mem::size_of::<StartupInfoW>() as u32;
    if !spec.std_out.is_null() || !spec.std_in.is_null() || !spec.std_err.is_null() {
        si.flags = STARTF_USESTDHANDLES;
        si.std_in = if spec.std_in.is_null() { GetStdHandle(-10i32 as u32) } else { spec.std_in };
        si.std_out = if spec.std_out.is_null() { GetStdHandle(-11i32 as u32) } else { spec.std_out };
        si.std_err = if spec.std_err.is_null() { GetStdHandle(-12i32 as u32) } else { spec.std_err };
    }
    let mut cmd = wide0(&format!("\"{}\" --spec \"{}\" --ctl {pipe_name}", exe.to_string_lossy(), spec_path.to_string_lossy()));
    let mut pi: ProcessInformation = std::mem::zeroed();
    let inherit = if si.flags & STARTF_USESTDHANDLES != 0 { 1 } else { 0 };
    let ok = CreateProcessW(std::ptr::null(), cmd.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), inherit, CREATE_NO_WINDOW, std::ptr::null_mut(), std::ptr::null(), &mut si, &mut pi);
    if ok == 0 {
        let e = GetLastError();
        set_err(err, err_cap, &format!("CreateProcess: {e}"));
        CloseHandle(pipe);
        cleanup(&dir);
        return if e == 0 { 7 } else { e as i32 };
    }
    CloseHandle(pi.thread);

    // Wait for the broker to connect, then for its verdict line.
    let event = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
    let mut ov = [0u8; 32];
    // OVERLAPPED.hEvent is the 4th pointer slot.
    unsafe { *(ov.as_mut_ptr().add(24) as *mut HANDLE) = event };
    let _ = ConnectNamedPipe(pipe, ov.as_mut_ptr() as *mut c_void);
    let mut conn_err = GetLastError();
    if conn_err == ERROR_PIPE_CONNECTED {
        conn_err = WAIT_OBJECT_0;
    }
    if conn_err != WAIT_OBJECT_0 {
        conn_err = WaitForSingleObject(event, 15_000);
    }
    if conn_err != WAIT_OBJECT_0 {
        set_err(err, err_cap, "broker never connected");
        CloseHandle(event);
        CloseHandle(pipe);
        CloseHandle(pi.process);
        cleanup(&dir);
        return 121; // ERROR_SEM_TIMEOUT
    }

    let mut line = [0u16; 512];
    let mut got = 0u32;
    let read = ReadFile(pipe, line.as_mut_ptr() as *mut c_void, (line.len() * 2 - 2) as u32, &mut got, std::ptr::null_mut());
    CloseHandle(event);
    CloseHandle(pipe);
    let text = if read == 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&line[..(got as usize / 2)])
    };
    let text = text.trim();
    let mut parts = text.splitn(3, ' ');
    let _tag = parts.next();
    if let Some(code) = parts.next() {
        if let Some(msg) = parts.next() {
            set_err(err, err_cap, msg);
            let code: i32 = code.parse().unwrap_or(1);
            CloseHandle(pi.process);
            cleanup(&dir);
            return code;
        }
        // `OK <pid>`
        let pid: u32 = code.parse().unwrap_or(0);
        let process = OpenProcess(SYNCHRONIZE | 0x1000, 0, pid);
        (*job).process = if process.is_null() { pi.process } else { process };
        if (*job).process != pi.process {
            CloseHandle(pi.process);
        }
        (*job).pid = pid;
        let w = wide0(&dir.to_string_lossy());
        let n = w.len().min(259);
        std::ptr::copy_nonoverlapping(w.as_ptr(), (*job).dir.as_mut_ptr(), n);
        (*job).dir[n] = 0;
        return 0;
    }
    set_err(err, err_cap, &format!("unexpected start answer: {text:?}"));
    CloseHandle(pi.process);
    cleanup(&dir);
    8
}

/// Waits for the job's root process. `ms == 0` waits forever; 258 means the
/// deadline passed.
#[no_mangle]
pub unsafe extern "system" fn SbxWait(job: *const SbxJob, code: *mut u32, ms: u32) -> i32 {
    if job.is_null() || (*job).process.is_null() {
        return 87;
    }
    let waited = WaitForSingleObject((*job).process, ms);
    if waited != WAIT_OBJECT_0 {
        return 258;
    }
    if code.is_null() {
        return 0;
    }
    if GetExitCodeProcess((*job).process, code) == 0 {
        return GetLastError() as i32;
    }
    0
}

/// Releases the job. The broker reaps its own children; this only closes the
/// handle and removes the job directory.
#[no_mangle]
pub unsafe extern "system" fn SbxClose(job: *mut SbxJob) {
    if job.is_null() {
        return;
    }
    if !(*job).process.is_null() {
        CloseHandle((*job).process);
        (*job).process = std::ptr::null_mut();
    }
    let dir = wide_of(&(*job).dir);
    if !dir.is_empty() {
        let _ = std::fs::remove_dir_all(dir);
        (*job).dir = [0; 260];
    }
}
