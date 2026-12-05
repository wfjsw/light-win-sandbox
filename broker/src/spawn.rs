//! Worker creation: job, suspended process under the lowbox token, early ntdll
//! stub patch (x64, `early.rs`) plus the Detours import-table patch, then resume. The pipe must already be armed when
//! `resume` runs — the new worker connects before it does anything else.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use protocol::wide;

pub type HANDLE = *mut c_void;

const CREATE_SUSPENDED: u32 = 0x4;
const CREATE_DETACHED: u32 = 0x8;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const STARTF_USESTDHANDLES: u32 = 0x100;
const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
const HANDLE_FLAG_INHERIT: u32 = 0x1;
const DUPLICATE_SAME_ACCESS: u32 = 0x2;

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x8;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x100;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x400;
const JOB_OBJECT_LIMIT_PRIORITY_CLASS: u32 = 0x20;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: i32 = 4;
const JOB_OBJECT_UILIMIT_HANDLES: u32 = 0x1;
const JOB_OBJECT_UILIMIT_READCLIPBOARD: u32 = 0x2;
const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: u32 = 0x4;
const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: u32 = 0x10;
const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: u32 = 0x20;
const JOB_OBJECT_UILIMIT_GLOBALATOMS: u32 = 0x40;
const JOB_OBJECT_UILIMIT_EXITWINDOWS: u32 = 0x100;

const PRIO_IDLE: u32 = 0x40;
const PRIO_BELOW_NORMAL: u32 = 0x4000;
const PRIO_NORMAL: u32 = 0x20;

#[repr(C)]
pub struct StartupInfoW {
    pub cb: u32,
    pub reserved: *mut u16,
    pub desktop: *mut u16,
    pub title: *mut u16,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_chars: u32,
    pub y_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub reserved2: u16,
    pub reserved2_ptr: *mut u8,
    pub std_input: HANDLE,
    pub std_output: HANDLE,
    pub std_error: HANDLE,
}

#[repr(C)]
pub struct StartupInfoExW {
    pub startup_info: StartupInfoW,
    pub lp_attribute_list: *mut c_void,
}

/// True while the stdout pump still owns the worker's pipe read end. Used to hold
/// the broker's exit for the last few bytes: the pump copies through a thread, and
/// a worker that prints and exits at once (`reg.exe` on a denied open) otherwise
/// loses its final line to the broker tearing down first.
static STDOUT_LIVE: AtomicBool = AtomicBool::new(false);

/// Wait, bounded, until the stdout pump has drained the pipe to EOF.
pub fn drain_stdout(ms: u64) {
    let start = std::time::Instant::now();
    while STDOUT_LIVE.load(Ordering::Relaxed) && start.elapsed().as_millis() < ms as u128 {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Serialises the "clear inherit flags → `CreateProcessAsUserW` → restore" window
/// (`InheritGuard`). A storm of concurrent spawns must not see another spawn's
/// restored flags while its own create call is in flight.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Everything the child must *not* inherit made non-inheritable for the duration
/// of one `CreateProcessAsUserW`, restored on drop.
///
/// `bInheritHandles = 1` is required (the worker needs its stdin duplicate and
/// the stdout pipe), and the handle-list route is not usable on this build
/// (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` together with a lowbox token is rejected
/// with 87 on every spawn), so every *other* inheritable handle of the broker
/// reaches the worker and, from there, every descendant. The worst of them is the
/// handle the launching shell gave the broker as its stdout: while a descendant
/// still holds it, a capture (`out=$(sbbroker … killtest.exe)`) never reaches
/// EOF, and `timeout` only bounds the broker.
struct InheritGuard {
    restore: Vec<(HANDLE, u32)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl InheritGuard {
    /// Clears `HANDLE_FLAG_INHERIT` on the broker's own std handles (the leaked
    /// ones: their values are the shell's, inherited into us) and, best effort, on
    /// any other inheritable handle in the broker.
    fn take() -> InheritGuard {
        let lock = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut restore = Vec::new();
        let mut candidates: Vec<HANDLE> = Vec::new();
        for kind in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = unsafe { GetStdHandle(kind) };
            if !h.is_null() && h as isize != -1 {
                candidates.push(h);
            }
        }
        // Enumerating the rest needs NtQuerySystemInformation plus a per-handle
        // GetHandleInformation round trip; the std handles are the leak that was
        // measured, and enumerating our own handle table from inside the create
        // window would also catch the pipe ends we must keep inheritable.
        for h in candidates {
            let mut flags = 0u32;
            if unsafe { GetHandleInformation(h, &mut flags) } == 0 || flags & HANDLE_FLAG_INHERIT == 0 {
                continue;
            }
            if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } != 0 {
                restore.push((h, flags));
            }
        }
        InheritGuard { restore, _lock: lock }
    }
}

impl Drop for InheritGuard {
    fn drop(&mut self) {
        for (h, flags) in self.restore.drain(..) {
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, flags & HANDLE_FLAG_INHERIT) };
        }
    }
}

impl InheritGuard {
    fn count(&self) -> usize {
        self.restore.len()
    }
}

/// Inheritable duplicate of `h` in the broker, or null.
fn inherit_dup(h: HANDLE) -> HANDLE {
    let mut duplicate: HANDLE = null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h,
            GetCurrentProcess(),
            &mut duplicate,
            0,
            1, // bInheritHandle
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok != 0 { duplicate } else { null_mut() }
}

#[repr(C)]
pub struct SecurityAttributes {
    pub n_length: u32,
    pub security_descriptor: *mut c_void,
    pub inherit_handle: i32,
}

#[repr(C)]
pub struct ProcessInformation {
    pub process: HANDLE,
    pub thread: HANDLE,
    pub pid: u32,
    pub tid: u32,
}

#[repr(C)]
struct JobBasicLimit {
    per_process_user_time: i64,
    per_job_user_time: i64,
}

/// `IO_COUNTERS` — part of JOBOBJECT_EXTENDED_LIMIT_INFORMATION; omitting it
/// makes SetInformationJobObject fail with 24 (ERROR_BAD_LENGTH).
#[repr(C)]
#[derive(Default)]
struct JobIoCounters {
    read_operations: u64,
    write_operations: u64,
    other_operations: u64,
    read_transfer: u64,
    write_transfer: u64,
    other_transfer: u64,
}

#[repr(C)]
struct JobExtendedLimit {
    basic: JobBasicLimit,
    limit_flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
    io: JobIoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(sec: *mut c_void, name: *const u16) -> HANDLE;
    fn SetInformationJobObject(job: HANDLE, class: i32, info: *mut c_void, len: u32) -> i32;
    fn AssignProcessToJobObject(job: HANDLE, process: HANDLE) -> i32;
    fn CreateProcessW(
        app: *const u16,
        cmdline: *mut u16,
        proc_sec: *mut c_void,
        thread_sec: *mut c_void,
        inherit: i32,
        flags: u32,
        env: *mut c_void,
        cwd: *const u16,
        si: *mut StartupInfoW,
        pi: *mut ProcessInformation,
    ) -> i32;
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
    fn CreateProcessAsUserW(
        token: HANDLE,
        app: *const u16,
        cmdline: *mut u16,
        proc_sec: *mut c_void,
        thread_sec: *mut c_void,
        inherit: i32,
        flags: u32,
        env: *mut c_void,
        cwd: *const u16,
        si: *mut StartupInfoW,
        pi: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: HANDLE) -> u32;
    fn Sleep(ms: u32);
    fn WaitForSingleObject(handle: HANDLE, ms: u32) -> u32;
    fn GetExitCodeProcess(process: HANDLE, code: *mut u32) -> i32;
    fn SetHandleInformation(handle: HANDLE, mask: u32, flags: u32) -> i32;
    fn GetHandleInformation(handle: HANDLE, flags: *mut u32) -> i32;
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(env: *mut u16) -> i32;
    fn GetStdHandle(kind: u32) -> HANDLE;
    fn IsWow64Process(process: HANDLE, wow64: *mut i32) -> i32;
    fn GetCurrentProcess() -> HANDLE;
    fn IsProcessInJob(process: HANDLE, job: HANDLE, result: *mut i32) -> i32;
    fn GetProcessId(process: HANDLE) -> u32;
    fn GetProcessTimes(
        process: HANDLE,
        created: *mut u32,
        exited: *mut u32,
        kernel: *mut u32,
        user: *mut u32,
    ) -> i32;
    fn GetSystemTimeAsFileTime(out: *mut u64);
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Thread32First(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snap: HANDLE, entry: *mut ThreadEntry32) -> i32;
    fn TerminateProcess(process: HANDLE, code: u32) -> i32;
    fn CreatePipe(read: *mut HANDLE, write: *mut HANDLE, attrs: *mut SecurityAttributes, size: u32)
        -> i32;
    fn ReadFile(h: HANDLE, buf: *mut c_void, len: u32, read: *mut u32, ovl: *mut c_void) -> i32;
    fn DuplicateHandle(
        source_process: HANDLE,
        source: HANDLE,
        target_process: HANDLE,
        target: *mut HANDLE,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn CloseHandle(h: HANDLE) -> i32;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        sec: *mut c_void,
        disp: u32,
        flags: u32,
        templ: HANDLE,
    ) -> HANDLE;
    fn ImpersonateLoggedOnUser(token: HANDLE) -> i32;
    fn RevertToSelf() -> i32;
    fn GetLastError() -> u32;
    fn ReadProcessMemory(process: HANDLE, base: *const c_void, buf: *mut c_void, size: usize, read: *mut usize) -> i32;
    fn WriteProcessMemory(process: HANDLE, base: *mut c_void, buf: *const c_void, size: usize, written: *mut usize) -> i32;
    fn VirtualAllocEx(process: HANDLE, addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn GetExitCodeThread(thread: HANDLE, code: *mut u32) -> i32;
    fn GetModuleHandleW(name: *const u16) -> HANDLE;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn GetProcAddress(module: HANDLE, name: *const u8) -> *mut c_void;
}

#[link(name = "psapi")]
extern "system" {
    fn EnumProcessModulesEx(
        process: HANDLE,
        modules: *mut HANDLE,
        len: u32,
        needed: *mut u32,
        filter: u32,
    ) -> i32;
}

#[link(name = "detours")]
extern "system" {
    fn DetourUpdateProcessWithDll(process: HANDLE, dlls: *const *const u8, count: u32) -> i32;
}

/// Job limits as parameters, independent of the security level: a level says what
/// the token may reach, the job says what the tree may *consume*.
#[derive(Clone, Copy)]
pub struct JobCfg {
    /// `ActiveProcessLimit`, 0 = no cap.
    pub procs: u32,
    /// `ProcessMemoryLimit` and `JobMemoryLimit` in MB, 0 = no cap.
    pub mem_mb: u32,
    /// `PriorityClass` (see `prio()`).
    pub prio: u32,
    /// `JOBOBJECT_UILIMIT_*` mask, 0 = desktop reachable.
    pub ui: u32,
}

/// Named priority classes for `--job-prio`.
pub fn prio(name: &str) -> Option<(u32, &'static str)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "idle" => (PRIO_IDLE, "idle"),
        "below" => (PRIO_BELOW_NORMAL, "below normal"),
        "normal" => (PRIO_NORMAL, "normal"),
        "above" => (0x8000, "above normal"),
        "high" => (0x80, "high"),
        _ => return None,
    })
}

/// Named UI restriction sets for `--job-ui`.
pub fn ui_set(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() {
        "none" | "off" => 0,
        "all" | "on" => {
            JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
        }
        _ => return None,
    })
}

/// Clear the UI limits that make the station clipboard unusable: with
/// `HANDLES` set a member cannot touch a foreign USER handle at all, and the two
/// clipboard bits stop `OpenClipboard` from seeing the other job's data. A clip
/// relay cannot work with any of the three (measured: `SetClipboardData` answers
/// ACCESS_DENIED; `--job-ui none` fixes it).
/// `GLOBALATOMS` goes too: a window class registered through the global atom table
/// is what makes a foreign `FindWindowW` find it at all.
pub fn ui_allow_clip(mask: u32) -> u32 {
    mask & !(JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_GLOBALATOMS)
}

pub fn create_job(cfg: &JobCfg) -> Result<HANDLE, String> {
    // Process and job memory carry the same cap: a per-process cap alone lets the
    // tree multiply it by the process cap, the job cap bounds the tree as a whole.
    let proc_mem = (cfg.mem_mb as usize) << 20;
    let job_mem = proc_mem;
    let (procs, ui, prio) = (cfg.procs, cfg.ui, cfg.prio);
    unsafe {
        // Diag: a broker that is itself a job member dies with the job (exit code
        // 1, no message) the moment the last job handle closes.
        let mut injob = 0i32;
        IsProcessInJob(GetCurrentProcess(), null_mut(), &mut injob);
        let job = CreateJobObjectW(null_mut(), null_mut());
        if job.is_null() {
            return Err(format!("CreateJobObject: {}", GetLastError()));
        }
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
        if procs != 0 {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        }
        if proc_mem != 0 {
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        }
        let mut info = JobExtendedLimit {
            basic: JobBasicLimit { per_process_user_time: 0, per_job_user_time: 0 },
            limit_flags: flags,
            min_working_set: 0,
            max_working_set: 0,
            active_process_limit: procs,
            affinity: 0,
            priority_class: prio,
            scheduling_class: 0,
            io: JobIoCounters::default(),
            process_memory_limit: proc_mem,
            job_memory_limit: job_mem,
            peak_process_memory: 0,
            peak_job_memory: 0,
        };
        if SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<JobExtendedLimit>() as u32,
        ) == 0
        {
            let e = GetLastError();
            CloseHandle(job);
            return Err(format!("SetInformationJobObject: {e}"));
        }
        if ui != 0 {
            let mut limits = ui;
            if SetInformationJobObject(
                job,
                JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
                &mut limits as *mut _ as *mut c_void,
                4,
            ) == 0
            {
                let e = GetLastError();
                CloseHandle(job);
                return Err(format!("SetInformationJobObject(ui): {e}"));
            }
        }
        Ok(job)
    }
}

/// Environment block = broker environment + the two SBX_* entries.
fn environment(pipe_base: &str, restricted_sid: &str, hit_log: &str, hook_dll: &str) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    let mut path: Option<String> = None;
    unsafe {
        let block = GetEnvironmentStringsW();
        if !block.is_null() {
            let mut p = block;
            while *p != 0 {
                let mut n = 0usize;
                while *p.add(n) != 0 {
                    n += 1;
                }
                let var = std::slice::from_raw_parts(p, n);
                let kept: String = String::from_utf16_lossy(var);
                let upper = kept.to_ascii_uppercase();
                if let Some(rest) = upper.strip_prefix("PATH=") {
                    let _ = rest;
                    path = Some(kept["PATH=".len()..].to_string());
                } else if !upper.starts_with("SBX_PIPE=")
                    && !upper.starts_with("SBX_SID=")
                    && !upper.starts_with("SBX_HIT_LOG=")
                    && !upper.starts_with("SBX_STAGE=")
                    && !upper.starts_with("PATH=")
                    && !upper.starts_with("LOCALAPPDATA=")
                    && !upper.starts_with("APPDATA=")
                    && !upper.starts_with("TEMP=")
                    && !upper.starts_with("TMP=")
                {
                    out.extend_from_slice(var);
                    out.push(0);
                }
                p = p.add(n + 1);
            }
            FreeEnvironmentStringsW(block);
        }
    }
    // The broker usually runs from a POSIX shell whose PATH carries no System32,
    // so bare command names in the worker (`hostname`, `tasklist`) do not resolve.
    // The hook directory leads: the import loader resolves a bare hook name
    // through PATH, and the staged copy lives outside the worker's directories.
    let hook_dir = std::path::Path::new(hook_dll)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let path = match path {
        Some(rest) if !rest.is_empty() => format!(
            "{hook_dir};{system_root}\\System32;{system_root}\\System32\\Wbem;{system_root};{rest}"
        ),
        _ => format!("{hook_dir};{system_root}\\System32;{system_root}\\System32\\Wbem;{system_root}"),
    };
    // A sandboxed desktop app must write nowhere but here: the profile variables
    // point into the stage and die with it. They are ours to set because the token
    // carries no package identity, so kernelbase's AppContainer redirect never
    // fires (measured: values reach the child unchanged, and a write through
    // `%TEMP%` lands where we pointed it).
    let home = format!("{hook_dir}\\home");
    let roaming = format!("{home}\\Roaming");
    let temp = format!("{home}\\Temp");
    for dir in [&home, &roaming, &temp] {
        let _ = std::fs::create_dir_all(dir);
    }
    for (key, value) in [
        ("PATH", path.as_str()),
        (protocol::ENV_PIPE_BASE, pipe_base),
        (protocol::ENV_SID, restricted_sid),
        (protocol::ENV_HIT_LOG, hit_log),
        ("SBX_HOOK_DLL", hook_dll),
        ("SBX_STAGE", hook_dir.as_str()),
        ("LOCALAPPDATA", home.as_str()),
        ("APPDATA", roaming.as_str()),
        ("TEMP", temp.as_str()),
        ("TMP", temp.as_str()),
    ] {
        out.extend(wide(&format!("{key}={value}")).into_iter().take_while(|c| *c != 0));
        out.push(0);
    }
    out.push(0);
    out
}

/// `MEMORY_BASIC_INFORMATION` as the current kernel lays it out (x64, Win10
/// 1803+; the pre-1803 builds have padding where `PartitionId` sits, which the
/// query accepts because every read field has the same offset). `RegionSize`
/// must stay 8-aligned, hence the explicit tail padding.
#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    _pad: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
    _tail: u32,
}

const MEM_COMMIT_: u32 = 0x1000;
const MEM_IMAGE_: u32 = 0x100_0000;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_MAGIC: u16 = 0x010b;
const PE32PLUS_MAGIC: u16 = 0x020b;
const IMAGE_FILE_DLL_FLAG: u16 = 0x2000;
const ERROR_PARTIAL_COPY: u32 = 299;

/// Header fields of the image mapped at `base`, read through `ReadProcessMemory`.
/// Returns `Some((machine, is_dll))` when the region really starts with a PE
/// header — a read that hits `ERROR_PARTIAL_COPY` (299) simply means the mapping
/// is not readable yet.
fn image_header(process: HANDLE, base: usize) -> Option<(u16, bool)> {
    let mut dos = [0u8; 0x40];
    let mut read = 0usize;
    unsafe {
        if ReadProcessMemory(
            process,
            base as *const c_void,
            dos.as_mut_ptr() as *mut c_void,
            dos.len(),
            &mut read,
        ) == 0
        {
            return None;
        }
    }
    if dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as usize;
    if lfanew == 0 || lfanew > 0x1000 {
        return None;
    }
    let mut nt = [0u8; 0x1a];
    let mut read = 0usize;
    unsafe {
        if ReadProcessMemory(
            process,
            (base + lfanew) as *const c_void,
            nt.as_mut_ptr() as *mut c_void,
            nt.len(),
            &mut read,
        ) == 0
        {
            return None;
        }
    }
    if u32::from_le_bytes([nt[0], nt[1], nt[2], nt[3]]) != PE_SIGNATURE {
        return None;
    }
    let machine = u16::from_le_bytes([nt[4], nt[5]]);
    let characteristics = u16::from_le_bytes([nt[0x16], nt[0x17]]);
    // The optional-header magic has to agree with the machine, otherwise a random
    // "MZ" further up could pass for the image.
    let magic = u16::from_le_bytes([nt[0x18], nt[0x19]]);
    let magic_ok = (machine == IMAGE_FILE_MACHINE_I386 && magic == PE32_MAGIC)
        || (machine == 0x8664 && magic == PE32PLUS_MAGIC);
    if !magic_ok {
        return None;
    }
    Some((machine, characteristics & IMAGE_FILE_DLL_FLAG != 0))
}

/// Base address of the main image inside `process`, from the section/image
/// mapping rather than from the PEB.
///
/// The PEB route (`PebBaseAddress` + `ReadProcessMemory(PEB + 0x10)`) answers
/// `ERROR_PARTIAL_COPY` for a suspended AppContainer child often enough that
/// callers ended up patching 0, and the offset it needs is a *PEB64* offset read
/// by a 64-bit reader (PEB32.ImageBaseAddress is +0x08, not +0x10). So the base
/// is taken from the mapping itself: the address space is walked with
/// `NtQueryVirtualMemory(MemoryBasicInformation)` and the first committed
/// `MEM_IMAGE` region whose header is a real, non-DLL PE for this machine is the
/// main image — it always maps below every DLL, and the mapping exists before the
/// create call returns.
pub fn image_base(process: HANDLE) -> Result<HANDLE, String> {
    unsafe {
        let mut addr = 0x10000usize;
        let mut images = 0u32;
        for _ in 0..4096 {
            let mut mbi = MemoryBasicInformation::default();
            let mut ret = 0usize;
            let status = NtQueryVirtualMemory(
                process,
                addr as *const c_void,
                0, // MemoryBasicInformation
                &mut mbi as *mut _ as *mut c_void,
                std::mem::size_of::<MemoryBasicInformation>(),
                &mut ret,
            );
            if status < 0 {
                return Err(format!("NtQueryVirtualMemory(0x{addr:x}): 0x{status:08x}"));
            }
            if mbi.region_size == 0 {
                return Err(format!("empty region at 0x{addr:x}"));
            }
            if mbi.state == MEM_COMMIT_ && mbi.kind == MEM_IMAGE_ && mbi.allocation_base != 0 {
                images += 1;
                if let Some((machine, is_dll)) = image_header(process, mbi.allocation_base) {
                    // IMAGE_FILE_MACHINE_AMD64 / I386; anything else is not a
                    // host image and cannot be the worker.
                    if !is_dll && (machine == 0x8664 || machine == IMAGE_FILE_MACHINE_I386) {
                        return Ok(mbi.allocation_base as HANDLE);
                    }
                }
            }
            addr = mbi.base_address + mbi.region_size;
            if addr >= 0x0000_7fff_ff00_0000 {
                break;
            }
        }
        Err(format!("no mapped image found (saw {images} image regions)"))
    }
}

/// `image_base`, verified: the header at the returned address must read `MZ` and
/// the machine must match the child's width. Retries while the mapping is not
/// readable yet (`ERROR_PARTIAL_COPY` / not committed), bounded, and never falls
/// back to a PEB value that belongs to somebody else.
pub fn image_base_checked(process: HANDLE) -> Result<usize, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
    loop {
        let outcome: Result<(), String> = match image_base(process) {
            Ok(base) => {
                let base = base as usize;
                // Verify backward from the claim: the caller is about to write
                // the image, so the header must be there and be an exe of the
                // child's width.
                match image_header(process, base) {
                    Some((machine, false)) => {
                        let want_32 = child_is_32bit(process);
                        let want = if want_32 { IMAGE_FILE_MACHINE_I386 } else { 0x8664 };
                        if machine == want {
                            return Ok(base);
                        }
                        Err(format!("machine 0x{machine:x} does not match the child's width"))
                    }
                    Some((_, true)) => Err("header says DLL".to_string()),
                    None => Err("header unreadable".to_string()),
                }
            }
            Err(e) => Err(e),
        };
        if std::time::Instant::now() >= deadline {
            return Err(format!("image base unknown: {}", outcome.err().unwrap_or_default()));
        }
        unsafe { Sleep(20) };
    }
}

/// `PEB64.Ldr` / `PEB64.ImageBaseAddress` / `PEB.ProcessParameters` — the first two
/// are **PEB64** offsets (a 64-bit reader); `PEB32.Ldr` is +0x0c and
/// `PEB32.ImageBaseAddress` +0x08.
const PEB64_LDR: usize = 0x18;

/// `PEB->PebBaseAddress` of the child.
///
/// Class **0** (`ProcessBasicInformation`) — the earlier code used 1, which is
/// `ProcessQuotaLimits`; that happened to be accepted because the buffer size
/// matched, but it filled the struct with byte-count quotas and not with a PEB
/// address, so the walk below started at a number that was usually unmapped.
fn peb_base(process: HANDLE) -> Result<usize, String> {
    unsafe {
        let mut pbi = ProcessBasicInformation::default();
        let mut ret = 0u32;
        let status = NtQueryInformationProcess(
            process,
            0, // ProcessBasicInformation
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret,
        );
        if status < 0 {
            return Err(format!("peb: 0x{status:08x}"));
        }
        if pbi.peb_base.is_null() {
            return Err("no PEB".into());
        }
        Ok(pbi.peb_base as usize)
    }
}

/// Base address of `kernel32.dll` in the child, independent of psapi: PEB ->
/// `Ldr` -> `InLoadOrderModuleList`, matched by `BaseDllName`. `EnumProcessModulesEx`
/// hangs against a suspended AppContainer child (measured) and silently returns 0
/// modules for the ones created from inside a worker, which left the remote thread
/// jumping into the broker's own copy of kernel32.
///
/// The offsets below are **PEB64** offsets (and `LDR_DATA_TABLE_ENTRY` offsets of
/// the 64-bit layout): the reader is a 64-bit process. `PEB32.ImageBaseAddress`
/// would be +0x08 and `PEB32.Ldr` +0x0c, which is why the WOW64 copy has its own
/// walker (`wow64_module`).
///
/// The list is *empty* until the loader has run — a `CreateProcess*` child is
/// suspended before `LdrpInitialize` — so every read is retried for a bounded
/// time and `ERROR_PARTIAL_COPY` (299) counts as "not yet", not as failure. Before
/// the fix the first read was attempted once and every root spawn logged
/// `k32 lookup: ReadProcessMemory(...): 299` with `k32 = 0`.
pub fn kernel32_base(process: HANDLE) -> Result<usize, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    loop {
        let outcome = kernel32_base_once(process);
        match outcome {
            Ok(base) => return Ok(base),
            Err(e) => {
                if std::time::Instant::now() >= deadline {
                    return Err(e);
                }
            }
        }
        unsafe { Sleep(10) };
    }
}

fn kernel32_base_once(process: HANDLE) -> Result<usize, String> {
    let peb = peb_base(process)?;
    let ldr = read_ptr_soft(process, peb + PEB64_LDR)?;
    if ldr == 0 {
        return Err("Ldr not published yet".into());
    }
    let head = ldr + 0x10;
    let mut link = read_ptr_soft(process, head)?;
    for _ in 0..256 {
        if link == 0 || link == head {
            break;
        }
        let base = read_ptr_soft(process, link + 0x30)?;
        // LDR_DATA_TABLE_ENTRY.BaseDllName: UNICODE_STRING inline, Length at
        // +0x58 and Buffer at +0x60 (the buffer pointer is *not* at a separate
        // indirection: the earlier code read *(link+0x58) as a pointer and then
        // dereferenced that, which is the length/max-length pair).
        let mut len = 0u16;
        let mut got = 0usize;
        unsafe {
            ReadProcessMemory(
                process,
                (link + 0x58) as *const c_void,
                &mut len as *mut u16 as *mut c_void,
                2,
                &mut got,
            );
        }
        if base != 0 && len > 0 && len <= 64 {
            let mut buf = [0u16; 32];
            let mut read = 0usize;
            unsafe {
                ReadProcessMemory(
                    process,
                    (link + 0x60) as *const c_void,
                    buf.as_mut_ptr() as *mut c_void,
                    len as usize,
                    &mut read,
                );
            }
            let n = (read / 2).min(buf.len());
            if String::from_utf16_lossy(&buf[..n]).eq_ignore_ascii_case("kernel32.dll") {
                return Ok(base);
            }
        }
        link = read_ptr_soft(process, link)?;
    }
    Err("kernel32 not in the module list yet".into())
}

/// `read_ptr` with `ERROR_PARTIAL_COPY` (299) treated as "nothing there *yet*"
/// — the value 0 is returned so the caller can keep polling — while every other
/// failure stays an error. 299 is what a read of a not-yet-initialised PEB or
/// loader list answers, and it is the reason the old single-shot lookup returned
/// nothing on every spawn.
fn read_ptr_soft(process: HANDLE, addr: usize) -> Result<usize, String> {
    let mut value: usize = 0;
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const c_void,
            &mut value as *mut usize as *mut c_void,
            std::mem::size_of::<usize>(),
            &mut read,
        )
    };
    if ok != 0 {
        return Ok(value);
    }
    let e = unsafe { GetLastError() };
    if e == ERROR_PARTIAL_COPY {
        return Ok(0);
    }
    Err(format!("ReadProcessMemory(0x{addr:x}): {e}"))
}

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: isize,
    peb_base: *mut c_void,
    affinity_mask: usize,
    base_priority: isize,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;

/// Whether `process` is a 32-bit (WOW64) image, i.e. whether it needs the i686
/// hook and the x86 import-patch host.
///
/// Compared against the *native* machine, not against the broker: on a WOW64
/// broker `IsWow64Process(child)` is true for a 32-bit child **and** for a
/// 32-bit-capable broker, which the old form read as "not 32-bit".
/// `IsWow64Process2` (Win10 1709+) answers exactly the right question — the
/// child's own emulated machine versus the machine the OS is native on — so it is
/// resolved dynamically and only the fallback below assumes an x64 broker.
pub fn child_is_32bit(process: HANDLE) -> bool {
    type Wow64Process2 = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
    unsafe {
        let load = GetProcAddress(GetModuleHandleW(wide("kernel32.dll").as_ptr()), b"IsWow64Process2\0".as_ptr());
        let mut machine = 0u16;
        let mut native = 0u16;
        let (status, native) = if load.is_null() {
            (0, 0)
        } else {
            let f = std::mem::transmute::<*mut c_void, Wow64Process2>(load);
            (f(process, &mut machine, &mut native), native)
        };
        if status != 0 {
            // A native (.Machine == 0) child runs at the native width; anything
            // else is emulated.
            return machine == IMAGE_FILE_MACHINE_I386 && native != IMAGE_FILE_MACHINE_I386;
        }
        // No IsWow64Process2: the broker is x64-only here, so "child is WOW64 and
        // the broker is native 64-bit" is the same answer.
        let mut child_wow = 0i32;
        let mut self_wow = 0i32;
        if IsWow64Process(process, &mut child_wow) == 0 || IsWow64Process(GetCurrentProcess(), &mut self_wow) == 0
        {
            return false;
        }
        child_wow != 0 && self_wow == 0
    }
}

pub struct Spawned {
    pub process: HANDLE,
    pub thread: HANDLE,
    pub pid: u32,
    pub image: usize,
    /// The hook DLL actually used for this child (width-matched).
    pub dll: String,
}

/// Creates the worker suspended and patches its import table. The caller must
/// have armed the pipe already and must call `resume` afterwards.
pub fn spawn_suspended(
    token: HANDLE,
    job: HANDLE,
    dll: &str,
    dll32: &str,
    app: &str,
    cmdline: &str,
    cwd: &str,
    hit_log: &str,
    pipe_base: &str,
    restricted_sid: &str,
    desktop: Option<&str>,
    psec_env: Option<HANDLE>,
) -> Result<Spawned, String> {
    unsafe {
        let mut si: StartupInfoW = std::mem::zeroed();
        si.cb = std::mem::size_of::<StartupInfoW>() as u32;
        // The desktop name has to outlive the create call below.
        let desktop_w = desktop.map(wide);
        if let Some(d) = desktop_w.as_ref() {
            si.desktop = d.as_ptr() as *mut u16;
        }
        // Handles that exist only for this child: closed again right after the
        // create call, whatever its outcome. Before that they were neither closed
        // nor non-inheritable, so every spawn left a duplicate of the caller's
        // stdin open in the broker and handed it to the next worker as well.
        let mut owned: Vec<HANDLE> = Vec::new();
        // Taken *before* the handles for this child are made inheritable, so a
        // concurrent spawn (the storm case starts eight at once) can never inherit
        // this one's pipe end: the lock makes the inheritable set exactly one
        // child's own for the whole window.
        let guard = InheritGuard::take();
        eprintln!("[spawn] inheritable handles cleared: {}", guard.count());
        if let Ok(path) = std::env::var("SBX_STDOUT_FILE") {
            // Diagnose: hand the child a file the broker opened itself instead of
            // the shell-inherited handles.
            si.flags = STARTF_USESTDHANDLES;
            let w = wide(&path);
            let file = CreateFileW(
                w.as_ptr(),
                0x4000_0000, // GENERIC_WRITE
                0x1 | 0x2,   // share read|write
                null_mut(),
                2,    // CREATE_ALWAYS
                0x80, // FILE_ATTRIBUTE_NORMAL
                null_mut(),
            );
            eprintln!("[spawn] stdout file={file:?} err={}", GetLastError());
            if !file.is_null() && file as isize != -1 {
                owned.push(file);
            }
            // stdin as an inheritable duplicate: the InheritGuard below clears the
            // flag on the broker's own std handles, so passing the original would
            // hand the child a non-inheritable value.
            si.std_input = inherit_dup(GetStdHandle(STD_INPUT_HANDLE));
            si.std_output = file;
            si.std_error = file;
            for h in [si.std_output, si.std_error] {
                if h != null_mut() && h as isize != -1 {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        } else if std::env::var("SBX_NOSTD").is_err() {
            si.flags = STARTF_USESTDHANDLES;
            si.std_input = GetStdHandle(STD_INPUT_HANDLE);
            si.std_output = GetStdHandle(STD_OUTPUT_HANDLE);
            si.std_error = GetStdHandle(STD_ERROR_HANDLE);
            // STARTF_USESTDHANDLES does not make the values inheritable, and the
            // handles a launching shell hands down usually lack
            // HANDLE_FLAG_INHERIT. SetHandleInformation on those often fails, so
            // proper inheritable duplicates are made instead: cmd.exe then passes
            // them on to its own children.
            // They are duplicates and *not* the broker's own handles on purpose:
            // the InheritGuard clears the flag on the broker's originals, so the
            // child's copies survive the call while the shell's handle values stop
            // leaking into the worker tree.
            for std in [&mut si.std_input, &mut si.std_output, &mut si.std_error] {
                let original = *std;
                if original.is_null() || original as isize == -1 {
                    continue;
                }
                let replacement = inherit_dup(original);
                eprintln!(
                    "[spawn] dup std {original:p} new={replacement:p} err={}",
                    GetLastError()
                );
                if !replacement.is_null() {
                    owned.push(replacement);
                    *std = replacement;
                }
            }
        }

        let mut pi: ProcessInformation = std::mem::zeroed();
        // The worker writes into a pipe the broker owns: unlike a shell-inherited
        // console handle or a shared file, a pipe keeps the ordering and cannot
        // be revoked by whatever started the broker.
        let mut out_read: HANDLE = null_mut();
        let mut out_write: HANDLE = null_mut();
        if std::env::var("SBX_NOSTD").is_err() && std::env::var("SBX_STDOUT_FILE").is_err() {
            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                security_descriptor: null_mut(),
                inherit_handle: 1,
            };
            if CreatePipe(&mut out_read, &mut out_write, &mut sa, 0) == 0 {
                let e = GetLastError();
                close_child_handles(&mut owned, out_write, out_read);
                return Err(format!("CreatePipe: {e}"));
            }
            si.flags = STARTF_USESTDHANDLES;
            // The dup loop above left *inheritable* duplicates of the caller's
            // stdout/stderr in si; the pipe replaces both, so the duplicates are
            // orphaned. Leaving them open (bInheritHandles = 1, no handle list)
            // hands the caller's shell pipe to every worker and descendant: a
            // shell capture (`out=$(… 2>&1)`) then cannot reach EOF until the
            // last of them is gone, while `timeout` only bounds the broker.
            // The caller's stdout/stderr duplicates the loop above made are now
            // orphaned; they sit in `owned` and are closed with it after the
            // create call. si.std_input keeps its duplicate: it is the only
            // handle besides the pipe the child needs, and a handle list may only
            // carry inheritable handles.
            si.std_output = out_write;
            si.std_error = out_write;
        }
        // The handle-list route is gone (see `InheritGuard`): `bInheritHandles`
        // stays 1 and the inherit flags of everything the child must not get are
        // cleared for the duration of the create call instead. `restricted_sid` is
        // still needed here — for the environment block, not for an attribute.
        // (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` plus a lowbox token is rejected with
        // 87 on every spawn on this build, and with
        // `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` alongside it as well.)
        let mut cmd = wide(cmdline);
        let pkg = restricted_sid;
        let env = environment(pipe_base, &pkg, hit_log, dll);
        let app_w = wide(app);
        let cwd_w = wide(cwd);

        // SBX_NOTOKEN passes NULL, i.e. the broker's own token, to separate
        // "import patch broken" from "restricted token broken".
        let token = if std::env::var("SBX_NOTOKEN").is_ok() { null_mut() } else { token };
        let flags = CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            // A worker gets no console by default. With the console left on,
            // cmd.exe attaches to a console owned by this lowbox session and
            // roughly every second start then dies with exit code 1 before a
            // single brokered call (measured: 4 of 8 identical
            // `cmd /c echo HI` runs produced no output, each leaving the hook
            // log stopped right after `selftest open`). CREATE_DETACHED 6/6,
            // CREATE_NO_WINDOW 4/6 — so detached, not "no window", and the two
            // knobs stay for comparison.
            | if std::env::var("SBX_NOWIN").is_ok() {
                CREATE_NO_WINDOW
            } else if std::env::var("SBX_CONSOLE").is_ok() {
                0
            } else {
                CREATE_DETACHED
            };
        let env_block = if std::env::var("SBX_NOENV").is_ok() {
            null_mut()
        } else {
            env.as_ptr() as *mut c_void
        };
        let created = if let Some(psec) = psec_env {
            // PSEC: the OS builds the AppContainer token from the environment, so
            // this is a plain `CreateProcessW` with an extended startup info.
            let mut siex: StartupInfoExW = std::mem::zeroed();
            siex.startup_info = si;
            siex.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            let mut size = 0usize;
            unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
            if size == 0 {
                let e = unsafe { GetLastError() };
                close_child_handles(&mut owned, out_write, out_read);
                return Err(format!("InitializeProcThreadAttributeList: {e}"));
            }
            let layout =
                std::alloc::Layout::from_size_align(size, std::mem::align_of::<usize>()).unwrap();
            let mem = unsafe { std::alloc::alloc(layout) };
            if mem.is_null() {
                close_child_handles(&mut owned, out_write, out_read);
                return Err("attribute list allocation".into());
            }
            let list = mem as *mut c_void;
            let mut size2 = size;
            let built = unsafe {
                InitializeProcThreadAttributeList(list, 1, 0, &mut size2) != 0
                    && UpdateProcThreadAttribute(
                        list,
                        0,
                        super::psec::ATTR_SECURITY_ENVIRONMENT,
                        &psec as *const HANDLE as *mut c_void,
                        std::mem::size_of::<HANDLE>(),
                        null_mut(),
                        null_mut(),
                    ) != 0
            };
            if !built {
                let e = unsafe { GetLastError() };
                unsafe {
                    DeleteProcThreadAttributeList(list);
                    std::alloc::dealloc(mem, layout);
                }
                close_child_handles(&mut owned, out_write, out_read);
                return Err(format!("proc thread attribute: {e}"));
            }
            siex.lp_attribute_list = list;
            let ok = unsafe {
                CreateProcessW(
                    app_w.as_ptr(),
                    cmd.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    1,
                    flags | EXTENDED_STARTUPINFO_PRESENT,
                    env_block,
                    cwd_w.as_ptr(),
                    &mut siex.startup_info,
                    &mut pi,
                )
            };
            unsafe {
                DeleteProcThreadAttributeList(list);
                std::alloc::dealloc(mem, layout);
            }
            ok
        } else {
            unsafe {
                CreateProcessAsUserW(
                    token,
                    app_w.as_ptr(),
                    cmd.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    1,
                    flags,
                    env_block,
                    cwd_w.as_ptr(),
                    &mut si,
                    &mut pi,
                )
            }
        };
        if created == 0 {
            let e = GetLastError();
            close_child_handles(&mut owned, out_write, out_read);
            return Err(format!("CreateProcessAsUser({app}): {e}"));
        }
        // The worker's stdout/stderr pipe has no other consumer in the broker, so
        // without this pump every byte the worker writes (cmd's `echo HI`, `type`
        // output, "Access is denied") disappears into the pipe. The child owns the
        // write end from here on; keeping ours open would deny the pump its EOF.
        // The blocked ReadFile is what makes the pipe drain, so it also prevents a
        // full 64 KiB pipe from stalling the worker.
        if !out_write.is_null() {
            CloseHandle(out_write);
            out_write = null_mut();
        }
        if !out_read.is_null() {
            // usize, not HANDLE: `*mut c_void` is not `Send` in this crate.
            let pipe_addr = out_read as usize;
            STDOUT_LIVE.store(true, Ordering::Relaxed);
            std::thread::spawn(move || {
                use std::io::Write;
                let pipe = pipe_addr as HANDLE;
                let mut buf = [0u8; 4096];
                loop {
                    let mut got = 0u32;
                    let ok = ReadFile(pipe, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut got, null_mut());
                    if ok == 0 || got == 0 {
                        break;
                    }
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&buf[..got as usize]);
                    let _ = out.flush();
                }
                CloseHandle(pipe);
                STDOUT_LIVE.store(false, Ordering::Relaxed);
            });
        }
        // The handles that were only ever meant for *this* child lose their inherit
        // flag now that it has its copies — otherwise the next spawn would hand them
        // on to a second worker and the pipe/dup of an earlier worker would stay
        // open in the whole tree again. Done before the lock is released so no other
        // spawn can inherit them in between.
        for h in owned.iter().copied().chain([out_write]) {
            if !h.is_null() && h as isize != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
        // Scope, clearly: the flags go back to their original state right here, so
        // nothing else in the broker ever sees them cleared.
        drop(guard);
        // `out_read` and `out_write` are the pump's now (it closes the read end at
        // EOF); only what the child alone needed is closed here.
        close_child_handles(&mut owned, null_mut(), null_mut());
        // Always: the job is the relationship that makes the worker die with the
        // broker (`KILL_ON_JOB_CLOSE`). A conflict - e.g. the caller already sits
        // in a job that forbids nesting - is logged rather than made fatal, so a
        // launch never fails just because the assignment did.
        if std::env::var("SBX_NOASSIGN").is_ok() {
            /* diagnostic: leave the worker out of the job */
        } else if AssignProcessToJobObject(job, pi.process) == 0 {
            eprintln!("[spawn] job assign failed: {}", GetLastError());
        }
        {
            let mut injob = 0i32;
            IsProcessInJob(pi.process, job, &mut injob);
            eprintln!("[spawn] assigned to job (injob={injob})");
        }


        // Fatal, not `unwrap_or(0)`: everything below writes the image, and a
        // guessed base corrupts it.
        let image = match image_base_checked(pi.process) {
            Ok(v) => v,
            Err(e) => {
                CloseHandle(pi.process);
                CloseHandle(pi.thread);
                return Err(e);
            }
        };
        eprintln!("[spawn] image={image:#x}");
        let is32 = child_is_32bit(pi.process);
        // A WOW64 child needs the 32-bit hook: Detours matches the DLL header
        // against the target and refuses the other width. The width-matched DLL
        // is also what the caller must inject later, so it is reported back.
        // Missing rather than falling back to the x64 DLL: the patch would succeed
        // and the child would then be unable to load it.
        if is32 && dll32.is_empty() {
            CloseHandle(pi.process);
            CloseHandle(pi.thread);
            return Err("32-bit hook missing: sbbroker_hook32.dll".into());
        }
        let dll = if is32 { dll32 } else { dll };

        let dll_c = format!("{dll}\0");
        let list = [dll_c.as_ptr()];
        // Detours' own module enumeration is unreliable on a suspended
        // AppContainer worker, so the image base comes from the mapping and is
        // handed to the Ex form; the enumerating variant stays as a fallback.
        let skip = std::env::var("SBX_NOPATCH").is_ok();
        // A 64-bit Detours cannot patch a 32-bit image (the DETOURS_64BIT branch of
        // DetourUpdateProcessWithDllEx returns ERROR_INVALID_HANDLE), so WOW64
        // children are patched by the x86 staging helper instead. Exactly one place
        // patches: here for a spawn, `shm::patch_imports` for an adopted child.
        let mut variant = if skip { "skipped" } else if is32 { "wow32" } else { "ex" };
        let mut patched = skip || is32;
        if is32 && !skip {
            match crate::shm::run_patch32(pi.process, image, dll) {
                Ok(()) => {}
                Err(e) => {
                    CloseHandle(pi.process);
                    CloseHandle(pi.thread);
                    return Err(format!("sbxpatch32: {e}"));
                }
            }
        }
        if !skip && !is32 {
            patched = detours_sys::DetourUpdateProcessWithDllEx(
                pi.process as *mut winapi::ctypes::c_void,
                image as *mut detours_sys::HINSTANCE__,
                0,
                list.as_ptr() as *mut *const i8,
                1,
            ) != 0;
        }
        if !skip && !is32 && !patched {
            variant = "legacy";
            patched = DetourUpdateProcessWithDll(pi.process, list.as_ptr(), 1) != 0;
        }
        if !patched {
            let e = GetLastError();
            CloseHandle(pi.process);
            CloseHandle(pi.thread);
            return Err(format!("detour patch failed: {e}"));
        }
        eprintln!("[spawn] pid={} image={image:#x} is32={is32} patched={variant} dll={dll}", pi.pid);
        eprintln!("[spawn] imports after patch: {}", dump_imports(pi.process, image as *mut c_void));

        Ok(Spawned {
            process: pi.process,
            thread: pi.thread,
            pid: pi.pid,
            image,
            dll: dll.to_string(),
        })
    }
}

/// Debug helper: list the first import descriptors of the suspended image so a
/// supposedly successful Detours patch can be verified instead of trusted.
pub unsafe fn dump_imports(process: HANDLE, image: *mut c_void) -> String {
    let mut dos = [0u8; 0x40];
    let mut got = 0usize;
    if ReadProcessMemory(process, image, dos.as_mut_ptr() as *mut c_void, dos.len(), &mut got) == 0 {
        return format!("rpm(dos) err={}", GetLastError());
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as usize;
    let nt = (image as usize + e_lfanew) as *mut c_void;
    let mut hdr = [0u8; 0xA0];
    if ReadProcessMemory(process, nt, hdr.as_mut_ptr() as *mut c_void, hdr.len(), &mut got) == 0 {
        return format!("rpm(nt) err={}", GetLastError());
    }
    let rva = u32::from_le_bytes([hdr[0x90], hdr[0x91], hdr[0x92], hdr[0x93]]) as usize;
    if rva == 0 {
        return "no import directory".to_string();
    }

    let mut names = Vec::new();
    for i in 0..12usize {
        let entry = (image as usize + rva + i * 20) as *mut c_void;
        let mut d = [0u8; 20];
        if ReadProcessMemory(process, entry, d.as_mut_ptr() as *mut c_void, 20, &mut got) == 0 || got < 20 {
            break;
        }
        let name_rva = u32::from_le_bytes([d[12], d[13], d[14], d[15]]) as usize;
        if name_rva == 0 {
            break;
        }
        let mut buf = [0u8; 200];
        if ReadProcessMemory(process, (image as usize + name_rva) as *mut c_void, buf.as_mut_ptr() as *mut c_void, buf.len(), &mut got) != 0 {
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            names.push(String::from_utf8_lossy(&buf[..end]).into_owned());
        }
    }
    format!("{} entries: {}", names.len(), names.join(", "))
}

/// Debug helper: re-read the child import table (works on a dead handle too).
pub fn debug_imports(process: HANDLE, image: usize) -> String {
    unsafe { dump_imports(process, image as *mut c_void) }
}

/// Debug helper: open `path` under `token` by impersonation with loader-like
/// access, so "ACL denies it" can be separated from "the loader fails".
pub fn open_as(token: HANDLE, path: &str) -> (usize, u32) {
    unsafe {
        if ImpersonateLoggedOnUser(token) == 0 {
            return (0, GetLastError());
        }
        let w = wide(path);
        let h = CreateFileW(
            w.as_ptr(),
            0x8000_0000 | 0x2000_0000,
            0x7,
            null_mut(),
            3,
            0x80,
            null_mut(),
        );
        let err = GetLastError();
        RevertToSelf();
        (h as usize, err)
    }
}

/// Debug helper: wait briefly and report the worker's exit status.
pub fn wait_exit(process: HANDLE, ms: u32) -> (u32, u32) {
    unsafe {
        let wait = WaitForSingleObject(process, ms);
        let mut code = 0u32;
        GetExitCodeProcess(process, &mut code);
        (wait, code)
    }
}

pub fn resume(thread: HANDLE) -> Result<u32, String> {
    let prev = unsafe { ResumeThread(thread) };
    if prev == 0xFFFF_FFFF {
        return Err(format!("ResumeThread: {}", unsafe { GetLastError() }));
    }
    Ok(prev)
}

/// Kills a worker that was created but could not be armed or injected.
pub fn terminate(process: HANDLE) {
    unsafe {
        TerminateProcess(process, 1);
    }
}

/// Closes handles that existed only for one child (`std_input` and the duplicates
/// the launch replaced, plus the pipe ends when the pump never started). Every
/// one of them is inheritable, so a survivor is handed to the next worker as well.
fn close_child_handles(owned: &mut Vec<HANDLE>, out_write: HANDLE, out_read: HANDLE) {
    for h in owned.drain(..).chain([out_write, out_read]) {
        if !h.is_null() && h as isize != -1 {
            unsafe {
                CloseHandle(h);
            }
        }
    }
}

/// Is `process` plausibly the child the worker says it is?
///
/// The adopt request carries a pid and nothing else, and the broker opens
/// whatever pid it names, so a worker could point at any process. Two properties
/// are cheap, hold on every legitimate path, and are hard to arrange for a
/// foreign pid:
///
/// * the parent is either the reporting worker (a plain fork) or the broker
///   (reparented through `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) — a child
///   created by `NtCreateProcessEx` has the worker as parent too;
/// * it has not run yet: at most one thread (a native child has **none** until
///   its creator starts the first one) and it was created moments ago.
pub fn adopted_ok(process: HANDLE, worker_pid: u32, broker_pid: u32) -> Result<(), String> {
    unsafe {
        let mut pbi = ProcessBasicInformation::default();
        let mut ret = 0u32;
        let status = NtQueryInformationProcess(
            process,
            0, // ProcessBasicInformation
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret,
        );
        if status < 0 {
            return Err(format!("adopt pbi: 0x{status:08x}"));
        }
        let parent = pbi.inherited_from_unique_process_id as u32;
        if parent != worker_pid && parent != broker_pid {
            return Err(format!("adopt parent {parent} is neither worker {worker_pid} nor broker {broker_pid}"));
        }
        let pid = GetProcessId(process);
        let threads = thread_count(pid);
        if threads > 1 {
            return Err(format!("adopt pid {pid} already runs {threads} threads"));
        }
        // Creation age: 100 ns units since 1601. A minute is far more than any
        // spawn→adopt round trip (measured: tens of ms) and still rejects a
        // long-running pid that happens to sit in the right process tree.
        let mut created = [0u32; 2];
        let mut exited = [0u32; 2];
        let mut kernel = [0u32; 2];
        let mut user = [0u32; 2];
        if GetProcessTimes(process, created.as_mut_ptr(), exited.as_mut_ptr(), kernel.as_mut_ptr(), user.as_mut_ptr()) != 0
        {
            let born = u64::from(created[0]) | (u64::from(created[1]) << 32);
            let mut now = 0u64;
            GetSystemTimeAsFileTime(&mut now);
            if now.saturating_sub(born) > 60 * 10_000_000 {
                return Err(format!("adopt pid {pid} is older than 60 s"));
            }
        }
    }
    Ok(())
}

/// Number of threads the process `pid` owns, or 0 when it cannot be counted.
fn thread_count(pid: u32) -> u32 {
    unsafe {
        let snap = CreateToolhelp32Snapshot(0x4 /*TH32CS_SNAPTHREAD*/, 0);
        if snap as isize == -1 {
            return 0;
        }
        let mut entry = ThreadEntry32 { size: std::mem::size_of::<ThreadEntry32>() as u32, ..Default::default() };
        let mut n = 0u32;
        if Thread32First(snap, &mut entry) != 0 {
            loop {
                if entry.owner_pid == pid {
                    n += 1;
                }
                if Thread32Next(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        n
    }
}

#[repr(C)]
#[derive(Default)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_pid: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

const _: () = assert!(std::mem::size_of::<ThreadEntry32>() == 28);

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtQueryVirtualMemory(
        process: HANDLE,
        addr: *const c_void,
        class: u32,
        info: *mut c_void,
        len: usize,
        ret: *mut usize,
    ) -> i32;
    fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtCreateThreadEx(
        thread: *mut HANDLE,
        access: u32,
        attrs: *mut c_void,
        process: HANDLE,
        start: *mut c_void,
        arg: *mut c_void,
        flags: u32,
        zero_bits: usize,
        stack: usize,
        max_stack: usize,
        list: *mut c_void,
    ) -> i32;
}

// --- WOW64 address resolution -------------------------------------------------
// A 64-bit host cannot reuse its own kernel32 address inside a WOW64 child: the
// child runs SysWOW64\kernel32.dll, a different binary, so both the base and the
// export RVAs differ. The 32-bit PEB (ProcessWow64Information) gives the real
// base, and LoadLibraryW is resolved by name from that module's export table.

const PEB32_LDR: usize = 0x0c;
const LDR_INMEM_HEAD: usize = 0x14;
const ENTRY_LINKS: usize = 0x08;
const ENTRY_DLLBASE: usize = 0x18;
const ENTRY_BASENAME: usize = 0x2c;

unsafe fn rd32(process: HANDLE, addr: usize) -> Option<u32> {
    let mut v = 0u32;
    let mut read = 0usize;
    if ReadProcessMemory(
        process,
        addr as *const c_void,
        &mut v as *mut u32 as *mut c_void,
        4,
        &mut read,
    ) == 0
        || read != 4
    {
        return None;
    }
    Some(v)
}

unsafe fn rd16(process: HANDLE, addr: usize) -> Option<u16> {
    let mut v = 0u16;
    let mut read = 0usize;
    if ReadProcessMemory(
        process,
        addr as *const c_void,
        &mut v as *mut u16 as *mut c_void,
        2,
        &mut read,
    ) == 0
        || read != 2
    {
        return None;
    }
    Some(v)
}

/// Walks the 32-bit PEB module list for the child's kernel32 base.
pub unsafe fn wow64_kernel32(process: HANDLE) -> Result<usize, String> {
    wow64_module(process, "kernel32.dll")
}

/// Base of any module in the child's 32-bit list, matched case-insensitively
/// by leaf name.
pub unsafe fn wow64_module(process: HANDLE, want: &str) -> Result<usize, String> {
    let mut peb32 = 0usize;
    let mut ret = 0u32;
    let status = NtQueryInformationProcess(
        process,
        26, // ProcessWow64Information
        &mut peb32 as *mut usize as *mut c_void,
        std::mem::size_of::<usize>() as u32,
        &mut ret,
    );
    if status < 0 || peb32 == 0 {
        return Err(format!("no 32-bit PEB (0x{status:08x})"));
    }
    let ldr = rd32(process, peb32 + PEB32_LDR).ok_or("read PEB32.Ldr")? as usize;
    let mut link = rd32(process, ldr + LDR_INMEM_HEAD).ok_or("read LDR head")? as usize;
    for _ in 0..48 {
        if link == 0 {
            break;
        }
        let entry = link - ENTRY_LINKS;
        let name_ptr = rd32(process, entry + ENTRY_BASENAME + 4).unwrap_or(0) as usize;
        let name_len = rd16(process, entry + ENTRY_BASENAME).unwrap_or(0) as usize;
        if name_ptr != 0 && name_len > 0 && name_len <= 64 {
            let mut buf = [0u16; 32];
            let mut read = 0usize;
            if ReadProcessMemory(
                process,
                name_ptr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                name_len.min(64),
                &mut read,
            ) != 0
            {
                let name = String::from_utf16_lossy(&buf[..read / 2]);
                if name.eq_ignore_ascii_case(want) {
                    if let Some(base) = rd32(process, entry + ENTRY_DLLBASE) {
                        return Ok(base as usize);
                    }
                }
            }
        }
        link = rd32(process, entry + ENTRY_LINKS).ok_or("read module list")? as usize;
    }
    Err(format!("{want} not in the 32-bit module list"))
}

/// Resolves a kernel32 export by name inside the child. Only ASCII names of the
/// expected shape are compared, so no allocation happens per entry.
unsafe fn wow64_export(process: HANDLE, module: &str) -> Result<usize, String> {
    let base = wow64_kernel32(process)?;
    wow64_export_in(process, base, module)
}

/// Same lookup against a module whose base is already known, used for the hook
/// once the child's own `LdrLoadDll` has returned it.
pub unsafe fn wow64_export_in(process: HANDLE, base: usize, module: &str) -> Result<usize, String> {
    let lfanew = rd32(process, base + 0x3c).ok_or("read e_lfanew")? as usize;
    // PE32: signature (4) + FileHeader (20) + OptionalHeader; the export
    // directory sits at OptionalHeader+96.
    let dir = base + lfanew + 0x18 + 0x60;
    let rva = rd32(process, dir).ok_or("read export dir")? as usize;
    if rva == 0 {
        return Err(format!("{module} has no export directory"));
    }
    let exp = base + rva;
    let names = rd32(process, exp + 0x18).ok_or("read name count")? as usize;
    let names_ptr = base + rd32(process, exp + 0x20).ok_or("read name table")? as usize;
    let ords_ptr = base + rd32(process, exp + 0x24).ok_or("read ordinal table")? as usize;
    let funcs_ptr = base + rd32(process, exp + 0x1c).ok_or("read function table")? as usize;
    for i in 0..names.min(4096) {
        let name_rva = rd32(process, names_ptr + i * 4).unwrap_or(0) as usize;
        if name_rva == 0 {
            continue;
        }
        let mut buf = [0u8; 64];
        let mut read = 0usize;
        if ReadProcessMemory(
            process,
            (base + name_rva) as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            &mut read,
        ) == 0
        {
            continue;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(read);
        if &buf[..n] == module.as_bytes() {
            let ord = rd16(process, ords_ptr + i * 2).unwrap_or(0) as usize;
            let func_rva = rd32(process, funcs_ptr + ord * 4).unwrap_or(0) as usize;
            if func_rva != 0 {
                return Ok(base + func_rva);
            }
        }
    }
    Err(format!("{module} not exported"))
}

/// Injects the hook DLL into `process` with a remote `LoadLibraryW`. The caller
/// keeps ownership of both handles. `thread` is the process main thread (used
/// only by the diagnostic `SBX_LATE_INJECT` resume) and may be null.
pub fn inject(process: HANDLE, thread: HANDLE, dll: &str) -> Result<(), String> {
    unsafe {
        // Injection by remote thread. A patched import is refused by the loader
        // under a restricted token (0xC0000022 / 0xC0000135 measured, even with
        // an Everyone:F ACL and even for System32 DLLs), while a runtime
        // LoadLibrary inside such a child works. The main thread stays suspended
        // meanwhile, so the hook is still in place before any application code.
        // While the main thread is still inside process initialization the loader
        // lock is its own; a remote thread can block or fail there. SBX_LATE_INJECT
        // prepares the buffer while suspended, resumes, and only then runs the
        // remote LoadLibrary in the running process.
        if std::env::var("SBX_NOINJECT").is_ok() {
            return Ok(());
        }
        let late = std::env::var("SBX_LATE_INJECT").is_ok();
        // WOW64 children are injected by shm::start (LdrLoadDll), whose bitness
        // matches theirs; this path cannot resolve a 32-bit LoadLibraryW.
        if child_is_32bit(process) {
            return Ok(());
        }
        let dll_w = wide(dll);
        let bytes = dll_w.len() * 2;
        let remote = VirtualAllocEx(
            process,
            null_mut(),
            bytes,
            0x3000, // MEM_COMMIT | MEM_RESERVE
            0x04,   // PAGE_READWRITE
        );
        if remote.is_null() {
            let e = GetLastError();
            return Err(format!("VirtualAllocEx: {e}"));
        }
        eprintln!("[spawn] remote buffer at 0x{:x}", remote as usize);
        let mut written = 0usize;
        if WriteProcessMemory(
            process,
            remote,
            dll_w.as_ptr() as *const c_void,
            bytes,
            &mut written,
        ) == 0
        {
            let e = GetLastError();
            return Err(format!("WriteProcessMemory: {e}"));
        }
        let mut back = vec![0u16; dll_w.len()];
        let mut got_back = 0usize;
        ReadProcessMemory(
            process,
            remote,
            back.as_mut_ptr() as *mut c_void,
            bytes,
            &mut got_back,
        );
        eprintln!("[spawn] remote string={:?}", String::from_utf16_lossy(&back));
        let kernel32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let load = GetProcAddress(kernel32, b"LoadLibraryW\0".as_ptr());
        if load.is_null() {
            return Err("GetProcAddress(LoadLibraryW)".into());
        }
        // A freshly opened handle with exactly the rights the injection needs:
        // rights of the CreateProcess handle are not the issue when
        // CreateRemoteThread answers ERROR_ACCESS_DENIED after resume.
        let ops = OpenProcess(
            0x0002 /*CREATE_THREAD*/ | 0x0008 /*VM_OPERATION*/ | 0x0020 /*VM_WRITE*/ | 0x0010 /*VM_READ*/ | 0x0400 /*QUERY_INFORMATION*/,
            1,
            GetProcessId(process),
        );
        eprintln!("[spawn] ops handle={:?} err={}", ops, GetLastError());
        if late {
            let prev = ResumeThread(thread);
            eprintln!("[spawn] late resume prev={prev}");
            // The loader must be past LdrpInitializeProcess before a remote
            // LoadLibrary is reliable: poll until the module list is populated.
            Sleep(400);
            let mut ready = false;
            for _ in 0..60 {
                Sleep(50);
                let mut probe_mods = [0usize; 8];
                let mut probe_needed = 0u32;
                let ok = EnumProcessModulesEx(
                    ops,
                    probe_mods.as_mut_ptr() as *mut HANDLE,
                    std::mem::size_of_val(&probe_mods) as u32,
                    &mut probe_needed,
                    0x03,
                );
                if ok != 0 && probe_needed >= 2 * std::mem::size_of::<usize>() as u32 {
                    ready = true;
                    break;
                }
            }
            let mut code = 0u32;
            GetExitCodeProcess(process, &mut code);
            eprintln!("[spawn] loader ready={ready} exit=0x{code:08x}");
        }
        let start: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(load);
        // kernel32 is not guaranteed to live at the same base in the child, so
        // the LoadLibrary address is re-anchored there. A WOW64 child runs
        // SysWOW64\kernel32.dll and EnumProcessModulesEx cannot give its 32-bit
        // module list, so that case resolves the export by name instead.
        let is32 = child_is_32bit(process);
        let (addr, note) = if is32 {
            match wow64_export(process, "LoadLibraryW") {
                Ok(a) => (a, format!("wow64 LoadLibraryW=0x{a:x}")),
                Err(e) => return Err(format!("resolve WOW64 LoadLibraryW: {e}")),
            }
        } else {
            let ours = GetModuleHandleW(wide("kernel32.dll").as_ptr()) as usize;
            let child_k32 = kernel32_base(ops).unwrap_or_else(|e| { eprintln!("[spawn] k32 lookup: {e}"); 0 });
            // kernel32 is a KnownDLL: mapped at one address for the whole boot, so the
            // broker.s copy is valid in the child even when the lookup fails.
            let _ = (child_k32, ours);
            let a = start as usize;
            (a, format!("ours k32=0x{ours:x} child k32=0x{child_k32:x}"))
        };
        eprintln!("[spawn] creating remote thread at 0x{addr:x} ({note})");
        let mut thread: HANDLE = null_mut();
        let nt_status = NtCreateThreadEx(
            &mut thread,
            0x1F_FFFF, // THREAD_ALL_ACCESS
            null_mut(),
            ops,
            addr as *mut c_void,
            remote,
            1,
            1,
            1,
            1,
            null_mut(),
        );
        if nt_status < 0 {
            eprintln!("[spawn] NtCreateThreadEx status=0x{nt_status:08x}");
        }
        if thread.is_null() {
            let e = GetLastError();
            let mut code = 0u32;
            GetExitCodeProcess(process, &mut code);
            eprintln!("[spawn] remote thread=0x0 err={e} child exit=0x{code:08x}");
            return Err(format!("CreateRemoteThread: {e}"));
        }
        let mut waited = 0u32;
        loop {
            let w = WaitForSingleObject(thread, 1000);
            waited += 1000;
            if w != 258 {
                eprintln!("[spawn] remote thread finished after {waited}ms w={w}");
                break;
            }
            if waited >= 10_000 {
                break;
            }
        }
        let mut lib = 0u32;
        GetExitCodeThread(thread, &mut lib);
        // The remote thread's own last-error tells why LoadLibrary failed.
        let mut tbi = [0u8; 48];
        let mut ret = 0u32;
        NtQueryInformationThread(thread, 0, tbi.as_mut_ptr() as *mut c_void, 48, &mut ret);
        let teb = *(tbi.as_ptr().add(8) as *const *mut c_void);
        let mut last = 0u32;
        let mut got = 0usize;
        if !teb.is_null() {
            // x64 TEB: LastErrorValue sits at 0x60 (0x68 is CountOfOwnedCriticalSections)
            ReadProcessMemory(process, teb.add(0x60) as *const c_void, &mut last as *mut u32 as *mut c_void, 4, &mut got);
        }
        CloseHandle(thread);
        eprintln!("[spawn] injected lib=0x{lib:x} err={last}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateProcessW(
            app: *const u16,
            cmdline: *mut u16,
            proc_sec: *mut c_void,
            thread_sec: *mut c_void,
            inherit: i32,
            flags: u32,
            env: *mut c_void,
            cwd: *const u16,
            si: *mut StartupInfoW,
            pi: *mut ProcessInformation,
        ) -> i32;
    }

    /// A child in exactly the state the broker adopts: created suspended, never
    /// run (one thread, no loader work yet).
    fn suspended_child() -> (HANDLE, HANDLE) {
        unsafe {
            let mut si: StartupInfoW = std::mem::zeroed();
            si.cb = std::mem::size_of::<StartupInfoW>() as u32;
            let mut pi: ProcessInformation = std::mem::zeroed();
            let mut cmd = wide("cmd.exe /c pause");
            let ok = CreateProcessW(
                std::ptr::null(),
                cmd.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0x4 | 0x0800_0000, // CREATE_SUSPENDED | CREATE_NO_WINDOW
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut si,
                &mut pi,
            );
            assert_ne!(ok, 0, "CreateProcessW: {}", GetLastError());
            (pi.process, pi.thread)
        }
    }

    /// A failing spawn must not leave inheritable handle duplicates behind: they
    /// would reach the *next* worker (bInheritHandles without a handle list) and
    /// keep a caller's pipe open. `GetProcessHandleCount` on the broker process,
    /// 50 failures back to back.
    #[test]
    fn failing_spawns_do_not_leak_handles() {
        crate::NO_JOB.store(true, std::sync::atomic::Ordering::SeqCst);
        let count = || {
            let mut n = 0u32;
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) };
            n
        };
        let miss = r"Z:\sbx-no-such-dir
o-such.exe";
        // One warm-up: the first call allocates the CRT/loader bits it keeps.
        let _ = spawn_suspended(std::ptr::null_mut(), std::ptr::null_mut(), "d.dll", "", miss, miss, r"C:\", "", "", "", None, None);
        let before = count();
        for _ in 0..50 {
            assert!(spawn_suspended(std::ptr::null_mut(), std::ptr::null_mut(), "d.dll", "", miss, miss, r"C:\", "", "", "", None, None).is_err());
        }
        let after = count();
        assert!(after <= before + 4, "handle count grew from {before} to {after} over 50 failing spawns");
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcessHandleCount(process: HANDLE, count: *mut u32) -> i32;
    }

    #[test]
    fn adopt_accepts_a_just_created_child() {
        let (process, thread) = suspended_child();
        let broker = std::process::id();
        // Parent is this process (= the broker role); one suspended thread; fresh.
        assert_eq!(adopted_ok(process, 0, broker), Ok(()));
        unsafe {
            TerminateProcess(process, 0);
            CloseHandle(thread);
            CloseHandle(process);
        }
    }

    #[test]
    fn adopt_refuses_a_process_with_a_foreign_parent() {
        let (process, thread) = suspended_child();
        // Neither the claimed worker pid nor the claimed broker pid is the real
        // parent of this child.
        let r = adopted_ok(process, 0x0000_0001, 0x7FFF_0001);
        assert!(r.is_err(), "expected a refusal, got {r:?}");
        unsafe {
            TerminateProcess(process, 0);
            CloseHandle(thread);
            CloseHandle(process);
        }
    }
}
