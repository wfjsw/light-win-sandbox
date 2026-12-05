//! sbbroker as a library — suervisor for the lowbox worker tree.
//!
//! A [`Config`] says what to run (image, arguments, cwd, olicy, AppContainer
//! mode) and [`run`] takes the tree down again when the root worker exits. The
//! `sbbroker.exe` binary is a thin wrapper around exactly these two items; every
//! CLI flag maps to one field.
//!
//! Everything a run owns lives under `%TEMP%\sbx-stage-<pid>` and
//! `%TEMP%\sbx-work-<pid>`: the stage and work directories are decided by the
//! broker and are deliberately *not* configurable, because a caller that points
//! them somewhere else breaks the single-ACE stamping the lowbox token depends
//! on. They are removed again on both the success and the error path unless
//! [`Config::keep`] is set.
//!
//! # Example
//!
//! ```no_run
//! use sbbroker::{run, Config};
//!
//! fn main() -> Result<(), sbbroker::Error> {
//!     let mut config = Config::default();
//!     config.cwd = r"C:\Windows\System32".to_string();
//!     config.app = r"C:\Windows\System32\notepad.exe".to_string();
//!     // Blocks until the root worker exits; the broker's own exit code.
//!     let code = run(config)?;
//!     assert_eq!(code, 0);
//!     Ok(())
//! }
//! ```
//!
//! The broker runs *unelevated*; it never needs an elevated token, because the
//! lowbox token is derived from the caller's own token.

mod acl;
mod early;
mod api;
mod psec;
mod wfp;
mod objects;
mod paths;
mod rules;
mod policy;
mod shm;
pub mod gui;
mod relay;
mod server;
mod spawn;
mod token;

use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use spawn::HANDLE;

/// Diagnostic entry point: create the proxy window before any broker state exists.
pub fn wintest() {
    if std::env::var("SBX_WINTEST_DESK").is_ok() {
        match gui::create("wt-desk", std::ptr::null_mut()) {
            Ok(d) => { eprintln!("[wintest] desktop {d:p}"); gui::close(d); }
            Err(e) => eprintln!("[wintest] desktop failed: {e}"),
        }
    }
    if std::env::var("SBX_WINTEST_CLIP").is_ok() {
        eprintln!("[wintest] clip1={:?}", gui::clip_text().map(|s| s.len()));
    }
    match gui::create_proxy() {
        Some(w) => {
            eprintln!("[wintest] window {w:p}");
            if std::env::var("SBX_WINTEST_CLIP2").is_ok() {
                eprintln!("[wintest] clip2={:?}", gui::clip_text().map(|s| s.len()));
            }
            unsafe { gui::destroy_proxy(w) };
        }
        None => eprintln!("[wintest] failed"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Broker decisions only (default).
    Broker,
    /// Also let the kernel enforce the file policy through a Process Security
    /// Environment; the broker keeps the hook and the teardown.
    Psec,
}

impl Backend {
    fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "broker" => Ok(Self::Broker),
            "psec" => Ok(Self::Psec),
            _ => Err(format!("bad --backend: {s} (broker|psec)").into()),
        }
    }
}

/// Network enforcement: the in-process socket stubs (policy by name/address),
/// kernel WFP filters keyed on the worker's token, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Off,
    /// Socket stubs only.
    Api,
    /// Kernel filters only; no names.
    Wfp,
    /// Both: the kernel blocks, the stubs add names on top.
    Both,
}

impl NetMode {
    fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "off" | "0" => Ok(Self::Off),
            "api" | "hook" | "1" => Ok(Self::Api),
            "wfp" => Ok(Self::Wfp),
            "both" | "2" => Ok(Self::Both),
            _ => Err(format!("bad net mode: {s} (off|api|wfp|both)").into()),
        }
    }
    /// Socket stubs are attached.
    pub fn hook(self) -> bool {
        matches!(self, NetMode::Api | NetMode::Both)
    }
    /// Kernel filters are installed.
    pub fn wfp(self) -> bool {
        matches!(self, NetMode::Wfp | NetMode::Both)
    }
    pub fn name(self) -> &'static str {
        match self {
            NetMode::Off => "off",
            NetMode::Api => "api",
            NetMode::Wfp => "wfp",
            NetMode::Both => "both",
        }
    }
}

pub struct Shared {
    pub token: HANDLE,
    /// Backend chosen for launches (`broker` or `psec`).
    pub backend: Backend,
    /// Network enforcement (`--net` / `--net-mode`).
    pub net: NetMode,
    /// Kernel filter set; `Some` only when the mode asked for WFP. Dropped with
    /// the broker, which is also the filter teardown.
    pub wfp: Mutex<Option<wfp::Gate>>,
    pub job: HANDLE,
    pub dll: String,
    /// 32-bit hook for WOW64 children; empty when not built.
    pub dll32: String,
    /// Freestanding early module mapped before any thread runs; empty when not
    /// built (the loader then only gets the hook DLL route).
    pub early: String,
    /// Staged relay helper image (see `relay.rs`).
    pub helper: String,
    pub relay: Mutex<relay::Jobs>,
    pub hit_log: String,
    pub restricted_sid: String,
    pub broker_pid: u32,
    /// Pipe-name prefix for every worker of this broker; each worker appends
    /// its own pid, so both sides derive the same name independently.
    pub pipe_base: String,
    pub seq: AtomicU64,
    /// Private desktop handle and its name, created before the spawn and closed after.
    pub desktop: Mutex<Option<HANDLE>>,
    pub desktop_name: Mutex<Option<String>>,
    /// The desktop the session switched away from, if `--show` moved it.
    pub switch_back: Mutex<Option<HANDLE>>,
    pub show: bool,
    pub post_class: Option<String>,
    pub clip: bool,
    /// One-slot handoff each way for the clipboard relay, and its stop flag.
    pub clip_to_worker: Mutex<Option<String>>,
    pub clip_from_worker: Mutex<Option<String>>,
    pub clip_run: std::sync::atomic::AtomicBool,
    /// Proxy window on the user desktop (0 when off).
    pub proxy_win: std::sync::atomic::AtomicUsize,
    pub proxy_on: bool,
    /// The caller's wait loop does the exit wait (GUI runs need the worker alive).
    pub defer_wait: bool,
    pub policy: Mutex<policy::Policy>,
    log: Mutex<File>,
}

impl Shared {
    pub fn log(&self, line: &str) {
        let mut file = self.log.lock().unwrap();
        let _ = writeln!(file, "{line}");
        let _ = file.flush();
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentProcess() -> HANDLE;
    fn DuplicateHandle(src: HANDLE, h: HANDLE, dst: HANDLE, out: *mut HANDLE, access: u32, inherit: i32, options: u32) -> i32;
    fn GetExitCodeProcess(process: HANDLE, code: *mut u32) -> i32;
    fn WaitForSingleObject(handle: HANDLE, millis: u32) -> u32;
    fn MsgWaitForMultipleObjects(count: u32, handles: *const HANDLE, wait_all: i32,
        millis: u32, mask: u32) -> u32;
    fn CloseHandle(h: HANDLE) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut std::ffi::c_void, disposition: u32, flags: u32, template: HANDLE) -> HANDLE;
    fn WriteFile(h: HANDLE, buf: *const std::ffi::c_void, len: u32, wrote: *mut u32, ov: *mut std::ffi::c_void) -> i32;
}

const INFINITE: u32 = 0xFFFF_FFFF;
/// `QS_ALLINPUT`: wake on every kind of window message, not just one class.
const QS_ALLINPUT: u32 = 0x04FF;
const WAIT_OBJECT_0: u32 = 0;

/// What [`run`] launches, and how.
///
/// Every field corresponds to one CLI flag and [`Config::from_argv`] parses
/// exactly the argument syntax `sbbroker.exe` accepts. The stage and work
/// directories are deliberately **not** fields: they are `%TEMP%\sbx-stage-<pid>`
/// and `%TEMP%\sbx-work-<pid>` and belong to the broker (see the crate docs).
#[derive(Debug, Clone)]
pub struct Config {
    /// The root worker image, or a command line fragment for `cmd.exe`.
    pub app: String,
    /// Arguments handed to the worker untouched.
    pub app_args: Vec<String>,
    /// Initial working directory of the worker.
    pub cwd: String,
    /// Hook DLL to stage; `None` uses `sbbroker_hook.dll` next to the broker.
    pub dll: Option<PathBuf>,
    /// Policy file; `None` bootstraps `policy.txt` next to the broker once.
    pub policy: Option<PathBuf>,
    /// Job spec file (`SbxStartW` and `--spec`).
    pub spec: Option<PathBuf>,
    /// Control-pipe name the start outcome is written to.
    pub ctl: Option<String>,
    /// Hook log path; `None` writes `hook.log` in the work directory.
    pub hit_log: Option<String>,
    /// Run the worker through `cmd.exe` under a shell and dump the token.
    pub probe: bool,
    /// Use the broker's own token: no lowbox and no restriction.
    pub plain: bool,
    /// Security level; `--plain` forces [`token::Level::None`].
    pub level: token::Level,
    /// Kernel-side enforcement (`psec`) or broker-only (default).
    pub backend: Backend,
    /// Network enforcement (`--net` / `--net-mode`).
    pub net: NetMode,
    /// Job `ActiveProcessLimit`, 0 = no cap.
    pub job_procs: u32,
    /// Job process and job memory cap in MB, 0 = no cap.
    pub job_mem_mb: u32,
    /// Job `PriorityClass`.
    pub job_prio: u32,
    /// `JOBOBJECT_UILIMIT_*` mask.
    pub job_ui: u32,
    /// Do not put the tree into a job object.
    pub no_job: bool,
    /// Keep the stage and work directories (and the `temp`/`keep` profile).
    pub keep: bool,
    /// Create a desktop for the worker; an empty string asks for a generated name.
    pub desktop: Option<String>,
    /// Switch the session to that desktop while the run holds it.
    pub show: bool,
    /// Window class the broker posts `WM_POSTED` into once it appears.
    pub post: Option<String>,
    /// Relay the clipboard between the worker desktop and the user desktop.
    pub clip: bool,
    /// Mirror the worker window into a window on the user desktop.
    pub proxy: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            app: String::new(),
            app_args: Vec::new(),
            // The worker cannot use the AppContainer stage directory as its CWD
            // (it lacks traverse/list there), while System32 is readable and
            // always present.
            cwd: String::from("C:\\Windows\\System32"),
            dll: None,
            policy: None,
            spec: None,
            ctl: None,
            hit_log: None,
            probe: false,
            plain: false,
            // The restricted ladder is the default: no profile and no DACL write.
            level: token::Level::Restricted,
            backend: Backend::Broker,
            net: NetMode::Off,
            job_procs: 0,
            job_mem_mb: 0,
            job_prio: 0x4000, // below normal
            job_ui: spawn::ui_set("all").unwrap_or(0),
            no_job: false,
            keep: false,
            desktop: None,
            show: false,
            post: None,
            clip: false,
            proxy: false,
        }
    }
}

/// Why a run failed: a bad argument list, a policy error or a failed spawn.
///
/// The message is exactly the text the binary prints after `sbbroker: `.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl Config {
    /// Parse the arguments of `sbbroker.exe`, i.e. `argv` without `argv[0]`.
    ///
    /// The first argument that is not a known flag is the app; everything after
    /// it belongs to the app. A bare `--` ends the flag parsing early and makes
    /// the *next* argument the app (for an app whose name looks like a flag). An
    /// unknown `--flag` before the app and a flag without its value are errors.
    pub fn from_argv(argv: &[String]) -> Result<Config, Error> {
        parse_argv(argv)
    }

    /// [`Config::from_argv`] over this process's arguments.
    pub fn from_env() -> Result<Config, Error> {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        Config::from_argv(&argv)
    }
}

/// Diagnostics that must be reachable from a POSIX shell: the shell translates
/// only a few environment variables to a Windows child, so `SBX_*` vars silently
/// vanish. A flag always arrives.
pub static NO_JOB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Stage and work dir of this run plus the `--keep` flag, so an **error** return
/// can remove them as well. The success path purges at the end of `run`; without
/// this a failed spawn left an `sbx-stage-*`/`sbx-work-*` pair behind on every
/// error (measured: `sbx-*` dirs +2 per failed run, +0 per clean one).
pub static PURGE_DIRS: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());
pub static KEEP_DIRS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn parse_argv(argv: &[String]) -> Result<Config, Error> {
    let mut app = None;
    let mut app_args = Vec::new();
    // The worker cannot use the AppContainer stage directory as its CWD (it
    // lacks traverse/list there), while System32 is readable and always present.
    let mut cwd = String::from("C:\\Windows\\System32");
    let mut dll = None;
    let mut policy = None;
    let mut spec = None;
    let mut ctl = None;
    let mut cwd_set = false;
    let mut level_set = false;
    let mut net_set = std::env::var_os("SBX_NET").is_some();
    let mut hit_log = None;
    let mut probe = false;
    let mut plain = false;
    let mut level = token::Level::Restricted;
    let mut net = match std::env::var("SBX_NET") {
        Ok(v) if !v.is_empty() && v != "1" => NetMode::parse(&v)?,
        Ok(_) => NetMode::Both,
        Err(_) => NetMode::Off,
    };
    let mut backend = match std::env::var("SBX_BACKEND") {
        Ok(v) => Backend::parse(&v)?,
        Err(_) => Backend::Broker,
    };
    let mut job_procs = 0u32;
    let mut job_mem_mb = 0u32;
    let mut job_prio = 0x4000u32;
    let mut job_ui = spawn::ui_set("all").unwrap_or(0);
    let mut no_job = false;
    let mut keep = false;
    let mut desktop: Option<String> = None;
    let mut show = false;
    let mut post: Option<String> = None;
    let mut clip = false;
    let mut proxy = false;

    let mut i = 0;
    let mut after_dash = false;
    // One flag value, and the error when the flag is the last argument. A flag
    // whose value merely *looks* like a flag (`--cwd --plain`) still gets it: the
    // grammar has no way to tell the two apart, and nothing else would be.
    fn value<'a>(argv: &'a [String], i: &mut usize, flag: &str) -> Result<&'a String, Error> {
        *i += 1;
        argv.get(*i).ok_or_else(|| format!("{flag} needs a value").into())
    }
    while i < argv.len() {
        let arg = &argv[i];
        if app.is_some() {
            app_args.push(arg.clone());
            i += 1;
            continue;
        }
        // Past a bare `--` the next token *is* the app, even a `--flag` one; from
        // there on the loop above takes everything as an argument.
        if after_dash {
            app = Some(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => after_dash = true,
            "--dll" => dll = Some(PathBuf::from(value(argv, &mut i, "--dll")?)),
            "--cwd" => {
                cwd = value(argv, &mut i, "--cwd")?.clone();
                cwd_set = true;
            }
            "--policy" => policy = Some(PathBuf::from(value(argv, &mut i, "--policy")?)),
            "--spec" => spec = Some(PathBuf::from(value(argv, &mut i, "--spec")?)),
            "--ctl" => ctl = Some(value(argv, &mut i, "--ctl")?.clone()),
            "--hit-log" => hit_log = Some(value(argv, &mut i, "--hit-log")?.clone()),
            "--keep" => keep = true,
            "--probe" => probe = true,
            "--plain" => {
                plain = true;
                level = token::Level::None;
                level_set = true;
            }
            "--level" => {
                level = token::Level::parse(value(argv, &mut i, "--level")?)?;
                level_set = true;
            }
            "--backend" => backend = Backend::parse(value(argv, &mut i, "--backend")?)?,
            "--net" => {
                net = NetMode::Both;
                net_set = true;
            }
            "--net-mode" => {
                net = NetMode::parse(value(argv, &mut i, "--net-mode")?)?;
                net_set = true;
            }
            "--nojob" => no_job = true,
            "--job-procs" => job_procs = value(argv, &mut i, "--job-procs")?.parse().map_err(|_| "bad --job-procs")?,
            "--job-mem" => job_mem_mb = value(argv, &mut i, "--job-mem")?.parse().map_err(|_| "bad --job-mem")?,
            "--job-prio" => {
                let (p, _) = spawn::prio(value(argv, &mut i, "--job-prio")?).ok_or("bad --job-prio")?;
                job_prio = p;
            }
            "--job-ui" => job_ui = spawn::ui_set(value(argv, &mut i, "--job-ui")?).ok_or("bad --job-ui")?,
            "--desktop" => desktop = Some(String::new()),
            "--show" => show = true,
            other if other.starts_with("--desktop=") => desktop = Some(other[10..].to_string()),
            other if other.starts_with("--post=") => post = Some(other[7..].to_string()),
            "--clip" => clip = true,
            "--proxy" => proxy = true,
            // An unknown `--flag` is a typo far more often than an app name, and
            // silently running `/c` with a flag as argv[0] hides it; a single-dash
            // token stays an app because no short options exist.
            other if other.starts_with("--") => return Err(format!("unknown flag: {other}").into()),
            other => app = Some(other.to_string()),
        }
        i += 1;
    }

    if let Some(path) = &spec {
        let base = path.parent().unwrap_or(std::path::Path::new("."));
        let text = std::fs::read_to_string(path).map_err(|e| format!("spec {path:?}: {e}"))?;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            let value = value.trim();
            match key.trim() {
                "app" if app.is_none() => app = Some(value.to_string()),
                "args" if app.is_none() => {
                    app_args = value.split(' ').filter(|s| !s.is_empty()).map(str::to_string).collect()
                }
                "cwd" if !cwd_set && !value.is_empty() => cwd = value.to_string(),
                "level" if !level_set && !value.is_empty() => level = token::Level::parse(value)?,
                "net" if !net_set && !value.is_empty() => net = NetMode::parse(value)?,
                "policy" if policy.is_none() && !value.is_empty() => {
                    let p = std::path::Path::new(value);
                    policy = Some(if p.is_absolute() { p.to_path_buf() } else { base.join(p) });
                }
                "keep" => keep = true,
                _ => {}
            }
        }
    }

    Ok(Config {
        app: app.ok_or("missing app")?,
        app_args,
        cwd,
        dll,
        policy,
        spec,
        ctl,
        hit_log,
        probe,
        plain,
        level,
        backend,
        net,
        job_procs,
        job_mem_mb,
        job_prio,
        job_ui,
        no_job,
        keep,
        desktop,
        show,
        post,
        clip,
        proxy,
    })
}

/// One argument, quoted the way CommandLineToArgvW parses it back.
///
/// The broker used to join argv with single spaces, so an argument that carries
/// quotes of its own (the cross cases hand the child's whole command line as one
/// argument) was split on the worker side: `forktest32` saw `childopen.exe` and
/// two more arguments instead of one command line, the child then ran without
/// its log path, and the case lost its evidence. Only quoting without escaping
/// is not enough either — the run of backslashes in front of a quote decides how
/// many survive.
fn append_arg(out: &mut String, arg: &str) {
    let needs = arg.is_empty() || arg.contains([' ', '\t', '"']);
    if !needs {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => {
                slashes += 1;
                out.push('\\');
            }
            '"' => {
                // 2n+1 backslashes before a quote: n literal, one escapes the quote.
                for _ in 0..slashes {
                    out.push('\\');
                }
                out.push('"');
                out.push('"');
                slashes = 0;
            }
            _ => {
                slashes = 0;
                out.push(c);
            }
        }
    }
    // Trailing backslashes would otherwise escape the closing quote.
    for _ in 0..slashes {
        out.push('\\');
    }
    out.push('"');
}

fn cmdline_for(app: &str, args: &[String]) -> String {
    let mut out = String::new();
    append_arg(&mut out, app);
    for a in args {
        out.push(' ');
        append_arg(&mut out, a);
    }
    out
}

/// Run one broker session and block until the root worker is gone.
///
/// Returns the broker.s exit code (`0`). The stage and work directories are purged on
/// the error path as well unless [`Config::keep`] is set.
/// Worker pid for the control pipe (0 until a child exists).
static CTL_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Public entry. The control pipe (when asked) reports `OK <pid>` or `ERR <code>
/// <text>` for `SbxStartW`; the CLI simply ignores it.
pub fn run(config: Config) -> Result<i32, Error> {
    let ctl = config.ctl.clone();
    let outcome = run_inner(config);
    if let Some(name) = ctl {
        let line = match &outcome {
            Ok(_) => format!("OK {}", CTL_PID.load(std::sync::atomic::Ordering::SeqCst)),
            Err(e) => format!("ERR 1 {e}"),
        };
        report_ctl(&name, &line);
    }
    outcome
}

fn report_ctl(name: &str, line: &str) {
    let path: Vec<u16> = format!("\\\\.\\pipe\\{name}").encode_utf16().chain(std::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(path.as_ptr(), 0x4000_0000, 0, std::ptr::null_mut(), 3, 0, std::ptr::null_mut())
    };
    if h.is_null() || h as isize == -1 {
        return;
    }
    let mut wrote = 0u32;
    // UTF-16LE: the API client reads the pipe as WCHAR.
    let mut text: Vec<u16> = line.encode_utf16().collect();
    text.push(b'\n' as u16);
    unsafe { WriteFile(h, text.as_ptr() as *const std::ffi::c_void, (text.len() * 2) as u32, &mut wrote, std::ptr::null_mut()) };
    unsafe { CloseHandle(h) };
}

fn run_inner(config: Config) -> Result<i32, Error> {
    KEEP_DIRS.store(false, Ordering::SeqCst);
    // The statics outlive one call; a second `run` in the same process must not
    // inherit — and then purge — the directories the first one recorded.
    PURGE_DIRS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    match run_body(&config) {
        Ok(()) => Ok(0),
        Err(e) => {
            if !KEEP_DIRS.load(Ordering::SeqCst) {
                for d in PURGE_DIRS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                    let _ = std::fs::remove_dir_all(d);
                }
            }
            Err(e)
        }
    }
}

fn run_body(config: &Config) -> Result<(), Error> {
    let t_start = std::time::Instant::now();
    let args = config;
    macro_rules! stage { ($n:expr) => { if std::env::var("SBX_PROXY_AT").map(|v| v == $n).unwrap_or(false) { if let Some(w) = gui::create_proxy() { eprintln!("[bisect] stage {} ok {w:p}", $n); unsafe { gui::destroy_proxy(w) }; } else { eprintln!("[bisect] stage {} failed", $n); } } }; }
    stage!("1");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .ok_or("cannot locate own directory")?;

    let log_path = exe_dir.join("sbbroker.log");
    let log = File::create(&log_path).map_err(|e| format!("log {log_path:?}: {e}"))?;

    // Policy: an explicit `--policy` path must exist (a typo must not silently
    // degrade to defaults); the implicit one next to the exe is created once.
    let policy_path = match &args.policy {
        Some(p) => p.clone(),
        None => {
            let p = exe_dir.join("policy.txt");
            rules::Rules::bootstrap(&p)?;
            p
        }
    };
    let rules = rules::Rules::load(&policy_path)?;
    stage!("2");

    let restricted_sid = args.level.grant_sid("S-1-0-0");
    eprintln!("[main] level={} keep={} restricted_sid={restricted_sid}", args.level.name(), args.keep);
    let dump_it = std::env::var("SBX_DUMP").is_ok();
    // WFP needs the per-run group on the token *and* the filters before any
    // thread runs: both are gated here, and either failure stops the launch.
    let (token, wfp_gate) = if args.net.wfp() {
        let (token, group, text) = token::token_with_net_group(args.level)?;
        let addr_rules: Vec<(String, Option<u16>, bool)> = rules
            .net_addr_rules()
            .into_iter()
            .map(|(host, port, action)| (host, port, !matches!(action, rules::Action::Deny)))
            .collect();
        let deny_all = rules.default_net == rules::Action::Deny;
        let gate = wfp::Gate::open(&group, &text, deny_all, &addr_rules)
            .map_err(|e| format!("net wfp: {e}"))?;
        eprintln!("[main] net={} wfp group={text} rules={}", args.net.name(), addr_rules.len());
        (token, Some(gate))
    } else {
        (token::token_for_level(args.level)?, None)
    };
    stage!("3");
    if dump_it {
        token::dump(token);
    }

    let source_dll = match &args.dll {
        Some(p) => p.clone(),
        None => exe_dir.join("sbbroker_hook.dll"),
    };
    if !source_dll.is_file() {
        return Err(format!("hook dll not found: {source_dll:?}").into());
    }
    // SBX_DLL_AS_IS keeps the caller's path (used to test a System32 DLL); otherwise
    // the DLL is staged under `%TEMP%`.
    let as_is = std::env::var("SBX_DLL_AS_IS").is_ok();
    // The stage dir needs no DACL: it inherits the caller's own `%TEMP%` ACEs and the
    // worker token's restricted list carries the user SID, so it can walk and write.
    // The hook DLL itself is resolved by the loader before any detour exists, so no
    // gate can cover it — everything else the worker opens goes through the broker,
    // which decides and opens with its own token.
    //
    // What the dir does get is the SACL Low label (`acl::label_low`): `%TEMP%` is
    if !as_is {
    // medium-labelled and a Low token cannot write up.
        let _ = acl::claim_stage()?;
    }
    let staged = if as_is {
        source_dll.clone()
    } else {
        acl::stage_hook(&source_dll, "sbbroker_hook.dll")?
    };
    if dump_it {
        let (handle, err) = spawn::open_as(token, staged.to_str().unwrap_or_default());
        eprintln!("[main] open staged as worker token: h={handle:?} err={err}");
    }

    // WOW64 workers need the 32-bit build of the same hook. It is optional: a
    // broker whose toolchain only produced x64 still serves x64 workers.
    let source_dll32 = exe_dir.join("sbbroker_hook32.dll");
    let staged32 = if source_dll32.is_file() && !as_is {
        let p = acl::stage_hook(&source_dll32, "sbbroker_hook32.dll")?;
        p.to_string_lossy().into_owned()
    } else if source_dll32.is_file() {
        source_dll32.to_string_lossy().into_owned()
    } else {
        String::new()
    };

    // The early module rides next to the hook in the stage dir: the broker maps it
    // by path, so both are covered by the same staging.
    let source_early = exe_dir.join("sbbroker_early.dll");
    let staged_early = if source_early.is_file() && !as_is {
        acl::stage_hook(&source_early, "sbbroker_early.dll")?.to_string_lossy().into_owned()
    } else if source_early.is_file() {
        source_early.to_string_lossy().into_owned()
    } else {
        String::new()
    };

    // The relay helper: every launch a worker asks for starts here instead of the
    // requested image, so it only has to be readable and executable by the lowbox.
    // The relay helper is gone; `helper` now names the hook DLL so anything
    // still reading it gets a real path.
    let staged_helper = staged.clone();
    stage!("4");
    if dump_it {
        let (handle, err) = spawn::open_as(token, staged_helper.to_str().unwrap_or_default());
        eprintln!("[main] open helper as worker token: h={handle:?} err={err}");
    }

    KEEP_DIRS.store(args.keep, std::sync::atomic::Ordering::SeqCst);
    let work_root = acl::work_root()?;
    // The hook opens its log before it is armed, so that open bypasses the relay and
    // is checked by the kernel under the worker token; the label lets it write.
    acl::label_low(&work_root);
    // The probes log into the harness dirs as well, and the kill trigger waits on a
    // line the probe writes there — same write-up check, same label.
    for dir in [
        args.hit_log.as_ref().and_then(|p| std::path::Path::new(p).parent()),
        std::env::var_os("FORKTEST_LOG").map(std::path::PathBuf::from).as_deref().and_then(|p| p.parent()),
        std::env::var_os("KILLTEST_LOG").map(std::path::PathBuf::from).as_deref().and_then(|p| p.parent()),
        std::env::var_os("BIGFRAME_LOG").map(std::path::PathBuf::from).as_deref().and_then(|p| p.parent()),
    ] {
        if let Some(dir) = dir {
            acl::label_low(dir);
        }
    }
    {
        // Recorded before anything can fail: from here on an Err must clean up.
        let mut d = PURGE_DIRS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dir) = staged.parent() {
            d.push(dir.to_path_buf());
        }
        d.push(work_root.clone());
    }
    eprintln!("[main] pid={} stage={} work={}", std::process::id(), staged.display(), work_root.display());
    NO_JOB.store(args.no_job, Ordering::SeqCst);


    // The clipboard relay needs the station clipboard, which the default job UI
    // limits forbid (HANDLES + both clipboard bits).
    // A GUI-ish run gets the station clipboard and the class atom table, on the
    // shared desktop just as much as on a private one; everything else stays on.
    let gui_run = args.clip || args.proxy || args.post.is_some() || args.desktop.is_some();
    let job_ui = if gui_run { spawn::ui_allow_clip(args.job_ui) } else { args.job_ui };
    let job_cfg = spawn::JobCfg { procs: args.job_procs, mem_mb: args.job_mem_mb, prio: args.job_prio, ui: job_ui };
    let job = spawn::create_job(&job_cfg)?;
    stage!("5");
    // Startup canary: the same 32-bit helper that adopt later spawns. If this
    stage!("5a");
    // one succeeds, the block is a state of the session, not the binary.
    {
        extern "system" {
            fn CreateProcessW(app: *const u16, cmd: *mut u16, pa: *mut std::ffi::c_void, ta: *mut std::ffi::c_void,
                inherit: i32, flags: u32, env: *mut std::ffi::c_void, cwd: *const u16,
                si: *mut spawn::StartupInfoW, pi: *mut spawn::ProcessInformation) -> i32;
            fn WaitForSingleObject(h: *mut std::ffi::c_void, ms: u32) -> u32;
            fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        let helper = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("sbxpatch32.exe"))).unwrap_or_else(|| std::path::PathBuf::from("sbxpatch32.exe"));
        let mut app: Vec<u16> = helper.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let mut cmd: Vec<u16> = "sbxpatch32.exe".encode_utf16().chain(std::iter::once(0)).collect();
        let mut si: spawn::StartupInfoW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<spawn::StartupInfoW>() as u32;
        let mut pi: spawn::ProcessInformation = unsafe { std::mem::zeroed() };
        let t = std::time::Instant::now();
        eprintln!("[main] startup canary call {helper:?}");
        let ok = unsafe { CreateProcessW(app.as_mut_ptr(), cmd.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 0, 0x0800_0000, std::ptr::null_mut(), std::ptr::null(), &mut si, &mut pi) };
        eprintln!("[main] startup canary ok={ok} err={} in {:?}", unsafe { GetLastError() }, t.elapsed());
        if ok != 0 { unsafe { WaitForSingleObject(pi.process, 3000); CloseHandle(pi.thread); CloseHandle(pi.process); } }
    }
    let broker_pid = unsafe { GetCurrentProcessId() };

    let shared = Arc::new(Shared {
        token,
        backend: args.backend,
        net: args.net,
        wfp: Mutex::new(wfp_gate),
        job,
        dll: staged.to_string_lossy().into_owned(),
        dll32: staged32.clone(),
        early: staged_early.clone(),
        helper: staged_helper.to_string_lossy().into_owned(),
        relay: Mutex::new(relay::Jobs::default()),
        hit_log: args
            .hit_log
            .clone()
            .unwrap_or_else(|| work_root.join("hook.log").to_string_lossy().into_owned()),
        restricted_sid: restricted_sid.clone(),
        broker_pid,
        pipe_base: protocol::pipe_base(broker_pid),
        seq: AtomicU64::new(1),
        desktop: Mutex::new(None),
        desktop_name: Mutex::new(None),
        switch_back: Mutex::new(None),
        show: args.show,
        post_class: args.post.clone(),
        clip: args.clip,
        clip_to_worker: Mutex::new(None),
        clip_from_worker: Mutex::new(None),
        clip_run: std::sync::atomic::AtomicBool::new(false),
        proxy_win: std::sync::atomic::AtomicUsize::new(0),
        proxy_on: args.proxy,
        defer_wait: args.proxy || args.clip,
        policy: Mutex::new(policy::Policy::new(rules)),
        log: Mutex::new(log),
    });

    // The desktop has to exist before the worker does: its name goes into the
    // child STARTUPINFO. A bare `--desktop` gets a per-broker name so a stale
    // desktop from an killed run cannot be adopted by accident.
    // `--proxy` needs a desktop of its own.
    let want_desktop = args.desktop.clone().or_else(|| args.proxy.then(|| String::new()));
    if let Some(name) = want_desktop {
        let name = if name.is_empty() { format!("sbx-{broker_pid}") } else { name };
        let desk = gui::create(&name, std::ptr::null_mut())?;
        *shared.desktop.lock().unwrap() = Some(desk);
        *shared.desktop_name.lock().unwrap() = Some(name.clone());
        eprintln!("[gui] desktop={name} handle={desk:p}");
        match gui::open_by_name(&name) {
            Some(d) => { eprintln!("[gui] reopen ok {d:p}"); gui::close(d); }
            None => eprintln!("[gui] reopen failed"),
        }
    }
    // The window is created here, before the spawn: `CreateWindowExW` on the main
    // thread after a `CreateProcessAsUserW` crashed with a user-callback exception
    // (measured, and 5 bisect stages isolate it to the spawn), while the same call
    // before the spawn is fine. It belongs to this thread, which pumps it in the
    // wait loop below; the mirror thread only blits into it.
    if shared.proxy_on {
        match crate::gui::create_proxy() {
            Some(w) => {
                shared.proxy_win.store(w as usize, Ordering::SeqCst);
                shared.log("[gui] proxy window up");
            }
            None => shared.log("[gui] proxy window failed"),
        }
    }
    shared.log(&format!("broker {broker_pid} up, package {restricted_sid}, stage {staged:?}, work {work_root:?}"));
    stage!("5b");
    // One guard, one statement: `Mutex` is not reentrant, so a second `lock()` in
    // the same expression deadlocks.
    {
        let policy = shared.policy.lock().unwrap();
        shared.log(&format!("policy {} max_workers {}", policy.rules.origin, policy.max_workers()));
    }

    let full_cmd = {
        let mut cmd = args.app.clone();
        for arg in &args.app_args {
            cmd.push(' ');
            cmd.push_str(arg);
        }
        cmd
    };
    // A worker that exists as a file is started directly (`lpApplicationName`);
    // otherwise the command line is handed to cmd.exe. Direct launch matters for
    // tests that need a non-shell worker.
    let direct = std::fs::canonicalize(&args.app)
        .ok()
        .filter(|p| p.is_file())
        // `canonicalize` returns an extended-length `\\?\C:\…` path; the plain
        // form is what cmd and most programs expect, so drop the prefix.
        .map(|p| {
            let text = p.to_string_lossy().into_owned();
            match text.strip_prefix(r"\\?\") {
                Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
                _ => text,
            }
        });
    eprintln!("[main] app={:?} direct={direct:?}", args.app);
    eprintln!("[t] before spawn {:?}", t_start.elapsed());
    let root: HANDLE;
    if args.probe || direct.is_none() {
        let cmd_exe = format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())
        );
        if args.probe {
            let mut cmd = full_cmd;
            cmd.push_str(" & echo ---WORKER-SPAWNED--- & whoami /groups & echo ---END---");
            root = spawn_worker(&shared, &cmd_exe, &cmd, &args.cwd)?;
        } else {
            root = spawn_worker(&shared, &cmd_exe, &full_cmd, &args.cwd)?;
        }
    } else {
        let app = direct.expect("checked");
        root = spawn_worker(&shared, &app, &cmdline_for(&app, &args.app_args), &args.cwd)?;
    }
    stage!("5c");
    eprintln!("[t] after spawn_worker {:?}", t_start.elapsed());

    shared.log("serving; Ctrl+C to tear the tree down");
    stage!("6");
    // The mirror runs on this thread: it created the proxy window and pumps it, and
    // `EnumDesktopWindows` on the worker desktop answered ERROR_INVALID_HANDLE from a
    // second thread (the creating thread enumerates it fine), so there is no worker
    // thread at all here.
    let mut mirror = match shared.proxy_win.load(Ordering::SeqCst) {
        0 => None,
        pw => (*shared.desktop.lock().unwrap()).map(|desk| {
            crate::gui::Mirror::new(
                desk as *mut std::ffi::c_void,
                &shared.post_class.clone().unwrap_or_else(|| "sbxgui".to_string()),
                pw as *mut std::ffi::c_void,
            )
        }),
    };
    // The root worker is the lease, not the job: the job object never signals
    // while the broker itself is a member of it, so waiting on it hung forever.
    unsafe {
        { let mut cc = 0u32; eprintln!("[main] wait-on={:p} ok={}", root, GetExitCodeProcess(root, &mut cc)); }
        if shared.clip || shared.proxy_on {
            // Clipboard relay, user side: this thread lives on `Default`, the
            // worker-side thread on the private desktop, and the station clipboard
            // is per desktop, so both halves have to exist. A single slot each way
            // plus value dedupe is enough; the clip's own pace is seconds.
            let mut last = String::new();
            if gui::trace_on() { eprintln!("[gui] loop enter proxy_on={} mirror={}", shared.proxy_on, mirror.is_some()); }
            let mut n = 0u32;
            loop {
                n += 1;
                // Wait on the worker *and* on the message queue. Waiting only on
                // the process meant messages were drained once per timeout, so a
                // drag arrived in 60 ms bursts; now a message returns immediately.
                let w = unsafe {
                    MsgWaitForMultipleObjects(1, &root, 0, 60, QS_ALLINPUT)
                };
                if gui::trace_on() { eprintln!("[gui] it={n} wait={w}"); }
                if w == WAIT_OBJECT_0 {
                    break;
                }
                if w == WAIT_OBJECT_0 + 1 {
                    if shared.proxy_on { crate::gui::pump(); }
                }
                if let Some(t) = shared.clip_from_worker.lock().unwrap().take() {
                    if t != last && crate::gui::clip_set(&t) {
                        shared.log(&format!("[gui] clip worker->user {} bytes", t.len()));
                        last = t;
                    }
                }
                if std::env::var("SBX_NOMIRROR").is_err() {
                    match mirror.as_mut() {
                        Some(m) => { let _ = m.tick(); }
                        None => { if gui::trace_on() { eprintln!("[gui] no mirror"); } }
                    }
                }
                if shared.proxy_on && std::env::var("SBX_NOPUMP").is_err() { crate::gui::pump(); }
                if std::env::var("SBX_NOCLIPREAD").is_err() {
                    if let Some(t) = crate::gui::clip_text() {
                        if shared.clip && t != last {
                            *shared.clip_to_worker.lock().unwrap() = Some(t.clone());
                            shared.log(&format!("[gui] clip user->worker {} bytes", t.len()));
                            last = t;
                        }
                    }
                }
            }
            shared.clip_run.store(false, Ordering::SeqCst);
        } else {
            WaitForSingleObject(root, INFINITE);
        }
        if shared.defer_wait {
            let (wait, code) = spawn::wait_exit(root, 1500);
            eprintln!("[main] worker wait={wait} exit=0x{code:08x}");
            spawn::drain_stdout(1500);
        }
        CloseHandle(root);
    }
    // Hand the user's desktop back first: a run that died holding the switch
    // would otherwise leave them on a screen with no taskbar.
    unsafe {
        if let Some(back) = shared.switch_back.lock().unwrap().take() {
            // A killed run can leave the session on a desktop that no longer
            // exists; switching there then fails and the screen stays dead, so
            // fall back to `Default` by name.
            if gui::switch_to(back).is_err() {
                if let Some(def) = gui::open_by_name("Default") {
                    let _ = gui::switch_to(def);
                    CloseHandle(def);
                }
            }
            CloseHandle(back);
        }
        gui::close(shared.desktop.lock().unwrap().unwrap_or(std::ptr::null_mut()));
    }
    let proxy = shared.proxy_win.load(Ordering::SeqCst) as *mut std::ffi::c_void;
    if !proxy.is_null() {
        shared.log(&format!("[gui] proxy frames={}", crate::gui::FRAMES.load(Ordering::SeqCst)));
        unsafe { crate::gui::destroy_proxy(proxy) };
    }
    shared.log("root worker gone, broker exit");
    // Nothing of ours stays behind unless the caller asked for it: the stage and
    // the log dir are per-pid temp dirs and nothing else is written.
    if !args.keep {
        if let Some(dir) = staged.parent() {
            if let Err(e) = fs::remove_dir_all(dir) {
                eprintln!("[main] purge stage {dir:?}: {e}");
            }
        }
        if let Err(e) = fs::remove_dir_all(&work_root) {
            eprintln!("[main] purge work {work_root:?}: {e}");
        }
    }
    unsafe {
        let _ = GetExitCodeProcess(shared.job, std::ptr::null_mut());
        CloseHandle(shared.job);
        CloseHandle(shared.token);
    }
    Ok(())
}

/// Wide copy for the NT-struct builders in `objects`.
pub fn protocol_wide(s: &str) -> Vec<u16> {
    protocol::wide(s)
}

fn spawn_worker(shared: &Arc<Shared>, app: &str, cmdline: &str, cwd: &str) -> Result<HANDLE, String> {
    let t_start = std::time::Instant::now();
    let desktop = shared.desktop_name.lock().unwrap().clone();
    // The pipe name is derived from the worker's pid, so creation comes first
    // and arming second; the child is still suspended meanwhile.
    // Fail closed before the child exists: an unsupported host or untranslatable
    // policy must not silently give the weaker broker-only path.
    let psec_env = if shared.backend == Backend::Psec {
        let rules = shared.policy.lock().unwrap().rules.origin.clone();
        let env = psec::env_from_policy(&rules)?;
        eprintln!("[main] backend=psec");
        Some(env)
    } else {
        None
    };
    let spawned = spawn::spawn_suspended(
        shared.token,
        shared.job,
        &shared.dll,
        &shared.dll32,
        app,
        cmdline,
        cwd,
        &shared.hit_log,
        &shared.pipe_base,
        &shared.restricted_sid,
        desktop.as_deref(),
        psec_env.as_ref().map(|e| e.0),
    )?;
    eprintln!("[main] spawned pid={}", spawned.pid);
    CTL_PID.store(spawned.pid, std::sync::atomic::Ordering::SeqCst);

    // The broker's own lease on the worker: the session keeps the original and
    // closes it with its own teardown, and waiting on a value somebody else closed
    // is WAIT_FAILED and an immediate broker exit.
    let mut root: HANDLE = std::ptr::null_mut();
    if unsafe { DuplicateHandle(GetCurrentProcess(), spawned.process, GetCurrentProcess(), &mut root, 0, 0, 2) } == 0 {
        root = spawned.process;
    }
    // Admission is one atomic policy call *here*, not a `can_spawn()` before the
    // spawn and an `add_worker()` after it: eight parallel launches (the `storm`
    // case) all passed the check first and the tree ran past `max_workers`. The
    // ceiling applies to the root worker too, so a refusal costs a spawned-then-
    // killed child — that is the price of not being able to name the pid earlier.
    //
    // Register *before* the arm. The arm ends with a resume, so the worker's own
    // code can run — and call OpenProcess on itself — while main is still in
    // `inject`. Until the pid is in the tree the policy applies the
    // foreign-process clamp (QUERY_LIMITED|QUERY_INFORMATION|VM_READ), which has
    // no PROCESS_CREATE_PROCESS, and the very first NtCreateProcessEx of a
    // section-built child then answers STATUS_ACCESS_DENIED (measured: granted
    // 0x410 for the worker's own pid, `process 0xc0000022`; the same probe with a
    // pseudo-handle parent gets 0x0).
    if !shared.policy.lock().unwrap().try_add_worker(spawned.pid) {
        let max = shared.policy.lock().unwrap().max_workers();
        unsafe {
            crate::spawn::terminate(spawned.process);
            CloseHandle(spawned.process);
            CloseHandle(spawned.thread);
        }
        return Err(format!("worker ceiling {max} reached").into());
    }
    let mut pending = match server::arm(shared, spawned.pid) {
        Ok(p) => p,
        Err(e) => {
            shared.policy.lock().unwrap().remove_worker(spawned.pid);
            unsafe {
                crate::spawn::terminate(spawned.process);
                CloseHandle(spawned.process);
                CloseHandle(spawned.thread);
            }
            return Err(e.into());
        }
    };
    eprintln!("[main] pipe armed");
    // A failed bind leaves a suspended child with no channel: nothing will ever
    // arm it, so it must not be resumed and left to run unbrokered.
    if let Err(e) = pending.bind(spawned.pid, spawned.process) {
        eprintln!("[main] bind: {e}");
        shared.log(&format!("[main] bind pid {}: {e}", spawned.pid));
        pending.abandon();
        unsafe {
            crate::spawn::terminate(spawned.process);
            CloseHandle(spawned.process);
            CloseHandle(spawned.thread);
        }
        return Err(format!("bind pid {}: {e}", spawned.pid).into());
    }
    eprintln!("[main] armed_ok enter");
    // Inheritance/wiring check only: `shm::start` already loaded the hook and the
    // worker armed from its own loader, so a second `LoadLibrary` is not needed for
    // the arm — but a worker that exits fast (nativeparent.exe) can be gone before
    // this call, and then it used to kill an otherwise healthy run.
    // The wiring check is a *blocking* remote LoadLibraryW, and under a GUI worker
    // that has already started it waits for the loader lock the application holds:
    // measured 4 s for a 4 s probe, i.e. the whole run — the caller's wait loop then
    // began after the window was gone. `shm::start` already loaded the hook and the
    // arm came from the worker's own loader, so the check is skipped for GUI runs.
    eprintln!("[t] before inject {:?}", t_start.elapsed());
    if shared.defer_wait {
        eprintln!("[main] inject skipped (GUI run)");
    } else if let Err(e) = spawn::inject(spawned.process, spawned.thread, if spawned.dll.is_empty() { &shared.dll } else { &spawned.dll }) {
        eprintln!("[main] inject returned err={e} (worker already armed, continuing)");
    }
    // Hand the pid+process to the session thread so it can verify the peer. The
    // ceiling registration happened before the arm (see above, it must not wait
    // for this point); this is the point where the session takes the peer over.
    eprintln!("[t] after inject {:?}", t_start.elapsed());
    shared.log(&format!("worker pid {} spawned", spawned.pid));
    eprintln!("[main] bound pid={}", spawned.pid);
    // Ordering invariant: the worker's *application* code must not run before the
    // hook is ARMED, otherwise its very first child-process call passes through
    // unhooked (measured: a chain run whose worker forked before the arm; the fork
    // had the worker as parent and never reached `Adopt`).
    //
    // Who resumes is width-dependent and `bind` reports it: on WOW64 the loader has
    // to walk the patched import entry, so the resume happens inside the arm and
    // the 32-bit hook blocks its own DllMain until the handshake is done. On x64
    // the arm has already released the loader for the same reason (see
    // `shm::start`: arm the import-bearing loader *then* the remote LoadLibrary),
    // and `main_resumed` says so — the resume below is the fallback for a late
    // arm. What still has to hold in every case is that ARMED precedes the
    // worker's application code; a missing ARMED is logged and the worker is
    // resumed anyway (the import patch arms it a moment later, from the loader).
    eprintln!("[t] before wait_armed {:?}", t_start.elapsed());
    let armed = pending.wait_armed(10_000);
    eprintln!("[t] after wait_armed={armed} {:?}", t_start.elapsed());
    eprintln!("[main] armed={armed}");
    if !armed {
        shared.log(&format!("[main] worker {} not ARMED within 10 s", spawned.pid));
        eprintln!("[main] WARNING worker not ARMED, resuming anyway (unbrokered until the loader arms)");
    }
    if pending.main_resumed() {
        // Resuming again would be harmless but hides who moved the thread; say it.
        eprintln!("[main] main thread was resumed by the arm (prev=0 expected)");
        unsafe { CloseHandle(spawned.thread) };
    } else {
        let prev = match spawn::resume(spawned.thread) {
            Ok(p) => p,
            Err(e) => {
                // Nothing will run the child and the session has no peer to serve;
                // leaving the handle open leaks both the handle and a stuck process.
                eprintln!("[main] resume: {e}");
                unsafe {
                    crate::spawn::terminate(spawned.process);
                    CloseHandle(spawned.process);
                    CloseHandle(spawned.thread);
                }
                return Err(e.into());
            }
        };
        unsafe { CloseHandle(spawned.thread) };
        eprintln!("[main] resumed prev={prev}");
        if prev == 0 {
            // Should not happen: the arm did not resume and reported so. Something
            // else moved the thread, i.e. the ordering above is not in force.
            shared.log(&format!(
                "[main] resume ordering violation on pid {}: prev=0 while the arm reported a suspended thread",
                spawned.pid
            ));
            eprintln!("[main] WARNING resume ordering violation: thread already running");
        }
    }

    // A GUI run returns here with the worker still alive: the caller's wait loop
    // has to tick the mirror while the window exists, and a window is gone by the
    // time this function's blocking wait would return (the first GUI attempt
    // enumerated a dead desktop and always found zero windows).
    if shared.defer_wait {
        // `Pending` joins the session thread on drop, i.e. blocks until the worker
        // exits; the caller.s loop already waits for that.
        pending.detach();
        return Ok(root);
    }
    let (wait, code) = spawn::wait_exit(root, 1500);
    eprintln!("[main] worker wait={wait} exit=0x{code:08x}");
    // Let the stdout pump finish before the broker tears down: bounded, because a
    // worker allowed to outlive the broker (`--nojob`) keeps its pipe open.
    spawn::drain_stdout(1500);
    if std::env::var("SBX_DUMP").is_ok() {
        eprintln!(
            "[main] imports after exit: {}",
            spawn::debug_imports(spawned.process, spawned.image)
        );
    }
    // The lease, not the original: the session closes the original with its own
    // teardown, and waiting on a value somebody else closed is WAIT_FAILED and an
    // immediate broker exit.
    Ok(root)
}

unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

#[cfg(test)]
mod tests {
    use super::Config;

    fn parse(argv: &[&str]) -> Result<Config, super::Error> {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        Config::from_argv(&argv)
    }

    /// The defaults are the contract for a library caller that only sets `app`.
    #[test]
    fn default_state() {
        let c = Config::default();
        assert_eq!(c.cwd, r"C:\Windows\System32");
        assert!(c.app.is_empty());
        assert!(c.app_args.is_empty());
        assert!(!c.keep && !c.no_job && !c.probe && !c.plain);
        assert!(c.policy.is_none() && c.hit_log.is_none() && c.dll.is_none());
    }

    #[test]
    fn missing_app() {
        assert_eq!(parse(&[]).unwrap_err().to_string(), "missing app");
        assert_eq!(parse(&["--keep"]).unwrap_err().to_string(), "missing app");
    }

    #[test]
    fn every_flag_reaches_its_field() {
        let c = parse(&[
            "--policy", "p.txt", "--keep", "--nojob", "--probe", "--plain", "--net",
            "--hit-log", "h.log", "--dll", "d.dll", "--cwd", r"C:\x",
            r"C:\app.exe", "a", "b",
        ])
        .unwrap();
        assert_eq!(c.policy.as_deref(), Some(std::path::Path::new("p.txt")));
        assert!(c.keep && c.no_job && c.probe && c.plain);
        assert_eq!(c.hit_log.as_deref(), Some("h.log"));
        assert_eq!(c.dll.as_deref(), Some(std::path::Path::new("d.dll")));
        assert_eq!(c.cwd, r"C:\x");
        assert_eq!(c.app, r"C:\app.exe");
        assert_eq!(c.app_args, vec!["a".to_string(), "b".to_string()]);
    }

    /// After the app everything is an argument, even something that looks like a
    /// flag.
    #[test]
    fn app_stops_flag_parsing() {
        let c = parse(&[r"C:pp.exe", "--keep", "--nojob", "--nope"]).unwrap();
        assert_eq!(c.app_args, vec!["--keep".to_string(), "--nojob".to_string(), "--nope".to_string()]);
        assert!(!c.keep);
    }

    /// A bare `--` before the app makes the *next* token the app, whatever it
    /// looks like — the whole point of `--` for an app whose name starts with a
    /// dash.
    #[test]
    fn dash_before_the_app_names_the_app() {
        let c = parse(&["--", "x"]).unwrap();
        assert_eq!(c.app, "x");
        let c = parse(&["--", "--keep", "--nojob"]).unwrap();
        assert_eq!(c.app, "--keep");
        assert_eq!(c.app_args, vec!["--nojob".to_string()]);
        assert!(!c.keep);
        // `--` *after* the app is passed through as the app's own argument.
        let c = parse(&["app.exe", "--", "--keep"]).unwrap();
        assert_eq!(c.app, "app.exe");
        assert_eq!(c.app_args, vec!["--".to_string(), "--keep".to_string()]);
    }

    /// A flag with nothing behind it names itself instead of silently keeping the
    /// default; `--cwd --plain` still swallows `--plain` as the value.
    #[test]
    fn dangling_flag_names_the_flag() {
        for flag in ["--cwd", "--policy", "--hit-log", "--dll"] {
            assert_eq!(parse(&[flag]).unwrap_err().to_string(), format!("{flag} needs a value"), "{flag}");
        }
        let c = parse(&["--cwd", "--plain", r"C:pp.exe"]).unwrap();
        assert_eq!(c.cwd, "--plain");
    }

    /// An unknown flag before the app is an error, not an app named `--nope`.
    #[test]
    fn unknown_flag_before_the_app() {
        assert_eq!(parse(&["--nope", "app.exe"]).unwrap_err().to_string(), "unknown flag: --nope");
        // A single-dash token stays an app (no short options exist).
        assert_eq!(parse(&["-x"]).unwrap().app, "-x");
    }
}
