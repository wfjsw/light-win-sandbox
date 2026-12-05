//! Handle-based run API: [`crate::start`] returns a [`Session`], `wait` reports
//! the root worker's exit, and dropping the session takes the tree and the
//! per-run directories down.
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::gui::Mirror;
use crate::{Error, Shared};

type HANDLE = *mut c_void;

const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const QS_ALLINPUT: u32 = 0x04FF;
/// Longest single wait slice; messages are pumped between slices.
const SLICE_MS: u32 = 60;

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: HANDLE) -> i32;
    fn GetExitCodeProcess(h: HANDLE, code: *mut u32) -> i32;
    fn GetProcessId(h: HANDLE) -> u32;
    fn MsgWaitForMultipleObjects(count: u32, handles: *const HANDLE, all: i32, ms: u32, mask: u32) -> u32;
    fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
    fn TerminateJobObject(job: HANDLE, code: u32) -> i32;
}

/// A running broker session. Dropping it (or [`Session::close`]) closes the
/// root handle and the job object — `KILL_ON_JOB_CLOSE` takes the tree down.
pub struct Session {
    root: HANDLE,
    shared: Arc<Shared>,
    mirror: Option<Mirror>,
    keep: bool,
    staged_dir: PathBuf,
    work_root: PathBuf,
}

fn slice(deadline: Option<Instant>) -> u32 {
    match deadline {
        None => SLICE_MS,
        Some(d) => {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                0
            } else {
                left.as_millis().min(SLICE_MS as u128) as u32
            }
        }
    }
}

impl Session {
    pub(crate) fn new(
        root: HANDLE,
        shared: Arc<Shared>,
        mirror: Option<Mirror>,
        keep: bool,
        staged_dir: PathBuf,
        work_root: PathBuf,
    ) -> Session {
        Session { root, shared, mirror, keep, staged_dir, work_root }
    }

    /// Stage directory of this run (removed by the drop unless `keep`).
    pub fn staged_dir(&self) -> &std::path::Path {
        &self.staged_dir
    }

    /// Pid of the root worker.
    pub fn pid(&self) -> u32 {
        unsafe { GetProcessId(self.root) }
    }

    /// Waits for the root worker. `None` waits forever; `Some(t)` gives up after
    /// `t` and answers `Ok(None)`. `Some(code)` carries the worker's exit code.
    pub fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<i32>, Error> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let shared = &self.shared;
        if shared.clip || shared.proxy_on {
            // Clipboard relay, user side: this thread lives on `Default`, the
            // worker-side thread on the private desktop, and the station clipboard
            // is per desktop, so both halves have to exist. A single slot each way
            // plus value dedupe is enough; the clip's own pace is seconds.
            let mut last = String::new();
            if crate::gui::trace_on() {
                eprintln!("[gui] loop enter proxy_on={} mirror={}", shared.proxy_on, self.mirror.is_some());
            }
            let mut n = 0u32;
            loop {
                n += 1;
                let ms = slice(deadline);
                // Wait on the worker *and* on the message queue. Waiting only on
                // the process meant messages were drained once per timeout, so a
                // drag arrived in 60 ms bursts; now a message returns immediately.
                let w = unsafe { MsgWaitForMultipleObjects(1, &self.root, 0, ms, QS_ALLINPUT) };
                if crate::gui::trace_on() {
                    eprintln!("[gui] it={n} wait={w}");
                }
                if w == WAIT_OBJECT_0 {
                    break;
                }
                if w == WAIT_TIMEOUT && ms == 0 {
                    // The caller may wait again: stop the clip thread spinning.
                    shared.clip_run.store(false, std::sync::atomic::Ordering::SeqCst);
                    return Ok(None);
                }
                if w == WAIT_OBJECT_0 + 1 && shared.proxy_on {
                    crate::gui::pump();
                }
                if let Some(t) = shared.clip_from_worker.lock().unwrap().take() {
                    if t != last && crate::gui::clip_set(&t) {
                        shared.log(&format!("[gui] clip worker->user {} bytes", t.len()));
                        last = t;
                    }
                }
                if std::env::var("SBX_NOMIRROR").is_err() {
                    match self.mirror.as_mut() {
                        Some(m) => {
                            let _ = m.tick();
                        }
                        None => {
                            if crate::gui::trace_on() {
                                eprintln!("[gui] no mirror");
                            }
                        }
                    }
                }
                if shared.proxy_on && std::env::var("SBX_NOPUMP").is_err() {
                    crate::gui::pump();
                }
                if std::env::var("SBX_NOCLIPREAD").is_err() {
                    if let Some(t) = crate::gui::clip_text() {
                        if shared.clip && t != last {
                            *shared.clip_to_worker.lock().unwrap() = Some(t.clone());
                            shared.log(&format!("[gui] clip user->worker {} bytes", t.len()));
                            last = t;
                        }
                    }
                }
                shared.clip_run.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        } else {
            loop {
                let ms = match deadline {
                    None => INFINITE,
                    Some(_) => slice(deadline),
                };
                if ms == 0 && deadline.is_some() {
                    shared.clip_run.store(false, std::sync::atomic::Ordering::SeqCst);
                    return Ok(None);
                }
                if unsafe { WaitForSingleObject(self.root, ms) } == WAIT_OBJECT_0 {
                    break;
                }
            }
        }
        if shared.defer_wait {
            let (wait, code) = crate::spawn::wait_exit(self.root, 1500);
            eprintln!("[main] worker wait={wait} exit=0x{code:08x}");
            crate::spawn::drain_stdout(1500);
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.root, &mut code) } == 0 {
            return Err("GetExitCodeProcess failed".to_string().into());
        }
        Ok(Some(code as i32))
    }

    /// Same as dropping the session; spelled out for the start/wait/close shape.
    pub fn close(self) {
        drop(self);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Terminate before waiting for anyone: server threads block until their
        // workers die and only termination ends them, so a bare Arc poll with a
        // live root would stall and leak.
        if !self.shared.job.is_null() {
            unsafe { TerminateJobObject(self.shared.job, 0) };
        } else {
            crate::spawn::terminate(self.root);
        }
        self.shared.clip_run.store(false, std::sync::atomic::Ordering::SeqCst);
        unsafe { CloseHandle(self.root) };
        // Hand the user's desktop back first: a run that died holding the switch
        // would otherwise leave them on a screen with no taskbar.
        unsafe {
            if let Some(back) = self.shared.switch_back.lock().unwrap().take() {
                // A killed run can leave the session on a desktop that no longer
                // exists; switching there then fails and the screen stays dead, so
                // fall back to `Default` by name.
                if crate::gui::switch_to(back).is_err() {
                    if let Some(def) = crate::gui::open_by_name("Default") {
                        let _ = crate::gui::switch_to(def);
                        CloseHandle(def);
                    }
                }
                CloseHandle(back);
            }
            crate::gui::close(self.shared.desktop.lock().unwrap().unwrap_or(std::ptr::null_mut()));
        }
        let proxy = self.shared.proxy_win.load(std::sync::atomic::Ordering::SeqCst) as *mut c_void;
        if !proxy.is_null() {
            self.shared.log(&format!(
                "[gui] proxy frames={}",
                crate::gui::FRAMES.load(std::sync::atomic::Ordering::SeqCst)
            ));
            unsafe { crate::gui::destroy_proxy(proxy) };
        }
        self.shared.log("root worker gone, broker exit");
        // Nothing of ours stays behind unless the caller asked for it: the stage and
        // the log dir are per-pid temp dirs and nothing else is written.
        if !self.keep {
            if !self.staged_dir.as_os_str().is_empty() {
                if let Err(e) = std::fs::remove_dir_all(&self.staged_dir) {
                    eprintln!("[main] purge stage {:?}: {e}", self.staged_dir);
                }
            }
            if let Err(e) = std::fs::remove_dir_all(&self.work_root) {
                eprintln!("[main] purge work {:?}: {e}", self.work_root);
            }
        }
        // Server threads end once the pipes break; give them a moment before the
        // job (whose close kills the tree) and the token go away with `Shared`.
        for _ in 0..50 {
            if Arc::strong_count(&self.shared) == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
