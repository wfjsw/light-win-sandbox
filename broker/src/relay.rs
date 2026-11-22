//! Staged launch jobs for the relay helper.
//!
//! A worker that wants to start a program does not call the kernel directly any
//! more: it asks here first, then hands the *helper* to `NtCreateUserProcess` and
//! waits for the helper's report. The job record is what the helper picks up and
//! what the report is checked against — a helper that reports an unissued job, or
//! a second report for the same job, is rejected instead of silently adopted.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

/// Where the helper's outcome lands: the waiting worker blocks on it, so the
/// worker's `Await` and the helper's report never have to meet in time.
#[derive(Default)]
pub struct Signal {
    done: Mutex<Option<(i32, u64, u64)>>,
    bell: Condvar,
}

impl Signal {
    pub fn set(&self, status: i32, process: u64, thread: u64) {
        *self.done.lock().unwrap() = Some((status, process, thread));
        self.bell.notify_all();
    }

    pub fn wait(&self, ms: u64) -> Option<(i32, u64, u64)> {
        let guard = self.done.lock().unwrap();
        let (guard, _) = self
            .bell
            .wait_timeout_while(guard, std::time::Duration::from_millis(ms), |d| d.is_none())
            .unwrap();
        *guard
    }
}

#[derive(Clone)]
pub struct Job {
    /// Worker that asked for the launch; reports must come from its helper.
    pub worker_pid: u32,
    pub app: String,
    pub cmd: String,
    pub cwd: String,
    pub env: String,
    /// The caller did not pass CREATE_SUSPENDED, so the helper has to resume.
    pub resume: bool,
    pub subsystem: u32,
    pub characteristics: u32,
    /// Filled by the helper's report, read by the worker's `Await`.
    pub signal: Arc<Signal>,
}

#[derive(Default)]
pub struct Jobs {
    next: u64,
    live: Mutex<HashMap<u64, Job>>,
}

impl Jobs {
    pub fn issue(&mut self, job: Job) -> u64 {
        self.next += 1;
        let id = self.next;
        self.live.lock().unwrap().insert(id, job);
        id
    }

    /// Look at a job without consuming it — the report consumes it.
    pub fn peek(&self, id: u64) -> Option<Job> {
        self.live.lock().unwrap().get(&id).cloned()
    }

    pub fn take(&self, id: u64) -> Option<Job> {
        self.live.lock().unwrap().remove(&id)
    }

    pub fn drop_worker(&self, worker_pid: u32) {
        self.live.lock().unwrap().retain(|_, j| j.worker_pid != worker_pid);
    }
}

/// `IMAGE_SUBSYSTEM_*` and `IMAGE_FILE_*` of an image, read from its headers.
///
/// The worker needs both because `PS_CREATE_INFO` was filled in by the *helper's*
/// kernel and describes the helper, not the app.
pub fn image_traits(path: &str) -> Result<(u32, u32), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return Err("not a PE".into());
    }
    let lfanew = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
    if bytes.len() < lfanew + 0x40 || &bytes[lfanew..lfanew + 4] != b"PE\0\0" {
        return Err("bad PE signature".into());
    }
    let characteristics =
        u16::from_le_bytes(bytes[lfanew + 0x16..lfanew + 0x18].try_into().unwrap()) as u32;
    let optional = lfanew + 0x18;
    if bytes.len() < optional + 0x40 {
        return Err("short optional header".into());
    }
    let magic = u16::from_le_bytes(bytes[optional..optional + 2].try_into().unwrap());
    if magic != 0x10B && magic != 0x20B {
        return Err(format!("unknown optional header magic {magic:#x}"));
    }
    let subsystem = u16::from_le_bytes(bytes[optional + 0x44..optional + 0x46].try_into().unwrap());
    Ok((subsystem as u32, characteristics))
}
