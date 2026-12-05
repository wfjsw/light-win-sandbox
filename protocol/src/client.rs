//! Worker-side channel over the shared-memory transport.
//!
//! The broker maps the section and both events into the worker and points the
//! injected entry point at them, so there is no name to look up and nothing to
//! connect to: the handles in the init block are already the channel.
//!
//! Failure model: the channel is *advisory*. If the broker dies, or a call
//! cannot be encoded, the caller falls through to the real API — the lowbox token
//! then decides on its own. Only two states are latched: `DEAD` (transport gone)
//! and nothing else, because a caller that retries must see the same answer.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::transport::{Endpoint, InitBlock};
use crate::{Frame, Kind, Writer};

type HANDLE = *mut c_void;

static CHANNEL: OnceLock<Channel> = OnceLock::new();
static COUNTER: AtomicU64 = AtomicU64::new(1);
static LOCK: Mutex<()> = Mutex::new(());
/// Set once the broker is known to be gone. Every stub checks `connected()` and
/// calls the real API from then on: a dead supervisor must degrade the sandbox
/// to "the lowbox token decides", not hang the worker.
static DEAD: AtomicBool = AtomicBool::new(false);
/// Set from the init block: the socket stubs are armed (`--net`).
static NET: AtomicBool = AtomicBool::new(false);
static BROKER: AtomicUsize = AtomicUsize::new(0);
static STD: [AtomicUsize; 3] = [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)];

/// Upper bound on one reply. Reached only by a wedged (not dead) broker.
const CALL_TIMEOUT_MS: u32 = 120_000;

const PAGE_READWRITE: u32 = 0x0004;
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> u32;
    fn GetSystemTimeAsFileTime(out: *mut u64);
    fn GetCurrentThreadId() -> u32;
    fn WriteFile(h: HANDLE, buf: *const c_void, len: u32, wrote: *mut u32, ov: *mut c_void) -> i32;
    fn CreateFileW(path: *const u16, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: HANDLE) -> HANDLE;
}

#[link(name = "ntdll")]
extern "system" {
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
}

struct Channel {
    ep: Endpoint,
    session: u64,
}

/// Usable channel right now. `false` also after the broker died, which is what
/// makes every stub a passthrough from that point on.
pub fn connected() -> bool {
    CHANNEL.get().is_some() && !DEAD.load(Ordering::SeqCst)
}

/// Socket gating is armed. A dead broker falls back to the real API, like the
/// file stubs.
pub fn net_gated() -> bool {
    NET.load(Ordering::Relaxed) && !DEAD.load(Ordering::Relaxed)
}

/// Latched once a round trip failed with `BROKER_DEAD` (or a frame the channel
/// cannot carry). This is the *only* place the latch is set, and `dead()` is the
/// hook-in point: the hook's `note_dead` reads it right after a failed call and
/// writes `broker dead` to the hook log once, so a passthrough worker says why.
pub fn dead() -> bool {
    DEAD.load(Ordering::SeqCst)
}

fn short_fail<T>(r: Result<T, String>) -> Result<T, String> {
    match r {
        Ok(v) => Ok(v),
        Err(e) => {
            if e == crate::BROKER_DEAD || e.contains("slot overrun") || e.contains("too big") {
                DEAD.store(true, Ordering::SeqCst);
            }
            Err(e)
        }
    }
}

/// Called from the hook's injected entry point with the block the broker wrote.
pub fn attach(init: *const InitBlock) -> Result<(), String> {
    let raw = init as *mut InitBlock;
    let init = unsafe { &*init };
    NET.store(init.flags & crate::transport::INIT_NET != 0, Ordering::Relaxed);
    dbg(&format!("flags={:x} net={}", init.flags, net_gated()), Kind::Hello);
    let mut size = crate::transport::SIZE;
    let mut base: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        NtMapViewOfSection(
            init.section as usize as *mut c_void,
            GetCurrentProcess(),
            &mut base,
            0,
            0,
            std::ptr::null_mut(),
            &mut size,
            2,
            0,
            PAGE_READWRITE,
        )
    };
    if status < 0 || base.is_null() {
        return Err(format!("map: 0x{status:08x}"));
    }
    let ep = Endpoint::new(
        base,
        init.ev_in as usize as *mut c_void,
        init.ev_out as usize as *mut c_void,
        true,
        init.broker as usize as *mut c_void,
    );
    if !ep.magic_ok() {
        return Err("magic".into());
    }
    unsafe { std::ptr::addr_of_mut!((*raw).hook_base).write_volatile(base as usize as u64) };
    BROKER.store(init.broker as usize, Ordering::Relaxed);
    STD[0].store(init.std_in as usize, Ordering::Relaxed);
    STD[1].store(init.std_out as usize, Ordering::Relaxed);
    STD[2].store(init.std_err as usize, Ordering::Relaxed);
    let sec_nonce = ep.nonce();
    let w2b_before = ep.heads().1;
    CHANNEL.set(Channel { ep, session: 0 }).map_err(|_| "already attached".to_string())?;
    // Tracer sink, opened right after the channel exists so a relayed open cannot recurse
    // into `call` while `LOCK` is held.
    if let Ok(path) = std::env::var(crate::ENV_HIT_LOG) {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe {
            CreateFileW(wide.as_ptr(), 0x0000_0004 /*FILE_APPEND_DATA*/, 3, std::ptr::null_mut(), 4 /*OPEN_ALWAYS*/, 0x80, std::ptr::null_mut())
        };
        if !h.is_null() && h as isize != -1 {
            DBG_H.store(h as usize, Ordering::Relaxed);
        }
    }
    dbg(&format!("attached sec={:x} base={:x} nonce=0x{sec_nonce:x} w2b={w2b_before}", init.section as usize, base as usize), Kind::Hello);

    let pid = unsafe { GetCurrentProcessId() };
    let mut ft: u64 = 0;
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    let nonce = ft ^ ((pid as u64) << 32);
    let reply = short_fail(call(Kind::Hello, |w| {
        w.u32(pid).u64(nonce);
    }))?;
    let ack = crate::HelloAck::decode(&reply.payload).ok_or("short HELLO/ACK")?;
    if ack.nonce != nonce {
        return Err("nonce".into());
    }
    Ok(())
}

static DBG_H: AtomicUsize = AtomicUsize::new(0);

/// Tracer that never opens a file on the hot path: the handle is opened once at
/// the end of `attach`, so no recursive CreateFile relay can re-enter `call`.
fn dbg(tag: &str, kind: Kind) {
    let h = DBG_H.load(Ordering::Relaxed) as *mut c_void;
    if h.is_null() {
        return;
    }
    let tid = unsafe { GetCurrentThreadId() };
    let line = format!("{} {tid} CALL {tag} k={kind:?} lk={}\n", unsafe { GetCurrentProcessId() }, LOCK.try_lock().is_err());
    let mut wrote = 0u32;
    unsafe {
        WriteFile(h, line.as_ptr() as *const c_void, line.len() as u32, &mut wrote, std::ptr::null_mut())
    };
}

/// Releases the cross-module channel lock on every path out of a request.
struct ChanLock<'a>(&'a Endpoint);
impl Drop for ChanLock<'_> {
    fn drop(&mut self) {
        self.0.unlock_channel();
    }
}

impl Channel {
    fn call(&self, kind: Kind, session: u64, build: impl FnOnce(&mut Writer)) -> Result<Frame, String> {
        dbg("pre-lock", kind);
        let _guard = LOCK.lock().map_err(|_| "lock poisoned".to_string())?;
        dbg("locked", kind);
        self.ep.lock_channel();
        let _chan = ChanLock(&self.ep);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut w = Writer::new();
        build(&mut w);
        let frame = Frame { kind, session, req_id: id, payload: w.finish() };
        let bytes = crate::encode_frame(&frame).map_err(|e| e.to_string())?;
        dbg(&format!("pre-send id={id} st={:?}", self.ep.debug_state()), kind);
        self.ep.send(&bytes)?;
        dbg("sent", kind);
        dbg(&format!("post h={:?}", self.ep.heads()), kind);
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        loop {
            // Bounded, but generously: a legitimate call can wait a long time (a
            // cold loader, a broker doing a slow open), so this is not a
            // performance knob. `recv_timeout` checks the peer every 100 ms, so a
            // *dead* broker is still noticed immediately; the deadline only
            // matters for a broker that is alive and wedged (it used to block this
            // thread forever with no way out).
            self.ep.recv_timeout(&mut buf, CALL_TIMEOUT_MS).map_err(|e| {
                if e == "timeout" {
                    // Latch it: every later call then falls through to the real
                    // API instead of collecting another 2 minutes each.
                    DEAD.store(true, Ordering::SeqCst);
                    format!("{CALL_TIMEOUT_MS} ms without a reply")
                } else {
                    e
                }
            })?;
            let reply = crate::decode_frame(&buf)
                .map_err(|e| format!("{e} (frame {} bytes)", buf.len()))?;
            // Correlation by req_id keeps a late reply from being taken for the
            // answer to the next request; a desync here deadlocks.
            if reply.req_id == id {
                return Ok(reply);
            }
        }
    }


/// Send without waiting: the broker consumes `Armed` in its own accept loop
    /// and answers nothing, so waiting would hold `LOCK` forever.
    fn post(&self, kind: Kind, session: u64, build: impl FnOnce(&mut Writer)) -> Result<(), String> {
        let _guard = LOCK.lock().map_err(|_| "lock poisoned".to_string())?;
        self.ep.lock_channel();
        let _chan = ChanLock(&self.ep);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut w = Writer::new();
        build(&mut w);
        let bytes = crate::encode_frame(&Frame { kind, session, req_id: id, payload: w.finish() })
            .map_err(|e| e.to_string())?;
        self.ep.send(&bytes)
    }
}

pub fn call(kind: Kind, build: impl FnOnce(&mut Writer)) -> Result<Frame, String> {
    let ch = CHANNEL.get().ok_or("not connected")?;
    short_fail(ch.call(kind, ch.session, build))
}

/// Tell the broker the detours are live and the worker may be released.
pub fn armed() -> Result<(), String> {
    let ch = CHANNEL.get().ok_or("not connected")?;
    ch.ep.set_armed();
    ch.post(Kind::Armed, 0, |_| {})
}

pub fn open_process(target_pid: u32, desired_access: u32) -> Result<crate::OpenProcessRep, String> {
    let reply = call(Kind::OpenProcess, |w| {
        w.u32(target_pid).u32(desired_access);
    })?;
    crate::OpenProcessRep::decode(&reply.payload).ok_or_else(|| "short OPEN reply".to_string())
}

pub fn adopt(pid: u32) -> Result<crate::AdoptRep, String> {
    adopt_as(pid, 0)
}

/// `native` = 1 for a child created by NtCreateProcessEx (image section, no
/// loader yet). See DESIGN §7.2.
pub fn adopt_as(pid: u32, native: u8) -> Result<crate::AdoptRep, String> {
    let reply = call(Kind::Adopt, |w| {
        w.u32(pid).u32(native as u32);
    })?;
    crate::AdoptRep::decode(&reply.payload).ok_or_else(|| "short ADOPT reply".to_string())
}

/// Re-resolve a handle out of this process's own table.
pub fn probe_handle(raw: u64) -> Result<crate::HandleProbeRep, String> {
    let reply = call(Kind::HandleProbe, |w| {
        w.u64(raw);
    })?;
    crate::HandleProbeRep::decode(&reply.payload).ok_or_else(|| "short PROBE reply".to_string())
}

/// Ask for a network verdict. `Err` means the channel is unusable; the caller
/// then decides fail-closed.
pub fn net(kind: u32, value: &str, port: u16) -> Result<crate::NetRep, String> {
    let reply = call(Kind::Net, |w| {
        w.u32(kind).u32(port as u32).str(value);
    })?;
    crate::NetRep::decode(&reply.payload).ok_or_else(|| "short NET reply".to_string())
}

pub fn open_object(req: &crate::ObjectOpenReq) -> Result<crate::ObjectOpenRep, String> {
    let body = req.encode();
    let reply = call(Kind::ObjectOpen, |w| {
        w.bytes(&body);
    })?;
    crate::ObjectOpenRep::decode(&reply.payload).ok_or_else(|| "short OPEN_OBJECT reply".to_string())
}


/// Ask the broker to perform `NtCreateProcessEx` from this image section.
pub fn process_from_section(req: &crate::ProcessFromSectionReq) -> Result<crate::ProcessFromSectionRep, String> {
    let body = req.encode();
    let reply = call(Kind::ProcessFromSection, |w| {
        w.bytes(&body);
    })?;
    crate::ProcessFromSectionRep::decode(&reply.payload)
        .ok_or_else(|| "short PROCESS_FROM_SECTION reply".to_string())
}
pub fn bye() -> Result<(), String> {
    CHANNEL.get().ok_or("not connected")?.post(Kind::Bye, 0, |_| {})
}

/// Retained for the dead relay path in `stub_fork`: the helper crate is gone but
/// `stub_fork` still compiles against these names.
pub fn prepare(_req: &crate::PrepareReq) -> Result<crate::PrepareRep, String> {
    Err("relay path retired".into())
}

pub fn await_report(_job: u64) -> Result<crate::AwaitRep, String> {
    Err("relay path retired".into())
}

pub fn connect() -> Result<(), String> {
    Err("use attach()".into())
}

/// The broker process handle (SYNCHRONIZE | PROCESS_CREATE_PROCESS), duplicated
/// into this process. Used as `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` so children
/// are created by the broker instead of by the worker.
pub fn broker_handle() -> *mut c_void {
    BROKER.load(Ordering::Relaxed) as *mut c_void
}

/// The broker's own std handles (in, out, err) as planted in the init block. They
/// are what a reparented child can actually inherit; `0` means the broker could
/// not name its own handle and the caller's value is kept.
pub fn broker_std() -> [*mut c_void; 3] {
    [
        STD[0].load(Ordering::Relaxed) as *mut c_void,
        STD[1].load(Ordering::Relaxed) as *mut c_void,
        STD[2].load(Ordering::Relaxed) as *mut c_void,
    ]
}
