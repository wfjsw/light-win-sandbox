//! Broker side of the session pipe: one instance per worker, armed before the
//! worker is resumed, handshake-gated, then serving requests on its own thread.

use std::ffi::c_void;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use protocol::Kind;

use crate::policy::{
    STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS,
};

const STATUS_INVALID_IMAGE_FORMAT: i32 = 0xC000_007Bu32 as i32;
const STATUS_NOT_FOUND: i32 = 0xC000_0225u32 as i32;
use crate::spawn::HANDLE;
use crate::Shared;


const PROCESS_DUP_HANDLE: u32 = 0x0040;
const DUPLICATE_SAME_ACCESS: u32 = 0x2;
/// Both the hook handshake and the ARMED frame are bounded: an arm that never
/// lands must fail loudly instead of parking the session thread on an event.
const ARMED_TIMEOUT_MS: u32 = 15_000;

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: HANDLE) -> i32;
    fn GetCurrentThread() -> HANDLE;
    fn GetCurrentThreadId() -> u32;
    fn SetThreadPriority(h: HANDLE, prio: i32) -> i32;
    fn SetThreadAffinityMask(h: HANDLE, mask: usize) -> usize;
    fn GetProcessId(process: HANDLE) -> u32;
    fn GetExitCodeProcess(h: HANDLE, code: *mut u32) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn WriteProcessMemory(process: HANDLE, at: *mut c_void, from: *const c_void, len: usize, wrote: *mut usize) -> i32;
    fn AssignProcessToJobObject(job: HANDLE, process: HANDLE) -> i32;
    fn DuplicateHandle(
        source_process: HANDLE,
        source: HANDLE,
        target_process: HANDLE,
        target: *mut HANDLE,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
}

/// Access the broker needs on a child it is going to arm; the caller's own
/// `desired_access` is added to it and only that part is handed back.
const CHILD_ACCESS: u32 = 0x0002 /*CREATE_THREAD*/ | 0x0008 /*VM_OPERATION*/ | 0x0020 /*VM_WRITE*/
    | 0x0010 /*VM_READ*/ | 0x0100 /*SET_QUOTA*/ | 0x0001 /*TERMINATE*/
    | 0x0400 /*QUERY_INFORMATION*/
    // This handle doubles as the `DuplicateHandle` *target* for every OPEN the
    // child forwards; without DUP_HANDLE each of those answers ACCESS_DENIED.
    | 0x0040 /*DUP_HANDLE*/;

/// Close every handle a brokered create duplicated for itself.
fn release(owned: &mut Vec<HANDLE>) {
    for h in owned.drain(..) {
        unsafe { crate::objects::NtClose(h) };
    }
}

/// One armed pipe. `bind` must be called once the worker exists, `abandon`
/// when creation failed and nothing will ever connect.
pub struct Pending {
    /// Child came from NtCreateProcessEx: no thread, no loader — armed by the
    /// loader during its own initialisation instead of by a remote thread.
    pub native: bool,
    image: usize,
    dll: String,
    dll32: String,
    rules: String,
    net: crate::NetMode,
    bind: mpsc::Sender<(u32, usize, crate::shm::Chan, bool)>,
    armed: mpsc::Receiver<bool>,
    /// Staged early module, empty when not built.
    early: String,
    join: Option<thread::JoinHandle<()>>,
    /// Set by `bind` when the arm path had to resume the worker's main thread
    /// itself (WOW64, or a late x64 remote arm). The caller must not resume again.
    main_resumed: bool,
}

impl Pending {
    /// Builds the channel and starts the hook plumbing in `process`, which must
    /// still be suspended. The session thread takes over from here.
    ///
    /// A WOW64 child is resumed *by* the arm (its loader has to walk the patched
    /// import entry); whether that happened is available afterwards through
    /// `main_resumed`.
    pub fn bind(&mut self, pid: u32, process: HANDLE) -> Result<(), String> {
        // Width first: a 32-bit child cannot take the x64 hook at all, so a missing
        // 32-bit DLL is a hard error instead of a silent fallback (the x64 Detours
        // then only fails later with ERROR_INVALID_HANDLE and the reason is lost).
        // Checked before the channel so nothing has to be torn down again.
        let is32 = crate::spawn::child_is_32bit(process);
        if is32 && self.dll32.is_empty() {
            return Err("32-bit hook missing: sbbroker_hook32.dll".into());
        }
        let chan = crate::shm::build(process, &self.rules, !self.native, self.net.hook())?;
        let early = self.early.clone();
        // Fatal, not `unwrap_or(0)`: the patch below writes into the image.
        let image = if self.image != 0 { self.image } else { crate::spawn::image_base_checked(process)? };
        let dll = if is32 { &self.dll32 } else { &self.dll };
        // The session takes the channel first, so a worker that arms inside its own
        // loader can complete the handshake while the loader is still blocked;
        // nothing has to be resumed early for it.
        let remote = chan.remote;
        // Plant the block address as a Detours payload *before* the child can run a
        // single instruction: the hook's DllMain then boots inline on the thread that
        // holds the loader lock, instead of waiting for a bootstrap thread that
        // cannot start while that lock is held (the whole i686 `armed timeout`
        // problem). Best effort — without a payload the hook falls back to the remote
        // SbxInit thread, which is what this path did exclusively before.
        crate::shm::plant_payload(process, remote);
        // Before anything can run: patch the child's ntdll file stubs so even the
        // loader's own static import closure goes through the broker. Best effort —
        // without it the injected hook still arms from the loader as before.
        if !is32 && !early.is_empty() && std::env::var_os("SBX_NOEARLY").is_none() {
            match crate::early::install(process, &early, remote) {
                Ok((base, logfn)) => {
                    eprintln!("[early] module at 0x{base:x} for pid {pid}");
                    let at = (remote + std::mem::offset_of!(protocol::transport::InitBlock, early))
                        as *mut c_void;
                    let v = logfn as u64;
                    let mut wrote = 0usize;
                    unsafe {
                        WriteProcessMemory(
                            process,
                            at,
                            &v as *const u64 as *const c_void,
                            8,
                            &mut wrote,
                        );
                    }
                }
                Err(e) => eprintln!("[early] pid {pid}: {e} (hook DLL route only)"),
            }
        }
        self.bind.send((pid, process as usize, chan, self.native)).map_err(|_| "session gone".to_string())?;
        if self.native {
            // kernelbase would create this directory itself; the gate creates it
            // on demand instead (`objects::open_dir`), so nothing is pre-made and
            // no handle has to be leaked here.
            crate::shm::start_native(remote, process, dll, image)
        } else {
            self.main_resumed = crate::shm::start(remote, process, dll, image)?;
            Ok(())
        }
    }

    /// Whether `bind` already resumed the worker's main thread.
    pub fn main_resumed(&self) -> bool {
        self.main_resumed
    }

    /// Blocks until the session thread has seen the worker's ARMED frame (or the
    /// handshake failed). The worker's main thread must stay suspended until then,
    /// otherwise cmd.exe executes before the detours exist.
    pub fn wait_armed(&mut self, ms: u64) -> bool {
        matches!(self.armed.recv_timeout(Duration::from_millis(ms)), Ok(true))
    }

    pub fn abandon(mut self) {
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }

    /// Hand the session thread over to nobody: the request ends before the thread
    /// does. Dropping the `JoinHandle` detaches it; the channel it owns is closed
    /// by the thread's own `Drop`, and `mem::forget(self)` would have leaked the
    /// rest of the struct instead.
    pub fn detach(&mut self) {
        self.join.take();
    }
}

/// `addrinfo` layout, shared by the resolver below.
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

/// IPv4 addresses for `host`, resolved with the broker's own token. The worker's
/// resolver can be denied inside the sandbox; the kernel needs addresses anyway.
fn resolve(host: &str) -> Vec<String> {
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(v: u16, data: *mut c_void) -> i32;
        fn GetAddrInfoW(node: *const u16, service: *const u16, hints: *const c_void, out: *mut *mut AddrInfo) -> i32;
        fn FreeAddrInfoW(p: *mut AddrInfo);
    }
    static START: std::sync::Once = std::sync::Once::new();
    START.call_once(|| unsafe {
        let mut d = [0u8; 512];
        WSAStartup(0x0202, d.as_mut_ptr() as *mut c_void);
    });
    let mut out: Vec<String> = Vec::new();
    let name: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
    let mut res: *mut AddrInfo = std::ptr::null_mut();
    let rc = unsafe { GetAddrInfoW(name.as_ptr(), std::ptr::null(), std::ptr::null(), &mut res) };
    if rc != 0 || res.is_null() {
        return out;
    }
    let mut p = res;
    while !p.is_null() && out.len() < 16 {
        let a = unsafe { &*p };
        if a.family == 2 && !a.addr.is_null() {
            let mut o = [0u8; 4];
            unsafe { std::ptr::copy_nonoverlapping(a.addr.add(4), o.as_mut_ptr(), 4) };
            let ip = std::net::Ipv4Addr::from(o).to_string();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        p = a.next;
    }
    unsafe { FreeAddrInfoW(res) };
    out
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.join.is_some() {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }
}

/// Arms the pipe for worker `pid`. The name is derived from the broker's
/// prefix plus the worker pid, which is exactly what the injected hook derives
/// on its side — no name has to be passed into the child.
pub fn arm(shared: &Arc<Shared>, pid: u32) -> Result<Pending, String> {
    let _ = pid;
    let (tx, rx) = mpsc::channel::<(u32, usize, crate::shm::Chan, bool)>();
    let (armed_tx, armed_rx) = mpsc::channel::<bool>();
    let shared_clone = Arc::clone(shared);
    let join = thread::spawn(move || {
        session(&shared_clone, rx, armed_tx);
    });

    Ok(Pending { native: false, image: 0, dll: shared.dll.clone(), dll32: shared.dll32.clone(), early: shared.early.clone(), rules: shared.policy.lock().unwrap().rules.origin.clone(), net: shared.net, bind: tx, armed: armed_rx, join: Some(join), main_resumed: false })
}

fn exit_code(handle: HANDLE) -> u32 {
    let mut code = 0u32;
    unsafe { GetExitCodeProcess(handle, &mut code) };
    code
}

fn session(
    shared: &Arc<Shared>,
    bind: mpsc::Receiver<(u32, usize, crate::shm::Chan, bool)>,
    armed: mpsc::Sender<bool>,
) {  // The session thread answers every relayed call; at NORMAL it loses the wake
    // to whatever else the box runs. One step up is enough and stays polite
    // (measured by perfbench).
    unsafe { SetThreadPriority(GetCurrentThread(), 1 /*ABOVE_NORMAL*/) };
    // `SBX_AFF=<cpu>` pins the session thread for the affinity experiments.
    if let Ok(v) = std::env::var("SBX_AFF") {
        if let Ok(cpu) = v.parse::<usize>() {
            unsafe { SetThreadAffinityMask(GetCurrentThread(), 1usize << (cpu & 63)) };
        }
    }

    let (worker_pid, worker, chan, _native) = match bind.recv_timeout(Duration::from_secs(15)) {
        Ok((pid, addr, chan, native)) => (pid, addr as HANDLE, chan, native),
        
        Err(_) => {
            shared.log("[s] worker never bound");
            return;
        }
    };

    shared.seq.fetch_add(1, Ordering::SeqCst);
    let worker32 = crate::spawn::child_is_32bit(worker);
    let mut session = Session {
        shared,
        chan,
        worker,
        worker_pid,
        worker32,
    };

    match session.handshake(ARMED_TIMEOUT_MS) {
        Ok(()) => shared.log(&format!("[s] worker {worker_pid} attached")),
        Err(e) => {
            let _ = armed.send(false);
            shared.log(&format!("[s] worker {worker_pid} handshake: {e}"));
            shared.log(&format!("[s] worker {worker_pid} exit=0x{:08x}", exit_code(worker)));
            shared.policy.lock().unwrap().remove_worker(worker_pid);
            unsafe { CloseHandle(worker) };
            return;
        }
    }

    // ARMED has to be waited for in *both* cases, not only for a native child:
    // whether the worker's main thread is still suspended at this point is exactly
    // what the arm decides (a WOW64 child is resumed by it and its loader does the
    // arming), so "the main thread is suspended, hence nothing can happen" is not
    // true for every width. Without the bound, a hook that never arms leaves this
    // thread waiting on an event no one will signal.
    //
    // The early module relays the hook DLL's own bootstrap loads in this window, so
    // an ObjectOpen can arrive before ARMED; serve it rather than call it a
    // mismatch.
    let started = std::time::Instant::now();
    let armed_ok = loop {
        let frame = match session.read_within(200) {
            Ok(f) => f,
            Err(e) => {
                if started.elapsed().as_millis() < ARMED_TIMEOUT_MS as u128 {
                    continue;
                }
                eprintln!("[main] armed read err: {e}");
                shared.log(&format!(
                    "[s] worker {worker_pid} not ARMED after {} ms: {e}",
                    ARMED_TIMEOUT_MS
                ));
                break false;
            }
        };
        if frame.kind == Kind::Armed {
            break true;
        }
        match session.serve_one(frame) {
            Ok(true) => {}
            Ok(false) => break false,
            Err(e) => {
                eprintln!("[main] armed serve err: {e}");
                shared.log(&format!("[s] worker {worker_pid} serve before ARMED: {e}"));
                break false;
            }
        }
    };
    eprintln!("[main] session armed_ok={armed_ok}");
    let _ = armed.send(armed_ok);

    if armed_ok {
        // GUI: the desktop exists before the worker; what is left here is the
        // switch and the broker's window into it. `FindWindow` searches the
        // calling thread's desktop, so the posting thread binds once and keeps
        // the binding - a thread can change desktops exactly once.
        let desk = *shared.desktop.lock().unwrap();
        if let Some(desk) = desk {
            if shared.show {
                // A killed run leaves the session on a desktop whose object only
                // our stale handle keeps alive; switching back there shows a dead
                // screen. Treat an `sbx-*` input as stale and use `Default`.
                let mut prev = crate::gui::input();
                if let Some(h) = prev {
                    if crate::gui::name_of(h).map(|n| n.starts_with("sbx-")).unwrap_or(false) {
                        crate::gui::close(h);
                        prev = None;
                    }
                }
                match prev.or_else(|| crate::gui::open_by_name("Default")) {
                    Some(prev) => {
                        *shared.switch_back.lock().unwrap() = Some(prev);
                        match crate::gui::switch_to(desk) {
                            Ok(()) => shared.log("[gui] switched to the private desktop"),
                            Err(e) => shared.log(&format!("[gui] {e}")),
                        }
                    }
                    None => shared.log("[gui] no input desktop to switch from"),
                }
            }
            if shared.clip || shared.post_class.is_some() {
                shared.clip_run.store(true, Ordering::SeqCst);
            }
            if shared.clip {
                // Worker side of the clipboard relay: it has to live on the
                // worker desktop, because the station clipboard is per desktop.
                // 150 ms is the clipboard's own pace; value dedupe kills the echo.
                let shared = Arc::clone(shared);
                let desk = desk as usize;
                std::thread::spawn(move || {
                    let desk = desk as *mut std::ffi::c_void;
                    if !crate::gui::bind(desk) {
                        shared.log("[gui] clip thread could not bind the desktop");
                        return;
                    }
                    let mut last = String::new();
                    while shared.clip_run.load(Ordering::SeqCst) {
                        if let Some(t) = shared.clip_to_worker.lock().unwrap().take() {
                            if t != last && crate::gui::clip_set(&t) {
                                shared.log(&format!("[gui] clip user->worker {} bytes", t.len()));
                                last = t;
                            }
                        }
                        if let Some(t) = crate::gui::clip_text() {
                            if t != last {
                                *shared.clip_from_worker.lock().unwrap() = Some(t.clone());
                                shared.log(&format!("[gui] clip worker->user {} bytes", t.len()));
                                last = t;
                            }
                        }
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                });
            }
            if let Some(class) = shared.post_class.clone() {
                let shared = Arc::clone(shared);
                let desk = desk as usize;
                std::thread::spawn(move || {
                    let win = crate::gui::post_when_found(desk as *mut std::ffi::c_void, &class, 10_000);
                    match win {
                        Some(w) => shared.log(&format!("[gui] posted WM_POSTED to {w:p}")),
                        None => shared.log(&format!("[gui] no window of class {class}")),
                    }
                });
            }
        }
    }

    let result = session.serve();
    if let Err(e) = result {
        shared.log(&format!("[s] worker {worker_pid} closed: {e}"));
        shared.log(&format!("[s] worker {worker_pid} exit=0x{:08x}", exit_code(worker)));
    }

    shared.policy.lock().unwrap().remove_worker(worker_pid);
    unsafe {


        CloseHandle(worker);
    }
}

/// Admission of one adopted pid, released again unless the request made it all
/// the way (ceiling slot plus tree membership).
struct WorkerSlot<'a> {
    shared: &'a Arc<Shared>,
    pid: u32,
    keep: bool,
}

impl Drop for WorkerSlot<'_> {
    fn drop(&mut self) {
        if !self.keep {
            self.shared.policy.lock().unwrap().remove_worker(self.pid);
        }
    }
}

struct Session<'a> {
    shared: &'a Arc<Shared>,
    chan: crate::shm::Chan,
    worker: HANDLE,
    worker_pid: u32,
    /// Pointer width of the worker; a 32-bit peer sends 32-bit handle values,
    /// which are canonicalised in `dup_from_worker`.
    worker32: bool,
}

impl<'a> Session<'a> {
    /// Next frame from the worker. The endpoint owns the wait; decoding is the
    /// same validator the pipe used, so a torn slot cannot desync the session.
    fn read(&mut self) -> Result<protocol::Frame, String> {
        self.read_within(0)
    }

    /// `read` with a deadline in milliseconds (0 = wait forever). A native child
    /// that never starts a thread would otherwise pin this thread forever.
    fn read_within(&mut self, ms: u32) -> Result<protocol::Frame, String> {
        loop {
            let mut buf = Vec::new();
            self.shared.log(&format!("[q] w={} st={:?}", self.worker_pid, self.chan.ep.debug_state()));
            self.chan.ep.recv_timeout(&mut buf, ms).map_err(|e| {
                // On the broker side the peer is the worker, so the shared
                // "peer dead" text reads as the worker having left.
                if e == protocol::BROKER_DEAD {
                    "worker gone".to_string()
                } else {
                    e
                }
            })?;
            match protocol::decode_frame(&buf) {
                Ok(frame) => return Ok(frame),
                Err(e) => self.shared.log(&format!("[s] bad frame: {e}")),
            }
        }
    }

    fn write(&mut self, frame: &protocol::Frame) -> std::io::Result<()> {
        let bytes = protocol::encode_frame(frame)?;
        let _ = self.chan.ep.send(&bytes);
        Ok(())
    }

    /// First frame. There is no key exchange to do: **the section handle is the
    /// capability** — it was duplicated into exactly one process, so a peer that
    /// holds it is the worker this session was armed for. The frame therefore only
    /// has to be well-formed and to name that process; the pid catches a session
    /// and a worker that were mixed up, which the handle alone cannot express.
    ///
    /// The nonce is the *worker's* (time-seeded there): echoing it back is what
    /// lets the worker reject an ack that belongs to another session. The broker's
    /// own random nonce that used to sit here was never sent anywhere.
    fn handshake(&mut self, ms: u32) -> Result<(), String> {
        // The early hooks relay while the loader is still running, i.e. before the
        // hook DLL exists and can say HELLO. Those frames are served here with the
        // same dispatch the loop later uses; the section handle already proves the
        // peer, so nothing is trusted less.
        let frame = loop {
            let frame = self.read_within(ms).map_err(|e| e.to_string())?;
            if frame.kind == Kind::ObjectOpen {
                self.shared.log(&format!(
                    "[r] <- ObjectOpen {} w={} (pre-hello)",
                    frame.req_id, self.worker_pid
                ));
                let req = protocol::ObjectOpenReq::decode(&frame.payload).ok_or("short OPEN_OBJECT")?;
                let payload = self.object_open(&req)?;
                self.write(&protocol::Frame {
                    kind: Kind::ObjectOpenReply,
                    session: 0,
                    req_id: frame.req_id,
                    payload,
                })
                .map_err(|e| e.to_string())?;
                continue;
            }
            break frame;
        };
        if frame.kind != Kind::Hello {
            return Err(format!("first frame is {:?}, expected HELLO", frame.kind));
        }
        let hello = protocol::Hello::decode(&frame.payload).ok_or("short HELLO")?;
        if hello.pid != self.worker_pid {
            return Err(format!("pid mismatch: hello={} expected={}", hello.pid, self.worker_pid));
        }
        // Echo the worker's req_id: the worker matches replies by it and would
        // otherwise keep reading (or desync on the next call).
        self.write(&protocol::Frame {
            kind: Kind::HelloAck,
            session: 0,
            req_id: frame.req_id,
            payload: protocol::HelloAck { nonce: hello.nonce, worker_pid: self.worker_pid }.encode(),
        })
        .map_err(|e| e.to_string())
    }


    /// Request kind -> reply kind. `None` for frames that are not answered.
    fn reply_kind(kind: Kind) -> Option<Kind> {
        Some(match kind {
            Kind::OpenProcess => Kind::OpenProcessReply,
            Kind::Fork => Kind::ForkReply,
            Kind::Adopt => Kind::AdoptReply,
            Kind::Prepare => Kind::PrepareReply,
            Kind::HelperPickup => Kind::HelperPickupReply,
            Kind::HelperReport => Kind::HelperReportReply,
            Kind::Await => Kind::AwaitReply,
            Kind::HandleProbe => Kind::HandleProbeReply,
            Kind::ObjectOpen => Kind::ObjectOpenReply,
            Kind::ProcessFromSection => Kind::ProcessFromSectionReply,
            Kind::Net => Kind::NetReply,
            _ => return None,
        })
    }

    /// Network verdict. A socket has no handle, so the policy answer is the
    /// whole reply; an unknown subject kind denies.
    fn net(&mut self, req: &protocol::NetReq) -> Result<Vec<u8>, String> {
        let kind = match req.kind {
            protocol::OPEN_NET_NAME => "name",
            protocol::OPEN_NET_ADDR => "addr",
            _ => {
                self.shared.log(&format!("[n] DENY (bad kind {}) {:?}", req.kind, req.value));
                return Ok(protocol::NetRep { action: protocol::ACT_DENY, port: 0, addrs: String::new() }.encode());
            }
        };
        let (action, port) = self
            .shared
            .policy
            .lock()
            .unwrap()
            .decide_net(req.kind, &req.value, req.port as u16);
        // `pass` cannot widen a socket; it is only another "yes".
        let allow = !matches!(action, crate::rules::Action::Deny);
        let action = if allow { protocol::ACT_ALLOW } else { protocol::ACT_DENY };
        // Kernel side: an allowed *name* has no WFP form of its own, so its
        // addresses are admitted explicitly and handed back for the hook.
        let mut addrs = Vec::new();
        if allow && req.kind == protocol::OPEN_NET_NAME && self.shared.net.wfp() {
            addrs = resolve(&req.value);
            if !addrs.is_empty() {
                if let Some(gate) = self.shared.wfp.lock().unwrap().as_ref() {
                    gate.allow_addrs(&addrs, req.port as u16);
                }
            }
        }
        self.shared.log(&format!(
            "[n] {} {kind} {:?}:{}",
            if allow { "allow" } else { "DENY" },
            req.value,
            req.port
        ));
        Ok(protocol::NetRep { action, port: port as u32, addrs: addrs.join("\n") }.encode())
    }

    /// The failure answer for a frame this server could not serve (garbled body,
    /// handler error). Every reply kind has a decodable "nothing happened" shape.
    fn failure_body(kind: Kind) -> Option<Vec<u8>> {
        const ST: i32 = crate::policy::STATUS_INVALID_PARAMETER;
        Some(match kind {
            Kind::OpenProcess => protocol::OpenProcessRep { ntstatus: ST, handle: 0 }.encode(),
            Kind::Fork => protocol::ForkRep {
                ntstatus: ST, pid: 0, tid: 0, image: 0, peb: 0, params: 0, process: 0, thread: 0,
            }
            .encode(),
            Kind::Adopt => protocol::AdoptRep { ntstatus: ST }.encode(),
            Kind::Prepare => protocol::PrepareRep {
                ntstatus: ST, job: 0, helper: String::new(), subsystem: 0, characteristics: 0,
            }
            .encode(),
            Kind::HelperPickup => protocol::HelperPickupRep {
                ntstatus: ST,
                image: String::new(),
                cmd: String::new(),
                cwd: String::new(),
                env: String::new(),
                pipe_base: String::new(),
                hook: String::new(),
                resume: false,
                subsystem: 0,
                characteristics: 0,
            }
            .encode(),
            Kind::HelperReport => protocol::HelperReportRep { ntstatus: ST, process: 0, thread: 0 }.encode(),
            Kind::Await => protocol::AwaitRep { ntstatus: ST, process: 0, thread: 0 }.encode(),
            Kind::HandleProbe => {
                protocol::HandleProbeRep { ntstatus: ST, kind: protocol::OBJ_OTHER, name: String::new() }.encode()
            }
            Kind::ObjectOpen => protocol::ObjectOpenRep {
                ntstatus: ST,
                action: protocol::ACT_DENY,
                handle: 0,
                information: 0,
                data: Vec::new(),
            }
            .encode(),
            Kind::ProcessFromSection => protocol::ProcessFromSectionRep {
                ntstatus: ST,
                action: protocol::ACT_DENY,
                process: 0,
                pid: 0,
            }
            .encode(),
            Kind::Net => protocol::NetRep { action: protocol::ACT_DENY, port: 0, addrs: String::new() }.encode(),
            _ => return None,
        })
    }

    /// One request -> (reply kind, body). Errors are answered by `serve`.
    fn dispatch(&mut self, kind: Kind, payload: &[u8]) -> Result<(Kind, Vec<u8>), String> {
        Ok(match kind {
            Kind::OpenProcess => (
                Kind::OpenProcessReply,
                self.open_process(&protocol::OpenProcessReq::decode(payload).ok_or("short OPEN_PROCESS")?)?,
            ),
            Kind::Fork => (Kind::ForkReply, self.fork(&protocol::ForkReq::decode(payload).ok_or("short FORK")?)?),
            Kind::Adopt => (Kind::AdoptReply, self.adopt(&protocol::AdoptReq::decode(payload).ok_or("short ADOPT")?)?),
            Kind::Prepare => (
                Kind::PrepareReply,
                self.prepare(&protocol::PrepareReq::decode(payload).ok_or("short PREPARE")?)?,
            ),
            Kind::HelperPickup => (
                Kind::HelperPickupReply,
                self.helper_pickup(&protocol::HelperPickupReq::decode(payload).ok_or("short HELPER_PICKUP")?),
            ),
            Kind::HelperReport => (
                Kind::HelperReportReply,
                self.helper_report(&protocol::HelperReportReq::decode(payload).ok_or("short HELPER_REPORT")?)?,
            ),
            Kind::Await => (
                Kind::AwaitReply,
                self.await_job(&protocol::AwaitReq::decode(payload).ok_or("short AWAIT")?),
            ),
            Kind::HandleProbe => (
                Kind::HandleProbeReply,
                self.probe_handle(&protocol::HandleProbeReq::decode(payload).ok_or("short PROBE")?),
            ),
            Kind::ObjectOpen => (
                Kind::ObjectOpenReply,
                self.object_open(&protocol::ObjectOpenReq::decode(payload).ok_or("short OPEN_OBJECT")?)?,
            ),
            Kind::ProcessFromSection => (
                Kind::ProcessFromSectionReply,
                self.process_from_section(&protocol::ProcessFromSectionReq::decode(payload).ok_or("short CPEX")?)?,
            ),
            Kind::Net => (Kind::NetReply, self.net(&protocol::NetReq::decode(payload).ok_or("short NET")?)?),
            other => return Err(format!("unhandled kind {other:?}")),
        })
    }

    /// Serve one frame. `Ok(false)` when it was `Bye` (the session is over).
    ///
    /// Shared by the ARMED wait and the main loop: the early module keeps relaying
    /// the loader's own work while the hook is still bootstrapping, so *any*
    /// answered frame can arrive before ARMED — not only an open.
    fn serve_one(&mut self, frame: protocol::Frame) -> Result<bool, String> {
        self.shared.log(&format!(
            "[r] <- {:?} {} w={} h={}",
            frame.kind,
            frame.req_id,
            self.worker_pid,
            self.chan.ep.debug_state().4
        ));
        if frame.kind == Kind::Bye {
            return Ok(false);
        }
        // Echo the worker's id verbatim: the hook matches replies against the id it
        // generated and keeps reading otherwise. An offset scheme (`next_id`)
        // desynced every call and deadlocked the hook under `LOCK`.
        let reply_id = frame.req_id;
        // A handler error (a garbled body, a failed step) used to end the loop
        // silently. The broker process stayed alive, so the worker saw neither a
        // reply nor a dead peer and blocked forever. Answer the frame's own failure
        // shape instead and go on serving.
        let (kind, body) = match self.dispatch(frame.kind, &frame.payload) {
            Ok(v) => v,
            Err(e) => {
                self.shared.log(&format!("[s] {:?} failed: {e}", frame.kind));
                match (Self::reply_kind(frame.kind), Self::failure_body(frame.kind)) {
                    (Some(k), Some(b)) => (k, b),
                    _ => return Ok(true),
                }
            }
        };
        self.write(&protocol::Frame { kind, session: frame.session, req_id: reply_id, payload: body })
            .map_err(|e| e.to_string())?;
        self.shared.log(&format!("[w] -> {:?} {}", kind, reply_id));
        Ok(true)
    }

    fn serve(&mut self) -> Result<(), String> {
        loop {
            let frame = self.read().map_err(|e| e.to_string())?;
            if !self.serve_one(frame)? {
                return Ok(());
            }
        }
    }

    fn open_process(&mut self, req: &protocol::OpenProcessReq) -> Result<Vec<u8>, String> {
        let decided = self.shared.policy.lock().unwrap().decide(req.target_pid, req.desired_access);
        let granted = match decided {
            Ok(rights) => rights,
            Err(status) => {
                self.shared.log(&format!("[s] OpenProcess({}) denied", req.target_pid));
                return Ok(protocol::OpenProcessRep { ntstatus: status, handle: 0 }.encode());
            }
        };
        self.shared.log(&format!(
            "[s] OpenProcess({}) desired={:#x} granted={:#x}",
            req.target_pid, req.desired_access, granted
        ));

        unsafe {
            // `granted` is what the worker ends up holding. The handle we open
            // here additionally has to carry PROCESS_DUP_HANDLE: DuplicateHandle
            // checks it on the *source* handle, and a later caller asking for
            // QUERY_LIMITED alone would otherwise make every duplicate fail 5.
            //
            // Open point (1.5, deliberately unchanged): the *worker* receives a
            // handle with exactly `granted` — no PROCESS_DUP_HANDLE — so a worker
            // cannot use a brokered process handle as a source for its own
            // `DuplicateHandle`. Whether tree members should get DUP_HANDLE by
            // default is a product decision (`policy::tree_extra` carries it today,
            // CLAMP does not); nothing here depends on the answer.
            let source = OpenProcess(granted | 0x0040, 0, req.target_pid);
            if source.is_null() {
                let e = GetLastError();
                self.shared.log(&format!("[s] OpenProcess({}) failed: {e}", req.target_pid));
                return Ok(protocol::OpenProcessRep { ntstatus: STATUS_ACCESS_DENIED, handle: 0 }.encode());
            }
            let mut target: HANDLE = std::ptr::null_mut();
            // The source handle lives in *our* handle table, so the source
            // process is the broker itself — not the process it points at.
            if DuplicateHandle(GetCurrentProcess(), source, self.worker, &mut target, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
                let e = GetLastError();
                CloseHandle(source);
                self.shared.log(&format!("[s] DuplicateHandle: {e}"));
                return Ok(protocol::OpenProcessRep { ntstatus: STATUS_ACCESS_DENIED, handle: 0 }.encode());
            }
            CloseHandle(source);
            self.shared.log(&format!("[s] OpenProcess({}) granted {granted:#x}", req.target_pid));
            Ok(protocol::OpenProcessRep { ntstatus: STATUS_SUCCESS, handle: target as usize as u64 }.encode())
        }
    }

    /// Policy decision only. The child is created by the hook itself (so the
    /// kernel fills `PS_CREATE_INFO` and the attributes truthfully), then
    /// adopted here before it is allowed to run.
    fn fork(&mut self, req: &protocol::ForkReq) -> Result<Vec<u8>, String> {
        self.shared.log(&format!("[s] fork request app={:?} cmd={:?}", req.app, req.cmdline));
        let ntstatus = {
            let policy = self.shared.policy.lock().unwrap();
            if policy.can_spawn() {
                STATUS_SUCCESS
            } else {
                self.shared.log("[s] fork denied: worker ceiling");
                STATUS_ACCESS_DENIED
            }
        };
        Ok(protocol::ForkRep {
            ntstatus,
            pid: 0,
            tid: 0,
            image: 0,
            peb: 0,
            params: 0,
            process: 0,
            thread: 0,
        }
        .encode())
    }

    /// Takes over a child the hook has just created in suspended state: job
    /// assignment, its own pipe session and the hook DLL, then waits until the
    /// hook in the child reports ARMED. The hook resumes the child afterwards.
    fn adopt(&mut self, req: &protocol::AdoptReq) -> Result<Vec<u8>, String> {
        self.shared.log(&format!("[s] adopt pid {}", req.pid));
        // Admission and registration in one policy call: a `can_spawn()` here and
        // an `add_worker()` later would let two sessions both pass the ceiling.
        if !self.shared.policy.lock().unwrap().try_add_worker(req.pid) {
            self.shared.log("[s] adopt denied: worker ceiling");
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }
        // From here the pid occupies a slot, so every failure path below has to
        // give it back — the clamp escalation of `policy::decide` hangs off the
        // membership, and a leaked slot counts against the ceiling forever.
        self.shared.log("[s] adopt: slot taken");
        let mut slot = WorkerSlot { shared: self.shared, pid: req.pid, keep: false };

        let process = unsafe {
            OpenProcess(
                0x0002 /*CREATE_THREAD*/ | 0x0008 /*VM_OPERATION*/ | 0x0020 /*VM_WRITE*/
                    | 0x0010 /*VM_READ*/ | 0x0100 /*SET_QUOTA*/ | 0x0001 /*TERMINATE*/
                    | 0x0400 /*QUERY_INFORMATION*/
                    // This handle doubles as the DuplicateHandle *target* for
                    // every OPEN the child forwards; without DUP_HANDLE each of
                    // those answers ERROR_ACCESS_DENIED.
                    | 0x0040, /*DUP_HANDLE*/
                0,
                req.pid,
            )
        };
        if process.is_null() {
            let e = unsafe { GetLastError() };
            self.shared.log(&format!("[s] adopt OpenProcess({}): {e}", req.pid));
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }

        self.register_child(req.pid, process, req.native != 0, &mut slot)
    }
    /// Shared tail of `adopt` and `process_from_section`: the admission slot is
    /// taken and `process` is the child. Job assignment, the child's own session
    /// and the hook, then the arm wait. Native children are armed by `bind`
    /// (import patch + payload): they have no thread yet, so there is nothing to
    /// wait for — the caller starts the first thread only after the answer.
    fn register_child(
        &mut self,
        pid: u32,
        process: HANDLE,
        native: bool,
        slot: &mut WorkerSlot,
    ) -> Result<Vec<u8>, String> {
        // The request only names a pid; anybody could be on the other end. Refuse
        // a process that is not this worker's fresh child (see `adopted_ok`).
        if let Err(e) = crate::spawn::adopted_ok(process, self.worker_pid, unsafe { GetCurrentProcessId() }) {
            self.shared.log(&format!("[s] adopt pid {} refused: {e}", pid));
            unsafe {
                crate::spawn::terminate(process);
                CloseHandle(process);
            }
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }

        // Same relationship for adopted children: broker death closes the job
        // handle and the kernel takes the tree down with it.
        if unsafe { AssignProcessToJobObject(self.shared.job, process) } == 0 {
            let e = unsafe { GetLastError() };
            self.shared.log(&format!("[s] adopt job: {e}"));
        }

        self.shared.log("[s] adopt: process opened");
        let mut pending = match arm(self.shared, pid) {
            Ok(p) => p,
            Err(e) => {
                self.shared.log(&format!("[s] adopt pipe: {e}"));
                unsafe {
                    crate::spawn::terminate(process);
                    CloseHandle(process);
                }
                return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
            }
        };

        self.shared.log("[s] adopt: armed pipe made");
        let is32 = crate::spawn::child_is_32bit(process);
        if is32 && self.shared.dll32.is_empty() {
            self.shared.log(&format!("[s] adopt pid {}: 32-bit hook missing", pid));
            pending.abandon();
            unsafe {
                crate::spawn::terminate(process);
                CloseHandle(process);
            }
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }
        let dll = if is32 { pending.dll32.clone() } else { pending.dll.clone() };
        let dll = &dll;
        // A native child is armed by `bind` (import patch + payload): it has no
        // thread yet, so there is nothing to inject into and nothing to wait for
        // — the caller starts the first thread only after we answer.
        if !native {
            // Same import patch the spawn path applies: the loader then maps the
            // hook on its own, before the image's first instruction. A remote
            // LoadLibrary thread loses the race against the not-yet-initialised
            // loader here (it answers STATUS_DLL_INIT_FAILED).
            // Fatal, not `unwrap_or(0)`: the patch writes into the image.
            let img = crate::spawn::image_base_checked(process);
            let patch_off = crate::shm::off("SBX_NOPATCH");
                self.shared.log(&format!("[s] adopt: patching native={native} is32={is32}"));
            match if patch_off {
                Ok(())
            } else {
                img.clone().and_then(|image| crate::shm::patch_imports(process, image, dll))
            } {
                Ok(()) => {}
                Err(e) => {
                    self.shared.log(&format!("[s] adopt patch: {e}"));
                    pending.abandon();
                    unsafe {
                        crate::spawn::terminate(process);
                        CloseHandle(process);
                    }
                    return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
                }
            }
        }

        pending.native = native;
        if let Err(e) = pending.bind(pid, process) {
            self.shared.log(&format!("[s] adopt bind: {e}"));
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(process, &mut code) };
            let pid = unsafe { GetProcessId(process) };
            eprintln!("[s] adopt bind: {e} pid={pid} exit={code:#x} handle={process:p}");
            pending.abandon();
            unsafe {
                crate::spawn::terminate(process);
                CloseHandle(process);
            }
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }
        if let Ok(image) = crate::spawn::image_base_checked(process) {
            let list = unsafe { crate::spawn::dump_imports(process, image as *mut c_void) };
            self.shared.log(&format!("[s] adopt image={image:#x} imports: {list}"));
        }
        // Answered *after* the arm: the caller starts the child's first thread only
        // once it sees success. A child that never armed must therefore not be
        // answered with success — the hook kills it on its side already (the adopt
        // stub terminates and returns an error), so the honest answer is a refusal
        // and the slot goes back.
        if !native && !pending.wait_armed(10_000) {
            self.shared.log(&format!("[s] adopt: worker {} never armed", pid));
            pending.abandon();
            unsafe {
                crate::spawn::terminate(process);
                CloseHandle(process);
            }
            return Ok(protocol::AdoptRep { ntstatus: STATUS_ACCESS_DENIED }.encode());
        }
        slot.keep = true;
        // The session thread outlives this request; `Drop` would join it. Only the
        // join handle is dropped this way — the channel itself is owned by the
        // session thread and is torn down by its own `Drop`.
        pending.detach();
        self.shared.log(&format!("[s] adopted pid {}", pid));
        Ok(protocol::AdoptRep { ntstatus: STATUS_SUCCESS }.encode())
    }

    /// Perform `NtCreateProcessEx` for the worker. The image section is the
    /// caller's and is duplicated here; the call itself runs on the broker's own
    /// token, which the restricted token is refused by on most images. Admission,
    /// job and arming are the adopt tail; the process handle goes back with
    /// exactly the access the caller asked for.
    fn process_from_section(
        &mut self,
        req: &protocol::ProcessFromSectionReq,
    ) -> Result<Vec<u8>, String> {
        let reply = |status: i32, action: u32, process: u64, pid: u32| {
            protocol::ProcessFromSectionRep { ntstatus: status, action, process, pid }.encode()
        };
        // ACT_PASS when the worker can retry the call itself (nothing was
        // created), ACT_ALLOW once the broker performed it, success or not.
        let Some((section, _)) = self.dup_from_worker(req.section) else {
            self.shared.log(&format!("[s] cpex: bad section {:#x}", req.section));
            return Ok(reply(STATUS_INVALID_HANDLE, protocol::ACT_PASS, 0, 0));
        };
        let mut owned: Vec<HANDLE> = vec![section];
        let (kind, _) = unsafe { crate::objects::probe(section) };
        if !kind.eq_ignore_ascii_case("Section") {
            self.shared.log(&format!("[s] cpex: {kind:?} is not a section"));
            release(&mut owned);
            return Ok(reply(STATUS_OBJECT_TYPE_MISMATCH, protocol::ACT_PASS, 0, 0));
        }
        // `GetCurrentProcess()` arrives as the pseudo-handle: it means *the worker*,
        // whose handle the broker already holds.
        let parent = if req.parent == 0 {
            std::ptr::null_mut()
        } else if req.parent == u64::MAX {
            self.worker
        } else {
            match self.dup_from_worker(req.parent) {
                Some((h, _)) => {
                    owned.push(h);
                    h
                }
                None => {
                    release(&mut owned);
                    return Ok(reply(STATUS_INVALID_HANDLE, protocol::ACT_PASS, 0, 0));
                }
            }
        };
        let port = |raw: u64, owned: &mut Vec<HANDLE>| -> Option<HANDLE> {
            if raw == 0 {
                return Some(std::ptr::null_mut());
            }
            match self.dup_from_worker(raw) {
                Some((h, _)) => {
                    owned.push(h);
                    Some(h)
                }
                None => None,
            }
        };
        let (Some(debug), Some(exc)) = (port(req.debug_port, &mut owned), port(req.exception_port, &mut owned)) else {
            self.shared.log("[s] cpex: bad port handle");
            release(&mut owned);
            return Ok(reply(STATUS_INVALID_HANDLE, protocol::ACT_PASS, 0, 0));
        };
        let (status, process) = unsafe {
            crate::objects::create_from_section(
                section,
                req.access | CHILD_ACCESS,
                req.attributes,
                parent,
                req.flags,
                if req.name.is_empty() { None } else { Some(req.name.as_str()) },
                debug,
                exc,
                req.in_job as u8,
            )
        };
        if status < 0 {
            self.shared.log(&format!("[s] cpex create {status:#x} access={:#x}", req.access));
            release(&mut owned);
            return Ok(reply(status, protocol::ACT_PASS, 0, 0));
        }
        let pid = unsafe { GetProcessId(process) };
        if pid == 0 || !self.shared.policy.lock().unwrap().try_add_worker(pid) {
            self.shared.log(&format!("[s] cpex pid {pid} denied: admission"));
            crate::spawn::terminate(process);
            release(&mut owned);
            return Ok(reply(STATUS_ACCESS_DENIED, protocol::ACT_ALLOW, 0, 0));
        }
        let mut slot = WorkerSlot { shared: self.shared, pid, keep: false };
        let body = match self.register_child(pid, process, true, &mut slot) {
            Ok(b) => b,
            Err(e) => {
                release(&mut owned);
                return Err(e);
            }
        };
        release(&mut owned);
        let ntstatus = protocol::AdoptRep::decode(&body).ok_or("short ADOPT reply")?.ntstatus;
        if ntstatus < 0 {
            return Ok(reply(ntstatus, protocol::ACT_ALLOW, 0, 0));
        }
        // Hand back exactly the access the caller asked for; the broker keeps the
        // wider handle the session needs.
        let mut target: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(GetCurrentProcess(), process, self.worker, &mut target, req.access, 0, 0)
        };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            self.shared.log(&format!("[s] cpex dup back: {e}"));
            return Ok(reply(STATUS_ACCESS_DENIED, protocol::ACT_ALLOW, 0, 0));
        }
        self.shared.log(&format!("[s] cpex pid {pid} created access={:#x}", req.access));
        Ok(reply(STATUS_SUCCESS, protocol::ACT_ALLOW, target as u64, pid))
    }

    /// A worker is about to launch something. Nothing is created here: the job is
    /// only recorded, and the worker's real `NtCreateUserProcess` will start our
    /// helper with these values attached to a job id.
    fn prepare(&mut self, req: &protocol::PrepareReq) -> Result<Vec<u8>, String> {
        let fail = |status: i32| protocol::PrepareRep {
            ntstatus: status,
            job: 0,
            helper: String::new(),
            subsystem: 0,
            characteristics: 0,
        }
        .encode();
        let (subsystem, characteristics) = match crate::relay::image_traits(&req.app) {
            Ok(v) => v,
            Err(e) => {
                self.shared.log(&format!("[s] prepare {}: {e}", req.app));
                return Ok(fail(STATUS_INVALID_IMAGE_FORMAT));
            }
        };
        // A GUI app under CREATE_SUSPENDED without a subsystem repair makes
        // kernelbase's win32k probe talk about the helper, so record the truth.
        let job = self.shared.relay.lock().unwrap().issue(crate::relay::Job {
            worker_pid: self.worker_pid,
            app: req.app.clone(),
            cmd: req.cmd.clone(),
            cwd: req.cwd.clone(),
            env: req.env.clone(),
            resume: req.resume,
            subsystem,
            characteristics,
            signal: std::sync::Arc::new(crate::relay::Signal::default()),
        });
        self.shared
            .log(&format!("[s] prepare job {job} sub={subsystem:#x} ch={characteristics:#x} app={}", req.app));
        Ok(protocol::PrepareRep {
            ntstatus: STATUS_SUCCESS,
            job,
            helper: self.shared.helper.clone(),
            subsystem,
            characteristics,
        }
        .encode())
    }

    fn helper_pickup(&mut self, req: &protocol::HelperPickupReq) -> Vec<u8> {
        let blank = protocol::HelperPickupRep {
            ntstatus: STATUS_NOT_FOUND,
            image: String::new(),
            cmd: String::new(),
            cwd: String::new(),
            env: String::new(),
            pipe_base: self.shared.pipe_base.clone(),
            hook: self.shared.dll.clone(),
            resume: false,
            subsystem: 0,
            characteristics: 0,
        };
        match self.shared.relay.lock().unwrap().peek(req.job) {
            Some(j) => {
                self.shared.log(&format!("[s] pickup job {} image={}", req.job, j.app));
                protocol::HelperPickupRep {
                    ntstatus: STATUS_SUCCESS,
                    image: j.app,
                    cmd: j.cmd,
                    cwd: j.cwd,
                    env: j.env,
                    resume: j.resume,
                    subsystem: j.subsystem,
                    characteristics: j.characteristics,
                    ..blank
                }
                .encode()
            }
            None => blank.encode(),
        }
    }

    /// The worker parked here while its helper worked. The helper's report has
    /// already armed the app's pipe by the time the signal fires.
    fn await_job(&mut self, req: &protocol::AwaitReq) -> Vec<u8> {
        let refuse = |status: i32| protocol::AwaitRep { ntstatus: status, process: 0, thread: 0 }.encode();
        let job = match self.shared.relay.lock().unwrap().peek(req.job) {
            Some(j) => j,
            None => return refuse(STATUS_NOT_FOUND),
        };
        match job.signal.wait(20_000) {
            Some((status, process, thread)) if status >= 0 => {
                protocol::AwaitRep { ntstatus: STATUS_SUCCESS, process, thread }.encode()
            }
            Some((status, _, _)) => refuse(status),
            None => {
                self.shared.log(&format!("[s] await job {} timed out", req.job));
                refuse(STATUS_ACCESS_DENIED)
            }
        }
    }

    /// The helper created the app suspended. Move both handles to the waiting
    /// worker, arm the app's pipe and only then answer — the helper resumes the app
    /// once this returns, so the hook is guaranteed to be talking before the app
    /// executes an instruction.
    fn helper_report(&mut self, req: &protocol::HelperReportReq) -> Result<Vec<u8>, String> {
        let refuse = |status: i32| protocol::HelperReportRep { ntstatus: status, process: 0, thread: 0 }.encode();
        let denied = STATUS_ACCESS_DENIED;
        let invalid = 0xC000_000Du32 as i32; // STATUS_INVALID_HANDLE

        self.shared.relay.lock().unwrap().take(req.job);
        let helper = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, req.pid) };
        if helper.is_null() {
            self.shared.log(&format!("[s] report: no helper {}", req.pid));
            return Ok(refuse(denied));
        }
        let same_access = 0x2;
        let mut to_worker: HANDLE = std::ptr::null_mut();
        let mut thread_to_worker: HANDLE = std::ptr::null_mut();
        let mut local: HANDLE = std::ptr::null_mut();
        unsafe {
            if DuplicateHandle(helper, req.process as HANDLE, self.worker, &mut to_worker, 0, 0, same_access) == 0
                || DuplicateHandle(helper, req.thread as HANDLE, self.worker, &mut thread_to_worker, 0, 0, same_access) == 0
                || DuplicateHandle(helper, req.process as HANDLE, GetCurrentProcess(), &mut local, 0, 0, same_access) == 0
            {
                let err = GetLastError();
                self.shared.log(&format!("[s] report: dup pid {} failed {err}", req.pid));
                CloseHandle(helper);
                return Ok(refuse(denied));
            }
            CloseHandle(helper);
        }
        if local.is_null() || to_worker.is_null() || thread_to_worker.is_null() {
            return Ok(refuse(invalid));
        }

        self.shared.policy.lock().unwrap().add_worker(req.pid);
        // Planted by `bind` below for every child (native and cpw), before the arm
        // can let anything run — an adopted child needs the same inline DllMain path.
        let mut pending = match arm(self.shared, req.pid) {
            Ok(p) => p,
            Err(e) => {
                self.shared.log(&format!("[s] report: arm {} — {e}", req.pid));
                let _ = crate::server::arm;
                return Ok(refuse(denied));
            }
        };
        if let Err(e) = pending.bind(req.pid, local) {
            self.shared.log(&format!("[s] report: bind {} — {e}", req.pid));
        }
        let armed = pending.wait_armed(15_000);
        // The session thread outlives this request; `Drop` would join it.
        std::mem::forget(pending);
        if !armed {
            self.shared.log(&format!("[s] report: app {} never armed", req.pid));
            return Ok(refuse(denied));
        }
        self.shared.log(&format!("[s] relayed pid {} to worker {}", req.pid, self.worker_pid));
        Ok(protocol::HelperReportRep {
            ntstatus: STATUS_SUCCESS,
            process: to_worker as u64,
            thread: thread_to_worker as u64,
        }
        .encode())
    }

    // ---------------------------------------------------------- SbxHandle

    /// Duplicate one of the worker's handles into the broker. The numeric value
    /// is never used as an index here — this is the only step that makes it mean
    /// something. Registry predefined keys (HKLM and friends) are
    /// process-independent and pass through untouched.
    fn dup_from_worker(&self, raw: u64) -> Option<(HANDLE, bool)> {
        if raw == 0 {
            return None;
        }
        // Canonical 64-bit form of a reserved root. A 32-bit caller's value can
        // arrive zero-extended (`0x0000_0000_8000_0002`) — a WOW64 hook build that
        // does not sign-extend, or any value below the 32-bit boundary — so the
        // 32-bit worker's reserved range is folded up before the test.
        let raw = if self.worker32 && (0x8000_0000..0x8000_0010).contains(&raw) {
            raw | 0xFFFF_FFFF_0000_0000
        } else {
            raw
        };
        // Predefined roots: canonical x64 form (>= 0xFFFFFF00_00000000).
        if raw >= 0xFFFF_FF00_0000_0000 {
            return Some((raw as HANDLE, true));
        }
        let mut mine: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                self.worker,
                raw as HANDLE,
                GetCurrentProcess(),
                &mut mine,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            None
        } else {
            Some((mine, false))
        }
    }

    fn probe_handle(&mut self, req: &protocol::HandleProbeReq) -> Vec<u8> {
        let refuse = |status: i32| {
            protocol::HandleProbeRep { ntstatus: status, kind: protocol::OBJ_OTHER, name: String::new() }.encode()
        };
        let Some((handle, borrowed)) = self.dup_from_worker(req.raw) else {
            return refuse(STATUS_INVALID_HANDLE);
        };
        let (type_name, name) = unsafe { crate::objects::probe(handle) };
        let kind = if type_name.eq_ignore_ascii_case("Key") {
            protocol::OBJ_KEY
        } else if type_name.eq_ignore_ascii_case("File") {
            if unsafe { crate::objects::is_directory(handle) } {
                protocol::OBJ_DIRECTORY
            } else {
                protocol::OBJ_FILE
            }
        } else {
            protocol::OBJ_OTHER
        };
        if !borrowed {
            unsafe { crate::objects::NtClose(handle) };
        }
        protocol::HandleProbeRep { ntstatus: STATUS_SUCCESS, kind, name }.encode()
    }

/// Policy key for an open: the absolute path when the root resolves, the raw
    /// name when it does not. `None` means "unnamable" and hits the default rule.
    fn object_key(&self, req: &protocol::ObjectOpenReq, root: Option<&str>) -> Option<String> {
        if let Some(dir) = root {
            if req.name.is_empty() {
                return Some(dir.to_string());
            }
            return crate::paths::join(dir, &req.name);
        }
        if req.root != 0 {
            // The root did not resolve (a foreign handle, or a predefined key the
            // broker does not know). An absolute name does not depend on the root
            // at all, so it is still namable — returning `None` here would let a
            // deny rule miss the object through exactly this path.
            if crate::paths::is_absolute(&req.name) {
                return crate::paths::normalize(&req.name);
            }
            return None;
        }
        crate::paths::normalize(&req.name)
    }

    /// Open (or attribute-query) by proxy. Everything the worker sends is treated
    /// as a claim; the kernel is asked for the truth (handle type + name) before a
    /// rule runs.
    fn object_open(&mut self, req: &protocol::ObjectOpenReq) -> Result<Vec<u8>, String> {
        let reply = |status: i32, action: u32, handle: u64, information: u64, data: Vec<u8>| {
            protocol::ObjectOpenRep { ntstatus: status, action, handle, information, data }.encode()
        };
        let kind = match req.kind {
            protocol::OPEN_FILE => "file",
            protocol::OPEN_KEY => "reg",
            protocol::OPEN_DIR => "dir",
            protocol::OPEN_EVENT => "event",
            protocol::OPEN_MUTANT => "mutant",
            protocol::OPEN_SEMA => "sema",
            protocol::OPEN_SECTION => "section",
            protocol::OPEN_KEYED => "keyed",
            _ => return Ok(reply(STATUS_ACCESS_DENIED, protocol::ACT_DENY, 0, 0, Vec::new())),
        };

        let mut root = std::ptr::null_mut::<c_void>();
        let mut borrowed_root = true;
        let mut root_path = None;
        if req.root != 0 {
            let Some((h, borrowed)) = self.dup_from_worker(req.root) else {
                // An unusable root is not a denial: the real call reports it.
                self.shared.log(&format!("[s] {kind} PASS (bad root {:#x}) {:?}", req.root, req.name));
                return Ok(reply(0, protocol::ACT_PASS, 0, 0, Vec::new()));
            };
            root = h;
            borrowed_root = borrowed;
            let (type_name, name) = unsafe { crate::objects::probe(root) };
            let is_dir = type_name.eq_ignore_ascii_case("File") && unsafe { crate::objects::is_directory(root) };
            let is_key = type_name.eq_ignore_ascii_case("Key");
            // A directory *object* root is already a full namespace path
            // (`\Sessions\N\AppContainerNamedObjects`), so it is used as it is;
            // only a filesystem directory needs normalizing.
            let is_dir_obj = type_name.eq_ignore_ascii_case("Directory");
            if is_dir || is_key {
                root_path = crate::paths::normalize(&name);
            } else if is_dir_obj {
                root_path = Some(name);
            }
        }
        // A file-backed section: the caller's file handle is duplicated here and
        // closed after the call. An unusable one refuses the call itself.
        let mut aux = std::ptr::null_mut::<c_void>();
        if req.aux != 0 {
            match self.dup_from_worker(req.aux) {
                Some((h, _)) => aux = h,
                None => {
                    self.shared.log(&format!("[s] {kind} bad aux {:#x}", req.aux));
                    return Ok(reply(STATUS_INVALID_HANDLE, protocol::ACT_ALLOW, 0, 0, Vec::new()));
                }
            }
        }

        let key = self.object_key(req, root_path.as_deref());
        // A fully-qualified name together with a RootDirectory is rejected by the
        // kernel (measured: 0xC000000D for `\??\C:\…`, 0xC0000033 for `C:\…`), and
        // the root is meaningless for such a name anyway. Dropping it here is what
        // lets the brokered open work at all now that the policy key comes from the
        // name alone; without it a deny rule could match and still hand the caller
        // the kernel's INVALID_PARAMETER.
        //
        // The `open_name` is a separate matter: a bare `C:\…` is not rooted in the
        // object namespace either (0xC000003B), so a drive-qualified key is opened
        // through `\??\`. Names that already start with `\` (`\Device\…`, `\??\…`,
        // UNC, registry) are namespace-rooted and go in as they are.
        let mut open_name = None;
        if crate::paths::is_absolute(&req.name) {
            root = std::ptr::null_mut();
            open_name = key.as_ref().map(|k| {
                if k.as_bytes().get(1) == Some(&b':') {
                    format!("\\??\\{k}")
                } else {
                    k.clone()
                }
            });
        }
        let action = self.shared.policy.lock().unwrap().decide_object(req.kind, key.as_deref());
        self.shared.log(&format!(
            "[s] {kind}{} {action} {} access={:#x} ti={} oa={:#x}",
            if req.query != 0 { " query" } else { "" },
            key.clone().unwrap_or_else(|| format!("<unnamed {:#x}>", req.root)),
            req.access,
            req.title_index,
            req.attributes
        ));

        let args = crate::objects::OpenArgs {
            access: req.access,
            attributes: req.attributes,
            name: open_name.as_deref().unwrap_or(&req.name),
            root,
            allocation: req.allocation,
            file_attributes: req.file_attributes,
            create: req.disposition != 0
                && matches!(
                    req.kind,
                    protocol::OPEN_KEY
                        | protocol::OPEN_EVENT
                        | protocol::OPEN_MUTANT
                        | protocol::OPEN_SEMA
                        | protocol::OPEN_SECTION
                        | protocol::OPEN_KEYED
                ),
            arg1: req.arg1,
            arg2: req.arg2,
            arg3: req.arg3,
            aux: aux as u64,
            share: req.share,
            disposition: req.disposition,
            options: req.options,
        };

        let out = match action {
            crate::rules::Action::Pass => reply(0, protocol::ACT_PASS, 0, 0, Vec::new()),
            crate::rules::Action::Deny => reply(STATUS_ACCESS_DENIED, protocol::ACT_DENY, 0, 0, Vec::new()),
            crate::rules::Action::Allow => {
                if req.query != 0 {
                    // Attribute queries return a fixed-size kernel structure and
                    // no handle. Sizes: FILE_BASIC_INFORMATION 40, the network-open
                    // form 56; the buffer is over-allocated for both.
                    let mut buf = [0u8; 64];
                    let status = unsafe {
                        crate::objects::query_attributes(
                            &args,
                            req.query == 2,
                            buf.as_mut_ptr() as *mut c_void,
                        )
                    };
                    let used = if status >= 0 {
                        if req.query == 2 { 56 } else { 40 }
                    } else {
                        0
                    };
                    reply(status, protocol::ACT_ALLOW, 0, 0, buf[..used].to_vec())
                } else {
                    let (status, handle, information) = unsafe {
                        match req.kind {
                            protocol::OPEN_FILE => crate::objects::open_file(&args),
                            protocol::OPEN_DIR => crate::objects::open_dir(&args),
                            protocol::OPEN_EVENT => crate::objects::open_event(&args),
                            protocol::OPEN_MUTANT => crate::objects::open_mutant(&args),
                            protocol::OPEN_SEMA => crate::objects::open_sema(&args),
                            protocol::OPEN_SECTION => crate::objects::open_section(&args),
                            protocol::OPEN_KEYED => crate::objects::open_keyed(&args),
                            _ => crate::objects::open_key(&args),
                        }
                    };
                    if status < 0 || handle.is_null() {
                        self.shared.log(&format!("[s] {kind} allow-open failed {status:#x}"));
                        reply(status, protocol::ACT_ALLOW, 0, information as u64, Vec::new())
                    } else {
                        let mut in_worker: HANDLE = std::ptr::null_mut();
                        let inherit = i32::from(req.attributes & 0x2 != 0);
                        let dup = unsafe {
                            DuplicateHandle(
                                GetCurrentProcess(),
                                handle,
                                self.worker,
                                &mut in_worker,
                                req.access,
                                inherit,
                                DUPLICATE_SAME_ACCESS,
                            )
                        };
                        unsafe { crate::objects::NtClose(handle) };
                        if dup == 0 {
                            let e = unsafe { GetLastError() };
                            self.shared.log(&format!("[s] {kind} duplicate into worker: {e}"));
                            reply(STATUS_ACCESS_DENIED, protocol::ACT_ALLOW, 0, 0, Vec::new())
                        } else {
                            reply(
                                STATUS_SUCCESS,
                                protocol::ACT_ALLOW,
                                in_worker as usize as u64,
                                information as u64,
                                Vec::new(),
                            )
                        }
                    }
                }
            }
        };

        if !borrowed_root && !root.is_null() {
            unsafe { crate::objects::NtClose(root) };
        }
        Ok(out)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    const SERVED: [Kind; 10] = [
        Kind::ProcessFromSection,
        Kind::OpenProcess,
        Kind::Fork,
        Kind::Adopt,
        Kind::Prepare,
        Kind::HelperPickup,
        Kind::HelperReport,
        Kind::Await,
        Kind::HandleProbe,
        Kind::ObjectOpen,
    ];

    /// Every kind `serve` can answer has a failure body the hook's own decoder
    /// accepts, so a handler error becomes a real reply instead of a silent stop
    /// (the worker then blocks in `recv` with a live broker on the other side).
    #[test]
    fn failure_shapes_decode_for_every_served_kind() {
        for kind in SERVED {
            let body = Session::failure_body(kind).expect("failure shape");
            assert!(Session::reply_kind(kind).is_some(), "{kind:?} has no reply kind");
            let ntstatus = match kind {
                Kind::OpenProcess => protocol::OpenProcessRep::decode(&body).unwrap().ntstatus,
                Kind::Fork => protocol::ForkRep::decode(&body).unwrap().ntstatus,
                Kind::Adopt => protocol::AdoptRep::decode(&body).unwrap().ntstatus,
                Kind::Prepare => protocol::PrepareRep::decode(&body).unwrap().ntstatus,
                Kind::HelperPickup => protocol::HelperPickupRep::decode(&body).unwrap().ntstatus,
                Kind::HelperReport => protocol::HelperReportRep::decode(&body).unwrap().ntstatus,
                Kind::Await => protocol::AwaitRep::decode(&body).unwrap().ntstatus,
                Kind::ProcessFromSection => protocol::ProcessFromSectionRep::decode(&body).unwrap().ntstatus,
                Kind::HandleProbe => protocol::HandleProbeRep::decode(&body).unwrap().ntstatus,
                Kind::ObjectOpen => protocol::ObjectOpenRep::decode(&body).unwrap().ntstatus,
                _ => unreachable!(),
            };
            assert_eq!(ntstatus, crate::policy::STATUS_INVALID_PARAMETER);
        }
        assert!(Session::failure_body(Kind::Bye).is_none());
        assert!(Session::reply_kind(Kind::Bye).is_none());
    }

    /// A body too short for its request is what triggers the error path at all.
    #[test]
    fn short_bodies_are_rejected_by_decode() {
        assert!(protocol::ObjectOpenReq::decode(&[0, 0, 0]).is_none());
        assert!(protocol::AdoptReq::decode(&[]).is_none());
        assert!(protocol::ForkReq::decode(&[]).is_none());
        assert!(protocol::PrepareReq::decode(&[]).is_none());
        assert!(protocol::HelperReportReq::decode(&[]).is_none());
        assert!(protocol::OpenProcessReq::decode(&[]).is_none());
    }
}
