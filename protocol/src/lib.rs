//! Wire protocol shared by the broker (server) and the hook (client).
//!
//! Everything here is transport-only: framing, message bodies, pipe naming and
//! the small amount of SID/SDDL plumbing both sides need. No policy lives here.

#![cfg(windows)]
#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

pub type HANDLE = *mut c_void;

pub mod transport;

pub mod client;

pub const MAGIC: u32 = 0x5042_4253; // 'SBBP'
pub const VERSION: u16 = 1;
/// header: magic u32 | version u16 | kind u16 | session u64 | req_id u64 | len u32
pub const HEADER_LEN: usize = 24;
pub const MAX_PAYLOAD: usize = 64 * 1024;

/// `recv` fails with this text once the peer process is gone. The client latches
/// it and every later call falls through to the real API instead of blocking.
pub const BROKER_DEAD: &str = "broker dead";

/// Detours payload GUID carrying the InitBlock address into a child that has no
/// environment yet (created by NtCreateProcessEx). Fixed value, never generated:
/// both sides spell it out.
pub const NATIVE_PAYLOAD: (u32, u16, u16, [u8; 8]) =
    (0x5b1f_6a3e, 0x1c4d, 0x4a11, [0x9e, 0x02, 0x73, 0x62, 0x78, 0x69, 0x6e, 0x69]);

/// Environment variable carrying the level's restricted SID string into the worker.
pub const ENV_SID: &str = "SBX_SID";
/// Environment variable with the per-broker pipe-name *prefix*; every process
/// derives its own pipe name from it plus its own pid.
pub const ENV_PIPE_BASE: &str = "SBX_PIPE_BASE";
/// Environment variable pointing the hook at its trace file (diagnostics).
pub const ENV_HIT_LOG: &str = "SBX_HIT_LOG";

#[repr(u16)]
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Kind {
    Hello = 1,
    HelloAck = 2,
    Fork = 3,
    ForkReply = 4,
    OpenProcess = 5,
    OpenProcessReply = 6,
    Bye = 7,
    Armed = 8,
    Adopt = 9,
    AdoptReply = 10,
    /// Worker -> broker: "a launch is coming, stage it". Sent *before* the
    /// worker calls the real NtCreateUserProcess with a rewritten image name.
    Prepare = 11,
    PrepareReply = 12,
    /// Helper -> broker: "give me the staged job I am supposed to run".
    HelperPickup = 13,
    HelperPickupReply = 14,
    /// Helper -> broker: "the app exists suspended, here are the handles".
    HelperReport = 15,
    HelperReportReply = 16,
    /// Worker -> broker: "block until the helper for this job reported".
    Await = 17,
    AwaitReply = 18,
    /// Worker -> broker: re-resolve a handle the worker holds from the worker's
    /// own table (type + full name). Every handle crossing the boundary is
    /// re-derived here instead of trusted as a number.
    HandleProbe = 19,
    HandleProbeReply = 20,
    /// Worker -> broker: "open this file / registry key for me". Carries the raw
    /// name plus an optional relative root handle (also untrusted).
    ObjectOpen = 21,
    ObjectOpenReply = 22,
    /// Worker -> broker: "create a native child from this image section". The
    /// section handle is the caller's; the broker duplicates it and calls
    /// `NtCreateProcessEx` with its own token, which the restricted token cannot.
    ProcessFromSection = 23,
    ProcessFromSectionReply = 24,
    /// Worker -> broker: "may this socket target / name be used?" A
    /// stateless verdict; the hook caches it.
    Net = 25,
    NetReply = 26,
}

impl Kind {
    pub fn from_u16(v: u16) -> Option<Kind> {
        Some(match v {
            1 => Kind::Hello,
            2 => Kind::HelloAck,
            3 => Kind::Fork,
            4 => Kind::ForkReply,
            5 => Kind::OpenProcess,
            6 => Kind::OpenProcessReply,
            7 => Kind::Bye,
            8 => Kind::Armed,
            9 => Kind::Adopt,
            10 => Kind::AdoptReply,
            11 => Kind::Prepare,
            12 => Kind::PrepareReply,
            13 => Kind::HelperPickup,
            14 => Kind::HelperPickupReply,
            15 => Kind::HelperReport,
            16 => Kind::HelperReportReply,
            17 => Kind::Await,
            18 => Kind::AwaitReply,
            19 => Kind::HandleProbe,
            20 => Kind::HandleProbeReply,
            21 => Kind::ObjectOpen,
            22 => Kind::ObjectOpenReply,
            23 => Kind::ProcessFromSection,
            24 => Kind::ProcessFromSectionReply,
            25 => Kind::Net,
            26 => Kind::NetReply,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: Kind,
    pub session: u64,
    pub req_id: u64,
    pub payload: Vec<u8>,
}

// ---------------------------------------------------------------- primitives

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Fixed prefix of every worker pipe belonging to one broker.
pub fn pipe_base(broker_pid: u32) -> String {
    format!(r"\\.\pipe\sbbroker-{broker_pid}-")
}

/// Pipe name of one worker: the fixed prefix plus the process's own pid. Both
/// sides derive it independently, so a child created by the hook itself needs no
/// broker-supplied name.
pub fn pipe_name(base: &str, pid: u32) -> String {
    format!("{base}{pid}")
}

pub fn header_bytes(frame: &Frame) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    h[4..6].copy_from_slice(&VERSION.to_le_bytes());
    h[6..8].copy_from_slice(&(frame.kind as u16).to_le_bytes());
    h[8..16].copy_from_slice(&frame.session.to_le_bytes());
    h[16..24].copy_from_slice(&frame.req_id.to_le_bytes());
    h
}

/// 32-byte header slice plus payload length, ready for one WriteFile.
pub fn encode_frame(frame: &Frame) -> io::Result<Vec<u8>> {
    if frame.payload.len() > MAX_PAYLOAD {
        return Err(io::Error::from_raw_os_error(234)); // ERROR_MORE_DATA
    }
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + frame.payload.len());
    out.extend_from_slice(&header_bytes(frame));
    out.extend_from_slice(&(frame.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

// ---------------------------------------------------------------- io (Win32)

#[link(name = "kernel32")]
extern "system" {
    fn ReadFile(h: HANDLE, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
    fn WriteFile(h: HANDLE, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

fn err() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

fn read_exact(h: HANDLE, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let mut got = 0u32;
        let want = (buf.len() - off) as u32;
        let r = unsafe { ReadFile(h, buf[off..].as_mut_ptr(), want, &mut got, null_mut()) };
        if r == 0 {
            return Err(err());
        }
        if got == 0 {
            return Err(io::Error::from_raw_os_error(109)); // ERROR_BROKEN_PIPE
        }
        off += got as usize;
    }
    Ok(())
}

fn write_all(h: HANDLE, buf: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let mut put = 0u32;
        let want = (buf.len() - off) as u32;
        let r = unsafe { WriteFile(h, buf[off..].as_ptr(), want, &mut put, null_mut()) };
        if r == 0 {
            return Err(err());
        }
        if put == 0 {
            return Err(io::Error::from_raw_os_error(109));
        }
        off += put as usize;
    }
    Ok(())
}

/// Blocking read of exactly one frame. Every length is re-validated.
pub fn read_frame(h: HANDLE) -> io::Result<Frame> {
    let mut head = [0u8; HEADER_LEN];
    read_exact(h, &mut head)?;
    let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
    let version = u16::from_le_bytes(head[4..6].try_into().unwrap());
    let kind = Kind::from_u16(u16::from_le_bytes(head[6..8].try_into().unwrap()))
        .ok_or_else(|| io::Error::from_raw_os_error(38))?;
    if magic != MAGIC || version != VERSION {
        return Err(io::Error::from_raw_os_error(38)); // ERROR_HANDLE_EOF
    }
    let session = u64::from_le_bytes(head[8..16].try_into().unwrap());
    let req_id = u64::from_le_bytes(head[16..24].try_into().unwrap());
    let mut lenb = [0u8; 4];
    read_exact(h, &mut lenb)?;
    let len = u32::from_le_bytes(lenb) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::from_raw_os_error(234));
    }
    let mut payload = vec![0u8; len];
    read_exact(h, &mut payload)?;
    Ok(Frame { kind, session, req_id, payload })
}

pub fn write_frame(h: HANDLE, frame: &Frame) -> io::Result<()> {
    write_all(h, &encode_frame(frame)?)
}

/// Parse a whole frame out of a buffer (the shared-memory transport hands the
/// bytes over in one piece, so the streaming reader above is not used there).
pub fn decode_frame(buf: &[u8]) -> io::Result<Frame> {
    if buf.len() < HEADER_LEN + 4 {
        return Err(io::Error::from_raw_os_error(232)); // ERROR_NO_DATA
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if magic != MAGIC {
        return Err(io::Error::from_raw_os_error(13)); // ERROR_INVALID_DATA
    }
    // The wire is byte-explicit and versioned; a peer of another version would
    // otherwise be decoded against this build's layout.
    let version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
    if version != VERSION {
        return Err(io::Error::from_raw_os_error(13)); // ERROR_INVALID_DATA
    }
    let kind = Kind::from_u16(u16::from_le_bytes(buf[6..8].try_into().unwrap()))
        .ok_or_else(|| io::Error::from_raw_os_error(13))?;
    let session = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let req_id = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let len = u32::from_le_bytes(buf[24..28].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD || buf.len() < HEADER_LEN + 4 + len {
        return Err(io::Error::from_raw_os_error(13));
    }
    Ok(Frame { kind, session, req_id, payload: buf[HEADER_LEN + 4..HEADER_LEN + 4 + len].to_vec() })
}

// ---------------------------------------------------------------- bodies

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Writer(Vec::new())
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        let w = wide(s);
        self.u32(w.len() as u32);
        for u in w {
            self.0.extend_from_slice(&u.to_le_bytes());
        }
        self
    }
    pub fn finish(&self) -> Vec<u8> {
        self.0.clone()
    }
}

pub struct Reader<'a>(&'a [u8], usize);

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader(b, 0)
    }
    pub fn u32(&mut self) -> Option<u32> {
        let v = u32::from_le_bytes(self.0.get(self.1..self.1 + 4)?.try_into().ok()?);
        self.1 += 4;
        Some(v)
    }
    pub fn u64(&mut self) -> Option<u64> {
        let v = u64::from_le_bytes(self.0.get(self.1..self.1 + 8)?.try_into().ok()?);
        self.1 += 8;
        Some(v)
    }
    pub fn bytes(&mut self, n: usize) -> Option<&[u8]> {
        let v = self.0.get(self.1..self.1 + n)?;
        self.1 += n;
        Some(v)
    }
    pub fn str(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        let bytes = self.0.get(self.1..self.1 + n * 2)?;
        self.1 += n * 2;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok().map(|s| s.trim_end_matches('\0').to_string())
    }
}

pub struct Hello {
    pub pid: u32,
    pub nonce: u64,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.pid).u64(self.nonce).finish()
    }
    pub fn decode(b: &[u8]) -> Option<Hello> {
        let mut r = Reader::new(b);
        Some(Hello { pid: r.u32()?, nonce: r.u64()? })
    }
}

pub struct HelloAck {
    pub nonce: u64,
    pub worker_pid: u32,
}

impl HelloAck {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.nonce).u32(self.worker_pid).finish()
    }
    pub fn decode(b: &[u8]) -> Option<HelloAck> {
        let mut r = Reader::new(b);
        Some(HelloAck { nonce: r.u64()?, worker_pid: r.u32()? })
    }
}

pub struct OpenProcessReq {
    pub target_pid: u32,
    pub desired_access: u32,
}

impl OpenProcessReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.target_pid).u32(self.desired_access).finish()
    }
    pub fn decode(b: &[u8]) -> Option<OpenProcessReq> {
        let mut r = Reader::new(b);
        Some(OpenProcessReq { target_pid: r.u32()?, desired_access: r.u32()? })
    }
}

pub struct OpenProcessRep {
    pub ntstatus: i32,
    pub handle: u64,
}

impl OpenProcessRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32).u64(self.handle).finish()
    }
    pub fn decode(b: &[u8]) -> Option<OpenProcessRep> {
        let mut r = Reader::new(b);
        Some(OpenProcessRep { ntstatus: r.u32()? as i32, handle: r.u64()? })
    }
}

pub struct ForkReq {
    pub app: String,
    pub cmdline: String,
    pub cwd: String,
}

impl ForkReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.app).str(&self.cmdline).str(&self.cwd).finish()
    }
    pub fn decode(b: &[u8]) -> Option<ForkReq> {
        let mut r = Reader::new(b);
        Some(ForkReq { app: r.str()?, cmdline: r.str()?, cwd: r.str()? })
    }
}

pub struct ForkRep {
    pub ntstatus: i32,
    pub pid: u32,
    pub tid: u32,
    pub image: u64,
    pub peb: u64,
    pub params: u64,
    pub process: u64,
    pub thread: u64,
}

impl ForkRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32)
            .u32(self.pid)
            .u32(self.tid)
            .u64(self.image)
            .u64(self.peb)
            .u64(self.params)
            .u64(self.process)
            .u64(self.thread)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<ForkRep> {
        let mut r = Reader::new(b);
        Some(ForkRep {
            ntstatus: r.u32()? as i32,
            pid: r.u32()?,
            tid: r.u32()?,
            image: r.u64()?,
            peb: r.u64()?,
            params: r.u64()?,
            process: r.u64()?,
            thread: r.u64()?,
        })
    }
}

/// A worker that created a child all by itself hands the pid over so the
/// broker can adopt the child: arm its pipe, move it into the job and inject
/// the hook DLL.
pub struct AdoptReq {
    pub pid: u32,
    /// 1 when the child came from NtCreateProcessEx: its loader has not started            ///
    /// yet, so the hook cannot be armed the way a CreateProcessInternalW child is.
    pub native: u8,
}

impl AdoptReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.pid).u32(self.native as u32).finish()
    }
    pub fn decode(b: &[u8]) -> Option<AdoptReq> {
        let mut r = Reader::new(b);
        let pid = r.u32()?;
        let native = r.u32().unwrap_or(0) as u8;
        Some(AdoptReq { pid, native })
    }
}

pub struct AdoptRep {
    pub ntstatus: i32,
}

impl AdoptRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32).finish()
    }
    pub fn decode(b: &[u8]) -> Option<AdoptRep> {
        let mut r = Reader::new(b);
        Some(AdoptRep { ntstatus: r.u32()? as i32 })
    }
}

// ---------------------------------------------------------------- security

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSidToSidW(s: *const u16, sid: *mut *mut c_void) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        s: *const u16,
        rev: u32,
        sd: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}

/// Package SID string -> owned SID allocation (free with `free_local`).
pub fn sid_from_string(s: &str) -> Option<*mut c_void> {
    let w = wide(s);
    let mut p: *mut c_void = null_mut();
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
        return None;
    }
    Some(p)
}

pub fn sid_to_string(sid: *const c_void) -> Option<String> {
    let mut p: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return None;
    }
    let mut n = 0usize;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { LocalFree(p as *mut c_void) };
    Some(s)
}

/// Self-relative SD: SYSTEM and the package SID get generic read/write on the
/// object, so an AppContainer child can open it without further grants.
pub fn object_sd_for(sid: &str) -> Option<*mut c_void> {
    // The worker token carries the restricted SIDs S-1-5-12 and S-1-15-2-1 and the
    // restricted access check requires an ACE for them, exactly like on the files
    // the hook is loaded from; without these the connect dies with ERROR_ACCESS_DENIED.
    let sddl = format!(
        r"D:(A;;GRGW;;;SY)(A;;GRGW;;;WD)(A;;GRGW;;;S-1-5-12)(A;;GRGW;;;S-1-15-2-1)(A;;GRGW;;;{sid})"
    );
    let w = wide(&sddl);
    let mut sd: *mut c_void = null_mut();
    let mut size = 0u32;
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut sd, &mut size) } == 0
    {
        return None;
    }
    Some(sd)
}

pub fn free_local(p: *mut c_void) {
    if !p.is_null() {
        unsafe { LocalFree(p) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let f = Frame {
            kind: Kind::Hello,
            session: 7,
            req_id: 9,
            payload: b"abc".to_vec(),
        };
        let bytes = encode_frame(&f).unwrap();
        assert_eq!(&bytes[0..4], &MAGIC.to_le_bytes());
        assert_eq!(&bytes[6..8], &1u16.to_le_bytes());
        assert_eq!(&bytes[24..28], &3u32.to_le_bytes());
    }

    #[test]
    fn body_roundtrip() {
        let h = Hello { pid: 42, nonce: 0xdeadbeef };
        let d = Hello::decode(&h.encode()).unwrap();
        assert_eq!(d.pid, 42);
        assert_eq!(d.nonce, 0xdeadbeef);
    }

    #[test]
    fn bad_kind_rejected() {
        assert!(Kind::from_u16(99).is_none());
    }

    /// The version field is bumpable, so a peer that speaks another wire version
    /// must be refused at the header instead of being decoded as if it did not.
    #[test]
    fn foreign_version_rejected() {
        let f = Frame { kind: Kind::Hello, session: 0, req_id: 0, payload: Vec::new() };
        let mut bytes = encode_frame(&f).unwrap();
        bytes[4..6].copy_from_slice(&(VERSION + 1).to_le_bytes());
        let err = decode_frame(&bytes).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(13), "expected ERROR_INVALID_DATA");
        // The own version still decodes.
        assert!(decode_frame(&encode_frame(&f).unwrap()).is_ok());
    }
}

// ------------------------------------------------------------- relay bodies
// Launch path: the worker asks for a staged job, a helper process runs it, and
// the helper hands the created handles back so the worker can keep its own.

pub struct PrepareReq {
    pub app: String,
    pub cmd: String,
    pub cwd: String,
    /// The worker's environment block, verbatim (`GetEnvironmentStringsW`
    /// layout, double-NUL terminated). The helper passes it on so the app sees
    /// the worker's environment and not the helper's.
    pub env: String,
    /// True when the caller did not ask for CREATE_SUSPENDED.
    pub resume: bool,
}

impl PrepareReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.app).str(&self.cmd).str(&self.cwd).str(&self.env);
        w.u32(u32::from(self.resume)).finish()
    }
    pub fn decode(b: &[u8]) -> Option<PrepareReq> {
        let mut r = Reader::new(b);
        let app = r.str()?;
        let cmd = r.str()?;
        let cwd = r.str()?;
        let env = r.str()?;
        let resume = r.u32()? != 0;
        Some(PrepareReq { app, cmd, cwd, env, resume })
    }
}

pub struct PrepareRep {
    pub ntstatus: i32,
    pub job: u64,
    /// Absolute path of the helper image the image-name attribute is rewritten
    /// to. Empty when `ntstatus` is negative.
    pub helper: String,
    /// Traits of the *app*, for repairing the `PS_CREATE_INFO` the helper's
    /// kernel filled in from the helper image.
    pub subsystem: u32,
    pub characteristics: u32,
}

impl PrepareRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32)
            .u64(self.job)
            .str(&self.helper)
            .u32(self.subsystem)
            .u32(self.characteristics)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<PrepareRep> {
        let mut r = Reader::new(b);
        Some(PrepareRep {
            ntstatus: r.u32()? as i32,
            job: r.u64()?,
            helper: r.str()?,
            subsystem: r.u32()?,
            characteristics: r.u32()?,
        })
    }
}

pub struct HelperPickupReq {
    pub job: u64,
}

impl HelperPickupReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.job).finish()
    }
    pub fn decode(b: &[u8]) -> Option<HelperPickupReq> {
        let mut r = Reader::new(b);
        Some(HelperPickupReq { job: r.u64()? })
    }
}

pub struct HelperPickupRep {
    pub ntstatus: i32,
    /// Staged copy of the real application, import-patched with the hook DLL.
    pub image: String,
    pub cmd: String,
    pub cwd: String,
    pub env: String,
    /// Pipe-name prefix the app's hook will derive its own pipe name from.
    pub pipe_base: String,
    /// Absolute path of the staged hook DLL to inject into the app.
    pub hook: String,
    pub resume: bool,
    /// Taken from the real image header. The helper echoes both back on report;
    /// the worker needs them to repair the `PS_CREATE_INFO` the helper's kernel
    /// filled in from *helper* headers.
    pub subsystem: u32,
    pub characteristics: u32,
}

impl HelperPickupRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32)
            .str(&self.image)
            .str(&self.cmd)
            .str(&self.cwd)
            .str(&self.env)
            .str(&self.pipe_base)
            .str(&self.hook);
        w.u32(u32::from(self.resume))
            .u32(self.subsystem)
            .u32(self.characteristics)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<HelperPickupRep> {
        let mut r = Reader::new(b);
        let ntstatus = r.u32()? as i32;
        let image = r.str()?;
        let cmd = r.str()?;
        let cwd = r.str()?;
        let env = r.str()?;
        let pipe_base = r.str()?;
        let hook = r.str()?;
        let resume = r.u32()? != 0;
        let subsystem = r.u32()?;
        let characteristics = r.u32()?;
        Some(HelperPickupRep { ntstatus, image, cmd, cwd, env, pipe_base, hook, resume, subsystem, characteristics })
    }
}

pub struct HelperReportReq {
    pub job: u64,
    pub pid: u32,
    /// Raw handle values in the helper. The broker duplicates them into the
    /// waiting worker, so they are meaningless anywhere else.
    pub process: u64,
    pub thread: u64,
    pub subsystem: u32,
    pub characteristics: u32,
}

impl HelperReportReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.job)
            .u32(self.pid)
            .u64(self.process)
            .u64(self.thread)
            .u32(self.subsystem)
            .u32(self.characteristics)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<HelperReportReq> {
        let mut r = Reader::new(b);
        Some(HelperReportReq {
            job: r.u64()?,
            pid: r.u32()?,
            process: r.u64()?,
            thread: r.u64()?,
            subsystem: r.u32()?,
            characteristics: r.u32()?,
        })
    }
}

pub struct HelperReportRep {
    pub ntstatus: i32,
    /// Duplicated handles, valid in the worker.
    pub process: u64,
    pub thread: u64,
}

impl HelperReportRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32).u64(self.process).u64(self.thread).finish()
    }
    pub fn decode(b: &[u8]) -> Option<HelperReportRep> {
        let mut r = Reader::new(b);
        Some(HelperReportRep {
            ntstatus: r.u32()? as i32,
            process: r.u64()?,
            thread: r.u64()?,
        })
    }
}

pub struct AwaitReq {
    pub job: u64,
}

impl AwaitReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.job).finish()
    }
    pub fn decode(b: &[u8]) -> Option<AwaitReq> {
        let mut r = Reader::new(b);
        Some(AwaitReq { job: r.u64()? })
    }
}

pub struct AwaitRep {
    pub ntstatus: i32,
    /// Handles **in the worker**, valid only there.
    pub process: u64,
    pub thread: u64,
}

impl AwaitRep {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.ntstatus as u32).u64(self.process).u64(self.thread).finish()
    }
    pub fn decode(b: &[u8]) -> Option<AwaitRep> {
        let mut r = Reader::new(b);
        Some(AwaitRep { ntstatus: r.u32()? as i32, process: r.u64()?, thread: r.u64()? })
    }
}

// ------------------------------------------------------- handle re-resolution
//
// SbxHandle. A handle value travelling in a request means nothing on its own:
// the worker can pass any number it likes. The broker therefore never trusts a
// value, it duplicates it out of the worker's own table and asks the kernel what
// it is (`NtQueryObject`). That is what turns a relative-open root into a path
// and what makes the policy decision talk about a real object.

/// Probed object kinds, reported by the broker.
pub const OBJ_FILE: u32 = 1;
pub const OBJ_DIRECTORY: u32 = 2;
pub const OBJ_KEY: u32 = 3;
pub const OBJ_OTHER: u32 = 4;

/// Object kinds an `ObjectOpen` request can be about.
pub const OPEN_FILE: u32 = 1;
pub const OPEN_KEY: u32 = 2;
/// Directory objects (the AppContainer namespace). Brokered like files so the
/// child needs no access rights of its own on them.
pub const OPEN_DIR: u32 = 3;
/// Kernel objects with a name in the session directory (events, mutants,
/// semaphores, sections). Brokered the same way, so a rule can name one.
pub const OPEN_EVENT: u32 = 4;
pub const OPEN_MUTANT: u32 = 5;
pub const OPEN_SEMA: u32 = 6;
pub const OPEN_SECTION: u32 = 7;
/// Keyed events: create-only, one shared event per key (`NtCreateKeyedEvent`).
pub const OPEN_KEYED: u32 = 8;
/// Network subjects: a host name exactly as the caller wrote it, or a
/// canonical numeric address. `NetReq.port` is 0 when there is none yet.
pub const OPEN_NET_NAME: u32 = 9;
pub const OPEN_NET_ADDR: u32 = 10;

/// Policy outcome. `PASS` means "not decided here, call the real API": the
/// lowbox token is then the decider, which is also the fail-safe direction.
pub const ACT_ALLOW: u32 = 0;
pub const ACT_DENY: u32 = 1;
pub const ACT_PASS: u32 = 2;

pub struct HandleProbeReq {
    pub raw: u64,
}

impl HandleProbeReq {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new().u64(self.raw).finish()
    }
    pub fn decode(b: &[u8]) -> Option<HandleProbeReq> {
        Some(HandleProbeReq { raw: Reader::new(b).u64()? })
    }
}

pub struct HandleProbeRep {
    pub ntstatus: i32,
    pub kind: u32,
    /// Full NT name (`\Device\HarddiskVolume3\…`, `\REGISTRY\MACHINE\…`), empty
    /// when the object is unnamed or the probe failed.
    pub name: String,
}

impl HandleProbeRep {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new().u32(self.ntstatus as u32).u32(self.kind).str(&self.name).finish()
    }
    pub fn decode(b: &[u8]) -> Option<HandleProbeRep> {
        let mut r = Reader::new(b);
        Some(HandleProbeRep { ntstatus: r.u32()? as i32, kind: r.u32()?, name: r.str()? })
    }
}

/// One open request for either object class; the unused fields stay zero.
/// Network decision. `port` is the caller's port, 0 when it has none yet
/// (a bare name lookup).
pub struct NetReq {
    pub kind: u32,
    pub port: u32,
    pub value: String,
}

impl NetReq {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new().u32(self.kind).u32(self.port).str(&self.value).finish()
    }
    pub fn decode(b: &[u8]) -> Option<NetReq> {
        let mut r = Reader::new(b);
        Some(NetReq { kind: r.u32()?, port: r.u32()?, value: r.str()? })
    }
}

/// `port` echoes the matching rule's port (0 = any) so the hook can cache the
/// name's addresses with the port that was actually validated.
pub struct NetRep {
    pub action: u32,
    pub port: u32,
    /// Newline-separated IPv4 addresses the broker resolved for an allowed name,
    /// so the hook can synthesise an answer the sandboxed resolver could not.
    pub addrs: String,
}

impl NetRep {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new().u32(self.action).u32(self.port).str(&self.addrs).finish()
    }
    pub fn decode(b: &[u8]) -> Option<NetRep> {
        let mut r = Reader::new(b);
        Some(NetRep { action: r.u32()?, port: r.u32()?, addrs: r.str()? })
    }
}

pub struct ObjectOpenReq {
    pub kind: u32,
    pub access: u32,
    /// `OBJ_*` flags from the caller's `OBJECT_ATTRIBUTES`.
    pub attributes: u32,
    /// Name exactly as the caller wrote it — usually relative to `root`, and
    /// usually still in NT form (`\??\C:\…`).
    pub name: String,
    /// Raw relative root handle, 0 for absolute names.
    pub root: u64,
    // file class
    pub allocation: u64,
    pub file_attributes: u32,
    pub share: u32,
    pub disposition: u32,
    pub options: u32,
    // registry class
    pub title_index: u32,
    /// 0 = open, 1 = `NtQueryAttributesFile`, 2 = `NtQueryFullAttributesFile`.
    /// The two query calls return no handle, so they answer with bytes instead.
    pub query: u32,
    /// Class-specific create arguments: event type / initial, semaphore
    /// count / limit, section protect / allocation attribute.
    pub arg1: u32,
    pub arg2: u32,
    /// Section size (0 = default) and, when the section is file-backed, the
    /// caller's file handle (raw worker value).
    pub arg3: u64,
    pub aux: u64,
    pub class: String,
}

impl ObjectOpenReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.kind)
            .u32(self.access)
            .u32(self.attributes)
            .str(&self.name)
            .u64(self.root)
            .u64(self.allocation)
            .u32(self.file_attributes)
            .u32(self.share)
            .u32(self.disposition)
            .u32(self.options)
            .u32(self.title_index)
            .u32(self.arg1)
            .u32(self.arg2)
            .u64(self.arg3)
            .u64(self.aux)
            .str(&self.class)
            .u32(self.query);
        w.finish()
    }
    pub fn decode(b: &[u8]) -> Option<ObjectOpenReq> {
        let mut r = Reader::new(b);
        Some(ObjectOpenReq {
            kind: r.u32()?,
            access: r.u32()?,
            attributes: r.u32()?,
            name: r.str()?,
            root: r.u64()?,
            allocation: r.u64()?,
            file_attributes: r.u32()?,
            share: r.u32()?,
            disposition: r.u32()?,
            options: r.u32()?,
            title_index: r.u32()?,
            arg1: r.u32()?,
            arg2: r.u32()?,
            arg3: r.u64()?,
            aux: r.u64()?,
            class: r.str()?,
            query: r.u32()?,
        })
    }
}

pub struct ObjectOpenRep {
    pub ntstatus: i32,
    pub action: u32,
    /// Handle **in the worker**, only valid when `action == ACT_ALLOW`.
    pub handle: u64,
    /// `IO_STATUS_BLOCK.Information` the kernel would have reported.
    pub information: u64,
    /// Answer bytes for the attribute queries (fixed-size kernel structures).
    pub data: Vec<u8>,
}

impl ObjectOpenRep {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .u32(self.ntstatus as u32)
            .u32(self.action)
            .u64(self.handle)
            .u64(self.information)
            .u32(self.data.len() as u32)
            .bytes(&self.data)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<ObjectOpenRep> {
        let mut r = Reader::new(b);
        Some(ObjectOpenRep {
            ntstatus: r.u32()? as i32,
            action: r.u32()?,
            handle: r.u64()?,
            information: r.u64()?,
            data: {
                let n = r.u32()? as usize;
                r.bytes(n)?.to_vec()
            },
        })
    }
}

/// One `NtCreateProcessEx` the worker wants performed for it.
///
/// The section handle is the whole point: `NtCreateProcessEx` takes the image
/// section the caller already created, and a restricted token is refused by the
/// call itself on most images, so the broker performs it with its own token from
/// the duplicated section. The raw worker-side handles travel as canonical
/// values and are re-derived on the broker side (`Session::dup_from_worker`).
pub struct ProcessFromSectionReq {
    pub section: u64,
    pub access: u32,
    /// `OBJ_*` flags from the caller's `OBJECT_ATTRIBUTES`.
    pub attributes: u32,
    /// Optional parent handle (raw worker value, 0 = none).
    pub parent: u64,
    pub flags: u32,
    /// Optional image name for the trace, empty otherwise.
    pub name: String,
    /// `BOOLEAN InJob` of the original call (0/1).
    pub in_job: u32,
    /// Debug/exception port handles (raw worker values, 0 = none).
    pub debug_port: u64,
    pub exception_port: u64,
}

pub struct ProcessFromSectionRep {
    pub ntstatus: i32,
    pub action: u32,
    /// Process handle **in the worker**, only valid when `action == ACT_ALLOW`.
    pub process: u64,
    pub pid: u32,
}

impl ProcessFromSectionReq {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .u64(self.section)
            .u32(self.access)
            .u32(self.attributes)
            .u64(self.parent)
            .u32(self.flags)
            .str(&self.name)
            .u32(self.in_job)
            .u64(self.debug_port)
            .u64(self.exception_port)
            .finish()
    }
    pub fn decode(b: &[u8]) -> Option<ProcessFromSectionReq> {
        let mut r = Reader::new(b);
        Some(ProcessFromSectionReq {
            section: r.u64()?,
            access: r.u32()?,
            attributes: r.u32()?,
            parent: r.u64()?,
            flags: r.u32()?,
            name: r.str()?,
            in_job: r.u32()?,
            debug_port: r.u64()?,
            exception_port: r.u64()?,
        })
    }
}

impl ProcessFromSectionRep {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new().u32(self.ntstatus as u32).u32(self.action).u64(self.process).u32(self.pid).finish()
    }
    pub fn decode(b: &[u8]) -> Option<ProcessFromSectionRep> {
        let mut r = Reader::new(b);
        Some(ProcessFromSectionRep {
            ntstatus: r.u32()? as i32,
            action: r.u32()?,
            process: r.u64()?,
            pid: r.u32()?,
        })
    }
}
