//! Shared-memory transport: one pagefile-backed section plus two ready events.
//!
//! Handles, not names. The broker creates the section and both events and
//! duplicates them into the worker it just created, so a worker cannot be
//! spoofed by a process that squats a pipe name — **the section handle is the
//! capability**: holding it is the whole authentication, and nothing on the wire
//! proves anything else. The peer handle recorded at spawn time serves a
//! different purpose: it is waited on, so a session can notice that its worker
//! died instead of blocking on its own event forever. (Who the peer says it is
//! is checked once, by pid, in the handshake — see `server::Session::handshake`.)
//!
//! A frame therefore travels as plain bytes: header plus length plus payload,
//! with the rings below only staging them.
//!
//! Layout (all little-endian):
//! ```text
//! 0x00 u32 magic     0x04 u32 pad
//! 0x08 u64 w2b_head  0x10 u64 w2b_tail      worker -> broker ring
//! 0x18 u64 b2w_head  0x20 u64 b2w_tail      broker -> worker ring
//! 0x40 .. two rings of `SLOTS` slots, `SLOT` bytes each, `u32` length prefix
//! ```
//! Each ring is single-writer/single-reader, so no lock is needed; the only
//! shared mutable words are the head (writer) and tail (reader) counters, and
//! they are released in that order.

use std::ffi::c_void;
use std::time::Instant;

pub const MAGIC: u32 = 0x5458_4B42; // "BKXT"
/// Slots per direction. The channel is request/reply, so this only has to absorb
/// a burst — it is a staging area, not a queue.
pub const SLOTS: usize = 8;
/// One slot has to hold the largest frame a client may build (header, length,
/// payload), otherwise `send` has nowhere to put a large message at all. The
/// payload cap is `MAX_PAYLOAD`, so the slot is derived from it instead of being
/// a second, independently drifting constant.
pub const SLOT: usize = 4 + crate::HEADER_LEN + 4 + crate::MAX_PAYLOAD;
pub const HEADER: usize = 0x40;
pub const W2B_OFF: usize = HEADER;
pub const B2W_OFF: usize = W2B_OFF + SLOTS * SLOT;
pub const SIZE: usize = B2W_OFF + SLOTS * SLOT;

// Section layout pins. The section is created by the broker and mapped by the
// worker, so an accidental change to any input of these expressions is a silent
// wire break (the broker would compute the same wrong number, and a third party —
// tests, probes, a saved dump — would not). Both numbers are checked instead of
// trusted: SLOT = 4 (length) + HEADER_LEN (24) + 4 (slot tag) + MAX_PAYLOAD
// (64 KiB) = 65568, SIZE = HEADER (0x40) + two rings of SLOTS × SLOT = 0x100240.
const _: () = assert!(SLOT == 65568);
const _: () = assert!(SIZE == 0x100240);

const MAGIC_AT: usize = 0x00;
const W2B_HEAD: usize = 0x08;
const W2B_TAIL: usize = 0x10;
const B2W_HEAD: usize = 0x18;
const B2W_TAIL: usize = 0x20;
const NONCE_AT: usize = 0x28;
/// Cross-module worker-side request lock. The injected hook and the early module
/// share this one reply ring, so exactly one of them may have a request in
/// flight. The broker end never holds it across a blocking read.
pub const CHAN_LOCK_AT: usize = 0x30;
/// Set by the worker once the injected hook's Detours are live. Before that the
/// early module lets the token decide, so a loading process keeps the very
/// behaviour it had before early injection existed; policy only governs the
/// running application.
pub const ARMED_AT: usize = 0x38;

const WAIT_OBJECT_0: u32 = 0;
/// Spins before a blocking wait (`recv_timeout`). Tuned by the perfbench probe.
const SPIN: u32 = 2500;
/// Poll period for the shared wake event (see `recv_timeout`).
const WAKE_MS: u32 = 2;
const DEAD_EVERY: u32 = 50;
const INFINITE: u32 = 0xFFFF_FFFF;

#[link(name = "kernel32")]
extern "system" {
    fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
    fn SetEvent(handle: *mut c_void) -> i32;
    fn SwitchToThread() -> i32;
}

/// One end of the channel. `base` is the local mapping, `mine` is the offset of
/// the ring this end writes and `theirs` the one it reads.
pub struct Endpoint {
    base: usize,
    theirs_off: usize,
    their_head: usize,
    their_tail: usize,
    mine_off: usize,
    my_head: usize,
    my_tail: usize,
    /// Signalled after this end wrote; the peer waits on it.
    ev_out: usize,
    /// Waited on for the peer's writes.
    ev_in: usize,
    /// The *peer's process*. Signalled when it dies, which is the only way a
    /// blocked reader ever learns that no reply is coming — the section and the
    /// events keep working after the owner is gone.
    peer: usize,
}

impl Endpoint {
    /// `base` is the local view of the section. `worker` picks the direction.
    pub fn new(
        base: *mut c_void,
        ev_in: *mut c_void,
        ev_out: *mut c_void,
        worker: bool,
        peer: *mut c_void,
    ) -> Endpoint {
        let (mine_off, my_head, my_tail, theirs_off, their_head, their_tail) = if worker {
            (W2B_OFF, W2B_HEAD, W2B_TAIL, B2W_OFF, B2W_HEAD, B2W_TAIL)
        } else {
            (B2W_OFF, B2W_HEAD, B2W_TAIL, W2B_OFF, W2B_HEAD, W2B_TAIL)
        };
        Endpoint {
            base: base as usize,
            theirs_off,
            their_head,
            their_tail,
            mine_off,
            my_head,
            my_tail,
            ev_out: ev_out as usize,
            ev_in: ev_in as usize,
            peer: peer as usize,
        }
    }

    /// True once the peer process has exited. A zero handle means "unknown",
    /// which keeps the broker side (its own process is never dead) simple.
    fn peer_dead(&self) -> bool {
        if self.peer == 0 {
            return false;
        }
        unsafe { WaitForSingleObject(self.peer as *mut c_void, 0) == WAIT_OBJECT_0 }
    }

    fn u64_at(&self, off: usize) -> u64 {
        unsafe { std::ptr::read_volatile((self.base + off) as *const u64) }
    }

    fn set_u64_at(&self, off: usize, v: u64) {
        unsafe { std::ptr::write_volatile((self.base + off) as *mut u64, v) }
    }

    pub fn set_nonce(&self, v: u64) {
        self.set_u64_at(NONCE_AT, v);
    }

    pub fn nonce(&self) -> u64 {
        self.u64_at(NONCE_AT)
    }

    pub fn init_header(&self) {
        self.set_u64_at(W2B_HEAD, 0);
        self.set_u64_at(W2B_TAIL, 0);
        self.set_u64_at(B2W_HEAD, 0);
        self.set_u64_at(B2W_TAIL, 0);
        self.set_u64_at(CHAN_LOCK_AT, 0);
        self.set_u64_at(ARMED_AT, 0);
        unsafe { std::ptr::write_volatile((self.base + MAGIC_AT) as *mut u32, MAGIC) }
    }

    /// Worker-side cross-module request lock (see `CHAN_LOCK_AT`).
    pub fn lock_channel(&self) {
        let p = (self.base + CHAN_LOCK_AT) as *const std::sync::atomic::AtomicU32;
        while unsafe {
            (*p).compare_exchange(0, 1, std::sync::atomic::Ordering::Acquire, std::sync::atomic::Ordering::Relaxed)
        }
        .is_err()
        {
            std::hint::spin_loop();
        }
    }

    pub fn set_armed(&self) {
        self.set_u64_at(ARMED_AT, 1);
    }

    pub fn unlock_channel(&self) {
        let p = (self.base + CHAN_LOCK_AT) as *const std::sync::atomic::AtomicU32;
        unsafe { (*p).store(0, std::sync::atomic::Ordering::Release) };
    }

    pub fn magic_ok(&self) -> bool {
        unsafe { std::ptr::read_volatile((self.base + MAGIC_AT) as *const u32) == MAGIC }
    }

    fn slot(&self, ring_off: usize, index: u64) -> usize {
        self.base + ring_off + (index as usize % SLOTS) * SLOT
    }

    /// Copy one message in. Returns false when the peer has not published one
    /// yet, so callers can poll around a wait.
    pub fn try_recv(&self, out: &mut Vec<u8>) -> Result<bool, String> {
        let tail = self.u64_at(self.their_tail);
        let head = self.u64_at(self.their_head);
        if head == tail {
            return Ok(false);
        }
        // The reader may never be ahead of the writer. When it is, a second
        // reader already advanced this tail (or a stale count survived): every
        // future read would take a slot that is still empty, decode garbage and
        // never see `head == tail` again. The next message lands at `head`, so
        // that is where a desynced tail belongs.
        if head.wrapping_sub(tail) > SLOTS as u64 {
            self.set_u64_at(self.their_tail, head);
            return Ok(false);
        }
        let at = self.slot(self.theirs_off, tail);
        let len = unsafe { std::ptr::read_volatile(at as *const u32) } as usize;
        if len > SLOT - 4 {
            return Err(format!("slot overrun: {len}"));
        }
        out.clear();
        out.extend_from_slice(unsafe { std::slice::from_raw_parts((at + 4) as *const u8, len) });
        // Release the slot only after the copy: the writer waits on `tail`.
        self.set_u64_at(self.their_tail, tail + 1);
        Ok(true)
    }

    /// Block until one message arrives.
    pub fn recv(&self, out: &mut Vec<u8>) -> Result<(), String> {
        self.recv_timeout(out, 0)
    }

    /// `recv` with a deadline. `ms == 0` waits forever; otherwise the call gives
    /// up with `"timeout"` once the deadline passes, which is what a peer that
    /// never gets to run (a native child with no thread yet) needs.
    pub fn recv_timeout(&self, out: &mut Vec<u8>, ms: u32) -> Result<(), String> {
        let started = Instant::now();
        // Both sides answer with a frame that is usually already in the ring or a
        // few hundred ns away; the block-and-wake pair costs tens of microseconds
        // (measured), so a short spin comes first and the event only covers the
        // idle case. `peer_dead` is itself a wait, hence out of the spin.
        let mut spins = 0u32;
        let mut waits = 0u32;
        loop {
            if self.try_recv(out)? {
                return Ok(());
            }
            if spins < SPIN {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            spins = 0;
            // Two waiters (this client and the early module) share `ev_in`, so a
            // wake can be taken by the other one. Short waits keep a stolen wake
            // at a few ms instead of the tens of ms a long block would cost; the
            // dead peer is only polled every `DEAD_EVERY` waits (it is a wait).
            waits += 1;
            if waits % DEAD_EVERY == 0 && self.peer_dead() {
                // One last drain: the peer may have died right after publishing.
                if self.try_recv(out)? {
                    return Ok(());
                }
                return Err(crate::BROKER_DEAD.to_string());
            }
            if ms != 0 && started.elapsed().as_millis() >= ms as u128 {
                return Err("timeout".to_string());
            }
            if self.ev_in != 0 {
                unsafe { WaitForSingleObject(self.ev_in as *mut c_void, WAKE_MS) };
            } else {
                unsafe { SwitchToThread() };
            }
        }
    }

    pub fn heads(&self) -> (usize, u64, u64) {
        (self.base, self.u64_at(self.my_head), self.u64_at(self.my_tail))
    }

    pub fn peer_heads(&self) -> (usize, usize, u64, u64, u64, u64) {
        (self.base, self.ev_in, self.u64_at(self.their_head), self.u64_at(self.their_tail), self.u64_at(self.my_head), self.u64_at(self.my_tail))
    }

    /// Everything needed to tell two mappings of one section apart.
    pub fn debug_state(&self) -> (usize, u64, u64, u64, u64, u64) {
        (
            self.base,
            self.u64_at(MAGIC_AT & 0xffff),
            self.nonce(),
            self.u64_at(self.my_head),
            self.u64_at(self.my_tail),
            self.u64_at(self.their_head),
        )
    }

    /// Publish one message, waiting for a free slot.
    /// Publish one frame. Returns whether the ring was empty: only then does the
    /// peer need a wake, so only then may the caller signal — a ring that was
    /// already non-empty was signalled on its own transition (coalesced wakes).
    fn publish(&self, bytes: &[u8]) -> Result<bool, String> {
        if bytes.len() > SLOT - 4 {
            return Err(format!("message too big: {}", bytes.len()));
        }
        let head = self.u64_at(self.my_head);
        let mut spins = 0u32;
        let mut tail_last = 0u64;
        loop {
            let tail = self.u64_at(self.my_tail);
            if head.wrapping_sub(tail) < SLOTS as u64 {
                tail_last = tail;
                break;
            }
            // The ring is the backpressure and only the peer advances `tail`, so a
            // full ring plus a dead peer is a permanent spin. Measured: after the
            // broker was killed, the ninth relay in killtest.exe (eight slots) never
            // returned, the worker hung there for good and the `broker dead`
            // fall-through that follows `send` was never reached. Give up instead;
            // the caller treats that as BROKER_DEAD and passes the call through.
            spins = spins.wrapping_add(1);
            if spins % 64 == 0 && self.peer_dead() {
                return Err(crate::BROKER_DEAD.to_string());
            }
            unsafe { SwitchToThread() };
        }
        let at = self.slot(self.mine_off, head);
        unsafe {
            std::ptr::write_volatile(at as *mut u32, bytes.len() as u32);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), (at + 4) as *mut u8, bytes.len());
        }
        // Head last: until it moves the slot is invisible to the reader.
        self.set_u64_at(self.my_head, head + 1);
        Ok(head == tail_last)
    }

    pub fn send(&self, bytes: &[u8]) -> Result<(), String> {
        if self.publish(bytes)? && self.ev_out != 0 {
            unsafe { SetEvent(self.ev_out as *mut c_void) };
        }
        Ok(())
    }
}

/// The worker's view of the init block the broker writes into it before the
/// hook loads. `dll` follows the fixed part as a NUL-terminated wide string.
#[repr(C)]
pub struct InitBlock {
    // Plain `u64` slots, not pointers: the broker is 64-bit and a WOW64 child
    // reads the same memory with 4-byte pointers, so the layout has to be fixed
    // by width rather than by target. Handles are stored as `as usize as u64`.
    pub section: u64,
    pub ev_in: u64,
    pub ev_out: u64,
    /// NUL-terminated wide `policy.txt` path the broker loaded, so a worker can
    /// name its own effective rules in a log line. May point at a stale copy —
    /// it is diagnostic only.
    pub rules: u64,
    /// The broker process, SYNCHRONIZE only: a worker blocked on a request has
    /// to be able to notice that the answer will never come.
    pub broker: u64,
    /// The broker's own stdin/stdout/stderr, kept open and inheritable for the
    /// broker's whole life. A child that is reparented to the broker inherits its
    /// handles from the *broker*, so a `StartupInfo` that still names the
    /// caller's handle values hands the child numbers that do not exist in it —
    /// the CRT's `_ioinit` then fails and the process dies with
    /// `STATUS_DLL_INIT_FAILED` (measured on `cmd.exe` as a grandchild). The stub
    /// therefore rewrites the three std slots with these.
    pub std_in: u64,
    pub std_out: u64,
    pub std_err: u64,
    /// Bit 0: the hook runs its bootstrap inline in `DllMain`, on the thread that
    /// holds the loader lock. The broker sets it for every planted block (root
    /// worker and children at any depth); `SbxInit` stays as an idempotent entry.
    pub flags: u64,
    /// Address of the early module's `SbxEarlyLog`, 0 when the module is not
    /// mapped. The hook hands it the trace handle after arming so the early
    /// stubs can record a dead broker (they own those six calls by then).
    pub early: u64,
    /// Worker-side section view the hook mapped, written by `client::attach`
    /// once (diagnostic).
    pub hook_base: u64,
}

/// `InitBlock::flags` bit 0 — see above.
pub const INIT_INLINE_BOOT: u64 = 1;
/// Gate `ws2_32`/`dnsapi` through the broker (`--net`).
pub const INIT_NET: u64 = 2;

pub const INIT_FIXED: usize = std::mem::size_of::<InitBlock>();
pub const INFINITE_WAIT: u32 = INFINITE;
pub const WAIT_OK: u32 = WAIT_OBJECT_0;
