//! Policy. Small on purpose: every rule here is a place a bug widens the sandbox.
//!
//! The hook is not the boundary — the broker token decides what a forwarded
//! handle can do — but the *choice* of what to forward is policy and lives here.
//!
//! Two tables, deliberately different in shape:
//! * processes — a pid membership test against the sandbox tree (there is no
//!   meaningful path to write a rule against);
//! * objects (files, registry keys) — a first-match rule list loaded from
//!   `policy.txt`, see `rules.rs`.

use std::collections::HashSet;

pub use crate::rules::{Action, Rules};

pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_SUCCESS: i32 = 0;
/// The answer to a request that could not even be decoded (short body).
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
/// A handle that is not in the caller's table (or closed since).
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
/// The handle exists but is the wrong object class for the call.
pub const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xC000_0024u32 as i32;

/// Rights the broker is willing to hand out on a foreign process by default.
pub const CLAMP: u32 = 0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/
    | 0x0400 /*PROCESS_QUERY_INFORMATION*/
    | 0x0010 /*PROCESS_VM_READ*/;

/// Everything a process handle can carry; only used for tree members.
pub const PROCESS_ALL: u32 = 0x1F_FFFF;

pub struct Policy {
    /// PIDs that belong to the sandbox tree (workers and their children).
    workers: HashSet<u32>,
    /// Greater access allowed on tree members (terminate/dup for tooling).
    pub tree_extra: u32,
    pub rules: Rules,
    /// Counted separately from `workers.len()`: a pid can be admitted while the
    /// session it belongs to never attaches, and the ceiling must not depend on
    /// session bookkeeping.
    live: usize,
}

impl Policy {
    pub fn new(rules: Rules) -> Self {
        Policy {
            workers: HashSet::new(),
            tree_extra: 0x0001 /*TERMINATE*/
                | 0x0040 /*DUP_HANDLE*/
                | 0x0100 /*SET_INFORMATION*/,
            rules,
            live: 0,
        }
    }

    /// Admits `pid` **if** the ceiling still has room, in one step.
    ///
    /// [`can_spawn`](Self::can_spawn) followed by [`add_worker`](Self::add_worker)
    /// is two lock acquisitions with a spawn in between; eight parallel launches
    /// (the `storm` case) all passed the check before the first one registered and
    /// the tree ran past `max_workers`. Returns `false` when the pid was refused
    /// (its slot is not occupied then) and `true` when it is now in the tree.
    pub fn try_add_worker(&mut self, pid: u32) -> bool {
        if self.workers.contains(&pid) {
            return true;
        }
        if !self.can_spawn() {
            return false;
        }
        self.add_worker(pid);
        true
    }

    pub fn add_worker(&mut self, pid: u32) {
        if self.workers.insert(pid) {
            self.live += 1;
        }
    }

    pub fn remove_worker(&mut self, pid: u32) {
        if self.workers.remove(&pid) {
            self.live = self.live.saturating_sub(1);
        }
    }

    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    pub fn max_workers(&self) -> usize {
        self.rules.max_workers
    }

    /// Returns the rights to request, or a denial status.
    pub fn decide(&self, target_pid: u32, desired: u32) -> Result<u32, i32> {
        let in_tree = self.workers.contains(&target_pid);
        // A worker's own child is not "some foreign process": the worker stands
        // in for a creator that would have got exactly what it asked for out of
        // NtCreateUserProcess. Clamping those handles to CLAMP breaks the
        // kernelbase post-create work — it starts with a PEB write through the
        // handle, which needs VM_WRITE|VM_OPERATION and fails ACCESS_DENIED.
        let ceiling = if in_tree { CLAMP | self.tree_extra | PROCESS_ALL } else { CLAMP };
        // Never widen: the caller asked for something inside the ceiling only.
        let granted = desired & ceiling;
        if granted == 0 && desired != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(granted)
    }

    /// Object decision. `path` is normalized; `None` means "could not name it",
    /// which resolves to the default action (never to an allow from a rule).
    pub fn decide_object(&self, kind: u32, path: Option<&str>) -> Action {
        match path {
            Some(p) => self.rules.decide(kind, p),
            // An unresolved name is only its class's own business for
            // directories (they pass); a file or key falls to the policy
            // default, as before — `decide(kind, "")` would otherwise let every
            // absolute pattern "reach" the empty path and answer `allow`.
            None if kind == protocol::OPEN_DIR => Action::Pass,
            None => self.rules.default,
        }
    }

    pub fn decide_net(&self, kind: u32, value: &str, port: u16) -> (Action, u16) {
        self.rules.decide_net(kind, value, port)
    }

    pub fn can_spawn(&self) -> bool {
        self.live < self.rules.max_workers
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use super::*;

    /// Unique per call: several tests ask for the same `max` and the tests run in
    /// parallel, so a shared path had one test reading the file another was
    /// rewriting (a flaky `try_add_worker_is_atomic`).
    fn policy(max: usize) -> Policy {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir()
            .join(format!("sbxpol-{}-{max}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.txt");
        std::fs::write(&path, format!("max_workers {max}\ndefault pass\n")).unwrap();
        Policy::new(Rules::load(&path).unwrap())
    }

    /// The old call shape: check, then (much later, after the spawn) register.
    fn admit_two_step(p: &Mutex<Policy>, pid: u32) -> bool {
        if !p.lock().unwrap().can_spawn() {
            return false;
        }
        // Stands in for the whole spawn that happens between the two calls.
        std::thread::sleep(std::time::Duration::from_millis(2));
        p.lock().unwrap().add_worker(pid);
        true
    }

    #[test]
    fn two_step_admission_overshoots_the_ceiling() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let p = Mutex::new(policy(1));
        let admitted = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for pid in 0..8u32 {
                let p = &p;
                let admitted = &admitted;
                s.spawn(move || {
                    if admit_two_step(p, pid) {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        let count = p.lock().unwrap().worker_count();
        eprintln!("max_workers=1, 8 threads, two-step admission admitted {count}");
        assert!(count > 1, "two-step admission stayed within the ceiling");
    }

    #[test]
    fn try_add_worker_is_atomic() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let p = Mutex::new(policy(1));
        let admitted = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for pid in 0..8u32 {
                let p = &p;
                let admitted = &admitted;
                s.spawn(move || {
                    if p.lock().unwrap().try_add_worker(pid) {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(admitted.load(Ordering::SeqCst), 1);
        assert_eq!(p.lock().unwrap().worker_count(), 1);
    }

    /// The rollback an adopt failure depends on: the slot comes back and the pid
    /// drops to the foreign clamp again (no PROCESS_ALL for a released pid).
    #[test]
    fn remove_worker_returns_the_slot_and_the_clamp() {
        let mut p = policy(1);
        assert!(p.try_add_worker(10));
        assert_eq!(p.decide(10, PROCESS_ALL).unwrap(), PROCESS_ALL);
        p.remove_worker(10);
        assert!(p.can_spawn());
        assert_eq!(p.decide(10, PROCESS_ALL).unwrap(), PROCESS_ALL & CLAMP);
        assert!(p.try_add_worker(11));
    }

    #[test]
    fn ceiling_never_widens() {
        let mut p = policy(4);
        p.add_worker(10);
        assert_eq!(p.decide(10, PROCESS_ALL).unwrap(), PROCESS_ALL);
        assert_eq!(p.decide(99, PROCESS_ALL).unwrap(), PROCESS_ALL & CLAMP);
        assert_eq!(p.decide(99, 0x1000 | 0x0020).unwrap(), 0x1000);
    }

    #[test]
    fn ceiling_is_the_configured_one() {
        let mut p = policy(2);
        assert!(p.can_spawn());
        p.add_worker(1);
        p.add_worker(1); // same pid twice must not count twice
        assert_eq!(p.worker_count(), 1);
        p.add_worker(2);
        assert!(!p.can_spawn());
        p.remove_worker(1);
        assert!(p.can_spawn());
    }

    #[test]
    fn unnamed_object_uses_default_not_a_rule() {
        let mut p = policy(1);
        p.rules = {
            let dir = std::env::temp_dir().join(format!("sbxpol-unnamed-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("policy.txt");
            std::fs::write(&path, "default deny\nfile * allow\n").unwrap();
            Rules::load(&path).unwrap()
        };
        assert!(matches!(p.decide_object(protocol::OPEN_FILE, None), Action::Deny));
        assert!(matches!(p.decide_object(protocol::OPEN_FILE, Some("C:\\A")), Action::Allow));
    }
}
