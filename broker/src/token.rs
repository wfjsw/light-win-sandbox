//! Token construction: `CreateRestrictedToken` over the broker's own token, a
//! restricted SID list the worker has to satisfy as a second half of every access
//! check, and a `DefaultDacl` so the objects it creates stay reachable.
//!
//! `CreateRestrictedToken` accepts only `attrs = 0` in the restricted array on
//! 10.0.26200 (every non-zero attribute answers 87, measured over four SIDs), while
//! the deny array takes every value — the deny-only part therefore rides on
//! `LUA_TOKEN`. No AppContainer, no profile and no `NtCreateLowBoxToken` anywhere.

use std::ffi::c_void;
use std::ptr::null_mut;

use protocol::{free_local, wide};

type HANDLE = *mut c_void;
type BOOL = i32;
type PSID = *mut c_void;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;

const LUA_TOKEN: u32 = 0x4;
const GENERIC_ALL: u32 = 0x1000_0000;
const ACL_REVISION: u32 = 2;
const CONTAINER_INHERIT_ACE: u32 = 0x2;
const OBJECT_INHERIT_ACE: u32 = 0x1;
const TOKEN_DEFAULT_DACL_CLASS: u32 = 6;


#[repr(C)]
struct SidAndAttributes {
    sid: PSID,
    attributes: u32,
}

#[repr(C)]
struct TokenDefaultDacl {
    default_dacl: *mut c_void,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: HANDLE, access: u32, out: *mut HANDLE) -> BOOL;
    fn GetCurrentProcess() -> HANDLE;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn CreateWellKnownSid(kind: i32, domain: PSID, sid: PSID, cb: *mut u32) -> BOOL;
    fn CreateRestrictedToken(
        existing: HANDLE,
        flags: u32,
        disable_count: u32,
        disable: *const SidAndAttributes,
        delete_count: u32,
        delete: *const SidAndAttributes,
        restrict_count: u32,
        restrict: *const SidAndAttributes,
        out: *mut HANDLE,
    ) -> BOOL;
    fn SetTokenInformation(token: HANDLE, class: u32, info: *const c_void, len: u32) -> BOOL;
    fn InitializeAcl(acl: *mut c_void, len: u32, revision: u32) -> BOOL;
    fn AddAccessAllowedAceEx(
        acl: *mut c_void,
        revision: u32,
        flags: u32,
        access: u32,
        sid: *const c_void,
    ) -> BOOL;
    fn ConvertStringSidToSidW(s: *const u16, sid: *mut PSID) -> BOOL;
    fn ConvertSidToStringSidW(sid: PSID, out: *mut *mut u16) -> BOOL;
    fn GetTokenInformation(token: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32)
        -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: HANDLE) -> BOOL;
    fn GetLastError() -> u32;
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

/// Builds a well-known SID into a fresh buffer, kept alive by the caller.
/// The invoking user's own SID, for the token's default DACL.
fn user_sid() -> Option<Vec<u8>> {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut len = 0u32;
        GetTokenInformation(token, 1 /*TokenUser*/, null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let mut sid = Vec::new();
        if GetTokenInformation(token, 1, buf.as_mut_ptr() as *mut c_void, len, &mut len) != 0 {
            let sid_ptr = *(buf.as_ptr() as *const PSID);
            let n = GetLengthSid(sid_ptr as *const c_void);
            sid = std::slice::from_raw_parts(sid_ptr as *const u8, n as usize).to_vec();
        }
        CloseHandle(token);
        if sid.is_empty() { None } else { Some(sid) }
    }
}

fn well_known(kind: i32) -> Option<Vec<u8>> {
    unsafe {
        let mut buf = vec![0u8; 68 /* SECURITY_MAX_SID_SIZE */];
        let mut cb = buf.len() as u32;
        if CreateWellKnownSid(kind, null_mut(), buf.as_mut_ptr() as PSID, &mut cb) == 0 {
            return None;
        }
        Some(buf)
    }
}

/// The broker's own process token, unrestricted.
pub fn base_token() -> Result<HANDLE, String> {
    unsafe {
        let mut base: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut base) == 0 {
            return Err(format!("OpenProcessToken: {}", last_error()));
        }
        Ok(base)
    }
}


/// Diagnostic dump of the worker token (mirrors the probe's inspection).
pub fn dump(token: HANDLE) {
    unsafe {
        let mut len = 0u32;
        GetTokenInformation(token, 11, null_mut(), 0, &mut len);
        let mut rs = vec![0u8; len as usize];
        if GetTokenInformation(token, 11, rs.as_mut_ptr() as *mut c_void, len, &mut len) != 0 {
            eprintln!("[token] restricted count={}", *(rs.as_ptr() as *const u32));
        }

        len = 0;
        GetTokenInformation(token, 25, null_mut(), 0, &mut len);
        let mut il = vec![0u8; len as usize];
        if GetTokenInformation(token, 25, il.as_mut_ptr() as *mut c_void, len, &mut len) != 0 {
            let sid = (*(il.as_ptr() as *const SidAndAttributes)).sid;
            let mut text: *mut u16 = null_mut();
            if ConvertSidToStringSidW(sid, &mut text) != 0 {
                let n = (0..).take_while(|i| *text.add(*i) != 0).count();
                eprintln!("[token] integrity={}", String::from_utf16_lossy(std::slice::from_raw_parts(text, n)));
            }
        }

        len = 0;
        GetTokenInformation(token, 31, null_mut(), 0, &mut len);
        let mut ac = vec![0u8; len as usize];
        if GetTokenInformation(token, 31, ac.as_mut_ptr() as *mut c_void, len, &mut len) != 0 {
            let sid = (*(ac.as_ptr() as *const SidAndAttributes)).sid;
            let mut text: *mut u16 = null_mut();
            if ConvertSidToStringSidW(sid, &mut text) != 0 {
                let n = (0..).take_while(|i| *text.add(*i) != 0).count();
                eprintln!("[token] appcontainer={}", String::from_utf16_lossy(std::slice::from_raw_parts(text, n)));
            }
        }
    }
}


/// Restricted-token worker, no AppContainer anywhere: no profile is created, no
/// `NtCreateLowBoxToken`, no `TokenIsAppContainer`.
///
/// Access is denied by default because the kernel checks the **restricted** SID
/// list as a second half: an object passes only if the normal token *and* one of
/// the restricted SIDs is granted. Only the loader/system paths, the desktop and
/// every stamped grant carry one, so anything else is denied without the hook —
/// and the hook's `allow` path does not care, because the broker opens with its
/// own token and duplicates the handle.
///
/// Privileges are dropped (`DISABLE_MAX_PRIVILEGE`) and the token stays at Low
/// IL, so write-up is denied by the mandatory policy as well. That is the half
/// the token is actually good at; read-up is allowed for Law IL by design.
pub fn restricted_low(extra: &[Vec<u8>], grant: &str) -> Result<HANDLE, String> {
    const DISABLE_MAX_PRIVILEGE: u32 = 0x1;
    const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;
    const SE_GROUP_INTEGRITY: u32 = 0x20;
    #[repr(C)]
    struct TokenIntegrityLevel {
        label: SidAndAttributes,
    }
    unsafe fn sid_of(text: &str) -> Result<PSID, String> {
        let mut sid: PSID = null_mut();
        if ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) == 0 {
            return Err(format!("ConvertStringSidToSid({text}): {}", last_error()));
        }
        Ok(sid)
    }
    let grant_sid = unsafe { sid_of(grant)? };
    let rc = match well_known(18 /* RestrictedCode */) {
        Some(b) => b,
        None => {
            unsafe { free_local(grant_sid) };
            return Err(format!("CreateWellKnownSid(restricted code): {}", unsafe { last_error() }));
        }
    };
    // `S-1-0-0` deny-only first: nothing in a stock system grants it, so the
    // restricted half denies everything a level does not add. `extra` are the
    // SIDs a higher level widens with (system files, desktop/packages); they keep
    // the plain attribute because they must be able to grant.
    // `CreateRestrictedToken` answers 87 for SIDs that came from
    // `ConvertStringSidToSid`; they have to be built with `CreateWellKnownSid`.
    // The NULL SID is the floor. `extra` are the SIDs a higher level widens
    // with; the user SID is among them, so the profile ancestors pass without a
    // DACL write (measured: a single grant on %TEMP% runs over minutes).
    let mut held: Vec<Vec<u8>> = Vec::new();
    match well_known(0 /* WinNullSid */) {
        Some(b) => held.push(b),
        None => {
            unsafe { free_local(grant_sid) };
            return Err(format!("CreateWellKnownSid(null): {}", unsafe { last_error() }));
        }
    }
    held.extend(extra.iter().cloned());
    let entries: Vec<SidAndAttributes> = held
        .iter()
        .enumerate()
        .map(|(_, p)| SidAndAttributes {
            sid: p.as_ptr() as PSID,
            // NOTE: a restricted SID may not carry deny-only on 10.0.26200 —
            // CreateRestrictedToken answers 87 (measured four ways). Deny-only
            // belongs in the deny list, which this builder fills below.
            attributes: 0,
        })
        .collect();
        let base = base_token()?;
    unsafe {
        // Deny-only half. A restricted SID cannot carry the deny-only attribute on
        // this build (87, measured), and `LUA_TOKEN` already marks the admin SIDs
        // deny-only — that is the whole of it. Disabling *every* base group instead
        // takes `Everyone`/`Users` out of the normal half too, and then objects
        // that grant only those (System32, `\KnownDlls`) answer ACCESS_DENIED
        // before the hook is even mapped (measured: stage loader 0xC0000022,
        // child never publishes Ldr).
        let admin = well_known(26 /* Administrators */);
        let disabled: Vec<SidAndAttributes> = admin
            .iter()
            .map(|b| SidAndAttributes { sid: b.as_ptr() as PSID, attributes: 0 })
            .collect();
        let mut token: HANDLE = null_mut();
        let ok = CreateRestrictedToken(
            base,
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            disabled.len() as u32,
            disabled.as_ptr(),
            0,
            null_mut(),
            entries.len() as u32,
            entries.as_ptr(),
            &mut token,
        );
        CloseHandle(base);
        if ok == 0 {
            let e = last_error();
            free_local(grant_sid);
            return Err(format!("CreateRestrictedToken: {e}"));
        }
        // Low IL. A failure is fatal: without it write-up is open.
        let low = match sid_of("S-1-16-4096") {
            Ok(s) => s,
            Err(e) => {
                free_local(grant_sid);
                CloseHandle(token);
                return Err(e);
            }
        };
        let lvl = TokenIntegrityLevel { label: SidAndAttributes { sid: low, attributes: SE_GROUP_INTEGRITY } };
        let set = SetTokenInformation(
            token,
            TOKEN_INTEGRITY_LEVEL_CLASS,
            &lvl as *const _ as *const c_void,
            std::mem::size_of::<TokenIntegrityLevel>() as u32,
        );
        let e = last_error();
        free_local(low);
        if set == 0 {
            free_local(grant_sid);
            CloseHandle(token);
            return Err(format!("SetTokenInformation(integrity): {e}"));
        }

        // Same default DACL as the lowbox path: SYSTEM, Administrators and the
        // invoking user or the broker is denied on its own child, plus the grant
        // SID and the restricted SID, because objects the worker creates are
        // checked against both halves.
        let mut acl_buf = [0u8; 512];
        let acl = acl_buf.as_mut_ptr() as *mut c_void;
        if InitializeAcl(acl, acl_buf.len() as u32, ACL_REVISION) == 0 {
            let e = last_error();
            free_local(grant_sid);
            CloseHandle(token);
            return Err(format!("InitializeAcl: {e}"));
        }
        let mut keep: Vec<Vec<u8>> = Vec::new();
        for known in [22 /* LocalSystem */, 26 /* Administrators */] {
            if let Some(buf) = well_known(known) {
                keep.push(buf);
            }
        }
        if let Some(buf) = user_sid() {
            keep.push(buf);
        }
        let mut sids: Vec<PSID> = keep.iter().map(|b| b.as_ptr() as PSID).collect();
        sids.push(rc.as_ptr() as PSID);
        sids.push(grant_sid);
        for sid in sids {
            if AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
                GENERIC_ALL,
                sid as *const c_void,
            ) == 0
            {
                let e = last_error();
                free_local(grant_sid);
                CloseHandle(token);
                return Err(format!("AddAccessAllowedAceEx: {e}"));
            }
        }
        let info = TokenDefaultDacl { default_dacl: acl };
        let set = SetTokenInformation(
            token,
            TOKEN_DEFAULT_DACL_CLASS,
            &info as *const _ as *const c_void,
            std::mem::size_of::<TokenDefaultDacl>() as u32,
        );
        let e = last_error();
        free_local(grant_sid);
        if set == 0 {
            CloseHandle(token);
            return Err(format!("SetTokenInformation(default dacl): {e}"));
        }
        Ok(token)
    }
}

/// Chrome's ladder cut down to what changes the *token*; the job/UI axis is not
/// implemented yet. Each step widens the readable set and never the writable one.
///
/// `Untrusted`/`Restricted` only differ in what the broker stamps for them, and
/// `Restricted` is what the stage/work grants are for; `Limited` adds the system
/// paths the loader needs, `Interactive` adds the desktop/package ACEs a console
/// app needs, `None` the broker.s own. No level is an AppContainer token, so no
/// package ACE is ever checked.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Level {
    Untrusted,
    Restricted,
    Limited,
    Interactive,
    None,
}

impl Level {
    pub fn parse(s: &str) -> Result<Level, String> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "untrusted" => Level::Untrusted,
            "restricted" => Level::Restricted,
            "limited" => Level::Limited,
            "interactive" => Level::Interactive,
            "none" => Level::None,
            other => return Err(format!("--level: unknown level {other}")),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Level::Untrusted => "untrusted",
            Level::Restricted => "restricted",
            Level::Limited => "limited",
            Level::Interactive => "interactive",
            Level::None => "none",
        }
    }

    /// SID every grant target is stamped with. It has to be one of the SIDs the
    /// token carries, otherwise the worker cannot open even its own stage.
    pub fn grant_sid(self, package: &str) -> String {
        match self {
            Level::Untrusted | Level::Restricted => "S-1-0-0".to_string(),
            // SIDs the profile ancestors already carry, so these levels need no
            // traverse stamping (`%TEMP%` already has RESTRICTED:(RX), the
            // desktop carries the any-package ACE).
            Level::Limited => "S-1-5-12".to_string(),
            Level::Interactive => "S-1-5-15".to_string(),
            _ => package.to_string(),
        }
    }
}

pub fn token_for_level(level: Level) -> Result<HANDLE, String> {
    // The user SID is in every restricted level: the profile directories grant it,
    // so traversal and writing under `%TEMP%` work on the stock ACLs.
    fn with_user(extra: &[i32]) -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = user_sid().into_iter().collect();
        for k in extra {
            if let Some(b) = well_known(*k) {
                v.push(b);
            }
        }
        v
    }

    // No DACL is ever written, so every SID the worker needs to walk and write its
    // own stage/work dirs has to be in this list already granted by the stock ACLs:
    // `%PUBLIC%` grants `INTERACTIVE` (RX,WD,AD) and inherits `(M,DC)` plus
    // `CREATOR OWNER` to the children it creates; `C:\Users` / `C:\` grant
    // `Users`/`Everyone` traverse. `S-1-5-15`/`S-1-5-12` stay as the loader floor
    // (`\KnownDlls`, `\Sessions\N`, the desktop only carry package ACEs).
    // Authenticated Users is the group half of the user identity: a directory the user
    // does not own but may write (an admin-owned tree, `%PUBLIC%` children) grants `AU`,
    // not the user SID. Without it a create there fails 0xC0000022 while the same
    // create succeeds at `--level none` (measured on `_probe/__logs`).
    let extras = [1 /* Everyone */, 17 /* AuthenticatedUsers */, 11 /* INTERACTIVE */, 18 /* RestrictedCode */, 27 /* Users */, 67 /* AnyPackage */];
    match level {
        Level::None => Ok(null_mut()),
        Level::Untrusted | Level::Restricted => {
            restricted_low(&with_user(&extras[1..]), "S-1-0-0")
        }
        Level::Limited => restricted_low(&with_user(&extras), "S-1-5-12"),
        Level::Interactive => restricted_low(&with_user(&extras), "S-1-5-15"),
    }
}
