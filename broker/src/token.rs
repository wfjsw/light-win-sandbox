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
#[derive(Clone, Copy)]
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
    fn GetCurrentProcessId() -> u32;
    fn GetTickCount64() -> u64;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Process32FirstW(snap: HANDLE, entry: *mut ProcessEntry32W) -> BOOL;
    fn Process32NextW(snap: HANDLE, entry: *mut ProcessEntry32W) -> BOOL;
    fn OpenProcess(access: u32, inherit: BOOL, pid: u32) -> HANDLE;
}

#[link(name = "advapi32")]
extern "system" {
    fn AdjustTokenPrivileges(token: HANDLE, disable_all: BOOL, new: *const c_void, len: u32, prev: *mut c_void, ret: *mut u32) -> BOOL;
    fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut c_void) -> BOOL;
    fn DuplicateTokenEx(existing: HANDLE, access: u32, attrs: *mut c_void, imp_level: i32, ty: i32, out: *mut HANDLE) -> BOOL;
    fn SetThreadToken(thread: *mut HANDLE, token: HANDLE) -> BOOL;
    fn AllocateLocallyUniqueId(out: *mut c_void) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateToken(
        out: *mut HANDLE,
        access: u32,
        oa: *mut c_void,
        ty: i32,
        auth: *mut c_void,
        expiration: *mut c_void,
        user: *mut c_void,
        groups: *mut c_void,
        privileges: *mut c_void,
        owner: *mut c_void,
        primary: *mut c_void,
        dacl: *mut c_void,
        source: *mut c_void,
    ) -> i32;
}

const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_DUPLICATE: u32 = 0x2;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const SECURITY_IMPERSONATION: i32 = 2;
const TOKEN_IMPERSONATION: i32 = 2;
const TOKEN_PRIMARY: i32 = 1;
const TOKEN_ALL_ACCESS_FULL: u32 = 0x000F_01FF;
const GENERIC_ALL_FULL: u32 = 0x000F_01FF;
const SE_GROUP_MANDATORY: u32 = 1;
const SE_GROUP_ENABLED: u32 = 4;
const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 2;
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

#[repr(C)]
pub struct ProcessEntry32W {
    size: u32,
    usage: u32,
    pid: u32,
    default_heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    pri_class: i32,
    flags: u32,
    exe: [u16; 260],
}

#[repr(C)]
struct TokenUserS { user: SidAndAttributes }
#[repr(C)]
struct TokenOwnerS { owner: PSID }
#[repr(C)]
struct TokenPrimaryS { primary: PSID }
#[repr(C)]
struct TokenDaclS { dacl: *mut c_void }
#[repr(C)]
struct TokenSourceS { name: [u8; 8], id: i64 }
#[repr(C)]
struct PrivHeader { count: u32, pad: u32 }
#[repr(C)]
struct GroupsHeader { count: u32, pad: u32, entries: [SidAndAttributes; 8] }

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
    let base = base_token()?;
    finish_restricted(base, extra, grant)
}

/// Applies the restriction, the Low IL and the default DACL to `base` and takes
/// ownership of it. Split out so a base built by `NtCreateToken` can be finished
/// the same way the broker's own base is.
fn finish_restricted(base: HANDLE, extra: &[Vec<u8>], grant: &str) -> Result<HANDLE, String> {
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
    /// Stable code for the C API.
    pub fn code(self) -> u32 {
        match self {
            Level::Untrusted => 0,
            Level::Restricted => 1,
            Level::Limited => 2,
            Level::Interactive => 3,
            Level::None => 4,
        }
    }
    pub fn from_code(code: u32) -> Option<Level> {
        Some(match code {
            0 => Level::Untrusted,
            1 => Level::Restricted,
            2 => Level::Limited,
            3 => Level::Interactive,
            4 => Level::None,
            _ => return None,
        })
    }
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

/// SIDs a level widens the restricted list with (see `token_for_level`).
fn level_extras(level: Level) -> Vec<Vec<u8>> {
    let extras = [1 /* Everyone */, 17 /* AuthenticatedUsers */, 11 /* INTERACTIVE */, 18 /* RestrictedCode */, 27 /* Users */, 67 /* AnyPackage */];
    let keys: &[i32] = match level {
        Level::Untrusted | Level::Restricted => &extras[1..],
        _ => &extras,
    };
    let mut v: Vec<Vec<u8>> = user_sid().into_iter().collect();
    for k in keys {
        if let Some(b) = well_known(*k) {
            v.push(b);
        }
    }
    v
}

/// Per-run group SID, `S-1-5-21-<a>-<b>-<c>`. Hand-built: the
/// `CreateRestrictedToken` route rejects SIDs from `ConvertStringSidToSid` (87,
/// measured), and a synthetic SID cannot come from `CreateWellKnownSid`. Only the
/// bytes are needed; the text is for the log and the WFP SD.
pub fn new_net_group() -> (Vec<u8>, String) {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = |salt: u64| -> u32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let now = unsafe { GetTickCount64() } ^ ((unsafe { GetCurrentProcessId() } as u64) << 32);
        ((now ^ salt ^ state) >> 17) as u32 | 1
    };
    let a = next(0x9e37_79b9);
    let b = next(0x85eb_ca6b);
    let c = next(0xc2b2_ae35);
    let mut buf = [0u8; 24];
    buf[0] = 1; // revision
    buf[1] = 4; // subauthority count
    buf[7] = 5; // identifier authority 5, big-endian
    buf[8..12].copy_from_slice(&21u32.to_le_bytes());
    buf[12..16].copy_from_slice(&a.to_le_bytes());
    buf[16..20].copy_from_slice(&b.to_le_bytes());
    buf[20..24].copy_from_slice(&c.to_le_bytes());
    (buf.to_vec(), format!("S-1-5-21-{a}-{b}-{c}"))
}

fn enable_debug() -> Result<(), String> {
    #[repr(C)]
    struct Luid { low: u32, high: i32 }
    #[repr(C)]
    struct PrivAttr { luid: Luid, attributes: u32 }
    #[repr(C)]
    struct Tp { count: u32, attr: PrivAttr }
    let mut tok: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) } == 0 {
        return Err(format!("OpenProcessToken: {}", last_error()));
    }
    let mut luid = Luid { low: 0, high: 0 };
    let name = wide("SeDebugPrivilege");
    if unsafe { LookupPrivilegeValueW(null_mut(), name.as_ptr(), &mut luid as *mut Luid as *mut c_void) } == 0 {
        let e = last_error();
        unsafe { CloseHandle(tok) };
        return Err(format!("LookupPrivilegeValue(SeDebugPrivilege): {e}"));
    }
    let tp = Tp { count: 1, attr: PrivAttr { luid, attributes: SE_PRIVILEGE_ENABLED } };
    // No previous state wanted: with one, BufferLength and ReturnLength must be
    // supplied together (omitting ReturnLength answers 998, measured).
    let ok = unsafe { AdjustTokenPrivileges(tok, 0, &tp as *const Tp as *const c_void, 0, null_mut(), null_mut()) };
    let e = last_error();
    unsafe { CloseHandle(tok) };
    if ok == 0 {
        return Err(format!("AdjustTokenPrivileges: {e}"));
    }
    if e == ERROR_NOT_ALL_ASSIGNED {
        return Err("SeDebugPrivilege not held".into());
    }
    Ok(())
}

/// Impersonation handle for a SYSTEM process (winlogon, lsass, services).
fn system_token() -> Result<HANDLE, String> {
    const SNAPPROCESS: u32 = 2;
    let snap = unsafe { CreateToolhelp32Snapshot(SNAPPROCESS, 0) };
    if snap as isize == -1 {
        return Err(format!("Toolhelp snapshot: {}", last_error()));
    }
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut pid = None;
    let mut more = unsafe { Process32FirstW(snap, &mut entry) };
    while more != 0 {
        let name = String::from_utf16_lossy(&entry.exe);
        let leaf = name.split('\0').next().unwrap_or("");
        if ["winlogon.exe", "lsass.exe", "services.exe"].iter().any(|w| w.eq_ignore_ascii_case(leaf)) {
            pid = Some(entry.pid);
            break;
        }
        more = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    let Some(pid) = pid else {
        return Err("no SYSTEM process reachable".into());
    };
    let process = unsafe { OpenProcess(0x1000 /* QUERY_LIMITED */, 0, pid) };
    if process.is_null() {
        return Err(format!("OpenProcess({pid}): {}", last_error()));
    }
    let mut raw: HANDLE = null_mut();
    let ok = unsafe { OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &mut raw) };
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return Err(format!("OpenProcessToken({pid}): {}", last_error()));
    }
    let mut imp: HANDLE = null_mut();
    let ok = unsafe { DuplicateTokenEx(raw, TOKEN_ALL_ACCESS_FULL, null_mut(), SECURITY_IMPERSONATION, TOKEN_IMPERSONATION, &mut imp) };
    let e = last_error();
    unsafe { CloseHandle(raw) };
    if ok == 0 {
        return Err(format!("DuplicateTokenEx: {e}"));
    }
    Ok(imp)
}

/// Primary token whose User stays the real user and whose *groups* carry `group`
/// enabled and mandatory. `NtCreateToken` needs `SeCreateTokenPrivilege`, which
/// only SYSTEM holds, so the call runs under an impersonated SYSTEM token; if no
/// SYSTEM token is reachable it fails instead of falling back.
fn nt_token(group: &[u8]) -> Result<HANDLE, String> {
    let Some(user) = user_sid() else {
        return Err("no user SID".into());
    };
    let mut groups: Vec<Vec<u8>> = vec![user.clone()];
    for k in [1 /* Everyone */, 11 /* INTERACTIVE */, 17 /* AuthenticatedUsers */, 27 /* Users */] {
        if let Some(b) = well_known(k) {
            groups.push(b);
        }
    }
    groups.push(group.to_vec());
    let mut entries = [SidAndAttributes { sid: null_mut(), attributes: 0 }; 8];
    let attrs = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
    for (i, g) in groups.iter().enumerate() {
        entries[i] = SidAndAttributes { sid: g.as_ptr() as PSID, attributes: attrs };
    }
    let gh = GroupsHeader { count: groups.len() as u32, pad: 0, entries };

    let mut acl_buf = vec![0u8; 256];
    let acl = acl_buf.as_mut_ptr() as *mut c_void;
    if unsafe { InitializeAcl(acl, acl_buf.len() as u32, ACL_REVISION) } == 0 {
        return Err(format!("InitializeAcl: {}", last_error()));
    }
    for k in [22 /* LocalSystem */, 26 /* Administrators */] {
        if let Some(b) = well_known(k) {
            unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, 0x3, GENERIC_ALL_FULL, b.as_ptr() as *const c_void) };
        }
    }
    if unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, 0x3, GENERIC_ALL_FULL, user.as_ptr() as *const c_void) } == 0 {
        return Err(format!("AddAccessAllowedAceEx(user): {}", last_error()));
    }
    let dacl = TokenDaclS { dacl: acl };
    let user_s = TokenUserS { user: SidAndAttributes { sid: user.as_ptr() as PSID, attributes: 0 } };
    let owner = TokenOwnerS { owner: user.as_ptr() as PSID };
    let users = well_known(27);
    let primary = TokenPrimaryS { primary: users.as_ref().map(|b| b.as_ptr() as PSID).unwrap_or(user.as_ptr() as PSID) };
    let privileges = PrivHeader { count: 0, pad: 0 };
    let source = TokenSourceS { name: *b"SbxNet\0\0", id: 0 };
    let mut luid = [0u8; 8];
    if unsafe { AllocateLocallyUniqueId(luid.as_mut_ptr() as *mut c_void) } == 0 {
        return Err(format!("AllocateLocallyUniqueId: {}", last_error()));
    }
    let expiration: i64 = 0;

    let impersonate = std::env::var_os("SBX_NO_SYSTEM").is_none();
    let imp = if impersonate {
        enable_debug()?;
        Some(system_token()?)
    } else {
        None
    };
    if let Some(h) = imp {
        unsafe { SetThreadToken(null_mut(), h) };
    }
    let mut token: HANDLE = null_mut();
    let status = unsafe {
        NtCreateToken(
            &mut token,
            TOKEN_ALL_ACCESS_FULL,
            null_mut(),
            TOKEN_PRIMARY,
            luid.as_mut_ptr() as *mut c_void,
            &expiration as *const i64 as *mut c_void,
            &user_s as *const TokenUserS as *mut c_void,
            &gh as *const GroupsHeader as *mut c_void,
            &privileges as *const PrivHeader as *mut c_void,
            &owner as *const TokenOwnerS as *mut c_void,
            &primary as *const TokenPrimaryS as *mut c_void,
            &dacl as *const TokenDaclS as *mut c_void,
            &source as *const TokenSourceS as *mut c_void,
        )
    };
    if impersonate {
        unsafe { SetThreadToken(null_mut(), null_mut()) };
        if let Some(h) = imp {
            unsafe { CloseHandle(h) };
        }
    }
    if status < 0 {
        return Err(format!("NtCreateToken: 0x{status:08x}"));
    }
    Ok(token)
}

/// Token for the WFP axis: the level's restricted token, widened with the per-run
/// group in both halves (the filter's SD runs an access check on the group, and a
/// restricted token must also pass the restricting half).
pub fn token_with_net_group(level: Level) -> Result<(HANDLE, Vec<u8>, String), String> {
    let (bytes, text) = new_net_group();
    let base = nt_token(&bytes)?;
    if level == Level::None {
        return Ok((base, bytes, text));
    }
    let mut extras = level_extras(level);
    extras.push(bytes.clone());
    finish_restricted(base, &extras, &level.grant_sid("")).map(|t| (t, bytes, text))
}

pub fn token_for_level(level: Level) -> Result<HANDLE, String> {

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
    if level == Level::None {
        return Ok(null_mut());
    }
    restricted_low(&level_extras(level), &level.grant_sid(""))
}

#[cfg(test)]
mod net_group_tests {
    use super::*;

    /// The WFP axis rests on this: the group is in the token's *normal* half,
    /// enabled, and the token is not an AppContainer.
    #[test]
    fn net_group_token_carries_the_group() {
        // `NtCreateToken` needs a SYSTEM impersonation, so an unelevated run skips.
        if let Err(e) = enable_debug() {
            eprintln!("skipped: {e}");
            return;
        }
        let (token, bytes, text) = token_with_net_group(Level::Restricted).expect("token");
        assert!(text.starts_with("S-1-5-21-"));
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, 2 /*Groups*/, null_mut(), 0, &mut len) };
        assert!(len >= 8, "groups length {len}");
        let mut buf = vec![0u8; len as usize];
        let ok = unsafe { GetTokenInformation(token, 2, buf.as_mut_ptr() as *mut c_void, len, &mut len) };
        assert!(ok != 0, "TokenGroups: {}", last_error());
        let count = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let mut found = false;
        for i in 0..count as usize {
            let at = 8 + i * 16;
            let sid = unsafe { *(buf.as_ptr().add(at) as *const PSID) };
            let n = unsafe { GetLengthSid(sid as *const c_void) } as usize;
            if n == bytes.len() && unsafe { std::slice::from_raw_parts(sid as *const u8, n) } == &bytes[..] {
                let attrs = u32::from_le_bytes(buf[at + 8..at + 12].try_into().unwrap());
                assert!(attrs & SE_GROUP_ENABLED != 0, "group disabled");
                found = true;
            }
        }
        assert!(found, "group missing from the token");
        let mut ac = 1u32;
        let mut l = 4u32;
        unsafe { GetTokenInformation(token, 29 /*IsAppContainer*/, &mut ac as *mut u32 as *mut c_void, 4, &mut l) };
        assert_eq!(ac, 0, "must not be an AppContainer");
        unsafe { CloseHandle(token) };
    }
}
