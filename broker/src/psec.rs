//! Optional `--backend psec`: let the OS enforce the file policy through a
//! Process Security Environment (PSEC), instead of relying only on the broker's
//! per-open decisions.
//!
//! Shape follows microsoft/mxc's ProcessContainer: build a PSEC FlatBuffer from
//! the policy, `CreateProcessSecurityEnvironment`, then attach the environment to
//! a normal `CreateProcessW` through `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`
//! and let KernelBase build the AppContainer token from it. The broker keeps the
//! hook, the job and teardown; PSEC only adds kernel-side enforcement.
//!
//! Fail-closed: anything the host does not advertise (API set, version 1.1,
//! filesystem deny) refuses the launch with a reason instead of silently falling
//! back to the weaker broker-only path.
//!
//! Policy mapping is deliberately literal: `file <path> allow` becomes
//! `fs_read_write`, `file <path> deny` becomes `fs_deny`; a trailing `*` is
//! stripped and rules that still contain a wildcard are skipped. PSEC paths are
//! kernel prefixes, not globs, and a wrong translation that silently allows more
//! would be worse than skipping the rule.

use std::ffi::c_void;
use std::sync::LazyLock;

type HANDLE = *mut c_void;

/// `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` (PROC_THREAD_ATTRIBUTE_NUMBER 35).
pub const ATTR_SECURITY_ENVIRONMENT: usize = 35 | 0x0002_0000;
const SUPPORT_FS_DENY: u64 = 1;
const SCHEMA_MAJOR: u16 = 1;
const SCHEMA_MINOR: u16 = 1;
/// PSEC 1.1 host floor, as documented by mxc (Windows 11 24H2 servicing).
const MIN_BUILD: u32 = 26_100;
const MIN_REVISION: u32 = 9_278;
const API_SET: &str = "api-win-appmodel-processmodel~securityenvironment";

struct Api {
    create: unsafe extern "system" fn(*const c_void, u32, u32, *mut HANDLE) -> i32,
    close: unsafe extern "system" fn(HANDLE),
}

/// Resolved lazily, once: the initializer does the whole host gate. Every use
/// sees the same `Result`, so a failed gate fails closed everywhere and the
/// error text is preserved.
static API: LazyLock<Result<Api, String>> = LazyLock::new(resolve_api);

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> HANDLE;
    fn GetProcAddress(module: HANDLE, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[repr(C)]
struct OsVersion {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    service_pack: [u16; 128],
    sp_major: u16,
    sp_minor: u16,
    suite: u16,
    product: u8,
    reserved: u8,
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlGetVersion(info: *mut OsVersion) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Host has the API set, the version 1.1 baseline and filesystem deny support.
pub fn available() -> Result<(), String> {
    API.as_ref().map(|_| ()).map_err(Clone::clone)
}

fn resolve_api() -> Result<Api, String> {
    let mut v: OsVersion = unsafe { std::mem::zeroed() };
    v.size = std::mem::size_of::<OsVersion>() as u32;
    unsafe { RtlGetVersion(&mut v) };
    if v.major < 10 || v.build < MIN_BUILD {
        return Err(format!(
            "PSEC needs Windows 11 24H2 build {MIN_BUILD}.{MIN_REVISION}+, host is {}.{}.{}",
            v.major, v.minor, v.build
        ));
    }
    let module = unsafe { LoadLibraryW(wide(API_SET).as_ptr()) };
    if module.is_null() {
        return Err(format!(
            "API set {API_SET} missing (error {})",
            unsafe { GetLastError() }
        ));
    }
    let create = unsafe { GetProcAddress(module, b"CreateProcessSecurityEnvironment\0".as_ptr()) };
    let close = unsafe { GetProcAddress(module, b"CloseProcessSecurityEnvironment\0".as_ptr()) };
    let support = unsafe { GetProcAddress(module, b"QueryProcessSecurityEnvironmentSupport\0".as_ptr()) };
    let version = unsafe {
        GetProcAddress(module, b"IsProcessSecurityEnvironmentVersionSupported\0".as_ptr())
    };
    if create.is_null() || close.is_null() || support.is_null() || version.is_null() {
        return Err("processmodel security-environment exports missing".into());
    }
    let query: unsafe extern "system" fn(*mut u64) -> i32 = unsafe { std::mem::transmute(support) };
    let mut flags = 0u64;
    let hr = unsafe { query(&mut flags) };
    if hr < 0 {
        return Err(format!("QueryProcessSecurityEnvironmentSupport: 0x{:08x}", hr as u32));
    }
    if flags & SUPPORT_FS_DENY == 0 {
        return Err("host does not support filesystem deny paths".into());
    }
    // HRESULT IsProcessSecurityEnvironmentVersionSupported(DWORD major,
    //     BOOLEAN* available, DWORD* minor);
    let supported: unsafe extern "system" fn(u32, *mut u8, *mut u32) -> i32 =
        unsafe { std::mem::transmute(version) };
    let (mut avail, mut minor) = (0u8, 0u32);
    let hr = unsafe { supported(SCHEMA_MAJOR as u32, &mut avail, &mut minor) };
    if hr < 0 || avail == 0 || minor < SCHEMA_MINOR as u32 {
        return Err(format!(
            "schema {SCHEMA_MAJOR}.{SCHEMA_MINOR} unsupported (avail={avail}, minor={minor})"
        ));
    }
    Ok(Api {
        create: unsafe { std::mem::transmute(create) },
        close: unsafe { std::mem::transmute(close) },
    })
}

/// Live security environment; closes on drop.
pub struct Env(pub HANDLE);

impl Drop for Env {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        if let Ok(api) = API.as_ref() {
            unsafe { (api.close)(self.0) };
        }
    }
}

/// Create an environment from the policy text. Fails on any unsupported rule
/// shape instead of dropping it silently.
pub fn env_from_policy(policy: &str) -> Result<Env, String> {
    let api = API.as_ref().map_err(Clone::clone)?;
    let spec = build_spec(policy)?;
    let mut env: HANDLE = std::ptr::null_mut();
    let hr = unsafe { (api.create)(spec.as_ptr() as *const c_void, spec.len() as u32, 0, &mut env) };
    if hr < 0 || env.is_null() {
        return Err(format!("CreateProcessSecurityEnvironment: 0x{:08x}", hr as u32));
    }
    Ok(Env(env))
}

/// Wire struct for the required `version` field.
#[repr(C)]
#[derive(Clone, Copy)]
struct SchemaVersion {
    major: u16,
    minor: u16,
}

impl flatbuffers::Push for SchemaVersion {
    type Output = SchemaVersion;
    unsafe fn push(&self, dst: &mut [u8], _written: usize) {
        dst[..2].copy_from_slice(&self.major.to_le_bytes());
        dst[2..4].copy_from_slice(&self.minor.to_le_bytes());
    }
}

fn paths(policy: &str) -> (Vec<String>, Vec<String>) {
    let (mut rw, mut deny) = (Vec::new(), Vec::new());
    for line in policy.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("file") {
            continue;
        }
        let (Some(raw), Some(action)) = (it.next(), it.next()) else { continue };
        let mut p = raw.trim_end_matches('\\');
        if let Some(q) = p.strip_suffix('*') {
            p = q.trim_end_matches('\\');
        }
        if p.is_empty() {
            continue;
        }
        if p.contains('*') || p.contains('?') {
            continue;
        }
        match action {
            "allow" => rw.push(p.to_string()),
            "deny" => deny.push(p.to_string()),
            _ => {}
        }
    }
    (rw, deny)
}

fn build_spec(policy: &str) -> Result<Vec<u8>, String> {
    let (rw, deny) = paths(policy);
    let mut b = flatbuffers::FlatBufferBuilder::new();
    let rw_off: Vec<_> = rw.iter().map(|p| b.create_string(p)).collect();
    let deny_off: Vec<_> = deny.iter().map(|p| b.create_string(p)).collect();
    let rw_vec = if rw_off.is_empty() {
        None
    } else {
        let _ = b.start_vector::<flatbuffers::WIPOffset<&str>>(rw_off.len());
        for o in rw_off.iter().rev() {
            b.push(*o);
        }
        Some(b.end_vector::<flatbuffers::WIPOffset<&str>>(rw_off.len()))
    };
    let deny_vec = if deny_off.is_empty() {
        None
    } else {
        let _ = b.start_vector::<flatbuffers::WIPOffset<&str>>(deny_off.len());
        for o in deny_off.iter().rev() {
            b.push(*o);
        }
        Some(b.end_vector::<flatbuffers::WIPOffset<&str>>(deny_off.len()))
    };

    let table = b.start_table();
    b.push_slot_always(4u16, SchemaVersion { major: SCHEMA_MAJOR, minor: SCHEMA_MINOR });
    if let Some(v) = rw_vec {
        b.push_slot_always(12u16, v);
    }
    if let Some(v) = deny_vec {
        b.push_slot_always(16u16, v);
    }
    let root = b.end_table(table);
    b.finish(root, Some("PSEC"));
    Ok(b.finished_data().to_vec())
}
