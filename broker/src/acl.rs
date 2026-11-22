//! Stage and work directories. No DACL is written any more: the worker token
//! carries SIDs the stock ACLs already grant (the user, `Users`, `INTERACTIVE`,
//! `Everyone`), so everything lives under the caller's own `%TEMP%` and nothing is
//! re-ACLed — and nothing is stamped into `%PUBLIC%` either.

use std::fs;
use std::path::PathBuf;

/// Set from `--work` / `--stage`: keeps a run off the profile when the caller
/// points it somewhere else.
pub static WORK_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
pub static STAGE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Default log dir `%TEMP%\sbx-work-<pid>`, or `WORK_DIR`.
pub fn work_root() -> Result<PathBuf, String> {
    if let Some(dir) = WORK_DIR.get() {
        fs::create_dir_all(dir).map_err(|e| format!("create {dir:?}: {e}"))?;
        return Ok(dir.clone());
    }
    let root = std::env::temp_dir().join(format!("sbx-work-{}", std::process::id()));
    fs::create_dir_all(&root).map_err(|e| format!("create {root:?}: {e}"))?;
    Ok(root)
}

/// Staging dir for the hook DLL: `STAGE_DIR`, the profile one, or `%TEMP%`.
pub fn stage_dir() -> Result<PathBuf, String> {
    if let Some(dir) = STAGE_DIR.get() {
        fs::create_dir_all(dir).map_err(|e| format!("create {dir:?}: {e}"))?;
        return Ok(dir.clone());
    }
    if let Some(dir) = std::env::var_os("SBX_STAGE_DIR") {
        let dir = PathBuf::from(dir);
        fs::create_dir_all(&dir).map_err(|e| format!("create {dir:?}: {e}"))?;
        return Ok(dir);
    }
    let dir = std::env::temp_dir().join(format!("sbx-stage-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("create {dir:?}: {e}"))?;
    Ok(dir)
}

/// Hand back this run's stage dir, empty. A pid can be reused by a later run, and
/// a survivor of that earlier run may still map its staged DLL, so a copy into the
/// inherited dir fails with `ERROR_SHARING_VIOLATION` (32). The dir is cleared, and
/// when it cannot be, a numbered sibling is pinned instead — every later
/// `stage_dir` call then answers the sibling, so the hook and its 32-bit
/// counterpart still land in one directory.
pub fn claim_stage() -> Result<PathBuf, String> {
    let base = stage_dir()?;
    let empty = fs::read_dir(&base).map(|mut d| d.next().is_none()).unwrap_or(false);
    if empty {
        return Ok(base);
    }
    if fs::remove_dir_all(&base).and_then(|_| fs::create_dir_all(&base)).is_ok() {
        return Ok(base);
    }
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "stage".to_string());
    for n in 1..64 {
        let cand = base.with_file_name(format!("{name}-r{n}"));
        if fs::create_dir(&cand).is_ok() {
            let _ = STAGE_DIR.set(cand.clone());
            return Ok(cand);
        }
    }
    Err(format!("no free stage dir next to {base:?}"))
}

/// Copies the built hook DLL into the stage dir and hands back its path.
pub fn stage_hook(source: &std::path::Path, name: &str) -> Result<PathBuf, String> {
    let dir = stage_dir()?;
    let target = dir.join(name);
    fs::copy(source, &target).map_err(|e| format!("stage {source:?} -> {target:?}: {e}"))?;
    Ok(target)
}

/// Lowers the mandatory label of `dir` (a SACL label, **not** a DACL write).
///
/// The hook opens its log *before* it is armed, so that open bypasses the relay
/// and is checked by the kernel under the worker token. `%TEMP%` is
/// medium-labelled and a Low token cannot write up, so without this the hook log
/// never appears (`dllmain`/`armed` legs fail; measured). The label is
/// inheritable, so files the worker creates are Low as well.
pub fn label_low(dir: &std::path::Path) {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    const SE_FILE_OBJECT: u32 = 1;
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;
    const ACL_REVISION: u32 = 2;
    const NO_WRITE_UP: u32 = 0x1;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSidToSidW(s: *const u16, sid: *mut *mut c_void) -> i32;
        fn InitializeAcl(acl: *mut c_void, len: u32, rev: u32) -> i32;
        fn AddMandatoryAce(acl: *mut c_void, rev: u32, flags: u32, policy: u32, sid: *const c_void) -> i32;
        fn SetNamedSecurityInfoW(
            name: *mut u16,
            object_type: u32,
            info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(p: *mut c_void) -> *mut c_void;
    }

    let low = protocol::wide("S-1-16-4096");
    let name = protocol::wide(&dir.to_string_lossy());
    unsafe {
        let mut sid: *mut c_void = null_mut();
        if ConvertStringSidToSidW(low.as_ptr(), &mut sid) == 0 {
            return;
        }
        let mut buf = [0u8; 256];
        let acl = buf.as_mut_ptr() as *mut c_void;
        if InitializeAcl(acl, buf.len() as u32, ACL_REVISION) != 0
            && AddMandatoryAce(
                acl,
                ACL_REVISION,
                0x2 | 0x1, // OBJECT_INHERIT | CONTAINER_INHERIT
                NO_WRITE_UP,
                sid,
            ) != 0
        {
            SetNamedSecurityInfoW(
                name.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                acl,
            );
        }
        LocalFree(sid);
    }
}
