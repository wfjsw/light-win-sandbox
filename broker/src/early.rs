//! Broker side of the early hook: map the freestanding module into a suspended
//! child and patch its ntdll file stubs before the loader runs.
//!
//! Called while the child is still suspended at loader stage 0, after the channel
//! exists and before anything resumes it. Only ntdll is mapped in the child at
//! that point, so the module imports nothing else and the broker resolves its
//! imports against its own ntdll (same base in every process of this boot).
//!
//! Each stub is replaced with a 14-byte `jmp [rip+0]` + address, and the original
//! 24-byte stub is copied verbatim into the module's data block. The stub is
//! self-contained: its SharedUserData address is absolute, so the copy needs no
//! fixup. `LdrpDetectDetour` notices the prologue and drops to serial loading,
//! which is also what makes the later Detours transaction safe.
//!
//! Failure is not fatal: the injected hook still arms from the loader a moment
//! later, exactly as before. The caller logs the reason and continues.

use std::ffi::c_void;

type HANDLE = *mut c_void;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;

const STUBS: [&str; 4] = ["NtCreateFile", "NtOpenFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile"];
/// The stable prologue of an unhooked x64 syscall stub: `mov r10, rcx; mov eax, SSN`.
const STUB_PREFIX: [u8; 4] = [0x4C, 0x8B, 0xD1, 0xB8];
/// `syscall` after the `jne` — pinned so a stub of another shape (or an ntdll
/// already hooked by somebody else) is refused instead of half-patched.
const STUB_SYSCALL: [u8; 2] = [0x0F, 0x05];
const STUB_SYSCALL_AT: usize = 18;

const MAX_PAYLOAD: usize = 65536;
const HEADER: usize = 24;
const TX_LEN: usize = HEADER + 4 + MAX_PAYLOAD;

/// Mapped image plus the ctl fields the broker fills. Layout must match
/// `EARLY_CTL` in `tools/early/early.c`; the offsets used below are pinned.
#[repr(C)]
struct Ctl {
    magic: u64,
    block: u64,
    self_base: u64,
    ready: u64,
    dead: u64,
    lock: u64,
    req: u64,
    orig: [u64; 4],
    hooks: [u64; 4],
    stubs: [u64; 4],
    orig_bytes: [[u8; 32]; 4],
    view: u64,
    ev_in: u64,
    ev_out: u64,
    broker: u64,
    section: u64,
    log: u64,
    dead_logged: u64,
    rsvd: [u64; 2],
    tx: [u8; TX_LEN],
    rx: [u8; TX_LEN],
}
const _: () = assert!(std::mem::offset_of!(Ctl, orig) == 56);
const _: () = assert!(std::mem::offset_of!(Ctl, hooks) == 88);
const _: () = assert!(std::mem::offset_of!(Ctl, stubs) == 120);
const _: () = assert!(std::mem::offset_of!(Ctl, orig_bytes) == 152);
const _: () = assert!(std::mem::offset_of!(Ctl, section) == 312);
const _: () = assert!(std::mem::offset_of!(Ctl, log) == 320);
const _: () = assert!(std::mem::offset_of!(Ctl, rsvd) == 336);
const _: () = assert!(std::mem::offset_of!(Ctl, tx) == 352);
const _: () = assert!(std::mem::offset_of!(Ctl, rx) == 352 + TX_LEN);
const CTL_MAGIC: u64 = 0x314C_4354_5842_53; // "SBXTCL1"

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> HANDLE;
    fn GetProcAddress(module: HANDLE, name: *const u8) -> *mut c_void;
    fn VirtualAllocEx(process: HANDLE, at: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFreeEx(process: HANDLE, at: *mut c_void, size: usize, kind: u32) -> i32;
    fn VirtualProtectEx(process: HANDLE, at: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
    fn WriteProcessMemory(process: HANDLE, at: *mut c_void, from: *const c_void, len: usize, wrote: *mut usize) -> i32;
    fn FlushInstructionCache(process: HANDLE, base: *const c_void, size: usize) -> i32;
    fn GetLastError() -> u32;
}

struct Pe {
    image: Vec<u8>,
    base: u64,
    size: usize,
    headers: usize,
    sections: Vec<(usize, usize, u32)>,
    export_rva: usize,
    log_rva: usize,
    reloc_rva: usize,
    reloc_size: usize,
    imports: Vec<(String, usize)>,
}

fn rd16(b: &[u8], at: usize) -> u32 {
    u16::from_le_bytes([b[at], b[at + 1]]) as u32
}
fn rd32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn wr64(v: &mut [u8], at: usize, x: u64) {
    v[at..at + 8].copy_from_slice(&x.to_le_bytes());
}

fn read_image(dll: &str) -> Result<Vec<u8>, String> {
    let dir = std::path::Path::new(dll).parent().ok_or("hook path has no parent")?;
    let path = dir.join("sbbroker_early.dll");
    std::fs::read(&path).map_err(|e| format!("read {path:?}: {e}"))
}

/// Parse enough of the PE to map it: headers, sections, export, relocations,
/// imports. Refuses anything that is not the x64 module `early.c` builds.
fn parse(file: &[u8]) -> Result<Pe, String> {
    if file.len() < 0x40 || rd16(file, 0) != 0x5A4D {
        return Err("not a PE (DOS magic)".into());
    }
    let nt = rd32(file, 0x3C) as usize;
    if nt + 0x100 > file.len() || rd32(file, nt) != 0x0000_4550 {
        return Err("not a PE (NT signature)".into());
    }
    if rd16(file, nt + 4) != 0x8664 {
        return Err("early module is not x64".into());
    }
    let sections_n = rd16(file, nt + 6) as usize;
    let opt_size = rd16(file, nt + 20) as usize;
    let opt = nt + 24;
    let base = u64::from(rd32(file, opt + 0x18)) | ((rd32(file, opt + 0x1C) as u64) << 32);
    let image_size = rd32(file, opt + 0x38) as usize;
    let headers_size = (rd32(file, opt + 0x3C) as usize).min(image_size);
    if image_size == 0 || image_size > 16 << 20 || sections_n > 32 {
        return Err("implausible image size".into());
    }
    let export = rd32(file, opt + 0x70) as usize;
    let import = rd32(file, opt + 0x78) as usize;
    let reloc = (rd32(file, opt + 0x98) as usize, rd32(file, opt + 0x9C) as usize);

    let mut image = vec![0u8; image_size];
    let copy = headers_size.min(file.len());
    image[..copy].copy_from_slice(&file[..copy]);

    let sec_at = opt + opt_size;
    let mut sections = Vec::with_capacity(sections_n);
    for i in 0..sections_n {
        let at = sec_at + i * 40;
        if at + 40 > file.len() {
            return Err("truncated section table".into());
        }
        let rva = rd32(file, at + 12) as usize;
        let raw_size = rd32(file, at + 16) as usize;
        let raw_at = rd32(file, at + 20) as usize;
        let chars = rd32(file, at + 36);
        let len = raw_size.min(image_size.saturating_sub(rva));
        let copy = len.min(file.len().saturating_sub(raw_at));
        if copy > 0 {
            image[rva..rva + copy].copy_from_slice(&file[raw_at..raw_at + copy]);
        }
        sections.push((rva, len, chars));
    }

    // The single export the broker needs.
    if export == 0 || export + 40 > image_size {
        return Err("no export directory".into());
    }
    let n_names = rd32(&image, export + 24) as usize;
    let names_rva = rd32(&image, export + 32) as usize;
    let ords_rva = rd32(&image, export + 36) as usize;
    if n_names == 0 || n_names > 64 {
        return Err("no exports".into());
    }
    let mut export_rva = 0usize;
    for i in 0..n_names {
        let name_rva = rd32(&image, names_rva + i * 4) as usize;
        let end = image[name_rva..].iter().position(|&c| c == 0).unwrap_or(0);
        if &image[name_rva..name_rva + end] == b"SbxEarlyCtl" {
            let ord = rd16(&image, ords_rva + i * 2) as usize;
            let eat = rd32(&image, export + 28) as usize;
            export_rva = rd32(&image, eat + ord * 4) as usize;
            break;
        }
    }
    if export_rva == 0 {
        return Err("SbxEarlyCtl not exported".into());
    }
    if export_rva + std::mem::size_of::<Ctl>() > image_size {
        return Err("ctl outside the image".into());
    }
    // The death-notice entry: the hook passes its trace handle here after arming.
    let mut log_rva = 0usize;
    for i in 0..n_names {
        let name_rva = rd32(&image, names_rva + i * 4) as usize;
        let end = image[name_rva..].iter().position(|&c| c == 0).unwrap_or(0);
        if &image[name_rva..name_rva + end] == b"SbxEarlyLog" {
            let ord = rd16(&image, ords_rva + i * 2) as usize;
            let eat = rd32(&image, export + 28) as usize;
            log_rva = rd32(&image, eat + ord * 4) as usize;
            break;
        }
    }
    if log_rva == 0 {
        return Err("SbxEarlyLog not exported".into());
    }
    if u64::from_le_bytes(image[export_rva..export_rva + 8].try_into().unwrap()) != CTL_MAGIC {
        return Err("ctl magic mismatch (stale sbbroker_early.dll?)".into());
    }

    // Imports. Names come from the lookup table and are written into the IAT;
    // an import with no lookup table uses the IAT and is already bound.
    let mut imports = Vec::new();
    if import != 0 {
        let mut at = import;
        loop {
            if at + 20 > image_size {
                return Err("truncated import table".into());
            }
            let name_rva = rd32(&image, at + 12) as usize;
            let lookup = rd32(&image, at) as usize;
            let iat = rd32(&image, at + 16) as usize;
            if name_rva == 0 {
                break;
            }
            let end = image[name_rva..].iter().position(|&c| c == 0).unwrap_or(0);
            let module = String::from_utf8_lossy(&image[name_rva..name_rva + end]).into_owned();
            if !module.eq_ignore_ascii_case("ntdll.dll") {
                return Err(format!("early module imports {module}"));
            }
            let names = if lookup != 0 { lookup } else { iat };
            let mut i = 0usize;
            loop {
                let t = names + i * 8;
                if t + 8 > image_size {
                    return Err("truncated thunks".into());
                }
                let v = u64::from_le_bytes(image[t..t + 8].try_into().unwrap());
                if v == 0 {
                    break;
                }
                if v & (1 << 63) != 0 {
                    return Err("ordinal import".into());
                }
                let n = (v as usize) + 2;
                let end = image[n..].iter().position(|&c| c == 0).unwrap_or(0);
                imports.push((String::from_utf8_lossy(&image[n..n + end]).into_owned(), iat + i * 8));
                i += 1;
            }
            at += 20;
        }
    }

    if reloc.0 == 0 || reloc.0 + reloc.1 > image_size {
        return Err("no relocations (link /FIXED:NO)".into());
    }
    Ok(Pe {
        image,
        base,
        size: image_size,
        headers: headers_size,
        sections,
        export_rva,
        log_rva,
        reloc_rva: reloc.0,
        reloc_size: reloc.1,
        imports,
    })
}

fn relocate(image: &mut [u8], rva: usize, total: usize, delta: u64) -> Result<(), String> {
    if delta == 0 {
        return Ok(());
    }
    let end = rva + total;
    let mut at = rva;
    while at + 8 <= end {
        let page = u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(image[at + 4..at + 8].try_into().unwrap()) as usize;
        if size < 8 || at + size > end {
            break;
        }
        let mut p = at + 8;
        while p + 2 <= at + size {
            let entry = u16::from_le_bytes(image[p..p + 2].try_into().unwrap());
            p += 2;
            let off = page + (entry & 0xFFF) as usize;
            match entry >> 12 {
                IMAGE_REL_BASED_ABSOLUTE => {}
                IMAGE_REL_BASED_DIR64 => {
                    if off + 8 > image.len() {
                        return Err("reloc outside image".into());
                    }
                    let v = u64::from_le_bytes(image[off..off + 8].try_into().unwrap());
                    image[off..off + 8].copy_from_slice(&v.wrapping_add(delta).to_le_bytes());
                }
                IMAGE_REL_BASED_HIGHLOW => {
                    if off + 4 > image.len() {
                        return Err("reloc outside image".into());
                    }
                    let v = u32::from_le_bytes(image[off..off + 4].try_into().unwrap());
                    image[off..off + 4].copy_from_slice(&v.wrapping_add(delta as u32).to_le_bytes());
                }
                other => return Err(format!("reloc type {other}")),
            }
        }
        at += size;
    }
    Ok(())
}

fn protect_for(chars: u32) -> u32 {
    // Anything writable stays executable too: `.data` holds the orig stub copies
    // the hooks call into, and the linker cannot know that.
    if chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE) != 0 {
        PAGE_EXECUTE_READWRITE
    } else {
        PAGE_READONLY
    }
}

unsafe fn write_bytes(process: HANDLE, at: usize, from: *const u8, len: usize) -> Result<(), String> {
    let mut wrote = 0usize;
    if WriteProcessMemory(process, at as *mut c_void, from as *const c_void, len, &mut wrote) == 0 {
        return Err(format!("WriteProcessMemory: {}", GetLastError()));
    }
    Ok(())
}

unsafe fn write_u64(process: HANDLE, at: usize, v: u64) -> Result<(), String> {
    write_bytes(process, at, &v as *const u64 as *const u8, 8)
}

/// Map the module into `process` and patch the four file stubs. `block` is the
/// InitBlock address the broker already wrote into the child. Answers the module
/// base.
pub fn install(process: HANDLE, dll: &str, block: usize) -> Result<(usize, usize), String> {
    let file = read_image(dll)?;
    let mut pe = parse(&file)?;
    let ntdll = unsafe { GetModuleHandleW(wide("ntdll.dll").as_ptr()) };
    if ntdll.is_null() {
        return Err("ntdll not found".into());
    }
    // Resolve and validate every stub before mapping anything.
    let mut stubs = [0usize; 4];
    let mut originals = [[0u8; 32]; 4];
    for (i, name) in STUBS.iter().enumerate() {
        let p = unsafe { GetProcAddress(ntdll, format!("{name}\0").as_ptr()) } as usize;
        if p == 0 {
            return Err(format!("{name} not exported"));
        }
        unsafe { std::ptr::copy_nonoverlapping(p as *const u8, originals[i].as_mut_ptr(), 32) };
        if originals[i][..4] != STUB_PREFIX
            || originals[i][STUB_SYSCALL_AT..STUB_SYSCALL_AT + 2] != STUB_SYSCALL
        {
            return Err(format!("{name}: unexpected stub shape"));
        }
        stubs[i] = p;
    }

    let remote = unsafe {
        VirtualAllocEx(process, std::ptr::null_mut(), pe.size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
    };
    if remote.is_null() {
        return Err(format!("VirtualAllocEx: {}", unsafe { GetLastError() }));
    }
    let base = remote as usize;
    let ctl = base + pe.export_rva;

    let result = (|| -> Result<(), String> {
        relocate(
            &mut pe.image,
            pe.reloc_rva,
            pe.reloc_size,
            (base as u64).wrapping_sub(pe.base),
        )?;
        for (name, at) in &pe.imports {
            let p = unsafe { GetProcAddress(ntdll, format!("{name}\0").as_ptr()) };
            if p.is_null() {
                return Err(format!("import {name} unresolved"));
            }
            wr64(&mut pe.image, *at, p as u64);
        }
        // The hook addresses in the ctl were relocated with the rest.
        let hooks: [u64; 4] = std::array::from_fn(|i| {
            u64::from_le_bytes(
                pe.image[pe.export_rva + std::mem::offset_of!(Ctl, hooks) + i * 8..][..8]
                    .try_into()
                    .unwrap(),
            )
        });
        unsafe {
            write_bytes(process, base, pe.image.as_ptr(), pe.size)?;
            write_u64(process, ctl + std::mem::offset_of!(Ctl, block), block as u64)?;
            write_u64(process, ctl + std::mem::offset_of!(Ctl, self_base), base as u64)?;
            for i in 0..4 {
                let orig_at = ctl + std::mem::offset_of!(Ctl, orig_bytes) + i * 32;
                write_bytes(process, orig_at, originals[i].as_ptr(), 32)?;
                write_u64(process, ctl + std::mem::offset_of!(Ctl, orig) + i * 8, orig_at as u64)?;
                write_u64(process, ctl + std::mem::offset_of!(Ctl, stubs) + i * 8, stubs[i] as u64)?;
            }
            let mut old = 0u32;
            for (rva, len, chars) in &pe.sections {
                VirtualProtectEx(process, (base + rva) as *mut c_void, *len, protect_for(*chars), &mut old);
            }
            VirtualProtectEx(process, base as *mut c_void, pe.headers, PAGE_READONLY, &mut old);
            FlushInstructionCache(process, base as *const c_void, pe.size);
        }

        // Last: the jumps.
        let mut done = 0usize;
        for i in 0..4 {
            let mut old = 0u32;
            let r = unsafe {
                VirtualProtectEx(process, stubs[i] as *mut c_void, 14, PAGE_EXECUTE_READWRITE, &mut old)
            };
            if r == 0 {
                return undo(process, &stubs, &originals, done)
                    .and(Err(format!("VirtualProtectEx(stub {i}): {}", unsafe { GetLastError() })));
            }
            let mut jump = [0u8; 14];
            jump[0] = 0xFF;
            jump[1] = 0x25;
            jump[6..14].copy_from_slice(&hooks[i].to_le_bytes());
            if let Err(e) = unsafe { write_bytes(process, stubs[i], jump.as_ptr(), 14) } {
                return undo(process, &stubs, &originals, done).and(Err(e));
            }
            let mut back = 0u32;
            unsafe {
                VirtualProtectEx(process, stubs[i] as *mut c_void, 14, old, &mut back);
                FlushInstructionCache(process, stubs[i] as *const c_void, 14);
            }
            done += 1;
        }
        Ok(())
    })();

    if let Err(e) = result {
        unsafe { VirtualFreeEx(process, remote, 0, MEM_RELEASE) };
        return Err(e);
    }
    Ok((base, base + pe.log_rva))
}

/// Restore the first `done` stubs after a later one could not be patched.
fn undo(process: HANDLE, stubs: &[usize; 4], originals: &[[u8; 32]; 4], done: usize) -> Result<(), String> {
    for i in 0..done {
        let mut old = 0u32;
        unsafe {
            VirtualProtectEx(process, stubs[i] as *mut c_void, 24, PAGE_EXECUTE_READWRITE, &mut old);
            write_bytes(process, stubs[i], originals[i].as_ptr(), 24)?;
            let mut back = 0u32;
            VirtualProtectEx(process, stubs[i] as *mut c_void, 24, old, &mut back);
            FlushInstructionCache(process, stubs[i] as *const c_void, 24);
        }
    }
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
