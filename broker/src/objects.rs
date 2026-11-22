//! Object opens performed *by the broker* on behalf of a worker.
//!
//! The broker is the privileged side: with `allow` it opens the object with its
//! own (full) token and duplicates the handle into the worker, which is the whole
//! point of a supervisor. Two rules keep that from being a blank cheque:
//!
//! * the caller's name is never trusted and never resolved here by hand —
//!   relative roots are re-derived from the worker's own handle table
//!   (`SbxHandle`, see `Session::probe_handle`) and the policy key is built from
//!   what the kernel says, not from what the request claims;
//! * security descriptors and SQOS out-parameters are not forwarded (they live in
//!   the worker's address space and are only meaningful to the kernel from there
//!   at the instant of the call). Both are near-universally NULL for opens.

use std::ffi::c_void;

type HANDLE = *mut c_void;


#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root: HANDLE,
    pub name: *mut UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
pub struct IoStatusBlock {
    pub status: i32,
    pub information: usize,
}

/// `FILE_STANDARD_INFORMATION` is only used for its `Directory` byte.
#[repr(C)]
#[derive(Default)]
struct FileStandardInformation {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
}

const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJECT_NAME_INFORMATION_CLASS: u32 = 1;
const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;
const FILE_STANDARD_INFORMATION_CLASS: u32 = 5;

#[link(name = "ntdll")]
extern "system" {
    pub fn NtCreateFile(
        handle: *mut HANDLE,
        access: u32,
        attributes: *mut ObjectAttributes,
        iosb: *mut IoStatusBlock,
        allocation: *mut i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *mut c_void,
        ea_length: u32,
    ) -> i32;
    pub fn NtOpenKey(handle: *mut HANDLE, access: u32, attributes: *mut ObjectAttributes) -> i32;
    pub fn NtQueryInformationFile(
        handle: HANDLE,
        iosb: *mut IoStatusBlock,
        info: *mut c_void,
        len: u32,
        class: u32,
    ) -> i32;
    pub fn NtQueryObject(handle: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    pub fn NtClose(handle: HANDLE) -> i32;
    pub fn RtlGetLastNtStatus() -> i32;
}

/// Read the object's full NT name. Returns `(type, name)`; the type is the kernel
/// type name (`File`, `Key`, …) so the caller can classify without guessing.
pub unsafe fn probe(handle: HANDLE) -> (String, String) {
    let mut buf = [0u8; 1024];
    let mut ret = 0u32;
    let mut kind = String::new();
    if NtQueryObject(handle, OBJECT_TYPE_INFORMATION_CLASS, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut ret) >= 0 {
        let us = std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString);
        if !us.buffer.is_null() && us.length > 0 {
            kind = String::from_utf16_lossy(std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize));
        }
    }
    let mut name = String::new();
    if NtQueryObject(handle, OBJECT_NAME_INFORMATION_CLASS, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut ret) >= 0 {
        let us = std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString);
        if !us.buffer.is_null() && us.length > 0 {
            name = String::from_utf16_lossy(std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize));
        }
    }
    (kind, name)
}

/// True when the handle names a directory rather than a file. A relative open
/// whose root is a file has no meaningful policy key.
pub unsafe fn is_directory(handle: HANDLE) -> bool {
    let mut info = FileStandardInformation::default();
    let mut iosb = IoStatusBlock::default();
    let status = NtQueryInformationFile(
        handle,
        &mut iosb,
        &mut info as *mut FileStandardInformation as *mut c_void,
        std::mem::size_of::<FileStandardInformation>() as u32,
        FILE_STANDARD_INFORMATION_CLASS,
    );
    status >= 0 && info.directory != 0
}

/// One open, with the caller's own (still relative, still NT-form) name.
pub struct OpenArgs<'a> {
    pub access: u32,
    pub attributes: u32,
    pub name: &'a str,
    pub root: HANDLE,
    pub allocation: u64,
    pub file_attributes: u32,
    pub share: u32,
    pub disposition: u32,
    pub options: u32,
    /// Registry: the caller may create the key (NtCreateKey vs NtOpenKey).
    pub create: bool,
    /// Class-specific create arguments (event type/initial, semaphore
    /// count/limit, section protect/allocation attribute), section size and a
    /// section file handle.
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u64,
    pub aux: u64,
}

/// Performs the open. `information` is the kernel's `IOSB.Information`.
pub unsafe fn open_file(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes & !OBJ_CASE_INSENSITIVE | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut allocation = a.allocation as i64;
    let mut iosb = IoStatusBlock::default();
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = NtCreateFile(
        &mut handle,
        a.access,
        &mut oa,
        &mut iosb,
        &mut allocation,
        a.file_attributes,
        a.share,
        a.disposition,
        a.options,
        std::ptr::null_mut(),
        0,
    );
    (status, handle, iosb.information)
}

pub unsafe fn open_key(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    if a.create {
        // `RegCreateKeyExW`, not `NtCreateKey`: the direct call answers
        // 0xC000000D on this build for an arguments shape advapi32 accepts from
        // the very same process (measured both ways). advapi32 is handed the same
        // root handle and relative name.
        let mut disp = 0u32;
        let mut split_parent: HANDLE = std::ptr::null_mut();
        let (parent, sub) = split_for_create(a, &mut split_parent);
        let mut subw = crate::protocol_wide(sub);
        let rc = RegCreateKeyExW(
            parent,
            subw.as_mut_ptr(),
            0,
            std::ptr::null(),
            0,
            a.access,
            std::ptr::null_mut(),
            &mut handle,
            &mut disp,
        );
        if !split_parent.is_null() {
            NtClose(split_parent);
        }
        if rc != 0 {
            return (RtlGetLastNtStatus(), std::ptr::null_mut(), 0);
        }
        return (0, handle, disp as usize);
    }
    let status = NtOpenKey(&mut handle, a.access, &mut oa);
    (status, handle, 0)
}

/// The create wants one `HKEY` plus the leaf name. A caller-supplied root with a
/// relative name is used as it is; an absolute name (or no root) is split and the
/// parent opened here, with `KEY_CREATE_SUB_KEY` (0x4) | `KEY_READ`.
unsafe fn split_for_create<'a>(a: &'a OpenArgs, opened: &mut HANDLE) -> (HANDLE, &'a str) {
    if !a.root.is_null() && !a.name.starts_with('\\') {
        return (a.root, &a.name);
    }
    let Some(pos) = a.name.rfind('\\') else {
        return (a.root, &a.name);
    };
    let (dir, leaf) = (&a.name[..pos], &a.name[pos + 1..]);
    let mut dirw = crate::protocol_wide(dir);
    let mut us = UnicodeString {
        length: ((dirw.len() - 1) * 2) as u16,
        maximum_length: (dirw.len() * 2) as u16,
        buffer: dirw.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut parent: HANDLE = std::ptr::null_mut();
    if NtOpenKey(&mut parent, 0x4 | 0x20019, &mut oa) >= 0 {
        *opened = parent;
        return (parent, leaf);
    }
    (a.root, &a.name)
}

/// Opens a directory object, creating it when absent. Namespace directories are
/// the AppContainer's, so the broker holds the right to them and the lowbox
/// never needs a DACL grant of its own.
pub unsafe fn open_dir(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = NtOpenDirectoryObject(&mut handle, a.access, &mut oa);
    if status == -1073741772 /* STATUS_OBJECT_NAME_NOT_FOUND */ {
        // The namespace is ours to make: the child cannot create it either
        // (same missing grant), so an absent directory is created here rather
        // than reported back as a dead end.
        let status = NtCreateDirectoryObject(&mut handle, a.access, &mut oa);
        return (status, handle, 0);
    }
    (status, handle, 0)
}

const FILE_BASIC_INFORMATION_SIZE: u32 = 40;
const FILE_NETWORK_OPEN_INFORMATION_SIZE: u32 = 56;

/// `NtQueryAttributesFile` / `NtQueryFullAttributesFile` by proxy. Both answer
/// into a fixed-size pointer, so no length negotiation is needed; `full` picks
/// the 64-byte network-open form.
pub unsafe fn query_attributes(a: &OpenArgs, full: bool, out: *mut c_void) -> i32 {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    if full {
        NtQueryFullAttributesFile(&mut oa, out)
    } else {
        NtQueryAttributesFile(&mut oa, out)
    }
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryAttributesFile(attributes: *mut ObjectAttributes, info: *mut c_void) -> i32;
    fn NtQueryFullAttributesFile(attributes: *mut ObjectAttributes, info: *mut c_void) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtOpenDirectoryObject(handle: *mut HANDLE, access: u32, attributes: *mut ObjectAttributes) -> i32;
    fn NtCreateDirectoryObject(handle: *mut HANDLE, access: u32, attributes: *mut ObjectAttributes) -> i32;
}

const _: u32 = FILE_BASIC_INFORMATION_SIZE | FILE_NETWORK_OPEN_INFORMATION_SIZE;

/// `NtCreateProcessEx` from the worker's image section, with the broker's own
/// token. The restricted token is refused by the call itself on most images
/// (`STATUS_ACCESS_DENIED`, measured), which is the whole reason the call is
/// delegated. `name` is only the caller's diagnostic `OBJECT_ATTRIBUTES` name.
pub unsafe fn create_from_section(
    section: HANDLE,
    access: u32,
    attributes: u32,
    parent: HANDLE,
    flags: u32,
    name: Option<&str>,
    debug_port: HANDLE,
    exception_port: HANDLE,
    in_job: u8,
) -> (i32, HANDLE) {
    let mut name_buf = name.map(crate::protocol_wide);
    let mut us = UnicodeString { length: 0, maximum_length: 0, buffer: std::ptr::null_mut() };
    if let Some(buf) = name_buf.as_mut() {
        us.length = ((buf.len() - 1) * 2) as u16;
        us.maximum_length = (buf.len() * 2) as u16;
        us.buffer = buf.as_mut_ptr();
    }
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: std::ptr::null_mut(),
        name: if name_buf.is_some() { &mut us } else { std::ptr::null_mut() },
        attributes,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut process: HANDLE = std::ptr::null_mut();
    let status = NtCreateProcessEx(
        &mut process,
        access,
        &mut oa,
        parent,
        flags,
        section,
        debug_port,
        exception_port,
        in_job,
    );
    (status, process)
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateProcessEx(
        process: *mut HANDLE,
        access: u32,
        attributes: *mut ObjectAttributes,
        parent: HANDLE,
        flags: u32,
        section: HANDLE,
        debug_port: HANDLE,
        exception_port: HANDLE,
        in_job: u8,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    /// Only the create path uses it; see `open_key` for why `NtCreateKey` is not.
    fn RegCreateKeyExW(
        key: HANDLE,
        sub: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        sa: *mut c_void,
        out: *mut HANDLE,
        disposition: *mut u32,
    ) -> i32;
}

/// Event, mutant, semaphore and section opens/creates, all on the broker's own
/// token. Named objects live in the session directory; a rule keys them by that
/// name like any other object.
macro_rules! named_object {
    ($open:ident, $create:ident, $($extra:tt)*) => {};
}

pub unsafe fn open_event(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = if a.create {
        NtCreateEvent(&mut handle, a.access, &mut oa, a.arg1, a.arg2 as u8)
    } else {
        NtOpenEvent(&mut handle, a.access, &mut oa)
    };
    (status, handle, 0)
}

pub unsafe fn open_mutant(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = if a.create {
        NtCreateMutant(&mut handle, a.access, &mut oa, a.arg2 as u8)
    } else {
        NtOpenMutant(&mut handle, a.access, &mut oa)
    };
    (status, handle, 0)
}

pub unsafe fn open_sema(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = if a.create {
        NtCreateSemaphore(&mut handle, a.access, &mut oa, a.arg1 as i32, a.arg2 as i32)
    } else {
        NtOpenSemaphore(&mut handle, a.access, &mut oa)
    };
    (status, handle, 0)
}

pub unsafe fn open_section(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    if a.create {
        let mut size = a.arg3 as i64;
        let size = if a.arg3 == 0 { std::ptr::null_mut() } else { &mut size };
        let file = if a.aux == 0 { std::ptr::null_mut() } else { a.aux as HANDLE };
        let status = NtCreateSection(&mut handle, a.access, &mut oa, size, a.arg1, a.arg2, file);
        return (status, handle, 0);
    }
    let status = NtOpenSection(&mut handle, a.access, &mut oa);
    (status, handle, 0)
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateEvent(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes, ty: u32, initial: u8) -> i32;
    fn NtOpenEvent(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> i32;
    fn NtCreateMutant(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes, initial: u8) -> i32;
    fn NtOpenMutant(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> i32;
    fn NtCreateSemaphore(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes, count: i32, limit: i32) -> i32;
    fn NtOpenSemaphore(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> i32;
    fn NtCreateSection(
        h: *mut HANDLE,
        access: u32,
        oa: *mut ObjectAttributes,
        size: *mut i64,
        protect: u32,
        alloc_attr: u32,
        file: HANDLE,
    ) -> i32;
    fn NtOpenSection(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes) -> i32;
}

/// The keyed event is create-only; every caller creates a handle for the same
/// key and the broker resolves it (`NtCreateKeyedEvent`).
pub unsafe fn open_keyed(a: &OpenArgs) -> (i32, HANDLE, usize) {
    let mut name = crate::protocol_wide(a.name);
    let mut us = UnicodeString {
        length: ((name.len() - 1) * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: a.root,
        name: &mut us,
        attributes: a.attributes | OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = NtCreateKeyedEvent(&mut handle, a.access, &mut oa, a.arg1);
    (status, handle, 0)
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateKeyedEvent(h: *mut HANDLE, access: u32, oa: *mut ObjectAttributes, flags: u32) -> i32;
}
