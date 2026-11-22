//! `CompareObjectHandles` lives in kernelbase, and `#[link(name = "kernelbase")]`
//! only resolves when the Windows SDK `um` lib directory is on the search path.
//! rustc links kernel32/user32/... from MSVC's default paths but not kernelbase,
//! so point the linker at the newest installed SDK's `um\<arch>` directory.

use std::path::PathBuf;

fn main() {
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        _ => "x64",
    };
    let kits = std::env::var("ProgramFiles(x86)")
        .or_else(|_| std::env::var("ProgramFiles"))
        .unwrap_or_default();
    if kits.is_empty() {
        return;
    }

    let lib_root = PathBuf::from(kits).join("Windows Kits/10/Lib");
    let mut versions: Vec<PathBuf> = match std::fs::read_dir(&lib_root) {
        Ok(entries) => entries.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
        Err(_) => return,
    };
    versions.sort();
    for version in versions.iter().rev() {
        let dir = version.join("um").join(arch);
        if dir.join("kernelbase.lib").exists() {
            println!("cargo:rustc-link-search=native={}", dir.display());
            break;
        }
    }
}
