//! NT name normalization. Policy patterns are written by a human against
//! `C:\Windows\…`, while the kernel hands out `\??\C:\Windows\…` and
//! `\Device\HarddiskVolume3\Windows\…`. Both are the same object, so both are
//! reduced to the same key before any rule is matched, and a path that cannot be
//! reduced is reported as `None` (the caller then falls back to `pass`, never to
//! `allow`).

use std::sync::OnceLock;

#[link(name = "kernel32")]
extern "system" {
    fn QueryDosDeviceW(name: *const u16, target: *mut u16, max: u32) -> u32;
}

/// Device root (`\DEVICE\HARDDISKVOLUME3`) -> drive (`C:`) for the volumes that
/// have a drive letter. Built once; a volume mounted without a letter simply
/// stays unknown and normalizes to `None`.
static VOLUMES: OnceLock<Vec<(String, String)>> = OnceLock::new();

fn volumes() -> &'static Vec<(String, String)> {
    VOLUMES.get_or_init(|| {
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let name = [letter as u16, b':' as u16, 0];
            let mut buf = [0u16; 1024];
            let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n == 0 || n as usize >= buf.len() {
                continue;
            }
            // `QueryDosDeviceW` returns a MULTI_SZ: the drive's own target first,
            // then others (shadow copies), all NUL-terminated. The trailing NULs
            // used to stay in the string, so neither the `==` nor the
            // `strip_prefix` below could ever match and the whole map was dead —
            // every `\Device\HarddiskVolume3\…` key stayed a device path and a
            // `C:\…` rule missed it.
            let mut len = n as usize;
            while len > 0 && buf[len - 1] == 0 {
                len -= 1;
            }
            let device = String::from_utf16_lossy(&buf[..len]).to_ascii_uppercase();
            if device.starts_with("\\DEVICE\\") {
                out.push((device, format!("{}:", letter as char)));
            }
        }
        out
    })
}

fn collapse(s: &str) -> String {
    // Dot segments first: `\A\.\B` and `\A\B\..\C` appear in real call streams.
    let mut parts: Vec<&str> = Vec::new();
    for part in s.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let leading = s.starts_with("\\\\");
    let body = parts.join("\\");
    if leading {
        format!("\\\\{body}")
    } else {
        body
    }
}

/// `\??\C:\x`, `\\?\C:\x`, `C:/x`, `\Device\HarddiskVolume3\x` and `\x`
/// (relative to a root) all reduce to an upper-case canonical key.
pub fn normalize(raw: &str) -> Option<String> {
    let mut s = raw.trim_end_matches('\0').trim().replace('/', "\\");
    for prefix in ["\\\\??\\", "\\\\?\\", "\\??\\", "\\?\\"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("UNC\\") {
        s = format!("\\\\{rest}");
    }
    // `\??\pipe\…` is not a volume: keep its namespace marker so rules can name
    // it without guessing a device name. Compared as bytes, not as `&str[..5]`:
    // a multi-byte character straddling byte 5 (`C:\用…`) is not a char boundary
    // and the slice panicked (release builds are `panic = "abort"`, so that took
    // the broker and every worker with it).
    if s.as_bytes().get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"pipe\\")) {
        s = format!("\\??\\{s}");
    }
    let upper = s.to_ascii_uppercase();
    for (device, drive) in volumes() {
        if upper == *device {
            return Some(drive.clone());
        }
        if let Some(rest) = upper.strip_prefix(device.as_str()) {
            if rest.starts_with('\\') {
                // A device name is ASCII, so this index is a char boundary in `s`
                // as well; `get` states that instead of assuming it. The result is
                // upper-cased here: the tail comes from the original-case `s` and
                // rules are stored upper-case, so returning it raw made every
                // device-mapped key unmatchable.
                let rest = s.get(device.len()..).unwrap_or_default();
                return Some(collapse(&format!("{drive}{rest}")).to_ascii_uppercase());
            }
        }
    }
    if upper.starts_with("\\DEVICE\\") {
        // A device without a drive letter: still a fine, stable key.
        return Some(format!("\\{}", collapse(&upper)));
    }
    let out = collapse(&s);
    if out.is_empty() {
        return None;
    }
    // A rooted path (registry, `\??\PIPE\…`) loses its leading backslash in the
    // collapse; rules anchor on it, so it is restored.
    let mut out = if s.starts_with('\\') && !out.starts_with('\\') { format!("\\{out}") } else { out };
    // `C:\A\` and `C:\A` are the same object; a trailing separator would let a
    // `*` rule match one spelling and miss the other.
    if out.len() > 2 && out.ends_with('\\') {
        out.pop();
    }
    Some(out.to_ascii_uppercase())
}

/// Directory part of a normalized path, for relative resolution (used by the
/// unit tests only).
#[cfg(test)]
fn parent(path: &str) -> &str {
    match path.rfind('\\') {
        Some(0) => "\\",
        Some(i) => &path[..i],
        None => path,
    }
}

/// `true` for every form in which the kernel ignores `RootDirectory`: rooted
/// (`\x`), `\??\x`, `\\?\x`, UNC (`\\srv\share`), a drive prefix (`C:`), or a
/// device path. `/` counts as a separator because callers spell paths that way.
pub fn is_absolute(child: &str) -> bool {
    let b = child.as_bytes();
    b.first().is_some_and(|c| *c == b'\\' || *c == b'/')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

/// Resolve `child` against `root` (both raw, as they come off the wire).
///
/// An absolute `child` must **not** be concatenated: the kernel ignores
/// `ObjectAttributes.RootDirectory` for it, so `root\child` would name nothing
/// and every rule would miss the object (the decision then falls back to the
/// default action, i.e. `deny` rules silently stop applying).
pub fn join(root: &str, child: &str) -> Option<String> {
    if is_absolute(child) {
        return normalize(child);
    }
    normalize(&format!("{root}\\{child}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_reduce_to_one_key() {
        assert_eq!(normalize("\\??\\C:\\Windows\\A").unwrap(), "C:\\WINDOWS\\A");
        assert_eq!(normalize("\\\\?\\C:/Windows/A").unwrap(), "C:\\WINDOWS\\A");
        assert_eq!(normalize("c:\\windows\\a").unwrap(), "C:\\WINDOWS\\A");
    }

    #[test]
    fn dots_collapse() {
        assert_eq!(normalize("C:\\A\\.\\B\\..\\C").unwrap(), "C:\\A\\C");
        assert_eq!(normalize("C:\\A\\..\\..\\B").unwrap(), "C:\\B");
    }

    #[test]
    fn unc_keeps_its_double_slash() {
        assert_eq!(normalize("\\??\\UNC\\srv\\share\\x").unwrap(), "\\\\SRV\\SHARE\\X");
    }

    #[test]
    fn empty_is_none() {
        assert!(normalize("  ").is_none());
        assert!(normalize("\0").is_none());
    }

    /// A 3-byte character crossing byte 5 (`C:\用…`) used to panic the pipe
    /// check, which sliced a `&str` by byte index and release builds abort.
    #[test]
    fn multibyte_char_across_the_pipe_check() {
        assert_eq!(normalize("C:\\用户\\x").unwrap(), "C:\\用户\\X");
        assert_eq!(normalize("\\\\??\\C:\\Users\\Öffentlich\\x").unwrap(), "C:\\USERS\\ÖFFENTLICH\\X");
    }

    /// The check itself must keep working (it names the pipe namespace).
    #[test]
    fn pipe_namespace_keeps_its_marker() {
        assert_eq!(normalize("\\??\\pipe\\sbx").unwrap(), "\\??\\PIPE\\SBX");
        assert_eq!(normalize("PIPE\\sbx").unwrap(), "\\??\\PIPE\\SBX");
    }

    /// The kernel drops `RootDirectory` for an absolute name, so `join` must too —
    /// otherwise the key is the root path plus a literal `\??\C:\…` tail and no
    /// rule matches it.
    #[test]
    fn absolute_child_ignores_the_root() {
        let root = "D:\\BASE";
        assert_eq!(join(root, "\\??\\C:\\Windows\\win.ini").unwrap(), "C:\\WINDOWS\\WIN.INI");
        assert_eq!(join(root, "\\\\?\\C:\\Windows\\win.ini").unwrap(), "C:\\WINDOWS\\WIN.INI");
        assert_eq!(join(root, "C:\\Windows\\win.ini").unwrap(), "C:\\WINDOWS\\WIN.INI");
        assert_eq!(join(root, "c:/Windows/win.ini").unwrap(), "C:\\WINDOWS\\WIN.INI");
        // Rooted (single backslash) and UNC are absolute as well.
        assert_eq!(join(root, "\\Windows\\win.ini").unwrap(), "\\WINDOWS\\WIN.INI");
        assert_eq!(join(root, "\\\\srv\\share\\a").unwrap(), "\\\\SRV\\SHARE\\A");
        // Device form: the drive letter depends on the volume numbering of the
        // machine, so compare against what `normalize` alone makes of it.
        assert_eq!(
            join(root, "\\Device\\HarddiskVolume3\\Windows").unwrap(),
            normalize("\\Device\\HarddiskVolume3\\Windows").unwrap()
        );
    }

    #[test]
    fn device_paths_map_to_their_drive() {
        // Whatever volume `C:` is today; if the map is empty this fails loudly.
        let dev = "\\Device\\HarddiskVolume3\\Users\\x";
        assert_eq!(normalize(dev).unwrap(), "C:\\USERS\\X");
    }

    #[test]
    fn relative_child_still_joins() {
        assert_eq!(join("C:\\WINDOWS", "SYSTEM32\\A").unwrap(), "C:\\WINDOWS\\SYSTEM32\\A");
        assert_eq!(join("C:\\WINDOWS", "A").unwrap(), "C:\\WINDOWS\\A");
    }

    #[test]
    fn relative_stays_relative_and_joins() {
        assert_eq!(normalize("System32\\.\\cmd.exe").unwrap(), "SYSTEM32\\CMD.EXE");
        assert_eq!(join("C:\\WINDOWS", "SYSTEM32\\A").unwrap(), "C:\\WINDOWS\\SYSTEM32\\A");
        assert_eq!(parent("C:\\A\\B"), "C:\\A");
    }
}
