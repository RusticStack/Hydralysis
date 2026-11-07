//! The file-system report of `hydralysis.paths`: `system_drive` and `volume_info`.

use serde_json::{Value, json};
use std::path::Path;

/// `system_drive()`: the drive Windows lives on (`C:`), `None` where there is no drive letter.
pub fn system_drive() -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let drive = std::env::var("SystemDrive").ok().filter(|text| !text.is_empty()).unwrap_or_else(|| "C:".into());
    Some(drive.to_uppercase().trim_end_matches(['\\', '/']).to_string())
}

/// `volume_info(path)`: `{fs, cow, drive}`, with `fs` and `cow` null when the file system cannot be read.
pub fn volume_info(path: &Path) -> Value {
    let mut target = path;
    while !target.exists() {
        match target.parent() {
            Some(parent) if parent != target && !parent.as_os_str().is_empty() => target = parent,
            _ => break,
        }
    }
    let drive = drive_of(target);
    match fs_name(target) {
        Some(name) => {
            let cow = matches!(name.to_lowercase().as_str(), "refs" | "apfs" | "btrfs" | "xfs" | "bcachefs" | "zfs");
            json!({"fs": name, "cow": cow, "drive": drive})
        }
        None => json!({"fs": null, "cow": null, "drive": drive}),
    }
}

/// `Path.drive.upper()`, or `None` without a drive.
fn drive_of(path: &Path) -> Option<String> {
    match path.components().next() {
        Some(std::path::Component::Prefix(prefix)) => {
            let text = prefix.as_os_str().to_string_lossy().replace('/', "\\");
            Some(text.to_uppercase())
        }
        _ => None,
    }
}

#[cfg(windows)]
fn fs_name(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut root = [0u16; 260];
    // SAFETY: `wide` is NUL-terminated and `root` holds the 260 characters passed as its length.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), 260) } == 0 {
        return None;
    }
    let mut fs = [0u16; 64];
    // SAFETY: `root` was NUL-terminated by the call above, `fs` holds the 64 characters passed as its length, and every
    // other out-parameter is an optional pointer given as null with a zero length.
    let read = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            64,
        )
    };
    if read == 0 {
        return None;
    }
    let end = fs.iter().position(|unit| *unit == 0).unwrap_or(fs.len());
    (end > 0).then(|| String::from_utf16_lossy(&fs[..end]))
}

/// `/proc/mounts`: the longest mount point that prefixes PATH.
#[cfg(not(windows))]
fn fs_name(path: &Path) -> Option<String> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    let text = path.to_string_lossy();
    let mut best = ("", None);
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let [_, mount, kind, ..] = parts[..]
            && text.starts_with(&mount.replace("\\040", " "))
            && mount.len() > best.0.len()
        {
            best = (mount, Some(kind.to_string()));
        }
    }
    best.1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_missing_folder_reports_the_volume_above_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let report = volume_info(&dir.path().join("not").join("there"));
        assert!(report["fs"].is_string(), "{report}");
        assert!(report["cow"].is_boolean(), "{report}");
        assert!(report["drive"].as_str().is_some_and(|drive| drive.ends_with(':')), "{report}");
    }

    #[cfg(windows)]
    #[test]
    fn path_text_is_what_pathlib_prints() {
        use crate::config::py_path_str;
        for (given, shown) in [
            ("C:/a/b.exe", "C:\\a\\b.exe"),
            ("C:\\a\\.\\b\\", "C:\\a\\b"),
            ("C:\\a\\..\\b", "C:\\a\\..\\b"),
            ("a//b", "a\\b"),
            ("./a", "a"),
            ("\\a", "\\a"),
            ("C:\\", "C:\\"),
            (".", "."),
            ("\\\\server\\share\\a", "\\\\server\\share\\a"),
            ("//server/share/a", "\\\\server\\share\\a"),
            ("C:a", "C:a"),
            ("a:b", "a:b"),
            ("\\\\?\\C:\\a", "\\\\?\\C:\\a"),
            ("\\\\.\\pipe\\a", "\\\\.\\pipe\\a"),
            ("a:b:c", "a:b:c"),
        ] {
            assert_eq!(py_path_str(given).as_deref(), Some(shown), "{given}");
        }
        assert_eq!(py_path_str("a\0b"), None, "a NUL is refused");
    }

    #[test]
    fn system_drive_has_no_trailing_separator() {
        if let Some(drive) = system_drive() {
            assert!(!drive.ends_with('\\'));
        }
    }
}
