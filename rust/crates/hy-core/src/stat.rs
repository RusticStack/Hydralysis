//! A file's size, write time and kind without opening it.
//!
//! `std::fs::metadata` opens a handle, asks for the information and closes it again: three calls into the kernel, each seen
//! by every file-system filter (antivirus, cloud and container filters). The checks that decide whether a cached answer is
//! still good make many of these per request. On Windows, [`stat`] asks `GetFileAttributesExW`, which reads the same
//! attributes, size and last write time without a handle; a reparse point (a link, whose target `metadata` describes) and
//! a long path go to `std::fs::metadata`, as does every other platform. The answers equal what `metadata` gives.

use std::path::Path;
use std::time::SystemTime;

/// What [`stat`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// The size in bytes (0 for a folder, as `metadata` says).
    pub len: u64,
    /// The last write time.
    pub modified: SystemTime,
    /// A folder.
    pub is_dir: bool,
}

impl Stat {
    /// A file: not a folder (links are followed, so neither is a link).
    #[must_use]
    pub fn is_file(&self) -> bool {
        !self.is_dir
    }

    /// The write time in nanoseconds since the Unix epoch (`st_mtime_ns`); 0 before the epoch.
    #[must_use]
    pub fn mtime_ns(&self) -> i128 {
        self.modified.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| i128::try_from(since.as_nanos()).unwrap_or(i128::MAX))
    }
}

impl From<&std::fs::Metadata> for Stat {
    fn from(metadata: &std::fs::Metadata) -> Self {
        Stat { len: metadata.len(), modified: metadata.modified().unwrap_or(std::time::UNIX_EPOCH), is_dir: metadata.is_dir() }
    }
}

/// Now in nanoseconds since the Unix epoch, on the clock of [`Stat::mtime_ns`].
#[must_use]
pub fn now_ns() -> i128 {
    Stat { len: 0, modified: SystemTime::now(), is_dir: false }.mtime_ns()
}

/// How close to [`now_ns`] a write time must be for a file's mark not to be trusted: a later write in the same instant
/// could leave both its size and its write time as they were (the racy-git rule).
pub const RACY_NS: i128 = 2_000_000_000;

/// The size and write time (ns) of a file whose contents may be kept while both stay the same: an absolute path to a
/// file of at most `max_len` bytes, written more than [`RACY_NS`] ago. `None` for anything else.
#[must_use]
pub fn settled_mark(path: &Path, max_len: u64) -> Option<(u64, i128)> {
    if !path.is_absolute() {
        return None;
    }
    let found = stat(path).ok().filter(Stat::is_file)?;
    (found.len <= max_len && found.mtime_ns() < now_ns() - RACY_NS).then(|| (found.len, found.mtime_ns()))
}

/// The [`Stat`] of PATH, following links.
///
/// # Errors
/// What the file system says: the path does not exist, cannot be read, and so on.
pub fn stat(path: &Path) -> std::io::Result<Stat> {
    #[cfg(windows)]
    if let Some(found) = windows::attributes(path) {
        return found;
    }
    std::fs::metadata(path).map(|metadata| Stat::from(&metadata))
}

#[cfg(windows)]
mod windows {
    use super::Stat;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::time::{Duration, SystemTime};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesExW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
    };

    /// Below `MAX_PATH` less room for a file name: a longer path needs the `\?\` form, which `std` builds.
    const SHORT: usize = 248;
    /// 1601-01-01 to 1970-01-01 in 100 ns intervals.
    const EPOCH_INTERVALS: u64 = 116_444_736_000_000_000;

    /// `None` when `std::fs::metadata` must answer (a long path, a reparse point).
    pub(super) fn attributes(path: &Path) -> Option<std::io::Result<Stat>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.is_empty() || wide.len() >= SHORT || wide.contains(&0) {
            return None;
        }
        wide.push(0);
        let mut data = WIN32_FILE_ATTRIBUTE_DATA {
            dwFileAttributes: 0,
            ftCreationTime: zero(),
            ftLastAccessTime: zero(),
            ftLastWriteTime: zero(),
            nFileSizeHigh: 0,
            nFileSizeLow: 0,
        };
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that lives across the call, and `data` is the
        // `WIN32_FILE_ATTRIBUTE_DATA` that `GetFileExInfoStandard` fills.
        let ok = unsafe { GetFileAttributesExW(wide.as_ptr(), GetFileExInfoStandard, (&raw mut data).cast()) };
        if ok == 0 {
            return Some(Err(std::io::Error::last_os_error()));
        }
        if data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
        let is_dir = data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let len = if is_dir { 0 } else { (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow) };
        let intervals = (u64::from(data.ftLastWriteTime.dwHighDateTime) << 32) | u64::from(data.ftLastWriteTime.dwLowDateTime);
        Some(Ok(Stat { len, modified: time_of(intervals), is_dir }))
    }

    fn zero() -> windows_sys::Win32::Foundation::FILETIME {
        windows_sys::Win32::Foundation::FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }
    }

    /// A FILETIME as `SystemTime`, as `std` makes it.
    fn time_of(intervals: u64) -> SystemTime {
        if intervals >= EPOCH_INTERVALS {
            let since = intervals - EPOCH_INTERVALS;
            SystemTime::UNIX_EPOCH + Duration::new(since / 10_000_000, u32::try_from(since % 10_000_000).unwrap_or(0) * 100)
        } else {
            let before = EPOCH_INTERVALS - intervals;
            SystemTime::UNIX_EPOCH - Duration::new(before / 10_000_000, u32::try_from(before % 10_000_000).unwrap_or(0) * 100)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_equals_metadata_for_files_folders_and_missing_paths() {
        let folder = std::env::temp_dir().join(format!("hy-core-stat-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("a.bin");
        std::fs::write(&file, vec![7u8; 4097]).unwrap();
        for path in [&file, &folder] {
            let fast = stat(path).unwrap();
            let slow = Stat::from(&std::fs::metadata(path).unwrap());
            assert_eq!(fast, slow, "{}", path.display());
        }
        assert!(stat(&file).unwrap().is_file());
        assert!(stat(&folder).unwrap().is_dir);
        let missing = folder.join("missing");
        assert_eq!(stat(&missing).unwrap_err().kind(), std::fs::metadata(&missing).unwrap_err().kind());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_long_path_is_answered_by_metadata() {
        let long = std::env::temp_dir().join("x".repeat(300));
        assert_eq!(stat(&long).is_err(), std::fs::metadata(&long).is_err());
    }
}
