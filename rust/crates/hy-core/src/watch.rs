//! Whether anything changed in a set of folders since a moment, without asking the file system each time.
//!
//! A check that compares the size and write time of many paths on every request (`stat` costs tens of microseconds
//! each on a volume with file-system filters) can first ask a [`Watch`] armed before its last full comparison: while
//! no folder that holds, or would hold, one of the paths has seen a change of name, size, write time, attributes or
//! creation, the paths are as the comparison found them. A watch is a set of change-notification handles
//! (`FindFirstChangeNotificationW`, one folder each, not its subtree); asking it is one wait with no timeout.
//!
//! Only folders on a local fixed volume are watched (notifications from a network share are not reliable); a path
//! elsewhere, more folders than one wait can take, or any folder that cannot be watched gives no watch, and the caller
//! compares as before. A watch only says "unchanged" while every handle is quiet: a signalled handle stays signalled.

use std::path::{Path, PathBuf};

/// A set of folders watched since [`Watch::arm`].
#[derive(Debug)]
pub struct Watch {
    #[cfg(windows)]
    handles: Vec<windows::Handle>,
}

impl Watch {
    /// Watch the folders that decide whether `paths` change: each existing folder among them, and the nearest
    /// existing folder above each (where a missing path would appear). `None` when one cannot be watched.
    #[must_use]
    pub fn arm(paths: &[PathBuf]) -> Option<Watch> {
        // Every path on a drive letter before any is asked about: a share could keep the first question waiting.
        if !paths.iter().all(|path| path.is_absolute() && drive_root(path).is_some()) {
            return None;
        }
        let mut folders: Vec<PathBuf> = Vec::new();
        for path in paths {
            if path.is_dir() {
                folders.push(path.clone());
            }
            let above = path.ancestors().skip(1).find(|folder| folder.is_dir())?;
            folders.push(above.to_path_buf());
        }
        folders.sort();
        folders.dedup();
        Self::folders(&folders)
    }

    #[cfg(windows)]
    fn folders(folders: &[PathBuf]) -> Option<Watch> {
        if folders.len() > windows::MAX_HANDLES {
            return None;
        }
        let handles = folders.iter().map(|folder| windows::watch(folder)).collect::<Option<Vec<_>>>()?;
        Some(Watch { handles })
    }

    #[cfg(not(windows))]
    fn folders(_folders: &[PathBuf]) -> Option<Watch> {
        None
    }

    /// True while no watched folder has seen a change since [`Watch::arm`].
    #[must_use]
    pub fn quiet(&self) -> bool {
        #[cfg(windows)]
        {
            windows::quiet(&self.handles)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// The root of `path`'s volume when it is a drive letter (`C:\`), else `None`.
fn drive_root(path: &Path) -> Option<PathBuf> {
    match path.components().next()? {
        std::path::Component::Prefix(prefix) => match prefix.kind() {
            std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter) => {
                Some(PathBuf::from(format!("{}:\\", char::from(letter))))
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FindCloseChangeNotification, FindFirstChangeNotificationW, GetDriveTypeW,
    };
    use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

    /// `MAXIMUM_WAIT_OBJECTS`: the most handles one wait takes.
    pub(super) const MAX_HANDLES: usize = 64;
    /// `DRIVE_FIXED`.
    const DRIVE_FIXED: u32 = 3;
    const CHANGES: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_DIR_NAME
        | FILE_NOTIFY_CHANGE_ATTRIBUTES
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_CREATION;

    /// A change-notification handle, closed on drop.
    #[derive(Debug)]
    pub(super) struct Handle(HANDLE);

    // SAFETY: a change-notification handle is a process-wide kernel object; waiting on it and closing it are allowed
    // from any thread, and it is only closed once, on drop.
    unsafe impl Send for Handle {}
    // SAFETY: as above; `quiet` only waits on the handle, which does not change it.
    unsafe impl Sync for Handle {}

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from `FindFirstChangeNotificationW` and is closed here only.
            unsafe { FindCloseChangeNotification(self.0) };
        }
    }

    fn wide(path: &Path) -> Option<Vec<u16>> {
        let mut text: Vec<u16> = path.as_os_str().encode_wide().collect();
        if text.contains(&0) {
            return None;
        }
        text.push(0);
        Some(text)
    }

    /// A handle that is signalled on the first change in `folder` (not its subtree); `None` off a local fixed volume.
    pub(super) fn watch(folder: &Path) -> Option<Handle> {
        let root = wide(&super::drive_root(folder)?)?;
        // SAFETY: `root` is a NUL-terminated UTF-16 string that lives across the call.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return None;
        }
        let name = wide(folder)?;
        // SAFETY: `name` is a NUL-terminated UTF-16 string that lives across the call.
        let handle = unsafe { FindFirstChangeNotificationW(name.as_ptr(), 0, CHANGES) };
        (handle != INVALID_HANDLE_VALUE && !handle.is_null()).then_some(Handle(handle))
    }

    pub(super) fn quiet(handles: &[Handle]) -> bool {
        if handles.is_empty() {
            return true;
        }
        let raw: Vec<HANDLE> = handles.iter().map(|handle| handle.0).collect();
        let count = u32::try_from(raw.len()).unwrap_or(u32::MAX);
        // SAFETY: `raw` holds `count` (at most MAX_HANDLES) open handles owned by `handles`, which outlive the call.
        unsafe { WaitForMultipleObjects(count, raw.as_ptr(), 0, 0) == WAIT_TIMEOUT }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime};

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("hy-core-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("sub")).expect("a folder");
        std::fs::write(folder.join("sub").join("a.txt"), "a").expect("a file");
        folder
    }

    /// A notification arrives a moment after the change; a quiet watch is asked again for a while.
    fn changes(watch: &Watch) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if !watch.quiet() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    fn armed(folder: &Path) -> Watch {
        let paths = [folder.join("sub"), folder.join("sub").join("a.txt"), folder.join("missing").join("deeper.txt")];
        let watch = Watch::arm(&paths).expect("a watch");
        assert!(watch.quiet(), "nothing changed yet");
        watch
    }

    /// What a case is called, and the change it makes.
    type Change<'a> = (&'a str, Box<dyn Fn() + 'a>);

    #[test]
    fn a_write_a_new_name_a_touch_and_a_missing_path_appearing_are_each_seen() {
        let base = folder("seen");
        let file = base.join("sub").join("a.txt");
        let cases: [Change<'_>; 4] = [
            ("a write", Box::new(|| std::fs::write(&file, "bb").expect("a write"))),
            ("a new file", Box::new(|| std::fs::write(base.join("sub").join("b.txt"), "b").expect("a file"))),
            (
                "a touch",
                Box::new(|| {
                    let handle = std::fs::File::options().write(true).open(&file).expect("the file");
                    handle.set_modified(SystemTime::now() - Duration::from_secs(60)).expect("a time");
                }),
            ),
            ("a missing folder appearing", Box::new(|| std::fs::create_dir_all(base.join("missing")).expect("a folder"))),
        ];
        for (what, change) in cases {
            let watch = armed(&base);
            change();
            assert!(changes(&watch), "{what} was not seen");
        }
        std::fs::remove_dir_all(&base).expect("cleaned");
    }

    #[test]
    fn a_relative_path_or_a_share_gives_no_watch() {
        assert!(Watch::arm(&[PathBuf::from("relative.txt")]).is_none());
        assert!(Watch::arm(&[PathBuf::from(r"\\server\share\x.txt")]).is_none());
    }
}
