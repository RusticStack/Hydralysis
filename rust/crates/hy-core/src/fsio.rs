//! Durable file IO (`durable.atomic_write` / `replace_file`, `localio.read_bytes`).
//!
//! Flushes are counted by level in [`Durability`]. `atomic_write` writes a sibling temporary file, fsyncs it and replaces the target (a POSIX-semantics rename on
//! Windows when readers hold the target open, so they do not block it; rename plus a directory fsync elsewhere). A permission or sharing error (an antivirus scan
//! or an indexer holding the target) is retried with backoff. Readers open through [`open_shared`], which waits out the moment of a Windows replace in which
//! the name answers neither version.

use crate::error::{Error, Result};
use crate::fault::{die, fault};
use crate::iotrace;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const RETRY_FIRST_S: f64 = 0.05;
pub const RETRY_MAX_DELAY_S: f64 = 0.5;
pub const RETRY_TOTAL_S: f64 = 10.0;
pub const DEFAULT_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// What an atomic write promises if the machine loses power. A killed process costs nothing at any level: what the OS has accepted stays.
/// Each level is a number of flushes, and a flush is what a slow disk runs out of first (an HDD does about 80 a second with several
/// writers), so a record takes the lowest level its readers can recover from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Two flushes: when the call returns the new version is on the disk. For anything acknowledged that nothing else can rebuild.
    Acknowledged,
    /// One flush, of the bytes before the rename: the old version or the whole new one, and the new one may be lost. For a record that
    /// something else can rebuild, or that only says how far some other work has come.
    Whole,
    /// No flush: for a copy that is never the sole valid version (`.bak`), a label, or what only a process that dies with the machine reads.
    Cached,
}

/// `os.path.abspath` for a path that may not exist (no symlink resolution, no `\\?\` prefix added).
pub fn abspath(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Replace through `std::fs::rename` (Rust 1.99): `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` first, and when that is refused
/// with ERROR_ACCESS_DENIED (any reader holds the destination open, even one that shares delete) `SetFileInformationByHandle`
/// with FileRenameInfoEx and FILE_RENAME_FLAG_POSIX_SEMANTICS, which unlinks the old file under its readers, who keep reading
/// the version they opened. Without that second step a writer facing readers that always have the file open (a slow disk,
/// a scanner) fails after the whole retry budget. Neither rename swaps the name atomically for a reader that looks it up:
/// [`open_shared`] rides out that window. The bytes were fsynced before this call; the destination is flushed once more
/// afterwards, as MOVEFILE_WRITE_THROUGH did, best effort.
#[cfg(windows)]
fn replace_once(source: &Path, destination: &Path, durability: Durability) -> std::io::Result<()> {
    iotrace::timed_path("rename", destination, || fs::rename(source, destination))?;
    if durability == Durability::Acknowledged
        && let Ok(handle) = OpenOptions::new().write(true).open(destination)
    {
        let _ = flush(&handle, destination, "flush-name");
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_once(source: &Path, destination: &Path, durability: Durability) -> std::io::Result<()> {
    fs::rename(source, destination)?;
    if durability == Durability::Acknowledged
        && let Some(parent) = destination.parent()
    {
        fsync_directory(parent);
    }
    Ok(())
}

/// Directory entries cannot be forced on Windows; every state self-validates.
pub fn fsync_directory(directory: &Path) {
    #[cfg(not(windows))]
    if let Ok(handle) = File::open(directory) {
        let _ = handle.sync_all();
    }
    #[cfg(windows)]
    let _ = directory;
}

/// Force a file to the disk: the one call every durable write of this crate goes through. KIND names why, in the IO trace.
/// `HYDRALYSIS_TEST_FLUSH_MS` (test mode) makes each flush take that much longer: a slow disk, on any disk.
pub fn flush(handle: &File, path: &Path, kind: &str) -> std::io::Result<()> {
    if std::env::var("HYDRALYSIS_TEST_MODE").as_deref() == Ok("1")
        && let Some(delay) = std::env::var("HYDRALYSIS_TEST_FLUSH_MS").ok().and_then(|text| text.parse().ok())
    {
        std::thread::sleep(Duration::from_millis(delay));
    }
    iotrace::timed_path(kind, path, || handle.sync_all())
}

/// Python maps ERROR_ACCESS_DENIED and ERROR_SHARING_VIOLATION (and lock violation) to PermissionError.
pub fn is_permission_error(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::PermissionDenied || matches!(error.raw_os_error(), Some(5 | 32 | 33))
}

/// The retry delays of `replace_file`: 50 ms doubling to a 500 ms cap, while the total wait stays within 10 s.
pub fn retry_delays() -> Vec<f64> {
    let (mut delay, mut waited, mut out) = (RETRY_FIRST_S, 0.0, Vec::new());
    while waited + delay <= RETRY_TOTAL_S {
        out.push(delay);
        waited += delay;
        delay = (delay * 2.0).min(RETRY_MAX_DELAY_S);
    }
    out
}

/// Replace `destination` with `source` and force the new name, retrying a permission error with backoff.
pub fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    replace_file_as(source, destination, Durability::Acknowledged)
}

fn replace_file_as(source: &Path, destination: &Path, durability: Durability) -> Result<()> {
    let mut delays = retry_delays().into_iter();
    loop {
        match replace_once(source, destination, durability) {
            Ok(()) => return Ok(()),
            Err(error) if is_permission_error(&error) => match delays.next() {
                Some(delay) => std::thread::sleep(Duration::from_secs_f64(delay)),
                None => return Err(error.into()),
            },
            Err(error) => return Err(error.into()),
        }
    }
}

fn write_new(path: &Path, data: &[u8], sync: bool) -> std::io::Result<()> {
    let mut handle = iotrace::timed_path("create", path, || OpenOptions::new().write(true).create_new(true).open(path))?;
    handle.write_all(data)?;
    if sync {
        flush(&handle, path, "flush-data")?;
    }
    Ok(())
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// `path.with_name(path.name + suffix)`.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    path.with_file_name(format!("{}{}", name_of(path), suffix))
}

pub fn create_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fs::create_dir_all(parent),
        _ => Ok(()),
    }
}

/// Write bytes so that a reader sees the old file or the new one, never a mixture. `sync = false` is [`Durability::Cached`].
pub fn atomic_write_point(path: &Path, data: &[u8], point: &str, sync: bool) -> Result<()> {
    atomic_write_as(path, data, point, if sync { Durability::Acknowledged } else { Durability::Cached })
}

/// [`atomic_write_point`] at a stated [`Durability`].
pub fn atomic_write_as(path: &Path, data: &[u8], point: &str, durability: Durability) -> Result<()> {
    create_parent(path)?;
    let temporary = with_suffix(path, &format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let outcome = (|| -> Result<()> {
        if let Some(torn) = fault(&format!("{point}.torn"))? {
            // A non-atomic writer killed halfway: n bytes land in the file itself.
            let mut handle = File::create(path)?;
            handle.write_all(&data[..torn.min(data.len())])?;
            handle.sync_all()?;
            die();
        }
        write_new(&temporary, data, durability != Durability::Cached)?;
        fault(&format!("{point}.before_replace"))?;
        replace_file_as(&temporary, path, durability)?;
        fault(&format!("{point}.after_replace"))?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    outcome
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_point(path, data, "atomic", true)
}

/// Open a file for a shared read (read/write/delete sharing is std's default on Windows), riding out the replace window.
///
/// On NTFS a replace is not atomic for a reader that looks the name up, and a rename that waits on the disk under load
/// stretches that to milliseconds (measured: 17.5 ms in an ETW trace, retries up to 42 ms). Inside it an open fails in
/// one of two ways: the name is missing (`ERROR_FILE_NOT_FOUND`: the old name went when the rename started, the new
/// one comes when it completes), or the name led to the old file just as it was unlinked (`ERROR_ACCESS_DENIED` with
/// `STATUS_FILE_DELETED` or `STATUS_DELETE_PENDING`). The second is looked up again at once. The first is looked up
/// again while one query of the folder finds the name back or a rename of a sibling [`atomic_write`] temporary in progress,
/// and stands when it finds neither. Both stop after `RETRY_TOTAL_S`. A file that does not exist costs one folder query
/// more than its open ([`open_shared_once`] skips it for a file that is never replaced); a genuine denial
/// (`STATUS_ACCESS_DENIED`) is returned at once.
///
/// # Errors
///
/// What `File::open` returns once no replace is in progress.
pub fn open_shared(path: &Path) -> std::io::Result<File> {
    match replace_window::open(path, "open") {
        Err(refusal) if refusal.may_be_the_window() => replace_window::open_after(path, refusal),
        other => other.map_err(replace_window::Refusal::into_error),
    }
}

/// [`open_shared`] for a file that is created once by an atomic rename and never replaced (a sealed changeset, its result): a name
/// that no replace can take away is missing when the first open misses it, so that costs one open. A name that led to a deleted
/// file is still looked up again.
///
/// # Errors
///
/// What `File::open` returns.
pub fn open_shared_once(path: &Path) -> std::io::Result<File> {
    match replace_window::open(path, "open") {
        Err(refusal) if refusal.may_be_the_window() && !refusal.is_missing() => replace_window::open_after(path, refusal),
        other => other.map_err(replace_window::Refusal::into_error),
    }
}

/// The replace window of a reader on Windows; elsewhere `rename(2)` swaps the name atomically and nothing waits.
#[cfg(windows)]
mod replace_window {
    use super::{RETRY_TOTAL_S, abspath, iotrace, name_of};
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, NTSTATUS, STATUS_DELETE_PENDING, STATUS_FILE_DELETED};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_READ, FILE_SHARE_WRITE, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        WIN32_FIND_DATAW,
    };

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    /// The first pause between opens; it doubles to [`MAX_PAUSE`]. A rename that waits on the disk takes milliseconds.
    const FIRST_PAUSE: Duration = Duration::from_micros(200);
    const MAX_PAUSE: Duration = Duration::from_millis(20);

    #[link(name = "ntdll")]
    unsafe extern "system" {
        /// The NTSTATUS behind the thread's last error: ERROR_ACCESS_DENIED stands for a real denial and for a file being deleted.
        fn RtlGetLastNtStatus() -> NTSTATUS;
    }

    /// A refused open and the NTSTATUS behind it, read on the thread that opened before anything else could change it.
    pub(super) struct Refusal {
        error: std::io::Error,
        status: NTSTATUS,
    }

    impl Refusal {
        pub(super) fn into_error(self) -> std::io::Error {
            self.error
        }

        fn missing(&self) -> bool {
            self.error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND)
        }

        pub(super) fn is_missing(&self) -> bool {
            self.missing()
        }

        /// The name led to a file that is being or has been deleted: the old version, unlinked by a replace.
        fn deleted(&self) -> bool {
            self.error.raw_os_error() == Some(ERROR_ACCESS_DENIED) && matches!(self.status, STATUS_FILE_DELETED | STATUS_DELETE_PENDING)
        }

        pub(super) fn may_be_the_window(&self) -> bool {
            self.missing() || self.deleted()
        }
    }

    pub(super) fn open(path: &Path, kind: &str) -> Result<File, Refusal> {
        iotrace::timed_path(kind, path, || {
            File::open(path).map_err(|error| {
                // SAFETY: reads the calling thread's TEB, nothing else ran on it since the failed CreateFileW.
                let status = unsafe { RtlGetLastNtStatus() };
                Refusal { error, status }
            })
        })
    }

    /// Open again while the refusal can be the replace window. A name that led to a deleted file is looked up again (the
    /// next lookup finds the new version, or nothing). A missing name costs one look at its folder ([`look`]): the name is
    /// there again (a replace ended since the open: open it), a temporary of [`atomic_write`](super::atomic_write) is being
    /// renamed onto it (wait, then look again), or neither, which is final. A folder query sees a rename whole, so a look that
    /// finds neither is a moment at which the file did not exist.
    pub(super) fn open_after(path: &Path, mut refusal: Refusal) -> std::io::Result<File> {
        let deadline = Instant::now() + Duration::from_secs_f64(RETRY_TOTAL_S);
        let mut pause = Duration::ZERO;
        loop {
            if refusal.missing() {
                if look(path) == Look::Absent {
                    return Err(refusal.error);
                }
            } else if !refusal.deleted() {
                return Err(refusal.error);
            }
            if Instant::now() >= deadline {
                return Err(refusal.error);
            }
            std::thread::sleep(pause);
            pause = (pause * 2).clamp(FIRST_PAUSE, MAX_PAUSE);
            match open(path, "open-again") {
                Ok(file) => return Ok(file),
                Err(again) => refusal = again,
            }
        }
    }

    /// What one look at a missing file's folder found.
    #[derive(Debug, PartialEq, Eq)]
    enum Look {
        /// The name is listed again.
        Present,
        /// A temporary of the name is being renamed (or has just been).
        Renaming,
        /// Neither: the file does not exist.
        Absent,
    }

    /// One `NAME*` query of the folder: the name, and its `NAME.<32 hex>.tmp` temporaries. A rename holds its source open with DELETE
    /// access, so an open of a temporary that does not share delete is refused with a sharing violation while it runs; a temporary
    /// that vanishes meanwhile has just been renamed, which also counts. One left behind by a killed writer is not open and does not
    /// count, so it never delays a reader.
    fn look(path: &Path) -> Look {
        let Some(parent) = path.parent() else { return Look::Absent };
        let name = name_of(path);
        let directory = abspath(parent);
        let mut temporaries = Vec::new();
        let mut present = false;
        for_each_match(&directory.join(format!("{name}*")), |candidate| {
            if candidate.eq_ignore_ascii_case(&name) {
                present = true;
            } else if is_temporary_of(candidate, &name) {
                temporaries.push(directory.join(candidate));
            }
        });
        if present {
            return Look::Present;
        }
        let renaming = temporaries.iter().any(|temporary| {
            match OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(temporary) {
                // Closed at once: a writer about to rename this temporary sees a sharing violation and retries.
                Ok(_) => false,
                Err(error) => matches!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION | ERROR_FILE_NOT_FOUND)),
            }
        });
        if renaming { Look::Renaming } else { Look::Absent }
    }

    fn is_temporary_of(candidate: &str, name: &str) -> bool {
        candidate
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('.'))
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    /// Each name the file system matches to PATTERN (one folder query, no allocation per name that is not kept).
    fn for_each_match(pattern: &Path, mut found: impl FnMut(&str)) {
        let pattern = extended(pattern);
        // SAFETY: an all-zero WIN32_FIND_DATAW is a valid value of this plain C structure.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: pattern is NUL-terminated and outlives the call; data is a valid out-structure; no filter pointer.
        let find = unsafe {
            FindFirstFileExW(pattern.as_ptr(), FindExInfoBasic, (&raw mut data).cast(), FindExSearchNameMatch, std::ptr::null(), 0)
        };
        if find == INVALID_HANDLE_VALUE {
            return;
        }
        let mut name = String::new();
        loop {
            let length = data.cFileName.iter().position(|&c| c == 0).unwrap_or(data.cFileName.len());
            name.clear();
            name.extend(char::decode_utf16(data.cFileName[..length].iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
            found(&name);
            // SAFETY: find is a live search handle and data a valid out-structure.
            if unsafe { FindNextFileW(find, &mut data) } == 0 {
                break;
            }
        }
        // SAFETY: find is a live search handle, closed once.
        unsafe { FindClose(find) };
    }

    /// The pattern as a NUL-terminated wide string, with the `\\?\` prefix a long path needs (std adds it for opens).
    fn extended(pattern: &Path) -> Vec<u16> {
        let text = pattern.as_os_str();
        let wide: Vec<u16> = text.encode_wide().collect();
        let plain = !wide.starts_with(&[u16::from(b'\\'), u16::from(b'\\')]);
        let mut out: Vec<u16> = Vec::with_capacity(wide.len() + 9);
        if wide.len() >= 240 {
            if plain {
                out.extend(r"\\?\".encode_utf16());
                out.extend(&wide);
            } else if wide.starts_with(&[u16::from(b'\\'), u16::from(b'\\'), u16::from(b'?')]) {
                out.extend(&wide);
            } else {
                out.extend(r"\\?\UNC\".encode_utf16());
                out.extend(&wide[2..]);
            }
        } else {
            out.extend(&wide);
        }
        out.push(0);
        out
    }

    #[cfg(test)]
    mod tests {
        use super::is_temporary_of;
        use crate::fsio::read_bytes;
        use std::fs::{self, OpenOptions};
        use std::os::windows::fs::OpenOptionsExt;
        use std::time::{Duration, Instant};

        #[test]
        fn a_missing_name_is_awaited_only_while_a_replace_is_in_progress() {
            let dir = std::env::temp_dir().join(format!("hy-window-{}", uuid::Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).expect("temp dir");
            let target = dir.join("COMPLETE.json");
            let temporary = dir.join(format!("COMPLETE.json.{}.tmp", uuid::Uuid::new_v4().simple()));
            fs::write(&temporary, b"new").expect("temporary");
            // DELETE access, sharing everything: what a rename holds on its source while it runs.
            let held = OpenOptions::new()
                .access_mode(windows_sys::Win32::Storage::FileSystem::DELETE)
                .open(&temporary)
                .expect("hold the temporary");
            let started = Instant::now();
            let writer = {
                let target = target.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    crate::fsio::atomic_write(&target, b"new").expect("publish");
                    drop(held);
                })
            };
            assert_eq!(read_bytes(&target).expect("the new version"), b"new");
            writer.join().expect("writer thread");
            assert!(started.elapsed() >= Duration::from_millis(90), "{:?}", started.elapsed());
            // A temporary nobody holds (a killed writer's) and no temporary at all: the missing file answers at once.
            fs::remove_file(&target).expect("unpublish");
            for leftover in [true, false] {
                if !leftover {
                    fs::remove_file(&temporary).expect("remove the temporary");
                }
                let started = Instant::now();
                assert!(read_bytes(&target).expect_err("missing").is_not_found());
                assert!(started.elapsed() < Duration::from_secs(1), "leftover {leftover}: {:?}", started.elapsed());
            }
            fs::remove_dir_all(&dir).expect("clean up");
        }

        #[test]
        fn only_the_temporaries_of_atomic_write_count() {
            let id = "0123456789abcdef0123456789ABCDEF";
            assert!(is_temporary_of(&format!("COMPLETE.json.{id}.tmp"), "COMPLETE.json"));
            assert!(!is_temporary_of(&format!("COMPLETE.json.bak.{id}.tmp"), "COMPLETE.json"));
            assert!(!is_temporary_of("COMPLETE.json.1234.tmp", "COMPLETE.json"));
            assert!(!is_temporary_of(&format!("OTHER.json.{id}.tmp"), "COMPLETE.json"));
        }
    }
}

#[cfg(not(windows))]
mod replace_window {
    use std::fs::File;
    use std::path::Path;

    pub(super) struct Refusal(std::io::Error);

    impl Refusal {
        pub(super) fn into_error(self) -> std::io::Error {
            self.0
        }

        pub(super) fn may_be_the_window(&self) -> bool {
            false
        }

        pub(super) fn is_missing(&self) -> bool {
            self.0.kind() == std::io::ErrorKind::NotFound
        }
    }

    pub(super) fn open(path: &Path, _kind: &str) -> Result<File, Refusal> {
        File::open(path).map_err(Refusal)
    }

    pub(super) fn open_after(_path: &Path, refusal: Refusal) -> std::io::Result<File> {
        Err(refusal.0)
    }
}

/// `localio.read_bytes`: a shared read within a budget, through [`open_shared`].
pub fn read_bytes_max(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    read_within(path, max_bytes, false)
}

fn read_within(path: &Path, max_bytes: u64, once: bool) -> Result<Vec<u8>> {
    if max_bytes == 0 || max_bytes > DEFAULT_MAX_BYTES {
        return Err(Error::value(format!("metadata read budget must be 1..{DEFAULT_MAX_BYTES} bytes")));
    }
    let mut handle = if once { open_shared_once(path)? } else { open_shared(path)? };
    let size = handle.metadata().map(|m| m.len()).unwrap_or(0);
    let over = || Error::value(format!("metadata exceeds {max_bytes}-byte read budget: {}", path.display()));
    if size > max_bytes {
        return Err(over());
    }
    let mut data = Vec::with_capacity(size as usize);
    (&mut handle).take(max_bytes + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err(over());
    }
    Ok(data)
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    read_bytes_max(path, DEFAULT_MAX_BYTES)
}

/// `Ok(None)` when the file does not exist.
pub fn read_optional(path: &Path, max_bytes: Option<u64>) -> Result<Option<Vec<u8>>> {
    optional(read_within(path, max_bytes.unwrap_or(DEFAULT_MAX_BYTES), false))
}

/// [`read_optional`] of a file that is created once by an atomic rename and never replaced ([`open_shared_once`]).
pub fn read_optional_once(path: &Path, max_bytes: Option<u64>) -> Result<Option<Vec<u8>>> {
    optional(read_within(path, max_bytes.unwrap_or(DEFAULT_MAX_BYTES), true))
}

fn optional(read: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match read {
        Ok(data) => Ok(Some(data)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

/// `(file id, mtime in ns, size)`.
pub type FileIdentity = (u64, i128, u64);

/// `(file id, mtime in ns, size)` of a file, the identity `os.stat` gives Python (`st_ino`, `st_mtime_ns`,
/// `st_size`); `None` when it does not exist.
pub fn file_identity(path: &Path) -> Option<FileIdentity> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok().map_or(0, system_time_ns);
    Some((file_id(path, &meta), mtime, meta.len()))
}

pub fn system_time_ns(time: std::time::SystemTime) -> i128 {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

#[cfg(unix)]
fn file_id(_path: &Path, meta: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

#[cfg(windows)]
fn file_id(path: &Path, _meta: &fs::Metadata) -> u64 {
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // Open without access rights so a locked file still answers; a failure yields 0 (identity then rests on mtime and size).
    let Ok(handle) = fs::OpenOptions::new().access_mode(0).open(path) else { return 0 };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the duration of the call and info is a valid out-structure.
    let ok = unsafe { GetFileInformationByHandle(std::os::windows::io::AsRawHandle::as_raw_handle(&handle) as _, &mut info) };
    if ok == 0 { 0 } else { (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow) }
}

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
