//! The agent libraries a single executable carries: registered once by the executable (`embed`), written on first use to a
//! content-addressed folder under the data root (`<root>/unpacked/<sha256>/<name>`), and checked against the hash the build computed.
//!
//! Many processes may unpack the same library at once. Each writes a private temporary file in the destination folder and moves it
//! into place with a rename that does not replace (`MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`): the destination name only ever
//! names a whole file, the first rename wins and the others find the winner's file. A file found damaged is replaced the same way,
//! with replacement allowed; a library that a target has mapped cannot be replaced, and the caller is told so.

use crate::error::{Result, RunnerError};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// One library the executable carries, with the SHA-256 (lower-case hex) its build computed.
#[derive(Clone, Copy, Debug)]
pub struct Embedded {
    pub bytes: &'static [u8],
    pub sha256: &'static str,
}

/// The x64 and the x86 library, set once by the executable before any runtime call.
static EMBEDDED: OnceLock<(Embedded, Embedded)> = OnceLock::new();

/// Register the libraries this executable carries. A second call is ignored: the first one names what the build put in.
pub fn embed(x64: Embedded, x86: Embedded) {
    let _ = EMBEDDED.set((x64, x86));
}

/// The carried library for this kind, if the executable carries any.
pub(crate) fn embedded(x86: bool) -> Option<Embedded> {
    EMBEDDED.get().map(|(x64, x32)| if x86 { *x32 } else { *x64 })
}

/// The data root of the current configuration (`HYDRALYSIS_ROOT`, the configuration's `root`, else the per-user default).
fn data_root() -> Result<PathBuf> {
    let settings = hy_store::config::load().map_err(|e| RunnerError::runtime(format!("the configuration does not load: {e}")))?;
    hy_store::config::root_path(&settings).map_err(|e| RunnerError::runtime(e.to_string()))
}

/// Where a carried library lives once unpacked: `<root>/unpacked/<sha256>/<file_name>`.
pub(crate) fn location(library: Embedded, file_name: &str) -> Result<PathBuf> {
    Ok(data_root()?.join("unpacked").join(library.sha256).join(file_name))
}

/// The unpacked library, written now if it is not there yet. An existing file is not read here: the caller hashes what it holds
/// open (`agent::verified_agent_dll`) and calls [`repair`] when that differs.
pub(crate) fn unpacked(library: Embedded, file_name: &str) -> Result<PathBuf> {
    let destination = location(library, file_name)?;
    if destination.is_file() {
        return Ok(destination);
    }
    place(library, &destination, false)?;
    Ok(destination)
}

/// Write the library again over a file whose content is not the carried one.
pub(crate) fn repair(library: Embedded, destination: &Path) -> Result<()> {
    place(library, destination, true)
}

/// A temporary file beside DESTINATION with the library's bytes, then a rename onto DESTINATION.
fn place(library: Embedded, destination: &Path, replace: bool) -> Result<()> {
    let folder = destination.parent().ok_or_else(|| RunnerError::runtime(format!("{} has no folder", destination.display())))?;
    std::fs::create_dir_all(folder).map_err(|e| unpack_failed(destination, &e))?;
    let temporary = folder.join(format!(
        ".{}.{}.{}.tmp",
        destination.file_name().map(|name| name.to_string_lossy()).unwrap_or_default(),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(library.bytes)?;
        file.sync_all()
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(unpack_failed(destination, &error));
    }
    match move_file(&temporary, destination, replace) {
        Ok(()) => Ok(()),
        // Another process put it there first: its file is whole, and the caller's hash check says whether it is right.
        Err(_) if !replace && destination.is_file() => {
            let _ = std::fs::remove_file(&temporary);
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(unpack_failed(destination, &error))
        }
    }
}

fn unpack_failed(destination: &Path, error: &std::io::Error) -> RunnerError {
    RunnerError::runtime(format!("cannot unpack the agent library to {}: {error}", destination.display()))
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// `MoveFileExW`: a rename in one folder, which replaces DESTINATION only when asked.
fn move_file(source: &Path, destination: &Path, replace: bool) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let (from, to) = (wide(source), wide(destination));
    let flags = MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 };
    // SAFETY: both pointers are to NUL-terminated UTF-16 buffers that live until the call returns.
    let done = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) };
    if done == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// The lower-case hex SHA-256 of DATA, as the build writes it.
pub fn sha256_hex(data: &[u8]) -> String {
    hy_trace::wire::hex(&Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    static DATA: &[u8] = b"not really a library, but bytes with a known hash";

    fn library() -> Embedded {
        let digest: &'static str = Box::leak(sha256_hex(DATA).into_boxed_str());
        Embedded { bytes: DATA, sha256: digest }
    }

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("hy-unpack-{name}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn sixteen_threads_unpack_one_whole_file_and_leave_no_temporary() {
        let folder = folder("race");
        let destination = folder.join("sub").join("lib.dll");
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| place(library(), &destination, false).unwrap());
            }
        });
        assert_eq!(std::fs::read(&destination).unwrap(), DATA);
        let names: Vec<_> = std::fs::read_dir(destination.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["lib.dll"]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_damaged_file_is_replaced_and_an_existing_one_is_kept() {
        let folder = folder("repair");
        let destination = folder.join("lib.dll");
        std::fs::write(&destination, b"damaged").unwrap();
        place(library(), &destination, false).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"damaged", "an existing file is never replaced without asking");
        repair(library(), &destination).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), DATA);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_held_library_cannot_be_replaced_and_says_where() {
        use std::os::windows::fs::OpenOptionsExt;
        let folder = folder("held");
        let destination = folder.join("lib.dll");
        std::fs::write(&destination, b"damaged").unwrap();
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&destination).unwrap();
        let failure = repair(library(), &destination).unwrap_err();
        assert!(failure.message.contains("cannot unpack the agent library"), "{}", failure.message);
        drop(held);
        let names: Vec<_> = std::fs::read_dir(&folder).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["lib.dll"], "the temporary file is removed after a failed rename");
        std::fs::remove_dir_all(folder).unwrap();
    }
}
