//! The session's mailbox files: sealed JSON with the previous version kept as `.bak`, shared with the Python worker and runner.

use crate::error::{Result, RunnerError};
use hy_core::sealed::{self, ReadOptions};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// `_write`: sealed, the previous version kept as `.bak`, atomic and fsynced.
pub fn write(path: &Path, value: &Value) -> Result<()> {
    sealed::write_sealed(path, value, None, None, None)?;
    Ok(())
}

/// `_json`: a mailbox record, empty when it was never written. A bad file falls back to its `.bak` and, when that is no
/// better, the read fails: it never reads as empty. A file from before the seal loads as it is.
pub fn read(path: &Path) -> Result<Map<String, Value>> {
    match sealed::read_sealed_info(path, &ReadOptions::default(), Some(Value::Object(Map::new()))) {
        Ok((Value::Object(record), _)) => Ok(record),
        Ok(_) => Ok(Map::new()),
        Err(hy_core::error::Error::Io(e)) => Err(RunnerError::runtime(format!(
            "runtime mailbox read failed: errno={} winerror={} path={}: {e}",
            e.raw_os_error().map_or_else(|| "None".to_owned(), |v| v.to_string()),
            e.raw_os_error().map_or_else(|| "None".to_owned(), |v| v.to_string()),
            path.display()
        ))),
        Err(other) => Err(other.into()),
    }
}

/// `durable.read_sealed(path, default=None)`: None when neither the file nor its `.bak` exists.
pub fn fetch(path: &Path) -> Result<Option<Value>> {
    let (value, source) = sealed::read_sealed_info(path, &ReadOptions::default(), Some(Value::Null))?;
    Ok((source != sealed::Source::Missing).then_some(value))
}

/// `_release`'s removal: the previous sealed version goes too, since a missing record with a `.bak` reads as the `.bak`.
pub fn remove(path: &Path) -> std::io::Result<()> {
    for candidate in [sealed::backup_path(path), path.to_path_buf()] {
        match std::fs::remove_file(&candidate) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// `locks.LaneLock`: the non-blocking request lock of one session. A file lock that overlaps the single byte the Python
/// lock takes, so a Python runner and this one exclude each other. Released on drop.
pub struct LaneLock {
    _file: File,
    _path: PathBuf,
}

impl LaneLock {
    /// The lock, or None when another holder has it or the file cannot be opened.
    pub fn acquire(path: &Path) -> Option<Self> {
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).ok()?;
        let mut byte = [0u8; 1];
        if file.read(&mut byte).ok()? == 0 {
            file.write_all(b"0").ok()?;
            file.flush().ok()?;
        }
        file.seek(SeekFrom::Start(0)).ok()?;
        file.try_lock().ok()?;
        Some(Self { _file: file, _path: path.to_path_buf() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("hy-recorder-mailbox").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_missing_record_reads_empty_and_a_written_one_round_trips() {
        let d = dir("round");
        assert!(read(&d.join("ready.json")).unwrap().is_empty());
        write(&d.join("ready.json"), &json!({"ok": true, "pid": 4})).unwrap();
        let back = read(&d.join("ready.json")).unwrap();
        assert_eq!(back["pid"], 4);
        assert!(!back.contains_key("seal"));
    }

    #[test]
    fn a_bad_file_falls_back_to_its_backup_and_then_refuses() {
        let d = dir("bak");
        let path = d.join("state.json");
        write(&path, &json!({"v": 1})).unwrap();
        write(&path, &json!({"v": 2})).unwrap();
        std::fs::write(&path, b"{torn").unwrap();
        assert_eq!(read(&path).unwrap()["v"], 1);
        std::fs::write(sealed::backup_path(&path), b"{torn").unwrap();
        assert_eq!(read(&path).unwrap_err().kind, "StoreCorrupt");
    }

    #[test]
    fn an_unsealed_file_loads_as_it_is() {
        let d = dir("old");
        std::fs::write(d.join("start.json"), br#"{"action": "spawn"}"#).unwrap();
        assert_eq!(read(&d.join("start.json")).unwrap()["action"], "spawn");
    }

    #[test]
    fn the_request_lock_refuses_a_second_holder_and_frees_on_drop() {
        let d = dir("lock");
        let path = d.join(".request.lock");
        let held = LaneLock::acquire(&path).unwrap();
        assert!(LaneLock::acquire(&path).is_none());
        drop(held);
        assert!(LaneLock::acquire(&path).is_some());
    }

    #[test]
    fn removal_takes_the_backup_too() {
        let d = dir("rm");
        let path = d.join("k.json");
        write(&path, &json!({"a": 1})).unwrap();
        write(&path, &json!({"a": 2})).unwrap();
        remove(&path).unwrap();
        assert!(read(&path).unwrap().is_empty());
    }
}
