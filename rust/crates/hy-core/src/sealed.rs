//! Sealed JSON records (`durable` sealed section): a top-level `seal` over the canonical body, a `.bak` previous
//! version, and a reader that falls back to it. A record is never started empty over corruption.

use crate::error::{Error, Result};
use crate::fault::fault;
use crate::fsio::{Durability, abspath, atomic_write_as, atomic_write_point, read_optional, read_optional_once, with_suffix};
use crate::json::{self, Layout, Options};
use crate::lock;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const LOCK_TIMEOUT_S: f64 = 30.0;

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(digest: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    out
}

/// The seal of BODY: SHA-256 of its canonical bytes, hashed as they are written (a large record is not held twice).
pub fn seal_of(body: &Value) -> Value {
    let mut map = Map::new();
    map.insert("algo".into(), Value::String("sha256".into()));
    map.insert("value".into(), Value::String(hex(&json::canonical_sha256(body))));
    Value::Object(map)
}

/// Seal and encode. `indent = Some(n)` is `json.dumps(indent=n)`; `None` is the default `(", ", ": ")` layout.
pub fn dumps_sealed(value: &Value, indent: Option<usize>) -> Result<Vec<u8>> {
    let Value::Object(body) = value else {
        return Err(Error::value("a sealed record must be a JSON object"));
    };
    if body.contains_key("seal") {
        return Err(Error::value("a sealed record cannot carry its own top-level 'seal' key"));
    }
    let seal = seal_of(value);
    let layout = indent.map_or(Layout::Spaced, Layout::Pretty);
    // The seal goes last; the body (thousands of records) is written as it is, not copied to add the key.
    Ok(json::dumps_object_with(body, "seal", &seal, Options { layout, sort_keys: false, ensure_ascii: true }))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Missing,
    Invalid,
    Sealed,
    Unsealed,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Missing => "missing",
            Kind::Invalid => "invalid",
            Kind::Sealed => "sealed",
            Kind::Unsealed => "unsealed",
        }
    }
}

/// `(kind, value, reason)` of raw file bytes (`durable._classify`).
pub fn classify(raw: Option<&[u8]>) -> (Kind, Option<Value>, String) {
    let Some(raw) = raw else { return (Kind::Missing, None, "missing".into()) };
    if raw.is_empty() {
        return (Kind::Invalid, None, "zero-length".into());
    }
    let value = match json::loads(raw) {
        Ok(v) => v,
        Err(error) => {
            let text = error.to_string();
            // Python parses a lone surrogate escape and then fails to canonicalise a sealed body; serde refuses it at parse
            // time. A sealed-looking file with that escape reports Python's reason.
            // Python's words for the refusal (`str(exc)[:80]` of the UnicodeDecodeError or JSONDecodeError), not serde's.
            let python = crate::pyjson::utf8_error(raw).or_else(|| std::str::from_utf8(raw).ok().and_then(crate::pyjson::decode_error));
            if python.is_none() && (text.contains("surrogate") || text.contains("hex escape")) && raw.windows(6).any(|w| w == b"\"seal\"") {
                return (Kind::Invalid, None, "body cannot be canonicalised".into());
            }
            let reason = python.unwrap_or(text);
            return (Kind::Invalid, None, format!("unparseable ({})", reason.chars().take(80).collect::<String>()));
        }
    };
    let Value::Object(mut map) = value else {
        return (Kind::Invalid, None, "not a JSON object".into());
    };
    let Some(claimed) = map.shift_remove("seal") else {
        return (Kind::Unsealed, Some(Value::Object(map)), String::new());
    };
    let claimed_value = match &claimed {
        Value::Object(c) if c.get("algo").and_then(Value::as_str) == Some("sha256") => c.get("value").and_then(Value::as_str),
        _ => None,
    };
    let Some(claimed_value) = claimed_value else {
        return (Kind::Invalid, None, "malformed seal".into());
    };
    let body = Value::Object(map);
    let actual = seal_of(&body)["value"].as_str().unwrap_or_default().to_string();
    if actual != claimed_value {
        return (Kind::Invalid, None, "mis-sealed (content does not match its seal)".into());
    }
    (Kind::Sealed, Some(body), String::new())
}

pub fn backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

pub fn inspect_file(path: &Path, max_bytes: Option<u64>, require_seal: bool) -> Result<(Kind, Option<Value>, String)> {
    inspect(read_optional(path, max_bytes)?, require_seal)
}

fn inspect(raw: Option<Vec<u8>>, require_seal: bool) -> Result<(Kind, Option<Value>, String)> {
    let (kind, value, reason) = classify(raw.as_deref());
    if kind == Kind::Unsealed && require_seal {
        return Ok((Kind::Invalid, None, "no seal".into()));
    }
    Ok((kind, value, reason))
}

/// True when a record file or its previous version is present.
pub fn exists(path: &Path) -> bool {
    path.is_file() || backup_path(path).is_file()
}

#[derive(Default, Clone)]
pub struct ReadOptions {
    pub max_bytes: Option<u64>,
    pub require_seal: bool,
    /// The record is created once by an atomic rename and never replaced (a sealed changeset, its result): a missing file is
    /// missing at its first open ([`read_optional_once`]).
    pub write_once: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    File,
    Backup,
    Missing,
}

/// `(record, source)`; `default` is returned (source `Missing`) when neither file exists, else `NotFound`.
pub fn read_sealed_info(path: &Path, options: &ReadOptions, default: Option<Value>) -> Result<(Value, Source)> {
    let read = |path: &Path| -> Result<(Kind, Option<Value>, String)> {
        let raw = if options.write_once { read_optional_once(path, options.max_bytes)? } else { read_optional(path, options.max_bytes)? };
        inspect(raw, options.require_seal)
    };
    let mark = recent::mark(path);
    if let Some(value) = mark.and_then(|mark| recent::get(path, options, mark)) {
        return Ok((value, Source::File));
    }
    let (kind, value, reason) = read(path)?;
    if let Some(value) = value {
        if let Some(mark) = mark {
            recent::keep(path, options, mark, &value);
        }
        return Ok((value, Source::File));
    }
    let backup = backup_path(path);
    let (bkind, bvalue, breason) = read(&backup)?;
    if let Some(value) = bvalue {
        return Ok((value, Source::Backup));
    }
    if kind == Kind::Missing && bkind == Kind::Missing {
        return match default {
            Some(value) => Ok((value, Source::Missing)),
            None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, path.display().to_string()).into()),
        };
    }
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Err(Error::store_corrupt(path, &backup, vec![(name(path), reason), (name(&backup), breason)]))
}

pub fn read_sealed(path: &Path) -> Result<Value> {
    Ok(read_sealed_info(path, &ReadOptions::default(), None)?.0)
}

/// Under the writer's exclusion: keep the current file as `.bak` if it is valid, else preserve it aside.
fn keep_previous(path: &Path) -> Result<()> {
    let raw = if path.exists() { read_optional(path, None)? } else { None };
    let (kind, _, _) = classify(raw.as_deref());
    match kind {
        Kind::Sealed | Kind::Unsealed => {
            let raw = raw.unwrap_or_default();
            let backup = backup_path(path);
            if read_optional(&backup, None)?.as_deref() != Some(raw.as_slice()) {
                // Not fsynced (H16): the file it copies is valid and stays on disk until the new version, which is
                // fsynced before its replace (O2), takes its place.
                atomic_write_point(&backup, &raw, "backup", false)?;
            }
            fault("sealed.after_backup")?;
        }
        Kind::Invalid => {
            if let Some(raw) = raw.filter(|r| !r.is_empty()) {
                let name = format!(".corrupt-{}", &sha256_hex(&raw)[..8]);
                atomic_write_point(&with_suffix(path, &name), &raw, "aside", true)?;
            }
        }
        Kind::Missing => {}
    }
    Ok(())
}

/// Seal, keep the previous valid version as `.bak`, then replace atomically. Returns the bytes written.
pub fn write_sealed(
    path: &Path,
    value: &Value,
    indent: Option<usize>,
    max_bytes: Option<usize>,
    too_large: Option<&str>,
) -> Result<Vec<u8>> {
    write_sealed_as(path, value, indent, max_bytes, too_large, Durability::Acknowledged)
}

/// [`write_sealed`] at a stated [`Durability`]. The `.bak` is unforced at every level (H16): the file it copies stays on the disk until a
/// new version takes its place.
pub fn write_sealed_as(
    path: &Path,
    value: &Value,
    indent: Option<usize>,
    max_bytes: Option<usize>,
    too_large: Option<&str>,
    durability: Durability,
) -> Result<Vec<u8>> {
    let payload = dumps_sealed(value, indent)?;
    if let Some(limit) = max_bytes
        && payload.len() > limit
    {
        return Err(Error::value(
            too_large.map_or_else(|| format!("record would exceed {limit} bytes; existing file preserved"), str::to_string),
        ));
    }
    crate::fsio::create_parent(path)?;
    keep_previous(path)?;
    atomic_write_as(path, &payload, "atomic", durability)?;
    Ok(payload)
}

pub fn write_sealed_default(path: &Path, value: &Value) -> Result<Vec<u8>> {
    write_sealed(path, value, Some(2), None, None)
}

/// Read-modify-write a sealed record under a cross-process lock; no update is lost.
pub fn update_sealed(path: &Path, update: impl FnOnce(&mut Value) -> Option<Value>, default: Option<Value>) -> Result<Value> {
    let lock_path = with_suffix(path, ".lock");
    let _guard =
        lock::lock(&lock_path, LOCK_TIMEOUT_S, &format!("record {}", path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()))?;
    let mut current = read_sealed_info(path, &ReadOptions::default(), Some(default.unwrap_or_else(|| Value::Object(Map::new()))))?.0;
    let result = update(&mut current);
    let value = result.unwrap_or(current);
    write_sealed_default(path, &value)?;
    Ok(value)
}

/// `os.path.normcase(os.path.abspath(path))` as a map key.
pub fn path_key(path: &Path) -> String {
    let text = abspath(path).to_string_lossy().into_owned();
    if cfg!(windows) { text.replace('/', "\\").to_lowercase() } else { text }
}

/// Records read whole and valid, kept while their file looks the same.
///
/// The settings and registries are read on every request, and reading one is an open, a read, a close, a parse and a
/// seal check. A record that was read from its file (not its `.bak`) is kept with the file's size and write time from
/// before the read, and given again while one `stat` shows both unchanged; any other outcome reads the files as before.
/// A file written within [`crate::stat::RACY_NS`] of the `stat` is not kept: a later write in the same instant could leave the size
/// and time as they were (racy git). Only absolute paths and records of at most [`MAX_KEPT_BYTES`] are kept, at most
/// [`MAX_KEPT`] of them.
mod recent {
    use super::ReadOptions;
    use serde_json::Value;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock, PoisonError};

    /// The largest file kept.
    const MAX_KEPT_BYTES: u64 = 1 << 20;
    /// How many records are kept.
    const MAX_KEPT: usize = 64;

    /// A file's size and write time (ns).
    pub(super) type Mark = (u64, i128);
    type Key = (PathBuf, Option<u64>, bool);

    fn kept() -> std::sync::MutexGuard<'static, HashMap<Key, (Mark, Value)>> {
        static KEPT: OnceLock<Mutex<HashMap<Key, (Mark, Value)>>> = OnceLock::new();
        KEPT.get_or_init(Mutex::default).lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn key(path: &Path, options: &ReadOptions) -> Key {
        (path.to_path_buf(), options.max_bytes, options.require_seal)
    }

    /// The mark of a file that may be kept.
    pub(super) fn mark(path: &Path) -> Option<Mark> {
        crate::stat::settled_mark(path, MAX_KEPT_BYTES)
    }

    pub(super) fn get(path: &Path, options: &ReadOptions, mark: Mark) -> Option<Value> {
        kept().get(&key(path, options)).filter(|(was, _)| *was == mark).map(|(_, value)| value.clone())
    }

    pub(super) fn keep(path: &Path, options: &ReadOptions, mark: Mark, value: &Value) {
        let mut kept = kept();
        if kept.len() >= MAX_KEPT {
            kept.clear();
        }
        kept.insert(key(path, options), (mark, value.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn aged(path: &Path, seconds: u64) {
        let file = std::fs::File::options().write(true).open(path).expect("the file");
        file.set_modified(SystemTime::now() - Duration::from_secs(seconds)).expect("a time");
    }

    #[test]
    fn a_kept_record_is_read_again_once_its_file_changes() {
        let folder = std::env::temp_dir().join(format!("hy-core-sealed-recent-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder");
        let path = folder.join("r.json");
        write_sealed_default(&path, &serde_json::json!({"n": 1})).expect("a record");
        aged(&path, 3600);
        let options = ReadOptions::default();
        assert_eq!(read_sealed_info(&path, &options, None).expect("a read").0, serde_json::json!({"n": 1}));
        assert_eq!(recent::get(&path, &options, recent::mark(&path).expect("a mark")), Some(serde_json::json!({"n": 1})));
        write_sealed_default(&path, &serde_json::json!({"n": 22})).expect("a record");
        // Just written: read from the file, and not kept.
        assert_eq!(read_sealed_info(&path, &options, None).expect("a read").0, serde_json::json!({"n": 22}));
        assert!(recent::mark(&path).is_none());
        aged(&path, 1800);
        assert_eq!(read_sealed_info(&path, &options, None).expect("a read").0, serde_json::json!({"n": 22}));
        std::fs::remove_file(&path).expect("removed");
        assert_eq!(read_sealed_info(&path, &options, None).expect("a read").0, serde_json::json!({"n": 1}), "the .bak");
        std::fs::remove_dir_all(&folder).expect("cleaned");
    }
}
