//! SHA-256 keyed IDA analysis and decompile cache, in sealed files.

use crate::error::{IdaError, Result};
use hy_core::sealed::{ReadOptions, dumps_sealed, read_sealed_info, write_sealed_default};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[must_use]
pub fn valid_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn normalize_sha256(digest: &str) -> Result<String> {
    let lower = digest.trim().to_ascii_lowercase();
    if !valid_sha256(&lower) {
        return Err(IdaError::InvalidArgument(format!("expected a 64-character hexadecimal SHA-256 digest, got `{digest}`")));
    }
    Ok(lower)
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            IdaError::NotFound(format!("binary not found: {}", path.display()))
        } else {
            IdaError::Io(err)
        }
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Metadata for one analyzed binary under `<root>/ida/cache/<sha256[..16]>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMeta {
    pub sha256: String,
    #[serde(default)]
    pub pe_timestamp: u32,
    #[serde(default)]
    pub pe_size: u64,
    pub image_base: u64,
    pub bits: u32,
    pub engine_version: String,
    pub idb_path: PathBuf,
    pub function_count: u64,
    pub revision: u64,
}

/// One cached Hex-Rays decompilation keyed by `(sha256, rva)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedDecompile {
    pub sha256: String,
    pub rva: u64,
    pub va: u64,
    pub name: String,
    pub signature: String,
    pub pseudocode: String,
    pub cited_line: String,
    pub revision: u64,
    pub engine_version: String,
}

#[derive(Debug, Clone)]
pub struct AnalysisCache {
    base_dir: PathBuf,
}

impl AnalysisCache {
    #[must_use]
    pub fn new(data_root: &Path) -> Self {
        Self { base_dir: data_root.join("ida").join("cache") }
    }

    fn build_dir(&self, sha256: &str) -> Result<PathBuf> {
        let norm = normalize_sha256(sha256)?;
        Ok(self.base_dir.join(&norm[..16]))
    }

    fn meta_path(&self, sha256: &str) -> Result<PathBuf> {
        Ok(self.build_dir(sha256)?.join("meta.json"))
    }

    fn decompile_path(&self, sha256: &str, rva: u64) -> Result<PathBuf> {
        Ok(self.build_dir(sha256)?.join("decompile").join(format!("{rva:x}.json")))
    }

    pub fn save_meta(&self, meta: &CacheMeta) -> Result<()> {
        let norm = normalize_sha256(&meta.sha256)?;
        let path = self.meta_path(&norm)?;
        let mut stored = meta.clone();
        stored.sha256 = norm;
        let value = serde_json::to_value(&stored).map_err(|err| IdaError::Config(format!("failed to serialize cache meta: {err}")))?;
        // every open saves the record again, mostly unchanged: a write that changes no byte would only wait for the disk
        if std::fs::read(&path).is_ok_and(|saved| dumps_sealed(&value, Some(2)).is_ok_and(|record| record == saved)) {
            return Ok(());
        }
        write_sealed_default(&path, &value)?;
        Ok(())
    }

    pub fn save_decompile(&self, entry: &CachedDecompile) -> Result<()> {
        let norm = normalize_sha256(&entry.sha256)?;
        let path = self.decompile_path(&norm, entry.rva)?;
        let mut stored = entry.clone();
        stored.sha256 = norm;
        let value = serde_json::to_value(&stored).map_err(|err| IdaError::Config(format!("failed to serialize decompile cache: {err}")))?;
        write_sealed_default(&path, &value)?;
        Ok(())
    }

    /// Load a cached decompilation if it exists, matches `sha256` and `rva`, and matches `expected_revision` (when given).
    pub fn load_decompile(&self, sha256: &str, rva: u64, expected_revision: Option<u64>) -> Result<Option<CachedDecompile>> {
        let norm = normalize_sha256(sha256)?;
        let path = self.decompile_path(&norm, rva)?;
        if !path.is_file() {
            return Ok(None);
        }
        let (value, _) = read_sealed_info(&path, &ReadOptions::default(), None)?;
        let entry: CachedDecompile =
            serde_json::from_value(value).map_err(|err| IdaError::Config(format!("corrupt decompile cache entry: {err}")))?;
        if entry.sha256 != norm || entry.rva != rva {
            return Ok(None);
        }
        if expected_revision.is_some_and(|rev| entry.revision != rev) {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    /// Remove all cached decompilations for a build (e.g. after re-analysis or type edits).
    pub fn invalidate_decompiles(&self, sha256: &str) -> Result<usize> {
        let dir = self.build_dir(sha256)?.join("decompile");
        if !dir.is_dir() {
            return Ok(0);
        }
        let mut removed = 0;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.path().is_file() {
                std::fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(dir: &Path, functions: u64) -> CacheMeta {
        CacheMeta {
            sha256: "A".repeat(64),
            pe_timestamp: 1,
            pe_size: 2,
            image_base: 0x1000,
            bits: 64,
            engine_version: "9.5".into(),
            idb_path: dir.join("x.i64"),
            function_count: functions,
            revision: 1,
        }
    }

    #[test]
    fn meta_is_written_when_it_changes_and_only_then() {
        let dir = tempfile::tempdir().unwrap();
        let cache = AnalysisCache::new(dir.path());
        let path = cache.meta_path(&"a".repeat(64)).unwrap();
        let read = || read_sealed_info(&path, &ReadOptions::default(), None).unwrap().0;
        let plain = |meta: &CacheMeta| {
            let mut value = serde_json::to_value(meta).unwrap();
            value["sha256"] = serde_json::json!("a".repeat(64));
            value
        };

        let backup = hy_core::sealed::backup_path(&path);
        cache.save_meta(&meta(dir.path(), 10)).unwrap();
        let written = std::fs::read(&path).unwrap();
        assert_eq!(read(), plain(&meta(dir.path(), 10)));
        assert!(!backup.exists());
        cache.save_meta(&meta(dir.path(), 10)).unwrap();
        assert!(!backup.exists(), "an unchanged record is not written again, so no previous version is kept");
        assert_eq!(std::fs::read(&path).unwrap(), written);
        // the same content in other bytes is written again
        let spaced = String::from_utf8(written.clone()).unwrap().replacen('{', "{ ", 1);
        std::fs::write(&path, &spaced).unwrap();
        assert_eq!(read(), plain(&meta(dir.path(), 10)));
        cache.save_meta(&meta(dir.path(), 10)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), spaced);

        cache.save_meta(&meta(dir.path(), 11)).unwrap();
        assert_eq!(read(), plain(&meta(dir.path(), 11)));
        std::fs::write(&path, b"{ damaged").unwrap();
        cache.save_meta(&meta(dir.path(), 11)).unwrap();
        assert_eq!(read(), plain(&meta(dir.path(), 11)));
        assert_eq!(std::fs::read(&path).unwrap(), dumps_sealed(&plain(&meta(dir.path(), 11)), Some(2)).unwrap());
    }
}
