//! Append-only synchronization records for renames, comments, type definitions and evidence notes.
//!
//! The log format and torn-tail repair are `hy_core::appendlog`'s CRC-framed JSON lines. Sequence assignment happens under the
//! log's cross-process writer lock, so two writers cannot allocate the same sequence.

use crate::error::{FactError, Result};
use crate::key::{EngineSource, NameSource, check_sha256};
use hy_core::appendlog::{self, AppendLog};
use hy_core::lock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Rename,
    Comment,
    TypeDef,
    EvidenceNote,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeEntry {
    pub seq: u64,
    pub id: String,
    pub sha256: String,
    pub origin: EngineSource,
    pub kind: ChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<NameSource>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub author: Value,
    pub ts: String,
}

impl ChangeEntry {
    pub fn validate(&self) -> Result<()> {
        check_sha256(&self.sha256)?;
        if self.id.is_empty() {
            return Err(FactError::value("change id must be nonempty"));
        }
        if self.ts.is_empty() {
            return Err(FactError::value("change timestamp must be nonempty"));
        }
        Ok(())
    }
}

/// What this process knows of a log it appended to: its last line then, the offset behind that line and the highest sequence
/// up to there.
struct Known {
    line: Vec<u8>,
    end: u64,
    highest: u64,
}

/// More logs than one process writes; at the bound everything is forgotten.
const MAX_KNOWN: usize = 64;

/// By absolute path. An entry only lets a writer read from `end` on, and only while the file still has `line` before it.
static KNOWN: LazyLock<Mutex<HashMap<PathBuf, Known>>> = LazyLock::new(Mutex::default);

fn still_holds(path: &Path, known: &Known) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut line = vec![0; known.line.len()];
    file.seek(SeekFrom::Start(known.end - known.line.len() as u64))?;
    file.read_exact(&mut line)?;
    Ok(line == known.line)
}

pub struct ChangeLog {
    log: AppendLog,
}

fn core(error: hy_core::error::Error) -> FactError {
    FactError::value(error.to_string())
}

impl ChangeLog {
    pub fn open(path: impl Into<PathBuf>) -> ChangeLog {
        ChangeLog { log: AppendLog::new(path.into()) }
    }

    /// Append CHANGE after assigning its next sequence. `seq` must be zero on entry; the allocated sequence replaces it.
    pub fn append(&self, change: &mut ChangeEntry) -> Result<u64> {
        if change.seq != 0 {
            return Err(FactError::value("a new change's sequence is allocated by the log"));
        }
        if change.ts.is_empty() {
            change.ts = hy_store::evidence::now();
        }
        if change.id.is_empty() {
            change.id = format!("chg-{}", uuid::Uuid::new_v4());
        }
        let guard = lock::lock(&self.log.lock_path, self.log.lock_timeout_s, "sync changelog").map_err(core)?;
        let highest = self.highest_sequence()? + 1;
        change.seq = highest;
        change.validate()?;
        let line = appendlog::frame(&serde_json::to_value(change)?);
        let offset = self.log.append_framed(&line, true).map_err(core)?;
        if self.log.path.is_absolute() {
            let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
            if known.len() >= MAX_KNOWN {
                known.clear();
            }
            let end = offset + line.len() as u64;
            known.insert(self.log.path.clone(), Known { line, end, highest });
        }
        drop(guard);
        Ok(offset)
    }

    /// The highest sequence in the log (0 when it has none), under its writer lock. Corruption before the end is a refusal.
    fn highest_sequence(&self) -> Result<u64> {
        let path = &self.log.path;
        let known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner).remove(path);
        let known = known.filter(|known| still_holds(path, known).unwrap_or(false));
        let (start, highest) = known.map_or((0, 0), |known| (known.end, known.highest));
        let scan = appendlog::scan_file(path, start, true)?;
        if let Some(corrupt) = scan.corrupt {
            return Err(core(hy_core::error::Error::lineage_corrupt(path, corrupt.offset, scan.records)));
        }
        Ok(scan.records.iter().filter_map(|record| record.get("seq").and_then(Value::as_u64)).fold(highest, u64::max))
    }

    /// Every valid entry, in log order. Mid-log corruption is a refusal; a torn final fragment is ignored until repaired.
    pub fn entries(&self) -> Result<Vec<ChangeEntry>> {
        let records = self.log.read().map_err(core)?;
        records.into_iter().map(|record| Ok(serde_json::from_value(record)?)).collect()
    }

    pub fn entries_after(&self, seq: u64) -> Result<Vec<ChangeEntry>> {
        Ok(self.entries()?.into_iter().filter(|entry| entry.seq > seq).collect())
    }
}
