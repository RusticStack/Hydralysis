//! Append-only synchronization records for renames, comments, type definitions and evidence notes.
//!
//! The log format and torn-tail repair are `hy_core::appendlog`'s CRC-framed JSON lines. Sequence assignment happens under the
//! log's cross-process writer lock, so two writers cannot allocate the same sequence.

use crate::error::{FactError, Result};
use crate::key::{EngineSource, NameSource, check_sha256};
use hy_core::appendlog::AppendLog;
use hy_core::lock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Rename,
    Comment,
    TypeDef,
    EvidenceNote,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Rename => "rename",
            ChangeKind::Comment => "comment",
            ChangeKind::TypeDef => "type_def",
            ChangeKind::EvidenceNote => "evidence_note",
        }
    }

    pub fn parse(text: &str) -> Result<ChangeKind> {
        match text {
            "rename" => Ok(ChangeKind::Rename),
            "comment" => Ok(ChangeKind::Comment),
            "type_def" => Ok(ChangeKind::TypeDef),
            "evidence_note" => Ok(ChangeKind::EvidenceNote),
            _ => Err(FactError::value(format!("unknown change kind {text:?}"))),
        }
    }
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

pub struct ChangeLog {
    path: PathBuf,
    log: AppendLog,
}

fn core(error: hy_core::error::Error) -> FactError {
    FactError::value(error.to_string())
}

impl ChangeLog {
    pub fn open(path: impl Into<PathBuf>) -> ChangeLog {
        let path = path.into();
        ChangeLog { log: AppendLog::new(path.clone()), path }
    }

    pub fn path(&self) -> &Path {
        &self.path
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
        let records = self.log.read().map_err(core)?;
        let next = records.iter().filter_map(|record| record.get("seq").and_then(Value::as_u64)).max().unwrap_or(0) + 1;
        change.seq = next;
        change.validate()?;
        let record = serde_json::to_value(change)?;
        let offset = self.log.append(&record, true).map_err(core)?;
        drop(guard);
        Ok(offset)
    }

    /// Every valid entry, in log order. Mid-log corruption is a refusal; a torn final fragment is ignored until repaired.
    pub fn entries(&self) -> Result<Vec<ChangeEntry>> {
        let records = self.log.read().map_err(core)?;
        records.into_iter().map(|record| Ok(serde_json::from_value(record)?)).collect()
    }

    pub fn entries_after(&self, seq: u64) -> Result<Vec<ChangeEntry>> {
        Ok(self.entries()?.into_iter().filter(|entry| entry.seq > seq).collect())
    }

    pub fn status(&self) -> Result<Value> {
        let status = self.log.status().map_err(core)?;
        Ok(json!({"path": self.path.display().to_string(), "log": status}))
    }
}
