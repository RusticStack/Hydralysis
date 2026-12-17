//! Application of the shared Hydra changelog to a freshly opened IDA database.
//!
//! Hydra-side renames and type definitions are recorded in an append-only changelog beside the fact store. When IDA next opens
//! the database for that build, the new entries are replayed into the live worker first and into IDA's side of the fact store
//! second; the durable cursor advances only past entries that were fully processed, so a failed entry is retried on the next
//! open instead of being silently dropped.

use crate::error::{IdaError, Result};
use crate::lifecycle::{IdaPool, WorkerMetadata};
use crate::protocol::{METHOD_RENAME, METHOD_TYPES};
use hy_facts::sync::{advance_cursor, read_cursor};
use hy_facts::{ChangeEntry, ChangeKind, ChangeLog, EngineSource, TypeDef, apply_change, declaration};
use serde_json::{Map, json};
use std::path::Path;

pub use hy_facts::sync::{changelog_path, cursor_path};

/// What replaying the changelog into one opened database did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdaSyncReport {
    pub entries_seen: usize,
    pub applied: usize,
    pub through: u64,
    pub error: Option<String>,
}

impl IdaSyncReport {
    fn empty() -> Self {
        Self { entries_seen: 0, applied: 0, through: 0, error: None }
    }

    pub fn as_json(&self) -> serde_json::Value {
        let mut out = json!({
            "entries_seen": self.entries_seen,
            "applied": self.applied,
            "through": self.through,
        });
        if let Some(error) = &self.error {
            out["error"] = json!(error);
        }
        out
    }
}

fn sync_error(error: impl std::fmt::Display) -> IdaError {
    IdaError::Facts(format!("changelog synchronization failed: {error}"))
}

fn apply_live(pool: &IdaPool, idb: &Path, entry: &ChangeEntry) -> Result<bool> {
    match entry.kind {
        ChangeKind::Rename => {
            let rva = entry.rva.ok_or_else(|| sync_error(format!("rename change {} has no RVA", entry.id)))?;
            let name = entry
                .after
                .clone()
                .filter(|name| !name.is_empty())
                .ok_or_else(|| sync_error(format!("rename change {} has no new name", entry.id)))?;
            let mut params = Map::new();
            params.insert("rva".into(), json!(format!("{rva:#x}")));
            params.insert("name".into(), json!(name));
            pool.call(idb, METHOD_RENAME, params, None, None)?;
            Ok(true)
        }
        ChangeKind::TypeDef => {
            let definition: TypeDef = serde_json::from_value(entry.payload.clone())
                .map_err(|error| sync_error(format!("type_def change {} has an invalid type payload: {error}", entry.id)))?;
            let Some(rendered) = declaration(&definition) else {
                return Err(sync_error(format!(
                    "type_def change {} ({}) cannot be rendered as an IDA declaration; store the source declaration in extra.declaration",
                    entry.id, definition.name
                )));
            };
            let mut params = Map::new();
            params.insert("action".into(), json!("apply"));
            params.insert("name".into(), json!(definition.name));
            params.insert("declaration".into(), json!(rendered));
            pool.call(idb, METHOD_TYPES, params, None, None)?;
            Ok(true)
        }
        ChangeKind::Comment | ChangeKind::EvidenceNote => Ok(false),
    }
}

/// Replay every unseen changelog entry for META's build into the live worker behind IDB, then mirror the accepted changes into
/// IDA's side of the fact store. Entries for other builds or originating in IDA only advance the cursor. A failure stops replay
/// at the failing entry and is reported in the returned report rather than failing the open itself.
pub fn synchronize_open_database(pool: &IdaPool, idb: &Path, meta: &WorkerMetadata, facts_db: &Path) -> IdaSyncReport {
    let log_path = changelog_path(facts_db);
    if !log_path.exists() {
        return IdaSyncReport::empty();
    }
    let cursor_path = cursor_path(facts_db);
    match synchronize_inner(pool, idb, meta, facts_db, &log_path, &cursor_path) {
        Ok(report) => report,
        Err(error) => IdaSyncReport { entries_seen: 0, applied: 0, through: 0, error: Some(error.to_string()) },
    }
}

fn synchronize_inner(
    pool: &IdaPool,
    idb: &Path,
    meta: &WorkerMetadata,
    facts_db: &Path,
    log_path: &Path,
    cursor_path: &Path,
) -> Result<IdaSyncReport> {
    let log = ChangeLog::open(log_path);
    let cursor = read_cursor(cursor_path, EngineSource::Ida).map_err(sync_error)?;
    let entries = log.entries_after(cursor).map_err(sync_error)?;
    let mut report = IdaSyncReport { entries_seen: entries.len(), applied: 0, through: cursor, error: None };

    for entry in &entries {
        let foreign_or_own = entry.sha256 != meta.sha256 || entry.origin == EngineSource::Ida;
        if !foreign_or_own {
            let step = apply_live(pool, idb, entry).and_then(|changed| {
                if changed {
                    let mut store = crate::facts::store_for_meta(facts_db, meta)
                        .map_err(sync_error)?
                        .ok_or_else(|| sync_error("PE fingerprint metadata unavailable"))?;
                    apply_change(&mut store, entry, EngineSource::Ida).map_err(sync_error)?;
                }
                Ok(changed)
            });
            match step {
                Ok(changed) => {
                    if changed {
                        report.applied += 1;
                    }
                }
                Err(error) => {
                    report.error = Some(error.to_string());
                    break;
                }
            }
        }
        report.through = entry.seq;
    }

    if report.applied > 0 {
        pool.changed(idb);
    }
    if report.through != cursor {
        advance_cursor(cursor_path, EngineSource::Ida, report.through).map_err(sync_error)?;
    }
    Ok(report)
}
