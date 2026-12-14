//! Application of changelog entries to one engine's side of the fact store.
//!
//! The applier is deliberately small: process placement, cursor persistence and the engine write that makes the change real are
//! orchestration concerns. Given that the destination engine accepted a change, this module records exactly that fact.

use crate::changelog::{ChangeEntry, ChangeKind, ChangeLog};
use crate::error::{FactError, Result};
use crate::key::EngineSource;
use crate::store::{FactStore, NameFact, TypeFact};
use crate::types_ir::TypeDef;
use hy_core::lock;
use std::path::{Path, PathBuf};

fn core(error: hy_core::error::Error) -> FactError {
    FactError::value(error.to_string())
}

/// Whether ENTRY changed DESTINATION's side of STORE.
pub fn apply_change(store: &mut FactStore, entry: &ChangeEntry, destination: EngineSource) -> Result<bool> {
    if entry.sha256 != store.fingerprint().sha256 {
        return Err(FactError::value(format!(
            "change {} names build {} but this store holds {}",
            entry.id,
            entry.sha256,
            store.fingerprint().sha256
        )));
    }
    if destination == entry.origin {
        return Ok(false);
    }
    match entry.kind {
        ChangeKind::Rename => {
            let rva = entry.rva.ok_or_else(|| FactError::value(format!("rename change {} has no RVA", entry.id)))?;
            let name = entry
                .after
                .clone()
                .filter(|name| !name.is_empty())
                .ok_or_else(|| FactError::value(format!("rename change {} has no new name", entry.id)))?;
            store.upsert_name(&NameFact {
                sha256: entry.sha256.clone(),
                rva,
                source_engine: destination,
                name_source: entry.name_source.unwrap_or(crate::key::NameSource::UserLabel),
                name,
                demangled: None,
            })?;
            Ok(true)
        }
        ChangeKind::TypeDef => {
            let definition: TypeDef = serde_json::from_value(entry.payload.clone())
                .map_err(|error| FactError::value(format!("type_def change {} has an invalid type payload: {error}", entry.id)))?;
            store.upsert_type(&TypeFact { sha256: entry.sha256.clone(), source_engine: destination, definition })?;
            Ok(true)
        }
        ChangeKind::Comment | ChangeKind::EvidenceNote => Ok(false),
    }
}

/// The append-only changelog shared by the builds of one data root, beside `facts.db`.
pub fn changelog_path(facts_db: &Path) -> PathBuf {
    facts_db.with_file_name("facts-changes.jsonl")
}

/// The durable per-engine replay cursors shared by the builds of one data root.
pub fn cursor_path(facts_db: &Path) -> PathBuf {
    facts_db.with_file_name("facts-sync-cursors.json")
}

/// Durable per-engine replay cursors, stored as one sealed JSON record beside the changelog.
pub fn read_cursor(path: &Path, destination: EngineSource) -> Result<u64> {
    let value =
        hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(serde_json::json!({}))).map_err(core)?.0;
    Ok(value.get("cursors").and_then(|cursors| cursors.get(destination.as_str())).and_then(serde_json::Value::as_u64).unwrap_or(0))
}

/// Advance DESTINATION's cursor. A regression is refused rather than silently rewinding replay state.
pub fn advance_cursor(path: &Path, destination: EngineSource, through: u64) -> Result<()> {
    let lock_path = path.with_extension("lock");
    let _guard = lock::lock(&lock_path, 30.0, "sync cursor").map_err(core)?;
    let current = read_cursor(path, destination)?;
    if through < current {
        return Err(FactError::value(format!("{} cursor would regress from {current} to {through}", destination.as_str())));
    }
    let mut value =
        hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(serde_json::json!({}))).map_err(core)?.0;
    if !value.is_object() {
        value = serde_json::json!({});
    }
    let object = value.as_object_mut().ok_or_else(|| FactError::value("sync cursor record is not an object"))?;
    object.insert("format".into(), serde_json::json!("hydralysis.facts.sync/1"));
    object
        .entry("cursors")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .ok_or_else(|| FactError::value("sync cursors are not an object"))?
        .insert(destination.as_str().into(), serde_json::json!(through));
    hy_core::sealed::write_sealed_default(path, &value).map_err(core)?;
    Ok(())
}

/// The result of draining a changelog into one destination side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOutcome {
    pub entries_seen: usize,
    pub applied: usize,
    pub through: u64,
}

/// Apply every previously unseen changelog entry to DESTINATION's side and durably advance its cursor. The cursor moves only
/// after all entries through it were processed; a failing entry is retried on the next synchronization instead of being skipped.
pub fn synchronize(store: &mut FactStore, log: &ChangeLog, cursor_path: &Path, destination: EngineSource) -> Result<SyncOutcome> {
    let cursor = read_cursor(cursor_path, destination)?;
    let entries = log.entries_after(cursor)?;
    let mut outcome = SyncOutcome { entries_seen: entries.len(), applied: 0, through: cursor };
    for entry in &entries {
        if apply_change(store, entry, destination)? {
            outcome.applied += 1;
        }
        outcome.through = entry.seq;
    }
    if outcome.through != cursor {
        advance_cursor(cursor_path, destination, outcome.through)?;
    }
    Ok(outcome)
}
