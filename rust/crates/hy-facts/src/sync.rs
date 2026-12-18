//! Application of changelog entries to one engine's side of the fact store.
//!
//! Process placement, cursor persistence and the engine write that makes the change real are orchestration concerns. Given
//! that the destination engine accepted a change, this module records exactly that fact.

use crate::changelog::{ChangeEntry, ChangeKind};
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

/// Shared by the builds of one data root.
pub fn changelog_path(facts_db: &Path) -> PathBuf {
    facts_db.with_file_name("facts-changes.jsonl")
}

/// Shared by the builds of one data root.
pub fn cursor_path(facts_db: &Path) -> PathBuf {
    facts_db.with_file_name("facts-sync-cursors.json")
}

/// 0 when DESTINATION has no cursor yet.
pub fn read_cursor(path: &Path, destination: EngineSource) -> Result<u64> {
    let value =
        hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(serde_json::json!({}))).map_err(core)?.0;
    Ok(value.get("cursors").and_then(|cursors| cursors.get(destination.as_str())).and_then(serde_json::Value::as_u64).unwrap_or(0))
}

/// How far DESTINATION has replayed the entries of build SHA256; a build it never replayed on its own starts where the cursor
/// shared by all builds stood.
pub fn read_build_cursor(path: &Path, destination: EngineSource, sha256: &str) -> Result<u64> {
    let value =
        hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(serde_json::json!({}))).map_err(core)?.0;
    let own = value.get("builds").and_then(|builds| builds.get(destination.as_str())).and_then(|builds| builds.get(sha256));
    match own.and_then(serde_json::Value::as_u64) {
        Some(through) => Ok(through),
        None => read_cursor(path, destination),
    }
}

/// Advance DESTINATION's cursor for build SHA256 alone. A regression is refused.
pub fn advance_build_cursor(path: &Path, destination: EngineSource, sha256: &str, through: u64) -> Result<()> {
    let lock_path = path.with_extension("lock");
    let _guard = lock::lock(&lock_path, 30.0, "sync cursor").map_err(core)?;
    let current = read_build_cursor(path, destination, sha256)?;
    if through < current {
        return Err(FactError::value(format!("{} cursor of {sha256} would regress from {current} to {through}", destination.as_str())));
    }
    let mut value =
        hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(serde_json::json!({}))).map_err(core)?.0;
    if !value.is_object() {
        value = serde_json::json!({});
    }
    let object = value.as_object_mut().ok_or_else(|| FactError::value("sync cursor record is not an object"))?;
    object.insert("format".into(), serde_json::json!("hydralysis.facts.sync/1"));
    let builds = object.entry("builds").or_insert_with(|| serde_json::json!({}));
    let per_engine = builds
        .as_object_mut()
        .ok_or_else(|| FactError::value("sync build cursors are not an object"))?
        .entry(destination.as_str())
        .or_insert_with(|| serde_json::json!({}));
    per_engine
        .as_object_mut()
        .ok_or_else(|| FactError::value("sync build cursors are not an object"))?
        .insert(sha256.into(), serde_json::json!(through));
    hy_core::sealed::write_sealed_default(path, &value).map_err(core)?;
    Ok(())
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
