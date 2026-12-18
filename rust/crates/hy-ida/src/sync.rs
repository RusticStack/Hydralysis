//! Application of the shared Hydra changelog to a freshly opened IDA database.
//!
//! Hydra-side renames and type definitions are recorded in an append-only changelog beside the fact store. When IDA next opens
//! the database for that build, the new entries are replayed into the live worker first and into IDA's side of the fact store
//! second; the durable cursor advances only past entries that were fully processed, so a failed entry is retried on the next
//! open instead of being silently dropped.

use crate::error::{IdaError, Result};
use crate::lifecycle::{IdaPool, WorkerMetadata};
use crate::protocol::{METHOD_CHANGES, METHOD_COMMENT, METHOD_RENAME, METHOD_TYPES};
use hy_facts::sync::{advance_build_cursor, read_build_cursor};
use hy_facts::{ChangeEntry, ChangeKind, ChangeLog, EngineSource, NameFact, NameSource, TypeDef, apply_change, declaration};
use serde_json::{Map, Value, json};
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
            params.insert("replay".into(), json!(true));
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
            params.insert("replay".into(), json!(true));
            pool.call(idb, METHOD_TYPES, params, None, None)?;
            Ok(true)
        }
        ChangeKind::Comment => {
            let rva = entry.rva.ok_or_else(|| sync_error(format!("comment change {} has no RVA", entry.id)))?;
            let mut params = Map::new();
            params.insert("address".into(), json!(format!("rva:{rva:#x}")));
            params.insert("comment".into(), json!(entry.after.clone().unwrap_or_default()));
            for flag in ["repeatable", "function", "plate"] {
                params.insert(flag.into(), json!(entry.payload.get(flag).and_then(Value::as_bool).unwrap_or(false)));
            }
            params.insert("replay".into(), json!(true));
            pool.call(idb, METHOD_COMMENT, params, None, None)?;
            Ok(true)
        }
        ChangeKind::EvidenceNote => Ok(false),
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
    let cursor = read_build_cursor(cursor_path, EngineSource::Ida, &meta.sha256).map_err(sync_error)?;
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
        advance_build_cursor(cursor_path, EngineSource::Ida, &meta.sha256, report.through).map_err(sync_error)?;
    }
    Ok(report)
}

fn hex_rva(text: Option<&str>) -> Option<u32> {
    let text = text?.trim();
    u32::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).ok()
}

/// One change IDA reported, as an entry of the shared log; `None` for one this side does not carry.
fn entry_of(change: &Value, sha256: &str, index: usize) -> Option<ChangeEntry> {
    let kind = change.get("kind").and_then(Value::as_str)?;
    let ts = change.get("ts").and_then(Value::as_u64).unwrap_or(0);
    let text = |key: &str| change.get(key).and_then(Value::as_str).map(str::to_owned);
    let (kind, rva, after, payload) = match kind {
        "rename" => (ChangeKind::Rename, Some(hex_rva(text("rva").as_deref())?), Some(text("after")?), json!({})),
        "comment" => {
            let flags = json!({
                "repeatable": change.get("repeatable").and_then(Value::as_bool).unwrap_or(false),
                "function": change.get("function").and_then(Value::as_bool).unwrap_or(false),
            });
            (ChangeKind::Comment, Some(hex_rva(text("rva").as_deref())?), Some(text("after").unwrap_or_default()), flags)
        }
        "type_def" => {
            let row = change.get("type")?;
            let mut definition = crate::facts::type_def_of(row)?;
            if let Some(declared) = row.get("declaration").and_then(Value::as_str)
                && let Some(extra) = definition.extra.as_object_mut()
            {
                extra.insert("declaration".into(), json!(declared));
            }
            (ChangeKind::TypeDef, None, Some(definition.name.clone()), serde_json::to_value(definition).ok()?)
        }
        _ => return None,
    };
    Some(ChangeEntry {
        seq: 0,
        id: format!("ida-{}-{ts}-{index}", change.get("kind").and_then(Value::as_str).unwrap_or_default()),
        sha256: sha256.to_owned(),
        origin: EngineSource::Ida,
        kind,
        rva,
        before: text("before"),
        after,
        name_source: (kind == ChangeKind::Rename).then_some(NameSource::UserLabel),
        payload,
        author: json!({"engine": "ida"}),
        ts: String::new(),
    })
}

/// Move the renames, comments and local types changed in IDA since the last ask into the shared change log, for Hydra to apply,
/// and into IDA's side of the fact store. How many were recorded.
pub fn record_ida_changes(pool: &IdaPool, idb: &Path, meta: &WorkerMetadata, facts_db: &Path) -> Result<usize> {
    let reply = pool.call(idb, METHOD_CHANGES, Map::new(), None, None)?;
    let changes = reply.get("changes").and_then(Value::as_array).cloned().unwrap_or_default();
    if changes.is_empty() {
        return Ok(0);
    }
    let log = ChangeLog::open(changelog_path(facts_db));
    let mut store = crate::facts::store_for_meta(facts_db, meta)?;
    let mut recorded = 0;
    for (index, change) in changes.iter().enumerate() {
        let Some(mut entry) = entry_of(change, &meta.sha256, index) else { continue };
        log.append(&mut entry).map_err(sync_error)?;
        recorded += 1;
        let Some(store) = store.as_mut() else { continue };
        match entry.kind {
            ChangeKind::Rename => store
                .upsert_name(&NameFact {
                    sha256: meta.sha256.clone(),
                    rva: entry.rva.unwrap_or_default(),
                    source_engine: EngineSource::Ida,
                    name_source: NameSource::UserLabel,
                    name: entry.after.clone().unwrap_or_default(),
                    demangled: None,
                })
                .map_err(sync_error)?,
            ChangeKind::TypeDef => {
                if let Some(row) = change.get("type") {
                    crate::facts::ingest_types(store, std::slice::from_ref(row))?;
                }
            }
            ChangeKind::Comment | ChangeKind::EvidenceNote => {}
        }
    }
    Ok(recorded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_ida_reports_becomes_entries_of_the_change_log() {
        let sha = "ab".repeat(32);
        let renamed =
            entry_of(&json!({"kind": "rename", "rva": "0x1010", "before": "sub_1010", "after": "Tick", "ts": 7}), &sha, 0).unwrap();
        assert_eq!(
            (renamed.kind, renamed.rva, renamed.before.as_deref(), renamed.after.as_deref()),
            (ChangeKind::Rename, Some(0x1010), Some("sub_1010"), Some("Tick"))
        );
        assert_eq!(
            (renamed.origin, renamed.name_source, renamed.id.as_str()),
            (EngineSource::Ida, Some(NameSource::UserLabel), "ida-rename-7-0")
        );
        let noted = entry_of(&json!({"kind": "comment", "rva": "0x1014", "after": "why", "function": true}), &sha, 1).unwrap();
        assert_eq!((noted.kind, noted.payload.clone()), (ChangeKind::Comment, json!({"repeatable": false, "function": true})));
        let typed = entry_of(
            &json!({"kind": "type_def", "name": "Hy", "type": {"name": "Hy", "kind": "struct", "size": 16, "alignment": 8,
                    "declaration": "struct Hy {int a;};", "fields": [{"offset": 0, "size": 4, "type": "int", "name": "a"}]}}),
            &sha,
            2,
        )
        .unwrap();
        assert_eq!((typed.kind, typed.rva, typed.after.as_deref()), (ChangeKind::TypeDef, None, Some("Hy")));
        assert_eq!(typed.payload["fields"][0]["field_type"], json!("int"));
        assert_eq!(typed.payload["extra"]["declaration"], json!("struct Hy {int a;};"));
        // a type that is gone by the time it is asked about, and a kind the log does not hold, are no entries
        assert!(entry_of(&json!({"kind": "type_def", "name": "Gone"}), &sha, 3).is_none());
        assert!(entry_of(&json!({"kind": "rename", "after": "NoAddress"}), &sha, 4).is_none());
        assert!(entry_of(&json!({"kind": "bookmark", "rva": "0x1"}), &sha, 5).is_none());
    }
}
