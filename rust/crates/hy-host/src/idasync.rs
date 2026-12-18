//! What changed in IDA, applied to Hydra's shared view of the same build.
//!
//! The IDA side records renames, comments and local types made in IDA in the shared change log. Before a `ghidra_query` reads a
//! target, the entries of that build Hydra has not seen are applied as the `type_edit`s an agent would make, so that both
//! engines tell the same names, comments and layouts. An entry Hydra refuses is reported and not tried again.

use crate::query::{Call, Runner};
use hy_facts::sync::{advance_build_cursor, changelog_path, cursor_path, read_build_cursor};
use hy_facts::{ChangeEntry, ChangeKind, ChangeLog, EngineSource, TypeDef, TypeKind, apply_change, ghidra_fields};
use serde_json::{Map, Value, json};
use std::cell::Cell;

thread_local! {
    static REPLAYING: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread is applying IDA's changes: those edits are not changes to send back to IDA.
#[must_use]
pub fn replaying() -> bool {
    REPLAYING.with(Cell::get)
}

struct Replaying;

impl Replaying {
    fn start() -> Replaying {
        REPLAYING.with(|flag| flag.set(true));
        Replaying
    }
}

impl Drop for Replaying {
    fn drop(&mut self) {
        REPLAYING.with(|flag| flag.set(false));
    }
}

/// The `type_edit` options that carry ENTRY, the first that Hydra accepts being used; none for what Hydra does not hold.
fn edits_for(entry: &ChangeEntry, pointer_size: u32) -> Vec<Map<String, Value>> {
    let after = entry.after.clone().unwrap_or_default();
    let object = |value: Value| value.as_object().cloned().unwrap_or_default();
    match entry.kind {
        ChangeKind::Rename if !after.is_empty() => {
            vec![object(json!({"kind": "rename", "name": after})), object(json!({"kind": "label", "name": after}))]
        }
        ChangeKind::Comment => vec![object(json!({"kind": "comment", "comment": after}))],
        ChangeKind::TypeDef => {
            let Ok(definition) = serde_json::from_value::<TypeDef>(entry.payload.clone()) else { return Vec::new() };
            if definition.kind != TypeKind::Struct || definition.name.is_empty() {
                return Vec::new();
            }
            [true, false]
                .into_iter()
                .map(|typed| {
                    object(json!({
                        "kind": "struct",
                        "path": format!("/ida/{}", definition.name),
                        "size": definition.size,
                        "fields": ghidra_fields(&definition, pointer_size, typed),
                    }))
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The view a call reads and edits, as `as` and `view` name it; `None` for the sealed master, which no edit reaches.
fn destination(asked: Option<&Value>) -> Option<(String, Map<String, Value>)> {
    let asked = asked.and_then(Value::as_object).cloned().unwrap_or_default();
    if asked.get("scope").and_then(Value::as_str) == Some("master") {
        return None;
    }
    let mut same = Map::new();
    for key in ["as", "view"] {
        if let Some(value) = asked.get(key).filter(|value| !value.is_null()) {
            same.insert(key.into(), value.clone());
        }
    }
    let view = match same.get("view").and_then(Value::as_str).filter(|view| !view.is_empty()) {
        Some(view) => view.to_owned(),
        None => hy_views::records::identify(&mut same.clone()).ok()?.name,
    };
    (view != "master").then_some((view, same))
}

fn call(target: &str, action: &str, address: String, options: Map<String, Value>) -> Call {
    Call {
        target: target.to_owned(),
        action: action.to_owned(),
        address,
        limit: 40,
        cursor: String::new(),
        contains: String::new(),
        timeout_s: 60,
        options: Some(Value::Object(options)),
    }
}

fn revision_of(reply: &str) -> Option<i64> {
    serde_json::from_str::<Value>(reply).ok()?.get("view_revision")?.as_i64()
}

/// Apply the changes made in IDA to TARGET's build that the view ASKED reads (its `options`) has not applied yet, as edits of that
/// view: an agent's own, unless it names another. `None` when there were none; otherwise what was applied and what Hydra refused.
pub fn apply_ida_changes(
    settings: &hy_views::layout::Settings,
    target: &hy_views::store::Target,
    asked: Option<&Value>,
    cancelled: Option<crate::link::Cancel>,
) -> Option<Value> {
    let sha256 = target.get("sha256").and_then(Value::as_str).filter(|sha| !sha.is_empty())?;
    let name = target.get("name").and_then(Value::as_str).unwrap_or_default();
    let (view, same) = destination(asked)?;
    let build = format!("{sha256}/{view}");
    let facts = hy_store::config::facts_path("").ok()?;
    let log_path = changelog_path(&facts);
    if !log_path.is_file() {
        return None;
    }
    let cursors = cursor_path(&facts);
    let cursor = read_build_cursor(&cursors, EngineSource::Hydra, &build).ok()?;
    let pending: Vec<ChangeEntry> =
        ChangeLog::open(&log_path).entries_after(cursor).ok()?.into_iter().filter(|entry| entry.sha256 == sha256).collect();
    let through = pending.last()?.seq;
    let from_ida: Vec<&ChangeEntry> = pending.iter().filter(|entry| entry.origin == EngineSource::Ida).collect();
    if from_ida.is_empty() {
        let _ = advance_build_cursor(&cursors, EngineSource::Hydra, &build, through);
        return None;
    }
    let target_value = Value::Object(target.clone());
    let mut store = crate::facts::typed_store_for_target(&facts, &target_value).ok().flatten().map(|(store, _)| store);
    let pointer_size = store.as_ref().map_or(8, |store| store.fingerprint().bits / 8);
    let runner = Runner::new(settings).cancelled_by(cancelled).inline();
    let status = runner.query(&call(name, "status", String::new(), same.clone()));
    // without the engine nothing is applied, and nothing is skipped either
    let mut revision = match status.as_deref().ok().and_then(revision_of) {
        Some(revision) => revision,
        None => return Some(json!({"pending": from_ida.len(), "error": "Hydra's view of this target cannot be read now"})),
    };
    let _replaying = Replaying::start();
    let (mut applied, mut refused) = (0, Vec::new());
    for entry in from_ida {
        let address = entry.rva.map(|rva| format!("rva:{rva:#x}")).unwrap_or_default();
        let mut last_error = String::from("Hydra holds no such change");
        let mut done = false;
        for mut options in edits_for(entry, pointer_size) {
            options.extend(same.clone());
            options.insert("source".into(), json!(format!("IDA change {}", entry.id)));
            options.insert("expect_revision".into(), json!(revision));
            match runner.query(&call(name, "type_edit", address.clone(), options)) {
                Ok(reply)
                    if serde_json::from_str::<Value>(&reply).is_ok_and(|value| {
                        value.get("ok") != Some(&Value::Bool(false)) && value.get("conflict").is_none() && value.get("error").is_none()
                    }) =>
                {
                    revision = revision_of(&reply).unwrap_or(revision + 1);
                    done = true;
                    break;
                }
                Ok(reply) => last_error = reply,
                Err(crate::query::Stop::Error(error)) => last_error = error.to_string(),
                Err(crate::query::Stop::Refused(why)) => last_error = why,
                Err(other) => last_error = format!("{other:?}"),
            }
        }
        if done {
            applied += 1;
            if let Some(store) = store.as_mut() {
                let _ = apply_change(store, entry, EngineSource::Hydra);
            }
        } else {
            refused.push(json!({"id": entry.id, "kind": entry.kind, "rva": entry.rva.map(|rva| format!("{rva:#x}")), "error": last_error}));
        }
    }
    let _ = advance_build_cursor(&cursors, EngineSource::Hydra, &build, through);
    Some(json!({"applied": applied, "refused": refused}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hy_facts::FieldDef;

    fn entry(kind: ChangeKind, after: &str, payload: Value) -> ChangeEntry {
        ChangeEntry {
            seq: 1,
            id: "ida-x".into(),
            sha256: "ab".repeat(32),
            origin: EngineSource::Ida,
            kind,
            rva: Some(0x1000),
            before: None,
            after: Some(after.into()),
            name_source: None,
            payload,
            author: json!({}),
            ts: "t".into(),
        }
    }

    #[test]
    fn each_change_made_in_ida_becomes_the_edit_an_agent_would_make() {
        let kinds = |edits: Vec<Map<String, Value>>| -> Vec<String> {
            edits.iter().map(|edit| edit["kind"].as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(kinds(edits_for(&entry(ChangeKind::Rename, "Tick", json!({})), 8)), ["rename", "label"]);
        assert_eq!(kinds(edits_for(&entry(ChangeKind::Comment, "why", json!({})), 8)), ["comment"]);
        let definition = TypeDef {
            name: "Player".into(),
            kind: TypeKind::Struct,
            size: 8,
            alignment: 4,
            fields: vec![FieldDef { offset: 4, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "hp".into() }],
            extra: json!({}),
        };
        let edits = edits_for(&entry(ChangeKind::TypeDef, "Player", serde_json::to_value(&definition).unwrap()), 8);
        assert_eq!(kinds(edits.clone()), ["struct", "struct"]);
        assert_eq!(edits[0]["path"], "/ida/Player");
        assert_eq!(edits[0]["size"], 8);
        assert_eq!(edits[0]["fields"], json!([{"offset": 4, "type": "int", "name": "hp"}]));
        assert_eq!(edits[1]["fields"], json!([{"offset": 4, "type": "undefined4", "name": "hp"}]));
        let union = TypeDef { kind: TypeKind::Union, ..definition };
        assert!(edits_for(&entry(ChangeKind::TypeDef, "Player", serde_json::to_value(&union).unwrap()), 8).is_empty());
        assert!(edits_for(&entry(ChangeKind::Rename, "", json!({})), 8).is_empty());
    }
}
