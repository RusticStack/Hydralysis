//! Snapshots on the host side (`runtime_capture` and the checks of `runtime_snapshot`): their files, their ids and `compare`. Both work
//! from the session's folder alone, so they answer after the worker has ended.

use crate::capture;
use crate::error::{Result, RunnerError};
use crate::mailbox;
use crate::py;
use hy_runtime::snapshot::{self, canonical, sha256_hex};
use hy_store::config::{py_str, py_truthy};
use hy_store::events::finite;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

pub const SNAPSHOTS: &str = "snapshots";
/// `DEFAULT_VOLATILE`: paths that change between runs without the behaviour changing.
pub const DEFAULT_VOLATILE: [&str; 15] = [
    "snapshot",
    "session",
    "taken_at_ms",
    "sequence",
    "log_head",
    "counters/*",
    "hooks/*/hook_id",
    "hooks/*/address",
    "target/pid",
    "target/created_ms",
    "modules/*/base",
    "modules/*/path",
    "threads/*",
    "regions/*/address",
    "regions/*/range/base",
];
const PREDICATE_OPS: [&str; 13] =
    ["unchanged", "changed", "increased", "decreased", "eq", "ne", "lt", "le", "gt", "ge", "between", "present", "absent"];
const MAX_MASKS: usize = 64;
const MAX_PREDICATES: usize = 64;
const COMPARE_OPTIONS: [&str; 9] = ["session", "other_session", "a", "b", "mask", "mask_defaults", "predicates", "limit", "owner"];

fn unmodelled(_: snapshot::Unmodelled) -> RunnerError {
    RunnerError::runtime("the snapshot holds a value the record's JSON cannot name")
}

/// `snapshot_id`: `snap_` and the SHA-256 of the record's canonical JSON without its own id.
pub fn snapshot_id(record: &Value) -> Result<String> {
    let mut body = record.clone();
    if let Some(object) = body.as_object_mut() {
        object.remove("snapshot");
    }
    Ok(format!("snap_{}", sha256_hex(canonical(&body).map_err(unmodelled)?.as_bytes())))
}

fn volatile_with(mask: &[String]) -> Vec<String> {
    DEFAULT_VOLATILE.iter().map(|path| (*path).to_owned()).chain(mask.iter().cloned()).collect()
}

/// `stable_sha256`: equal for two runs that agree.
pub fn stable_sha256(record: &Value) -> Result<String> {
    snapshot::stable_sha256(record, &volatile_with(&[])).map_err(unmodelled)
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `load_snapshot`.
fn load(directory: &Path, id: &str) -> Result<Value> {
    if !id.strip_prefix("snap_").is_some_and(|hex| is_lower_hex(hex, 64)) {
        return Err(RunnerError::value("a snapshot is named by its id, snap_ and 64 hex digits"));
    }
    let record = mailbox::fetch(&directory.join(SNAPSHOTS).join(format!("{id}.json")))?
        .ok_or_else(|| RunnerError::value(format!("no snapshot {id} in that session")))?;
    if snapshot_id(&record)? != id {
        return Err(RunnerError::value(format!("snapshot {id} does not match its own id: the file was changed")));
    }
    Ok(record)
}

fn snapshot_files(directory: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory.join(SNAPSHOTS))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("snap_") && n.ends_with(".json")))
        .collect();
    paths.sort();
    paths
}

/// `list_snapshots`.
pub fn list_snapshots(directory: &Path) -> Result<Value> {
    let mut rows = Vec::new();
    for path in snapshot_files(directory) {
        if let Some(record) = mailbox::fetch(&path)?.filter(py_truthy) {
            rows.push(json!({"snapshot": record.get("snapshot"), "name": record.get("name"), "taken_at_ms": record.get("taken_at_ms"),
                "stable_sha256": stable_sha256(&record)?}));
        }
    }
    rows.sort_by_key(|row: &Value| row.get("taken_at_ms").and_then(Value::as_i64).unwrap_or(0));
    Ok(json!({"snapshots": rows}))
}

/// `check_mask`.
fn check_mask(mask: Option<&Value>) -> Result<Vec<String>> {
    let Some(mask) = mask.filter(|m| py_truthy(m)) else {
        return Ok(Vec::new());
    };
    let good = |text: &str| {
        (1..=200).contains(&text.chars().count()) && text.chars().all(|c| c.is_ascii_alphanumeric() || "_.:*?/ #-".contains(c))
    };
    let rows = mask.as_array().filter(|rows| rows.len() <= MAX_MASKS && rows.iter().all(|r| r.as_str().is_some_and(good)));
    let Some(rows) = rows else {
        return Err(RunnerError::value(format!(
            "mask is a list of at most {MAX_MASKS} path patterns (letters, digits, `_.:-/#`, `*` and `?`)"
        )));
    };
    Ok(rows.iter().map(py_str).collect())
}

/// `check_predicates`: the closed grammar. Anything else is refused, never evaluated.
fn check_predicates(predicates: Option<&Value>) -> Result<Vec<Value>> {
    let Some(predicates) = predicates.filter(|p| py_truthy(p)) else {
        return Ok(Vec::new());
    };
    let Some(rows) = predicates.as_array().filter(|rows| rows.len() <= MAX_PREDICATES) else {
        return Err(RunnerError::value(format!("predicates is a list of at most {MAX_PREDICATES} {{path, op, value?}}")));
    };
    let mut clean = Vec::with_capacity(rows.len());
    for item in rows {
        let Some(item) = item.as_object().filter(|map| map.keys().all(|key| ["path", "op", "value"].contains(&key.as_str()))) else {
            return Err(RunnerError::value("a predicate is {path, op, value?} and nothing else"));
        };
        let Some(path) = item.get("path").and_then(Value::as_str).filter(|p| (1..=300).contains(&p.chars().count())) else {
            return Err(RunnerError::value("a predicate's path is a snapshot path such as regions/config/fields/limit/value"));
        };
        let Some(op) = item.get("op").and_then(Value::as_str).filter(|op| PREDICATE_OPS.contains(op)) else {
            return Err(RunnerError::value(format!("predicate op must be one of {}", PREDICATE_OPS.join(", "))));
        };
        let value = item.get("value");
        if ["eq", "ne", "lt", "le", "gt", "ge"].contains(&op) {
            if value.is_none_or(|v| v.is_object() || v.is_array()) {
                return Err(RunnerError::value(format!("predicate {op} needs a scalar value")));
            }
            if ["lt", "le", "gt", "ge"].contains(&op) && !value.is_some_and(Value::is_number) {
                return Err(RunnerError::value(format!("predicate {op} needs a number")));
            }
        } else if op == "between" {
            let pair = value.and_then(Value::as_array).filter(|p| p.len() == 2 && p.iter().all(Value::is_number));
            if !pair.is_some_and(|p| p[0].as_f64() <= p[1].as_f64()) {
                return Err(RunnerError::value("predicate between needs value [low, high]"));
            }
        } else if value.is_some() {
            return Err(RunnerError::value(format!("predicate {op} takes no value")));
        }
        let mut row = Map::new();
        row.insert("path".into(), json!(path));
        row.insert("op".into(), json!(op));
        if let Some(value) = value {
            row.insert("value".into(), value.clone());
        }
        clean.push(Value::Object(row));
    }
    Ok(clean)
}

/// `compare_snapshots`: a and b by id; b may be in another session (`other_session`).
pub fn compare_snapshots(root: &Path, session: &str, args: &Map<String, Value>) -> Result<Value> {
    let other = args.get("other_session").filter(|o| py_truthy(o)).map_or_else(|| session.to_owned(), py_str);
    if !is_lower_hex(&other, 32) {
        return Err(RunnerError::value("other_session must be a runtime session id"));
    }
    let a = load(&root.join(session), &py::text(args, "a"))?;
    let b = load(&root.join(&other), &py::text(args, "b"))?;
    let mut unknown: Vec<&str> = args.keys().map(String::as_str).filter(|key| !COMPARE_OPTIONS.contains(key)).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(RunnerError::value(format!("unknown compare options: {}", unknown.join(", "))));
    }
    let mask = check_mask(args.get("mask"))?;
    let predicates = check_predicates(args.get("predicates"))?;
    let limit = py::int_or(args, "limit", 200)?;
    let defaults = args.get("mask_defaults") != Some(&json!(false));
    let patterns: Vec<String> = if defaults { volatile_with(&mask) } else { mask.clone() };
    let Ok(shown) = usize::try_from(limit) else {
        // `differences[:limit]` with a negative limit: all but the last -limit rows (and `truncated` is always true).
        let mut answer = snapshot::compare(&a, &b, &patterns, &volatile_with(&mask), &predicates, usize::MAX).map_err(unmodelled)?;
        if let Some(rows) = answer.get_mut("differences").and_then(Value::as_array_mut) {
            let kept = usize::try_from(i64::try_from(rows.len()).unwrap_or(i64::MAX).saturating_add(limit)).unwrap_or(0);
            rows.truncate(kept);
        }
        if let Some(truncated) = answer.get_mut("truncated") {
            *truncated = Value::Bool(true);
        }
        return Ok(answer);
    };
    snapshot::compare(&a, &b, &patterns, &volatile_with(&mask), &predicates, shown).map_err(unmodelled)
}

/// Write a snapshot record to its session's folder; the id names the finite form, which is what is stored.
pub fn store(directory: &Path, id: &str, record: &Value) -> Result<()> {
    capture::store(&directory.join(SNAPSHOTS).join(format!("{id}.json")), record)
}

/// The canonical JSON of a record's finite form: what `script_sha256` of a probe hashes, its parameters (Rust has no script source).
pub fn finite_text(value: &Value) -> Result<String> {
    canonical(&finite(value)).map_err(unmodelled)
}

/// `snapshot_id(_finite(record))`.
pub fn finite_id(record: &Value) -> Result<String> {
    snapshot_id(&finite(record))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse_mask(value: Value) -> String {
        check_mask(Some(&value)).unwrap_err().message
    }

    fn refuse(value: Value) -> String {
        check_predicates(Some(&value)).unwrap_err().message
    }

    #[test]
    fn a_mask_and_a_predicate_are_checked_with_the_python_words() {
        assert!(refuse_mask(json!(["bad[class]"])).starts_with("mask is a list of at most 64 path patterns"));
        assert_eq!(check_mask(Some(&json!(["regions/*"]))).unwrap(), vec!["regions/*"]);
        assert_eq!(refuse(json!([{"path": "a", "op": "eq", "x": 1}])), "a predicate is {path, op, value?} and nothing else");
        assert_eq!(
            refuse(json!([{"path": "", "op": "eq"}])),
            "a predicate's path is a snapshot path such as regions/config/fields/limit/value"
        );
        assert!(refuse(json!([{"path": "a", "op": "nope"}])).starts_with("predicate op must be one of unchanged, changed"));
        assert_eq!(refuse(json!([{"path": "a", "op": "eq"}])), "predicate eq needs a scalar value");
        assert_eq!(refuse(json!([{"path": "a", "op": "lt", "value": "x"}])), "predicate lt needs a number");
        assert_eq!(refuse(json!([{"path": "a", "op": "between", "value": [2, 1]}])), "predicate between needs value [low, high]");
        assert_eq!(refuse(json!([{"path": "a", "op": "present", "value": 1}])), "predicate present takes no value");
    }

    #[test]
    fn a_snapshot_is_refused_when_its_file_changed() {
        let dir = std::env::current_exe().unwrap().parent().unwrap().join("hy-recorder-tests").join(format!("snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let session = "0123456789abcdef0123456789abcdef";
        let folder = dir.join(session);
        let mut record = json!({"version": 1, "name": "one", "session": session, "taken_at_ms": 1, "regions": []});
        let id = snapshot_id(&record).unwrap();
        record["snapshot"] = json!(id);
        store(&folder, &id, &record).unwrap();
        let listed = list_snapshots(&folder).unwrap();
        assert_eq!(listed["snapshots"][0]["snapshot"], json!(id));
        let same = compare_snapshots(&dir, session, json!({"a": id, "b": id}).as_object().unwrap()).unwrap();
        assert_eq!(same["equal"], true);
        let args = json!({"a": id, "b": id, "nope": 1});
        assert_eq!(compare_snapshots(&dir, session, args.as_object().unwrap()).unwrap_err().message, "unknown compare options: nope");
        let args = json!({"a": "x", "b": id});
        assert_eq!(
            compare_snapshots(&dir, session, args.as_object().unwrap()).unwrap_err().message,
            "a snapshot is named by its id, snap_ and 64 hex digits"
        );
        let args = json!({"a": id, "b": id, "other_session": "x"});
        assert_eq!(
            compare_snapshots(&dir, session, args.as_object().unwrap()).unwrap_err().message,
            "other_session must be a runtime session id"
        );
        record["name"] = json!("changed");
        store(&folder, &id, &record).unwrap();
        let args = json!({"a": id, "b": id});
        assert!(
            compare_snapshots(&dir, session, args.as_object().unwrap())
                .unwrap_err()
                .message
                .ends_with("does not match its own id: the file was changed")
        );
    }
}
