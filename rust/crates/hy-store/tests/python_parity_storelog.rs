//! Port of tests/test_rust_storage_parity.py, class StoreLog: hy-store's store log writes the rows and snapshots, and
//! reads back, what Python's `storelog` did. (Classes Encoding, Logs, SealedRecords: hy-core's tests/python_parity_durable.rs.)
//!
//! The Python test called hy-store through `hydralysis._native.rs` (hy-py, JSON as text, a `hy_core::Error::Value` as
//! `ValueError`). Python's answers and the store files it wrote are frozen in
//! rust/tests-data/python-parity/storelog_storage.json (tools/python_parity/storelog_storage.py), from the test's own
//! generators and seeds (20261102 + 6..8). Python's snapshot anchors were a counter there (opaque ids); every comparison
//! names anchors by their order of appearance, as the Python test did.

use hy_core::sealed::{backup_path, read_sealed};
use hy_store::storelog;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::Mutex;

/// The store log's cache and settings are process-wide: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/storelog_storage.json");
    let mut document: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(document["fixture"], json!("storelog_storage"));
    document["value"].take()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().unwrap();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn base_store() -> Value {
    json!({"version": 3, "edits": [], "reverted": [], "journal": [], "commits": [], "archived": [], "changesets": [], "meta": {"n": 0}})
}

/// The test's `bare`: a store record without the log bookkeeping fields (a removed `scalar` reads as None).
fn bare(record: &Value) -> Value {
    let map: Map<String, Value> = record
        .as_object()
        .unwrap()
        .iter()
        .filter(|(key, value)| !matches!(key.as_str(), "log_anchor" | "log_prev") && !(key.as_str() == "scalar" && value.is_null()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Value::Object(map)
}

fn read(path: &Path) -> Value {
    storelog::read(path, Some(read_sealed(path).unwrap()), None).unwrap().unwrap()
}

/// Anchors named `A0`, `A1`, ... in order of appearance.
#[derive(Default)]
struct Names(Vec<String>);

impl Names {
    fn name(&mut self, anchor: &Value) -> Value {
        let anchor = anchor.as_str().unwrap().to_owned();
        let at = self.0.iter().position(|a| *a == anchor).unwrap_or_else(|| {
            self.0.push(anchor);
            self.0.len() - 1
        });
        json!(format!("A{at}"))
    }

    fn rows(&mut self, data: &[u8]) -> Vec<Value> {
        data.split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let mut row: Value = serde_json::from_slice(&line[9..]).unwrap();
                for key in ["a", "prev"] {
                    if let Some(anchor) = row.get(key).cloned() {
                        row[key] = self.name(&anchor);
                    }
                }
                row
            })
            .collect()
    }
}

/// The recorder's `normalised_state`: log rows, then the snapshot and the backup without their seals, one naming of
/// anchors across all three.
fn normalised_state(path: &Path) -> Value {
    let mut names = Names::default();
    let log = storelog::log_path(path);
    let rows = if log.exists() { names.rows(&std::fs::read(&log).unwrap()) } else { vec![] };
    let mut bodies = Vec::new();
    for target in [path.to_path_buf(), backup_path(path)] {
        let body = std::fs::read(&target).ok().map(|raw| {
            let mut body: Value = serde_json::from_slice(&raw).unwrap();
            let map = body.as_object_mut().unwrap();
            map.shift_remove("seal").unwrap();
            for key in ["log_anchor", "log_prev"] {
                if let Some(anchor) = map.get(key).cloned() {
                    map[key] = names.name(&anchor);
                }
            }
            body
        });
        bodies.push(body.unwrap_or(Value::Null));
    }
    json!({"log": rows, "snapshot": bodies[0], "backup": bodies[1]})
}

fn restore(folder: &Path, files: &Value) {
    for (name, raw) in files.as_object().unwrap() {
        std::fs::write(folder.join(name), bytes(raw)).unwrap();
    }
}

#[test]
fn diff_is_identical() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cases = fixture()["diffs"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 500);
    let mut store = base_store();
    for (index, case) in cases.iter().enumerate() {
        let new = &case["new"];
        // The Python test compared json.dumps text: the key order and the int/float spelling count.
        let got = serde_json::to_string(&Value::Object(storelog::diff(&store, new))).unwrap();
        assert_eq!(got, serde_json::to_string(&case["diff"]).unwrap(), "step {index}");
        store = if case["kept"].as_bool().unwrap() { new.clone() } else { base_store() };
    }
}

#[test]
fn saves_write_the_same_rows_and_snapshots_and_read_back_equal() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    storelog::configure(storelog::SNAPSHOT_EVERY, storelog::SNAPSHOT_LOG_BYTES, storelog::CACHE_ENTRIES);
    storelog::clear_cache();
    let want = fixture()["saves"].clone();
    let steps = want["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 200);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rs.json");
    let mut store = Value::Null;
    for (index, step) in steps.iter().enumerate() {
        store = step["store"].clone();
        storelog::save(&path, &store, None, None).unwrap();
        if let Some(python) = step.get("read") {
            assert_eq!(&bare(&read(&path)), python, "step {index}");
        }
    }
    // anchors_normalised: the log rows alone, anchors named by order of appearance
    assert_eq!(Value::Array(Names::default().rows(&std::fs::read(storelog::log_path(&path)).unwrap())), want["log_rows"]);
    for (target, python) in [(path.clone(), &want["snapshot_body"]), (backup_path(&path), &want["backup_body"])] {
        let mut body: Value = serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        let map = body.as_object_mut().unwrap();
        map.shift_remove("seal").unwrap();
        map.shift_remove("log_anchor").unwrap();
        map.shift_remove("log_prev");
        assert_eq!(&body, python, "{}", target.display());
    }
    assert_eq!(bare(&read(&path)), want["final_read"]);
    assert_eq!(bare(&read(&path)), bare(&store));
}

/// The Python test alternated writers every 7 saves on one store (Rust for index // 7 even). Here Rust continues the files
/// Python left before each of those segments, and must leave what Python's own continuation left; every read along
/// the way (Rust reading a chain Python started) equals the store saved.
#[test]
fn rust_continues_python_stores_as_python_does() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    storelog::configure(storelog::SNAPSHOT_EVERY, storelog::SNAPSHOT_LOG_BYTES, storelog::CACHE_ENTRIES);
    storelog::clear_cache();
    let want = fixture()["mixed"].clone();
    let stores = want["stores"].as_array().unwrap();
    assert_eq!(stores.len(), 150);
    let segments = want["segments"].as_array().unwrap();
    assert_eq!(segments.len(), 11);
    for segment in segments {
        let (start, end) = (segment["start"].as_u64().unwrap() as usize, segment["end"].as_u64().unwrap() as usize);
        let dir = tempfile::tempdir().unwrap();
        restore(dir.path(), &segment["files_before"]);
        let path = dir.path().join("mixed.json");
        if start > 0 {
            assert_eq!(bare(&read(&path)), bare(&stores[start - 1]), "Python's store before {start}");
        }
        for (index, store) in stores.iter().enumerate().take(end).skip(start) {
            storelog::save(&path, store, None, None).unwrap();
            if index % 5 == 0 {
                assert_eq!(bare(&read(&path)), bare(store), "step {index}");
            }
        }
        assert_eq!(normalised_state(&path), segment["state_after"], "segment {start}..{end}");
    }
    let dir = tempfile::tempdir().unwrap();
    restore(dir.path(), &want["files_end"]);
    let path = dir.path().join("mixed.json");
    assert_eq!(bare(&read(&path)), want["final_read"]);
    assert_eq!(bare(&read(&path)), bare(&stores[149]));
}

#[test]
fn budget_refusal_message_and_nothing_written() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let want = fixture()["budget"].clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("budget");
    let max_bytes = want["max_bytes"].as_u64().unwrap() as usize;
    let error = storelog::save(&path, &want["record"], Some(max_bytes), want["too_large"].as_str()).unwrap_err();
    assert!(matches!(error, hy_core::Error::Value(_)), "{error:?}"); // a ValueError in Python
    assert_eq!(json!({"error": ["ValueError", error.to_string()]}), want["outcome"]);
    assert_eq!(json!(path.exists()), want["exists"]);
}
