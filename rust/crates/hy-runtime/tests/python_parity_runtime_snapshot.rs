//! `hy_runtime::snapshot` against the Python implementation's recorded answers
//! (`rust/tests-data/python-parity/runtime_snapshot.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.runtime_snapshot`; replaces the snapshot half of `tests/test_rust_parity_runtime.py`).
//!
//! * `snapshot_id`: `snap_` and the SHA-256 of `snapshot::canonical` of the record without its top-level `snapshot` key (the
//!   Python test's binding wrote that canonical text straight from the Python objects; the exe's path, `hy-recorder`, uses
//!   `canonical`), against `_snapshot_id_py`.
//! * `stable_sha256(record, volatile)` against `_stable_sha256_py(record, mask)`.
//! * `compare(a, b, patterns, volatile, predicates, limit)` with the arguments Python's own checks produced, against
//!   `_compare_py`; where those checks raised, Rust was never called and there is nothing to compare.
//!
//! `Unmodelled` (the Python answered instead) is allowed; an answer must equal Python's `json.dumps` text byte for byte.

use hy_runtime::decode::float_repr;
use hy_runtime::snapshot::{self, canonical, sha256_hex, write_string};
use serde_json::{Value, json};
use std::path::Path;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/runtime_snapshot.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "runtime_snapshot");
    document["value"].clone()
}

/// The input as plain JSON: these cases hold no tagged (non-JSON) Python value.
fn plain(value: &Value) -> &Value {
    fn walk(value: &Value) {
        match value {
            Value::Array(items) => items.iter().for_each(walk),
            Value::Object(map) => {
                assert!(!(map.len() == 1 && map.keys().all(|k| k.starts_with('$'))), "a tagged value: {value}");
                map.values().for_each(walk);
            }
            _ => {}
        }
    }
    walk(value);
    value
}

/// `json.dumps(value)` with Python's defaults (`", "`, `": "`, `ensure_ascii`, insertion order).
fn dumps(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) if n.is_i64() || n.is_u64() => out.push_str(&n.to_string()),
        Value::Number(n) => out.push_str(&float_repr(n.as_f64().expect("a float"))),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_string(key, out);
                out.push_str(": ");
                dumps(item, out);
            }
            out.push('}');
        }
    }
}

fn ok_text(value: &Value) -> Value {
    let mut text = String::new();
    dumps(value, &mut text);
    json!({"ok": text})
}

/// `snapshot_id(record)`: `Err` where the binding declined (a record that is not a dict, or outside `canonical`).
fn snapshot_id(record: &Value) -> Result<String, snapshot::Unmodelled> {
    let mut body = record.as_object().ok_or(snapshot::Unmodelled)?.clone();
    body.remove("snapshot");
    Ok(format!("snap_{}", sha256_hex(canonical(&Value::Object(body))?.as_bytes())))
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().expect("a list of patterns").iter().map(|p| p.as_str().expect("a pattern").to_owned()).collect()
}

fn cases<'a>(value: &'a Value, name: &str, count: usize) -> &'a [Value] {
    let cases = value[name].as_array().unwrap_or_else(|| panic!("no section {name}"));
    assert_eq!(cases.len(), count, "{name}");
    cases
}

fn threshold(value: &Value, name: &str) -> usize {
    value["thresholds"][name].as_u64().unwrap_or_else(|| panic!("no threshold {name}")) as usize
}

/// Every `snapshot_id` case: the number Rust answered (each equal to Python's).
fn check_ids(name: &str, cases: &[Value]) -> usize {
    let mut answered = 0;
    for (number, case) in cases.iter().enumerate() {
        if let Ok(id) = snapshot_id(plain(&case["record"])) {
            assert_eq!(ok_text(&json!(id)), case["python"], "{name} case {number}: Rust differs from Python");
            answered += 1;
        }
    }
    println!("{name}: {answered} of {} answered by Rust", cases.len());
    answered
}

#[test]
fn snapshot_id_on_random_snapshots() {
    let value = fixture();
    assert_eq!(check_ids("snapshot_id_random", cases(&value, "snapshot_id_random", 600)), 600, "snapshots are all answered by Rust");
}

#[test]
fn snapshot_id_edge_cases() {
    let value = fixture();
    assert_eq!(check_ids("snapshot_id_edge", cases(&value, "snapshot_id_edge", 5)), 5);
}

fn check_stable(name: &str, cases: &[Value]) -> usize {
    let mut answered = 0;
    for (number, case) in cases.iter().enumerate() {
        if let Ok(hash) = snapshot::stable_sha256(plain(&case["record"]), &strings(&case["volatile"])) {
            assert_eq!(ok_text(&json!(hash)), case["python"], "{name} case {number}: Rust differs from Python");
            answered += 1;
        }
    }
    println!("{name}: {answered} of {} answered by Rust", cases.len());
    answered
}

#[test]
fn stable_hash_on_random_snapshots() {
    let value = fixture();
    let answered = check_stable("stable_random", cases(&value, "stable_random", 500));
    assert!(answered >= threshold(&value, "stable_random_answered"), "most snapshots are answered by Rust");
}

#[test]
fn unmodelled_snapshots_never_hash_differently() {
    let value = fixture();
    check_stable("stable_unmodelled", cases(&value, "stable_unmodelled", 2));
    assert_eq!(snapshot::stable_sha256(&json!({"a": 1}), &["a[bc]".to_owned()]), Err(snapshot::Unmodelled), "a [class] is fnmatch's");
}

#[derive(Debug, Default)]
struct Tally {
    answered: usize,
    differing: usize,
    unmodelled: usize,
    checked_by_python: usize,
}

fn check_compare(name: &str, cases: &[Value]) -> Tally {
    let mut tally = Tally::default();
    for (number, case) in cases.iter().enumerate() {
        let args = &case["rust_args"];
        if args.is_null() {
            // Python's argument checks raised before Rust was called (as in the Python test's `rust_compare`).
            tally.checked_by_python += 1;
            continue;
        }
        let Value::Array(predicates) = plain(&args["predicates"]) else { panic!("{name} case {number}: predicates are a list") };
        let limit = usize::try_from(args["limit"].as_u64().expect("a checked limit")).expect("a limit");
        match snapshot::compare(
            plain(&case["a"]),
            plain(&case["b"]),
            &strings(&args["patterns"]),
            &strings(&args["volatile"]),
            predicates,
            limit,
        ) {
            Ok(answer) => {
                let got = ok_text(&answer);
                assert_eq!(got, case["python"], "{name} case {number}: Rust differs from Python");
                tally.answered += 1;
                if !got["ok"].as_str().unwrap().contains("\"difference_count\": 0") {
                    tally.differing += 1;
                }
            }
            Err(snapshot::Unmodelled) => tally.unmodelled += 1,
        }
    }
    println!("{name}: {tally:?} of {}", cases.len());
    tally
}

#[test]
fn compare_on_random_pairs_masks_and_predicates() {
    let value = fixture();
    let tally = check_compare("compare_random", cases(&value, "compare_random", 600));
    assert!(tally.answered >= threshold(&value, "compare_random_answered"));
    assert!(tally.differing >= threshold(&value, "compare_random_differing"), "the pairs must differ for the comparison to be tested");
}

#[test]
fn compare_edge_cases() {
    check_compare("compare_edge", cases(&fixture(), "compare_edge", 20));
}
