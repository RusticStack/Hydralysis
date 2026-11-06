//! Port of tests/test_rust_storage_parity.py, classes Encoding, Logs and SealedRecords: the durable layer of hy-core gives
//! the bytes and answers Python's `durable` gave. (Class StoreLog is hy-store's tests/python_parity_storelog.rs.)
//!
//! The Python test called hy-core through `hydralysis._native.rs` (hy-py): JSON crossed as text, a `hy_core::Error::Value`
//! or `Json` became `ValueError`, `StoreCorrupt` / `LineageCorrupt` their Python classes. Python's answers and the bytes it
//! wrote are frozen in rust/tests-data/python-parity/durable_storage.json (tools/python_parity/durable_storage.py), from
//! the test's own generators and seeds (20261102 + 0..5). Where the test had Rust write a twin file next to Python's,
//! Rust writes it here in a temporary folder and the bytes are compared with Python's recorded ones.

mod parity_common;

use hy_core::appendlog::{AppendLog, Scan, frame, scan_bytes, scan_file};
use hy_core::error::Error;
use hy_core::json::{canonical, float_repr};
use hy_core::sealed::{ReadOptions, Source, backup_path, dumps_sealed, inspect_file, read_sealed_info, write_sealed};
use parity_common::{Dir, bytes, fixture, optional_bytes, show};
use serde_json::{Value, json};
use std::path::Path;

/// The Python exception class hy-py raised for an error (`hy_py::convert`).
fn python_type(error: &Error) -> &'static str {
    match error {
        Error::Io(_) => "OSError",
        Error::Value(_) | Error::Json(_) => "ValueError",
        Error::StoreCorrupt { .. } => "StoreCorrupt",
        Error::LineageCorrupt { .. } => "LineageCorrupt",
        Error::LockBusy { .. } => "LockBusy",
        Error::FaultInjected(_) => "FaultInjected",
    }
}

/// `{"ok": bytes}` / `{"error": [type, message]}` as `python_parity.outcome` records it.
fn outcome_bytes(result: hy_core::Result<Vec<u8>>) -> Value {
    match result {
        Ok(raw) => json!({"ok": {"$hex": raw.iter().map(|b| format!("{b:02x}")).collect::<String>()}}),
        Err(error) => json!({"error": [python_type(&error), error.to_string()]}),
    }
}

/// What `rs.scan_bytes` / `rs.scan_file` returned (hy-py `scan_json`), the shape of the test's `status()`.
fn status(scan: Scan) -> Value {
    json!({
        "records": scan.records, "valid_end": scan.valid_end, "size": scan.size,
        "torn_tail": scan.torn_tail.as_ref().map(|t| json!({"offset": t.offset, "bytes": t.bytes})),
        "corrupt": scan.corrupt.as_ref().map(|c| json!({"offset": c.offset, "line": c.line, "error": "lineage_corrupt"})),
    })
}

fn without_at_by(rows: Vec<Value>) -> Value {
    Value::Array(
        rows.into_iter()
            .map(|mut row| {
                let map = row.as_object_mut().unwrap();
                map.shift_remove("at");
                map.shift_remove("by");
                row
            })
            .collect(),
    )
}

fn source_name(source: Source) -> &'static str {
    match source {
        Source::File => "file",
        Source::Backup => "backup",
        Source::Missing => "missing",
    }
}

fn read_info(path: &Path) -> hy_core::Result<(Value, Source)> {
    read_sealed_info(path, &ReadOptions::default(), None)
}

// ---- Encoding ------------------------------------------------------------------------------------------------------

#[test]
fn canonical_frame_and_sealed_bytes_are_identical() {
    let encoding = &fixture("durable_storage")["encoding"];
    let values = encoding["values"].as_array().unwrap();
    assert_eq!(values.len(), 600);
    for case in values {
        let value = &case["value"];
        assert_eq!(canonical(value), bytes(&case["canonical"]), "canonical of {value}");
        assert_eq!(frame(value), bytes(&case["frame"]), "frame of {value}");
    }
    let sealed = encoding["sealed"].as_array().unwrap();
    assert_eq!(sealed.len(), 300);
    for case in sealed {
        let object = &case["object"];
        for one in case["indents"].as_array().unwrap() {
            let indent = one["indent"].as_u64().map(|i| i as usize);
            assert_eq!(outcome_bytes(dumps_sealed(object, indent)), one["sealed"], "{object} indent {indent:?}");
        }
    }
}

#[test]
fn float_repr_is_python_repr() {
    let floats = fixture("durable_storage")["encoding"]["floats"].as_array().unwrap().clone();
    assert_eq!(floats.len(), 3000);
    for case in &floats {
        let number = case["number"].as_f64().unwrap();
        assert_eq!(float_repr(number), case["repr"].as_str().unwrap(), "{number:e}");
    }
}

#[test]
fn refusals_match() {
    let want = &fixture("durable_storage")["encoding"]["refusal"];
    assert_eq!(&outcome_bytes(dumps_sealed(&json!({"seal": 1}), Some(2))), want);
}

// ---- Logs ----------------------------------------------------------------------------------------------------------

#[test]
fn scan_of_mutated_logs_is_identical() {
    let cases = fixture("durable_storage")["scans"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 400);
    let dir = Dir::new("scan");
    for (index, case) in cases.iter().enumerate() {
        let data = bytes(&case["data"]);
        assert_eq!(status(scan_bytes(&data)), case["scan_bytes"], "case {index}: {}", show(&data));
        let target = dir.path().join(format!("log{index}"));
        std::fs::write(&target, &data).unwrap();
        let start = case["start"].as_u64().unwrap();
        assert_eq!(status(scan_file(&target, start, true).unwrap()), case["scan_file"], "case {index} from {start}");
    }
}

#[test]
fn append_bytes_and_repairs_are_identical_and_logs_interoperate() {
    let cases = fixture("durable_storage")["appends"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 25);
    let dir = Dir::new("append");
    for (index, case) in cases.iter().enumerate() {
        let path = dir.path().join(format!("rs{index}.log"));
        let log = AppendLog::new(&path);
        let fragment = optional_bytes(&case["fragment"]);
        let offsets = case["offsets"].as_array().unwrap();
        for (i, record) in case["records"].as_array().unwrap().iter().enumerate() {
            assert_eq!(json!(log.append(record, false).unwrap()), offsets[i], "case {index} record {i}");
            if i == 0
                && let Some(fragment) = &fragment
            {
                // a torn tail, repaired by the next append
                let mut handle = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
                std::io::Write::write_all(&mut handle, fragment).unwrap();
            }
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes(&case["bytes"]), "case {index}");
        assert_eq!(without_at_by(log.repairs()), case["repairs"], "case {index}");
        assert_eq!(log.last(false).unwrap().unwrap_or(Value::Null), case["last"], "case {index}");
        assert_eq!(json!(log.append(&json!({"tail": "py"}), false).unwrap()), case["tail_offset"], "case {index}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes(&case["bytes_after_tail"]), "case {index}");
        // Python read its own log, which has the bytes of this one; Rust reads the log Python wrote.
        assert_eq!(Value::Array(log.read().unwrap()), case["read"], "case {index}");
        let python_log = dir.path().join(format!("py{index}.log"));
        std::fs::write(&python_log, bytes(&case["bytes_after_tail"])).unwrap();
        assert_eq!(Value::Array(scan_file(&python_log, 0, true).unwrap().records), case["read"], "case {index}");
    }
}

#[test]
fn mid_log_corruption_is_refused_with_the_same_message() {
    let want = fixture("durable_storage")["mid_log_corruption"].clone();
    let good = frame(&json!({"i": 1}));
    let data = [good.as_slice(), b"junk\n", good.as_slice()].concat();
    assert_eq!(data, bytes(&want["data"]));
    let dir = Dir::new("bad");
    let path = dir.path().join("bad.log");
    std::fs::write(&path, &data).unwrap();
    let error = AppendLog::new(&path).append(&json!({"i": 2}), false).unwrap_err();
    assert_eq!(python_type(&error), want["type"]);
    assert_eq!(json!(error.code()), want["code"]);
    assert_eq!(error.to_string().replace(&path.display().to_string(), "<path>"), want["message"]);
    let Error::LineageCorrupt { offset, .. } = error else { unreachable!() };
    assert_eq!(json!(offset), want["offset"]);
}

// ---- SealedRecords -------------------------------------------------------------------------------------------------

#[test]
fn write_sealed_bytes_backup_and_reads_are_identical() {
    let cases = fixture("durable_storage")["sealed_writes"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 40);
    let dir = Dir::new("sealed");
    for (index, case) in cases.iter().enumerate() {
        let path = dir.path().join(format!("rs{index}.json"));
        for (i, write) in case["writes"].as_array().unwrap().iter().enumerate() {
            assert_eq!(
                outcome_bytes(write_sealed(&path, &write["value"], Some(2), None, None)),
                write["written"],
                "case {index} write {i}"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes(&case["bytes"]), "case {index}");
        let backup = backup_path(&path);
        assert_eq!(std::fs::read(&backup).ok(), optional_bytes(&case["backup"]), "case {index} backup");
        let (record, source) = read_info(&path).unwrap();
        assert_eq!(json!({"record": record, "source": source_name(source)}), case["read"], "case {index}");
    }
}

#[test]
fn every_damage_reads_the_same() {
    let cases = fixture("durable_storage")["damage"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 120);
    let dir = Dir::new("damage");
    for (index, case) in cases.iter().enumerate() {
        let path = dir.path().join(format!("rs{index}.json"));
        std::fs::write(&path, bytes(&case["bytes"])).unwrap();
        std::fs::write(backup_path(&path), bytes(&case["backup"])).unwrap();
        let got = match read_info(&path) {
            Ok((record, source)) => json!({"ok": {"record": record, "source": source_name(source)}}),
            Err(error) => {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let text = error.to_string().replace(&dir.path().display().to_string(), "<dir>").replace(&name, "<name>");
                json!({"error": {"type": python_type(&error), "code": error.code(), "text": text}})
            }
        };
        assert_eq!(got, case["answer"], "case {index}: {}", show(&bytes(&case["bytes"])));
    }
}

#[test]
fn inspect_file_kinds() {
    let cases = fixture("durable_storage")["inspect"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 16);
    let dir = Dir::new("inspect");
    for (index, case) in cases.iter().enumerate() {
        let path = dir.path().join(format!("i{}.json", index / 2));
        if let Some(raw) = optional_bytes(&case["raw"]) {
            std::fs::write(&path, raw).unwrap();
        }
        let require = case["require_seal"].as_bool().unwrap();
        let (kind, value, reason) = inspect_file(&path, None, require).unwrap();
        assert_eq!(
            json!({"kind": kind.as_str(), "value": value, "reason": reason}),
            json!({"kind": case["kind"], "value": case["value"], "reason": case["reason"]}),
            "case {index}"
        );
    }
}
