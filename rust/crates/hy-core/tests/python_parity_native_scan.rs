//! The frame check and the log scan against Python's recorded answers (rust/tests-data/python-parity/native_scan.json).

mod parity_common;

use hy_core::appendlog::{frame_lines, scan_bytes};
use parity_common::{bytes, fixture, show};
use serde_json::{Value, json};

fn check_corpus(name: &str) {
    let cases = fixture("native_scan")[name].as_array().unwrap().clone();
    assert_eq!(cases.len(), 309, "{name}");
    for case in &cases {
        let data = bytes(&case["data"]);
        let lines: Vec<Value> = frame_lines(&data).into_iter().map(|(start, end, ok)| json!([start, end, ok])).collect();
        assert_eq!(Value::Array(lines), case["frame_lines"], "frame lines of {}", show(&data));
        let scan = scan_bytes(&data);
        assert_eq!(scan.as_status(), case["status"], "status of {}", show(&data));
        assert_eq!(Value::Array(scan.records), case["records"], "records of {}", show(&data));
    }
}

#[test]
fn the_frame_lines_and_scan_match_python_on_the_seed_11_corpus() {
    check_corpus("corpus_11");
}

#[test]
fn the_frame_lines_and_scan_match_python_on_the_seed_7_corpus() {
    check_corpus("corpus_7");
}
