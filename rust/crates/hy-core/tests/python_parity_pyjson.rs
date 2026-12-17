//! An unreadable record file reads as `unparseable (<Python's own words>)`: known refusals and mutated documents against
//! Python's recorded answers (rust/tests-data/python-parity/pyjson_classify.json).

mod parity_common;

use hy_core::sealed::classify;
use parity_common::{bytes, fixture, show};
use serde_json::Value;

/// `(kind, value, reason)` of RAW against Python's recorded answer.
fn check(case: &Value) {
    let raw = bytes(&case["raw"]);
    let (kind, value, reason) = classify(Some(&raw));
    let got = (kind.as_str(), value.unwrap_or(Value::Null), reason.as_str());
    let want = (case["kind"].as_str().unwrap(), case["value"].clone(), case["reason"].as_str().unwrap());
    assert_eq!(got, want, "{}", show(&raw));
}

#[test]
fn the_known_refusals_read_as_python_words() {
    let cases = fixture("pyjson_classify")["documents"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 50);
    cases.iter().for_each(check);
}

#[test]
fn the_wording_names_the_reason_and_the_position() {
    let (_, _, reason) = classify(Some(b"{broken"));
    assert_eq!(reason, "unparseable (Expecting property name enclosed in double quotes: line 1 column 2 (char 1))");
    let (_, _, reason) = classify(Some(b"\xff"));
    assert_eq!(reason, "unparseable ('utf-8' codec can't decode byte 0xff in position 0: invalid start byte)");
}

#[test]
fn mutated_documents_read_the_same() {
    let cases = fixture("pyjson_classify")["mutated"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 24 * 60);
    cases.iter().for_each(check);
}
