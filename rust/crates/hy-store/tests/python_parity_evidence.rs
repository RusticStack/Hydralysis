//! Port of the Python half of tests/test_evidence_parity.py (IdentityVectors): Rust's evidence identity equals Python's.
//!
//! The reference-checkout side (TypeScript, run by node) is already tests/evidence_parity.rs (Rust against the reference).
//! This file holds Rust to the answers Python gave on the same values, frozen in
//! rust/tests-data/python-parity/evidence_digest.json (tools/python_parity/evidence_digest.py), so the identity stays
//! Python's when no checkout or node is there.

use hy_store::evidence::{self, Claim, EvidenceError};
use serde_json::{Value, json};
use std::path::Path;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/evidence_digest.json");
    let mut document: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(document["fixture"], json!("evidence_digest"));
    document["value"].take()
}

/// `python_parity.outcome` of a `verify_content` call: `{"ok": null}` or `{"error": [Python class, message]}`.
fn outcome(result: Result<(), EvidenceError>) -> Value {
    match result {
        Ok(()) => json!({"ok": null}),
        Err(EvidenceError::Integrity(error)) => json!({"error": ["EvidenceIntegrityError", error.to_string()]}),
        Err(EvidenceError::Value(message)) => json!({"error": ["ValueError", message]}),
        Err(other) => panic!("not a Python refusal: {other}"),
    }
}

#[test]
fn the_canonical_digest_of_the_hard_values_is_pythons() {
    let want = fixture();
    let cases = want["hard_values"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        assert_eq!(json!(evidence::canonical_digest(&case["value"]).unwrap()), case["digest"], "{}", case["value"]);
    }
}

#[test]
fn the_claims_are_built_and_identified_as_python_did() {
    let want = fixture();
    let mut pinned = Claim::new("cp", "2.5", "function", "ForceMoveTo", "moves the vehicle", "decompile line 12");
    pinned.address = "rva:0x2e3270".into();
    pinned.subsystem = "vehicles".into();
    let content = evidence::build_content(&pinned, &[]).unwrap();
    // Python's build_content: same keys in the same order, same values
    assert_eq!(serde_json::to_string(&content).unwrap(), serde_json::to_string(&want["pinned"]["content"]).unwrap());
    assert_eq!(content, want["hard_values"][0]["value"]);
    assert_eq!(json!(evidence::compute_evidence_id(&content).unwrap()), want["pinned"]["evidence_id"]);

    let claim = &want["claim"];
    let content = evidence::build_content(&Claim::new("g", "b", "k", "n", "a", "s"), &[]).unwrap();
    assert_eq!(serde_json::to_string(&content).unwrap(), serde_json::to_string(&claim["content"]).unwrap());
    let identifier = json!(evidence::compute_evidence_id(&content).unwrap());
    assert_eq!(identifier, claim["evidence_id"]);
    assert_eq!(outcome(evidence::verify_content(&content, &identifier)), claim["verify"]);
    let mut flipped = content.clone();
    flipped["note"] = json!("b");
    assert_eq!(outcome(evidence::verify_content(&flipped, &identifier)), claim["verify_flipped"]);
    assert_eq!(outcome(evidence::verify_content(&content, &json!("ev_nope"))), claim["verify_malformed"]);
}
