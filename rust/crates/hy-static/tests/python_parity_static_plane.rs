//! What tests/test_static_plane.py checked of the plane's answers and the existing cargo tests did not: the same sample of
//! xref questions, the same thresholds and the same direct calls, asked of `hy_static` without the Python glue.
//!
//! The Python test drove `query.QueryRunner` with `HYDRALYSIS_IMPL=rust`, which called `staticplane.call` ->
//! `hydralysis._native.static_call_rs` -> `hy_static::call_json`. Its expected rows were never Python's: they are the Java
//! oracle (tests/fixtures/oracle) and the recorded engine (tests/fixtures/engine), so there is no Python fixture here. Its
//! routing (an answer the plane declines goes to the engine, overlays and `HYDRALYSIS_IMPL=python` bypass the plane, the
//! envelope's `target` / `engine.mode`) is Python query glue that is deleted with the package; the cache is cache.rs.

use std::path::{Path, PathBuf};

use hy_static::{StaticProgram, answer, call_json};
use serde_json::{Value, json};

const SHA: &str = "d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn project() -> PathBuf {
    fixtures().join("legacy-12.1.4-analysed")
}

fn program() -> StaticProgram {
    StaticProgram::open(&project(), "/flow_fixture.exe").unwrap()
}

fn request(action: &str, address: &str, limit: u64, cursor: &str) -> Value {
    json!({"id": "t", "action": action, "address": address, "limit": limit, "cursor": cursor,
           "contains": "", "timeout_s": 30, "options": {"view": "shared"}, "expected_sha256": ""})
}

/// to-address -> [(from, type)]
type Groups = std::collections::HashMap<u64, Vec<(String, String)>>;

/// The Python test's `oracle_refs`: to-address -> [(from, type)] in the oracle's order, for plain memory references to RAM;
/// the addresses in their order of first appearance (Python's dict order, which its `max` follows on ties).
fn oracle_refs() -> (Vec<u64>, Groups) {
    let text = std::fs::read_to_string(fixtures().join("oracle/oracleprog-legacy-12.1.4-analysed.txt")).unwrap();
    let mut order = Vec::new();
    let mut groups = Groups::new();
    for line in text.lines().filter(|l| l.starts_with("toref from=")) {
        let fields: std::collections::HashMap<&str, &str> = line.split(' ').skip(1).filter_map(|part| part.split_once('=')).collect();
        if !fields["to"].starts_with("ram:") || !matches!(fields["kind"], "MemReferenceDB" | "EntryPointReferenceDB") {
            continue;
        }
        let origin = if fields["from"] == "EXT_FROM" {
            "Entry Point".to_owned()
        } else {
            format!("{:08x}", u64::from_str_radix(&fields["from"][4..], 16).unwrap())
        };
        let to = u64::from_str_radix(&fields["to"][4..], 16).unwrap();
        groups
            .entry(to)
            .or_insert_with(|| {
                order.push(to);
                Vec::new()
            })
            .push((format!("0x{origin}"), fields["type"].to_owned()));
    }
    (order, groups)
}

fn busiest(order: &[u64], groups: &Groups) -> u64 {
    let mut best = order[0];
    for &at in order {
        if groups[&at].len() > groups[&best].len() {
            best = at;
        }
    }
    best
}

#[test]
fn xrefs_come_from_the_files_and_equal_the_oracle() {
    let p = program();
    let (order, groups) = oracle_refs();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    let mut sample: Vec<u64> = sorted.iter().step_by(40).take(60).copied().collect();
    sample.push(busiest(&order, &groups));
    assert_eq!(sample.len(), 61);
    for at in sample {
        let reply = answer(&p, &request("xrefs", &format!("va:0x{at:x}"), 200, "")).unwrap_or_else(|e| panic!("0x{at:x} declined: {e}"));
        let references = reply["references"].as_array().unwrap();
        let rows: Vec<(String, String)> =
            references.iter().map(|r| (r["from"].as_str().unwrap().to_owned(), r["type"].as_str().unwrap().to_owned())).collect();
        let want = &groups[&at];
        assert_eq!(rows, want[..want.len().min(200)], "0x{at:x}");
        assert!(references.iter().all(|r| r["to"] == json!(format!("0x{at:08x}"))), "0x{at:x}");
        assert_eq!(reply["sha256"], json!(SHA));
        assert_eq!(reply["program"], json!("flow_fixture.exe"));
    }
}

#[test]
fn function_rows_equal_the_engine_answers_for_more_than_380_functions() {
    // engine_truth.rs compares every row; the Python test's threshold was higher than its 300.
    let p = program();
    let truth: Value = serde_json::from_str(&std::fs::read_to_string(fixtures().join("engine/function.json")).unwrap()).unwrap();
    let mut answered = 0;
    for (address, want) in truth.as_object().unwrap() {
        if let Ok(got) = answer(&p, &request("function", address, 40, "")) {
            assert_eq!(got["function"], want["function"], "{address}");
            answered += 1;
        }
    }
    assert!(answered > 380, "{answered} answered");
}

#[test]
fn paging_matches_one_big_page() {
    let p = program();
    let (order, groups) = oracle_refs();
    let at = busiest(&order, &groups);
    let whole = answer(&p, &request("xrefs", &format!("0x{at:x}"), 200, "")).unwrap()["references"].clone();
    assert!(whole.as_array().unwrap().len() >= 3);
    let (mut paged, mut cursor) = (Vec::new(), String::new());
    loop {
        let page = answer(&p, &request("xrefs", &format!("0x{at:x}"), 2, &cursor)).unwrap();
        paged.extend(page["references"].as_array().unwrap().iter().cloned());
        if page["truncated"] != json!(true) {
            break;
        }
        cursor = page["next_cursor"].as_str().unwrap().to_owned();
    }
    assert_eq!(Value::Array(paged), whole);
}

#[test]
fn a_thiscall_function_is_answered_with_its_auto_parameters() {
    let gpr = project().join("legacy.gpr").to_string_lossy().into_owned();
    let reply = call_json("answer", &[json!(gpr), json!("/flow_fixture.exe"), request("function", "0x140003c60", 40, "")]);
    // thiscall inserts the auto `this` parameter typed as a pointer to the class structure;
    // the answer equals the engine's byte for byte (engine_truth.rs covers all rows).
    let answer = &reply["ok"];
    assert_eq!(
        answer["function"]["signature"],
        json!("undefined exception(exception * this, exception * param_1)"),
        "{reply}"
    );
    // `data` is served by the static plane now (byte-perfect against the recorded engine
    // oracle); only `decompile` still falls back.
    let reply = call_json("answer", &[json!(gpr), json!("/flow_fixture.exe"), request("data", "0x140001030", 40, "")]);
    assert!(reply["ok"].is_object(), "data answers through the static plane: {reply}");
    for action in ["decompile"] {
        let reply = call_json("answer", &[json!(gpr), json!("/flow_fixture.exe"), request(action, "0x140001030", 40, "")]);
        assert_eq!(reply["fallback"]["kind"], json!("unsupported"), "{action}");
    }
    assert_eq!(call_json("supports", &[json!("decompile")]), json!({"ok": false}));
}

#[test]
fn direct_calls() {
    let folder = project().to_string_lossy().into_owned();
    let gpr = project().join("legacy.gpr").to_string_lossy().into_owned();
    let info = call_json("info", &[json!(gpr), json!("/flow_fixture.exe")]);
    assert_eq!(info["ok"]["sha256"], json!(SHA));
    let hexed = call_json("read_bytes", &[json!(folder), json!("flow_fixture.exe"), json!(0x1_4000_0000u64), json!(2)]);
    assert_eq!(hexed, json!({"ok": "4d5a"}));
    let functions = call_json("functions", &[json!(folder), json!("flow_fixture.exe")]);
    assert!(functions["ok"].as_array().unwrap().len() > 400);
    let refused = call_json("read_bytes", &[json!(folder), json!("flow_fixture.exe"), json!(0x10), json!(2)]);
    assert!(refused.get("ok").is_none());
    assert!(format!("{}: {}", refused["fallback"]["kind"].as_str().unwrap(), refused["fallback"]["reason"]).starts_with("unsupported"));
    // a program the project does not hold
    let other = call_json("answer", &[json!(gpr), json!("/other.exe"), request("xrefs", "0x1400014f0", 40, "")]);
    assert!(other.get("ok").is_none(), "{other}");
}
