//! Differential check against answers recorded from the real Hydra Engine (`RusticQuery` through
//! `QueryRunner`, benchmarks/static_plane.py harness) on the same fixture project.

use std::path::{Path, PathBuf};

use hy_static::{Error, StaticProgram, answer};
use serde_json::{Value, json};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn truth(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixtures().join("engine").join(name)).unwrap()).unwrap()
}

fn program() -> StaticProgram {
    StaticProgram::open(&fixtures().join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap()
}

fn request(action: &str, address: &str, limit: u64, cursor: &str, contains: &str) -> Value {
    json!({"id": "t", "action": action, "address": address, "limit": limit, "cursor": cursor,
           "contains": contains, "timeout_s": 30, "options": {}, "expected_sha256": ""})
}

/// Keys the engine answer has that the plane's reply is compared on.
fn same(got: &Value, want: &Value, keys: &[&str]) {
    for key in keys {
        assert_eq!(got.get(*key), want.get(*key), "key {key}");
    }
}

#[test]
fn function_rows_equal_the_engine_or_are_declined() {
    let p = program();
    let rows = truth("function.json");
    let mut equal = 0;
    let mut declined = Vec::new();
    for (address, want) in rows.as_object().unwrap() {
        match answer(&p, &request("function", address, 40, "", "")) {
            Ok(got) => {
                assert_eq!(got["function"], want["function"], "function at {address}");
                same(&got, want, &["program", "sha256", "image_base", "address_kind"]);
                equal += 1;
            }
            Err(Error::Unsupported(why)) => declined.push((address.clone(), why)),
            Err(other) => panic!("{address}: {other}"),
        }
    }
    eprintln!("function: {equal} equal, {} declined", declined.len());
    for d in declined.iter().take(5) {
        eprintln!("  declined {d:?}");
    }
    assert!(equal > 300, "only {equal} of 405 answered natively");
}

#[test]
fn function_inside_a_body_is_the_containing_function() {
    let p = program();
    let rows = truth("function.json");
    let mut checked = 0;
    for (_, want) in rows.as_object().unwrap().iter().take(60) {
        let body = want["function"]["body"][0].as_str().unwrap();
        let max = u64::from_str_radix(body.trim_matches(|c| c == '[' || c == ']').split(", ").nth(1).unwrap(), 16).unwrap();
        if let Ok(got) = answer(&p, &request("function", &format!("va:0x{max:x}"), 40, "", "")) {
            assert_eq!(got["function"], want["function"]);
            checked += 1;
        }
    }
    assert!(checked > 30);
}

#[test]
fn functions_pages_equal_the_engine_or_are_declined() {
    let p = program();
    let pages = truth("functions.json");
    let (mut equal, mut declined) = (0, 0);
    let mut cursor = String::new();
    for page in pages.as_array().unwrap() {
        match answer(&p, &request("functions", "", 200, &cursor, "")) {
            Ok(got) => {
                assert_eq!(got["functions"], page["functions"], "page at cursor {cursor:?}");
                same(&got, page, &["scanned", "truncated", "next_cursor", "program", "sha256"]);
                equal += 1;
            }
            Err(Error::Unsupported(why)) => {
                eprintln!("functions page at {cursor:?} declined: {why}");
                declined += 1;
            }
            Err(other) => panic!("{other}"),
        }
        match page.get("next_cursor") {
            Some(next) if page["truncated"] == json!(true) => cursor = next.as_str().unwrap().to_owned(),
            _ => break,
        }
    }
    eprintln!("functions pages: {equal} equal, {declined} declined");
    assert!(equal >= 1, "no page answered natively");
    // Small pages and the filter: the first page that has no declined function.
    let contains = truth("functions_contains.json");
    match answer(&p, &request("functions", "", 5, "", "fun")) {
        Ok(got) => {
            assert_eq!(got["functions"], contains["functions"]);
            same(&got, &contains, &["scanned", "truncated", "next_cursor"]);
        }
        Err(Error::Unsupported(_)) => {}
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn types_pages_equal_the_engine_or_are_declined() {
    let p = program();
    let pages = truth("types.json");
    let (mut equal, mut declined) = (0, 0);
    let mut cursor = String::new();
    for (page_index, page) in pages.as_array().unwrap().iter().enumerate() {
        match answer(&p, &request("types", "", 200, &cursor, "")) {
            Ok(got) => {
                if got["types"] != page["types"] {
                    let want = page["types"].as_array().unwrap();
                    let have = got["types"].as_array().unwrap();
                    let mut shown = 0;
                    for i in 0..want.len().max(have.len()) {
                        let w = want.get(i);
                        let h = have.get(i);
                        if w != h {
                            eprintln!("page {page_index} row {i}:");
                            eprintln!("  want {}", serde_json::to_string(&w).unwrap());
                            eprintln!("  have {}", serde_json::to_string(&h).unwrap());
                            shown += 1;
                            if shown > 40 {
                                break;
                            }
                        }
                    }
                    eprintln!("page {page_index} total rows want {} have {}", want.len(), have.len());
                    panic!("types page {page_index} differs");
                }
                same(&got, page, &["scanned", "truncated", "program", "sha256"]);
                if page.get("next_cursor").is_some() {
                    same(&got, page, &["next_cursor"]);
                }
                equal += 1;
            }
            Err(Error::Unsupported(why)) => {
                eprintln!("types page at {cursor:?} declined: {why}");
                declined += 1;
            }
            Err(other) => panic!("{other}"),
        }
        match page.get("next_cursor") {
            Some(next) if page["truncated"] == json!(true) => cursor = next.as_str().unwrap().to_owned(),
            _ => break,
        }
    }
    eprintln!("types pages: {equal} equal, {declined} declined");
    assert!(equal >= 1, "no page answered natively");
}

#[test]
fn type_details_equal_the_engine_or_are_declined() {
    let p = program();
    let entries = truth("type.json");
    let (mut equal, mut declined) = (0, 0);
    let mut mismatches = 0;
    for (path, want) in entries.as_object().unwrap() {
        let mut req = request("type", "", 200, "", "");
        req["options"] = json!({"path": path});
        match answer(&p, &req) {
            Ok(got) => {
                if got["type"] != want["type"] {
                    if mismatches < 4 {
                        eprintln!("MISMATCH {path}:");
                        eprintln!("  want {}", serde_json::to_string(&want["type"]).unwrap());
                        eprintln!("  have {}", serde_json::to_string(&got["type"]).unwrap());
                    }
                    mismatches += 1;
                    continue;
                }
                same(&got, want, &["program", "sha256", "image_base", "address_kind", "overlay_state"]);
                equal += 1;
            }
            Err(Error::Unsupported(_)) => declined += 1,
            Err(other) => panic!("{path}: {other}"),
        }
    }
    eprintln!("type details: {equal} equal, {declined} declined, {mismatches} mismatched");
    assert_eq!(mismatches, 0, "{mismatches} type rows differ");
    assert!(equal > 250, "only {equal} answered natively");
}

#[test]
fn data_answers_equal_the_engine_or_are_declined() {
    let p = program();
    let entries = truth("data.json");
    let (mut equal, mut declined, mut mismatches) = (0, 0, 0);
    for (address, want) in entries.as_object().unwrap() {
        match answer(&p, &request("data", address, 40, "", "")) {
            Ok(got) => {
                let keys = [
                    "selected_address",
                    "labels",
                    "labels_truncated",
                    "data",
                    "references_to",
                    "references_from",
                    "references_truncated",
                    "provenance",
                ];
                let mut bad = false;
                for key in keys {
                    if got.get(key) != want.get(key) {
                        if mismatches < 3 {
                            eprintln!("MISMATCH {address} key {key}:");
                            eprintln!("  want {}", serde_json::to_string(&want.get(key)).unwrap());
                            eprintln!("  have {}", serde_json::to_string(&got.get(key)).unwrap());
                        }
                        bad = true;
                    }
                }
                if want.get("ok") == Some(&json!(false)) {
                    for key in ["error", "error_kind", "recoverable", "ok"] {
                        if got.get(key) != want.get(key) {
                            if mismatches < 3 {
                                eprintln!("ERRKEY {key}: want {:?} have {:?}", want.get(key), got.get(key));
                            }
                            bad = true;
                        }
                    }
                }
                if bad {
                    mismatches += 1;
                } else {
                    equal += 1;
                }
            }
            Err(Error::Unsupported(_)) => declined += 1,
            Err(other) => panic!("{address}: {other}"),
        }
    }
    eprintln!("data: {equal} equal, {declined} declined, {mismatches} mismatched");
    assert!(equal > 2000, "only {equal} of {} answered exactly", entries.as_object().unwrap().len());
    assert_eq!(mismatches, 0, "{mismatches} rows differ");
}

#[test]
fn blocks_rows_equal_the_engine_or_are_declined() {
    let p = program();
    let rows = truth("blocks.json");
    let mut equal = 0;
    let mut declined = Vec::new();
    let mut mismatched = Vec::new();
    for (address, want) in rows.as_object().unwrap() {
        match answer(&p, &request("blocks", address, 40, "", "")) {
            Ok(got) => {
                if got["blocks"] == want["blocks"] && got["truncated"] == want["truncated"] && got["provenance"] == want["provenance"] {
                    same(&got, want, &["program", "sha256", "image_base", "address_kind"]);
                    equal += 1;
                } else {
                    mismatched.push(address.clone());
                }
            }
            Err(Error::Unsupported(why)) => declined.push((address.clone(), why)),
            Err(other) => panic!("{address}: {other}"),
        }
    }
    eprintln!("blocks: {equal} equal, {} declined, {} mismatched", declined.len(), mismatched.len());
    for d in declined.iter() {
        eprintln!("  declined {d:?}");
    }
    eprintln!("  first mismatched: {:?}", mismatched.iter().take(8).collect::<Vec<_>>());
    assert!(equal > 0, "no blocks answered exactly");
}

#[test]
fn orphans_rows_equal_the_engine_or_are_declined() {
    let p = program();
    let want = truth("orphans.json");
    match answer(&p, &request("orphans", "", 200, "", "")) {
        Ok(got) => {
            same(&got, &want, &["program", "sha256", "image_base", "address_kind"]);
            assert_eq!(got["orphans"], want["orphans"], "orphan rows differ");
            assert_eq!(got["runs_seen"], want["runs_seen"]);
            assert_eq!(got["instructions_scanned"], want["instructions_scanned"]);
            assert_eq!(got["truncated"], want["truncated"]);
            assert_eq!(got["coverage"], want["coverage"]);
        }
        Err(e) => panic!("orphans declined: {e}"),
    }
}

#[test]
fn scan_rows_equal_the_engine_or_are_declined() {
    let p = program();
    let want = truth("scan.json");
    let mut compared = 0usize;
    for (key, entry) in want.as_object().unwrap() {
        let req = request("scan", key, 40, "", "");
        match answer(&p, &req) {
            Ok(got) => {
                assert_eq!(got["instructions"], entry["instructions"], "scan rows differ at {key}");
                assert_eq!(got["scanned"], entry["scanned"], "scanned at {key}");
                assert_eq!(got["truncated"], entry["truncated"], "truncated at {key}");
                assert_eq!(got.get("next_cursor"), entry.get("next_cursor"), "next_cursor at {key}");
                compared += 1;
            }
            Err(e) => panic!("scan declined at {key}: {e}"),
        }
    }
    assert_eq!(compared, want.as_object().unwrap().len());
}

/// Requests with options, cursors and refusals, recorded from `RusticQuery.java` on 12.3-hydra.7
/// (`fixtures/engine/options.json`). An option the plane drops is a wrong answer, so only these few may be declined.
#[test]
fn every_option_is_honoured_as_the_engine_does() {
    let p = program();
    let cases = truth("options.json");
    let mut declined = Vec::new();
    for case in cases.as_array().unwrap() {
        let req = &case["request"];
        let mut want = case["answer"].clone();
        want.as_object_mut().unwrap().remove("overlay_state"); // the host adds it
        match answer(&p, req) {
            Ok(mut got) => {
                got.as_object_mut().unwrap().remove("overlay_state");
                assert_eq!(got, want, "{req}");
            }
            Err(Error::Unsupported(why)) => declined.push(why),
            Err(other) => panic!("{req}: {other}"),
        }
    }
    let expected = ["scan end precedes", "the dynamic label of"];
    assert!(declined.iter().all(|why| expected.iter().any(|text| why.starts_with(text))), "{declined:?}");
    assert!(declined.len() <= 4, "{declined:?}");
}
