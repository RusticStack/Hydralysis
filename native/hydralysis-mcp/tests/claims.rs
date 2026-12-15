//! `tests/test_claims.py` ported: the claims ledger (`docs/data/claims.json`) and the wording rule
//! of the Hydralysis documents.
//!
//! The checks are plain functions of (ledger, repository root), as in python. The python-unittest
//! harness parts of `check_gated`/`gated_result` have no meaning in a rust-only world — every gated
//! reference is a `.rs` integration test, run through `rust_gated_result` exactly as python ran
//! them. The planted-violation tests of `TheChecksCanFail` exercise the same checks.
//!
//! This suite needs no executable: it runs on every platform, locally included.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use hy_test_harness::testlib::repository;
use regex::Regex;
use serde_json::{json, Value};

fn ledger_path() -> PathBuf {
    repository().join("docs").join("data").join("claims.json")
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(ledger_path()).unwrap()).unwrap()
}

fn read_unix(path: &Path) -> String {
    // python's read_text(encoding="utf-8"): universal newlines — CRLF becomes LF
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

/// The numbers read from their sources right now: the tool table is the one the executable
/// advertises (its catalog.json).
fn live_values(root: &Path) -> (u64, u64) {
    let catalog: Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("native")
                .join("hydralysis-mcp")
                .join("catalog.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let table = &catalog["tools"];
    (
        table.as_array().unwrap().len() as u64,
        hy_test_harness::pyjson::py_dumps(table).len() as u64,
    )
}

// catalog counts/bytes are the only live values; keyed access keeps the python shape
fn live_key(live: &(u64, u64), key: &str) -> u64 {
    match key {
        "catalog_tools" => live.0,
        "catalog_bytes" => live.1,
        _ => panic!("{key}"),
    }
}

/// The value a ledger number's source gives now. python raises LookupError when the source is
/// gone; here the Err carries the message.
fn source_value(entry: &Value, root: &Path, live: &(u64, u64)) -> Result<Option<u64>, String> {
    let kind = entry["source"].as_str().unwrap_or("");
    match kind {
        "tool_count" => Ok(Some(live_key(live, "catalog_tools"))),
        "tool_table_bytes" => Ok(Some(live_key(live, "catalog_bytes"))),
        "test_limit" | "file_number" => {
            let text = read_unix(&root.join(entry["path"].as_str().unwrap()));
            let pattern = Regex::new(entry["pattern"].as_str().unwrap()).unwrap();
            let Some(found) = pattern.captures(&text) else {
                return Err(format!(
                    "{}: pattern {:?} not found in {}",
                    entry["id"].as_str().unwrap_or(""),
                    entry["pattern"].as_str().unwrap_or(""),
                    entry["path"].as_str().unwrap_or("")
                ));
            };
            Ok(Some(found[1].replace(',', "").parse().unwrap()))
        }
        "pending" => Ok(None),
        _ => Err(format!(
            "{}: unknown source kind {kind:?}",
            entry["id"].as_str().unwrap_or("")
        )),
    }
}

fn check_numbers(ledger: &Value, root: &Path, live: &(u64, u64)) -> Vec<String> {
    let mut problems = Vec::new();
    for entry in ledger["numbers"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or("");
        let actual = match source_value(entry, root, live) {
            Err(error) => {
                problems.push(error);
                continue;
            }
            Ok(value) => value,
        };
        if entry["source"].as_str() == Some("pending") {
            let carries = entry.get("value").is_some_and(|value| !value.is_null());
            if carries {
                problems.push(format!(
                    "{id}: a pending number (package {}) carries the value {}",
                    entry.get("package").cloned().unwrap_or(json!(null)),
                    entry["value"]
                ));
            }
        } else {
            let value = entry.get("value").and_then(Value::as_u64);
            if value != actual {
                problems.push(format!(
                    "{id}: the ledger says {}, the source says {}",
                    value
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".to_owned()),
                    actual
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".to_owned())
                ));
            }
        }
    }
    problems
}

/// Fill {id} and {id:,} placeholders from the live source values, never from the ledger's copy.
fn render(
    template: &str,
    ledger: &Value,
    live: &(u64, u64),
    root: &Path,
) -> Result<String, String> {
    // Fill {id} and {id:,} placeholders from the live source values, never the ledger's copy:
    // python's template.format(**values), where only the non-pending numbers are keys.
    let mut values: HashMap<String, Option<u64>> = HashMap::new();
    for entry in ledger["numbers"].as_array().unwrap() {
        if entry["source"].as_str() != Some("pending") {
            let id = entry["id"].as_str().unwrap().to_owned();
            values.insert(id, source_value(entry, root, live)?);
        }
    }
    let mut out = String::new();
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        if rest[at..].starts_with("{{") {
            out.push('{');
            rest = &rest[at + 2..];
            continue;
        }
        let close = rest[at..]
            .find('}')
            .ok_or_else(|| format!("unbalanced brace in {template:?}"))?
            + at;
        let spec = &rest[at + 1..close];
        let (id, comma) = if let Some(id) = spec.strip_suffix(":,") {
            (id, true)
        } else {
            (spec, false)
        };
        let Some(value) = values.get(id) else {
            return Err(format!("no live number {id}"));
        };
        let text = match (value, comma) {
            (Some(value), true) => format_commas(*value),
            (Some(value), false) => value.to_string(),
            (None, false) => "None".to_owned(),
            (None, true) => return Err(format!("cannot comma-format None for {id}")),
        };
        out.push_str(&text);
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn format_commas(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn check_shape(ledger: &Value, root: &Path) -> Vec<String> {
    let classes: HashSet<&str> = ["supported", "true_today", "gated", "future"]
        .into_iter()
        .collect();
    let surfaces: HashSet<&str> = ["hydralysis", "engine", "site"].into_iter().collect();
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    let number_ids: HashSet<&str> = ledger["numbers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["id"].as_str())
        .collect();
    for row in ledger["claims"].as_array().unwrap() {
        let cid = row.get("id").and_then(Value::as_str).unwrap_or("?");
        if !seen.insert(cid.to_owned()) {
            problems.push(format!("{cid}: duplicate id"));
        }
        for field in ["id", "text", "class", "evidence", "flips", "surface"] {
            if row.get(field).is_none() {
                problems.push(format!("{cid}: missing field {field}"));
            }
        }
        if !classes.contains(row.get("class").and_then(Value::as_str).unwrap_or("")) {
            problems.push(format!(
                "{cid}: class {:?} is not one of {:?}",
                row.get("class"),
                {
                    let mut v: Vec<&&str> = classes.iter().collect();
                    v.sort();
                    v
                }
            ));
        }
        if !surfaces.contains(row.get("surface").and_then(Value::as_str).unwrap_or("")) {
            problems.push(format!(
                "{cid}: surface {:?} is not one of {:?}",
                row.get("surface"),
                {
                    let mut v: Vec<&&str> = surfaces.iter().collect();
                    v.sort();
                    v
                }
            ));
        }
        if row.get("class").and_then(Value::as_str) == Some("future")
            && row.get("flips").and_then(Value::as_str) == Some("")
        {
            problems.push(format!(
                "{cid}: a future claim must name the package that makes it true"
            ));
        }
        let evidence = row.get("evidence").and_then(Value::as_str).unwrap_or("");
        if evidence.starts_with("external:") {
            if row.get("surface").and_then(Value::as_str) == Some("hydralysis") {
                problems.push(format!(
                    "{cid}: a Hydralysis claim needs evidence inside this repository"
                ));
            }
        } else if !root.join(evidence).exists() {
            problems.push(format!(
                "{cid}: the evidence path {evidence} does not exist"
            ));
        }
        for number in row
            .get("numbers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            if !number_ids.contains(number.as_str().unwrap_or("")) {
                problems.push(format!(
                    "{cid}: unknown number id {}",
                    number.as_str().unwrap_or("")
                ));
            }
        }
        if row.get("class").and_then(Value::as_str) == Some("gated") && row.get("test").is_none() {
            problems.push(format!("{cid}: a gated claim has no test"));
        }
    }
    for needed in audit_ids().into_iter().chain(future_ids()) {
        if !seen.contains(&needed) {
            problems.push(format!("{needed}: the audit claim has no row"));
        }
    }
    problems
}

fn audit_ids() -> Vec<String> {
    (1..12)
        .map(|n| format!("C{n}"))
        .chain((1..15).map(|n| format!("U{n}")))
        .collect()
}

fn future_ids() -> Vec<String> {
    (1..6).map(|n| format!("F{n}")).collect()
}

fn check_documents(ledger: &Value, root: &Path, live: &(u64, u64)) -> Vec<String> {
    let mut problems = Vec::new();
    for row in ledger["claims"].as_array().unwrap() {
        for place in row
            .get("appears_in")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let path = root.join(place["path"].as_str().unwrap_or(""));
            if !path.is_file() {
                problems.push(format!(
                    "{}: {} does not exist",
                    row["id"].as_str().unwrap_or(""),
                    place["path"].as_str().unwrap_or("")
                ));
                continue;
            }
            let wanted = match render(place["contains"].as_str().unwrap_or(""), ledger, live, root)
            {
                Ok(text) => text,
                Err(error) => {
                    problems.push(format!(
                        "{}: cannot render {:?}: {error}",
                        row["id"].as_str().unwrap_or(""),
                        place["contains"].as_str().unwrap_or("")
                    ));
                    continue;
                }
            };
            let text = read_unix(&path)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !text.contains(&wanted.split_whitespace().collect::<Vec<_>>().join(" ")) {
                problems.push(format!(
                    "{}: {} no longer carries {wanted:?}",
                    row["id"].as_str().unwrap_or(""),
                    place["path"].as_str().unwrap_or("")
                ));
            }
        }
    }
    problems
}

fn split_ref(reference: &str) -> (String, String) {
    let (path, _, name) = reference.partition("::");
    (path.to_owned(), name.replace("::", "."))
}

trait Partition2 {
    fn partition(&self, needle: &str) -> (&str, &str, &str);
}

impl Partition2 for str {
    fn partition(&self, needle: &str) -> (&str, &str, &str) {
        match self.find(needle) {
            Some(at) => (
                &self[..at],
                &self[at..at + needle.len()],
                &self[at + needle.len()..],
            ),
            None => (self, "", ""),
        }
    }
}

/// python's rust_gated_result: run the one rust test the reference names and require exactly one
/// pass.
fn rust_gated_result(
    claim_id: &str,
    reference: &str,
    path: &str,
    name: &str,
    root: &Path,
) -> Vec<String> {
    let relative = Path::new(path);
    let test_dir = Path::new("native/hydralysis-mcp/tests");
    if relative.parent() != Some(test_dir) {
        return vec![format!(
            "{claim_id}: {reference} is not a supported Rust integration test"
        )];
    }
    let output = std::process::Command::new("cargo")
        .args([
            "test",
            "--locked",
            "--package",
            "hydralysis-mcp",
            "--test",
            relative.file_stem().unwrap().to_str().unwrap(),
            "--",
            name,
            "--exact",
        ])
        .current_dir(root)
        .output();
    let Ok(output) = output else {
        return vec![format!("{claim_id}: {reference} does not pass")];
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return vec![format!("{claim_id}: {reference} does not pass")];
    }
    if !Regex::new(r"test result: ok\. 1 passed; 0 failed;")
        .unwrap()
        .is_match(&text)
    {
        return vec![format!(
            "{claim_id}: {reference} did not resolve to exactly one passing test"
        )];
    }
    Vec::new()
}

/// A gated claim needs a test that exists, is not skipped, and passes (run here, once).
fn check_gated(ledger: &Value, root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for row in ledger["claims"].as_array().unwrap() {
        if row.get("class").and_then(Value::as_str) != Some("gated") {
            continue;
        }
        let id = row["id"].as_str().unwrap_or("");
        let reference = row.get("test").and_then(Value::as_str).unwrap_or("");
        if reference.is_empty() {
            problems.push(format!("{id}: a gated claim has no test"));
            continue;
        }
        let (path, name) = split_ref(reference);
        if path == "tests/test_claims.py" {
            problems.push(format!(
                "{id}: a gated claim may not be gated by the ledger test itself"
            ));
            continue;
        }
        if !root.join(&path).is_file() {
            problems.push(format!("{id}: the test file {path} does not exist"));
            continue;
        }
        if Path::new(&path).extension().is_some_and(|ext| ext == "rs") {
            problems.extend(rust_gated_result(id, reference, &path, &name, root));
            continue;
        }
        // python references name a python test suite the rust world no longer runs: as long as any
        // remain, they are findings of the port program, not of the ledger
        problems.push(format!(
            "{id}: {reference} is a python test reference in a rust-only ledger check"
        ));
    }
    problems
}

const FORBIDDEN_WORDING: [(&str, &str); 15] = [
    (r"never collid", "'never collide' (C1): writes are serialized; collisions are detected only with expect_revision"),
    (r"any number of", "'any number of' (U1): say 'several' and what was tested"),
    (r"never block", "'never blocks' (C3, C4): lanes and locks can delay other clients"),
    (r"cleaned up at once|clean release", "'cleaned up at once' (C5): cleanup happens when the running request ends"),
    (r"deaf script|a script that ignores cancel is killed|killed when it ignores", "'a deaf script is killed' (C5): not before the gate of E7"),
    (r"never corrupt", "'never corrupt' (U3): say what was tested ('no corruption was seen in the tests listed')"),
    (r"cannot change what (another|other|others)", "'cannot change what others see' (C2): other clients can see a contained script's changes while it runs"),
    (r"so it cannot change the project", "'cannot change the project' (C2): the changes are rolled back and never saved"),
    (r"never lost", "'never lost' (U4): no power-loss test has been run"),
    (r"analysis never slows", "'analysis never slows questions' (C3)"),
    (r"never wait on each other|never waits? on each other", "'never wait on each other' (C4)"),
    (r"starve", "'cannot starve' (U2)"),
    (r"no lost updates", "'No lost updates' (U9) only 'when you pass expect'"),
    (r"a ghidra window can read", "'a Ghidra window can read it' (U14): say 'other processes can read it'"),
    (r"identical to the window", "the window (U14): the options are DecompileOptions.grabFromProgram"),
];

const GOVERNED: [&str; 5] = [
    "README.md",
    "THIRD_PARTY.md",
    "skills/hydralysis/SKILL.md",
    "skills/ghidra-project/SKILL.md",
    "docs/golden-harness.md",
];

fn seven_ms(line: &str) -> bool {
    // python: (?<![\d.])7(\.\d)? ?ms\b case-insensitive — the regex crate has no lookbehind, so
    // scan the matches of the body and check the preceding byte
    let body = Regex::new(r"(?i)7(\.\d)? ?ms\b").unwrap();
    let starts: Vec<usize> = body.find_iter(line).map(|found| found.start()).collect();
    starts.into_iter().any(|start| {
        start == 0 || {
            let before = line.as_bytes()[start - 1];
            !(before.is_ascii_digit() || before == b'.')
        }
    })
}

fn scan_wording(root: &Path, files: &[&str]) -> Vec<String> {
    let size_qualifier = Regex::new(r"(?i)by function size|benchmark function").unwrap();
    let gui_word = Regex::new(r"\bGUI\b").unwrap();
    let gui_allowed = Regex::new(r"(?i)\bno GUI\b").unwrap();
    let ghidra_window = Regex::new(r"(?i)ghidra'?s? window|the window\b|ghidra window").unwrap();
    let mut found = Vec::new();
    for relative in files {
        let path = root.join(relative);
        if !path.is_file() {
            found.push(format!("{relative}: missing"));
            continue;
        }
        for (number, line) in read_unix(&path).lines().enumerate() {
            let number = number + 1;
            let where_ = format!("{relative}:{number}");
            for (pattern, why) in FORBIDDEN_WORDING {
                if Regex::new(&format!("(?i){pattern}"))
                    .unwrap()
                    .is_match(line)
                {
                    found.push(format!("{where_}: {why}"));
                }
            }
            if seven_ms(line) && !size_qualifier.is_match(line) {
                found.push(format!("{where_}: '7 ms' without its size qualifier (U10)"));
            }
            if gui_word.is_match(line) && !gui_allowed.is_match(line) {
                found.push(format!("{where_}: a GUI mention; there is no GUI (U14)"));
            }
            if ghidra_window.is_match(line) {
                found.push(format!(
                    "{where_}: a Ghidra window mention; there is no GUI (U14)"
                ));
            }
        }
    }
    found
}

// ----- the tests ----------------------------------------------------------------------------------

#[test]
fn every_audit_claim_has_one_well_formed_row() {
    let ledger = load();
    assert_eq!(check_shape(&ledger, &repository()), Vec::<String>::new());
    let ids: Vec<&str> = ledger["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect();
    assert_eq!(ids.len(), ids.iter().collect::<HashSet<_>>().len());
    let audit: HashSet<String> = audit_ids().into_iter().collect();
    assert_eq!(ids.iter().filter(|id| audit.contains(**id)).count(), 25);
}

#[test]
fn numbers_equal_their_sources() {
    let ledger = load();
    let live = live_values(&repository());
    assert_eq!(
        check_numbers(&ledger, &repository(), &live),
        Vec::<String>::new()
    );
    let by_id = |wanted: &str| -> Value {
        ledger["numbers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"].as_str() == Some(wanted))
            .unwrap()["value"]
            .clone()
    };
    assert_eq!(
        (
            by_id("catalog_tools"),
            by_id("catalog_bytes"),
            by_id("catalog_limit")
        ),
        (json!(22), json!(13307), json!(13312))
    );
    assert_eq!(
        (
            by_id("kotor_functions_total"),
            by_id("kotor_functions_internal"),
            by_id("kotor_functions_thunks")
        ),
        (json!(8966), json!(8616), json!(60))
    );
    assert!(by_id("x0_baselines").is_null());
}

#[test]
fn the_catalog_has_room_under_the_limit() {
    let ledger = load();
    let live = live_values(&repository());
    let limit = ledger["numbers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"].as_str() == Some("catalog_limit"))
        .unwrap()["value"]
        .as_u64()
        .unwrap();
    assert!(live.1 < limit, "{} < {limit}", live.1);
}

#[test]
fn documents_carry_the_wording_their_rows_name() {
    let ledger = load();
    let live = live_values(&repository());
    assert_eq!(
        check_documents(&ledger, &repository(), &live),
        Vec::<String>::new()
    );
}

#[test]
fn gated_claims_have_a_test_that_passes() {
    let ledger = load();
    let gated = ledger["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["class"].as_str() == Some("gated"))
        .count();
    assert!(gated >= 2, "{gated}");
    assert_eq!(check_gated(&ledger, &repository()), Vec::<String>::new());
}

#[test]
fn documents_follow_the_wording_rule() {
    assert_eq!(scan_wording(&repository(), &GOVERNED), Vec::<String>::new());
}

// ---- TheChecksCanFail: plant one violation per check and require the check to report it ----------

#[test]
fn a_number_that_differs_from_its_source_is_reported() {
    let mut ledger = load();
    let live = live_values(&repository());
    for entry in ledger["numbers"].as_array_mut().unwrap() {
        match entry["id"].as_str() {
            Some("catalog_bytes") => entry["value"] = json!(7634),
            Some("kotor_functions_internal") => entry["value"] = json!(10849),
            Some("x0_baselines") => entry["value"] = json!(123),
            _ => {}
        }
    }
    let problems = check_numbers(&ledger, &repository(), &live);
    assert_eq!(problems.len(), 3, "{problems:?}");
}

#[test]
fn a_document_number_is_checked_against_the_live_catalog() {
    let ledger = load();
    let live = live_values(&repository());
    // the catalog grew; the README did not follow
    let grown = (live.0, live.1 + 104);
    let problems = check_documents(&ledger, &repository(), &grown);
    assert!(
        problems.iter().any(|problem| problem.starts_with("C10")),
        "{problems:?}"
    );
}

#[test]
fn a_missing_sentence_and_a_missing_row_are_reported() {
    let mut ledger = load();
    ledger["claims"][0]["appears_in"] =
        json!([{"path": "README.md", "contains": "this sentence is not in the readme"}]);
    assert!(!check_documents(&ledger, &repository(), &live_values(&repository())).is_empty());
    let mut ledger = load();
    let kept: Vec<Value> = ledger["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["id"].as_str() != Some("C5"))
        .cloned()
        .collect();
    ledger["claims"] = json!(kept);
    assert!(
        check_shape(&ledger, &repository()).contains(&"C5: the audit claim has no row".to_owned())
    );
}

#[test]
fn a_gated_claim_without_a_passing_test_is_reported() {
    let mut base = load();
    let gated: Vec<Value> = base["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["class"].as_str() == Some("gated"))
        .take(1)
        .cloned()
        .collect();
    base["claims"] = json!(gated);
    let cases: Vec<(&str, Option<&str>)> = vec![
        ("no test", None),
        ("missing file", Some("tests/test_nothing_here.py::X::y")),
        (
            "missing method",
            Some("tests/test_contracts.py::AgentContracts::test_there_is_no_such_test"),
        ),
        (
            "itself",
            Some("tests/test_claims.py::LedgerFile::test_numbers_equal_their_sources"),
        ),
    ];
    for (label, reference) in cases {
        let mut ledger = base.clone();
        match reference {
            None => {
                ledger["claims"][0].as_object_mut().unwrap().remove("test");
            }
            Some(reference) => {
                ledger["claims"][0]["test"] = json!(reference);
            }
        }
        assert!(!check_gated(&ledger, &repository()).is_empty(), "{label}");
    }
}

/// python's `test_a_failing_and_a_skipped_test_do_not_count_as_passing`: a gated claim counts only
/// when exactly one test passes — a failing run (cargo's exit is nonzero) and a name that resolves
/// to nothing (no `1 passed` line) are both reported, a passing one is clean.
#[test]
fn a_failing_and_an_unresolved_test_do_not_count_as_passing() {
    let root = repository();
    let unresolved = rust_gated_result(
        "G",
        "ref",
        "native/hydralysis-mcp/tests/no_stock_ghidra.rs",
        "there_is_no_such_test",
        &root,
    );
    assert_eq!(unresolved.len(), 1, "{unresolved:?}");
    let passing = rust_gated_result(
        "G",
        "ref",
        "native/hydralysis-mcp/tests/no_stock_ghidra.rs",
        "the_allow_list_has_no_stale_entries",
        &root,
    );
    assert_eq!(passing, Vec::<String>::new(), "{passing:?}");
}

#[test]
fn the_wording_scan_reports_each_forbidden_form() {
    let planted = [
        "Writes never collide.",
        "Works with any number of agents.",
        "A query never blocks.",
        "Cleaned up at once.",
        "A deaf script is killed.",
        "Serialized, never corrupt.",
        "so a query cannot change what another client reads",
        "so it cannot change the project",
        "is replayed from the store, never lost",
        "analysis never slows questions",
        "different projects never wait on each other",
        "an agent cannot starve one that sends one",
        "No lost updates",
        "so a Ghidra window can read it",
        "about 7 ms",
        "Open it in the GUI.",
        "as the Ghidra window does",
    ];
    let clean = [
        "There is no GUI. Hydra Engine is headless only.",
        "about 1 to 45 ms by function size (7 ms in the benchmark function)",
    ];
    let scratch = hy_test_harness::testlib::scratch();
    let document = scratch.path().join("doc.md");
    let mut lines: Vec<&str> = planted.to_vec();
    lines.extend(clean);
    std::fs::write(&document, lines.join("\n")).unwrap();
    let found = scan_wording(scratch.path(), &["doc.md"]);
    let flagged: HashSet<usize> = found
        .iter()
        .filter(|item| item.starts_with("doc.md:"))
        .map(|item| item.split(':').nth(1).unwrap().parse().unwrap())
        .collect();
    let expected: HashSet<usize> = (1..=planted.len()).collect();
    assert_eq!(flagged, expected, "{found:?}");
}
