//! `tests/test_query_native.py` ported: `ghidra_query` on `hydralysis.exe` against the Python
//! server it replaced (its answers recorded at b8dd152), on one world: the reply, the refusal,
//! and what the engine was asked.
//!
//! The world is `native_host`'s RunWorld shape: the fake daemon behind a real socket. A call that
//! starts a process fails here.

use std::path::Path;
use std::time::{Duration, Instant};

use hy_test_harness::fakehydra;
use hy_test_harness::nativehost::Host;
use hy_test_harness::pyjson::py_dumps_indent;
use hy_test_harness::recordings::Recording;
use regex::Regex;
use serde_json::{json, Value};

#[path = "query_world.rs"]
mod query_world;
use query_world::{asked, normal, RunWorld};

const ENTRY: &str = "0x140001000";

// Clock, ids and the digest of a temporary path differ between two runs of the same call.
// `protocol`: the fake answers Python in-process and the host on the wire, and only the wire says 3.
const MOVING: [&str; 14] = [
    "query_s",
    "script_s",
    "phases_ms",
    "boot_id",
    "pid",
    "protocol",
    "id",
    "seconds",
    "duration_s",
    "elapsed_s",
    "created_at",
    "updated_at",
    "last_used",
    "started_at",
];

fn scrub(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !MOVING.contains(&key.as_str()))
                .map(|(key, item)| (key.clone(), scrub(item)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(scrub).collect()),
        Value::String(text) => {
            let hexed = Regex::new(r"[0-9a-f]{32}")
                .unwrap()
                .replace_all(text, "<hex>")
                .to_string();
            Value::String(hexed)
        }
        other => other.clone(),
    }
}

/// A reply with what legitimately moves taken out. JSON is compared by value, anything else by
/// its words.
fn same(text: &str, root: &Path) -> String {
    let mut text = normal(text, root);
    text = Regex::new(r"cli@[0-9a-f]{16}")
        .unwrap()
        .replace_all(&text, "cli@<agent>")
        .to_string();
    text = Regex::new(r"[0-9a-f]{16}[^a-z0-9]+w-[0-9a-f]{10}")
        .unwrap()
        .replace_all(&text, "<view>-<copy>")
        .to_string();
    text = Regex::new(r"rusticre:\d+")
        .unwrap()
        .replace_all(&text, "rusticre:<pid>")
        .to_string();
    text = Regex::new(r"cli\.at\.[0-9a-f]{16}\.[0-9a-f]{10}")
        .unwrap()
        .replace_all(&text, "cli.at.<agent>")
        .to_string();
    let moving_kv = Regex::new(r#""(id|query_s|script_s)": ("[0-9a-f]{32}"|[0-9.]+)"#).unwrap();
    text = moving_kv
        .replace_all(&text, |found: &regex::Captures| {
            format!(r#""{}": "<moves>""#, &found[1])
        })
        .to_string();
    match serde_json::from_str::<Value>(&text) {
        Err(_) => text,
        Ok(decoded) => py_dumps_indent(&scrub(&decoded), 1),
    }
}

fn answers() -> Vec<(&'static str, Value)> {
    vec![
        ("status", json!({"action": "status"})),
        (
            "status of the changes",
            json!({"action": "status", "options": {"show": "changes"}}),
        ),
        (
            "status of the queue",
            json!({"action": "status", "options": {"show": "queue"}}),
        ),
        (
            "status of the views",
            json!({"action": "status", "options": {"show": "views"}}),
        ),
        (
            "status of the lineage",
            json!({"action": "status", "options": {"show": "lineage"}}),
        ),
        ("decompile", json!({"address": ENTRY})),
        (
            "decompile by rva",
            json!({"action": "decompile", "address": "rva:0x1000"}),
        ),
        (
            "decompile by va",
            json!({"action": "decompile", "address": format!("va:{ENTRY}")}),
        ),
        (
            "decompile capped",
            json!({"action": "decompile", "address": ENTRY, "options": {"max_characters": 10}}),
        ),
        ("function", json!({"action": "function", "address": ENTRY})),
        ("functions", json!({"action": "functions", "limit": 10})),
        (
            "functions containing",
            json!({"action": "functions", "contains": "fir", "limit": 10}),
        ),
        (
            "functions from a cursor",
            json!({"action": "functions", "cursor": "0x10", "limit": 10}),
        ),
        (
            "xrefs",
            json!({"action": "xrefs", "address": ENTRY, "limit": 5}),
        ),
        ("types", json!({"action": "types", "limit": 5})),
        (
            "type by path",
            json!({"action": "type", "options": {"path": "/a"}}),
        ),
        (
            "variables",
            json!({"action": "variables", "address": ENTRY}),
        ),
        ("dossier", json!({"action": "dossier", "address": ENTRY})),
        ("blocks", json!({"action": "blocks", "address": ENTRY})),
        ("pcode", json!({"action": "pcode", "address": ENTRY})),
        (
            "data",
            json!({"action": "data", "address": ENTRY, "limit": 5}),
        ),
        (
            "scan",
            json!({"action": "scan", "address": ENTRY, "options": {"mnemonic": "cmp"}, "limit": 5}),
        ),
        (
            "scan by a regular expression",
            json!({"action": "scan", "address": ENTRY, "options": {"regex": "^mov"}, "limit": 5}),
        ),
        (
            "scan by what only re reads",
            json!({"action": "scan", "address": ENTRY, "options": {"regex": "(?=mov)m(?!x)"}, "limit": 5}),
        ),
        (
            "vtables",
            json!({"action": "vtables", "address": ENTRY, "limit": 5}),
        ),
        (
            "vcalls",
            json!({"action": "vcalls", "address": ENTRY, "options": {"offset": "0xc0"}, "limit": 5}),
        ),
        (
            "writes",
            json!({"action": "writes", "address": ENTRY, "options": {"offset": "0x8"}, "limit": 5}),
        ),
        ("orphans", json!({"action": "orphans", "limit": 5})),
        (
            "on my view",
            json!({"action": "functions", "view": "alice", "options": {"view": "alice"}}),
        ),
        (
            "as an agent",
            json!({"action": "functions", "options": {"as": "alice"}}),
        ),
        (
            "on the master",
            json!({"action": "functions", "options": {"scope": "master"}}),
        ),
        (
            "following the head",
            json!({"action": "functions", "options": {"view": "alice", "follow": "head"}}),
        ),
        ("stop", json!({"action": "stop"})),
    ]
}

fn refusals() -> Vec<(&'static str, Value)> {
    vec![
        ("no target", json!({"target": ""})),
        (
            "unknown target",
            json!({"target": "nope", "action": "status"}),
        ),
        ("unknown action", json!({"action": "compile"})),
        ("limit under", json!({"action": "functions", "limit": 0})),
        ("limit over", json!({"action": "functions", "limit": 201})),
        (
            "limit not a number",
            json!({"action": "functions", "limit": "x"}),
        ),
        (
            "timeout over",
            json!({"action": "functions", "timeout_s": 301}),
        ),
        ("no address", json!({"action": "decompile"})),
        (
            "a symbol",
            json!({"action": "decompile", "address": "main"}),
        ),
        (
            "a bad cursor",
            json!({"action": "functions", "cursor": "main"}),
        ),
        ("no such name", json!({"address": "name:entry_dispatch"})),
        ("a bad hash", json!({"address": "hash:12"})),
        ("type with nothing", json!({"action": "type"})),
        (
            "status show unknown",
            json!({"action": "status", "options": {"show": "health"}}),
        ),
        (
            "status options unknown",
            json!({"action": "status", "options": {"since": "x", "state": "y", "bogus": 1}}),
        ),
        (
            "options not an object",
            json!({"action": "functions", "options": 3}),
        ),
        (
            "limit twice",
            json!({"action": "decompile", "address": ENTRY, "max_result_mb": 1, "options": {"max_result_mb": 2}}),
        ),
        (
            "address map path",
            json!({"action": "address_map", "options": {"path": 3}}),
        ),
        ("address map missing", json!({"action": "address_map"})),
        (
            "address map relative",
            json!({"action": "address_map", "options": {"path": "map.json"}}),
        ),
        (
            "scan without a filter",
            json!({"action": "scan", "address": ENTRY, "options": {"bogus": 1}}),
        ),
        (
            "a regular expression that does not compile",
            json!({"action": "scan", "address": ENTRY, "options": {"regex": "("}}),
        ),
        (
            "vcalls without an offset",
            json!({"action": "vcalls", "address": ENTRY}),
        ),
        (
            "writes without an offset",
            json!({"action": "writes", "address": ENTRY}),
        ),
        (
            "a reserved view",
            json!({"action": "functions", "options": {"view": "master"}}),
        ),
        (
            "an unsafe view",
            json!({"action": "functions", "options": {"view": "../up"}}),
        ),
        (
            "a view that is not text",
            json!({"action": "functions", "options": {"view": 3}}),
        ),
        (
            "edit of the master",
            json!({"action": "type_edit", "address": ENTRY, "options": {"scope": "master", "kind": "rename", "name": "x"}}),
        ),
        (
            "edit with no kind",
            json!({"action": "type_edit", "address": ENTRY, "options": {"source": "s"}}),
        ),
        (
            "edit with no revision",
            json!({"action": "type_edit", "address": ENTRY, "options": {"source": "cited", "kind": "rename", "name": "x"}}),
        ),
        (
            "edit with an old revision",
            json!({"action": "type_edit", "address": ENTRY, "options": {"source": "cited", "kind": "rename", "name": "x", "expect_revision": 999}}),
        ),
        (
            "revert of nothing",
            json!({"action": "type_edit", "options": {"kind": "revert", "ids": ["nope"], "expect_revision": 0}}),
        ),
        (
            "a regular expression too large",
            json!({"action": "scan", "address": ENTRY, "options": {"regex": "a{99999999999}"}}),
        ),
        (
            "a regular expression re refuses",
            json!({"action": "scan", "address": ENTRY, "options": {"regex": "a**"}}),
        ),
        ("diff with nothing to compare", json!({"action": "diff"})),
        (
            "diff against an unknown target",
            json!({"action": "diff", "options": {"against": "nope"}}),
        ),
        (
            "diff against a bad view",
            json!({"action": "diff", "options": {"against": "owned", "against_view": "-x"}}),
        ),
        (
            "diff with relative checks",
            json!({"action": "diff", "options": {"against": "owned", "checks": "checks.json"}}),
        ),
        (
            "an unhashable kind",
            json!({"action": "type_edit", "address": ENTRY, "options": {"kind": ["x"]}}),
        ),
        (
            "a relative corpus",
            json!({"action": "type_edit", "options": {"kind": "import_types", "source": "s", "corpus": "types.jsonl"}}),
        ),
        (
            "a corpus with a bad category",
            json!({"action": "type_edit", "options": {"kind": "import_types", "source": "s", "corpus": "C:/types.jsonl", "category": "/"}}),
        ),
        (
            "an archive that is not a gdt",
            json!({"action": "type_edit", "options": {"kind": "import_archive", "source": "s", "archive": "C:/types.jsonl"}}),
        ),
        (
            "a batch with a relative file",
            json!({"action": "type_edit", "options": {"kind": "batch", "source": "s", "file": "edits.json"}}),
        ),
        // the catalog names these two kinds; no route of either implementation dispatches them
        (
            "an annotations export bundle",
            json!({"action": "type_edit", "options": {"kind": "export_bundle", "source": "s", "expect_revision": 0}}),
        ),
        (
            "an annotations import bundle",
            json!({"action": "type_edit", "options": {"kind": "import_bundle", "source": "s", "expect_revision": 0}}),
        ),
        // `exporting.start` and `normalized`: nothing is asked of the engine before these
        (
            "export options not an object",
            json!({"action": "export", "options": 3}),
        ),
        (
            "export unknown options",
            json!({"action": "export", "options": {"bogus": 1, "alpha": 2}}),
        ),
        (
            "export mode",
            json!({"action": "export", "options": {"mode": "c"}}),
        ),
        (
            "export limit",
            json!({"action": "export", "options": {"limit": 0}}),
        ),
        (
            "export timeout a boolean",
            json!({"action": "export", "options": {"timeout_s": true}}),
        ),
        (
            "export contains not text",
            json!({"action": "export", "options": {"contains": 3}}),
        ),
        (
            "export view",
            json!({"action": "export", "options": {"view": "../x"}}),
        ),
        (
            "export start a name",
            json!({"action": "export", "options": {"start": "main"}}),
        ),
        (
            "export types by range",
            json!({"action": "export", "options": {"mode": "types", "end": "0x1"}}),
        ),
        (
            "export end before start",
            json!({"action": "export", "options": {"start": "0x2", "end": "0x1"}}),
        ),
        (
            "export regex",
            json!({"action": "export", "options": {"regex": "("}}),
        ),
        (
            "export regex too large",
            json!({"action": "export", "options": {"regex": "a{99999999999}"}}),
        ),
        (
            "export out relative",
            json!({"action": "export", "options": {"out": "x.jsonl"}}),
        ),
        (
            "export resume a bad id",
            json!({"action": "export", "options": {"resume": "nope"}}),
        ),
        (
            "export resume no job",
            json!({"action": "export", "options": {"resume": "export-000000000000"}}),
        ),
        (
            "export of an unknown target",
            json!({"action": "export", "target": "nope"}),
        ),
    ]
}

impl RunWorld {
    fn native_query(host: &mut Host, arguments: &Value) -> (bool, String) {
        let mut call = json!({"target": "owned"});
        if let (Value::Object(target), Value::Object(extra)) = (&mut call, arguments) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let reply = host.call("ghidra_query", Some(call));
        (
            reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            reply["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
        )
    }

    fn query_recording(&self, case: &str) -> Recording {
        let mut recording = Recording::new("test_query_native", case).expect("recording");
        recording
            .relocate("ROOT", self.root.to_string_lossy())
            .expect("relocate");
        recording
    }

    fn compare_queries(&mut self, case: &str, table: &[(&str, Value)]) {
        let mut recording = self.query_recording(case);
        let mut host = self.host().expect("host");
        for (label, arguments) in table {
            let before = fakehydra::daemon().lock().unwrap().calls.len();
            let (native_error, native_text) = Self::native_query(&mut host, arguments);
            let native_calls = self.calls()[before..].to_vec();
            assert!(
                hy_test_harness::processes::children_of(host.pid()).is_empty(),
                "a native ghidra_query started a worker"
            );
            let reference = recording
                .reference(label, false)
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            let tuple = reference.as_tuple().expect("a (error, text, calls) tuple");
            let python_error = tuple[0].as_bool().unwrap();
            let python_text = tuple[1].as_str().unwrap();
            let python_calls: Vec<String> = tuple[2]
                .as_list()
                .unwrap()
                .iter()
                // the recorded server ran its query script; the engine now has the `query` command (DECISIONS.md)
                .map(|c| c.as_str().unwrap().replace("script", "query"))
                .collect();
            assert_eq!(
                (python_error, same(python_text, &self.root)),
                (native_error, same(&native_text, &self.root)),
                "{label}"
            );
            assert_eq!(python_calls, asked(&native_calls), "{label}");
        }
    }
}

macro_rules! world {
    () => {{
        if hy_test_harness::host::exe_path().is_none() {
            eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
            return;
        }
        RunWorld::new().expect("the world builds")
    }};
}

#[test]
fn every_answer_matches_the_python_server() {
    let mut world = world!();
    world.compare_queries(
        "Differential.test_every_answer_matches_the_python_server",
        &answers(),
    );
}

#[test]
fn every_refusal_matches_the_python_server() {
    let mut world = world!();
    world.compare_queries(
        "Differential.test_every_refusal_matches_the_python_server",
        &refusals(),
    );
}

#[test]
fn an_error_of_the_engine_matches() {
    let mut world = world!();
    fakehydra::daemon()
        .lock()
        .unwrap()
        .fail_script
        .insert("functions".to_owned(), 2);
    world.compare_queries(
        "Differential.test_an_error_of_the_engine_matches",
        &[("the script refuses", json!({"action": "functions"}))],
    );
}

#[test]
fn an_edit_and_its_revision_match() {
    // The same edit twice from the same revision: the second is refused the same way on both.
    let world = world!();
    let options = json!({"source": "cited test evidence", "kind": "rename", "name": "Theirs", "view": "bob", "expect_revision": 0});
    let arguments = json!({"action": "type_edit", "address": ENTRY, "options": options});
    let mut host = world.host().expect("host");
    let (error, native) = RunWorld::native_query(&mut host, &arguments);
    assert!(!error, "{native}");
    let again = RunWorld::native_query(&mut host, &arguments);
    assert!(again.0, "{}", again.1);
    assert!(
        hy_test_harness::processes::children_of(host.pid()).is_empty(),
        "a native type_edit started a worker"
    );
    drop(host);
    let mut recording = world.query_recording("Differential.test_an_edit_and_its_revision_match");
    let reference = recording.reference("the edit", false).expect("the edit"); // Python's edit of the view `carol`
    let tuple = reference.as_tuple().expect("tuple");
    assert!(
        !tuple[0].as_bool().unwrap(),
        "{}",
        tuple[1].as_str().unwrap_or("")
    );
    assert_eq!(
        same(tuple[1].as_str().unwrap(), &world.root).replace("carol", "bob"),
        same(&native, &world.root)
    );
}

#[test]
fn the_files_an_edit_or_diff_reads_are_checked_the_same() {
    // A batch file, a type corpus, a type archive and a checks table: each missing, unreadable
    // or malformed.
    let mut world = world!();
    let corpus = world.root.join("types.jsonl");
    let archive = world.root.join("types.gdt");
    let checks = world.root.join("checks.json");
    std::fs::write(&corpus, "{}\n").unwrap();
    std::fs::write(&archive, b"").unwrap();
    std::fs::write(&checks, "[]").unwrap();
    let missing = world.root.join("none.json").to_string_lossy().to_string();

    let edit = |options: Value| {
        let mut merged = json!({"source": "s"});
        if let (Value::Object(target), Value::Object(extra)) = (&mut merged, &options) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        json!({"action": "type_edit", "options": merged})
    };

    let mut calls: Vec<(String, Value)> = vec![(
        "a batch file that is missing".to_owned(),
        edit(json!({"kind": "batch", "file": missing.clone()})),
    )];
    for (label, body) in [
        ("not JSON", &b"[1,"[..]),
        ("not UTF-8", &b"\xff"[..]),
        ("too large", &vec![b' '; 256 * 1024 + 1][..]),
        ("not a list", &b"{}"[..]),
        ("an edit that is not an object", &b"[1]"[..]),
    ] {
        let path = world.root.join(format!("batch-{}.json", calls.len()));
        std::fs::write(&path, body).unwrap();
        calls.push((
            format!("a batch file {label}"),
            edit(json!({"kind": "batch", "file": path.to_string_lossy()})),
        ));
    }
    calls.extend([
        ("a corpus that is missing".to_owned(), edit(json!({"kind": "import_types", "corpus": missing.clone()}))),
        (
            "an archive that is missing".to_owned(),
            edit(json!({"kind": "import_archive", "archive": world.root.join("none.gdt").to_string_lossy()})),
        ),
        (
            "an archive that is empty".to_owned(),
            edit(json!({"kind": "import_archive", "archive": archive.to_string_lossy()})),
        ),
        (
            "checks that are missing".to_owned(),
            json!({"action": "diff", "options": {"against": "owned", "checks": missing}}),
        ),
    ]);
    let refs: Vec<(&str, Value)> = calls
        .iter()
        .map(|(label, args)| (label.as_str(), args.clone()))
        .collect();
    world.compare_queries(
        "Differential.test_the_files_an_edit_or_diff_reads_are_checked_the_same",
        &refs,
    );
}

#[test]
fn an_address_map_imports_and_resolves_the_same() {
    let mut world = world!();
    let source = world.root.join("map.json");
    std::fs::write(
        &source,
        hy_test_harness::pyjson::py_dumps(
            &json!({"sha256": world.digest(), "source": "the cited source",
            "entries": [{"name": "entry_dispatch", "hash": "0xAB", "rva": "0x1000"}]}),
        ),
    )
    .unwrap();
    world.compare_queries(
        "Differential.test_an_address_map_imports_and_resolves_the_same",
        &[
            (
                "import",
                json!({"action": "address_map", "options": {"path": source.to_string_lossy()}}),
            ),
            (
                "import again",
                json!({"action": "address_map", "options": {"path": source.to_string_lossy()}}),
            ),
            ("by name", json!({"address": "name:entry_dispatch"})),
            ("by hash", json!({"address": "hash:0xab"})),
        ],
    );
}

// ---- ExportJob -------------------------------------------------------------------------------------

fn start(_world: &RunWorld, host: &mut Host, options: Value) -> Value {
    let reply = host.call(
        "ghidra_query",
        Some(json!({"target": "owned", "action": "export", "options": options})),
    );
    assert!(
        !reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(hy_test_harness::processes::children_of(host.pid())
        .iter()
        .all(|name| name.to_lowercase() == "hydralysis.exe"));
    serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn wait_done(host: &mut Host, job_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let reply = host.call("job", Some(json!({"action": "status", "id": job_id})));
        let record: Value =
            serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap();
        if !matches!(
            record["state"].as_str().unwrap_or(""),
            "queued" | "running" | "cancelling"
        ) || Instant::now() > deadline
        {
            return record;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn an_export_runs_in_the_executable_and_writes_every_row() {
    let world = world!();
    let mut host = world.host().expect("host");
    for mode in ["functions", "decompile"] {
        let started = start(&world, &mut host, json!({"mode": mode}));
        assert!(started["owner_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()));
        assert_eq!(
            (
                started["id"].as_str().unwrap()[..7].to_owned(),
                started["stage"].as_str().unwrap()
            ),
            ("export-".to_owned(), "starting")
        );
        let record = wait_done(&mut host, started["id"].as_str().unwrap());
        assert_eq!(
            (
                record["state"].as_str().unwrap(),
                record["complete"].as_bool().unwrap(),
                record["parity"]["ok"].as_bool().unwrap()
            ),
            ("done", true, true),
            "{record}"
        );
        let path = Path::new(world.settings["root"].as_str().unwrap())
            .join("exports")
            .join(started["id"].as_str().unwrap())
            .join("job.json");
        let full: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let rows: Vec<Value> = std::fs::read_to_string(full["output_path"].as_str().unwrap())
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            (
                record["completed"].as_u64().unwrap() as usize,
                record["parity"]["expected"].as_u64().unwrap() as usize
            ),
            (rows.len(), rows.len())
        );
        assert!(
            !rows.is_empty()
                && rows
                    .iter()
                    .all(|row| row["state"] == json!("done") && row["mode"] == json!(mode)),
            "{}",
            rows.len()
        );
        let again = start(&world, &mut host, json!({"mode": mode}));
        assert_eq!(
            (again["id"].clone(), again.get("reused").cloned()),
            (started["id"].clone(), Some(json!(true)))
        );
        let resumed = start(&world, &mut host, json!({"resume": started["id"]}));
        assert_eq!(
            (resumed["id"].clone(), resumed.get("reused").cloned()),
            (started["id"].clone(), Some(json!(true)))
        );
    }
}

#[test]
fn a_resume_right_after_the_last_record_waits_for_the_ending_worker() {
    // The worker writes `done` and then closes its link and releases its run lock: a resume in
    // between is not refused as "already running". The test fault holds the worker at that point
    // until the resume is waiting.
    let world = world!();
    let pause = Path::new(world.settings["root"].as_str().unwrap()).join("pause-after-last-record");
    std::fs::create_dir_all(&pause).unwrap();
    let mut env = world.environment();
    env.push(("HYDRALYSIS_TEST_MODE".to_owned(), "1".to_owned()));
    env.push((
        "HYDRALYSIS_TEST_FAULT".to_owned(),
        format!("export.after_last_record:pause:{}", pause.to_string_lossy()),
    ));
    env.push(("HYDRALYSIS_WORKER_IDLE_S".to_owned(), "60".to_owned()));
    let mut host = Host::new(&env).expect("host");
    let started = start(&world, &mut host, json!({"mode": "functions"}));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !pause.join("reached").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        pause.join("reached").exists(),
        "the worker did not reach the point after its last record"
    );
    let record = wait_done(&mut host, started["id"].as_str().unwrap());
    assert_eq!(
        (
            record["state"].as_str().unwrap(),
            record["complete"].as_bool().unwrap()
        ),
        ("done", true),
        "{record}"
    );
    assert!(
        !pause.join("go").exists(),
        "the worker is still held there, with its run lock"
    );
    let pause_path = pause.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        std::fs::write(pause_path.join("go"), b"").unwrap();
    });
    let begun = Instant::now();
    let resumed = start(&world, &mut host, json!({"resume": started["id"]}));
    assert!(
        begun.elapsed().as_secs_f64() >= 0.9,
        "the resume did not meet the held lock"
    );
    assert_eq!(
        (
            resumed["id"].clone(),
            resumed.get("reused").cloned(),
            resumed["state"].clone()
        ),
        (started["id"].clone(), Some(json!(true)), json!("done")),
        "{resumed}"
    );
}

#[test]
fn a_resume_that_changes_the_recorded_limit_is_refused() {
    let world = world!();
    let mut host = world.host().expect("host");
    // The world has one function an export selects (the other is internal): a limit of 1 reaches
    // its end, so it is complete.
    let started = start(&world, &mut host, json!({"mode": "functions", "limit": 1}));
    let record = wait_done(&mut host, started["id"].as_str().unwrap());
    assert_eq!(
        (
            record["state"].as_str().unwrap(),
            record["completed"].as_u64().unwrap(),
            record["complete"].as_bool().unwrap(),
            record["limited"].as_bool().unwrap()
        ),
        ("done", 1, true, false),
        "{record}"
    );
    let reply = host.call(
        "ghidra_query",
        Some(json!({"target": "owned", "action": "export", "options": {"resume": started["id"], "limit": 2}})),
    );
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(
        reply["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("resume cannot change the recorded export mode, filter, limit or timeout"),
        "{reply}"
    );
}

// ---- StartsNoPython ------------------------------------------------------------------------------

#[test]
fn a_session_of_queries_starts_no_process_and_is_the_only_client() {
    let world = world!();
    let mut host = world.host().expect("host");
    world.wire.clear_commands();
    for (label, arguments) in answers().into_iter().chain(refusals()) {
        let mut call = json!({"target": "owned"});
        if let (Value::Object(target), Value::Object(extra)) = (&mut call, &arguments) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        host.call("ghidra_query", Some(call));
        assert!(
            hy_test_harness::processes::children_of(host.pid()).is_empty(),
            "{label}"
        );
    }
    let commands = world.wire.commands();
    assert!(commands.iter().any(|(_, command)| command == "query"));
    let clients: std::collections::HashSet<String> =
        commands.iter().map(|(client, _)| client.clone()).collect();
    assert_eq!(
        clients,
        std::collections::HashSet::from([format!("rusticre:{}", host.pid())])
    );
}

#[test]
fn with_no_daemon_the_launcher_refuses_and_no_worker_starts() {
    let world = world!();
    world.wire.close();
    let mut host = world.host().expect("host");
    let reply = host.call(
        "ghidra_query",
        Some(json!({"target": "owned", "action": "functions"})),
    );
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(hy_test_harness::processes::children_of(host.pid()).is_empty());
}
