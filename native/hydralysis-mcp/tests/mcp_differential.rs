//! `tests/test_mcp_differential.py` ported byte-identically: the same JSON-RPC lines to
//! `hydralysis.exe mcp`, replies compared against Python's frozen recorded answers with the
//! documented normalisation. Case tables are the mechanically transcribed oracle of the Python
//! case constructors run against the sentinel root `/SR`, substituted at runtime.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What `tests/recordings.py` sets into the process environment at import when the run has none:
/// the recordings were made with a stock-Ghidra variable set and `backend inspect` answers list it
/// as ignored, so a replay must see what they saw. Mutates this test process exactly as the import
/// did, so `Workspace::environment` inherits it wherever it builds. Lives here rather than in the
/// harness crate because the no-stock-Ghidra source guard scans every rust crate's src for the name.
fn witness_process_environment() {
    if std::env::var_os("GHIDRA_INSTALL_DIR").is_none_or(|value| value.is_empty()) {
        std::env::set_var(
            "GHIDRA_INSTALL_DIR",
            r"C:\stock-ghidra-the-recordings-saw-set",
        );
    }
}
use hy_test_harness::host::{request_line, Pipe, INITIALIZE};
use hy_test_harness::oracle::substitute_value;
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::workspace::Workspace;
use serde_json::{json, Value};
use sha2::Digest;

fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

// The server's process id in a claim's author, and the creation time of a claim. Python's bytes
// regexes are ASCII-only, so these use [0-9] rather than \d.
fn normalise(raw: &[u8]) -> Vec<u8> {
    let pid = regex::bytes::Regex::new(r"rusticre:[0-9]+").unwrap();
    let time = regex::bytes::Regex::new(r"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:\.[0-9]+)?(?:Z|\+00:00)").unwrap();
    let raw = pid.replace_all(raw, b"rusticre:<PID>".as_slice());
    time.replace_all(&raw, b"<TIME>".as_slice()).into_owned()
}

const SYSTEM_IMAGES: [&str; 7] = [
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "notepad.exe",
    "cmd.exe",
    "shell32.dll",
    "d3d11.dll",
];

fn system_dir() -> PathBuf {
    std::env::var("SystemRoot")
        .map_or_else(|_| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("System32")
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn system_images() -> BTreeMap<String, String> {
    let system = system_dir();
    let mut images = BTreeMap::new();
    for name in SYSTEM_IMAGES {
        let path = system.join(name);
        if path.is_file() {
            let digest = sha2::Sha256::digest(std::fs::read(&path).unwrap());
            images.insert(name.to_owned(), hex_lower(&digest));
        }
    }
    images
}

fn changed_images(recorded: &BTreeMap<String, String>) -> Vec<String> {
    let now = system_images();
    recorded
        .iter()
        .filter(|(name, digest)| now.get(*name) != Some(*digest))
        .map(|(name, _)| name.clone())
        .collect()
}

/// (label, tool, arguments) rows of a case table, with the sentinel root substituted. Python's
/// `None` arguments — which `requests_of` sends as an omitted key — are null in the table.
fn cases(table: &str, root: &Path) -> Vec<(String, String, Option<Value>)> {
    let mut data: Value =
        serde_json::from_str(include_str!("mcp_cases.json")).expect("case tables parse");
    substitute_value(&mut data, root);
    let mut rows = Vec::new();
    for row in data[table].as_array().expect("table is a list") {
        let label = row[0].as_str().expect("label").to_owned();
        let tool = row[1].as_str().expect("tool").to_owned();
        let arguments = if row[2].is_null() {
            None
        } else {
            Some(row[2].clone())
        };
        rows.push((label, tool, arguments));
    }
    if table == "native_cases" {
        // Python generates these thirteen rows in `native_cases` when System32\\kernel32.dll exists — after the
        // re-only fingerprint row, before the help topics. The oracle table was transcribed where no kernel32
        // exists, so the generation is ported rather than the rows: the exe path is the machine's own.
        let system = system_dir().join("kernel32.dll");
        if system.is_file() {
            let exe = system.to_string_lossy().to_string();
            let mut extra: Vec<(String, String, Option<Value>)> = Vec::new();
            for tool in [
                "disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes",
            ] {
                let mut arguments = json!({"exe": exe, "address": "name:Sleep"});
                if tool == "disasm" {
                    arguments["count"] = json!(3);
                }
                extra.push((
                    format!("{tool} name:Sleep"),
                    tool.to_owned(),
                    Some(arguments),
                ));
            }
            extra.push((
                "spaced name".to_owned(),
                "bytes".to_owned(),
                Some(json!({"exe": exe, "address": "  name:Sleep  ", "size": 4})),
            ));
            extra.push((
                "prologue name, single".to_owned(),
                "prologue".to_owned(),
                Some(json!({"exe": exe, "address": "name:Sleep", "expect": "48"})),
            ));
            extra.push(("prologue name, checks".to_owned(), "prologue".to_owned(), Some(json!({"exe": exe, "checks": [{"name": "a", "address": "name:Sleep", "expect": "48"}]}))));
            extra.push(("kernel32 exports page".to_owned(), "fingerprint".to_owned(), Some(json!({"exe": exe, "detail": "exports", "limit": 5, "cursor": 5, "pattern": "^create"}))));
            extra.push((
                "kernel32 functions page".to_owned(),
                "fingerprint".to_owned(),
                Some(json!({"exe": exe, "detail": "functions", "limit": 5, "cursor": 5})),
            ));
            extra.push(("kernel32 strings".to_owned(), "strings".to_owned(), Some(json!({"exe": exe, "pattern": "Kernel", "limit": 3, "cursor": 1, "min_length": 8}))));
            let at = rows
                .iter()
                .position(|(label, _, _)| label == "fingerprint exports re-only pattern")
                .expect("the fingerprint re-only row anchors the kernel32 rows")
                + 1;
            rows.splice(at..at, extra);
        }
    }
    rows
}

const ENVELOPES: &[(&str, &[u8])] = &[
    ("parse error", b"{nope\n".as_slice()),
    ("parse error, empty string key", b"{\"a\" 1}\n".as_slice()),
    ("parse error, comma", b"{\"a\":1 \"b\":2}\n".as_slice()),
    ("parse error, trailing comma", b"{\"a\":1,}\n".as_slice()),
    ("parse error, array comma", b"[1 2]\n".as_slice()),
    ("parse error, array trailing comma", b"[1,]\n".as_slice()),
    ("parse error, extra data", b"{} {}\n".as_slice()),
    ("parse error, value", b"{\"a\":}\n".as_slice()),
    ("parse error, literal", b"nul\n".as_slice()),
    ("parse error, minus", b"-\n".as_slice()),
    ("parse error, number tail", b"01\n".as_slice()),
    ("parse error, string", b"\"abc\n".as_slice()),
    ("parse error, control", b"\"a\x09b\"\n".as_slice()),
    ("parse error, escape", b"\"\\q\"\n".as_slice()),
    ("parse error, short unicode", b"\"\\u12\"\n".as_slice()),
    ("parse error, bad unicode", b"\"\\u12zz  \"\n".as_slice()),
    ("parse error, bad low surrogate", b"\"\\ud800\\uzzzz    \"\n".as_slice()),
    ("parse error, utf-8 start", b"\xff\n".as_slice()),
    ("parse error, utf-8 continuation", b"\"\xe2(\"\n".as_slice()),
    ("parse error, utf-8 end", b"\"\xe2\x82\n".as_slice()),
    ("parse error, non-ascii position", b"{\"\xc3\xa9\":}\n".as_slice()),
    ("parse error, bom", b"\xef\xbb\xbf{}\n".as_slice()),
    ("null request", b"null\n".as_slice()),
    ("number request", b"3\n".as_slice()),
    ("not an object", b"[1]\n".as_slice()),
    ("no method", b"{\"jsonrpc\":\"2.0\",\"id\":1}\n".as_slice()),
    ("method not a string", b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":3}\n".as_slice()),
    ("params not an object", b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":3}\n".as_slice()),
    ("unknown method", b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"nope\"}\n".as_slice()),
    ("ping", b"{\"jsonrpc\":\"2.0\",\"id\":\"p\",\"method\":\"ping\"}\n".as_slice()),
    ("tools/list", b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n".as_slice()),
    ("resources/list", b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\"}\n".as_slice()),
    ("templates", b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/templates/list\"}\n".as_slice()),
    ("prompts/list", b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"prompts/list\"}\n".as_slice()),
    ("unknown tool", b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"}}\n".as_slice()),
    ("no tool name", b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{}}\n".as_slice()),
    ("tool name number", b"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":3}}\n".as_slice()),
    ("tool name list", b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":[\"a\",1,null,true]}}\n".as_slice()),
    ("tool name object", b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":{\"a\":1.5}}}\n".as_slice()),
];

fn run(server: &mut Pipe, requests: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for raw in requests {
        match server.ask(raw, Duration::from_secs(120)) {
            Ok(Some(reply)) => replies.push(normalise(&reply)),
            Ok(None) => replies.push(b"<closed>".to_vec()),
            Err(error) => panic!("the server did not answer: {error}"),
        }
    }
    replies
}

fn requests_of(cases: &[(String, String, Option<Value>)], start: i64) -> Vec<Vec<u8>> {
    cases
        .iter()
        .enumerate()
        .map(|(index, (_, tool, arguments))| {
            request_line(
                start + index as i64,
                tool,
                arguments.as_ref(),
                arguments.is_none(),
            )
        })
        .collect()
}

fn as_bytes_list(value: &RecordedValue) -> Vec<Vec<u8>> {
    value
        .as_list()
        .expect("replies is a list")
        .iter()
        .map(|item| item.as_bytes().expect("a reply is bytes").to_vec())
        .collect()
}

fn dict_get<'a>(value: &'a RecordedValue, key: &str) -> &'a RecordedValue {
    value
        .get(key)
        .unwrap_or_else(|| panic!("the replies record holds {key}"))
}

struct Differential {
    temp: PathBuf,
    root: PathBuf,
    workspace: Workspace,
}

impl Differential {
    fn new(tag: &str) -> Self {
        let temp =
            std::env::temp_dir().join(format!("hydralysis-mcp-diff-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let root = temp.join("w");
        let workspace = Workspace::new(root.clone());
        Self {
            temp,
            root,
            workspace,
        }
    }

    fn recording(&self, case: &str) -> Recording {
        let mut recording = Recording::new("test_mcp_differential", case).expect("recording");
        recording
            .relocate("FOLDER", self.temp.to_string_lossy().into_owned())
            .expect("relocate");
        recording
    }

    /// Python's replies (recorded), then the executable's. A request on a system image that changed
    /// since the recording is left out of both, by name.
    fn both(&self, case: &str, requests: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut recording = self.recording(case);
        let recorded = recording.reference("replies", false).expect("replies");
        let expected = as_bytes_list(dict_get(&recorded, "replies"));
        let mut images = BTreeMap::new();
        for (key, value) in dict_get(&recorded, "system_images")
            .as_dict()
            .expect("system images")
        {
            images.insert(
                key.as_str().expect("image name").to_owned(),
                value.as_str().expect("image digest").to_owned(),
            );
        }
        self.workspace.rebuild();
        let env = self.workspace.environment();
        let mut server =
            Pipe::spawn(&binary(), &["mcp"], Some(&env), &self.root).expect("the server starts");
        let actual = run(&mut server, requests);
        server.close();
        let changed = changed_images(&images);
        if changed.is_empty() {
            return (expected, actual);
        }
        let left_out: Vec<usize> = requests
            .iter()
            .enumerate()
            .filter(|(_, raw)| {
                changed.iter().any(|name| {
                    raw.windows(name.len())
                        .any(|window| window == name.as_bytes())
                })
            })
            .map(|(index, _)| index)
            .collect();
        eprintln!(
            "{} requests on changed system images {:?} are not compared",
            left_out.len(),
            changed
        );
        let mask = |replies: &[Vec<u8>]| {
            replies
                .iter()
                .enumerate()
                .map(|(index, reply)| {
                    if left_out.contains(&index) {
                        b"<changed system image>".to_vec()
                    } else {
                        reply.clone()
                    }
                })
                .collect()
        };
        (mask(&expected), mask(&actual))
    }
}

impl Drop for Differential {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}

fn compare(labels: &[String], expected: &[Vec<u8>], actual: &[Vec<u8>]) {
    let mismatches: Vec<_> = labels
        .iter()
        .zip(expected.iter())
        .zip(actual.iter())
        .filter(|((_, left), right)| left != right)
        .map(|((label, left), right)| (label.clone(), left.clone(), right.clone()))
        .collect();
    if !mismatches.is_empty() {
        let report = mismatches
            .iter()
            .take(25)
            .map(|(label, left, right)| {
                let clip = |bytes: &[u8]| {
                    let end = bytes.len().min(1200);
                    String::from_utf8_lossy(&bytes[..end]).into_owned()
                };
                format!(
                    "{label}\n  python: {}\n  native: {}",
                    clip(left),
                    clip(right)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        panic!(
            "{} of {} differ\n{}",
            mismatches.len(),
            labels.len(),
            report
        );
    }
}

fn skip() -> bool {
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return true;
    }
    false
}

#[test]
fn initialize_and_envelopes_byte_identical() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("envelopes");
    let mut requests = vec![INITIALIZE.to_vec()];
    requests.extend(ENVELOPES.iter().map(|(_, raw)| raw.to_vec()));
    let mut labels = vec!["initialize".to_owned()];
    labels.extend(ENVELOPES.iter().map(|(label, _)| label.to_string()));
    let (expected, actual) = fixture.both("Differential.test_initialize_and_envelopes", &requests);
    compare(&labels, &expected, &actual);
}

#[test]
fn native_tools_with_no_python_at_all_byte_identical() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("tools");
    let table = cases("native_cases", &fixture.root);
    let mut requests = vec![INITIALIZE.to_vec()];
    requests.extend(requests_of(&table, 100));
    let mut labels = vec!["initialize".to_owned()];
    labels.extend(table.iter().map(|(label, _, _)| label.clone()));
    let (expected, actual) = fixture.both(
        "Differential.test_native_tools_with_no_python_at_all",
        &requests,
    );
    compare(&labels, &expected, &actual);
}

#[test]
fn address_maps_with_no_engine_byte_identical() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("maps");
    let plain = fixture
        .root
        .join("plain.exe")
        .to_string_lossy()
        .into_owned();
    let address = |selector: &str, size: Option<i64>| {
        let mut arguments = json!({"exe": plain, "address": selector});
        if let Some(size) = size {
            arguments["size"] = json!(size);
        }
        arguments
    };
    let unmapped = [
        ("hash, no map", address("hash:0x12", None)),
        ("name alone", address("name:", None)),
        ("hash alone", address("hash:", None)),
        ("hash not hex", address("hash:12", None)),
        ("name, no map", address("name:nope", None)),
    ];
    let mapped = [
        ("mapped name", address("name:Mapped", Some(8))),
        ("mapped hash", address("hash:0x00AB", Some(8))),
        ("spaced", address("  name:Mapped ", Some(8))),
        ("two maps agree", address("name:Both", Some(8))),
        ("a conflict", address("name:Clash", Some(8))),
        ("not in the maps", address("name:nope", Some(8))),
        ("hash not in the maps", address("hash:0xdead", Some(8))),
    ];
    let all: Vec<_> = unmapped.into_iter().chain(mapped).collect();
    let mut requests = vec![INITIALIZE.to_vec()];
    for (n, (_, arguments)) in all.iter().enumerate() {
        requests.push(request_line(
            100 + n as i64,
            "bytes",
            Some(arguments),
            false,
        ));
    }
    let mut labels = vec!["initialize".to_owned()];
    labels.extend(all.iter().map(|(label, _)| label.to_string()));
    let mut recording = fixture.recording("Differential.test_address_maps_with_no_engine");
    let reference = recording.reference("replies", false).expect("replies");
    let expected = as_bytes_list(&reference);
    fixture.workspace.rebuild();
    // the two maps Python's address_maps.import_map wrote, with their recorded bytes
    recording
        .tree(
            "maps",
            &fixture.root.join("data").join("address-maps"),
            true,
        )
        .expect("the maps are written");
    let env = fixture.workspace.environment();
    let mut server =
        Pipe::spawn(&binary(), &["mcp"], Some(&env), &fixture.root).expect("the server starts");
    let actual = run(&mut server, &requests);
    server.close();
    compare(&labels, &expected, &actual);
}

// `DIFFERS_HERE`: the corners where native differs on purpose, each with whether it is an error and
// the start of its text.
fn differs_here() -> BTreeMap<&'static str, (bool, &'static str)> {
    BTreeMap::from([
        ("unsorted fingerprint", (false, "# exe unsorted.exe ")),
        ("nullsection fingerprint", (false, "# exe nullsection.exe ")),
        ("nullsection imports", (false, "# exe nullsection.exe ")),
        ("nullsection disasm", (false, "# exe nullsection.exe ")),
    ])
}

#[test]
fn the_former_worker_corners_with_no_python_byte_identical() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("corners");
    let table = cases("corner_cases", &fixture.root);
    let mut requests = vec![INITIALIZE.to_vec()];
    requests.extend(requests_of(&table, 100));
    let mut labels = vec!["initialize".to_owned()];
    labels.extend(table.iter().map(|(label, _, _)| label.clone()));
    let (expected, actual) = fixture.both(
        "Differential.test_the_former_worker_corners_with_no_python",
        &requests,
    );
    let differs = differs_here();
    let kept: Vec<usize> = labels
        .iter()
        .enumerate()
        .filter(|(_, label)| !differs.contains_key(label.as_str()))
        .map(|(index, _)| index)
        .collect();
    compare(
        &kept
            .iter()
            .map(|index| labels[*index].clone())
            .collect::<Vec<_>>(),
        &kept
            .iter()
            .map(|index| expected[*index].clone())
            .collect::<Vec<_>>(),
        &kept
            .iter()
            .map(|index| actual[*index].clone())
            .collect::<Vec<_>>(),
    );
    for (label, reply) in labels.iter().zip(actual.iter()) {
        if let Some((error, start)) = differs.get(label.as_str()) {
            let parsed: Value = serde_json::from_slice(reply).expect("the corner answer parses");
            let result = &parsed["result"];
            assert_eq!(
                &result["isError"].as_bool().expect("isError"),
                error,
                "{result}"
            );
            let text = result["content"][0]["text"].as_str().expect("text");
            assert!(text.starts_with(start), "{}", &text[..text.len().min(400)]);
        }
    }
    let label_set: std::collections::BTreeSet<&str> = labels.iter().map(String::as_str).collect();
    assert!(
        differs.keys().all(|label| label_set.contains(label)),
        "a differing corner no longer in the list"
    );
}

fn all_tools() -> Vec<String> {
    let catalog: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/catalog.json"))
            .expect("catalog.json"),
    )
    .expect("catalog parses");
    let mut names: Vec<String> = catalog["tool_names"]
        .as_array()
        .expect("tool_names")
        .iter()
        .map(|name| name.as_str().expect("name").to_owned())
        .filter(|name| name != "ida")
        .collect();
    names.sort();
    names
}

#[test]
fn every_tool_refuses_arguments_that_are_not_an_object_and_bad_bounds() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("bounds");
    let mut requests = vec![INITIALIZE.to_vec()];
    let mut labels = vec!["initialize".to_owned()];
    for tool in all_tools() {
        for (label, arguments) in [
            ("list", json!([1])),
            ("text", json!("x")),
            ("false", json!(false)),
            ("zero", json!(0)),
            ("limit", json!({"limit": 0})),
            ("count", json!({"count": 201})),
            ("size", json!({"size": true})),
            ("limit text", json!({"limit": "abc"})),
            ("limit null", json!({"limit": Value::Null})),
        ] {
            labels.push(format!("{tool} {label}"));
            requests.push(request_line(
                requests.len() as i64 + 100,
                &tool,
                Some(&arguments),
                false,
            ));
        }
    }
    let (expected, actual) = fixture.both(
        "Differential.test_every_tool_refuses_arguments_that_are_not_an_object_and_bad_bounds",
        &requests,
    );
    compare(&labels, &expected, &actual);
}

#[test]
fn system_images_byte_identical() {
    witness_process_environment();
    if skip() {
        return;
    }
    let fixture = Differential::new("images");
    let system = system_dir();
    let mut requests: Vec<Vec<u8>> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    for name in SYSTEM_IMAGES {
        let exe = system.join(name);
        if !exe.is_file() {
            continue;
        }
        for (tool, arguments) in [
            ("fingerprint", json!({})),
            ("fingerprint", json!({"detail": "sections"})),
            ("fingerprint", json!({"detail": "exports"})),
            ("imports", json!({"limit": 200})),
            ("strings", json!({"pattern": "Windows", "limit": 20})),
            ("sigscan", json!({"pattern": "48 89 5C 24", "limit": 20})),
            ("disasm", json!({"address": "rva:0x1000", "count": 40})),
            ("function", json!({"address": "rva:0x1000"})),
            ("inspect", json!({"address": "rva:0x1000"})),
            ("bytes", json!({"address": "rva:0x1000", "size": 64})),
        ] {
            labels.push(format!("{name} {tool} {arguments}"));
            let mut full = json!({"exe": exe.to_string_lossy()});
            if let (Value::Object(target), Value::Object(source)) = (&mut full, &arguments) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
            }
            requests.push(request_line(
                requests.len() as i64 + 100,
                tool,
                Some(&full),
                false,
            ));
        }
    }
    let (expected, actual) = fixture.both("Differential.test_system_images", &requests);
    compare(&labels, &expected, &actual);
}

/// Every native case and every corner a Python worker used to answer: none starts a child process.
#[test]
fn no_call_starts_a_process() {
    witness_process_environment();
    if skip() {
        return;
    }
    let temp = std::env::temp_dir().join(format!("hydralysis-mcp-nopy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();
    let root = temp.join("w");
    let workspace = Workspace::new(root.clone());
    let env = workspace.environment();
    let mut server =
        Pipe::spawn(&binary(), &["mcp"], Some(&env), &root).expect("the server starts");
    let ask = |server: &mut Pipe, raw: &[u8]| -> Vec<u8> {
        match server.ask(raw, Duration::from_secs(120)) {
            Ok(Some(reply)) => reply,
            Ok(None) => panic!("the server closed its stdout"),
            Err(error) => panic!("the server did not answer: {error}"),
        }
    };
    let first = ask(&mut server, INITIALIZE);
    assert!(
        first.windows(8).any(|window| window == b"\"result\""),
        "{}",
        String::from_utf8_lossy(&first)
    );
    let second = ask(
        &mut server,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
    );
    assert!(
        second.windows(7).any(|window| window == b"\"tools\""),
        "{}",
        String::from_utf8_lossy(&second)
    );
    assert!(hy_test_harness::processes::children_of(server.pid()).is_empty());
    let mut table = cases("native_cases", &root);
    let cut = table.len() - 120;
    let mut tail: Vec<(String, String, Option<Value>)> = table.split_off(cut);
    tail.extend(cases("corner_cases", &root));
    for (index, (_, tool, arguments)) in tail.iter().enumerate() {
        let line = request_line(
            index as i64 + 10,
            tool,
            arguments.as_ref(),
            arguments.is_none(),
        );
        ask(&mut server, &line);
        assert!(
            hy_test_harness::processes::children_of(server.pid()).is_empty(),
            "{tool} started a child process"
        );
    }
    // A regular expression only Python's `re` read is native too (`hy_query::pyre`).
    let answered = ask(
        &mut server,
        &request_line(
            9000,
            "strings",
            Some(&json!({"exe": root.join("plain.exe").to_string_lossy(), "pattern": "(?i)hello"})),
            false,
        ),
    );
    assert!(answered.windows(8).any(|window| window == b"\"result\""));
    assert!(hy_test_harness::processes::children_of(server.pid()).is_empty());
    server.close();
    let _ = std::fs::remove_dir_all(&temp);
}
