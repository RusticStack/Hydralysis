//! Port of `tests/test_tool_mapping.py`: the tool-mapping page, the surface counts and the numbers the documents quote
//! (Z13b), as plain functions of text — plus the planted-violation checks that show each one can fail.

use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("the repository root")
}

fn catalog() -> Value {
    serde_json::from_str(
        &fs::read_to_string(repository().join("rust/crates/hydralysis-mcp/catalog.json"))
            .expect("catalog"),
    )
    .expect("catalog JSON")
}

fn tool_table() -> Value {
    catalog()["tools"].clone()
}

fn tool_names() -> Vec<String> {
    catalog()["tool_names"]
        .as_array()
        .expect("tool_names")
        .iter()
        .map(|name| name.as_str().unwrap().to_string())
        .collect()
}

fn read(rel: &str) -> String {
    fs::read_to_string(repository().join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}", rel = rel, e = e))
}

const DOCUMENTS: [&str; 4] = [
    "README.md",
    "docs/reference.md",
    "THIRD_PARTY.md",
    "docs/tool-mapping.md",
];
const THIRD_PARTY_HEADING: &str = "## Owner-reported third-party figures";

/// `json.dumps` of a value with the Python defaults: `, ` and `: ` separators, ensure_ascii, insertion order.
fn py_dumps(value: &Value) -> String {
    dump(value, ", ", ": ", false)
}

/// `json.dumps` canonical: compact separators, sorted keys, ensure_ascii — the form the catalog hash covers.
fn canonical_dumps(value: &Value) -> String {
    dump(value, ",", ":", true)
}

/// Python's json.dumps for the value kinds the catalog holds: objects, arrays, strings, integers, booleans.
/// ensure_ascii always applies: control characters use the short escapes, everything non-ASCII is \uXXXX
/// (non-BMP as a surrogate pair), exactly as CPython emits them.
fn dump(value: &Value, comma: &str, colon: &str, sort_keys: bool) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if sort_keys {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let inner: Vec<String> = entries
                .iter()
                .map(|(key, item)| {
                    format!(
                        "{}{}{}",
                        dump_string(key),
                        colon,
                        dump(item, comma, colon, sort_keys)
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(comma))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items
                .iter()
                .map(|item| dump(item, comma, colon, sort_keys))
                .collect();
            format!("[{}]", inner.join(comma))
        }
        Value::String(text) => dump_string(text),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => {
            if *flag {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Null => "null".to_string(),
    }
}

fn dump_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 || (ch as u32) == 0x7f => {
                out.push_str(&format!("\\u{:04x}", ch as u32))
            }
            ch if (ch as u32) < 0x7f => out.push(ch),
            ch => {
                let mut encoded = [0u16; 2];
                for unit in ch.encode_utf16(&mut encoded) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
    out
}

fn run_surfaces(arguments: &[String]) -> i32 {
    let output = Command::new("cargo")
        .arg("xtask")
        .arg("surfaces")
        .args(arguments)
        .current_dir(repository())
        .output()
        .expect("cargo xtask surfaces runs");
    output.status.code().unwrap_or(-1)
}

/// `section`: the body of the section whose heading line starts with HEADING, up to the next '## '.
fn section(text: &str, heading: &str) -> String {
    let mut body: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("## ") {
            if inside {
                break;
            }
            inside = line.starts_with(heading);
            continue;
        }
        if inside {
            body.push(line);
        }
    }
    body.join("\n")
}

/// The tool names in the first column of the '## Hydralysis tools' table, in order.
fn table_tool_names(text: &str) -> Vec<String> {
    let ticked = Regex::new(r"`([a-z_]+)`").expect("ticked");
    let mut names = Vec::new();
    for line in section(text, "## Hydralysis tools").lines() {
        if line.starts_with('|') && !line.starts_with("| Tool") && !line.starts_with("| ---") {
            let first = line.split('|').nth(1).unwrap_or("");
            names.extend(
                ticked
                    .captures_iter(first)
                    .map(|found| found[1].to_string()),
            );
        }
    }
    names
}

fn heading_count(text: &str) -> usize {
    let heading = Regex::new(r"(?m)^## Hydralysis tools \((\d+)\)").expect("heading");
    let found = heading
        .captures(text)
        .expect("no '## Hydralysis tools (N)' heading");
    found[1].parse().expect("a count")
}

fn to_verify_rows(text: &str) -> Vec<&str> {
    let verify = Regex::new(r"(?i)to verify").expect("verify");
    text.lines().filter(|line| verify.is_match(line)).collect()
}

fn check_completeness(status: &str, text: &str) -> Vec<String> {
    let rows = to_verify_rows(text);
    if status == "complete" && !rows.is_empty() {
        return vec![format!(
            "declared complete but {} line(s) still say 'to verify'",
            rows.len()
        )];
    }
    if status == "skeleton" && rows.is_empty() {
        return vec![
            "declared a skeleton but no line says 'to verify': declare it complete".to_string(),
        ];
    }
    if status != "skeleton" && status != "complete" {
        return vec![format!("unknown status {status:?}")];
    }
    Vec::new()
}

/// Every sentence that gives the size of Hydralysis' own catalog names the live count.
fn check_tool_counts(text: &str, live: usize) -> Vec<String> {
    let own = Regex::new(r"(?:registers|catalog has|[Tt]he) (\d+) tools|(\d+) tools in about")
        .expect("own");
    let mut problems = Vec::new();
    for (number, line) in text.lines().enumerate() {
        for found in own.captures_iter(line) {
            let value: usize = found
                .get(1)
                .or_else(|| found.get(2))
                .map(|group| group.as_str().parse().expect("a number"))
                .expect("one alternative");
            if value != live {
                problems.push(format!(
                    "line {}: {} tools, the catalog has {}",
                    number + 1,
                    value,
                    live
                ));
            }
        }
    }
    problems
}

/// Python's `" ".join(text.split())`: whitespace runs collapse to single spaces, ends trimmed.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<&str>>().join(" ")
}

fn check_cap_documented(reference: &str, floor: i64, cap: i64) -> Vec<String> {
    let flat = flat(reference);
    let wanted =
        format!("at least {floor} and at most {cap} outstanding calls, each on its own thread");
    let mut problems = Vec::new();
    if !flat.contains(&wanted) {
        problems.push(format!("the reference does not say {wanted:?}"));
    }
    if !flat.contains("Server busy") || !flat.contains("retryAfterMs") {
        problems.push("the reference does not describe the busy refusal and its retry hint".to_string());
    }
    problems
}

fn check_not_reproduced(text: &str) -> Vec<String> {
    let body = section(text, THIRD_PARTY_HEADING);
    if body.is_empty() {
        return vec!["no dated third-party section".to_string()];
    }
    let heading = text
        .lines()
        .find(|line| line.starts_with(THIRD_PARTY_HEADING))
        .expect("the heading");
    let mut problems = Vec::new();
    if !Regex::new(r"\d{4}-\d{2}-\d{2}")
        .expect("date")
        .is_match(heading)
    {
        problems.push("the section heading carries no date".to_string());
    }
    let rows: Vec<&str> = body
        .lines()
        .filter(|line| {
            line.starts_with('|') && !line.starts_with("| ---") && !line.starts_with("| Figure")
        })
        .collect();
    if rows.is_empty() {
        problems.push("the table has no rows".to_string());
    }
    for row in rows {
        if !row
            .trim_end()
            .trim_end_matches('|')
            .trim_end()
            .ends_with("not reproduced")
        {
            problems.push(format!(
                "row without the label 'not reproduced': {:.60}",
                row
            ));
        }
    }
    problems
}

fn surfaces() -> Value {
    serde_json::from_str(&read("docs/data/tool-surfaces.json")).expect("surfaces JSON")
}

fn surfaces_rows(data: &Value) -> &Vec<Value> {
    data["surfaces"].as_array().expect("surfaces rows")
}

/// `tempfile.TemporaryDirectory`: a fresh empty folder removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let path = std::env::temp_dir().join(format!(
            "hydralysis-tool-mapping-{}-{}",
            std::process::id(),
            unique()
        ));
        fs::create_dir_all(&path).expect("a temporary folder");
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos()
}

// ---- ToolMapping --------------------------------------------------------------------------------------------------

#[test]
fn the_doc_table_equals_api_tool_names() {
    let text = read("docs/tool-mapping.md");
    let names = table_tool_names(&text);
    let mut dedup = names.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(names.len(), dedup.len(), "a tool is listed twice");
    let mut sorted_names = names.clone();
    sorted_names.sort();
    let mut sorted_tools = tool_names();
    sorted_tools.sort();
    assert_eq!(sorted_names, sorted_tools);
    assert_eq!(heading_count(&text), tool_names().len());
    let table_names: Vec<String> = tool_table()
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(table_names, tool_names());
}

#[test]
fn the_surface_counts_equal_their_sources() {
    let text = read("docs/tool-mapping.md");
    let surfaces = surfaces();
    let counts: std::collections::HashMap<String, i64> = surfaces_rows(&surfaces)
        .iter()
        .map(|surface| {
            (
                surface["id"].as_str().unwrap().to_string(),
                surface["count"].as_i64().unwrap(),
            )
        })
        .collect();
    let mut keys: Vec<&str> = counts.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["ghidramcp", "hydralysis", "rea"]);
    assert_eq!(
        counts["hydralysis"] as usize,
        tool_table().as_array().unwrap().len()
    );
    let reproduced: std::collections::HashMap<String, bool> = surfaces_rows(&surfaces)
        .iter()
        .map(|surface| {
            (
                surface["id"].as_str().unwrap().to_string(),
                surface["reproduced"].as_bool().unwrap(),
            )
        })
        .collect();
    assert!(reproduced["hydralysis"]);
    assert!(!reproduced["ghidramcp"]);
    assert!(!reproduced["rea"]);
    // The page's counts table says the same numbers.
    let counts_table = section(&text, "## Counts, and where each comes from");
    for (surface, pattern) in [
        ("hydralysis", r"MCP tools \| (\d+) \|"),
        ("ghidramcp", r"GhidraMCP bridge \| (\d+) "),
        ("rea", r"\(`reverse-engineer-anything`\) \| (\d+) \|"),
    ] {
        let found = Regex::new(pattern)
            .expect("row pattern")
            .captures(&counts_table);
        assert!(found.is_some(), "{surface}");
        assert_eq!(
            found.unwrap()[1].parse::<i64>().expect("count"),
            counts[surface],
            "{surface}"
        );
    }
}

#[test]
fn the_xtask_writes_the_three_counts_and_check_agrees() {
    let tmp = TempDir::new();
    let out = tmp.join("tool-surfaces.json");
    assert_eq!(
        run_surfaces(&["--output", &out.to_string_lossy()].map(String::from)),
        0
    );
    let written: Value =
        serde_json::from_str(&fs::read_to_string(&out).expect("written")).expect("written JSON");
    let pair = |data: &Value| -> Vec<(String, i64)> {
        surfaces_rows(data)
            .iter()
            .map(|surface| {
                (
                    surface["id"].as_str().unwrap().to_string(),
                    surface["count"].as_i64().unwrap(),
                )
            })
            .collect()
    };
    assert_eq!(pair(&written), pair(&surfaces()));
    assert_eq!(
        run_surfaces(&["--check", "--output", &out.to_string_lossy()].map(String::from)),
        0
    );
    let count = tool_names().len();
    let text = fs::read_to_string(&out).expect("written text");
    let replaced = text.replacen(
        &format!("\"count\": {count}"),
        &format!("\"count\": {}", count + 1),
        1,
    );
    fs::write(&out, replaced).expect("tampered copy");
    assert_eq!(
        run_surfaces(&["--check", "--output", &out.to_string_lossy()].map(String::from)),
        1
    );
    assert_eq!(
        run_surfaces(&["--check"].map(String::from)),
        0,
        "docs/data/tool-surfaces.json is out of date: run cargo xtask surfaces"
    );
}

#[test]
fn the_xtask_recounts_the_bridge_and_the_skill_metadata_when_given_them() {
    let tmp = TempDir::new();
    let server = tmp.join("server.py");
    fs::write(
        &server,
        "@mcp.tool()\ndef a(): pass\n\n@mcp.tool()\ndef b(): pass\n# @mcp.tool() in a comment\n",
    )
    .expect("server");
    let meta = tmp.join("meta.json");
    fs::write(&meta, serde_json::json!({"tool_count": 11}).to_string()).expect("meta");
    let out = tmp.join("tool-surfaces.json");
    let arguments: Vec<String> = vec![
        "--output".to_string(),
        out.to_string_lossy().to_string(),
        "--ghidramcp".to_string(),
        server.to_string_lossy().to_string(),
        "--rea-metadata".to_string(),
        meta.to_string_lossy().to_string(),
    ];
    assert_eq!(run_surfaces(&arguments), 0);
    let result: Value =
        serde_json::from_str(&fs::read_to_string(&out).expect("written")).expect("written JSON");
    let counts: std::collections::HashMap<String, i64> = surfaces_rows(&result)
        .iter()
        .map(|surface| {
            (
                surface["id"].as_str().unwrap().to_string(),
                surface["count"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(counts["hydralysis"] as usize, tool_names().len());
    assert_eq!(counts["ghidramcp"], 2);
    assert_eq!(counts["rea"], 11);
}

#[test]
fn no_row_says_to_verify_once_declared_complete() {
    assert_eq!(
        check_completeness(
            surfaces()["status"].as_str().expect("status"),
            &read("docs/tool-mapping.md")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_catalog_size_and_tool_count_in_the_documents_come_from_tool_table() {
    let live = tool_table().as_array().unwrap().len();
    for relative in DOCUMENTS {
        let text = read(relative);
        assert_eq!(
            check_tool_counts(&text, live),
            Vec::<String>::new(),
            "{relative}"
        );
    }
    let size = py_dumps(&tool_table()).len();
    let flat_reference = flat(&read("docs/reference.md"));
    let formatted = format_thousands(size);
    assert!(flat_reference.contains(&format!(
        "{formatted} bytes as the catalog test counts them"
    )));
}

/// Python's `"{:,}".format(n)`: thousands separators.
fn format_thousands(number: usize) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[test]
fn the_mcp_cap_is_documented_and_is_the_code_constant() {
    let catalog = catalog();
    let reference = read("docs/reference.md");
    assert_eq!(
        check_cap_documented(
            &reference,
            catalog["engine_slots_min"].as_i64().unwrap(),
            catalog["engine_slots_max"].as_i64().unwrap()
        ),
        Vec::<String>::new()
    );
    assert_eq!(catalog["retry_after_ms"].as_i64().unwrap(), 2000);
    assert!(reference.contains(&format!(
        "retryAfterMs={}",
        catalog["retry_after_ms"].as_i64().unwrap()
    )));
}

#[test]
fn catalog_stays_small_in_bytes_as_well_as_count() {
    let catalog = tool_table();
    let tools = catalog.as_array().unwrap();
    assert_eq!(tools.len(), 22);
    assert!(py_dumps(&catalog).len() < 13312);
    for tool in tools {
        assert!(
            py_dumps(&tool["inputSchema"]).len() < 1024,
            "{}",
            tool["name"].as_str().unwrap()
        );
    }
    let names: Vec<String> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.iter().any(|name| name == "ghidra_query"));
    assert_eq!(names, tool_names());
}

#[test]
fn the_catalog_hash_is_the_hash_of_its_tool_table() {
    // catalog.json is edited by hand now: its `hash` must still be the SHA-256 of the canonical tool table.
    let canonical = canonical_dumps(&tool_table());
    let digest = Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(catalog()["hash"].as_str().expect("hash"), digest);
}

#[test]
fn ida_is_the_only_catalog_change_from_epoch_7() {
    // Epoch 8 adds one feature; every legacy tool schema stays byte-for-byte the frozen Python one.
    let legacy: Value = serde_json::from_str(&read("tests/data/catalog-epoch7-tools.json"))
        .expect("epoch-7 tools JSON");
    let legacy = legacy.as_array().expect("legacy list");
    let current = tool_table();
    let current = current.as_array().expect("current list");
    let without_ida: Vec<Value> = current
        .iter()
        .filter(|tool| tool["name"] != "ida")
        .cloned()
        .collect();
    assert_eq!(without_ida, *legacy);
    let position = |table: &[Value], name: &str| {
        table
            .iter()
            .position(|tool| tool["name"] == name)
            .expect("present")
    };
    assert_eq!(position(current, "ida"), position(legacy, "backend"));
}

#[test]
fn third_party_figures_are_dated_and_labelled_not_reproduced() {
    let text = read("docs/tool-mapping.md");
    assert_eq!(check_not_reproduced(&text), Vec::<String>::new());
    // Every non-reproduced surface appears in that table with the count the data file holds.
    let body = section(&text, THIRD_PARTY_HEADING);
    let surfaces = surfaces();
    let owner: std::collections::HashMap<String, &Value> = surfaces_rows(&surfaces)
        .iter()
        .map(|surface| (surface["id"].as_str().unwrap().to_string(), surface))
        .collect();
    assert!(body.contains(&format!(
        "{} GhidraMCP tools",
        owner["ghidramcp"]["owner_reported"].as_i64().unwrap()
    )));
    assert!(body.contains(&format!(
        "{} tools in `reverse-engineer-anything`",
        owner["rea"]["count"].as_i64().unwrap()
    )));
}

// ---- TheChecksCanFail ---------------------------------------------------------------------------------------------

#[test]
fn a_missing_extra_or_duplicate_tool_in_the_table_is_seen() {
    let text = read("docs/tool-mapping.md")
        .lines()
        .collect::<Vec<&str>>()
        .join("\n");
    let mut sorted_tools = tool_names();
    sorted_tools.sort();
    let mut names = table_tool_names(&text);
    names.sort();
    assert_eq!(names, sorted_tools);
    let removed = text.replace("| `runtime` | Controlled local runtime sessions |\n", "");
    let mut removed_names = table_tool_names(&removed);
    removed_names.sort();
    assert_ne!(removed_names, sorted_tools);
    let extra = text.replace("| `runtime` |", "| `runtime`, `frida_attach` |");
    let mut extra_names = table_tool_names(&extra);
    extra_names.sort();
    assert_ne!(extra_names, sorted_tools);
    let doubled = text.replace("| `runtime` |", "| `runtime`, `job` |");
    let names = table_tool_names(&doubled);
    let mut dedup = names.clone();
    dedup.sort();
    dedup.dedup();
    assert_ne!(names.len(), dedup.len());
}

#[test]
fn to_verify_after_complete_and_a_stale_skeleton_are_seen() {
    assert!(
        !check_completeness("complete", "| a | Covered |\n| b | Gap; to verify |\n").is_empty()
    );
    assert_eq!(
        check_completeness("complete", "| a | Covered |\n"),
        Vec::<String>::new()
    );
    assert!(!check_completeness("skeleton", "| a | Covered |\n").is_empty());
    assert!(!check_completeness("done", "x").is_empty());
}

#[test]
fn a_wrong_tool_count_is_seen() {
    assert!(!check_tool_counts("Hydralysis registers 19 tools.", 20).is_empty());
    assert!(!check_tool_counts(
        "20 tools in about 8 KB of schema; the catalog has 21 tools",
        20
    )
    .is_empty());
    assert_eq!(
        check_tool_counts("Hydralysis registers 20 tools. REA has 207 tools.", 20),
        Vec::<String>::new()
    );
}

#[test]
fn a_missing_or_changed_cap_sentence_is_seen() {
    let good = "at least 8 and at most 32 outstanding calls, each on its own thread. Server busy retryAfterMs=2000";
    assert_eq!(check_cap_documented(good, 8, 32), Vec::<String>::new());
    assert!(!check_cap_documented(&good.replace("at most 32", "at most 16"), 8, 32).is_empty());
    assert!(!check_cap_documented("nothing", 8, 32).is_empty());
    assert!(!check_cap_documented(&good.replace("Server busy", "busy"), 8, 32).is_empty());
}

#[test]
fn an_unlabelled_or_undated_third_party_row_is_seen() {
    let good = "## Owner-reported third-party figures, 2026-10-28\n\n| Figure | By | Here | Status |\n| --- | --- | --- | --- |\n| 28 tools | owner | 30 | not reproduced |\n";
    assert_eq!(check_not_reproduced(good), Vec::<String>::new());
    assert!(!check_not_reproduced(&good.replace("not reproduced", "confirmed")).is_empty());
    assert!(!check_not_reproduced(&good.replace(", 2026-10-28", "")).is_empty());
    assert!(!check_not_reproduced("## Other\n").is_empty());
    assert!(!check_not_reproduced(good.split("| 28").next().unwrap()).is_empty());
}
