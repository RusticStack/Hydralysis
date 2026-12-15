//! `tests/test_golden.py` ported 1:1: the golden harness's normaliser, diff and gate on the same
//! small synthetic captures. No game data and no engine, exactly as the python original — which
//! is why these run anywhere, Linux included.

use std::path::{Path, PathBuf};

use hy_golden::capture::{CaptureWriter, canonical_entry, read_capture, sha256_text, size_bucket};
use hy_golden::diff::{DiffOptions, diff_captures, parse_size, percentile, render_timing, stratified_sample, timing_table};
use hy_golden::normalise::normalise;
use hy_golden::trees::{project_copy, tree_hash};
use serde_json::{Map, Value, json};

const BASE: &str = "int __cdecl demo(int param_1)\n\n{\n  int iVar1;\n  int iVar2;\n  undefined4 local_10;\n  char *pcVar3;\n\n  iVar1 = FUN_00401000(param_1);\n  iVar2 = iVar1 + 1;\n  pcVar3 = \"iVar1 local_10\";\n  local_10 = DAT_00402000;\n  return iVar2 + local_10;\n}\n";

fn renumbered() -> String {
    BASE.replace("iVar1", "iVar7")
        .replace("iVar2", "iVar4")
        .replace("local_10", "local_14")
        .replace("pcVar3", "pcVar9")
        .replace("\"iVar7 local_14\"", "\"iVar1 local_10\"")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hy-golden-{}-{}-{}", tag, std::process::id(), uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `capture()`: rows entry -> (status, c) or (status, c, name, size, ms) as json values.
fn capture(root: &Path, name: &str, rows: &[(String, RowTuple)], header_extra: Option<Map<String, Value>>) -> PathBuf {
    let mut header = Map::new();
    header.insert("label".into(), json!(name));
    header.insert("path".into(), json!("explicit"));
    header.insert("program_sha256".into(), json!("ab".repeat(32)));
    header.insert("options_sha256".into(), json!("cd".repeat(32)));
    let mut engine = Map::new();
    engine.insert("ghidra_version".into(), json!("12.3"));
    header.insert("engine".into(), Value::Object(engine));
    if let Some(extra) = header_extra {
        for (key, value) in extra {
            header.insert(key, value);
        }
    }
    let directory = root.join(name);
    let mut writer = CaptureWriter::new(&directory, header, "standard").unwrap();
    for (entry, (status, c, label, size, ms)) in rows {
        let label = label.clone().unwrap_or_else(|| format!("FUN_{:0>8}", &entry[2..]));
        let size = size.map_or(json!(10), |v| json!(v));
        let ms = ms.unwrap_or(1.0);
        let error = if status == "ok" { None } else { Some("refused") };
        writer.add(entry, &label, size, status, Some(ms), c.as_deref(), error, &[]);
    }
    writer.close(None);
    directory
}

// ---- Normaliser --------------------------------------------------------------------------------

#[test]
fn whitespace_level_only_touches_layout() {
    let messy = BASE.replace('\n', "\r\n").replace("+ 1;", "+ 1;   ").trim_end().to_string() + "\n\n\n";
    assert_eq!(normalise(&messy, "whitespace").unwrap(), normalise(BASE, "whitespace").unwrap());
    assert_ne!(normalise(BASE, "whitespace").unwrap(), normalise(&renumbered(), "whitespace").unwrap());
}

#[test]
fn temporaries_and_stack_names_are_alpha_renamed() {
    assert_eq!(normalise(BASE, "standard").unwrap(), normalise(&renumbered(), "standard").unwrap());
}

#[test]
fn a_real_change_survives() {
    for edited in [
        BASE.replace("iVar1 + 1", "iVar1 + 2"),
        BASE.replace("FUN_00401000", "FUN_00401004"),
        BASE.replace("DAT_00402000", "DAT_00402004"),
        BASE.replace("int __cdecl", "int __stdcall"),
        BASE.replace("param_1", "param_2"),
        BASE.replace("iVar2 + local_10", "iVar1 + local_10"),
    ] {
        assert_ne!(normalise(&edited, "standard").unwrap(), normalise(BASE, "standard").unwrap(), "{edited}");
    }
}

#[test]
fn string_literals_are_left_alone() {
    let changed = BASE.replace("\"iVar1 local_10\"", "\"iVar2 local_10\"");
    assert_ne!(normalise(&changed, "standard").unwrap(), normalise(BASE, "standard").unwrap());
}

#[test]
fn renaming_is_a_bijection() {
    // Two distinct temporaries must not collapse into one name.
    let merged = BASE.replace("iVar2", "iVar1");
    assert_ne!(normalise(&merged, "standard").unwrap(), normalise(BASE, "standard").unwrap());
}

#[test]
fn banner_comments_go_but_warnings_stay_with_masked_addresses() {
    let plate = format!("/* Function: demo\n   by hand */\n// note\n{BASE}");
    assert_eq!(normalise(&plate, "standard").unwrap(), normalise(BASE, "standard").unwrap());
    let warn = format!("/* WARNING: Removing unreachable block (ram,0x00401234) */\n{BASE}");
    let moved = format!("/* WARNING: Removing unreachable block (ram,0x00405678) */\n{BASE}");
    assert_eq!(normalise(&warn, "standard").unwrap(), normalise(&moved, "standard").unwrap());
    assert_ne!(normalise(&warn, "standard").unwrap(), normalise(BASE, "standard").unwrap());
    let other = format!("/* WARNING: Could not recover jumptable at 0x00401234 */\n{BASE}");
    assert_ne!(normalise(&warn, "standard").unwrap(), normalise(&other, "standard").unwrap());
}

#[test]
fn end_of_line_comments_are_not_removed() {
    assert_ne!(normalise(&BASE.replace("return", "/* why */ return"), "standard").unwrap(), normalise(BASE, "standard").unwrap());
}

#[test]
fn levels() {
    assert_eq!(normalise(BASE, "raw").unwrap(), BASE);
    assert!(normalise(BASE, "aggressive").is_err());
}

// ---- Diff --------------------------------------------------------------------------------------

/// One capture input row: entry -> (status, c, name, size, ms), mirroring the python tuples.
type RowTuple = (String, Option<String>, Option<String>, Option<u64>, Option<f64>);
type Rows = Vec<(String, RowTuple)>;

fn rows_of(pairs: &[(&str, (&str, Option<&str>))]) -> Rows {
    pairs.iter().map(|(entry, (status, c))| (entry.to_string(), (status.to_string(), c.map(str::to_string), None, None, None))).collect()
}

fn run_diff(root: &Path, a_rows: &Rows, b_rows: &Rows, options: &DiffOptions, header_b: Option<Map<String, Value>>) -> Map<String, Value> {
    let a = capture(root, "a", a_rows, None);
    let b = capture(root, "b", b_rows, header_b);
    diff_captures(&a, &b, options).unwrap()
}

#[test]
fn every_class() {
    let work = Scratch::new("golden");
    let base2 = BASE.replace("+ 1", "+ 2");
    let a_rows = rows_of(&[
        ("0x401000", ("ok", Some(BASE))),
        ("0x401010", ("ok", Some(BASE))),
        ("0x401020", ("ok", Some(BASE))),
        ("0x401030", ("ok", Some(BASE))),
        ("0x401040", ("failed", None)),
        ("0x401050", ("failed", None)),
        ("0x401060", ("ok", Some(BASE))),
    ]);
    let b_rows = rows_of(&[
        ("0x401000", ("ok", Some(BASE))),
        ("0x401010", ("ok", Some(renumbered().as_str()))),
        ("0x401020", ("ok", Some(base2.as_str()))),
        ("0x401030", ("failed", None)),
        ("0x401040", ("ok", Some(BASE))),
        ("0x401050", ("failed", None)),
        ("0x401070", ("ok", Some(BASE))),
    ]);
    let report = run_diff(work.path(), &a_rows, &b_rows, &DiffOptions::default(), None);
    let counts = &report["counts"];
    assert_eq!(counts["identical"], 1);
    assert_eq!(counts["identical_after_normalisation"], 1);
    assert_eq!(counts["changed"], 1);
    assert_eq!(counts["failed_only_in_B"], 1);
    assert_eq!(counts["failed_only_in_A"], 1);
    assert_eq!(counts["failed_in_both"], 1);
    assert_eq!(counts["missing_in_B"], 1);
    assert_eq!(counts["missing_in_A"], 1);
    assert_eq!(report["compared_base_ok_in_A"], 5);
    assert_eq!(report["matched"], 2);
    let changed = &report["examples"]["changed"][0];
    assert_eq!(changed["entry"], "0x401020");
    assert!(
        changed["diff"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().starts_with('+') && line.as_str().unwrap().contains("+ 2"))
    );
    assert_eq!(report["examples"]["failed_only_in_B"][0]["status_B"], "failed");
    assert!(!report["gate"]["passed"].as_bool().unwrap());
}

#[test]
fn examples_are_bounded() {
    let work = Scratch::new("golden");
    let entries: Vec<String> = (0..20).map(|index| format!("0x{:x}", 0x401000 + 16 * index)).collect();
    let base9 = BASE.replace("+ 1", "+ 9");
    let a_rows: Rows = entries.iter().map(|entry| (entry.clone(), ("ok".to_string(), Some(BASE.to_string()), None, None, None))).collect();
    let b_rows: Rows = entries.iter().map(|entry| (entry.clone(), ("ok".to_string(), Some(base9.clone()), None, None, None))).collect();
    let options = DiffOptions { examples: 3, excerpt_lines: 4, ..DiffOptions::default() };
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert_eq!(report["counts"]["changed"], 20);
    assert_eq!(report["examples"]["changed"].as_array().unwrap().len(), 3);
    assert!(report["examples"]["changed"][0]["diff"].as_array().unwrap().len() <= 5);
}

#[test]
fn no_text_report_holds_no_c() {
    let work = Scratch::new("golden");
    let base2 = BASE.replace("+ 1", "+ 2");
    let a_rows = rows_of(&[("0x401000", ("ok", Some(BASE)))]);
    let b_rows = rows_of(&[("0x401000", ("ok", Some(base2.as_str())))]);
    let options = DiffOptions { with_text: false, ..DiffOptions::default() };
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert!(report["examples"]["changed"][0].get("diff").is_none());
    assert!(!serde_json::to_string(&report).unwrap().contains("iVar"));
}

#[test]
fn gate_corpus_profile() {
    let work = Scratch::new("golden");
    let entries: Vec<String> = (0..100).map(|index| format!("0x{:x}", 0x401000 + 16 * index)).collect();
    let a_rows: Rows = entries.iter().map(|entry| (entry.clone(), ("ok".to_string(), Some(BASE.to_string()), None, None, None))).collect();
    let mut b_rows = a_rows.clone();
    b_rows[0].1.1 = Some(BASE.replace("+ 1", "+ 2"));
    b_rows[1].1.1 = Some(BASE.replace("+ 1", "+ 3"));
    // 98 of 100: exactly the threshold
    let report = run_diff(work.path(), &a_rows, &b_rows, &DiffOptions::default(), None);
    assert_eq!(report["match_pct"].as_f64().unwrap(), 98.0);
    assert!(report["gate"]["passed"].as_bool().unwrap(), "{:?}", report["gate"]);
    b_rows[2].1.1 = Some(BASE.replace("+ 1", "+ 4"));
    let report = run_diff(work.path(), &a_rows, &b_rows, &DiffOptions::default(), None);
    assert!(!report["gate"]["passed"].as_bool().unwrap());
    assert!(report["gate"]["problems"][0].as_str().unwrap().contains("identical-or-normalised"));
}

#[test]
fn gate_failed_only_in_b_is_zero_by_default() {
    let work = Scratch::new("golden");
    let entries: Vec<String> = (0..200).map(|index| format!("0x{:x}", 0x401000 + 16 * index)).collect();
    let a_rows: Rows = entries.iter().map(|entry| (entry.clone(), ("ok".to_string(), Some(BASE.to_string()), None, None, None))).collect();
    let mut b_rows = a_rows.clone();
    b_rows[0].1 = ("failed".to_string(), None, None, None, None);
    // 99.5% matched, but a function stopped decompiling
    let report = run_diff(work.path(), &a_rows, &b_rows, &DiffOptions::default(), None);
    assert!(!report["gate"]["passed"].as_bool().unwrap());
    assert!(report["gate"]["problems"][0].as_str().unwrap().contains("failed_only_in_B"));
    let options = DiffOptions { max_failed_only_in_b: Some(1), ..DiffOptions::default() };
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert!(report["gate"]["passed"].as_bool().unwrap());
}

#[test]
fn gate_fixtures_profile_needs_everything() {
    let work = Scratch::new("golden");
    let base2 = BASE.replace("+ 1", "+ 2");
    let a_rows = rows_of(&[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(BASE)))]);
    let b_rows = rows_of(&[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(renumbered().as_str())))]);
    let options = DiffOptions { profile: "fixtures".into(), ..DiffOptions::default() };
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert!(report["gate"]["passed"].as_bool().unwrap());
    let b_rows = rows_of(&[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(base2.as_str())))]);
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert!(!report["gate"]["passed"].as_bool().unwrap());
}

#[test]
fn failed_only_in_a_does_not_fail_the_gate() {
    let work = Scratch::new("golden");
    let a_rows = rows_of(&[("0x401000", ("ok", Some(BASE))), ("0x401010", ("failed", None))]);
    let b_rows = rows_of(&[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(BASE)))]);
    let options = DiffOptions { profile: "fixtures".into(), ..DiffOptions::default() };
    let report = run_diff(work.path(), &a_rows, &b_rows, &options, None);
    assert_eq!(report["counts"]["failed_only_in_A"], 1);
    assert!(report["gate"]["passed"].as_bool().unwrap());
}

#[test]
fn a_different_program_or_path_fails_unless_allowed() {
    let work = Scratch::new("golden");
    let rows = rows_of(&[("0x401000", ("ok", Some(BASE)))]);
    let mut header = Map::new();
    header.insert("program_sha256".into(), json!("ee".repeat(32)));
    let report = run_diff(work.path(), &rows, &rows, &DiffOptions::default(), Some(header.clone()));
    assert!(!report["gate"]["passed"].as_bool().unwrap());
    assert!(report["gate"]["problems"][0].as_str().unwrap().contains("program SHA-256 differs"));
    let options = DiffOptions { allow_mismatch: true, ..DiffOptions::default() };
    let report = run_diff(work.path(), &rows, &rows, &options, Some(header.clone()));
    assert!(report["gate"]["passed"].as_bool().unwrap());
    assert!(!report["warnings"].as_array().unwrap().is_empty());
    let mut header = Map::new();
    header.insert("path".into(), json!("production"));
    let report = run_diff(work.path(), &rows, &rows, &DiffOptions::default(), Some(header));
    assert!(!report["gate"]["passed"].as_bool().unwrap());
}

#[test]
fn level_can_be_stricter_at_diff_time() {
    let work = Scratch::new("golden");
    let rows_a = rows_of(&[("0x401000", ("ok", Some(BASE)))]);
    let rows_b = rows_of(&[("0x401000", ("ok", Some(renumbered().as_str())))]);
    assert_eq!(run_diff(work.path(), &rows_a, &rows_b, &DiffOptions::default(), None)["counts"]["identical_after_normalisation"], 1);
    let options = DiffOptions { level: "whitespace".into(), ..DiffOptions::default() };
    assert_eq!(run_diff(work.path(), &rows_a, &rows_b, &options, None)["counts"]["changed"], 1);
}

#[test]
fn duplicate_entries_are_refused() {
    let work = Scratch::new("golden");
    let path = work.path().join("dup");
    std::fs::create_dir(&path).unwrap();
    let row = r#"{"type": "function", "entry": "0x401000", "status": "ok"}"#;
    std::fs::write(path.join("rows.jsonl"), format!("{}\n{row}\n{row}\n", r#"{"type": "header"}"#)).unwrap();
    assert!(read_capture(&path, false).is_err());
}

#[test]
fn capture_roundtrip_hashes() {
    let work = Scratch::new("golden");
    let directory = capture(work.path(), "round", &rows_of(&[("0xABC", ("ok", Some(renumbered().as_str())))]), None);
    let (header, rows, texts) = read_capture(&directory, true).unwrap();
    let row = &rows["0xabc"];
    assert_eq!(row["c_sha256"].as_str().unwrap(), sha256_text(&renumbered()));
    assert_eq!(row["normalized_c_sha256"].as_str().unwrap(), sha256_text(&normalise(BASE, "standard").unwrap()));
    assert_eq!(texts["0xabc"].as_str().unwrap(), renumbered());
    assert_eq!(header["function_rows"], 1);
    assert_eq!(header["status_counts"]["ok"], 1);
    assert!(!directory.join("rows.jsonl.part").exists());
}

// ---- Helpers -----------------------------------------------------------------------------------

#[test]
fn canonical_entries() {
    for text in ["0x00401000", "401000", "ram:00401000", "0X401000"] {
        assert_eq!(canonical_entry(text), "0x401000");
    }
}

#[test]
fn size_buckets_and_timing_table() {
    let buckets: Vec<&str> = [Some(1), Some(2), Some(64), Some(65), Some(512), Some(513), None].into_iter().map(size_bucket).collect();
    assert_eq!(
        buckets,
        ["1-byte", "small (2-64 B)", "small (2-64 B)", "medium (65-512 B)", "medium (65-512 B)", "large (>512 B)", "unknown"]
    );
    let mut rows = Map::new();
    for index in 0..10u64 {
        let mut row = Map::new();
        row.insert("size".into(), json!(if index < 3 { 1 } else { 100 }));
        row.insert("ms".into(), json!((index + 1) as f64));
        row.insert("status".into(), json!("ok"));
        rows.insert(index.to_string(), Value::Object(row));
    }
    let mut bad = Map::new();
    bad.insert("size".into(), json!(100));
    bad.insert("ms".into(), json!(999.0));
    bad.insert("status".into(), json!("failed"));
    rows.insert("bad".into(), Value::Object(bad));
    let table: std::collections::HashMap<String, Map<String, Value>> =
        timing_table(&rows, "ms").into_iter().map(|row| (row["bucket"].as_str().unwrap().to_string(), row)).collect();
    assert_eq!(table["1-byte"]["n"], 3);
    assert_eq!(table["1-byte"]["median_ms"], 2.0);
    assert_eq!(table["medium (65-512 B)"]["n"], 7);
    assert_eq!(table["all"]["max_ms"], 10.0);
    assert!((percentile(&[1.0, 2.0, 3.0, 4.0, 5.0], 0.95) - 4.8).abs() < 1e-9);
    let rendered = render_timing(&table.values().cloned().collect::<Vec<_>>(), "");
    assert!(rendered.contains("| bucket |"));
}

#[test]
fn parse_size_ranges() {
    assert_eq!(parse_size(&["[00401000, 00401004]".to_string(), "[00401010, 0040101f]".to_string()]), Some(21));
    assert_eq!(parse_size(&["nonsense".to_string()]), None);
    assert_eq!(parse_size(&[]), None);
}

#[test]
fn stratified_sample_is_deterministic_and_covers_buckets() {
    let rows: Vec<Map<String, Value>> = (0..600u64)
        .map(|index| {
            let mut row = Map::new();
            row.insert("entry".into(), json!(format!("0x{:x}", 0x1000 + index)));
            let size = if index % 50 == 0 {
                1
            } else if index % 3 != 0 {
                20
            } else {
                700
            };
            row.insert("size".into(), json!(size));
            row
        })
        .collect();
    let first = stratified_sample(&rows, 60, 3);
    assert_eq!(first, stratified_sample(&rows, 60, 3));
    assert_ne!(first, stratified_sample(&rows, 60, 4));
    let covered: std::collections::BTreeSet<&str> = first.iter().map(|item| size_bucket(item["size"].as_u64())).collect();
    assert_eq!(covered, ["1-byte", "small (2-64 B)", "large (>512 B)"].into_iter().collect());
    assert_eq!(stratified_sample(&rows, 10000, 1), rows);
}

// ---- Trees -------------------------------------------------------------------------------------

#[test]
fn tree_hash_detects_any_change_and_copy_proves_identity() {
    let work = Scratch::new("tree");
    let source = work.path().join("src");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("a.bin"), b"one").unwrap();
    std::fs::write(source.join("sub").join("b.bin"), b"two").unwrap();
    let before = tree_hash(&source);
    assert_eq!(before["files"], 2);
    assert_eq!(tree_hash(&source)["tree_sha256"], before["tree_sha256"]);
    let proof = project_copy(&source, &work.path().join("dst")).unwrap();
    assert!(proof["source_unchanged"].as_bool().unwrap());
    assert_eq!(tree_hash(&work.path().join("dst"))["tree_sha256"], before["tree_sha256"]);
    std::fs::write(source.join("sub").join("b.bin"), b"twp").unwrap();
    assert_ne!(tree_hash(&source)["tree_sha256"], before["tree_sha256"]);
    // never overwrites
    assert!(project_copy(&source, &work.path().join("dst")).is_err());
}
