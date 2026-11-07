//! Python parity of `export::{replay_file, partial, decompile_row, keys_sha256, parity, body_hash}` and
//! `crossbuild::match_builds`, against the answers of the Python implementation recorded in
//! `rust/tests-data/python-parity/export_worker.json` (`tools/python_parity/export_worker.py`).
//!
//! Replaces the in-process comparison of `tests/test_rust_parity_export.py`; same inputs (its replay contents, the
//! 3000-row file rebuilt from the recorded recipe and checked against the recorded sha256, the pure-helper cases with the
//! parity sample of seed 5, the body_hash cases over `tests/test_pe.image` and the crossbuild builds of seeds 0..59). An
//! input the pyo3 binding handed back to Python (a missing output file, a non-string key, `BodyHash::Unsupported`, rows
//! `crossbuild` does not read) is a fallback: counted, not compared, and the count may not grow.

use hy_query::export::{self, BodyHash};
use hy_query::{Image, crossbuild};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/export_worker.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("fixture JSON");
    document["value"].take()
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = v["$hex"].as_str().expect("{\"$hex\": ...}");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Same JSON text: values, key order and number spelling (int vs float) all agree.
#[track_caller]
fn assert_same(actual: &Value, expected: &Value, context: &dyn std::fmt::Display) {
    let (a, e) = (actual.to_string(), expected.to_string());
    assert!(a == e, "{context}\n rust:   {}\n python: {}", clip(&a), clip(&e));
}

fn clip(text: &str) -> String {
    if text.len() > 3000 { format!("{}... ({} bytes)", &text[..text.floor_char_boundary(3000)], text.len()) } else { text.to_string() }
}

/// A fresh folder of this test process (removed on drop).
struct Folder(PathBuf);
impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path =
            std::env::temp_dir().join(format!("hy-query-parity-export-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp folder");
        Self(path)
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `replay` as the binding and its glue answered: the file's progress with `keys` as a set (sorted, as the recorder
/// wrote Python's set), or ValueError with the Rust text. None when the glue left it to Python (no output file).
fn replay(value: &Value, content: Option<&[u8]>, max_row: usize) -> Option<(Value, String)> {
    let content = content?;
    let folder = Folder::new();
    let out = folder.0.join("decompile.jsonl");
    std::fs::write(&out, content).expect("write the output file");
    let answer = match export::replay_file(
        &out,
        value["job"].as_str().unwrap(),
        value["build_sha256"].as_str().unwrap(),
        value["mode"].as_str().unwrap(),
        &value["provenance"],
        value["max_output_bytes"].as_u64().unwrap(),
        max_row,
    ) {
        Ok(p) => {
            let mut keys = p.keys.clone();
            keys.sort();
            keys.dedup();
            json!({"ok": {"keys": keys, "completed": p.completed, "succeeded": p.succeeded, "failed": p.failed,
                          "truncated": p.truncated}})
        }
        Err(message) => json!({"error": ["ValueError", message]}),
    };
    Some((answer, folder.0.display().to_string()))
}

fn expected_with_folder(expected: &Value, folder: &str) -> Value {
    serde_json::from_str(&expected.to_string().replace("{FOLDER}", &folder.replace('\\', "\\\\"))).unwrap()
}

#[test]
fn replay_cases() {
    let value = fixture();
    let cases = value["replay"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    let mut fallbacks = 0;
    for (index, case) in cases.iter().enumerate() {
        let content = (!case["content"].is_null()).then(|| unhex(&case["content"]));
        let max_row = case["max_row"].as_u64().unwrap() as usize;
        match replay(&value, content.as_deref(), max_row) {
            Some((actual, folder)) => assert_same(
                &actual,
                &expected_with_folder(&case["answer"], &folder),
                &format_args!("replay case #{index}: {:?}", content.as_deref().map(String::from_utf8_lossy)),
            ),
            None => fallbacks += 1,
        }
    }
    // the missing-file cases (no content; one of them with completed work recorded) are Python's in the glue
    assert_eq!(fallbacks, 2);
}

/// The 3000-row file: `row("k%d", c="int f%d(){}")` lines from the recorded template, with the recorded overrides.
fn rebuild(template: &str, count: usize, overrides: &Value, cut: bool) -> Vec<u8> {
    let mut content = String::new();
    for i in 0..count {
        let (mut key, c) = (format!("k{i}"), format!("int f{i}(){{}}"));
        let mut sha = sha256_hex(c.as_bytes());
        for o in overrides.as_array().unwrap() {
            if o[0].as_u64() == Some(i as u64) {
                if let Some(k) = o[1]["key"].as_str() {
                    key = k.to_string();
                }
                if let Some(s) = o[1]["c_sha256"].as_str() {
                    sha = s.to_string();
                }
            }
        }
        content.push_str(&template.replace("@KEY@", &key).replace("@CSHA@", &sha).replace("@C@", &c));
        content.push('\n');
    }
    let mut bytes = content.into_bytes();
    if cut {
        bytes.pop();
    }
    bytes
}

#[test]
fn replay_many_rows_parallel() {
    let value = fixture();
    let many = &value["many_rows"];
    let (template, count) = (many["template"].as_str().unwrap(), many["count"].as_u64().unwrap() as usize);
    let files = many["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    for (index, file) in files.iter().enumerate() {
        let content = rebuild(template, count, &file["overrides"], file["cut_last_byte"].as_bool().unwrap());
        assert_eq!(sha256_hex(&content), file["sha256"].as_str().unwrap(), "rebuilt 3000-row file #{index}");
        let (actual, folder) = replay(&value, Some(&content), file["max_row"].as_u64().unwrap() as usize).unwrap();
        assert_same(&actual, &expected_with_folder(&file["answer"], &folder), &format_args!("3000-row file #{index}"));
    }
}

#[test]
fn pure_helpers() {
    let value = fixture();
    let helpers = value["helpers"].as_array().unwrap();
    assert_eq!(helpers.len(), 7);
    for case in helpers {
        let response = &case["response"];
        assert_same(&json!({"ok": export::partial(response)}), &case["partial"], &format_args!("partial({response})"));
        assert_same(&json!({"ok": export::decompile_row(response)}), &case["decompile_row"], &format_args!("decompile_row({response})"));
    }
    let keys = value["keys_sha256"].as_array().unwrap();
    assert_eq!(keys.len(), 4);
    let mut fallbacks = 0;
    for case in keys {
        let Some(sample) = case["keys"].as_array().unwrap().iter().map(Value::as_str).collect::<Option<Vec<_>>>() else {
            fallbacks += 1; // a non-string key: the glue answered with Python
            continue;
        };
        assert_same(&json!({"ok": export::keys_sha256(&sample)}), &case["answer"], &format_args!("keys_sha256({sample:?})"));
    }
    assert_eq!(fallbacks, 1);
    let parity = value["parity"].as_array().unwrap();
    assert_eq!(parity.len(), 100);
    let mut fallbacks = 0;
    for (index, case) in parity.iter().enumerate() {
        let keys: Vec<&str> = case["progress_keys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap()).collect();
        let answer = export::parity(
            &case["snapshot"],
            case["limit"].as_i64().unwrap(),
            &keys,
            case["succeeded"].as_i64().unwrap(),
            case["failed"].as_i64().unwrap(),
        );
        match answer {
            Some(v) => assert_same(&json!({"ok": v}), &case["answer"], &format_args!("parity #{index} {case}")),
            None => fallbacks += 1,
        }
    }
    eprintln!("parity: {fallbacks} of 100 cases handed back to Python");
    assert_eq!(fallbacks, 0);
}

#[test]
fn body_hash_cases() {
    let value = fixture();
    let image_case = &value["body_hash_image"];
    let image = Image::from_vec(image_case["name"].as_str().unwrap(), unhex(&image_case["bytes"])).expect("test_pe.image");
    let cases = value["body_hash"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    let mut fallbacks = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let response = &case["response"];
        for (target, name) in [(Some(&image), "with_image"), (None, "without_image")] {
            match export::body_hash(response, target) {
                BodyHash::Done(v) => assert_same(&json!({"ok": v}), &case[name], &format_args!("body_hash #{index} {name} {response}")),
                BodyHash::Unsupported => fallbacks.push(format!("#{index} {name}")),
            }
        }
    }
    eprintln!("body_hash: {} of 28 answers handed back to Python: {fallbacks:?}", fallbacks.len());
    assert!(fallbacks.is_empty(), "the port answered every body_hash case before: {fallbacks:?}");
}

#[test]
fn crossbuild_random_builds() {
    let value = fixture();
    let builds = value["crossbuild"].as_array().unwrap();
    assert_eq!(builds.len(), 60);
    for build in builds {
        let seed = &build["seed"];
        let parse = |name: &str| -> Value { serde_json::from_str(build[name].as_str().unwrap()).expect("rows") };
        let (source, destination) = (parse("source"), parse("destination"));
        let (Some(s), Some(d)) = (crossbuild::rows_from_json(&source), crossbuild::rows_from_json(&destination)) else {
            panic!("seed {seed}: rows the port does not read (the binding handed them to Python before: none did)");
        };
        let pairs: Vec<Value> =
            crossbuild::match_builds(&s, &d).into_iter().map(|(rva, (other, method))| json!([rva, [other, method]])).collect();
        if *seed == 0 {
            assert!(!pairs.is_empty());
        }
        assert_same(&json!({"ok": pairs}), &build["answer"], &format_args!("crossbuild.match seed {seed}"));
    }
}
