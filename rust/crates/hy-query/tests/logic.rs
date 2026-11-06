//! Rust-side cases for decompile.rs and analysis.rs (the Python-vs-Rust fuzz lives in tests/test_rust_parity_logic.py).

use hy_query::analysis::{Invalid, validate_options};
use hy_query::decompile::{coverage, from_error, limitations, merge, py_int0, summarize};
use serde_json::{Value, json};

fn obj(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn python_int_literals() {
    assert_eq!(py_int0("0x10"), Some(16));
    assert_eq!(py_int0(" 1_0 "), Some(10));
    assert_eq!(py_int0("0b11"), Some(3));
    assert_eq!(py_int0("010"), None);
    assert_eq!(py_int0("000"), Some(0));
    assert_eq!(py_int0("1__0"), None);
    assert_eq!(py_int0("1.0"), None);
}

#[test]
fn old_engine_replies_are_unchanged() {
    assert!(summarize(&json!({"ok": true, "truncated": false})).is_empty());
    assert_eq!(coverage(&json!({})), json!({"status": "unknown", "reason": "the decompile reply carries no truncated/fragments fields"}));
}

#[test]
fn truncated_reply_is_partial_with_fragment_totals() {
    let reply = json!({"truncated": true, "bytes_emitted": 10, "reason": "max_result_mb", "fragments": [
        {"start": "0x10", "end": "0x20", "class": "code"}, {"start": "0x20", "end": "0x28", "class": "data"}, {"start": 3, "end": 1, "class": "code"}]});
    let s = summarize(&reply);
    assert_eq!(s["partial"], json!(true));
    assert_eq!(s["fragment_bytes"], json!({"code": 16, "data": 8, "unknown": 0}));
    assert_eq!(s["fragments_note"], json!("1 malformed fragment(s) dropped"));
    assert_eq!(limitations(&reply), vec!["decompile_truncated", "non_code_fragments"]);
    assert_eq!(coverage(&reply), json!({"status": "partial", "limitations": ["decompile_truncated"]}));
}

#[test]
fn paging_and_merge() {
    let reply = json!({"completed": true, "c": "page", "offset": 4, "chars": 99, "next_offset": 8});
    let merged = merge(&json!({"ok": true, "c": "whole", "truncated": true}), &reply).unwrap();
    assert_eq!(merged["c"], json!("page"));
    assert_eq!(merged["total_characters"], json!(99));
    assert_eq!(merged["truncated"], json!(false));
    assert!(merge(&json!({"ok": true}), &json!({"completed": false})).is_none());
    assert!(from_error("{\"truncated\": true, \"c\": \"x\"}").is_some());
    assert!(from_error("{\"truncated\": true}").is_none());
    assert!(from_error("nope").is_none());
}

#[test]
fn option_validation_bounds_and_fallbacks() {
    let ok = validate_options("decompile", None, false).unwrap();
    assert_eq!(ok, json!({"max_characters": 32000}));
    let err = validate_options("decompile", Some(&obj(json!({"max_characters": 0}))), false);
    assert_eq!(err, Err(Invalid::Value("max_characters must be an integer in 1..2097152".into())));
    let err = validate_options("function", Some(&obj(json!({"x": 1}))), false);
    assert_eq!(err, Err(Invalid::Value("options are not supported for function".into())));
    assert_eq!(validate_options("diff", None, false), Err(Invalid::Value("against is required".into())));
    assert_eq!(validate_options("scan", Some(&obj(json!({"regex": "a"}))), false), Ok(json!({"regex": "a"})));
    assert_eq!(
        validate_options("scan", Some(&obj(json!({"regex": "a{"}))), false),
        Ok(json!({"regex": "a{"})),
        "a brace that is no repeat is a literal, as in re"
    );
    assert_eq!(
        validate_options("scan", Some(&obj(json!({"regex": "a**"}))), false),
        Err(Invalid::Value("scan regex does not compile: multiple repeat at position 2".into()))
    );
    let t = validate_options("type_edit", Some(&obj(json!({"kind": "function_delete", "source": "d", "expect": "55 8b"}))), false).unwrap();
    assert_eq!(t["expect"], json!("55 8B"));
}

/// A folder of this test's own under the temp folder.
fn scratch(name: &str) -> std::path::PathBuf {
    let folder = std::env::temp_dir().join(format!("hy-query-logic-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).expect("scratch folder");
    folder
}

#[test]
fn a_batch_file_is_read_hashed_and_validated() {
    let folder = scratch("batch");
    let file = folder.join("edits.json");
    let body = "\u{feff}[{\"address\": \"0x401000\", \"options\": {\"kind\": \"rename\", \"name\": \"f\"}}]";
    std::fs::write(&file, body).expect("write");
    let given = obj(json!({"kind": "batch", "source": "s", "file": file.to_string_lossy()}));
    let valid = validate_options("type_edit", Some(&given), false).expect("valid");
    assert_eq!(valid["input_file_bytes"], json!(body.len()));
    assert_eq!(valid["input_file_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(valid["edits"][0]["options"], json!({"source": "s", "kind": "rename", "name": "f"}));
    let keys: Vec<&String> = valid.as_object().expect("object").keys().collect();
    assert_eq!(keys, ["kind", "source", "input_file", "input_file_sha256", "input_file_bytes", "edits"]);

    std::fs::write(&file, "[1,").expect("write");
    let error = validate_options("type_edit", Some(&given), false).unwrap_err();
    assert_eq!(error.to_string(), "JSONDecodeError: Expecting value: line 1 column 4 (char 3)");
    std::fs::write(&file, b"\xff").expect("write");
    let error = validate_options("type_edit", Some(&given), false).unwrap_err();
    assert_eq!(error.to_string(), "UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte");
    std::fs::write(&file, vec![b' '; 256 * 1024 + 1]).expect("write");
    let error = validate_options("type_edit", Some(&given), false).unwrap_err();
    assert_eq!(error, Invalid::Value("batch input exceeds 256 KiB".into()));
    let missing = obj(json!({"kind": "batch", "source": "s", "file": folder.join("none.json").to_string_lossy()}));
    let error = validate_options("type_edit", Some(&missing), false).unwrap_err().to_string();
    assert!(error.starts_with("FileNotFoundError: [Errno 2] No such file or directory: '"), "{error}");
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn corpus_and_archive_imports_check_their_files() {
    let folder = scratch("bulk");
    let corpus = folder.join("types.jsonl");
    std::fs::write(&corpus, "{}\n").expect("write");
    let given = obj(json!({"kind": "import_types", "source": "s", "corpus": corpus.to_string_lossy(), "category": "/r"}));
    let valid = validate_options("type_edit", Some(&given), false).expect("valid");
    assert_eq!(valid["kind"], json!("import_types"));
    assert_eq!(valid["category"], json!("/r"));
    assert!(valid["corpus"].as_str().is_some_and(|path| path.ends_with("types.jsonl")));
    let relative = obj(json!({"kind": "import_types", "source": "s", "corpus": "types.jsonl"}));
    assert_eq!(
        validate_options("type_edit", Some(&relative), false),
        Err(Invalid::Value("corpus must be an absolute path to a JSONL type corpus".into()))
    );
    let category = obj(json!({"kind": "import_types", "source": "s", "corpus": corpus.to_string_lossy(), "category": "/"}));
    assert_eq!(
        validate_options("type_edit", Some(&category), false),
        Err(Invalid::Value("category must be an absolute data type category such as /reflection".into()))
    );
    let recorded = obj(json!({"kind": "import_types", "source": "s", "corpus_sha256": "AB".repeat(32), "corpus_bytes": 3}));
    assert_eq!(validate_options("type_edit", Some(&recorded), true).expect("recorded")["corpus_sha256"], json!("ab".repeat(32)));
    assert_eq!(
        validate_options("type_edit", Some(&recorded), false),
        Err(Invalid::Value("unknown type_edit options: corpus_bytes, corpus_sha256".into()))
    );

    let archive = folder.join("types.GDT");
    std::fs::write(&archive, "x").expect("write");
    let given = obj(json!({"kind": "import_archive", "source": "s", "archive": archive.to_string_lossy(), "paths": ["/a", "/b"]}));
    let valid = validate_options("type_edit", Some(&given), false).expect("valid");
    assert_eq!(valid["paths"], json!(["/a", "/b"]));
    let wrong = obj(json!({"kind": "import_archive", "source": "s", "archive": corpus.to_string_lossy()}));
    assert_eq!(
        validate_options("type_edit", Some(&wrong), false),
        Err(Invalid::Value("archive must be an absolute path to a .gdt file".into()))
    );
    let missing = obj(json!({"kind": "import_archive", "source": "s", "archive": folder.join("none.gdt").to_string_lossy()}));
    let error = validate_options("type_edit", Some(&missing), false).unwrap_err().to_string();
    assert!(error.starts_with("FileNotFoundError: [WinError 2] "), "{error}");
    std::fs::write(&archive, "").expect("write");
    assert_eq!(
        validate_options("type_edit", Some(&given), false),
        Err(Invalid::Value("archive must be a file containing 1 byte to 1 GiB".into()))
    );
    let duplicate = obj(json!({"kind": "import_archive", "source": "s", "archive": archive.to_string_lossy(), "paths": ["/a", "/a"]}));
    assert_eq!(
        validate_options("type_edit", Some(&duplicate), false),
        Err(Invalid::Value("archive paths must be unique absolute type paths".into()))
    );
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn diff_options_and_the_other_python_exceptions() {
    let folder = scratch("diff");
    let checks = folder.join("checks.json");
    std::fs::write(&checks, "[]").expect("write");
    let given = obj(json!({"against": "other", "against_view": "v1", "checks": checks.to_string_lossy()}));
    let valid = validate_options("diff", Some(&given), false).expect("valid");
    assert_eq!(valid["against"], json!("other"));
    let view = obj(json!({"against": "other", "against_view": "-x"}));
    assert_eq!(
        validate_options("diff", Some(&view), false),
        Err(Invalid::Value("view must be a name of 1..64 letters, digits, dots, dashes or underscores".into()))
    );
    let missing = obj(json!({"against": "other", "checks": folder.join("none").to_string_lossy()}));
    assert_eq!(
        validate_options("diff", Some(&missing), false),
        Err(Invalid::Value("checks must be an absolute path to the source build's prologue table".into()))
    );
    let kind = obj(json!({"kind": ["x"]}));
    assert_eq!(
        validate_options("type_edit", Some(&kind), false).unwrap_err().to_string(),
        "TypeError: cannot use 'list' as a set element (unhashable type: 'list')"
    );
    let wide = obj(
        json!({"kind": "function_create", "source": "s", "expect": "55", "ranges": [{"start": "0x00000000000000000000000000000000001", "end": "0x2"}]}),
    );
    assert_eq!(validate_options("type_edit", Some(&wide), false).expect("valid")["ranges"], json!([{"start": "0x1", "end": "0x2"}]));
    let overflow = obj(json!({"regex": "a{99999999999}"}));
    assert_eq!(
        validate_options("scan", Some(&overflow), false).unwrap_err().to_string(),
        "OverflowError: the repetition number is too large"
    );
    let _ = std::fs::remove_dir_all(&folder);
}
