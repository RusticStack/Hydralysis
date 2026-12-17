//! The PE text tools and prologue helpers against Python's recorded answers (replaces tests/test_rust_parity.py).
//!
//! Fixture: `rust/tests-data/python-parity/pe_tools.json` (tools/python_parity/pe_tools.py). Each case is one call of the
//! Python test's `check_image` with Python's answer: `{"ok": value}` or `{"error": [type, message]}`. The Rust half is the
//! call `native/src/pe.rs` made (`NativeImage`, with its pyo3 defaults) plus the glue of `hydralysis.pe._delegating`, kept
//! here as the Python test saw it:
//!
//! * an image hy-pe does not read exactly as pefile does (`pefile_exact` fails) is answered by Python: every call falls back;
//! * `OverflowError` (`PeError::Overflow`) and a `regex parse error` ValueError fall back to Python as well;
//! * `PeError::Io` was `OSError`, every other error `ValueError`, with the error's text.
//!
//! A fallback is allowed (the Python test accepted it); a different answer is not. The number of fallbacks may not grow.
//!
//! Without Python there is no fallback, so every fallback case is also checked against what the exe
//! (`rust/crates/hydralysis-mcp/src/tools.rs`) does with it, with Python's answer as the reference:
//!
//! * an image `pefile_exact` refuses: `image_of` opens it with `Image::open_checked`, and on `OpenError::Unsure` with
//!   `Image::open`, then calls the same `hy_query::tools` functions. The test writes the image to a file under its recorded
//!   name, opens it that way and asserts every call against Python's answer (errors raised, no fallback);
//! * `PeError::Overflow`: the exe turns it into `OverflowError: <message>` (`impl From<PeError> for Stop`); the test asserts
//!   the type and message equal Python's. (The only such inputs here are xrefs of a negative target, which the exe's
//!   address parser refuses before `xrefs` is reached: `address must be non-negative`.)
//!
//! System PEs are read live: their sha256 is in the fixture, and a file that differs (a Windows update) or is absent is
//! skipped with a printed reason. On Windows at least one of them must match.

use hy_query::{Image, PeError, prologue, tools};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The optional extra image of the Python test (`HYDRALYSIS_PARITY_EXTRA`, this default otherwise).
const EXTRA_DEFAULT: &str = "D:/Projects/Hydra/_data/scratch/jvmfix-di/diff1.exe";

/// Calls answered by Python through the fallback rules above, per image, as the Rust implementation stood when the fixture
/// was ported. The test fails if an image falls back more often.
/// The synthetic images are layouts `pefile_exact` refuses (a virtual .text tail that would alias .data on disk): every call
/// is Python's. The 32-bit system images fall back twice: `xrefs` of a negative call target (OverflowError in both).
const MAX_FALLBACKS: &[(&str, usize)] = &[
    ("SysWOW64/cmd.exe", 2),
    ("SysWOW64/kernel32.dll", 2),
    ("synthetic {}", 118),
    ("synthetic {\"machine\":452}", 118),
    ("synthetic {\"machine\":34404}", 118),
    ("synthetic {\"text\":\"prefixSuffix/Wide\"}", 1),
];

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/pe_tools.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("fixture is JSON");
    document["value"].take()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().expect("a {\"$hex\"} value");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(raw: &[u8]) -> String {
    hex(&Sha256::digest(raw))
}

/// What the Python test saw from the Rust side: an answer in the fixture's spelling, or a fallback to Python.
enum Answer {
    Value(Value),
    Fallback,
}

fn ok(value: Value) -> Answer {
    Answer::Value(json!({ "ok": value }))
}

/// `native/src/pe.rs::py`: the exception the binding raised, as `(type, message)`.
fn raised(e: &PeError) -> Value {
    let kind = match e {
        PeError::Io(_) => "OSError",
        PeError::Overflow(_) => "OverflowError",
        _ => "ValueError",
    };
    json!({ "error": [kind, e.to_string()] })
}

/// `_delegating`: OverflowError and a `regex parse error` ValueError fall back to Python, anything else is raised.
/// With `exe`, nothing falls back: every error is raised (the exe's path).
fn answer<T>(exe: bool, result: hy_query::Result<T>, convert: impl FnOnce(T) -> Value) -> Answer {
    match result {
        Ok(v) => ok(convert(v)),
        Err(e) if exe => Answer::Value(raised(&e)),
        Err(PeError::Overflow(_)) => Answer::Fallback,
        Err(e) if !matches!(e, PeError::Io(_)) && e.to_string().starts_with("regex parse error") => Answer::Fallback,
        Err(e) => Answer::Value(raised(&e)),
    }
}

fn int(args: &[Value], index: usize, default: i64) -> i64 {
    args.get(index).map_or(default, |v| v.as_i64().expect("an int argument"))
}

fn text<'a>(args: &'a [Value], index: usize, default: &'a str) -> &'a str {
    args.get(index).map_or(default, |v| v.as_str().expect("a str argument"))
}

/// `NativeImage.<method>(*args)` with the binding's defaults; `exe`: no fallback (see `answer`).
fn call(img: &Image, method: &str, args: &[Value], exe: bool) -> Answer {
    let string = |s: String| Value::String(s);
    match method {
        "header" => ok(img.header().into()),
        "fingerprint" => ok(prologue::fingerprint_json(img)),
        "sections_text" => ok(tools::sections_text(img).into()),
        "imports_text" => answer(exe, tools::imports_text(img, int(args, 0, 80), text(args, 1, ""), int(args, 2, 0)), string),
        "exports_text" => answer(exe, tools::exports_text(img, int(args, 0, 80), int(args, 1, 0), text(args, 2, "")), string),
        "functions_text" => answer(exe, tools::functions_text(img, int(args, 0, 80), int(args, 1, 0)), string),
        "find_strings" => {
            answer(exe, tools::find_strings(img, text(args, 0, ""), int(args, 1, 30), int(args, 2, 0), int(args, 3, 4)), string)
        }
        "sigscan" => answer(exe, tools::sigscan(img, text(args, 0, ""), int(args, 1, 20), int(args, 2, 0)), string),
        "disasm" => answer(exe, tools::disasm(img, int(args, 0, 0), int(args, 1, 40)), string),
        "callees" => answer(exe, tools::callees(img, int(args, 0, 0), int(args, 1, 30), int(args, 2, 0)), string),
        "callers" => answer(exe, tools::callers(img, int(args, 0, 0), int(args, 1, 50), int(args, 2, 0)), string),
        "xrefs" => answer(exe, tools::xrefs(img, int(args, 0, 0), int(args, 1, 40), int(args, 2, 0)), string),
        "inspect" => answer(exe, tools::inspect(img, int(args, 0, 0)), string),
        "function_of" => answer(exe, tools::function_of(img, int(args, 0, 0)), string),
        "string_at" => {
            let limit = usize::try_from(int(args, 1, 80));
            match limit {
                Ok(limit) => ok(img.string_at_limit(int(args, 0, 0), limit).into()),
                Err(_) => Answer::Fallback, // pyo3: a negative usize is an OverflowError
            }
        }
        "rva_to_offset" => ok(img.rva_to_offset(int(args, 0, 0)).into()),
        "_available" => ok(img.available(int(args, 0, 0)).into()),
        "read_rva" => answer(exe, img.read_rva(int(args, 0, 0), int(args, 1, 0)), |b| json!({ "$hex": hex(b) })),
        "loaded_bytes" => {
            let base = args[2].as_u64().expect("load_base");
            answer(exe, img.loaded_bytes(int(args, 0, 0), int(args, 1, 0), base), |b| json!({ "$hex": hex(&b) }))
        }
        other => panic!("the fixture names a method this test does not know: {other}"),
    }
}

/// The exe's reading of an image (`tools.rs::image_of`): `open_checked`, then `open` when pefile reads it in its own way.
fn exe_image(name: &str, data: &[u8]) -> (Image, PathBuf) {
    let dir = std::env::temp_dir().join(format!("hyq-python-parity-pe-{}-{}", sha256(data), std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(name);
    std::fs::write(&path, data).expect("write the image");
    let image = match Image::open_checked(&path) {
        Ok(image) => image,
        Err(hy_pe::OpenError::Unsure(_)) => Image::open(&path).expect("Image::open"),
        Err(other) => panic!("the exe refuses {name}: {other:?}"),
    };
    (image, dir)
}

/// Runs one image's cases; returns (compared, fallbacks, mismatch descriptions). Each fallback is also asserted on the
/// exe's path (module docs).
fn check_image(label: &str, name: &str, data: Vec<u8>, cases: &[Value]) -> (usize, usize, Vec<String>) {
    let (mut compared, mut fallbacks, mut mismatches) = (0, 0, Vec::new());
    let mut exe: Option<(Image, PathBuf)> = None;
    let raw = data.clone();
    let image = Image::from_vec(name, data);
    // `_reads_like_pefile`: NativeImage.from_bytes raising is the Rust answer of every call; an inexact layout is Python's.
    let exact = image.as_ref().map(|img| img.pefile_exact().is_ok());
    for case in cases {
        let method = case["method"].as_str().expect("method");
        let args = case["args"].as_array().expect("args");
        let got = match (&image, &exact) {
            (Err(e), _) => Answer::Value(raised(e)),
            (Ok(_), Ok(false)) => Answer::Fallback,
            (Ok(img), _) => call(img, method, args, false),
        };
        match got {
            Answer::Fallback => {
                fallbacks += 1;
                let (img, _) = exe.get_or_insert_with(|| exe_image(name, &raw));
                let Answer::Value(rust) = call(img, method, args, true) else { unreachable!("no fallback on the exe path") };
                if rust != case["python"] {
                    mismatches.push(format!(
                        "{label} {method}{} (exe path, a Python fallback before)
  python: {}
  rust:   {}",
                        Value::Array(args.clone()),
                        case["python"],
                        rust
                    ));
                }
            }
            Answer::Value(rust) => {
                compared += 1;
                // Value equality: an object compares as a dict (key order aside), as the Python test compared `fingerprint`.
                if rust != case["python"] {
                    mismatches.push(format!(
                        "{label} {method}{}\n  python: {}\n  rust:   {}",
                        Value::Array(args.clone()),
                        case["python"],
                        rust
                    ));
                }
            }
        }
    }
    println!("{label}: {} cases, {compared} compared, {fallbacks} answered by the Python fallback", cases.len());
    if fallbacks > 0 {
        println!("  the {fallbacks} fallback calls are asserted on the exe's path (no fallback) against Python's answers");
    }
    if let Some((_, dir)) = exe {
        let _ = std::fs::remove_dir_all(dir);
    }
    (compared, fallbacks, mismatches)
}

/// A failure line when LABEL falls back to Python more often than when the fixture was ported.
fn fallback_growth(label: &str, fallbacks: usize) -> Option<String> {
    let allowed = MAX_FALLBACKS.iter().find(|(name, _)| *name == label).map_or(0, |(_, n)| *n);
    (fallbacks > allowed).then(|| format!("{label}: {fallbacks} calls fall back to Python, at most {allowed} did when this was ported"))
}

fn report(mismatches: Vec<String>) {
    assert!(
        mismatches.is_empty(),
        "{} failures (answers that differ from Python's, or more fallbacks):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn system_images() {
    let value = fixture();
    let root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:/Windows".into()));
    let extra = PathBuf::from(std::env::var("HYDRALYSIS_PARITY_EXTRA").unwrap_or_else(|_| EXTRA_DEFAULT.into()));
    let (mut matched, mut all) = (0, Vec::new());
    for entry in value["system"].as_array().expect("system") {
        let relative = entry["path"].as_str().expect("path");
        let is_extra = entry["extra"].as_bool().expect("extra");
        let path = if is_extra { extra.clone() } else { root.join(relative) };
        let Ok(data) = std::fs::read(&path) else {
            println!("skip {relative}: {} is not readable here", path.display());
            continue;
        };
        let digest = sha256(&data);
        if digest != entry["sha256"].as_str().expect("sha256") {
            println!("skip {relative}: {} has sha256 {digest}, the fixture was recorded from {}", path.display(), entry["sha256"]);
            continue;
        }
        if !is_extra {
            matched += 1;
        }
        let name = path.file_name().expect("a file name").to_string_lossy().into_owned();
        let (_, fallbacks, mismatches) = check_image(relative, &name, data, entry["cases"].as_array().expect("cases"));
        all.extend(fallback_growth(relative, fallbacks));
        all.extend(mismatches);
    }
    report(all);
    if matched == 0 {
        #[cfg(windows)]
        panic!("no system PE of the fixture matches this machine: re-record pe_tools after a Windows update");
        #[cfg(not(windows))]
        println!("skip: no system PE of the fixture here (not Windows)");
    }
}

#[test]
fn synthetic_images_and_errors() {
    let value = fixture();
    let mut all = Vec::new();
    for entry in value["synthetic"].as_array().expect("synthetic") {
        let label = format!("synthetic {}", entry["kwargs"]);
        let name = entry["name"].as_str().expect("name");
        let (_, fallbacks, mismatches) = check_image(&label, name, unhex(&entry["bytes"]), entry["cases"].as_array().expect("cases"));
        all.extend(fallback_growth(&label, fallbacks));
        all.extend(mismatches);
    }
    report(all);
}

/// `test_rust_parity._capture`: a ValueError subclass is spelled ValueError.
fn captured<T: Into<Value>>(result: hy_query::Result<T>) -> Value {
    match result {
        Ok(v) => json!({ "ok": v.into() }),
        Err(e) => raised(&e),
    }
}

#[test]
fn prologue_helpers() {
    let value = fixture();
    let prologue_cases = &value["prologue"];
    for case in prologue_cases["parse_expect"].as_array().expect("parse_expect") {
        let text = case["text"].as_str().expect("text");
        assert_eq!(captured(prologue::parse_expect(text)), case["python"], "parse_expect {text:?}");
    }
    let find = &prologue_cases["find_pattern"];
    let haystack = unhex(&find["haystack"]);
    for case in find["cases"].as_array().expect("find_pattern cases") {
        let pattern: Vec<Option<u8>> =
            case["pattern"].as_array().expect("pattern").iter().map(|v| v.as_u64().map(|b| u8::try_from(b).expect("a byte"))).collect();
        let limit = usize::try_from(case["limit"].as_u64().expect("limit")).expect("limit");
        let got = prologue::find_pattern(&haystack, &pattern, limit).expect("find_pattern raised");
        assert_eq!(json!(got), case["python"], "find_pattern {pattern:?} {limit}");
    }
    for case in prologue_cases["parse_rva"].as_array().expect("parse_rva") {
        let text = case["text"].as_str().expect("text");
        let base = case["image_base"].as_u64().expect("image_base");
        assert_eq!(captured(prologue::parse_rva(text, base)), case["python"], "parse_rva {text:?}");
    }
}
