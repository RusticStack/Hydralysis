//! The filesystem leaves of `backends` / `doctor` against Python's recorded answers (replaces
//! tests/test_rust_parity_system.py).
//!
//! Fixture: `rust/tests-data/python-parity/system_leaves.json` (tools/python_parity/system_leaves.py). Each case rebuilds the
//! Python test's scratch folder from the recorded tree in a temp dir of its own; paths in Python's answers are recorded
//! relative to that folder. The binding (`native/src/pe.rs::system_*_rs`) converted paths to `str` and the properties map to a
//! list of pairs that the Python test turned back into a dict; the comparisons below do the same.

use hy_query::system;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/system_leaves.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("fixture is JSON");
    document["value"].take()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().expect("a {\"$hex\"} value");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

/// A temp dir removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The recorded tree of one case, rebuilt in a fresh temp dir.
fn rebuild(case: &str, tree: &Value) -> Scratch {
    let dir = std::env::temp_dir().join(format!("hyq-python-parity-system-{case}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    for item in tree.as_array().expect("tree") {
        let path = dir.join(item["path"].as_str().expect("path"));
        if item["dir"].as_bool() == Some(true) {
            fs::create_dir_all(&path).expect("mkdir");
        } else {
            fs::write(&path, unhex(&item["bytes"])).expect("write");
        }
    }
    Scratch(dir)
}

fn windows_recording(value: &Value) -> bool {
    value["os_name"] == "nt"
}

#[test]
fn properties() {
    let value = fixture();
    let case = &value["properties"];
    let dir = rebuild("properties", &case["tree"]);
    let got: Map<String, Value> =
        system::properties(&dir.0.join(case["file"].as_str().expect("file"))).into_iter().map(|(k, v)| (k, v.into())).collect();
    // dict(list of pairs) == dict: equal as maps, key order aside (serde_json's map equality ignores order as well)
    assert_eq!(Value::Object(got), case["python"]);
    let missing = system::properties(&dir.0.join(case["missing"].as_str().expect("missing")));
    assert!(missing.is_empty() && case["python_missing"] == json!({}));
}

#[test]
fn children() {
    let value = fixture();
    let case = &value["children"];
    let dir = rebuild("children", &case["tree"]);
    for item in case["cases"].as_array().expect("cases") {
        let pattern = item["pattern"].as_str().expect("pattern");
        let got: Vec<String> = system::children(&dir.0, pattern).iter().map(|p| p.to_string_lossy().into_owned()).collect();
        // Python compared str(path); the recorded names are relative to the folder
        let want: Vec<String> = item["python"]
            .as_array()
            .expect("python")
            .iter()
            .map(|n| dir.0.join(n.as_str().expect("name")).to_string_lossy().into_owned())
            .collect();
        assert_eq!(got, want, "{pattern}");
    }
    let missing = system::children(&dir.0.join(case["missing"].as_str().expect("missing")), "jdk*");
    assert!(missing.is_empty() && case["python_missing"] == json!([]));
}

#[test]
fn native_compatible() {
    let value = fixture();
    let case = &value["native_compatible"];
    let dir = rebuild("native", &case["tree"]);
    // Python's answer depends on os.name: it is the reference only on the platform it was recorded on.
    if windows_recording(&value) == cfg!(windows) {
        for item in case["cases"].as_array().expect("cases") {
            let name = item["file"].as_str().expect("file");
            assert_eq!(Value::Bool(system::native_compatible(&dir.0.join(name))), item["python"], "{name}");
        }
    } else {
        println!("skip the per-file answers: recorded with os.name {}, this is another platform", value["os_name"]);
    }
    assert!(!system::native_compatible(&dir.0));
}

/// `backends._machine`'s rule: on Windows PROCESSOR_ARCHITEW6432, else PROCESSOR_ARCHITECTURE, else platform.machine()
/// (which Rust does not answer: None makes Python answer). Compared with the live machine, as the Python test did.
#[test]
fn machine() {
    let got = system::machine();
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let python = if cfg!(windows) { env("PROCESSOR_ARCHITEW6432").or_else(|| env("PROCESSOR_ARCHITECTURE")) } else { None };
    // `native.system_machine_rs() or _python_machine()`: None (or empty) defers to Python, any value must be Python's.
    if let Some(found) = got.filter(|v| !v.is_empty()) {
        assert_eq!(Some(found), python);
    }
}

#[test]
fn read_json_and_instances() {
    let value = fixture();
    let case = &value["read_json_and_instances"];
    let dir = rebuild("doctor", &case["tree"]);
    for item in case["read_json"].as_array().expect("read_json") {
        let name = item["file"].as_str().expect("file");
        // json.loads(rust text) == python dict
        let text = system::read_json_object(&dir.0.join(name)).to_string();
        let got: Value = serde_json::from_str(&text).expect("JSON text");
        assert_eq!(got, item["python"], "{name}");
    }
    assert_eq!(json!(system::instances(&dir.0)), case["instances"]);
    assert_eq!(json!(system::instances(&dir.0.join(case["missing"].as_str().expect("missing")))), case["instances_missing"]);
}

#[test]
fn dir_size_and_count_key() {
    let value = fixture();
    let case = &value["dir_size_and_count_key"];
    let dir = rebuild("size", &case["tree"]);
    assert_eq!(json!(system::dir_size(&dir.0)), case["dir_size"]);
    assert_eq!(json!(system::dir_size(&dir.0.join(case["missing"].as_str().expect("missing")))), case["dir_size_missing"]);
    for item in case["count_key"].as_array().expect("count_key") {
        let text = item["json"].as_str().expect("json");
        let parsed: Value = serde_json::from_str(text).expect("JSON");
        assert_eq!(json!(system::count_key(&parsed, item["key"].as_str().expect("key"))), item["python"], "{text}");
    }
}

/// Port gap (no Python fallback any more): `backends._machine` answers `platform.machine()` ("AMD64" on x64 Windows) when
/// neither PROCESSOR_ARCHITEW6432 nor PROCESSOR_ARCHITECTURE is set; `system::machine()` answers None, so the exe's
/// `backend status` (hy-orch `backends.rs`) reports `portable_install_supported: false` where Python said true. Only a
/// process started with those variables removed sees it. Ignored: it changes the process environment.
#[test]
#[ignore = "port gap: system::machine() is None without PROCESSOR_ARCHITECTURE, Python falls back to platform.machine()"]
fn machine_without_processor_variables() {
    if !cfg!(all(windows, target_arch = "x86_64")) {
        return;
    }
    // SAFETY: an ignored test, run on its own; nothing else in this binary reads these variables concurrently.
    unsafe {
        std::env::remove_var("PROCESSOR_ARCHITEW6432");
        std::env::remove_var("PROCESSOR_ARCHITECTURE");
    }
    assert_eq!(system::machine().as_deref(), Some("AMD64"), "Python's platform.machine() on x64 Windows");
}
