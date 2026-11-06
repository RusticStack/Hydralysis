//! Reading the fixtures of `tools/record_python_parity.py` (rust/tests-data/python-parity): Python's recorded answers.
//! Bytes are `{"$hex": "..."}`, non-finite floats `{"$float": ...}`, a raised exception `{"error": [type, message]}`.

#![allow(dead_code)] // each test binary uses its own subset

use serde_json::Value;
use std::path::{Path, PathBuf};

/// The `value` of fixture NAME.
pub fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity").join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(document["fixture"], Value::from(name));
    document["value"].take()
}

/// The bytes of a `{"$hex": ...}`.
pub fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().unwrap_or_else(|| panic!("not bytes: {value}"));
    assert!(text.len().is_multiple_of(2), "odd hex");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The bytes of a `{"$hex": ...}`, or `None` for JSON null.
pub fn optional_bytes(value: &Value) -> Option<Vec<u8>> {
    if value.is_null() { None } else { Some(bytes(value)) }
}

/// A short printable form of bytes for assertion messages.
pub fn show(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(160)]).into_owned();
    format!("{text:?} ({} bytes)", raw.len())
}

/// A fresh empty directory, removed on drop.
pub struct Dir(PathBuf);

impl Dir {
    pub fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hy-parity-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
