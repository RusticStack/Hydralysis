//! Executable path discovery, Hydra engine pin reading, and atomic JSON helpers.
//!
//! Ported from `tests/testlib.py`. The engine pins are read from
//! `rust/crates/hy-orch/src/connection.rs` so bumping the pin moves them too.

use crate::workdir::repository;
use regex::Regex;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use uuid::Uuid;

#[cfg(windows)]
pub const BINARY_NAME: &str = "hydralysis.exe";
#[cfg(not(windows))]
pub const BINARY_NAME: &str = "hydralysis";

/// Cargo target directory (`CARGO_TARGET_DIR` or `<repo>/target`).
pub fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()).map(PathBuf::from).unwrap_or_else(|| repository().join("target"))
}

/// `cargo xtask dev`: installed-style folder with the executable and agent hash records.
pub fn dev_bin_dir() -> PathBuf {
    target_dir().join("dev-bin")
}

/// `cargo xtask dev`: release build tree holding the executable, agent libraries, and fixtures.
pub fn release_dir() -> PathBuf {
    target_dir().join("release")
}

/// The executable the suites drive: `HYDRALYSIS_MCP_BIN` if set, else the development build.
pub fn exe_path() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("HYDRALYSIS_MCP_BIN").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    [release_dir().join(BINARY_NAME), dev_bin_dir().join(BINARY_NAME)].into_iter().find(|candidate| candidate.is_file())
}

/// Hydra engine protocol pins read from `rust/crates/hy-orch/src/connection.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pins {
    pub release: String,
    pub protocol: i64,
    pub protocol_min: i64,
    pub client_version: String,
    pub instance: String,
}

static PINS: OnceLock<Pins> = OnceLock::new();

/// Returns the workspace's Hydra engine pins (parsed once from `hy-orch/src/connection.rs`).
pub fn pins() -> &'static Pins {
    PINS.get_or_init(|| load_pins(&repository()).expect("valid pins in rust/crates/hy-orch/src/connection.rs"))
}

pub fn load_pins(repo: &Path) -> Result<Pins, String> {
    let path = repo.join("rust/crates/hy-orch/src/connection.rs");
    let text = std::fs::read_to_string(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let release = extract_pin(&text, "RELEASE")?;
    let protocol = extract_pin(&text, "PROTOCOL")?.parse::<i64>().map_err(|error| format!("PROTOCOL is not an integer: {error}"))?;
    let protocol_min =
        extract_pin(&text, "PROTOCOL_MIN")?.parse::<i64>().map_err(|error| format!("PROTOCOL_MIN is not an integer: {error}"))?;
    let client_version = extract_pin(&text, "CLIENT_VERSION")?;
    let instance = extract_pin(&text, "INSTANCE")?;
    Ok(Pins { release, protocol, protocol_min, client_version, instance })
}

fn extract_pin(text: &str, name: &str) -> Result<String, String> {
    let pattern = format!(r"pub const {name}: [^=]+= (.+);");
    let regex = Regex::new(&pattern).map_err(|error| format!("regex error for {name}: {error}"))?;
    let found = regex.captures(text).ok_or_else(|| format!("no pin {name} in hy-orch/src/connection.rs"))?;
    Ok(found[1].trim().trim_matches('"').to_owned())
}

/// Reads a UTF-8 JSON file.
pub fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

/// Atomically writes `value` as pretty-printed, key-sorted UTF-8 JSON with a trailing newline.
pub fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("json");
    let hex = Uuid::new_v4().simple().to_string();
    let temp = path.with_file_name(format!("{name}.{}.tmp", &hex[..8]));
    let sorted = sort_keys(value);
    let mut rendered = serde_json::to_string_pretty(&sorted).map_err(|error| format!("cannot serialize JSON: {error}"))?;
    rendered.push('\n');
    std::fs::write(&temp, rendered).map_err(|error| format!("cannot write {}: {error}", temp.display()))?;
    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        format!("cannot replace {}: {error}", path.display())
    })
}

fn sort_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut out = Map::with_capacity(entries.len());
            for (key, item) in entries {
                out.insert(key.clone(), sort_keys(item));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workdir::workdir;
    use serde_json::json;

    #[test]
    fn pins_load_from_hy_orch() {
        let p = pins();
        assert!(!p.release.is_empty());
        assert!(p.protocol >= p.protocol_min);
        assert!(!p.client_version.is_empty());
        assert_eq!(p.instance, "rusticre");
    }

    #[test]
    fn write_and_read_json_sorts_keys_atomically() {
        let dir = workdir("envjson").expect("workdir");
        let path = dir.path().join("sub/record.json");
        write_json(&path, &json!({"z": 1, "a": {"d": 4, "b": 2}})).expect("write_json");
        let raw = std::fs::read_to_string(&path).expect("read raw");
        assert!(raw.ends_with('\n'));
        assert!(raw.find("\"a\"").unwrap() < raw.find("\"z\"").unwrap());
        assert!(raw.find("\"b\"").unwrap() < raw.find("\"d\"").unwrap());
        let parsed = read_json(&path).expect("read_json");
        assert_eq!(parsed, json!({"a": {"b": 2, "d": 4}, "z": 1}));
    }
}
