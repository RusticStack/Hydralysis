//! `tests/testlib.py` ported: the engine pins read from the executable's own source, so a bump of
//! the pin (`cargo xtask bump-hydra`) moves them too, and the JSON record helpers.

use std::path::{Path, PathBuf};

use serde_json::Value;

fn pin(name: &str) -> String {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../hy-orch/src/connection.rs"))
        .expect("hy-orch/src/connection.rs")
        .replace("\r\n", "\n");
    let pattern = format!("pub const {name}:");
    let start = text.find(&pattern).unwrap_or_else(|| panic!("no pin {name} in hy-orch/src/connection.rs"));
    let rest = &text[start..];
    let eq = rest.find('=').expect("pin has =");
    let end = rest.find(';').expect("pin has ;");
    rest[eq + 1..end].trim().trim_matches('"').to_owned()
}

fn parse_pin<T: std::str::FromStr>(name: &str) -> T
where
    <T as std::str::FromStr>::Err: std::fmt::Debug,
{
    pin(name).parse().expect("pin parses")
}

pub fn release() -> String {
    pin("RELEASE")
}

pub fn protocol() -> i64 {
    parse_pin("PROTOCOL")
}

pub fn protocol_min() -> i64 {
    parse_pin("PROTOCOL_MIN")
}

pub fn client_version() -> String {
    pin("CLIENT_VERSION")
}

pub fn instance() -> String {
    pin("INSTANCE")
}

/// A JSON object file, as the executable writes them (UTF-8).
pub fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).expect("read json");
    serde_json::from_str(&text).expect("parse json")
}

/// VALUE as PATH, replaced whole: written beside it and renamed over it, as the executable writes
/// its records. Python writes `json.dumps(value, indent=2, sort_keys=True) + "\n"`.
pub fn write_json(path: &Path, value: &Value) {
    let parent = path.parent().expect("a parent folder");
    std::fs::create_dir_all(parent).unwrap();
    let temp = parent.join(format!(
        "{}.{:08x}.tmp",
        path.file_name().expect("a file name").to_string_lossy(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
    ));
    std::fs::write(&temp, crate::pyjson::py_dumps_indent(value, 2) + "\n").unwrap();
    std::fs::rename(&temp, path).unwrap();
}

pub fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
