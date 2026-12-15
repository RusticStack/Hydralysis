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

/// A fresh empty directory under the system temp, removed on drop — the test harness's `tmp_path`.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn scratch() -> Scratch {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "hy-scratch-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

pub fn repository() -> PathBuf {
    // the checkout root — three parents above rust/crates/hy-test-harness, as workdir::repository
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("rust/crates/hy-test-harness has three parents")
        .to_path_buf()
}

/// A one-entry zip with the entry stored uncompressed, matching `zipfile.ZipFile(path, "w")` +
/// `writestr` (no compression argument, so ZIP_STORED) as the orch differential seeds its jar.
pub fn write_stored_zip(path: &std::path::Path, name: &str, content: &[u8]) {
    let crc = crc32(content);
    let name_bytes = name.as_bytes();
    let mut out = Vec::new();
    // local file header
    out.extend_from_slice(&0x04034b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    let data_offset = out.len() as u32;
    out.extend_from_slice(content);
    let central_offset = out.len() as u32;
    // central directory
    out.extend_from_slice(&0x02014b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset (data starts after it)
    out.extend_from_slice(name_bytes);
    let central_len = out.len() as u32 - central_offset;
    let _ = data_offset;
    // end of central directory
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    std::fs::write(path, out).unwrap();
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 { 0xEDB88320 ^ (value >> 1) } else { value >> 1 };
        }
        *slot = value;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc = table[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    #[test]
    fn stored_zip_is_byte_stable() {
        let dir = std::env::temp_dir().join(format!("hy-ziptest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.zip");
        super::write_stored_zip(&path, "hydra.properties", b"hydra.version=12.3-hydra.7\n");
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(&[0x50, 0x4b, 0x03, 0x04]));
        assert!(bytes.windows(4).any(|window| window == [0x50, 0x4b, 0x01, 0x02]));
        assert!(bytes.windows(4).any(|window| window == [0x50, 0x4b, 0x05, 0x06]));
        assert!(bytes.windows(16).any(|window| window == b"hydra.properties"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
