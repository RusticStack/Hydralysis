//! `address_maps.py`: source-cited name/hash to RVA maps, scoped to an exact executable build, without a Python worker.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use hy_engine::address_map::{MAX_BYTES, digest_ok, normalise_text, record_hash};
use hy_engine::failure::Failure;
use hy_store::config::{read_json, write_json};
use hy_views::error::{Error, Result};
use hy_views::layout::{Settings, root_path};
use hy_views::locks::locked;
use serde_json::{Value, json};

/// `address_maps.MAX_MAPS`.
const MAX_MAPS: usize = 32;
const LOCK_S: f64 = 30.0;

/// Why a map could not be answered here: nothing was written, and only the caller knows what to do next.
fn failed(failure: Failure) -> Error {
    match failure {
        Failure::Raise(raise) => Error::value(raise.message),
        // JSON only Python's reader decides (UTF-16, an integer past 64 bits): the exact refusal is not modelled
        Failure::Fallback(_) => Error::value("address map must be UTF-8 JSON"),
    }
}

fn directory(settings: &Settings, digest: &str) -> Result<PathBuf> {
    if !digest_ok(digest) {
        return Err(Error::value("address map requires the full build SHA-256"));
    }
    Ok(root_path(settings).join("address-maps").join(digest))
}

/// The `*.json` of DIRECTORY in file name order (`sorted(directory.glob("*.json"))`).
fn maps_in(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json")))
        .collect();
    found.sort();
    found
}

/// `open()` of a map file, in the words of Python's exception: a refusal this crate carries as a plain `OSError`.
fn open_error(path: &str, error: &std::io::Error) -> Error {
    let shown = hy_store::config::py_repr(&json!(path));
    let text = match error.kind() {
        std::io::ErrorKind::NotFound => format!("[Errno 2] No such file or directory: {shown}"),
        std::io::ErrorKind::PermissionDenied => format!("[Errno 13] Permission denied: {shown}"),
        _ => format!("{error}: {shown}"),
    };
    Error::Core(hy_core::Error::Io(std::io::Error::new(error.kind(), text)))
}

/// `address_maps.import_map`. The reply is `json.dumps(result, indent=2)`'s text.
pub fn import_map(settings: &Settings, digest: &str, path: &str) -> Result<String> {
    let folder = directory(settings, digest)?;
    let source = Path::new(path);
    if !source.is_absolute() {
        return Err(Error::value("address map path must be absolute"));
    }
    let raw = read_bounded(source).map_err(|error| open_error(path, &error))?;
    let resolved = std::fs::canonicalize(source).map_or_else(|_| source.to_path_buf(), |found| strip_verbatim(&found));
    let done = normalise_text(&raw, digest, &resolved.to_string_lossy()).map_err(failed)?;
    std::fs::create_dir_all(&folder)?;
    let lock = folder.join(".lock");
    let output = folder.join(format!("{}.json", done.map_sha256));
    {
        let _guard = locked(&lock, LOCK_S, "address map import")
            .map_err(|busy| Error::Core(hy_core::Error::lock_busy("address map import", &lock, busy.waited_s)))?;
        if !output.exists() {
            if maps_in(&folder).len() >= MAX_MAPS {
                return Err(Error::value("address map limit reached for this build"));
            }
            let record: Value = serde_json::from_str(&done.record_json).map_err(|error| Error::value(error.to_string()))?;
            write_json(&output, &record).map_err(Error::Core)?;
        }
    }
    let reply = json!({"sha256": digest, "map_sha256": done.map_sha256, "entries": done.entries, "path": output.to_string_lossy()});
    Ok(hy_engine::pytext::dumps(&reply, hy_engine::pytext::Dumps::Indent2))
}

fn read_bounded(source: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut raw = Vec::new();
    std::fs::File::open(source)?.take(MAX_BYTES as u64 + 1).read_to_end(&mut raw)?;
    Ok(raw)
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    text.strip_prefix(r"\\?\").map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// `hex(int(value, 16))` of `0x` and 1 to 32 hexadecimal digits, or `None` for anything else.
fn clean_hash(value: &str) -> Option<String> {
    let digits = value.strip_prefix("0x").filter(|digits| (1..=32).contains(&digits.len()))?;
    u128::from_str_radix(digits, 16).ok().map(|number| format!("{number:#x}"))
}

/// `address_maps.resolve`.
pub fn resolve(settings: &Settings, digest: &str, selector: &str) -> Result<Value> {
    let folder = directory(settings, digest)?;
    let bad = || Error::value("address selector must be name:<name> or hash:0x<hex>");
    let (kind, value) = selector.split_once(':').ok_or_else(bad)?;
    if !matches!(kind, "name" | "hash") || value.is_empty() {
        return Err(bad());
    }
    let value =
        if kind == "hash" { clean_hash(value).ok_or_else(|| Error::value("address hash must be hexadecimal"))? } else { value.to_string() };
    let mut matches: Vec<Value> = Vec::new();
    for path in maps_in(&folder) {
        let record = read_json(&path).map_err(Error::Core)?;
        let stem = path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
        if record.get("sha256").and_then(Value::as_str) != Some(digest)
            || record.get("map_sha256").and_then(Value::as_str) != Some(stem.as_str())
            || record.get("record_sha256").and_then(Value::as_str) != Some(record_hash(&record).as_str())
        {
            return Err(Error::value("address map provenance does not match its build or filename"));
        }
        for row in record.get("entries").and_then(Value::as_array).into_iter().flatten() {
            if row.get(kind).and_then(Value::as_str) == Some(value.as_str()) {
                matches.push(json!({"rva": row.get("rva"), "source": row.get("source"), "map_sha256": record.get("map_sha256"), "map_file": record.get("file")}));
            }
        }
    }
    let Some(first) = matches.first() else {
        return Err(Error::value(format!("no address map entry for {selector} in build {digest}")));
    };
    let rvas: BTreeSet<String> = matches.iter().map(|row| row["rva"].to_string()).collect();
    if rvas.len() != 1 {
        return Err(Error::value(format!("ambiguous address map entry for {selector}; conflicting cited RVAs")));
    }
    Ok(json!({"selector": selector, "sha256": digest, "rva": first["rva"], "evidence": matches}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn world() -> (tempfile::TempDir, Settings) {
        let temp = tempfile::tempdir().unwrap();
        let mut settings = Settings::new();
        settings.insert("root".into(), json!(temp.path().join("root").to_string_lossy()));
        (temp, settings)
    }

    // test_address_maps
    #[test]
    fn an_imported_map_resolves_with_its_evidence() {
        let (temp, settings) = world();
        let file = temp.path().join("map.json");
        let body = json!({"sha256": DIGEST, "source": "the cited source", "entries": [{"name": "main", "hash": "0xABC", "rva": "0x10"}]});
        std::fs::write(&file, body.to_string()).unwrap();
        let reply: Value = serde_json::from_str(&import_map(&settings, DIGEST, &file.to_string_lossy()).unwrap()).unwrap();
        assert_eq!(reply["entries"], 1);
        let found = resolve(&settings, DIGEST, "name:main").unwrap();
        assert_eq!(found["rva"], "0x10");
        assert_eq!(found["evidence"][0]["source"], "the cited source");
        assert_eq!(resolve(&settings, DIGEST, "hash:0xabc").unwrap()["rva"], "0x10");
    }

    #[test]
    fn a_selector_is_refused_in_the_words_of_the_original() {
        let (_temp, settings) = world();
        let words = |selector: &str| resolve(&settings, DIGEST, selector).unwrap_err().to_string();
        assert_eq!(words("main"), "address selector must be name:<name> or hash:0x<hex>");
        assert_eq!(words("name:"), "address selector must be name:<name> or hash:0x<hex>");
        assert_eq!(words("hash:12"), "address hash must be hexadecimal");
        assert_eq!(words("name:x"), format!("no address map entry for name:x in build {DIGEST}"));
        assert_eq!(resolve(&settings, "short", "name:x").unwrap_err().to_string(), "address map requires the full build SHA-256");
    }

    #[test]
    fn a_map_edited_on_disk_is_refused() {
        let (temp, settings) = world();
        let file = temp.path().join("map.json");
        let body = json!({"sha256": DIGEST, "source": "s", "entries": [{"name": "main", "rva": "0x10"}]});
        std::fs::write(&file, body.to_string()).unwrap();
        let reply: Value = serde_json::from_str(&import_map(&settings, DIGEST, &file.to_string_lossy()).unwrap()).unwrap();
        let stored = PathBuf::from(reply["path"].as_str().unwrap());
        let mut record = read_json(&stored).unwrap();
        record.insert("source".into(), json!("changed"));
        write_json(&stored, &Value::Object(record)).unwrap();
        assert_eq!(
            resolve(&settings, DIGEST, "name:main").unwrap_err().to_string(),
            "address map provenance does not match its build or filename"
        );
    }
}
