//! `targets.resolve`: a named analysis target, its build hash checked, at the head of its lineage.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use hy_store::config::{read_json, resolved, validate_project_path, write_json};
use hy_views::error::{Error, Result};
use hy_views::layout::{Settings, root_path};
use hy_views::locks::locked;
use hy_views::store::Target;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::proof::store_err;

fn core<T>(result: hy_core::Result<T>) -> Result<T> {
    result.map_err(Error::Core)
}

/// `targets.registry` overridden by explicit configuration.
///
/// The settings' `targets` hold the configuration's entries and a copy of the registry taken when the settings were loaded
/// (`hy_store::config::load`): a long-lived server keeps that copy while the registry moves on. A row of the settings replaces the
/// registry's row of the same name, except for the registry's `lineage` link, which the registry alone keeps current (the first
/// edit or publish of a target writes it there). The registry's link wins when it was made for this very project and program (its
/// `origin_key` is the row's `target_key`), so status, the publish queue and master reads see the lineage and its generations.
/// (Python replaced the row whole and reloaded its settings per call; a server with settings loaded once lost the link.)
pub fn configured(settings: &Settings) -> Result<Map<String, Value>> {
    let record = core(read_json(&root_path(settings).join("targets.json")))?;
    let mut found = record.get("targets").and_then(Value::as_object).cloned().unwrap_or_default();
    let explicit = settings.get("targets").filter(|t| hy_views::records::truthy(t)).or_else(|| settings.get("projects"));
    if let Some(explicit) = explicit.and_then(Value::as_object) {
        for (name, entry) in explicit {
            let mut entry = entry.clone();
            if let (Some(row), Some(link)) = (entry.as_object_mut(), found.get(name).and_then(|registered| registered.get("lineage")))
                && row.get("lineage") != Some(link)
                && linked_here(row, link)
            {
                row.insert("lineage".into(), link.clone());
            }
            found.insert(name.clone(), entry);
        }
    }
    Ok(found)
}

/// Whether a registry `lineage` link was made for the project and program of a configured entry.
fn linked_here(row: &Map<String, Value>, link: &Value) -> bool {
    let Some(origin) = link.get("origin_key").and_then(Value::as_str).filter(|key| !key.is_empty()) else {
        return false;
    };
    let program = row.get("program").and_then(Value::as_str).unwrap_or_default();
    !program.is_empty()
        && link.get("id").and_then(Value::as_str).is_some_and(|id| !id.is_empty())
        && gpr_of(row).is_ok_and(|gpr| target_key(&gpr, program) == origin)
}

fn stat_of(path: &Path) -> Result<(u64, u128)> {
    let info = hy_core::stat::stat(path)?;
    let nanos = info.modified.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    Ok((info.len, nanos))
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn hashed() -> &'static Mutex<HashMap<String, String>> {
    static HASHED: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    HASHED.get_or_init(Mutex::default)
}

/// `targets.exe_sha256`: hash a build once per (path, size, mtime), sharing `hash-cache.json` with every other process.
pub fn exe_sha256(settings: &Settings, exe: &str) -> Result<String> {
    let path = resolved(Path::new(exe));
    let (size, mtime) = stat_of(&path)?;
    let key = format!("{}|{size}|{mtime}", path.to_string_lossy().to_lowercase());
    let remember = |digest: &str| {
        hashed().lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key.clone(), digest.to_string());
    };
    if let Some(known) = hashed().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        return Ok(known.clone());
    }
    let cache_path = root_path(settings).join("hash-cache.json");
    if let Some(digest) = core(read_json(&cache_path))?.get(&key).and_then(Value::as_str).filter(|d| !d.is_empty()) {
        remember(digest);
        return Ok(digest.to_string());
    }
    let digest = hash_file(&path)?;
    if stat_of(&path)? != (size, mtime) {
        return Err(Error::value(format!("binary changed while hashing; use a stable build: {}", path.display())));
    }
    let lock = cache_path.with_extension("lock");
    if let Ok(_guard) = locked(&lock, 30.0, "hash cache") {
        let mut cache = core(read_json(&cache_path))?;
        cache.insert(key.clone(), json!(digest));
        if cache.len() > 512 {
            let excess = cache.len() - 512;
            let stale: Vec<String> = cache.keys().take(excess).cloned().collect();
            for name in stale {
                cache.remove(&name);
            }
        }
        core(write_json(&cache_path, &Value::Object(cache)))?;
    }
    remember(&digest);
    Ok(digest)
}

fn gpr_of(item: &Map<String, Value>) -> Result<String> {
    let text = |key: &str| item.get(key).and_then(Value::as_str).filter(|t| !t.is_empty());
    if let Some(gpr) = text("gpr") {
        return Ok(gpr.to_string());
    }
    match (text("dir"), text("name")) {
        (Some(dir), Some(name)) => Ok(PathBuf::from(dir).join(format!("{name}.gpr")).to_string_lossy().into_owned()),
        (Some(dir), None) => Ok(dir.to_string()),
        _ => Err(Error::value("target has no project: set gpr (the .gpr, its folder or a parent)")),
    }
}

/// `targets.target_key`: a stable identity for one program of one project.
#[must_use]
pub fn target_key(gpr: &str, program: &str) -> String {
    let normal = resolved(Path::new(gpr)).to_string_lossy().to_lowercase();
    let text = format!("{normal}\n{}", program.trim_start_matches('/'));
    hex::encode(Sha256::digest(text.as_bytes()))[..16].to_string()
}

/// Python's `%r` of a target name (only a plain name reaches a refusal in practice).
fn repr(name: &str) -> String {
    if name.contains('\'') && !name.contains('"') {
        format!("\"{name}\"")
    } else {
        format!("'{}'", name.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `targets.resolve`.
pub fn resolve(settings: &Settings, name: &str) -> Result<Target> {
    let targets = configured(settings)?;
    let Some(item) = targets.get(name).and_then(Value::as_object) else {
        let mut names: Vec<&str> = targets.keys().map(String::as_str).collect();
        names.sort_unstable();
        let known = if names.is_empty() { "(none)".to_string() } else { names.join(", ") };
        return Err(Error::value(format!(
            "no analysis target {}; known: {known}. Register one with prepare action=adopt (an analysed project) or prepare action=start (a fresh executable)",
            repr(name)
        )));
    };
    let mut expected = item.get("sha256").and_then(Value::as_str).unwrap_or_default().to_lowercase();
    let exe = item.get("exe").and_then(Value::as_str).filter(|e| !e.is_empty());
    if let Some(exe) = exe {
        let actual = exe_sha256(settings, exe)?;
        if !expected.is_empty() && expected != actual {
            return Err(Error::value(format!("target {name}: the configured sha256 does not match {exe}; verify the build")));
        }
        expected = actual;
    }
    if !is_digest(&expected) {
        return Err(Error::value(format!("target {name} needs exe or a full sha256 to verify the analysed program")));
    }
    let program = item.get("program").and_then(Value::as_str).unwrap_or_default();
    if program.is_empty() {
        return Err(Error::value(format!("target {name} has no program")));
    }
    let gpr = gpr_of(item)?;
    core(validate_project_path(Path::new(&gpr)))?;
    let mut out = Map::new();
    out.insert("name".into(), json!(name));
    out.insert("gpr".into(), json!(gpr));
    out.insert("program".into(), json!(program));
    out.insert("sha256".into(), json!(expected));
    out.insert("exe".into(), item.get("exe").cloned().unwrap_or(json!("")));
    out.insert("key".into(), json!(target_key(&gpr, program)));
    out.insert("scripts".into(), item.get("scripts").cloned().unwrap_or(json!("")));
    let moved = hy_store::lineage::resolve(&Value::Object(settings.clone()), &Value::Object(item.clone())).map_err(store_err)?;
    out.extend(moved.as_object().cloned().unwrap_or_default());
    Ok(out)
}

/// `targets.register` of the lineage a target got, for `lineage.ensure`: the row in `targets.json` is a cache.
pub struct Registered;

impl hy_store::lineage::TargetRegistry for Registered {
    fn registered(&self, settings: &Value, name: &str) -> Option<Value> {
        let settings = settings.as_object()?;
        configured(settings).ok()?.remove(name)
    }

    fn register(&self, settings: &Value, name: &str, row: Value) -> hy_store::lineage::Result<()> {
        let map = settings.as_object().cloned().unwrap_or_default();
        let path = root_path(&map).join("targets.json");
        let lock = root_path(&map).join(".targets.lock");
        let _guard =
            locked(&lock, 30.0, "target registry").map_err(|e| hy_store::lineage::Error::Core(hy_core::Error::value(e.to_string())))?;
        let mut data = read_json(&path)?;
        // `targets.register`: publishers of one lineage bring the same row, and rewriting it for each is a queue of fsyncs under this lock
        if data.get("version") == Some(&json!(2)) && data.get("targets").and_then(|rows| rows.get(name)) == Some(&row) {
            return Ok(());
        }
        if data.is_empty() {
            data.insert("targets".into(), json!({}));
        }
        data.insert("version".into(), json!(2));
        if let Some(rows) = data.get_mut("targets").and_then(Value::as_object_mut) {
            rows.insert(name.to_string(), row);
        }
        write_json(&path, &Value::Object(data))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(root: &Path, targets: Value) -> Settings {
        let mut map = Map::new();
        map.insert("root".into(), json!(root.to_string_lossy()));
        map.insert("targets".into(), targets);
        map
    }

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn registering_the_row_already_there_does_not_write_the_registry() {
        use hy_store::lineage::TargetRegistry;
        let dir = tempfile::tempdir().expect("a temp dir");
        let settings = Value::Object(settings(dir.path(), json!({})));
        let path = dir.path().join("targets.json");
        let written = || fs::metadata(&path).and_then(|found| found.modified()).expect("the registry's time");
        let row = json!({"gpr": "x.gpr", "program": "x.exe"});
        Registered.register(&settings, "x", row.clone()).expect("the first row");
        let first = written();
        std::thread::sleep(std::time::Duration::from_millis(30));
        Registered.register(&settings, "x", row).expect("the same row");
        assert_eq!(written(), first, "the same row wrote the file");
        Registered.register(&settings, "x", json!({"gpr": "y.gpr"})).expect("another row");
        assert_ne!(written(), first, "another row must be written");
    }

    #[test]
    fn a_configured_target_keeps_the_lineage_link_the_registry_holds_for_it() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let gpr = dir.path().join("p.gpr").to_string_lossy().into_owned();
        let key = target_key(&gpr, "/a.exe");
        let registry = json!({"version": 2, "targets": {
            "t": {"lineage": {"id": "L-1", "origin_key": key}},
            "moved": {"lineage": {"id": "L-2", "origin_key": "0000000000000000"}},
            "own": {"lineage": {"id": "L-3", "origin_key": key}}}});
        fs::write(dir.path().join("targets.json"), registry.to_string()).expect("the registry");
        let entry = json!({"gpr": gpr, "program": "/a.exe", "sha256": DIGEST});
        let own = json!({"gpr": gpr, "program": "/a.exe", "sha256": DIGEST, "lineage": {"id": "L-9", "origin_key": key}});
        let found = configured(&settings(dir.path(), json!({"t": entry, "moved": entry, "own": own}))).expect("configured");
        assert_eq!(found["t"]["lineage"]["id"], "L-1", "the link of this project and program is kept");
        assert!(found["moved"].get("lineage").is_none(), "a link made for another project is not");
        assert_eq!(found["own"]["lineage"]["id"], "L-3", "the registry's link is the current one");
        assert_eq!(found["t"]["gpr"], json!(gpr), "the configured entry is the row");
    }

    #[test]
    fn an_unknown_target_lists_the_known_ones() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let error = resolve(&settings(dir.path(), json!({"b": {}, "a": {}})), "c").expect_err("a refusal");
        assert!(error.to_string().starts_with("no analysis target 'c'; known: a, b. Register"), "{error}");
    }

    #[test]
    fn a_target_needs_a_full_digest_and_a_program() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let error = resolve(&settings(dir.path(), json!({"t": {"sha256": "abc"}})), "t").expect_err("a refusal");
        assert_eq!(error.to_string(), "target t needs exe or a full sha256 to verify the analysed program");
        let error = resolve(&settings(dir.path(), json!({"t": {"sha256": DIGEST}})), "t").expect_err("a refusal");
        assert_eq!(error.to_string(), "target t has no program");
    }

    #[test]
    fn a_plain_target_resolves_to_its_project_and_key() {
        let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/hy-host-tests");
        fs::create_dir_all(&scratch).expect("a scratch folder");
        // the machine's temp folder may be under a dot-prefixed directory, which a project path refuses
        let dir = tempfile::Builder::new().prefix("t").tempdir_in(&scratch).expect("a temp dir");
        let gpr = dir.path().join("p.gpr");
        let found =
            resolve(&settings(dir.path(), json!({"t": {"sha256": DIGEST, "program": "/a.exe", "gpr": gpr.to_string_lossy()}})), "t")
                .expect("resolved");
        assert_eq!(found["sha256"], DIGEST);
        assert_eq!(found["key"], json!(target_key(&gpr.to_string_lossy(), "a.exe")));
        assert_eq!(found["exe"], "");
    }

    #[test]
    fn an_exe_is_hashed_once_and_its_digest_is_cached_on_disk() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let exe = dir.path().join("a.bin");
        fs::write(&exe, b"build").expect("written");
        let map = settings(dir.path(), json!({}));
        let digest = exe_sha256(&map, &exe.to_string_lossy()).expect("hashed");
        assert_eq!(digest, hex::encode(Sha256::digest(b"build")));
        let cache = read_json(&dir.path().join("hash-cache.json")).expect("a cache");
        assert_eq!(cache.values().next().and_then(Value::as_str), Some(digest.as_str()));
    }
}
