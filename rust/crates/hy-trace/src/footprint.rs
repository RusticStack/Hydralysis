//! Persistent-store footprint, ported from `hydralysis.trace_footprint`: what a run (or an intervention) changed on disk, and
//! whether undoing it round-trips.
//!
//! A footprint is a snapshot of files under chosen roots (path, size, content hash) and, on Windows, of the declared
//! `HKEY_CURRENT_USER` keys (every value: name, type, size, hash of the data; the data itself is never copied, so a secret
//! value is not leaked into a snapshot). Snapshots are `Value` objects keyed as in the Python.

use crate::profile::Profile;
use crate::pyvalue::{py_eq, repr_str};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The verdict of a state that did not come back.
pub const NOT_ROUND_TRIP: &str = "did not round-trip";
/// How many registry values one snapshot reads.
pub const MAX_REGISTRY_VALUES: usize = 20000;
const HKCU_PREFIXES: [&str; 3] = ["hkcu\\", "hkey_current_user\\", "hkcu:\\"];

/// A declared registry key that a footprint refuses (the Python's `ValueError`, with its text).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyRefused(pub String);

/// The sub key path of a declared HKCU key; any other hive is refused (a footprint never reads machine-wide keys).
///
/// # Errors
/// [`KeyRefused`] for another hive, or for HKCU itself.
pub fn registry_subkey(path: &str) -> Result<String, KeyRefused> {
    let replaced = path.replace('/', "\\");
    let text = replaced.trim_matches('\\');
    let lowered = format!("{}\\", text.to_lowercase());
    for prefix in HKCU_PREFIXES {
        if lowered.starts_with(prefix) {
            let rest: String = text.chars().skip(prefix.chars().count() - 1).collect();
            let sub = rest.trim_matches('\\');
            if sub.is_empty() {
                return Err(KeyRefused("a declared registry key is below HKCU, not the hive itself".to_owned()));
            }
            return Ok(sub.to_owned());
        }
    }
    Err(KeyRefused(format!("only HKCU keys can be declared in a footprint, got {}", repr_str(path))))
}

/// `{reg:<key>/<value>: {size, sha256, readable, type}}` for each declared HKCU key and everything below it.
///
/// A key that does not exist contributes nothing (so its creation is an `added` entry and its removal a `removed` one); an
/// empty existing key is recorded as `reg:<key>\` so that creating or deleting it is seen too.
///
/// # Errors
/// [`KeyRefused`] for a key outside HKCU.
#[cfg(windows)]
pub fn snapshot_registry(keys: &[String]) -> Result<Map<String, Value>, KeyRefused> {
    let mut snap = Map::new();
    let mut budget = MAX_REGISTRY_VALUES;
    for key in keys {
        registry::walk(&registry_subkey(key)?, &mut snap, &mut budget);
    }
    if budget == 0 {
        snap.insert("reg:<truncated>".to_owned(), json!({"size": null, "sha256": null, "readable": false, "type": "limit"}));
    }
    Ok(snap)
}

/// No registry to read outside Windows.
///
/// # Errors
/// Always: the Python raises `ImportError` for `winreg` here.
#[cfg(not(windows))]
pub fn snapshot_registry(_keys: &[String]) -> Result<Map<String, Value>, KeyRefused> {
    Err(KeyRefused("the registry is Windows only".to_owned()))
}

/// The registry half: the only `unsafe` of this module, FFI to `advapi32`.
#[cfg(windows)]
mod registry {
    use super::{Map, Value, json};
    use crate::profile::hex_sha256;
    use crate::pyvalue::repr_str;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, RegCloseKey,
        RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    };

    /// `winreg.EnumKey` starts with this many characters; a registry key name is at most 255.
    const MAX_KEY_NAME: usize = 256;

    /// An open key, closed when dropped.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle came from RegOpenKeyExW and is closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// What `repr(data)` of the value's Python form hashes to, or the raw bytes of a binary one.
    pub(super) fn data_bytes(kind: u32, data: &[u8]) -> Vec<u8> {
        let units = || -> Vec<u16> { data.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect() };
        match kind {
            REG_SZ | REG_EXPAND_SZ => {
                let all = units();
                let end = all.iter().position(|&unit| unit == 0).unwrap_or(all.len());
                repr_str(&String::from_utf16_lossy(&all[..end])).into_bytes()
            }
            REG_MULTI_SZ => {
                let all = units();
                let mut parts: Vec<&[u16]> = all.split(|&unit| unit == 0).collect();
                // `countStrings`: what follows the last NUL is a string only if it is not empty; an empty value is no strings.
                if parts.last().is_some_and(|last| last.is_empty()) {
                    parts.pop();
                }
                if let Some(end) = parts.iter().position(|part| part.is_empty()) {
                    parts.truncate(end);
                }
                let shown: Vec<String> = parts.iter().map(|part| repr_str(&String::from_utf16_lossy(part))).collect();
                format!("[{}]", shown.join(", ")).into_bytes()
            }
            REG_DWORD => {
                let mut bytes = [0u8; 4];
                let count = data.len().min(4);
                bytes[..count].copy_from_slice(&data[..count]);
                u32::from_le_bytes(bytes).to_string().into_bytes()
            }
            REG_QWORD => {
                let mut bytes = [0u8; 8];
                let count = data.len().min(8);
                bytes[..count].copy_from_slice(&data[..count]);
                u64::from_le_bytes(bytes).to_string().into_bytes()
            }
            _ if data.is_empty() => b"None".to_vec(),
            _ => data.to_vec(),
        }
    }

    /// `RegEnumValueW` at INDEX, growing its buffers: `(name, kind, data)`, or `None` at the end or on any error.
    fn enum_value(key: &Key, index: u32) -> Option<(String, u32, Vec<u8>)> {
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u8; 4096];
        loop {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            // SAFETY: the pointers and lengths describe live local buffers; the out-parameters are locals.
            let status = unsafe {
                RegEnumValueW(key.0, index, name.as_mut_ptr(), &mut name_len, std::ptr::null(), &mut kind, data.as_mut_ptr(), &mut data_len)
            };
            match status {
                ERROR_SUCCESS => {
                    data.truncate(data_len as usize);
                    return Some((String::from_utf16_lossy(&name[..name_len as usize]), kind, data));
                }
                ERROR_MORE_DATA => {
                    let doubled = data.len() * 2;
                    data.resize(doubled.max(data_len as usize), 0);
                }
                _ => return None,
            }
        }
    }

    fn enum_key(key: &Key, index: u32) -> Option<String> {
        let mut name = [0u16; MAX_KEY_NAME];
        let mut name_len = name.len() as u32;
        // SAFETY: the pointer and length describe a live local buffer; the optional out-parameters are null.
        let status = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (status == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&name[..name_len as usize]))
    }

    pub(super) fn walk(sub: &str, snap: &mut Map<String, Value>, budget: &mut usize) {
        let path = wide(sub);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and lives across the call; `handle` is a local out-parameter.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut handle) };
        let key_name = format!("reg:{}\\", sub.to_lowercase());
        match status {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return,
            _ => {
                snap.insert(key_name, json!({"size": null, "sha256": null, "readable": false, "type": "key"}));
                return;
            }
        }
        let key = Key(handle);
        snap.insert(key_name, json!({"size": 0, "sha256": hex_sha256(b"key"), "readable": true, "type": "key"}));
        let mut index = 0;
        while *budget > 0 {
            let Some((name, kind, data)) = enum_value(&key, index) else {
                break;
            };
            index += 1;
            *budget -= 1;
            let raw = data_bytes(kind, &data);
            let mut hashed = format!("{kind}\0").into_bytes();
            hashed.extend_from_slice(&raw);
            snap.insert(
                format!("reg:{}", format!("{sub}\\{name}").to_lowercase()),
                json!({"size": raw.len(), "sha256": hex_sha256(&hashed), "readable": true, "type": kind}),
            );
        }
        let mut children = Vec::new();
        while let Some(child) = enum_key(&key, children.len() as u32) {
            children.push(child);
        }
        drop(key);
        for child in children {
            walk(&format!("{sub}\\{child}"), snap, budget);
        }
    }
}

/// The files (relative paths resolve under BASE) and HKCU keys a profile declares as persistent stores.
pub fn stores_of(profile: &Profile, base: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let (mut files, mut keys) = (Vec::new(), Vec::new());
    for store in profile.data["stores"].as_array().map_or(&[][..], Vec::as_slice) {
        let path = store["path"].as_str().unwrap_or_default();
        if store["kind"] == "registry" {
            keys.push(path.to_owned());
        } else {
            let path = Path::new(path);
            files.push(if path.is_absolute() { path.to_path_buf() } else { base.join(path) });
        }
    }
    (files, keys)
}

fn hash_file(path: &Path) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path).ok()?;
    let mut block = vec![0u8; 1 << 20];
    loop {
        let count = file.read(&mut block).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&block[..count]);
    }
    Some(hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// `os.path.normcase`.
fn normcase(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) { text.replace('/', "\\").to_lowercase() } else { text.into_owned() }
}

/// The files under DIRECTORY, `rglob("*")` with `is_file`: symbolic links to files count, links to folders are not entered,
/// and a folder that cannot be listed is passed over.
fn files_under(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            files_under(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

/// `{normalized path: {size, sha256, readable}}`; a file that cannot be read is recorded as unreadable, not skipped. REGISTRY
/// lists declared HKCU keys, snapshotted with their values and sub keys under `reg:` names. A key whose path contains one of
/// the IGNORE strings is left out.
///
/// # Errors
/// [`KeyRefused`] for a key outside HKCU.
pub fn snapshot(roots: &[PathBuf], ignore: &[String], registry: &[String]) -> Result<Value, KeyRefused> {
    let mut snap = if registry.is_empty() { Map::new() } else { snapshot_registry(registry)? };
    for root in roots {
        let mut files = Vec::new();
        if root.is_file() {
            files.push(root.clone());
        } else if root.exists() {
            files_under(root, &mut files);
        }
        for path in files {
            let key = normcase(&path);
            if ignore.iter().any(|part| key.contains(part.as_str())) {
                continue;
            }
            let digest = hash_file(&path);
            let size = std::fs::metadata(&path).ok().map(|meta| meta.len());
            let readable = digest.is_some();
            snap.insert(key, json!({"size": size, "sha256": digest, "readable": readable}));
        }
    }
    Ok(Value::Object(snap))
}

fn keys(snapshot: &Value) -> BTreeSet<&str> {
    snapshot.as_object().map(|map| map.keys().map(String::as_str).collect()).unwrap_or_default()
}

/// `{added, removed, changed, unreadable, empty}` between two snapshots, each list sorted.
pub fn diff(before: &Value, after: &Value) -> Value {
    let (old, new) = (keys(before), keys(after));
    let added: Vec<&str> = new.difference(&old).copied().collect();
    let removed: Vec<&str> = old.difference(&new).copied().collect();
    let changed: Vec<&str> = old.intersection(&new).copied().filter(|key| before[*key]["sha256"] != after[*key]["sha256"]).collect();
    let unreadable: Vec<&str> = old
        .union(&new)
        .copied()
        .filter(|key| {
            // the state before, unless it is absent or empty
            let row =
                [before.get(*key), after.get(*key)].into_iter().flatten().find(|row| row.as_object().is_some_and(|map| !map.is_empty()));
            row.is_some_and(|row| row["readable"] == false)
        })
        .collect();
    let empty = added.is_empty() && removed.is_empty() && changed.is_empty();
    json!({"added": added, "removed": removed, "changed": changed, "unreadable": unreadable, "empty": empty})
}

fn paths(diffed: &Value) -> BTreeSet<String> {
    ["added", "removed", "changed"]
        .iter()
        .flat_map(|key| diffed[*key].as_array().map_or(&[][..], Vec::as_slice))
        .filter_map(|path| path.as_str().map(str::to_owned))
        .collect()
}

/// Changes in the intervened run's diff that the control run did not make are attributed to the intervention. With no control
/// run the answer is `unknown`: an ordinary change cannot be told from a caused one.
pub fn classify(intervention: &Value, control: Option<&Value>) -> Value {
    let Some(control) = control else {
        return json!({"verdict": "unknown", "reason": "no control run", "caused": [], "ordinary": []});
    };
    let (intervened, controlled) = (paths(intervention), paths(control));
    let ordinary: Vec<&String> = intervened.intersection(&controlled).collect();
    let caused: Vec<&String> = intervened.difference(&controlled).collect();
    json!({"verdict": if caused.is_empty() { "none" } else { "caused" }, "caused": caused, "ordinary": ordinary})
}

/// Whether the state after reverting equals the original, ignoring paths the control run changes anyway.
pub fn round_trip(original: &Value, restored: &Value, ordinary: Option<&BTreeSet<String>>) -> Value {
    let found = paths(&diff(original, restored));
    let empty = BTreeSet::new();
    let ordinary = ordinary.unwrap_or(&empty);
    let left: Vec<&String> = found.difference(ordinary).collect();
    if !left.is_empty() {
        return json!({"verdict": NOT_ROUND_TRIP, "paths": left});
    }
    let ignored: Vec<&String> = found.intersection(ordinary).collect();
    json!({"verdict": "round-trips", "ignored_ordinary": ignored})
}

/// Whether what a program saved is what a fresh run reads back. SAVED and RELOADED map a record key to its value.
///
/// A key that is saved but not read back is `dropped`, a key whose value differs is `changed`; either one is `did not
/// round-trip` (the file or registry value can be intact while the program's own loader loses it).
pub fn values_round_trip(saved: &Value, reloaded: &Value) -> Value {
    let (saved_keys, reloaded_keys) = (keys(saved), keys(reloaded));
    let (mut dropped, mut changed) = (Vec::new(), Vec::new());
    for key in &saved_keys {
        match reloaded.get(*key) {
            None => dropped.push(json!({"key": key, "value": saved[*key]})),
            Some(value) if !py_eq(value, &saved[*key]) => changed.push(json!({"key": key, "saved": saved[*key], "reloaded": value})),
            Some(_) => {}
        }
    }
    let appeared: Vec<&str> = reloaded_keys.difference(&saved_keys).copied().collect();
    let verdict = if dropped.is_empty() && changed.is_empty() { "round-trips" } else { NOT_ROUND_TRIP };
    json!({"verdict": verdict, "dropped": dropped, "changed": changed, "appeared": appeared})
}

/// What an intervention left in persistent stores, from four snapshots of the same stores: BASELINE (before anything ran),
/// CONTROL (after an ordinary run), INTERVENED (after the run with the intervention) and REMOVED (after the intervention was
/// taken away again, with nothing else changed).
///
/// * `ordinary`: changes the control run makes anyway; never blamed on the intervention;
/// * `caused`: paths the intervened run left different from the control run, each with whether it `survives_removal` and its
///   attribution: the observed WRITES (trace events `{event_id, site}`) when there are any, else `unattributed`;
/// * `round_trip`: values SAVED against RELOADED by a fresh run, when both are given.
pub fn footprint_report(
    baseline: &Value,
    control: &Value,
    intervened: &Value,
    removed: &Value,
    writes: Option<&[Value]>,
    saved: Option<&Value>,
    reloaded: Option<&Value>,
) -> Value {
    let ordinary = paths(&diff(baseline, control));
    let versus_control = diff(control, intervened);
    let left = paths(&diff(control, removed));
    let attribution: Vec<Value> = writes
        .unwrap_or(&[])
        .iter()
        .map(|write| json!({"event_id": write.get("event_id").cloned().unwrap_or(Value::Null), "site": write.get("site").cloned().unwrap_or(Value::Null)}))
        .collect();
    let attribution = if attribution.is_empty() { json!("unattributed") } else { Value::Array(attribution) };
    let listed = |key: &str, path: &str| versus_control[key].as_array().is_some_and(|items| items.iter().any(|item| item == path));
    let mut caused = Vec::new();
    for path in paths(&versus_control) {
        let change = if listed("added", &path) {
            "added"
        } else if listed("removed", &path) {
            "removed"
        } else {
            "changed"
        };
        let survives = left.contains(&path);
        let classification = if survives {
            "intervention-caused, survives removing the intervention"
        } else {
            "intervention-caused, gone with the intervention"
        };
        caused.push(json!({"path": path, "change": change, "survives_removal": survives, "classification": classification, "attribution": attribution}));
    }
    let verdict = if caused.is_empty() { "none" } else { "caused" };
    let mut report = Map::new();
    report.insert("ordinary".into(), json!(ordinary));
    report.insert("caused".into(), Value::Array(caused));
    report.insert("removal".into(), round_trip(control, removed, None));
    report.insert("verdict".into(), json!(verdict));
    if let (Some(saved), Some(reloaded)) = (saved, reloaded) {
        report.insert("round_trip".into(), values_round_trip(saved, reloaded));
    }
    Value::Object(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::hex_sha256;
    use std::fs;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("hy-footprint-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn name_of(path: &Value) -> String {
        path.as_str().unwrap().rsplit(['\\', '/']).next().unwrap().to_owned()
    }

    fn names(list: &Value) -> Vec<String> {
        list.as_array().unwrap().iter().map(name_of).collect()
    }

    // test_trace_extras.Footprint.test_diff_classify_and_round_trip
    #[test]
    fn test_diff_classify_and_round_trip() {
        let folder = Folder::new("diff");
        let root = &folder.0;
        let roots = [root.clone()];
        fs::write(root.join("a.cfg"), "1").unwrap();
        fs::write(root.join("log.txt"), "x").unwrap();
        let s0 = snapshot(&roots, &[], &[]).unwrap();
        fs::write(root.join("a.cfg"), "2").unwrap(); // caused by the intervention
        fs::write(root.join("log.txt"), "xy").unwrap(); // ordinary: the control run changes it too
        fs::write(root.join("new.dat"), "n").unwrap();
        let s1 = snapshot(&roots, &[], &[]).unwrap();
        let d_int = diff(&s0, &s1);
        assert_eq!(d_int["changed"].as_array().unwrap().len(), 2);
        let log = normcase(&root.join("log.txt"));
        let control = json!({"added": [], "removed": [], "changed": [log]});
        let verdict = classify(&d_int, Some(&control));
        assert_eq!(verdict["verdict"], "caused");
        assert_eq!(names(&verdict["caused"]), ["a.cfg", "new.dat"]);
        assert_eq!(classify(&d_int, None), json!({"verdict": "unknown", "reason": "no control run", "caused": [], "ordinary": []}));
        fs::write(root.join("a.cfg"), "1").unwrap(); // revert, but forget new.dat
        let ordinary = BTreeSet::from([log.clone()]);
        let back = round_trip(&s0, &snapshot(&roots, &[], &[]).unwrap(), Some(&ordinary));
        assert_eq!(back["verdict"], NOT_ROUND_TRIP);
        assert_eq!(names(&back["paths"]), ["new.dat"]);
        fs::remove_file(root.join("new.dat")).unwrap();
        let back = round_trip(&s0, &snapshot(&roots, &[], &[]).unwrap(), Some(&ordinary));
        assert_eq!(back["verdict"], "round-trips");
        assert_eq!(names(&back["ignored_ordinary"]), ["log.txt"]);
    }

    #[test]
    fn a_snapshot_row_is_the_python_shape_and_ignore_filters() {
        let folder = Folder::new("row");
        let root = &folder.0;
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("a.cfg"), "hello").unwrap();
        fs::write(root.join("skip.tmp"), "x").unwrap();
        let snap = snapshot(std::slice::from_ref(root), &["skip.tmp".to_owned()], &[]).unwrap();
        let map = snap.as_object().unwrap();
        assert_eq!(map.len(), 1);
        let (key, row) = map.iter().next().unwrap();
        assert_eq!(key, &normcase(&root.join("sub").join("a.cfg")));
        assert_eq!(row, &json!({"size": 5, "sha256": hex_sha256(b"hello"), "readable": true}));
        assert_eq!(row.as_object().unwrap().keys().collect::<Vec<_>>(), ["size", "sha256", "readable"]);
        let single = snapshot(&[root.join("skip.tmp")], &[], &[]).unwrap();
        assert_eq!(single.as_object().unwrap().len(), 1);
        assert_eq!(snapshot(&[root.join("absent")], &[], &[]).unwrap(), json!({}));
    }

    #[test]
    fn an_unreadable_row_is_reported_from_either_side() {
        let good = json!({"size": 1, "sha256": "x", "readable": true});
        let bad = json!({"size": null, "sha256": null, "readable": false});
        let result = diff(&json!({"a": bad, "b": good, "c": bad}), &json!({"a": bad, "b": good, "d": bad}));
        assert_eq!(result, json!({"added": ["d"], "removed": ["c"], "changed": [], "unreadable": ["a", "c", "d"], "empty": false}));
        let result = diff(&json!({"a": bad}), &json!({"a": good}));
        assert_eq!(result["unreadable"], json!(["a"]));
        assert_eq!(result["changed"], json!(["a"]));
        let result = diff(&json!({"a": good}), &json!({"a": bad}));
        assert_eq!(result["unreadable"], json!([]));
        assert_eq!(diff(&json!({}), &json!({}))["empty"], true);
    }

    #[test]
    fn values_round_trip_compares_as_python_does() {
        let result = values_round_trip(&json!({"a": 1, "b": 2, "c": 1.0, "e": true}), &json!({"a": 1, "b": 3, "c": 1, "d": 9, "e": 1}));
        assert_eq!(
            result,
            json!({"verdict": NOT_ROUND_TRIP, "dropped": [], "changed": [{"key": "b", "saved": 2, "reloaded": 3}], "appeared": ["d"]})
        );
        let result = values_round_trip(&json!({"a": [1]}), &json!({}));
        assert_eq!(result["dropped"], json!([{"key": "a", "value": [1]}]));
        assert_eq!(values_round_trip(&json!({}), &json!({}))["verdict"], "round-trips");
    }

    #[test]
    fn the_report_separates_ordinary_from_caused_and_says_what_survives() {
        let row = |hash: &str| json!({"size": 1, "sha256": hash, "readable": true});
        let baseline = json!({"log": row("0"), "cfg": row("0")});
        let control = json!({"log": row("1"), "cfg": row("0")});
        let intervened = json!({"log": row("1"), "cfg": row("9"), "new": row("9")});
        let removed = json!({"log": row("1"), "cfg": row("9")});
        let writes = [json!({"event_id": "e1", "site": "s", "other": 1}), json!({"site": "t"})];
        let report =
            footprint_report(&baseline, &control, &intervened, &removed, Some(&writes), Some(&json!({"k": 1})), Some(&json!({"k": 1})));
        assert_eq!(report["ordinary"], json!(["log"]));
        assert_eq!(report["verdict"], "caused");
        let attribution = json!([{"event_id": "e1", "site": "s"}, {"event_id": null, "site": "t"}]);
        assert_eq!(
            report["caused"],
            json!([
                {"path": "cfg", "change": "changed", "survives_removal": true,
                 "classification": "intervention-caused, survives removing the intervention", "attribution": attribution},
                {"path": "new", "change": "added", "survives_removal": false,
                 "classification": "intervention-caused, gone with the intervention", "attribution": attribution}
            ])
        );
        assert_eq!(report["removal"], json!({"verdict": NOT_ROUND_TRIP, "paths": ["cfg"]}));
        assert_eq!(report["round_trip"]["verdict"], "round-trips");
        assert_eq!(report.as_object().unwrap().keys().collect::<Vec<_>>(), ["ordinary", "caused", "removal", "verdict", "round_trip"]);
        let same = footprint_report(&baseline, &baseline, &baseline, &baseline, None, None, None);
        assert_eq!(same["verdict"], "none");
        assert!(same.get("round_trip").is_none());
        let unattributed = footprint_report(&baseline, &control, &intervened, &removed, None, None, None);
        assert_eq!(unattributed["caused"][0]["attribution"], "unattributed");
    }

    // test_trace_footprint.FixtureRoundTrips.test_persist_exe_an_injected_write_survives_removing_it_and_a_second_save_restores_it (stores_of)
    #[test]
    fn stores_resolve_under_the_base_and_keys_are_kept_apart() {
        let profile = crate::profile::load_baseline().unwrap();
        let base = PathBuf::from("base-folder");
        let (files, keys) = stores_of(&profile, &base);
        assert!(files.contains(&base.join("persist.sav")), "{files:?}");
        assert!(
            keys.iter().all(|key| key.to_lowercase().starts_with("hkcu") || key.to_lowercase().starts_with("hkey_current_user")),
            "{keys:?}"
        );
    }

    // test_trace_footprint.RegistrySnapshot.test_declared_keys_only_and_only_hkcu
    #[test]
    fn test_declared_keys_only_and_only_hkcu() {
        assert_eq!(registry_subkey("HKCU\\Software\\X").unwrap(), "Software\\X");
        assert_eq!(registry_subkey("HKEY_CURRENT_USER/Software/X").unwrap(), "Software\\X");
        assert_eq!(registry_subkey("hkcu:\\Software\\X\\").unwrap(), "Software\\X");
        for bad in ["HKLM\\Software\\X", "HKCU", "HKCU\\", "Software\\X", "HKU\\.DEFAULT\\X"] {
            registry_subkey(bad).unwrap_err();
        }
        assert_eq!(registry_subkey("HKCU").unwrap_err().0, "a declared registry key is below HKCU, not the hive itself");
        assert_eq!(registry_subkey("HKLM\\X").unwrap_err().0, "only HKCU keys can be declared in a footprint, got 'HKLM\\\\X'");
        snapshot(&[], &[], &["HKLM\\Software\\Microsoft".to_owned()]).unwrap_err();
    }

    #[cfg(windows)]
    mod registry_tests {
        use super::*;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE, REG_OPTION_NON_VOLATILE,
            REG_QWORD, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegSetValueExW,
        };

        fn wide(text: &str) -> Vec<u16> {
            text.encode_utf16().chain(std::iter::once(0)).collect()
        }

        /// A scratch key under `Software\HydraFootprintTest`, deleted when dropped.
        struct TestKey(String);

        impl TestKey {
            fn new(name: &str) -> Self {
                Self(format!("Software\\HydraFootprintTestRust\\{name}-{}", std::process::id()))
            }

            fn declared(&self) -> Vec<String> {
                vec![format!("HKCU\\{}", self.0)]
            }

            fn open(&self, sub: &str) -> HKEY {
                let path = wide(&format!("{}{sub}", self.0));
                let mut handle: HKEY = std::ptr::null_mut();
                // SAFETY: `path` is NUL-terminated; the optional parameters are null and `handle` is a local.
                let status = unsafe {
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        path.as_ptr(),
                        0,
                        std::ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_ALL_ACCESS,
                        std::ptr::null(),
                        &mut handle,
                        std::ptr::null_mut(),
                    )
                };
                assert_eq!(status, ERROR_SUCCESS);
                handle
            }

            fn put(&self, sub: &str, name: &str, kind: u32, data: &[u8]) {
                let handle = self.open(sub);
                let name = wide(name);
                // SAFETY: the handle is open, the name is NUL-terminated and the pointer and length describe DATA.
                let status = unsafe { RegSetValueExW(handle, name.as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
                assert_eq!(status, ERROR_SUCCESS);
                // SAFETY: opened above.
                unsafe { RegCloseKey(handle) };
            }

            fn put_text(&self, sub: &str, name: &str, kind: u32, text: &str) {
                let bytes: Vec<u8> = wide(text).iter().flat_map(|unit| unit.to_le_bytes()).collect();
                self.put(sub, name, kind, &bytes);
            }

            fn delete_value(&self, sub: &str, name: &str) {
                let handle = self.open(sub);
                let name = wide(name);
                // SAFETY: the handle is open and the name NUL-terminated.
                let status = unsafe { RegDeleteValueW(handle, name.as_ptr()) };
                assert_eq!(status, ERROR_SUCCESS);
                // SAFETY: opened above.
                unsafe { RegCloseKey(handle) };
            }
        }

        impl Drop for TestKey {
            fn drop(&mut self) {
                let path = wide(&self.0);
                // SAFETY: the path is NUL-terminated.
                unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr()) };
            }
        }

        // test_trace_footprint.RegistrySnapshot.test_values_keys_and_subkeys_are_diffed_and_round_trip
        #[test]
        fn test_values_keys_and_subkeys_are_diffed_and_round_trip() {
            let key = TestKey::new("diff");
            let declared = key.declared();
            let snap = |declared: &[String]| snapshot(&[], &[], declared).unwrap();
            assert_eq!(snap(&declared), json!({})); // a key that does not exist contributes nothing
            key.put_text("", "Mode", REG_SZ, "A");
            key.put("\\child", "Count", REG_DWORD, &3u32.to_le_bytes());
            let before = snap(&declared);
            let rows = before.as_object().unwrap();
            assert_eq!(rows.len(), 4); // the key, Mode, the child key, Count
            assert!(rows.values().all(|row| row["sha256"].is_string()));
            assert!(!before.to_string().contains("\"A\""), "the data is hashed, never copied");
            key.put_text("", "Mode", REG_SZ, "B");
            key.put("\\child", "Extra", REG_BINARY, &[1, 2]);
            let after = snap(&declared);
            let changes = diff(&before, &after);
            assert_eq!(names(&changes["changed"]), ["mode"]);
            assert_eq!(names(&changes["added"]), ["extra"]);
            assert_eq!(round_trip(&before, &after, None)["verdict"], NOT_ROUND_TRIP);
            key.put_text("", "Mode", REG_SZ, "A");
            key.delete_value("\\child", "Extra");
            assert_eq!(round_trip(&before, &snap(&declared), None)["verdict"], "round-trips");
        }

        // test_trace_footprint.RegistrySnapshot.test_a_file_and_a_key_share_one_snapshot
        #[test]
        fn test_a_file_and_a_key_share_one_snapshot() {
            let folder = Folder::new("share");
            let key = TestKey::new("share");
            fs::write(folder.0.join("a.cfg"), "1").unwrap();
            key.put_text("", "Mode", REG_SZ, "A");
            let roots = [folder.0.clone()];
            let s0 = snapshot(&roots, &[], &key.declared()).unwrap();
            let mut kinds: Vec<&str> = s0.as_object().unwrap().keys().map(|k| if k.starts_with("reg:") { "reg" } else { "file" }).collect();
            kinds.sort_unstable();
            assert_eq!(kinds, ["file", "reg", "reg"]);
            key.put_text("", "Mode", REG_SZ, "B");
            let s1 = snapshot(&roots, &[], &key.declared()).unwrap();
            assert_eq!(diff(&s0, &s1)["changed"].as_array().unwrap().len(), 1);
        }

        // test_trace_footprint.FixtureRoundTrips.test_trace_app_registry_value_is_seen_while_the_run_is_in_progress
        #[test]
        fn test_trace_app_registry_value_is_seen_while_the_run_is_in_progress() {
            let key = TestKey::new("progress");
            let declared = key.declared();
            let before = snapshot(&[], &[], &declared).unwrap();
            key.put_text("", "Mode", REG_SZ, "A");
            let during = snapshot(&[], &[], &declared).unwrap();
            assert_eq!(diff(&before, &during)["added"].as_array().unwrap().len(), 2);
        }

        /// The value shapes against `sha256(str(kind) + NUL + repr(data))` as `winreg.EnumValue` hands them to Python. The
        /// expected text here was read from CPython's `Py_Reg2Py`; `profile_diff.rs` checks them against the real thing.
        #[test]
        fn value_types_hash_the_python_repr() {
            let key = TestKey::new("types");
            key.put_text("", "sz", REG_SZ, "a'b\u{e9}");
            key.put_text("", "expand", REG_EXPAND_SZ, "%x%");
            key.put("", "dword", REG_DWORD, &7u32.to_le_bytes());
            key.put("", "qword", REG_QWORD, &(1u64 << 40).to_le_bytes());
            key.put("", "multi", REG_MULTI_SZ, &"a\0b\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
            key.put("", "bin", REG_BINARY, &[0, 255]);
            key.put("", "emptybin", REG_BINARY, &[]);
            key.put("", "none", REG_NONE, &[]);
            let snap = snapshot(&[], &[], &key.declared()).unwrap();
            let check = |name: &str, kind: u32, raw: &[u8]| {
                let row = &snap[format!("reg:{}\\{name}", key.0.to_lowercase())];
                let mut hashed = format!("{kind}\0").into_bytes();
                hashed.extend_from_slice(raw);
                assert_eq!(row, &json!({"size": raw.len(), "sha256": hex_sha256(&hashed), "readable": true, "type": kind}), "{name}");
            };
            check("sz", REG_SZ, "\"a'b\u{e9}\"".as_bytes());
            check("expand", REG_EXPAND_SZ, b"'%x%'");
            check("dword", REG_DWORD, b"7");
            check("qword", REG_QWORD, b"1099511627776");
            check("multi", REG_MULTI_SZ, b"['a', 'b']");
            check("bin", REG_BINARY, &[0, 255]);
            check("emptybin", REG_BINARY, b"None");
            check("none", REG_NONE, b"None");
        }
    }
}
