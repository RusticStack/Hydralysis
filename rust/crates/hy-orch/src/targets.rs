//! Named analysis targets: a saved project, one program in it, and its build hash.
//!
//! A target is registered by prepare (a fresh analysis) or adopt (an analysed project that already exists). Adopting opens the
//! project in place through the engine's read-only view: nothing is copied, imported or written, and the program's recorded
//! SHA-256 must match the expected build before it is named. Older configuration entries (`{dir, name, program}`) keep working.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use hy_query::session::Engine;
use hy_store::config::{
    py_path_str, py_repr, py_str, py_truthy, read_json, resolved as resolve_path, root_path, unix_now, validate_project_path, write_json,
};
use hy_views::locks::locked;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::backends::{hex, mtime_ns, sha256};
use crate::fail::Fail;

type Res<T> = Result<T, Fail>;

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes.next().is_some_and(|byte| byte.is_ascii_alphanumeric());
    first_ok && name.len() <= 64 && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_sha(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn registry_path(settings: &Value) -> Res<PathBuf> {
    Ok(root_path(settings)?.join("targets.json"))
}

/// What `targets.json` names.
///
/// # Errors
/// A record that cannot be read.
pub fn registry(settings: &Value) -> Res<Map<String, Value>> {
    let data = read_json(&registry_path(settings)?)?;
    match data.get("targets") {
        None => Ok(Map::new()),
        Some(Value::Object(found)) => Ok(found.clone()),
        Some(_) => Err(Fail::delegate("targets.json holds targets that are not an object")),
    }
}

/// Registered targets, overridden by explicit configuration. A configured row keeps the registry's `lineage` link when the link
/// was made for its project and program: the first edit or publish of a target writes it in the registry alone.
///
/// # Errors
/// A record that cannot be read.
pub fn configured(settings: &Value) -> Res<Map<String, Value>> {
    let mut all = registry(settings)?;
    let explicit = ["targets", "projects"].iter().filter_map(|key| settings.get(*key)).find(|value| py_truthy(value));
    match explicit {
        None => {}
        Some(Value::Object(found)) => {
            for (name, entry) in found {
                let mut entry = entry.clone();
                if let (Some(row), Some(link)) = (entry.as_object_mut(), all.get(name).and_then(|registered| registered.get("lineage")))
                    && linked_here(row, link)
                {
                    row.insert("lineage".to_owned(), link.clone());
                }
                all.insert(name.clone(), entry);
            }
        }
        Some(_) => return Err(Fail::delegate("configured targets that are not an object")),
    }
    Ok(all)
}

fn linked_here(row: &Map<String, Value>, link: &Value) -> bool {
    let program = row.get("program").and_then(Value::as_str).unwrap_or_default();
    let origin = link.get("origin_key").and_then(Value::as_str).filter(|key| !key.is_empty());
    !program.is_empty()
        && link.get("id").and_then(Value::as_str).is_some_and(|id| !id.is_empty())
        && origin.is_some_and(|origin| gpr_of(&Value::Object(row.clone())).is_ok_and(|gpr| target_key(&gpr, program) == origin))
}

/// NAMES now name the build in RECORD. A name of another build is refused and nothing changes.
///
/// # Errors
/// `ValueError` for a bad or taken name, `LockBusy`.
pub fn register(settings: &Value, names: &[String], record: &Value) -> Res<()> {
    let root = root_path(settings)?;
    let _guard = locked(&root.join(".targets.lock"), 5.0, "target registry")?;
    let path = registry_path(settings)?;
    let mut data = read_json(&path)?;
    if data.is_empty() {
        data.insert("version".to_owned(), json!(2));
        data.insert("targets".to_owned(), json!({}));
    }
    let Some(Value::Object(targets)) = data.get_mut("targets") else {
        return Err(Fail::delegate("targets.json without targets"));
    };
    let digest = &record["sha256"];
    for name in names {
        if !valid_name(name) {
            return Err(Fail::value("target must be a simple 1..64 character name"));
        }
        if let Some(existing) = targets.get(name) {
            let theirs = existing.get("sha256").filter(|value| py_truthy(value));
            if let Some(theirs) = theirs.filter(|theirs| *theirs != digest) {
                let shown: String = py_str(theirs).chars().take(12).collect();
                return Err(Fail::value(format!("target {name} already names another build ({shown}); choose a new target")));
            }
        }
    }
    for name in names {
        targets.insert(name.clone(), record.clone());
    }
    data.insert("version".to_owned(), json!(2));
    write_json(&path, &Value::Object(data))?;
    Ok(())
}

fn hashed() -> &'static Mutex<HashMap<String, String>> {
    static HASHED: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    HASHED.get_or_init(Mutex::default)
}

/// A build is hashed once per (path, size, mtime), in `hash-cache.json`.
///
/// # Errors
/// `ValueError` when the build changed while it was hashed; an OS error is a [`Fail::Delegate`].
pub fn exe_sha256(settings: &Value, exe: &str) -> Res<String> {
    let path = resolve_path(Path::new(exe));
    let stat = std::fs::metadata(&path)?;
    let key = format!("{}|{}|{}", path.to_string_lossy().to_lowercase(), stat.len(), mtime_ns(&stat));
    if let Some(known) = hashed().lock().unwrap_or_else(PoisonError::into_inner).get(&key) {
        return Ok(known.clone());
    }
    let cache_path = root_path(settings)?.join("hash-cache.json");
    let cache = read_json(&cache_path)?;
    if let Some(found) = cache.get(&key).filter(|value| py_truthy(value)).and_then(Value::as_str) {
        hashed().lock().unwrap_or_else(PoisonError::into_inner).insert(key, found.to_owned());
        return Ok(found.to_owned());
    }
    let digest = sha256(&path)?;
    let after = std::fs::metadata(&path)?;
    if (after.len(), mtime_ns(&after)) != (stat.len(), mtime_ns(&stat)) {
        return Err(Fail::value(format!("binary changed while hashing; use a stable build: {}", path.display())));
    }
    // a lost race for the cache only costs the next process one hash
    if let Ok(_guard) = locked(&cache_path.with_extension("lock"), 5.0, "hash cache")
        && let Ok(mut cache) = read_json(&cache_path)
    {
        cache.insert(key.clone(), Value::String(digest.clone()));
        if cache.len() > 512 {
            let skip = cache.len() - 512;
            cache = cache.into_iter().skip(skip).collect();
        }
        let _ = write_json(&cache_path, &Value::Object(cache));
    }
    hashed().lock().unwrap_or_else(PoisonError::into_inner).insert(key, digest.clone());
    Ok(digest)
}

/// # Errors
/// `ValueError` for a target with no project.
pub fn gpr_of(item: &Value) -> Res<String> {
    let truthy = |key: &str| item.get(key).filter(|value| py_truthy(value)).map(py_str);
    if let Some(gpr) = truthy("gpr") {
        return Ok(gpr);
    }
    match (truthy("dir"), truthy("name")) {
        (Some(folder), Some(name)) => Ok(Path::new(&folder).join(format!("{name}.gpr")).to_string_lossy().into_owned()),
        (Some(folder), None) => Ok(folder),
        _ => Err(Fail::value("target has no project: set gpr (the .gpr, its folder or a parent)")),
    }
}

/// The target NAME, verified: `name, gpr, program, sha256, exe, key, scripts`, and for a target with a lineage the head
/// generation's `gpr`, its stored `key`, `lineage` and `adopted_gpr`.
///
/// # Errors
/// `ValueError` for an unknown or unverifiable target; an OS error is a [`Fail::Delegate`].
pub fn resolve(settings: &Value, name: &str) -> Res<Value> {
    let targets = configured(settings)?;
    let Some(item) = targets.get(name) else {
        let mut known: Vec<&str> = targets.keys().map(String::as_str).collect();
        known.sort_unstable();
        let listed = if known.is_empty() { "(none)".to_owned() } else { known.join(", ") };
        return Err(Fail::value(format!(
            "no analysis target {}; known: {listed}. Register one with prepare action=adopt (an analysed project) or prepare action=start (a fresh executable)",
            py_repr(&Value::String(name.to_owned()))
        )));
    };
    if !item.is_object() {
        return Err(Fail::delegate("a target that is not an object"));
    }
    let mut expected = item.get("sha256").filter(|value| py_truthy(value)).map(py_str).unwrap_or_default().to_lowercase();
    if let Some(exe) = item.get("exe").filter(|value| py_truthy(value)) {
        let exe = py_str(exe);
        let actual = exe_sha256(settings, &exe)?;
        if !expected.is_empty() && expected != actual {
            return Err(Fail::value(format!("target {name}: the configured sha256 does not match {exe}; verify the build")));
        }
        expected = actual;
    }
    if !valid_sha(&expected) {
        return Err(Fail::value(format!("target {name} needs exe or a full sha256 to verify the analysed program")));
    }
    let program = item.get("program").filter(|value| py_truthy(value)).map(py_str).unwrap_or_default();
    if program.is_empty() {
        return Err(Fail::value(format!("target {name} has no program")));
    }
    let gpr = gpr_of(item)?;
    validate_project_path(Path::new(&gpr))?;
    let key = target_key(&gpr, &program);
    let mut answer = json!({"name": name, "gpr": gpr, "program": program, "sha256": expected,
        "exe": item.get("exe").cloned().unwrap_or_else(|| json!("")), "key": key,
        "scripts": item.get("scripts").cloned().unwrap_or_else(|| json!(""))});
    // A target with a lineage resolves to the head generation of CURRENT.log; the registry's `gpr` stays the adopted project.
    let changes = hy_store::lineage::resolve(settings, item)?;
    if let (Some(answer), Some(changes)) = (answer.as_object_mut(), changes.as_object()) {
        answer.extend(changes.iter().map(|(field, value)| (field.clone(), value.clone())));
    }
    Ok(answer)
}

/// A stable identity for one program of one project, for overlays and working copies.
#[must_use]
pub fn target_key(gpr: &str, program: &str) -> String {
    let normal = resolve_path(Path::new(gpr)).to_string_lossy().to_lowercase();
    let digest = Sha256::digest(format!("{normal}\n{}", program.trim_start_matches('/')).as_bytes());
    hex(&digest)[..16].to_owned()
}

#[must_use]
pub fn default_name(stem: &str, digest: &str) -> String {
    let safe: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' }).collect();
    let trimmed = safe.trim_matches(['-', '.', '_']);
    let head: String = trimmed.chars().take(45).collect();
    format!("{head}-{}", &digest[..12.min(digest.len())])
}

/// The last part of a program's project path, its extension off.
fn stem_of(project_path: &str) -> String {
    Path::new(project_path).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default()
}

fn fields(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(key, value)| (key.to_owned(), value)).collect()
}

fn programs_of(listing: &Value) -> Vec<Value> {
    listing["entries"]
        .as_array()
        .map_or_else(Vec::new, |entries| entries.iter().filter(|entry| entry.get("program").is_some_and(py_truthy)).cloned().collect())
}

#[derive(Debug, Clone, Default)]
pub struct AdoptRequest {
    pub path: String,
    pub exe: String,
    pub expected: String,
    pub program: String,
    pub target: String,
}

/// Register an analysed project without importing, copying or writing it.
///
/// # Errors
/// `ValueError` for a refusal; the engine's own errors.
pub fn adopt(settings: &Value, engine: &dyn Engine, request: &AdoptRequest) -> Res<Value> {
    if request.path.is_empty() {
        return Err(Fail::value("adopt requires path: the .gpr, its folder, or a parent folder with one project"));
    }
    let expanded = expand_user(&request.path);
    let source = PathBuf::from(&expanded);
    if !source.exists() {
        let shown = py_path_str(&expanded).ok_or_else(|| Fail::delegate("a path pathlib reads in its own way"))?;
        return Err(Fail::value(format!("adopt path does not exist: {shown}")));
    }
    validate_project_path(&source)?;
    let mut expected = request.expected.to_lowercase();
    if !expected.is_empty() && !valid_sha(&expected) {
        return Err(Fail::value("sha256 must be the full 64-hex build hash"));
    }
    if !request.exe.is_empty() {
        let actual = exe_sha256(settings, &request.exe)?;
        if !expected.is_empty() && actual != expected {
            return Err(Fail::value(format!("sha256 does not match exe {} ({actual})", request.exe)));
        }
        expected = actual;
    }
    let before = signature(&source);
    let opened = engine.call("open_project", &fields(vec![("path", json!(resolve_path(&source).to_string_lossy()))]))?;
    let mut asked = fields(vec![("project", opened["id"].clone()), ("programsOnly", json!(true)), ("limit", json!(200))]);
    if !expected.is_empty() {
        asked.insert("sha256".to_owned(), json!(expected));
    }
    let listing = engine.call("list", &asked)?;
    let mut programs = programs_of(&listing);
    let listed_before = programs.len();
    if !request.program.is_empty() {
        let rooted = format!("/{}", request.program.trim_start_matches('/'));
        let wanted = |entry: &Value| {
            let path = entry.get("path").and_then(Value::as_str);
            path == Some(request.program.as_str())
                || path == Some(rooted.as_str())
                || entry.get("name").and_then(Value::as_str) == Some(request.program.as_str())
        };
        programs.retain(wanted);
    }
    let shown = |entry: &Value, key: &str| entry.get(key).cloned().unwrap_or(Value::Null);
    let candidates: Vec<Value> = programs
        .iter()
        .map(|entry| json!({"program": entry["path"], "sha256": shown(entry, "sha256"), "format": shown(entry, "format"), "language": shown(entry, "language")}))
        .collect();
    if expected.is_empty() {
        return Ok(
            json!({"kind": "adopt", "state": "needs_build_hash", "registered": false, "project": opened["gpr"], "candidates": candidates,
            "reason": "pass exe (the executable you own) or its sha256; adopt names a target only after the program's recorded hash matches the build"}),
        );
    }
    if programs.len() != 1 {
        let (state, reason) = if programs.is_empty() {
            ("no_match", "no program with this SHA-256 in the project")
        } else {
            ("ambiguous", "several programs match; pass program")
        };
        return Ok(
            json!({"kind": "adopt", "state": state, "registered": false, "project": opened["gpr"], "sha256": expected, "candidates": candidates, "reason": reason}),
        );
    }
    let chosen = &programs[0];
    let info = engine.call("open_program", &fields(vec![("path", chosen["path"].clone()), ("project", opened["id"].clone())]))?;
    let recorded = info.get("sha256").map(py_str).unwrap_or_default();
    if recorded.to_lowercase() != expected {
        return Err(Fail::value(format!(
            "opened program reports SHA-256 {}, not {expected}; nothing registered",
            info.get("sha256").map_or_else(|| "None".to_owned(), py_str)
        )));
    }
    if !info.get("analyzed").is_some_and(py_truthy) {
        return Err(Fail::value(format!(
            "{} in {} is not analysed; prepare a fresh analysis instead",
            py_str(&chosen["path"]),
            py_str(&opened["gpr"])
        )));
    }
    let chosen_path = py_str(&chosen["path"]);
    let name = if request.target.is_empty() { default_name(&stem_of(&chosen_path), &expected) } else { request.target.clone() };
    let exe_text =
        if request.exe.is_empty() { String::new() } else { resolve_path(Path::new(&request.exe)).to_string_lossy().into_owned() };
    let got = |key: &str| info.get(key).cloned().unwrap_or(Value::Null);
    let record = json!({"gpr": opened["gpr"], "program": chosen["path"], "sha256": expected, "exe": exe_text, "adopted_at": unix_now(),
        "functions": got("functions"), "image_base": got("imageBase"), "project_revision": opened.get("revision").cloned().unwrap_or(Value::Null), "engine": "hydra"});
    register(settings, std::slice::from_ref(&name), &record)?;
    // `copied` and `imported` are observed, not asserted
    let again =
        engine.call("list", &fields(vec![("project", opened["id"].clone()), ("programsOnly", json!(true)), ("limit", json!(200))]))?;
    let imported = programs_of(&again).len() != listed_before;
    let copied = !inside(&py_str(&opened["gpr"]), &source);
    let written = signature(&source) != before;
    let changes: Vec<&str> = [("copied", copied), ("imported", imported), ("written", written)]
        .into_iter()
        .filter(|(_, flag)| *flag)
        .map(|(word, _)| word)
        .collect();
    let note = if changes.is_empty() {
        "opened in place through a read-only view: no lock, no copy, no write".to_owned()
    } else {
        format!("opened through the engine, but the observation found a change: {}", changes.join(", "))
    };
    let mut reply = json!({"kind": "adopt", "state": "registered", "registered": true, "target": name});
    if let (Some(reply), Some(record)) = (reply.as_object_mut(), record.as_object()) {
        reply.extend(record.iter().map(|(key, value)| (key.clone(), value.clone())));
        reply.insert("copied".to_owned(), json!(copied));
        reply.insert("imported".to_owned(), json!(imported));
        reply.insert("written".to_owned(), json!(written));
        reply.insert("note".to_owned(), json!(note));
    }
    Ok(reply)
}

pub(crate) fn expand_user(text: &str) -> String {
    match text.strip_prefix('~').filter(|rest| rest.is_empty() || rest.starts_with(['/', '\\'])) {
        Some(rest) => std::env::home_dir().map_or_else(|| text.to_owned(), |home| format!("{}{rest}", home.display())),
        None => text.to_owned(),
    }
}

/// Whether the opened project's path lies under what the caller named.
fn inside(gpr: &str, source: &Path) -> bool {
    let folder = if source.is_dir() { source } else { source.parent().unwrap_or(source) };
    let base = resolve_path(folder).to_string_lossy().to_lowercase();
    Path::new(&resolve_path(Path::new(gpr)).to_string_lossy().to_lowercase()).starts_with(base)
}

/// (files, bytes, newest mtime) under the project folder, from stat alone.
fn signature(source: &Path) -> (u64, u64, i128) {
    let folder = if source.is_dir() { source } else { source.parent().unwrap_or(source) };
    let mut totals = (0, 0, 0);
    let mut pending = vec![folder.to_path_buf()];
    while let Some(current) = pending.pop() {
        for item in std::fs::read_dir(&current).into_iter().flatten().flatten() {
            let Ok(info) = std::fs::metadata(item.path()) else { continue };
            if info.is_dir() {
                pending.push(item.path());
                continue;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            if info.is_file() && !name.ends_with(".lock") && !name.ends_with(".lock~") && name != "projectState" {
                totals.0 += 1;
                totals.1 += info.len();
                totals.2 = totals.2.max(mtime_ns(&info));
            }
        }
    }
    totals
}
