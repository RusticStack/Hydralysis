//! The view store: `overlays/<key>.json` (version 3, sealed snapshot plus append log) and what is derived from it.
//!
//! The snapshot-plus-log mechanics are `hy_store::storelog`, whose cache keeps the clean store a mutation leaves parsed, see
//! [`OpenStore`]. The host injects the check of a record's options, see [`set_validator`].

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::layout::{Settings, root_path};
use crate::queue::MAX_HISTORY_BYTES;
use crate::records::truthy;
use crate::revisions;
use hy_core::sealed::{self, Kind, ReadOptions};

pub const STORE_VERSION: i64 = 3;
pub const MAX_OVERLAYS: usize = 4096;
pub const MAX_CHANGESETS: usize = 200;

/// A store in its version-3 shape (a JSON object with the keys of [`empty_store`]).
pub type Store = Map<String, Value>;
/// A resolved target: at least `key`, `sha256`, optionally `lineage`, `view`.
pub type Target = Map<String, Value>;

/// Checks and normalises a record's options. The default accepts an object unchanged (a clean stored record is a fixed point
/// of the host's validator).
pub type Validator = fn(&Value) -> Result<Value>;

fn default_validator(options: &Value) -> Result<Value> {
    match options {
        Value::Object(_) => Ok(options.clone()),
        Value::Null => Ok(json!({})),
        _ => Err(Error::value("options must be an object")),
    }
}

static VALIDATOR: RwLock<Validator> = RwLock::new(default_validator);

pub fn set_validator(v: Validator) {
    *VALIDATOR.write().unwrap() = v;
}

pub fn default_base() -> Value {
    json!({"lineage": "", "generation": 0})
}

fn tstr<'a>(target: &'a Target, key: &str) -> &'a str {
    target.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `{lineage, generation}` the head generation gives a view, or `None` for a target with no lineage.
pub fn lineage_binding(target: &Target) -> Option<Value> {
    let link = target.get("lineage").filter(|l| truthy(l))?;
    Some(json!({"lineage": link.get("id"), "generation": link.get("generation")}))
}

pub fn store_path(settings: &Settings, target: &Target) -> Result<PathBuf> {
    let key = tstr(target, "key");
    let ok = !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return Err(Error::value("invalid overlay target key"));
    }
    Ok(root_path(settings).join("overlays").join(format!("{key}.json")))
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The sealed store record, or `None` when no store was ever written. A version-3 file whose seal was stripped is
/// `store_corrupt`, not a pre-seal record.
pub fn store_record(path: &Path) -> Result<Option<Value>> {
    let limit = MAX_HISTORY_BYTES + 4096;
    let (kind, value, _) = sealed::inspect_file(path, Some(limit), false)?;
    match (kind, value) {
        (Kind::Sealed, Some(v)) => Ok(Some(v)),
        (Kind::Unsealed, Some(v)) => {
            if matches!(v.get("version").and_then(Value::as_i64), Some(1 | 2)) {
                return Ok(Some(v));
            }
            let backup = sealed::backup_path(path);
            Err(hy_core::Error::store_corrupt(
                path,
                &backup,
                vec![(file_name(path), "no seal (a version-3 store is always sealed)".into()), (file_name(&backup), "not tried".into())],
            )
            .into())
        }
        _ => {
            let options = ReadOptions { max_bytes: Some(limit), ..ReadOptions::default() };
            let (v, _) = sealed::read_sealed_info(path, &options, Some(Value::Null))?;
            Ok(if v.is_null() { None } else { Some(v) })
        }
    }
}

fn is_hex32(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `{id, address, options}` of a record, validated.
pub fn edit_of(value: &Map<String, Value>) -> Result<Map<String, Value>> {
    if value.keys().any(|k| !matches!(k.as_str(), "id" | "address" | "options")) {
        return Err(Error::value("overlay edit accepts id, address and options"));
    }
    edit_fields(value)
}

/// [`edit_of`] for a map that may hold other keys (a stored record): only `id`, `address` and `options` are read.
fn edit_fields(value: &Map<String, Value>) -> Result<Map<String, Value>> {
    let validate = *VALIDATOR.read().unwrap();
    let options = validate(value.get("options").unwrap_or(&Value::Null))?;
    let address = match value.get("address") {
        None => "",
        Some(Value::String(s)) if s.chars().count() <= 128 && !s.contains('\0') => s.as_str(),
        _ => {
            return Err(Error::value("overlay address must be text of at most 128 characters"));
        }
    };
    if !address.is_empty() {
        let digits = address.strip_prefix("0x").unwrap_or(address);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::value("overlay address must be a numeric Ghidra VA"));
        }
    }
    let kind = options.get("kind").and_then(Value::as_str).unwrap_or_default();
    if !["struct", "batch", "import_types", "import_archive"].contains(&kind) && address.is_empty() {
        return Err(Error::value("this type edit requires a Ghidra VA"));
    }
    let id = match value.get("id") {
        Some(v) if truthy(v) => v.as_str().filter(|s| is_hex32(s)).map(str::to_string),
        _ => {
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("OS randomness");
            Some(hex::encode(b))
        }
    };
    let Some(id) = id else {
        return Err(Error::value("overlay id must be 32 lowercase hexadecimal characters"));
    };
    let mut out = Map::new();
    out.insert("id".into(), json!(id));
    out.insert("address".into(), json!(address));
    out.insert("options".into(), options);
    Ok(out)
}

/// One stored record as a v3 record. A record without effects (v1, v2) keeps `effects: null` and `before_unknown`.
pub fn clean_record(item: &Value, position: usize, previous_seq: i64) -> Result<Value> {
    let Value::Object(item) = item else {
        return Err(Error::value("overlay history holds a record that is not an object"));
    };
    let mut clean = edit_fields(item)?;
    for key in ["by", "at", "batch"] {
        if let Some(v) = item.get(key) {
            clean.insert(key.into(), v.clone());
        }
    }
    let seq = match item.get("seq") {
        None => Some(position as i64 + 1),
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    };
    let id = clean["id"].as_str().unwrap_or_default().to_string();
    let Some(seq) = seq.filter(|s| *s > previous_seq) else {
        return Err(Error::value(format!("overlay record {id} has a sequence number out of order")));
    };
    clean.insert("seq".into(), json!(seq));
    let effects = revisions::clean_effects(item.get("effects"))?;
    let unknown = effects.is_none() || item.get("before_unknown").is_some_and(truthy);
    clean.insert("effects".into(), effects.map_or(Value::Null, Value::Array));
    if unknown {
        clean.insert("before_unknown".into(), json!(true));
    }
    for key in ["imported_from", "merged_from"] {
        if let Some(v) = item.get(key) {
            clean.insert(key.into(), v.clone());
        }
    }
    Ok(Value::Object(clean))
}

pub fn digest_of<S: AsRef<str>>(ids: &[S]) -> String {
    let joined: Vec<&str> = ids.iter().map(AsRef::as_ref).collect();
    hex::encode(Sha256::digest(joined.join("\n").as_bytes()))
}

/// The committed-id set (D32): one entry per cid, `ids` authoritative, `ids_sha256` over the sorted ids.
pub fn clean_commits(raw: Option<&Value>) -> Result<Vec<Value>> {
    let list = match raw {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(Error::value("overlay commits must be a list")),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut clean = Vec::new();
    for entry in list {
        let cid = entry.get("cid").and_then(Value::as_str);
        let ids = entry.get("ids").and_then(Value::as_array).filter(|a| a.iter().all(Value::is_string));
        let (Some(cid), Some(ids)) = (cid, ids) else {
            return Err(Error::value("an overlay commit entry needs a cid and a list of ids"));
        };
        if !seen.insert(cid.to_string()) {
            return Err(Error::value(format!("overlay commits repeat cid {cid}")));
        }
        let mut sorted: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
        sorted.sort_unstable();
        let digest = digest_of(&sorted);
        if entry.get("ids_sha256").is_some_and(|d| d.as_str() != Some(digest.as_str())) {
            return Err(Error::value(format!("overlay commit {cid} does not match its ids_sha256")));
        }
        let mut merged = entry.as_object().cloned().unwrap_or_default();
        merged.insert("ids_sha256".into(), json!(digest));
        merged.insert("reverted".into(), json!(entry.get("reverted").is_some_and(truthy)));
        clean.push(Value::Object(merged));
    }
    Ok(clean)
}

/// `published_through` (4.8): destination view -> the highest `seq` of this view's records already merged there.
pub fn clean_through(raw: Option<&Value>) -> Value {
    let Some(map) = raw.and_then(Value::as_object) else {
        return json!({});
    };
    Value::Object(
        map.iter().filter(|(_, v)| v.is_i64() && v.as_i64().is_some_and(|n| n >= 0)).map(|(k, v)| (k.clone(), v.clone())).collect(),
    )
}

/// The publish queue's bookkeeping in this view (4.10): one entry per changeset settled here.
pub fn clean_changesets(raw: Option<&Value>) -> Vec<Value> {
    let mut kept: Vec<Value> =
        raw.and_then(Value::as_array).into_iter().flatten().filter(|i| i.get("csid").is_some_and(Value::is_string)).cloned().collect();
    let skip = kept.len().saturating_sub(MAX_CHANGESETS);
    kept.split_off(skip)
}

pub fn empty_store(sha256: &str) -> Store {
    let v = json!({"version": STORE_VERSION, "sha256": sha256, "revision": 0, "base": default_base(), "edits": [], "reverted": [],
                   "journal": [], "commits": [], "archived": [], "stale": null, "published_through": {}, "changesets": []});
    let Value::Object(m) = v else { unreachable!() };
    m
}

fn reread_closure(path: PathBuf) -> impl Fn() -> hy_core::Result<Option<Value>> {
    move || {
        store_record(&path).map_err(|e| match e {
            Error::Core(c) => c,
            Error::View(v) => hy_core::Error::value(v.message),
            Error::Runtime(m) => hy_core::Error::value(m),
            Error::Engine(e) => hy_core::Error::value(e.text),
        })
    }
}

/// The store in its version-3 shape. A v1 or v2 file upgrades in memory (its `version` still says what was read) and on disk
/// at its first write.
pub fn load_store(settings: &Settings, target: &Target) -> Result<Store> {
    with_store(settings, target, Store::clone)
}

/// What READ makes of the store [`load_store`] answers, without a copy of it when this process holds it. The stores this
/// process holds are locked while READ runs, so it must not open one.
pub fn with_store<T>(settings: &Settings, target: &Target, read: impl FnOnce(&Store) -> T) -> Result<T> {
    let path = store_path(settings, target)?;
    refuse_oversized(&path)?;
    let sha = tstr(target, "sha256");
    let mut read = Some(read);
    let mut once = |store: &Store| read.take().map(|read| read(store));
    if let Some(answer) = hy_store::storelog::read_clean(&path, |held| if same_answer(held, sha) { once(held) } else { None }) {
        return Ok(answer);
    }
    // Kept parsed for the next read, as a mutation keeps it. Without the view lock the files may change while they are read:
    // then, and where `open_store` does not hold a store either, the answer comes from a reader that retries.
    if let Ok(Some(mut held)) = hy_store::storelog::hold(&path)
        && !held.is_clean()
    {
        let record = Value::Object(held.take_store());
        if held.is_current(&path) {
            let (store, settled) = clean_loaded(record, target, &path)?;
            let answer = once(&store);
            if settled {
                held.set_clean(store);
            } else {
                held.into_store();
            }
            return Ok(answer.expect("no store was read before"));
        }
        held.into_store();
    }
    let store = load_files(target, path)?;
    Ok(once(&store).expect("no store was read before"))
}

fn load_files(target: &Target, path: PathBuf) -> Result<Store> {
    let snapshot = store_record(&path)?;
    let reread = reread_closure(path.clone());
    let record = hy_store::storelog::read(&path, snapshot, Some(&reread))?;
    let Some(record) = record else {
        let mut fresh = empty_store(tstr(target, "sha256"));
        if let Some(b) = lineage_binding(target) {
            fresh.insert("base".into(), b); // a view created after a commit starts on the head generation
        }
        return Ok(fresh);
    };
    Ok(clean_loaded(record, target, &path)?.0)
}

fn refuse_oversized(path: &Path) -> Result<()> {
    if path.is_file() && std::fs::metadata(path)?.len() > MAX_HISTORY_BYTES {
        return Err(Error::value("overlay history exceeds 20 MiB; preserved for review"));
    }
    Ok(())
}

/// Whether a clean STORE is what `load_store` answers for a target of this build: a store with no records may follow the head
/// instead (which depends on the target), so that one is worked out every time, and it costs nothing.
fn same_answer(store: &Store, sha: &str) -> bool {
    store.get("sha256").and_then(Value::as_str) == Some(sha) && store.get("edits").and_then(Value::as_array).is_some_and(|e| !e.is_empty())
}

/// The record as `load_store` answers it, and whether that answer is the record itself: then writing the answer back changes
/// nothing, so the record can stand for it from now on.
fn clean_loaded(mut record: Value, target: &Target, path: &Path) -> Result<(Store, bool)> {
    let sha = tstr(target, "sha256");
    let binding = lineage_binding(target);
    let version = record.get("version").and_then(Value::as_i64);
    if !matches!(version, Some(1..=3)) || record.get("sha256").and_then(Value::as_str) != Some(sha) {
        return Err(Error::value(format!(
            "overlays at {} belong to another build or format; preserve them and use a new target",
            path.display()
        )));
    }
    let too_many = || Error::value(format!("overlay history must contain at most {MAX_OVERLAYS} records"));
    // The stored records are consumed as they are cleaned, so the two copies of a big history are never alive together.
    let items = match record.get_mut("edits") {
        Some(Value::Array(items)) if items.len() <= MAX_OVERLAYS => std::mem::take(items),
        _ => return Err(too_many()),
    };
    let mut clean = Vec::with_capacity(items.len());
    let mut previous = 0;
    let mut same = true;
    for (position, item) in items.into_iter().enumerate() {
        let c = clean_record(&item, position, previous)?;
        previous = c["seq"].as_i64().unwrap_or(previous);
        same = same && c == item;
        clean.push(c);
    }
    let ids: std::collections::BTreeSet<&str> = clean.iter().filter_map(|e| e["id"].as_str()).collect();
    if ids.len() != clean.len() {
        return Err(Error::value("overlay history has duplicate edit identities"));
    }
    let mut base = record.get("base").filter(|b| b.is_object()).cloned().unwrap_or_else(default_base);
    if let Some(b) = binding
        && clean.is_empty()
        && !record.get("commits").is_some_and(truthy)
        && base.get("generation") != b.get("generation")
    {
        base = b; // a view with no records follows the head (it has nothing to rebase)
    }
    let revision = match record.get("revision") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| Error::value(format!("invalid literal for int() with base 10: '{s}'")))?,
        _ => clean.len() as i64,
    };
    let mut out = Store::new();
    out.insert("version".into(), record["version"].clone());
    out.insert("sha256".into(), json!(sha));
    out.insert("revision".into(), json!(revision));
    out.insert("base".into(), base);
    out.insert("edits".into(), Value::Array(clean));
    out.insert("reverted".into(), record.get("reverted").cloned().unwrap_or_else(|| json!([])));
    out.insert("journal".into(), Value::Array(revisions::clean_journal(record.get("journal"))));
    out.insert("commits".into(), Value::Array(clean_commits(record.get("commits"))?));
    out.insert("archived".into(), record.get("archived").filter(|a| a.is_array()).cloned().unwrap_or_else(|| json!([])));
    out.insert("stale".into(), record.get("stale").filter(|s| s.is_string()).cloned().unwrap_or(Value::Null));
    out.insert("published_through".into(), clean_through(record.get("published_through")));
    out.insert("changesets".into(), Value::Array(clean_changesets(record.get("changesets"))));
    let settled = same && settled(&record, &out);
    Ok((out, settled))
}

/// Whether RECORD (its `edits` already compared) has the fields, and only the fields, of OUT with the same values, in the form
/// `v3` writes them.
fn settled(record: &Value, out: &Store) -> bool {
    const KEPT: [&str; 8] = ["base", "reverted", "journal", "commits", "archived", "stale", "published_through", "changesets"];
    record.as_object().is_some_and(|map| map.len() == out.len())
        && record.get("version") == Some(&json!(STORE_VERSION))
        && record.get("revision").is_some_and(Value::is_i64)
        && record.get("reverted").is_some_and(Value::is_array)
        && KEPT.iter().all(|key| record.get(*key).is_some() && record.get(*key) == out.get(*key))
}

/// The store of a mutation, for the time it holds the view lock: read and changed in place, with no copy of its records.
///
/// A store this process wrote stays parsed and clean, so the next mutation neither parses nor re-validates it and its log row
/// is built from what changed, not by comparing two trees. Where that is not possible (no store yet, an older format, a record
/// that cleaning would change, a store with no records that follows the head, or files replaced while the lock was held) the
/// mutation still gets what `load_store` answers and goes through `save_store`, with the same result on disk.
pub struct OpenStore {
    held: Option<hy_store::storelog::Held>,
    loaded: Store,
    path: PathBuf,
}

/// Open the store for a mutation. The caller holds the view lock.
pub fn open_store(settings: &Settings, target: &Target) -> Result<OpenStore> {
    let path = store_path(settings, target)?;
    refuse_oversized(&path)?;
    let sha = tstr(target, "sha256");
    // An error here is raised by `load_store`, as it is on the read path.
    if let Ok(Some(mut held)) = hy_store::storelog::hold(&path) {
        if held.is_clean() && same_answer(held.store(), sha) {
            return Ok(OpenStore { held: Some(held), loaded: Store::new(), path });
        }
        let (store, settled) = clean_loaded(Value::Object(held.take_store()), target, &path)?;
        if settled {
            held.set_clean(store);
            return Ok(OpenStore { held: Some(held), loaded: Store::new(), path });
        }
        let _given_up = held.into_store();
        return Ok(OpenStore { held: None, loaded: store, path });
    }
    Ok(OpenStore { held: None, loaded: load_store(settings, target)?, path })
}

impl OpenStore {
    pub fn store(&self) -> &Store {
        self.held.as_ref().map_or(&self.loaded, hy_store::storelog::Held::store)
    }

    /// The records, moved out: the row the caller builds carries them.
    pub fn take_edits(&mut self) -> Vec<Value> {
        let store = self.held.as_mut().map_or(&mut self.loaded, hy_store::storelog::Held::store_mut);
        match store.get_mut("edits") {
            Some(Value::Array(items)) => std::mem::take(items),
            _ => Vec::new(),
        }
    }

    /// Apply BODY (`set` and `lists`, what `storelog::diff` gives for this change) and make it durable.
    pub fn commit(self, settings: &Settings, target: &Target, body: Map<String, Value>) -> Result<()> {
        let OpenStore { held, loaded, path } = self;
        let store = match held {
            Some(held) if held.is_current(&path) => {
                held.append(&path, body, Some(MAX_HISTORY_BYTES as usize), Some(HISTORY_TOO_LARGE))?;
                return Ok(());
            }
            Some(held) => held.into_store(),
            None => loaded,
        };
        let mut record = Value::Object(store);
        hy_store::storelog::apply_row_owned(&mut record, Value::Object(body));
        let Value::Object(store) = record else { unreachable!("an object stays an object") };
        save_store_owned(settings, target, store)
    }
}

fn stored_version(path: &Path) -> Option<i64> {
    use std::io::Read;
    let mut head = Vec::new();
    std::fs::File::open(path).ok()?.take(8192).read_to_end(&mut head).ok()?;
    // `"version"\s*:\s*(\d+)` anywhere in the first 8 KiB
    let needle = b"\"version\"";
    let mut from = 0;
    while let Some(at) = head[from..].windows(needle.len()).position(|w| w == needle) {
        let mut i = from + at + needle.len();
        while head.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if head.get(i) == Some(&b':') {
            i += 1;
            while head.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            let digits: String = head[i..].iter().take_while(|b| b.is_ascii_digit()).map(|b| *b as char).collect();
            if let Ok(n) = digits.parse() {
                return Some(n);
            }
        }
        from += at + needle.len();
    }
    let (_, value, _) = sealed::inspect_file(path, Some(MAX_HISTORY_BYTES + 4096), false).ok()?;
    value?.get("version").and_then(Value::as_i64)
}

/// Migration: the first write over a v1 or v2 file keeps it, once, as `<file>.v<N>.bak`.
fn keep_old_format(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    if let Some(old @ (1 | 2)) = stored_version(path) {
        let backup = path.with_file_name(format!("{}.v{old}.bak", file_name(path)));
        if !backup.exists() {
            hy_core::fsio::atomic_write_point(&backup, &std::fs::read(path)?, &format!("v{old}_backup"), true)?;
        }
    }
    Ok(())
}

/// The record to write: the store in its v3 form, whatever shape the caller holds. `known` are the records of the store on
/// disk, already clean: an equal record at its position is taken as it is.
pub fn v3(store: &Store, target: &Target, known: &[Value]) -> Result<Value> {
    let mut edits = Vec::new();
    let mut previous = 0;
    for (position, item) in store.get("edits").and_then(Value::as_array).into_iter().flatten().enumerate() {
        let same = known.get(position).is_some_and(|k| k == item && k.get("seq").and_then(Value::as_i64).is_some_and(|s| s > previous));
        let edit = if same { item.clone() } else { clean_record(item, position, previous)? };
        previous = edit["seq"].as_i64().unwrap_or(previous);
        edits.push(edit);
    }
    assemble(store, target, edits)
}

/// [`v3`] for a store the caller gives up: its records are moved, not copied. `same[i]` says record `i` equals the clean
/// record known at its position (see `hy_store::storelog::known_edits_equal`).
pub fn v3_owned(mut store: Store, target: &Target, same: &[bool]) -> Result<Value> {
    let items = match store.remove("edits") {
        Some(Value::Array(items)) => items,
        _ => Vec::new(),
    };
    let mut edits = Vec::with_capacity(items.len());
    let mut previous = 0;
    for (position, item) in items.into_iter().enumerate() {
        let known = same.get(position).copied().unwrap_or(false) && item.get("seq").and_then(Value::as_i64).is_some_and(|s| s > previous);
        let edit = if known { item } else { clean_record(&item, position, previous)? };
        previous = edit["seq"].as_i64().unwrap_or(previous);
        edits.push(edit);
    }
    assemble(&store, target, edits)
}

fn assemble(store: &Store, target: &Target, edits: Vec<Value>) -> Result<Value> {
    let base = store.get("base").filter(|b| b.is_object()).cloned().unwrap_or_else(default_base);
    let or_empty = |k: &str| store.get(k).filter(|v| truthy(v)).cloned().unwrap_or_else(|| json!([]));
    let sha = store.get("sha256").cloned().unwrap_or_else(|| json!(tstr(target, "sha256")));
    Ok(json!({
        "version": STORE_VERSION, "sha256": sha, "revision": store["revision"], "base": base, "edits": edits,
        "reverted": or_empty("reverted"), "journal": or_empty("journal"), "commits": clean_commits(store.get("commits"))?,
        "archived": or_empty("archived"), "stale": store.get("stale").cloned().unwrap_or(Value::Null),
        "published_through": clean_through(store.get("published_through")), "changesets": clean_changesets(store.get("changesets")),
    }))
}

/// Version 3, sealed snapshot plus an fsynced append log row per mutation (storelog); a v1 or v2 file is kept once first.
pub fn save_store(settings: &Settings, target: &Target, store: &Store) -> Result<()> {
    let path = store_path(settings, target)?;
    let known = hy_store::storelog::known_edits(&path);
    let known: &[Value] = known.as_ref().and_then(Value::as_array).map_or(&[], Vec::as_slice);
    let record = v3(store, target, known)?;
    write_record(&path, &record)
}

/// [`save_store`] for a store the caller gives up: no copy of its records is made on the way to the log.
pub fn save_store_owned(settings: &Settings, target: &Target, store: Store) -> Result<()> {
    let path = store_path(settings, target)?;
    let same = match store.get("edits") {
        Some(Value::Array(items)) => hy_store::storelog::known_edits_equal(&path, items),
        _ => Vec::new(),
    };
    let record = v3_owned(store, target, &same)?;
    keep_old_format(&path)?;
    hy_store::storelog::save_owned(&path, record, Some(MAX_HISTORY_BYTES as usize), Some(HISTORY_TOO_LARGE))?;
    Ok(())
}

const HISTORY_TOO_LARGE: &str = "overlay history would exceed 20 MiB; existing history preserved";

fn write_record(path: &Path, record: &Value) -> Result<()> {
    keep_old_format(path)?;
    hy_store::storelog::save(path, record, Some(MAX_HISTORY_BYTES as usize), Some(HISTORY_TOO_LARGE))?;
    Ok(())
}

/// Ids of the records in a live commit (D32). Reverted commits do not count.
pub fn committed_ids(store: &Store) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();
    for entry in store.get("commits").and_then(Value::as_array).into_iter().flatten() {
        if !entry.get("reverted").is_some_and(truthy) {
            found.extend(entry.get("ids").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
        }
    }
    found
}

/// The records the working copy replays: every record not in a live commit, in `seq` (store) order.
pub fn pending_of(store: &Store) -> Vec<&Value> {
    let edits = store.get("edits").and_then(Value::as_array).into_iter().flatten();
    outside(&committed_ids(store), edits)
}

fn outside<'a>(committed: &std::collections::BTreeSet<String>, edits: impl Iterator<Item = &'a Value>) -> Vec<&'a Value> {
    edits.filter(|e| !committed.contains(e["id"].as_str().unwrap_or_default())).collect()
}

/// The overlay marker of 4.2: the pending list plus the base and the committed set it was built on.
pub fn state_of(store: &Store) -> Value {
    state_with(store, &store["revision"], &[])
}

/// [`state_of`] the store with EXTRA after its records, at REVISION.
pub fn state_with(store: &Store, revision: &Value, extra: &[Value]) -> Value {
    let committed = committed_ids(store);
    let edits = store.get("edits").and_then(Value::as_array).into_iter().flatten().chain(extra);
    let ids: Vec<&str> = outside(&committed, edits).into_iter().map(|e| e["id"].as_str().unwrap_or_default()).collect();
    let base = store.get("base").filter(|b| truthy(b)).cloned().unwrap_or_else(default_base);
    let committed: Vec<String> = committed.into_iter().collect();
    json!({
        "revision": revision, "edits": ids.len(), "ids_sha256": digest_of(&ids),
        "base": {"lineage": base.get("lineage").cloned().unwrap_or_else(|| json!("")), "generation": base.get("generation").cloned().unwrap_or_else(|| json!(0))},
        "committed_sha256": digest_of(&committed),
    })
}

/// The marker as text, compact and with keys in the order built: working copies store it and it is compared as text.
pub fn state_text(state: &Value) -> String {
    String::from_utf8_lossy(&hy_core::json::dumps(state, hy_core::json::FRAME)).into_owned()
}

pub fn has_overlays(settings: &Settings, target: &Target) -> Result<bool> {
    Ok(sealed::exists(&store_path(settings, target)?) && with_store(settings, target, |store| !pending_of(store).is_empty())?)
}

pub fn expected_state(settings: &Settings, target: &Target) -> Result<Option<String>> {
    if !sealed::exists(&store_path(settings, target)?) {
        return Ok(None);
    }
    with_store(settings, target, |store| if pending_of(store).is_empty() { None } else { Some(state_text(&state_of(store))) })
}

/// `working/<key>`: the view's working-copy directory.
pub fn directory(settings: &Settings, target: &Target) -> PathBuf {
    root_path(settings).join("working").join(tstr(target, "key"))
}

/// `working/<key>/state.json`: `{}` when missing or not an object.
pub fn working_state(settings: &Settings, target: &Target) -> Result<Map<String, Value>> {
    let path = directory(settings, target).join("state.json");
    match sealed::read_sealed_info(&path, &ReadOptions::default(), Some(json!({})))?.0 {
        Value::Object(m) => Ok(m),
        _ => Ok(Map::new()),
    }
}

/// A short summary of a store for a reply. `store` is the copy the caller already loaded.
pub fn summary(settings: &Settings, target: &Target, store: Option<Store>) -> Result<Value> {
    match store {
        Some(store) => Ok(summary_of(&store, &working_state(settings, target)?)),
        None => {
            let state = working_state(settings, target);
            with_store(settings, target, |store| state.map(|state| summary_of(store, &state)))?
        }
    }
}

fn summary_of(store: &Store, state: &Map<String, Value>) -> Value {
    let latest = store["journal"].as_array().into_iter().flatten().max_by_key(|e| e["revision"].as_i64().unwrap_or(0));
    let pending = pending_of(store);
    let edits = store["edits"].as_array().map_or(&[][..], Vec::as_slice);
    let recent: Vec<Value> = edits
        .iter()
        .skip(edits.len().saturating_sub(10))
        .map(|e| json!({"id": e["id"], "address": e["address"], "kind": e["options"].get("kind"), "by": e.get("by"), "at": e.get("at")}))
        .collect();
    let in_sync = !state.is_empty() && state.get("state").and_then(Value::as_str) == Some(state_text(&state_of(store)).as_str());
    json!({
        "revision": store["revision"], "view_revision": store["revision"], "edits": edits.len(), "pending": pending.len(),
        "committed": edits.len() - pending.len(),
        "latest_editor": latest.map_or(Value::Null, |l| json!({"by": l["by"], "at": l["at"]})),
        "reverted": store["reverted"].as_array().map_or(0, Vec::len),
        "working_copy": state.get("fork_gpr"), "working_state": state.get("state"), "in_sync": in_sync,
        "last_sync": state.get("last_sync"), "recent": recent,
    })
}

/// The view's records after revision `since` (by `seq`), each with its effects and whether a live commit holds it.
pub fn changes(settings: &Settings, target: &Target, since: i64, state: &str, limit: usize) -> Result<Value> {
    with_store(settings, target, |store| changes_of(store, since, state, limit))
}

fn changes_of(store: &Store, since: i64, state: &str, limit: usize) -> Value {
    let committed = committed_ids(store);
    let mut rows = Vec::new();
    for edit in store["edits"].as_array().into_iter().flatten() {
        let mine = if committed.contains(edit["id"].as_str().unwrap_or_default()) { "committed" } else { "pending" };
        if edit["seq"].as_i64().unwrap_or(0) <= since || !(state == "all" || state == mine) {
            continue;
        }
        let mut row = json!({
            "seq": edit["seq"], "id": edit["id"], "address": edit["address"], "kind": edit["options"].get("kind"),
            "source": edit["options"].get("source"), "by": edit.get("by"), "at": edit.get("at"), "state": mine, "effects": edit["effects"],
        });
        if edit.get("before_unknown").is_some_and(truthy) {
            row["before_unknown"] = json!(true);
        }
        rows.push(row);
    }
    let truncated = rows.len() > limit;
    let next_since = rows.get(limit.wrapping_sub(1)).filter(|_| truncated).map(|r| r["seq"].clone());
    rows.truncate(limit);
    let mut out = json!({"view_revision": store["revision"], "since": since, "state": state, "changes": rows, "truncated": truncated});
    if let Some(n) = next_since {
        out["next_since"] = n;
    }
    out["archived_commits"] = json!(store.get("archived").and_then(Value::as_array).map_or(0, Vec::len));
    out
}

/// `master_generation_changed` when the view holds records on a generation that is no longer the head (4.7).
pub fn stale_reason(store: &Store, target: &Target) -> Option<&'static str> {
    let binding = lineage_binding(target)?;
    let has_work = store.get("edits").is_some_and(truthy) || store.get("commits").is_some_and(truthy);
    let base_generation = store.get("base").and_then(|b| b.get("generation")).and_then(Value::as_i64).unwrap_or(0);
    (has_work && Some(base_generation) != binding["generation"].as_i64()).then_some("master_generation_changed")
}

/// The `rebase` call that settles a stale view.
pub fn rebase_next(store: &Store) -> Value {
    json!({"tool": "ghidra_query", "action": "type_edit", "options": {"kind": "rebase", "expect_revision": store["revision"]}})
}

/// Select a durable annotation namespace without changing the analysed target.
pub fn with_view(target: &Target, view: &str) -> Result<Target> {
    if !view.is_empty() && !crate::layout::is_view_name(view) {
        return Err(Error::value("view must be a name of 1..64 letters, digits, dots, dashes or underscores"));
    }
    let origin = target.get("origin_key").filter(|v| truthy(v)).or_else(|| target.get("key").filter(|v| truthy(v))).cloned();
    let mut out = target.clone();
    if view.is_empty() || view == "shared" {
        out.insert("view".into(), json!("shared"));
    } else {
        let key = hex::encode(Sha256::digest(format!("{}\nview:{view}", tstr(target, "key")).as_bytes()));
        out.insert("key".into(), json!(&key[..16]));
        out.insert("view".into(), json!(view));
    }
    if let Some(o) = origin {
        out.insert("origin_key".into(), o);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store cache is one per process and a test here drops it.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn settings(root: &Path) -> Settings {
        json!({"root": root.to_str().unwrap()}).as_object().unwrap().clone()
    }

    fn target(lineage: Option<(&str, i64)>) -> Target {
        let mut t = json!({"key": "k1", "sha256": "ab".repeat(32), "name": "prog"}).as_object().unwrap().clone();
        if let Some((id, g)) = lineage {
            t.insert("lineage".into(), json!({"id": id, "generation": g, "origin_key": "k1"}));
        }
        t
    }

    fn edit(id: &str, seq: i64, address: &str, name: &str) -> Value {
        json!({"id": id, "address": address, "options": {"kind": "rename", "name": name}, "seq": seq, "by": {"client": "c"}, "at": 1.5,
               "effects": [{"subject": format!("address:{address}"), "field": "name", "before": "a", "after": name}]})
    }

    /// Every way to read the store answers what the files hold, whatever this process keeps of it. Returns the answer's text.
    fn read_alike(s: &Settings, t: &Target) -> String {
        let text = |store: Result<Store>| store.map_or_else(|error| format!("refused: {error}"), |store| Value::Object(store).to_string());
        let files = text(load_files(t, store_path(s, t).unwrap()));
        for round in 0..2 {
            assert_eq!(text(load_store(s, t)), files, "load {round}");
            assert_eq!(text(with_store(s, t, Store::clone)), files, "with {round}");
        }
        hy_store::storelog::clear_cache();
        assert_eq!(text(with_store(s, t, Store::clone)), files, "nothing kept");
        assert_eq!(text(load_store(s, t)), files, "kept by the read before");
        files
    }

    #[test]
    fn a_kept_store_is_the_one_on_disk() {
        let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let d = tempfile::Builder::new().prefix("hs").tempdir().unwrap();
        let s = settings(d.path());
        let t = target(Some(("L-0000abcd", 2)));
        let path = store_path(&s, &t).unwrap();
        read_alike(&s, &t); // no file
        let mut store = load_store(&s, &t).unwrap();
        save_store(&s, &t, &store).unwrap();
        read_alike(&s, &t); // no record: it follows the head
        let moved = target(Some(("L-0000abcd", 3)));
        assert_eq!(load_store(&s, &moved).unwrap()["base"]["generation"], 3);
        read_alike(&s, &moved);

        // Snapshot and log of two states, put back behind this process's back as another process would leave them.
        let files = [path.clone(), hy_store::storelog::log_path(&path)];
        let keep = |files: &[PathBuf]| files.iter().map(|f| std::fs::read(f).ok()).collect::<Vec<_>>();
        let mut states = Vec::new();
        for n in 1..=70_i64 {
            let edits = store.get_mut("edits").and_then(Value::as_array_mut).unwrap();
            edits.push(edit(&format!("{n:032x}"), n, "0x401000", &format!("n{n}")));
            store.insert("revision".into(), json!(n));
            save_store(&s, &t, &store).unwrap();
            if n % 23 == 0 {
                let text = read_alike(&s, &t);
                assert!(hy_store::storelog::read_clean(&path, |_| Some(())).is_some(), "a read keeps the store");
                states.push((keep(&files), text));
            }
        }
        for (bytes, text) in states.iter().rev().chain(&states) {
            for (file, bytes) in files.iter().zip(bytes) {
                match bytes {
                    Some(bytes) => std::fs::write(file, bytes).unwrap(),
                    None => drop(std::fs::remove_file(file)),
                }
            }
            assert_eq!(read_alike(&s, &t), *text);
        }

        let mut wrong = t.clone();
        wrong.insert("sha256".into(), json!("cd".repeat(32)));
        assert!(read_alike(&s, &wrong).contains("belong to another build or format"));
        for _ in 0..2 {
            let refused = with_store(&s, &wrong, |_| ()).unwrap_err().to_string();
            assert!(refused.contains("belong to another build or format"), "{refused}");
            assert!(open_store(&s, &wrong).is_err());
            let open = open_store(&s, &t).unwrap();
            assert_eq!(open.store()["edits"].as_array().unwrap().len(), 69);
        }
        assert!(!read_alike(&s, &t).starts_with("refused"), "the refusal of one target is not the other's");

        // Damage in the middle of the log, then a damaged snapshot (read from its backup), then an old format.
        let log = std::fs::read(&files[1]).unwrap();
        let mut damaged = log.clone();
        damaged[20] ^= 1;
        std::fs::write(&files[1], &damaged).unwrap();
        assert!(read_alike(&s, &t).starts_with("refused"));
        std::fs::write(&files[1], &log).unwrap();
        let snapshot = std::fs::read(&path).unwrap();
        std::fs::write(&path, &snapshot[..snapshot.len() / 2]).unwrap();
        read_alike(&s, &t);
        let old = json!({"version": 1, "sha256": "ab".repeat(32), "revision": 1, "edits": [{"id": "1".repeat(32), "address": "0x401000", "options": {"kind": "rename", "name": "x"}}]});
        std::fs::write(&path, old.to_string()).unwrap();
        std::fs::remove_file(&files[1]).unwrap();
        assert!(!read_alike(&s, &t).starts_with("refused"));
    }

    #[test]
    fn the_state_with_more_records_is_the_state_of_the_longer_store() {
        let mut store = empty_store("ab");
        let records: Vec<Value> = (1..=5).map(|n| edit(&format!("{n:032x}"), n, "0x401000", "x")).collect();
        store.insert("base".into(), json!({"lineage": "L-0000abcd", "generation": 2}));
        // a live commit that also names a record still to come, and a reverted one
        store.insert(
            "commits".into(),
            json!([{"ids": [records[0]["id"], records[3]["id"]]}, {"ids": [records[1]["id"]], "reverted": true}]),
        );
        for held in 0..=5 {
            store.insert("edits".into(), json!(records[..held]));
            for upto in held..=5 {
                let mut longer = store.clone();
                longer.insert("edits".into(), json!(records[..upto]));
                longer.insert("revision".into(), json!(40 + upto));
                assert_eq!(state_text(&state_with(&store, &json!(40 + upto), &records[held..upto])), state_text(&state_of(&longer)));
            }
        }
        let pending: Vec<&str> = pending_of(&store).iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(pending, [1, 2, 4].map(|i| records[i]["id"].as_str().unwrap()));
    }

    #[test]
    fn empty_store_save_load_roundtrip_and_pending() {
        let d = tempfile::Builder::new().prefix("hs").tempdir().unwrap();
        let s = settings(d.path());
        let t = target(Some(("L-0000abcd", 2)));
        let fresh = load_store(&s, &t).unwrap();
        assert_eq!(fresh["base"], json!({"lineage": "L-0000abcd", "generation": 2}));
        assert_eq!(fresh["revision"], 0);
        let mut store = fresh;
        let id1 = "1".repeat(32);
        let id2 = "2".repeat(32);
        store.insert("edits".into(), json!([edit(&id1, 1, "0x401000", "x"), edit(&id2, 2, "0x401010", "y")]));
        store.insert("revision".into(), json!(2));
        store.insert("commits".into(), json!([{"cid": "c-0001", "ids": [id1]}]));
        save_store(&s, &t, &store).unwrap();
        let back = load_store(&s, &t).unwrap();
        assert_eq!(back["edits"].as_array().unwrap().len(), 2);
        assert_eq!(back["commits"][0]["ids_sha256"], digest_of(std::slice::from_ref(&id1)));
        assert_eq!(back["commits"][0]["reverted"], false);
        assert_eq!(pending_of(&back).len(), 1);
        assert_eq!(pending_of(&back)[0]["id"], id2);
        let st = state_of(&back);
        assert_eq!(st["edits"], 1);
        assert_eq!(
            state_text(&st),
            format!(
                "{{\"revision\":2,\"edits\":1,\"ids_sha256\":\"{}\",\"base\":{{\"lineage\":\"L-0000abcd\",\"generation\":2}},\"committed_sha256\":\"{}\"}}",
                digest_of(std::slice::from_ref(&id2)),
                digest_of(std::slice::from_ref(&id1))
            )
        );
        assert!(has_overlays(&s, &t).unwrap());
        let ch = changes(&s, &t, 0, "pending", 40).unwrap();
        assert_eq!(ch["changes"].as_array().unwrap().len(), 1);
        assert_eq!(summary(&s, &t, None).unwrap()["pending"], 1);
    }

    #[test]
    fn refusals_carry_python_messages() {
        let d = tempfile::Builder::new().prefix("hs").tempdir().unwrap();
        let s = settings(d.path());
        let t = target(None);
        let mut store = load_store(&s, &t).unwrap();
        let mut e = edit(&"3".repeat(32), 1, "0x10", "x");
        e["seq"] = json!(0);
        store.insert("edits".into(), json!([e]));
        assert_eq!(
            save_store(&s, &t, &store).unwrap_err().to_string(),
            format!("overlay record {} has a sequence number out of order", "3".repeat(32))
        );
        let bad = json!({"id": "XYZ", "address": "0x10", "options": {"kind": "rename"}});
        assert_eq!(clean_record(&bad, 0, 0).unwrap_err().to_string(), "overlay id must be 32 lowercase hexadecimal characters");
        let none = json!({"id": "4".repeat(32), "options": {"kind": "rename"}});
        assert_eq!(clean_record(&none, 0, 0).unwrap_err().to_string(), "this type edit requires a Ghidra VA");
        let other = json!({"version": 3, "sha256": "ff", "revision": 0, "edits": []});
        let mut wrong = target(None);
        wrong.insert("sha256".into(), json!("00"));
        let _ = other;
        store.insert("edits".into(), json!([edit(&"5".repeat(32), 1, "0x10", "x")]));
        save_store(&s, &t, &store).unwrap();
        assert!(load_store(&s, &wrong).unwrap_err().to_string().contains("belong to another build or format"));
        let mut bad_key = target(None);
        bad_key.insert("key".into(), json!("../x"));
        assert_eq!(store_path(&s, &bad_key).unwrap_err().to_string(), "invalid overlay target key");
    }

    #[test]
    fn view_selection_and_stale_reason() {
        let t = target(Some(("L-0000abcd", 3)));
        let v = with_view(&t, "alice").unwrap();
        assert_eq!(v["view"], "alice");
        assert_eq!(v["key"].as_str().unwrap().len(), 16);
        assert_eq!(v["origin_key"], "k1");
        assert_eq!(with_view(&t, "shared").unwrap()["key"], "k1");
        assert_eq!(
            with_view(&t, "bad name").unwrap_err().to_string(),
            "view must be a name of 1..64 letters, digits, dots, dashes or underscores"
        );
        let mut store = empty_store("x");
        assert_eq!(stale_reason(&store, &t), None);
        store.insert("edits".into(), json!([{}]));
        store.insert("base".into(), json!({"lineage": "L-0000abcd", "generation": 1}));
        assert_eq!(stale_reason(&store, &t), Some("master_generation_changed"));
        assert_eq!(rebase_next(&store)["options"]["kind"], "rebase");
    }
}
