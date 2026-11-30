//! What a publish and a commit both do to prove a candidate (`commits.py`: `_decompile`, `_touched`, `_sample`, `renames`,
//! `with_renames`, `explained_by`, `spot_check`, `_shown_names`, `_file_state`, `_force_files`, `_backup`, `_release`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use hy_query::session::{Engine, EngineError, Row};
use hy_store::backups::{self, BackupEngine};
use hy_store::lineage;
use hy_views::classify::{ABSENT, WILDCARD};
use hy_views::commits::{CommitError, SAMPLE_PER_KIND, SPOT_CHECK, VERIFY_PARALLEL};
use hy_views::error::{Error, Result};
use hy_views::layout::Settings;
use hy_views::revisions::{field_kind, fields_of, subjects_of};
use serde_json::{Map, Value, json};

use crate::copies::{GONE, drop_row, engine_err};
use crate::link::{Link, identity};

/// A `hy_store` failure as the view machinery raises it: `LineageError` and `BackupError` carry their code.
pub fn store_err(error: lineage::Error) -> Error {
    match error {
        lineage::Error::Backup(failure) => {
            let mut view = CommitError::new(&failure.code, failure.message);
            view.detail = failure.detail;
            view.into()
        }
        lineage::Error::Lineage(failure) => CommitError::new(&failure.code, failure.to_string()).into(),
        lineage::Error::Engine { code, message } => Error::Engine(Box::new(hy_views::error::EngineFailure {
            text: message.clone(),
            code,
            message,
            details: json!({}),
            command: String::new(),
        })),
        lineage::Error::Core(core) => Error::Core(core),
    }
}

impl BackupEngine for Link {
    fn call(&self, command: &str, fields: Value) -> std::result::Result<Value, backups::EngineFailure> {
        let map = fields.as_object().cloned().unwrap_or_default();
        Engine::call(self, command, &map).map_err(|e| backups::EngineFailure { code: e.code, message: e.text })
    }

    fn capabilities(&self) -> std::result::Result<Vec<String>, backups::EngineFailure> {
        Ok(Link::capabilities(self).into_keys().collect())
    }

    fn hello(&self) -> Value {
        Link::hello(self).unwrap_or(Value::Null)
    }

    fn identity(&self) -> Value {
        let (client, harness) = identity();
        json!({"client": client, "harness": harness})
    }
}

/// `commits._backup`.
pub fn backup(
    settings: &Settings,
    engine: &Link,
    lineage_id: &str,
    source_gpr: &str,
    revision: &str,
    generation: i64,
    options: &Map<String, Value>,
) -> Result<Value> {
    let store_settings = Value::Object(settings.clone());
    let wanted = options.get("backup").and_then(Value::as_str).unwrap_or("auto");
    if wanted != "auto" {
        let found = backups::usable(&store_settings, lineage_id, wanted, None)
            .map_err(store_err)?
            .ok_or_else(|| CommitError::new("backup_unusable", format!("backup {wanted} is missing or does not verify")))?;
        return Ok(json!({"backup": {"id": wanted, "folder": found["folder"], "manifestSha256": found["manifestSha256"]}}));
    }
    let confirm = options.get("confirm_large").is_some_and(hy_views::records::truthy);
    backups::make(&store_settings, engine, lineage_id, source_gpr, "pre-commit", revision, generation, confirm, None).map_err(store_err)
}

/// `commits._decompile`: the function's decompiled C, from the engine's own `decompile` command.
pub fn decompile(engine: &Link, program: &str, address: &str) -> Result<String> {
    let reply = engine
        .ask("decompile", &[("program", json!(program)), ("address", json!(address)), ("timeout", json!(60)), ("maxChars", json!(32000))])
        .map_err(|error| CommitError::new("verify_failed", format!("the decompile of {address} failed: {}", error.text)))?;
    let error = reply.get("error").filter(|e| hy_views::records::truthy(e));
    if reply.get("completed") == Some(&Value::Bool(false)) || error.is_some() {
        let why = error.map_or_else(|| "refused".to_string(), |e| e.as_str().map_or_else(|| e.to_string(), str::to_string));
        return Err(CommitError::new("verify_failed", format!("the decompile of {address} failed: {why}")).into());
    }
    Ok(reply.get("c").and_then(Value::as_str).unwrap_or_default().to_string())
}

/// `commits._decompile_many`: up to `VERIFY_PARALLEL` requests in flight; the first failure in the caller's order is raised.
pub fn decompile_many(engine: &Link, program: &str, addresses: &[String]) -> Result<Vec<String>> {
    if addresses.len() <= 1 {
        return addresses.iter().map(|address| decompile(engine, program, address)).collect();
    }
    let answers: Vec<Result<String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = addresses
            .chunks(VERIFY_PARALLEL)
            .flat_map(|window| window.iter().map(|address| scope.spawn(move || decompile(engine, program, address))).collect::<Vec<_>>())
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(Error::Runtime("a decompile thread panicked".into())))).collect()
    });
    answers.into_iter().collect()
}

/// The answer of every address's [`decompile`], in the caller's order, with at most `VERIFY_PARALLEL` requests in flight. Each
/// failure stays in its own slot, so the caller decides in its own order exactly as a one-at-a-time loop would.
pub fn decompile_each(engine: &Link, program: &str, addresses: &[String]) -> Vec<Result<String>> {
    if addresses.len() <= 1 {
        return addresses.iter().map(|address| decompile(engine, program, address)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = VERIFY_PARALLEL.min(addresses.len());
    let mut slots: Vec<Option<Result<String>>> = std::iter::repeat_with(|| None).take(addresses.len()).collect();
    let done: Vec<Vec<(usize, Result<String>)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(address) = addresses.get(index) else { break mine };
                        mine.push((index, decompile(engine, program, address)));
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    for (index, answer) in done.into_iter().flatten() {
        slots[index] = Some(answer);
    }
    slots.into_iter().map(|slot| slot.unwrap_or_else(|| Err(Error::Runtime("a decompile thread panicked".into())))).collect()
}

/// `commits._release`: close the programs of ROWS on ENGINE's connection and drop their cache rows. A program the engine no
/// longer has counts as closed; every other failure is returned.
pub fn release(engine: &Link, rows: &[Row]) -> Vec<Value> {
    let mut failed = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        if !seen.insert(row.key.clone()) {
            continue;
        }
        match engine.ask("close_program", &[("program", json!(row.key))]) {
            Err(error) if !GONE.contains(&error.code.as_str()) => {
                failed.push(json!({"program": row.key, "gpr": row.gpr.to_lowercase(), "error": error.code, "message": error.text.chars().take(300).collect::<String>()}));
            }
            _ => drop_row(engine, &row.key),
        }
    }
    failed
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn address_of(subject: &str) -> Option<&str> {
    subject.strip_prefix("address:")
}

/// `commits._touched`: field kind to the function addresses the records touched.
#[must_use]
pub fn touched(records: &[Value]) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for record in records {
        match record.get("effects").and_then(Value::as_array).filter(|e| !e.is_empty()) {
            Some(effects) => {
                for effect in effects {
                    if let Some(address) = address_of(text(effect, "subject")) {
                        found.entry(field_kind(text(effect, "field")).to_string()).or_default().insert(address.to_string());
                    }
                }
            }
            None => {
                let options = record.get("options").cloned().unwrap_or(Value::Null);
                for subject in subjects_of(text(record, "address"), &options) {
                    if let Some(address) = address_of(&subject) {
                        let kind = options
                            .get("kind")
                            .map_or_else(|| "None".to_string(), |k| k.as_str().map_or_else(|| k.to_string(), str::to_string));
                        found.entry(kind).or_default().insert(address.to_string());
                    }
                }
            }
        }
    }
    found
}

/// `commits._sample`.
#[must_use]
pub fn sample(records: &[Value]) -> Vec<String> {
    let mut chosen = BTreeSet::new();
    for addresses in touched(records).values() {
        chosen.extend(addresses.iter().take(SAMPLE_PER_KIND).cloned());
    }
    chosen.into_iter().collect()
}

/// `commits._effects_of`: the record's effects, or (a record without a subject record) its fields with the value it sets.
fn effects_of(record: &Value) -> Vec<Value> {
    if let Some(effects) = record.get("effects").and_then(Value::as_array).filter(|e| !e.is_empty()) {
        return effects.clone();
    }
    let options = record.get("options").cloned().unwrap_or(Value::Null);
    fields_of(text(record, "address"), &options)
        .into_iter()
        .map(|(subject, field)| json!({"subject": subject, "field": field, "before": null, "after": options.get("name")}))
        .collect()
}

fn parse_hex(text: &str) -> Option<u128> {
    u128::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).ok()
}

fn listing_names(listing: &[Value]) -> HashMap<u128, Value> {
    listing
        .iter()
        .filter_map(|row| Some((parse_hex(row.get("address")?.as_str()?)?, row.get("name").cloned().unwrap_or(Value::Null))))
        .collect()
}

fn short_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// `commits.renames`: `{old name: new name}` of every symbol the records rename or relabel.
#[must_use]
pub fn renames(records: &[Value], listing: &[Value]) -> Vec<(String, String)> {
    let by_address = listing_names(listing);
    let mut first: HashMap<String, Value> = HashMap::new();
    let mut last: Vec<(String, Value)> = Vec::new();
    for record in records {
        for effect in effects_of(record) {
            if !matches!(field_kind(text(&effect, "field")), "name" | "label") {
                continue;
            }
            let subject = text(&effect, "subject").to_string();
            let after = effect.get("after").cloned().unwrap_or(Value::Null);
            first.entry(subject.clone()).or_insert_with(|| effect.get("before").cloned().unwrap_or(Value::Null));
            match last.iter_mut().find(|(s, _)| *s == subject) {
                Some(slot) => slot.1 = after,
                None => last.push((subject, after)),
            }
        }
    }
    let mut mapping: Vec<(String, String)> = Vec::new();
    for (subject, after) in &last {
        let mut before = first.get(subject).cloned().unwrap_or(Value::Null);
        let unknown = before.as_str().is_none_or(|b| b.is_empty() || b == ABSENT);
        if unknown && let Some(address) = address_of(subject) {
            before = parse_hex(address).and_then(|a| by_address.get(&a).cloned()).unwrap_or(Value::Null);
        }
        let (Some(before), Some(after)) = (before.as_str().filter(|b| !b.is_empty()), after.as_str().filter(|a| !a.is_empty())) else {
            continue;
        };
        if before == ABSENT || after == ABSENT || before == after {
            continue;
        }
        put(&mut mapping, before, after, true);
        let (short_before, short_after) = (short_name(before), short_name(after));
        if short_before != short_after {
            put(&mut mapping, short_before, short_after, false);
        }
    }
    mapping
}

fn put(mapping: &mut Vec<(String, String)>, from: &str, to: &str, replace: bool) {
    // `short_name("ns::")` is empty: an empty old name matches everywhere without advancing.
    if from.is_empty() {
        return;
    }
    match mapping.iter_mut().find(|(old, _)| old == from) {
        Some(slot) if replace => slot.1 = to.to_string(),
        Some(_) => {}
        None => mapping.push((from.to_string(), to.to_string())),
    }
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `commits.with_renames`: every whole-word occurrence of an old name replaced by its new one, all at once.
#[must_use]
pub fn with_renames(text: &str, mapping: &[(String, String)]) -> String {
    if mapping.is_empty() {
        return text.to_string();
    }
    let mut names: Vec<&(String, String)> = mapping.iter().collect();
    names.sort_by_key(|(old, _)| std::cmp::Reverse(old.chars().count()));
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut previous: Option<char> = None;
    'text: while at < text.len() {
        let rest = &text[at..];
        if !previous.is_some_and(word_char) {
            for (old, new) in &names {
                // An empty name would match without moving `at`: the loop would never end.
                if !old.is_empty() && rest.starts_with(old.as_str()) && !rest[old.len()..].chars().next().is_some_and(word_char) {
                    out.push_str(new);
                    previous = old.chars().next_back();
                    at += old.len();
                    continue 'text;
                }
            }
        }
        let c = rest.chars().next().unwrap_or_default();
        out.push(c);
        previous = Some(c);
        at += c.len_utf8();
    }
    out
}

/// `commits.explained_by`: whether the answer AFTER is BEFORE with the renames.
#[must_use]
pub fn explained_by(before: &str, after: &str, mapping: &[(String, String)]) -> bool {
    let rewritten = with_renames(before, mapping);
    if rewritten == after {
        return true;
    }
    let parse = |text: &str| {
        serde_json::from_str::<Value>(text).ok().and_then(|v| v.as_object().cloned()).filter(|m| m.get("c").is_some_and(Value::is_string))
    };
    let (Some(old), Some(mut new), Some(mut out)) = (parse(before), parse(&rewritten), parse(after)) else {
        return false;
    };
    let truncated = |map: &Map<String, Value>| map.get("truncated").is_some_and(hy_views::records::truthy);
    let chars = |map: &Map<String, Value>| map.get("c").and_then(Value::as_str).map_or(0, |c| c.chars().count() as i64);
    match old.get("total_characters").and_then(Value::as_i64) {
        Some(total) if !truncated(&new) && !truncated(&out) => {
            new.insert("total_characters".into(), json!(total + chars(&new) - chars(&old)));
        }
        _ => {
            new.remove("total_characters");
            out.remove("total_characters");
        }
    }
    new == out
}

pub enum Shown {
    /// `(?<![A-Za-z0-9_])name(?![A-Za-z0-9_])`.
    Word(String),
    /// `_0*<hex>(?![0-9A-Fa-f])`, ignoring case.
    Default(String),
}

impl Shown {
    #[must_use]
    pub fn found_in(&self, text: &str) -> bool {
        match self {
            Shown::Word(name) => text.match_indices(name.as_str()).any(|(at, _)| {
                !text[..at].chars().next_back().is_some_and(word_char) && !text[at + name.len()..].chars().next().is_some_and(word_char)
            }),
            Shown::Default(hex) => text.match_indices('_').any(|(at, _)| {
                let digits = text[at + 1..].trim_start_matches('0');
                let lowered = digits.get(..hex.len()).map(str::to_ascii_lowercase);
                let plain = lowered.as_deref() == Some(hex.as_str()) && !digits[hex.len()..].starts_with(|c: char| c.is_ascii_hexdigit());
                // `0*` backtracks: a value that itself starts with a zero digit matches among the zeros stripped above
                plain || (hex == "0" && text[at + 1..].starts_with('0') && !digits.starts_with(|c: char| c.is_ascii_hexdigit()))
            }),
        }
    }
}

const SHOWN_NOT_NAMES: [&str; 5] = ["signature", "type", "existence", "body", "definition"];

/// `commits._SHOWN_ELSEWHERE`: effect kinds that change how other functions decompile.
pub const SHOWN_ELSEWHERE: [&str; 7] = ["name", "label", "signature", "type", "existence", "body", "definition"];

/// `commits._shown_names`, narrowed to `kinds`: what the decompile of an untouched function would print differently.
#[must_use]
pub fn shown_names(committing: &[Value], listing: &[Value], kinds: &[&str]) -> Vec<Shown> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut addresses: BTreeSet<u128> = BTreeSet::new();
    let by_address = listing_names(listing);
    for record in committing {
        for effect in effects_of(record) {
            let kind = field_kind(text(&effect, "field")).to_string();
            if !kinds.contains(&kind.as_str()) {
                continue;
            }
            let subject = text(&effect, "subject");
            if let Some(address) = address_of(subject) {
                if let Some(where_) = parse_hex(address) {
                    addresses.insert(where_);
                    if let Some(name) = by_address.get(&where_).and_then(Value::as_str).filter(|n| !n.is_empty()) {
                        names.insert(name.to_string());
                    }
                }
            } else if let Some(path) = subject.strip_prefix("type:") {
                names.insert(path.trim_end_matches('/').rsplit('/').next().unwrap_or_default().to_string());
            }
            if matches!(kind.as_str(), "name" | "label") {
                for key in ["before", "after"] {
                    if let Some(value) = effect.get(key).and_then(Value::as_str).filter(|v| !v.is_empty() && *v != ABSENT) {
                        names.insert(value.to_string());
                    }
                }
            }
        }
    }
    let shorter: Vec<String> = names.iter().map(|n| short_name(n).to_string()).collect();
    names.extend(shorter);
    let mut patterns: Vec<Shown> = names.into_iter().filter(|n| !n.is_empty()).map(Shown::Word).collect();
    patterns.extend(addresses.into_iter().map(|where_| Shown::Default(format!("{where_:x}"))));
    patterns
}

/// `commits._excluded`: addresses of functions a pending record outside the commit also touches.
#[must_use]
pub fn excluded(pending_outside: &[Value]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for record in pending_outside {
        let options = record.get("options").cloned().unwrap_or(Value::Null);
        for subject in subjects_of(text(record, "address"), &options) {
            if let Some(address) = address_of(&subject) {
                found.insert(address.to_string());
            } else if subject == WILDCARD || subject.starts_with("structure:") || subject.starts_with("type:") {
                found.insert(WILDCARD.to_string());
            }
        }
    }
    found
}

/// `commits.spot_check`: compare the decompiles of up to `SPOT_CHECK` functions the records did not touch.
pub fn spot_check(
    engine: &Link,
    parent: &str,
    candidate: &str,
    records: &[Value],
    listing: &[Value],
    skip: &BTreeSet<String>,
) -> Result<Value> {
    let mapping = renames(records, listing);
    let others = shown_names(records, listing, &SHOWN_NOT_NAMES);
    let mut compared: Vec<String> = Vec::new();
    let mut explained: Vec<String> = Vec::new();
    let mut affected: Vec<String> = Vec::new();
    let rows: Vec<&str> = listing.iter().map(|row| text(row, "address")).collect();
    let mut index = 0;
    while index < rows.len() && compared.len() < SPOT_CHECK {
        let mut window: Vec<String> = Vec::new();
        while index < rows.len() && window.len() < VERIFY_PARALLEL {
            let address = rows[index];
            index += 1;
            if !address.is_empty() && !skip.contains(address) {
                window.push(address.to_string());
            }
        }
        if window.is_empty() {
            continue;
        }
        let before = decompile_many(engine, parent, &window)?;
        let after = decompile_many(engine, candidate, &window)?;
        for ((address, first), second) in window.iter().zip(&before).zip(&after) {
            if compared.len() >= SPOT_CHECK {
                break;
            }
            if first != second {
                if !mapping.is_empty() && explained_by(first, second, &mapping) {
                    explained.push(address.clone());
                } else if others.iter().any(|pattern| pattern.found_in(first)) {
                    affected.push(address.clone());
                    continue;
                } else {
                    return Ok(
                        json!({"compared": compared.len(), "explained_by_renames": explained, "users_of_changed_symbols": affected, "diverged": address}),
                    );
                }
            }
            compared.push(address.clone());
        }
    }
    Ok(json!({"compared": compared.len(), "explained_by_renames": explained, "users_of_changed_symbols": affected, "diverged": null}))
}

fn walk(folder: &Path, found: &mut Vec<(PathBuf, std::fs::Metadata)>) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match std::fs::metadata(&path) {
            Ok(info) if info.is_dir() => walk(&path, found),
            Ok(info) if info.is_file() => found.push((path, info)),
            _ => {}
        }
    }
}

/// `commits._file_state`.
#[must_use]
pub fn file_state(folder: &Path) -> HashMap<PathBuf, (Option<std::time::SystemTime>, u64)> {
    let mut found = Vec::new();
    walk(folder, &mut found);
    found.into_iter().map(|(path, info)| (path, (info.modified().ok(), info.len()))).collect()
}

/// `commits._force_files`: flush the files the save wrote, so the manifest names only bytes that are on the disk.
pub fn force_files(folder: &Path, since: &HashMap<PathBuf, (Option<std::time::SystemTime>, u64)>) -> Value {
    let mut found = Vec::new();
    walk(folder, &mut found);
    let (mut forced, mut skipped, mut unchanged) = (0, 0, 0);
    for (path, info) in found {
        if since.get(&path) == Some(&(info.modified().ok(), info.len())) {
            unchanged += 1;
            continue;
        }
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .and_then(|file| hy_core::fsio::flush(&file, &path, "flush-force"))
        {
            Ok(()) => forced += 1,
            Err(_) => skipped += 1,
        }
    }
    json!({"forced": forced, "not_forced": skipped, "unchanged": unchanged})
}

/// An `EngineError` that is not a `CommitError` travels as itself.
#[must_use]
pub fn engine_failure(error: EngineError) -> Error {
    engine_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect()
    }

    // commits.with_renames: a swap of two names is a swap, not a double replacement; only whole words change.
    #[test]
    fn with_renames_swaps_whole_words_at_once() {
        let mapping = map(&[("foo", "bar"), ("bar", "foo")]);
        assert_eq!(with_renames("foo(bar) foobar _foo", &mapping), "bar(foo) foobar _foo");
    }

    // The longest name wins an overlap, as the sorted alternation does.
    #[test]
    fn with_renames_prefers_the_longest_name() {
        let mapping = map(&[("a", "x"), ("a::b", "y")]);
        assert_eq!(with_renames("a::b a", &mapping), "y x");
    }

    #[test]
    fn an_empty_old_name_is_never_a_match() {
        // `short_name("ns::")` is empty; a mapping holding it once looped forever, pushing the new name.
        let mapping = map(&[("", "x"), ("a", "b")]);
        assert_eq!(with_renames("a + a", &mapping), "b + b");
        let mut built = Vec::new();
        put(&mut built, "", "x", true);
        assert!(built.is_empty());
    }

    #[test]
    fn explained_by_accepts_plain_rewritten_text_and_refuses_another_difference() {
        let mapping = map(&[("old", "renamed")]);
        assert!(explained_by("call old();", "call renamed();", &mapping));
        assert!(!explained_by("call old();", "call renamed(1);", &mapping));
    }

    #[test]
    fn explained_by_moves_the_total_by_what_the_rewrite_added() {
        let mapping = map(&[("old", "renamed")]);
        let before = json!({"c": "old", "total_characters": 3}).to_string();
        assert!(explained_by(&before, &json!({"c": "renamed", "total_characters": 7}).to_string(), &mapping));
        assert!(!explained_by(&before, &json!({"c": "renamed", "total_characters": 8}).to_string(), &mapping));
    }

    #[test]
    fn default_name_pattern_matches_with_leading_zeros_and_any_case() {
        let pattern = Shown::Default("401a00".to_string());
        assert!(pattern.found_in("FUN_00401A00(x)"));
        assert!(pattern.found_in("DAT_401a00;"));
        assert!(!pattern.found_in("FUN_00401a001(x)"));
        assert!(!pattern.found_in("FUN_00401b00"));
    }

    #[test]
    fn word_pattern_needs_word_boundaries() {
        let pattern = Shown::Word("foo".to_string());
        assert!(pattern.found_in("x foo("));
        assert!(!pattern.found_in("xfoo foo1 _foo"));
    }

    #[test]
    fn sample_takes_the_first_per_kind_and_dedupes() {
        let record = json!({"id": "a", "address": "0x1", "options": {}, "effects": [
            {"subject": "address:0x2", "field": "name", "before": null, "after": "n"},
            {"subject": "address:0x1", "field": "name", "before": null, "after": "m"},
        ]});
        assert_eq!(sample(&[record]), vec!["0x1".to_string(), "0x2".to_string()]);
    }

    #[test]
    fn renames_maps_first_before_to_last_after_and_the_short_form() {
        let record = json!({"id": "a", "address": "0x1", "options": {}, "effects": [
            {"subject": "address:0x1", "field": "name", "before": "ns::one", "after": "ns::two"},
            {"subject": "address:0x1", "field": "name", "before": "ns::two", "after": "ns::three"},
        ]});
        assert_eq!(renames(&[record], &[]), map(&[("ns::one", "ns::three"), ("one", "three")]));
    }
}
