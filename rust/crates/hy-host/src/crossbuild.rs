//! `crossbuild.run`: the body of a `ghidra_query action=diff` job. Each build is fingerprinted once by `RusticQuery.java` (cached
//! by program SHA-256, view key, fingerprint code and overlay state), matched by `hy_query::crossbuild::match_builds`, and the
//! report, the names to transfer, the review export of the source's overlays and the prologue candidates are written as the
//! Python writes them.

use std::path::{Path, PathBuf};
use std::time::Instant;

use hy_core::json::{Layout, Options};
use hy_pe::Image;
use hy_query::crossbuild::{FINGERPRINT_INSTRUCTION_LIMIT, Pairs, Row, Rows, match_builds};
use hy_query::prologue::{Expect, fingerprint_json, format_bytes, matches, parse_expect};
use hy_query::session::run_script;
use hy_views::error::{Error, Result};
use hy_views::layout::{Settings, root_path};
use hy_views::locks::locked;
use hy_views::store::{Target, load_store, state_of, with_view};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::copies::engine_err;
use crate::host::NativeHost;
use crate::run::program_for;
use crate::targets;

static RUSTIC_QUERY: &str = include_str!("../../../../native/hydralysis-mcp/resources/scripts/RusticQuery.java");

/// `crossbuild.CONFIDENCE`.
fn base_confidence(method: &str) -> f64 {
    match method {
        "exact" => 1.0,
        "shape" => 0.9,
        "anchors" | "callees" => 0.8,
        "strings" => 0.75,
        "callgraph" => 0.7,
        _ => 0.6,
    }
}

const DEFAULT_NAME: [&str; 4] = ["FUN_", "LAB_", "thunk_FUN_", "SUB_"];

/// `json.dumps(value)`: ASCII, `, ` and `: `.
fn dumps(value: &Value) -> String {
    let options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };
    String::from_utf8_lossy(&hy_core::json::dumps(value, options)).into_owned()
}

/// `json.dumps(value, indent=2)`.
fn dumps_indented(value: &Value) -> String {
    let options = Options { layout: Layout::Pretty(2), sort_keys: false, ensure_ascii: true };
    String::from_utf8_lossy(&hy_core::json::dumps(value, options)).into_owned()
}

fn text<'v>(map: &'v Map<String, Value>, key: &str) -> &'v str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// One fingerprint row: what `match` reads, and the whole record for the report.
struct Function {
    row: Row,
    record: Map<String, Value>,
}

impl Function {
    fn complete(&self) -> bool {
        self.row.instructions <= FINGERPRINT_INSTRUCTION_LIMIT
    }

    fn name(&self) -> &str {
        text(&self.record, "name")
    }

    /// `_named`.
    fn named(&self) -> bool {
        matches!(text(&self.record, "source"), "USER_DEFINED" | "IMPORTED")
            && !DEFAULT_NAME.iter().any(|prefix| self.name().starts_with(prefix))
    }

    /// `identical_code`.
    fn identical(&self, other: &Function) -> bool {
        if !self.complete() || !other.complete() {
            return false;
        }
        let (a, b) = (&self.row, &other.row);
        a.bytes == b.bytes
            || (a.shape == b.shape && a.size == b.size && a.strings == b.strings && a.imports == b.imports && a.constants == b.constants)
    }
}

/// `confidence`: identical bytes of a small body can be another function's (template copies).
fn confidence(method: &str, function: &Function) -> f64 {
    let value = base_confidence(method);
    if method == "exact" && function.row.size < 64 { value.min(0.85) } else { value }
}

/// `fingerprint_code`: the fingerprint method's own source, so other edits to the script keep the cache. `read_text` reads the
/// file with universal newlines.
fn fingerprint_code() -> String {
    let script = RUSTIC_QUERY.replace("\r\n", "\n").replace('\r', "\n");
    let start = script.find("// ---- per-function fingerprints").unwrap_or(0);
    let end = script[start..].find("// ---- bulk types from a corpus").map_or(script.len(), |at| start + at);
    let digest = Sha256::digest(&script.as_bytes()[start..end]);
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

/// `fingerprints`: the target's fingerprint file, computed once per build, fingerprint code and overlay state.
fn fingerprints(settings: &Settings, name: &str, view: &str) -> Result<PathBuf> {
    let selected = with_view(&targets::resolve(settings, name)?, view)?;
    let state = state_of(&load_store(settings, &selected)?);
    let directory = root_path(settings).join("fingerprints");
    std::fs::create_dir_all(&directory)?;
    let revision = match &state["revision"] {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let ids = state["ids_sha256"].as_str().unwrap_or_default();
    let sha = text(&selected, "sha256");
    let file = format!(
        "{}-{}-{}-{revision}-{}.jsonl",
        &sha[..sha.len().min(16)],
        text(&selected, "key"),
        fingerprint_code(),
        &ids[..ids.len().min(16)]
    );
    let path = directory.join(file);
    let lock = path.with_extension("lock");
    let _guard =
        locked(&lock, 5.0, "fingerprint").map_err(|busy| Error::Core(hy_core::Error::lock_busy("fingerprint", &lock, busy.waited_s)))?;
    if state_of(&load_store(settings, &selected)?) != state {
        return Err(Error::Runtime("overlays changed before fingerprinting; retry the diff".into()));
    }
    if !path.is_file() {
        let host = NativeHost::new(settings);
        let link = host.link().clone();
        let program = program_for(settings, &link, &selected)?;
        let request = json!({"id": "fp", "action": "fingerprints", "address": "", "limit": 1, "cursor": "", "contains": "",
                             "timeout_s": 4 * 3600, "options": {"artifact": path.to_string_lossy()}, "expected_sha256": sha});
        let response = match run_script(&link, &program.key, &request, 4 * 3600, None, 0, None) {
            Ok((response, _)) => response,
            Err(hy_query::session::ScriptError::Engine(error)) => return Err(engine_err(error)),
            Err(other) => return Err(Error::Runtime(other.to_string())),
        };
        if response.get("ok").and_then(Value::as_bool) != Some(true) || !path.is_file() {
            let error = response.get("error").map_or_else(|| "None".to_string(), hy_store::config::py_str);
            return Err(Error::Runtime(format!("fingerprints for {name} failed: {error}")));
        }
    }
    if state_of(&load_store(settings, &selected)?) != state {
        return Err(Error::Runtime("overlays changed during fingerprinting; retry the diff".into()));
    }
    Ok(path)
}

/// `load`: rva -> row, in file order (a repeated rva keeps its first place and its last row, as a dict does).
fn load(path: &Path) -> Result<IndexMap<String, Function>> {
    let data = std::fs::read_to_string(path)?;
    let mut rows = IndexMap::new();
    for line in data.lines() {
        let record: Value = serde_json::from_str(line)
            .map_err(|_| Error::value(hy_core::pyjson::decode_error(line).unwrap_or_else(|| "a fingerprint row".into())))?;
        let Some(record) = record.as_object().cloned() else {
            return Err(Error::Runtime("a fingerprint row is not an object".into()));
        };
        let row = Row::from_json(&Value::Object(record.clone()))
            .ok_or_else(|| Error::Runtime(format!("a fingerprint row of {} lacks a field the match reads", path.display())))?;
        let rva = text(&record, "rva").to_string();
        rows.insert(rva, Function { row, record });
    }
    Ok(rows)
}

fn rows_of(functions: &IndexMap<String, Function>) -> Rows {
    functions.iter().map(|(rva, function)| (rva.clone(), function.row.clone())).collect()
}

fn state(settings: &Settings, target: &Target) -> Result<Value> {
    Ok(state_of(&load_store(settings, target)?))
}

/// `crossbuild.run`: diff the build the job's options name (`against`) into the job's target; OUTPUT is the job's folder.
///
/// # Errors
/// What the original raises: an unknown target, overlays that change while it runs, a checks table that does not fit its build.
pub fn run(settings: &Settings, record: &Map<String, Value>, output: &Path) -> Result<Value> {
    let started = Instant::now();
    let options = record.get("options").and_then(Value::as_object).cloned().unwrap_or_default();
    let source_name = text(&options, "against").to_string();
    let destination_name = text(record, "target").to_string();
    let checks = options.get("checks").and_then(Value::as_str).filter(|checks| !checks.is_empty()).map(str::to_string);
    let source_target = with_view(&targets::resolve(settings, &source_name)?, text(&options, "against_view"))?;
    let destination_target = with_view(&targets::resolve(settings, &destination_name)?, text(record, "view"))?;
    let mut images: Option<(Image, Image, Vec<Value>)> = None;
    if let Some(checks) = &checks {
        let source_image = target_image(&source_target)?;
        let destination_image = target_image(&destination_target)?;
        let prepared = prepare_checks(Path::new(checks), &source_image)?;
        images = Some((source_image, destination_image, prepared));
    }
    let source_state = state(settings, &source_target)?;
    let destination_state = state(settings, &destination_target)?;
    let source = load(&fingerprints(settings, &source_name, text(&source_target, "view"))?)?;
    let destination = load(&fingerprints(settings, &destination_name, text(&destination_target, "view"))?)?;
    let unchanged = |settings: &Settings| -> Result<bool> {
        Ok(state(settings, &source_target)? == source_state && state(settings, &destination_target)? == destination_state)
    };
    if !unchanged(settings)? {
        return Err(Error::Runtime("overlays changed during diff; retry with stable overlays".into()));
    }
    let pairs = match_builds(&rows_of(&source), &rows_of(&destination));
    std::fs::create_dir_all(output)?;
    let mut counts: IndexMap<String, i64> = IndexMap::new();
    let mut count = |key: String| *counts.entry(key).or_insert(0) += 1;
    let mut names = Vec::new();
    let mut report = String::new();
    for (rva, function) in &source {
        let line = if let Some((other, method)) = pairs.get(rva) {
            let counterpart = &destination[other];
            let complete = function.complete() && counterpart.complete();
            let status = if function.identical(counterpart) {
                if rva == other { "same" } else { "moved" }
            } else if complete {
                "changed"
            } else {
                "incomplete"
            };
            count(status.to_string());
            count(format!("by_{method}"));
            let trust = confidence(method, function);
            if function.named() && !counterpart.named() {
                let comment = format!(
                    "REVIEW candidate from {source_name} sha256:{} rva:{rva} ({method}, confidence {trust:.2}); verify correspondence",
                    text(&source_target, "sha256")
                );
                names.push(json!({"kind": "function", "address": format!("rva:{other}"), "name": function.name().replace("::", "_"),
                                  "comment": comment}));
            }
            json!({"source": rva, "destination": other, "status": status, "method": method, "confidence": trust, "name": function.name(),
                   "destination_name": counterpart.name(), "fingerprint_complete": complete})
        } else {
            count("gone".into());
            json!({"source": rva, "status": "gone", "name": function.name(), "fingerprint_complete": function.complete()})
        };
        report.push_str(&dumps(&line));
        report.push('\n');
    }
    let matched: std::collections::HashSet<&str> = pairs.values().map(|(other, _)| other.as_str()).collect();
    for (rva, function) in &destination {
        if !matched.contains(rva.as_str()) {
            count("new".into());
            let line = json!({"destination": rva, "status": "new", "name": function.name(), "fingerprint_complete": function.complete()});
            report.push_str(&dumps(&line));
            report.push('\n');
        }
    }
    std::fs::write(output.join("diff.jsonl"), report)?;
    let corpus: String = names.iter().map(|item| dumps(item) + "\n").collect();
    std::fs::write(output.join("names.jsonl"), corpus)?;
    let mut summary = Map::new();
    summary.insert("source".into(), json!(source_name));
    summary.insert("destination".into(), json!(destination_name));
    summary.insert("source_view".into(), json!(text(&source_target, "view")));
    summary.insert("destination_view".into(), json!(text(&destination_target, "view")));
    summary.insert("source_overlay_state".into(), source_state.clone());
    summary.insert("destination_overlay_state".into(), destination_state.clone());
    summary.insert("source_functions".into(), json!(source.len()));
    summary.insert("destination_functions".into(), json!(destination.len()));
    summary.insert("matched".into(), json!(pairs.len()));
    for (key, value) in &counts {
        summary.insert(key.clone(), json!(value));
    }
    summary.insert("names_to_transfer".into(), json!(names.len()));
    summary.insert("seconds".into(), json!((started.elapsed().as_secs_f64() * 10.0).round() / 10.0));
    summary.insert(
        "files".into(),
        json!({"diff": output.join("diff.jsonl").to_string_lossy(), "names_corpus": output.join("names.jsonl").to_string_lossy()}),
    );
    let source_image = images.as_ref().map(|(image, _, _)| image);
    if let Some(overlays) = export_overlay_candidates(settings, &source_target, &destination_target, &pairs, &source, source_image, output)?
    {
        summary.insert("overlays".into(), overlays);
    }
    if let Some((source_image, destination_image, prepared)) = &images {
        let file = output.join("checks-destination.json");
        let checked = transfer_checks(prepared, &pairs, &source, source_image, destination_image, &file)?;
        summary.insert("checks".into(), checked);
    }
    if !unchanged(settings)? {
        return Err(Error::Runtime("overlays changed during diff; retry with stable overlays".into()));
    }
    let summary = Value::Object(summary);
    std::fs::write(output.join("summary.json"), dumps_indented(&summary))?;
    Ok(summary)
}

/// `int(address, 16)` of an overlay record's address.
fn hex_of(address: &str) -> Option<i64> {
    let trimmed = address.trim();
    let digits = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    i64::from_str_radix(&digits.replace('_', ""), 16).ok().filter(|_| !digits.starts_with('_') && !digits.ends_with('_'))
}

/// `_export_overlay_candidates`: the cited source records for review, never applied to another build.
fn export_overlay_candidates(
    settings: &Settings,
    source_target: &Target,
    destination_target: &Target,
    pairs: &Pairs,
    source: &IndexMap<String, Function>,
    source_image: Option<&Image>,
    output: &Path,
) -> Result<Option<Value>> {
    let store = load_store(settings, source_target)?;
    let edits = store.get("edits").and_then(Value::as_array).cloned().unwrap_or_default();
    let reverted = store.get("reverted").cloned().unwrap_or_else(|| json!([]));
    if edits.is_empty() && reverted.as_array().is_none_or(Vec::is_empty) {
        return Ok(None);
    }
    let opened;
    let image = match source_image {
        Some(image) => Some(image),
        None if source_target.get("exe").is_some_and(hy_views::records::truthy) => {
            opened = target_image(source_target)?;
            Some(&opened)
        }
        None => None,
    };
    let mut exported = Vec::new();
    for edit in &edits {
        let mut item = json!({"source_record": edit, "review_required": true});
        let address = edit.get("address").and_then(Value::as_str).unwrap_or_default();
        if let (false, Some(image)) = (address.is_empty(), image) {
            let rva = hex_of(address).map_or(-1, |value| value - image.base as i64);
            let key = if rva >= 0 { format!("{rva:#x}") } else { String::new() };
            if let (Some((other, method)), Some(function)) = (pairs.get(&key), source.get(&key)) {
                item["candidate"] = json!({"source_address": format!("rva:{key}"), "destination_address": format!("rva:{other}"),
                                           "method": method, "confidence": confidence(method, function)});
            }
        }
        exported.push(item);
    }
    let review = json!({"kind": "crossbuild-overlay-review", "review_required": true,
                        "source_sha256": source_target.get("sha256"), "destination_sha256": destination_target.get("sha256"),
                        "source_view": source_target.get("view").cloned().unwrap_or_else(|| json!("shared")),
                        "source_revision": store.get("revision"),
                        "edits": exported, "reverted": reverted,
                        "instructions": "Original cited records are source-build evidence only. Independently verify destination correspondence and type layouts before creating destination edits. Reverted entries contain audit metadata, not the removed record bodies."});
    let path = output.join("overlays-source-review.json");
    std::fs::write(&path, dumps_indented(&review))?;
    Ok(Some(json!({"file": path.to_string_lossy(), "active": edits.len(),
                   "reverted_events": reverted.as_array().map_or(0, Vec::len), "review_required": true})))
}

/// `_target_image`: the registered executable, which must be the build the target names.
fn target_image(target: &Target) -> Result<Image> {
    let exe = text(target, "exe");
    if exe.is_empty() {
        return Err(Error::value(format!("cross-build checks need the registered executable for {}", text(target, "name"))));
    }
    let image = Image::open(exe).map_err(|error| Error::value(error.to_string()))?;
    if !image.fingerprint().sha256.eq_ignore_ascii_case(text(target, "sha256")) {
        return Err(Error::value(format!("target {} executable does not match its registered build hash", text(target, "name"))));
    }
    Ok(image)
}

/// `_number`.
fn number(value: &Value, label: &str) -> Result<i128> {
    let refuse = || Error::value(format!("{label} must be a non-negative number"));
    let result = match value {
        Value::Number(number) if number.is_i64() || number.is_u64() => {
            number.as_i64().map(i128::from).or_else(|| number.as_u64().map(i128::from)).ok_or_else(refuse)?
        }
        Value::String(text) => hy_query::decompile::py_int0(text).ok_or_else(refuse)?,
        _ => return Err(refuse()),
    };
    if result < 0 {
        return Err(refuse());
    }
    Ok(result)
}

/// `_source_rva`.
fn source_rva(value: &Value, image: &Image, kind: &Value) -> Result<i64> {
    let mut kind = kind.clone();
    let mut value = value.clone();
    if let Some((prefix, rest)) = value.as_str().and_then(|text| text.split_once(':')) {
        let prefix = prefix.to_lowercase();
        if prefix != "rva" && prefix != "va" {
            return Err(Error::value("address must use rva: or va:"));
        }
        if hy_views::records::truthy(&kind) && kind != json!(prefix) {
            return Err(Error::value("address prefix conflicts with offset_kind"));
        }
        kind = json!(prefix);
        value = json!(rest);
    }
    let number = number(&value, "source address")?;
    let base = i128::from(image.base);
    let to_i64 = |value: i128| {
        i64::try_from(value).map_err(|_| Error::value("source address is ambiguous or outside file-backed sections; specify rva: or va:"))
    };
    match kind.as_str() {
        _ if !kind.is_null() && !matches!(kind.as_str(), Some("rva" | "va")) => Err(Error::value("offset_kind must be rva or va")),
        Some("rva") => to_i64(number),
        Some("va") => {
            if number < base {
                return Err(Error::value("source VA is below the image base"));
            }
            to_i64(number - base)
        }
        _ => {
            // An unqualified legacy offset is usable only when precisely one interpretation is file-backed.
            let mut candidates: Vec<i128> = [number, number - base]
                .into_iter()
                .filter(|rva| *rva >= 0 && i64::try_from(*rva).is_ok_and(|rva| image.rva_to_offset(rva).is_some()))
                .collect();
            candidates.dedup();
            match candidates.as_slice() {
                [only] => to_i64(*only),
                _ => Err(Error::value("source address is ambiguous or outside file-backed sections; specify rva: or va:")),
            }
        }
    }
}

/// `parse_expect` of a JSON value.
fn expect_of(value: &Value) -> Result<Expect> {
    let Some(text) = value.as_str() else {
        return Err(Error::value("expect prologue must be a hexadecimal string"));
    };
    parse_expect(text).map_err(|error| Error::value(error.to_string()))
}

/// `_prepare_checks`: the whole source table, checked against its build first.
fn prepare_checks(path: &Path, image: &Image) -> Result<Vec<Value>> {
    if std::fs::metadata(path)?.len() > 1024 * 1024 {
        return Err(Error::value("checks file must be at most 1 MiB"));
    }
    let data = std::fs::read(path)?;
    let body = data.strip_prefix(b"\xef\xbb\xbf".as_slice()).unwrap_or(&data);
    let text = std::str::from_utf8(body).map_err(|_| Error::value(hy_core::pyjson::utf8_error(body).unwrap_or_default()))?;
    let value: Value = serde_json::from_str(text)
        .map_err(|error| Error::value(hy_core::pyjson::decode_error(text).unwrap_or_else(|| error.to_string())))?;
    let empty = Map::new();
    let envelope = value.as_object().unwrap_or(&empty);
    let rows = if envelope.is_empty() { Some(&value) } else { envelope.get("checks").or_else(|| envelope.get("hooks")) };
    let Some(rows) = rows.and_then(Value::as_array).filter(|rows| (1..=200).contains(&rows.len())) else {
        return Err(Error::value("cross-build checks need 1..200 rows in checks[] or hooks[]"));
    };
    let declared = envelope.get("build_sha256").or_else(|| envelope.get("sha256")).filter(|value| !value.is_null());
    if let Some(declared) = declared {
        let Some(declared) = declared.as_str().filter(|text| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())) else {
            return Err(Error::value("declared build hash must be the full 64-hex SHA-256"));
        };
        if !declared.eq_ignore_ascii_case(&image.fingerprint().sha256) {
            return Err(Error::value("source table build hash does not match the registered executable"));
        }
    }
    if let Some(base) = envelope.get("image_base")
        && number(base, "image_base")? != i128::from(image.base)
    {
        return Err(Error::value("source table image_base does not match the registered executable"));
    }
    let kind = envelope.get("offset_kind").cloned().unwrap_or(Value::Null);
    let mut prepared = Vec::new();
    let mut total = 0usize;
    for (index, row) in rows.iter().enumerate() {
        let Some(row) = row.as_object() else {
            return Err(Error::value(format!("source check {index} must be an object")));
        };
        if row.contains_key("address") == row.contains_key("offset") {
            return Err(Error::value(format!("source check {index} needs exactly one address or offset")));
        }
        let rva = source_rva(row.get("address").or_else(|| row.get("offset")).unwrap_or(&Value::Null), image, &kind)?;
        let expected = row.get("expect").or_else(|| row.get("prologues")).or_else(|| row.get("prologue")).cloned().unwrap_or(Value::Null);
        let alternatives = match expected {
            Value::Array(items) => items,
            other => vec![other],
        };
        if !(1..=16).contains(&alternatives.len()) {
            return Err(Error::value(format!("source check {index} needs 1..16 expected prologues")));
        }
        let patterns: Vec<Expect> = alternatives.iter().map(expect_of).collect::<Result<_>>()?;
        let longest = patterns.iter().map(Vec::len).max().unwrap_or(0);
        if longest > 4096 {
            return Err(Error::value(format!("source check {index} exceeds 4096 bytes")));
        }
        total += patterns.iter().map(Vec::len).sum::<usize>();
        if total > 65536 {
            return Err(Error::value("source checks exceed 65536 total bytes"));
        }
        let actual = image.read_rva(rva, longest as i64).map_err(|error| Error::value(error.to_string()))?;
        let Some(found) = patterns.iter().find(|pattern| matches(actual, pattern)) else {
            return Err(Error::value(format!("source check {index} prologue mismatch at rva:{rva:#x}")));
        };
        let names = match row.get("names").or_else(|| row.get("name")).cloned().unwrap_or_else(|| json!("")) {
            Value::String(name) if name.is_empty() => Vec::new(),
            Value::String(name) => vec![Value::String(name)],
            Value::Array(items) if items.iter().all(Value::is_string) => items,
            _ => return Err(Error::value(format!("source check {index} names must be strings"))),
        };
        prepared.push(json!({"rva": format!("{rva:#x}"), "names": names, "record": row,
                             "source_prologue": format_bytes(&actual[..found.len()]),
                             "source_pattern_has_wildcards": found.iter().any(Option::is_none)}));
    }
    Ok(prepared)
}

/// `transfer_checks`: candidates with their evidence, never a hook-ready prologue table.
fn transfer_checks(
    prepared: &[Value],
    pairs: &Pairs,
    source: &IndexMap<String, Function>,
    source_image: &Image,
    destination_image: &Image,
    out: &Path,
) -> Result<Value> {
    let mut candidates = Vec::new();
    let mut missing = Vec::new();
    for item in prepared {
        let rva = item["rva"].as_str().unwrap_or_default();
        let names = item["names"].as_array().cloned().unwrap_or_default();
        let mut common = json!({"name": names.first().cloned().unwrap_or_else(|| json!("")), "names": names,
                                "source_address": format!("rva:{rva}"), "source_record": item["record"],
                                "source_prologue": item["source_prologue"],
                                "source_pattern_has_wildcards": item["source_pattern_has_wildcards"]});
        let Some((other, method)) = pairs.get(rva) else {
            missing.push(common);
            continue;
        };
        let address = i64::from_str_radix(other.trim_start_matches("0x"), 16).unwrap_or(-1);
        let length = destination_image.available(address).min(24);
        let actual = if length == 0 { None } else { destination_image.read_rva(address, length as i64).ok() };
        let Some(actual) = actual else {
            common["proposed_destination"] = json!(format!("rva:{other}"));
            common["method"] = json!(method);
            common["reason"] = json!("destination has no file-backed prologue");
            missing.push(common);
            continue;
        };
        common["address"] = json!(format!("rva:{other}"));
        common["observed_destination_prologue"] = json!(format_bytes(actual));
        common["method"] = json!(method);
        common["confidence"] = json!(source.get(rva).map_or(base_confidence(method), |function| confidence(method, function)));
        common["review_required"] = json!(true);
        candidates.push(common);
    }
    let document = json!({"kind": "crossbuild-hook-candidates", "review_required": true,
                          "source_build": fingerprint_json(source_image), "destination_build": fingerprint_json(destination_image),
                          "candidates": candidates, "unplaced": missing,
                          "instructions": "Independently verify each correspondence and its destination bytes, cite the evidence, then create a separate prologue checks table. These candidates are not hook-ready."});
    std::fs::write(out, dumps_indented(&document))?;
    Ok(json!({"rows": prepared.len(), "candidates": document["candidates"].as_array().map_or(0, Vec::len),
              "unplaced": document["unplaced"].as_array().map_or(0, Vec::len), "review_required": true, "file": out.to_string_lossy()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fingerprint_code_is_sixteen_hex_digits_of_the_method_alone() {
        let code = fingerprint_code();
        assert_eq!(code.len(), 16, "{code}");
        assert!(code.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(RUSTIC_QUERY.contains("// ---- per-function fingerprints"));
        assert!(RUSTIC_QUERY.contains("// ---- bulk types from a corpus"));
    }

    #[test]
    fn overlay_addresses_read_as_int_base_16() {
        assert_eq!(hex_of("0x140001000"), Some(0x1_4000_1000));
        assert_eq!(hex_of(" 1F "), Some(0x1f));
        assert_eq!(hex_of("zz"), None);
    }
}
