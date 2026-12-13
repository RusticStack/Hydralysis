//! Extraction of build-keyed facts from `ghidra_query` replies.
//!
//! The extractor is deliberately conservative: it records only what the engine reply itself states. In particular a Ghidra
//! name is marked as coming from the engine symbol table, not guessed to be RTTI, import, export or analyst input.

use hy_facts::{
    BuildFingerprint, CodeChunk, DecompileFact, EngineSource, FactStore, FunctionFact, NameFact, NameSource, XrefFact, XrefKind,
};
use hy_pe::Image;
use hy_store::evidence::{EvidenceError, Result};
use hy_store::facts::{self, Fact};
use serde_json::{Value, json};
use std::path::Path;

fn hex_u64(value: &str) -> Result<u64> {
    let text = value.strip_prefix("0x").unwrap_or(value);
    u64::from_str_radix(text, 16).map_err(|_| EvidenceError::value(format!("not a hexadecimal address: {value}")))
}

fn va_to_rva(value: &str, image_base: u64) -> Result<u64> {
    let va = hex_u64(value)?;
    va.checked_sub(image_base).ok_or_else(|| EvidenceError::value("a reply address is below the image base"))
}

fn range_parts(text: &str, image_base: u64) -> Result<Option<(u64, u64)>> {
    let inner = text.strip_prefix('[').and_then(|text| text.strip_suffix(']'));
    let Some(inner) = inner else { return Ok(None) };
    let Some((start, end)) = inner.split_once(',') else { return Ok(None) };
    let start = va_to_rva(start.trim(), image_base)?;
    let end = va_to_rva(end.trim(), image_base)?;
    Ok(Some((start, end)))
}

fn fact(sha256: &str, rva: u64, kind: &str, value: Value) -> Fact {
    Fact { binary_sha256: sha256.to_owned(), rva, kind: kind.into(), source_engine: "ghidra".into(), value, recorded: None }
}

fn function_facts(sha256: &str, image_base: u64, row: &Value, out: &mut Vec<Fact>) -> Result<Option<u64>> {
    let Some(address) = row.get("address").and_then(Value::as_str) else { return Ok(None) };
    let entry = va_to_rva(address, image_base)?;
    if let Some(name) = row.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
        out.push(fact(sha256, entry, "function.name", json!({"name": name, "name_source": "engine-symbol-table"})));
    }
    if let Some(signature) = row.get("signature").and_then(Value::as_str).filter(|signature| !signature.is_empty()) {
        out.push(fact(sha256, entry, "function.signature", json!(signature)));
    }
    let mut chunks = Vec::new();
    let mut truncated = row.get("body_truncated").is_some_and(hy_store::evidence::truthy);
    if let Some(body) = row.get("body").and_then(Value::as_array) {
        for range in body.iter().filter_map(Value::as_str) {
            if let Some((start, end)) = range_parts(range, image_base)? {
                chunks.push(json!({"start": start, "end": end, "end_inclusive": true}));
            }
        }
    } else if row.get("body").is_none() {
        truncated = false;
    }
    if !chunks.is_empty() {
        let end = chunks.iter().filter_map(|chunk| chunk.get("end").and_then(Value::as_u64)).max().unwrap_or(entry);
        out.push(fact(
            sha256,
            entry,
            "function.boundary",
            json!({"start": entry, "end": end, "end_inclusive": true, "chunks": chunks, "body_truncated": truncated}),
        ));
    }
    Ok(Some(entry))
}

/// Record the facts one Ghidra query reply states. Returns the number of rows written; address rows the extractor does not
/// understand are skipped rather than turned into invented facts.
pub fn ingest_reply(db: &Path, action: &str, reply: &Value) -> Result<usize> {
    let Some(sha256) = reply.get("sha256").and_then(Value::as_str).filter(|sha256| !sha256.is_empty()) else { return Ok(0) };
    let Some(image_base) = reply.get("image_base").and_then(Value::as_str) else { return Ok(0) };
    let image_base = hex_u64(image_base)?;
    let mut out = Vec::new();
    let mut function_entry = None;
    if action == "functions"
        && let Some(rows) = reply.get("functions").and_then(Value::as_array)
    {
        for row in rows {
            function_facts(sha256, image_base, row, &mut out)?;
        }
    }
    if let Some(row) = reply.get("function").filter(|row| row.is_object()) {
        function_entry = function_facts(sha256, image_base, row, &mut out)?;
    }
    if action == "decompile"
        && let (Some(entry), Some(text)) = (function_entry, reply.get("c").and_then(Value::as_str))
    {
        out.push(fact(
            sha256,
            entry,
            "decompile.text",
            json!({
                "text": text,
                "truncated": reply.get("truncated").is_some_and(hy_store::evidence::truthy),
                "total_characters": reply.get("total_characters").cloned().unwrap_or(Value::Null),
                "partial": reply.get("partial").is_some_and(hy_store::evidence::truthy),
            }),
        ));
    }
    let count = out.len();
    facts::put_facts(db, &out)?;
    Ok(count)
}

fn rva32(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| EvidenceError::value(format!("RVA {value:#x} exceeds 32 bits")))
}

fn fact_error(error: hy_facts::FactError) -> EvidenceError {
    EvidenceError::value(error.to_string())
}

fn pe_error(error: hy_pe::PeError) -> EvidenceError {
    EvidenceError::value(error.to_string())
}

/// The build identity `hy-facts` keys on, read from the PE itself rather than trusted to a target record.
pub fn build_fingerprint(image: &Image) -> BuildFingerprint {
    BuildFingerprint {
        sha256: image.fingerprint().sha256.clone(),
        pe_timestamp: image.time_date_stamp,
        pe_size: image.data().len() as u64,
        image_base: image.base,
        bits: image.bits,
    }
}

fn prologue(image: Option<&Image>, rva: u32) -> String {
    image.and_then(|image| image.read_rva(i64::from(rva), 16).ok()).map(hex::encode).unwrap_or_default()
}

fn typed_function_facts(
    sha256: &str,
    image_base: u64,
    row: &Value,
    image: Option<&Image>,
    functions: &mut Vec<FunctionFact>,
    names: &mut Vec<NameFact>,
) -> Result<Option<u64>> {
    let Some(address) = row.get("address").and_then(Value::as_str) else { return Ok(None) };
    let entry64 = va_to_rva(address, image_base)?;
    let entry = rva32(entry64)?;
    let mut chunks = Vec::new();
    if let Some(body) = row.get("body").and_then(Value::as_array) {
        for range in body.iter().filter_map(Value::as_str) {
            if let Some((start, end)) = range_parts(range, image_base)? {
                chunks.push(CodeChunk { start_rva: rva32(start)?, end_rva: rva32(end)? });
            }
        }
    }
    if !chunks.is_empty() {
        let end = chunks.iter().map(|chunk| chunk.end_rva).max().unwrap_or(entry);
        functions.push(FunctionFact {
            sha256: sha256.to_owned(),
            rva: entry,
            source_engine: EngineSource::Hydra,
            end_rva: end,
            size: end.saturating_sub(entry).saturating_add(1),
            chunks,
            prologue_hex: prologue(image, entry),
        });
    }
    if let Some(name) = row.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
        names.push(NameFact {
            sha256: sha256.to_owned(),
            rva: entry,
            source_engine: EngineSource::Hydra,
            name_source: NameSource::EngineReflection,
            name: name.to_owned(),
            demangled: None,
        });
    }
    Ok(Some(entry64))
}

fn typed_xref_kind(text: &str) -> XrefKind {
    let upper = text.to_ascii_uppercase();
    if upper.contains("CALL") {
        XrefKind::Call
    } else if upper.contains("JUMP") || upper.contains("FLOW") {
        XrefKind::Jump
    } else {
        XrefKind::DataOffset
    }
}

/// Ingest one decoded Ghidra query reply into the typed cross-engine fact store. Only facts stated by the reply are written.
pub fn ingest_typed_reply(store: &mut FactStore, action: &str, reply: &Value, image: Option<&Image>) -> Result<usize> {
    let sha256 = store.fingerprint().sha256.clone();
    let Some(image_base) = reply.get("image_base").and_then(Value::as_str) else { return Ok(0) };
    let image_base = hex_u64(image_base)?;
    let mut functions = Vec::new();
    let mut names = Vec::new();
    let mut xrefs = Vec::new();
    let mut decompiles = Vec::new();
    let mut function_entry = None;
    if action == "functions"
        && let Some(rows) = reply.get("functions").and_then(Value::as_array)
    {
        for row in rows {
            typed_function_facts(&sha256, image_base, row, image, &mut functions, &mut names)?;
        }
    }
    if let Some(row) = reply.get("function").filter(|row| row.is_object()) {
        function_entry = typed_function_facts(&sha256, image_base, row, image, &mut functions, &mut names)?;
    }
    if action == "xrefs"
        && let Some(rows) = reply.get("references").and_then(Value::as_array)
    {
        for row in rows {
            let (Some(from), Some(to)) = (row.get("from").and_then(Value::as_str), row.get("to").and_then(Value::as_str)) else {
                continue;
            };
            let (Ok(from), Ok(to)) = (va_to_rva(from, image_base), va_to_rva(to, image_base)) else { continue };
            xrefs.push(XrefFact {
                sha256: sha256.clone(),
                from_rva: rva32(from)?,
                to_rva: rva32(to)?,
                source_engine: EngineSource::Hydra,
                kind: typed_xref_kind(row.get("type").and_then(Value::as_str).unwrap_or_default()),
                is_indirect: false,
                resolved_via: None,
            });
        }
    }
    if action == "decompile"
        && let (Some(entry), Some(text)) = (function_entry, reply.get("c").and_then(Value::as_str))
    {
        decompiles.push(DecompileFact {
            sha256: sha256.clone(),
            rva: rva32(entry)?,
            source_engine: EngineSource::Hydra,
            signature: reply.get("function").and_then(|row| row.get("signature")).and_then(Value::as_str).unwrap_or_default().to_owned(),
            pseudocode: text.to_owned(),
            truncated: reply.get("truncated").is_some_and(hy_store::evidence::truthy),
            revision: 0,
        });
    }
    let mut count = 0;
    for fact in functions {
        store.upsert_function(&fact).map_err(fact_error)?;
        count += 1;
    }
    for fact in names {
        store.upsert_name(&fact).map_err(fact_error)?;
        count += 1;
    }
    if !xrefs.is_empty() {
        count += xrefs.len();
        store.upsert_xrefs(&xrefs).map_err(fact_error)?;
    }
    for fact in decompiles {
        store.upsert_decompile(&fact).map_err(fact_error)?;
        count += 1;
    }
    Ok(count)
}

fn target_image(target: &Value) -> Result<Option<Image>> {
    let Some(exe) = target.get("exe").and_then(Value::as_str).filter(|exe| !exe.is_empty()) else { return Ok(None) };
    let image = Image::open(exe).map_err(pe_error)?;
    let fingerprint = build_fingerprint(&image);
    let expected = target.get("sha256").and_then(Value::as_str).unwrap_or_default();
    if !expected.is_empty() && expected != fingerprint.sha256 {
        return Err(EvidenceError::value(format!("target exe sha256 {} differs from the target build {expected}", fingerprint.sha256)));
    }
    Ok(Some(image))
}

/// The typed fact store of TARGET's exact build, or `None` when the target record does not name its executable.
pub fn typed_store_for_target(db: &Path, target: &Value) -> Result<Option<(FactStore, Option<Image>)>> {
    let Some(image) = target_image(target)? else { return Ok(None) };
    let fingerprint = build_fingerprint(&image);
    let store = FactStore::open(db, &fingerprint).map_err(fact_error)?;
    Ok(Some((store, Some(image))))
}

/// Open the target's PE, verify it is the target build, and ingest one decoded reply into the typed shared fact index.
pub fn ingest_reply_for_target(db: &Path, target: &Value, action: &str, reply: &Value) -> Result<usize> {
    let Some((mut store, image)) = typed_store_for_target(db, target)? else { return Ok(0) };
    ingest_typed_reply(&mut store, action, reply, image.as_ref())
}

/// Parse and record one serialized query reply in the configured typed shared fact index.
pub fn ingest_reply_text_for_target(target: &Value, action: &str, reply: &str) -> Result<usize> {
    let value: Value = serde_json::from_str(reply).map_err(|error| EvidenceError::value(format!("query reply is not JSON: {error}")))?;
    let path = hy_store::config::facts_path("")?;
    ingest_reply_for_target(&path, target, action, &value)
}

/// Parse and record one serialized query reply in the configured shared fact index.
pub fn ingest_reply_text(action: &str, reply: &str) -> Result<usize> {
    let value: Value = serde_json::from_str(reply).map_err(|error| EvidenceError::value(format!("query reply is not JSON: {error}")))?;
    let path = hy_store::config::facts_path("")?;
    ingest_reply(&path, action, &value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hy_store::facts::diff;

    const SHA: &str = "73ffdcdbc344c0d19a88f6f1b331a8dc552133f1d938d408b448b7d91d2b5b56";

    fn db(test: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("hy-host-facts-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root.join("facts.db")
    }

    #[test]
    fn a_function_reply_becomes_name_signature_and_boundary_facts() {
        let path = db("function");
        let reply = json!({
            "sha256": SHA,
            "image_base": "0x140000000",
            "function": {
                "address": "0x140001000",
                "body": ["[140001000, 140001038]", "[140001100, 140001102]"],
                "body_truncated": false,
                "name": "entry",
                "signature": "undefined entry()"
            }
        });
        assert_eq!(ingest_reply(&path, "function", &reply).unwrap(), 3);
        let compared = diff(&path, SHA, &[0x1000]).unwrap();
        assert_eq!(compared["coverage"]["fact_kinds_compared"], 3);
        assert_eq!(compared["coverage"]["differences"], 3, "every Ghidra-only fact is explicitly one-sided");
    }

    #[test]
    fn a_functions_page_becomes_one_boundary_per_function() {
        let path = db("functions");
        let reply = json!({
            "sha256": SHA,
            "image_base": "0x140000000",
            "functions": [
                {"address": "0x140001000", "body": ["[140001000, 140001038]"], "name": "entry", "signature": "undefined entry()"},
                {"address": "0x140002000", "body": ["[140002000, 140002020]"], "name": "other", "signature": "undefined other()"}
            ]
        });
        assert_eq!(ingest_reply(&path, "functions", &reply).unwrap(), 6);
        let compared = diff(&path, SHA, &[0x1000, 0x2000]).unwrap();
        assert_eq!(compared["coverage"]["fact_kinds_compared"], 6);
    }

    #[test]
    fn a_decompile_is_cached_under_the_function_rva() {
        let path = db("decompile");
        let reply = json!({
            "sha256": SHA,
            "image_base": "0x140000000",
            "c": "undefined entry() { return 0; }",
            "truncated": false,
            "total_characters": 35,
            "function": {"address": "0x140001000", "name": "entry", "signature": "undefined entry()"}
        });
        assert_eq!(ingest_reply(&path, "decompile", &reply).unwrap(), 3);
        let compared = diff(&path, SHA, &[0x1000]).unwrap();
        let rows = compared["differences"].as_array().unwrap();
        assert!(rows.iter().any(|row| row["kind"] == "decompile.text"));
    }

    #[test]
    fn a_target_reply_enters_the_typed_shared_fact_store() {
        let path = db("typed-target");
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data/tool_golden/fixtures/cc_issues_pe.exe");
        let target = json!({"exe": exe.to_string_lossy(), "sha256": SHA});
        let reply = json!({
            "sha256": SHA,
            "image_base": "0x140000000",
            "function": {
                "address": "0x140001000",
                "body": ["[140001000, 140001038]"],
                "name": "entry",
                "signature": "undefined entry()"
            },
            "references": [
                {"from": "0x140002000", "to": "0x140001000", "type": "UNCONDITIONAL_CALL"},
                {"from": "0x140000068", "to": "0x140001000", "type": "DATA"}
            ]
        });
        assert_eq!(ingest_reply_for_target(&path, &target, "xrefs", &reply).unwrap(), 4);
        let image = Image::open(&exe).unwrap();
        let store = FactStore::open(&path, &build_fingerprint(&image)).unwrap();
        let fact = store.function_at(0x1000, EngineSource::Hydra).unwrap().unwrap();
        assert_eq!(fact.end_rva, 0x1038);
        assert_eq!(fact.prologue_hex.len(), 32);
        assert_eq!(store.names_at(0x1000, EngineSource::Hydra).unwrap()[0].name, "entry");
        let callers = store.xrefs_to(0x1000, EngineSource::Hydra).unwrap();
        assert_eq!(callers.len(), 2);
        assert!(callers.iter().any(|xref| xref.kind == XrefKind::Call));
        assert!(callers.iter().any(|xref| xref.kind == XrefKind::DataOffset));
    }
}
