//! Extraction of build-keyed facts from `ghidra_query` replies.
//!
//! The extractor is deliberately conservative: it records only what the engine reply itself states. In particular a Ghidra
//! name is marked as coming from the engine symbol table, not guessed to be RTTI, import, export or analyst input.

use hy_facts::{
    BuildFingerprint, ChangeEntry, ChangeKind, ChangeLog, CodeChunk, DecompileFact, EngineSource, FactStore, FunctionFact, NameFact,
    NameSource, TypeFact, VtableFact, XrefFact, XrefKind,
    types_ir::{FieldDef, TypeDef, TypeKind, VtableSlot},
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

fn number_u32(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::Number(number) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
        Value::String(text) => {
            let text = text.trim().strip_prefix("rva:").unwrap_or(text.trim());
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                text.parse().ok()
            }
        }
        _ => None,
    }
}

fn type_kind(text: &str) -> Option<TypeKind> {
    match text.to_ascii_lowercase().as_str() {
        "structure" | "struct" => Some(TypeKind::Struct),
        "union" => Some(TypeKind::Union),
        "enum" => Some(TypeKind::Enum),
        "typedef" => Some(TypeKind::Typedef),
        "functiondefinition" | "function_definition" | "prototype" => Some(TypeKind::Prototype),
        "vtable" => Some(TypeKind::Vtable),
        _ => None,
    }
}

fn type_field(row: &Value) -> Option<FieldDef> {
    let offset = number_u32(row.get("offset"))?;
    let size = number_u32(row.get("length")).or_else(|| number_u32(row.get("size"))).unwrap_or(0);
    Some(FieldDef {
        offset,
        size,
        bit_offset: number_u32(row.get("bit_offset")).and_then(|value| u8::try_from(value).ok()),
        bit_width: number_u32(row.get("bit_width")).and_then(|value| u8::try_from(value).ok()),
        field_type: row
            .get("path")
            .or_else(|| row.get("type"))
            .or_else(|| row.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        name: row.get("field").or_else(|| row.get("name")).and_then(Value::as_str).unwrap_or_default().to_owned(),
    })
}

fn type_name(row: &Value) -> Option<String> {
    if let Some(name) = row.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
        return Some(name.to_owned());
    }
    let path = row.get("path").and_then(Value::as_str)?.trim_start_matches('/');
    path.rsplit('/').next().filter(|name| !name.is_empty()).map(str::to_owned)
}

/// One canonical type row of a `type` or `types` reply. Ghidra uses Java class names (`Structure`, `TypeDef`,
/// `FunctionDefinition`); unknown implementation-specific classes are not forced into the shared model.
fn typed_type_fact(sha256: &str, row: &Value) -> Option<TypeFact> {
    let name = type_name(row)?;
    let kind = type_kind(row.get("kind").and_then(Value::as_str).unwrap_or_default())?;
    let fields = row.get("fields").and_then(Value::as_array).map(|rows| rows.iter().filter_map(type_field).collect()).unwrap_or_default();
    let mut extra = serde_json::Map::new();
    if let Some(object) = row.as_object() {
        for (key, value) in object {
            if !matches!(key.as_str(), "path" | "name" | "length" | "size" | "alignment" | "kind" | "fields") {
                extra.insert(key.clone(), value.clone());
            }
        }
    }
    Some(TypeFact {
        sha256: sha256.to_owned(),
        source_engine: EngineSource::Hydra,
        definition: TypeDef {
            name,
            kind,
            size: number_u32(row.get("length")).or_else(|| number_u32(row.get("size"))).unwrap_or(0),
            alignment: number_u32(row.get("alignment")).unwrap_or(0),
            fields,
            extra: Value::Object(extra),
        },
    })
}

fn simple_vtable_class(label: &str) -> String {
    // MSVC's vtable symbol is `??_7Class@@6B@`; keep namespaces/operators in the label rather than pretending to demangle them.
    label
        .strip_prefix("??_7")
        .and_then(|rest| rest.split_once("@@6B").map(|(name, _)| name))
        .filter(|name| !name.is_empty())
        .unwrap_or(label)
        .to_owned()
}

fn upsert_vtable_merged(store: &mut FactStore, fact: &VtableFact) -> Result<()> {
    let mut merged = fact.clone();
    if let Some(existing) = store.vtable_at(fact.vtable_rva, fact.source_engine).map_err(fact_error)? {
        merged.slot_count = merged.slot_count.max(existing.slot_count);
        for slot in existing.slots {
            if !merged.slots.iter().any(|known| known.slot_index == slot.slot_index) {
                merged.slots.push(slot);
            }
        }
    }
    merged.slots.sort_by_key(|slot| slot.slot_index);
    store.upsert_vtable(&merged).map_err(fact_error)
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
    let mut type_facts = Vec::new();
    let mut vtables = Vec::new();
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
    if action == "type"
        && let Some(row) = reply.get("type").filter(|row| row.is_object())
        && let Some(fact) = typed_type_fact(&sha256, row)
    {
        type_facts.push(fact);
    }
    if action == "types"
        && let Some(rows) = reply.get("types").and_then(Value::as_array)
    {
        type_facts.extend(rows.iter().filter_map(|row| typed_type_fact(&sha256, row)));
    }
    if action == "vtables"
        && let Some(rows) = reply.get("vtables").and_then(Value::as_array)
        && let Some(entry) = function_entry
    {
        let fn_rva = rva32(entry)?;
        let fn_name = reply.get("function").and_then(|row| row.get("name")).and_then(Value::as_str).map(str::to_owned);
        for row in rows {
            let table_rva = number_u32(row.get("table_rva")).or_else(|| {
                row.get("table")
                    .and_then(Value::as_str)
                    .and_then(|table| va_to_rva(table, image_base).ok())
                    .and_then(|rva| u32::try_from(rva).ok())
            });
            let (Some(table_rva), Some(slot_index)) = (table_rva, number_u32(row.get("slot"))) else { continue };
            let label = row.get("label").and_then(Value::as_str).unwrap_or_default();
            vtables.push(VtableFact {
                sha256: sha256.clone(),
                vtable_rva: table_rva,
                source_engine: EngineSource::Hydra,
                class_name: simple_vtable_class(label),
                name_source: NameSource::EngineReflection,
                slot_count: slot_index.saturating_add(1),
                slots: vec![VtableSlot { slot_index, fn_rva, fn_name: fn_name.clone() }],
            });
        }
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
    for fact in type_facts {
        store.upsert_type(&fact).map_err(fact_error)?;
        count += 1;
    }
    for fact in vtables {
        upsert_vtable_merged(store, &fact)?;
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

/// Record a rename made through Hydralysis in the shared append-only changelog, so IDA replays it the next time it opens this
/// build's database. Best-effort by the caller: the overlay edit itself is already durable in Hydra's own store.
pub fn record_shared_rename(target: &Value, address_va: u64, name: &str) -> Result<()> {
    let Some(image) = target_image(target)? else {
        return Err(EvidenceError::value("target record does not name its executable"));
    };
    let fingerprint = build_fingerprint(&image);
    if address_va < fingerprint.image_base {
        return Err(EvidenceError::value(format!("rename address {address_va:#x} is below the image base {:#x}", fingerprint.image_base)));
    }
    let rva = u32::try_from(address_va - fingerprint.image_base).map_err(|_| EvidenceError::value("rename RVA does not fit in 32 bits"))?;
    let db = hy_store::config::facts_path("")?;
    let log = ChangeLog::open(hy_facts::sync::changelog_path(&db));
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut entry = ChangeEntry {
        seq: 0,
        id: format!("hydra-rename-{rva:#x}-{nanos}"),
        sha256: fingerprint.sha256,
        origin: EngineSource::Hydra,
        kind: ChangeKind::Rename,
        rva: Some(rva),
        before: None,
        after: Some(name.to_owned()),
        name_source: Some(NameSource::UserLabel),
        payload: json!({}),
        author: json!({}),
        ts: String::new(),
    };
    log.append(&mut entry).map_err(fact_error)?;
    Ok(())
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
    fn type_and_vtable_replies_enter_the_shared_model() {
        let path = db("types-vtables");
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data/tool_golden/fixtures/cc_issues_pe.exe");
        let target = json!({"exe": exe.to_string_lossy(), "sha256": SHA});
        let type_reply = json!({
            "image_base": "0x140000000",
            "type": {
                "path": "/Shapes/Square",
                "name": "Square",
                "kind": "Structure",
                "length": 16,
                "alignment": 8,
                "fields": [
                    {"path": "/void *", "name": "void *", "kind": "Pointer", "field": "vfptr", "offset": 0, "length": 8},
                    {"path": "/int", "name": "int", "kind": "Integer", "field": "sides", "offset": 8, "length": 4}
                ]
            }
        });
        assert_eq!(ingest_reply_for_target(&path, &target, "type", &type_reply).unwrap(), 1);

        let vtable = |slot| {
            json!({
                "image_base": "0x140000000",
                "function": {"address": "0x140001000", "name": "Square__sides"},
                "vtables": [{"table": "0x140020000", "table_rva": "0x20000", "label": "??_7Square@@6B@", "slot": slot, "offset": "0x8"}]
            })
        };
        assert_eq!(ingest_reply_for_target(&path, &target, "vtables", &vtable(1)).unwrap(), 2);
        assert_eq!(ingest_reply_for_target(&path, &target, "vtables", &vtable(2)).unwrap(), 2);

        let image = Image::open(&exe).unwrap();
        let store = FactStore::open(&path, &build_fingerprint(&image)).unwrap();
        let fact = store.type_named("Square", EngineSource::Hydra).unwrap().unwrap();
        assert_eq!(fact.definition.kind, hy_facts::types_ir::TypeKind::Struct);
        assert_eq!(fact.definition.fields[1].offset, 8);
        assert_eq!(fact.definition.fields[1].field_type, "/int");
        let table = store.vtable_at(0x20000, EngineSource::Hydra).unwrap().unwrap();
        assert_eq!(table.class_name, "Square");
        assert_eq!(table.slots.iter().map(|slot| slot.slot_index).collect::<Vec<_>>(), [1, 2]);
        assert!(table.slots.iter().all(|slot| slot.fn_rva == 0x1000));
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
