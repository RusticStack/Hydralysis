//! Conversion of IDA worker replies into the shared build-keyed fact store.

use crate::cache::CachedDecompile;
use crate::error::{IdaError, Result};
use crate::lifecycle::WorkerMetadata;
use hy_facts::key::{BuildFingerprint, EngineSource, NameSource};
use hy_facts::store::{CodeChunk, DecompileFact, FactStore, FunctionFact, NameFact, TypeFact, VtableFact, XrefFact, XrefKind};
use hy_facts::types_ir::{FieldDef, TypeDef, TypeKind, VtableSlot};
use serde_json::{Map, Value};
use std::path::Path;

fn facts(error: hy_facts::error::FactError) -> IdaError {
    IdaError::Facts(error.to_string())
}

/// Open IDA's side of the shared store for one worker build. Without PE metadata the build fingerprint is incomplete, so no
/// fact is written under a weaker key.
pub fn store_for_meta(db: &Path, meta: &WorkerMetadata) -> Result<Option<FactStore>> {
    if meta.pe_size == 0 {
        return Ok(None);
    }
    let fingerprint = BuildFingerprint {
        sha256: meta.sha256.clone(),
        pe_timestamp: meta.pe_timestamp,
        pe_size: meta.pe_size,
        image_base: meta.image_base,
        bits: meta.bits,
    };
    FactStore::open(db, &fingerprint).map(Some).map_err(facts)
}

fn number(value: &Value) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    let text = value.as_str()?.trim();
    let text = text.strip_prefix("rva:").or_else(|| text.strip_prefix("va:")).unwrap_or(text);
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn field(row: &Value, name: &str) -> Option<u64> {
    row.get(name).and_then(number)
}

fn u32_field(row: &Value, name: &str) -> Option<u32> {
    field(row, name).and_then(|value| u32::try_from(value).ok())
}

fn text(row: &Value, name: &str) -> Option<String> {
    row.get(name).and_then(Value::as_str).filter(|text| !text.is_empty()).map(str::to_owned)
}

fn xref_kind(text: &str) -> XrefKind {
    let lower = text.to_ascii_lowercase();
    if lower.contains("call") {
        XrefKind::Call
    } else if lower.contains("jump") || lower.contains("flow") {
        XrefKind::Jump
    } else if lower.contains("write") {
        XrefKind::DataWrite
    } else if lower.contains("read") {
        XrefKind::DataRead
    } else {
        XrefKind::DataOffset
    }
}

fn name_source(text: Option<String>) -> NameSource {
    text.and_then(|text| NameSource::parse(&text).ok()).unwrap_or(NameSource::Auto)
}

/// Function rows of `ida.functions`: start/end are RVAs. `end_rva` is exclusive in the worker protocol and, as every stored
/// boundary is, the last byte in the store.
pub fn ingest_functions(store: &mut FactStore, rows: &[Value]) -> Result<usize> {
    let sha256 = store.fingerprint().sha256.clone();
    let mut count = 0;
    for row in rows {
        let Some(rva) = u32_field(row, "rva") else { continue };
        let size = u32_field(row, "size");
        let end_rva = u32_field(row, "end_rva").or_else(|| size.map(|size| rva.saturating_add(size))).unwrap_or(rva);
        let size = size.unwrap_or_else(|| end_rva.saturating_sub(rva));
        let chunks = row
            .get("chunks")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter()
                    .filter_map(|chunk| {
                        Some(CodeChunk { start_rva: u32_field(chunk, "start_rva")?, end_rva: u32_field(chunk, "end_rva")? })
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|chunks| !chunks.is_empty())
            .unwrap_or_else(|| vec![CodeChunk { start_rva: rva, end_rva }]);
        let last = |chunk: CodeChunk| CodeChunk { end_rva: chunk.end_rva.saturating_sub(1).max(chunk.start_rva), ..chunk };
        let chunks = chunks.into_iter().map(last).collect();
        let end_rva = end_rva.saturating_sub(1).max(rva);
        let prologue_hex = text(row, "prologue_hex").or_else(|| text(row, "prologue")).unwrap_or_default();
        store
            .upsert_function(&FunctionFact {
                sha256: sha256.clone(),
                rva,
                source_engine: EngineSource::Ida,
                end_rva,
                size,
                chunks,
                prologue_hex,
            })
            .map_err(facts)?;
        if let Some(name) = text(row, "name") {
            store
                .set_name(&NameFact {
                    sha256: sha256.clone(),
                    rva,
                    source_engine: EngineSource::Ida,
                    name_source: name_source(text(row, "name_source")),
                    name,
                    demangled: text(row, "demangled"),
                })
                .map_err(facts)?;
        }
        count += 1;
    }
    Ok(count)
}

/// One decompile, whether it came from the worker or the revision-checked cache.
pub fn ingest_decompile(store: &mut FactStore, entry: &CachedDecompile) -> Result<()> {
    let sha256 = store.fingerprint().sha256.clone();
    let Ok(rva) = u32::try_from(entry.rva) else {
        return Err(IdaError::Facts(format!("decompile RVA {:#x} does not fit in a u32", entry.rva)));
    };
    store
        .upsert_decompile(&DecompileFact {
            sha256: sha256.clone(),
            rva,
            source_engine: EngineSource::Ida,
            signature: entry.signature.clone(),
            pseudocode: entry.pseudocode.clone(),
            truncated: false,
            revision: entry.revision,
        })
        .map_err(facts)?;
    if !entry.name.is_empty() {
        store
            .set_name(&NameFact {
                sha256,
                rva,
                source_engine: EngineSource::Ida,
                name_source: NameSource::EngineReflection,
                name: entry.name.clone(),
                demangled: None,
            })
            .map_err(facts)?;
    }
    Ok(())
}

fn edge(store: &mut FactStore, from_rva: u32, to_rva: u32, kind: XrefKind, is_indirect: bool, resolved_via: Option<String>) -> Result<()> {
    let fact = XrefFact {
        sha256: store.fingerprint().sha256.clone(),
        from_rva,
        to_rva,
        source_engine: EngineSource::Ida,
        kind,
        is_indirect,
        resolved_via,
    };
    store.upsert_xrefs(&[fact]).map_err(facts)
}

/// Caller/callee rows of `ida.xrefs` for TARGET. Data rows are ingested only when they name both endpoints.
pub fn ingest_xrefs(store: &mut FactStore, target_rva: u32, reply: &Value) -> Result<usize> {
    let mut count = 0;
    if let Some(rows) = reply.get("callers").and_then(Value::as_array) {
        for row in rows {
            let Some(rva) = u32_field(row, "rva") else { continue };
            edge(
                store,
                rva,
                target_rva,
                xref_kind(text(row, "kind").as_deref().unwrap_or("call")),
                row.get("is_indirect").and_then(Value::as_bool).unwrap_or(false),
                text(row, "via").or_else(|| text(row, "resolved_via")),
            )?;
            count += 1;
        }
    }
    if let Some(rows) = reply.get("callees").and_then(Value::as_array) {
        for row in rows {
            let Some(rva) = u32_field(row, "rva") else { continue };
            edge(
                store,
                target_rva,
                rva,
                xref_kind(text(row, "kind").as_deref().unwrap_or("call")),
                row.get("is_indirect").and_then(Value::as_bool).unwrap_or(false),
                text(row, "via").or_else(|| text(row, "resolved_via")),
            )?;
            count += 1;
        }
    }
    if let Some(rows) = reply.get("indirect_resolved").and_then(Value::as_array) {
        for row in rows {
            let Some(rva) = u32_field(row, "rva") else { continue };
            edge(store, rva, target_rva, XrefKind::Call, true, text(row, "via").or_else(|| text(row, "resolved_via")))?;
            count += 1;
        }
    }
    if let Some(rows) = reply.get("data_refs").and_then(Value::as_array) {
        for row in rows {
            let (Some(from), Some(to)) = (u32_field(row, "from_rva"), u32_field(row, "to_rva")) else { continue };
            edge(store, from, to, xref_kind(text(row, "kind").as_deref().unwrap_or("data")), false, None)?;
            count += 1;
        }
    }
    Ok(count)
}

fn type_field(row: &Value) -> Option<FieldDef> {
    Some(FieldDef {
        offset: u32_field(row, "offset")?,
        size: u32_field(row, "size").unwrap_or(0),
        bit_offset: u32_field(row, "bit_offset").and_then(|value| u8::try_from(value).ok()),
        bit_width: u32_field(row, "bit_width").and_then(|value| u8::try_from(value).ok()),
        field_type: text(row, "field_type").or_else(|| text(row, "type")).unwrap_or_default(),
        name: text(row, "name").unwrap_or_default(),
    })
}

fn vtable_slot(row: &Value) -> Option<VtableSlot> {
    Some(VtableSlot {
        slot_index: u32_field(row, "slot_index").or_else(|| u32_field(row, "slot")).or_else(|| u32_field(row, "index"))?,
        fn_rva: u32_field(row, "fn_rva").or_else(|| u32_field(row, "function_rva")).or_else(|| u32_field(row, "target_rva"))?,
        fn_name: text(row, "fn_name").or_else(|| text(row, "function_name")),
    })
}

fn ingest_vtable_type(store: &mut FactStore, row: &Value, class_name: &str) -> Result<bool> {
    let Some(vtable_rva) = u32_field(row, "vtable_rva").or_else(|| u32_field(row, "table_rva")).or_else(|| u32_field(row, "address"))
    else {
        return Ok(false);
    };
    let slots =
        row.get("slots").and_then(Value::as_array).map(|rows| rows.iter().filter_map(vtable_slot).collect::<Vec<_>>()).unwrap_or_default();
    if slots.is_empty() {
        return Ok(false);
    }
    store
        .upsert_vtable(&VtableFact {
            sha256: store.fingerprint().sha256.clone(),
            vtable_rva,
            source_engine: EngineSource::Ida,
            class_name: class_name.to_owned(),
            name_source: NameSource::EngineReflection,
            slot_count: u32_field(row, "slot_count")
                .unwrap_or_else(|| slots.iter().map(|slot| slot.slot_index).max().map_or(0, |index| index + 1)),
            slots,
        })
        .map_err(facts)?;
    Ok(true)
}

/// Type rows of `ida.types` in canonical type IR. Unknown extra member/prototype/typedef data stays in `extra`; it is not
/// flattened into field offsets. Rows whose kind is `vtable` additionally record their concrete slot-to-function mapping.
pub fn ingest_types(store: &mut FactStore, rows: &[Value]) -> Result<usize> {
    let sha256 = store.fingerprint().sha256.clone();
    let mut count = 0;
    for row in rows {
        let Some(name) = text(row, "name") else { continue };
        let Some(kind) = text(row, "kind").and_then(|kind| TypeKind::parse(&kind)) else { continue };
        let fields =
            row.get("fields").and_then(Value::as_array).map(|rows| rows.iter().filter_map(type_field).collect()).unwrap_or_default();
        let mut extra = Map::new();
        if let Some(object) = row.as_object() {
            for (key, value) in object {
                if !matches!(key.as_str(), "name" | "kind" | "size" | "alignment" | "fields") {
                    extra.insert(key.clone(), value.clone());
                }
            }
        }
        let is_vtable = kind == TypeKind::Vtable;
        let class_name = name.clone();
        let type_key = if is_vtable { format!("{name}::vtable") } else { name };
        store
            .upsert_type(&TypeFact {
                sha256: sha256.clone(),
                source_engine: EngineSource::Ida,
                definition: TypeDef {
                    name: type_key,
                    kind,
                    size: u32_field(row, "size").unwrap_or(0),
                    alignment: u32_field(row, "alignment").unwrap_or(0),
                    fields,
                    extra: Value::Object(extra),
                },
            })
            .map_err(facts)?;
        if is_vtable {
            ingest_vtable_type(store, row, &class_name)?;
        }
        count += 1;
    }
    Ok(count)
}
