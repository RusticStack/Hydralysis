//! Extraction of build-keyed facts from `ghidra_query` replies.
//!
//! The extractor is deliberately conservative: it records only what the engine reply itself states. In particular a Ghidra
//! name is marked as coming from the engine symbol table, not guessed to be RTTI, import, export or analyst input.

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
}
