//! Build-keyed static-analysis facts shared between engines.
//!
//! This is the typed store beneath the IDA/Hydra consistency work: every row is keyed by `(binary sha256, RVA, fact kind,
//! source engine)`. The evidence ledger stays the audit ledger for analyst claims; this table is the high-volume engine-observation
//! index a diff can query without parsing prose claims.

use crate::evidence::{self, EvidenceError, Result};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;

pub const MODEL: &str = "hydralysis.facts/1";
pub const DIFF_MODEL: &str = "hydralysis.facts.diff/1";
pub const DEFAULT_ENGINES: [&str; 2] = ["ghidra", "ida"];

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS binaries (
    sha256 TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    pe_timestamp INTEGER NOT NULL,
    first_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    binary_sha256 TEXT NOT NULL,
    rva INTEGER NOT NULL,
    kind TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    value TEXT NOT NULL,
    recorded TEXT NOT NULL,
    PRIMARY KEY (binary_sha256, rva, kind, source_engine)
);
CREATE INDEX IF NOT EXISTS facts_by_binary_rva ON facts (binary_sha256, rva);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFingerprint {
    pub sha256: String,
    pub size: u64,
    pub pe_timestamp: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub binary_sha256: String,
    pub rva: u64,
    pub kind: String,
    pub source_engine: String,
    pub value: Value,
    pub recorded: Option<String>,
}

fn hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn check_sha256(sha256: &str) -> Result<()> {
    if hex64(sha256) { Ok(()) } else { Err(EvidenceError::value("binary sha256 must be 64 lowercase hexadecimal digits")) }
}

fn ident_ok(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|part| {
            !part.is_empty()
                && part.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

fn check_ident(text: &str, what: &str) -> Result<()> {
    if ident_ok(text) { Ok(()) } else { Err(EvidenceError::value(format!("{what} must be lowercase dot-separated identifiers"))) }
}

fn integer_i64(value: u64, what: &str) -> Result<i64> {
    i64::try_from(value).map_err(|_| EvidenceError::value(format!("{what} does not fit in a signed SQLite integer")))
}

fn connect(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let connection = Connection::open(path)?;
    connection.busy_timeout(std::time::Duration::from_millis(evidence::BUSY_TIMEOUT_MS))?;
    connection.execute_batch(SCHEMA)?;
    Ok(connection)
}

/// Record the build fingerprint the fact rows belong to. Re-recording the same build with a different size or PE timestamp is
/// refused: the sha256 is the identity, not a mutable row.
pub fn put_binary(path: &Path, fingerprint: &BinaryFingerprint) -> Result<()> {
    check_sha256(&fingerprint.sha256)?;
    let connection = connect(path)?;
    let existing: Option<(i64, i64)> = connection
        .query_row("SELECT size, pe_timestamp FROM binaries WHERE sha256 = ?1", [&fingerprint.sha256], |row| Ok((row.get(0)?, row.get(1)?)))
        .ok();
    let size = integer_i64(fingerprint.size, "binary size")?;
    let pe_timestamp = i64::from(fingerprint.pe_timestamp);
    if let Some((old_size, old_timestamp)) = existing {
        if old_size != size || old_timestamp != pe_timestamp {
            return Err(EvidenceError::value("binary sha256 is already recorded with a different size or PE timestamp"));
        }
        return Ok(());
    }
    connection.execute(
        "INSERT INTO binaries (sha256, size, pe_timestamp, first_seen) VALUES (?1, ?2, ?3, ?4)",
        (&fingerprint.sha256, size, pe_timestamp, evidence::now()),
    )?;
    Ok(())
}

fn checked_fact_parts(fact: &Fact) -> Result<(i64, String, String)> {
    check_sha256(&fact.binary_sha256)?;
    check_ident(&fact.kind, "fact kind")?;
    check_ident(&fact.source_engine, "source engine")?;
    let rva = integer_i64(fact.rva, "RVA")?;
    let value = evidence::canonical_json(&fact.value)?;
    let recorded = fact.recorded.clone().unwrap_or_else(evidence::now);
    Ok((rva, value, recorded))
}

/// Insert or replace a batch of observations in one connection. The value is stored in canonical JSON, so comparison is
/// semantic rather than an artifact of object key order or whitespace.
pub fn put_facts(path: &Path, facts: &[Fact]) -> Result<()> {
    let connection = connect(path)?;
    for fact in facts {
        let (rva, value, recorded) = checked_fact_parts(fact)?;
        connection.execute(
            "INSERT OR REPLACE INTO facts (binary_sha256, rva, kind, source_engine, value, recorded) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (&fact.binary_sha256, rva, &fact.kind, &fact.source_engine, value, recorded),
        )?;
    }
    Ok(())
}

/// Insert or replace one engine observation.
pub fn put_fact(path: &Path, fact: &Fact) -> Result<()> {
    put_facts(path, std::slice::from_ref(fact))
}

fn rows_for_rva(connection: &Connection, sha256: &str, rva: u64) -> Result<Vec<(String, String, Value, String)>> {
    let rva = integer_i64(rva, "RVA")?;
    let mut statement = connection.prepare(
        "SELECT kind, source_engine, value, recorded FROM facts WHERE binary_sha256 = ?1 AND rva = ?2 ORDER BY kind, source_engine",
    )?;
    let rows = statement.query_map((sha256, rva), |row| {
        let value: String = row.get(2)?;
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, value, row.get::<_, String>(3)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (kind, engine, value, recorded) = row?;
        let value =
            serde_json::from_str(&value).map_err(|error| EvidenceError::value(format!("stored fact is not canonical JSON: {error}")))?;
        out.push((kind, engine, value, recorded));
    }
    Ok(out)
}

/// Compare the engines named in `engines` over `rvas`. Both disagreement and one-sided coverage are explicit; a requested RVA
/// with no rows is counted in coverage but does not invent a difference.
pub fn diff_engines(path: &Path, sha256: &str, rvas: &[u64], engines: &[&str]) -> Result<Value> {
    check_sha256(sha256)?;
    if engines.len() < 2 {
        return Err(EvidenceError::value("diff needs at least two source engines"));
    }
    for engine in engines {
        check_ident(engine, "source engine")?;
    }
    let connection = connect(path)?;
    let mut differences = Vec::new();
    let mut agreements = 0usize;
    let mut compared = 0usize;
    let mut rvas_with_facts = 0usize;
    for &rva in rvas {
        let rows = rows_for_rva(&connection, sha256, rva)?;
        if !rows.is_empty() {
            rvas_with_facts += 1;
        }
        let mut grouped: BTreeMap<String, BTreeMap<String, (Value, String)>> = BTreeMap::new();
        for (kind, engine, value, recorded) in rows {
            grouped.entry(kind).or_default().insert(engine, (value, recorded));
        }
        for (kind, by_engine) in grouped {
            compared += 1;
            let present: Vec<&str> = engines.iter().copied().filter(|engine| by_engine.contains_key(*engine)).collect();
            let mut status = "agree";
            let mut missing = Vec::new();
            if present.len() != engines.len() {
                status = "missing";
                missing = engines.iter().copied().filter(|engine| !by_engine.contains_key(*engine)).map(str::to_owned).collect();
            } else {
                let mut values = engines.iter().filter_map(|engine| by_engine.get(*engine)).map(|(value, _)| value);
                if let Some(first) = values.next()
                    && values.any(|value| value != first)
                {
                    status = "disagree";
                }
            }
            if status == "agree" {
                agreements += 1;
                continue;
            }
            let mut values = Map::new();
            for engine in engines {
                if let Some((value, recorded)) = by_engine.get(*engine) {
                    values.insert((*engine).to_owned(), json!({"value": value, "recorded": recorded}));
                }
            }
            let mut item = Map::new();
            item.insert("sha256".into(), Value::String(sha256.to_owned()));
            item.insert("rva".into(), json!(format!("rva:0x{rva:x}")));
            item.insert("kind".into(), Value::String(kind));
            item.insert("status".into(), Value::String(status.into()));
            item.insert("values".into(), Value::Object(values));
            if !missing.is_empty() {
                item.insert("missing".into(), json!(missing));
            }
            differences.push(Value::Object(item));
        }
    }
    Ok(json!({
        "model": DIFF_MODEL,
        "sha256": sha256,
        "engines": engines,
        "coverage": {
            "requested_rvas": rvas.len(),
            "rvas_with_facts": rvas_with_facts,
            "rvas_without_facts": rvas.len() - rvas_with_facts,
            "fact_kinds_compared": compared,
            "agreements": agreements,
            "differences": differences.len(),
        },
        "differences": differences,
    }))
}

/// The Hydra/IDA comparison issue #9 specifies.
pub fn diff(path: &Path, sha256: &str, rvas: &[u64]) -> Result<Value> {
    diff_engines(path, sha256, rvas, &DEFAULT_ENGINES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(test: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("hy-store-facts-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root.join("facts.sqlite")
    }

    use std::path::PathBuf;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fact(rva: u64, kind: &str, engine: &str, value: Value) -> Fact {
        Fact {
            binary_sha256: SHA.into(),
            rva,
            kind: kind.into(),
            source_engine: engine.into(),
            value,
            recorded: Some("2026-01-01T00:00:00Z".into()),
        }
    }

    #[test]
    fn a_binary_fingerprint_is_stable_once_recorded() {
        let path = store("binary");
        let fingerprint = BinaryFingerprint { sha256: SHA.into(), size: 1024, pe_timestamp: 42 };
        put_binary(&path, &fingerprint).unwrap();
        put_binary(&path, &fingerprint).unwrap();
        let changed = BinaryFingerprint { size: 2048, ..fingerprint };
        assert!(put_binary(&path, &changed).is_err());
    }

    #[test]
    fn diff_reports_disagreement_and_missing_without_reporting_agreement() {
        let path = store("diff");
        put_fact(&path, &fact(0x1000, "function.boundary", "ghidra", json!({"start": 4096, "end": 4200}))).unwrap();
        put_fact(&path, &fact(0x1000, "function.boundary", "ida", json!({"start": 4096, "end": 4192}))).unwrap();
        put_fact(&path, &fact(0x1000, "name", "ghidra", json!("sub_1000"))).unwrap();
        put_fact(&path, &fact(0x1000, "prologue", "ghidra", json!("48895c"))).unwrap();
        put_fact(&path, &fact(0x1000, "prologue", "ida", json!("48895c"))).unwrap();
        let diff = diff(&path, SHA, &[0x1000, 0x2000]).unwrap();
        assert_eq!(diff["coverage"]["requested_rvas"], 2);
        assert_eq!(diff["coverage"]["rvas_without_facts"], 1);
        assert_eq!(diff["coverage"]["agreements"], 1);
        assert_eq!(diff["coverage"]["differences"], 2);
        let rows = diff["differences"].as_array().unwrap();
        assert_eq!(rows[0]["kind"], "function.boundary");
        assert_eq!(rows[0]["status"], "disagree");
        assert_eq!(rows[1]["kind"], "name");
        assert_eq!(rows[1]["status"], "missing");
        assert_eq!(rows[1]["missing"], json!(["ida"]));
    }

    #[test]
    fn comparison_uses_canonical_json_not_object_insertion_order() {
        let path = store("canonical");
        put_fact(&path, &fact(0x20, "type.layout", "ghidra", json!({"a": 1, "b": 2}))).unwrap();
        put_fact(&path, &fact(0x20, "type.layout", "ida", json!({"b": 2, "a": 1}))).unwrap();
        let diff = diff(&path, SHA, &[0x20]).unwrap();
        assert_eq!(diff["coverage"]["agreements"], 1);
        assert_eq!(diff["coverage"]["differences"], 0);
    }

    #[test]
    fn bad_keys_are_refused() {
        let path = store("bad");
        let mut bad = fact(0x20, "Function Boundary", "ghidra", json!(1));
        assert!(put_fact(&path, &bad).is_err());
        bad = fact(0x20, "function.boundary", "Ghidra", json!(1));
        assert!(put_fact(&path, &bad).is_err());
        bad = fact(0x20, "function.boundary", "ghidra", json!(0.5));
        assert!(put_fact(&path, &bad).is_err());
    }
}
