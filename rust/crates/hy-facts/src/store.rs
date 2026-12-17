//! Typed build-keyed fact storage.
//!
//! Every observation keeps its source engine. Rows from Hydra and IDA coexist; nothing overwrites one engine with the other.

use crate::error::{FactError, Result};
use crate::key::{BuildFingerprint, EngineSource, NameSource, check_sha256};
use crate::schema::{MODEL, SCHEMA};
use crate::types_ir::{TypeDef, TypeKind, VtableSlot};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

fn i64_u32(value: u32) -> i64 {
    i64::from(value)
}

fn i64_u64(value: u64, what: &str) -> Result<i64> {
    i64::try_from(value).map_err(|_| FactError::value(format!("{what} does not fit in a signed SQLite integer")))
}

fn u32_i64(value: i64, what: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| FactError::value(format!("stored {what} does not fit in a u32")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeChunk {
    pub start_rva: u32,
    pub end_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionFact {
    pub sha256: String,
    pub rva: u32,
    pub source_engine: EngineSource,
    pub end_rva: u32,
    pub size: u32,
    pub chunks: Vec<CodeChunk>,
    pub prologue_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFact {
    pub sha256: String,
    pub rva: u32,
    pub source_engine: EngineSource,
    pub name_source: NameSource,
    pub name: String,
    pub demangled: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeFact {
    pub sha256: String,
    pub source_engine: EngineSource,
    pub definition: TypeDef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call,
    Jump,
    DataRead,
    DataWrite,
    DataOffset,
}

impl XrefKind {
    pub fn as_str(self) -> &'static str {
        match self {
            XrefKind::Call => "call",
            XrefKind::Jump => "jump",
            XrefKind::DataRead => "data_read",
            XrefKind::DataWrite => "data_write",
            XrefKind::DataOffset => "data_offset",
        }
    }

    pub fn parse(text: &str) -> Result<XrefKind> {
        match text {
            "call" => Ok(XrefKind::Call),
            "jump" => Ok(XrefKind::Jump),
            "data_read" => Ok(XrefKind::DataRead),
            "data_write" => Ok(XrefKind::DataWrite),
            "data_offset" => Ok(XrefKind::DataOffset),
            _ => Err(FactError::value(format!("unknown xref kind {text:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefFact {
    pub sha256: String,
    pub from_rva: u32,
    pub to_rva: u32,
    pub source_engine: EngineSource,
    pub kind: XrefKind,
    pub is_indirect: bool,
    pub resolved_via: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VtableFact {
    pub sha256: String,
    pub vtable_rva: u32,
    pub source_engine: EngineSource,
    pub class_name: String,
    pub name_source: NameSource,
    /// The table's full slot count, including slots whose targets are not yet known.
    pub slot_count: u32,
    pub slots: Vec<VtableSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecompileFact {
    pub sha256: String,
    pub rva: u32,
    pub source_engine: EngineSource,
    pub signature: String,
    pub pseudocode: String,
    pub truncated: bool,
    pub revision: u64,
}

pub struct FactStore {
    connection: Connection,
    fingerprint: BuildFingerprint,
}

struct StoredVtable {
    vtable_rva: i64,
    class_name: String,
    name_source: String,
    slot_count: u32,
    slots: Vec<VtableSlot>,
}

/// The answer of [`FactStore::vtables_pointing_at`].
pub struct VtablesByFunction {
    sha256: String,
    engine: EngineSource,
    tables: Vec<StoredVtable>,
    by_function: HashMap<u32, Vec<usize>>,
}

impl VtablesByFunction {
    /// Those of one of the functions asked for (none for any other), in the order of the vtable addresses.
    pub fn pointing_at(&self, fn_rva: u32) -> Result<Vec<VtableFact>> {
        let found = self.by_function.get(&fn_rva).into_iter().flatten();
        found
            .map(|&index| {
                let table = &self.tables[index];
                Ok(VtableFact {
                    sha256: self.sha256.clone(),
                    vtable_rva: u32_i64(table.vtable_rva, "vtable RVA")?,
                    source_engine: self.engine,
                    class_name: table.class_name.clone(),
                    name_source: NameSource::parse(&table.name_source)?,
                    slot_count: table.slot_count,
                    slots: table.slots.clone(),
                })
            })
            .collect()
    }
}

impl FactStore {
    /// Open PATH and register FINGERPRINT as its build. A sha256 with a contradictory PE size/timestamp is refused: a fact
    /// from one build must never be served for another.
    pub fn open(path: &Path, fingerprint: &BuildFingerprint) -> Result<FactStore> {
        fingerprint.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(15))?;
        connection.execute_batch(SCHEMA)?;
        let recorded: Option<String> =
            connection.query_row("SELECT value FROM metadata WHERE key = 'model'", [], |row| row.get(0)).optional()?;
        match recorded.as_deref() {
            None => connection.execute("INSERT INTO metadata (key, value) VALUES ('model', ?1)", [MODEL])?,
            Some(MODEL) => 0,
            Some(other) => return Err(FactError::value(format!("fact store model is {other}, not {MODEL}"))),
        };
        let size = i64_u64(fingerprint.pe_size, "PE size")?;
        let image_base = i64_u64(fingerprint.image_base, "image base")?;
        let existing: Option<(i64, i64, i64, i64)> = connection
            .query_row("SELECT pe_timestamp, pe_size, image_base, bits FROM builds WHERE sha256 = ?1", [&fingerprint.sha256], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()?;
        if let Some((timestamp, old_size, old_base, old_bits)) = existing {
            let same = timestamp == i64::from(fingerprint.pe_timestamp)
                && old_size == size
                && old_base == image_base
                && old_bits == i64::from(fingerprint.bits);
            if !same {
                return Err(FactError::value("binary sha256 is already recorded with a different PE fingerprint"));
            }
        } else {
            connection.execute(
                "INSERT INTO builds (sha256, pe_timestamp, pe_size, image_base, bits, first_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    fingerprint.sha256,
                    i64::from(fingerprint.pe_timestamp),
                    size,
                    image_base,
                    i64::from(fingerprint.bits),
                    hy_store::evidence::now()
                ],
            )?;
        }
        Ok(FactStore { connection, fingerprint: fingerprint.clone() })
    }

    pub fn fingerprint(&self) -> &BuildFingerprint {
        &self.fingerprint
    }

    /// Run BODY's writes as one transaction. A failure of BODY keeps the writes made before it, as separate writes would, and
    /// is returned. The write lock is taken first, so what BODY reads is still so when it writes.
    pub fn batch<T>(&mut self, body: impl FnOnce(&mut FactStore) -> Result<T>) -> Result<T> {
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let outcome = body(self);
        // SQLite itself ends the transaction on some failures (a full disk): then there is none to commit.
        let ended = if self.connection.is_autocommit() { Ok(()) } else { self.connection.execute_batch("COMMIT") };
        if ended.is_err() {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
        let value = outcome?;
        ended?;
        Ok(value)
    }

    fn check_build(&self, sha256: &str) -> Result<()> {
        check_sha256(sha256)?;
        if sha256 != self.fingerprint.sha256 {
            return Err(FactError::value("fact is keyed by a different build sha256"));
        }
        Ok(())
    }

    pub fn upsert_function(&mut self, fact: &FunctionFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        let chunks = serde_json::to_string(&fact.chunks)?;
        self.connection
            .prepare_cached(
                "INSERT OR REPLACE INTO functions (sha256, rva, source_engine, end_rva, size, chunks_json, prologue_hex, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                fact.sha256,
                i64_u32(fact.rva),
                fact.source_engine.as_str(),
                i64_u32(fact.end_rva),
                i64_u32(fact.size),
                chunks,
                fact.prologue_hex,
                hy_store::evidence::now()
            ])?;
        Ok(())
    }

    pub fn function_at(&self, rva: u32, engine: EngineSource) -> Result<Option<FunctionFact>> {
        let row = self
            .connection
            .query_row(
                "SELECT end_rva, size, chunks_json, prologue_hex FROM functions WHERE sha256 = ?1 AND rva = ?2 AND source_engine = ?3",
                params![self.fingerprint.sha256, i64_u32(rva), engine.as_str()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?)),
            )
            .optional()?;
        row.map(|(end, size, chunks, prologue)| {
            Ok(FunctionFact {
                sha256: self.fingerprint.sha256.clone(),
                rva,
                source_engine: engine,
                end_rva: u32_i64(end, "function end")?,
                size: u32_i64(size, "function size")?,
                chunks: serde_json::from_str(&chunks)?,
                prologue_hex: prologue,
            })
        })
        .transpose()
    }

    /// Records the one name ENGINE shows at an address now, and forgets the ones it showed there before.
    pub fn set_name(&mut self, fact: &NameFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        self.connection.execute(
            "DELETE FROM names WHERE sha256 = ?1 AND rva = ?2 AND source_engine = ?3 AND name <> ?4",
            params![fact.sha256, i64_u32(fact.rva), fact.source_engine.as_str(), fact.name],
        )?;
        self.upsert_name(fact)
    }

    pub fn upsert_name(&mut self, fact: &NameFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        self.connection
            .prepare_cached(
                "INSERT OR REPLACE INTO names (sha256, rva, source_engine, name_source, name, demangled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                fact.sha256,
                i64_u32(fact.rva),
                fact.source_engine.as_str(),
                fact.name_source.as_str(),
                fact.name,
                fact.demangled,
                hy_store::evidence::now()
            ])?;
        Ok(())
    }

    pub fn names_at(&self, rva: u32, engine: EngineSource) -> Result<Vec<NameFact>> {
        let mut statement = self.connection.prepare(
            "SELECT name_source, name, demangled FROM names WHERE sha256 = ?1 AND rva = ?2 AND source_engine = ?3 ORDER BY name_source",
        )?;
        let rows = statement.query_map(params![self.fingerprint.sha256, i64_u32(rva), engine.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (source, name, demangled) = row?;
            out.push(NameFact {
                sha256: self.fingerprint.sha256.clone(),
                rva,
                source_engine: engine,
                name_source: NameSource::parse(&source)?,
                name,
                demangled,
            });
        }
        Ok(out)
    }

    pub fn upsert_type(&mut self, fact: &TypeFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        let definition = serde_json::to_string(&fact.definition)?;
        self.connection
            .prepare_cached(
                "INSERT OR REPLACE INTO types (sha256, type_name, source_engine, kind, size, alignment, definition_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                fact.sha256,
                fact.definition.name,
                fact.source_engine.as_str(),
                fact.definition.kind.as_str(),
                i64_u32(fact.definition.size),
                i64_u32(fact.definition.alignment),
                definition,
                hy_store::evidence::now()
            ])?;
        Ok(())
    }

    pub fn type_named(&self, name: &str, engine: EngineSource) -> Result<Option<TypeFact>> {
        let definition: Option<String> = self
            .connection
            .query_row(
                "SELECT definition_json FROM types WHERE sha256 = ?1 AND type_name = ?2 AND source_engine = ?3",
                params![self.fingerprint.sha256, name, engine.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        definition
            .map(|text| {
                let definition: TypeDef = serde_json::from_str(&text)?;
                if TypeKind::parse(definition.kind.as_str()).is_none() {
                    return Err(FactError::value("stored type kind is invalid"));
                }
                Ok(TypeFact { sha256: self.fingerprint.sha256.clone(), source_engine: engine, definition })
            })
            .transpose()
    }

    pub fn upsert_xrefs(&mut self, facts: &[XrefFact]) -> Result<()> {
        // A savepoint is a transaction of its own outside a batch and a part of the batch inside one.
        let transaction = self.connection.savepoint()?;
        for fact in facts {
            if fact.sha256 != self.fingerprint.sha256 {
                return Err(FactError::value("xref is keyed by a different build sha256"));
            }
            transaction
                .prepare_cached(
                    "INSERT OR REPLACE INTO xrefs (sha256, from_rva, to_rva, source_engine, kind, is_indirect, resolved_via, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?
                .execute(params![
                    fact.sha256,
                    i64_u32(fact.from_rva),
                    i64_u32(fact.to_rva),
                    fact.source_engine.as_str(),
                    fact.kind.as_str(),
                    fact.is_indirect,
                    fact.resolved_via,
                    hy_store::evidence::now()
                ])?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn xrefs_to(&self, rva: u32, engine: EngineSource) -> Result<Vec<XrefFact>> {
        self.xrefs_where("to_rva", rva, engine)
    }

    fn xrefs_where(&self, column: &str, rva: u32, engine: EngineSource) -> Result<Vec<XrefFact>> {
        let sql = format!(
            "SELECT from_rva, to_rva, kind, is_indirect, resolved_via FROM xrefs WHERE sha256 = ?1 AND {column} = ?2 AND source_engine = ?3 ORDER BY from_rva, to_rva, kind"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params![self.fingerprint.sha256, i64_u32(rva), engine.as_str()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (from, to, kind, indirect, resolved) = row?;
            out.push(XrefFact {
                sha256: self.fingerprint.sha256.clone(),
                from_rva: u32_i64(from, "xref source")?,
                to_rva: u32_i64(to, "xref target")?,
                source_engine: engine,
                kind: XrefKind::parse(&kind)?,
                is_indirect: indirect,
                resolved_via: resolved,
            });
        }
        Ok(out)
    }

    fn decode_vtable_slots(text: &str) -> Result<(u32, Vec<VtableSlot>)> {
        let value: serde_json::Value = serde_json::from_str(text)?;
        if value.is_array() {
            let slots: Vec<VtableSlot> = serde_json::from_value(value)?;
            let count = slots.iter().map(|slot| slot.slot_index).max().map_or(0, |index| index + 1);
            return Ok((count, slots));
        }
        let count = value
            .get("slot_count")
            .and_then(serde_json::Value::as_u64)
            .and_then(|count| u32::try_from(count).ok())
            .ok_or_else(|| FactError::value("stored vtable has no valid slot_count"))?;
        let slots: Vec<VtableSlot> = serde_json::from_value(value.get("slots").cloned().unwrap_or(serde_json::Value::Array(Vec::new())))?;
        Ok((count, slots))
    }

    pub fn upsert_vtable(&mut self, fact: &VtableFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        let highest = fact.slots.iter().map(|slot| slot.slot_index).max();
        if highest.is_some_and(|index| index >= fact.slot_count) {
            return Err(FactError::value(format!(
                "vtable {:#x} slot index {} is outside its slot count {}",
                fact.vtable_rva,
                highest.unwrap_or_default(),
                fact.slot_count
            )));
        }
        let slots = serde_json::to_string(&serde_json::json!({"slot_count": fact.slot_count, "slots": fact.slots}))?;
        self.connection
            .prepare_cached(
                "INSERT OR REPLACE INTO vtables (sha256, vtable_rva, source_engine, class_name, name_source, slots_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                fact.sha256,
                i64_u32(fact.vtable_rva),
                fact.source_engine.as_str(),
                fact.class_name,
                fact.name_source.as_str(),
                slots,
                hy_store::evidence::now()
            ])?;
        Ok(())
    }

    pub fn vtable_at(&self, rva: u32, engine: EngineSource) -> Result<Option<VtableFact>> {
        let row = self
            .connection
            .query_row(
                "SELECT class_name, name_source, slots_json FROM vtables WHERE sha256 = ?1 AND vtable_rva = ?2 AND source_engine = ?3",
                params![self.fingerprint.sha256, i64_u32(rva), engine.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
            )
            .optional()?;
        row.map(|(class, source, slots)| {
            let (slot_count, slots) = Self::decode_vtable_slots(&slots)?;
            Ok(VtableFact {
                sha256: self.fingerprint.sha256.clone(),
                vtable_rva: rva,
                source_engine: engine,
                class_name: class,
                name_source: NameSource::parse(&source)?,
                slot_count,
                slots,
            })
        })
        .transpose()
    }

    /// The vtables of ENGINE whose slots point at any of `fn_rvas`, for consumers that start from functions rather than a vtable
    /// address. One pass decodes every stored vtable, so a damaged one is an error whichever functions are asked for.
    pub fn vtables_pointing_at(&self, fn_rvas: &[u32], engine: EngineSource) -> Result<VtablesByFunction> {
        let mut by_function: HashMap<u32, Vec<usize>> = fn_rvas.iter().map(|&rva| (rva, Vec::new())).collect();
        let mut tables = Vec::new();
        let mut statement = self.connection.prepare(
            "SELECT vtable_rva, class_name, name_source, slots_json FROM vtables WHERE sha256 = ?1 AND source_engine = ?2 ORDER BY vtable_rva",
        )?;
        let mut rows = statement.query(params![self.fingerprint.sha256, engine.as_str()])?;
        while let Some(row) = rows.next()? {
            let (vtable_rva, class_name, name_source): (i64, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
            let (slot_count, slots) = Self::decode_vtable_slots(&row.get::<_, String>(3)?)?;
            let mut wanted = false;
            for slot in &slots {
                if let Some(of) = by_function.get_mut(&slot.fn_rva)
                    && of.last() != Some(&tables.len())
                {
                    of.push(tables.len());
                    wanted = true;
                }
            }
            if wanted {
                tables.push(StoredVtable { vtable_rva, class_name, name_source, slot_count, slots });
            }
        }
        Ok(VtablesByFunction { sha256: self.fingerprint.sha256.clone(), engine, tables, by_function })
    }

    pub fn upsert_decompile(&mut self, fact: &DecompileFact) -> Result<()> {
        self.check_build(&fact.sha256)?;
        self.connection
            .prepare_cached(
                "INSERT OR REPLACE INTO decompiles (sha256, rva, source_engine, signature, pseudocode, truncated, revision, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                fact.sha256,
                i64_u32(fact.rva),
                fact.source_engine.as_str(),
                fact.signature,
                fact.pseudocode,
                fact.truncated,
                i64_u64(fact.revision, "decompile revision")?,
                hy_store::evidence::now()
            ])?;
        Ok(())
    }

    pub fn decompile_at(&self, rva: u32, engine: EngineSource) -> Result<Option<DecompileFact>> {
        let row = self
            .connection
            .query_row(
                "SELECT signature, pseudocode, truncated, revision FROM decompiles WHERE sha256 = ?1 AND rva = ?2 AND source_engine = ?3",
                params![self.fingerprint.sha256, i64_u32(rva), engine.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?, row.get::<_, i64>(3)?)),
            )
            .optional()?;
        row.map(|(signature, pseudocode, truncated, revision)| {
            Ok(DecompileFact {
                sha256: self.fingerprint.sha256.clone(),
                rva,
                source_engine: engine,
                signature,
                pseudocode,
                truncated,
                revision: u64::try_from(revision).map_err(|_| FactError::value("stored decompile revision is negative"))?,
            })
        })
        .transpose()
    }
}
