//! High-level Rust handlers for the 8 IDA Pro 9.5 tools with provenance, caching, and evidence recording.

use crate::cache::{AnalysisCache, CacheMeta, CachedDecompile};
use crate::error::{IdaError, Result};
use crate::facts;
use crate::lifecycle::{IdaPool, OpenIdbRequest, WorkerMetadata, parse_u64_field};
use crate::protocol::{
    METHOD_DECOMPILE, METHOD_DISASM, METHOD_EXECUTE_PYTHON, METHOD_FUNCTIONS, METHOD_STRINGS, METHOD_TYPES, METHOD_XREFS,
};
use crate::sandbox::SandboxPolicy;
use hy_store::evidence::{self, Claim, Ctx};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_LIMIT: usize = 200;
/// Hex-Rays needs minutes for a few very large functions.
const DECOMPILE_TIMEOUT_MS: u64 = 300_000;

/// Shared context for executing IDA tools against an [`IdaPool`].
pub struct IdaContext {
    pub pool: Arc<IdaPool>,
    pub cache: AnalysisCache,
    pub sandbox: SandboxPolicy,
    pub evidence_db: Option<PathBuf>,
    facts_db: PathBuf,
}

struct ClaimInput<'a> {
    target: &'a str,
    kind: &'a str,
    name: &'a str,
    rva: u64,
    note: &'a str,
    confidence: &'a str,
}

impl IdaContext {
    #[must_use]
    pub fn new(pool: Arc<IdaPool>, data_root: &Path, sandbox: SandboxPolicy, evidence_db: Option<PathBuf>) -> Self {
        Self { pool, cache: AnalysisCache::new(data_root), sandbox, evidence_db, facts_db: data_root.join("facts.db") }
    }

    fn require_meta(&self, idb: &Path) -> Result<WorkerMetadata> {
        let meta = self
            .pool
            .worker_metadata(idb)
            .ok_or_else(|| IdaError::NotFound(format!("no open IDA worker for {}; call ida.open first", idb.display())))?;
        if meta.analyzing {
            return Err(IdaError::WorkerFailed {
                code: crate::protocol::STILL_ANALYZING.into(),
                message: "IDA is still analysing this program; ida action=open waits for it".into(),
                details: Map::new(),
            });
        }
        Ok(meta)
    }

    fn apply_facts<T>(&self, meta: &WorkerMetadata, ingest: impl FnOnce(&mut hy_facts::FactStore) -> Result<T>) -> Option<String> {
        match facts::store_for_meta(&self.facts_db, meta) {
            Ok(Some(mut store)) => ingest(&mut store).err().map(|error| error.to_string()),
            Ok(None) => Some("shared facts not recorded: PE fingerprint metadata unavailable".into()),
            Err(error) => Some(error.to_string()),
        }
    }

    fn with_facts_error(&self, mut out: Value, error: Option<String>) -> Value {
        if let Some(error) = error {
            out["facts_error"] = json!(error);
        }
        out
    }

    fn record_claim(&self, meta: &WorkerMetadata, input: &ClaimInput<'_>) -> Result<Option<String>> {
        let Some(db_path) = &self.evidence_db else {
            return Ok(None);
        };
        let mut claim =
            Claim::new(input.target, &meta.sha256[..12], input.kind, input.name, input.note, &format!("ida:{}", meta.engine_version));
        claim.address = format!("rva:{:#x}", input.rva);
        claim.subject_sha256 = meta.sha256.clone();
        claim.confidence = Some(input.confidence.to_owned());
        claim.authority = Some("shipped-artifact".to_owned());
        let ctx = Ctx { who: Some(evidence::default_who()), now: None };
        let reply = evidence::add_claim(db_path, &claim, &ctx)?;
        Ok(Some(reply))
    }

    /// `ida.open`: open/analyze or resume an IDB, persist build metadata in `AnalysisCache`, and optionally record evidence.
    pub fn open(&self, target: &str, req: &OpenIdbRequest, record_evidence: bool) -> Result<Value> {
        self.open_with_cancel(target, req, record_evidence, None)
    }

    /// [`IdaContext::open`] with MCP cancellation propagated into the worker open/analysis call.
    pub fn open_with_cancel(
        &self,
        target: &str,
        req: &OpenIdbRequest,
        record_evidence: bool,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Value> {
        let opened = self.pool.open(req, cancel)?;
        if opened.analyzing {
            return Ok(json!({
                "target": target,
                "sha256": opened.sha256,
                "engine": "ida",
                "engine_version": opened.engine_version,
                "idb": opened.idb.to_string_lossy(),
                "state": "analyzing",
                "functions": opened.functions,
                "worker_pid": opened.worker_pid,
                "next": "IDA goes on in the background; call ida action=open with the same arguments to wait for it",
            }));
        }
        let sync_report = self
            .pool
            .worker_metadata(&opened.idb)
            .map(|meta| crate::sync::synchronize_open_database(&self.pool, &opened.idb, &meta, &self.facts_db));
        let cache_meta = CacheMeta {
            sha256: opened.sha256.clone(),
            pe_timestamp: opened.pe_timestamp,
            pe_size: opened.pe_size,
            image_base: opened.image_base,
            bits: opened.bits,
            engine_version: opened.engine_version.clone(),
            idb_path: opened.idb.clone(),
            function_count: opened.functions,
            revision: 1,
        };
        self.cache.save_meta(&cache_meta)?;

        let evidence_row = if record_evidence {
            let meta = self.require_meta(&opened.idb)?;
            let note = format!(
                "IDA {} analyzed {} functions (resumed={}, reused={})",
                opened.engine_version, opened.functions, opened.resumed, opened.reused
            );
            self.record_claim(&meta, &ClaimInput { target, kind: "analysis", name: target, rva: 0, note: &note, confidence: "observed" })?
        } else {
            None
        };

        Ok(json!({
            "target": target,
            "state": "ready",
            "sha256": opened.sha256,
            "engine": "ida",
            "engine_version": opened.engine_version,
            "idb": opened.idb.to_string_lossy(),
            "image_base": format!("{:#x}", opened.image_base),
            "bits": opened.bits,
            "functions": opened.functions,
            "resumed": opened.resumed,
            "reused": opened.reused,
            "worker_pid": opened.worker_pid,
            "sync": sync_report.as_ref().map(crate::sync::IdaSyncReport::as_json),
            "evidence": evidence_row,
        }))
    }

    /// `ida.open(action="close")` / `ida.close`: save IDB, close worker, release lease.
    pub fn close(&self, idb: &Path) -> Result<Value> {
        let closed = self.pool.close(idb)?;
        Ok(json!({
            "engine": "ida",
            "idb": closed.idb.to_string_lossy(),
            "saved": closed.saved,
            "closed": closed.closed,
        }))
    }

    /// `ida.functions`: bounded function inventory.
    pub fn functions(&self, idb: &Path, contains: Option<&str>, limit: usize, cursor: Option<&str>) -> Result<Value> {
        let limit = bound_limit(limit, "limit")?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("limit".into(), json!(limit));
        if let Some(filter) = contains.filter(|s| !s.is_empty()) {
            params.insert("contains".into(), json!(filter));
        }
        if let Some(c) = cursor.filter(|s| !s.is_empty()) {
            params.insert("cursor".into(), json!(c));
        }
        let reply = self.pool.call(idb, METHOD_FUNCTIONS, params, None, None)?;
        let rows = reply.get("functions").and_then(Value::as_array).cloned().unwrap_or_default();
        let facts_error = self.apply_facts(&meta, |store| facts::ingest_functions(store, &rows));
        Ok(self.with_facts_error(
            json!({
                "sha256": meta.sha256,
                "engine": "ida",
                "engine_version": meta.engine_version,
                "image_base": format!("{:#x}", meta.image_base),
                "total": reply.get("total").cloned().unwrap_or(json!(meta.functions)),
                "functions": reply.get("functions").cloned().unwrap_or_else(|| json!([])),
                "next_cursor": reply.get("next_cursor").cloned().unwrap_or(Value::Null),
            }),
            facts_error,
        ))
    }

    /// `ida.decompile`: Hex-Rays pseudocode for one or many addresses, backed by `AnalysisCache`.
    pub fn decompile(&self, idb: &Path, target: &str, addresses: &[String], refresh: bool, record_evidence: bool) -> Result<Value> {
        if addresses.is_empty() || addresses.len() > MAX_LIMIT {
            return Err(IdaError::InvalidArgument(format!("addresses must contain 1..={MAX_LIMIT} entries")));
        }
        let meta = self.require_meta(idb)?;
        let mut results = Vec::with_capacity(addresses.len());
        let mut facts_error = None;

        for addr in addresses {
            let parsed_rva = try_parse_rva(addr, meta.image_base);
            if !refresh
                && let Some(rva) = parsed_rva
                && let Some(hit) = self.cache.load_decompile(&meta.sha256, rva, Some(meta.revision))?
            {
                let ev = if record_evidence {
                    let note = format!("Hex-Rays: {}", hit.cited_line);
                    self.record_claim(
                        &meta,
                        &ClaimInput { target, kind: "decompile", name: &hit.name, rva: hit.rva, note: &note, confidence: "derived" },
                    )?
                } else {
                    None
                };
                if facts_error.is_none() {
                    facts_error = self.apply_facts(&meta, |store| facts::ingest_decompile(store, &hit));
                }
                results.push(decompile_item_json(&hit, true, ev));
                continue;
            }

            let mut params = Map::new();
            params.insert("address".into(), json!(addr));
            let reply = self.pool.call(idb, METHOD_DECOMPILE, params, Some(DECOMPILE_TIMEOUT_MS), None)?;
            let rva = parse_u64_field(&reply, "rva")
                .or(parsed_rva)
                .ok_or_else(|| IdaError::WorkerProtocol("decompile reply missing `rva`".into()))?;
            let va = parse_u64_field(&reply, "va").unwrap_or_else(|| meta.image_base.saturating_add(rva));
            let name = reply.get("name").and_then(Value::as_str).unwrap_or("sub_unknown").to_owned();
            let signature = reply.get("signature").and_then(Value::as_str).unwrap_or_default().to_owned();
            let pseudocode = reply.get("pseudocode").and_then(Value::as_str).unwrap_or_default().to_owned();
            let cited_line = pseudocode.lines().find(|l| !l.trim().is_empty()).unwrap_or(&signature).trim().to_owned();

            let entry = CachedDecompile {
                sha256: meta.sha256.clone(),
                rva,
                va,
                name,
                signature,
                pseudocode,
                cited_line,
                revision: meta.revision,
                engine_version: meta.engine_version.clone(),
            };
            self.cache.save_decompile(&entry)?;
            if facts_error.is_none() {
                facts_error = self.apply_facts(&meta, |store| facts::ingest_decompile(store, &entry));
            }

            let ev = if record_evidence {
                let note = format!("Hex-Rays: {}", entry.cited_line);
                self.record_claim(
                    &meta,
                    &ClaimInput { target, kind: "decompile", name: &entry.name, rva: entry.rva, note: &note, confidence: "derived" },
                )?
            } else {
                None
            };
            results.push(decompile_item_json(&entry, false, ev));
        }

        if results.len() == 1 {
            Ok(self.with_facts_error(results.remove(0), facts_error))
        } else {
            Ok(self.with_facts_error(
                json!({
                    "sha256": meta.sha256,
                    "engine": "ida",
                    "engine_version": meta.engine_version,
                    "count": results.len(),
                    "results": results,
                }),
                facts_error,
            ))
        }
    }

    /// `ida.disasm`: bounded disassembly with operand detail.
    pub fn disasm(&self, idb: &Path, address: &str, count: usize) -> Result<Value> {
        let count = bound_limit(count, "count")?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("address".into(), json!(address));
        params.insert("count".into(), json!(count));
        let reply = self.pool.call(idb, METHOD_DISASM, params, None, None)?;
        let rva = parse_u64_field(&reply, "rva").or_else(|| try_parse_rva(address, meta.image_base)).unwrap_or(0);
        let va = parse_u64_field(&reply, "va").unwrap_or_else(|| meta.image_base.saturating_add(rva));
        let instructions = reply.get("instructions").cloned().unwrap_or_else(|| json!([]));
        let first_line =
            instructions.as_array().and_then(|arr| arr.first()).and_then(|row| row.get("text")).and_then(Value::as_str).unwrap_or_default();
        Ok(json!({
            "sha256": meta.sha256,
            "engine": "ida",
            "engine_version": meta.engine_version,
            "rva": format!("{rva:#x}"),
            "va": format!("{va:#x}"),
            "instructions": instructions,
            "citation": {
                "sha256": meta.sha256,
                "rva": format!("{rva:#x}"),
                "va": format!("{va:#x}"),
                "line": first_line,
            },
        }))
    }

    /// `ida.xrefs`: callers, callees, data xrefs, and IDA-resolved indirect edges.
    pub fn xrefs(&self, idb: &Path, address: &str, direction: &str, limit: usize) -> Result<Value> {
        if !matches!(direction, "to" | "from" | "both") {
            return Err(IdaError::InvalidArgument("direction must be `to`, `from`, or `both`".into()));
        }
        let limit = bound_limit(limit, "limit")?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("address".into(), json!(address));
        params.insert("direction".into(), json!(direction));
        params.insert("limit".into(), json!(limit));
        let reply = self.pool.call(idb, METHOD_XREFS, params, None, None)?;
        let rva = parse_u64_field(&reply, "rva").or_else(|| try_parse_rva(address, meta.image_base)).unwrap_or(0);
        let facts_error =
            u32::try_from(rva).ok().and_then(|target| self.apply_facts(&meta, |store| facts::ingest_xrefs(store, target, &reply)));
        Ok(self.with_facts_error(
            json!({
                "sha256": meta.sha256,
                "engine": "ida",
                "engine_version": meta.engine_version,
                "rva": format!("{rva:#x}"),
                "direction": direction,
                "callers": reply.get("callers").cloned().unwrap_or_else(|| json!([])),
                "callees": reply.get("callees").cloned().unwrap_or_else(|| json!([])),
                "data_refs": reply.get("data_refs").cloned().unwrap_or_else(|| json!([])),
                "indirect_resolved": reply.get("indirect_resolved").cloned().unwrap_or_else(|| json!([])),
                "truncated": reply.get("truncated").cloned().unwrap_or(Value::Bool(false)),
            }),
            facts_error,
        ))
    }

    /// `ida.strings`: string table with xref-based triage.
    pub fn strings(
        &self,
        idb: &Path,
        contains: Option<&str>,
        min_len: usize,
        with_xrefs: bool,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let limit = bound_limit(limit, "limit")?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("min_len".into(), json!(min_len.max(1)));
        params.insert("with_xrefs".into(), json!(with_xrefs));
        params.insert("limit".into(), json!(limit));
        if let Some(filter) = contains.filter(|s| !s.is_empty()) {
            params.insert("contains".into(), json!(filter));
        }
        if let Some(c) = cursor.filter(|s| !s.is_empty()) {
            params.insert("cursor".into(), json!(c));
        }
        let reply = self.pool.call(idb, METHOD_STRINGS, params, None, None)?;
        Ok(json!({
            "sha256": meta.sha256,
            "engine": "ida",
            "engine_version": meta.engine_version,
            "total": reply.get("total").cloned().unwrap_or(Value::Null),
            "strings": reply.get("strings").cloned().unwrap_or_else(|| json!([])),
            "next_cursor": reply.get("next_cursor").cloned().unwrap_or(Value::Null),
        }))
    }

    /// `ida.types`: local types list/get/apply/export (`ida_typeinf`); PAGE is the name filter, the cursor and the limit.
    pub fn types(
        &self,
        idb: &Path,
        action: &str,
        name: Option<&str>,
        declaration: Option<&str>,
        address: Option<&str>,
        page: (Option<&str>, Option<&str>, usize),
    ) -> Result<Value> {
        let (contains, cursor, limit) = page;
        if !matches!(action, "list" | "get" | "apply" | "export") {
            return Err(IdaError::InvalidArgument("types action must be `list`, `get`, `apply`, or `export`".into()));
        }
        let limit = bound_limit(limit, "limit")?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("action".into(), json!(action));
        params.insert("limit".into(), json!(limit));
        if let Some(n) = name.filter(|s| !s.is_empty()) {
            params.insert("name".into(), json!(n));
        }
        if let Some(d) = declaration.filter(|s| !s.is_empty()) {
            params.insert("declaration".into(), json!(d));
        }
        if let Some(a) = address.filter(|s| !s.is_empty()) {
            params.insert("address".into(), json!(a));
        }
        for (key, value) in [("contains", contains), ("cursor", cursor)] {
            if let Some(value) = value.filter(|s| !s.is_empty()) {
                params.insert(key.into(), json!(value));
            }
        }
        let reply = self.pool.call(idb, METHOD_TYPES, params, None, None)?;
        if action == "apply" {
            let _ = self.cache.invalidate_decompiles(&meta.sha256);
            self.pool.changed(idb);
        }
        let rows = reply.get("types").and_then(Value::as_array).cloned().unwrap_or_default();
        let facts_error = if rows.is_empty() { None } else { self.apply_facts(&meta, |store| facts::ingest_types(store, &rows)) };
        Ok(self.with_facts_error(
            json!({
                "sha256": meta.sha256,
                "engine": "ida",
                "engine_version": meta.engine_version,
                "action": action,
                "result": reply,
            }),
            facts_error,
        ))
    }

    /// `ida.script`: run a sandbox-validated IDAPython script over `execute_python`.
    pub fn script(&self, idb: &Path, code: &str, args: &[String], timeout_s: Option<u64>, readonly: Option<bool>) -> Result<Value> {
        let validated = self.sandbox.validate(code, timeout_s, readonly)?;
        let meta = self.require_meta(idb)?;
        let mut params = Map::new();
        params.insert("code".into(), json!(validated.code));
        params.insert("args".into(), json!(args));
        params.insert("readonly".into(), json!(validated.readonly));
        params.insert("script_sha256".into(), json!(validated.sha256));

        let reply = self.pool.call(idb, METHOD_EXECUTE_PYTHON, params, Some(validated.timeout_s.saturating_mul(1000)), None)?;
        if !validated.readonly {
            self.pool.changed(idb);
        }
        let raw_output = reply.get("output").and_then(Value::as_str).unwrap_or_default();
        let (output, truncated) = self.sandbox.cap_output(raw_output);
        Ok(json!({
            "sha256": meta.sha256,
            "engine": "ida",
            "engine_version": meta.engine_version,
            "script_sha256": validated.sha256,
            "readonly": validated.readonly,
            "output": output,
            "truncated": truncated,
            "result": reply.get("result").cloned().unwrap_or(Value::Null),
        }))
    }
}

fn bound_limit(value: usize, name: &str) -> Result<usize> {
    if value == 0 || value > MAX_LIMIT {
        return Err(IdaError::InvalidArgument(format!("{name} must be in 1..={MAX_LIMIT}")));
    }
    Ok(value)
}

fn try_parse_rva(address: &str, image_base: u64) -> Option<u64> {
    let trimmed = address.trim();
    if let Some(rest) = trimmed.strip_prefix("rva:") {
        return parse_hex_or_dec(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("va:") {
        let va = parse_hex_or_dec(rest)?;
        return va.checked_sub(image_base);
    }
    let val = parse_hex_or_dec(trimmed)?;
    if image_base > 0 && val >= image_base { Some(val - image_base) } else { Some(val) }
}

fn parse_hex_or_dec(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn decompile_item_json(entry: &CachedDecompile, cached: bool, evidence_row: Option<String>) -> Value {
    json!({
        "sha256": entry.sha256,
        "engine": "ida",
        "engine_version": entry.engine_version,
        "rva": format!("{:#x}", entry.rva),
        "va": format!("{:#x}", entry.va),
        "name": entry.name,
        "signature": entry.signature,
        "pseudocode": entry.pseudocode,
        "cached": cached,
        "citation": {
            "sha256": entry.sha256,
            "rva": format!("{:#x}", entry.rva),
            "va": format!("{:#x}", entry.va),
            "line": entry.cited_line,
        },
        "evidence": evidence_row,
    })
}
