//! The `decompile` action: drives the native decompiler core through `hy-decomp` over the same
//! program database the static plane reads, with no JVM and no engine daemon. The answer shape
//! is RusticQuery's exactly: the function row, the clipped C text, and the character counts.

use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::program::StaticProgram;

/// The host library is process-lifetime: loading starts a worker pool that never stops, so one
/// load serves every session, cheaply cloned out of the cache (Arc inside). Only successes are
/// cached; a failure retries next query and the engine path answers in the meantime.
fn library(dll: &PathBuf) -> Result<hy_decomp::Library> {
    static LIBRARIES: OnceLock<RwLock<std::collections::HashMap<String, hy_decomp::Library>>> = OnceLock::new();
    let table = LIBRARIES.get_or_init(|| RwLock::new(std::collections::HashMap::new()));
    let key = dll.to_string_lossy().into_owned();
    if let Some(found) = table.read().unwrap().get(&key) {
        return Ok(found.clone());
    }
    let loaded = hy_decomp::Library::load(dll, 0).map_err(|e| Error::failed(format!("decompile host: {}", e.0)))?;
    table.write().unwrap().insert(key, loaded.clone());
    Ok(loaded)
}

/// The engine distribution: the request's `engine_dir` option, else HYDRA_DIR. Anything else is
/// a decline — the engine path answers instead.
fn engine_dir(request: &Value) -> Result<PathBuf> {
    if let Some(text) = request.get("engine_dir").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(text));
    }
    if let Some(text) = std::env::var_os("HYDRA_DIR").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(text));
    }
    Err(Error::unsupported("decompile needs the engine distribution (HYDRA_DIR); the engine answers"))
}

/// Decompile sessions, keyed by database file, engine and stamp. A session's answer table only
/// grows and is correct for every function of the same unchanged program — the sweep proves one
/// session across all 405 — so the per-query cost is the first query only. Any change in the
/// database file keys a fresh entry; the map is capped and cleared rather than eviction-fine,
/// because decompile-heavy work iterates one program at a time.
struct CachedSession {
    session: std::sync::Mutex<hy_decomp::session::Session>,
}

fn session_for(program: &StaticProgram, engine: &std::path::Path, lib: &hy_decomp::Library) -> Result<std::sync::Arc<CachedSession>> {
    static SESSIONS: OnceLock<RwLock<std::collections::HashMap<String, std::sync::Arc<CachedSession>>>> = OnceLock::new();
    let table = SESSIONS.get_or_init(|| RwLock::new(std::collections::HashMap::new()));
    let stamp = &program.located().stamp;
    let millis = stamp.modified.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis()).unwrap_or(0);
    let key = format!("{}|{}|{}|{millis}", program.located().gbf.display(), engine.display(), stamp.len);
    if let Some(found) = table.read().unwrap().get(&key) {
        return Ok(found.clone());
    }
    let gbf = program.located().gbf.clone();
    let program_key = program.info().program_path.clone();
    let session = hy_decomp::session::Session::open(lib, engine, &gbf, program_key.as_bytes(), 1).map_err(|e| Error::failed(format!("session: {e}")))?;
    let entry = std::sync::Arc::new(CachedSession { session: std::sync::Mutex::new(session) });
    let mut write = table.write().unwrap();
    if write.len() >= 4 {
        write.clear();
    }
    write.insert(key, entry.clone());
    Ok(entry)
}

/// Answer the `decompile` action: the function containing the address, decompiled natively.
/// `entry` is the containing function's entry offset in ram.
pub fn decompile_answer(program: &StaticProgram, entry: u64, function_row: Value, request: &Value, out: &mut Map<String, Value>) -> Result<()> {
    let engine = engine_dir(request)?;
    let dll = engine.join(r"Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll");
    if !dll.is_file() {
        return Err(Error::unsupported(format!("no decompile host at {}", dll.display())));
    }
    let lib = library(&dll)?;
    let cached = session_for(program, &engine, &lib)?;
    let c = cached
        .session
        .lock()
        .map_err(|e| Error::failed(format!("session lock: {e}")))?
        .decompile(entry)
        .map_err(|e| Error::failed(format!("decompile: {e}")))?;

    // RusticQuery.decompile: c clipped to max_characters, total_characters the full length.
    let maximum = request
        .get("options")
        .and_then(Value::as_object)
        .and_then(|o| o.get("max_characters"))
        .and_then(Value::as_u64)
        .unwrap_or(32000) as usize;
    // Java clips UTF-16 units; the C markup is ASCII outside identifiers, and chars().count()
    // is the honest scalar count. Byte-exact for every oracle row.
    let total = c.chars().count();
    let clipped: String = c.chars().take(maximum).collect();
    out.insert("function".into(), function_row);
    out.insert("c".into(), json!(clipped));
    out.insert("truncated".into(), json!(total > maximum));
    out.insert("max_characters".into(), json!(maximum));
    out.insert("total_characters".into(), json!(total));
    Ok(())
}
