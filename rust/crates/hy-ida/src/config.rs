//! IDA Pro 9.5 backend configuration (`backend.json` `"ida"` block) and read-only inspection.

use crate::error::{IdaError, Result};
use hy_store::config::{self, read_json, resolved, write_json};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const DEFAULT_ENGINE_VERSION: &str = "9.5";
pub const DEFAULT_MODE: &str = "idat";

/// Registered IDA backend configuration persisted in `<root>/backend.json["ida"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaConfig {
    pub ida_dir: PathBuf,
    #[serde(default)]
    pub idat_path: Option<PathBuf>,
    /// A worker of your own (`[executable, arg1, ...]`) speaking the newline-JSON protocol; empty uses the one in Hydralysis.
    #[serde(default)]
    pub worker_command: Vec<String>,
    #[serde(default = "default_engine_version")]
    pub engine_version: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub seal: Option<String>,
}

fn default_engine_version() -> String {
    DEFAULT_ENGINE_VERSION.to_owned()
}

fn default_mode() -> String {
    DEFAULT_MODE.to_owned()
}

/// Read-only status report for `backend action=status|doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaBackendReport {
    pub ready: bool,
    pub ida_dir: Option<PathBuf>,
    pub idat_path: Option<PathBuf>,
    pub worker_command: Vec<String>,
    pub engine_version: String,
    pub mode: String,
    pub seal_ok: bool,
    pub reason: Option<String>,
}

/// Compute a deterministic seal over the normalized IDA configuration and `idat_path` metadata when present.
#[must_use]
pub fn compute_seal(cfg: &IdaConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cfg.ida_dir.to_string_lossy().as_bytes());
    hasher.update(b"\n");
    if let Some(idat) = &cfg.idat_path {
        hasher.update(idat.to_string_lossy().as_bytes());
        if let Ok(meta) = std::fs::metadata(idat) {
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            hasher.update(format!("|{}|{}", meta.len(), mtime).as_bytes());
        }
    }
    hasher.update(b"\n");
    hasher.update(cfg.engine_version.as_bytes());
    hasher.update(b"\n");
    hasher.update(cfg.mode.as_bytes());
    for arg in &cfg.worker_command {
        hasher.update(b"\n");
        hasher.update(arg.as_bytes());
    }
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn default_idat_for(ida_dir: &Path) -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) { &["idat.exe", "idat64.exe"] } else { &["idat", "idat64"] };
    candidates.iter().map(|name| ida_dir.join(name)).find(|p| p.is_file())
}

/// Parse the `"ida"` block from a JSON object (such as `backend.json` or `settings`).
pub fn parse_backend_block(map: &Map<String, Value>) -> Result<Option<IdaConfig>> {
    let Some(block) = map.get("ida") else {
        return Ok(None);
    };
    if block.is_null() {
        return Ok(None);
    }
    let cfg: IdaConfig =
        serde_json::from_value(block.clone()).map_err(|err| IdaError::Config(format!("invalid `ida` backend block: {err}")))?;
    if cfg.ida_dir.as_os_str().is_empty() {
        return Err(IdaError::Config("`ida.ida_dir` must be a non-empty path".into()));
    }
    Ok(Some(cfg))
}

/// Resolve IDA configuration from settings, environment (`HYDRALYSIS_IDA_DIR`), `<root>/backend.json`, or an installed IDA.
pub fn resolve_ida_config(settings: &Value, root: &Path) -> Result<Option<IdaConfig>> {
    if let Some(obj) = settings.as_object() {
        if let Some(mut cfg) = parse_backend_block(obj)? {
            cfg.ida_dir = resolved(&cfg.ida_dir);
            if cfg.idat_path.is_none() {
                cfg.idat_path = default_idat_for(&cfg.ida_dir);
            }
            return Ok(Some(cfg));
        }
        if let Some(dir) = obj.get("ida_dir").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let ida_dir = resolved(Path::new(dir));
            let idat_path = default_idat_for(&ida_dir);
            return Ok(Some(IdaConfig {
                ida_dir,
                idat_path,
                worker_command: Vec::new(),
                engine_version: DEFAULT_ENGINE_VERSION.to_owned(),
                mode: DEFAULT_MODE.to_owned(),
                seal: None,
            }));
        }
    }

    if let Some(dir) = config::env("IDA_DIR") {
        let ida_dir = resolved(Path::new(&dir));
        let idat_path = default_idat_for(&ida_dir);
        let worker_command =
            config::env("IDA_WORKER_CMD").map(|raw| raw.split_whitespace().map(str::to_owned).collect()).unwrap_or_default();
        return Ok(Some(IdaConfig {
            ida_dir,
            idat_path,
            worker_command,
            engine_version: DEFAULT_ENGINE_VERSION.to_owned(),
            mode: DEFAULT_MODE.to_owned(),
            seal: None,
        }));
    }

    let saved = read_json(&root.join("backend.json"))?;
    if let Some(mut cfg) = parse_backend_block(&saved)? {
        cfg.ida_dir = resolved(&cfg.ida_dir);
        if cfg.idat_path.is_none() {
            cfg.idat_path = default_idat_for(&cfg.ida_dir);
        }
        return Ok(Some(cfg));
    }

    Ok(crate::idat::discover().map(|ida_dir| IdaConfig {
        idat_path: default_idat_for(&ida_dir),
        ida_dir,
        worker_command: Vec::new(),
        engine_version: DEFAULT_ENGINE_VERSION.to_owned(),
        mode: DEFAULT_MODE.to_owned(),
        seal: None,
    }))
}

/// Persist an `IdaConfig` into `<root>/backend.json["ida"]` with an updated seal, preserving other keys.
pub fn save_ida_config(root: &Path, cfg: &IdaConfig) -> Result<IdaConfig> {
    let mut sealed_cfg = cfg.clone();
    sealed_cfg.ida_dir = resolved(&sealed_cfg.ida_dir);
    if sealed_cfg.idat_path.is_none() {
        sealed_cfg.idat_path = default_idat_for(&sealed_cfg.ida_dir);
    }
    sealed_cfg.seal = Some(compute_seal(&sealed_cfg));

    let path = root.join("backend.json");
    let mut data = read_json(&path)?;
    data.insert(
        "ida".to_owned(),
        serde_json::to_value(&sealed_cfg).map_err(|err| IdaError::Config(format!("cannot serialize ida config: {err}")))?,
    );
    write_json(&path, &Value::Object(data))?;
    Ok(sealed_cfg)
}

/// Read-only inspection of the IDA backend; never spawns IDA.
pub fn inspect_ida_backend(settings: &Value, root: &Path) -> Result<IdaBackendReport> {
    let Some(cfg) = resolve_ida_config(settings, root)? else {
        return Ok(IdaBackendReport {
            ready: false,
            ida_dir: None,
            idat_path: None,
            worker_command: Vec::new(),
            engine_version: DEFAULT_ENGINE_VERSION.to_owned(),
            mode: DEFAULT_MODE.to_owned(),
            seal_ok: false,
            reason: Some(
                "no IDA Pro installation found; every other tool works without it. If IDA is elsewhere: ida action=install options.ida_dir"
                    .into(),
            ),
        });
    };

    let expected_seal = compute_seal(&cfg);
    let seal_ok = cfg.seal.as_deref().is_none_or(|s| s == expected_seal);
    let dir_exists = cfg.ida_dir.is_dir();
    let has_worker = !cfg.worker_command.is_empty() || cfg.idat_path.as_deref().is_some_and(Path::is_file);

    let reason = if !dir_exists {
        Some(format!("ida_dir does not exist: {}", cfg.ida_dir.display()))
    } else if !seal_ok {
        Some("backend.json ida seal mismatch; re-register IDA backend".into())
    } else if !has_worker {
        Some(format!("no idat executable in {}; Hydralysis needs IDA Pro 9 with IDAPython", cfg.ida_dir.display()))
    } else {
        None
    };

    Ok(IdaBackendReport {
        ready: reason.is_none(),
        ida_dir: Some(cfg.ida_dir),
        idat_path: cfg.idat_path,
        worker_command: cfg.worker_command,
        engine_version: cfg.engine_version,
        mode: cfg.mode,
        seal_ok,
        reason,
    })
}

/// Format an `IdaBackendReport` as JSON for `backend action=status|doctor`.
#[must_use]
pub fn report_json(report: &IdaBackendReport) -> Value {
    json!({
        "ready": report.ready,
        "ida_dir": report.ida_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "idat_path": report.idat_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "worker_command": report.worker_command,
        "engine_version": report.engine_version,
        "mode": report.mode,
        "seal_ok": report.seal_ok,
        "reason": report.reason,
    })
}
