//! `tests/fixtures/exe_client.py` + `prepare_fixtures.py` ported: the tool calls of the fixture
//! scripts through hydralysis.exe (`hydralysis call <tool> --args-file <json>`), and the target
//! naming. Compile-only verified: the fixture verification chain runs only where MSVC fixtures are
//! prepared by hand, exactly as the python original.
#![allow(dead_code)]
#![allow(
    unused_assignments,
    unused_variables,
    unused_mut,
    unused_imports,
    dead_code,
    clippy::all
)]
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const TABLE_ROWS: usize = 200;
pub const PROLOGUE_MISMATCH: &str = "PROLOGUE TABLE MISMATCH\n";

/// A tool refused the request; `result` holds a structured answer when it had one.
#[derive(Debug)]
pub struct RusticError {
    pub message: String,
    pub result: Option<Value>,
    pub detail: String,
}

impl std::fmt::Display for RusticError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// A tool's answer as data: JSON when it is JSON, else the text.
pub fn parse(text: &str) -> Value {
    let stripped = text.trim_start();
    if stripped.starts_with('{') || stripped.starts_with('[') {
        if let Ok(value) = serde_json::from_str(text) {
            return value;
        }
    }
    json!(text)
}

fn exe_path() -> Option<PathBuf> {
    if let Ok(named) = std::env::var("HYDRALYSIS_MCP_BIN") {
        if !named.is_empty() {
            return Some(PathBuf::from(named));
        }
    }
    hy_test_harness::host::exe_path()
}

/// hydralysis.exe as a library. `config` names a config file (as HYDRALYSIS_CONFIG does).
#[derive(Clone)]
pub struct Client {
    pub config: Option<String>,
    pub exe: PathBuf,
}

impl Client {
    pub fn new(config: Option<String>) -> Self {
        let exe = exe_path().expect(
            "hydralysis.exe is not built (cargo xtask dev) and HYDRALYSIS_MCP_BIN names none",
        );
        Self { config, exe }
    }

    /// Any tool by its MCP name, with its MCP arguments.
    pub fn call(&self, tool: &str, args: Value) -> Result<Value, RusticError> {
        let mut arguments = json!({});
        if let (Value::Object(target), Value::Object(source)) = (&mut arguments, &args) {
            for (key, value) in source {
                if !value.is_null() {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
        let mut env: std::collections::BTreeMap<String, String> = std::env::vars().collect();
        if let Some(config) = &self.config {
            env.insert("HYDRALYSIS_CONFIG".to_string(), config.clone());
        }
        let temp = std::env::temp_dir().join(format!(
            "hy-call-{}-{}.json",
            std::process::id(),
            unique_nanos()
        ));
        std::fs::write(&temp, serde_json::to_string(&arguments).unwrap()).unwrap();
        let done = std::process::Command::new(&self.exe)
            .args(["call", tool, "--args-file", &temp.to_string_lossy()])
            .envs(env.iter())
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the exe runs");
        let _ = std::fs::remove_file(&temp);
        let envelope: Value = match serde_json::from_slice(&done.stdout) {
            Ok(envelope) => envelope,
            Err(_) => {
                return Err(RusticError {
                    message: format!(
                        "hydralysis call {} printed no envelope (exit {}): {}",
                        tool,
                        done.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&done.stderr)
                            .chars()
                            .rev()
                            .take(800)
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect::<String>()
                    ),
                    result: None,
                    detail: String::new(),
                })
            }
        };
        if envelope["ok"].as_bool().unwrap_or(false) {
            let result = envelope["result"].clone();
            return Ok(match result {
                Value::String(text) => parse(&text),
                other => other,
            });
        }
        let text = envelope["error"].as_str().unwrap_or_default().to_string();
        // An engine refusal is its JSON answer (error_kind says not_found, timeout, ...), after the exception's class.
        let detail = text.splitn(2, ": ").nth(1).unwrap_or(&text).to_string();
        let answer = parse(&detail);
        Err(RusticError {
            message: text,
            result: if answer.is_object() {
                Some(answer)
            } else {
                None
            },
            detail,
        })
    }

    /// ghidra_query; limit, cursor, contains and timeout_s are top level, the rest are options.
    pub fn query(
        &self,
        target: &str,
        action: &str,
        address: &str,
        mut options: Value,
    ) -> Result<Value, RusticError> {
        let lifted: &[&str] = if action == "export" {
            &["timeout_s"]
        } else {
            &["limit", "cursor", "contains", "timeout_s"]
        };
        let mut top = json!({});
        if let Value::Object(map) = &mut options {
            for key in lifted {
                if let Some(value) = map.shift_remove(*key) {
                    top[*key] = value;
                }
            }
        }
        let mut args = json!({"target": target, "action": action, "address": address});
        if py_truthy(&options) {
            args["options"] = options;
        }
        if let (Value::Object(target_map), Value::Object(top_map)) = (&mut args, &top) {
            for (key, value) in top_map {
                target_map.insert(key.clone(), value.clone());
            }
        }
        self.call("ghidra_query", args)
    }

    /// query, but None when the engine answers not_found (no function there, no such type).
    pub fn try_query(
        &self,
        target: &str,
        action: &str,
        address: &str,
        options: Value,
    ) -> Result<Option<Value>, RusticError> {
        match self.query(target, action, address, options) {
            Ok(answer) => Ok(Some(answer)),
            Err(error) => {
                if error
                    .result
                    .as_ref()
                    .and_then(|r| r.get("error_kind"))
                    .and_then(Value::as_str)
                    == Some("not_found")
                {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    pub fn fingerprint(&self, exe: &str) -> Result<Value, RusticError> {
        let text = self.call("fingerprint", json!({"exe": exe}))?;
        let text = text.as_str().unwrap_or_default();
        let at = text.find("\n{").map(|at| at + 1).unwrap_or(0);
        Ok(serde_json::from_str(&text[at..]).unwrap_or(json!({})))
    }

    /// File bytes at an rva:/va: address.
    pub fn read(&self, exe: &str, address: &str, size: usize) -> Result<Vec<u8>, RusticError> {
        let text = self.call(
            "bytes",
            json!({"exe": exe, "address": address, "size": size}),
        )?;
        let text = text.as_str().unwrap_or_default().to_string();
        let last = text.rsplit('\n').next().unwrap_or_default();
        Ok(hex_decode(&last.replace(' ', "")))
    }

    /// Verify [{address, expect, name?}] in one PE open; the table result whether or not every row matched.
    pub fn check_prologues(
        &self,
        exe: &str,
        rows: &[Value],
        sha256: Option<&str>,
    ) -> Result<Value, RusticError> {
        if rows.is_empty() {
            return Err(RusticError {
                message: "ValueError: no rows to check".to_string(),
                result: None,
                detail: String::new(),
            });
        }
        let mut merged: Option<Value> = None;
        for chunk in rows.chunks(TABLE_ROWS) {
            let result = self.table(exe, chunk, sha256)?;
            match &mut merged {
                None => merged = Some(result),
                Some(merged) => {
                    for row in result["rows"].as_array().cloned().unwrap_or_default() {
                        merged["rows"].as_array_mut().unwrap().push(row);
                    }
                    for key in ["checked", "matched", "failed"] {
                        let sum = merged["summary"][key].as_i64().unwrap_or(0)
                            + result["summary"][key].as_i64().unwrap_or(0);
                        merged["summary"][key] = json!(sum);
                    }
                    let both = merged["matched"].as_bool().unwrap_or(false)
                        && result["matched"].as_bool().unwrap_or(false);
                    merged["matched"] = json!(both);
                }
            }
        }
        Ok(merged.unwrap_or(json!({})))
    }

    fn table(&self, exe: &str, rows: &[Value], sha256: Option<&str>) -> Result<Value, RusticError> {
        match self.call(
            "prologue",
            json!({"exe": exe, "checks": rows, "sha256": sha256}),
        ) {
            Ok(result) => Ok(result),
            Err(error) => {
                if error.detail.contains(PROLOGUE_MISMATCH) {
                    let after = &error.detail
                        [error.detail.find(PROLOGUE_MISMATCH).unwrap() + PROLOGUE_MISMATCH.len()..];
                    let body = after.split("\nnext:").next().unwrap_or_default();
                    return Ok(serde_json::from_str(body).unwrap_or(json!({})));
                }
                Err(error)
            }
        }
    }

    pub fn sigscan(&self, exe: &str, pattern: &str) -> Result<String, RusticError> {
        match self.call(
            "sigscan",
            json!({"exe": exe, "pattern": pattern, "limit": 20}),
        ) {
            Ok(value) => Ok(value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| serde_json::to_string(&value).unwrap_or_default())),
            Err(error) => Err(error),
        }
    }

    pub fn runtime(&self, action: &str, options: Value) -> Result<Value, RusticError> {
        self.call("runtime", json!({"action": action, "options": options}))
    }
}

pub fn py_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

pub fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).ok())
        .collect()
}

pub fn hex_upper(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// python's hex bytes.hex(" ").upper().
pub fn hex_space_upper(bytes: &[u8]) -> String {
    hex_upper(bytes)
}

/// python's int(text, 16), accepting the 0x prefix.
pub fn int16(text: &str) -> u64 {
    u64::from_str_radix(
        text.trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X"),
        16,
    )
    .unwrap_or(0)
}

/// python's int(text, 0): 0x-prefixed hex or decimal.
pub fn int0(text: &str) -> i64 {
    let text = text.trim();
    if text.starts_with("0x") || text.starts_with("0X") {
        i64::from_str_radix(&text[2..], 16).unwrap_or(0)
    } else {
        text.parse().unwrap_or(0)
    }
}

pub fn unique_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

/// prepare_fixtures' target_name: fx-<arch>-<name>-<sha8>.
pub fn target_name(key: &str, build: &Value) -> String {
    let (arch, exe) = key.split_once('/').unwrap_or((key, ""));
    let stem = exe
        .strip_suffix(".exe")
        .unwrap_or(exe)
        .replace("_fixture", "");
    format!(
        "fx-{arch}-{stem}-{}",
        build["sha256"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(8)
            .collect::<String>()
    )
}
