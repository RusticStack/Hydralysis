//! Prepares every built fixture in `manifest.json` as an analysis target (`fx-<arch>-<name>-<sha8>`).
//!
//! Ported from `tests/fixtures/prepare_fixtures.py`.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn target_name(key: &str, sha256: &str) -> Result<String, String> {
    let (arch, exe) = key.split_once('/').ok_or_else(|| format!("manifest key {key:?} is not <arch>/<exe>"))?;
    let stem = exe.strip_suffix(".exe").unwrap_or(exe).replace("_fixture", "");
    let prefix = sha256.get(..8).unwrap_or(sha256);
    Ok(format!("fx-{arch}-{stem}-{prefix}"))
}

fn default_exe(workspace_root: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("HYDRALYSIS_MCP_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    let target =
        std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| workspace_root.join("target"));
    let name = if cfg!(windows) { "hydralysis.exe" } else { "hydralysis" };
    [target.join("release").join(name), target.join("dev-bin").join(name)].into_iter().find(|p| p.is_file())
}

fn call_tool(exe: &Path, tool: &str, arguments: &Value) -> Result<Value, String> {
    let tmp_dir = std::env::temp_dir();
    let args_file = tmp_dir.join(format!("xtask-prepare-{}-{}.json", std::process::id(), tool));
    let payload = serde_json::to_vec(arguments).map_err(|e| format!("cannot serialize args: {e}"))?;
    std::fs::write(&args_file, payload).map_err(|e| format!("cannot write {}: {e}", args_file.display()))?;
    let output = Command::new(exe).args(["call", tool, "--args-file"]).arg(&args_file).stdin(Stdio::null()).output();
    let _ = std::fs::remove_file(&args_file);
    let output = output.map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
    let envelope: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail = &stderr[stderr.len().saturating_sub(800)..];
        format!("hydralysis call {tool} printed no envelope ({}): {tail}", output.status)
    })?;
    if !envelope.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(envelope.get("error").and_then(Value::as_str).unwrap_or("tool call failed").to_owned());
    }
    let result = envelope.get("result").cloned().unwrap_or(Value::Null);
    if let Value::String(text) = &result {
        let trimmed = text.trim_start();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(parsed) = serde_json::from_str::<Value>(text)
        {
            return Ok(parsed);
        }
    }
    Ok(result)
}

pub fn run(workspace_root: &Path, out_dir: &Path, exe: Option<&Path>) -> Result<i32, String> {
    let manifest_path = out_dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path).map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
    let manifest: Value = serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", manifest_path.display()))?;
    let entries = manifest.as_object().ok_or("manifest.json is not a JSON object")?;
    let exe_path = exe
        .map(Path::to_path_buf)
        .or_else(|| default_exe(workspace_root))
        .ok_or("hydralysis.exe is not built (cargo xtask dev) and HYDRALYSIS_MCP_BIN names none")?;

    let mut jobs: Vec<(String, Option<String>)> = Vec::with_capacity(entries.len());
    for (key, build) in entries {
        let sha256 = build.get("sha256").and_then(Value::as_str).ok_or_else(|| format!("{key}: missing sha256"))?;
        let path = build.get("path").and_then(Value::as_str).ok_or_else(|| format!("{key}: missing path"))?;
        let target = target_name(key, sha256)?;
        let started = call_tool(&exe_path, "prepare", &json!({"exe": path, "target": target}))?;
        let state = started.get("state").and_then(Value::as_str).unwrap_or("");
        let job_id = started.get("job_id").and_then(Value::as_str).map(str::to_owned);
        println!("{target} {state} {}", job_id.as_deref().unwrap_or("None"));
        jobs.push((target, job_id));
    }

    let mut failed = 0usize;
    for (target, job_id) in jobs {
        let Some(job_id) = job_id else {
            continue;
        };
        let status = loop {
            let s = call_tool(&exe_path, "job", &json!({"id": job_id}))?;
            let state = s.get("state").and_then(Value::as_str).unwrap_or("");
            if state != "queued" && state != "running" {
                break s;
            }
            thread::sleep(Duration::from_secs(3));
        };
        let state = status.get("state").and_then(Value::as_str).unwrap_or("");
        let functions = status.get("verification").and_then(|v| v.get("functions")).map_or_else(|| "None".to_owned(), Value::to_string);
        let error = status.get("error").and_then(Value::as_str).unwrap_or("");
        println!("{target} {state} {functions} {error}");
        if state != "done" {
            failed += 1;
        }
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_name_matches_python_format() {
        assert_eq!(target_name("x64/flow_fixture.exe", "0123456789abcdef").unwrap(), "fx-x64-flow-01234567");
        assert_eq!(target_name("x86/diff2.exe", "fedcba9876543210").unwrap(), "fx-x86-diff2-fedcba98");
    }
}
