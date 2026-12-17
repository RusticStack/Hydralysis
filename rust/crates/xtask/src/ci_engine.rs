//! The pinned-Hydra CI helper, ported from `.github/scripts/ci_engine.py`.

use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

const STOCK_VARIABLE: &str = concat!("GHIDRA", "_INSTALL_DIR");
const STOCK_LAUNCHERS: [&str; 2] = [concat!("analyze", "Headless"), "ghidraRun"];

pub struct Options {
    pub exe: PathBuf,
    pub command: CiCommand,
}

pub enum CiCommand {
    Pins,
    Install { root: PathBuf },
    Hermetic { root: Option<PathBuf>, java: Option<PathBuf> },
}

struct AssetPin {
    url: String,
    sha256: String,
    size: u64,
}

struct Pins {
    release: String,
    engine: AssetPin,
    client: AssetPin,
}

fn capture(pattern: &str, text: &str, what: &str) -> Result<String, String> {
    let regex = Regex::new(pattern).map_err(|error| format!("internal regex error for {what}: {error}"))?;
    let found = regex.captures(text).ok_or_else(|| format!("cannot find {what}"))?;
    Ok(found.get(1).ok_or_else(|| format!("internal regex has no capture for {what}"))?.as_str().to_owned())
}

fn pins(root: &Path) -> Result<Pins, String> {
    let connection_path = root.join("rust/crates/hy-orch/src/connection.rs");
    let backends_path = root.join("rust/crates/hy-orch/src/backends.rs");
    let connection =
        std::fs::read_to_string(&connection_path).map_err(|error| format!("cannot read {}: {error}", connection_path.display()))?;
    let backends = std::fs::read_to_string(&backends_path).map_err(|error| format!("cannot read {}: {error}", backends_path.display()))?;
    let release = capture(r#"pub const RELEASE: &str = "([^"]+)";"#, &connection, "the Hydra release pin")?;
    let base = capture(r#"const RELEASE_BASE: &str = "([^"]+)";"#, &backends, "the release base URL")?;
    let mut assets = Vec::new();
    for name in ["engine", "client"] {
        let body_pattern = format!(r"(?s)pub fn {name}_asset\(\) -> Asset \{{(.*?)\n\}}");
        let body = capture(&body_pattern, &backends, &format!("the {name} asset"))?;
        let url_suffix = capture(r#"format!\("\{RELEASE_BASE\}\{RELEASE\}/([^"]+)"\)"#, &body, &format!("the {name} asset URL"))?
            .replace("{RELEASE}", &release);
        let sha256 = capture(r#"sha256: "([0-9a-f]{64})""#, &body, &format!("the {name} SHA-256"))?;
        let size_text = capture(r"size: ([0-9_]+),", &body, &format!("the {name} size"))?;
        let size = size_text.replace('_', "").parse::<u64>().map_err(|error| format!("the {name} size is malformed: {error}"))?;
        assets.push(AssetPin { url: format!("{base}{release}/{url_suffix}"), sha256, size });
    }
    let mut assets = assets.into_iter();
    let engine = assets.next().expect("the loop reads the engine first");
    let client = assets.next().expect("the loop reads the client second");
    Ok(Pins { release, engine, client })
}

fn emit(path_variable: &str, lines: &BTreeMap<String, String>) -> Result<(), String> {
    let Some(target) = std::env::var_os(path_variable) else { return Ok(()) };
    let mut text = String::new();
    for (key, value) in lines {
        text.push_str(key);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    let mut handle = std::fs::OpenOptions::new()
        .append(true)
        .open(&target)
        .map_err(|error| format!("cannot append to {}: {error}", Path::new(&target).display()))?;
    use std::io::Write as _;
    handle.write_all(text.as_bytes()).map_err(|error| format!("cannot append to {}: {error}", Path::new(&target).display()))
}

fn sha256(path: &Path) -> Result<String, String> {
    let mut handle = std::fs::File::open(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut digest = Sha256::new();
    let mut block = vec![0u8; 1024 * 1024];
    loop {
        let read = handle.read(&mut block).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        digest.update(&block[..read]);
    }
    Ok(digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

fn exe_call(exe: &Path, tool: &str, args: &Value, env: &[(&str, String)], timeout: Duration) -> Result<Value, String> {
    let mut command = Command::new(exe);
    command
        .arg("call")
        .arg(tool)
        .arg("--args")
        .arg(serde_json::to_string(args).map_err(|error| format!("cannot encode {tool} arguments: {error}"))?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(|error| format!("cannot start {}: {error}", exe.display()))?;
    let mut stdout_pipe = child.stdout.take().expect("stdout is piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr is piped");
    let stdout_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout_pipe.read_to_end(&mut bytes).map(|_| bytes)
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr_pipe.read_to_end(&mut bytes).map(|_| bytes)
    });
    let status = match child.wait_timeout(timeout).map_err(|error| format!("cannot wait for {}: {error}", exe.display()))? {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{} call {tool} timed out after {} seconds", exe.display(), timeout.as_secs()));
        }
    };
    let stdout =
        stdout_reader.join().map_err(|_| "stdout reader panicked".to_owned())?.map_err(|error| format!("cannot read stdout: {error}"))?;
    let _stderr =
        stderr_reader.join().map_err(|_| "stderr reader panicked".to_owned())?.map_err(|error| format!("cannot read stderr: {error}"))?;
    if !status.success() {
        return Err(format!("{} call {tool} failed: {status}", exe.display()));
    }
    let text = String::from_utf8_lossy(&stdout);
    let envelope: Value =
        serde_json::from_str(&text).map_err(|error| format!("hydralysis {tool} did not print a JSON envelope: {error}"))?;
    if !envelope.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(format!("hydralysis {tool} refused: {}", envelope.get("error").unwrap_or(&Value::Null)));
    }
    let mut result = envelope.get("result").cloned().unwrap_or(Value::Null);
    if let Some(text) = result.as_str() {
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            result = serde_json::from_str(text).map_err(|error| format!("hydralysis {tool} printed malformed result JSON: {error}"))?;
        }
    }
    Ok(result)
}

fn cmd_pins(root: &Path) -> Result<i32, String> {
    let found = pins(root)?;
    let flat_json = json!({
        "release": found.release,
        "engine_sha": found.engine.sha256,
        "engine_size": found.engine.size,
        "client_sha": found.client.sha256,
        "engine_url": found.engine.url,
    });
    println!("{}", serde_json::to_string_pretty(&flat_json).map_err(|error| error.to_string())?);
    let flat = BTreeMap::from([
        ("release".to_owned(), found.release),
        ("engine_sha".to_owned(), found.engine.sha256),
        ("engine_size".to_owned(), found.engine.size.to_string()),
        ("client_sha".to_owned(), found.client.sha256),
        ("engine_url".to_owned(), found.engine.url),
    ]);
    emit("GITHUB_OUTPUT", &flat)?;
    Ok(0)
}

fn cmd_install(root: &Path, exe: &Path, install_root: &Path) -> Result<i32, String> {
    let install_root = std::path::absolute(install_root).unwrap_or_else(|_| install_root.to_path_buf());
    let found = pins(root)?;
    let env = [("HYDRALYSIS_ROOT", install_root.to_string_lossy().into_owned())];
    let mut job = exe_call(exe, "backend", &json!({"action": "install"}), &env, Duration::from_secs(600))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3600);
    while matches!(job.get("state").and_then(Value::as_str), Some("queued" | "running" | "starting"))
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_secs(5));
        job = exe_call(exe, "job", &json!({"id": job.get("job_id").cloned().unwrap_or(Value::Null)}), &env, Duration::from_secs(600))?;
    }
    if job.get("state").and_then(Value::as_str) != Some("done") {
        println!("{}", json!({"failed": "the install job did not finish", "job": job}));
        return Ok(1);
    }
    for (name, asset) in [("engine", &found.engine), ("client", &found.client)] {
        let filename = asset.url.rsplit('/').next().ok_or("an asset URL has no filename")?;
        let archive = install_root.join("downloads").join(filename);
        let observed = sha256(&archive)?;
        if observed != asset.sha256 {
            println!("{}", json!({"failed": format!("{name} archive SHA-256 mismatch"), "observed": observed}));
            return Ok(1);
        }
        println!("{name} archive {} sha256 {observed} (pinned: match)", archive.file_name().unwrap_or_default().to_string_lossy());
    }
    let report = exe_call(exe, "backend", &json!({"action": "inspect"}), &env, Duration::from_secs(600))?;
    let pretty = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
    println!("{}", pretty.chars().take(4000).collect::<String>());
    let engine_path = report.pointer("/engine/path").and_then(Value::as_str).ok_or("backend inspect did not report engine.path")?;
    let client_path = report.pointer("/client/path").and_then(Value::as_str).ok_or("backend inspect did not report client.path")?;
    emit(
        "GITHUB_ENV",
        &BTreeMap::from([
            ("HYDRALYSIS_INTEGRATION_ENGINE".to_owned(), engine_path.to_owned()),
            ("HYDRALYSIS_INTEGRATION_CLIENT".to_owned(), client_path.to_owned()),
        ]),
    )?;
    Ok(0)
}

fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn which(program: &str) -> Option<PathBuf> {
    for folder in std::env::split_paths(&std::env::var_os("PATH")?) {
        let direct = folder.join(program);
        if is_executable_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
            for extension in extensions.split(';') {
                let candidate = folder.join(format!("{program}{}", extension.to_ascii_lowercase()));
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
                let candidate = folder.join(format!("{program}{extension}"));
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn ambient_problems() -> Vec<String> {
    let mut problems = Vec::new();
    if let Ok(value) = std::env::var(STOCK_VARIABLE)
        && !value.is_empty()
    {
        problems.push(format!("{STOCK_VARIABLE} is set in the environment: {value}"));
    }
    for launcher in STOCK_LAUNCHERS {
        let found = which(launcher).or_else(|| which(&format!("{launcher}.bat")));
        if let Some(found) = found {
            problems.push(format!("a stock Ghidra launcher is on PATH: {}", found.display()));
        }
    }
    problems
}

fn cmd_hermetic(root: &Path, exe: &Path, hermetic_root: Option<&Path>, java: Option<&Path>) -> Result<i32, String> {
    let mut problems = ambient_problems();
    let release = pins(root)?.release;
    if let Some(hermetic_root) = hermetic_root {
        let hermetic_root = std::path::absolute(hermetic_root).unwrap_or_else(|_| hermetic_root.to_path_buf());
        let bogus = hermetic_root.join("not-a-stock-ghidra").to_string_lossy().into_owned();
        let mut env = vec![("HYDRALYSIS_ROOT", hermetic_root.to_string_lossy().into_owned()), (STOCK_VARIABLE, bogus.clone())];
        if let Some(java) = java {
            env.push(("JAVA_HOME", java.to_string_lossy().into_owned()));
        }
        let report = exe_call(exe, "backend", &json!({"action": "inspect"}), &env, Duration::from_secs(600))?;
        if !report.get("ready").and_then(Value::as_bool).unwrap_or(false) {
            let rendered = serde_json::to_string(&report).map_err(|error| error.to_string())?;
            problems.push(format!("discovery is not ready with the pinned engine: {}", &rendered[..rendered.len().min(1500)]));
        } else if report.pointer("/engine/hydra_release").and_then(Value::as_str) != Some(release.as_str()) {
            problems.push(format!(
                "discovered engine is {:?}, not the pinned {}",
                report.pointer("/engine/hydra_release").and_then(Value::as_str),
                release
            ));
        }
        let ignored: Vec<&str> = report
            .get("ignored")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(|item| item.get("setting").and_then(Value::as_str)).collect())
            .unwrap_or_default();
        if ignored != [STOCK_VARIABLE] {
            problems.push(format!("the stock variable was not reported as ignored: {}", report.get("ignored").unwrap_or(&Value::Null)));
        }
        let checks = serde_json::to_string(report.get("checks").unwrap_or(&Value::Null)).map_err(|error| error.to_string())?;
        if checks.contains(&bogus) {
            problems.push("discovery probed the stock path".to_owned());
        }
    }
    for problem in &problems {
        println!("{}", json!({"hermetic_failure": problem}));
    }
    if problems.is_empty() {
        println!(
            "hermetic: no stock Ghidra variable, launcher or discovery path{}",
            if hermetic_root.is_some() {
                format!("; with a bogus stock variable set, the pinned Hydra {release} is still the engine and the variable is ignored")
            } else {
                String::new()
            }
        );
    }
    Ok(i32::from(!problems.is_empty()))
}

pub fn run(root: &Path, options: &Options) -> Result<i32, String> {
    match &options.command {
        CiCommand::Pins => cmd_pins(root),
        CiCommand::Install { root: install_root } => cmd_install(root, &options.exe, install_root),
        CiCommand::Hermetic { root: hermetic_root, java } => cmd_hermetic(root, &options.exe, hermetic_root.as_deref(), java.as_deref()),
    }
}

pub fn parse(mut args: impl Iterator<Item = std::ffi::OsString>, root: &Path) -> Result<Options, String> {
    let mut exe = root.join("target/release/hydralysis.exe");
    let mut positional = Vec::new();
    let mut java = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--exe") => exe = PathBuf::from(args.next().ok_or("--exe needs a path")?),
            Some("--java") => java = Some(PathBuf::from(args.next().ok_or("--java needs a path")?)),
            Some("pins" | "install" | "hermetic") => positional.push(arg.to_string_lossy().into_owned()),
            Some(_) => positional.push(arg.to_string_lossy().into_owned()),
            None => return Err(format!("non-UTF-8 argument {}", arg.to_string_lossy())),
        }
    }
    let Some(command) = positional.first().cloned() else { return Err("give pins, install or hermetic".into()) };
    let positional = &positional[1..];
    let command = match command.as_str() {
        "pins" if positional.is_empty() && java.is_none() => CiCommand::Pins,
        "install" if positional.len() == 1 && java.is_none() => CiCommand::Install { root: PathBuf::from(&positional[0]) },
        "hermetic" if positional.len() <= 1 => CiCommand::Hermetic { root: positional.first().map(PathBuf::from), java },
        "pins" => return Err("pins takes no positional arguments".into()),
        "install" => return Err("install takes exactly one root and no --java".into()),
        "hermetic" => return Err("hermetic takes at most one root".into()),
        _ => return Err(format!("unknown command {command}")),
    };
    let exe = match std::path::absolute(&exe) {
        Ok(absolute) => absolute,
        Err(_) => exe,
    };
    Ok(Options { exe, command })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_release_pins_from_the_rust_source() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf();
        let found = pins(&root).unwrap();
        assert!(found.release.ends_with("-hydra.8"));
        assert_eq!(found.engine.sha256.len(), 64);
        assert_eq!(found.client.sha256.len(), 64);
        assert!(found.engine.url.contains(&found.release));
        assert!(found.engine.size > found.client.size);
    }
}
