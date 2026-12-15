//! The MSVC fixture builders and runners, ported from `tests/fixtures/build_fixtures.py`,
//! `tests/fixtures/trace_fixtures.py`, and the FNV-1a hash of `tests/fixtures/gen_fnv_names.py`.
//!
//! Windows-only in practice: `vcvars` looks up the build tools with vswhere and every compile runs
//! through `cmd /c`; on hosts without MSVC [`msvc_available`] is false and the suites skip, exactly
//! as the Python originals do.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use regex::Regex;
use serde_json::Value;
use sha2::Digest;

use crate::workdir::repository;

/// `(output, source, extra cl flags)` of the classic fixtures (`build_fixtures.BUILDS`).
pub const BUILDS: [(&str, &str, &[&str]); 5] = [
    ("flow_fixture.exe", "flow_fixture.c", &[]),
    ("vcall_fixture.exe", "vcall_fixture.cpp", &["/EHsc", "/GR"]),
    ("diff1.exe", "diff_fixture.c", &[]),
    ("diff2.exe", "diff_fixture.c", &["/DV2"]),
    ("runtime_fixture.exe", "runtime_fixture.c", &[]),
];

/// The semantic-trace fixtures (`build_fixtures.TRACE_BUILDS`); a *.dll output is built with /LD.
pub const TRACE_BUILDS: [(&str, &str, &[&str]); 16] = [
    ("trace_app.exe", "trace_app.c", &[]),
    ("trace_plugin_1.dll", "trace_plugin.c", &["/DPLUGIN_ID=1"]),
    ("trace_plugin_2.dll", "trace_plugin.c", &["/DPLUGIN_ID=2"]),
    ("interleave.exe", "interleave.c", &[]),
    ("interleave_mod.dll", "interleave_mod.c", &[]),
    ("layouts.exe", "layouts.c", &[]),
    ("frameloop.exe", "frameloop.c", &[]),
    ("veh_freeze.exe", "veh_freeze.c", &[]),
    ("replica_a.exe", "replica_a.c", &[]),
    ("replica_b.exe", "replica_b.c", &[]),
    ("fnv_names.exe", "fnv_names.c", &[]),
    ("minivm.exe", "minivm.c", &[]),
    ("persist.exe", "persist.c", &[]),
    ("deadlock.exe", "deadlock.c", &[]),
    ("ioctl_client.exe", "ioctl_client.c", &[]),
    ("field_writers.exe", "field_writers.c", &[]),
];

/// Fixture name (the expected/<name>.json file) -> the outputs it needs (`build_fixtures.TRACE_GROUPS`).
pub fn trace_groups(name: &str) -> &'static [&'static str] {
    match name {
        "trace_app" => &["trace_app.exe", "trace_plugin_1.dll", "trace_plugin_2.dll"],
        "interleave" => &["interleave.exe", "interleave_mod.dll"],
        "layouts" => &["layouts.exe"],
        "frameloop" => &["frameloop.exe"],
        "veh_freeze" => &["veh_freeze.exe"],
        "replica" => &["replica_a.exe", "replica_b.exe"],
        "fnv_names" => &["fnv_names.exe"],
        "minivm" => &["minivm.exe"],
        "persist" => &["persist.exe"],
        "deadlock" => &["deadlock.exe"],
        "ioctl_client" => &["ioctl_client.exe"],
        "field_writers" => &["field_writers.exe"],
        "vcall_fixture" => &["vcall_fixture.exe"],
        "diff_fixture" => &["diff1.exe", "diff2.exe"],
        _ => &[],
    }
}

/// `(arch, host)` pairs (`build_fixtures.ARCHES`).
pub const ARCHES: [(&str, &str); 2] = [("x64", "x64"), ("x86", "x86")];

/// The fixtures folder of the checkout (`tests/fixtures`).
pub fn fixtures_dir() -> PathBuf {
    repository().join("tests").join("fixtures")
}

/// `build_fixtures.vcvars`: the vcvarsall.bat of the latest VS with the x86/x64 C++ tools.
pub fn vcvars() -> Result<PathBuf, String> {
    let vswhere = Path::new("C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe");
    let output = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("vswhere exit {}", output.status));
    }
    let found = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if found.is_empty() {
        return Err("no MSVC build tools found (vswhere)".to_string());
    }
    Ok(Path::new(&found).join("VC").join("Auxiliary").join("Build").join("vcvarsall.bat"))
}

/// True when vswhere finds the x86/x64 C++ tools (`build_fixtures.msvc_available`).
pub fn msvc_available() -> bool {
    vcvars().is_ok()
}

fn symbol_regex() -> Regex {
    Regex::new(r"(?i)^\s*\d{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16})\s+(f\s)?").expect("SYMBOL")
}

/// `build_fixtures.symbols`: fx_/df_/rustic_ function and g_ data VAs from a linker map
/// (C names carry a leading underscore on x86). Values are Python `"0x%x"` lowercase hex strings.
pub fn symbols(map_path: &Path) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let re = symbol_regex();
    let stdcall = Regex::new(r"@\d+$").expect("stdcall");
    let mangled_data = Regex::new(r"^\?(g_\w+)@@3.*$").expect("mangled");
    let cpp_vftable = Regex::new(r"^\?\?_7(\w+)@@6B@$").expect("cpp");
    let method_re = Regex::new(r"^\?(\w+)@(\w+)@@U.*$").expect("method");
    let direct_re = Regex::new(r"^\?(\w+)@(\w+)@@Q.*$").expect("direct");
    let text = String::from_utf8_lossy(&std::fs::read(map_path).unwrap_or_default()).into_owned();
    let mut functions = BTreeMap::new();
    let mut data = BTreeMap::new();
    for line in text.lines() {
        let Some(caps) = re.captures(line) else { continue };
        let raw = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let mut name = raw.trim_start_matches('_').to_string();
        if name.starts_with("fx_") || name.starts_with("df_") || name.starts_with("rustic_") {
            name = stdcall.replace(&name, "").to_string();
        }
        let va = u64::from_str_radix(caps.get(2).map(|m| m.as_str()).unwrap_or("0"), 16).unwrap_or(0);
        let hex = format!("{va:#x}");
        let is_code = caps.get(3).is_some();
        if is_code && (name.starts_with("fx_") || name.starts_with("df_") || name.starts_with("rustic_")) {
            functions.insert(name.clone(), hex.clone());
        } else if !is_code && name.starts_with("g_") {
            data.insert(name.clone(), hex.clone());
        }
        if let Some(m) = mangled_data.captures(raw)
            && !is_code
        {
            data.insert(m[1].to_string(), hex.clone());
        }
        if let Some(m) = cpp_vftable.captures(raw) {
            data.insert(format!("{}::vftable", &m[1]), hex.clone());
        } else if let Some(m) = method_re.captures(raw) {
            if is_code {
                functions.insert(format!("{}::{}", &m[2], &m[1]), hex.clone());
            }
        } else if let Some(m) = direct_re.captures(raw)
            && is_code
        {
            functions.insert(format!("{}::{}!direct", &m[2], &m[1]), hex.clone());
        }
    }
    (functions, data)
}

/// `build_fixtures.compile_line`: the exact cl invocation of one output.
pub fn compile_line(exe: &str, source: &str, extra: &[&str], target: &Path) -> String {
    let mut flags: Vec<&str> = Vec::new();
    if exe.ends_with(".dll") {
        flags.push("/LD");
    }
    flags.extend_from_slice(extra);
    let stem = exe.rsplit_once('.').map(|(s, _)| s).unwrap_or(exe);
    format!(
        "cl /nologo /Brepro /O2 /GS- /MT {} \"{}\" /Fe:\"{}\" /Fo:\"{}\\{}.obj\" /link /Brepro /INCREMENTAL:NO /MAP:\"{}\" /DEBUG:NONE",
        flags.join(" "),
        fixtures_dir().join(source).display(),
        target.join(exe).display(),
        target.display(),
        stem,
        target.join(format!("{stem}.map")).display(),
    )
}

fn sha256_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    let digest = sha2::Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `build_fixtures.build`: one vcvars call and one batch file per architecture; the first failing
/// compile stops the batch and is reported. Returns the manifest (`arch/exe` -> entry).
///
/// Panics with Python's SystemExit message when a build fails, as the Python original exits.
pub fn build(root: &Path, builds: &[(&str, &str, &[&str])], arches: &[(&str, &str)]) -> BTreeMap<String, Value> {
    let script = vcvars().unwrap_or_else(|e| panic!("{e}"));
    let mut manifest = BTreeMap::new();
    for (arch, host) in arches {
        let target = root.join(arch);
        std::fs::create_dir_all(&target).expect("target dir");
        let mut lines =
            vec!["@echo off".to_string(), format!("call \"{}\" {} >nul", script.display(), host), "if errorlevel 1 exit /b 90".to_string()];
        for (exe, source, extra) in builds {
            lines.push(format!("echo BUILD {exe}"));
            lines.push(compile_line(exe, source, extra, &target));
            lines.push("if errorlevel 1 exit /b 91".to_string());
        }
        // Python's write_text translates each \n to \r\n on Windows, so the "\r\n".join'ed batch
        // lands on disk with doubled carriage returns; cmd.exe accepts that and so the exact bytes
        // are reproduced here rather than the conventionally correct single \r\n.
        let joined = lines.join("\r\n") + "\r\n";
        let batch_text = joined.replace('\n', "\r\n");
        let names_key: String = builds.iter().map(|row| row.0).collect::<Vec<_>>().join(",");
        let mut digest = sha2::Sha256::digest(names_key.as_bytes());
        let mut hash64 = 0u64;
        for chunk in digest.iter_mut().take(8) {
            hash64 = (hash64 << 8) | u64::from(*chunk);
        }
        let batch = target.join(format!("build_{}.bat", hash64 % 1_000_000));
        std::fs::write(&batch, batch_text).expect("batch write");
        let result = Command::new("cmd")
            .args(["/c", &batch.to_string_lossy()])
            .current_dir(&target)
            .stdin(Stdio::null())
            .output()
            .expect("cmd spawn");
        let _ = std::fs::remove_file(&batch);
        if !result.status.success() {
            let out = String::from_utf8_lossy(&result.stdout);
            let err = String::from_utf8_lossy(&result.stderr);
            let tail = |s: &str| s.chars().rev().take(3000).collect::<String>().chars().rev().collect::<String>();
            println!("{} {}", tail(&out), tail(&err));
            panic!("build for {} failed (exit {})", arch, result.status.code().unwrap_or(-1));
        }
        for (exe, _source, _extra) in builds {
            let path = target.join(exe);
            let stem = exe.rsplit_once('.').map(|(s, _)| s).unwrap_or(exe);
            let (functions, data) = symbols(&target.join(format!("{stem}.map")));
            let image_base = if *arch == "x64" { 0x140000000u64 } else { 0x400000u64 };
            println!("{} {} {} functions in the map", arch, exe, functions.len());
            manifest.insert(
                format!("{arch}/{exe}"),
                serde_json::json!({
                    "path": path.display().to_string(),
                    "sha256": sha256_hex(&path),
                    "image_base": format!("{image_base:#x}"),
                    "functions": functions,
                    "globals": data,
                }),
            );
        }
    }
    manifest
}

/// `trace_fixtures.load_expected`.
pub fn load_expected(name: &str) -> Value {
    let path = fixtures_dir().join("expected").join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("expected file")).expect("expected json")
}

/// `trace_fixtures.runs_of`.
pub fn runs_of(expected: &Value) -> Vec<Value> {
    // Python `expected.get("runs") or expected.get("sequence") or []`: an empty list is falsy and falls through.
    let truthy_array = |key: &str| expected.get(key).and_then(Value::as_array).filter(|a| !a.is_empty());
    truthy_array("runs").or_else(|| truthy_array("sequence")).cloned().unwrap_or_default()
}

/// One architecture of a built group (`trace_fixtures.build_group` values).
pub struct BuiltArch {
    pub dir: PathBuf,
    pub manifest: BTreeMap<String, Value>,
}

/// `trace_fixtures.build_group`: build the outputs of one fixture group for the given architectures.
pub fn build_group(name: &str, out_dir: &Path, arches: &[&str]) -> BTreeMap<String, BuiltArch> {
    let wanted_outputs = trace_groups(name);
    let mut rows: Vec<(&str, &str, &[&str])> = Vec::new();
    for row in TRACE_BUILDS.iter().chain(BUILDS.iter()) {
        if wanted_outputs.contains(&row.0) {
            rows.push((row.0, row.1, row.2));
        }
    }
    let wanted: Vec<(&str, &str)> = ARCHES.into_iter().filter(|(a, _)| arches.contains(a)).collect();
    let manifest = build(out_dir, &rows, &wanted);
    let mut out = BTreeMap::new();
    for (arch, _host) in &wanted {
        let mut per_exe = BTreeMap::new();
        for (key, entry) in &manifest {
            if let Some((a, exe)) = key.split_once('/')
                && a == *arch
            {
                per_exe.insert(exe.to_string(), entry.clone());
            }
        }
        out.insert(arch.to_string(), BuiltArch { dir: out_dir.join(arch), manifest: per_exe });
    }
    out
}

/// `trace_fixtures.functions_of`: (function names, data names) over every output of one architecture.
pub fn functions_of(built_arch: &BuiltArch) -> (std::collections::BTreeSet<String>, std::collections::BTreeSet<String>) {
    let mut functions = std::collections::BTreeSet::new();
    let mut data = std::collections::BTreeSet::new();
    for entry in built_arch.manifest.values() {
        if let Some(f) = entry.get("functions").and_then(Value::as_object) {
            functions.extend(f.keys().cloned());
        }
        if let Some(g) = entry.get("globals").and_then(Value::as_object) {
            data.extend(g.keys().cloned());
        }
    }
    (functions, data)
}

/// `trace_fixtures.substitute`.
pub fn substitute(argument: &str, work: &Path, tag: &str) -> String {
    argument.replace("{work}", &work.display().to_string()).replace("{tag}", tag)
}

fn fullmatch(pattern: &str, line: &str) -> bool {
    Regex::new(&format!("^(?:{pattern})$")).ok().is_some_and(|re| re.is_match(line))
}

fn repr(value: &str) -> String {
    if value.contains('\'') && !value.contains('"') {
        format!("\"{value}\"")
    } else {
        format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

/// `trace_fixtures.match_lines`: plain entries are exact, "<regex>..." entries are regular
/// expressions that must match the whole line, "<optional>..." entries may be absent.
pub fn match_lines(actual: &[String], wanted: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut position = 0usize;
    for entry in wanted {
        let optional = entry.starts_with("<optional>");
        let pattern = if optional { entry.strip_prefix("<optional>") } else { entry.strip_prefix("<regex>") };
        let line = actual.get(position);
        let ok = line.is_some_and(|l| match pattern {
            Some(p) => fullmatch(p, l),
            None => l == entry,
        });
        if ok {
            position += 1;
        } else if !optional {
            problems.push(format!("line {}: expected {}, got {}", position, repr(entry), line.map_or("None".to_string(), |l| repr(l))));
            position += 1;
        }
    }
    if position < actual.len() {
        let extra: Vec<String> = actual[position..(position + 3).min(actual.len())].iter().map(|l| repr(l)).collect();
        problems.push(format!("unexpected extra lines: [{}]", extra.join(", ")));
    }
    problems
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `trace_fixtures.check_files`.
pub fn check_files(files: &serde_json::Map<String, Value>, work: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, spec) in files {
        let path = work.join(name);
        if !path.exists() {
            problems.push(format!("missing file {name}"));
            continue;
        }
        let content = std::fs::read(&path).unwrap_or_default();
        if let Some(text) = spec.get("text").and_then(Value::as_str)
            && String::from_utf8_lossy(&content) != text
        {
            let got: String = content.iter().take(60).map(|b| *b as char).collect();
            let want: String = text.chars().take(60).collect();
            problems.push(format!("{name}: {} != {}", repr(&got), repr(&want)));
        }
        if let Some(hex) = spec.get("hex").and_then(Value::as_str)
            && hex_lower(&content) != hex
        {
            problems.push(format!("{name}: bytes differ from the expected {}", hex.len() / 2));
        }
        if let Some(prefix) = spec.get("prefix_hex").and_then(Value::as_str)
            && !hex_lower(&content).starts_with(prefix)
        {
            problems.push(format!("{name}: does not start with {prefix}"));
        }
    }
    problems
}

struct ChildGuard(std::process::Child);

impl ChildGuard {
    fn kill_and_wait(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn piped(program: &Path, args: &[String], cwd: &Path) -> std::process::Child {
    Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {}: {e}", program.display()))
}

/// Wait for a child with a timeout, killing it Python-`subprocess.run` style when it runs out.
/// Returns (stdout, stderr, exit code) or None when it timed out (the child is then dead).
fn run_with_timeout(child: &mut std::process::Child, timeout_s: f64) -> Option<(String, String, i32)> {
    use wait_timeout::ChildExt;
    let deadline = Duration::from_secs_f64(timeout_s);
    match child.wait_timeout(deadline) {
        Ok(Some(status)) => {
            let mut out = String::new();
            let mut err = String::new();
            if let Some(mut pipe) = child.stdout.take() {
                use std::io::Read;
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                out = String::from_utf8_lossy(&buf).into_owned();
            }
            if let Some(mut pipe) = child.stderr.take() {
                use std::io::Read;
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                err = String::from_utf8_lossy(&buf).into_owned();
            }
            Some((out, err, status.code().unwrap_or(-1)))
        }
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
        Err(_) => None,
    }
}

/// `trace_fixtures.execute`: run one entry of an expected file; empty list when it matched.
/// The companion of a run (the owner of the replica pair) is started first and checked too.
pub fn execute(run: &Value, exe_dir: &Path, work: &Path, tag: Option<&str>) -> Vec<String> {
    let tag_storage;
    let tag = match tag {
        Some(t) => t,
        None => {
            tag_storage = uuid::Uuid::new_v4().simple().to_string();
            &tag_storage[..8]
        }
    };
    std::fs::create_dir_all(work).expect("work dir");
    let mut problems: Vec<String> = Vec::new();
    let label = run["id"].as_str().unwrap_or_default();
    let max_seconds = run["max_seconds"].as_f64().unwrap_or(30.0);
    let mut companion = if let Some(spec) = run.get("companion").filter(|c| c.is_object()) {
        let program = exe_dir.join(spec["program"].as_str().unwrap_or_default());
        let args: Vec<String> =
            spec["args"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|a| substitute(a, work, tag)).collect();
        Some(ChildGuard(piped(&program, &args, work)))
    } else {
        None
    };
    let program = exe_dir.join(run["program"].as_str().unwrap_or_default());
    let args: Vec<String> =
        run["args"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|a| substitute(a, work, tag)).collect();
    let mut main_child = piped(&program, &args, work);
    let Some((stdout, stderr, code)) = run_with_timeout(&mut main_child, max_seconds) else {
        if let Some(c) = companion.as_mut() {
            c.kill_and_wait();
        }
        return vec![format!("{label} timed out after {}s", run["max_seconds"].as_i64().unwrap_or(max_seconds as i64))];
    };
    let want_code = run["exit_code"].as_i64().unwrap_or(0) as i32;
    if code != want_code {
        let tail: String = stderr.chars().rev().take(200).collect::<String>().chars().rev().collect();
        problems.push(format!("{label}: exit code {code}, expected {want_code} (stderr {})", repr(&tail)));
    }
    let lines: Vec<String> = stdout.lines().map(str::to_string).collect();
    let wanted: Vec<String> = run["stdout_lines"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    for p in match_lines(&lines, &wanted) {
        problems.push(format!("{label}: {p}"));
    }
    if let Some(files) = run.get("files").and_then(Value::as_object) {
        for p in check_files(files, work) {
            problems.push(format!("{label}: {p}"));
        }
    }
    if let Some(regexes) = run.get("state_file_regex").and_then(Value::as_object) {
        for (name, pattern) in regexes {
            let path = work.join(name);
            let text = if path.exists() { std::fs::read_to_string(&path).unwrap_or_default().trim().to_string() } else { String::new() };
            if let Some(pat) = pattern.as_str()
                && !fullmatch(pat, &text)
            {
                problems.push(format!("{label}: {name} is {}, expected /{pat}/", repr(&text)));
            }
        }
    }
    if let Some(c) = companion.as_mut() {
        let spec = &run["companion"];
        match run_with_timeout(&mut c.0, max_seconds) {
            None => {
                problems.push(format!("{label}: companion timed out"));
                return problems;
            }
            Some((out, err, code)) => {
                let want = spec["exit_code"].as_i64().unwrap_or(0) as i32;
                if code != want {
                    let tail: String = err.chars().rev().take(200).collect::<String>().chars().rev().collect();
                    problems.push(format!("{label}: companion exit code {code} (stderr {})", repr(&tail)));
                }
                let lines: Vec<String> = out.lines().map(str::to_string).collect();
                let wanted: Vec<String> =
                    spec["stdout_lines"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
                for p in match_lines(&lines, &wanted) {
                    problems.push(format!("{label} companion: {p}"));
                }
            }
        }
    }
    problems
}

/// `trace_fixtures.read_jsonl`.
pub fn read_jsonl(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

/// `gen_fnv_names.fnv1a64`.
pub fn fnv1a64(text: &str) -> u64 {
    let mut value: u64 = 14695981039346656037;
    for byte in text.bytes() {
        value = (value ^ u64::from(byte)).wrapping_mul(1099511628211);
    }
    value
}

/// Write a piped child's stdin error helper for callers that report spawn failures.
pub fn report_spawn(program: &Path) -> impl Fn(std::io::Error) + '_ {
    move |e| {
        let _ = writeln!(std::io::stderr(), "spawn {}: {e}", program.display());
    }
}
