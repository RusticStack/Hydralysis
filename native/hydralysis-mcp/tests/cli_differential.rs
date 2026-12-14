//! The parser-refusal slice of `tests/test_cli_differential.py`, ported byte-identically:
//! the same command lines to `hydralysis.exe`, exit code/stdout/stderr compared against
//! Python's frozen recorded answers with the documented normalisation and rewrites.

use hy_test_harness::pyjson::py_dumps;
use serde_json::json;
use std::path::PathBuf;

/// What `tests/recordings.py` sets into the process environment at import when the run has none:
/// the recordings were made with a stock-Ghidra variable set and `backend inspect` answers list it
/// as ignored, so a replay must see what they saw. Mutates this test process exactly as the import
/// did, so `Workspace::environment` inherits it wherever it builds. Lives here rather than in the
/// harness crate because the no-stock-Ghidra source guard scans every rust crate's src for the name.
fn witness_process_environment() {
    if std::env::var_os("GHIDRA_INSTALL_DIR").is_none_or(|value| value.is_empty()) {
        std::env::set_var(
            "GHIDRA_INSTALL_DIR",
            r"C:\stock-ghidra-the-recordings-saw-set",
        );
    }
}
use hy_test_harness::clidriver::{native_cli, without_mode, Answer};
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::workspace::Workspace;

fn rows() -> Vec<Vec<String>> {
    let argv: Vec<Vec<&str>> = vec![
        vec!["-h"],
        vec!["--help"],
        vec!["--he"],
        vec!["-hx"],
        vec!["--foo"],
        vec!["bogus"],
        vec!["fingerprnt"],
        vec!["FINGERPRINT"],
        vec!["--", "tools"],
        vec!["--"],
        vec!["-"],
        vec![""],
        vec!["-x", "tools"],
        vec!["tools", "--foo"],
        vec!["--foo", "tools", "--bar"],
        vec!["tools", "extra"],
        vec!["mode", "x"],
        vec!["mcp", "x"],
        vec!["-5"],
        vec!["-5", "tools"],
        vec!["a b"],
        vec!["-a b"],
        vec!["fingerprint", "-h"],
        vec!["fingerprint", "--help"],
        vec!["fingerprint", "--bogus"],
        vec!["fingerprint", "--bogus=1", "-h"],
        vec!["sections", "-h"],
        vec!["sections", "--help"],
        vec!["sections", "--bogus"],
        vec!["sections", "--bogus=1", "-h"],
        vec!["imports", "-h"],
        vec!["imports", "--help"],
        vec!["imports", "--bogus"],
        vec!["imports", "--bogus=1", "-h"],
        vec!["exports", "-h"],
        vec!["exports", "--help"],
        vec!["exports", "--bogus"],
        vec!["exports", "--bogus=1", "-h"],
        vec!["disasm", "-h"],
        vec!["disasm", "--help"],
        vec!["disasm", "--bogus"],
        vec!["disasm", "--bogus=1", "-h"],
        vec!["inspect", "-h"],
        vec!["inspect", "--help"],
        vec!["inspect", "--bogus"],
        vec!["inspect", "--bogus=1", "-h"],
        vec!["xrefs", "-h"],
        vec!["xrefs", "--help"],
        vec!["xrefs", "--bogus"],
        vec!["xrefs", "--bogus=1", "-h"],
        vec!["callers", "-h"],
        vec!["callers", "--help"],
        vec!["callers", "--bogus"],
        vec!["callers", "--bogus=1", "-h"],
        vec!["callees", "-h"],
        vec!["callees", "--help"],
        vec!["callees", "--bogus"],
        vec!["callees", "--bogus=1", "-h"],
        vec!["function", "-h"],
        vec!["function", "--help"],
        vec!["function", "--bogus"],
        vec!["function", "--bogus=1", "-h"],
        vec!["bytes", "-h"],
        vec!["bytes", "--help"],
        vec!["bytes", "--bogus"],
        vec!["bytes", "--bogus=1", "-h"],
        vec!["strings", "-h"],
        vec!["strings", "--help"],
        vec!["strings", "--bogus"],
        vec!["strings", "--bogus=1", "-h"],
        vec!["sigscan", "-h"],
        vec!["sigscan", "--help"],
        vec!["sigscan", "--bogus"],
        vec!["sigscan", "--bogus=1", "-h"],
        vec!["prologue", "-h"],
        vec!["prologue", "--help"],
        vec!["prologue", "--bogus"],
        vec!["prologue", "--bogus=1", "-h"],
        vec!["evidence-add", "-h"],
        vec!["evidence-add", "--help"],
        vec!["evidence-add", "--bogus"],
        vec!["evidence-add", "--bogus=1", "-h"],
        vec!["evidence-list", "-h"],
        vec!["evidence-list", "--help"],
        vec!["evidence-list", "--bogus"],
        vec!["evidence-list", "--bogus=1", "-h"],
        vec!["ghidra-run", "-h"],
        vec!["ghidra-run", "--help"],
        vec!["ghidra-run", "--bogus"],
        vec!["ghidra-run", "--bogus=1", "-h"],
        vec!["ghidra-scripts", "-h"],
        vec!["ghidra-scripts", "--help"],
        vec!["ghidra-scripts", "--bogus"],
        vec!["ghidra-scripts", "--bogus=1", "-h"],
        vec!["ghidra-query", "-h"],
        vec!["ghidra-query", "--help"],
        vec!["ghidra-query", "--bogus"],
        vec!["ghidra-query", "--bogus=1", "-h"],
        vec!["backend", "-h"],
        vec!["backend", "--help"],
        vec!["backend", "--bogus"],
        vec!["backend", "--bogus=1", "-h"],
        vec!["prepare", "-h"],
        vec!["prepare", "--help"],
        vec!["prepare", "--bogus"],
        vec!["prepare", "--bogus=1", "-h"],
        vec!["job", "-h"],
        vec!["job", "--help"],
        vec!["job", "--bogus"],
        vec!["job", "--bogus=1", "-h"],
        vec!["runtime", "-h"],
        vec!["runtime", "--help"],
        vec!["runtime", "--bogus"],
        vec!["runtime", "--bogus=1", "-h"],
        vec!["ghidra-jobs", "-h"],
        vec!["ghidra-jobs", "--help"],
        vec!["ghidra-jobs", "--bogus"],
        vec!["ghidra-jobs", "--bogus=1", "-h"],
        vec!["tools", "-h"],
        vec!["tools", "--help"],
        vec!["tools", "--bogus"],
        vec!["tools", "--bogus=1", "-h"],
        vec!["mcp", "-h"],
        vec!["mcp", "--help"],
        vec!["mcp", "--bogus"],
        vec!["mcp", "--bogus=1", "-h"],
        vec!["mode", "-h"],
        vec!["mode", "--help"],
        vec!["mode", "--bogus"],
        vec!["mode", "--bogus=1", "-h"],
        vec!["call", "-h"],
        vec!["call", "--help"],
        vec!["call", "--bogus"],
        vec!["call", "--bogus=1", "-h"],
        vec!["fingerprint"],
        vec!["fingerprint", "--exe"],
        vec!["fingerprint", "--exe", "--limit"],
        vec!["fingerprint", "--ex", "nope.exe"],
        vec!["fingerprint", "--e", "nope.exe"],
        vec!["fingerprint", "--exe=nope.exe"],
        vec!["fingerprint", "--exe=nope.exe", "--limit=x"],
        vec!["fingerprint", "--exe", "a", "--limit", "1.5"],
        vec!["fingerprint", "--exe", "a", "--detail", "x"],
        vec!["fingerprint", "--exe", "a", "--detail", "header2"],
        vec!["fingerprint", "--exe", "a", "--d", "sections"],
        vec!["fingerprint", "--exe", "a", "extra"],
        vec!["disasm"],
        vec!["disasm", "--exe", "a"],
        vec!["disasm", "rva:0"],
        vec!["disasm", "--exe", "a", "b", "c"],
        vec!["disasm", "--exe", "a", "--count", "x", "b"],
        vec!["xrefs", "--c=1"],
        vec!["bytes", "--exe", "a", "b", "--s", "x"],
        vec![
            "callers",
            "--exe",
            "a",
            "b",
            "--limit",
            "99999999999999999999999999",
        ],
        vec!["strings", "--exe", "a"],
        vec!["strings", "--exe", "a", "--", "-x"],
        vec!["strings", "--exe", "a", "--min-length", "z", "p"],
        vec!["strings", "--exe", "a", "--m", "1", "p"],
        vec!["prologue", "--exe", "a"],
        vec!["prologue", "--exe", "a", "rva:0"],
        vec!["prologue", "--exe", "a", "--offset-kind", "x"],
        vec!["evidence-add"],
        vec!["evidence-add", "--target", "t"],
        vec![
            "evidence-add",
            "--target",
            "t",
            "--build",
            "b",
            "--kind",
            "k",
            "--name",
            "n",
            "--note",
            "x",
            "--source",
            "s",
            "--supersedes",
            "a",
        ],
        vec!["evidence-list", "--include-superseded=1"],
        vec!["evidence-list", "--limit", "x"],
        vec!["evidence-list", "--i=1"],
        vec!["ghidra-run"],
        vec!["ghidra-run", "--target", "t"],
        vec!["ghidra-run", "S"],
        vec!["ghidra-run", "--target", "t", "--timeout", "x", "S"],
        vec!["ghidra-query"],
        vec!["ghidra-query", "--target", "t", "--action", "x"],
        vec!["ghidra-query", "--target", "t", "--action", "decompil"],
        vec!["ghidra-query", "--target", "t", "--max-characters", "x"],
        vec!["ghidra-query", "--target", "t", "--max", "1"],
        vec!["ghidra-query", "--target", "t", "--options", "{"],
        vec!["ghidra-query", "--target", "t", "--options", "[]"],
        vec![
            "ghidra-query",
            "--target",
            "t",
            "--options",
            "{}",
            "--options-file",
            "x",
        ],
        vec![
            "ghidra-query",
            "--target",
            "t",
            "--options-file",
            "x",
            "--options",
            "{}",
        ],
        vec!["ghidra-query", "a", "b", "--target", "t"],
        vec!["backend", "repair"],
        vec!["backend", "--action", "repair"],
        vec!["backend", "doctor", "--action", "x"],
        vec!["backend", "--component", "x"],
        vec!["backend", "--options", "[1]"],
        vec!["backend", "--options", "nope"],
        vec!["backend", "--options", "{\"a\":}"],
        vec!["backend", "--options", "{\"a\": 1,}"],
        vec!["backend", "--options", "1"],
        vec!["backend", "--o", "{}"],
        vec!["backend", "--options=", "x"],
        vec!["prepare", "--timeout", "x"],
        vec!["prepare", "--plan=1"],
        vec!["prepare", "--p", "x"],
        vec!["job", "a", "b"],
        vec!["job", "--action", "x"],
        vec!["job", "--limit", "x"],
        vec!["runtime"],
        vec!["runtime", "a", "--options", "1"],
        vec!["runtime", "a", "b"],
        vec!["call"],
        vec!["call", "x"],
        vec!["call", "fingerprnt"],
        vec!["call", "fingerprint", "--args", "{"],
        vec!["call", "fingerprint", "--args", "[]"],
        vec!["call", "fingerprint", "--args", "{}", "--args-file", "x"],
    ];
    argv.into_iter()
        .map(|row| row.into_iter().map(String::from).collect())
        .collect()
}

fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

fn as_bytes(value: &RecordedValue) -> Vec<u8> {
    value.as_bytes().unwrap_or_default().to_vec()
}

fn reference_answer(row: &RecordedValue) -> Answer {
    let tuple = row.as_tuple().expect("a reply is a tuple");
    let code = tuple[0].as_i64().expect("exit code") as i32;
    (code, as_bytes(&tuple[1]), as_bytes(&tuple[2]))
}

fn refused_as_unknown(got: &Answer, context: &str) -> Result<(), String> {
    if (got.0, got.1.as_slice()) != (2, b"".as_slice()) {
        return Err(format!(
            "{context}: expected exit 2 with empty stdout, got code {} stdout {} bytes",
            got.0,
            got.1.len()
        ));
    }
    let err = String::from_utf8_lossy(&got.2);
    if !err.contains("hydralysis: error: argument command: invalid choice: 'mode'") {
        return Err(format!(
            "{context}: stderr does not refuse mode as an unknown command"
        ));
    }
    if err.contains("'mode', ") {
        return Err(format!("{context}: stderr still enumerates mode"));
    }
    Ok(())
}

#[test]
fn parser_refusals_and_help_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let folder = std::env::temp_dir().join(format!("hydralysis-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let workspace = Workspace::new(folder.join("w"));
    let mut recording = Recording::new(
        "test_cli_differential",
        "CommandLine.test_parser_refusals_and_help",
    )
    .expect("recording");
    recording
        .relocate("FOLDER", folder.to_string_lossy().into_owned())
        .expect("relocate");
    let reference = recording.reference("replies", false).expect("replies");
    let reference = reference.as_list().expect("replies is a list");
    let cases = rows();
    assert_eq!(
        reference.len(),
        cases.len(),
        "the recording and the case list must hold the same count"
    );
    workspace.rebuild();
    let mut mismatches = Vec::new();
    for (argv, want) in cases.iter().zip(reference.iter()) {
        let got = native_cli(&binary(), &workspace, argv, &[]);
        if argv.first().map(String::as_str) == Some("mode") {
            if let Err(error) = refused_as_unknown(&got, &format!("{argv:?}")) {
                mismatches.push(error);
            }
            continue;
        }
        let want = without_mode(&reference_answer(want));
        if want != got {
            mismatches.push(format!(
                "{argv:?}\n  python: code {} out {} bytes err {} bytes\n  native: code {} out {} bytes err {} bytes",
                want.0, want.1.len(), want.2.len(), got.0, got.1.len(), got.2.len(),
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&folder);
    assert!(
        mismatches.is_empty(),
        "{} of {} differ\n{}",
        mismatches.len(),
        cases.len(),
        mismatches[..mismatches.len().min(5)].join("\n")
    );
}

fn compare_rows(
    workspace: &Workspace,
    folder: &std::path::Path,
    case: &str,
    cases: &[Vec<String>],
) {
    let mut recording = Recording::new("test_cli_differential", case).expect("recording");
    recording
        .relocate("FOLDER", folder.to_string_lossy().into_owned())
        .expect("relocate");
    let reference = recording.reference("replies", false).expect("replies");
    let reference = reference.as_list().expect("replies is a list");
    assert_eq!(
        reference.len(),
        cases.len(),
        "the recording and the case list must hold the same count"
    );
    let mut mismatches = Vec::new();
    for (argv, want) in cases.iter().zip(reference.iter()) {
        let got = native_cli(&binary(), workspace, argv, &[]);
        let want = without_mode(&reference_answer(want));
        if want != got {
            mismatches.push(format!(
                "{argv:?}\n  python: code {} out {} bytes err {} bytes\n  native: code {} out {} bytes err {} bytes\n  python stdout: {}\n  native stdout: {}\n  python stderr: {}\n  native stderr: {}",
                want.0,
                want.1.len(),
                want.2.len(),
                got.0,
                got.1.len(),
                got.2.len(),
                String::from_utf8_lossy(&want.1),
                String::from_utf8_lossy(&got.1),
                String::from_utf8_lossy(&want.2),
                String::from_utf8_lossy(&got.2),
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} differ\n{}",
        mismatches.len(),
        cases.len(),
        mismatches[..mismatches.len().min(5)].join("\n")
    );
}

fn fresh_folder(tag: &str) -> (PathBuf, Workspace) {
    let folder = std::env::temp_dir().join(format!("hydralysis-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let workspace = Workspace::new(folder.join("w"));
    (folder, workspace)
}

#[test]
fn commands_the_host_answers_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let (folder, workspace) = fresh_folder("host");
    workspace.rebuild();
    let rows = Commands::new(workspace.root.clone()).native_rows();
    compare_rows(
        &workspace,
        &folder,
        "CommandLine.test_commands_the_host_answers",
        &rows,
    );
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn the_same_commands_with_no_python_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let (folder, workspace) = fresh_folder("nopy");
    workspace.rebuild();
    let rows = Commands::new(workspace.root.clone()).native_rows();
    compare_rows(
        &workspace,
        &folder,
        "CommandLine.test_the_same_commands_with_no_python",
        &rows,
    );
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn the_former_worker_commands_with_no_python_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let (folder, workspace) = fresh_folder("corners");
    workspace.rebuild();
    let rows = Commands::new(workspace.root.clone()).corners();
    compare_rows(
        &workspace,
        &folder,
        "CommandLine.test_the_former_worker_commands_with_no_python",
        &rows,
    );
    let _ = std::fs::remove_dir_all(&folder);
}

/// `ROWS` on the executable, in order, in a fresh folder at `root` — the ExtraCommands driver.
fn side(root: &std::path::Path, rows: &[Vec<String>]) -> Vec<Answer> {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(root.join("home")).unwrap();
    let mut env: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os()
            .filter(|(key, _)| {
                let key = key.to_string_lossy();
                !key.starts_with("HYDRALYSIS_") && !key.starts_with("RUSTICRE_")
            })
            .collect();
    env.insert(
        "HYDRALYSIS_ROOT".into(),
        root.join("data").as_os_str().to_owned(),
    );
    env.insert(
        "HYDRALYSIS_CONFIG".into(),
        root.join("home")
            .join("hydralysis.local.json")
            .as_os_str()
            .to_owned(),
    );
    env.insert("NO_COLOR".into(), "1".into());
    env.insert("COLUMNS".into(), "80".into());
    let mut answers = Vec::new();
    for row in rows {
        let root_string = root.to_string_lossy().into_owned();
        let words: Vec<String> = row
            .iter()
            .map(|word| word.replace("{root}", &root_string))
            .collect();
        let mut command = std::process::Command::new(binary());
        command
            .args(&words)
            .env_clear()
            .envs(&env)
            .current_dir(root);
        command.stdin(std::process::Stdio::null());
        let child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let output = child.wait_with_output().unwrap();
        answers.push((
            output.status.code().unwrap_or(-1),
            output.stdout,
            output.stderr,
        ));
    }
    answers
}

fn mask_volatile(answer: &Answer, volatile: &[&str]) -> Answer {
    let mut out = answer.clone();
    for pattern in volatile {
        let re = regex_lite_or_regex(pattern);
        out.1 = re.replace_all(&out.1, b"*".as_slice()).into_owned();
        out.2 = re.replace_all(&out.2, b"*".as_slice()).into_owned();
    }
    out
}

fn regex_lite_or_regex(pattern: &str) -> regex::bytes::Regex {
    regex::bytes::Regex::new(pattern).unwrap()
}

/// Each row in a fresh folder at the same path Python had; rows in order share that folder.
fn same(
    temp: &std::path::Path,
    case: &str,
    rows: &[Vec<String>],
    volatile: &[&str],
) -> Vec<Answer> {
    let root = temp.join("w");
    let mut recording = Recording::new("test_cli_differential", case).expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate");
    let reference = recording.reference("replies", false).expect("replies");
    let reference = reference.as_list().expect("replies is a list");
    let got = side(&root, rows);
    assert_eq!(
        reference.len(),
        rows.len(),
        "the recording and the case list must hold the same count"
    );
    let mut differ = Vec::new();
    for (row, want, got) in rows
        .iter()
        .zip(reference.iter())
        .zip(got.iter())
        .map(|((r, w), g)| (r, w, g))
    {
        let mut left = reference_answer(want);
        let mut right = got.clone();
        if !volatile.is_empty() {
            left = mask_volatile(&left, volatile);
            right = mask_volatile(&right, volatile);
        }
        if left != right {
            differ.push(format!("{row:?}\n  python: {left:?}\n  native: {right:?}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    got
}

fn fresh_temp(tag: &str) -> PathBuf {
    let temp = std::env::temp_dir().join(format!("hydralysis-extra-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();
    temp
}

#[test]
fn environment_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let temp = fresh_temp("env");
    let rows: Vec<Vec<String>> = [
        vec!["environment"],
        vec!["environment", "describe"],
        vec!["environment", "banner"],
        vec!["environment", "doctor"],
        vec!["environment", "-h"],
        vec!["environment", "init", "-h"],
        vec!["environment", "nope"],
        vec!["environment", "init", "--nope"],
        vec!["environment", "init"],
        vec!["environment", "init"],
        vec!["environment", "init", "--force", "--root", "{root}/other"],
        vec!["environment", "describe"],
        vec![
            "environment",
            "init",
            "--config",
            "{root}/a/b.json",
            "--root",
            "{root}/.hidden",
        ],
        vec![
            "environment",
            "init",
            "--config",
            "{root}/a/c.json",
            "--root",
            "{root}/third",
        ],
    ]
    .into_iter()
    .map(|row| row.into_iter().map(String::from).collect())
    .collect();
    let answers = same(&temp, "ExtraCommands.test_environment", &rows, &[]);
    assert_eq!(answers[8].0, 0);
    assert!(String::from_utf8_lossy(&answers[8].1).contains("\"written\": true"));
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn the_config_file_init_writes_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let temp = fresh_temp("config");
    let rows: Vec<Vec<String>> = vec![vec!["environment", "init", "--root", "{root}/kept"]
        .into_iter()
        .map(String::from)
        .collect()];
    same(
        &temp,
        "ExtraCommands.test_the_config_file_init_writes",
        &rows,
        &[],
    );
    let written =
        std::fs::read_to_string(temp.join("w").join("home").join("hydralysis.local.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(
        value["root"].as_str().unwrap(),
        temp.join("w").join("kept").to_string_lossy().as_ref()
    );
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn evidence_bundle_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let temp = fresh_temp("bundle");
    let rows: Vec<Vec<String>> = [
        vec!["evidence-bundle"],
        vec!["evidence-bundle", "-h"],
        vec!["evidence-bundle", "export", "-h"],
        vec!["evidence-bundle", "nope"],
        vec!["evidence-bundle", "verify"],
        vec!["evidence-bundle", "verify", "{root}/gone"],
        vec!["evidence-bundle", "compare", "{root}/gone", "{root}/gone2"],
        vec!["evidence-bundle", "import", "{root}/gone"],
        vec![
            "evidence-add",
            "--target",
            "t",
            "--build",
            "b",
            "--kind",
            "k",
            "--name",
            "n",
            "--note",
            "x",
            "--source",
            "s",
        ],
        vec!["evidence-bundle", "export", "{root}/out"],
        vec!["evidence-bundle", "export", "{root}/out"],
        vec![
            "evidence-bundle",
            "export",
            "{root}/out",
            "--overwrite",
            "--game",
            "g",
            "--subsystem",
            "s",
            "--build",
            "b",
        ],
        vec!["evidence-bundle", "verify", "{root}/out"],
        vec!["evidence-bundle", "compare", "{root}/out", "{root}/out"],
        vec![
            "evidence-bundle",
            "export",
            "{root}/out2",
            "--target",
            "other",
        ],
        vec!["evidence-bundle", "compare", "{root}/out", "{root}/out2"],
        vec![
            "evidence-bundle",
            "import",
            "{root}/out",
            "--db",
            "{root}/copy.db",
        ],
    ]
    .into_iter()
    .map(|row| row.into_iter().map(String::from).collect())
    .collect();
    let answers = same(
        &temp,
        "ExtraCommands.test_evidence_bundle",
        &rows,
        &[
            "\"exported_at\": \"[^\"]*\"",
            "\"bundle_id\": \"[^\"]*\"",
            "\"[a-z_]*sha256\": \"[^\"]*\"",
        ],
    );
    assert_eq!(answers[12].0, 0, "{:?}", answers[12]);
    let _ = std::fs::remove_dir_all(&temp);
}

fn workspace_env(
    workspace: &Workspace,
) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
    let mut env = workspace.environment();
    env
}

fn run_capture(
    program: &std::path::Path,
    args: &[&str],
    env: &std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>,
    input: Option<&[u8]>,
) -> Answer {
    use std::io::Write;
    let mut command = std::process::Command::new(program);
    command.args(args).env_clear().envs(env);
    if input.is_some() {
        command.stdin(std::process::Stdio::piped());
    } else {
        command.stdin(std::process::Stdio::null());
    }
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        output.stdout,
        output.stderr,
    )
}

struct NoPython {
    folder: PathBuf,
    workspace: Workspace,
    named: PathBuf,
}

impl NoPython {
    fn new(tag: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("hydralysis-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let workspace = Workspace::new(folder.join("w"));
        let named = folder.join("hydralysis.exe");
        std::fs::copy(binary(), &named).unwrap();
        Self {
            folder,
            workspace,
            named,
        }
    }
}

impl Drop for NoPython {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

#[test]
fn with_no_arguments_it_prints_the_help_as_python_does() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let fixture = NoPython::new("noargs");
    let env = workspace_env(&fixture.workspace);
    let got = run_capture(&fixture.named, &[], &env, None);
    let mut recording = Recording::new(
        "test_cli_differential",
        "NoPython.test_with_no_arguments_it_prints_the_help_as_python_does",
    )
    .expect("recording");
    recording
        .relocate("FOLDER", fixture.folder.to_string_lossy().into_owned())
        .expect("relocate");
    let reference = recording.reference("reply", false).expect("reply");
    let want = without_mode(&reference_answer(&reference));
    assert_eq!(want, got);
    assert_eq!(got.0, 2);
}

#[test]
fn the_old_name_with_no_arguments_is_still_the_server() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let fixture = NoPython::new("oldname");
    let renamed = fixture.folder.join("hydralysis-mcp.exe");
    std::fs::copy(binary(), &renamed).unwrap();
    let request = py_dumps(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).into_bytes();
    let mut request = request;
    request.push(b'\n');
    let env = workspace_env(&fixture.workspace);
    let got = run_capture(&renamed, &[], &env, Some(&request));
    assert!(String::from_utf8_lossy(&got.1).contains("\"result\""));
}

#[test]
fn hydralysis_mcp_serves_in_this_process_with_no_python() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    use std::io::{BufRead, Write};
    let fixture = NoPython::new("serve");
    let mut request = Vec::new();
    for (n, method) in [(1, "ping"), (2, "tools/list")] {
        request.extend_from_slice(
            py_dumps(&json!({"jsonrpc": "2.0", "id": n, "method": method, "params": {}}))
                .as_bytes(),
        );
        request.push(b'\n');
    }
    let env = workspace_env(&fixture.workspace);
    let mut command = std::process::Command::new(&fixture.named);
    command
        .arg("mcp")
        .env_clear()
        .envs(&env)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut process = command.spawn().unwrap();
    let mut stdin = process.stdin.take().unwrap();
    stdin.write_all(&request).unwrap();
    stdin.flush().unwrap();
    let stdout = process.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(stdout).lines();
    let first = lines.next().unwrap().unwrap();
    assert!(first.contains("\"id\": 1"), "{first}");
    let second = lines.next().unwrap().unwrap();
    assert!(second.contains("\"tools\""), "{second}");
    assert!(hy_test_harness::processes::children_of(process.id()).is_empty());
    drop(stdin);
    drop(lines);
    let status = process.wait().unwrap();
    assert_eq!(status.code().unwrap_or(-1), 0);
}

#[test]
fn version_byte_identical() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let fixture = NoPython::new("version");
    let env = workspace_env(&fixture.workspace);
    let got = run_capture(&fixture.named, &["--version"], &env, None);
    let mut recording =
        Recording::new("test_cli_differential", "NoPython.test_version").expect("recording");
    let version = recording.reference("version", false).expect("version");
    let version = match version {
        RecordedValue::Str(text) => text,
        other => panic!("version is text, not {other:?}"),
    };
    assert_eq!(
        (got.0, String::from_utf8_lossy(&got.1).into_owned()),
        (0, format!("hydralysis {version}\n"))
    );
}

#[test]
fn a_native_command_starts_no_process() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let fixture = NoPython::new("noproc");
    fixture.workspace.rebuild();
    let plain = fixture
        .workspace
        .root
        .join("plain.exe")
        .to_string_lossy()
        .into_owned();
    let env = workspace_env(&fixture.workspace);
    let mut command = std::process::Command::new(&fixture.named);
    command
        .args(["disasm", "--exe", &plain, "rva:0x1000"])
        .env_clear()
        .envs(&env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let process = command.spawn().unwrap();
    let seen = hy_test_harness::processes::children_of(process.id());
    let output = process.wait_with_output().unwrap();
    assert_eq!(seen, Vec::<String>::new());
    assert_eq!(
        (output.status.code().unwrap_or(-1), output.stderr.as_slice()),
        (0, b"".as_slice())
    );
    let out = String::from_utf8_lossy(&output.stdout).to_lowercase();
    assert!(out.contains("0x1000"), "{out}");
}

#[test]
fn asking_for_python_changes_nothing() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let fixture = NoPython::new("impl");
    let env = workspace_env(&fixture.workspace);
    let plain = run_capture(&fixture.named, &["tools"], &env, None);
    for (key, value) in [
        ("HYDRALYSIS_IMPL", "python"),
        ("HYDRALYSIS_MCP", "python"),
        ("HYDRALYSIS_NATIVE", "0"),
    ] {
        let mut extra = env.clone();
        extra.insert(key.into(), value.into());
        let asked = run_capture(&fixture.named, &["tools"], &extra, None);
        assert_eq!(asked, plain, "{key}={value}");
    }
    assert_eq!(plain.0, 0);
}

#[test]
fn there_is_no_mode_command() {
    witness_process_environment();
    if cfg!(not(windows)) {
        eprintln!("the executable is Windows-only; skipping on this host");
        return;
    }
    let (folder, workspace) = fresh_folder("mode");
    workspace.rebuild();
    for argv in [
        vec!["mode".to_owned()],
        vec!["mode".to_owned(), "-h".to_owned()],
    ] {
        let got = native_cli(&binary(), &workspace, &argv, &[]);
        if let Err(error) = refused_as_unknown(&got, &format!("{argv:?}")) {
            panic!("{error}");
        }
    }
    let got = native_cli(&binary(), &workspace, &["-h".to_owned()], &[]);
    assert_eq!((got.0, got.2.as_slice()), (0, b"".as_slice()));
    let out = String::from_utf8_lossy(&got.1);
    assert!(!out.contains("mode"));
    assert!(out.contains(",mcp,call}"), "{out}");
    let _ = std::fs::remove_dir_all(&folder);
}

struct Commands {
    root: PathBuf,
}

fn s(text: &str) -> String {
    text.to_owned()
}

impl Commands {
    fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn p(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }

    fn root_string(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }

    fn write(&self, name: &str, content: &[u8]) -> String {
        let path = self.root.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// The files Python writes in `Commands.native`, with the same construction, then the rows.
    fn native_rows(&self) -> Vec<Vec<String>> {
        let plain = self.p("plain.exe");
        let db = self.p("claims.db");
        let too_big = self.write(
            "big.json",
            format!("[{}]", " ".repeat(1024 * 1024 + 1)).as_bytes(),
        );
        let bom = self.write(
            "bom.json",
            format!(
                "\u{feff}{}",
                py_dumps(&json!([{"address": "rva:0x1000", "expect": "00", "name": "n"}]))
            )
            .as_bytes(),
        );
        let row = self.write(
            "row.json",
            py_dumps(&json!([{"address": "rva:0x1000", "expect": "00", "name": "n"}])).as_bytes(),
        );
        let legacy = self.write(
            "legacy.json",
            py_dumps(&json!({"image_base": "0x140000000", "checks": [{"offset": 4096, "prologue": "00", "names": ["a", "b"]}]})).as_bytes(),
        );
        let va = self.write(
            "va.json",
            py_dumps(&json!({"image_base": "0x140000000", "hooks": [{"offset": "0x140001000", "prologues": ["00"], "name": "n"}]})).as_bytes(),
        );
        let pinned = self.write(
            "pinned.json",
            py_dumps(&json!({"sha256": "0".repeat(64), "checks": []})).as_bytes(),
        );
        let nokind = self.write(
            "nokind.json",
            py_dumps(&json!([{"offset": 4096, "expect": "00"}])).as_bytes(),
        );
        let badoffset = self.write(
            "badoffset.json",
            py_dumps(&json!([{"offset": true}])).as_bytes(),
        );
        let floatoffset = self.write("float.json", py_dumps(&json!([{"offset": 1.5}])).as_bytes());
        let badint = self.write(
            "badint.json",
            py_dumps(&json!({"image_base": "0x140000000", "checks": [{"offset": "zz"}]}))
                .as_bytes(),
        );
        let notrow = self.write("notrow.json", b"[1]");
        let notarray = self.write("notarray.json", b"{}");
        let scalar = self.write("scalar.json", b"3");
        let notjson = self.write("notjson.json", b"{");
        let notutf8 = self.write("notutf8.json", b"\xff\xfe");
        let empty = self.write("empty.json", b"");
        let huge = self.write(
            "huge.json",
            format!("{{{}}}", " ".repeat(256 * 1024 + 1)).as_bytes(),
        );
        vec![
            vec![s("fingerprint"), s("--exe"), self.p("plain.exe")],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--detail"),
                s("sections"),
            ],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--detail"),
                s("exports"),
            ],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--detail"),
                s("functions"),
            ],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--detail"),
                s("exports"),
                s("--limit"),
                s("1"),
                s("--cursor"),
                s("1"),
                s("--pattern"),
                s("a"),
            ],
            vec![s("fingerprint"), s("--exe"), s("nope.exe")],
            vec![s("fingerprint"), s("--exe"), s("")],
            vec![s("fingerprint"), s("--exe"), self.p("empty.exe")],
            vec![s("fingerprint"), s("--exe"), self.p("short.exe")],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("0"),
            ],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("201"),
            ],
            vec![
                s("fingerprint"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("99999999999999999999999"),
            ],
            vec![s("sections"), s("--exe"), self.p("plain.exe")],
            vec![s("sections"), s("--exe"), s("nope.exe")],
            vec![s("imports"), s("--exe"), self.p("plain.exe")],
            vec![
                s("imports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("1"),
                s("--cursor"),
                s("1"),
            ],
            vec![
                s("imports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--pattern"),
                s("("),
            ],
            vec![
                s("imports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("-1"),
            ],
            vec![s("exports"), s("--exe"), self.p("plain.exe")],
            vec![
                s("exports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--pattern"),
                s("["),
            ],
            vec![
                s("exports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--limit"),
                s("1"),
            ],
            vec![
                s("exports"),
                s("--exe"),
                self.p("plain.exe"),
                s("--cursor"),
                s("-1"),
            ],
            vec![
                s("disasm"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![
                s("disasm"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--count"),
                s("2"),
            ],
            vec![
                s("disasm"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--count"),
                s("0"),
            ],
            vec![s("disasm"), s("--exe"), self.p("plain.exe"), s("x")],
            vec![s("disasm"), s("--exe"), self.p("plain.exe"), s("")],
            vec![
                s("disasm"),
                s("--exe"),
                self.p("plain.exe"),
                s("--"),
                s("-1"),
            ],
            vec![s("disasm"), s("--exe"), self.p("plain.exe"), s("-1")],
            vec![s("disasm"), s("--exe"), self.p("plain.exe"), s("va:0x1")],
            vec![
                s("inspect"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![
                s("inspect"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x9999999"),
            ],
            vec![s("xrefs"), s("--exe"), self.p("plain.exe"), s("rva:0x1000")],
            vec![
                s("xrefs"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--limit"),
                s("1"),
                s("--cursor"),
                s("1"),
            ],
            vec![
                s("callers"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![
                s("callers"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--limit"),
                s("1"),
            ],
            vec![
                s("callees"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![
                s("callees"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--cursor"),
                s("1"),
            ],
            vec![
                s("function"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![s("bytes"), s("--exe"), self.p("plain.exe"), s("rva:0x1000")],
            vec![
                s("bytes"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--size"),
                s("2"),
            ],
            vec![
                s("bytes"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--size"),
                s("70000"),
            ],
            vec![
                s("bytes"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--size"),
                s("0"),
            ],
            vec![s("strings"), s("--exe"), self.p("plain.exe"), s(".")],
            vec![
                s("strings"),
                s("--exe"),
                self.p("plain.exe"),
                s("a"),
                s("--limit"),
                s("1"),
                s("--cursor"),
                s("1"),
            ],
            vec![
                s("strings"),
                s("--exe"),
                self.p("plain.exe"),
                s("."),
                s("--min-length"),
                s("1"),
            ],
            vec![
                s("strings"),
                s("--exe"),
                self.p("plain.exe"),
                s("."),
                s("--min-length"),
                s("0"),
            ],
            vec![
                s("strings"),
                s("--exe"),
                self.p("plain.exe"),
                s("."),
                s("--min-length"),
                s("5000"),
            ],
            vec![
                s("strings"),
                s("--exe"),
                self.p("plain.exe"),
                s("."),
                s("--min-length"),
                s("4"),
            ],
            vec![s("strings"), s("--exe"), self.p("plain.exe"), s("(")],
            vec![s("sigscan"), s("--exe"), self.p("plain.exe"), s("00 00")],
            vec![s("sigscan"), s("--exe"), self.p("plain.exe"), s("?? ??")],
            vec![s("sigscan"), s("--exe"), self.p("plain.exe"), s("zz")],
            vec![
                s("sigscan"),
                s("--exe"),
                self.p("plain.exe"),
                s("00"),
                s("--limit"),
                s("1"),
                s("--cursor"),
                s("1"),
            ],
            vec![s("prologue"), s("--exe"), self.p("plain.exe")],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--expect"),
                s("00"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--expect"),
                s("00"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--expect"),
                s("FF"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--expect"),
                s("zz"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("rva:0x1000"),
                s("--checks-file"),
                row.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                row.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                bom.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                legacy.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                va.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                pinned.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                nokind.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                nokind.clone(),
                s("--offset-kind"),
                s("rva"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                nokind.clone(),
                s("--offset-kind"),
                s("va"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                badoffset.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                floatoffset.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                badint.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                notrow.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                notarray.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                scalar.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                notjson.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                notutf8.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                empty.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                too_big.clone(),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                s("nope.json"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                self.p("no/where.json"),
            ],
            vec![
                s("prologue"),
                s("--exe"),
                self.p("plain.exe"),
                s("--checks-file"),
                self.root_string(),
            ],
            vec![
                s("evidence-add"),
                s("--db"),
                self.p("claims.db"),
                s("--target"),
                s("t"),
                s("--build"),
                s("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                s("--kind"),
                s("function"),
                s("--name"),
                s("n"),
                s("--note"),
                s("x"),
                s("--source"),
                s("disasm: café"),
            ],
            vec![
                s("evidence-add"),
                s("--db"),
                self.p("claims.db"),
                s("--target"),
                s("t"),
                s("--build"),
                s("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                s("--kind"),
                s("function"),
                s("--name"),
                s("n2"),
                s("--note"),
                s("x"),
                s("--source"),
                s(""),
            ],
            vec![
                s("evidence-add"),
                s("--db"),
                self.p("claims.db"),
                s("--target"),
                s("t"),
                s("--build"),
                s("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                s("--kind"),
                s("function"),
                s("--name"),
                s("n3"),
                s("--note"),
                s("x"),
                s("--source"),
                s("s"),
                s("--supersedes"),
                s("999"),
            ],
            vec![
                s("evidence-add"),
                s("--db"),
                self.p("claims.db"),
                s("--target"),
                s("t"),
                s("--build"),
                s("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                s("--kind"),
                s("function"),
                s("--name"),
                s("n"),
                s("--note"),
                s("x"),
                s("--source"),
                s("s"),
                s("--address"),
                s("rva:0x1"),
                s("--prologue"),
                s("00"),
                s("--subsystem"),
                s("core"),
            ],
            vec![s("evidence-list"), s("--db"), self.p("claims.db")],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--target"),
                s("t"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--subsystem"),
                s("core"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--address"),
                s("rva:0x1"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--build"),
                s("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                s("--limit"),
                s("1"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--include-superseded"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--limit"),
                s("0"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--export"),
                s("relative.md"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--export"),
                self.p("out.txt"),
            ],
            vec![
                s("evidence-list"),
                s("--db"),
                self.p("claims.db"),
                s("--export"),
                self.p("out.md"),
                s("--target"),
                s("t"),
            ],
            vec![
                s("call"),
                s("fingerprint"),
                s("--args"),
                py_dumps(&json!({"exe": plain})),
            ],
            vec![
                s("call"),
                s("fingerprint"),
                s("--args"),
                py_dumps(&json!({"exe": plain, "detail": "sections"})),
            ],
            vec![s("call"), s("fingerprint")],
            vec![s("call"), s("fingerprint"), s("--args"), s("{}")],
            vec![
                s("call"),
                s("bytes"),
                s("--args"),
                py_dumps(&json!({"exe": plain, "address": "rva:0x1000", "size": 1.5})),
            ],
            vec![
                s("call"),
                s("bytes"),
                s("--args"),
                py_dumps(&json!({"exe": plain, "address": "rva:0x1000", "size": 0})),
            ],
            vec![s("call"), s("fingerprint"), s("--args-file"), row.clone()],
            vec![
                s("call"),
                s("fingerprint"),
                s("--args-file"),
                s("nope.json"),
            ],
            vec![
                s("call"),
                s("fingerprint"),
                s("--args-file"),
                notjson.clone(),
            ],
            vec![
                s("call"),
                s("fingerprint"),
                s("--args-file"),
                notarray.clone(),
            ],
            vec![s("call"), s("fingerprint"), s("--args-file"), s("")],
            vec![
                s("call"),
                s("evidence_list"),
                s("--args"),
                py_dumps(&json!({"db": db, "target": "t"})),
            ],
            vec![
                s("call"),
                s("backend"),
                s("--args"),
                s("{\"action\": \"help\"}"),
            ],
            vec![
                s("call"),
                s("backend"),
                s("--args"),
                s("{\"action\": \"nope\"}"),
            ],
            vec![
                s("call"),
                s("job"),
                s("--args"),
                s("{\"action\": \"cancel\"}"),
            ],
            vec![
                s("call"),
                s("runtime"),
                s("--args"),
                s("{\"action\": \"nope\"}"),
            ],
            vec![s("backend"), s("help")],
            vec![s("backend"), s("--action"), s("help")],
            vec![s("backend"), s("help"), s("--action"), s("help")],
            vec![s("backend"), s("help"), s("--component"), s("runtime")],
            vec![
                s("backend"),
                s("help"),
                s("--options"),
                s("{\"topic\": \"trace\"}"),
            ],
            vec![
                s("backend"),
                s("help"),
                s("--options"),
                s("{\"topic\": \"nope\"}"),
            ],
            vec![s("backend"), s("help"), s("--action"), s("doctor")],
            vec![
                s("backend"),
                s("backups"),
                s("--options"),
                s("{\"op\": \"delete\"}"),
            ],
            vec![s("backend"), s("status"), s("--component"), s("runtime")],
            vec![s("backend"), s("stop"), s("--component"), s("runtime")],
            vec![s("backend"), s("--options-file"), s("nope.json")],
            vec![s("backend"), s("--options-file"), notjson.clone()],
            vec![
                s("backend"),
                s("--options-file"),
                notarray.clone(),
                s("help"),
            ],
            vec![s("backend"), s("--options-file"), row.clone()],
            vec![
                s("backend"),
                s("help"),
                s("--options-file"),
                notutf8.clone(),
            ],
            vec![s("backend"), s("help"), s("--options-file"), huge.clone()],
            vec![s("prepare")],
            vec![s("prepare"), s("--plan")],
            vec![s("job"), s("--action"), s("cancel")],
            vec![s("job"), s("job-0123456789ab")],
            vec![s("job"), s("job-zz")],
            vec![s("job"), s("job-000000000000")],
            vec![s("job"), s("--limit"), s("101")],
            vec![s("runtime"), s("nope")],
            vec![
                s("runtime"),
                s("status"),
                s("--options-file"),
                s("nope.json"),
            ],
            vec![s("tools")],
            vec![s("ghidra-scripts"), s("--target"), s("t"), s("--options")],
            vec![s("--"), s("tools"), s("--")],
        ]
    }
    /// Commands a Python worker used to answer: native now, with no Python, in the same bytes.
    fn corners(&self) -> Vec<Vec<String>> {
        let plain = self.p("plain.exe");
        vec![
            vec![
                s("fingerprint"),
                s("--exe"),
                plain.clone(),
                s("--detail"),
                s("exports"),
                s("--pattern"),
                s("(?P<a>x)"),
            ],
            vec![
                s("imports"),
                s("--exe"),
                plain.clone(),
                s("--pattern"),
                s("(a)\\1"),
            ],
            vec![s("disasm"), s("--exe"), plain.clone(), s("hash:0x12")],
            vec![s("disasm"), s("--exe"), plain.clone(), s("name:nope")],
            vec![s("disasm"), s("--exe"), plain.clone(), s("1_000")],
            vec![s("backend")],
            vec![s("backend"), s("inspect")],
            vec![s("backend"), s("status")],
            vec![s("backend"), s("doctor")],
            vec![s("backend"), s("backups")],
            vec![
                s("backend"),
                s("doctor"),
                s("--options"),
                s("{\"sections\": [\"root\"]}"),
            ],
            vec![
                s("prepare"),
                s("--exe"),
                plain.clone(),
                s("--plan"),
                s("--target"),
                s("t"),
            ],
            vec![
                s("prepare"),
                s("--exe"),
                plain.clone(),
                s("--plan"),
                s("--install"),
            ],
            vec![s("prepare"), s("--adopt"), self.p("nowhere")],
            vec![s("job")],
            vec![s("job"), s("--limit"), s("1")],
            vec![s("job"), s("prepare-0123456789ab")],
            vec![s("job"), s("prepare-zz")],
            vec![s("ghidra-jobs")],
            vec![s("ghidra-run"), s("--target"), s("t"), s("S")],
            vec![
                s("ghidra-run"),
                s("--target"),
                s("t"),
                s("--view"),
                s("v"),
                s("S"),
                s("a"),
                s("b"),
                s("--timeout"),
                s("5"),
            ],
            vec![s("ghidra-scripts"), s("--target"), s("t")],
            vec![
                s("ghidra-scripts"),
                s("--target"),
                s("t"),
                s("--filter"),
                s("x"),
            ],
            vec![s("ghidra-query"), s("--target"), s("t")],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--wait"),
                s("0"),
                s("0x1000"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--action"),
                s("functions"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--action"),
                s("status"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--max-characters"),
                s("1"),
                s("--options"),
                s("{\"max_characters\": 2}"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--max-characters"),
                s("1"),
                s("--options"),
                s("{\"max_characters\": 1}"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--max-result-mb"),
                s("1"),
                s("--max-result-kb"),
                s("1"),
                s("--offset"),
                s("1"),
            ],
            vec![
                s("ghidra-query"),
                s("--target"),
                s("t"),
                s("--action"),
                s("export"),
                s("--options-file"),
                s("nope.json"),
            ],
            vec![
                s("call"),
                s("ghidra_query"),
                s("--args"),
                py_dumps(&json!({"target": "t"})),
            ],
            vec![
                s("call"),
                s("prepare"),
                s("--args"),
                py_dumps(&json!({"exe": plain, "action": "plan"})),
            ],
            vec![s("call"), s("job")],
            vec![
                s("call"),
                s("trace"),
                s("--args"),
                py_dumps(&json!({"action": "status"})),
            ],
            vec![s("runtime"), s("status")],
            vec![
                s("runtime"),
                s("processes"),
                s("--options"),
                s("{\"limit\": 0}"),
            ],
            vec![
                s("call"),
                s("runtime"),
                s("--args"),
                py_dumps(&json!({"action": "status"})),
            ],
        ]
    }
}
