//! The parser-refusal slice of `tests/test_cli_differential.py`, ported byte-identically:
//! the same command lines to `hydralysis.exe`, exit code/stdout/stderr compared against
//! Python's frozen recorded answers with the documented normalisation and rewrites.

use std::path::PathBuf;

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
    PathBuf::from(env!("CARGO_BIN_EXE_hydralysis"))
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
