//! The CLI differential driver, ported from `tests/test_cli_differential.py`:
//! `native_cli` runs the executable with argv on a workspace and normalises the
//! per-run bytes; `without_mode` rewrites Python's recorded answers for the two
//! documented deliberate differences (the removed `mode` command, the epoch-8
//! `ida` insertion). Byte pairs are exactly the Python originals.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use regex::bytes::Regex;

use crate::workspace::Workspace;

/// (what, pattern, replacement): the per-run parts of a reply, from `NORMALISED` in
/// `tests/test_mcp_differential.py`. A claim's id hashes its content, so it needs no entry.
pub fn normalise(raw: &[u8]) -> Vec<u8> {
    let pid = Regex::new(r"rusticre:[0-9]+").unwrap();
    let time = Regex::new(r"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:\.[0-9]+)?(?:Z|\+00:00)").unwrap();
    let raw = pid.replace_all(raw, &b"rusticre:<PID>"[..]).into_owned();
    time.replace_all(&raw, &b"<TIME>"[..]).into_owned()
}

/// Python's parser had a `mode` command; the executable is the one implementation and has no
/// such command, so Python's recorded answers are compared without it.
pub const WITHOUT_MODE: [(&[u8], &[u8]); 3] = [
    (b",mcp,mode,call}", b",mcp,call}"),
    (b"'mcp', 'mode', 'call')", b"'mcp', 'call')"),
    (
        b"    mode                Which implementation runs (rust or python, and why),\r\n                        and where its binaries were found\r\n",
        b"",
    ),
];

/// Catalog epoch 8 inserted the `ida` tool between `ghidra_query` and `backend`; every
/// enumeration of the epoch-7 tool list in a recorded answer gains `ida` in its catalog position.
pub const WITH_IDA: [(&[u8], &[u8]); 2] = [
    (b"ghidra_query,backend,prepare,job,runtime,trace}", b"ghidra_query,ida,backend,prepare,job,runtime,trace}"),
    (b"'ghidra_query', 'backend', 'prepare'", b"'ghidra_query', 'ida', 'backend', 'prepare'"),
];

/// One (exit code, stdout, stderr) triple.
pub type Answer = (i32, Vec<u8>, Vec<u8>);

/// Python's (code, stdout, stderr) with the `mode` command taken out and `ida` added.
pub fn without_mode(answer: &Answer) -> Answer {
    let edit = |part: &[u8]| {
        let mut part = part.to_vec();
        for (old, new) in WITHOUT_MODE.iter().chain(WITH_IDA.iter()) {
            part = replace_all(part, old, new);
        }
        part
    };
    (answer.0, edit(&answer.1), edit(&answer.2))
}

fn replace_all(mut part: Vec<u8>, old: &[u8], new: &[u8]) -> Vec<u8> {
    if old.is_empty() {
        return part;
    }
    let mut out = Vec::with_capacity(part.len());
    let mut at = 0;
    while at < part.len() {
        if part[at..].starts_with(old) {
            out.extend_from_slice(new);
            at += old.len();
        } else {
            out.push(part[at]);
            at += 1;
        }
    }
    part = out;
    part
}

/// The environment of `tests/test_cli_differential.py::environment`: the workspace's
/// scrubbed variables minus COLUMNS/LINES plus any extra.
pub fn environment(workspace: &Workspace, extra: &[(String, String)]) -> Vec<(OsString, OsString)> {
    let mut env = workspace.environment();
    env.remove(OsString::from("COLUMNS").as_os_str());
    env.remove(OsString::from("LINES").as_os_str());
    for (key, value) in extra {
        env.insert(OsString::from(key), OsString::from(value));
    }
    env.into_iter().collect()
}

/// `native_cli`: the executable with argv, stdin closed, 180s timeout, on the workspace,
/// with the per-run bytes normalised.
pub fn native_cli(binary: &Path, workspace: &Workspace, argv: &[String], extra: &[(String, String)]) -> Answer {
    let mut command = Command::new(binary);
    command.args(argv).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).current_dir(&workspace.root);
    // Python passes exactly the scrubbed environment, nothing inherited.
    command.env_clear();
    for (key, value) in environment(workspace, extra) {
        command.env(key, value);
    }
    let child = command.spawn().unwrap_or_else(|error| panic!("hydralysis {argv:?} did not start: {error}"));
    let output = wait_with_timeout(child, Duration::from_secs(180));
    (output.0, normalise(&output.1), normalise(&output.2))
}

fn wait_with_timeout(child: std::process::Child, timeout: Duration) -> (i32, Vec<u8>, Vec<u8>) {
    use std::io::Read;
    let mut child = child;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        stdout.read_to_end(&mut buffer).ok();
        buffer
    });
    let err_thread = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        stderr.read_to_end(&mut buffer).ok();
        buffer
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("hydralysis did not answer within 180 seconds");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("cannot wait for hydralysis: {error}"),
        }
    };
    let out = out_thread.join().unwrap();
    let err = err_thread.join().unwrap();
    (status.code().unwrap_or(-1), out, err)
}
