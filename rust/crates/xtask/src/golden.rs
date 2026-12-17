//! The stock-Ghidra `capture` is not here: the source scan forbids even naming the stock hooks in the crates.

use std::path::Path;
use std::process::ExitCode;

use hy_golden::capture::{indent_json_pub, read_capture};
use hy_golden::classify;
use hy_golden::diff::{DiffOptions, diff_captures, render_report, render_timing, timing_table};
use hy_golden::export::{Origin, import_export};
use hy_golden::trees::{project_copy, tree_hash};
use serde_json::Value;

fn flag_value(argv: &[String], flag: &str) -> Option<String> {
    argv.iter().position(|arg| arg == flag).and_then(|index| argv.get(index + 1)).cloned()
}

fn has_flag(argv: &[String], flag: &str) -> bool {
    argv.iter().any(|arg| arg == flag)
}

fn positional(argv: &[String]) -> Vec<&String> {
    // the flags here take exactly one value, except the booleans --no-text/--allow-mismatch/--json
    let value_flags = [
        "--report",
        "--level",
        "--profile",
        "--min-match-pct",
        "--max-failed-only-in-b",
        "--examples",
        "--excerpt-lines",
        "--out",
        "--field",
        "--markdown",
        "--unpinned",
        "--label",
        "--engine",
    ];
    let mut out = Vec::new();
    let mut skip = false;
    for arg in argv {
        if skip {
            skip = false;
            continue;
        }
        if arg.starts_with("--") {
            if value_flags.contains(&arg.as_str()) {
                skip = true;
            }
            continue;
        }
        out.push(arg);
    }
    out
}

/// `json.dumps` with indent=1, for files and stdout.
fn dump(value: &Value) -> String {
    indent_json_pub(value, 1)
}

pub fn main(argv: &[String]) -> ExitCode {
    if argv.is_empty() {
        eprintln!("golden: a command (capture|diff|timing|treehash|project-copy|classify|fixtures) is required");
        return ExitCode::from(2);
    }
    let command = argv[0].as_str();
    let rest = &argv[1..];
    let pos = positional(rest);
    match command {
        "classify" | "fixtures" => {
            // the classify CLI keeps its own parser; pass the command through
            let mut forwarded: Vec<String> = vec![command.to_string()];
            forwarded.extend(rest.iter().cloned());
            ExitCode::from(classify::main(&forwarded) as u8)
        }
        "capture" => {
            if pos.len() < 2 {
                eprintln!("golden: capture needs the file GoldenExport.java wrote and the capture directory to write");
                return ExitCode::from(2);
            }
            let level = flag_value(rest, "--level").unwrap_or_else(|| "standard".to_string());
            let origin = Origin { label: flag_value(rest, "--label"), engine: flag_value(rest, "--engine").map(Into::into) };
            match import_export(Path::new(pos[0]), Path::new(pos[1]), &level, &origin) {
                Ok(header) => {
                    println!("{} functions {} -> {}", header["function_rows"], header["status_counts"], pos[1]);
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("golden: {error}");
                    ExitCode::from(2)
                }
            }
        }
        "diff" => {
            if pos.len() < 2 {
                eprintln!("golden: diff needs two capture directories");
                return ExitCode::from(2);
            }
            let options = DiffOptions {
                level: flag_value(rest, "--level").unwrap_or_else(|| "standard".to_string()),
                examples: flag_value(rest, "--examples").and_then(|v| v.parse().ok()).unwrap_or(5),
                excerpt_lines: flag_value(rest, "--excerpt-lines").and_then(|v| v.parse().ok()).unwrap_or(40),
                with_text: !has_flag(rest, "--no-text"),
                profile: flag_value(rest, "--profile").unwrap_or_else(|| "corpus".to_string()),
                min_match_pct: flag_value(rest, "--min-match-pct").and_then(|v| v.parse().ok()),
                max_failed_only_in_b: flag_value(rest, "--max-failed-only-in-b").and_then(|v| v.parse().ok()),
                allow_mismatch: has_flag(rest, "--allow-mismatch"),
            };
            match diff_captures(Path::new(pos[0]), Path::new(pos[1]), &options) {
                Ok(report) => {
                    if let Some(out) = flag_value(rest, "--report") {
                        // no trailing newline
                        let _ = std::fs::write(out, dump(&Value::Object(report.clone())));
                    }
                    println!("{}", render_report(&report));
                    let passed = report.get("gate").and_then(|g| g.get("passed")).and_then(Value::as_bool).unwrap_or(false);
                    if passed { ExitCode::SUCCESS } else { ExitCode::from(1) }
                }
                Err(error) => {
                    eprintln!("golden: {error}");
                    ExitCode::from(2)
                }
            }
        }
        "timing" => {
            if pos.is_empty() {
                eprintln!("golden: timing needs a capture directory");
                return ExitCode::from(2);
            }
            match read_capture(Path::new(pos[0]), false) {
                Ok((_head, rows, _text)) => {
                    let field = flag_value(rest, "--field").unwrap_or_else(|| "ms".to_string());
                    let table = timing_table(&rows, &field);
                    if has_flag(rest, "--json") {
                        println!("{}", dump(&Value::Array(table.into_iter().map(Value::Object).collect())));
                    } else {
                        println!("{}", render_timing(&table, ""));
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("golden: {error}");
                    ExitCode::from(2)
                }
            }
        }
        "treehash" => {
            if pos.is_empty() {
                eprintln!("golden: treehash needs a root");
                return ExitCode::from(2);
            }
            let result = tree_hash(Path::new(pos[0]));
            if let Some(out) = flag_value(rest, "--out") {
                let _ = std::fs::write(out, dump(&Value::Object(result.clone())));
            }
            println!(
                "{} files, {} bytes, tree sha256 {}",
                result.get("files").and_then(Value::as_u64).unwrap_or(0),
                result.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                result.get("tree_sha256").and_then(Value::as_str).unwrap_or("")
            );
            ExitCode::SUCCESS
        }
        "project-copy" => {
            if pos.len() < 2 {
                eprintln!("golden: project-copy needs a source and a destination");
                return ExitCode::from(2);
            }
            match project_copy(Path::new(pos[0]), Path::new(pos[1])) {
                Ok(result) => {
                    if let Some(out) = flag_value(rest, "--out") {
                        let _ = std::fs::write(out, dump(&Value::Object(result.clone())));
                    }
                    println!("{}", dump(&Value::Object(result)));
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("golden: {error}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("golden: unknown command {command}");
            ExitCode::from(2)
        }
    }
}
