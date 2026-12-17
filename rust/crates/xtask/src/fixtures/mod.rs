//! Verification and semantic-trace fixture tasks (`cargo xtask fixtures ...`).

pub mod build;
pub mod expected;
pub mod fnv_names;
pub mod prepare;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "usage: cargo xtask fixtures build <out_dir> [--arch x64|x86] [--only NAME[,NAME...]]
       cargo xtask fixtures gen-fnv-names [--output PATH]
       cargo xtask fixtures make-trace-expected [--out-dir DIR]
       cargo xtask fixtures prepare <out_dir> [--exe PATH]";

pub enum FixturesCommand {
    Build { out_dir: PathBuf, arch: Option<String>, only: Option<Vec<String>> },
    GenFnvNames { output: Option<PathBuf> },
    MakeTraceExpected { out_dir: Option<PathBuf> },
    Prepare { out_dir: PathBuf, exe: Option<PathBuf> },
}

pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<FixturesCommand, String> {
    let Some(sub) = args.next() else {
        return Err(USAGE.to_owned());
    };
    match sub.to_str() {
        Some("build") => {
            let mut out_dir: Option<PathBuf> = None;
            let mut arch: Option<String> = None;
            let mut only: Option<Vec<String>> = None;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--arch") => {
                        let val = args.next().and_then(|s| s.into_string().ok()).ok_or("--arch needs x64 or x86")?;
                        if val != "x64" && val != "x86" {
                            return Err(format!("invalid --arch {val:?} (expected x64 or x86)"));
                        }
                        arch = Some(val);
                    }
                    Some("--only") => {
                        let val = args.next().and_then(|s| s.into_string().ok()).ok_or("--only needs comma-separated fixture names")?;
                        only = Some(val.split(',').map(str::to_owned).collect());
                    }
                    Some(flag) if flag.starts_with("--") => return Err(format!("unknown argument {flag}")),
                    _ if out_dir.is_none() => out_dir = Some(PathBuf::from(arg)),
                    _ => return Err(format!("unexpected argument {}", arg.to_string_lossy())),
                }
            }
            let out_dir = out_dir.ok_or_else(|| format!("fixtures build needs <out_dir>\n{USAGE}"))?;
            Ok(FixturesCommand::Build { out_dir, arch, only })
        }
        Some("gen-fnv-names") => {
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--output") => {
                        output = Some(PathBuf::from(args.next().ok_or("--output needs a path")?));
                    }
                    _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
                }
            }
            Ok(FixturesCommand::GenFnvNames { output })
        }
        Some("make-trace-expected") => {
            let mut out_dir: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--out-dir") => {
                        out_dir = Some(PathBuf::from(args.next().ok_or("--out-dir needs a directory")?));
                    }
                    _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
                }
            }
            Ok(FixturesCommand::MakeTraceExpected { out_dir })
        }
        Some("prepare") => {
            let mut out_dir: Option<PathBuf> = None;
            let mut exe: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--exe") => {
                        exe = Some(PathBuf::from(args.next().ok_or("--exe needs a path")?));
                    }
                    Some(flag) if flag.starts_with("--") => return Err(format!("unknown argument {flag}")),
                    _ if out_dir.is_none() => out_dir = Some(PathBuf::from(arg)),
                    _ => return Err(format!("unexpected argument {}", arg.to_string_lossy())),
                }
            }
            let out_dir = out_dir.ok_or_else(|| format!("fixtures prepare needs <out_dir>\n{USAGE}"))?;
            Ok(FixturesCommand::Prepare { out_dir, exe })
        }
        _ => Err(format!("unknown fixtures subcommand {}\n{USAGE}", sub.to_string_lossy())),
    }
}

pub fn run(workspace_root: &Path, command: &FixturesCommand) -> Result<i32, String> {
    match command {
        FixturesCommand::Build { out_dir, arch, only } => {
            build::run(workspace_root, out_dir, arch.as_deref(), only.as_deref())?;
            Ok(0)
        }
        FixturesCommand::GenFnvNames { output } => {
            let dest = output.clone().unwrap_or_else(|| workspace_root.join("tests/fixtures/fnv_names.c"));
            let rendered = fnv_names::render()?;
            std::fs::write(&dest, rendered).map_err(|error| format!("cannot write {}: {error}", dest.display()))?;
            Ok(0)
        }
        FixturesCommand::MakeTraceExpected { out_dir } => {
            let dest = out_dir.clone().unwrap_or_else(|| workspace_root.join("tests/fixtures/expected"));
            expected::write_all(&dest)?;
            Ok(0)
        }
        FixturesCommand::Prepare { out_dir, exe } => prepare::run(workspace_root, out_dir, exe.as_deref()),
    }
}

/// Formats JSON with 1-space indentation matching Python's `json.dumps(doc, indent=1)`.
pub(crate) fn to_json_indent1(value: &serde_json::Value) -> Result<String, String> {
    let mut out = String::new();
    write_indent1(value, 0, &mut out)?;
    Ok(out)
}

fn write_indent1(value: &serde_json::Value, depth: usize, out: &mut String) -> Result<(), String> {
    match value {
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                for _ in 0..=depth {
                    out.push(' ');
                }
                write_indent1(item, depth + 1, out)?;
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..depth {
                out.push(' ');
            }
            out.push(']');
            Ok(())
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push_str("{\n");
            for (idx, (key, item)) in map.iter().enumerate() {
                for _ in 0..=depth {
                    out.push(' ');
                }
                let encoded_key = serde_json::to_string(key).map_err(|error| format!("cannot serialize JSON key: {error}"))?;
                out.push_str(&encoded_key);
                out.push_str(": ");
                write_indent1(item, depth + 1, out)?;
                if idx + 1 < map.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..depth {
                out.push(' ');
            }
            out.push('}');
            Ok(())
        }
        other => {
            let encoded = serde_json::to_string(other).map_err(|error| format!("cannot serialize JSON scalar: {error}"))?;
            out.push_str(&encoded);
            Ok(())
        }
    }
}

/// The last COUNT characters of TEXT.
pub fn tail(text: &str, count: usize) -> &str {
    text.char_indices().rev().nth(count.saturating_sub(1)).map_or(text, |(at, _)| &text[at..])
}
