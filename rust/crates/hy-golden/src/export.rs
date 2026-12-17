//! A capture directory from the one file `tools/golden/GoldenExport.java` writes.

use std::io::{BufRead, BufReader};
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::capture::{CaptureWriter, sha256_file, sha256_text};

/// What the export cannot say about itself: which engine ran it.
#[derive(Debug, Default, Clone)]
pub struct Origin {
    pub label: Option<String>,
    /// The install the script ran in: its versions and the hashes of its decompiler go into the header.
    pub engine: Option<std::path::PathBuf>,
}

fn properties(path: &Path) -> Map<String, Value> {
    let text = std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), json!(value.trim())))
        .collect()
}

fn engine_header(install: &Path, header: &mut Map<String, Value>) -> Result<(), String> {
    let found = properties(&install.join("Ghidra").join("application.properties"));
    if found.is_empty() {
        return Err(format!("{} is no engine install (no Ghidra/application.properties)", install.display()));
    }
    let of = |key: &str| found.get(key).cloned().unwrap_or(Value::Null);
    let revision = match of("application.revision.hydra-engine") {
        Value::Null => of("application.revision.ghidra"),
        own => own,
    };
    header.insert(
        "engine".into(),
        json!({"dir": install.to_string_lossy(), "ghidra_version": of("application.version"), "release_name": of("application.release.name"),
               "build_date": of("application.build.date"), "revision": revision}),
    );
    let decompiler = install.join("Ghidra").join("Features").join("Decompiler");
    for (key, path) in [
        ("decompiler_binary_sha256", decompiler.join("os").join("win_x86_64").join("decompile.exe")),
        ("decompiler_jar_sha256", decompiler.join("lib").join("Decompiler.jar")),
    ] {
        header.insert(key.into(), if path.is_file() { json!(sha256_file(&path)) } else { Value::Null });
    }
    Ok(())
}

/// The SHA-256 of the options as sorted `"name": "value"` pairs, so two captures show at a glance whether theirs are equal.
fn options_digest(options: &Value) -> Value {
    let Some(options) = options.as_object().filter(|options| !options.is_empty()) else {
        return Value::Null;
    };
    let mut pairs: Vec<String> = options.iter().map(|(key, value)| format!("{}: {value}", json!(key))).collect();
    pairs.sort();
    json!(sha256_text(&format!("{{{}}}", pairs.join(", "))))
}

/// Writes the capture directory OUT from the export RAW, which stays. Returns the capture's header.
///
/// # Errors
/// An export that cannot be read or was cut off (no header, no footer, a row it does not count).
pub fn import_export(raw: &Path, out: &Path, level: &str, origin: &Origin) -> Result<Map<String, Value>, String> {
    crate::normalise::normalise("", level)?;
    let shown = raw.display();
    let file = std::fs::File::open(raw).map_err(|error| format!("cannot read {shown}: {error}"))?;
    let mut writer: Option<CaptureWriter> = None;
    let mut footer: Option<Value> = None;
    for (number, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| format!("cannot read {shown}: {error}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let item: Value = serde_json::from_str(&line).map_err(|error| format!("{shown} line {}: {error}", number + 1))?;
        match (item["type"].as_str(), writer.as_mut()) {
            (Some("header"), None) => {
                let mut header = Map::new();
                header.insert("label".into(), json!(origin.label));
                if let Some(install) = &origin.engine {
                    engine_header(install, &mut header)?;
                }
                for key in ["path", "program", "program_sha256", "options", "options_mode", "timeout_s"] {
                    header.insert(key.into(), item[key].clone());
                }
                header.insert("options_sha256".into(), options_digest(&item["options"]));
                header.insert(
                    "function_counts".into(),
                    json!({"total": item["function_count_total"], "internal": item["function_count_internal"],
                           "thunks": item["function_count_thunks"]}),
                );
                let reports = ["application_version", "application_release", "language", "compiler_spec", "image_base"];
                header.insert(
                    "script_reports".into(),
                    Value::Object(reports.iter().map(|key| ((*key).to_string(), item[*key].clone())).collect()),
                );
                writer = Some(CaptureWriter::new(out, header, level).map_err(|error| format!("cannot write {}: {error}", out.display()))?);
            }
            (Some("function"), Some(writer)) => {
                let text = |key: &str| item[key].as_str();
                let (Some(entry), Some(name), Some(status)) = (text("entry"), text("name"), text("status")) else {
                    return Err(format!("{shown} line {}: a function without entry, name or status", number + 1));
                };
                let thunk = if item["thunk"] == json!(true) { json!(true) } else { Value::Null };
                writer.add(
                    entry,
                    name,
                    item["size"].clone(),
                    status,
                    item["ms"].as_f64(),
                    text("c"),
                    text("error"),
                    &[("thunk".to_string(), thunk)],
                );
            }
            (Some("footer"), Some(_)) => footer = Some(item),
            (kind, _) => return Err(format!("{shown} line {}: an unexpected row {kind:?}", number + 1)),
        }
    }
    let (Some(writer), Some(footer)) = (writer, footer) else {
        return Err(format!("{shown} is incomplete (no header or footer)"));
    };
    if footer["rows"].as_u64() != Some(writer.count) {
        return Err(format!("{shown} is incomplete: its footer counts {} rows and it holds {}", footer["rows"], writer.count));
    }
    let seconds = Map::from_iter([("seconds".to_string(), footer["seconds"].clone())]);
    Ok(writer.close(Some(&seconds)))
}
