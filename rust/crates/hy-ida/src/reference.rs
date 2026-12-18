//! `ida action=reference`: IDA's own Python API, searched offline. The index is written once per IDA installation by
//! reference.py, run by idat on an empty database, and kept in Hydralysis's IDA folder.

use crate::error::{IdaError, Result};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SCRIPT: &str = include_str!("reference.py");

/// The index of the IDA beside IDAT, written first when there is none for this installation.
fn index(idat: &Path, folder: &Path) -> Result<Value> {
    let stamp = std::fs::metadata(idat)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs());
    let out = folder.join(format!("reference-{stamp}.json"));
    if !out.is_file() {
        build(idat, folder, &out)?;
    }
    let text = std::fs::read_to_string(&out)?;
    serde_json::from_str(&text).map_err(|error| IdaError::WorkerProtocol(format!("{} is not an index: {error}", out.display())))
}

fn build(idat: &Path, folder: &Path, out: &Path) -> Result<()> {
    std::fs::create_dir_all(folder)?;
    let script = folder.join("reference.py");
    std::fs::write(&script, SCRIPT)?;
    let partial: PathBuf = out.with_extension("partial");
    let log = folder.join("reference.log");
    let mut command = Command::new(idat);
    command
        .arg("-A")
        .arg("-t")
        .arg(format!("-L{}", log.display()))
        .arg(format!("-S\"{}\"", script.display()))
        .current_dir(folder)
        .env("HYDRALYSIS_REFERENCE_OUT", &partial)
        .env("HYDRALYSIS_IDA_WORKER", "1")
        .env("TVHEADLESS", "1")
        .env("IDADIR", idat.parent().unwrap_or(Path::new("")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // CREATE_NO_WINDOW
    let status = hy_core::process::spawn_apart(&mut command)?.wait()?;
    if !partial.is_file() {
        return Err(IdaError::WorkerDead(format!("IDA wrote no API index (exit {status}; log: {})", log.display())));
    }
    std::fs::rename(&partial, out)?;
    Ok(())
}

/// How well ENTRY answers WORDS: every word must be in its name, signature or documentation; a word in the name counts most.
fn score(entry: &Value, words: &[String], module: Option<&str>) -> Option<u32> {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default().to_lowercase();
    let (name, from) = (text("name"), text("module"));
    if module.is_some_and(|wanted| !from.starts_with(wanted)) {
        return None;
    }
    let (signature, doc) = (text("signature"), text("doc"));
    let mut total = 0;
    for word in words {
        let last = name.rsplit('.').next().unwrap_or(&name);
        total += if last == word.as_str() {
            12
        } else if name.contains(word.as_str()) {
            6
        } else if signature.contains(word.as_str()) {
            3
        } else if doc.contains(word.as_str()) || from.contains(word.as_str()) {
            1
        } else {
            return None;
        };
    }
    // ida-domain is the newer, higher-level API; IDAPython is under it
    Some(total * 2 + u32::from(from.starts_with("ida_domain")))
}

/// The entries of IDA's Python API that best answer QUERY, best first; MODULE (`ida_domain`, `ida_hexrays`, ...) narrows them.
pub fn search(idat: &Path, folder: &Path, query: &str, module: Option<&str>, limit: usize) -> Result<Value> {
    let words: Vec<String> =
        query.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).map(str::to_lowercase).collect();
    if words.is_empty() {
        return Err(IdaError::InvalidArgument("reference needs a query: a name, or words such as \"decompile function\"".into()));
    }
    let index = index(idat, folder)?;
    let entries = index.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
    let module = module.map(str::to_lowercase);
    let mut found: Vec<(u32, &Value)> =
        entries.iter().filter_map(|entry| score(entry, &words, module.as_deref()).map(|points| (points, entry))).collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1["name"].as_str().cmp(&b.1["name"].as_str())));
    let total = found.len();
    let rows: Vec<&Value> = found.into_iter().take(limit).map(|(_, entry)| entry).collect();
    Ok(json!({
        "query": query,
        "total": total,
        "truncated": total > rows.len(),
        "entries": rows,
        "ida_domain": index.get("ida_domain").cloned().unwrap_or(Value::Null),
        "indexed": entries.len(),
        "next": "run what you found with ida action=script; there `db` is the ida-domain Database of the open database",
    }))
}

#[cfg(test)]
mod tests {
    use super::score;
    use serde_json::json;

    #[test]
    fn every_word_must_match_and_a_name_counts_most() {
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let decompile = json!({"module": "ida_hexrays", "name": "decompile", "signature": "decompile(ea)", "doc": "Decompile a function"});
        let domain = json!({"module": "ida_domain.functions", "name": "Functions.get_pseudocode", "signature": "get_pseudocode(func)", "doc": "decompile the function"});
        let other = json!({"module": "ida_bytes", "name": "get_bytes", "signature": "get_bytes(ea, size)", "doc": "Get bytes"});
        assert!(score(&decompile, &words("decompile"), None) > score(&domain, &words("decompile"), None));
        assert!(score(&domain, &words("decompile function"), None).is_some());
        assert_eq!(score(&other, &words("decompile"), None), None);
        assert_eq!(score(&decompile, &words("decompile"), Some("ida_domain")), None);
    }
}
