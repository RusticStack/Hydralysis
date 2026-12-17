//! The tool-surface counts of `docs/data/tool-surfaces.json`, ported from `tools/count_surfaces.py`.

use serde_json::Value;
use std::path::{Path, PathBuf};

pub struct Options {
    pub check: bool,
    pub ghidramcp: Option<PathBuf>,
    pub rea_metadata: Option<PathBuf>,
    pub output: Option<PathBuf>,
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

/// The tools hydralysis.exe advertises: its catalog.json, which the executable embeds.
pub fn hydralysis_count(root: &Path) -> Result<usize, String> {
    let catalog = read_json(&root.join("rust/crates/hydralysis-mcp/catalog.json"))?;
    let tools = catalog.get("tools").and_then(Value::as_array).ok_or("catalog.json: tools is not an array")?;
    let tool_names = catalog.get("tool_names").and_then(Value::as_array).ok_or("catalog.json: tool_names is not an array")?;
    let table_names: Vec<&str> = tools.iter().filter_map(|tool| tool.get("name").and_then(Value::as_str)).collect();
    let declared_names: Vec<&str> = tool_names.iter().filter_map(Value::as_str).collect();
    if table_names != declared_names || table_names.len() != tools.len() || declared_names.len() != tool_names.len() {
        return Err("catalog.json: the tool table and tool_names disagree".into());
    }
    Ok(tools.len())
}

pub fn ghidramcp_count(server: &Path) -> Result<usize, String> {
    let text = std::fs::read_to_string(server).map_err(|error| format!("cannot read {}: {error}", server.display()))?;
    Ok(text.lines().filter(|line| line.trim_start().starts_with("@mcp.tool(")).count())
}

pub fn rea_count(metadata: &Path) -> Result<u64, String> {
    let json = read_json(metadata)?;
    match json.get("tool_count") {
        Some(Value::Number(number)) => number.as_u64().ok_or_else(|| format!("{}: tool_count is not an integer", metadata.display())),
        Some(Value::String(text)) => {
            text.parse::<u64>().map_err(|error| format!("{}: tool_count is not an integer: {error}", metadata.display()))
        }
        _ => Err(format!("{}: tool_count is missing or is not an integer", metadata.display())),
    }
}

pub fn compute(root: &Path, current: &Value, ghidramcp: Option<&Path>, rea: Option<&Path>) -> Result<Value, String> {
    let mut result = current.clone();
    let mut counts = vec![("hydralysis".to_owned(), hydralysis_count(root)? as u64)];
    if let Some(server) = ghidramcp {
        counts.push(("ghidramcp".to_owned(), ghidramcp_count(server)? as u64));
    }
    if let Some(metadata) = rea {
        counts.push(("rea".to_owned(), rea_count(metadata)?));
    }
    let surfaces = result.get_mut("surfaces").and_then(Value::as_array_mut).ok_or("tool-surfaces.json: surfaces is not an array")?;
    for surface in surfaces {
        let Some(id) = surface.get("id").and_then(Value::as_str) else { continue };
        if let Some((_, count)) = counts.iter().find(|(wanted, _)| wanted == id) {
            surface["count"] = Value::from(*count);
        }
    }
    Ok(result)
}

pub fn render(data: &Value) -> Result<String, String> {
    let mut text = serde_json::to_string_pretty(data).map_err(|error| format!("cannot render tool surfaces: {error}"))?;
    text.push('\n');
    Ok(text)
}

fn surfaces_path(root: &Path) -> PathBuf {
    root.join("docs/data/tool-surfaces.json")
}

pub fn surfaces(root: &Path, options: &Options) -> Result<(), String> {
    let path = surfaces_path(root);
    let current = read_json(&path)?;
    let wanted = render(&compute(root, &current, options.ghidramcp.as_deref(), options.rea_metadata.as_deref())?)?;
    let rendered: Value = serde_json::from_str(&wanted).map_err(|error| format!("internal error reparsing tool surfaces: {error}"))?;
    for surface in rendered.get("surfaces").and_then(Value::as_array).ok_or("internal error: surfaces is not an array")? {
        println!(
            "{}: {}",
            surface.get("id").and_then(Value::as_str).unwrap_or(""),
            surface.get("count").and_then(Value::as_u64).unwrap_or(0)
        );
    }
    let output = options.output.clone().unwrap_or(path);
    if options.check {
        // Python's universal-newline `read_text` is the reference behavior: a checkout or temporary copy that uses CRLF
        // is the same JSON document, while the writer itself always emits LF.
        let normalize = |text: &str| text.replace("\r\n", "\n").replace('\r', "\n");
        let same = output.is_file() && std::fs::read_to_string(&output).is_ok_and(|text| normalize(&text) == wanted);
        if !same {
            eprintln!("docs/data/tool-surfaces.json is out of date");
            return Err("tool surfaces are out of date".into());
        }
        return Ok(());
    }
    std::fs::write(&output, wanted).map_err(|error| format!("cannot write {}: {error}", output.display()))
}

pub fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Options, String> {
    let mut options = Options { check: false, ghidramcp: None, rea_metadata: None, output: None };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check") => options.check = true,
            Some("--ghidramcp") => options.ghidramcp = Some(PathBuf::from(args.next().ok_or("--ghidramcp needs a path")?)),
            Some("--rea-metadata") => options.rea_metadata = Some(PathBuf::from(args.next().ok_or("--rea-metadata needs a path")?)),
            Some("--output") => options.output = Some(PathBuf::from(args.next().ok_or("--output needs a path")?)),
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compute_updates_only_the_surfaces_with_new_counts() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf();
        let current = json!({"surfaces": [
            {"id": "hydralysis", "count": 0, "kept": true},
            {"id": "ghidramcp", "count": 30},
            {"id": "rea", "count": 207}
        ]});
        let tmp = std::env::temp_dir().join(format!("xtask-surfaces-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let server = tmp.join("server.py");
        std::fs::write(&server, "@mcp.tool()\ndef a(): pass\n\n  @mcp.tool()\ndef b(): pass\n# @mcp.tool() in a comment\n").unwrap();
        let metadata = tmp.join("meta.json");
        std::fs::write(&metadata, r#"{"tool_count":11}"#).unwrap();
        let result = compute(&root, &current, Some(&server), Some(&metadata)).unwrap();
        assert_eq!(result["surfaces"][0]["kept"], true);
        assert_eq!(result["surfaces"][1]["count"], 2);
        assert_eq!(result["surfaces"][2]["count"], 11);
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[test]
    fn check_accepts_universal_newlines_but_not_a_changed_count() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf();
        let tmp = std::env::temp_dir().join(format!("xtask-surfaces-check-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let output = tmp.join("tool-surfaces.json");
        surfaces(&root, &Options { check: false, ghidramcp: None, rea_metadata: None, output: Some(output.clone()) }).unwrap();
        let lf = std::fs::read_to_string(&output).unwrap();
        std::fs::write(&output, lf.replace('\n', "\r\n")).unwrap();
        assert!(surfaces(&root, &Options { check: true, ghidramcp: None, rea_metadata: None, output: Some(output.clone()) }).is_ok());
        let count = regex::Regex::new("\"count\": (\\d+)").unwrap().captures(&lf).unwrap()[1].parse::<u64>().unwrap();
        let wrong = format!("\"count\": {}", count + 1);
        std::fs::write(&output, lf.replacen(&format!("\"count\": {count}"), &wrong, 1)).unwrap();
        assert!(surfaces(&root, &Options { check: true, ghidramcp: None, rea_metadata: None, output: Some(output.clone()) }).is_err());
        let _ = std::fs::remove_dir_all(tmp);
    }
}
