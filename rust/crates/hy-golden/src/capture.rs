//! `golden.py`'s capture directories: rows.jsonl + c.jsonl.gz, written complete-or-not-at-all,
//! plus the small helpers the tests pin (canonical_entry, size_bucket, sha256_text).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::Digest;

pub fn sha256_text(text: &str) -> String {
    format!("{:x}", sha2::Sha256::digest(text.as_bytes()))
}

pub fn sha256_file(path: &Path) -> String {
    let mut digest = sha2::Sha256::new();
    let mut file = std::fs::File::open(path).unwrap();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    format!("{:x}", digest.finalize())
}

/// python's round(x, 3): correct rounding, ties to even — which is exactly what rust's float
/// formatting does, so format-then-parse reproduces it.
pub fn pyround3(x: f64) -> f64 {
    format!("{x:.3}").parse().unwrap()
}

/// `canonical_entry`.
pub fn canonical_entry(value: &str) -> String {
    let mut text = value.trim().to_lowercase();
    if let Some((_, after)) = text.rsplit_once(':') {
        text = after.to_string();
    }
    let stripped = text.strip_prefix("0x").unwrap_or(&text);
    format!("0x{:x}", u64::from_str_radix(stripped, 16).unwrap())
}

pub fn size_bucket(size: Option<u64>) -> &'static str {
    match size {
        None => "unknown",
        Some(0 | 1) => "1-byte",
        Some(2..=64) => "small (2-64 B)",
        Some(65..=512) => "medium (65-512 B)",
        _ => "large (>512 B)",
    }
}

pub const BUCKETS: [&str; 5] = ["1-byte", "small (2-64 B)", "medium (65-512 B)", "large (>512 B)", "unknown"];

fn dumps_utf8(value: &Value) -> String {
    // python json.dumps(ensure_ascii=False): serde_json already emits non-ASCII verbatim
    serde_json::to_string(value).unwrap()
}

/// `CaptureWriter`: streams rows and C text; final names appear only when complete.
pub struct CaptureWriter {
    out: PathBuf,
    level: String,
    header: Map<String, Value>,
    rows_path: PathBuf,
    text_path: PathBuf,
    rows: Vec<String>,
    texts: flate2::write::GzEncoder<std::fs::File>,
    pub count: u64,
    pub statuses: Map<String, Value>,
}

impl CaptureWriter {
    pub fn new(out: &Path, header: Map<String, Value>, level: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(out)?;
        let mut full = Map::new();
        full.insert("type".into(), json!("header"));
        full.insert("schema".into(), json!(1));
        full.insert("normaliser_level".into(), json!(level));
        for (key, value) in header {
            full.insert(key, value);
        }
        let rows_path = out.join("rows.jsonl.part");
        let text_path = out.join("c.jsonl.gz.part");
        let texts = flate2::write::GzEncoder::new(std::fs::File::create(&text_path)?, flate2::Compression::best());
        Ok(Self {
            out: out.to_path_buf(),
            level: level.to_string(),
            header: full,
            rows_path,
            text_path,
            rows: Vec::new(),
            texts,
            count: 0,
            statuses: Map::new(),
        })
    }

    /// `add`: `extra` entries with a non-None value merge into the row ahead of the hashes.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        entry: &str,
        name: &str,
        size: Value,
        status: &str,
        ms: Option<f64>,
        c: Option<&str>,
        error: Option<&str>,
        extra: &[(String, Value)],
    ) {
        let mut row = Map::new();
        row.insert("type".into(), json!("function"));
        row.insert("entry".into(), json!(canonical_entry(entry)));
        row.insert("name".into(), json!(name));
        row.insert("size".into(), size);
        row.insert("status".into(), json!(status));
        row.insert("ms".into(), ms.map_or(Value::Null, |v| json!(pyround3(v))));
        for (key, value) in extra {
            if !value.is_null() {
                row.insert(key.clone(), value.clone());
            }
        }
        if let Some(c) = c {
            row.insert("c_sha256".into(), json!(sha256_text(c)));
            row.insert("normalized_c_sha256".into(), json!(sha256_text(&crate::normalise::normalise(c, &self.level).unwrap())));
            let line = {
                let mut item = Map::new();
                item.insert("entry".into(), row["entry"].clone());
                item.insert("c".into(), json!(c));
                dumps_utf8(&Value::Object(item))
            };
            self.texts.write_all(line.as_bytes()).unwrap();
            self.texts.write_all(b"\n").unwrap();
        }
        if let Some(error) = error
            && !error.is_empty()
        {
            row.insert("error".into(), json!(error.chars().take(2000).collect::<String>()));
        }
        self.rows.push(dumps_utf8(&Value::Object(row)));
        self.count += 1;
        let current = self.statuses.get(status).and_then(Value::as_u64).unwrap_or(0);
        self.statuses.insert(status.to_string(), json!(current + 1));
    }

    /// `close`: the header row prepends the body, the parts take their final names.
    pub fn close(mut self, footer: Option<&Map<String, Value>>) -> Map<String, Value> {
        self.texts.finish().unwrap();
        self.header.insert("function_rows".into(), json!(self.count));
        self.header.insert("status_counts".into(), Value::Object(self.statuses.clone()));
        if let Some(footer) = footer {
            for (key, value) in footer {
                self.header.insert(key.clone(), value.clone());
            }
        }
        let header_line = dumps_utf8(&Value::Object(self.header.clone()));
        let mut body = String::new();
        body.push_str(&header_line);
        body.push('\n');
        for row in &self.rows {
            body.push_str(row);
            body.push('\n');
        }
        std::fs::write(self.out.join("rows.jsonl"), body).unwrap();
        let _ = std::fs::remove_file(&self.rows_path);
        std::fs::rename(&self.text_path, self.out.join("c.jsonl.gz")).unwrap();
        // header.json: json.dumps(header, indent=1, ensure_ascii=False)
        let pretty = indent_json(&Value::Object(self.header.clone()), 1);
        std::fs::write(self.out.join("header.json"), pretty).unwrap();
        self.header
    }
}

/// python json.dumps(indent=n): newline + n spaces per level, separators ",", ": ".
pub fn indent_json_pub(value: &Value, indent: usize) -> String {
    indent_json(value, indent)
}

fn indent_json(value: &Value, indent: usize) -> String {
    fn render(value: &Value, level: usize, indent: usize, out: &mut String) {
        let pad = "\n".to_string() + &" ".repeat(indent * (level + 1));
        let close_pad = "\n".to_string() + &" ".repeat(indent * level);
        match value {
            Value::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                let mut first = true;
                for (key, item) in map {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&pad);
                    out.push_str(&serde_json::to_string(key).unwrap());
                    out.push_str(": ");
                    render(item, level + 1, indent, out);
                }
                out.push_str(&close_pad);
                out.push('}');
            }
            Value::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                let mut first = true;
                for item in items {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&pad);
                    render(item, level + 1, indent, out);
                }
                out.push_str(&close_pad);
                out.push(']');
            }
            other => out.push_str(&serde_json::to_string(other).unwrap()),
        }
    }
    let mut out = String::new();
    render(value, 0, indent, &mut out);
    out
}

/// Header, rows by entry, texts by entry.
pub type Capture = (Map<String, Value>, Map<String, Value>, Map<String, Value>);

/// `read_capture`: header, rows by entry, texts by entry. Duplicate entries are a ValueError.
pub fn read_capture(directory: &Path, with_text: bool) -> Result<Capture, String> {
    let mut header = Map::new();
    let mut rows = Map::new();
    let content = std::fs::read_to_string(directory.join("rows.jsonl")).map_err(|e| e.to_string())?;
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let item: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
        let object = item.as_object().unwrap();
        match object.get("type").and_then(Value::as_str) {
            Some("header") => header = object.clone(),
            Some("function") => {
                let entry = object["entry"].as_str().unwrap().to_string();
                if rows.contains_key(&entry) {
                    return Err(format!("{}: duplicate entry {}", directory.display(), entry));
                }
                rows.insert(entry, Value::Object(object.clone()));
            }
            _ => {}
        }
    }
    let mut texts = Map::new();
    let packed = directory.join("c.jsonl.gz");
    if with_text && packed.is_file() {
        let file = std::fs::File::open(&packed).map_err(|e| e.to_string())?;
        let decoder = flate2::read::GzDecoder::new(file);
        for line in BufReader::new(decoder).lines() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            let item: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            let object = item.as_object().unwrap();
            texts.insert(object["entry"].as_str().unwrap().to_string(), object["c"].clone());
        }
    }
    Ok((header, rows, texts))
}
