//! `golden.py`'s normaliser: whitespace level, banner stripping with masked WARNING addresses,
//! and the alpha-renaming of temporaries and stack names — conservative, so a real change in the
//! decompile always survives as `changed`.

use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const LEVELS: [&str; 3] = ["raw", "whitespace", "standard"];

fn hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"0x[0-9a-fA-F]+").unwrap())
}

fn names_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // python: r"(?P<lit>%s)|\b(?:%s|%s)\b" % (_LITERAL, _TEMP, _STACK)
    RE.get_or_init(|| {
        Regex::new(
                    r#"(?x)
                    (?P<lit>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')
                    |\b(?:(?P<tp>[A-Za-z]{0,8}Var)(?P<tn>[0-9]+)|(?P<sp>local_res|local_|in_stack_|[A-Za-z]{1,6}Stack_)(?P<sn>[0-9a-fA-F]+))\b"#,
                )
                .unwrap()
    })
}

fn block_start() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*/\*").unwrap())
}

/// `_whitespace`: line endings unified, trailing blanks stripped, blank runs collapsed to one,
/// no leading or trailing blank lines.
pub fn whitespace(text: &str) -> String {
    let unified = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = unified.split('\n').map(|line| line.trim_end().to_string()).collect();
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        if line.is_empty() && (out.last().is_none_or(|last| last.is_empty())) {
            continue;
        }
        out.push(line);
    }
    while out.last().is_some_and(|last| last.is_empty()) {
        out.pop();
    }
    out.join("\n")
}

/// `_strip_banners`: standalone comment lines and blocks drop; WARNING comments stay, addresses masked.
fn strip_banners(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index];
        let stripped = line.trim();
        if stripped.starts_with("//") {
            index += 1;
            continue;
        }
        if block_start().is_match(line) {
            let mut end = index;
            while !lines[end].contains("*/") && end + 1 < lines.len() {
                end += 1;
            }
            let tail = if lines[end].contains("*/") {
                lines[end].split_once("*/").map(|x| x.1).unwrap_or("").trim().to_string()
            } else {
                "x".to_string()
            };
            if tail.is_empty() {
                // a comment and nothing else on its last line: standalone
                if stripped.starts_with("/* WARNING") || stripped.starts_with("/*WARNING") {
                    for item in &lines[index..=end] {
                        out.push(hex_re().replace_all(item, "0xADDR").to_string());
                    }
                }
                index = end + 1;
                continue;
            }
        }
        out.push(line.to_string());
        index += 1;
    }
    out.join("\n")
}

/// `_rename`: temporaries and stack names alpha-renamed by first appearance within each family.
fn rename(text: &str) -> String {
    let mut seen: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for hit in names_re().captures_iter(text) {
        let whole = hit.get(0).unwrap();
        out.push_str(&text[at..whole.start()]);
        if hit.name("lit").is_some() {
            out.push_str(whole.as_str());
        } else {
            let (family, label) = if let Some(tp) = hit.name("tp") {
                (format!("T:{}", tp.as_str()), tp.as_str())
            } else {
                let sp = hit.name("sp").unwrap();
                (format!("S:{}", sp.as_str()), sp.as_str())
            };
            let names = seen.entry(family).or_default();
            let name = whole.as_str().to_string();
            let count = names.len() + 1;
            let number = *names.entry(name).or_insert(count);
            out.push_str(&format!("{label}<{number}>"));
        }
        at = whole.end();
    }
    out.push_str(&text[at..]);
    out
}

/// `golden.normalise`.
pub fn normalise(text: &str, level: &str) -> Result<String, String> {
    if !LEVELS.contains(&level) {
        return Err(format!("level must be one of {}", LEVELS.join(", ")));
    }
    if level == "raw" {
        return Ok(text.to_string());
    }
    let text = whitespace(text);
    if level == "whitespace" {
        return Ok(text);
    }
    let text = strip_banners(&text);
    let text = rename(&text);
    Ok(whitespace(&text))
}
