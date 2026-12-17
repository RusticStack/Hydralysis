//! Python `json.dumps` byte-exact serialization, lifted verbatim from the proven
//! implementation in `rust/crates/hydralysis-mcp/tests/tool_mapping.rs`.

use serde_json::Value;

/// `json.dumps` of a value with the Python defaults: `, ` and `: ` separators, ensure_ascii, insertion order.
pub fn py_dumps(value: &Value) -> String {
    dump(value, ", ", ": ", false)
}

/// `json.dumps` canonical: compact separators, sorted keys, ensure_ascii — the form the catalog hash covers.
pub fn canonical_dumps(value: &Value) -> String {
    dump(value, ",", ":", true)
}

/// `json.dumps(value, separators=(",", ":"))`: compact, insertion order — the overlay-marker flavor.
pub fn py_dumps_compact(value: &Value) -> String {
    dump(value, ",", ":", false)
}

/// `json.dumps(value, sort_keys=True)` with the default separators — the save-revision flavor.
pub fn py_dumps_sorted(value: &Value) -> String {
    dump(value, ", ", ": ", true)
}

/// Python's json.dumps for the value kinds the catalog holds: objects, arrays, strings, integers, booleans.
/// ensure_ascii always applies: control characters use the short escapes, everything non-ASCII is \uXXXX
/// (non-BMP as a surrogate pair), exactly as CPython emits them.
pub fn dump(value: &Value, comma: &str, colon: &str, sort_keys: bool) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if sort_keys {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let inner: Vec<String> =
                entries.iter().map(|(key, item)| format!("{}{}{}", dump_string(key), colon, dump(item, comma, colon, sort_keys))).collect();
            format!("{{{}}}", inner.join(comma))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(|item| dump(item, comma, colon, sort_keys)).collect();
            format!("[{}]", inner.join(comma))
        }
        Value::String(text) => dump_string(text),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => {
            if *flag {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Null => "null".to_string(),
    }
}

pub fn dump_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 || (ch as u32) == 0x7f => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch if (ch as u32) < 0x7f => out.push(ch),
            ch => {
                let mut encoded = [0u16; 2];
                for unit in ch.encode_utf16(&mut encoded) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
    out
}

/// `json.dumps(value, indent=indent, sort_keys=true)` as CPython writes it: newline and indent
/// after each comma and opening bracket, `": "` after a key, empty containers collapsed.
pub fn py_dumps_indent(value: &Value, indent: usize) -> String {
    let mut out = String::new();
    dump_indent(value, indent, 0, true, &mut out);
    out
}

/// json.dumps(value, indent=N) without sort_keys: the keys stay in insertion order.
pub fn py_dumps_indent_unsorted(value: &Value, indent: usize) -> String {
    let mut out = String::new();
    dump_indent(value, indent, 0, false, &mut out);
    out
}

fn dump_indent(value: &Value, indent: usize, depth: usize, sort: bool, out: &mut String) {
    let pad = |depth: usize| " ".repeat(indent * depth);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => out.push_str(&dump_string(text)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&pad(depth + 1));
                dump_indent(item, indent, depth + 1, sort, out);
            }
            out.push('\n');
            out.push_str(&pad(depth));
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut keys: Vec<&String> = map.keys().collect();
            if sort {
                keys.sort();
            }
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&pad(depth + 1));
                out.push_str(&dump_string(key));
                out.push_str(": ");
                dump_indent(&map[*key], indent, depth + 1, sort, out);
            }
            out.push('\n');
            out.push_str(&pad(depth));
            out.push('}');
        }
    }
}

/// `json.dumps(value, ensure_ascii=False)` with the Python default separators: non-ASCII characters
/// written as themselves, everything else as `py_dumps`.
pub fn py_dumps_utf8(value: &Value) -> String {
    dump_utf8(value, ", ", ": ", false)
}

/// `json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`: the canonical form
/// a sealed record's hash covers.
pub fn py_dumps_canonical_utf8(value: &Value) -> String {
    dump_utf8(value, ",", ":", true)
}

/// `json.dumps(value, ensure_ascii=False, sort_keys=True)` with the Python default separators: the
/// form the golden recordings write one line per step.
pub fn py_dumps_sorted_utf8(value: &Value) -> String {
    dump_utf8(value, ", ", ": ", true)
}

fn dump_utf8(value: &Value, comma: &str, colon: &str, sort_keys: bool) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if sort_keys {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let inner: Vec<String> = entries
                .iter()
                .map(|(key, item)| format!("{}{}{}", dump_string_utf8(key), colon, dump_utf8(item, comma, colon, sort_keys)))
                .collect();
            format!("{{{}}}", inner.join(comma))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(|item| dump_utf8(item, comma, colon, sort_keys)).collect();
            format!("[{}]", inner.join(comma))
        }
        Value::String(text) => dump_string_utf8(text),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => {
            if *flag {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Null => "null".to_string(),
    }
}

fn dump_string_utf8(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 || (ch as u32) == 0x7f => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// `json.dumps(value, sort_keys=True)` with the Python default separators — the key form of the
/// native differential's recorded calls.
pub fn dump_sorted_spaced(value: &Value) -> String {
    dump(value, ", ", ": ", true)
}
