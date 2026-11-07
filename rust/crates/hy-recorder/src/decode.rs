//! Bytes a probe captured turned into values (`runtime_decode.py`), over JSON rather than Python objects: the capture grammar, a hit's
//! decoded captures and the fields of a typed read. The pure pieces are `hy_runtime::decode`.

use crate::error::{Result, RunnerError};
use crate::py;
use hy_runtime::decode::{
    MAX_CAPTURES, Raw, Scalar, float_repr, from_hex, hex_spaced, is_register_name, scalar, unpack, utf8_text, utf16_text,
};
use hy_store::config::{py_str, py_truthy};
use serde_json::{Map, Value, json};

const TEXT: [&str; 3] = ["utf8", "utf16", "hex"];
const CAPTURE_KEYS: [&str; 8] = ["arg", "reg", "deref", "size", "as", "fields", "names", "label"];

fn is_plain_int(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

/// Python's name of a JSON value's type.
fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(number) if number.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `normalize`: the checked capture list of a probe.
pub fn normalize(captures: Option<&Value>) -> Result<Vec<Value>> {
    let Some(captures) = captures.filter(|c| !c.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(rows) = captures.as_array().filter(|rows| rows.len() <= MAX_CAPTURES) else {
        return Err(RunnerError::value(format!("capture must be a list of at most {MAX_CAPTURES} argument captures")));
    };
    rows.iter().enumerate().map(|(index, item)| normalize_one(index, item)).collect()
}

/// A struct capture's fields, and how many bytes they need.
fn struct_fields(index: usize, item: &Map<String, Value>) -> Result<(Vec<Value>, i64)> {
    // `for field in item.get("fields") or []`: a text or an object is iterated (its characters or keys, none a field)
    let listed = match item.get("fields").filter(|f| py_truthy(f)) {
        None => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(Value::String(_) | Value::Object(_)) => {
            return Err(RunnerError::value(format!("capture {index} struct fields need name, offset and a scalar type")));
        }
        Some(other) => return Err(RunnerError::new("TypeError", format!("'{}' object is not iterable", type_name(other)))),
    };
    let mut fields = Vec::with_capacity(listed.len());
    let mut needed = 0;
    for field in listed {
        let found = field.get("type").map_or_else(String::new, py_str);
        let (Some(name), Some(found)) = (field.get("name").and_then(Value::as_str), scalar(&found)) else {
            return Err(RunnerError::value(format!("capture {index} struct fields need name, offset and a scalar type")));
        };
        let offset = py::int_or(field.as_object().unwrap_or(&Map::new()), "offset", 0)?;
        fields.push(json!({"name": name, "offset": offset, "type": found.name()}));
        needed = i64::max(needed, offset + found.size() as i64);
    }
    if fields.is_empty() {
        return Err(RunnerError::value(format!("capture {index} struct needs fields")));
    }
    Ok((fields, needed))
}

fn normalize_one(index: usize, item: &Value) -> Result<Value> {
    let Some(item) = item.as_object().filter(|map| map.keys().all(|key| CAPTURE_KEYS.contains(&key.as_str()))) else {
        return Err(RunnerError::value(format!("capture {index} accepts arg or reg, deref, size, as, fields, names, label")));
    };
    let present = |key: &str| item.get(key).filter(|value| !value.is_null());
    let (arg, reg) = (present("arg"), present("reg"));
    if let Some(reg) = reg {
        // A register by name; the probe refuses a name the target's architecture does not have.
        if arg.is_some() || !reg.as_str().is_some_and(is_register_name) {
            return Err(RunnerError::value(format!("capture {index}: reg is one register name (e.g. ecx, rdx), instead of arg")));
        }
    } else if !arg.is_some_and(|a| is_plain_int(a) && a.as_i64().is_some_and(|n| (0..=7).contains(&n))) {
        return Err(RunnerError::value(format!("capture {index} needs arg 0..7 or reg")));
    }
    let deref = item.get("deref").cloned().unwrap_or_else(|| json!([]));
    let deref_ok = deref.as_array().is_some_and(|rows| {
        rows.len() <= 4 && rows.iter().all(|x| is_plain_int(x) && x.as_i64().is_some_and(|n| (0..1 << 20).contains(&n)))
    });
    if !deref_ok {
        return Err(RunnerError::value(format!("capture {index} deref is up to 4 offsets: read a pointer at each")));
    }
    let mut kind = item.get("as").map_or_else(|| "hex".to_owned(), py_str);
    let mut fields = Vec::new();
    let needed = if kind == "struct" {
        let (found, needed) = struct_fields(index, item)?;
        fields = found;
        needed
    } else if TEXT.contains(&kind.as_str()) {
        0
    } else if let Some(found) = scalar(&kind) {
        kind = found.name().to_owned();
        found.size() as i64
    } else {
        return Err(RunnerError::value(format!("capture {index}: unknown decoder {kind}")));
    };
    let size = py::int_or(item, "size", if needed == 0 { 256 } else { needed })?;
    if !(needed..=4096).contains(&size) || size < 1 {
        return Err(RunnerError::value(format!("capture {index} size must be 1..4096 and cover its decoder")));
    }
    let empty = Map::new();
    let names = match item.get("names").filter(|n| py_truthy(n)) {
        None => &empty,
        Some(names) => names
            .as_object()
            .filter(|map| map.len() <= 100_000)
            .ok_or_else(|| RunnerError::value(format!("capture {index} names maps values to names")))?,
    };
    let mut clean_names = Map::new();
    for (key, value) in names {
        clean_names.insert(py::int_base0(&json!(key))?.to_string(), json!(py_str(value)));
    }
    let label: String = item.get("label").map_or_else(String::new, py_str).chars().take(64).collect();
    let value_only = deref.as_array().is_some_and(Vec::is_empty) && Scalar::from_canonical(&kind).is_some() && size <= 8;
    Ok(json!({"arg": arg, "reg": reg, "deref": deref, "size": size, "as": kind, "fields": fields, "names": clean_names, "label": label,
        "value_only": value_only}))
}

/// A float as JSON: a non-finite one is its `repr`, as the event log writes it.
fn float_value(value: f64) -> Value {
    if value.is_finite() { json!(value) } else { json!(float_repr(value)) }
}

fn raw_value(raw: Raw) -> Value {
    match raw {
        Raw::Int(v) => json!(v),
        Raw::Uint(v) => json!(v),
        Raw::Float(v) => float_value(v),
        Raw::Bool(v) => json!(v),
        Raw::Pointer(v) => json!(py::hex(v)),
    }
}

fn unpacked(kind: Scalar, data: &[u8], offset: usize) -> std::result::Result<Value, String> {
    unpack(kind, data, offset).map(raw_value).map_err(|error| error.to_string())
}

/// `decode`: one captured buffer as its declared value.
fn decode(spec: &Value, data: &[u8]) -> std::result::Result<Value, String> {
    let kind = spec.get("as").and_then(Value::as_str).unwrap_or("hex");
    match kind {
        "utf8" => return Ok(json!(utf8_text(data))),
        "utf16" => return Ok(json!(utf16_text(data))),
        "hex" => return Ok(json!(hex_spaced(data))),
        "struct" => {
            let mut out = Map::new();
            for field in spec.get("fields").and_then(Value::as_array).into_iter().flatten() {
                let typed = field.get("type").and_then(Value::as_str).and_then(Scalar::from_canonical);
                let offset = field.get("offset").and_then(Value::as_i64).unwrap_or(0);
                let Some(typed) = typed else {
                    continue;
                };
                let (size, length) = (typed.size() as i64, data.len() as i64);
                if offset.saturating_add(size) > length {
                    continue;
                }
                // `struct.unpack_from(form, data, offset)`: a negative offset counts from the end of the buffer
                let at = match usize::try_from(offset) {
                    Ok(at) => at,
                    Err(_) if offset + length < 0 => return Err(format!("offset {offset} out of range for {length}-byte buffer")),
                    Err(_) if -offset < size => return Err(format!("not enough data to unpack {size} bytes at offset {offset}")),
                    Err(_) => (offset + length) as usize,
                };
                out.insert(field.get("name").map_or_else(String::new, py_str), unpacked(typed, data, at)?);
            }
            return Ok(Value::Object(out));
        }
        _ => {}
    }
    let typed = Scalar::from_canonical(kind).ok_or_else(|| format!("unknown decoder {kind}"))?;
    let value = unpacked(typed, data, 0)?;
    let Some(names) = spec.get("names").and_then(Value::as_object).filter(|names| !names.is_empty()) else {
        return Ok(value);
    };
    let key = match value.as_str() {
        Some(pointer) => u64::from_str_radix(pointer.trim_start_matches("0x"), 16).map_or_else(|_| pointer.to_owned(), |v| v.to_string()),
        None => py_str(&value),
    };
    Ok(json!({"value": value, "name": names.get(&key)}))
}

/// `decode_event`: a hit's captures against the probe's specs.
pub fn decode_event(specs: &[Value], captures: &[Value]) -> Vec<Value> {
    specs
        .iter()
        .zip(captures)
        .map(|(spec, captured)| {
            let mut row = Map::new();
            match spec.get("reg").filter(|reg| py_truthy(reg)) {
                Some(reg) => row.insert("reg".into(), reg.clone()),
                None => row.insert("arg".into(), spec.get("arg").cloned().unwrap_or(Value::Null)),
            };
            if let Some(label) = spec.get("label").filter(|label| py_truthy(label)) {
                row.insert("label".into(), label.clone());
            }
            match captured.get("error").filter(|error| py_truthy(error)) {
                Some(error) => {
                    row.insert("error".into(), error.clone());
                }
                None if !captured.is_object() => {
                    row.insert("error".into(), json!("not captured"));
                }
                None => {
                    row.insert("pointer".into(), captured.get("pointer").cloned().unwrap_or(Value::Null));
                    let text = captured.get("hex").and_then(Value::as_str).unwrap_or("");
                    let data = from_hex(text).ok_or_else(|| "non-hexadecimal number found in fromhex() arg".to_owned());
                    match data.and_then(|data| decode(spec, &data)) {
                        Ok(value) => row.insert("value".into(), value),
                        Err(why) => row.insert("error".into(), json!(format!("decode: {why}"))),
                    };
                }
            }
            Value::Object(row)
        })
        .collect()
}

/// `data[offset:offset + size]` with Python's slice rules.
fn py_slice(data: &[u8], offset: i64, size: i64) -> &[u8] {
    let len = data.len() as i64;
    let clamp = |at: i64| if at < 0 { (at + len).max(0) } else { at.min(len) };
    let (start, stop) = (clamp(offset), clamp(offset.saturating_add(size)));
    if start < stop { &data[start as usize..stop as usize] } else { &[] }
}

/// `layout_values`: each field of a layout from the bytes read at its object.
pub fn layout_values(fields: &[Value], data: &[u8]) -> Result<Vec<Value>> {
    let mut rows = Vec::with_capacity(fields.len());
    for field in fields {
        let map = field
            .as_object()
            .ok_or_else(|| RunnerError::new("AttributeError", format!("'{}' object has no attribute 'get'", type_name(field))))?;
        let kind = scalar(&map.get("type").map_or_else(String::new, py_str));
        let offset = map.get("offset").ok_or_else(|| RunnerError::new("KeyError", "'offset'")).and_then(py::int)?;
        let size = match map.get("size").filter(|s| py_truthy(s)) {
            Some(size) => py::int(size)?,
            None => kind.map_or(0, |k| k.size() as i64),
        };
        let mut row = Map::new();
        row.insert("name".into(), map.get("name").cloned().unwrap_or(Value::Null));
        let shown = if offset < 0 { format!("-{}", py::hex(offset.unsigned_abs())) } else { py::hex(offset as u64) };
        row.insert("offset".into(), json!(shown));
        row.insert("type".into(), map.get("type").cloned().unwrap_or(Value::Null));
        let chunk = py_slice(data, offset, size);
        if let Some(named) = map.get("enum").filter(|e| py_truthy(e)) {
            row.insert("type".into(), named.clone());
        }
        match kind.filter(|k| chunk.len() >= k.size()) {
            Some(kind) => {
                let value = unpacked(kind, chunk, 0).map_err(|why| RunnerError::new("error", why))?;
                if let Some(names) = map.get("names").and_then(Value::as_object) {
                    let key = py_str(&value);
                    let name = names.get(&key).cloned().unwrap_or_else(|| json!(format!("(no member {key})")));
                    row.insert("name".into(), name);
                }
                row.insert("value".into(), value);
            }
            None => {
                row.insert("bytes".into(), json!(hex_spaced(chunk)));
            }
        }
        rows.push(Value::Object(row));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse(captures: Value) -> String {
        normalize(Some(&captures)).unwrap_err().message
    }

    #[test]
    fn the_grammar_refuses_with_the_python_words() {
        assert_eq!(refuse(json!({})), "capture must be a list of at most 4 argument captures");
        assert_eq!(refuse(json!([{"bad": 1}])), "capture 0 accepts arg or reg, deref, size, as, fields, names, label");
        assert_eq!(refuse(json!([{"arg": 1, "reg": "ecx"}])), "capture 0: reg is one register name (e.g. ecx, rdx), instead of arg");
        assert_eq!(refuse(json!([{"arg": true}])), "capture 0 needs arg 0..7 or reg");
        assert_eq!(refuse(json!([{"arg": 8}])), "capture 0 needs arg 0..7 or reg");
        assert_eq!(refuse(json!([{"arg": 0, "deref": [true]}])), "capture 0 deref is up to 4 offsets: read a pointer at each");
        assert_eq!(refuse(json!([{"arg": 0, "as": "struct"}])), "capture 0 struct needs fields");
        assert_eq!(
            refuse(json!([{"arg": 0, "as": "struct", "fields": [{"name": "a"}]}])),
            "capture 0 struct fields need name, offset and a scalar type"
        );
        assert_eq!(refuse(json!([{"arg": 0, "as": "nope"}])), "capture 0: unknown decoder nope");
        assert_eq!(refuse(json!([{"arg": 0, "as": "u32", "size": 2}])), "capture 0 size must be 1..4096 and cover its decoder");
    }

    #[test]
    fn a_capture_normalizes_to_the_python_shape() {
        let clean = normalize(Some(&json!([{"arg": 1, "deref": [0], "size": 8, "as": "utf8", "label": "path"}]))).unwrap();
        assert_eq!(
            clean[0],
            json!({"arg": 1, "reg": null, "deref": [0], "size": 8, "as": "utf8", "fields": [], "names": {}, "label": "path", "value_only": false})
        );
        let plain = normalize(Some(&json!([{"arg": 2, "as": "float", "names": {"0x10": "x"}}]))).unwrap();
        assert_eq!(plain[0]["as"], "f32");
        assert_eq!(plain[0]["size"], 4);
        assert_eq!(plain[0]["value_only"], true);
        assert_eq!(plain[0]["names"], json!({"16": "x"}));
        assert_eq!(normalize(None).unwrap(), Vec::<Value>::new());
    }

    #[test]
    fn a_hit_decodes_each_capture_or_says_why_not() {
        let specs =
            normalize(Some(&json!([{"arg": 1, "as": "u32"}, {"reg": "rcx", "as": "utf8", "label": "name"}, {"arg": 0, "as": "u64"}])))
                .unwrap();
        let rows = decode_event(
            &specs,
            &[
                json!({"pointer": "0x1", "hex": "2a000000"}),
                json!({"pointer": "0x2", "hex": "414243"}),
                json!({"pointer": "0x3", "error": "unreadable 8 bytes"}),
            ],
        );
        assert_eq!(rows[0], json!({"arg": 1, "pointer": "0x1", "value": 42}));
        assert_eq!(rows[1], json!({"reg": "rcx", "label": "name", "pointer": "0x2", "value": "ABC"}));
        assert_eq!(rows[2], json!({"arg": 0, "error": "unreadable 8 bytes"}));
        let short = decode_event(&specs[..1], &[json!({"pointer": "0x1", "hex": "2a"})]);
        assert!(short[0]["error"].as_str().unwrap().starts_with("decode: unpack_from requires a buffer of at least 4 bytes"), "{short:?}");
    }

    #[test]
    fn a_layout_reads_values_members_and_raw_bytes() {
        let data = [7, 0, 0, 0, 1, 2];
        let rows = layout_values(
            &[
                json!({"name": "a", "offset": 0, "type": "u32"}),
                json!({"name": "kind", "offset": 0, "type": "u32", "enum": "Kind", "names": {"7": "Seven"}}),
                json!({"name": "kind2", "offset": 0, "type": "u8", "names": {"9": "Nine"}}),
                json!({"name": "blob", "offset": 4, "type": "Thing", "size": 8}),
                json!({"name": "off", "offset": 40, "type": "u32"}),
            ],
            &data,
        )
        .unwrap();
        assert_eq!(rows[0], json!({"name": "a", "offset": "0x0", "type": "u32", "value": 7}));
        assert_eq!(rows[1], json!({"name": "Seven", "offset": "0x0", "type": "Kind", "value": 7}));
        assert_eq!(rows[2]["name"], "(no member 7)");
        assert_eq!(rows[3], json!({"name": "blob", "offset": "0x4", "type": "Thing", "bytes": "01 02"}));
        assert_eq!(rows[4], json!({"name": "off", "offset": "0x28", "type": "u32", "bytes": ""}));
    }
}
