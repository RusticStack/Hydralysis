//! `hy_runtime::decode` against the Python implementation's recorded answers
//! (`rust/tests-data/python-parity/runtime_decode.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.runtime_decode`; replaces the decode half of `tests/test_rust_parity_runtime.py`).
//!
//! The Python test called the pyo3 bindings `decode_normalize`, `decode_value`, `decode_event` and `decode_layout_values`
//! (`rust/crates/hy-rt-py/src/decode.rs`), which read the Python objects with exact-type checks and build the answer
//! around the `hy_runtime::decode` primitives (`scalar`, `unpack`, `utf8_text`, `utf16_text`, `hex_spaced`, `from_hex`,
//! `parse_int_base0`, `is_register_name`, `float_repr`). That reading is reproduced here over the fixture's tagged JSON,
//! step for step and in the binding's order, so the primitives are held to Python's answers as before. `Unmodelled` (the
//! binding declined; Python answered) is allowed unless a case says `must_answer`; a `ValueError` or an answer must equal
//! Python's type and message or `json.dumps` text byte for byte (`NaN` and `Infinity` included).

use hy_runtime::decode::{
    self as core, MAX_ARG, MAX_CAPTURES, MAX_FIELD_OFFSET, MAX_LABEL, MAX_NAMES, MAX_OFFSET, MAX_SIZE, Raw, Scalar, ShortBuffer,
};
use hy_runtime::snapshot::write_string;
use serde_json::{Map, Value, json};
use std::path::Path;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/runtime_decode.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "runtime_decode");
    document["value"].clone()
}

// ---- the Python values of a case -----------------------------------------------------------------------------------------

/// A fixture value as the Python object it stands for (see `tools/python_parity/_tagged.py`).
enum In<'a> {
    Null,
    Bool(bool),
    Int(i128),
    BigInt,
    Float(f64),
    Str(&'a str),
    Bytes(Vec<u8>),
    Tuple(&'a [Value]),
    List(&'a [Value]),
    Dict(&'a Map<String, Value>),
}

fn tag<'a>(map: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    map.get(name).filter(|_| map.len() == 1)
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("lower-case hex")).collect()
}

fn view(value: &Value) -> In<'_> {
    match value {
        Value::Null => In::Null,
        Value::Bool(b) => In::Bool(*b),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => In::Int(i128::from(i)),
            (None, Some(u)) => In::Int(i128::from(u)),
            _ => In::Float(n.as_f64().expect("a float")),
        },
        Value::String(s) => In::Str(s),
        Value::Array(items) => In::List(items),
        Value::Object(map) => {
            if tag(map, "$bigint").is_some() {
                In::BigInt
            } else if let Some(text) = tag(map, "$hex") {
                In::Bytes(hex_bytes(text.as_str().expect("hex text")))
            } else if let Some(items) = tag(map, "$tuple") {
                In::Tuple(items.as_array().expect("a tuple's items"))
            } else if let Some(word) = tag(map, "$float") {
                In::Float(match word.as_str() {
                    Some("nan") => f64::NAN,
                    Some("inf") => f64::INFINITY,
                    _ => f64::NEG_INFINITY,
                })
            } else {
                In::Dict(map)
            }
        }
    }
}

/// Python's `bool(value)`.
fn truthy(value: &Value) -> bool {
    match view(value) {
        In::Null => false,
        In::Bool(b) => b,
        In::Int(n) => n != 0,
        In::BigInt => true,
        In::Float(f) => f != 0.0,
        In::Str(s) => !s.is_empty(),
        In::Bytes(b) => !b.is_empty(),
        In::Tuple(items) | In::List(items) => !items.is_empty(),
        In::Dict(map) => !map.is_empty(),
    }
}

// ---- the answer, as Python objects -----------------------------------------------------------------------------------

/// A Python answer: what `json.dumps` writes.
#[derive(Clone)]
enum Out {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    List(Vec<Out>),
    Dict(Vec<(String, Out)>),
}

impl Out {
    fn dict() -> Self {
        Out::Dict(Vec::new())
    }

    /// `dict[key] = value`: a known key keeps its place.
    fn set(&mut self, key: &str, value: Out) {
        let Out::Dict(entries) = self else { panic!("not a dict") };
        match entries.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value,
            None => entries.push((key.to_owned(), value)),
        }
    }

    fn text(text: impl Into<String>) -> Self {
        Out::Str(text.into())
    }
}

/// An input value handed back as it is.
fn passed(value: &Value) -> Out {
    match view(value) {
        In::Null => Out::Null,
        In::Bool(b) => Out::Bool(b),
        In::Int(n) => Out::Int(n),
        In::Float(f) => Out::Float(f),
        In::Str(s) => Out::text(s),
        In::List(items) | In::Tuple(items) => Out::List(items.iter().map(passed).collect()),
        In::Dict(map) => Out::Dict(map.iter().map(|(k, v)| (k.clone(), passed(v))).collect()),
        In::BigInt | In::Bytes(_) => panic!("an answer that hands back {value}: not in the recorded cases"),
    }
}

fn passed_opt(value: Option<&Value>) -> Out {
    value.map_or(Out::Null, passed)
}

/// `json.dumps(value)` with Python's defaults (`", "`, `": "`, `ensure_ascii`, `NaN` and `Infinity` allowed).
fn dumps(value: &Out, out: &mut String) {
    match value {
        Out::Null => out.push_str("null"),
        Out::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Out::Int(n) => out.push_str(&n.to_string()),
        Out::Float(f) if f.is_nan() => out.push_str("NaN"),
        Out::Float(f) if f.is_infinite() => out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" }),
        Out::Float(f) => out.push_str(&core::float_repr(*f)),
        Out::Str(s) => write_string(s, out),
        Out::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps(item, out);
            }
            out.push(']');
        }
        Out::Dict(entries) => {
            out.push('{');
            for (i, (key, item)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_string(key, out);
                out.push_str(": ");
                dumps(item, out);
            }
            out.push('}');
        }
    }
}

// ---- the binding (rust/crates/hy-rt-py/src/decode.rs), over the fixture's values -----------------------------------------

/// How the binding ended other than with an answer.
enum Fail {
    /// `Unmodelled`: the Python answers instead.
    Unmodelled,
    /// A `ValueError` with Python's text.
    Value(String),
}

type Res<T> = Result<T, Fail>;

fn invalid<T>(message: String) -> Res<T> {
    Err(Fail::Value(message))
}

/// The binding's `plain`: the exact JSON-like types; a big integer, bytes or a tuple is not modelled.
fn plain(value: &Value) -> Res<In<'_>> {
    match view(value) {
        In::BigInt | In::Bytes(_) | In::Tuple(_) => Err(Fail::Unmodelled),
        other => Ok(other),
    }
}

fn exact_str(value: &Value) -> Res<&str> {
    match view(value) {
        In::Str(s) => Ok(s),
        _ => Err(Fail::Unmodelled),
    }
}

fn int_of(value: &Value) -> Res<i64> {
    match plain(value)? {
        In::Int(n) => i64::try_from(n).map_err(|_| Fail::Unmodelled),
        _ => Err(Fail::Unmodelled),
    }
}

fn exact_dict(value: &Value) -> Res<&Map<String, Value>> {
    match view(value) {
        In::Dict(map) => Ok(map),
        _ => Err(Fail::Unmodelled),
    }
}

fn exact_list(value: &Value) -> Res<&[Value]> {
    match view(value) {
        In::List(items) => Ok(items),
        _ => Err(Fail::Unmodelled),
    }
}

fn bytes_of(value: &Value) -> Res<Vec<u8>> {
    match view(value) {
        In::Bytes(bytes) => Ok(bytes),
        _ => Err(Fail::Unmodelled),
    }
}

fn accepts_message(index: usize) -> String {
    format!("capture {index} accepts arg or reg, deref, size, as, fields, names, label")
}

#[derive(Default)]
struct Slots<'a> {
    arg: Option<&'a Value>,
    reg: Option<&'a Value>,
    deref: Option<&'a Value>,
    size: Option<&'a Value>,
    kind: Option<&'a Value>,
    fields: Option<&'a Value>,
    names: Option<&'a Value>,
    label: Option<&'a Value>,
}

fn slots_of(index: usize, item: &Map<String, Value>) -> Res<Slots<'_>> {
    let mut slots = Slots::default();
    for (key, value) in item {
        let slot = match key.as_str() {
            "arg" => &mut slots.arg,
            "reg" => &mut slots.reg,
            "deref" => &mut slots.deref,
            "size" => &mut slots.size,
            "as" => &mut slots.kind,
            "fields" => &mut slots.fields,
            "names" => &mut slots.names,
            "label" => &mut slots.label,
            _ => return invalid(accepts_message(index)),
        };
        *slot = Some(value);
    }
    Ok(slots)
}

fn deref_of(index: usize, deref: Option<&Value>) -> Res<Out> {
    let error = || invalid(format!("capture {index} deref is up to 4 offsets: read a pointer at each"));
    let Some(deref) = deref else { return Ok(Out::List(Vec::new())) };
    let In::List(list) = view(deref) else {
        plain(deref)?;
        return error();
    };
    if list.len() > 4 {
        return error();
    }
    for offset in list {
        match plain(offset)? {
            In::Int(n) if (0..i128::from(MAX_OFFSET)).contains(&n) => {}
            _ => return error(),
        }
    }
    Ok(passed(deref))
}

struct Field {
    name: String,
    offset: i64,
    scalar: Scalar,
}

fn fields_of(index: usize, fields: Option<&Value>) -> Res<Vec<Field>> {
    let error = || invalid(format!("capture {index} struct fields need name, offset and a scalar type"));
    let listed = match fields {
        None => return Ok(Vec::new()),
        Some(value) => match plain(value)? {
            In::List(list) => list,
            _ if !truthy(value) => return Ok(Vec::new()),
            _ => return Err(Fail::Unmodelled),
        },
    };
    let mut out = Vec::with_capacity(listed.len());
    for field in listed {
        let In::Dict(field) = view(field) else {
            plain(field)?;
            return error();
        };
        let type_name = match field.get("type") {
            None => String::new(),
            Some(value) => exact_str(value)?.to_owned(),
        };
        let name = field.get("name").and_then(Value::as_str);
        let (Some(name), Some(scalar)) = (name, core::scalar(&type_name)) else { return error() };
        let offset = match field.get("offset") {
            None => 0,
            Some(value) => int_of(value)?,
        };
        if offset.abs() > MAX_FIELD_OFFSET {
            return Err(Fail::Unmodelled);
        }
        out.push(Field { name: name.to_owned(), offset, scalar });
    }
    Ok(out)
}

fn name_text(value: &Value) -> Res<Out> {
    Ok(match plain(value)? {
        In::Str(s) => Out::text(s),
        In::Int(n) => Out::text(n.to_string()),
        In::Bool(true) => Out::text("True"),
        In::Bool(false) => Out::text("False"),
        In::Null => Out::text("None"),
        _ => return Err(Fail::Unmodelled),
    })
}

fn names_of(index: usize, names: Option<&Value>) -> Res<Out> {
    let mut out = Out::dict();
    let Some(names) = names else { return Ok(out) };
    match plain(names)? {
        In::Dict(listed) => {
            if listed.len() > MAX_NAMES {
                return invalid(format!("capture {index} names maps values to names"));
            }
            for (key, value) in listed {
                let number = core::parse_int_base0(key).ok_or(Fail::Unmodelled)?;
                out.set(&number.to_string(), name_text(value)?);
            }
            Ok(out)
        }
        _ if !truthy(names) => Ok(out),
        _ => invalid(format!("capture {index} names maps values to names")),
    }
}

fn label_of(label: Option<&Value>) -> Res<Out> {
    let Some(label) = label else { return Ok(Out::text("")) };
    Ok(Out::text(exact_str(label)?.chars().take(MAX_LABEL).collect::<String>()))
}

fn normalize_one(index: usize, item: &Value) -> Res<Out> {
    let In::Dict(item) = view(item) else {
        plain(item)?;
        return invalid(accepts_message(index));
    };
    let slots = slots_of(index, item)?;
    let arg = slots.arg.filter(|a| !a.is_null());
    let reg = slots.reg.filter(|r| !r.is_null());
    if let Some(reg) = reg {
        let valid = arg.is_none() && matches!(plain(reg)?, In::Str(s) if core::is_register_name(s));
        if !valid {
            return invalid(format!("capture {index}: reg is one register name (e.g. ecx, rdx), instead of arg"));
        }
    } else {
        let in_range = match arg {
            Some(arg) => matches!(plain(arg)?, In::Int(n) if (0..=i128::from(MAX_ARG)).contains(&n)),
            None => false,
        };
        if !in_range {
            return invalid(format!("capture {index} needs arg 0..7 or reg"));
        }
    }
    let deref = deref_of(index, slots.deref)?;
    let kind_text = match slots.kind {
        None => "hex",
        Some(kind) => exact_str(kind)?,
    };
    let mut fields = Vec::new();
    let needed: i64;
    let kind: String;
    let mut scalar_kind = false;
    if kind_text == "struct" {
        fields = fields_of(index, slots.fields)?;
        if fields.is_empty() {
            return invalid(format!("capture {index} struct needs fields"));
        }
        needed = fields.iter().map(|f| f.offset + f.scalar.size() as i64).max().unwrap_or(0);
        kind = kind_text.to_owned();
    } else if matches!(kind_text, "utf8" | "utf16" | "hex") {
        needed = 0;
        kind = kind_text.to_owned();
    } else if let Some(scalar) = core::scalar(kind_text) {
        needed = scalar.size() as i64;
        kind = scalar.name().to_owned();
        scalar_kind = true;
    } else {
        return invalid(format!("capture {index}: unknown decoder {kind_text}"));
    }
    let size = match slots.size {
        None if needed != 0 => needed,
        None => 256,
        Some(size) => int_of(size)?,
    };
    if !(needed <= size && size <= MAX_SIZE) || size < 1 {
        return invalid(format!("capture {index} size must be 1..4096 and cover its decoder"));
    }
    let names = names_of(index, slots.names)?;
    let label = label_of(slots.label)?;
    let field_rows = fields
        .iter()
        .map(|field| {
            Out::Dict(vec![
                ("name".into(), Out::text(field.name.clone())),
                ("offset".into(), Out::Int(i128::from(field.offset))),
                ("type".into(), Out::text(field.scalar.name())),
            ])
        })
        .collect();
    let deref_empty = matches!(&deref, Out::List(items) if items.is_empty());
    Ok(Out::Dict(vec![
        ("arg".into(), passed_opt(arg)),
        ("reg".into(), passed_opt(reg)),
        ("deref".into(), deref),
        ("size".into(), Out::Int(i128::from(size))),
        ("as".into(), Out::text(kind)),
        ("fields".into(), Out::List(field_rows)),
        ("names".into(), names),
        ("label".into(), label),
        ("value_only".into(), Out::Bool(deref_empty && scalar_kind && size <= 8)),
    ]))
}

/// `decode_normalize(captures)`.
fn normalize(captures: &Value) -> Res<Out> {
    let items = match plain(captures)? {
        In::Null => return Ok(Out::List(Vec::new())),
        In::List(list) if list.len() <= MAX_CAPTURES => list,
        _ => return invalid(format!("capture must be a list of at most {MAX_CAPTURES} argument captures")),
    };
    items.iter().enumerate().map(|(index, item)| normalize_one(index, item)).collect::<Res<Vec<_>>>().map(Out::List)
}

enum Decoder {
    Utf8,
    Utf16,
    Hex,
    Struct(Vec<Field>),
    Scalar(Scalar),
}

struct Spec<'a> {
    dict: &'a Map<String, Value>,
    decoder: Decoder,
}

impl<'a> Spec<'a> {
    fn read(spec: &'a Value) -> Res<Self> {
        let dict = exact_dict(spec)?;
        let kind = exact_str(dict.get("as").ok_or(Fail::Unmodelled)?)?;
        let decoder = match kind {
            "utf8" => Decoder::Utf8,
            "utf16" => Decoder::Utf16,
            "hex" => Decoder::Hex,
            "struct" => {
                let mut fields = Vec::new();
                for field in exact_list(dict.get("fields").ok_or(Fail::Unmodelled)?)? {
                    let field = exact_dict(field)?;
                    let name = field.get("name").ok_or(Fail::Unmodelled)?;
                    let offset = int_of(field.get("offset").ok_or(Fail::Unmodelled)?)?;
                    let kind = exact_str(field.get("type").ok_or(Fail::Unmodelled)?)?;
                    let scalar = Scalar::from_canonical(kind).ok_or(Fail::Unmodelled)?;
                    if offset < 0 {
                        return Err(Fail::Unmodelled);
                    }
                    fields.push(Field { name: exact_str(name)?.to_owned(), offset, scalar });
                }
                Decoder::Struct(fields)
            }
            other => Decoder::Scalar(Scalar::from_canonical(other).ok_or(Fail::Unmodelled)?),
        };
        Ok(Self { dict, decoder })
    }
}

/// Why a buffer did not decode.
enum Failure {
    /// Python's `struct.error`.
    Short(ShortBuffer),
    Raise(Fail),
}

impl From<Fail> for Failure {
    fn from(fail: Fail) -> Self {
        Failure::Raise(fail)
    }
}

impl From<ShortBuffer> for Failure {
    fn from(short: ShortBuffer) -> Self {
        Failure::Short(short)
    }
}

fn raw_object(raw: Raw) -> Out {
    match raw {
        Raw::Int(n) => Out::Int(i128::from(n)),
        Raw::Uint(n) => Out::Int(i128::from(n)),
        Raw::Float(f) => Out::Float(f),
        Raw::Bool(b) => Out::Bool(b),
        Raw::Pointer(p) => Out::text(format!("{p:#x}")),
    }
}

fn name_key(raw: Raw) -> String {
    match raw {
        Raw::Pointer(n) | Raw::Uint(n) => n.to_string(),
        other => shown(other),
    }
}

fn shown(raw: Raw) -> String {
    match raw {
        Raw::Int(n) => n.to_string(),
        Raw::Uint(n) => n.to_string(),
        Raw::Float(f) => core::float_repr(f),
        Raw::Bool(true) => "True".to_owned(),
        Raw::Bool(false) => "False".to_owned(),
        Raw::Pointer(p) => format!("{p:#x}"),
    }
}

fn decode_spec(spec: &Spec<'_>, data: &[u8]) -> Result<Out, Failure> {
    Ok(match &spec.decoder {
        Decoder::Utf8 => Out::text(core::utf8_text(data)),
        Decoder::Utf16 => Out::text(core::utf16_text(data)),
        Decoder::Hex => Out::text(core::hex_spaced(data)),
        Decoder::Struct(fields) => {
            let mut row = Out::dict();
            for field in fields {
                let offset = usize::try_from(field.offset).map_err(|_| Fail::Unmodelled)?;
                if offset + field.scalar.size() <= data.len() {
                    row.set(&field.name, raw_object(core::unpack(field.scalar, data, offset)?));
                }
            }
            row
        }
        Decoder::Scalar(kind) => {
            let raw = core::unpack(*kind, data, 0)?;
            let value = raw_object(raw);
            let names = exact_dict(spec.dict.get("names").ok_or(Fail::Unmodelled)?)?;
            if names.is_empty() {
                return Ok(value);
            }
            Out::Dict(vec![("value".into(), value), ("name".into(), passed_opt(names.get(&name_key(raw))))])
        }
    })
}

/// `decode_value(spec, data)`.
fn decode_value(spec: &Value, data: &Value) -> Res<Out> {
    let spec = Spec::read(spec)?;
    decode_spec(&spec, &bytes_of(data)?).map_err(|failure| match failure {
        Failure::Short(_) => Fail::Unmodelled,
        Failure::Raise(fail) => fail,
    })
}

fn event_row(spec: &Value, captured: &Value) -> Res<Out> {
    let spec = Spec::read(spec)?;
    let mut row = Out::dict();
    match spec.dict.get("reg") {
        Some(reg) if truthy(reg) => row.set("reg", passed(reg)),
        _ => row.set("arg", passed(spec.dict.get("arg").ok_or(Fail::Unmodelled)?)),
    }
    let label = spec.dict.get("label").ok_or(Fail::Unmodelled)?;
    if !exact_str(label)?.is_empty() {
        row.set("label", passed(label));
    }
    let captured = match plain(captured) {
        Ok(In::Dict(dict)) => dict,
        Ok(_) if !truthy(captured) => {
            row.set("error", Out::text("not captured"));
            return Ok(row);
        }
        _ => return Err(Fail::Unmodelled),
    };
    if let Some(error) = captured.get("error").filter(|e| truthy(e)) {
        row.set("error", passed(error));
        return Ok(row);
    }
    row.set("pointer", passed_opt(captured.get("pointer")));
    let hex = match captured.get("hex") {
        None => Vec::new(),
        Some(text) => core::from_hex(exact_str(text)?).ok_or(Fail::Unmodelled)?,
    };
    match decode_spec(&spec, &hex) {
        Ok(value) => row.set("value", value),
        Err(Failure::Short(short)) => row.set("error", Out::text(format!("decode: {short}"))),
        Err(Failure::Raise(fail)) => return Err(fail),
    }
    Ok(row)
}

/// `decode_event(specs, captures)`.
fn decode_event(specs: &Value, captures: &Value) -> Res<Out> {
    let specs = exact_list(specs)?;
    let captures = match plain(captures)? {
        In::List(list) => list,
        _ if !truthy(captures) => &[],
        _ => return Err(Fail::Unmodelled),
    };
    specs.iter().zip(captures).map(|(spec, captured)| event_row(spec, captured)).collect::<Res<Vec<_>>>().map(Out::List)
}

/// `decode_layout_values(fields, data)`.
fn layout_values(fields: &Value, data: &Value) -> Res<Out> {
    let data = bytes_of(data)?;
    let mut out = Vec::new();
    for field in exact_list(fields)? {
        let field = exact_dict(field)?;
        let type_value = field.get("type");
        let type_text = match type_value {
            None => "",
            Some(value) => exact_str(value)?,
        };
        let kind = core::scalar(type_text);
        let offset = int_of(field.get("offset").ok_or(Fail::Unmodelled)?)?;
        let declared = match field.get("size") {
            None => 0,
            Some(value) => {
                plain(value)?;
                if truthy(value) { int_of(value)? } else { 0 }
            }
        };
        let size = if declared != 0 { declared } else { kind.map_or(0, |k| k.size() as i64) };
        if offset < 0 || size < 0 {
            return Err(Fail::Unmodelled);
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX)).min(data.len());
        let chunk = &data[start..end];
        let mut row = Out::dict();
        row.set("name", passed_opt(field.get("name")));
        row.set("offset", Out::text(format!("{offset:#x}")));
        row.set("type", passed_opt(type_value));
        if let Some(enum_name) = field.get("enum").filter(|e| truthy(e)) {
            row.set("type", passed(enum_name));
        }
        match kind.filter(|k| chunk.len() >= k.size()) {
            Some(kind) => {
                let raw = core::unpack(kind, chunk, 0).map_err(|_| Fail::Unmodelled)?;
                row.set("value", raw_object(raw));
                if let Some(In::Dict(names)) = field.get("names").map(view) {
                    let shown = shown(raw);
                    let named = match names.get(&shown) {
                        Some(named) => passed(named),
                        None => Out::text(format!("(no member {shown})")),
                    };
                    row.set("name", named);
                }
            }
            None => row.set("bytes", Out::text(core::hex_spaced(chunk))),
        }
        out.push(row);
    }
    Ok(Out::List(out))
}

// ---- the comparison ------------------------------------------------------------------------------------------------------

#[derive(Default, Debug)]
struct Tally {
    answered: usize,
    refused: usize,
    unmodelled: usize,
}

/// One case: Rust's outcome against Python's (`{"ok": text}` or `{"error": [type, message]}`).
fn check(section: &str, number: usize, case: &Value, function: fn(&[Value]) -> Res<Out>, tally: &mut Tally) {
    let args = case["args"].as_array().expect("arguments");
    let got = match function(args) {
        Ok(answer) => {
            let mut text = String::new();
            dumps(&answer, &mut text);
            tally.answered += 1;
            json!({"ok": text})
        }
        Err(Fail::Value(message)) => {
            tally.refused += 1;
            json!({"error": ["ValueError", message]})
        }
        Err(Fail::Unmodelled) => {
            tally.unmodelled += 1;
            assert_ne!(case["must_answer"], true, "{section} case {number}: the port must answer {args:?}");
            return;
        }
    };
    assert_eq!(got, case["python"], "{section} case {number}: Rust differs from Python for {args:?}");
}

fn normalize_args(args: &[Value]) -> Res<Out> {
    normalize(&args[0])
}

fn decode_args(args: &[Value]) -> Res<Out> {
    decode_value(&args[0], &args[1])
}

fn event_args(args: &[Value]) -> Res<Out> {
    decode_event(&args[0], &args[1])
}

fn layout_args(args: &[Value]) -> Res<Out> {
    layout_values(&args[0], &args[1])
}

fn run(value: &Value, name: &str, count: usize, function: fn(&[Value]) -> Res<Out>) -> Tally {
    let cases = value[name].as_array().unwrap_or_else(|| panic!("no section {name}"));
    assert_eq!(cases.len(), count, "{name}");
    let mut tally = Tally::default();
    for (number, case) in cases.iter().enumerate() {
        check(name, number, case, function, &mut tally);
    }
    println!("{name}: {tally:?} of {count}");
    tally
}

fn threshold(value: &Value, name: &str) -> usize {
    value["thresholds"][name].as_u64().unwrap_or_else(|| panic!("no threshold {name}")) as usize
}

#[test]
fn normalize_on_random_and_mutated_specs() {
    let value = fixture();
    let tally = run(&value, "normalize_random", 3000, normalize_args);
    assert!(tally.answered >= threshold(&value, "normalize_random_answered"), "the producers' shapes must be answered by Rust");
    assert!(tally.refused >= threshold(&value, "normalize_random_refused"), "and the refusals must be reached");
}

#[test]
fn normalize_edge_cases() {
    run(&fixture(), "normalize_edge", 33, normalize_args);
}

#[test]
fn decode_event_on_random_buffers() {
    let value = fixture();
    let tally = run(&value, "decode_event_random", 4000, event_args);
    assert!(tally.answered >= threshold(&value, "decode_event_random_answered"), "random valid specs and buffers are answered by Rust");
}

#[test]
fn decode_on_every_decoder_and_buffer_length() {
    run(&fixture(), "decode_lengths", 28 * 2 * 20, decode_args);
}

#[test]
fn decode_text_decoders_agree_on_invalid_sequences() {
    let tally = run(&fixture(), "decode_text", 21, decode_args);
    assert_eq!(tally.answered, 21);
}

#[test]
fn nonfinite_floats_decode_like_python() {
    let value = fixture();
    let cases = value["nonfinite"].as_array().expect("nonfinite");
    assert_eq!(cases.len(), 21);
    let mut tally = Tally::default();
    for (number, case) in cases.iter().enumerate() {
        let function: fn(&[Value]) -> Res<Out> = if case["function"] == "decode" { decode_args } else { layout_args };
        check("nonfinite", number, case, function, &mut tally);
    }
    assert_eq!(tally.answered, 21);
}

#[test]
fn a_negative_struct_offset_never_answers_differently() {
    run(&fixture(), "negative_offset", 1, decode_args);
}

#[test]
fn float_text_is_python_repr_for_random_doubles() {
    let value = fixture();
    let count = value["float_repr"].as_array().map_or(0, Vec::len);
    assert!(count > 2900, "3000 doubles less the NaNs: {count}");
    let tally = run(&value, "float_repr", count, layout_args);
    assert_eq!(tally.answered, count);
}

#[test]
fn decode_event_edge_cases() {
    run(&fixture(), "decode_event_edge", 29, event_args);
}

#[test]
fn layout_values_match() {
    let value = fixture();
    run(&value, "layout_random", 1500, layout_args);
    run(&value, "layout_edge", 14, layout_args);
}
