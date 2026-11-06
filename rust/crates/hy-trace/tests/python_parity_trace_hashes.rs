//! `hy_trace::hashes` against the Python implementation's recorded answers (`rust/tests-data/python-parity/trace_hashes.json`,
//! recorded by `tools/record_python_parity.py` from `hydralysis.trace_hashes`; replaces `tests/test_trace_hashes_native.py`).
//!
//! The Python test ran `trace_hashes` twice, once in Python and once routed to the pyo3 binding (`native/src/trace/hashes.rs`),
//! where the Python module still did the glue around each call: the profile codec's parse, `add_lines` / `add_manifest`, the
//! number parse of `resolve`, and the shaping of `annotate_constants`, `interpretation`, `interpret_events` and
//! `find_name_users`. That glue is rebuilt here over the public `hy_trace::hashes` API (the codec parse is
//! `Registry::add_codec`, the Rust port of `Registry.add_codec`), and every answer is compared with Python's as JSON text,
//! so key order and int-versus-text count. A refusal is compared as `[type, HashError code, str(error)]`.

use hy_trace::hashes::{
    self, CodecError, CrcParams, Dictionary, FnvVariant, Registry, Resolution, SectionBytes, annotate_constants, format_hash, parse_hash,
};
use hy_trace::pyfmt::{IntParse, is_py_space, parse_int_base0};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_hashes.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_hashes");
    document["value"].take()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().unwrap_or_else(|| panic!("not bytes: {value}"));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// An integer of the fixture that JSON cannot hold exactly (`{"$bigint": "..."}`) is handed to `parse_hash` as its digits,
/// which `parse_hash` judges as Python judges the integer (out of range).
fn untag(value: &Value) -> Value {
    match value.get("$bigint") {
        Some(digits) => digits.clone(),
        None => value.clone(),
    }
}

fn s(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not text: {value}"))
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|item| s(item).to_owned()).collect()
}

/// A Python exception as the test compared it: the type, the `HashError` code, `str(error)`.
#[derive(Debug)]
struct PyErr {
    kind: &'static str,
    code: Option<&'static str>,
    message: String,
}

impl PyErr {
    fn hash(code: &'static str, message: impl Into<String>) -> Self {
        Self { kind: "HashError", code: Some(code), message: message.into() }
    }

    fn to_value(&self) -> Value {
        json!({"error": [self.kind, self.code, self.message]})
    }
}

impl From<hy_trace::Error> for PyErr {
    fn from(error: hy_trace::Error) -> Self {
        match error {
            hy_trace::Error::Hash { code, message } => Self::hash(code, message),
            hy_trace::Error::Encode { .. } => {
                // `CodecError` words an encode failure as Python's `str(UnicodeEncodeError)`.
                Self { kind: "UnicodeEncodeError", code: None, message: CodecError::from(error).message }
            }
            hy_trace::Error::Unsupported(message) => panic!("the port declined an input the Python test fed it: {message}"),
        }
    }
}

impl From<CodecError> for PyErr {
    fn from(error: CodecError) -> Self {
        let kind = match error.code {
            "type_error" => "TypeError",
            "value_error" => "ValueError",
            _ => "HashError",
        };
        let code = (kind == "HashError").then_some(error.code);
        Self { kind, code, message: error.message }
    }
}

type Answer = Result<Value, PyErr>;

fn outcome(answer: Answer) -> Value {
    match answer {
        Ok(value) => json!({"ok": value}),
        Err(error) => error.to_value(),
    }
}

/// Python's answer equals ours as JSON text (key order kept).
#[track_caller]
fn same(expected: &Value, got: Answer, what: &str) {
    let got = outcome(got);
    let (want, have) = (expected.to_string(), got.to_string());
    assert!(want == have, "{what}\n python: {}\n   rust: {}", &want[..want.len().min(2000)], &have[..have.len().min(2000)]);
}

fn ok<T: Into<Value>>(value: hy_trace::Result<T>) -> Answer {
    value.map(Into::into).map_err(PyErr::from)
}

// ---- the glue of `trace_hashes.py` around the binding ----------------------------------------------------------------

/// `str.splitlines()`.
fn splitlines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let end = match c {
            '\r' => {
                if let Some(&(_, '\n')) = chars.peek() {
                    chars.next();
                    at + 2
                } else {
                    at + 1
                }
            }
            '\n' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}' => at + c.len_utf8(),
            _ => continue,
        };
        out.push(&text[start..at]);
        start = end;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// A `Dictionary` of `trace_hashes` with its registry: the Rust store plus the checks the Python wrapper made before it.
struct Dict {
    registry: Registry,
    listed: Vec<String>,
    inner: Dictionary,
}

impl Dict {
    fn new(registry: Registry, listed: Vec<String>) -> Self {
        let mut distinct: Vec<&String> = Vec::new();
        for name in &listed {
            if !distinct.contains(&name) {
                distinct.push(name);
            }
        }
        let algorithms = distinct.iter().map(|name| registry.get(name).expect("a known algorithm").algorithm.clone()).collect();
        let inner = Dictionary::new(algorithms, listed.clone());
        Self { registry, listed, inner }
    }

    fn compute(&self, algorithm: &str, text: &str) -> Result<u64, PyErr> {
        Ok(self.registry.get(algorithm)?.algorithm.hash_text(text)?)
    }

    fn add(&mut self, name: &Value, source: &Value) -> Result<(), PyErr> {
        let Some(name) = name.as_str() else {
            return Err(PyErr::hash("bad_name", "a dictionary name is 1..512 characters without NUL"));
        };
        let Some(source) = source.as_str() else {
            return Err(PyErr::hash("source_required", "every dictionary entry records its source"));
        };
        Ok(self.inner.add(name, source)?)
    }

    fn add_lines(&mut self, text: &str, source: &str) -> Result<usize, PyErr> {
        let lines: Vec<&str> = splitlines(text).into_iter().map(|line| line.trim_matches(is_py_space)).collect();
        let names = lines.into_iter().filter(|line| !line.is_empty() && !line.starts_with('#'));
        Ok(self.inner.add_many(names, source)?)
    }

    fn add_manifest(&mut self, paths: &[String], source: &str) -> Result<usize, PyErr> {
        let mut count = 0;
        for path in paths {
            let normal = path.replace('\\', "/");
            let base = normal.rsplit('/').next().unwrap_or_default().to_owned();
            let stem = base.rsplit_once('.').map_or(base.as_str(), |(stem, _)| stem).to_owned();
            let names: BTreeSet<String> = [normal, base, stem].into_iter().filter(|name| !name.is_empty()).collect();
            self.inner.add_many(names.iter().map(String::as_str), source)?;
            count += names.len();
        }
        Ok(count)
    }

    fn check_listed(&self, algorithm: &str) -> Result<(), PyErr> {
        if self.listed.iter().any(|name| name == algorithm) {
            Ok(())
        } else {
            Err(PyErr::hash("unknown_algorithm", format!("algorithm {algorithm} is not in this dictionary")))
        }
    }

    fn resolve(&self, algorithm: &str, value: &Value) -> Answer {
        self.check_listed(algorithm)?;
        let number = parse_hash(&untag(value))?;
        Ok(self.inner.resolve(algorithm, number)?.to_value())
    }

    fn collisions(&self) -> Value {
        Value::Array(self.inner.collisions().iter().map(Resolution::to_value).collect())
    }

    fn sources(&self) -> Value {
        Value::Array(self.inner.entries().into_iter().map(|(name, sources)| json!([name, sources])).collect())
    }
}

/// `annotate_constants(dictionary, constants, algorithms)`.
fn annotate(d: &Dict, constants: &[Value], algorithms: Option<&[String]>) -> Answer {
    let names: Vec<String> = algorithms.map_or_else(|| d.listed.clone(), <[String]>::to_vec);
    if !constants.is_empty() {
        // the binding's path: every algorithm known and in the dictionary, every value a hash
        let declared: Option<Vec<(String, i64)>> =
            names.iter().map(|name| d.registry.get(name).ok().map(|known| (name.clone(), known.algorithm.bits))).collect();
        let numbers: Option<Vec<u64>> =
            constants.iter().map(|constant| constant.get("value").and_then(|value| parse_hash(value).ok())).collect();
        if let (Some(declared), Some(numbers)) = (declared, numbers)
            && names.iter().all(|name| d.listed.contains(name))
        {
            let notes = annotate_constants(&d.inner, &numbers, &declared)?;
            let out = notes
                .iter()
                .zip(constants)
                .map(|(note, constant)| {
                    json!({"value": format_hash(note.value), "where": constant.get("where").cloned().unwrap_or(Value::Null),
                           "status": note.status, "answers": note.answers.iter().map(Resolution::to_value).collect::<Vec<_>>()})
                })
                .collect();
            return Ok(Value::Array(out));
        }
    }
    // the Python loop, which also words every refusal
    let mut out = Vec::new();
    for constant in constants {
        let value = constant.get("value").ok_or_else(|| PyErr { kind: "KeyError", code: None, message: "'value'".into() })?;
        let number = parse_hash(value)?;
        let mut found = Vec::new();
        for algorithm in &names {
            let bits = d.registry.get(algorithm)?.algorithm.bits;
            if bits < 64 && number >> bits != 0 {
                continue;
            }
            let answer = d.resolve(algorithm, &json!(number))?;
            if answer["status"] != "unknown" {
                found.push(answer);
            }
        }
        let names: BTreeSet<&str> =
            found.iter().flat_map(|answer| answer["names"].as_array().unwrap().iter().map(|item| s(&item["name"]))).collect();
        let status = if names.is_empty() {
            "unknown"
        } else if names.len() == 1 && found.iter().all(|answer| answer["status"] == "resolved") {
            "resolved"
        } else {
            "ambiguous"
        };
        out.push(json!({"value": format_hash(number), "where": constant.get("where").cloned().unwrap_or(Value::Null),
                        "status": status, "answers": found}));
    }
    Ok(Value::Array(out))
}

fn revision_value(revision: &hashes::Interpretation, rows: bool) -> Value {
    let mut out: Map<String, Value> = revision.header();
    if rows {
        out.insert("rows".into(), Value::Array(revision.rows.iter().map(Resolution::to_value).collect()));
    }
    out.insert("counts".into(), revision.counts());
    Value::Object(out)
}

/// `interpretation(dictionary, algorithm, values, parent=)`.
fn interpretation(d: &mut Dict, algorithm: &str, values: &[Value], parent: Option<&str>) -> Answer {
    if !values.is_empty() {
        d.check_listed(algorithm)?;
    }
    let numbers = values.iter().map(parse_hash).collect::<hy_trace::Result<Vec<u64>>>()?;
    let revision = d.inner.interpretation(algorithm, &numbers, parent)?;
    Ok(revision_value(&revision, true))
}

/// The binding's `hash_of`: a payload value as a hash, or `None` when it is not one.
fn hash_of(value: &Value) -> Option<u64> {
    match value {
        Value::Bool(_) | Value::Null => None,
        Value::Number(number) => number.as_u64(),
        Value::String(text) => match parse_int_base0(text) {
            IntParse::Value(whole) => u64::try_from(whole).ok(),
            IntParse::Invalid => None,
            IntParse::NotAscii => panic!("the binding declined non-ASCII digits: {text:?}"),
        },
        Value::Array(_) | Value::Object(_) => unreachable!("skipped before"),
    }
}

/// `interpret_events(dictionary, algorithm, events, fields)`, as the binding's `interpret_events` built it.
fn interpret_events(d: &mut Dict, algorithm: &str, events: &[Value], fields: &[String]) -> Answer {
    d.check_listed(algorithm)?;
    let mut wanted = BTreeSet::new();
    let mut notes: Vec<(Value, &str, u64)> = Vec::new();
    for event in events {
        let event = event.as_object().expect("an event dict");
        let payload = match event.get("payload") {
            Some(Value::Object(payload)) if !payload.is_empty() => payload,
            Some(Value::Object(_) | Value::Null) | None => continue,
            Some(other) => panic!("the binding declined a payload that is not a dict: {other}"),
        };
        let event_id = event.get("event_id").cloned().unwrap_or(Value::Null);
        for field in fields {
            let Some(value) = payload.get(field) else { continue };
            if value.is_object() || value.is_array() {
                continue;
            }
            if let Some(number) = hash_of(value) {
                wanted.insert(number);
                notes.push((event_id.clone(), field, number));
            }
        }
    }
    let values: Vec<u64> = wanted.into_iter().collect();
    let revision = d.inner.interpretation(algorithm, &values, None)?;
    let by_hash: HashMap<u64, &Resolution> = revision.rows.iter().map(|row| (row.hash, row)).collect();
    let annotations: Vec<Value> = notes
        .into_iter()
        .map(|(event_id, field, number)| {
            let row = by_hash[&number];
            json!({"event_id": event_id, "field": field, "raw": format_hash(number), "status": row.status(), "names": row.names_value()})
        })
        .collect();
    Ok(json!({"interpretation": revision_value(&revision, false), "annotations": annotations}))
}

/// The synthetic image of the Python test: its bytes, sections and what `image._bounds(rva)` answers.
struct Image {
    data: Vec<u8>,
    sections: Vec<(Vec<u8>, u64, usize, usize, u64)>,
    bounds: HashMap<u64, Option<(u64, u64)>>,
}

impl Image {
    fn of(scan: &Value) -> Self {
        let sections = scan["sections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|section| {
                let n = |key: &str| section[key].as_u64().unwrap();
                (bytes(&section["name"]), n("rva"), n("pointer") as usize, n("size") as usize, n("characteristics"))
            })
            .collect();
        let bounds = scan["bounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let found = match &row[1] {
                    Value::String(raises) if raises == "raises" => None, // an exception: no function to name
                    pair => Some((pair[0].as_u64().unwrap(), pair[1].as_u64().unwrap())),
                };
                (row[0].as_u64().unwrap(), found)
            })
            .collect();
        Self { data: bytes(&scan["data"]), sections, bounds }
    }

    /// `scan_constants(image, hashes, limit=, functions=)` as the binding read the image.
    fn scan(&self, hashes: &[(u64, i64)], limit: usize, functions: Option<&[(u64, u64)]>) -> Answer {
        let views: Vec<SectionBytes<'_>> = self
            .sections
            .iter()
            .map(|(name, virtual_address, pointer, size, characteristics)| {
                let start = (*pointer).min(self.data.len());
                let end = pointer.saturating_add(*size).min(self.data.len());
                let trimmed = name.iter().rposition(|&b| b != 0).map_or(&name[..0], |last| &name[..=last]);
                SectionBytes {
                    name: String::from_utf8_lossy(trimmed).into_owned(),
                    virtual_address: *virtual_address,
                    raw: &self.data[start..end],
                    executable: characteristics & 0x2000_0000 != 0,
                }
            })
            .collect();
        let mut callback = |rva: u64| self.bounds.get(&rva).copied().flatten();
        let (hits, _truncated) = hashes::scan_constants(&views, hashes, limit, functions, &mut callback)?;
        Ok(Value::Array(hits.iter().map(hashes::ConstantHit::to_value).collect()))
    }
}

fn pairs(value: &Value) -> Vec<(u64, u64)> {
    value.as_array().unwrap().iter().map(|pair| (pair[0].as_u64().unwrap(), pair[1].as_u64().unwrap())).collect()
}

fn codec_registry(fixture: &Value) -> Registry {
    let mut registry = Registry::new();
    for codec in fixture["codecs"].as_array().unwrap() {
        registry.add_codec(codec).expect("the test's codecs are valid");
    }
    registry
}

/// `Dictionary(registry, algorithms)` filled as the Python test's `dictionary()` fills it.
fn test_dictionary(fixture: &Value, algorithms: Vec<String>) -> Dict {
    let section = &fixture["dictionary"];
    let mut d = Dict::new(codec_registry(fixture), algorithms);
    d.add_lines(s(&section["word_list"]), s(&section["word_list_source"])).unwrap();
    d.add_manifest(&strings(&section["manifest"]), s(&section["manifest_source"])).unwrap();
    for (index, name) in section["names"].as_array().unwrap().iter().enumerate() {
        d.add(name, &json!(format!("source {}", index % 3))).unwrap();
        d.add(name, &json!("source 0")).unwrap();
    }
    d
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

// ---- the tests, one per method of the Python test ----------------------------------------------------------------------

fn crc(width: i64, poly: u64, init: u64, xorout: u64, refin: bool, refout: bool) -> CrcParams {
    CrcParams { width, poly, init, xorout, refin, refout }
}

/// One of the primitive calls of the Python test.
type Primitive = dyn Fn(&[u8]) -> hy_trace::Result<u64>;

#[test]
fn primitives_agree_on_generated_bytes() {
    let fixture = fixture();
    let calls: [&Primitive; 13] = [
        &|d| hashes::fnv(d, 32, FnvVariant::V1a, None, None),
        &|d| hashes::fnv(d, 64, FnvVariant::V1a, None, None),
        &|d| hashes::fnv(d, 32, FnvVariant::V1, None, None),
        &|d| hashes::fnv(d, 64, FnvVariant::V1, None, None),
        &|d| hashes::fnv(d, 32, FnvVariant::V1a, Some(0x1234_5678), Some(0x0100_0193)),
        &|d| hashes::fnv(d, 64, FnvVariant::V1a, Some(0x1_0000_0000), Some(3)),
        &|d| hashes::crc_generic(d, &CrcParams::with_width(32)),
        &|d| hashes::crc_generic(d, &crc(16, 0x1021, 0xFFFF, 0, false, false)),
        &|d| hashes::crc_generic(d, &crc(64, 0x42F0_E1EB_A9EA_3693, 0, 0, false, false)),
        &|d| hashes::crc_generic(d, &crc(8, 7, 0, 0, true, false)),
        &|d| Ok(hashes::murmur3_32(d, 0)),
        &|d| Ok(hashes::murmur3_32(d, 0x9747_B28C)),
        &|d| Ok(hashes::murmur3_32(d, (1 << 40) + 5)),
    ];
    let samples = fixture["primitives"].as_array().unwrap();
    assert_eq!(samples.len(), 65);
    for sample in samples {
        let data = bytes(&sample["data"]);
        for (index, (call, expected)) in calls.iter().zip(sample["answers"].as_array().unwrap()).enumerate() {
            same(expected, ok(call(&data)), &format!("call {index} on {data:02x?}"));
        }
    }
}

#[test]
fn the_same_errors_come_out() {
    let fixture = fixture();
    let errors = fixture["errors"].as_array().unwrap();
    same(&errors[0], ok(hashes::fnv(b"x", 16, FnvVariant::V1a, None, None)), "fnv width 16");
    // the binding's `fnv` for a variant other than 1 / 1a: the width is checked first, then the variant
    let variant = hashes::fnv(b"x", 32, FnvVariant::V1a, None, None)
        .and_then(|_| Err::<u64, _>(hy_trace::Error::hash("bad_variant", "FNV variant is 1 or 1a")));
    same(&errors[1], ok(variant), "fnv variant 2");
    same(&errors[2], ok(hashes::crc_generic(b"x", &CrcParams::with_width(7))), "crc width 7");
    same(&errors[3], ok(hashes::crc_generic(b"x", &CrcParams::with_width(65))), "crc width 65");
}

#[test]
fn builtin_algorithms_agree_on_text_and_bytes() {
    let fixture = fixture();
    let registry = Registry::new();
    let mut texts = strings(&fixture["names"]);
    texts.push(String::new());
    let rows = fixture["builtins"].as_array().unwrap();
    assert_eq!(rows.iter().map(|row| s(&row["algorithm"]).to_owned()).collect::<Vec<_>>(), registry.names());
    for row in rows {
        let algorithm = &registry.get(s(&row["algorithm"])).unwrap().algorithm;
        for (text, expected) in texts.iter().zip(row["texts"].as_array().unwrap()) {
            same(expected, ok(algorithm.hash_text(text)), &format!("{} {text:?}", algorithm.name));
        }
        same(&row["bytes_answer"], ok(algorithm.codec.hash(&bytes(&row["bytes"]))), &algorithm.name);
    }
}

#[test]
fn profile_codecs_agree() {
    let fixture = fixture();
    let registry = codec_registry(&fixture);
    let texts = strings(&fixture["codec_texts"]);
    for row in fixture["codec_answers"].as_array().unwrap() {
        let algorithm = &registry.get(s(&row["id"])).unwrap().algorithm;
        for (text, expected) in texts.iter().zip(row["answers"].as_array().unwrap()) {
            same(expected, ok(algorithm.hash_text(text)), &format!("{} {text:?}", algorithm.name));
        }
    }
}

#[test]
fn bad_codecs_are_refused_the_same_way() {
    let fixture = fixture();
    for row in fixture["bad_codecs"].as_array().unwrap() {
        let answer = Registry::new().add_codec(&row["codec"]).map(|_| json!("ok")).map_err(PyErr::from);
        same(&row["answer"], answer, &row["codec"].to_string());
    }
}

#[test]
fn dictionaries_answer_alike() {
    let fixture = fixture();
    let section = &fixture["dictionary"];
    let mut d = test_dictionary(&fixture, strings(&section["algorithms"]));
    let mut rows = Vec::new();
    for name in strings(&section["probes"]) {
        for algorithm in d.listed.clone() {
            let hash = d.compute(&algorithm, &name).unwrap();
            rows.push(d.resolve(&algorithm, &json!(hash)).unwrap());
        }
    }
    rows.push(d.resolve("crc32", &json!("0x1234")).unwrap());
    let answer = json!({"len": d.inner.len(), "rows": rows, "digest": d.inner.digest(), "collisions": d.collisions(),
                        "sources": d.sources()});
    assert_eq!(rows.len(), 21 * 4 + 1);
    same(&json!({"ok": section["answer"]}), Ok(answer), "the dictionary");
}

#[test]
fn a_dictionary_with_repeated_algorithms_digests_alike() {
    let fixture = fixture();
    let mut d = Dict::new(Registry::new(), names(&["fnv1a64", "crc32", "fnv1a64"]));
    d.add(&json!("one"), &json!("s")).unwrap();
    let answer = json!([d.inner.digest(), d.resolve("fnv1a64", &json!(5)).unwrap()]);
    same(&fixture["repeated"], Ok(answer), "repeated algorithms");
}

#[test]
fn refusals_are_the_same() {
    let fixture = fixture();
    let section = &fixture["refusals"];
    let mut d = Dict::new(Registry::new(), strings(&section["algorithms"]));
    let calls = section["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 13);
    for call in calls {
        let (first, second) = (&call["args"][0], &call["args"][1]);
        let answer = match s(&call["op"]) {
            "add" => d.add(first, second).map(|()| json!("ok")),
            "resolve" => d.resolve(s(first), second).map(|_| json!("ok")),
            "add_lines" => d.add_lines(s(first), s(second)).map(|_| json!("ok")),
            other => panic!("{other}"),
        };
        same(&call["answer"], answer, &call.to_string());
    }
    assert_eq!(json!(d.inner.len()), section["len"]);
}

#[test]
fn a_forced_collision_is_ambiguous_in_both() {
    let fixture = fixture();
    let section = &fixture["collision"];
    let mut d = Dict::new(codec_registry(&fixture), names(&["crc16"]));
    let value = section["value"].as_u64().unwrap();
    // the pair the Python search found really collides here too
    assert_eq!(d.compute("crc16", s(&section["first"])).unwrap(), value);
    assert_eq!(d.compute("crc16", s(&section["second"])).unwrap(), value);
    d.add(&section["first"], &json!("list one")).unwrap();
    d.add(&section["second"], &json!("list two")).unwrap();
    let constants = [json!({"value": value, "where": "rva:0x1000"})];
    let answer = json!([d.resolve("crc16", &json!(value)).unwrap(), d.collisions(), annotate(&d, &constants, None).unwrap()]);
    same(&json!({"ok": section["answer"]}), Ok(answer.clone()), "the collision");
    assert_eq!(answer[0]["status"], "ambiguous");
}

#[test]
fn annotation_and_interpretation_agree() {
    let fixture = fixture();
    let section = &fixture["annotation"];
    let mut d = test_dictionary(&fixture, strings(&section["algorithms"]));
    let constants = section["constants"].as_array().unwrap();
    let values = section["values"].as_array().unwrap();
    let events = section["events"].as_array().unwrap();
    let mut out = Map::new();
    out.insert("annotate".into(), annotate(&d, constants, None).unwrap());
    out.insert("annotate_named".into(), annotate(&d, constants, Some(&names(&["fnv1a64"]))).unwrap());
    out.insert("interpretation".into(), interpretation(&mut d, "fnv1a64", values, section["parent"].as_str()).unwrap());
    out.insert("events".into(), interpret_events(&mut d, "fnv1a64", events, &strings(&section["fields"])).unwrap());
    out.insert("empty".into(), interpretation(&mut d, "nope", &[], None).unwrap());
    d.add(&section["later"][0], &section["later"][1]).unwrap();
    out.insert("changed".into(), interpret_events(&mut d, "fnv1a64", events, &names(&["record"])).unwrap());
    same(&json!({"ok": section["answer"]}), Ok(Value::Object(out)), "annotation and interpretation");
}

#[test]
fn annotation_errors_are_the_same() {
    let fixture = fixture();
    let section = &fixture["annotation_errors"];
    let mut d = test_dictionary(&fixture, strings(&section["algorithms"]));
    for case in section["cases"].as_array().unwrap() {
        let answer = match s(&case["call"]) {
            "annotate" => {
                let algorithms = case["algorithms"].as_array().map(|_| strings(&case["algorithms"]));
                annotate(&d, case["constants"].as_array().unwrap(), algorithms.as_deref())
            }
            "interpretation" => interpretation(&mut d, s(&case["algorithm"]), case["values"].as_array().unwrap(), None),
            other => panic!("{other}"),
        };
        same(&case["answer"], answer, &case.to_string());
    }
}

fn scan_hashes(scan: &Value) -> Vec<(u64, i64)> {
    scan["hashes"].as_array().unwrap().iter().map(|pair| (pair[0].as_u64().unwrap(), pair[1].as_i64().unwrap())).collect()
}

#[test]
fn the_constant_scan_agrees() {
    let fixture = fixture();
    let scan = &fixture["scan"];
    let image = Image::of(scan);
    let hashes = scan_hashes(scan);
    let cases = scan["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let limit = case["limit"].as_u64().unwrap() as usize;
        let functions = (!case["functions"].is_null()).then(|| pairs(&case["functions"]));
        same(&case["answer"], image.scan(&hashes, limit, functions.as_deref()), &format!("limit {limit} functions {functions:?}"));
    }
}

#[test]
fn the_name_search_agrees() {
    let fixture = fixture();
    let section = &fixture["name_search"];
    let image = Image::of(&fixture["scan"]);
    let mut d = Dict::new(Registry::new(), strings(&section["dictionary"]));
    d.add(&section["add"][0], &section["add"][1]).unwrap();
    let name = s(&section["name"]);
    let mut out = Vec::new();
    for limit in section["limits"].as_array().unwrap() {
        let limit = limit.as_u64().unwrap() as usize;
        // find_name_users
        let mut per_algorithm: Vec<Value> = Vec::new();
        let mut unique: Vec<(u64, i64)> = Vec::new();
        for algorithm in strings(&section["algorithms"]) {
            let engine = &d.registry.get(&algorithm).unwrap().algorithm;
            let value = engine.hash_text(name).unwrap();
            let answer = d.resolve(&algorithm, &json!(value)).unwrap();
            per_algorithm.push(json!({"algorithm": algorithm, "hash": format_hash(value), "status": answer["status"]}));
            if !unique.contains(&(value, engine.bits)) {
                unique.push((value, engine.bits));
            }
        }
        let hits = image.scan(&unique, limit, None).unwrap();
        let truncated = hits.as_array().unwrap().len() >= limit;
        out.push(json!({"name": name, "algorithms": per_algorithm, "hits": hits, "truncated": truncated}));
    }
    same(&section["answer"], Ok(Value::Array(out.clone())), "find_name_users");
    assert_eq!(out[0]["hits"].as_array().unwrap().len(), 2);
}

#[test]
fn a_bulk_dictionary_agrees() {
    let fixture = fixture();
    let section = &fixture["bulk"];
    let bulk = strings(&section["names"]);
    assert_eq!(bulk.len(), 3000);
    let mut d = Dict::new(Registry::new(), strings(&section["algorithms"]));
    d.add_lines(&bulk.join("\n"), s(&section["source"])).unwrap();
    let probe: Vec<Value> =
        bulk[..200].iter().map(|name| d.resolve("fnv1a32", &json!(d.compute("fnv1a32", name).unwrap())).unwrap()).collect();
    let answer = json!([d.inner.len(), d.inner.digest(), probe, d.collisions()]);
    same(&json!({"ok": section["answer"]}), Ok(answer), "the bulk dictionary");
}
