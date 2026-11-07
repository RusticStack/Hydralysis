//! Flattening, hashing and comparison of runtime snapshots (port of the pure parts of `runtime_snapshot.py`).
//!
//! A snapshot is plain JSON. `flatten` turns it into `path -> scalar` rows; `compare` reports the rows that differ after the
//! volatile masks. Everything here reproduces the Python module's output byte for byte for the data a session produces; an
//! input it does not model (a bignum, a non-finite float, a mask with a `[` class, a deeper nesting than the Python
//! recursion limit would allow, a value whose `str()` is not plain) is [`Unmodelled`] and the Python function answers.
//! Argument validation (`check_mask`, `check_predicates`) stays in Python and runs before these functions are called.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt::{self, Write as _};

/// Longest string shown in a difference before it is cut (`SHOWN` in Python).
const SHOWN: usize = 96;
/// Deepest nesting walked; Python's recursion limit would fail first on anything deeper, so the Python answers.
pub const MAX_DEPTH: usize = 200;
/// The input is outside the shapes this port models: run the Python implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unmodelled;

impl fmt::Display for Unmodelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outside the modelled shapes")
    }
}

impl std::error::Error for Unmodelled {}

type Result<T> = std::result::Result<T, Unmodelled>;

/// `str(value)` for the scalars a snapshot holds; floats and containers are left to Python (`repr` rules).
fn text_of(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
        Value::Bool(true) => Ok("True".into()),
        Value::Bool(false) => Ok("False".into()),
        Value::Null => Ok("None".into()),
        _ => Err(Unmodelled),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// A key as a path component: `/` becomes `_`.
pub fn key_of(text: &str) -> String {
    text.replace('/', "_")
}

/// The fields of a list item [`row_key`] reads: an object of only these says the same as the whole item.
pub const ROW_KEY_FIELDS: [&str; 5] = ["name", "module", "export", "rva", "kind"];

/// The row key of list item `index` under the list at `last`, the last component of the list's path.
///
/// # Errors
///
/// [`Unmodelled`] for a key field Python would format with `repr`.
pub fn row_key(last: &str, index: usize, item: &Value) -> Result<String> {
    let Value::Object(item) = item else { return Ok(index.to_string()) };
    if last == "hooks" {
        let field = |name: &str| item.get(name).map_or(Ok(String::new()), text_of);
        let pick = |name: &str| item.get(name).filter(|v| truthy(v));
        let where_ = match pick("export").or_else(|| pick("rva")) {
            Some(v) => text_of(v)?,
            None => index.to_string(),
        };
        return Ok(format!("{}:{}:{}", field("module")?, where_, field("kind")?));
    }
    match item.get("name") {
        Some(Value::Null) | None => Ok(index.to_string()),
        Some(name) => {
            let name = text_of(name)?;
            Ok(if last == "modules" { name.to_lowercase() } else { name })
        }
    }
}

/// `path -> scalar` rows, in the order Python's `flatten` inserts them; a later row with the same path replaces the value.
/// The values are borrowed from the record: a snapshot is not copied to be flattened.
///
/// # Errors
///
/// [`Unmodelled`] for deep nesting or a value Python would format with `repr`.
fn walk<'a>(path: &str, value: &'a Value, rows: &mut Vec<(String, &'a Value)>, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Unmodelled);
    }
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let child = if path.is_empty() { key_of(key) } else { format!("{path}/{}", key_of(key)) };
                walk(&child, &map[key], rows, depth + 1)?;
            }
        }
        Value::Array(items) => {
            let last = path.rsplit_once('/').map_or(path, |(_, tail)| tail);
            let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
            for (index, item) in items.iter().enumerate() {
                let key = key_of(&row_key(last, index, item)?);
                let count = seen.entry(key.clone()).and_modify(|n| *n += 1).or_insert(1);
                let child = if *count == 1 { format!("{path}/{key}") } else { format!("{path}/{key}#{count}") };
                walk(&child, item, rows, depth + 1)?;
            }
        }
        scalar => rows.push((path.to_owned(), scalar)),
    }
    Ok(())
}

/// The rows of a record by path (byte order, which is `sorted()` of Python strings), each path once with its last value: what
/// Python's `flatten` dict holds, in the order `sort_keys` and `sorted(paths)` read it. The values are borrowed from a JSON
/// record or owned (a [`Flat`] read from objects that are not JSON values).
struct Rows<V>(Vec<(String, V)>);

impl<'a> Rows<&'a Value> {
    fn of(record: &'a Value) -> Result<Self> {
        let mut rows = Vec::new();
        walk("", record, &mut rows, 0)?;
        Ok(Self::sorted(rows))
    }
}

impl<V> Rows<V> {
    /// The rows in `flatten`'s insertion order, sorted by path, each path with its last value.
    fn sorted(mut rows: Vec<(String, V)>) -> Self {
        // Stable: rows with one path keep the order they were inserted in, and the last of them is the value the dict kept.
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        let mut kept: Vec<(String, V)> = Vec::with_capacity(rows.len());
        for row in rows {
            match kept.last_mut() {
                Some(previous) if previous.0 == row.0 => *previous = row,
                _ => kept.push(row),
            }
        }
        Self(kept)
    }
}

impl<V: Borrow<Value>> Rows<V> {
    fn get(&self, path: &str) -> Option<&Value> {
        self.0.binary_search_by(|row| row.0.as_str().cmp(path)).ok().map(|at| self.0[at].1.borrow())
    }

    fn contains_key(&self, path: &str) -> bool {
        self.get(path).is_some()
    }

    /// SHA-256 of `canonical({path: value})` over the rows the patterns do not mask, hashed as it is written (the text is never
    /// held whole).
    fn stable_sha256(&self, volatile: &Patterns) -> Result<String> {
        hash_rows(&self.0, volatile, |value, out| write_canonical(value.borrow(), out, 1))
    }
}

/// SHA-256 of `canonical({path: value})` over sorted ROWS the patterns do not mask, hashed as it is written (the text is never
/// held whole); WRITE appends a row's value in canonical form.
fn hash_rows<T>(rows: &[(String, T)], volatile: &Patterns, write: impl Fn(&T, &mut String) -> Result<()>) -> Result<String> {
    const CHUNK: usize = 1 << 15;
    let mut hasher = Sha256::new();
    let mut text = String::with_capacity(CHUNK + 256);
    let mut chars: Vec<char> = Vec::new();
    text.push('{');
    let mut first = true;
    for (path, value) in rows {
        chars.clear();
        chars.extend(path.chars());
        if volatile.masks(&chars) {
            continue;
        }
        if !std::mem::take(&mut first) {
            text.push(',');
        }
        write_string(path, &mut text);
        text.push(':');
        write(value, &mut text)?;
        if text.len() >= CHUNK {
            hasher.update(text.as_bytes());
            text.clear();
        }
    }
    text.push('}');
    hasher.update(text.as_bytes());
    Ok(hex(&hasher.finalize()))
}

/// The canonical JSON text of a scalar, as a row of [`stable_sha256_texts`] holds it.
///
/// # Errors
///
/// [`Unmodelled`] for a value the canonical form does not model (a non-finite float).
pub fn canonical_leaf(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out, 1)?;
    Ok(out)
}

/// [`stable_sha256`] of a record read as `(path, canonical text of the scalar)` rows in `flatten`'s insertion order: a hash
/// needs only the text, which is smaller than the value it was written from.
///
/// # Errors
///
/// [`Unmodelled`] for patterns with a `[` class.
pub fn stable_sha256_texts(rows: Vec<(String, String)>, volatile: &[String]) -> Result<String> {
    let patterns = Patterns::new(volatile)?;
    let Rows(rows) = Rows::sorted(rows);
    hash_rows(&rows, &patterns, |text: &String, out| {
        out.push_str(text);
        Ok(())
    })
}

/// A number as Python compares it: integers exactly, floats exactly, bools as 0 and 1.
#[derive(Clone, Copy)]
enum Num {
    Int(i128),
    Float(f64),
}

fn num_of(value: &Value) -> Option<Num> {
    match value {
        Value::Bool(b) => Some(Num::Int(i128::from(*b))),
        Value::Number(n) => n
            .as_i64()
            .map(|i| Num::Int(i128::from(i)))
            .or_else(|| n.as_u64().map(|u| Num::Int(i128::from(u))))
            .or_else(|| n.as_f64().map(Num::Float)),
        _ => None,
    }
}

fn num_cmp(a: Num, b: Num) -> Option<Ordering> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => Some(x.cmp(&y)),
        (Num::Float(x), Num::Float(y)) => x.partial_cmp(&y),
        (Num::Int(x), Num::Float(y)) => int_float_cmp(x, y),
        (Num::Float(x), Num::Int(y)) => int_float_cmp(y, x).map(Ordering::reverse),
    }
}

/// Exact comparison of an integer with a finite float.
fn int_float_cmp(int: i128, float: f64) -> Option<Ordering> {
    if float.is_nan() {
        return None;
    }
    // JSON integers fit 64 bits, so a float beyond 1e30 in magnitude is past all of them.
    if float >= 1e30 {
        return Some(Ordering::Less);
    }
    if float <= -1e30 {
        return Some(Ordering::Greater);
    }
    let whole = float.floor();
    let whole_int = whole as i128;
    match int.cmp(&whole_int) {
        Ordering::Equal => Some(if float > whole { Ordering::Less } else { Ordering::Equal }),
        other => Some(other),
    }
}

/// Python's `a == b` for two JSON scalars.
fn py_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Null, Value::Null) => true,
        _ => match (num_of(a), num_of(b)) {
            (Some(x), Some(y)) => num_cmp(x, y) == Some(Ordering::Equal),
            _ => false,
        },
    }
}

/// `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`.
///
/// # Errors
///
/// [`Unmodelled`] for nesting deeper than the walk limit.
pub fn canonical(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out, 0)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Unmodelled);
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_f64().filter(|_| !(n.is_i64() || n.is_u64())) {
            Some(f) => out.push_str(&crate::decode::float_repr(f)),
            None => write!(out, "{n}").expect("writing to a String cannot fail"),
        },
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_canonical(&map[key], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// A JSON string with `ensure_ascii=True` escaping, appended to `out`.
pub fn write_string(text: &str, out: &mut String) {
    out.push('"');
    let mut run = 0; // start of the plain text not yet copied
    for (index, c) in text.char_indices() {
        if (' '..='~').contains(&c) && c != '"' && c != '\\' {
            continue;
        }
        out.push_str(&text[run..index]);
        run = index + c.len_utf8();
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").expect("writing to a String cannot fail");
                }
            }
        }
    }
    out.push_str(&text[run..]);
    out.push('"');
}

/// Lower-case hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().fold(String::with_capacity(64), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
        hex
    })
}

/// A path pattern as `fnmatch.fnmatchcase` reads it: `*` any run, `?` one character, everything else literal.
fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t, mut star, mut mark) = (0, 0, None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || (pattern[p] != '*' && pattern[p] == text[t])) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// The patterns, checked to be ones the glob above reads like `fnmatch` does.
struct Patterns(Vec<Vec<char>>);

impl Patterns {
    fn new(patterns: &[String]) -> Result<Self> {
        if patterns.iter().any(|p| p.contains('[')) {
            return Err(Unmodelled); // a character class: left to fnmatch
        }
        Ok(Self(patterns.iter().map(|p| p.chars().collect()).collect()))
    }

    fn masks(&self, path: &[char]) -> bool {
        self.0.iter().any(|pattern| glob(pattern, path))
    }
}

/// SHA-256 of the record's rows without those matching `volatile` (the default-volatile patterns plus the caller's mask):
/// equal for two runs that agree.
///
/// # Errors
///
/// [`Unmodelled`] as for [`flatten`] and for patterns with a `[` class.
pub fn stable_sha256(record: &Value, volatile: &[String]) -> Result<String> {
    let patterns = Patterns::new(volatile)?;
    Rows::of(record)?.stable_sha256(&patterns)
}

/// The `path -> scalar` rows of a record that is not held as a JSON value (the Python objects of a binding), in the order a
/// walk like `flatten`'s produced them: the record is read once and only its scalars are kept.
pub struct Flat(Rows<Value>);

impl Flat {
    /// ROWS as `flatten` inserts them: (path, scalar), a later row with the same path replacing the earlier.
    pub fn new(rows: Vec<(String, Value)>) -> Flat {
        Flat(Rows::sorted(rows))
    }
}

/// A string cut to `SHOWN` characters with its length and hash, as a difference shows it.
fn shown(value: Option<&Value>) -> Value {
    match value {
        None => Value::Null,
        Some(Value::String(s)) if s.chars().nth(SHOWN).is_some() => {
            let head: String = s.chars().take(SHOWN).collect();
            let digest = sha256_hex(s.as_bytes());
            Value::String(format!("{head}...[{} chars, sha256 {}]", s.chars().count(), &digest[..16]))
        }
        Some(other) => other.clone(),
    }
}

fn object(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// One predicate evaluated against the two row sets (`_evaluate` in Python). `predicate` is a checked `{path, op, value?}`.
fn evaluate<V: Borrow<Value>, W: Borrow<Value>>(predicate: &Map<String, Value>, rows_a: &Rows<V>, rows_b: &Rows<W>) -> Result<Value> {
    let path = predicate.get("path").and_then(Value::as_str).ok_or(Unmodelled)?;
    let op = predicate.get("op").and_then(Value::as_str).ok_or(Unmodelled)?;
    let (a, b) = (rows_a.get(path), rows_b.get(path));
    let mut result = predicate.clone();
    result.insert("a".into(), shown(a));
    result.insert("b".into(), shown(b));
    let finish = |mut result: Map<String, Value>, ok: bool, reason: Option<&str>| {
        result.insert("ok".into(), Value::Bool(ok));
        if let Some(reason) = reason {
            result.insert("reason".into(), reason.into());
        }
        Ok(Value::Object(result))
    };
    let is_number = |v: Option<&Value>| matches!(v, Some(Value::Number(_)));
    let ordering = |x: &Value, y: &Value| match (num_of(x), num_of(y)) {
        (Some(x), Some(y)) => Ok(num_cmp(x, y)),
        _ => Err(Unmodelled),
    };
    let ok = match op {
        "present" => b.is_some(),
        "absent" => b.is_none(),
        _ => {
            let (Some(a), Some(b)) = (a, b) else {
                let reason = match (rows_a.contains_key(path), rows_b.contains_key(path)) {
                    (false, false) => "the path is not in both snapshots",
                    (true, _) => "the path is not in snapshot b",
                    (false, true) => "the path is not in snapshot a",
                };
                return finish(result, false, Some(reason));
            };
            match op {
                "unchanged" => py_eq(a, b),
                "changed" => !py_eq(a, b),
                "increased" | "decreased" => {
                    if !(is_number(Some(a)) && is_number(Some(b))) {
                        return finish(result, false, Some("not numbers"));
                    }
                    let want = if op == "increased" { Ordering::Greater } else { Ordering::Less };
                    ordering(b, a)? == Some(want)
                }
                _ => {
                    let value = predicate.get("value").ok_or(Unmodelled)?;
                    match op {
                        "eq" => py_eq(b, value),
                        "ne" => !py_eq(b, value),
                        _ if !is_number(Some(b)) => return finish(result, false, Some("snapshot b's value is not a number")),
                        "between" => {
                            let bounds = value.as_array().filter(|v| v.len() == 2).ok_or(Unmodelled)?;
                            ordering(&bounds[0], b)?.is_some_and(Ordering::is_le) && ordering(b, &bounds[1])?.is_some_and(Ordering::is_le)
                        }
                        "lt" => ordering(b, value)? == Some(Ordering::Less),
                        "le" => ordering(b, value)?.is_some_and(Ordering::is_le),
                        "gt" => ordering(b, value)? == Some(Ordering::Greater),
                        "ge" => ordering(b, value)?.is_some_and(Ordering::is_ge),
                        _ => return Err(Unmodelled),
                    }
                }
            }
        }
    };
    finish(result, ok, None)
}

/// What differs between two snapshots, and whether the checked predicates hold (`compare` in Python, after its argument
/// checks). `patterns` is the full mask list (defaults included when they apply); `volatile` is what `stable_sha256` hides
/// (the defaults plus the caller's own masks, whether or not the defaults apply to the differences).
///
/// # Errors
///
/// [`Unmodelled`] for inputs outside the modelled shapes.
pub fn compare(a: &Value, b: &Value, patterns: &[String], volatile: &[String], predicates: &[Value], limit: usize) -> Result<Value> {
    if !(a.is_object() && b.is_object()) {
        return Err(Unmodelled);
    }
    let sides = [(a.get("snapshot"), Rows::of(a)?), (b.get("snapshot"), Rows::of(b)?)];
    compare_rows(&sides[0], &sides[1], patterns, volatile, predicates, limit)
}

/// [`compare`] of two records read as [`Flat`] rows; `snapshot_a` and `snapshot_b` are their top-level `snapshot` fields.
///
/// # Errors
///
/// [`Unmodelled`] for inputs outside the modelled shapes.
pub fn compare_flat(
    a: (Option<&Value>, &Flat),
    b: (Option<&Value>, &Flat),
    patterns: &[String],
    volatile: &[String],
    predicates: &[Value],
    limit: usize,
) -> Result<Value> {
    compare_rows(&(a.0, &a.1.0), &(b.0, &b.1.0), patterns, volatile, predicates, limit)
}

/// One side of a comparison: the record's `snapshot` field and its rows.
type Side<'s, R> = (Option<&'s Value>, R);

fn compare_rows<V: Borrow<Value>, W: Borrow<Value>>(
    side_a: &Side<'_, impl Borrow<Rows<V>>>,
    side_b: &Side<'_, impl Borrow<Rows<W>>>,
    patterns: &[String],
    volatile: &[String],
    predicates: &[Value],
    limit: usize,
) -> Result<Value> {
    let compiled = Patterns::new(patterns)?;
    let hidden = Patterns::new(volatile)?;
    let (rows_a, rows_b): (&Rows<V>, &Rows<W>) = (side_a.1.borrow(), side_b.1.borrow());
    let (mut differences, mut count, mut masked_count, mut compared) = (Vec::new(), 0usize, 0usize, 0usize);
    let (mut only_a, mut only_b) = (Vec::new(), Vec::new());
    let mut chars: Vec<char> = Vec::new();
    // Both sides are sorted by path: one merge visits the union of the paths in `sorted()` order.
    let (mut i, mut j) = (0, 0);
    while i < rows_a.0.len() || j < rows_b.0.len() {
        let order = match (rows_a.0.get(i), rows_b.0.get(j)) {
            (Some(x), Some(y)) => x.0.cmp(&y.0),
            (Some(_), None) => Ordering::Less,
            _ => Ordering::Greater,
        };
        let (path, in_a, in_b) = match order {
            Ordering::Less => {
                i += 1;
                (&rows_a.0[i - 1].0, Some(rows_a.0[i - 1].1.borrow()), None)
            }
            Ordering::Greater => {
                j += 1;
                (&rows_b.0[j - 1].0, None, Some(rows_b.0[j - 1].1.borrow()))
            }
            Ordering::Equal => {
                i += 1;
                j += 1;
                (&rows_a.0[i - 1].0, Some(rows_a.0[i - 1].1.borrow()), Some(rows_b.0[j - 1].1.borrow()))
            }
        };
        compared += 1;
        if let (Some(x), Some(y)) = (in_a, in_b)
            && py_eq(x, y)
        {
            continue;
        }
        chars.clear();
        chars.extend(path.chars());
        if compiled.masks(&chars) {
            masked_count += 1;
            continue;
        }
        count += 1;
        match (in_a.is_some(), in_b.is_some()) {
            (true, false) if only_a.len() < 20 => only_a.push(Value::String(path.clone())),
            (false, true) if only_b.len() < 20 => only_b.push(Value::String(path.clone())),
            _ => {}
        }
        // Only the rows the answer shows are built; the others are counted.
        if differences.len() < limit {
            let mut row = object(vec![("path", Value::String(path.clone())), ("a", shown(in_a)), ("b", shown(in_b))]);
            match (in_a.is_some(), in_b.is_some()) {
                (true, false) => {
                    row.insert("only_in".into(), "a".into());
                }
                (false, true) => {
                    row.insert("only_in".into(), "b".into());
                }
                _ => {}
            }
            differences.push(Value::Object(row));
        }
    }
    let verdicts = predicates.iter().map(|p| evaluate(p.as_object().ok_or(Unmodelled)?, rows_a, rows_b)).collect::<Result<Vec<_>>>()?;
    let equal = count == 0;
    let predicates_ok = verdicts.iter().all(|v| v["ok"] == Value::Bool(true));
    let snapshot = |id: Option<&Value>, hash: Result<String>| -> Result<Value> {
        Ok(Value::Object(object(vec![("snapshot", id.cloned().unwrap_or(Value::Null)), ("stable_sha256", Value::String(hash?))])))
    };
    Ok(Value::Object(object(vec![
        ("equal", equal.into()),
        ("ok", (if predicates.is_empty() { equal } else { predicates_ok }).into()),
        ("differences", Value::Array(differences)),
        ("difference_count", count.into()),
        ("truncated", (count > limit).into()),
        ("masked_differences", masked_count.into()),
        ("mask", Value::Array(patterns.iter().map(|p| Value::String(p.clone())).collect())),
        ("only_in_a", Value::Array(only_a)),
        ("only_in_b", Value::Array(only_b)),
        ("predicates", Value::Array(verdicts)),
        ("rows_compared", compared.into()),
        ("a", snapshot(side_a.0, rows_a.stable_sha256(&hidden))?),
        ("b", snapshot(side_b.0, rows_b.stable_sha256(&hidden))?),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_escapes_like_json_dumps() {
        let value = json!({"b": [1, 2.5, null, true], "a": "é\"\n\u{1F600}\u{7f}\u{1}"});
        let bs = '\\';
        let want = format!(r#"{{"a":"{bs}u00e9{bs}"{bs}n{bs}ud83d{bs}ude00{bs}u007f{bs}u0001","b":[1,2.5,null,true]}}"#);
        assert_eq!(canonical(&value).unwrap(), want);
    }

    #[test]
    fn flatten_keys_lists_by_name_and_numbers_duplicates() {
        let record = json!({"modules": [{"name": "Game.EXE", "size": 1}, {"name": "kernel32.dll"}, {"name": "kernel32.dll"}],
                            "hooks": [{"module": "a", "rva": "0x10", "kind": "observe"}, {"module": "a", "kind": "break"}],
                            "regions": {"a/b": {"x": 1}}, "empty": {}, "plain": [5, 6]});
        let mut rows = Vec::new();
        walk("", &record, &mut rows, 0).unwrap();
        let paths: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "hooks/a:0x10:observe/kind",
                "hooks/a:0x10:observe/module",
                "hooks/a:0x10:observe/rva",
                "hooks/a:1:break/kind",
                "hooks/a:1:break/module",
                "modules/game.exe/name",
                "modules/game.exe/size",
                "modules/kernel32.dll/name",
                "modules/kernel32.dll#2/name",
                "plain/0",
                "plain/1",
                "regions/a_b/x"
            ]
        );
        // Sorted by path as `sorted()` orders them ('#' before '/'), each path once with its last value.
        let sorted: Vec<String> = Rows::of(&record).unwrap().0.into_iter().map(|row| row.0).collect();
        assert_eq!(sorted[7..9], ["modules/kernel32.dll#2/name".to_string(), "modules/kernel32.dll/name".to_string()]);
        let twice = json!({"a/b": 1, "a_b": 2});
        assert_eq!(Rows::of(&twice).unwrap().0, vec![("a_b".to_string(), &json!(2))]);
        // The same rows owned, as a binding hands them over, hash and compare as the borrowed ones.
        let mut owned = Vec::new();
        walk("", &record, &mut owned, 0).unwrap();
        let flat = Flat::new(owned.into_iter().map(|(path, value)| (path, value.clone())).collect());
        let volatile = vec!["modules/*/size".to_string()];
        let mut rows = Vec::new();
        walk("", &record, &mut rows, 0).unwrap();
        let texts = rows.into_iter().map(|(path, value)| (path, canonical_leaf(value).unwrap())).collect();
        assert_eq!(stable_sha256_texts(texts, &volatile), stable_sha256(&record, &volatile));
        let other = json!({"modules": [{"name": "game.exe", "size": 2}], "snapshot": "s2"});
        let mut rows = Vec::new();
        walk("", &other, &mut rows, 0).unwrap();
        let other_flat = Flat::new(rows.into_iter().map(|(path, value)| (path, value.clone())).collect());
        let predicates = [json!({"path": "modules/game.exe/size", "op": "increased"})];
        assert_eq!(
            compare_flat((record.get("snapshot"), &flat), (other.get("snapshot"), &other_flat), &[], &volatile, &predicates, 3),
            compare(&record, &other, &[], &volatile, &predicates, 3)
        );
    }

    #[test]
    fn python_equality_across_numeric_types() {
        assert!(py_eq(&json!(1), &json!(1.0)));
        assert!(py_eq(&json!(true), &json!(1)));
        assert!(!py_eq(&json!("1"), &json!(1)));
        assert!(!py_eq(&json!(null), &json!(0)));
        assert!(!py_eq(&json!(9007199254740993_i64), &json!(9007199254740992.0)));
    }

    #[test]
    fn glob_reads_star_and_question() {
        let m = |p: &str, t: &str| glob(&p.chars().collect::<Vec<_>>(), &t.chars().collect::<Vec<_>>());
        assert!(m("hooks/*/hook_id", "hooks/a:1:b/hook_id"));
        assert!(m("counters/*", "counters/x/y"));
        assert!(!m("counters/*", "counter/x"));
        assert!(m("a?c", "abc") && !m("a?c", "ac"));
        assert!(m("*", "") && m("**a", "xxa") && !m("a*b", "acbc"));
    }

    #[test]
    fn compare_masks_and_counts() {
        let a = json!({"snapshot": "s1", "counters": {"n": 1}, "regions": {"r": {"v": 1}}});
        let b = json!({"snapshot": "s2", "counters": {"n": 2}, "regions": {"r": {"v": 1.0, "w": "x"}}});
        let patterns: Vec<String> = ["snapshot", "counters/*"].map(String::from).to_vec();
        let out = compare(&a, &b, &patterns, &patterns, &[], 200).unwrap();
        assert_eq!(out["equal"], false);
        assert_eq!(out["masked_differences"], 2, "snapshot and counters/n");
        assert_eq!(out["difference_count"], 1);
        assert_eq!(out["differences"][0], json!({"path": "regions/r/w", "a": null, "b": "x", "only_in": "b"}));
    }
}
