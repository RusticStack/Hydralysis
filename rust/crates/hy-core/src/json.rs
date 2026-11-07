//! JSON encoding byte-identical to Python's `json.dumps` for the layouts Hydralysis uses.
//!
//! Layouts: [`Layout::Compact`] (`separators=(",", ":")`), [`Layout::Spaced`] (the default `(", ", ": ")`) and
//! [`Layout::Pretty`] (`indent=n`). Keys are written in insertion order unless `sort_keys` is set (sorting is by
//! code point, which equals UTF-8 byte order). Floats use Python's `repr`. Known limits: integers beyond 64 bits
//! and the non-finite constants `NaN` / `Infinity` are not representable in `serde_json::Value`.

use crate::error::{Error, Result};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Compact,
    Spaced,
    Pretty(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub layout: Layout,
    pub sort_keys: bool,
    pub ensure_ascii: bool,
}

/// `json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True)` (PROTOCOL-3.md 3.4).
pub const CANONICAL: Options = Options { layout: Layout::Compact, sort_keys: true, ensure_ascii: false };
/// `json.dumps(v, separators=(",", ":"), ensure_ascii=True)` (log frames).
pub const FRAME: Options = Options { layout: Layout::Compact, sort_keys: false, ensure_ascii: true };

pub fn dumps(value: &Value, options: Options) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_value(&mut out, value, options, 0);
    out
}

/// Canonical bytes (`durable.canonical`).
pub fn canonical(value: &Value) -> Vec<u8> {
    dumps(value, CANONICAL)
}

/// SHA-256 of the [`canonical`] bytes, hashed as they are written: a seal of a large record does not hold its canonical text.
pub fn canonical_sha256(value: &Value) -> [u8; 32] {
    use sha2::Digest;
    let mut sink = Hashing { pending: Vec::with_capacity(Hashing::CHUNK + 4096), hasher: sha2::Sha256::new() };
    write_value(&mut sink, value, CANONICAL, 0);
    sink.hasher.update(&sink.pending);
    sink.hasher.finalize().into()
}

/// Parse like `json.loads(bytes.decode("utf-8"))`.
pub fn loads(bytes: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|e| Error::Json(e.to_string()))?;
    serde_json::from_str(text).map_err(Error::from)
}

/// Where the encoder writes: a buffer, or a hash that takes the bytes in chunks.
trait Sink {
    fn bytes(&mut self, bytes: &[u8]);
    fn byte(&mut self, byte: u8);
    /// A point between two values, where a chunked sink may hand its bytes on.
    fn boundary(&mut self) {}
}

impl Sink for Vec<u8> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn byte(&mut self, byte: u8) {
        self.push(byte);
    }
}

struct Hashing {
    pending: Vec<u8>,
    hasher: sha2::Sha256,
}

impl Hashing {
    const CHUNK: usize = 1 << 16;
}

impl Sink for Hashing {
    fn bytes(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
    }

    fn byte(&mut self, byte: u8) {
        self.pending.push(byte);
    }

    fn boundary(&mut self) {
        if self.pending.len() >= Self::CHUNK {
            sha2::Digest::update(&mut self.hasher, &self.pending);
            self.pending.clear();
        }
    }
}

fn newline(out: &mut impl Sink, indent: usize, depth: usize) {
    out.byte(b'\n');
    for _ in 0..indent * depth {
        out.byte(b' ');
    }
}

fn write_value(out: &mut impl Sink, value: &Value, o: Options, depth: usize) {
    match value {
        Value::Null => out.bytes(b"null"),
        Value::Bool(true) => out.bytes(b"true"),
        Value::Bool(false) => out.bytes(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.bytes(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.bytes(u.to_string().as_bytes());
            } else if let Some(f) = n.as_f64() {
                out.bytes(float_repr(f).as_bytes());
            }
        }
        Value::String(s) => put_string(out, s, o.ensure_ascii),
        Value::Array(items) => {
            if items.is_empty() {
                out.bytes(b"[]");
                return;
            }
            out.byte(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    item_separator(out, o.layout);
                }
                if let Layout::Pretty(n) = o.layout {
                    newline(out, n, depth + 1);
                }
                write_value(out, item, o, depth + 1);
                out.boundary();
            }
            if let Layout::Pretty(n) = o.layout {
                newline(out, n, depth);
            }
            out.byte(b']');
        }
        Value::Object(map) => write_object(out, map, None, o, depth),
    }
}

/// An object, with EXTRA written after its own entries (a key the map does not carry), as `dumps` would write the map
/// with that key inserted last and no sorting. Lets a caller add one entry without copying the whole tree.
fn write_object(out: &mut impl Sink, map: &serde_json::Map<String, Value>, extra: Option<(&str, &Value)>, o: Options, depth: usize) {
    if map.is_empty() && extra.is_none() {
        out.bytes(b"{}");
        return;
    }
    out.byte(b'{');
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if o.sort_keys {
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }
    entries.extend(extra);
    for (i, (key, item)) in entries.into_iter().enumerate() {
        if i > 0 {
            item_separator(out, o.layout);
        }
        if let Layout::Pretty(n) = o.layout {
            newline(out, n, depth + 1);
        }
        put_string(out, key, o.ensure_ascii);
        out.bytes(if o.layout == Layout::Compact { b":" } else { b": " });
        write_value(out, item, o, depth + 1);
        out.boundary();
    }
    if let Layout::Pretty(n) = o.layout {
        newline(out, n, depth);
    }
    out.byte(b'}');
}

/// `dumps` of the object MAP with one more entry, KEY: EXTRA, last (see [`write_object`]; keys are not sorted).
pub fn dumps_object_with(map: &serde_json::Map<String, Value>, key: &str, extra: &Value, options: Options) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_object(&mut out, map, Some((key, extra)), Options { sort_keys: false, ..options }, 0);
    out
}

fn item_separator(out: &mut impl Sink, layout: Layout) {
    match layout {
        Layout::Compact | Layout::Pretty(_) => out.byte(b','),
        Layout::Spaced => out.bytes(b", "),
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn push_u_escape(out: &mut impl Sink, unit: u32) {
    out.bytes(b"\\u");
    for shift in [12, 8, 4, 0] {
        out.byte(HEX[((unit >> shift) & 0xf) as usize]);
    }
}

pub fn write_string(out: &mut Vec<u8>, text: &str, ensure_ascii: bool) {
    put_string(out, text, ensure_ascii);
}

fn put_string(out: &mut impl Sink, text: &str, ensure_ascii: bool) {
    out.byte(b'"');
    // Runs of characters written as they are go out in one piece.
    let mut run = 0;
    for (index, ch) in text.char_indices() {
        let plain = match ch {
            '"' | '\\' => false,
            c if (c as u32) < 0x20 => false,
            c => !ensure_ascii || (' '..='~').contains(&c),
        };
        if plain {
            continue;
        }
        out.bytes(&text.as_bytes()[run..index]);
        run = index + ch.len_utf8();
        match ch {
            '"' => out.bytes(b"\\\""),
            '\\' => out.bytes(b"\\\\"),
            '\n' => out.bytes(b"\\n"),
            '\r' => out.bytes(b"\\r"),
            '\t' => out.bytes(b"\\t"),
            '\u{8}' => out.bytes(b"\\b"),
            '\u{c}' => out.bytes(b"\\f"),
            c if (c as u32) < 0x20 => push_u_escape(out, c as u32),
            c => {
                let code = c as u32;
                if code > 0xFFFF {
                    let v = code - 0x10000;
                    push_u_escape(out, 0xD800 | (v >> 10));
                    push_u_escape(out, 0xDC00 | (v & 0x3FF));
                } else {
                    push_u_escape(out, code);
                }
            }
        }
    }
    out.bytes(&text.as_bytes()[run..]);
    out.byte(b'"');
}

/// Python's `repr(float)`: shortest round-trip digits, exponent form when the decimal point is more than 16
/// digits to the right or more than 4 to the left.
pub fn float_repr(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let mut sci = format!("{:e}", f.abs());
    // Rust's shortest digits break an exact tie upward; Python's `repr` breaks it to even. The closest decimal with the
    // same number of digits (exact mode rounds half to even) is the one Python picks, when it round-trips.
    let places = sci.split_once('e').map_or(0, |(m, _)| m.chars().filter(char::is_ascii_digit).count().saturating_sub(1));
    let exact = format!("{:.*e}", places, f.abs());
    if exact != sci && exact.parse::<f64>().is_ok_and(|back| back == f.abs()) {
        sci = exact;
    }
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp10: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt = exp10 + 1;
    let sign = if f < 0.0 { "-" } else { "" };
    let body = if -4 < decpt && decpt <= 16 {
        if decpt <= 0 {
            format!("0.{}{}", "0".repeat((-decpt) as usize), digits)
        } else if decpt as usize >= digits.len() {
            format!("{}{}.0", digits, "0".repeat(decpt as usize - digits.len()))
        } else {
            format!("{}.{}", &digits[..decpt as usize], &digits[decpt as usize..])
        }
    } else {
        let (first, rest) = digits.split_at(1);
        let exp_sign = if exp10 < 0 { '-' } else { '+' };
        let head = if rest.is_empty() { first.to_string() } else { format!("{first}.{rest}") };
        format!("{head}e{exp_sign}{:02}", exp10.abs())
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats_match_python_repr() {
        for (f, want) in [
            (1.0, "1.0"),
            (0.5, "0.5"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e-5, "1.5e-05"),
            (0.0001, "0.0001"),
            (123456789.125, "123456789.125"),
            (-2.5e-7, "-2.5e-07"),
            (1e22, "1e+22"),
            (0.1, "0.1"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (5e-324, "5e-324"),
        ] {
            assert_eq!(float_repr(f), want, "{f}");
        }
    }

    #[test]
    fn canonical_sha256_hashes_the_canonical_bytes() {
        use sha2::Digest;
        let big: Vec<Value> = (0..20_000).map(|i| json!({"id": format!("e{i}"), "name": "é\u{1F600}\n", "n": i, "f": 0.5})).collect();
        for v in [json!({"b": 1, "a": {"z": [1, 2.5, "é"], "y": null}}), json!({"edits": big}), json!([]), json!("x")] {
            let want: [u8; 32] = sha2::Sha256::digest(canonical(&v)).into();
            assert_eq!(canonical_sha256(&v), want);
        }
    }

    #[test]
    fn canonical_sorts_and_keeps_unicode() {
        let v = json!({"b": 1, "a": {"z": [1, 2.5, "é"], "y": null}});
        assert_eq!(String::from_utf8(canonical(&v)).unwrap(), r#"{"a":{"y":null,"z":[1,2.5,"é"]},"b":1}"#);
    }

    #[test]
    fn ascii_escapes_like_python() {
        let v = json!("a\u{7f}\u{e9}\u{1F600}\n");
        assert_eq!(String::from_utf8(dumps(&v, FRAME)).unwrap(), r#""a\u007f\u00e9\ud83d\ude00\n""#);
    }

    #[test]
    fn pretty_layout() {
        let v = json!({"a": [], "b": {"c": [1, 2]}, "d": {}});
        let o = Options { layout: Layout::Pretty(2), sort_keys: false, ensure_ascii: true };
        let got = String::from_utf8(dumps(&v, o)).unwrap();
        assert_eq!(got, "{\n  \"a\": [],\n  \"b\": {\n    \"c\": [\n      1,\n      2\n    ]\n  },\n  \"d\": {}\n}");
    }
}
