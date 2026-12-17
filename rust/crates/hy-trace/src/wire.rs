//! The trace wire: canonical JSON, the chained raw segment, keyed ids, the agent batch decoder and the event encoder.

use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

pub const GENESIS: &str = "hydra.trace.segment/1\n";
pub const MAGIC: u32 = 0x3142_5448;
pub const HEADER_BYTES: usize = 64;
pub const RECORD_BYTES: usize = 64;
pub const F_RET: u8 = 1;
pub const F_READ_FAILED: u8 = 2;
pub const F_TRUNCATED: u8 = 4;
pub const F_WIDE: u8 = 8;
pub const F_BUF: u8 = 16;
pub const F_SAMPLED: u8 = 32;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_into(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 15)]);
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    hex_into(bytes, &mut out);
    // The bytes are ASCII hex digits.
    String::from_utf8(out).unwrap_or_default()
}

fn canon_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    // Fast path: printable ASCII with nothing to escape is copied as one run.
    if s.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\') {
        out.extend_from_slice(s.as_bytes());
        out.push(b'"');
        return;
    }
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(HexSink(out), "\\u{unit:04x}");
                }
            }
            c => out.push(c as u8),
        }
    }
    out.push(b'"');
}

struct HexSink<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for HexSink<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

fn canon_write(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if n.is_f64() {
                return Err("not canonical: floating point number".into());
            }
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(itoa::Buffer::new().format(u).as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(itoa::Buffer::new().format(i).as_bytes());
            } else {
                return Err("not canonical: number".into());
            }
        }
        Value::String(s) => canon_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canon_write(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // The canonical order is Python's sorted() order of the keys (code points = UTF-8 byte order). `Map` iterates
            // in insertion order when any crate of the build turns on serde_json's `preserve_order`, so the order is
            // checked: a sorted map is written in place, any other is sorted first.
            out.push(b'{');
            let in_order = map.keys().zip(map.keys().skip(1)).all(|(a, b)| a.as_bytes() <= b.as_bytes());
            if in_order {
                for (i, (key, item)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    canon_string(key, out);
                    out.push(b':');
                    canon_write(item, out)?;
                }
            } else {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                for (i, (key, item)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    canon_string(key, out);
                    out.push(b':');
                    canon_write(item, out)?;
                }
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// A member's value, borrowed where the record or the site has it.
#[derive(Debug, Clone)]
enum Item<'a> {
    Null,
    Bool(bool),
    Number(u64),
    Text(&'a str),
    Numbers(&'a [u64]),
    Shared(&'a Value),
    Owned(Value),
    Object(Payload<'a>),
}

impl From<bool> for Item<'_> {
    fn from(flag: bool) -> Self {
        Item::Bool(flag)
    }
}

impl From<u64> for Item<'_> {
    fn from(number: u64) -> Self {
        Item::Number(number)
    }
}

impl From<u32> for Item<'_> {
    fn from(number: u32) -> Self {
        Item::Number(number.into())
    }
}

impl<'a> From<&'a str> for Item<'a> {
    fn from(text: &'a str) -> Self {
        Item::Text(text)
    }
}

impl<'a> From<&'a [u64]> for Item<'a> {
    fn from(numbers: &'a [u64]) -> Self {
        Item::Numbers(numbers)
    }
}

impl<'a> From<&'a Value> for Item<'a> {
    fn from(value: &'a Value) -> Self {
        Item::Shared(value)
    }
}

impl From<Value> for Item<'_> {
    fn from(value: Value) -> Self {
        Item::Owned(value)
    }
}

impl<'a> From<Payload<'a>> for Item<'a> {
    fn from(payload: Payload<'a>) -> Self {
        Item::Object(payload)
    }
}

impl<'a, T: Into<Item<'a>>> From<Option<T>> for Item<'a> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Item::Null, Into::into)
    }
}

impl Item<'_> {
    /// The bytes `canon_write` gives for the same value.
    fn write(self, out: &mut Vec<u8>) -> Result<(), String> {
        let mut digits = itoa::Buffer::new();
        match self {
            Item::Null => out.extend_from_slice(b"null"),
            Item::Bool(flag) => out.extend_from_slice(if flag { b"true" } else { b"false" }),
            Item::Number(number) => out.extend_from_slice(digits.format(number).as_bytes()),
            Item::Text(text) => canon_string(text, out),
            Item::Numbers(numbers) => {
                out.push(b'[');
                for (i, number) in numbers.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(digits.format(*number).as_bytes());
                }
                out.push(b']');
            }
            Item::Shared(value) => canon_write(value, out)?,
            Item::Owned(value) => canon_write(&value, out)?,
            Item::Object(payload) => payload.write(out)?,
        }
        Ok(())
    }
}

/// The payload of one event: the object a `Map` would be, without its allocations. One is made for every record.
#[derive(Debug, Clone, Default)]
struct Payload<'a>(Vec<(&'a str, Item<'a>)>);

impl<'a> Payload<'a> {
    fn of<const N: usize>(members: [(&'a str, Item<'a>); N]) -> Self {
        let mut payload = Payload(Vec::with_capacity(N + 4));
        for (key, item) in members {
            payload.set(key, item);
        }
        payload
    }

    fn with(mut self, key: &'a str, item: impl Into<Item<'a>>) -> Self {
        self.set(key, item);
        self
    }

    /// A key set again has the later value.
    fn set(&mut self, key: &'a str, item: impl Into<Item<'a>>) {
        let item = item.into();
        match self.0.iter_mut().find(|(known, _)| *known == key) {
            Some((_, slot)) => *slot = item,
            None => self.0.push((key, item)),
        }
    }

    fn write(mut self, out: &mut Vec<u8>) -> Result<(), String> {
        self.0.sort_unstable_by_key(|(key, _)| *key);
        out.push(b'{');
        for (i, (key, item)) in self.0.into_iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            canon_string(key, out);
            out.push(b':');
            item.write(out)?;
        }
        out.push(b'}');
        Ok(())
    }
}

pub fn canon_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(256);
    canon_write(value, &mut out)?;
    Ok(out)
}

pub fn keyed(key: &[u8], data: &[u8]) -> String {
    match <Hmac<Sha256> as Mac>::new_from_slice(key) {
        Ok(mut mac) => {
            mac.update(data);
            hex(&mac.finalize().into_bytes()[..16])
        }
        Err(_) => String::new(),
    }
}

pub struct Chain {
    pub head: String,
    pub n: u64,
}

impl Chain {
    pub fn new(segment: &str) -> Self {
        Self { head: hex(&Sha256::digest(format!("{GENESIS}{segment}").as_bytes())), n: 0 }
    }

    /// Frame one event as a segment line, chained after the previous one. The event is written once, canonical, with
    /// the keys in sorted order; `hash` covers those bytes without `hash`, and the stored body is the same bytes with
    /// `"hash"` spliced in at its sorted position (after `confidence`, before `kind`). There is no intermediate map.
    #[allow(clippy::too_many_arguments)]
    fn push_event(
        &mut self,
        out: &mut Vec<u8>,
        enc: &EnvelopeStatic,
        source_seq: u64,
        kind: &str,
        t_ns: u64,
        tid: Option<u32>,
        payload: Item<'_>,
        va: u64,
        callstack: &[u64],
        module: Option<&str>,
        sampled: bool,
    ) -> Result<(), String> {
        const CRC_FIELD: usize = 9; // eight hex digits and a space
        const HASH_FIELD: usize = 8 + 64 + 2; // "hash":"<64 hex>",
        let start = out.len();
        out.reserve(640);
        let mut num = itoa::Buffer::new();
        out.extend_from_slice(&[b'0'; CRC_FIELD]);
        let body = start + CRC_FIELD;
        out.extend_from_slice(b"{\"acquisition\":\"atomic\",");
        if !callstack.is_empty() {
            out.extend_from_slice(b"\"callstack\":[");
            for (i, v) in callstack.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(num.format(*v).as_bytes());
            }
            out.extend_from_slice(b"],");
        }
        out.extend_from_slice(b"\"clock_domain\":\"qpc-10mhz\",\"confidence\":\"");
        out.extend_from_slice(if sampled { b"sampled" } else { b"exact" });
        out.extend_from_slice(b"\",");
        let splice = out.len();
        out.extend_from_slice(&[b' '; HASH_FIELD]); // the hash field, filled in below
        let rest = out.len();
        out.extend_from_slice(b"\"kind\":");
        canon_string(kind, out);
        if let Some(m) = module.filter(|m| !m.is_empty()) {
            out.extend_from_slice(b",\"module\":");
            canon_string(m, out);
        }
        out.extend_from_slice(b",\"n\":");
        out.extend_from_slice(num.format(self.n).as_bytes());
        out.extend_from_slice(b",\"payload\":");
        payload.write(out)?;
        out.extend_from_slice(b",\"prev\":\"");
        out.extend_from_slice(self.head.as_bytes());
        out.extend_from_slice(b"\",\"process_id\":");
        out.extend_from_slice(num.format(enc.process_id).as_bytes());
        out.extend_from_slice(b",\"producer_gen\":");
        out.extend_from_slice(num.format(enc.producer_gen).as_bytes());
        out.extend_from_slice(b",\"source_id\":");
        out.extend_from_slice(&enc.source_id_json);
        out.extend_from_slice(b",\"source_seq\":");
        out.extend_from_slice(num.format(source_seq).as_bytes());
        out.extend_from_slice(b",\"t_mono_ns\":");
        out.extend_from_slice(num.format(t_ns).as_bytes());
        if let Some(t) = tid {
            out.extend_from_slice(b",\"thread_id\":");
            out.extend_from_slice(num.format(t).as_bytes());
        }
        if va != 0 {
            out.extend_from_slice(b",\"va\":");
            out.extend_from_slice(num.format(va).as_bytes());
        }
        out.push(b'}');
        // The hash covers the canonical bytes without the `hash` field: the text before and after the gap.
        let mut hasher = Sha256::new();
        hasher.update(&out[body..splice]);
        hasher.update(&out[rest..]);
        let digest = hasher.finalize();
        let mut hash = Vec::with_capacity(64);
        hex_into(&digest, &mut hash);
        out[splice..splice + 8].copy_from_slice(b"\"hash\":\"");
        out[splice + 8..splice + 72].copy_from_slice(&hash);
        out[splice + 72..splice + HASH_FIELD].copy_from_slice(b"\",");
        out.push(b'\n');
        // CRC-framed line: crc32 (hex), a space, the body, a newline.
        let crc = crc32fast::hash(&out[body..out.len() - 1]);
        for (i, slot) in out[start..start + 8].iter_mut().enumerate() {
            *slot = HEX[usize::try_from((crc >> (28 - 4 * i)) & 15).unwrap_or(0)];
        }
        out[start + 8] = b' ';
        self.head = String::from_utf8(hash).map_err(|_| "hash is not ASCII".to_string())?;
        self.n += 1;
        Ok(())
    }
}

/// The parts of an event envelope that never change within one encoder.
pub struct EnvelopeStatic {
    pub process_id: u32,
    pub producer_gen: u32,
    pub source_id_json: Vec<u8>,
}

pub struct Header {
    pub producer_gen: u32,
    pub batch_seq: u32,
    pub qpc: u64,
    pub count: u32,
    pub attempted: u64,
    pub dropped: u64,
    pub read_failed: u64,
    pub no_ring: u64,
}

pub struct Rec {
    pub stack: Vec<u64>,
    pub flags: u8,
    pub site: u16,
    pub ring: u16,
    pub qpc: u64,
    pub tid: u32,
    pub ring_seq: u32,
    pub ret_addr: u64,
    pub qpc_end: u64,
    pub retval: u64,
    pub last_error: u32,
    pub args: Vec<u64>,
    pub buf: Vec<u8>,
    pub buf_addr: u64,
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[o..o + 8]);
    u64::from_le_bytes(b)
}

pub fn decode(data: &[u8]) -> Result<(Header, Vec<Rec>), String> {
    if data.len() < HEADER_BYTES {
        return Err("batch shorter than its header".into());
    }
    if u32_at(data, 0) != MAGIC || u16_at(data, 4) != 1 || usize::from(u16_at(data, 6)) != HEADER_BYTES {
        return Err("not an HTB1 batch".into());
    }
    let plen = u32_at(data, 28) as usize;
    if HEADER_BYTES + plen != data.len() {
        return Err("batch length does not match its header".into());
    }
    let header = Header {
        producer_gen: u32_at(data, 8),
        batch_seq: u32_at(data, 12),
        qpc: u64_at(data, 16),
        count: u32_at(data, 24),
        attempted: u64_at(data, 32),
        dropped: u64_at(data, 40),
        read_failed: u64_at(data, 48),
        no_ring: u64_at(data, 56),
    };
    // `count` is the target's claim: reserve no more records than the batch can hold.
    let mut records = Vec::with_capacity((header.count as usize).min((data.len() - HEADER_BYTES) / RECORD_BYTES));
    let mut cursor = HEADER_BYTES;
    for _ in 0..header.count {
        if cursor + RECORD_BYTES > data.len() {
            return Err("record runs past the batch".into());
        }
        let size = usize::from(u16_at(data, cursor));
        let nargs = usize::from(u16_at(data, cursor + 52));
        let buflen = usize::from(u16_at(data, cursor + 54));
        let depth = usize::from(data[cursor + 2] >> 4);
        if data[cursor + 2] & 15 != 1 || size != RECORD_BYTES + 8 * nargs + 8 * depth + buflen.div_ceil(8) * 8 || cursor + size > data.len()
        {
            return Err("record size is inconsistent".into());
        }
        let args = (0..nargs).map(|i| u64_at(data, cursor + RECORD_BYTES + 8 * i)).collect();
        let stack = (0..depth).map(|i| u64_at(data, cursor + RECORD_BYTES + 8 * nargs + 8 * i)).collect();
        let start = cursor + RECORD_BYTES + 8 * nargs + 8 * depth;
        records.push(Rec {
            stack,
            flags: data[cursor + 3],
            site: u16_at(data, cursor + 4),
            ring: u16_at(data, cursor + 6),
            qpc: u64_at(data, cursor + 8),
            tid: u32_at(data, cursor + 16),
            ring_seq: u32_at(data, cursor + 20),
            ret_addr: u64_at(data, cursor + 24),
            qpc_end: u64_at(data, cursor + 32),
            retval: u64_at(data, cursor + 40),
            last_error: u32_at(data, cursor + 48),
            args,
            buf: data[start..start + buflen].to_vec(),
            buf_addr: u64_at(data, cursor + 56),
        });
        cursor += size;
    }
    if cursor != data.len() {
        return Err("bytes after the last record".into());
    }
    Ok((header, records))
}

#[derive(Clone)]
pub struct Site {
    pub name: String,
    pub kind: String,
    pub module: Option<String>,
    pub va: u64,
    pub payload_mode: bool,
    pub preview: usize,
    pub buf_arg: i64,
    pub event: Option<String>,
    pub hook: Option<String>,
    pub fields: Vec<(String, String, String)>,
    pub consts: Vec<(String, Value)>,
}

pub fn tick_ns(ticks: u64, freq: u64) -> u64 {
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(freq)).unwrap_or(u64::MAX)
}

fn normalize_path(units: &[u8]) -> Vec<u8> {
    let mut out = units.to_vec();
    let mut i = 0;
    while i + 1 < out.len() {
        if out[i + 1] == 0 {
            if (0x41..=0x5A).contains(&out[i]) {
                out[i] += 32;
            } else if out[i] == 0x2F {
                out[i] = 0x5C;
            }
        }
        i += 2;
    }
    out
}

fn cut_at_nul(units: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 1 < units.len() {
        if units[i] == 0 && units[i + 1] == 0 {
            return &units[..i];
        }
        i += 2;
    }
    units
}

fn is_device_path(units: &[u8]) -> bool {
    let mut head = Vec::new();
    let end = units.len().min(16);
    let mut i = 0;
    while i + 1 < end {
        if units[i + 1] != 0 {
            break;
        }
        head.push(units[i]);
        i += 2;
    }
    if !(head.starts_with(b"\\\\.\\") || head.starts_with(b"\\\\?\\")) {
        return false;
    }
    let rest = &head[4..];
    !(rest.len() >= 2 && rest[1] == b':' && rest[0].is_ascii_alphabetic())
}

const PREVIEW_MAX: usize = 256;
const SECRET_WORDS: [&str; 18] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "authorization",
    "credential",
    "private_key",
    "private-key",
    "cookie",
    "session",
    "signature",
    "auth",
    "bearer",
    "basic",
];

fn printable(raw: &[u8], wide: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if wide {
        let mut i = 0;
        while i + 1 < raw.len() {
            let unit = u16::from(raw[i]) | (u16::from(raw[i + 1]) << 8);
            if unit == 0 {
                break;
            }
            out.push(if (0x20..0x7F).contains(&unit) { u8::try_from(unit).unwrap_or(b'.') } else { b'.' });
            i += 2;
        }
    } else {
        for &b in raw {
            if b == 0 {
                break;
            }
            out.push(if (0x20..0x7F).contains(&b) { b } else { b'.' });
        }
    }
    out
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"+/_.-".contains(&c)
}

/// The printable text of RAW with its secrets masked and cut to LIMIT, and the number of masked spans.
pub fn redact_preview(raw: &[u8], wide: bool, limit: usize) -> (String, u64) {
    let text = printable(raw, wide);
    let lower: Vec<u8> = text.iter().map(u8::to_ascii_lowercase).collect();
    let n = text.len();
    let mut masked = vec![false; n];
    for word in SECRET_WORDS {
        let w = word.as_bytes();
        let mut from = 0;
        while from + w.len() <= n {
            let Some(rel) = lower[from..].windows(w.len()).position(|x| x == w) else {
                break;
            };
            let start = from + rel;
            let mut i = start + w.len();
            while i < n && (text[i].is_ascii_alphanumeric() || text[i] == b'_' || text[i] == b'-') {
                i += 1;
            }
            while i < n && (text[i] == b'"' || text[i] == b'\'' || text[i] == b' ') {
                i += 1;
            }
            let space_word = (word == "bearer" || word == "basic") && start + w.len() < n && text[start + w.len()] == b' ';
            if i < n && (text[i] == b':' || text[i] == b'=' || space_word) {
                if text[i] == b':' || text[i] == b'=' {
                    i += 1;
                }
                while i < n && (text[i] == b'"' || text[i] == b'\'' || text[i] == b' ') {
                    i += 1;
                }
                let mut end = i;
                while end < n && !b" &;,\"'\t".contains(&text[end]) {
                    end += 1;
                }
                for m in &mut masked[i..end] {
                    *m = true;
                }
            }
            from = start + 1;
        }
    }
    let mut i = 0;
    while i < n {
        if is_token_char(text[i]) {
            let mut j = i;
            while j < n && is_token_char(text[j]) {
                j += 1;
            }
            let run = &text[i..j];
            if j - i >= 20 && run.iter().any(u8::is_ascii_digit) && run.iter().any(u8::is_ascii_alphabetic) {
                for m in &mut masked[i..j] {
                    *m = true;
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let mut out = String::new();
    let mut spans = 0;
    let mut k = 0;
    while k < n {
        if masked[k] {
            while k < n && masked[k] {
                k += 1;
            }
            out.push_str("***");
            spans += 1;
        } else {
            out.push(char::from(text[k]));
            k += 1;
        }
    }
    out.truncate(limit.min(PREVIEW_MAX));
    (out, spans)
}

/// Turns agent batches into chained TRACE-1 events.
pub struct SegmentEncoder {
    pub producer_gen: u32,
    pub sites: HashMap<u16, Arc<Site>>,
    pub key: Vec<u8>,
    pub freq: u64,
    pub payload_ok: bool,
    pub max_payload: usize,
    pub chain: Chain,
    pub envelope: EnvelopeStatic,
    pub source_seq: u64,
    pub sampled_now: bool,
    pub ring_next: HashMap<u16, u32>,
    pub batch_next: Option<u32>,
    pub dropped_seen: u64,
    pub handles: HashMap<u64, (Option<String>, bool)>,
    pub hits: HashMap<u16, u64>,
    pub stats: BTreeMap<&'static str, u64>,
}

const STAT_KEYS: [&str; 18] = [
    "batches",
    "records",
    "events",
    "gaps",
    "ring_gaps",
    "transport_gaps",
    "dropped_in_band",
    "read_failures",
    "payload_refused",
    "previews",
    "redactions",
    "close_unknown",
    "last_attempted",
    "last_dropped",
    "last_read_failed",
    "last_no_ring",
    "bad_batches",
    "dummy",
];

impl SegmentEncoder {
    pub fn stat(&mut self, key: &'static str, add: u64) {
        *self.stats.entry(key).or_insert(0) += add;
    }

    #[allow(clippy::too_many_arguments)]
    fn event(
        &mut self,
        kind: &str,
        t_ns: u64,
        tid: Option<u32>,
        payload: Value,
        va: u64,
        callstack: &[u64],
        module: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.event_into(&mut out, kind, t_ns, tid, Item::Owned(payload), va, callstack, module)?;
        Ok(out)
    }

    /// Append one chained event line to OUT.
    #[allow(clippy::too_many_arguments)]
    fn event_into(
        &mut self,
        out: &mut Vec<u8>,
        kind: &str,
        t_ns: u64,
        tid: Option<u32>,
        payload: Item<'_>,
        va: u64,
        callstack: &[u64],
        module: Option<&str>,
    ) -> Result<(), String> {
        let seq = self.source_seq;
        self.source_seq += 1;
        self.stat("events", 1);
        self.chain.push_event(out, &self.envelope, seq, kind, t_ns, tid, payload, va, callstack, module, self.sampled_now)
    }

    fn buffer(&mut self, site: &Site, r: &Rec, artifacts: &mut BTreeMap<String, Vec<u8>>) -> Option<Value> {
        if r.flags & F_BUF == 0 {
            return None;
        }
        let mut entry = Map::new();
        entry.insert("addr".into(), r.buf_addr.into());
        if r.flags & F_READ_FAILED != 0 {
            self.stat("read_failures", 1);
            entry.insert("read_failed".into(), true.into());
            entry.insert("len".into(), 0.into());
            return Some(Value::Object(entry));
        }
        let raw: &[u8] = if r.flags & F_WIDE != 0 { cut_at_nul(&r.buf) } else { &r.buf };
        entry.insert("id".into(), keyed(&self.key, raw).into());
        entry.insert("len".into(), raw.len().into());
        entry.insert("truncated".into(), (r.flags & F_TRUNCATED != 0).into());
        if site.preview > 0 {
            let (text, spans) = redact_preview(raw, r.flags & F_WIDE != 0, site.preview);
            entry.insert("preview".into(), text.into());
            entry.insert("redacted".into(), spans.into());
            self.stat("previews", 1);
            self.stat("redactions", spans);
        }
        if site.payload_mode {
            if self.payload_ok {
                let kept = &raw[..raw.len().min(self.max_payload)];
                let digest = hex(&Sha256::digest(kept));
                artifacts.insert(digest.clone(), kept.to_vec());
                entry.insert("artifact".into(), json!({"sha256": digest, "len": kept.len(), "export": false}));
            } else {
                self.stat("payload_refused", 1);
                entry.insert("payload".into(), "payload-not-authorized".into());
            }
        }
        Some(Value::Object(entry))
    }

    fn field<'b>(&self, ftype: &str, source: &str, r: &Rec, site: &Site, buf: Option<&'b Value>) -> Item<'b> {
        let value = if source == "ret" {
            if r.flags & F_RET == 0 {
                return Item::Null;
            }
            r.retval
        } else {
            let Ok(index) = source.parse::<usize>() else {
                return Item::Null;
            };
            match r.args.get(index) {
                Some(v) => *v,
                None => return Item::Null,
            }
        };
        let is_buf = source != "ret" && source.parse::<i64>().ok() == Some(site.buf_arg);
        match ftype {
            "string" | "bytes" => match buf {
                Some(b) if is_buf => b.into(),
                _ => Item::Null,
            },
            "key" => match buf {
                Some(b) if is_buf => b.get("id").into(),
                _ => Value::from(keyed(&self.key, &value.to_le_bytes())).into(),
            },
            "bool" => ((value & 0xFFFF_FFFF) != 0).into(),
            "u8" => (value & 0xFF).into(),
            "u16" => (value & 0xFFFF).into(),
            "u32" => (value & 0xFFFF_FFFF).into(),
            "i32" => Value::from(i64::from(i32::from_le_bytes((value as u32).to_le_bytes()))).into(),
            "i64" => Value::from(i64::from_le_bytes(value.to_le_bytes())).into(),
            "hex" => Value::from(format!("0x{value:x}")).into(),
            _ => value.into(),
        }
    }

    fn call(&mut self, out: &mut Vec<u8>, r: &Rec, artifacts: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        // a record kept while the probe was being thinned says so in the summary confidence of the events it yields
        self.sampled_now = r.flags & F_SAMPLED != 0;
        let result = self.call_events(out, r, artifacts);
        self.sampled_now = false;
        result
    }

    fn call_events(&mut self, out: &mut Vec<u8>, r: &Rec, artifacts: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        let t0 = tick_ns(r.qpc, self.freq);
        let Some(site) = self.sites.get(&r.site).map(Arc::clone) else {
            return self.event_into(
                out,
                "core.error",
                t0,
                Some(r.tid),
                Item::Owned(json!({"error": "unknown-site", "site": r.site})),
                0,
                &[],
                None,
            );
        };
        *self.hits.entry(r.site).or_insert(0) += 1;
        let call = format!("{}:{}", r.ring, r.ring_seq);
        let stack: &[u64] = if !r.stack.is_empty() {
            &r.stack
        } else if r.ret_addr != 0 {
            std::slice::from_ref(&r.ret_addr)
        } else {
            &[]
        };
        let has_ret = r.flags & F_RET != 0;
        let buf = self.buffer(&site, r, artifacts);
        let t_end = tick_ns(if r.qpc_end != 0 { r.qpc_end } else { r.qpc }, self.freq);
        let arg = |i: usize| r.args.get(i).copied();
        let with_call = |payload| Item::Object(Payload::with(payload, "call", &*call));
        let module = site.module.as_deref();
        let api = Item::from(site.name.as_str());
        let ret = Item::from(has_ret.then_some(r.retval));
        let last_error = Item::from(r.last_error);
        match site.kind.as_str() {
            "open" => {
                let path: &[u8] = if r.flags & F_READ_FAILED != 0 { &[] } else { &r.buf };
                let norm_full = normalize_path(&path[..path.len() / 2 * 2]);
                let norm = cut_at_nul(&norm_full).to_vec();
                let device = is_device_path(path);
                let ok = has_ret && r.retval != u64::MAX && r.retval != 0;
                let rid = if r.flags & F_READ_FAILED != 0 { None } else { Some(keyed(&self.key, &norm)) };
                let mut payload = Payload::of([
                    ("api", api.clone()),
                    ("resource_kind", if device { "device" } else { "file" }.into()),
                    ("resource_id", rid.as_deref().into()),
                    ("path_len", (norm.len() as u64).into()),
                    ("truncated", (r.flags & F_TRUNCATED != 0).into()),
                    ("access", arg(1).map(|v| v & 0xFFFF_FFFF).into()),
                    ("share", arg(2).map(|v| v & 0xFFFF_FFFF).into()),
                    ("disposition", arg(4).map(|v| v & 0xFFFF_FFFF).into()),
                    ("handle", ret.clone()),
                    ("ok", ok.into()),
                    ("last_error", last_error.clone()),
                    ("read_failed", (r.flags & F_READ_FAILED != 0).into()),
                    ("buf_addr", r.buf_addr.into()),
                ]);
                if let Some(preview) = buf.as_ref().and_then(|b| b.get("preview")) {
                    payload.set("preview", preview);
                    payload.set("redacted", buf.as_ref().and_then(|b| b.get("redacted")));
                }
                if ok {
                    self.handles.insert(r.retval, (rid.clone(), device));
                }
                self.event_into(out, "core.resource.open", t_end, Some(r.tid), with_call(payload), site.va, stack, module)?;
                if device {
                    let p = Payload::of([("api", api), ("resource_id", rid.as_deref().into()), ("handle", ret), ("ok", ok.into())]);
                    self.event_into(out, "driver.device_open", t_end, Some(r.tid), with_call(p), site.va, stack, module)?;
                }
            }
            "ioctl" => {
                let handle = arg(0).unwrap_or(0);
                let code = arg(1).map_or(0, |v| v & 0xFFFF_FFFF);
                let known = self.handles.get(&handle).cloned();
                let ok = has_ret && (r.retval & 0xFFFF_FFFF) != 0;
                let rid = known.as_ref().and_then(|k| k.0.clone());
                let rid = Item::from(rid.as_deref());
                let unresolved = Item::from(known.is_none().then_some("lifetime-unresolved"));
                let in_size = arg(3).map_or(0, |v| v & 0xFFFF_FFFF);
                let out_size = arg(5).map_or(0, |v| v & 0xFFFF_FFFF);
                let ok_v = Item::from(has_ret.then_some(ok));
                let p = Payload::of([
                    ("api", api.clone()),
                    ("handle", handle.into()),
                    ("resource_id", rid.clone()),
                    ("resource_unresolved", unresolved.clone()),
                    ("op", "ioctl".into()),
                    ("bytes_in", in_size.into()),
                    ("bytes_out", out_size.into()),
                    ("ok", ok_v.clone()),
                ]);
                self.event_into(out, "core.resource.write", t0, Some(r.tid), with_call(p), site.va, stack, module)?;
                let mut p = Payload::of([
                    ("api", api),
                    ("handle", handle.into()),
                    ("resource_id", rid),
                    ("resource_unresolved", unresolved),
                    ("in_size", in_size.into()),
                    ("out_size", out_size.into()),
                    ("code", code.into()),
                    ("device_type", (code >> 16).into()),
                    ("access", ((code >> 14) & 3).into()),
                    ("function", ((code >> 2) & 0xFFF).into()),
                    ("method", (code & 3).into()),
                    ("ok", ok_v),
                    ("last_error", last_error),
                    ("end_ns", t_end.into()),
                ]);
                if let Some(b) = buf {
                    p.set("in_buffer", b);
                }
                self.event_into(out, "driver.ioctl", t0, Some(r.tid), with_call(p), site.va, stack, module)?;
            }
            "close" => {
                let handle = arg(0).unwrap_or(0);
                if let Some(known) = self.handles.remove(&handle) {
                    let ok = has_ret && (r.retval & 0xFFFF_FFFF) != 0;
                    let p = Payload::of([
                        ("api", api),
                        ("handle", handle.into()),
                        ("resource_id", known.0.as_deref().into()),
                        ("device", known.1.into()),
                        ("ok", has_ret.then_some(ok).into()),
                        ("last_error", last_error),
                    ]);
                    self.event_into(out, "core.resource.close", t_end, Some(r.tid), with_call(p), site.va, stack, module)?;
                } else {
                    self.stat("close_unknown", 1);
                }
            }
            "event" => {
                let mut p = Payload(Vec::with_capacity(5 + site.fields.len() + site.consts.len()));
                p.set("site", api);
                p.set("hook", site.hook.as_deref().unwrap_or(&site.name));
                for (fname, ftype, source) in &site.fields {
                    p.set(fname, self.field(ftype, source, r, &site, buf.as_ref()));
                }
                for (cname, cvalue) in &site.consts {
                    p.set(cname, cvalue);
                }
                if has_ret {
                    p.set("end_ns", t_end);
                    p.set("last_error", last_error);
                }
                let kind = site.event.as_deref().unwrap_or("core.function.enter");
                self.event_into(out, kind, t0, Some(r.tid), with_call(p), site.va, stack, module)?;
            }
            "devquery" => {
                let family = if site.name.to_lowercase().starts_with("cm_") { "driver.cfgmgr" } else { "driver.setupapi" };
                let mut p = Payload::of([
                    ("api", api.clone()),
                    ("resource_kind", "device-enum".into()),
                    ("ret", ret.clone()),
                    ("last_error", last_error.clone()),
                    ("args", r.args.as_slice().into()),
                ]);
                let query_id = Item::from(buf.as_ref().and_then(|b| b.get("id")));
                if let Some(b) = &buf {
                    p.set("query", b);
                    p.set("resource_id", query_id.clone());
                }
                self.event_into(out, "core.resource.open", t0, Some(r.tid), with_call(p), site.va, stack, module)?;
                let p = Payload::of([("api", api), ("ret", ret), ("last_error", last_error), ("query_id", query_id)]);
                self.event_into(out, family, t0, Some(r.tid), with_call(p), site.va, stack, module)?;
            }
            _ => {
                let mut p = Payload::of([("site", api.clone()), ("args", r.args.as_slice().into())]);
                if let Some(b) = buf {
                    p.set("buf", b);
                }
                self.event_into(out, "core.function.enter", t0, Some(r.tid), with_call(p), site.va, stack, module)?;
                if has_ret {
                    let p = Payload::of([("site", api), ("ret", ret), ("last_error", last_error)]);
                    self.event_into(out, "core.function.exit", t_end, Some(r.tid), with_call(p), site.va, stack, module)?;
                }
            }
        }
        Ok(())
    }

    pub fn encode(&mut self, data: &[u8], artifacts: &mut BTreeMap<String, Vec<u8>>) -> Result<(Vec<u8>, u32, usize), String> {
        let (header, records) = match decode(data) {
            Ok(v) => v,
            Err(e) => {
                self.stat("bad_batches", 1);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        let t_flush = tick_ns(header.qpc, self.freq);
        if header.producer_gen != self.producer_gen {
            return Err(format!(
                "batch is from producer generation {}, this encoder is generation {}",
                header.producer_gen, self.producer_gen
            ));
        }
        if let Some(next) = self.batch_next
            && header.batch_seq != next
        {
            let lost = header.batch_seq.wrapping_sub(next);
            self.stat("transport_gaps", 1);
            self.stat("gaps", 1);
            let p = json!({"reason": "producer-lost", "hop": "transport", "batches_missing": lost, "first_missing_batch": next, "out_of_band": false});
            self.event_into(&mut out, "core.capture.gap", t_flush, None, Item::Owned(p), 0, &[], None)?;
        }
        self.batch_next = Some(header.batch_seq.wrapping_add(1));
        self.stat("batches", 1);
        self.stat("records", records.len() as u64);
        let mut keyed_idx: Vec<(u16, u32, usize)> = records
            .iter()
            .enumerate()
            .map(|(i, r)| (r.ring, r.ring_seq.wrapping_sub(self.ring_next.get(&r.ring).copied().unwrap_or(0)), i))
            .collect();
        keyed_idx.sort_by_key(|k| (k.0, k.1, k.2));
        let mut before: HashMap<usize, u32> = HashMap::new();
        for (_, _, i) in keyed_idx {
            let r = &records[i];
            let expect = self.ring_next.get(&r.ring).copied().unwrap_or(0);
            let missing = r.ring_seq.wrapping_sub(expect);
            if missing != 0 {
                before.insert(i, missing);
            }
            self.ring_next.insert(r.ring, r.ring_seq.wrapping_add(1));
        }
        let new_drops = header.dropped.saturating_sub(self.dropped_seen);
        self.dropped_seen = self.dropped_seen.max(header.dropped);
        let mut explained = new_drops;
        let mut order: Vec<usize> = (0..records.len()).collect();
        order.sort_by_key(|&i| (records[i].qpc, records[i].ring, records[i].ring_seq, i));
        for i in order {
            let r = &records[i];
            if let Some(&missing) = before.get(&i) {
                let ring_part = u64::from(missing).min(explained);
                explained -= ring_part;
                self.stat("dropped_in_band", ring_part);
                self.stat("ring_gaps", 1);
                self.stat("gaps", 1);
                let first = self.source_seq;
                self.source_seq += u64::from(missing);
                let reason = if ring_part == u64::from(missing) { "ring-overflow" } else { "producer-lost" };
                let p = json!({"reason": reason, "dropped": missing, "ring": r.ring, "out_of_band": false,
                    "first_missing_source_seq": first, "last_missing_source_seq": first + u64::from(missing) - 1,
                    "attributed_to_overflow": ring_part});
                self.event_into(&mut out, "core.capture.gap", tick_ns(r.qpc, self.freq), Some(r.tid), Item::Owned(p), 0, &[], None)?;
            }
            self.call(&mut out, r, artifacts)?;
        }
        self.stats.insert("last_attempted", header.attempted);
        self.stats.insert("last_dropped", header.dropped);
        self.stats.insert("last_read_failed", header.read_failed);
        self.stats.insert("last_no_ring", header.no_ring);
        Ok((out, header.batch_seq, records.len()))
    }
}

impl SegmentEncoder {
    /// The loss only the out-of-band counters know, as gap events.
    pub fn finalize_rows(&mut self, mut rows: Vec<(u16, u64, u64)>, t_ns: u64, no_ring: u64) -> Result<Vec<u8>, String> {
        rows.sort_by_key(|r| r.0);
        let mut out = Vec::new();
        for (ring, attempted, dropped) in rows {
            let expect = self.ring_next.get(&ring).copied().unwrap_or(0);
            let missing = (attempted as u32).wrapping_sub(expect);
            if attempted >= u64::from(expect) && missing != 0 {
                let first = self.source_seq;
                self.source_seq += u64::from(missing);
                self.ring_next.insert(ring, attempted as u32);
                self.stat("ring_gaps", 1);
                self.stat("gaps", 1);
                let reason = if dropped >= u64::from(missing) { "ring-overflow" } else { "producer-lost" };
                let p = json!({"reason": reason, "dropped": missing, "ring": ring, "out_of_band": true,
                    "first_missing_source_seq": first, "last_missing_source_seq": first + u64::from(missing) - 1});
                out.extend(self.event("core.capture.gap", t_ns, None, p, 0, &[], None)?);
            }
        }
        if no_ring != 0 {
            self.stat("gaps", 1);
            let p = json!({"reason": "budget", "dropped": no_ring, "out_of_band": true, "detail": "threads past the agent's ring budget"});
            out.extend(self.event("core.capture.gap", t_ns, None, p, 0, &[], None)?);
        }
        Ok(out)
    }

    /// One control event on the chain.
    pub fn control_event(&mut self, kind: &str, t_ns: u64, tid: Option<u32>, payload: Value, skip: u64) -> Result<Vec<u8>, String> {
        self.source_seq += skip;
        if kind == "core.capture.gap" {
            self.stat("gaps", 1);
        }
        self.event(kind, t_ns, tid, payload, 0, &[], None)
    }
}

impl SegmentEncoder {
    /// An encoder over `sites` (keyed by the wire's 1-based site id). `qpc_freq` must not be zero.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        segment_id: &str,
        source_id: &str,
        producer_gen: u32,
        process_id: u32,
        sites: HashMap<u16, Arc<Site>>,
        key: &[u8],
        qpc_freq: u64,
        payload_authorized: bool,
        max_payload: usize,
    ) -> Result<Self, String> {
        if qpc_freq == 0 {
            return Err("qpc_freq must be positive".into());
        }
        let mut stats = BTreeMap::new();
        for key in STAT_KEYS {
            if key != "dummy" {
                stats.insert(key, 0);
            }
        }
        Ok(Self {
            producer_gen,
            sites,
            key: key.to_vec(),
            freq: qpc_freq,
            payload_ok: payload_authorized,
            max_payload,
            chain: Chain::new(segment_id),
            envelope: EnvelopeStatic {
                process_id,
                producer_gen,
                source_id_json: {
                    let mut v = Vec::new();
                    canon_string(source_id, &mut v);
                    v
                },
            },
            source_seq: 0,
            sampled_now: false,
            ring_next: HashMap::new(),
            batch_next: None,
            dropped_seen: 0,
            handles: HashMap::new(),
            hits: HashMap::new(),
            stats,
        })
    }
}

/// The chain's start for one segment.
pub fn genesis_hash(segment: &str) -> String {
    Chain::new(segment).head
}

#[cfg(test)]
mod payload_tests {
    use super::*;

    #[test]
    fn a_payload_is_written_as_the_map_of_the_same_members() {
        let nested = json!({"z": [1, {"b": null, "a": "\u{e9}"}], "len": 3});
        let numbers = [0, 7, u64::MAX];
        let items = || -> Vec<(Item<'_>, Value)> {
            vec![
                (Item::Null, Value::Null),
                (true.into(), json!(true)),
                (false.into(), json!(false)),
                (0_u64.into(), json!(0)),
                (u64::MAX.into(), json!(u64::MAX)),
                (u32::MAX.into(), json!(u32::MAX)),
                ("a\"\\\n\u{1f600}".into(), json!("a\"\\\n\u{1f600}")),
                (numbers[..].into(), json!(numbers)),
                (numbers[..0].into(), json!([])),
                ((&nested).into(), nested.clone()),
                (nested.clone().into(), nested.clone()),
                (Value::from(-5).into(), json!(-5)),
                (Some("x").into(), json!("x")),
                (None::<u64>.into(), Value::Null),
                (Payload::of([("b", 1_u64.into()), ("a", Item::Null)]).into(), json!({"b": 1, "a": null})),
                (Payload::default().into(), json!({})),
            ]
        };
        // a member set again keeps the later value, wherever it stands
        let keys = ["site", "hook", "call", "ok", "a b", "\u{e9}", "", "site", "Z", "call"];
        let count = items().len();
        for start in 0..count {
            for length in 0..=keys.len() {
                let (mut payload, mut map) = (Payload::default(), Map::new());
                for (at, key) in keys[..length].iter().enumerate() {
                    let (item, value) = items().swap_remove((start + 5 * at) % count);
                    payload.set(key, item);
                    map.insert((*key).to_owned(), value);
                }
                let mut written = b"before".to_vec();
                Item::Object(payload).write(&mut written).expect("canonical");
                assert_eq!(written.strip_prefix(b"before"), Some(&canon_bytes(&Value::Object(map)).expect("canonical")[..]));
            }
        }
    }

    #[test]
    fn a_member_without_a_canonical_form_is_refused_as_in_a_map() {
        let float = json!({"deep": [1.5]});
        let refused = Payload::of([("a", (&float).into())]).write(&mut Vec::new());
        assert_eq!(refused, canon_bytes(&json!({"a": float})).map(drop));
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    #[test]
    fn a_batch_claiming_billions_of_records_is_refused_without_reserving_them() {
        let mut batch = vec![0u8; HEADER_BYTES];
        batch[..4].copy_from_slice(&MAGIC.to_le_bytes());
        batch[4..6].copy_from_slice(&1u16.to_le_bytes());
        batch[6..8].copy_from_slice(&(HEADER_BYTES as u16).to_le_bytes());
        batch[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode(&batch).err().as_deref(), Some("record runs past the batch"));
    }
}
