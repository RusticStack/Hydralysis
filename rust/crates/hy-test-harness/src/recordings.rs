//! Frozen Python reference answers: value codec, token relocation, and replay.
//!
//! Ported faithfully from `tests/recordings.py`. All JSON files under
//! `tests/recordings/` remain data; this module decodes and relocates them
//! identically to the Python helper so differential suites can compare
//! `hydralysis.exe` against the frozen reference answers in Rust.

use crate::env::pins;
use crate::workdir::repository;
use regex::{Captures, Regex};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Recording format version written into every `tests/recordings/**/*.json` file.
pub const FORMAT: u64 = 1;

/// Environment variables that the recording runs held set (their presence alone
/// affects `backend inspect` and `doctor` output).
pub const RECORDED_ENVIRONMENT: [(&str, &str); 1] = [(concat!("GHIDRA", "_INSTALL_DIR"), r"C:\stock-ghidra-the-recordings-saw-set")];

const TAGS: [&str; 4] = ["$bytes", "$b64", "$tuple", "$dict"];
const ENVIRONMENT_VARS: [&str; 4] = ["HYDRALYSIS_ROOT", "HYDRALYSIS_CONFIG", "HYDRALYSIS_TEST_ROOT", "JAVA_HOME"];
const SYSTEM_IMAGES: [&str; 1] = ["kernel32.dll"];

/// Path to `tests/recordings/`.
pub fn recordings_dir() -> PathBuf {
    repository().join("tests/recordings")
}

/// Path to `tests/recordings/constants.json`.
pub fn constants_path() -> PathBuf {
    recordings_dir().join("constants.json")
}

/// Reads one recorded Python constant from `tests/recordings/constants.json`.
pub fn constant(name: &str) -> Result<RecordedValue, String> {
    let path = constants_path();
    let text = std::fs::read_to_string(&path).map_err(|error| format!("no recorded constant {name:?} in {}: {error}", path.display()))?;
    let json: Value =
        serde_json::from_str(&text).map_err(|error| format!("no recorded constant {name:?} in {}: {error}", path.display()))?;
    let entry = json.get(name).ok_or_else(|| format!("no recorded constant {name:?} in {}", path.display()))?;
    decode(entry)
}

// ---- Value codec --------------------------------------------------------------------------------------------------

/// Lossless representation of a decoded Python recording value.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordedValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<RecordedValue>),
    Tuple(Vec<RecordedValue>),
    Dict(Vec<(RecordedValue, RecordedValue)>),
}

impl RecordedValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[RecordedValue]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_tuple(&self) -> Option<&[RecordedValue]> {
        match self {
            Self::Tuple(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(RecordedValue, RecordedValue)]> {
        match self {
            Self::Dict(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Looks up a string key in a [`RecordedValue::Dict`].
    pub fn get(&self, key: &str) -> Option<&RecordedValue> {
        self.as_dict()?.iter().find_map(|(k, v)| match k {
            Self::Str(s) if s == key => Some(v),
            _ => None,
        })
    }

    /// Converts a pure-JSON subset value (no `Bytes`, `Tuple`, or non-string dict keys) to `serde_json::Value`.
    pub fn to_json_value(&self) -> Result<Value, String> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::Int(n) => Ok(Value::Number(Number::from(*n))),
            Self::Float(f) => Number::from_f64(*f).map(Value::Number).ok_or_else(|| format!("non-finite float {f} cannot convert to JSON")),
            Self::Str(s) => Ok(Value::String(s.clone())),
            Self::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_json_value()?);
                }
                Ok(Value::Array(out))
            }
            Self::Dict(entries) => {
                let mut map = Map::with_capacity(entries.len());
                for (k, v) in entries {
                    let key = k.as_str().ok_or("cannot convert non-string dict key to JSON object")?;
                    map.insert(key.to_owned(), v.to_json_value()?);
                }
                Ok(Value::Object(map))
            }
            Self::Bytes(_) => Err("cannot convert RecordedValue::Bytes directly to plain JSON".into()),
            Self::Tuple(_) => Err("cannot convert RecordedValue::Tuple directly to plain JSON".into()),
        }
    }
}

/// Encodes a [`RecordedValue`] into the tagged JSON representation used by `tests/recordings/`.
pub fn encode(value: &RecordedValue) -> Result<Value, String> {
    match value {
        RecordedValue::Null => Ok(Value::Null),
        RecordedValue::Bool(b) => Ok(Value::Bool(*b)),
        RecordedValue::Int(n) => Ok(Value::Number(Number::from(*n))),
        RecordedValue::Float(f) => Number::from_f64(*f).map(Value::Number).ok_or_else(|| format!("non-finite float {f}")),
        RecordedValue::Str(s) => Ok(Value::String(s.clone())),
        RecordedValue::Bytes(bytes) => {
            let mut map = Map::new();
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    map.insert("$bytes".into(), Value::String(text.to_owned()));
                }
                Err(_) => {
                    map.insert("$b64".into(), Value::String(base64_encode(bytes)));
                }
            }
            Ok(Value::Object(map))
        }
        RecordedValue::Tuple(items) => {
            let mut encoded = Vec::with_capacity(items.len());
            for item in items {
                encoded.push(encode(item)?);
            }
            let mut map = Map::new();
            map.insert("$tuple".into(), Value::Array(encoded));
            Ok(Value::Object(map))
        }
        RecordedValue::List(items) => {
            let mut encoded = Vec::with_capacity(items.len());
            for item in items {
                encoded.push(encode(item)?);
            }
            Ok(Value::Array(encoded))
        }
        RecordedValue::Dict(entries) => {
            let all_string_keys = entries.iter().all(|(k, _)| matches!(k, RecordedValue::Str(_)));
            let collides_with_tag = entries.len() == 1 && matches!(&entries[0].0, RecordedValue::Str(s) if TAGS.contains(&s.as_str()));
            if all_string_keys && !collides_with_tag {
                let mut map = Map::with_capacity(entries.len());
                for (k, v) in entries {
                    if let RecordedValue::Str(key) = k {
                        map.insert(key.clone(), encode(v)?);
                    }
                }
                Ok(Value::Object(map))
            } else {
                let mut pairs = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    pairs.push(Value::Array(vec![encode(k)?, encode(v)?]));
                }
                let mut map = Map::new();
                map.insert("$dict".into(), Value::Array(pairs));
                Ok(Value::Object(map))
            }
        }
    }
}

/// Decodes the tagged JSON representation from `tests/recordings/` back into [`RecordedValue`].
pub fn decode(value: &Value) -> Result<RecordedValue, String> {
    match value {
        Value::Null => Ok(RecordedValue::Null),
        Value::Bool(b) => Ok(RecordedValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(RecordedValue::Int(i))
            } else if let Some(f) = n.as_f64() {
                Ok(RecordedValue::Float(f))
            } else {
                Err(format!("unsupported JSON number {n}"))
            }
        }
        Value::String(s) => Ok(RecordedValue::Str(s.clone())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(decode(item)?);
            }
            Ok(RecordedValue::List(out))
        }
        Value::Object(map) => {
            if map.len() == 1
                && let Some((tag, item)) = map.iter().next()
            {
                match tag.as_str() {
                    "$bytes" => {
                        let text = item.as_str().ok_or("$bytes value must be a string")?;
                        return Ok(RecordedValue::Bytes(text.as_bytes().to_vec()));
                    }
                    "$b64" => {
                        let text = item.as_str().ok_or("$b64 value must be a string")?;
                        return Ok(RecordedValue::Bytes(base64_decode(text)?));
                    }
                    "$tuple" => {
                        let entries = item.as_array().ok_or("$tuple value must be an array")?;
                        let mut out = Vec::with_capacity(entries.len());
                        for entry in entries {
                            out.push(decode(entry)?);
                        }
                        return Ok(RecordedValue::Tuple(out));
                    }
                    "$dict" => {
                        let pairs = item.as_array().ok_or("$dict value must be an array")?;
                        let mut out = Vec::with_capacity(pairs.len());
                        for pair in pairs {
                            let arr = pair.as_array().ok_or("$dict entry must be a 2-element array")?;
                            if arr.len() != 2 {
                                return Err(format!("$dict entry must have 2 elements, got {}", arr.len()));
                            }
                            let key = hashable_key(decode(&arr[0])?);
                            let val = decode(&arr[1])?;
                            out.push((key, val));
                        }
                        return Ok(RecordedValue::Dict(out));
                    }
                    _ => {}
                }
            }
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                out.push((RecordedValue::Str(k.clone()), decode(v)?));
            }
            Ok(RecordedValue::Dict(out))
        }
    }
}

fn hashable_key(value: RecordedValue) -> RecordedValue {
    match value {
        RecordedValue::List(items) => RecordedValue::Tuple(items.into_iter().map(hashable_key).collect()),
        other => other,
    }
}

// ---- Relocation ---------------------------------------------------------------------------------------------------

fn json_escape_times(value: &str, times: usize) -> String {
    let mut text = value.to_owned();
    for _ in 0..times {
        let quoted = serde_json::to_string(&text).expect("JSON string serialization");
        text = quoted[1..quoted.len() - 1].to_owned();
    }
    text
}

fn join_form(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => String::new(),
        (true, false) => b.to_owned(),
        (false, true) => a.to_owned(),
        (false, false) => format!("{a}.{b}"),
    }
}

fn forms(value: &str) -> Vec<(String, String)> {
    let mut base = vec![(String::new(), value.to_owned())];
    if value.contains('\\') {
        base.push(("fwd".to_owned(), value.replace('\\', "/")));
    }
    let mut all = Vec::new();
    for (name, text) in &base {
        for times in 0..=3 {
            let suffix = if times == 0 { String::new() } else { format!("json{times}") };
            all.push((join_form(name, &suffix), json_escape_times(text, times)));
        }
    }
    let lowered: Vec<(String, String)> = all
        .iter()
        .filter_map(|(name, text)| {
            let low = text.to_lowercase();
            (low != *text).then(|| (join_form(name, "lower"), low))
        })
        .collect();
    all.extend(lowered);

    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for (name, text) in all {
        if seen.insert(text.clone()) {
            unique.push((name, text));
        }
    }
    unique
}

/// Values of one test run, stored as `<<NAME>>` or `<<NAME|form>>` and restored on replay.
#[derive(Debug, Default, Clone)]
pub struct Relocation {
    values: BTreeMap<String, String>,
}

impl Relocation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) -> Result<(), String> {
        let name = name.into();
        let valid = !name.is_empty()
            && name.as_bytes()[0].is_ascii_uppercase()
            && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !valid {
            return Err(format!("a relocation name is upper case: {name:?}"));
        }
        self.values.insert(name, value.into());
        Ok(())
    }

    fn pairs(&self) -> Result<Vec<(String, String)>, String> {
        let mut pairs = Vec::new();
        for (name, value) in &self.values {
            if value.chars().count() < 4 {
                return Err(format!("{name}={value:?} is too short to stand for itself in a recording"));
            }
            for (form, text) in forms(value) {
                let token = if form.is_empty() { format!("<<{name}>>") } else { format!("<<{name}|{form}>>") };
                pairs.push((token, text));
            }
        }
        pairs.sort_by(|a, b| b.1.chars().count().cmp(&a.1.chars().count()).then_with(|| a.0.cmp(&b.0)));
        Ok(pairs)
    }

    pub fn tokenize(&self, text: &str) -> Result<String, String> {
        let mut out = text.to_owned();
        for (token, value) in self.pairs()? {
            out = out.replace(&value, &token);
        }
        Ok(out)
    }

    pub fn restore(&self, text: &str) -> Result<String, String> {
        let known: BTreeMap<String, String> = self.pairs()?.into_iter().collect();
        let token_re = Regex::new(r"<<[A-Z][A-Z0-9_]*(?:\|[a-z0-9.]+)?>>").expect("valid token regex");
        let mut missing: Option<String> = None;
        let replaced = token_re.replace_all(text, |caps: &Captures<'_>| {
            let token = &caps[0];
            match known.get(token) {
                Some(value) => value.clone(),
                None => {
                    if missing.is_none() {
                        missing = Some(token.to_owned());
                    }
                    token.to_owned()
                }
            }
        });
        if let Some(token) = missing {
            return Err(format!("the recording names {token}, which this run does not relocate"));
        }
        Ok(replaced.into_owned())
    }
}

/// Environment and system-image values automatically relocated by [`Recording`].
pub fn environment_values() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for name in ENVIRONMENT_VARS {
        if let Ok(value) = std::env::var(name)
            && value.chars().count() >= 4
        {
            out.insert(name.to_owned(), normalize_path_str(&value));
        }
    }
    if let Ok(java_home) = std::env::var("JAVA_HOME")
        && let Some(version) = jdk_version(Path::new(&java_home))
        && version.chars().count() >= 4
    {
        out.insert("JDK_VERSION".to_owned(), version);
    }
    out.extend(system_image_values());
    out
}

fn normalize_path_str(raw: &str) -> String {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() { raw.to_owned() } else { trimmed.to_owned() }
}

/// Reads `JAVA_VERSION="..."` from `<java_home>/release`.
pub fn jdk_version(home: &Path) -> Option<String> {
    let text = std::fs::read_to_string(home.join("release")).ok()?;
    let regex = Regex::new(r#"(?m)^JAVA_VERSION="([^"]+)""#).ok()?;
    Some(regex.captures(&text)?[1].to_owned())
}

/// SHA-256, PE `TimeDateStamp`, and (on Windows) `VS_FIXEDFILEINFO` file version of `kernel32.dll`.
pub fn system_image_values() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let system32 = Path::new(&system_root).join("System32");
    for name in SYSTEM_IMAGES {
        let path = system32.join(name);
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        let stem: String = name.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        out.insert(format!("{stem}_SHA256"), sha256_hex(&data));
        if let Some(tds) = pe_time_date_stamp(&data) {
            out.insert(format!("{stem}_TDS"), format!("0x{tds:08x}"));
        }
        if let Some(version) = file_version(&path) {
            out.insert(format!("{stem}_VERSION"), version);
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().fold(String::with_capacity(64), |mut acc, byte| {
        let _ = write!(acc, "{byte:02x}");
        acc
    })
}

fn pe_time_date_stamp(data: &[u8]) -> Option<u32> {
    let header_bytes: [u8; 4] = data.get(0x3C..0x40)?.try_into().ok()?;
    let header = u32::from_le_bytes(header_bytes) as usize;
    let tds_bytes: [u8; 4] = data.get(header + 8..header + 12)?.try_into().ok()?;
    Some(u32::from_le_bytes(tds_bytes))
}

#[cfg(windows)]
fn file_version(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    let ok = unsafe { GetFileVersionInfoW(wide_path.as_ptr(), 0, size, block.as_mut_ptr().cast()) };
    if ok == 0 {
        return None;
    }
    let sub_block: [u16; 2] = [b'\\' as u16, 0];
    let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len = 0u32;
    let queried = unsafe { VerQueryValueW(block.as_ptr().cast(), sub_block.as_ptr(), &mut ptr, &mut len) };
    if queried == 0 || ptr.is_null() || len < 52 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 52) };
    let ms = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let ls = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
    Some(format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF))
}

#[cfg(not(windows))]
fn file_version(_path: &Path) -> Option<String> {
    None
}

fn walk_json<F>(value: &Value, change: &F) -> Result<Value, String>
where
    F: Fn(&str) -> Result<String, String>,
{
    match value {
        Value::String(s) => Ok(Value::String(change(s)?)),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(walk_json(item, change)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if map.len() == 1 && map.contains_key("$b64") {
                return Ok(Value::Object(map.clone()));
            }
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(change(k)?, walk_json(v, change)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Migrates the recorded `hydra.RELEASE` pin in `text` to the workspace's current pin,
/// preserving the two non-pin mentions of the recorded release.
pub fn release_migrated(text: &str) -> String {
    // The machine that recorded Python also spoke Portuguese. Windows error text is environmental,
    // like a path or JDK build: move the two frozen phrases present in the recordings to the English
    // words current runners and the native implementation produce. This applies always, pins or not.
    let mut out = match constant("hydra.RELEASE") {
        Ok(RecordedValue::Str(recorded)) => release_migrated_between(text, &recorded, &pins().release),
        _ => text.to_owned(),
    };
    for notfound in ["não", "n\\u00e3o"] {
        out = out.replace(
            &format!("O sistema {notfound} conseguiu localizar o ficheiro especificado"),
            "The system cannot find the file specified",
        );
        out = out.replace(
            &format!("O sistema {notfound} conseguiu localizar o caminho especificado"),
            "The system cannot find the path specified",
        );
    }
    out
}

pub fn release_migrated_between(text: &str, recorded: &str, current: &str) -> String {
    if recorded == current {
        return text.to_owned();
    }
    let mut out = text.replace(recorded, current);
    out = out.replace(&format!("it needs {current} or later"), &format!("it needs {recorded} or later"));
    out = out.replace(
        &format!("hydra-trace library of engine v{current}, in-process"),
        &format!("hydra-trace library of engine v{recorded}, in-process"),
    );
    out
}

/// The reference answers of one test, loaded lazily from `tests/recordings/<module>/<case>.json`.
pub struct Recording {
    path: PathBuf,
    relocation: Relocation,
    loaded: Option<Map<String, Value>>,
}

impl Recording {
    pub fn new(module: &str, case: &str) -> Result<Self, String> {
        let safe_case: String =
            case.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' }).collect();
        let path = recordings_dir().join(module).join(format!("{safe_case}.json"));
        let mut relocation = Relocation::new();
        relocation.insert("REPO", repository().to_string_lossy().into_owned())?;
        for (k, v) in environment_values() {
            relocation.insert(k, v)?;
        }
        Ok(Self { path, relocation, loaded: None })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn relocate(&mut self, name: impl Into<String>, value: impl Into<String>) -> Result<(), String> {
        self.relocation.insert(name, value)
    }

    /// Returns the decoded recorded reference answer for `key`.
    pub fn reference(&mut self, key: &str, verbatim: bool) -> Result<RecordedValue, String> {
        let tokenized_key = self.relocation.tokenize(key)?;
        self.ensure_loaded()?;
        let entries = self.loaded.as_ref().expect("loaded");
        let entry = entries.get(&tokenized_key).ok_or_else(|| format!("{} holds no answer for {tokenized_key:?}", self.path.display()))?;
        let walked =
            if verbatim { entry.clone() } else { walk_json(entry, &|text| Ok(release_migrated(&self.relocation.restore(text)?)))? };
        decode(&walked)
    }

    /// Writes the recorded file tree under `key` into `folder`.
    pub fn tree(&mut self, key: &str, folder: &Path, verbatim: bool) -> Result<(), String> {
        let value = self.reference(key, verbatim)?;
        let entries = value.as_dict().ok_or_else(|| format!("recording tree {key:?} is not a dict"))?;
        for (name, content) in entries {
            let rel = name.as_str().ok_or("tree filename must be a string")?;
            let bytes = content.as_bytes().ok_or_else(|| format!("tree file {rel:?} must be bytes"))?;
            let dest = folder.join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            std::fs::write(&dest, bytes).map_err(|error| format!("cannot write {}: {error}", dest.display()))?;
        }
        Ok(())
    }

    fn ensure_loaded(&mut self) -> Result<(), String> {
        if self.loaded.is_some() {
            return Ok(());
        }
        if !self.path.is_file() {
            return Err(format!("no recording {} (recorded at b8dd152, see tests/recordings.py)", self.path.display()));
        }
        let text = std::fs::read_to_string(&self.path).map_err(|error| format!("cannot read {}: {error}", self.path.display()))?;
        let doc: Value = serde_json::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", self.path.display()))?;
        let entries = doc
            .get("entries")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{}: missing entries object", self.path.display()))?
            .clone();
        self.loaded = Some(entries);
        Ok(())
    }
}

// ---- Minimal RFC 4648 Base64 codec --------------------------------------------------------------------------------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else if pad > 0 {
                return Err("unexpected character after base64 padding".into());
            } else {
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(format!("invalid base64 byte 0x{b:02x}")),
                };
            }
        }
        if pad > 2 {
            return Err("invalid base64 padding".into());
        }
        let triple = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6) | (vals[3] as u32);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad == 0 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workdir::workdir;

    #[test]
    fn codec_round_trips_bytes_b64_tuple_and_dict() {
        let original = RecordedValue::Dict(vec![
            (RecordedValue::Str("utf8".into()), RecordedValue::Bytes(b"hello".to_vec())),
            (RecordedValue::Str("raw".into()), RecordedValue::Bytes(vec![0xFF, 0x00, 0xFE, 0x80])),
            (RecordedValue::Str("pair".into()), RecordedValue::Tuple(vec![RecordedValue::Int(3), RecordedValue::Bool(true)])),
            (
                RecordedValue::Str("tag_collision".into()),
                RecordedValue::Dict(vec![(RecordedValue::Str("$bytes".into()), RecordedValue::Str("literal".into()))]),
            ),
            (
                RecordedValue::Str("non_str_keys".into()),
                RecordedValue::Dict(vec![(
                    RecordedValue::Tuple(vec![RecordedValue::Int(1), RecordedValue::Str("a".into())]),
                    RecordedValue::Null,
                )]),
            ),
        ]);
        let encoded = encode(&original).expect("encode");
        assert!(encoded["utf8"].get("$bytes").is_some());
        assert!(encoded["raw"].get("$b64").is_some());
        assert!(encoded["pair"].get("$tuple").is_some());
        assert!(encoded["tag_collision"].get("$dict").is_some());
        assert!(encoded["non_str_keys"].get("$dict").is_some());
        let decoded = decode(&encoded).expect("decode");
        assert_eq!(decoded, original);
    }

    #[test]
    fn relocation_handles_windows_paths_json_escapes_and_lowercase() {
        let mut rel = Relocation::new();
        rel.insert("ROOT", r"C:\Temp\WorkDir").expect("insert");

        let raw = r#"path=C:\Temp\WorkDir fwd=C:/Temp/WorkDir json1=C:\\Temp\\WorkDir lower=c:\temp\workdir"#;
        let tokenized = rel.tokenize(raw).expect("tokenize");
        assert_eq!(tokenized, "path=<<ROOT>> fwd=<<ROOT|fwd>> json1=<<ROOT|json1>> lower=<<ROOT|lower>>");
        assert_eq!(rel.restore(&tokenized).expect("restore"), raw);

        // Unknown token errors
        assert!(rel.restore("<<MISSING>>").is_err());

        // Short value errors
        let mut short = Relocation::new();
        short.insert("BAD", "abc").expect("insert");
        assert!(short.tokenize("abc").is_err());
    }

    #[test]
    fn release_migration_preserves_non_pin_mentions() {
        let sample = "engine=12.3-hydra.6; it needs 12.3-hydra.6 or later; hydra-trace library of engine v12.3-hydra.6, in-process";
        let migrated = release_migrated_between(sample, "12.3-hydra.6", "12.3-hydra.7");
        assert_eq!(
            migrated,
            "engine=12.3-hydra.7; it needs 12.3-hydra.6 or later; hydra-trace library of engine v12.3-hydra.6, in-process"
        );
    }

    #[test]
    fn constants_json_decodes_recorded_release_and_tuple() {
        let release = constant("hydra.RELEASE").expect("hydra.RELEASE");
        assert!(matches!(release, RecordedValue::Str(s) if s.starts_with("12.3-hydra.")));
        let triple = constant("hydra.RELEASE, PROTOCOL, CLIENT_VERSION").expect("triple");
        let items = triple.as_tuple().expect("tuple");
        assert_eq!(items.len(), 3);
        assert_eq!(items[1].as_i64(), Some(3));
    }

    #[test]
    fn every_committed_recording_file_decodes_cleanly() {
        let root = recordings_dir();
        let mut count = 0usize;
        for dir_entry in std::fs::read_dir(&root).expect("read recordings dir") {
            let path = dir_entry.expect("entry").path();
            if !path.is_dir() {
                continue;
            }
            for file_entry in std::fs::read_dir(&path).expect("read module dir") {
                let file = file_entry.expect("file").path();
                if file.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let text = std::fs::read_to_string(&file).expect("read recording");
                let doc: Value = serde_json::from_str(&text).expect("parse recording");
                assert_eq!(doc.get("format").and_then(Value::as_u64), Some(FORMAT), "{}", file.display());
                let entries = doc.get("entries").and_then(Value::as_object).expect("entries");
                for (key, value) in entries {
                    decode(value).unwrap_or_else(|err| panic!("{}[{key}]: {err}", file.display()));
                }
                count += 1;
            }
        }
        assert!(count >= 50, "expected >= 50 committed recording files, saw {count}");
    }

    #[test]
    fn recording_replays_real_bundle_refusal_case() {
        let mut rec = Recording::new("test_bundles_native", "BundleKinds.test_the_bundle_kinds_are_refused_as_python_refused_them")
            .expect("recording");
        let dir = workdir("rec").expect("workdir");
        rec.relocate("ROOT", dir.path().to_string_lossy().into_owned()).expect("relocate");
        let answer = rec.reference(r#"{"kind": "export_bundle", "source": "cited test evidence"}"#, false).expect("export_bundle");
        assert!(answer.as_str().is_some_and(|s| s.starts_with("ValueError: unknown type_edit kind")));
    }
}
