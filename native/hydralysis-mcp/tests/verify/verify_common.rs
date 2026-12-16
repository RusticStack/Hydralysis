//! `tests/fixtures/verify_fixtures.py` ported: the verification checks against the prepared
//! fixtures. Ground truth is the linker map, the C sources and the PE headers parsed here, never an
//! answer of the tool under test. Compile-only verified, exactly as dormant as the python original
//! (HYDRALYSIS_FIXTURES + prepared targets; nothing in CI sets them).
#![allow(dead_code)]
#![allow(
    unused_assignments,
    unused_variables,
    unused_mut,
    unused_imports,
    dead_code,
    clippy::all
)]
#[path = "exe_client.rs"]
mod exe_client;
pub use exe_client::*;

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const UNKNOWN_ACTION: &str = "unknown saved-analysis query action";
pub const ARCHES: [&str; 2] = ["x64", "x86"];

pub fn refusal_text(what: &str) -> &'static str {
    match what {
        "unknown name" => "no address map entry for name:not_in_any_map",
        "other build" => "address map build SHA-256 mismatch",
        _ => "",
    }
}

pub fn client() -> Client {
    Client::new(None)
}

pub fn target(arch: &str, exe: &str, manifest: &Value) -> String {
    target_name(&format!("{arch}/{exe}"), &manifest[format!("{arch}/{exe}")])
}

pub fn last_load(client: &Client, name: &str, address: &str) -> String {
    let operations = client
        .query(name, "pcode", address, json!({"nodes": 200}))
        .unwrap_or(json!({}))["operations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let loads: Vec<&Value> = operations
        .iter()
        .filter(|op| op["opcode"] == json!("LOAD"))
        .collect();
    loads
        .last()
        .map(|op| op["id"].as_str().unwrap_or_default().to_string())
        .unwrap_or_default()
}

/// A fixture process under a Hydralysis runtime session; stopped through its stop file.
pub struct Running {
    pub build: Value,
    pub stop_file: PathBuf,
    pub detached: bool,
    pub session: String,
    pub owner: Value,
    pub delta: i64,
    pub client: Client,
}

impl Running {
    pub fn new(
        client: Client,
        arch: &str,
        exe: &str,
        extra_argv: &[String],
        manifest: &Value,
    ) -> Self {
        let build = manifest[format!("{arch}/{exe}")].clone();
        let stop_file =
            Path::new(build["path"].as_str().unwrap_or_default()).with_extension("stop");
        let _ = std::fs::remove_file(&stop_file);
        let mut argv = vec![stop_file.to_string_lossy().into_owned()];
        argv.extend(extra_argv.iter().cloned());
        let started = client
            .runtime(
                "spawn",
                json!({"exe": build["path"], "sha256": build["sha256"], "argv": argv, "cwd": Path::new(build["path"].as_str().unwrap_or_default()).parent().unwrap().to_string_lossy()}),
            )
            .unwrap_or(json!({}));
        let session = started["session"].as_str().unwrap_or_default().to_string();
        let owner = started["owner"].clone();
        let _ = client.runtime("resume", json!({"session": session, "owner": owner}));
        let modules = client
            .runtime("modules", json!({"session": session, "limit": 50}))
            .unwrap_or(json!({}));
        let exe_name = Path::new(build["path"].as_str().unwrap_or_default())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_lowercase();
        let main = modules["modules"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .find(|m| m["name"].as_str().unwrap_or_default().to_lowercase() == exe_name)
            .unwrap_or(json!({}));
        let delta = int16(main["base"].as_str().unwrap_or_default()) as i64
            - int16(build["image_base"].as_str().unwrap_or_default()) as i64;
        Self {
            build,
            stop_file,
            detached: false,
            session,
            owner,
            delta,
            client,
        }
    }

    /// A global's address in the running process (the map's VA moved by the load base).
    pub fn live(&self, name: &str) -> u64 {
        (int16(self.build["globals"][name].as_str().unwrap_or_default()) as i64 + self.delta) as u64
    }

    pub fn call(&self, action: &str, mut options: Value) -> Result<Value, RusticError> {
        if let Value::Object(map) = &mut options {
            map.insert("session".to_string(), json!(self.session));
            map.insert("owner".to_string(), self.owner.clone());
        }
        self.client.runtime(action, options)
    }

    pub fn detach(&mut self) -> Value {
        let result = self
            .client
            .runtime(
                "detach",
                json!({"session": self.session, "owner": self.owner}),
            )
            .unwrap_or(json!({}));
        self.detached = true;
        result
    }

    pub fn close(mut self) {
        if !self.detached {
            let _ = self.client.runtime(
                "detach",
                json!({"session": self.session, "owner": self.owner}),
            );
        }
        let _ = std::fs::write(&self.stop_file, "stop");
    }
}

// ---- the ground-truth tables ---------------------------------------------------------------------

pub const EXES: [&str; 4] = [
    "flow_fixture.exe",
    "vcall_fixture.exe",
    "diff1.exe",
    "diff2.exe",
];

/// Functions the saved analysis does not list (fx_detour is only ever reached through a stored pointer).
pub fn unlisted(exe: &str) -> &'static [&'static str] {
    match exe {
        "flow_fixture.exe" => &["fx_detour"],
        _ => &[],
    }
}

/// Direct calls made by the fixtures' own functions, from the C sources (caller -> callees).
pub fn edges(exe: &str) -> Vec<(&'static str, &'static [&'static str])> {
    match exe {
        "flow_fixture.exe" => vec![
            ("fx_flow", &["fx_relay", "fx_read"][..]),
            ("fx_relay", &["fx_store"][..]),
        ],
        "vcall_fixture.exe" => vec![
            ("fx_sides_global", &["Square::sides"][..]),
            ("fx_sides_made", &["fx_make_shape"][..]),
        ],
        "diff1.exe" => vec![],
        "diff2.exe" => vec![
            ("df_added", &["df_banner", "df_mix", "df_walk"][..]),
            ("df_banner", &["df_limit"][..]),
        ],
        _ => vec![],
    }
}

/// String literals of diff_fixture.c per build.
pub fn literals(exe: &str) -> &'static [&'static str] {
    match exe {
        "diff1.exe" => &[
            "alpha",
            "beta",
            "gamma",
            "delta",
            "value=%d units",
            "diff fixture build one",
        ],
        "diff2.exe" => &[
            "alpha",
            "beta",
            "gamma",
            "delta",
            "value=%d units",
            "diff fixture build two",
        ],
        _ => &[],
    }
}

/// What flow_fixture.c calls in kernel32 (a subset of the map's import table).
pub fn some_imports(exe: &str) -> &'static [&'static str] {
    match exe {
        "flow_fixture.exe" => &[
            "Sleep",
            "GetFileAttributesA",
            "VirtualProtect",
            "FlushInstructionCache",
            "GetCurrentProcess",
        ],
        _ => &[],
    }
}

pub const IDENTICAL: [&str; 8] = [
    "df_parse",
    "df_checksum",
    "df_format",
    "df_scale",
    "df_lookup",
    "df_walk",
    "df_render",
    "df_mix",
];
pub const CHANGED: [&str; 2] = ["df_limit", "df_banner"];

// ---- PE ground truth, parsed straight from the file (no Hydralysis code) -------------------------

pub fn sections(path: &str) -> Vec<Value> {
    let data = std::fs::read(path).unwrap_or_default();
    if data.len() < 0x40 {
        return Vec::new();
    }
    let pe = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let first = pe + 24 + optional;
    let mut rows = Vec::new();
    for index in 0..count {
        let at = first + 40 * index;
        if at + 40 > data.len() {
            break;
        }
        let raw = &data[at..at + 40];
        let name = String::from_utf8_lossy(&raw[..8])
            .trim_end_matches('\0')
            .to_string();
        let vsize = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let rva = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let rawsize = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let rawptr = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        rows.push(json!({"name": name, "rva": rva, "vsize": vsize, "raw_size": rawsize, "raw_ptr": rawptr}));
    }
    rows
}

/// Bytes of the file at an RVA: the section's file bytes, zero filled past its raw data.
pub fn file_bytes(path: &str, rva: u64, size: usize) -> Vec<u8> {
    let data = std::fs::read(path).unwrap_or_default();
    for section in sections(path) {
        let s_rva = section["rva"].as_u64().unwrap_or(0);
        let span = section["vsize"]
            .as_u64()
            .unwrap_or(0)
            .max(section["raw_size"].as_u64().unwrap_or(0));
        if s_rva <= rva && rva < s_rva + span {
            let start = (rva - s_rva) as usize;
            let raw_ptr = section["raw_ptr"].as_u64().unwrap_or(0) as usize;
            let raw_size = section["raw_size"].as_u64().unwrap_or(0) as usize;
            let raw: Vec<u8> = data[raw_ptr..raw_ptr + raw_size]
                .iter()
                .skip(start)
                .take(size)
                .cloned()
                .collect();
            let mut out = raw.clone();
            out.resize(size, 0);
            return out;
        }
    }
    panic!("rva {rva:#x} is outside every section")
}

/// (module, name, IAT rva) of every import, from the linker map's __imp_ rows.
pub fn map_imports(build: &Value) -> Vec<(String, String, u64)> {
    let base = int16(build["image_base"].as_str().unwrap_or_default());
    let map = Path::new(build["path"].as_str().unwrap_or_default()).with_extension("map");
    let text = std::fs::read_to_string(map).unwrap_or_default();
    let pattern = regex::Regex::new(
        r"(?i)^\s*\d{4}:[0-9a-f]{8}\s+__imp_(\S+)\s+([0-9a-f]{8,16})\s+(\S+):(\S+)$",
    )
    .unwrap();
    let strip = regex::Regex::new(r"@\d+$").unwrap();
    let mut found = Vec::new();
    for line in text.lines() {
        if let Some(found_match) = pattern.captures(line) {
            let mut name = found_match[1].to_string();
            if name.starts_with('_') && base < 0x100000000 {
                name = name[1..].to_string();
            }
            name = strip.replace(&name, "").to_string();
            found.push((
                found_match[4].to_lowercase(),
                name,
                u64::from_str_radix(&found_match[2], 16).unwrap_or(0) - base,
            ));
        }
    }
    found
}

pub fn tool_rows(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter(|line| line.starts_with("rva:"))
        .map(|line| line.split_whitespace().map(String::from).collect())
        .collect()
}

pub fn print_check(label: &str, ok: bool, detail: &str, failures: &mut Vec<String>) {
    println!("{} {}: {}", if ok { "PASS" } else { "FAIL" }, label, detail);
    if !ok {
        failures.push(label.to_string());
    }
}

pub fn body(function: &Value) -> (u64, u64) {
    let text = function["body"][0]
        .as_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let mut parts = text.split(',');
    (
        int16(parts.next().unwrap_or_default()),
        int16(parts.next().unwrap_or_default()),
    )
}

/// Map function VAs; identical-code folding gives one address several names.
pub fn unique(functions: &Value) -> std::collections::BTreeMap<u64, Vec<String>> {
    let mut by_address: std::collections::BTreeMap<u64, Vec<String>> =
        std::collections::BTreeMap::new();
    if let Value::Object(map) = functions {
        for (function, address) in map {
            by_address
                .entry(int16(address.as_str().unwrap_or_default()))
                .or_default()
                .push(function.clone());
        }
    }
    by_address
}

/// Every function of the saved analysis, by cursor pages.
pub fn pages(client: &Client, name: &str, size: usize) -> Vec<Value> {
    let mut found = Vec::new();
    let mut cursor = String::new();
    loop {
        let mut options = json!({"limit": size});
        if !cursor.is_empty() {
            options["cursor"] = json!(cursor);
        }
        let page = client
            .query(name, "functions", "", options)
            .unwrap_or(json!({}));
        found.extend(page["functions"].as_array().cloned().unwrap_or_default());
        if !page["truncated"].as_bool().unwrap_or(false) {
            return found;
        }
        cursor = page["next_cursor"].as_str().unwrap_or_default().to_string();
    }
}
