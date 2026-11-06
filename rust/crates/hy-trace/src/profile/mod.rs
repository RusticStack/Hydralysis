//! The trace profile SDK, ported from `hydralysis.profiles`: a TOML loader and validator, build-bound hook verification,
//! the probe specs of the verified hooks, and query modules.
//!
//! A profile is refused as a whole with every problem listed, never half-loaded. The content hash of the manifest and of
//! every file it names (query modules) is computed here and recorded in the trace session, so a session says exactly which
//! profile it ran under.

mod probes;
mod queries;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod validate;
mod verify;

pub use probes::{host_fault_policy, probe_specs};
pub use queries::{MAX_INPUT_BYTES, MAX_OUTPUT_BYTES, QueryModuleError, TIMEOUT_S, compile_query, run_module};
pub use validate::{CORE_KINDS, MAX_HOOKS, MAX_KINDS, MAX_PROLOGUE};
pub use verify::{HookRefused, REASONS, require, verify_profile, verify_profile_at};

use crate::pyvalue::{dumps_canonical, os_error_text};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The size a manifest may have.
const MAX_MANIFEST_BYTES: usize = 512 * 1024;

/// `baseline_fixtures.toml`, the fixtures-only profile that ships with Hydralysis.
const BASELINE: &[u8] = include_bytes!("../../../../../native/hydralysis-mcp/resources/profiles/baseline_fixtures.toml");

/// A profile that cannot be loaded; `errors` lists every reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.message())]
pub struct ProfileError {
    pub errors: Vec<String>,
    /// `profile_invalid`, or `profile_unreadable` when there is no manifest to validate.
    pub code: String,
}

impl ProfileError {
    fn invalid(errors: Vec<String>) -> Self {
        Self { errors, code: "profile_invalid".to_owned() }
    }

    fn unreadable(error: String) -> Self {
        Self { errors: vec![error], code: "profile_unreadable".to_owned() }
    }

    /// Python's `str(error)`: at most six reasons.
    pub fn message(&self) -> String {
        let shown: Vec<&str> = self.errors.iter().take(6).map(String::as_str).collect();
        let more = if self.errors.len() > 6 { "; ..." } else { "" };
        format!("profile refused: {}{more}", shown.join("; "))
    }

    /// `{error, message, errors}`.
    pub fn payload(&self) -> Value {
        json!({"error": self.code, "message": self.message(), "errors": self.errors})
    }
}

/// A validated profile: `data` is the normalised manifest, `files` the SHA-256 of every file it depends on.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    /// The normalised manifest, keys in the Python's insertion order.
    pub data: Value,
    pub files: BTreeMap<String, String>,
    /// Where sibling query modules live; `None` refuses them.
    pub directory: Option<PathBuf>,
    pub id: String,
    pub sha256: String,
}

impl Profile {
    fn new(data: Value, files: BTreeMap<String, String>, directory: Option<PathBuf>) -> Self {
        let id = data["profile"]["id"].as_str().unwrap_or_default().to_owned();
        let canonical = dumps_canonical(&json!({"manifest": data, "files": files}));
        let sha256 = hex_sha256(canonical.as_bytes());
        Self { data, files, directory, id, sha256 }
    }

    /// The hook HOOK_ID.
    pub fn hook(&self, hook_id: &str) -> Option<&Value> {
        self.rows("hooks").iter().find(|hook| hook["id"] == hook_id)
    }

    /// The names of the event kinds the profile declares.
    pub fn kind_names(&self) -> Vec<String> {
        self.rows("event_kinds").iter().filter_map(|kind| kind["name"].as_str().map(str::to_owned)).collect()
    }

    /// The image hashes the profile is bound to.
    pub fn builds(&self) -> Vec<String> {
        let builds = self.data["target"]["builds"].as_array().map_or(&[][..], Vec::as_slice);
        builds.iter().filter_map(|build| build["image_sha256"].as_str().map(str::to_owned)).collect()
    }

    /// What a trace session records about its profile (TRACE-1 section 6).
    pub fn session_record(&self) -> Value {
        json!({"id": self.id, "sha256": self.sha256, "files": self.files, "fixtures_only": self.data["target"]["fixtures_only"],
               "builds": self.builds(), "host": self.data["host"]})
    }

    fn rows(&self, key: &str) -> &[Value] {
        self.data[key].as_array().map_or(&[], Vec::as_slice)
    }
}

pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 15), 16).unwrap_or('0'));
    }
    text
}

/// A TOML document as JSON, table order kept. A date or time becomes its RFC 3339 text; `nan` and `inf` have no JSON form
/// and refuse the manifest (see `PORTING.md`).
fn toml_to_json(value: toml::Value) -> Result<Value, String> {
    Ok(match value {
        toml::Value::String(text) => Value::String(text),
        toml::Value::Integer(number) => json!(number),
        toml::Value::Float(number) => {
            serde_json::Number::from_f64(number).map(Value::Number).ok_or_else(|| format!("{number} has no JSON form"))?
        }
        toml::Value::Boolean(flag) => Value::Bool(flag),
        toml::Value::Datetime(when) => Value::String(when.to_string()),
        toml::Value::Array(items) => Value::Array(items.into_iter().map(toml_to_json).collect::<Result<_, _>>()?),
        toml::Value::Table(table) => Value::Object(table_to_json(table)?),
    })
}

fn table_to_json(table: toml::Table) -> Result<Map<String, Value>, String> {
    table.into_iter().map(|(key, item)| Ok((key, toml_to_json(item)?))).collect()
}

/// Parse and validate a manifest. DIRECTORY is where its sibling query modules live (none: modules are refused).
///
/// # Errors
/// [`ProfileError`] with every reason; `profile_unreadable` for bytes that are not TOML.
pub fn load_text(raw: &[u8], directory: Option<&Path>, manifest_name: &str) -> Result<Profile, ProfileError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(ProfileError::invalid(vec!["the manifest is larger than 512 KiB".to_owned()]));
    }
    let unreadable = |reason: String| ProfileError::unreadable(format!("not valid TOML: {reason}"));
    let text = std::str::from_utf8(raw).map_err(|_| unreadable(hy_core::pyjson::utf8_error(raw).unwrap_or_default()))?;
    if text.starts_with('\u{feff}') {
        return Err(unreadable("Invalid statement (at line 1, column 1)".to_owned()));
    }
    let table = text.parse::<toml::Table>().map_err(|error| unreadable(error.to_string()))?;
    let data = table_to_json(table).map_err(unreadable)?;
    let mut files = BTreeMap::from([(manifest_name.to_owned(), hex_sha256(raw))]);
    let mut errors = Vec::new();
    let normalised = validate::validate(&data, directory, &mut files, &mut errors);
    if !errors.is_empty() {
        return Err(ProfileError::invalid(errors));
    }
    Ok(Profile::new(normalised, files, directory.map(Path::to_path_buf)))
}

/// Read and validate the manifest at PATH; its query modules are siblings.
///
/// # Errors
/// [`ProfileError`]: `profile_unreadable` when the file cannot be read.
pub fn load_file(path: &Path) -> Result<Profile, ProfileError> {
    let raw = std::fs::read(path)
        .map_err(|error| ProfileError::unreadable(format!("cannot read {}: {}", path.display(), os_error_text(&error, path))))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    load_text(&raw, Some(directory), &name)
}

/// The fixtures-only baseline profile that ships with Hydralysis. It names no query module, so it has no directory.
///
/// # Errors
/// Never for the shipped manifest; the `Result` is `load_text`'s.
pub fn load_baseline() -> Result<Profile, ProfileError> {
    load_text(BASELINE, None, "baseline_fixtures.toml")
}

/// `Path.resolve()`, for a path that may not exist: `..` removed, the part that exists canonicalised, the rest appended, and
/// no `\\?\` prefix, so that the text is what Python shows.
pub(crate) fn resolve(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(found) = existing.canonicalize() {
            let mut out = strip_verbatim(&found);
            out.extend(rest.iter().rev());
            return out;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => return absolute,
        }
    }
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}
