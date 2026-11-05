//! Verify a profile's hooks against the exact builds it is bound to. A hook is *verified* only when its image is a listed
//! build of the right bitness, its locator resolves to one site, and the bytes there equal the profile's exact prologue.
//! Otherwise it is *refused*, never guessed.

use super::Profile;
use crate::pyvalue::truthy;
use fancy_regex::Regex;
use hy_pe::Image;
use hy_query::prologue::{Expect, find_pattern, format_bytes, matches, parse_expect};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Every `reason` a refusal can carry.
pub const REASONS: [&str; 8] = [
    "module-unknown",
    "build-not-listed",
    "bitness-mismatch",
    "symbol-not-found",
    "signature-not-found",
    "signature-ambiguous",
    "outside-image",
    "prologue-mismatch",
];

/// A required hook did not verify; the session or capability it belongs to is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.message())]
pub struct HookRefused {
    pub refusals: Vec<Value>,
}

impl HookRefused {
    /// The stable error code.
    pub const CODE: &'static str = "required_hook_refused";

    /// Python's `str(error)`.
    pub fn message(&self) -> String {
        let named: Vec<String> = self
            .refusals
            .iter()
            .map(|refusal| format!("{} ({})", refusal["hook"].as_str().unwrap_or_default(), refusal["reason"].as_str().unwrap_or_default()))
            .collect();
        format!("required hook(s) refused: {}", named.join(", "))
    }

    /// `{error, message, refusals}`.
    pub fn payload(&self) -> Value {
        json!({"error": Self::CODE, "message": self.message(), "refusals": self.refusals})
    }
}

static MAP_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16})\s+(f\s)?").expect("the pattern is a constant")
});

/// The RVA of SYMBOL in the linker map (`<image stem>.map`) beside the image. Only a fixtures-only profile may use this: the
/// fixtures are built without a PDB and their map is the ground truth for their internal functions.
fn map_rva(path: Option<&Path>, base: u64, symbol: &str) -> Option<i64> {
    let bytes = std::fs::read(path?.with_extension("map")).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let Ok(Some(found)) = MAP_LINE.captures(line) else {
            continue;
        };
        let (Some(name), Some(value), Some(_)) = (found.get(1), found.get(2), found.get(3)) else {
            continue;
        };
        if name.as_str().trim_start_matches('_') == symbol {
            let address = i128::from(u64::from_str_radix(value.as_str(), 16).ok()?);
            return Some(i64::try_from(address - i128::from(base)).unwrap_or(i64::MAX));
        }
    }
    None
}

fn export_rva(image: &Image, path: Option<&Path>, symbol: &str, fixtures_only: bool) -> Option<i64> {
    if let Some(export) = image.exports().iter().find(|export| export.name.as_deref() == Some(symbol)) {
        return Some(i64::from(export.address));
    }
    if fixtures_only { map_rva(path, image.base, symbol) } else { None }
}

fn signature_hits(image: &Image, signature: &str) -> Vec<i64> {
    let Ok(pattern) = parse_expect(signature) else {
        return Vec::new();
    };
    let mut hits: Vec<i64> = Vec::new();
    for section in image.executable_sections() {
        let raw = image.section_data(section);
        let found = find_pattern(raw, &pattern, 3 - hits.len()).unwrap_or_default();
        hits.extend(found.into_iter().map(|offset| i64::from(section.virtual_address) + offset as i64));
        if hits.len() > 1 {
            break;
        }
    }
    hits
}

/// `(rva, reason, detail)`: the reason is empty when the hook verified.
fn check_hook(
    hook: &Value,
    image: &Image,
    path: Option<&Path>,
    build_ok: bool,
    fixtures_only: bool,
) -> (Option<i64>, &'static str, Map<String, Value>) {
    let no_detail = Map::new;
    if hook.get("rva").is_some() && !build_ok {
        return (None, "build-not-listed", no_detail());
    }
    let rva = if let Some(symbol) = hook.get("symbol").and_then(Value::as_str) {
        match export_rva(image, path, symbol, fixtures_only) {
            Some(rva) => rva,
            None => return (None, "symbol-not-found", no_detail()),
        }
    } else if let Some(signature) = hook.get("signature").and_then(Value::as_str) {
        let hits = signature_hits(image, signature);
        match hits[..] {
            [] => return (None, "signature-not-found", no_detail()),
            [one] => one,
            _ => {
                let mut detail = no_detail();
                let shown: Vec<String> = hits.iter().map(|hit| format!("rva:{hit:#x}")).collect();
                detail.insert("hits".to_owned(), json!(shown));
                return (None, "signature-ambiguous", detail);
            }
        }
    } else {
        hook["rva"].as_i64().unwrap_or(-1)
    };
    let site = rva + hook["prologue_offset"].as_i64().unwrap_or(0);
    let prologues = hook["prologue"].as_array().map_or(&[][..], Vec::as_slice);
    let patterns: Vec<Expect> = prologues.iter().filter_map(|text| parse_expect(text.as_str()?).ok()).collect();
    let need = patterns.iter().map(Vec::len).max().unwrap_or(0);
    if image.rva_to_offset(site).is_none() || need > image.available(site) {
        return (Some(rva), "outside-image", no_detail());
    }
    let actual = image.read_rva(site, need as i64).unwrap_or_default();
    for (index, pattern) in patterns.iter().enumerate() {
        if matches(actual, pattern) {
            let mut detail = no_detail();
            detail.insert("matched_alternative".to_owned(), json!(index));
            return (Some(rva), "", detail);
        }
    }
    let mut detail = no_detail();
    detail.insert("actual".to_owned(), json!(format_bytes(actual)));
    (Some(rva), "prologue-mismatch", detail)
}

/// What is known about a hook's module before its hooks are checked.
struct ModuleState<'a> {
    image: Option<(&'a Image, Option<&'a Path>)>,
    sha256: String,
    build_ok: bool,
    reason: Option<&'static str>,
}

/// Check every hook. IMAGES holds `(module name, image)`; names match case-insensitively. An image opened from a file has no
/// path here, so a fixtures-only profile cannot read its linker map: use [`verify_profile_at`] for that.
///
/// A fixtures-only profile holds one section per fixture program: a hook whose module was not supplied is `not-applicable`
/// (neither verified nor refused). Any other profile refuses it as `module-unknown`.
pub fn verify_profile(profile: &Profile, images: &[(String, Image)]) -> Value {
    let located: Vec<(&str, &Image, Option<&Path>)> = images.iter().map(|(name, image)| (name.as_str(), image, None)).collect();
    verify(profile, &located)
}

/// [`verify_profile`] with the file each image was opened from, `(module name, image, path)`: the `<stem>.map` beside it
/// names a fixtures-only profile's internal functions.
pub fn verify_profile_at(profile: &Profile, images: &[(String, Image, PathBuf)]) -> Value {
    let located: Vec<(&str, &Image, Option<&Path>)> =
        images.iter().map(|(name, image, path)| (name.as_str(), image, Some(path.as_path()))).collect();
    verify(profile, &located)
}

fn verify(profile: &Profile, images: &[(&str, &Image, Option<&Path>)]) -> Value {
    let by_name: HashMap<String, (&Image, Option<&Path>)> =
        images.iter().map(|(name, image, path)| (name.to_lowercase(), (*image, *path))).collect();
    let target = &profile.data["target"];
    let module_of = |value: &Value| value["module"].as_str().unwrap_or_default().to_lowercase();
    let builds = target["builds"].as_array().map_or(&[][..], Vec::as_slice);
    let listed: HashSet<(String, &str)> =
        builds.iter().map(|build| (module_of(build), build["image_sha256"].as_str().unwrap_or_default())).collect();
    let bits = target["bitness"].as_f64().unwrap_or(0.0);
    let fixtures_only = truthy(&target["fixtures_only"]);
    let hooks = profile.data["hooks"].as_array().map_or(&[][..], Vec::as_slice);

    let mut states: HashMap<String, ModuleState<'_>> = HashMap::new();
    for hook in hooks {
        let module = module_of(hook);
        if states.contains_key(&module) {
            continue;
        }
        let state = match by_name.get(&module) {
            None => ModuleState { image: None, sha256: String::new(), build_ok: false, reason: Some("module-unknown") },
            Some(&(image, path)) => {
                let sha256 = image.fingerprint().sha256.clone();
                let build_ok = listed.iter().any(|(name, digest)| *name == module && *digest == sha256);
                let reason = if f64::from(image.bits) != bits {
                    Some("bitness-mismatch")
                } else if !listed.is_empty() && !build_ok {
                    Some("build-not-listed")
                } else {
                    None
                };
                ModuleState { image: Some((image, path)), sha256, build_ok, reason }
            }
        };
        states.insert(module, state);
    }

    let (mut rows, mut refusals, mut limitations, mut enabled) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for hook in hooks {
        let state = &states[&module_of(hook)];
        let mut row = Map::new();
        row.insert("hook".into(), hook["id"].clone());
        row.insert("event".into(), hook["event"].clone());
        row.insert("module".into(), hook["module"].clone());
        row.insert("required".into(), hook["required"].clone());
        row.insert("fault".into(), hook["fault"].clone());
        if fixtures_only && state.reason == Some("module-unknown") {
            // the fixtures profile is the union of one section per fixture program; a run supplies the images it uses
            row.insert("status".into(), json!("not-applicable"));
            row.insert("reason".into(), json!("module-not-supplied"));
            rows.push(Value::Object(row));
            continue;
        }
        let (rva, reason, detail) = match (state.reason, state.image) {
            (None, Some((image, path))) => check_hook(hook, image, path, state.build_ok, fixtures_only),
            (reason, _) => (None, reason.unwrap_or("module-unknown"), Map::new()),
        };
        if reason.is_empty() {
            row.insert("status".into(), json!("verified"));
            row.insert("rva".into(), json!(format!("rva:{:#x}", rva.unwrap_or(0))));
            row.insert("image_sha256".into(), json!(state.sha256));
            row.extend(detail);
            enabled.push(hook["id"].clone());
        } else {
            row.insert("status".into(), json!("refused"));
            row.insert("reason".into(), json!(reason));
            row.extend(detail);
            if truthy(&hook["required"]) {
                refusals.push(json!({"hook": hook["id"], "event": hook["event"], "reason": reason, "required": hook["required"]}));
            } else {
                limitations.push(json!({"code": "optional-hook-refused", "hook": hook["id"], "event": hook["event"], "reason": reason}));
            }
        }
        rows.push(Value::Object(row));
    }
    let counts = json!({"verified": enabled.len(), "refused_required": refusals.len(), "refused_optional": limitations.len()});
    json!({"profile": profile.id, "profile_sha256": profile.sha256, "ok": refusals.is_empty(), "hooks": rows,
           "enabled": enabled, "refusals": refusals, "limitations": limitations, "counts": counts})
}

/// RESULT when every required hook verified.
///
/// # Errors
/// [`HookRefused`] naming each refusal.
pub fn require(result: Value) -> Result<Value, HookRefused> {
    if truthy(&result["ok"]) {
        return Ok(result);
    }
    Err(HookRefused { refusals: result["refusals"].as_array().cloned().unwrap_or_default() })
}
