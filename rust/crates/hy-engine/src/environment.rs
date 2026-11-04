//! Where a launch runs: `environment.describe`, `banner` and `announce` of `hydralysis/environment.py`.
//!
//! A configuration that cannot be read gives `None`: Python words that error with its own exception classes, so the
//! caller asks it instead of guessing the text.

use crate::hydra::engine_release;
use hy_store::config::{self, py_path_str, py_str, py_truthy};
use hy_store::paths::{system_drive, volume_info};
use serde_json::{Map, Value, json};
use std::path::Path;

fn finding(id: &str, level: &str, what: String, why: &str, fix: String) -> Value {
    json!({"id": id, "level": level, "what": what, "why": why, "fix": fix})
}

/// `str(Path(text))`, or the text itself where pathlib's reading is not modelled (the path is only shown then).
fn shown(text: &str) -> String {
    py_path_str(text).unwrap_or_else(|| text.to_string())
}

/// `_engine`: the first engine install that names a release. `None` when a setting is not a path at all.
fn engine(settings: &Map<String, Value>, root: &Path) -> Option<(Option<String>, Option<String>)> {
    let mut candidates: Vec<String> = Vec::new();
    match settings.get("hydra_dir") {
        Some(Value::String(text)) => candidates.push(text.clone()),
        Some(value) if py_truthy(value) => return None,
        _ => {}
    }
    candidates.extend(config::env("HYDRA_DIR"));
    candidates
        .extend(hy_query::system::children(&root.join("backends"), "hydra-[0-9]*").iter().map(|path| path.to_string_lossy().into_owned()));
    let mut first = None;
    for candidate in candidates.iter().filter(|text| !text.is_empty()) {
        let directory = shown(candidate);
        first.get_or_insert_with(|| directory.clone());
        if let Some(release) = engine_release(Path::new(candidate)) {
            return Some((Some(directory), Some(release)));
        }
    }
    Some((first, None))
}

/// `describe()` for the package VERSION. Starts nothing and writes nothing.
pub fn describe(version: &str) -> Option<Value> {
    let (config_path, config_source) = config::config_source();
    let config_text = config_path.map(|path| shown(&path.to_string_lossy()));
    let raw = config::read_settings().ok()?;
    let root_source = config::root_source(&Value::Object(raw));
    let settings = config::load().ok()?;
    let settings = settings.as_object()?;
    let root_text = py_str(settings.get("root")?);
    let root = shown(&root_text);
    let (engine_dir, release) = engine(settings, Path::new(&root_text))?;
    let filesystem = volume_info(Path::new(&root_text));
    let (fs, cow, drive) = (filesystem["fs"].as_str(), filesystem["cow"].as_bool(), filesystem["drive"].as_str());
    let mut warnings = Vec::new();
    if root_source == "legacy" {
        warnings.push(finding(
            "legacy_root",
            "info",
            format!("the RusticRE-named data root {root} is in use"),
            "it was found because no Hydralysis root exists; nothing was moved",
            "run `python -m hydralysis.environment init` to pin it, or move the folder yourself".into(),
        ));
    }
    if config_source == "none" && root_source != "env" {
        warnings.push(finding(
            "root_unpinned",
            "info",
            "no configuration file pins the root".into(),
            "the root follows the per-user default and the environment of each launch",
            "run `python -m hydralysis.environment init`".into(),
        ));
    }
    if let Some(system) = system_drive()
        && drive == Some(system.as_str())
    {
        warnings.push(finding(
            "root_on_system_drive",
            "warn",
            format!("the data root {root} is on the system drive {system}"),
            "projects, forks and logs grow without bound and compete with Windows for space",
            "set HYDRALYSIS_ROOT or `root` in the configuration to another drive".into(),
        ));
    }
    if let (Some(name), Some(false)) = (fs, cow) {
        warnings.push(finding(
            "root_not_cow",
            "warn",
            format!("the data root is on {name}, which cannot clone blocks"),
            "a fork or a base copy duplicates every byte instead of sharing it",
            "put the root on ReFS (a Dev Drive), APFS, btrfs or xfs".into(),
        ));
    }
    if fs.is_none() {
        warnings.push(finding(
            "root_fs_unknown",
            "info",
            format!("the file system under {root} could not be read"),
            "the system-drive and copy-on-write checks were skipped",
            "none needed unless a fork is slow".into(),
        ));
    }
    match (&engine_dir, &release) {
        (None, _) => warnings.push(finding(
            "engine_not_configured",
            "warn",
            "no Hydra engine is configured or installed".into(),
            "analysis and every engine tool will fail until one is found",
            "run `backend action=install`, or set `hydra_dir`".into(),
        )),
        (Some(directory), None) => warnings.push(finding(
            "engine_unreadable",
            "warn",
            format!("no Hydra release could be read from {directory}"),
            "the install may be incomplete",
            "run `backend action=inspect`".into(),
        )),
        _ => {}
    }
    if let Some(stray) = config::ignored_cwd_config() {
        let stray_text = shown(&stray.to_string_lossy());
        // pathlib compares Windows paths case-insensitively
        let same = config_text.as_ref().is_some_and(|known| known.to_lowercase() == stray_text.to_lowercase());
        if !same {
            let folder = config::user_config_dir().ok()?;
            warnings.push(finding(
                "config_in_cwd_ignored",
                "warn",
                format!("{stray_text} exists in the working directory and is not read"),
                "a configuration that depends on the working directory gives each harness a different root",
                format!("move it to {} or point HYDRALYSIS_CONFIG at it", shown(&folder.to_string_lossy())),
            ));
        }
    }
    Some(json!({
        "version": version,
        "root": root,
        "root_source": root_source,
        "config": config_text,
        "config_source": config_source,
        "engine_release": release,
        "engine_dir": engine_dir,
        "filesystem": filesystem,
        "warnings": warnings,
        "error": null,
    }))
}

fn text_or<'a>(report: &'a Value, key: &str, default: &'a str) -> &'a str {
    report[key].as_str().filter(|text| !text.is_empty()).unwrap_or(default)
}

/// `banner(report)`.
pub fn banner(report: &Value) -> String {
    let fs = &report["filesystem"];
    let fs_text = match (fs["fs"].as_str().filter(|name| !name.is_empty()), fs["cow"].as_bool()) {
        (None, _) => "unknown".to_string(),
        (Some(name), None) => name.to_string(),
        (Some(name), Some(true)) => format!("{name} (copy-on-write)"),
        (Some(name), Some(false)) => format!("{name} (no copy-on-write)"),
    };
    let warnings = report["warnings"].as_array().map_or(0, |items| items.iter().filter(|item| item["level"] != "info").count());
    format!(
        "hydralysis {} | root={} (source: {}) | config={} (source: {}) | engine={} | filesystem={fs_text} | warnings={warnings}",
        report["version"].as_str().unwrap_or(""),
        text_or(report, "root", "unresolved"),
        text_or(report, "root_source", "unknown"),
        text_or(report, "config", "none"),
        report["config_source"].as_str().unwrap_or(""),
        text_or(report, "engine_release", "none"),
    )
}

/// The text `announce` writes to stderr: the banner and every warning above `info`.
pub fn announcement(report: &Value) -> String {
    let mut lines = vec![banner(report)];
    if let Some(items) = report["warnings"].as_array() {
        for item in items.iter().filter(|item| item["level"] != "info") {
            lines.push(format!(
                "hydralysis: {}: {} ({})",
                item["level"].as_str().unwrap_or(""),
                item["what"].as_str().unwrap_or(""),
                item["fix"].as_str().unwrap_or("")
            ));
        }
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_counts_only_warnings_above_info() {
        let report = json!({
            "version": "1.0", "root": "D:\\data", "root_source": "env", "config": null, "config_source": "none",
            "engine_release": null, "engine_dir": null,
            "filesystem": {"fs": "NTFS", "cow": false, "drive": "D:"},
            "warnings": [{"level": "info", "what": "a", "fix": "b"}, {"level": "warn", "what": "c", "fix": "d"}],
        });
        assert_eq!(
            banner(&report),
            "hydralysis 1.0 | root=D:\\data (source: env) | config=none (source: none) | engine=none | filesystem=NTFS (no copy-on-write) | warnings=1"
        );
        assert!(announcement(&report).ends_with("hydralysis: warn: c (d)\n"));
    }

    #[test]
    fn banner_of_an_unreadable_file_system_says_unknown() {
        let report =
            json!({"version": "1.0", "filesystem": {"fs": null, "cow": null, "drive": null}, "warnings": [], "config_source": "none"});
        assert!(
            banner(&report).contains("root=unresolved (source: unknown) | config=none (source: none) | engine=none | filesystem=unknown")
        );
    }
}
