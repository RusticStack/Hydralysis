//! `golden.py`'s diff and gate: per-entry classification, bounded examples with diff excerpts,
//! the corpus/fixtures profiles and the mismatch rules.

use std::path::Path;

use serde_json::{Map, Value, json};

use crate::capture::{BUCKETS, pyround3, read_capture, sha256_text, size_bucket};
use crate::difflib::unified_diff;
use crate::normalise::{LEVELS, normalise};

pub const CLASSES: [&str; 8] = [
    "identical",
    "identical_after_normalisation",
    "changed",
    "failed_only_in_B",
    "failed_only_in_A",
    "failed_in_both",
    "missing_in_B",
    "missing_in_A",
];

pub fn classify(a: Option<&Map<String, Value>>, b: Option<&Map<String, Value>>) -> &'static str {
    let (Some(a), Some(b)) = (a, b) else {
        return if a.is_none() { "missing_in_A" } else { "missing_in_B" };
    };
    let a_ok = a.get("status").and_then(Value::as_str) == Some("ok");
    let b_ok = b.get("status").and_then(Value::as_str) == Some("ok");
    if a_ok && b_ok {
        if a.get("c_sha256") == b.get("c_sha256") {
            return "identical";
        }
        if a.get("normalized_c_sha256") == b.get("normalized_c_sha256") {
            return "identical_after_normalisation";
        }
        return "changed";
    }
    if a_ok {
        return "failed_only_in_B";
    }
    if b_ok {
        return "failed_only_in_A";
    }
    "failed_in_both"
}

/// python statistics.median.
pub fn median(values: &[f64]) -> f64 {
    let mut ordered = values.to_vec();
    ordered.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = ordered.len();
    if n % 2 == 1 { ordered[n / 2] } else { (ordered[n / 2 - 1] + ordered[n / 2]) / 2.0 }
}

/// `percentile` as golden.py implements it.
pub fn percentile(values: &[f64], fraction: f64) -> f64 {
    let mut ordered = values.to_vec();
    ordered.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if ordered.is_empty() {
        return f64::NAN;
    }
    let rank = (ordered.len() - 1) as f64 * fraction;
    let low = rank as usize;
    let high = (low + 1).min(ordered.len() - 1);
    ordered[low] + (ordered[high] - ordered[low]) * (rank - low as f64)
}

/// `timing_table`.
pub fn timing_table(rows: &Map<String, Value>, field: &str) -> Vec<Map<String, Value>> {
    let mut groups: Vec<(&str, Vec<f64>)> = BUCKETS.iter().map(|name| (*name, Vec::new())).collect();
    for row in rows.values() {
        let object = row.as_object().unwrap();
        if object.get(field).is_some_and(|v| !v.is_null()) && object.get("status").and_then(Value::as_str) == Some("ok") {
            let size = object.get("size").and_then(Value::as_u64);
            let bucket = size_bucket(size);
            if let Some((_, values)) = groups.iter_mut().find(|(name, _)| *name == bucket) {
                values.push(object[field].as_f64().unwrap());
            }
        }
    }
    let mut table = Vec::new();
    let row_for = |name: &str, values: &[f64]| -> Map<String, Value> {
        let mut row = Map::new();
        row.insert("bucket".into(), json!(name));
        row.insert("n".into(), json!(values.len()));
        row.insert("min_ms".into(), json!(pyround3(values.iter().copied().fold(f64::INFINITY, f64::min))));
        row.insert("median_ms".into(), json!(pyround3(median(values))));
        row.insert("p95_ms".into(), json!(pyround3(percentile(values, 0.95))));
        row.insert("max_ms".into(), json!(pyround3(values.iter().copied().fold(f64::NEG_INFINITY, f64::max))));
        row
    };
    for (name, values) in &groups {
        if values.is_empty() {
            continue;
        }
        table.push(row_for(name, values));
    }
    let everything: Vec<f64> = rows
        .values()
        .filter(|row| {
            let object = row.as_object().unwrap();
            object.get(field).is_some_and(|v| !v.is_null()) && object.get("status").and_then(Value::as_str) == Some("ok")
        })
        .map(|row| row[field].as_f64().unwrap())
        .collect();
    if !everything.is_empty() {
        table.push(row_for("all", &everything));
    }
    table
}

/// `render_timing`.
pub fn render_timing(table: &[Map<String, Value>], title: &str) -> String {
    let mut lines: Vec<String> = if title.is_empty() { Vec::new() } else { vec![title.to_string()] };
    lines.push("| bucket | n | min ms | median ms | p95 ms | max ms |".to_string());
    lines.push("| --- | ---: | ---: | ---: | ---: | ---: |".to_string());
    for row in table {
        lines.push(format!(
            "| {} | {} | {:.3} | {:.3} | {:.3} | {:.3} |",
            row["bucket"].as_str().unwrap(),
            row["n"].as_u64().unwrap(),
            row["min_ms"].as_f64().unwrap(),
            row["median_ms"].as_f64().unwrap(),
            row["p95_ms"].as_f64().unwrap(),
            row["max_ms"].as_f64().unwrap()
        ));
    }
    lines.join("\n")
}

/// `_excerpt`: unified diff of the two texts at the given level, bounded.
fn excerpt(a_text: Option<&str>, b_text: Option<&str>, level: &str, lines: usize) -> Vec<String> {
    let left: Vec<String> = normalise(a_text.unwrap_or(""), level).unwrap().split('\n').map(str::to_string).collect();
    let right: Vec<String> = normalise(b_text.unwrap_or(""), level).unwrap().split('\n').map(str::to_string).collect();
    let diff = unified_diff(&left, &right, "A", "B", 1, "");
    if diff.len() > lines {
        let mut out: Vec<String> = diff[..lines].to_vec();
        out.push(format!("... ({} more diff lines)", diff.len() - lines));
        out
    } else {
        diff
    }
}

fn brief(header: &Map<String, Value>, path: &Path) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("dir".into(), json!(path.to_string_lossy()));
    for key in [
        "label",
        "path",
        "date",
        "engine",
        "decompiler_binary_sha256",
        "program_sha256",
        "function_rows",
        "options_sha256",
        "options_mode",
        "sample",
    ] {
        out.insert(key.to_string(), header.get(key).cloned().unwrap_or(Value::Null));
    }
    out
}

pub struct DiffOptions {
    pub level: String,
    pub examples: usize,
    pub excerpt_lines: usize,
    pub with_text: bool,
    pub profile: String,
    pub min_match_pct: Option<f64>,
    pub max_failed_only_in_b: Option<u64>,
    pub allow_mismatch: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            level: "standard".into(),
            examples: 5,
            excerpt_lines: 40,
            with_text: true,
            profile: "corpus".into(),
            min_match_pct: None,
            max_failed_only_in_b: None,
            allow_mismatch: false,
        }
    }
}

/// `diff_captures`.
pub fn diff_captures(dir_a: &Path, dir_b: &Path, options: &DiffOptions) -> Result<Map<String, Value>, String> {
    let (head_a, rows_a, text_a) = read_capture(dir_a, options.with_text)?;
    let (head_b, rows_b, text_b) = read_capture(dir_b, options.with_text)?;
    let level = options.level.as_str();
    if !LEVELS.contains(&level) {
        return Err(format!("level must be one of {}", LEVELS.join(", ")));
    }
    let recompute = options.with_text
        && (level != head_a.get("normaliser_level").and_then(Value::as_str).unwrap_or("")
            || level != head_b.get("normaliser_level").and_then(Value::as_str).unwrap_or(""));
    let mut counts = Map::new();
    let mut found = Map::new();
    for name in CLASSES {
        counts.insert(name.to_string(), json!(0));
        found.insert(name.to_string(), json!([]));
    }
    let mut names_differ = 0u64;
    let mut entries: Vec<String> =
        rows_a.keys().chain(rows_b.keys()).cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    entries.sort_by_key(|entry| u64::from_str_radix(entry.trim_start_matches("0x"), 16).unwrap_or(0));
    entries.dedup();
    for entry in &entries {
        let a = rows_a.get(entry).and_then(Value::as_object).cloned();
        let b = rows_b.get(entry).and_then(Value::as_object).cloned();
        let (a, b) = if recompute && a.is_some() && b.is_some() && text_a.contains_key(entry) && text_b.contains_key(entry) {
            let mut a2 = a.clone().unwrap();
            let mut b2 = b.clone().unwrap();
            let ta = text_a[entry].as_str().unwrap();
            let tb = text_b[entry].as_str().unwrap();
            a2.insert("normalized_c_sha256".into(), json!(sha256_text(&normalise(ta, level).unwrap())));
            b2.insert("normalized_c_sha256".into(), json!(sha256_text(&normalise(tb, level).unwrap())));
            (Some(a2), Some(b2))
        } else {
            (a, b)
        };
        let kind = classify(a.as_ref(), b.as_ref());
        let count = counts[kind].as_u64().unwrap();
        counts.insert(kind.to_string(), json!(count + 1));
        if let (Some(a), Some(b)) = (&a, &b)
            && a.get("name") != b.get("name")
        {
            names_differ += 1;
        }
        if found[kind].as_array().unwrap().len() < options.examples && kind != "identical" {
            let mut item = Map::new();
            item.insert("entry".into(), json!(entry));
            item.insert("name_A".into(), a.as_ref().and_then(|row| row.get("name")).cloned().unwrap_or(Value::Null));
            item.insert("name_B".into(), b.as_ref().and_then(|row| row.get("name")).cloned().unwrap_or(Value::Null));
            item.insert("size".into(), a.as_ref().or(b.as_ref()).and_then(|row| row.get("size")).cloned().unwrap_or(Value::Null));
            for (tag, row) in [("A", &a), ("B", &b)] {
                if let Some(row) = row
                    && row.get("status").and_then(Value::as_str) != Some("ok")
                {
                    item.insert(format!("status_{tag}"), row.get("status").cloned().unwrap_or(Value::Null));
                    item.insert(format!("error_{tag}"), row.get("error").cloned().unwrap_or(Value::Null));
                }
            }
            if (kind == "changed" || kind == "identical_after_normalisation")
                && options.with_text
                && text_a.contains_key(entry)
                && text_b.contains_key(entry)
            {
                let diff_level = if kind == "identical_after_normalisation" { "raw" } else { level };
                let lines = excerpt(text_a[entry].as_str(), text_b[entry].as_str(), diff_level, options.excerpt_lines);
                item.insert("diff".into(), json!(lines));
            }
            let mut list = found[kind].as_array().unwrap().clone();
            list.push(Value::Object(item));
            found.insert(kind.to_string(), Value::Array(list));
        }
    }
    let base = rows_a.values().filter(|row| row.get("status").and_then(Value::as_str) == Some("ok")).count() as u64;
    let matched = counts["identical"].as_u64().unwrap() + counts["identical_after_normalisation"].as_u64().unwrap();
    let pct = if base > 0 { 100.0 * matched as f64 / base as f64 } else { 0.0 };
    let (mut min_match_pct, mut max_failed) = match options.profile.as_str() {
        "fixtures" => (100.0, 0u64),
        _ => (98.0, 0u64),
    };
    if let Some(given) = options.min_match_pct {
        min_match_pct = given;
    }
    if let Some(given) = options.max_failed_only_in_b {
        max_failed = given;
    }
    let mut problems: Vec<String> = Vec::new();
    if counts["failed_only_in_B"].as_u64().unwrap() > max_failed {
        problems.push(format!("failed_only_in_B {} > {}", counts["failed_only_in_B"].as_u64().unwrap(), max_failed));
    }
    if pct < min_match_pct {
        problems.push(format!("identical-or-normalised {pct:.2}% < {min_match_pct:.2}%"));
    }
    let mut warnings: Vec<String> = Vec::new();
    for (key, label) in [("path", "decompile path"), ("program_sha256", "program SHA-256")] {
        if head_a.get(key) != head_b.get(key) {
            let message = format!("{} differs: A={} B={}", label, python_repr_null(head_a.get(key)), python_repr_null(head_b.get(key)));
            if options.allow_mismatch {
                warnings.push(message);
            } else {
                problems.push(message);
            }
        }
    }
    if head_a.get("options_sha256") != head_b.get("options_sha256") {
        warnings.push(format!(
            "decompiler options differ: A={} B={}",
            python_repr_null(head_a.get("options_sha256")),
            python_repr_null(head_b.get("options_sha256"))
        ));
    }
    if head_a.get("sample") != head_b.get("sample") {
        warnings.push("captures cover different samples".to_string());
    }
    let mut thresholds = Map::new();
    thresholds.insert("min_match_pct".into(), json!(min_match_pct));
    thresholds.insert("max_failed_only_in_B".into(), json!(max_failed));
    let mut report = Map::new();
    report.insert("schema".into(), json!(1));
    report.insert("level".into(), json!(level));
    report.insert("profile".into(), json!(options.profile));
    report.insert("thresholds".into(), Value::Object(thresholds));
    report.insert("A".into(), Value::Object(brief(&head_a, dir_a)));
    report.insert("B".into(), Value::Object(brief(&head_b, dir_b)));
    report.insert("counts".into(), Value::Object(counts));
    report.insert("compared_base_ok_in_A".into(), json!(base));
    report.insert("matched".into(), json!(matched));
    report.insert("match_pct".into(), json!(pyround4(pct)));
    report.insert("names_differ".into(), json!(names_differ));
    report.insert("examples".into(), Value::Object(found));
    report.insert("warnings".into(), json!(warnings));
    report.insert("timing_A".into(), json!(timing_table(&rows_a, "ms")));
    report.insert("timing_B".into(), json!(timing_table(&rows_b, "ms")));
    let mut gate = Map::new();
    gate.insert("passed".into(), json!(problems.is_empty()));
    gate.insert("problems".into(), json!(problems));
    report.insert("gate".into(), Value::Object(gate));
    Ok(report)
}

fn pyround4(x: f64) -> f64 {
    format!("{x:.4}").parse().unwrap()
}

/// python's str() of a possibly-None value in an f-string-ish interpolation: None or the value.
fn python_repr_null(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// `_parse_size`: total length of "[start, end]" hex ranges, or None when any item is malformed.
pub fn parse_size(body: &[String]) -> Option<u64> {
    if body.is_empty() {
        return None;
    }
    let re = regex::Regex::new(r"^\[?\s*(?:\w+:)?([0-9A-Fa-f]+)\s*(?:,|-)\s*(?:\w+:)?([0-9A-Fa-f]+)\s*\]?$").unwrap();
    let mut total = 0u64;
    for item in body {
        let hit = re.captures(item.trim())?;
        let first = u64::from_str_radix(&hit[1], 16).ok()?;
        let last = u64::from_str_radix(&hit[2], 16).ok()?;
        total += last - first + 1;
    }
    Some(total)
}

/// `stratified_sample`: deterministic, proportional per bucket, at least a few from each.
pub fn stratified_sample(rows: &[Map<String, Value>], count: usize, seed: u64) -> Vec<Map<String, Value>> {
    let mut groups: std::collections::BTreeMap<&str, Vec<Map<String, Value>>> = std::collections::BTreeMap::new();
    for row in rows {
        let size = row.get("size").and_then(Value::as_u64);
        groups.entry(size_bucket(size)).or_default().push(row.clone());
    }
    let total = rows.len();
    if count >= total {
        return rows.to_vec();
    }
    let mut chosen: Vec<Map<String, Value>> = Vec::new();
    let mut generator = crate::pyrandom::PyRandom::new(seed);
    for members in groups.values() {
        let mut members = members.clone();
        members.sort_by_key(|item| {
            u64::from_str_radix(item.get("entry").and_then(Value::as_str).unwrap_or("0").trim_start_matches("0x"), 16).unwrap_or(0)
        });
        let proportion = (count * members.len()) as f64 / total as f64;
        let rounded = pyround0(proportion) as usize;
        let take = members.len().min(members.len().min(10).max(rounded));
        let sampled = generator.sample(&members, take);
        chosen.extend(sampled);
    }
    chosen.sort_by_key(|item| {
        u64::from_str_radix(item.get("entry").and_then(Value::as_str).unwrap_or("0").trim_start_matches("0x"), 16).unwrap_or(0)
    });
    if chosen.len() > count {
        chosen.truncate(count);
    }
    chosen
}

/// python round(x) for a non-negative float: ties to even.
fn pyround0(x: f64) -> f64 {
    format!("{x:.0}").parse().unwrap()
}

/// `render_report` — the one-screen text form python printed after a diff.
pub fn render_report(report: &Map<String, Value>) -> String {
    let get = |key: &str| report.get(key).cloned().unwrap_or(Value::Null);
    let brief = |side: &str| -> Map<String, Value> {
        report.get(side).and_then(Value::as_object).cloned().unwrap_or_default()
    };
    let text_of = |v: &Value| -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Null => "None".to_string(),
            other => other.to_string(),
        }
    };
    let a = brief("A");
    let b = brief("B");
    let mut out = vec![format!(
        "golden diff  A={}  B={}",
        text_of(a.get("label").unwrap_or(&Value::Null)),
        text_of(b.get("label").unwrap_or(&Value::Null))
    )];
    let engine_version = |side: &Map<String, Value>| -> String {
        side.get("engine")
            .and_then(|e| e.get("ghidra_version"))
            .map(|v| text_of(v))
            .unwrap_or_else(|| "None".to_string())
    };
    out.push(format!(
        "  level={} profile={}  A: {} {}  B: {} {}",
        text_of(&get("level")),
        text_of(&get("profile")),
        text_of(a.get("path").unwrap_or(&Value::Null)),
        engine_version(&a),
        text_of(b.get("path").unwrap_or(&Value::Null)),
        engine_version(&b)
    ));
    let counts = report.get("counts").and_then(Value::as_object).cloned().unwrap_or_default();
    for name in CLASSES {
        out.push(format!("  {:<32} {}", name, counts.get(name).and_then(|v| v.as_u64()).unwrap_or(0)));
    }
    out.push(format!(
        "  matched (identical + normalised) {} of {} ok in A = {}%",
        text_of(&get("matched")),
        text_of(&get("compared_base_ok_in_A")),
        get("match_pct").as_f64().map(|x| format!("{x:.2}")).unwrap_or_else(|| "None".to_string())
    ));
    if let Some(warnings) = report.get("warnings").and_then(Value::as_array) {
        for warning in warnings {
            out.push(format!("  warning: {}", text_of(warning)));
        }
    }
    let gate = report.get("gate").and_then(Value::as_object).cloned().unwrap_or_default();
    if gate.get("passed").and_then(Value::as_bool).unwrap_or(false) {
        out.push("  gate: PASS".to_string());
    } else {
        let problems = gate
            .get("problems")
            .and_then(Value::as_array)
            .map(|list| list.iter().map(|p| text_of(p)).collect::<Vec<_>>().join("; "))
            .unwrap_or_default();
        out.push(format!("  gate: FAIL: {problems}"));
    }
    out.join("\n")
}
