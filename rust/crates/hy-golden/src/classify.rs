//! `tools/golden_classify.py`: classify the functions that decompile differently between two
//! golden captures, by cause. Counts only, never gated — reported, as the python original.

use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use crate::capture::read_capture;
use crate::diff::{CLASSES, classify};
use crate::difflib::unified_diff;
use crate::normalise::normalise;

pub const PINNED_OPTION: &str = "maxBadData";

/// (cause, description) in CAUSES order — the order decides the primary cause.
pub const CAUSES: [(&str, &str); 14] = [
    ("bad-data-limit", "bad instruction handling: control flow cut short at bad data"),
    ("unimplemented-instruction", "unimplemented instruction handling"),
    ("switch-jump-table", "switch or jump table recovery"),
    ("warning-comment", "only WARNING comment text differs"),
    ("calling-convention", "calling convention or unaffected-register notation"),
    ("block-reorder", "the same statements in a different order"),
    ("condition-inversion", "the same conditions with flipped polarity or swapped operands"),
    ("control-flow", "different number of branches, loops or gotos"),
    ("stack-layout", "stack variables split, merged or resized"),
    ("local-types", "different declared types of locals"),
    ("types-casts", "different types or pointer casts"),
    ("constants-data", "different constants or data references"),
    ("variable-names", "only variable naming or numbering differs"),
    ("other", "no rule matched"),
];

pub fn policy(name: &str) -> (&'static str, &'static str) {
    match name {
        "bad-data-limit" => ("accepted", "12.3 counts bad-data exceptions (GP-6945, option maxBadData, default 4); 12.1.4 has no limit"),
        "unimplemented-instruction" => ("open", "not attributed to an upstream change"),
        "switch-jump-table" => ("open", "not attributed to an upstream change"),
        "warning-comment" => ("accepted", "comment text only; the code is identical once the comment lines are removed"),
        "calling-convention" => ("open", "not attributed to an upstream change"),
        "block-reorder" => ("accepted", "presentation: identical statements, different order; not checked for equivalence one by one"),
        "condition-inversion" => (
            "accepted",
            "presentation: only conditions with the same operands and a negated or mirrored operator changed; not checked for equivalence one by one",
        ),
        "control-flow" => ("open", "not attributed to an upstream change"),
        "stack-layout" => ("open", "not attributed to an upstream change"),
        "local-types" => ("open", "not attributed to an upstream change"),
        "types-casts" => ("open", "not attributed to an upstream change"),
        "constants-data" => ("open", "not attributed to an upstream change"),
        "variable-names" => ("accepted", "naming only; no structural difference"),
        _ => ("open", "no rule matched"),
    }
}

fn bad_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"halt_baddata|Bad instruction|Truncating control flow|Bad instruction count").unwrap())
}

fn unimpl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"halt_unimplemented|[Uu]nimplemented instruction").unwrap())
}

fn switch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bswitch\b|\bcase\b|\bdefault:|switchD_|switchdata|caseD_|[Jj]ump ?table|computed jump").unwrap())
}

fn conv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"__(?:cdecl|stdcall|thiscall|fastcall)|\b(?:in|unaff)_[A-Z]{2,4}\b|\bthis\b").unwrap())
}

fn flow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:if|else|while|for|do|goto|break|continue)\b").unwrap())
}

fn type_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\(\s*(?:char|byte|short|int|uint|ushort|void|undefined\d?|code|float|double)\s*\**\s*\)|\bundefined\d?\b").unwrap()
    })
}

fn const_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:DAT|PTR|s|u|FUN|LAB)_[0-9a-fA-F]{6,8}\b|\b0x[0-9a-fA-F]+\b|\b\d+\b").unwrap())
}

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:[A-Za-z]{0,8}Var\d+|param_\d+|local_(?:res)?[0-9a-fA-F]+|in_stack_[0-9a-fA-F]+|[A-Za-z]{1,6}Stack_[0-9a-fA-F]+)\b",
        )
        .unwrap()
    })
}

fn stack_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bstack0x[0-9a-fA-F]+|\b[A-Za-z]{1,6}Stack_|\bin_stack_|\blocal_res").unwrap())
}

fn decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*(?:unsigned\s+)?[A-Za-z_][A-Za-z_0-9]*(?:\s*\*+)?\s+\**[A-Za-z]+[A-Za-z_]*<?\d*>?\s*(?:\[\d+\])?;\s*$").unwrap()
    })
}

fn brace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:\}|\{|\}?\s*else\s*\{?|\})\s*$").unwrap())
}

fn cond_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:if|while)\b").unwrap())
}

fn numbered_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<(\d+)>").unwrap())
}

fn array_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[\d+\]").unwrap())
}

fn words_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\w+").unwrap())
}

fn conn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"&&|\|\|").unwrap())
}

/// `_OPS` — python's regex has lookarounds, so the matches are scanned by hand, in the regex's
/// own order at each position: `==` `!=` `<=` `>=` first, then a single `<`/`>` not neighboured
/// by `-<>`/`<>=`, then `!` not followed by `=`. Non-overlapping, left to right.
fn ops_spans(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let two = if i + 1 < bytes.len() { &line[i..i + 2] } else { "" };
        if two == "==" || two == "!=" || two == "<=" || two == ">=" {
            spans.push((i, i + 2));
            i += 2;
            continue;
        }
        let c = bytes[i] as char;
        if c == '<' || c == '>' {
            let before_ok = i == 0 || !matches!(bytes[i - 1] as char, '-' | '<' | '>');
            let after_ok = i + 1 >= bytes.len() || !matches!(bytes[i + 1] as char, '<' | '>' | '=');
            if before_ok && after_ok {
                spans.push((i, i + 1));
                i += 1;
                continue;
            }
        }
        if c == '!' && (i + 1 >= bytes.len() || bytes[i + 1] as char != '=') {
            spans.push((i, i + 1));
            i += 1;
            continue;
        }
        i += 1;
    }
    spans
}

/// python `_OPS.findall(line)`.
fn ops_findall(line: &str) -> Vec<String> {
    ops_spans(line).iter().map(|&(a, b)| line[a..b].to_string()).collect()
}

/// python `_OPS.sub(" ", line)`.
fn ops_blank(line: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    for &(a, b) in &ops_spans(line) {
        out.push_str(&line[at..a]);
        out.push(' ');
        at = b;
    }
    out.push_str(&line[at..]);
    out
}

/// python `_OPS.split(inner)`: the pieces between the matches.
fn ops_split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    for &(a, b) in &ops_spans(line) {
        out.push(line[at..a].to_string());
        at = b;
    }
    out.push(line[at..].to_string());
    out
}

/// `strip_comments`: comment-only lines drop; a `*` continuation counts only inside an open block.
pub fn strip_comments(text: &str) -> String {
    let mut kept = Vec::new();
    let mut inside = false;
    for line in text.split('\n') {
        let stripped = line.trim();
        if inside {
            inside = !stripped.contains("*/");
            continue;
        }
        if stripped.starts_with("//") {
            continue;
        }
        if stripped.starts_with("/*") {
            inside = !stripped.contains("*/");
            continue;
        }
        kept.push(line);
    }
    kept.join("\n")
}

/// `_diff`: the minus/plus lines of the n=0 unified diff of two normalised texts.
fn diff_lines(norm_a: &str, norm_b: &str) -> (Vec<String>, Vec<String>) {
    let la: Vec<String> = norm_a.split('\n').map(str::to_string).collect();
    let lb: Vec<String> = norm_b.split('\n').map(str::to_string).collect();
    let mut minus = Vec::new();
    let mut plus = Vec::new();
    for line in unified_diff(&la, &lb, "", "", 0, "") {
        if line.starts_with("---") || line.starts_with("+++") || line.starts_with("@@") {
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            minus.push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix('+') {
            plus.push(rest.to_string());
        } else {
            // ' ' context lines: n=0 never emits any, but a leading space is not - or +
        }
    }
    (minus, plus)
}

fn changed_lines(a: &str, b: &str) -> (Vec<String>, Vec<String>) {
    diff_lines(&normalise(a, "standard").unwrap(), &normalise(b, "standard").unwrap())
}

/// python Counter as a sorted multimap for equality comparisons.
fn multiset(items: &[String]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for item in items {
        *out.entry(item.clone()).or_insert(0) += 1;
    }
    out
}

fn keywords(lines: &[String]) -> BTreeMap<String, usize> {
    let words: Vec<String> = lines.iter().flat_map(|line| flow_re().find_iter(line).map(|m| m.as_str().to_string())).collect();
    multiset(&words)
}

fn count(pattern: &Regex, lines: &[String]) -> usize {
    lines.iter().map(|line| pattern.find_iter(line).count()).sum()
}

/// `_sides`: the two operands of a one-condition one-comparison line, or None.
fn sides(line: &str) -> Option<(String, String)> {
    // re.sub(r"^\s*(?:\}\s*)?(?:else\s+)?(?:if|while)\s*\(|\)\s*\{?\s*$", "", line)
    let mut inner = line.to_string();
    let prefix = Regex::new(r"^\s*(?:\}\s*)?(?:else\s+)?(?:if|while)\s*\(").unwrap();
    let suffix = Regex::new(r"\)\s*\{?\s*$").unwrap();
    inner = prefix.replace_all(&inner, "").to_string();
    inner = suffix.replace_all(&inner, "").to_string();
    let parts = ops_split(&inner);
    if parts.len() == 2 { Some((parts[0].trim().to_string(), parts[1].trim().to_string())) } else { None }
}

/// `_flipped`: same operands, condition negated or mirrored. The operators are compared.
pub fn flipped(line_a: &str, line_b: &str) -> bool {
    // iVar<1> is one name, not operators: <1> becomes 1 (the digits kept)
    let strip = |line: &str| numbered_re().replace_all(line, "$1").to_string();
    let line_a = strip(line_a);
    let line_b = strip(line_b);
    let words_a: Vec<String> = words_re().find_iter(&ops_blank(&line_a)).map(|m| m.as_str().to_string()).collect();
    let words_b: Vec<String> = words_re().find_iter(&ops_blank(&line_b)).map(|m| m.as_str().to_string()).collect();
    if multiset(&words_a) != multiset(&words_b) {
        return false;
    }
    let ops_a = ops_findall(&line_a);
    let ops_b = ops_findall(&line_b);
    if ops_a.len() != ops_b.len() || ops_a.iter().any(|op| op == "!") || ops_b.iter().any(|op| op == "!") {
        return false;
    }
    if ops_a.len() > 1 {
        // De Morgan: every connective must swap
        let conn_a: Vec<String> = conn_re().find_iter(&line_a).map(|m| m.as_str().to_string()).collect();
        let conn_b: Vec<String> = conn_re().find_iter(&line_b).map(|m| m.as_str().to_string()).collect();
        if conn_a.is_empty() {
            return false;
        }
        let swapped: Vec<&str> = conn_a.iter().map(|c| if c == "&&" { "||" } else { "&&" }).collect();
        if swapped != conn_b.iter().map(String::as_str).collect::<Vec<_>>() {
            return false;
        }
    }
    let same_order = words_a == words_b;
    let sides_a = sides(&line_a);
    let sides_b = sides(&line_b);
    let reversed_order = ops_a.len() == 1 && sides_a.is_some() && sides_b.is_some() && {
        let (a1, a2) = sides_a.clone().unwrap();
        let (b1, b2) = sides_b.clone().unwrap();
        (a1, a2) == (b2, b1)
    };
    let neg = |op: &str| match op {
        "<" => Some(">="),
        ">=" => Some("<"),
        ">" => Some("<="),
        "<=" => Some(">"),
        _ => None,
    };
    let mirror = |op: &str| match op {
        "<" => Some(">"),
        ">" => Some("<"),
        "<=" => Some(">="),
        ">=" => Some("<="),
        _ => None,
    };
    for (first, second) in ops_a.iter().zip(ops_b.iter()) {
        let first = first.as_str();
        let second = second.as_str();
        if first == "==" || first == "!=" {
            if reversed_order {
                // single comparison with the sides swapped: == stays ==, != stays !=
                if second != "==" && second != "!=" {
                    return false;
                }
            } else if second != (if first == "==" { "!=" } else { "==" }) {
                return false;
            }
        } else if same_order {
            if Some(second) != neg(first) {
                return false;
            }
        } else if reversed_order {
            let mirrored = mirror(first);
            let negated_mirror = mirror(first).and_then(neg);
            if Some(second) != mirrored && Some(second) != negated_mirror {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// `_mirrored`: only the operands swapped sides, operator mirrored — same test, same polarity.
fn mirrored(line_a: &str, line_b: &str) -> bool {
    // NOTE: python uses _NUMBERED.sub(r"", ...) here — the numbering REMOVED, unlike _flipped
    let strip = |line: &str| numbered_re().replace_all(line, "").to_string();
    let line_a = strip(line_a);
    let line_b = strip(line_b);
    let ops_a = ops_findall(&line_a);
    let ops_b = ops_findall(&line_b);
    let sides_a = sides(&line_a);
    let sides_b = sides(&line_b);
    if ops_a.len() != 1 || ops_b.len() != 1 || sides_a.is_none() || sides_b.is_none() {
        return false;
    }
    let (a1, a2) = sides_a.unwrap();
    let (b1, b2) = sides_b.unwrap();
    if (a1, a2) != (b2, b1) {
        return false;
    }
    let first = ops_a[0].as_str();
    if first == "==" || first == "!=" {
        ops_b[0] == first
    } else {
        let mirror = match first {
            "<" => ">",
            ">" => "<",
            "<=" => ">=",
            ">=" => "<=",
            other => other,
        };
        ops_b[0] == mirror
    }
}

/// `_pure_condition_change`.
fn pure_condition_change(minus: &[String], plus: &[String]) -> bool {
    let cond_a: Vec<&String> = minus.iter().filter(|x| cond_re().is_match(x)).collect();
    let cond_b: Vec<&String> = plus.iter().filter(|x| cond_re().is_match(x)).collect();
    if cond_a.is_empty() || cond_a.len() != cond_b.len() || cond_a == cond_b {
        return false;
    }
    if !cond_a.iter().zip(cond_b.iter()).all(|(x, y)| flipped(x, y)) {
        return false;
    }
    let rest_a: Vec<String> =
        minus.iter().filter(|x| !cond_re().is_match(x) && !brace_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    let rest_b: Vec<String> =
        plus.iter().filter(|x| !cond_re().is_match(x) && !brace_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    if multiset(&rest_a) != multiset(&rest_b) {
        return false;
    }
    // a polarity change is presentation only when statements moved with it; a pure mirror needs no move
    !rest_a.is_empty() || cond_a.iter().zip(cond_b.iter()).all(|(x, y)| mirrored(x, y))
}

/// `signals`: every cause whose pattern shows in the changed lines, in CAUSES order. Never empty.
pub fn signals(a: &str, b: &str) -> Vec<String> {
    // comments come off the raw text first, so the renumbering sees code only
    let code_a = normalise(&strip_comments(a), "standard").unwrap();
    let code_b = normalise(&strip_comments(b), "standard").unwrap();
    let (raw_minus, raw_plus) = changed_lines(a, b);
    if code_a == code_b && normalise(a, "standard").unwrap() != normalise(b, "standard").unwrap() {
        return vec!["warning-comment".to_string()];
    }
    // bad-data/unimplemented notes are comments: looked for in the raw lines; the rest read commentless
    let (minus, plus) = diff_lines(&code_a, &code_b);
    let both: Vec<String> = minus.iter().chain(plus.iter()).cloned().collect();
    let mut found = std::collections::HashSet::new();
    if raw_minus.iter().chain(raw_plus.iter()).any(|line| bad_re().is_match(line)) {
        found.insert("bad-data-limit");
    }
    if raw_minus.iter().chain(raw_plus.iter()).any(|line| unimpl_re().is_match(line)) {
        found.insert("unimplemented-instruction");
    }
    if count(switch_re(), &minus) != count(switch_re(), &plus) || both.iter().any(|line| line.to_lowercase().contains("jumptable")) {
        found.insert("switch-jump-table");
    }
    if count(conv_re(), &minus) != count(conv_re(), &plus) {
        found.insert("calling-convention");
    }
    let body_a: Vec<String> = minus.iter().filter(|x| !brace_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    let body_b: Vec<String> = plus.iter().filter(|x| !brace_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    if !body_a.is_empty() && multiset(&body_a) == multiset(&body_b) {
        found.insert("block-reorder");
    }
    if pure_condition_change(&minus, &plus) {
        found.insert("condition-inversion");
    }
    if keywords(&minus) != keywords(&plus) {
        found.insert("control-flow");
    }
    if count(stack_re(), &minus) != count(stack_re(), &plus) || both.iter().any(|x| stack_re().is_match(x) && array_re().is_match(x)) {
        found.insert("stack-layout");
    }
    let decl_minus: Vec<String> = minus.iter().filter(|x| decl_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    let decl_plus: Vec<String> = plus.iter().filter(|x| decl_re().is_match(x)).map(|x| x.trim().to_string()).collect();
    if both.iter().any(|x| decl_re().is_match(x)) && multiset(&decl_minus) != multiset(&decl_plus) {
        found.insert("local-types");
    }
    if count(type_re(), &minus) != count(type_re(), &plus) {
        found.insert("types-casts");
    }
    let const_minus: Vec<String> = minus.iter().flat_map(|line| const_re().find_iter(line).map(|m| m.as_str().to_string())).collect();
    let const_plus: Vec<String> = plus.iter().flat_map(|line| const_re().find_iter(line).map(|m| m.as_str().to_string())).collect();
    if multiset(&const_minus) != multiset(&const_plus) {
        found.insert("constants-data");
    }
    // names only: after masking the machine-made names the changed lines are the same
    if minus.len() == plus.len()
        && minus.iter().map(|x| name_re().replace_all(x, "N").to_string()).collect::<Vec<_>>()
            == plus.iter().map(|x| name_re().replace_all(x, "N").to_string()).collect::<Vec<_>>()
    {
        found.insert("variable-names");
    }
    let result: Vec<String> = CAUSES.iter().map(|(name, _)| *name).filter(|name| found.contains(name)).map(str::to_string).collect();
    if result.is_empty() { vec!["other".to_string()] } else { result }
}

pub fn primary(signal_list: &[String]) -> &str {
    &signal_list[0]
}

/// `is_accepted`: primary accepted AND no open-class signal alongside.
pub fn is_accepted(signal_list: &[String]) -> bool {
    if policy(primary(signal_list)).0 != "accepted" {
        return false;
    }
    signal_list.iter().all(|name| policy(name).0 == "accepted")
}

/// `option_differences`.
pub fn option_differences(header_a: &Map<String, Value>, header_b: &Map<String, Value>) -> Map<String, Value> {
    let empty = Map::new();
    let options_a = header_a.get("options").and_then(Value::as_object).unwrap_or(&empty);
    let options_b = header_b.get("options").and_then(Value::as_object).unwrap_or(&empty);
    let keys: std::collections::BTreeSet<String> = options_a.keys().chain(options_b.keys()).cloned().collect();
    let differing: Vec<String> = keys.into_iter().filter(|key| key != PINNED_OPTION && options_a.get(key) != options_b.get(key)).collect();
    let mut out = Map::new();
    out.insert("differing_other_than_pinned".into(), json!(differing));
    out.insert("pinned_option".into(), json!(PINNED_OPTION));
    out.insert("pinned_in_A".into(), options_a.get(PINNED_OPTION).cloned().unwrap_or(Value::Null));
    out.insert("pinned_in_B".into(), options_b.get(PINNED_OPTION).cloned().unwrap_or(Value::Null));
    out.insert("equal_apart_from_pinned".into(), json!(differing.is_empty()));
    out
}

fn identity(header: &Map<String, Value>) -> Map<String, Value> {
    let engine = header.get("engine").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut out = Map::new();
    for key in ["label", "program_sha256", "function_rows", "path", "options_mode"] {
        out.insert(key.into(), header.get(key).cloned().unwrap_or(Value::Null));
    }
    // python order: label, ghidra_version, hydra_release, program_sha256, function_rows, path, options_mode
    let mut ordered = Map::new();
    ordered.insert("label".into(), out.remove("label").unwrap_or(Value::Null));
    ordered.insert("ghidra_version".into(), engine.get("ghidra_version").cloned().unwrap_or(Value::Null));
    ordered.insert("hydra_release".into(), engine.get("hydra_release").cloned().unwrap_or(Value::Null));
    for key in ["program_sha256", "function_rows", "path", "options_mode"] {
        ordered.insert(key.into(), header.get(key).cloned().unwrap_or(Value::Null));
    }
    ordered
}

/// `compare` — counts only. Err when the captures are not of the same program and path.
pub fn compare(dir_a: &Path, dir_b: &Path, dir_unpinned: Option<&Path>) -> Result<Map<String, Value>, String> {
    let (header_a, rows_a, text_a) = read_capture(dir_a, true)?;
    let (header_b, rows_b, text_b) = read_capture(dir_b, true)?;
    if header_a.get("program_sha256") != header_b.get("program_sha256") {
        return Err("the captures are of different programs (program SHA-256 differs)".to_string());
    }
    if header_a.get("path") != header_b.get("path") {
        return Err(format!(
            "the captures use different decompile paths ({} against {})",
            header_a.get("path").and_then(Value::as_str).unwrap_or("None"),
            header_b.get("path").and_then(Value::as_str).unwrap_or("None")
        ));
    }
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut primary_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut signal_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut pure_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut changed_entries: Vec<String> = Vec::new();
    let mut pure_accepted = 0u64;
    let mut entries: Vec<String> =
        rows_a.keys().chain(rows_b.keys()).cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    entries.sort();
    for entry in &entries {
        let a = rows_a.get(entry).and_then(Value::as_object);
        let b = rows_b.get(entry).and_then(Value::as_object);
        let kind = classify(a, b);
        *counts.entry(kind).or_insert(0) += 1;
        if kind != "changed" {
            continue;
        }
        changed_entries.push(entry.clone());
        let found = signals(text_a[entry].as_str().unwrap(), text_b[entry].as_str().unwrap());
        let first = primary(&found).to_string();
        *primary_counts.entry(CAUSES.iter().map(|(n, _)| *n).find(|n| *n == first).unwrap_or("other")).or_insert(0) += 1;
        if is_accepted(&found) {
            *pure_counts.entry(CAUSES.iter().map(|(n, _)| *n).find(|n| *n == first).unwrap_or("other")).or_insert(0) += 1;
            pure_accepted += 1;
        }
        for name in &found {
            *signal_counts.entry(CAUSES.iter().map(|(n, _)| *n).find(|n| n == name).unwrap_or("other")).or_insert(0) += 1;
        }
    }
    let compared: u64 = counts.values().sum();
    let identical = counts.get("identical").copied().unwrap_or(0) + counts.get("identical_after_normalisation").copied().unwrap_or(0);
    let changed = counts.get("changed").copied().unwrap_or(0);
    let mut report = Map::new();
    report.insert("schema".into(), json!(1));
    report.insert("kind".into(), json!("golden-classification"));
    report.insert("contains_c_text".into(), json!(false));
    report.insert("A".into(), Value::Object(identity(&header_a)));
    report.insert("B".into(), Value::Object(identity(&header_b)));
    report.insert("options".into(), Value::Object(option_differences(&header_a, &header_b)));
    let mut counts_out = Map::new();
    for name in CLASSES {
        counts_out.insert(name.into(), json!(counts.get(name).copied().unwrap_or(0)));
    }
    report.insert("counts".into(), Value::Object(counts_out));
    report.insert("functions_compared".into(), json!(compared));
    let bad_a = text_a.values().filter(|t| bad_re().is_match(t.as_str().unwrap_or(""))).count();
    let bad_b = text_b.values().filter(|t| bad_re().is_match(t.as_str().unwrap_or(""))).count();
    let mut bad = Map::new();
    bad.insert("A".into(), json!(bad_a));
    bad.insert("B".into(), json!(bad_b));
    report.insert("functions_with_bad_data_text".into(), Value::Object(bad));
    report.insert("identical_or_normalised".into(), json!(identical));
    report.insert(
        "match_pct".into(),
        if compared > 0 {
            json!(format!("{:.3}", 100.0 * identical as f64 / compared as f64).parse::<f64>().unwrap())
        } else {
            Value::Null
        },
    );
    report.insert("changed".into(), json!(changed));
    let mut by_primary = Map::new();
    let mut by_signal = Map::new();
    let mut policy_out = Map::new();
    for (name, _description) in CAUSES {
        by_primary.insert(name.into(), json!(primary_counts.get(name).copied().unwrap_or(0)));
        by_signal.insert(name.into(), json!(signal_counts.get(name).copied().unwrap_or(0)));
        let (status, reason) = policy(name);
        let mut item = Map::new();
        item.insert("status".into(), json!(status));
        item.insert("reason".into(), json!(reason));
        item.insert("functions".into(), json!(primary_counts.get(name).copied().unwrap_or(0)));
        policy_out.insert(name.into(), Value::Object(item));
    }
    report.insert("by_primary_cause".into(), Value::Object(by_primary));
    report.insert("by_signal".into(), Value::Object(by_signal));
    report.insert("policy".into(), Value::Object(policy_out));
    report.insert("reported_not_gated".into(), json!(true));
    let candidate: u64 = CAUSES
        .iter()
        .filter(|(name, _)| policy(name).0 == "accepted")
        .map(|(name, _)| primary_counts.get(name).copied().unwrap_or(0))
        .sum();
    report.insert("candidate_accepted_functions".into(), json!(candidate));
    report.insert("accepted_functions".into(), json!(pure_accepted));
    let mut accepted_by = Map::new();
    for (name, _) in CAUSES.iter().filter(|(name, _)| policy(name).0 == "accepted") {
        accepted_by.insert((*name).into(), json!(pure_counts.get(name).copied().unwrap_or(0)));
    }
    report.insert("accepted_by_cause".into(), Value::Object(accepted_by));
    report.insert("open_functions".into(), json!(changed - pure_accepted));
    if let Some(dir_unpinned) = dir_unpinned {
        report.insert("maxBadData_effect".into(), Value::Object(effect(dir_a, dir_unpinned, &rows_a, &rows_b, &changed_entries)?));
    }
    Ok(report)
}

/// `_effect`: how the newer engine's own default for the pinned option changes the comparison.
fn effect(
    dir_a: &Path,
    dir_unpinned: &Path,
    rows_a: &Map<String, Value>,
    rows_b: &Map<String, Value>,
    changed_pinned: &[String],
) -> Result<Map<String, Value>, String> {
    let (header_u, rows_u, text_u) = read_capture(dir_unpinned, true)?;
    let (header_a, _, _) = read_capture(dir_a, false)?;
    if header_u.get("program_sha256") != header_a.get("program_sha256") {
        return Err("the unpinned capture is of a different program".to_string());
    }
    let changed_unpinned: std::collections::BTreeSet<String> = rows_a
        .keys()
        .filter(|entry| classify(rows_a.get(*entry).and_then(Value::as_object), rows_u.get(*entry).and_then(Value::as_object)) == "changed")
        .cloned()
        .collect();
    let pinned_set: std::collections::BTreeSet<String> = changed_pinned.iter().cloned().collect();
    let differ_b_u = rows_b
        .keys()
        .filter(|entry| {
            let kind = classify(rows_b.get(*entry).and_then(Value::as_object), rows_u.get(*entry).and_then(Value::as_object));
            kind != "identical" && kind != "identical_after_normalisation"
        })
        .count();
    let mut out = Map::new();
    out.insert("unpinned".into(), Value::Object(identity(&header_u)));
    out.insert(
        "pinned_option_value_in_unpinned".into(),
        header_u.get("options").and_then(Value::as_object).and_then(|o| o.get(PINNED_OPTION)).cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "functions_with_bad_data_text_unpinned".into(),
        json!(text_u.values().filter(|t| bad_re().is_match(t.as_str().unwrap_or(""))).count()),
    );
    out.insert("changed_vs_A_unpinned".into(), json!(changed_unpinned.len()));
    out.insert("changed_vs_A_pinned".into(), json!(changed_pinned.len()));
    out.insert("changed_only_when_unpinned".into(), json!(changed_unpinned.difference(&pinned_set).count()));
    out.insert("changed_only_when_pinned".into(), json!(pinned_set.difference(&changed_unpinned).count()));
    out.insert("changed_in_both".into(), json!(changed_unpinned.intersection(&pinned_set).count()));
    out.insert("functions_where_pinned_and_unpinned_B_differ".into(), json!(differ_b_u));
    Ok(out)
}

/// `compare_fixtures`: one compare per fixture directory present in both roots.
pub fn compare_fixtures(root_a: &Path, root_b: &Path) -> Result<Map<String, Value>, String> {
    let mut names: Vec<String> = Vec::new();
    if root_a.is_dir() {
        for entry in std::fs::read_dir(root_a).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir()
                && path.join("explicit").join("rows.jsonl").is_file()
                && root_b.join(path.file_name().unwrap()).join("explicit").join("rows.jsonl").is_file()
            {
                names.push(path.file_name().unwrap().to_string_lossy().to_string());
            }
        }
    }
    names.sort();
    let mut per = Map::new();
    for name in &names {
        match compare(&root_a.join(name).join("explicit"), &root_b.join(name).join("explicit"), None) {
            Ok(report) => {
                per.insert(name.clone(), Value::Object(report));
            }
            Err(error) => {
                let mut item = Map::new();
                item.insert("error".into(), json!(error));
                per.insert(name.clone(), Value::Object(item));
            }
        }
    }
    let (mut compared, mut identical, mut changed) = (0u64, 0u64, 0u64);
    for item in per.values() {
        if item.get("counts").is_some() {
            compared += item["functions_compared"].as_u64().unwrap_or(0);
            identical += item["identical_or_normalised"].as_u64().unwrap_or(0);
            changed += item["changed"].as_u64().unwrap_or(0);
        }
    }
    let mut totals = Map::new();
    totals.insert("compared".into(), json!(compared));
    totals.insert("identical".into(), json!(identical));
    totals.insert("changed".into(), json!(changed));
    let mut out = Map::new();
    out.insert("schema".into(), json!(1));
    out.insert("kind".into(), json!("golden-classification-fixtures"));
    out.insert("contains_c_text".into(), json!(false));
    out.insert("reported_not_gated".into(), json!(true));
    out.insert("fixtures".into(), Value::Object(per));
    out.insert("totals".into(), Value::Object(totals));
    Ok(out)
}

/// `render_markdown` — counts-only Markdown.
pub fn render_markdown(report: &Map<String, Value>) -> String {
    if report.get("kind").and_then(Value::as_str) == Some("golden-classification-fixtures") {
        let mut lines =
            vec!["| fixture | compared | identical | changed | match % |".to_string(), "| --- | ---: | ---: | ---: | ---: |".to_string()];
        for (name, item) in report["fixtures"].as_object().unwrap() {
            if item.get("counts").is_some() {
                lines.push(format!(
                    "| {} | {} | {} | {} | {} |",
                    name,
                    item["functions_compared"].as_u64().unwrap_or(0),
                    item["identical_or_normalised"].as_u64().unwrap_or(0),
                    item["changed"].as_u64().unwrap_or(0),
                    item["match_pct"].as_f64().map_or("None".to_string(), |v| v.to_string())
                ));
            } else {
                lines.push(format!("| {name} | error | | | |"));
            }
        }
        return lines.join("\n") + "\n";
    }
    let mut out = vec!["| | A | B |".to_string(), "| --- | --- | --- |".to_string()];
    let render_or_none =
        |v: &Value| if v.is_null() { "None".to_string() } else { v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()) };
    for key in ["label", "ghidra_version", "hydra_release", "function_rows", "options_mode"] {
        out.push(format!("| {} | {} | {} |", key, render_or_none(&report["A"][key]), render_or_none(&report["B"][key])));
    }
    out.push(String::new());
    out.push(format!(
        "Functions compared {}; identical or identical after normalisation {} ({}%); changed {}.",
        report["functions_compared"].as_u64().unwrap_or(0),
        report["identical_or_normalised"].as_u64().unwrap_or(0),
        render_or_none(&report["match_pct"]),
        report["changed"].as_u64().unwrap_or(0)
    ));
    out.push(String::new());
    out.push("| cause | functions | policy | reason |".to_string());
    out.push("| --- | ---: | --- | --- |".to_string());
    for (name, description) in CAUSES {
        let item = &report["policy"][name];
        out.push(format!(
            "| {} ({}) | {} | {} | {} |",
            name,
            description,
            item["functions"].as_u64().unwrap_or(0),
            item["status"].as_str().unwrap_or(""),
            item["reason"].as_str().unwrap_or("")
        ));
    }
    out.push(String::new());
    out.push(format!(
        "Candidate accepted (primary cause is an accepted class): {}. Accepted with no open-class signal alongside: {}. Open: {}. Reported, never gated.",
        report["candidate_accepted_functions"].as_u64().unwrap_or(0),
        report["accepted_functions"].as_u64().unwrap_or(0),
        report["open_functions"].as_u64().unwrap_or(0)
    ));
    if let Some(effect) = report.get("maxBadData_effect") {
        out.push(String::new());
        out.push(format!(
            "Effect of the {} option (the newer engine's default {} against the pinned value):",
            PINNED_OPTION,
            render_or_none(&effect["pinned_option_value_in_unpinned"])
        ));
        out.push(String::new());
        out.push("| | functions |".to_string());
        out.push("| --- | ---: |".to_string());
        for key in [
            "functions_with_bad_data_text_unpinned",
            "changed_vs_A_unpinned",
            "changed_vs_A_pinned",
            "changed_only_when_unpinned",
            "changed_only_when_pinned",
            "changed_in_both",
            "functions_where_pinned_and_unpinned_B_differ",
        ] {
            out.push(format!("| {} | {} |", key, effect[key].as_u64().unwrap_or(0)));
        }
    }
    out.join("\n") + "\n"
}

/// `main`: the CLI — `classify A B [--unpinned U] [--json OUT] [--markdown OUT]` and
/// `fixtures ROOT_A ROOT_B [--json OUT] [--markdown OUT]`. 0 whenever the report was produced,
/// 2 on usage errors and unreadable captures.
pub fn main(argv: &[String]) -> i32 {
    if argv.len() < 3 {
        eprintln!("golden_classify: a command (classify|fixtures) and its arguments are required");
        return 2;
    }
    let command = argv[0].as_str();
    let positional: Vec<&String> = argv[1..].iter().filter(|arg| !arg.starts_with("--")).collect();
    let flag_value =
        |flag: &str| -> Option<String> { argv.iter().position(|arg| arg == flag).and_then(|index| argv.get(index + 1)).cloned() };
    let json_out = flag_value("--json");
    let markdown_out = flag_value("--markdown");
    let unpinned = flag_value("--unpinned");
    let report = match command {
        "classify" if positional.len() >= 2 => {
            compare(Path::new(positional[0]), Path::new(positional[1]), unpinned.as_deref().map(Path::new))
        }
        "fixtures" if positional.len() >= 2 => compare_fixtures(Path::new(positional[0]), Path::new(positional[1])),
        _ => {
            eprintln!("golden_classify: unknown command or missing arguments");
            return 2;
        }
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            eprintln!("golden_classify: {error}");
            return 2;
        }
    };
    // python: json.dumps(report, indent=1, sort_keys=False), files end with one newline
    let text = crate::capture::indent_json_pub(&Value::Object(report.clone()), 1);
    if let Some(out) = &json_out {
        let _ = std::fs::write(out, format!("{text}\n"));
    }
    if let Some(out) = &markdown_out {
        let _ = std::fs::write(out, render_markdown(&report));
    }
    if json_out.is_none() && markdown_out.is_none() {
        println!("{text}");
    }
    0
}
