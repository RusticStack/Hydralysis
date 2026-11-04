//! The tool bodies the host answers itself, built on `hy-pe`, `hy-query`, `hy-store` and `hy-engine`.
//!
//! `native_call` follows `hydralysis.api.call`: a reply, a refusal worded as the Python server words the exception, or
//! [`Outcome::Delegate`] for what only Python can answer. Delegation is never a guess at an error text: a tool whose body
//! needs a part that is not in Rust yet, an image or argument the Rust readers do not model exactly, and an I/O or SQLite
//! failure go to the worker, whose reply is the reference.

use hy_engine::api;
use hy_engine::failure::Failure;
use hy_engine::pytext::{self, Dumps};
use hy_pe::{Image, OpenError, PeError};
use hy_query::prologue;
use hy_store::config::{self, py_path_str, py_str, py_truthy};
use hy_store::evidence::{self, Claim, Ctx, EvidenceError, Filter};
use regex::Regex;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// What the host does with one call.
pub enum Outcome {
    Reply(String),
    /// The exception's `Type: message`, as the tool result text.
    Refused(String),
    Delegate,
}

/// The tools that never need the worker for an ordinary call.
#[cfg(test)]
const NATIVE_TOOLS: [&str; 14] = [
    "fingerprint",
    "imports",
    "disasm",
    "inspect",
    "xrefs",
    "callers",
    "callees",
    "function",
    "bytes",
    "strings",
    "sigscan",
    "prologue",
    "evidence_add",
    "evidence_list",
];

/// Why a body stopped before its reply.
enum Stop {
    Refused(String),
    Delegate,
}

type Step<T> = Result<T, Stop>;

fn value_error(message: impl std::fmt::Display) -> Stop {
    Stop::Refused(format!("ValueError: {message}"))
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Stop {
        match failure {
            Failure::Raise(raise) => {
                Stop::Refused(format!("{}: {}", raise.kind.name(), raise.message))
            }
            Failure::Fallback(_) => Stop::Delegate,
        }
    }
}

impl From<PeError> for Stop {
    fn from(failure: PeError) -> Stop {
        match failure {
            PeError::Value(message) => value_error(message),
            PeError::Overflow(message) => Stop::Refused(format!("OverflowError: {message}")),
            PeError::Format(_) | PeError::Io(_) => Stop::Delegate,
        }
    }
}

impl From<EvidenceError> for Stop {
    fn from(failure: EvidenceError) -> Stop {
        match failure {
            EvidenceError::Value(message) => value_error(message),
            EvidenceError::Integrity(error) => {
                Stop::Refused(format!("EvidenceIntegrityError: {error}"))
            }
            _ => Stop::Delegate,
        }
    }
}

impl From<hy_core::Error> for Stop {
    fn from(_: hy_core::Error) -> Stop {
        Stop::Delegate
    }
}

/// `str(name)` of a tool name that is not a known string.
pub fn shown(name: Option<&Value>) -> String {
    name.map_or_else(|| "None".to_string(), py_str)
}

/// `hydra.set_harness(str(name))`: the label the client's name gives its claims.
pub fn harness_label(name: &Value) -> Option<String> {
    let text = py_str(name);
    let label: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    (!label.is_empty()).then_some(label)
}

/// `str(args.get(key) or "")`.
fn text(args: &Map<String, Value>, key: &str) -> String {
    args.get(key)
        .filter(|value| py_truthy(value))
        .map(py_str)
        .unwrap_or_default()
}

/// `int(args.get(key) or default)`, for a key `_check_call` has bounded.
fn count(args: &Map<String, Value>, key: &str, default: i64) -> Step<i64> {
    match args.get(key).filter(|value| py_truthy(value)) {
        Some(value) => Ok(pytext::py_int_value(value)?),
        None => Ok(default),
    }
}

/// `api._image`: the path checks, then `Image(path)`.
fn image_of(args: &Map<String, Value>) -> Step<Image> {
    let exe = match args.get("exe").filter(|value| py_truthy(value)) {
        Some(value) => py_str(value),
        None => config::env("EXE").unwrap_or_default(),
    };
    if exe.is_empty() {
        return Err(value_error("exe is required"));
    }
    let shown = py_path_str(&exe).ok_or(Stop::Delegate)?;
    let path = Path::new(&shown);
    if !path.is_file() {
        return Err(value_error(format!("exe not found: {shown}")));
    }
    Image::open_checked(path).map_err(|failure| match failure {
        // str(PEFormatError) is the repr of its value
        OpenError::Format(message) => Stop::Refused(format!("PEFormatError: '{message}'")),
        OpenError::Value(message) => value_error(message),
        OpenError::Unsure(_) | OpenError::Io(_) => Stop::Delegate,
    })
}

/// `api._addr` for an address the image can answer alone; a `name:` or `hash:` one reads the address map through
/// `_settings()`, which needs the engine client.
fn address_of(image: &Image, address: Option<&Value>) -> Step<i64> {
    let Some(address) = address else {
        return Err(value_error("address is required"));
    };
    let text = py_str(address);
    match api::parse_address(&text, image.base)? {
        api::Address::Mapped => Err(Stop::Delegate),
        api::Address::Parsed { rva, bare } => {
            let Some(value) = bare.filter(|value| *value >= i128::from(image.base)) else {
                return Ok(rva);
            };
            let value = i64::try_from(value).map_err(|_| Stop::Delegate)?;
            let raw_mapped = image.rva_to_offset(value).is_some();
            if raw_mapped && image.rva_to_offset(rva).is_some() {
                return Err(value_error(api::ambiguous_address(
                    &text,
                    i128::from(value),
                    rva,
                )));
            }
            Ok(if raw_mapped { value } else { rva })
        }
    }
}

/// A pattern whose Python `re` and Rust `regex` meanings agree: plain ASCII with the common operators. Everything else
/// (lookaround, backreferences, named groups, flags, set operations, exotic escapes, an invalid pattern) is Python's.
fn simple_regex(pattern: &str) -> Option<Regex> {
    if !pattern.is_ascii()
        || pattern.contains("(?")
        || pattern.contains("[[")
        || pattern.contains("&&")
        || pattern.contains("~~")
        || pattern.contains("--")
    {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut in_class = false;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                let next = *bytes.get(index + 1)?;
                let class_escape = matches!(next, b'd' | b'w' | b's' | b'D' | b'W' | b'S');
                let boundary = matches!(next, b'b' | b'B');
                let literal = matches!(
                    next,
                    b'.' | b'\\'
                        | b'+'
                        | b'*'
                        | b'?'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'|'
                        | b'^'
                        | b'$'
                        | b'/'
                );
                if !(class_escape
                    || (boundary && !in_class)
                    || literal
                    || (next == b'-' && in_class))
                {
                    return None;
                }
                index += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            byte if byte < 0x20 || byte == 0x7f => return None,
            _ => {}
        }
        index += 1;
    }
    if in_class {
        return None;
    }
    Regex::new(pattern).ok()
}

fn pattern_of(args: &Map<String, Value>) -> Step<String> {
    let pattern = text(args, "pattern");
    simple_regex(&pattern).ok_or(Stop::Delegate)?;
    Ok(pattern)
}

fn fingerprint(args: &Map<String, Value>) -> Step<String> {
    if args.contains_key("limit") || args.contains_key("pattern") {
        return Err(Stop::Delegate);
    }
    let image = image_of(args)?;
    match args.get("detail").map_or(Some("header"), Value::as_str) {
        Some("sections") => Ok(hy_query::tools::sections_text(&image)),
        Some("exports") => Ok(hy_query::tools::exports_text(&image, 200)),
        Some("functions") => Err(Stop::Delegate),
        Some("header") => {
            let json = pytext::dumps(&prologue::fingerprint_json(&image), Dumps::Indent2);
            Ok(format!("{}\n{json}", image.header()))
        }
        _ => Err(value_error(
            "fingerprint detail must be header, sections or exports",
        )),
    }
}

/// The checks of `api.call`'s `prologue` branch, then the table or the single pattern.
fn prologue_tool(args: &Map<String, Value>) -> Step<String> {
    let image = image_of(args)?;
    if let Some(wanted) = args.get("sha256") {
        if api::prologue_sha256(wanted)? != image.fingerprint().sha256 {
            return Err(value_error(
                "prologue table build SHA-256 mismatch; no rows verified",
            ));
        }
    }
    if let Some(wanted) = args.get("image_base") {
        if api::prologue_image_base(wanted)? != i128::from(image.base) {
            return Err(value_error(
                "prologue table image base mismatch; no rows verified",
            ));
        }
    }
    if let Some(checks) = args.get("checks") {
        if args.contains_key("address") || args.contains_key("expect") {
            return Err(value_error("use checks or a single address/expect pair"));
        }
        // the runtime session's live bytes come from the runtime worker
        if args.get("session").is_some_and(py_truthy) {
            return Err(Stop::Delegate);
        }
        let mut delegate = false;
        let mut resolve = |row: &str| {
            let address = Value::String(row.to_string());
            address_of(&image, Some(&address)).map_err(|stop| match stop {
                Stop::Refused(text) if text.starts_with("ValueError: ") => {
                    text["ValueError: ".len()..].to_string()
                }
                _ => {
                    delegate = true;
                    String::new()
                }
            })
        };
        let table = prologue::compare_table(&image, checks, &mut resolve);
        if delegate {
            return Err(Stop::Delegate);
        }
        let result = table?;
        let shown = pytext::dumps(&result, Dumps::Indent2);
        return if result["matched"].as_bool() == Some(true) {
            Ok(shown)
        } else {
            Err(value_error(format!("PROLOGUE TABLE MISMATCH\n{shown}")))
        };
    }
    if !args.get("expect").is_some_and(py_truthy) {
        return Err(value_error("expect is required for a single prologue"));
    }
    let expect = text(args, "expect");
    let expected = prologue::parse_expect(&expect)?;
    if expected.len() > 4096 {
        return Err(value_error("expect must be at most 4096 bytes"));
    }
    let rva = address_of(&image, args.get("address"))?;
    let data = image.read_rva(rva, expected.len() as i64)?;
    let result = format!("{}\n{}", image.header(), prologue::compare(data, &expect)?);
    if result.contains("PROLOGUE MISMATCH") {
        return Err(value_error(result));
    }
    Ok(result)
}

/// `target` or `game`, as `api.call` reads them.
fn target_of(args: &Map<String, Value>) -> String {
    let target = text(args, "target");
    if target.is_empty() {
        text(args, "game")
    } else {
        target
    }
}

fn evidence_add(args: &Map<String, Value>, harness: Option<&str>) -> Step<String> {
    let path = config::evidence_path(&text(args, "db"))?;
    let mut claim = Claim::new(
        &target_of(args),
        &text(args, "build"),
        &text(args, "kind"),
        &text(args, "name"),
        &text(args, "note"),
        &text(args, "source"),
    );
    claim.address = text(args, "address");
    claim.prologue = text(args, "prologue");
    claim.subsystem = text(args, "subsystem");
    claim.supersedes = match args.get("supersedes").filter(|value| !value.is_null()) {
        Some(value) => Some(pytext::py_int_value(value)?),
        None => None,
    };
    claim.from_trace = args
        .get("from_trace")
        .filter(|value| py_truthy(value))
        .cloned();
    let (client, default_harness) = evidence::default_who();
    let who = (client, harness.map_or(default_harness, ToString::to_string));
    let ctx = Ctx {
        who: Some(who),
        now: None,
    };
    Ok(evidence::add_claim(&path, &claim, &ctx)?)
}

fn evidence_list(args: &Map<String, Value>) -> Step<String> {
    let path = config::evidence_path(&text(args, "db"))?;
    let target = target_of(args);
    let subsystem = text(args, "subsystem");
    if args.get("export").is_some_and(py_truthy) {
        let out = text(args, "export");
        if !api::export_path_ok(&out)? {
            return Err(value_error("export must be an absolute path ending in .md"));
        }
        let shown = py_path_str(&out).ok_or(Stop::Delegate)?;
        let written = evidence::export(&path, &PathBuf::from(shown), &target, &subsystem)?;
        return Ok(pytext::dumps(&written, Dumps::Indent2));
    }
    let filter = Filter {
        subsystem,
        address: text(args, "address"),
        build: text(args, "build"),
        include_superseded: args.get("include_superseded").is_some_and(py_truthy),
        ..Filter::default()
    };
    Ok(evidence::list_claims(
        &path,
        &target,
        count(args, "limit", 50)?,
        &filter,
    )?)
}

/// `api._workflow`'s first line: every workflow branch needs a readable configuration.
fn settings() -> Step<Value> {
    Ok(config::load()?)
}

/// The reply of `backend action=help`, generated from `workflow_help.py` by tools/gen_mcp_help.py.
fn backend_help(component: &str) -> Step<String> {
    let help: Value =
        serde_json::from_str(include_str!("../help.json")).map_err(|_| Stop::Delegate)?;
    help[component]
        .as_str()
        .map(ToString::to_string)
        .ok_or(Stop::Delegate)
}

fn backend(args: &Map<String, Value>) -> Step<String> {
    settings()?;
    let component = args
        .get("component")
        .map_or(Some("analysis"), Value::as_str)
        .filter(|component| matches!(*component, "analysis" | "runtime"))
        .ok_or_else(|| value_error("component must be analysis or runtime"))?;
    let options = api::options_bag(args)?;
    let action = args.get("action").map_or(Some("inspect"), Value::as_str);
    match action {
        Some("backups") => {
            api::backups_op(&options)?;
            Err(Stop::Delegate)
        }
        Some("help") => backend_help(component),
        Some("status" | "stop") if component != "analysis" => Err(value_error(
            "status/stop apply to the shared analysis engine",
        )),
        Some("doctor" | "install" | "status" | "stop" | "inspect") => Err(Stop::Delegate),
        _ => Err(value_error(
            "backend action must be inspect, install, status, stop, help, doctor or backups",
        )),
    }
}

fn prepare(args: &Map<String, Value>) -> Step<String> {
    settings()?;
    let action = match args.get("action").map_or(Some("start"), Value::as_str) {
        Some(action @ ("plan" | "start" | "adopt")) => action,
        _ => return Err(value_error("prepare action must be plan, start or adopt")),
    };
    if action != "adopt" {
        if !args.get("exe").is_some_and(py_truthy) {
            return Err(value_error(format!("prepare {action} requires exe")));
        }
        if args.get("install").is_some_and(|value| !value.is_boolean()) {
            return Err(value_error("install must be a boolean"));
        }
    }
    Err(Stop::Delegate)
}

fn job(args: &Map<String, Value>) -> Step<String> {
    let settings = settings()?;
    if !api::options_bag(args)?.is_empty() {
        return Err(Stop::Delegate);
    }
    let id = text(args, "id");
    match args.get("action").map_or(Some("status"), Value::as_str) {
        Some("cancel") if id.is_empty() => Err(value_error("job id is required for cancellation")),
        Some("cancel") => Err(Stop::Delegate),
        Some("status") if id.is_empty() => {
            if count(args, "limit", 20)? > 100 {
                return Err(value_error("job limit must be 1..100"));
            }
            Err(Stop::Delegate)
        }
        Some("status") if matches!(api::job_kind(&id), api::JobKind::Script) => {
            if !api::script_job_id_ok(&id) {
                return Err(value_error("invalid script job id"));
            }
            let root = PathBuf::from(py_str(&settings["root"]));
            let record = config::read_json(&root.join("jobs").join(format!("{id}.json")))?;
            if record.is_empty() {
                return Err(value_error(format!("no script job {id}")));
            }
            Ok(pytext::dumps(&Value::Object(record), Dumps::Indent2))
        }
        Some("status") => Err(Stop::Delegate),
        _ => Err(value_error("job action must be status or cancel")),
    }
}

fn body(name: &str, args: &Map<String, Value>, harness: Option<&str>) -> Step<String> {
    use hy_query::tools;
    // Paging and listing arguments the Rust bodies do not read: only Python knows what they mean.
    if args.contains_key("cursor") || args.contains_key("min_length") {
        return Err(Stop::Delegate);
    }
    match name {
        "fingerprint" => fingerprint(args),
        "imports" => {
            let limit = count(args, "limit", 80)?;
            let pattern = pattern_of(args)?;
            Ok(tools::imports_text(&image_of(args)?, limit, &pattern)?)
        }
        "disasm" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::disasm(&image, rva, count(args, "count", 40)?)?)
        }
        "inspect" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::inspect(&image, rva)?)
        }
        "xrefs" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::xrefs(&image, rva, count(args, "limit", 40)?)?)
        }
        "callers" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::callers(&image, rva, count(args, "limit", 50)?)?)
        }
        "callees" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::callees(&image, rva, count(args, "limit", 30)?)?)
        }
        "function" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            Ok(tools::function_of(&image, rva)?)
        }
        "bytes" => {
            let image = image_of(args)?;
            let rva = address_of(&image, args.get("address"))?;
            let data = image.read_rva(rva, count(args, "size", 32)?)?;
            Ok(format!(
                "{}\n{}",
                image.header(),
                api::hex_bytes_upper_spaced(data)
            ))
        }
        "strings" => {
            let limit = count(args, "limit", 30)?;
            let pattern = pattern_of(args)?;
            Ok(tools::find_strings(&image_of(args)?, &pattern, limit)?)
        }
        "sigscan" => {
            let limit = count(args, "limit", 20)?;
            Ok(tools::sigscan(
                &image_of(args)?,
                &text(args, "pattern"),
                limit,
            )?)
        }
        "prologue" => prologue_tool(args),
        "evidence_add" => evidence_add(args, harness),
        "evidence_list" => evidence_list(args),
        "backend" => backend(args),
        "prepare" => prepare(args),
        "job" => job(args),
        "ghidra_run" => match args.get("options") {
            Some(Value::Null | Value::Object(_)) | None => Err(Stop::Delegate),
            Some(_) => Err(value_error("options must be an object")),
        },
        _ => Err(Stop::Delegate),
    }
}

/// One `tools/call` of a tool in the catalog. HARNESS is the client's label from `initialize`, when it set one.
pub fn native_call(name: &str, arguments: Option<&Value>, harness: Option<&str>) -> Outcome {
    let arguments = arguments.unwrap_or(&Value::Null);
    if let Err(failure) = api::validate_call(
        &Value::String(name.to_string()),
        arguments,
        &[name.to_string()],
    ) {
        return match Stop::from(failure) {
            Stop::Refused(text) => Outcome::Refused(text),
            Stop::Delegate => Outcome::Delegate,
        };
    }
    let empty = Map::new();
    let args = arguments.as_object().unwrap_or(&empty);
    match body(name, args, harness) {
        Ok(text) => Outcome::Reply(text),
        Err(Stop::Refused(text)) => Outcome::Refused(text),
        Err(Stop::Delegate) => Outcome::Delegate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refused(name: &str, arguments: Value) -> String {
        match native_call(name, Some(&arguments), None) {
            Outcome::Refused(text) => text,
            Outcome::Reply(text) => panic!("{name} replied: {text}"),
            Outcome::Delegate => panic!("{name} delegated"),
        }
    }

    #[test]
    fn simple_patterns_compile_and_exotic_ones_are_left_to_python() {
        assert!(simple_regex("Suffix|Wide").is_some());
        assert!(simple_regex("^kernel32\\.dll$").is_some());
        assert!(simple_regex("(?i)abc").is_none());
        assert!(simple_regex("(a)\\1").is_none());
        assert!(simple_regex("[[:alpha:]]").is_none());
        assert!(simple_regex("caf\u{e9}").is_none());
        assert!(simple_regex("a(b").is_none());
    }

    #[test]
    fn the_checks_before_a_tool_are_refused_without_python() {
        assert_eq!(
            refused("imports", json!([])),
            "ValueError: tool arguments must be an object"
        );
        assert_eq!(
            refused("imports", json!({"limit": true})),
            "ValueError: limit must be 1..200"
        );
        assert_eq!(
            refused("disasm", json!({"count": 0})),
            "ValueError: count must be 1..200"
        );
        assert_eq!(
            refused("bytes", json!({"size": 70000})),
            "ValueError: size must be 1..65536"
        );
    }

    #[test]
    fn the_harness_label_is_sanitised_like_set_harness() {
        assert_eq!(
            harness_label(&json!("Claude Code/1.0")),
            Some("Claude Code-1.0".to_string())
        );
        assert_eq!(harness_label(&json!("")), None);
        assert_eq!(harness_label(&json!("x".repeat(80))), Some("x".repeat(64)));
    }

    #[test]
    fn exactly_the_listed_tools_have_no_worker_only_body() {
        assert_eq!(NATIVE_TOOLS.len(), 14);
        for tool in ["ghidra_query", "trace", "runtime"] {
            assert!(!NATIVE_TOOLS.contains(&tool));
            assert!(matches!(
                native_call(tool, Some(&json!({})), None),
                Outcome::Delegate
            ));
        }
    }
}
