//! The tool bodies the host answers itself, built on `hy-pe`, `hy-query`, `hy-store` and `hy-engine`.
//!
//! `native_call` follows `hydralysis.api.call`: a reply, or a refusal worded as the Python server words the exception.
//! There is no Python worker: an input the Rust readers do not model exactly is refused as `NotImplementedError`
//! ([`unmodelled`]), saying what was not modelled, and changes nothing.

use hy_engine::api;
use hy_engine::failure::Failure;
use hy_engine::pytext::{self, Dumps};
use hy_pe::{Image, OpenError, PeError};
use hy_query::prologue;
use hy_store::config::{self, py_path_str, py_str, py_truthy};
use hy_store::evidence::{self, Claim, Ctx, EvidenceError, Filter};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use hy_query::pyre::{self, PyRegex, ReError};

/// What the host does with one call.
pub enum Outcome {
    Reply(String),
    /// The exception's `Type: message`, as the tool result text.
    Refused(String),
}

/// The tools `body` answers (`trace` and `runtime` are `TraceHost`'s).
#[cfg(test)]
const NATIVE_TOOLS: [&str; 21] = [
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
    "prepare",
    "job",
    "backend",
    "ghidra_run",
    "ghidra_query",
    "ghidra_jobs",
    "ida",
];

/// Why a body stopped before its reply.
#[derive(Debug)]
pub(crate) enum Stop {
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
            Failure::Fallback(why) => Stop::Refused(unmodelled(&why)),
        }
    }
}

#[cfg(windows)]
impl From<hy_orch::fail::Fail> for Stop {
    fn from(failure: hy_orch::fail::Fail) -> Stop {
        match failure {
            hy_orch::fail::Fail::Raise { class, message } => {
                Stop::Refused(format!("{class}: {message}"))
            }
            hy_orch::fail::Fail::Delegate(why) => Stop::Refused(unmodelled(&why)),
        }
    }
}

/// The body in `hy-orch`, where it exists (the launcher is Windows only); anywhere else the worker answers.
#[cfg(windows)]
fn orchestrated(
    harness: Option<&str>,
    call: impl FnOnce(&hy_orch::preparation::SelfWorker) -> Result<String, hy_orch::fail::Fail>,
) -> Step<String> {
    if let Some(label) = harness {
        hy_orch::connection::set_harness(label);
    }
    Ok(call(&hy_orch::preparation::SelfWorker)?)
}

impl From<PeError> for Stop {
    fn from(failure: PeError) -> Stop {
        match failure {
            PeError::Value(message) => value_error(message),
            PeError::Overflow(message) => Stop::Refused(format!("OverflowError: {message}")),
            PeError::Format(message) => {
                Stop::Refused(unmodelled(&format!("this image: {message}")))
            }
            PeError::Io(failure) => Stop::Refused(hy_store::pyos::os_error(&failure)),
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
            EvidenceError::Sqlite(failure) => Stop::Refused(format!("OperationalError: {failure}")),
            EvidenceError::Io(failure) => Stop::Refused(hy_store::pyos::os_error(&failure)),
            EvidenceError::Core(failure) => Stop::from(failure),
            EvidenceError::Bundle(failure) => {
                Stop::Refused(unmodelled(&format!("this bundle: {failure}")))
            }
        }
    }
}

impl From<hy_core::Error> for Stop {
    fn from(failure: hy_core::Error) -> Stop {
        use hy_core::Error as E;
        match failure {
            E::Value(message) => value_error(message),
            E::Io(failure) => Stop::Refused(hy_store::pyos::os_error(&failure)),
            E::StoreCorrupt { .. } => Stop::Refused(format!("StoreCorrupt: {failure}")),
            E::LineageCorrupt { .. } => Stop::Refused(format!("LineageCorrupt: {failure}")),
            E::LockBusy { .. } => Stop::Refused(format!("LockBusy: {failure}")),
            E::Json(message) => Stop::Refused(format!("JSONDecodeError: {message}")),
            other => Stop::Refused(format!("RuntimeError: {other}")),
        }
    }
}

/// The refusal of a call whose native body panicked: a bug in this host, reported as one, with nothing handed on.
pub(crate) fn panicked(tool: &str, panic: &(dyn std::any::Any + Send)) -> String {
    let what = panic
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string());
    format!("RuntimeError: the native {tool} body failed (a bug in the host): {what}")
}

/// The refusal of an input the host has no exact answer for. There is no Python worker to hand it to: the call changes
/// nothing and says what was not modelled.
pub(crate) fn unmodelled(why: &str) -> String {
    format!("NotImplementedError: the native host has no exact answer for {why}")
}

/// The command line prints the exception alone: only an MCP refusal says what to call next (`docs/tool-mapping.md`).
static PLAIN_REFUSALS: AtomicBool = AtomicBool::new(false);

/// This process answers as the command line does: from now on a refusal is its `Type: message`.
pub fn plain_refusals() {
    PLAIN_REFUSALS.store(true, Ordering::SeqCst);
}

/// This process answers as the MCP server does: a refusal ends with `next:` and the call to make (the default).
pub fn hinted_refusals() {
    PLAIN_REFUSALS.store(false, Ordering::SeqCst);
}

/// `api.refusal_text`: the refusal DETAIL (`Type: message`), then `next: ` and the call to make when one is known.
pub fn refusal_text(tool: &str, detail: &str, arguments: Option<&Value>) -> String {
    if PLAIN_REFUSALS.load(Ordering::SeqCst) {
        return detail.to_string();
    }
    let message = detail
        .split_once(": ")
        .map_or(detail, |(_, message)| message);
    let hint = api::refusal_next(tool, message, arguments.and_then(Value::as_object));
    if hint.is_empty() {
        detail.to_string()
    } else {
        format!("{detail}\nnext: {hint}")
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
    // `str(Path(exe))`; a device path is shown as given.
    let shown = py_path_str(&exe).unwrap_or_else(|| exe.clone());
    let path = Path::new(&shown);
    if !path.is_file() {
        return Err(value_error(format!("exe not found: {shown}")));
    }
    match Image::open_checked(path) {
        Ok(image) => Ok(image),
        Err(OpenError::Format(message)) => {
            Err(value_error(format!("{shown} is not a PE file: {message}")))
        }
        Err(OpenError::Value(message)) => Err(value_error(message)),
        // pefile reads this image in its own way; the host answers from its own reading (PORTING.md).
        Err(OpenError::Unsure(_)) => Ok(Image::open(path)?),
        Err(OpenError::Io(failure)) => {
            Err(Stop::Refused(hy_store::pyos::open_error(&failure, &shown)))
        }
    }
}

/// `api._cursor`: how many rows to skip. An integer past half of `i64` is Python's, the paging arithmetic must not wrap.
fn cursor_of(args: &Map<String, Value>) -> Step<i64> {
    let refused =
        || value_error("cursor must be the next_cursor of the page before, a non-negative integer");
    let shown = match args.get("cursor") {
        None | Some(Value::Null) => return Ok(0),
        Some(Value::String(value)) if value.is_empty() => return Ok(0),
        Some(Value::Bool(_)) => return Err(refused()),
        Some(value) => py_str(value),
    };
    if shown.is_empty() || !shown.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused());
    }
    match shown.parse::<i64>() {
        Ok(value) if value <= i64::MAX / 2 => Ok(value),
        // past every page: the same empty page an arbitrary Python integer gives
        _ => Ok(i64::MAX / 2),
    }
}

/// The `min_length` of `strings`: an integer, bools refused, as `api.call` checks it.
fn min_length_of(args: &Map<String, Value>) -> Step<i64> {
    match args.get("min_length") {
        None => Ok(4),
        Some(value) => value
            .as_i64()
            .filter(|number| (1..=4096).contains(number))
            .ok_or_else(|| value_error("min_length must be 1..4096")),
    }
}

/// `address_maps.resolve(_settings(), digest, text)`: the RVA and the evidence for the header. `_settings` comes first, so with no engine
/// ready the map is not read and the refusal is about the engine. A map that cannot be read at all is the worker's: its words are the store's.
#[cfg(windows)]
fn mapped_address(digest: &str, text: &str) -> Step<(i64, String)> {
    let resolved = hy_orch::backends::resolved(&settings()?)?;
    let folder = config::root_path(&resolved)?
        .join("address-maps")
        .join(digest);
    let found = hy_engine::address_map::resolve(&folder, digest, text)?.ok_or(Stop::Delegate)?;
    let rva = found["rva"].as_str().ok_or(Stop::Delegate)?;
    let number = rva
        .strip_prefix("0x")
        .and_then(|digits| i64::from_str_radix(digits, 16).ok())
        .ok_or(Stop::Delegate)?;
    Ok((number, mapped_evidence(&found)))
}

#[cfg(not(windows))]
fn mapped_address(_digest: &str, _text: &str) -> Step<(i64, String)> {
    Err(Stop::Delegate)
}

/// `json.dumps` of what `address_maps.resolve` returns, its keys in their order whatever the build does with a `Map`.
#[cfg(windows)]
fn mapped_evidence(found: &Value) -> String {
    let shown = |value: &Value, key: &str| pytext::dumps(&value[key], Dumps::Spaced);
    let rows: Vec<String> = found["evidence"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|row| {
            format!(
                "{{\"rva\": {}, \"source\": {}, \"map_sha256\": {}, \"map_file\": {}}}",
                shown(row, "rva"),
                shown(row, "source"),
                shown(row, "map_sha256"),
                shown(row, "map_file")
            )
        })
        .collect();
    format!(
        "{{\"selector\": {}, \"sha256\": {}, \"rva\": {}, \"evidence\": [{}]}}",
        shown(found, "selector"),
        shown(found, "sha256"),
        shown(found, "rva"),
        rows.join(", ")
    )
}

/// `api._exported_name` for `name:<export>`: the RVA and the evidence for the header, or `None` when the file does not export it.
fn exported_name(image: &Image, text: &str) -> Option<(i64, String)> {
    let name = text.strip_prefix("name:").filter(|name| !name.is_empty())?;
    let found = image
        .exports()
        .into_iter()
        .find(|item| item.name.as_deref() == Some(name))?;
    let selector = pytext::dumps(&Value::String(text.to_string()), Dumps::Spaced);
    let digest = &image.fingerprint().sha256;
    let rva = hy_query::tools::hex(i128::from(found.address));
    let evidence = format!(
        "{{\"selector\": {selector}, \"sha256\": \"{digest}\", \"rva\": \"{rva}\", \"evidence\": [{{\"source\": \"PE export table\"}}]}}"
    );
    Some((i64::from(found.address), evidence))
}

/// `api._addr` for `name:` and `hash:`: the maps, then on a `ValueError` the file's export table, then that `ValueError`.
fn exported_address(image: &Image, text: &str) -> Step<(i64, String)> {
    match mapped_address(&image.fingerprint().sha256, text) {
        Err(Stop::Refused(detail)) if detail.starts_with("ValueError: ") => {
            exported_name(image, text).ok_or(Stop::Refused(detail))
        }
        answer => answer,
    }
}

/// `api._addr`: the RVA and, for a resolved name, the evidence the reply's header cites.
fn resolve_address(image: &Image, address: Option<&Value>) -> Step<(i64, Option<String>)> {
    let Some(address) = address else {
        return Err(value_error("address is required"));
    };
    let text = py_str(address);
    match api::parse_address(&text, image.base)? {
        api::Address::Mapped => {
            let (rva, evidence) = exported_address(image, pytext::py_strip(&text))?;
            Ok((rva, Some(evidence)))
        }
        api::Address::Parsed { rva, bare } => {
            let Some(value) = bare.filter(|value| *value >= i128::from(image.base)) else {
                return Ok((rva, None));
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
            Ok((if raw_mapped { value } else { rva }, None))
        }
    }
}

/// `resolve_address`, keeping the evidence on the image as `_addr` does.
fn address_of(image: &mut Image, address: Option<&Value>) -> Step<i64> {
    let (rva, evidence) = resolve_address(image, address)?;
    image.address_resolution = evidence;
    Ok(rva)
}

/// `api._regex`: the pattern, refused in `re`'s words (`hy_query::pyre`).
fn pattern_of(args: &Map<String, Value>) -> Step<String> {
    let pattern = text(args, "pattern");
    match PyRegex::compile(&pattern, pyre::Case::Sensitive) {
        Ok(_) => Ok(pattern),
        Err(ReError::Pattern(message)) => Err(value_error(format!(
            "pattern is not a valid regular expression: {message}"
        ))),
        Err(ReError::Overflow(message)) => Err(Stop::Refused(format!("OverflowError: {message}"))),
    }
}

fn fingerprint(args: &Map<String, Value>) -> Step<String> {
    use hy_query::tools;
    let image = image_of(args)?;
    match args.get("detail").map_or(Some("header"), Value::as_str) {
        Some("sections") => Ok(tools::sections_text(&image)),
        Some("exports") => {
            let limit = count(args, "limit", 200)?;
            let cursor = cursor_of(args)?;
            Ok(tools::exports_text(
                &image,
                limit,
                cursor,
                &pattern_of(args)?,
            )?)
        }
        Some("functions") => {
            let limit = count(args, "limit", 80)?;
            Ok(tools::functions_text(&image, limit, cursor_of(args)?)?)
        }
        Some("header") => {
            let json = pytext::dumps(&prologue::fingerprint_json(&image), Dumps::Indent2);
            Ok(format!("{}\n{json}", image.header()))
        }
        _ => Err(value_error(
            "fingerprint detail must be header, sections, exports or functions",
        )),
    }
}

/// A runtime session's live bytes: `patches` of the recorder. `Err(None)` hands the whole call to the worker.
pub type LivePatches<'a> = &'a dyn Fn(&Map<String, Value>) -> Result<Value, Option<String>>;

/// `api._live`: each row's live bytes, and who patched them if they differ.
fn with_live_bytes(
    result: &mut Value,
    args: &Map<String, Value>,
    image: &Image,
    live: LivePatches<'_>,
) -> Step<()> {
    let exe = args.get("exe").ok_or(Stop::Delegate)?;
    let exe = py_str(exe);
    let module = exe.rsplit(['/', '\\']).next().unwrap_or(&exe).to_string();
    let listed = result["rows"].as_array().ok_or(Stop::Delegate)?;
    let mut rows = Vec::with_capacity(listed.len());
    for row in listed {
        let rva = row["rva"].as_str().and_then(|text| text.split_once(':'));
        let (Some((_, rva)), Some(actual)) = (rva, row["actual"].as_str()) else {
            return Err(Stop::Delegate);
        };
        rows.push(serde_json::json!({
            "name": row["name"],
            "module": module,
            "rva": rva,
            "size": actual.split_whitespace().count().clamp(1, 64),
        }));
    }
    let options = serde_json::json!({
        "session": py_str(&args["session"]),
        "rows": rows,
        "sha256": image.fingerprint().sha256,
    });
    let options = options.as_object().ok_or(Stop::Delegate)?;
    let found = live(options).map_err(|detail| detail.map_or(Stop::Delegate, Stop::Refused))?;
    let observed = found["rows"].as_array().ok_or(Stop::Delegate)?;
    if let Some(rows) = result["rows"].as_array_mut() {
        for (row, seen) in rows.iter_mut().zip(observed) {
            row["live_bytes"] = seen["live_bytes"].clone();
            row["live_patched"] = seen["patched"].clone();
            if seen.get("patch").is_some_and(py_truthy) {
                row["live_patch"] = seen["patch"].clone();
            }
        }
    }
    result["summary"]["live_patched"] = found["patched"].clone();
    result["live_provenance"] = found["provenance"].clone();
    Ok(())
}

/// `prologue`, with what can answer a runtime session.
pub fn prologue_call(arguments: Option<&Value>, live: LivePatches<'_>) -> Outcome {
    if let Some(early) = argument_check("prologue", arguments) {
        return early;
    }
    let empty = Map::new();
    let args = arguments.and_then(Value::as_object).unwrap_or(&empty);
    match prologue_tool(args, Some(live)) {
        Ok(text) => Outcome::Reply(text),
        Err(Stop::Refused(text)) => Outcome::Refused(refusal_text("prologue", &text, arguments)),
        Err(Stop::Delegate) => Outcome::Refused(refusal_text(
            "prologue",
            &unmodelled("this prologue call"),
            arguments,
        )),
    }
}

/// The checks of `api.call`'s `prologue` branch, then the table or the single pattern.
fn prologue_tool(args: &Map<String, Value>, live: Option<LivePatches<'_>>) -> Step<String> {
    let mut image = image_of(args)?;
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
        let mut delegate = false;
        let mut resolve = |row: &str| {
            let address = Value::String(row.to_string());
            resolve_address(&image, Some(&address))
                .map(|(rva, _)| rva)
                .map_err(|stop| match stop {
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
        let mut result = table?;
        if args.get("session").is_some_and(py_truthy) {
            with_live_bytes(&mut result, args, &image, live.ok_or(Stop::Delegate)?)?;
        }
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
    let rva = address_of(&mut image, args.get("address"))?;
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

/// The reply of `backend action=help`, generated from `workflow_help.py` by tools/gen_mcp_help.py. `options.topic` is one section.
fn backend_help(component: &str, options: &Map<String, Value>) -> Step<String> {
    let help: Value =
        serde_json::from_str(include_str!("../help.json")).map_err(|_| Stop::Delegate)?;
    let shown = |value: &Value| {
        value
            .as_str()
            .map(ToString::to_string)
            .ok_or(Stop::Delegate)
    };
    let Some(topic) = options.get("topic") else {
        return shown(&help[component]);
    };
    // the refusal quotes the topic with repr(): exact for any JSON value but a string holding a non-ASCII character that is
    // not plainly printable (Python escapes those by Unicode category)
    if let Some(name) = topic.as_str() {
        if !name.chars().all(|c| c.is_ascii() || c.is_alphanumeric()) {
            return Err(Stop::Delegate);
        }
        if let Some(reply) = help["topics"][component].get(name) {
            return shown(reply);
        }
    }
    Err(value_error(format!(
        "no help topic {}; topics: {}",
        config::py_repr(topic),
        shown(&help["topic_names"][component])?
    )))
}

fn backend(args: &Map<String, Value>, harness: Option<&str>) -> Step<String> {
    #[cfg(windows)]
    let answer = || orchestrated(harness, |worker| hy_orch::tools::backend(args, worker));
    #[cfg(not(windows))]
    let answer = || {
        let _ = harness;
        Err(Stop::Delegate)
    };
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
            answer()
        }
        Some("help") => backend_help(component, &options),
        Some("status" | "stop") if component != "analysis" => Err(value_error(
            "status/stop apply to the shared analysis engine",
        )),
        Some(action @ ("inspect" | "install")) if component == "runtime" => {
            let Some(path) = crate::trace_tool::native_recorder() else {
                return Err(Stop::Delegate);
            };
            Ok(pytext::dumps(
                &runtime_backend(action, &path),
                Dumps::Indent2,
            ))
        }
        Some("doctor" | "install" | "status" | "stop" | "inspect") => answer(),
        _ => Err(value_error(
            "backend action must be inspect, install, status, stop, help, doctor or backups",
        )),
    }
}

/// `backend inspect` and `install` of `component=runtime`: the recorder is the package's agent library, so there is nothing to
/// fetch and no job to follow. (The Python installed a pinned Frida with pip; see PORTING.md.)
fn runtime_backend(action: &str, library: &Path) -> Value {
    let catalog = crate::catalog::Catalog::load();
    let path = library.to_string_lossy();
    if action == "install" {
        return serde_json::json!({
            "kind": "install", "component": "runtime", "state": "ready", "version": catalog.version, "path": path, "reused": true,
        });
    }
    let mut report = serde_json::json!({
        "ready": true, "component": "runtime", "version": catalog.version, "path": path, "expected_version": catalog.version,
        "catalog": {"epoch": catalog.epoch, "hash": catalog.hash},
    });
    let deprecated = config::deprecations();
    if !deprecated.is_empty() {
        report["deprecated"] = Value::Array(deprecated);
    }
    report
}

fn prepare(args: &Map<String, Value>, harness: Option<&str>) -> Step<String> {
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
    #[cfg(windows)]
    return orchestrated(harness, |worker| hy_orch::tools::prepare(args, worker));
    #[cfg(not(windows))]
    {
        let _ = harness;
        Err(Stop::Delegate)
    }
}

fn job(args: &Map<String, Value>) -> Step<String> {
    let settings = settings()?;
    #[cfg(windows)]
    let answer = || orchestrated(None, |_| hy_orch::tools::job(args));
    #[cfg(not(windows))]
    let answer = || Err(Stop::Delegate);
    if !api::options_bag(args)?.is_empty() {
        return answer();
    }
    let id = text(args, "id");
    match args.get("action").map_or(Some("status"), Value::as_str) {
        Some("cancel") if id.is_empty() => Err(value_error("job id is required for cancellation")),
        Some("cancel") => answer(),
        Some("status") if id.is_empty() => {
            if count(args, "limit", 20)? > 100 {
                return Err(value_error("job limit must be 1..100"));
            }
            answer()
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
        Some("status") => answer(),
        _ => Err(value_error("job action must be status or cancel")),
    }
}

fn body(
    name: &str,
    args: &Map<String, Value>,
    harness: Option<&str>,
    cancelled: Option<hy_host::link::Cancel>,
) -> Step<String> {
    use hy_query::tools;
    match name {
        "fingerprint" => fingerprint(args),
        // CLI names, not in the catalog.
        "sections" => Ok(tools::sections_text(&image_of(args)?)),
        "exports" => {
            let image = image_of(args)?;
            let limit = count(args, "limit", 80)?;
            let cursor = cursor_of(args)?;
            Ok(tools::exports_text(
                &image,
                limit,
                cursor,
                &pattern_of(args)?,
            )?)
        }
        "ghidra_scripts" => {
            let settings = settings()?;
            let settings = settings.as_object().ok_or(Stop::Delegate)?;
            hy_host::run::list_scripts(settings, &target_of(args), &text(args, "filter"))
                .map_err(Stop::Refused)
        }
        "imports" => {
            let image = image_of(args)?;
            let limit = count(args, "limit", 80)?;
            let pattern = pattern_of(args)?;
            Ok(tools::imports_text(
                &image,
                limit,
                &pattern,
                cursor_of(args)?,
            )?)
        }
        "disasm" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            Ok(tools::disasm(&image, rva, count(args, "count", 40)?)?)
        }
        "inspect" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            Ok(tools::inspect(&image, rva)?)
        }
        "xrefs" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            let limit = count(args, "limit", 40)?;
            Ok(tools::xrefs(&image, rva, limit, cursor_of(args)?)?)
        }
        "callers" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            let limit = count(args, "limit", 50)?;
            Ok(tools::callers(&image, rva, limit, cursor_of(args)?)?)
        }
        "callees" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            let limit = count(args, "limit", 30)?;
            Ok(tools::callees(&image, rva, limit, cursor_of(args)?)?)
        }
        "function" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            Ok(tools::function_of(&image, rva)?)
        }
        "bytes" => {
            let mut image = image_of(args)?;
            let rva = address_of(&mut image, args.get("address"))?;
            let data = image.read_rva(rva, count(args, "size", 32)?)?;
            Ok(format!(
                "{}\n{}",
                image.header(),
                api::hex_bytes_upper_spaced(data)
            ))
        }
        "strings" => {
            let minimum = min_length_of(args)?;
            let image = image_of(args)?;
            let limit = count(args, "limit", 30)?;
            let pattern = pattern_of(args)?;
            Ok(tools::find_strings(
                &image,
                &pattern,
                limit,
                cursor_of(args)?,
                minimum,
            )?)
        }
        "sigscan" => {
            let image = image_of(args)?;
            let limit = count(args, "limit", 20)?;
            let pattern = text(args, "pattern");
            Ok(tools::sigscan(&image, &pattern, limit, cursor_of(args)?)?)
        }
        "prologue" => prologue_tool(args, None),
        "evidence_add" => evidence_add(args, harness),
        "evidence_list" => evidence_list(args),
        "backend" => backend(args, harness),
        "prepare" => prepare(args, harness),
        "job" => job(args),
        // A CLI name: `_workflow("job", {"limit": int(args.get("limit") or 20)})`.
        "ghidra_jobs" => {
            let limit = count(args, "limit", 20)?;
            job(&Map::from_iter([("limit".to_string(), Value::from(limit))]))
        }
        "ghidra_run" => ghidra_run(args, harness, cancelled),
        "ghidra_query" => ghidra_query(args, harness, cancelled),
        "ida" => Ok(crate::ida_tool::reply_text(&crate::ida_tool::call(
            args, cancelled,
        )?)),
        _ => Err(Stop::Delegate),
    }
}

/// `api._settings`: `backends.resolved(load())`, whose refusal names what is missing. The launcher is Windows only, so anywhere
/// else the worker answers.
pub(crate) fn engine_settings() -> Step<Map<String, Value>> {
    let loaded = settings()?;
    #[cfg(windows)]
    {
        let resolved = hy_orch::backends::resolved(&loaded)?;
        hy_orch::backends::require_native_client(&resolved)?;
        resolved.as_object().cloned().ok_or(Stop::Delegate)
    }
    #[cfg(not(windows))]
    {
        let _ = loaded;
        Err(Stop::Delegate)
    }
}

impl From<hy_host::query::Stop> for Stop {
    fn from(stop: hy_host::query::Stop) -> Stop {
        use hy_host::query::Stop as Query;
        match stop {
            Query::Error(error) => {
                Stop::Refused(format!("{}: {error}", hy_host::jobs::error_class(&error)))
            }
            Query::Refused(detail) => Stop::Refused(detail),
            Query::Defer(reason) => Stop::Refused(format!("DeferDecompile: {reason}")),
            Query::Capacity(capacity) => Stop::Refused(format!("Capacity: {capacity}")),
            Query::NotNative(why) => Stop::Refused(unmodelled(why)),
        }
    }
}

/// `analysis.with_decompile_limits(options, max_result_mb=...)`.
fn with_limit(args: &Map<String, Value>) -> Step<Option<Value>> {
    let options = args.get("options").filter(|value| !value.is_null());
    let Some(limit) = args.get("max_result_mb").filter(|value| !value.is_null()) else {
        return Ok(options.cloned());
    };
    let mut merged = match options {
        None => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err(value_error("options must be an object")),
    };
    if merged
        .get("max_result_mb")
        .is_some_and(|given| given != limit)
    {
        return Err(value_error(
            "max_result_mb is given twice with different values",
        ));
    }
    merged.insert("max_result_mb".into(), limit.clone());
    Ok(Some(Value::Object(merged)))
}

/// `int(args.get(key, default))`.
fn int_or(args: &Map<String, Value>, key: &str, default: i64) -> Step<i64> {
    match args.get(key) {
        Some(value) => Ok(pytext::py_int_value(value)?),
        None => Ok(default),
    }
}

/// `api`'s `ghidra_query` branch over `hy_host::query`, with no worker: `export`, `diff` and the options only Python's readers
/// decide are the exceptions, and they are handed over before anything changes.
fn ghidra_query(
    args: &Map<String, Value>,
    harness: Option<&str>,
    cancelled: Option<hy_host::link::Cancel>,
) -> Step<String> {
    let settings = engine_settings()?;
    if let Some(harness) = harness {
        hy_views::records::set_harness(harness);
    }
    // `api.call`: an export reads its options as they are and answers the job record.
    #[cfg(windows)]
    if args.get("action").and_then(Value::as_str) == Some("export") {
        let started = crate::export_job::start(&settings, &target_of(args), args.get("options"))
            .map_err(|failure| match failure {
                hy_orch::fail::Fail::Delegate(words) => Stop::Refused(format!("OSError: {words}")),
                other => Stop::from(other),
            })?;
        return Ok(crate::export_job::reply_text(&started));
    }
    let call = hy_host::query::Call {
        target: target_of(args),
        action: if args.get("action").is_some_and(py_truthy) {
            text(args, "action")
        } else {
            "decompile".to_string()
        },
        address: text(args, "address"),
        limit: int_or(args, "limit", 40)?,
        cursor: text(args, "cursor"),
        contains: text(args, "contains"),
        timeout_s: int_or(args, "timeout_s", 30)?,
        options: match args.get("action").and_then(Value::as_str) {
            // these two read `options` as they are
            Some("export" | "address_map") => args.get("options").cloned(),
            _ => with_limit(args)?,
        },
    };
    Ok(hy_host::query::ghidra_query(&settings, &call, cancelled)?)
}

/// `api`'s `ghidra_run` branch: who the caller is, the script options, then `userscripts.run` (`hy_host::run`).
fn ghidra_run(
    args: &Map<String, Value>,
    harness: Option<&str>,
    cancelled: Option<hy_host::link::Cancel>,
) -> Step<String> {
    let mut options = match args.get("options") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err(value_error("options must be an object")),
    };
    if !options.is_empty() {
        let isolation = options.get("isolation").filter(|value| !value.is_null());
        if isolation.is_some_and(|value| {
            !matches!(value.as_str(), Some("private" | "shared" | "exclusive"))
        }) {
            return Err(value_error(
                "ghidra_run options.isolation must be private, shared or exclusive",
            ));
        }
        if options
            .get("readonly")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err(value_error("ghidra_run options.readonly must be a boolean"));
        }
    }
    if let Some(harness) = harness {
        hy_views::records::set_harness(harness);
    }
    let who = hy_views::records::identify(&mut options).map_err(value_error)?;
    let settings = engine_settings()?;
    // `[str(item) for item in _list(args.get("args"))]`: None, a line split at whitespace, a list, an object's keys
    let listed: Vec<String> = api::list_of(args.get("args").unwrap_or(&Value::Null))?
        .iter()
        .map(py_str)
        .collect();
    let view = match args.get("view") {
        None => String::new(),
        Some(Value::String(view)) => view.clone(),
        Some(_) => return Err(Stop::Delegate),
    };
    let call = hy_host::run::RunCall {
        target: target_of(args),
        script: text(args, "script"),
        args: listed,
        timeout_s: count(args, "timeout_s", 600)?,
        view,
        options,
    };
    let catalog = hy_engine::api::catalog();
    match hy_host::run::ghidra_run(
        &settings,
        &call,
        &who,
        (catalog.epoch, catalog.hash.as_str()),
        cancelled,
    ) {
        hy_host::run::RunOutcome::Reply(text) => Ok(text),
        hy_host::run::RunOutcome::Refused(detail) => Err(Stop::Refused(detail)),
    }
}

/// What `api._check_call` answers for arguments that do not fit the tool's schema, if it does not let the call through.
pub fn argument_check(name: &str, arguments: Option<&Value>) -> Option<Outcome> {
    let failure = api::validate_call(
        &Value::String(name.to_string()),
        arguments.unwrap_or(&Value::Null),
        &[name.to_string()],
    )
    .err()?;
    Some(match Stop::from(failure) {
        Stop::Refused(text) => Outcome::Refused(refusal_text(name, &text, arguments)),
        Stop::Delegate => Outcome::Refused(refusal_text(
            name,
            &unmodelled(&format!("this {name} call")),
            arguments,
        )),
    })
}

/// One `tools/call` of a tool in the catalog. HARNESS is the client's label from `initialize`, when it set one.
pub fn native_call(
    name: &str,
    arguments: Option<&Value>,
    harness: Option<&str>,
    cancelled: Option<hy_host::link::Cancel>,
) -> Outcome {
    let refused = |detail: String| Outcome::Refused(refusal_text(name, &detail, arguments));
    if let Some(early) = argument_check(name, arguments) {
        return early;
    }
    let arguments = arguments.unwrap_or(&Value::Null);
    let empty = Map::new();
    let args = arguments.as_object().unwrap_or(&empty);
    match body(name, args, harness, cancelled) {
        Ok(text) => Outcome::Reply(text),
        Err(Stop::Refused(text)) => refused(text),
        Err(Stop::Delegate) => refused(unmodelled(&format!("this {name} call"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refused(name: &str, arguments: Value) -> String {
        match native_call(name, Some(&arguments), None, None) {
            Outcome::Refused(text) => text,
            Outcome::Reply(text) => panic!("{name} replied: {text}"),
        }
    }

    #[test]
    fn the_checks_before_a_tool_are_refused_without_python() {
        assert_eq!(
            refused("imports", json!([])),
            "ValueError: tool arguments must be an object"
        );
        assert_eq!(
            refused("imports", json!({"limit": true})),
            "ValueError: limit must be 1..200\nnext: use limit=200 at most and continue with cursor=<next_cursor> from the reply"
        );
        assert_eq!(
            refused("disasm", json!({"count": 0})),
            "ValueError: count must be 1..200\nnext: use count=200 at most; the last line of a disasm reply says where to continue"
        );
        assert_eq!(
            refused("bytes", json!({"size": 70000})),
            "ValueError: size must be 1..65536\nnext: use size=65536 at most and read the rest from the next address"
        );
    }

    #[test]
    fn a_refusal_quotes_the_call_arguments_in_its_next_call() {
        assert_eq!(
            refusal_text("prologue", "ValueError: expect is required for a single prologue", Some(&json!({"exe": "a.exe", "address": "rva:0x10"}))),
            "ValueError: expect is required for a single prologue\nnext: read the bytes first: function exe=a.exe address=rva:0x10, then prologue exe=a.exe address=rva:0x10 expect=\"<hex bytes>\""
        );
        assert_eq!(
            refusal_text("fingerprint", "ValueError: exe is required", None),
            "ValueError: exe is required\nnext: fingerprint exe=<absolute path of a PE>"
        );
        assert_eq!(
            refusal_text("x", "TypeError: nothing known", None),
            "TypeError: nothing known"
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

    /// `trace` and `runtime` are `trace_tool`'s. There is no worker: `native_call` refuses a tool it has no body for
    /// instead of handing it on.
    #[test]
    fn exactly_the_listed_tools_have_a_body_here_and_nothing_is_handed_on() {
        assert_eq!(NATIVE_TOOLS.len(), 21);
        for tool in ["trace", "runtime"] {
            assert!(!NATIVE_TOOLS.contains(&tool));
            let text = refused(tool, json!({}));
            assert!(
                text.starts_with(
                    "NotImplementedError: the native host has no exact answer for this "
                ),
                "{text}"
            );
        }
        assert_eq!(
            unmodelled("this image"),
            "NotImplementedError: the native host has no exact answer for this image"
        );
    }
}
