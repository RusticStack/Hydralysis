//! `options.report` and `options.mode=pair` of `trace`: `trace._report`, `_report_events`, `_rows`, `_pair` and
//! `trace_reports.from_engine_rows`, over the builders of `reports`, `pairing`, `bindings`, `footprint` and `hashes`.
//!
//! An event stays the JSON object `from_engine_rows` makes (a thread generation is the pair `[process, thread]`) until a
//! builder asks for its typed form. A shape the builders do not model (a frame that is a float, a payload that is not an
//! object, ...) is [`Stop::Delegate`]: nothing here guesses at what Python would do with it.

use super::{Step, Stop, Tool, fields, get, object, present, strings_or_null, text_of};
use crate::Error;
use crate::bindings::{BindingTable, Link, LinkEvent, NO_SCRIPT, UNBOUND, link_events_within};
use crate::footprint::footprint_report;
use crate::hashes::{Dictionary, Registry, format_hash, parse_hash};
use crate::pairing::{self, EventId, PairEvent};
use crate::pyfmt::{IntParse, parse_int_base0, parse_int_radix};
use crate::reports::{self, DispatchSite, Event, FieldSpan, Gap, Key, Payload, StaticSite, WriterOptions, truthy};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

const REPORTS: &[&str] = &["survival", "bypass", "writers", "links", "discovery", "names", "footprint"];
const MAX_ROWS: usize = 200_000;
const PAGE: i64 = 1000;
const UNMODELLED: Stop = Stop::Delegate("a report input of a shape this port does not model");

type Row = Map<String, Value>;

/// Which rows a builder reads, decided from the row before it is converted.
enum Rows<'a> {
    All,
    StateOf(&'a str),
    WritesOf(&'a str),
    Edges,
    Objects,
}

fn unmodelled<T>(found: crate::Result<T>) -> Step<T> {
    found.map_err(|error| match error {
        Error::Hash { message, .. } => Stop::Raise { kind: "HashError".into(), message },
        Error::Encode { .. } | Error::Unsupported(_) => UNMODELLED,
    })
}

/// `params[key]`: a key that is absent is the `KeyError` Python raises.
fn required<'p>(params: &'p Row, key: &str) -> Step<&'p Value> {
    params.get(key).ok_or_else(|| Stop::Raise { kind: "KeyError".into(), message: format!("'{key}'") })
}

/// `int(value)` of a report parameter, for the forms a client sends.
fn int_of(value: &Value) -> Step<i64> {
    match value {
        Value::Bool(flag) => Ok(i64::from(*flag)),
        Value::Number(number) => match number.as_i64() {
            Some(whole) => Ok(whole),
            #[allow(clippy::cast_possible_truncation)]
            None => number.as_f64().filter(|float| float.abs() < 9e15).map(|float| float.trunc() as i64).ok_or(UNMODELLED),
        },
        Value::String(text) => match parse_int_radix(text, 10) {
            IntParse::Value(whole) => i64::try_from(whole).map_err(|_| UNMODELLED),
            IntParse::Invalid | IntParse::NotAscii => Err(UNMODELLED),
        },
        _ => Err(UNMODELLED),
    }
}

fn text_list(value: Option<&Value>) -> Step<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(|item| item.as_str().map(str::to_owned).ok_or(UNMODELLED)).collect(),
        Some(_) => Err(UNMODELLED),
    }
}

/// `value or []`, a list.
fn list_or_empty(value: Option<&Value>) -> Step<Vec<Value>> {
    match value.filter(|value| truthy(value)) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(UNMODELLED),
    }
}

// ---- from the engine's rows to the builders' events ---------------------------------------------------------------

/// `from_engine_rows`' `NAMES` and its `rename`.
struct Names(HashMap<i128, Value>);

impl Names {
    fn of(value: Option<&Value>) -> Step<Names> {
        let mut table = HashMap::new();
        match value.filter(|value| truthy(value)) {
            None => {}
            Some(Value::Object(names)) => {
                for (address, name) in names {
                    let IntParse::Value(address) = parse_int_radix(address, 16) else {
                        return Err(UNMODELLED);
                    };
                    table.insert(address, name.clone());
                }
            }
            Some(_) => return Err(UNMODELLED),
        }
        Ok(Names(table))
    }

    fn rename(&self, name: &Value) -> Step<Value> {
        let Some(tail) = name.as_str().and_then(|text| text.strip_prefix("FUN_")) else {
            return Ok(name.clone());
        };
        match parse_int_radix(tail, 16) {
            IntParse::Value(address) => Ok(self.0.get(&address).unwrap_or(name).clone()),
            IntParse::Invalid => Ok(name.clone()),
            IntParse::NotAscii => Err(UNMODELLED),
        }
    }
}

/// The payload of an engine row: JSON text or an object.
fn payload_of(row: &Row) -> Step<Row> {
    match row.get("payload") {
        Some(Value::String(text)) => match serde_json::from_str(text) {
            Ok(Value::Object(payload)) => Ok(payload),
            _ => Err(UNMODELLED),
        },
        Some(Value::Object(payload)) => Ok(payload.clone()),
        Some(other) if truthy(other) => Err(UNMODELLED),
        _ => Ok(Map::new()),
    }
}

/// `from_engine_rows`, one row.
fn event_of_row(row: &Row, names: &Names, symbols: &HashMap<i64, Row>) -> Step<Row> {
    let payload = payload_of(row)?;
    let seq = get(row, "seq");
    let known = seq.as_i64().and_then(|seq| symbols.get(&seq));
    let of_known = |key: &str| known.and_then(|known| known.get(key));
    let function = names.rename(of_known("function").unwrap_or(&Value::Null))?;
    let function = if truthy(&function) { function } else { get(&payload, "site") };
    let mut stack = Vec::new();
    if let Some(entries) = of_known("stack").filter(|entries| truthy(entries)) {
        for entry in entries.as_array().ok_or(UNMODELLED)?.iter().filter(|entry| truthy(entry)) {
            stack.push(names.rename(entry)?);
        }
    }
    let thread = row.get("thread_gen").filter(|thread| !thread.is_null());
    let thread_gen = thread.map_or(Value::Null, |thread| json!([get(row, "process_gen"), thread]));
    // `int(str(payload["rva"]), 0)`: an RVA past 64 bits is not modelled (no module is that large)
    let rva = match payload.get("rva").filter(|rva| !rva.is_null()) {
        None => Value::Null,
        Some(Value::Number(number)) if number.is_i64() => Value::Number(number.clone()),
        Some(value) => {
            let text = crate::pyvalue::str_of(value);
            match parse_int_base0(&text) {
                IntParse::Value(rva) => json!(i64::try_from(rva).map_err(|_| UNMODELLED)?),
                IntParse::Invalid | IntParse::NotAscii => {
                    let shown = crate::pyvalue::repr_str(&text);
                    return Err(raise("ValueError", format!("invalid literal for int() with base 0: {shown}")));
                }
            }
        }
    };
    Ok(fields([
        ("event_id", get(row, "event_id")),
        ("kind", get(row, "kind")),
        ("seq", seq),
        ("frame", get(&payload, "frame")),
        ("phase", get(&payload, "phase")),
        ("role", get(&payload, "role")),
        ("thread_gen", thread_gen),
        ("function", function),
        ("stack", Value::Array(stack)),
        ("va", get(row, "va")),
        ("ours", json!(payload.get("ours").is_some_and(truthy))),
        ("payload", Value::Object(payload)),
        ("rva", rva),
    ]))
}

/// A frame, a thread generation (a pair is a tuple) or a gap's frame.
fn key_of(value: &Value) -> Step<Key> {
    match value {
        Value::Array(items) => items.iter().map(key_of).collect::<Step<Vec<_>>>().map(Key::Tuple),
        other => Key::of(other).map_err(|_| UNMODELLED),
    }
}

fn shared_text(value: Option<&Value>) -> Step<Option<Arc<str>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(Arc::from(text.as_str()))),
        Some(_) => Err(UNMODELLED),
    }
}

/// `payload.get("state_key", payload.get("key")) == field`.
fn key_is(payload: &Row, field: &str) -> bool {
    payload.get("state_key").or_else(|| payload.get("key")).and_then(Value::as_str) == Some(field)
}

fn usable(event: &Row, rows: &Rows<'_>) -> bool {
    let payload = event.get("payload").and_then(Value::as_object);
    let kind = event.get("kind").and_then(Value::as_str);
    match rows {
        Rows::All => true,
        Rows::StateOf(field) => {
            payload.is_some_and(|payload| key_is(payload, field))
                && matches!(kind, Some("core.state.write" | "core.state.read"))
                && event.get("frame").is_some_and(|frame| !frame.is_null())
        }
        Rows::WritesOf(field) => kind == Some("core.state.write") && payload.is_some_and(|payload| key_is(payload, field)),
        Rows::Edges => payload.is_some_and(|payload| payload.contains_key("site") && payload.contains_key("target")),
        Rows::Objects => payload.and_then(|payload| payload.get("object")).is_some_and(|object| object.is_i64() || object.is_u64()),
    }
}

/// `normalize_event(event)`, with the payload keys the builder reads.
fn typed(event: &Row, wanted: &[&'static str], of_field: bool) -> Step<Event> {
    let mut payload = Payload::with_capacity(wanted.len());
    if of_field {
        payload.set_of_field();
    }
    if let Some(from) = event.get("payload").and_then(Value::as_object) {
        for name in wanted {
            if let Some(value) = from.get(*name) {
                payload.insert(name, value.clone());
            }
        }
    }
    let frame = key_of(event.get("frame").unwrap_or(&Value::Null))?;
    let stack = text_list(event.get("stack"))?;
    Ok(Event {
        event_id: get(event, "event_id"),
        kind: shared_text(event.get("kind"))?,
        seq: match event.get("seq") {
            None | Some(Value::Null) => None,
            Some(seq) => Some(seq.as_i64().ok_or(UNMODELLED)?),
        },
        frame,
        phase: shared_text(event.get("phase"))?,
        role: Arc::new(event.get("role").filter(|role| truthy(role)).cloned().unwrap_or(Value::Null)),
        thread_gen: Arc::new(key_of(event.get("thread_gen").unwrap_or(&Value::Null))?),
        function: shared_text(event.get("function").filter(|function| truthy(function)))?,
        stack,
        va: match event.get("va") {
            None | Some(Value::Null) => None,
            Some(va) => Some(va.as_u64().ok_or(UNMODELLED)?),
        },
        ours: event.get("ours").is_some_and(truthy),
        payload,
    })
}

fn typed_events(events: &[Row], wanted: &[&'static str], rows: &Rows<'_>) -> Step<Vec<Event>> {
    let of_field = matches!(rows, Rows::StateOf(_) | Rows::WritesOf(_));
    events.iter().filter(|event| usable(event, rows)).map(|event| typed(event, wanted, of_field)).collect()
}

// ---- the builders -------------------------------------------------------------------------------------------------

fn gaps_of(gaps: &[Value]) -> Step<Vec<Gap>> {
    let mut parsed = Vec::new();
    for gap in gaps {
        let gap = gap.as_object().ok_or(UNMODELLED)?;
        if let Some(frame) = gap.get("frame") {
            let frame = key_of(frame)?;
            if matches!(frame, Key::Tuple(_)) {
                return Err(UNMODELLED);
            }
            parsed.push(Gap::Frame(frame));
        } else if let Some(first) = gap.get("first_frame") {
            let last = gap.get("last_frame").unwrap_or(first);
            parsed.push(Gap::Range(first.as_i64().ok_or(UNMODELLED)?, last.as_i64().ok_or(UNMODELLED)?));
        }
    }
    Ok(parsed)
}

fn text_param<'p>(params: &'p Row, key: &str) -> Step<&'p str> {
    required(params, key)?.as_str().ok_or(UNMODELLED)
}

fn survival(events: &[Row], params: &Row, gaps: &[Value]) -> Step<Value> {
    let field = text_param(params, "field")?;
    let consumer = text_param(params, "consumer")?;
    let phases = text_list(params.get("phases"))?;
    let gaps = gaps_of(gaps)?;
    let typed = typed_events(events, &["value"], &Rows::StateOf(field))?;
    // the tree groups the writes, and the consumer's reads, by frame: a dict key, which a list cannot be
    let keyed = |event: &&Event| event.kind.as_deref() == Some("core.state.write") || event.function.as_deref() == Some(consumer);
    if typed.iter().filter(keyed).any(|event| matches!(event.frame, Key::Tuple(_))) {
        return Err(raise("TypeError", "cannot use 'list' as a dict key (unhashable type: 'list')"));
    }
    Ok(unmodelled(reports::write_survival_tree(&typed, field, consumer, &phases, &gaps, 3))?.to_value())
}

/// `trace_reports._entry`: an int is itself, anything else `int(str(value), 16)`, or nothing.
fn entry_of(value: &Value) -> Step<Option<i128>> {
    match value {
        Value::Null | Value::Number(_) if value.as_i64().is_none() => Ok(None),
        Value::Number(number) => Ok(number.as_i64().map(i128::from)),
        Value::String(text) => match parse_int_radix(text, 16) {
            IntParse::Value(whole) => Ok(Some(whole)),
            IntParse::Invalid => Ok(None),
            IntParse::NotAscii => Err(UNMODELLED),
        },
        _ => Err(UNMODELLED),
    }
}

fn writers(events: &[Row], params: &Row) -> Step<Value> {
    let mut sites = Vec::new();
    for site in list_or_empty(params.get("static_sites"))? {
        let site = site.as_object().ok_or(UNMODELLED)?;
        sites.push(StaticSite {
            function: get(site, "function"),
            function_name: get(site, "function_name"),
            site: get(site, "site"),
            instruction: get(site, "instruction"),
            entry: site.get("function").map_or(Ok(None), entry_of)?,
        });
    }
    let span = FieldSpan {
        object: int_of(required(params, "object")?)?,
        offset: int_of(required(params, "offset")?)?,
        size: int_of(required(params, "size")?)?,
    };
    let mut table = HashMap::new();
    if let Some(names) = params.get("names").filter(|names| truthy(names)) {
        for (address, name) in names.as_object().ok_or(UNMODELLED)? {
            table.insert(entry_of(&Value::String(address.clone()))?, name.as_str().ok_or(UNMODELLED)?.to_owned());
        }
    }
    let write_kinds = ["core.state.write".to_owned()];
    let options = WriterOptions { escape_kind: "app.escape", write_kinds: &write_kinds, per_site: 3 };
    let typed = typed_events(events, &["object", "offset", "size", "site", "callee"], &Rows::Objects)?;
    unmodelled(reports::field_writers(&sites, &typed, span, &table, &options))
}

/// The JSON objects of `edges_from_dispatch`, read back as `observed_edges` reads its events.
fn edge_rows(edges: &[Value]) -> Step<Vec<Row>> {
    edges.iter().map(|edge| edge.as_object().cloned().ok_or(UNMODELLED)).collect()
}

fn bypass(events: &[Row], params: &Row) -> Step<Value> {
    let dispatch = object(params.get("dispatch_sites"), "params.dispatch_sites")?;
    let mut receivers = HashMap::new();
    if let Some(given) = params.get("receivers").filter(|given| truthy(given)) {
        for (address, class) in given.as_object().ok_or(UNMODELLED)? {
            receivers.insert(int_of(&Value::String(address.clone()))?, class.clone());
        }
    }
    let mut sites = HashMap::new();
    for (site, info) in &dispatch {
        sites.insert(site.clone(), DispatchSite { slot: get(info.as_object().ok_or(UNMODELLED)?, "slot") });
    }
    let ignore = match params.get("ignore").filter(|ignore| truthy(ignore)) {
        None => Vec::new(),
        some => text_list(some)?,
    };
    let candidates = match params.get("static_candidates") {
        None | Some(Value::Null) => None,
        Some(Value::Object(candidates)) => Some(candidates),
        Some(_) => return Err(UNMODELLED),
    };
    let typed = typed_events(events, &["receiver"], &Rows::All)?;
    let mut class = |receiver: &Value| Ok(receiver.as_i64().and_then(|address| receivers.get(&address)).cloned().unwrap_or(Value::Null));
    let edges = unmodelled(reports::edges_from_dispatch(&typed, &sites, &ignore, candidates, &mut class))?;
    let edges = edge_rows(&edges)?;
    let edges = typed_events(&edges, &["site", "target", "receiver_class", "slot"], &Rows::Edges)?;
    let observed = unmodelled(reports::observed_edges(&edges, candidates, 5))?;
    let listed = observed.get("observed").and_then(Value::as_array).ok_or(UNMODELLED)?;
    let hook = text_param(params, "hook")?;
    let field = text_param(params, "field")?;
    let siblings = text_list(params.get("siblings"))?;
    let writes = typed_events(events, &[], &Rows::WritesOf(field))?;
    let bypassed = unmodelled(reports::hook_bypass(&writes, hook, field, &siblings, listed, 5))?;
    let mut result = fields([("edges", observed)]);
    if let Value::Object(bypassed) = bypassed {
        result.extend(bypassed);
    }
    Ok(Value::Object(result))
}

/// `script_function` from the first word of the script line a VM hook captured.
fn name_script_calls(events: &mut [Row], field: &str) {
    for event in events {
        let Some(Value::Object(payload)) = event.get_mut("payload") else {
            continue;
        };
        let mut line = Some(&*payload).map(|payload| payload as &Row);
        let parts: Vec<&str> = field.split('.').collect();
        let (last, front) = parts.split_last().expect("split gives at least one part");
        for part in front {
            line = line.and_then(|map| map.get(*part)).and_then(Value::as_object);
        }
        let first = line.and_then(|map| map.get(*last)).and_then(Value::as_str).and_then(|text| text.split_whitespace().next());
        if let Some(first) = first.map(str::to_owned) {
            payload.entry("script_function").or_insert(Value::String(first));
        }
    }
}

/// A Python exception of KIND.
fn raise(kind: &str, message: impl Into<String>) -> Stop {
    Stop::Raise { kind: kind.into(), message: message.into() }
}

/// Python's name of a JSON value's type.
fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(number) if number.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `value[key]` in Python: the item, or the `KeyError` / `TypeError` it raises.
fn py_item<'v>(value: &'v Value, key: &str) -> Step<&'v Value> {
    match value {
        Value::Object(map) => map.get(key).ok_or_else(|| raise("KeyError", format!("'{key}'"))),
        Value::String(_) => Err(raise("TypeError", "string indices must be integers, not 'str'")),
        Value::Array(_) => Err(raise("TypeError", "list indices must be integers or slices, not str")),
        other => Err(raise("TypeError", format!("'{}' object is not subscriptable", type_name(other)))),
    }
}

/// `for item in value` in Python: a list's items, an object's keys, a text's characters.
fn py_iter(value: &Value) -> Step<Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items.clone()),
        Value::Object(map) => Ok(map.keys().map(|key| Value::String(key.clone())).collect()),
        Value::String(text) => Ok(text.chars().map(|c| Value::String(c.into())).collect()),
        other => Err(raise("TypeError", format!("'{}' object is not iterable", type_name(other)))),
    }
}

/// The key a value is in a Python dict: equal keys (`1`, `1.0`, `True`) are one key, and a text is never equal to a
/// number. A list or an object is the `TypeError` of an unhashable key. A text is itself (the table's own spelling);
/// any other key starts with a NUL, which no script name in a binding table holds.
fn dict_key(value: &Value) -> Step<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Null => Ok("\0None".into()),
        Value::Bool(flag) => Ok(format!("\0n{}", i64::from(*flag))),
        Value::Number(number) => Ok(match (number.as_i64(), number.as_u64(), number.as_f64()) {
            (Some(whole), _, _) => format!("\0n{whole}"),
            (None, Some(whole), _) => format!("\0n{whole}"),
            #[allow(clippy::cast_possible_truncation)]
            (None, None, Some(float)) if float.fract() == 0.0 && float.abs() < 9e15 => format!("\0n{}", float as i64),
            (None, None, float) => format!("\0f{}", float.unwrap_or_default()),
        }),
        Value::Array(_) | Value::Object(_) => {
            let kind = type_name(value);
            Err(raise("TypeError", format!("cannot use '{kind}' as a dict key (unhashable type: '{kind}')")))
        }
    }
}

/// `int(value[4:], 16)` of a table's RVA: `None` for a value past 64 bits (no event's RVA is that large).
fn table_rva(value: &Value) -> Step<Option<i64>> {
    let digits: String = match value {
        Value::String(text) => text.chars().skip(4).collect(),
        Value::Array(_) => return Err(raise("TypeError", "int() can't convert non-string with explicit base")),
        Value::Object(_) => return Err(raise("KeyError", "slice(4, None, None)")),
        other => return Err(raise("TypeError", format!("'{}' object is not subscriptable", type_name(other)))),
    };
    match parse_int_radix(&digits, 16) {
        IntParse::Value(rva) => Ok(i64::try_from(rva).ok()),
        IntParse::Invalid | IntParse::NotAscii => {
            Err(raise("ValueError", format!("invalid literal for int() with base 16: {}", crate::pyvalue::repr_str(&digits))))
        }
    }
}

/// `by_name` of `link_events`: for each resolved row, its script name (a dict key) and its two RVAs, with the errors
/// Python raises on a table of another shape.
fn binding_table(table: &Value) -> Step<BindingTable> {
    let mut out = BindingTable::default();
    for row in py_iter(py_item(table, "rows")?)? {
        if py_item(&row, "status")? != "resolved" {
            continue;
        }
        let name = dict_key(py_item(&row, "script_name")?)?;
        let native = py_item(&row, "native_rva")?;
        let native_rva = table_rva(native)?;
        let implementation = row.get("implementation_rva").filter(|rva| truthy(rva)).unwrap_or(native);
        let implementation_rva = table_rva(implementation)?;
        out.insert_rvas(&name, [native_rva, implementation_rva].into_iter().flatten());
    }
    Ok(out)
}

/// `str(thread_gen)` of an event: the pair `(process, thread)` or `None`.
fn thread_text(thread: &Value) -> Step<String> {
    let scalar = |value: &Value| match value {
        Value::Null => Ok("None".to_owned()),
        Value::Number(number) if number.is_i64() || number.is_u64() => Ok(number.to_string()),
        _ => Err(UNMODELLED),
    };
    match thread {
        Value::Null => Ok("None".into()),
        Value::Array(pair) if pair.len() == 2 => Ok(format!("({}, {})", scalar(&pair[0])?, scalar(&pair[1])?)),
        _ => Err(UNMODELLED),
    }
}

fn links(events: &mut [Row], params: &Row) -> Step<Value> {
    if let Some(field) = params.get("script_field").filter(|field| truthy(field)) {
        name_script_calls(events, field.as_str().ok_or(UNMODELLED)?);
    }
    // `link_events(events, params["table"], window=int(params.get("window", 8)))`: both arguments before the table is read
    let table = required(params, "table")?;
    let window = int_of(params.get("window").unwrap_or(&json!(8)))?;
    let table = binding_table(table)?;
    let mut spelled: BTreeSet<String> = BTreeSet::new();
    let mut linkable = Vec::new();
    for (index, event) in events.iter().enumerate() {
        let Some(seq) = event.get("seq").filter(|seq| !seq.is_null()) else {
            continue;
        };
        let thread = thread_text(event.get("thread_gen").unwrap_or(&Value::Null))?;
        spelled.insert(thread.clone());
        let script = match event.get("payload").and_then(|payload| payload.get("script_function")).filter(|name| truthy(name)) {
            // `by_name.get(name)`: any hashable name (a number too) is looked up, a list or an object raises
            Some(name) => table.slot(&dict_key(name)?).unwrap_or(UNBOUND),
            None => NO_SCRIPT,
        };
        let entry = event.get("kind").and_then(Value::as_str) == Some("core.function.enter");
        linkable.push((
            seq.as_i64().ok_or(UNMODELLED)?,
            thread,
            entry.then(|| event.get("rva").and_then(Value::as_i64)).flatten(),
            index,
            script,
        ));
    }
    let ranks: BTreeMap<&str, u32> = spelled.iter().zip(0u32..).map(|(text, rank)| (text.as_str(), rank)).collect();
    let linkable: Vec<LinkEvent> = linkable
        .iter()
        .map(|(seq, thread, entry_rva, index, script)| {
            let rank = ranks[thread.as_str()];
            let index = u32::try_from(*index).expect("at most 200,000 events and one page");
            LinkEvent { seq: *seq, entry_rva: *entry_rva, index, thread: rank, rank, script: *script }
        })
        .collect();
    let id_of = |index: u32| get(&events[index as usize], "event_id");
    let name_of = |index: u32| events[index as usize]["payload"]["script_function"].clone();
    let (mut linked, mut unlinked) = (Vec::new(), Vec::new());
    let unseen = format!("no matching native entry within {window} events on the same thread (not observed, or not instrumented)");
    for link in link_events_within(linkable, &table, window) {
        match link {
            Link::Linked { from, to } => linked.push(json!({
                "relation": "observed-call",
                "status": "supported",
                "from": id_of(from),
                "to": id_of(to),
                "script_function": name_of(from),
                "basis": ["binding-table", "same thread order"],
            })),
            Link::NotBound { from } => {
                unlinked.push(json!({"event_id": id_of(from), "script_function": name_of(from), "reason": "not in the binding table"}));
            }
            Link::NotSeen { from } => {
                unlinked.push(json!({"event_id": id_of(from), "script_function": name_of(from), "reason": unseen}));
            }
        }
    }
    Ok(json!({"links": linked, "unlinked": unlinked}))
}

fn footprint(events: &[Row], params: &Row) -> Step<Value> {
    let mut snapshots = Vec::new();
    for key in ["baseline", "control", "intervened", "removed"] {
        snapshots.push(Value::Object(object(params.get(key), &format!("params.{key}"))?));
    }
    let writes: Vec<Value> = events
        .iter()
        .filter(|event| event.get("kind").and_then(Value::as_str) == Some("core.state.write"))
        .map(|event| json!({"event_id": get(event, "event_id"), "site": get(event, "function")}))
        .collect();
    let of = |key: &str| params.get(key).filter(|value| !value.is_null());
    Ok(footprint_report(&snapshots[0], &snapshots[1], &snapshots[2], &snapshots[3], Some(&writes), of("saved"), of("reloaded")))
}

fn names_report(events: &[Row], params: &Row) -> Step<Value> {
    let algorithm = match params.get("algorithm").filter(|algorithm| truthy(algorithm)) {
        Some(algorithm) => text_of(algorithm)?,
        None => "fnv1a64".to_owned(),
    };
    let sources = object(params.get("dictionary"), "params.dictionary")?;
    let registry = Registry::new();
    let spec = match registry.get(&algorithm) {
        Ok(found) => Some(found.algorithm.clone()),
        Err(_) if sources.is_empty() => return Err(UNMODELLED),
        Err(error) => return unmodelled(Err(error)),
    };
    let mut dictionary = Dictionary::new(spec.into_iter().collect(), vec![algorithm.clone()]);
    let mut sorted: Vec<(&String, &Value)> = sources.iter().collect();
    sorted.sort_by_key(|(source, _)| *source);
    for (source, names) in sorted {
        for name in names.as_array().ok_or(UNMODELLED)? {
            unmodelled(dictionary.add(&text_of(name)?, source))?;
        }
    }
    let wanted = super::strings(params.get("fields"), "params.fields")?;
    let mut numbers = BTreeSet::new();
    let mut notes = Vec::new();
    for event in events {
        let Some(payload) = event.get("payload").and_then(Value::as_object) else {
            continue;
        };
        for field in wanted.iter().filter_map(Value::as_str) {
            let Some(value) = payload.get(field).filter(|value| !value.is_object() && !value.is_array()) else {
                continue;
            };
            if let Ok(number) = parse_hash(value) {
                numbers.insert(number);
                notes.push((get(event, "event_id"), field, number));
            }
        }
    }
    let values: Vec<u64> = numbers.into_iter().collect();
    let revision = unmodelled(dictionary.interpretation(&algorithm, &values, None))?;
    let by_hash: HashMap<u64, _> = revision.rows.iter().map(|row| (row.hash, row)).collect();
    let annotations: Vec<Value> = notes
        .into_iter()
        .map(|(event_id, field, number)| {
            let row = by_hash[&number];
            json!({"event_id": event_id, "field": field, "raw": format_hash(number), "status": row.status(), "names": row.names_value()})
        })
        .collect();
    let mut header = revision.header();
    header.insert("counts".into(), revision.counts());
    header.insert("parent".into(), get(params, "parent"));
    let collisions: Vec<Value> = dictionary.collisions().iter().map(crate::hashes::Resolution::to_value).collect();
    let names = dictionary.len();
    Ok(json!({
        "interpretation": header,
        "annotations": annotations,
        "dictionary": {"names": names, "sha256": dictionary.digest(), "collisions": collisions},
        "claim": "interpretation only: the raw values are unchanged in the trace; a revision is a reading of them",
    }))
}

fn discovery(events: &[Row], params: &Row, gaps: Vec<Value>) -> Step<Value> {
    let mut counted: BTreeMap<(&str, &str), i64> = BTreeMap::new();
    for event in events {
        let Some(site) = event.get("function").filter(|site| truthy(site)) else {
            continue;
        };
        let site = site.as_str().ok_or(UNMODELLED)?;
        let kind = event.get("kind").and_then(Value::as_str).ok_or(UNMODELLED)?;
        *counted.entry((site, kind)).or_default() += 1;
    }
    let exercised: Vec<Value> =
        counted.into_iter().map(|((site, kind), count)| json!({"key": site, "kind": kind, "count": count})).collect();
    let candidates = list_or_empty(params.get("candidates"))?;
    if !candidates.iter().all(Value::is_object) {
        return Err(UNMODELLED);
    }
    unmodelled(reports::discovery_report(&exercised, &candidates, &gaps))
}

// ---- the actions --------------------------------------------------------------------------------------------------

/// `trace_pairing.DEFAULT_SPEC`.
fn default_spec() -> Row {
    fields([
        ("owner_sync", json!("app.sync")),
        ("replica_sync", json!("app.sync_recv")),
        ("sync_key", json!("n")),
        ("truth", json!("app.truth")),
        ("mirror", json!("app.mirror")),
        ("extrapolated", json!("app.extrapolated")),
        ("create", json!("app.create")),
        ("key", json!("obj")),
        ("seq", json!("seq")),
        ("value", json!("value")),
        ("gap_factor", json!(5)),
        ("min_gap_ns", json!(200_000_000)),
        ("max_error", Value::Null),
        ("latency_allowance_ns", json!(20_000_000)),
    ])
}

impl Tool<'_> {
    /// One pinned snapshot's pages: `(rows, symbols by seq)`.
    fn report_pages(&self, session: &str, kinds: &Value, with_symbols: &Value) -> Step<(Vec<Row>, HashMap<i64, Row>)> {
        let (mut rows, mut symbols) = (Vec::new(), HashMap::new());
        self.each_page(session, kinds, with_symbols, |page| rows.extend(page.iter().map(|row| (*row).clone())), &mut symbols)?;
        Ok((rows, symbols))
    }

    /// The pages of `_rows`/`_report_events`, one engine reply at a time: ON_ROWS sees each page's rows (every one an object)
    /// while the reply is held, so a caller that keeps less than the rows never holds a whole session of them.
    fn each_page(
        &self,
        session: &str,
        kinds: &Value,
        with_symbols: &Value,
        mut on_rows: impl FnMut(&[&Row]),
        symbols: &mut HashMap<i64, Row>,
    ) -> Step<()> {
        let (mut after, mut up_to) = (Value::Null, Value::Null);
        let mut count = 0usize;
        while count < MAX_ROWS {
            let mut reply = self.client(
                "trace_query",
                fields([
                    ("session", json!(session)),
                    ("kinds", kinds.clone()),
                    ("limit", json!(PAGE)),
                    ("after", after),
                    ("up_to", up_to),
                    ("with_symbols", with_symbols.clone()),
                ]),
            )?;
            let mut page = Vec::new();
            for row in reply
                .get("rows")
                .filter(|listed| truthy(listed))
                .map_or(Ok(&[][..]), |listed| listed.as_array().map(Vec::as_slice).ok_or(UNMODELLED))?
            {
                page.push(row.as_object().ok_or(UNMODELLED)?);
            }
            count += page.len();
            on_rows(&page);
            drop(page);
            if let Some(found) = reply.get_mut("symbols").and_then(|found| found.get_mut("rows")).filter(|entries| truthy(entries)) {
                let Value::Array(entries) = std::mem::take(found) else {
                    return Err(UNMODELLED);
                };
                for entry in entries {
                    let seq = entry.get("seq").and_then(Value::as_i64).ok_or(UNMODELLED)?;
                    let Value::Object(entry) = entry else {
                        return Err(UNMODELLED);
                    };
                    symbols.insert(seq, entry);
                }
            }
            after = reply.remove("next").unwrap_or(Value::Null);
            up_to = reply.remove("up_to").unwrap_or(Value::Null);
            if !truthy(&after) {
                break;
            }
        }
        Ok(())
    }

    /// `_report`: a builder over the session's live data. Every answer carries the revision it read.
    pub(super) fn report(&self, session: &str, options: &Map<String, Value>) -> Step<Value> {
        let kind = options.get("report").and_then(Value::as_str).filter(|kind| REPORTS.contains(kind));
        let Some(kind) = kind else {
            if options.get("report").is_some_and(|report| report.is_array() || report.is_object()) {
                return Err(UNMODELLED);
            }
            return Err(Stop::value_error(format!("options.report is one of: {}", REPORTS.join(", "))));
        };
        let mut params = object(options.get("params"), "options.params")?;
        let info = self.client("trace_info", fields([("session", json!(session))]))?;
        let kinds = strings_or_null(options.get("kinds"), "options.kinds")?;
        let symbols_wanted = present(options, "symbols").cloned().unwrap_or(Value::Null);
        let (rows, symbols) = self.report_pages(session, &kinds, &symbols_wanted)?;
        let names = Names::of(options.get("names"))?;
        let mut events = rows.iter().map(|row| event_of_row(row, &names, &symbols)).collect::<Step<Vec<Row>>>()?;
        let gaps = list_or_empty(params.remove("gaps").as_ref())?;
        let result = match kind {
            "survival" => survival(&events, &params, &gaps)?,
            "writers" => writers(&events, &params)?,
            "bypass" => bypass(&events, &params)?,
            "links" => links(&mut events, &params)?,
            "footprint" => footprint(&events, &params)?,
            "names" => names_report(&events, &params)?,
            _ => {
                let mut all = list_or_empty(info.get("gaps"))?;
                all.extend(gaps);
                discovery(&events, &params, all)?
            }
        };
        Ok(json!({"report": kind, "result": result, "events_read": events.len(), "revision": get(&info, "revision")}))
    }

    /// `_rows`: every row of KINDS of a session, as `pair_report` reads them. Each page becomes its events while it is held (an
    /// event is a small fraction of its row). Every page is still read before a row that this port does not model is answered,
    /// as when the rows were read first: an engine refusal on a later page comes first.
    fn pair_rows(&self, session: &str, kinds: Vec<Value>, spec_keys: [&str; 4]) -> Step<Vec<PairEvent>> {
        let kinds = Value::Array(kinds);
        let [sync_key, key, seq, value] = spec_keys;
        let (mut out, mut failed, mut names) = (Vec::new(), None, Vec::<Arc<str>>::new());
        let mut convert = |row: &Row| -> Step<PairEvent> {
            let (Some(event_id), Some(kind), Some(time)) = (row.get("event_id"), row.get("kind"), row.get("t_mono_ns")) else {
                return Err(UNMODELLED);
            };
            let parsed;
            let payload = match row.get("payload") {
                Some(Value::String(text)) => {
                    parsed = serde_json::from_str::<Row>(text).map_err(|_| UNMODELLED)?;
                    Some(&parsed)
                }
                Some(Value::Object(payload)) => Some(payload),
                Some(other) if truthy(other) => return Err(UNMODELLED),
                _ => None,
            };
            // a session has a handful of kinds: every event of one kind shares its text
            let kind = kind.as_str().map(|text| match names.iter().find(|known| &***known == text) {
                Some(known) => Arc::clone(known),
                None => {
                    let made: Arc<str> = Arc::from(text);
                    names.push(Arc::clone(&made));
                    made
                }
            });
            let payload = payload.filter(|payload| !payload.is_empty());
            unmodelled(PairEvent::from_parts(kind, EventId::of(Some(event_id.clone())), Some(time), payload, sync_key, key, seq, value))
        };
        let mut ignored = HashMap::new();
        self.each_page(
            session,
            &kinds,
            &Value::Null,
            |page| {
                if failed.is_some() {
                    return;
                }
                out.reserve(page.len());
                for row in page {
                    match convert(row) {
                        Ok(event) => out.push(event),
                        Err(stop) => {
                            failed = Some(stop);
                            return;
                        }
                    }
                }
            },
            &mut ignored,
        )?;
        match failed {
            Some(stop) => Err(stop),
            None => Ok(out),
        }
    }

    /// `_pair`: SESSION is the owner, the other the replica; `options.pair` names the event kinds.
    pub(super) fn pair(&self, owner: &str, replica: &str, options: &Map<String, Value>) -> Step<Value> {
        let mut spec = default_spec();
        spec.extend(object(options.get("pair"), "options.pair")?);
        let of = |names: [&str; 3]| names.iter().map(|name| get(&spec, name)).collect::<Vec<Value>>();
        let owner_kinds = of(["owner_sync", "truth", "create"]);
        let replica_kinds = of(["replica_sync", "mirror", "extrapolated"]);
        // a kind that is not text goes to the engine's query as it is, and matches no row in the report
        let text = |name: &str| spec.get(name).and_then(Value::as_str).ok_or(UNMODELLED);
        let keys = [text("sync_key")?, text("key")?, text("seq")?, text("value")?];
        let owner_events = self.pair_rows(owner, owner_kinds, keys)?;
        let replica_events = self.pair_rows(replica, replica_kinds, keys)?;
        let report = unmodelled(pairing::pair_report(&owner_events, &replica_events, &Value::Object(spec.clone())))?;
        let Value::Object(mut report) = report else {
            return Err(UNMODELLED);
        };
        for (name, session) in [("owner", owner), ("replica", replica)] {
            let info = self.client("trace_info", fields([("session", json!(session))]))?;
            report.insert(name.into(), json!({"session": session, "revision": get(&info, "revision")}));
        }
        Ok(Value::Object(report))
    }
}
