//! `options.report` and `options.mode=pair` of `trace`, over the builders of `reports`, `pairing`, `bindings`,
//! `footprint` and `hashes`.
//!
//! A row becomes a [`Read`], with only the payload members its report looks at, until a builder asks for its typed form. A shape the builders do not model (a frame that is a float, a payload that is not an object, ...) is
//! [`Stop::Delegate`]: nothing here guesses at an answer.

use super::pages::Shared;
use super::{Step, Stop, Tool, fields, get, object, present, strings_or_null, text_of};
use crate::Error;
use crate::bindings::{BindingTable, Link, LinkEvent, NO_SCRIPT, UNBOUND, link_events_within};
use crate::footprint::footprint_parts;
use crate::hashes::{Dictionary, Registry, format_hash, parse_hash};
use crate::pairing::{self, EventId, PairEvent};
use crate::pyfmt::{IntParse, parse_int_base0, parse_int_radix};
use crate::reports::{self, DispatchSite, Event, FieldSpan, Gap, Key, Payload, StaticSite, WriterOptions, truthy};
use crate::scan::Members;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

const REPORTS: &[&str] = &["survival", "bypass", "writers", "links", "discovery", "names", "footprint"];
const MAX_ROWS: usize = 200_000;
const PAGE: i64 = 1000;
const UNMODELLED: Stop = Stop::Delegate("a report input of a shape this port does not model");

type Row = Map<String, Value>;

/// What `writers` reads of a payload.
const WRITER_MEMBERS: [&str; 5] = ["object", "offset", "size", "site", "callee"];
/// What `observed_edges` reads of an edge.
const EDGE_MEMBERS: [&str; 4] = ["site", "target", "receiver_class", "slot"];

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

/// An absent key is a `KeyError`, as the recordings have it.
fn required<'p>(params: &'p Row, key: &str) -> Step<&'p Value> {
    params.get(key).ok_or_else(|| Stop::Raise { kind: "KeyError".into(), message: format!("'{key}'") })
}

/// A report parameter as Python's `int` reads it, for the forms a client sends.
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

/// A falsy value (`0`, an empty text) counts as an empty list.
fn list_or_empty(value: Option<&Value>) -> Step<Vec<Value>> {
    match value.filter(|value| truthy(value)) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(UNMODELLED),
    }
}

/// The names for `FUN_<address>` functions, by address.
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

/// A JSON value in the space of a text. A report holds a dozen of these for each of up to [`MAX_ROWS`] events, and a
/// [`Value`] is as large as the map it may be.
#[derive(Debug, Clone, PartialEq)]
enum Slim {
    Null,
    Bool(bool),
    Int(i64),
    Text(Box<str>),
    /// A float, an integer past `i64`, a list or an object.
    Other(Box<Value>),
}

impl From<Value> for Slim {
    fn from(value: Value) -> Slim {
        match value {
            Value::Null => Slim::Null,
            Value::Bool(flag) => Slim::Bool(flag),
            Value::String(text) => Slim::Text(text.into_boxed_str()),
            other => match other.as_i64() {
                Some(whole) => Slim::Int(whole),
                None => Slim::Other(Box::new(other)),
            },
        }
    }
}

impl Slim {
    /// A copy of the value at KEY, `null` when there is none.
    fn at(row: &Row, key: &str) -> Slim {
        match row.get(key) {
            None => Slim::Null,
            Some(Value::String(text)) => Slim::Text(text.as_str().into()),
            Some(value) => value.clone().into(),
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Slim::Null => Value::Null,
            Slim::Bool(flag) => Value::Bool(*flag),
            Slim::Int(whole) => Value::from(*whole),
            Slim::Text(text) => Value::String(text.to_string()),
            Slim::Other(value) => (**value).clone(),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Slim::Null)
    }

    fn truthy(&self) -> bool {
        match self {
            Slim::Null => false,
            Slim::Bool(flag) => *flag,
            Slim::Int(whole) => *whole != 0,
            Slim::Text(text) => !text.is_empty(),
            Slim::Other(value) => truthy(value),
        }
    }

    fn as_str(&self) -> Option<&str> {
        if let Slim::Text(text) = self { Some(text) } else { None }
    }

    fn as_i64(&self) -> Option<i64> {
        if let Slim::Int(whole) = self { Some(*whole) } else { None }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Slim::Int(whole) => u64::try_from(*whole).ok(),
            Slim::Other(value) => value.as_u64(),
            _ => None,
        }
    }
}

/// One engine row as the builders read it.
#[derive(Debug, Clone, PartialEq)]
struct Read<'k> {
    event_id: Slim,
    kind: Slim,
    seq: Slim,
    frame: Slim,
    phase: Slim,
    role: Slim,
    /// The process and the thread of a thread generation.
    thread_gen: Option<(Slim, Slim)>,
    function: Slim,
    stack: Vec<Slim>,
    va: Slim,
    ours: bool,
    rva: Option<i64>,
    /// The payload members the report looks at, where the payload has them.
    payload: Vec<(&'k str, Slim)>,
}

impl Read<'_> {
    fn member(&self, name: &str) -> Option<&Slim> {
        self.payload.iter().find(|(known, _)| *known == name).map(|(_, value)| value)
    }
}

/// The payload members every event is read with.
const EVENT_MEMBERS: [&str; 6] = ["frame", "phase", "role", "ours", "site", "rva"];

/// The payload members the report KIND looks at besides those.
fn payload_members<'p>(kind: &str, params: &'p Row) -> Vec<&'p str> {
    match kind {
        "survival" => vec!["state_key", "key", "value"],
        "writers" => WRITER_MEMBERS.to_vec(),
        "bypass" => vec!["state_key", "key", "receiver"],
        "links" => {
            let line = params.get("script_field").and_then(Value::as_str).and_then(|field| field.split('.').next());
            std::iter::once("script_function").chain(line).collect()
        }
        "names" => params.get("fields").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Reads a session's rows page by page, so that no more than one page of them is held.
struct Reader<'k> {
    members: Members<'k>,
    fixed: [usize; EVENT_MEMBERS.len()],
    /// The report's own members, and where each is found.
    kept: Vec<(&'k str, usize)>,
    events: Vec<Read<'k>>,
    /// Why the row after the last event is none. Nothing after it is read: the first bad row is the one answered.
    failed: Option<Failed<'k>>,
}

/// A row that is no event. The two sides of naming its function, which needs the symbols of every page.
enum Failed<'k> {
    Before(Stop),
    After(Box<Read<'k>>, Stop),
}

impl<'k> Reader<'k> {
    fn new(wanted: &[&'k str]) -> Reader<'k> {
        let members = Members::new(EVENT_MEMBERS.into_iter().chain(wanted.iter().copied()));
        let mut kept: Vec<(&str, usize)> = Vec::with_capacity(wanted.len());
        for name in wanted {
            if !kept.iter().any(|(known, _)| known == name) {
                kept.push((name, members.slot(name)));
            }
        }
        Reader { fixed: EVENT_MEMBERS.map(|name| members.slot(name)), members, kept, events: Vec::new(), failed: None }
    }

    fn page(&mut self, rows: &[&Row]) {
        for row in rows {
            if self.failed.is_some() {
                return;
            }
            match self.read(row) {
                Ok(event) => self.events.push(event),
                Err(failed) => self.failed = Some(failed),
            }
        }
    }

    /// ROW without its symbols: `function` is the payload's site, `stack` is empty.
    fn read(&mut self, row: &Row) -> Result<Read<'k>, Failed<'k>> {
        match row.get("payload") {
            Some(Value::String(text)) => {
                if !self.members.read(text.as_bytes()) {
                    return Err(Failed::Before(UNMODELLED));
                }
            }
            Some(Value::Object(payload)) => self.members.read_map(payload),
            Some(other) if truthy(other) => return Err(Failed::Before(UNMODELLED)),
            _ => self.members.clear(),
        }
        let payload =
            self.kept.iter().filter_map(|(name, slot)| self.members.get(*slot).map(|value| (*name, value.clone().into()))).collect();
        let [frame, phase, role, ours, site, rva] = self.fixed.map(|slot| self.members.take(slot).unwrap_or(Value::Null));
        let thread = row.get("thread_gen").filter(|thread| !thread.is_null());
        let mut event = Read {
            event_id: Slim::at(row, "event_id"),
            kind: Slim::at(row, "kind"),
            seq: Slim::at(row, "seq"),
            frame: frame.into(),
            phase: phase.into(),
            role: role.into(),
            thread_gen: thread.map(|thread| (Slim::at(row, "process_gen"), thread.clone().into())),
            function: site.into(),
            stack: Vec::new(),
            va: Slim::at(row, "va"),
            ours: truthy(&ours),
            rva: None,
            payload,
        };
        match rva_of(&rva) {
            Ok(rva) => event.rva = rva,
            Err(stop) => return Err(Failed::After(Box::new(event), stop)),
        }
        Ok(event)
    }

    /// The events with the functions SYMBOLS gives them, or why the first bad row is none.
    fn finish(self, names: &Names, symbols: &HashMap<i64, Row>) -> Step<Vec<Read<'k>>> {
        let mut events = self.events;
        for event in &mut events {
            symbolize(event, names, symbols)?;
        }
        match self.failed {
            None => Ok(events),
            Some(Failed::Before(stop)) => Err(stop),
            Some(Failed::After(mut event, stop)) => {
                symbolize(&mut event, names, symbols)?;
                Err(stop)
            }
        }
    }
}

/// A payload's RVA. Text is read as Python's `int(text, 0)` reads it; one past 64 bits is not modelled (no module is that
/// large).
fn rva_of(rva: &Value) -> Step<Option<i64>> {
    match rva {
        Value::Null => Ok(None),
        Value::Number(number) if number.is_i64() => Ok(number.as_i64()),
        value => {
            let text = crate::pyvalue::str_of(value);
            match parse_int_base0(&text) {
                IntParse::Value(rva) => Ok(Some(i64::try_from(rva).map_err(|_| UNMODELLED)?)),
                IntParse::Invalid | IntParse::NotAscii => {
                    let shown = crate::pyvalue::repr_str(&text);
                    Err(raise("ValueError", format!("invalid literal for int() with base 0: {shown}")))
                }
            }
        }
    }
}

fn symbolize(event: &mut Read<'_>, names: &Names, symbols: &HashMap<i64, Row>) -> Step<()> {
    let Some(known) = event.seq.as_i64().and_then(|seq| symbols.get(&seq)) else {
        return Ok(());
    };
    let function = names.rename(known.get("function").unwrap_or(&Value::Null))?;
    if truthy(&function) {
        event.function = function.into();
    }
    if let Some(entries) = known.get("stack").filter(|entries| truthy(entries)) {
        for entry in entries.as_array().ok_or(UNMODELLED)?.iter().filter(|entry| truthy(entry)) {
            event.stack.push(names.rename(entry)?.into());
        }
    }
    Ok(())
}

/// A frame, a thread generation (a pair is a tuple) or a gap's frame.
fn key_of(value: &Value) -> Step<Key> {
    match value {
        Value::Array(items) => items.iter().map(key_of).collect::<Step<Vec<_>>>().map(Key::Tuple),
        other => Key::of(other).map_err(|_| UNMODELLED),
    }
}

fn key_of_slim(value: &Slim) -> Step<Key> {
    match value {
        Slim::Null => Ok(Key::Null),
        Slim::Bool(flag) => Ok(Key::Bool(*flag)),
        Slim::Int(whole) => Ok(Key::Int(*whole)),
        Slim::Text(text) => Ok(Key::Str(text.to_string())),
        Slim::Other(value) => key_of(value),
    }
}

fn shared_text(value: &Slim) -> Step<Option<Arc<str>>> {
    match value {
        Slim::Null => Ok(None),
        Slim::Text(text) => Ok(Some(Arc::from(&**text))),
        _ => Err(UNMODELLED),
    }
}

fn key_is(event: &Read<'_>, field: &str) -> bool {
    event.member("state_key").or_else(|| event.member("key")).and_then(Slim::as_str) == Some(field)
}

fn usable(event: &Read<'_>, rows: &Rows<'_>) -> bool {
    let kind = event.kind.as_str();
    match rows {
        Rows::All => true,
        Rows::StateOf(field) => {
            key_is(event, field) && matches!(kind, Some("core.state.write" | "core.state.read")) && !event.frame.is_null()
        }
        Rows::WritesOf(field) => kind == Some("core.state.write") && key_is(event, field),
        Rows::Edges => event.member("site").is_some() && event.member("target").is_some(),
        Rows::Objects => event.member("object").is_some_and(|object| object.as_i64().is_some() || object.as_u64().is_some()),
    }
}

/// The typed event, with only the payload keys the builder reads.
fn typed(event: &Read<'_>, wanted: &[&'static str], of_field: bool) -> Step<Event> {
    let mut payload = Payload::with_capacity(wanted.len());
    if of_field {
        payload.set_of_field();
    }
    for name in wanted {
        if let Some(value) = event.member(name) {
            payload.insert(name, value.to_value());
        }
    }
    Ok(Event {
        event_id: event.event_id.to_value(),
        kind: shared_text(&event.kind)?,
        seq: if event.seq.is_null() { None } else { Some(event.seq.as_i64().ok_or(UNMODELLED)?) },
        frame: key_of_slim(&event.frame)?,
        phase: shared_text(&event.phase)?,
        role: Arc::new(if event.role.truthy() { event.role.to_value() } else { Value::Null }),
        thread_gen: Arc::new(match &event.thread_gen {
            None => Key::Null,
            Some((process, thread)) => Key::Tuple(vec![key_of_slim(process)?, key_of_slim(thread)?]),
        }),
        function: if event.function.truthy() { shared_text(&event.function)? } else { None },
        stack: event.stack.iter().map(|entry| entry.as_str().map(str::to_owned).ok_or(UNMODELLED)).collect::<Step<_>>()?,
        va: if event.va.is_null() { None } else { Some(event.va.as_u64().ok_or(UNMODELLED)?) },
        ours: event.ours,
        payload,
    })
}

fn typed_events(events: &[Read<'_>], wanted: &[&'static str], rows: &Rows<'_>) -> Step<Vec<Event>> {
    let of_field = matches!(rows, Rows::StateOf(_) | Rows::WritesOf(_));
    events.iter().filter(|event| usable(event, rows)).map(|event| typed(event, wanted, of_field)).collect()
}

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

fn survival(events: &[Read<'_>], params: &Row, gaps: &[Value]) -> Step<Value> {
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

/// A function's entry address: an integer, or hexadecimal text; `None` for null, a float or other text.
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

fn writers(events: &[Read<'_>], params: &Row) -> Step<Value> {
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
    let typed = typed_events(events, &WRITER_MEMBERS, &Rows::Objects)?;
    unmodelled(reports::field_writers(&sites, &typed, span, &table, &options))
}

/// The JSON objects of `edges_from_dispatch`, read back as `observed_edges` reads its events.
fn edge_rows(edges: &[Value]) -> Step<Vec<Read<'static>>> {
    let edge_of = |edge: &Value| {
        let edge = edge.as_object().ok_or(UNMODELLED)?;
        let payload = edge.get("payload").and_then(Value::as_object);
        let member = |name: &'static str| payload.and_then(|payload| payload.get(name)).map(|value| (name, value.clone().into()));
        Ok(Read {
            event_id: Slim::at(edge, "event_id"),
            kind: Slim::at(edge, "kind"),
            seq: Slim::at(edge, "seq"),
            frame: Slim::at(edge, "frame"),
            phase: Slim::Null,
            role: Slim::Null,
            thread_gen: None,
            function: Slim::Null,
            stack: Vec::new(),
            va: Slim::Null,
            ours: false,
            rva: None,
            payload: EDGE_MEMBERS.into_iter().filter_map(member).collect(),
        })
    };
    edges.iter().map(edge_of).collect()
}

fn bypass(events: &[Read<'_>], params: &Row) -> Step<Value> {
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
    let edges = typed_events(&edges, &EDGE_MEMBERS, &Rows::Edges)?;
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
fn name_script_calls(events: &mut [Read<'_>], field: &str) {
    let mut parts = field.split('.');
    let first = parts.next().expect("split gives at least one part");
    let inner: Vec<&str> = parts.collect();
    for event in events {
        if event.member("script_function").is_some() {
            continue;
        }
        let line = match event.member(first) {
            Some(Slim::Other(value)) => {
                inner.iter().try_fold(&**value, |value, part| value.as_object().and_then(|map| map.get(*part))).and_then(Value::as_str)
            }
            Some(Slim::Text(text)) if inner.is_empty() => Some(&**text),
            _ => None,
        };
        if let Some(word) = line.and_then(|text| text.split_whitespace().next()) {
            let word = Slim::Text(word.into());
            event.payload.push(("script_function", word));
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

/// A table's RVA, the hexadecimal text after `rva:`: `None` for a value past 64 bits (no event's RVA is that large).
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

/// For each resolved row, its script name (a dict key) and its two RVAs, with the errors Python raises on a table of
/// another shape.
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

/// An event's thread generation as Python writes it (`(process, thread)` or `None`): the threads are ordered by this
/// text.
fn thread_text(thread: Option<&(Slim, Slim)>) -> Step<String> {
    let scalar = |value: &Slim| match value {
        Slim::Null => Ok("None".to_owned()),
        Slim::Int(number) => Ok(number.to_string()),
        Slim::Other(value) if value.is_u64() => Ok(value.to_string()),
        _ => Err(UNMODELLED),
    };
    match thread {
        None => Ok("None".into()),
        Some((process, thread)) => Ok(format!("({}, {})", scalar(process)?, scalar(thread)?)),
    }
}

fn links(events: &mut [Read<'_>], params: &Row) -> Step<Value> {
    if let Some(field) = params.get("script_field").filter(|field| truthy(field)) {
        name_script_calls(events, field.as_str().ok_or(UNMODELLED)?);
    }
    // The window is checked before the table is read: the recorded errors come in that order
    let table = required(params, "table")?;
    let window = int_of(params.get("window").unwrap_or(&json!(8)))?;
    let table = binding_table(table)?;
    let mut spelled: BTreeSet<String> = BTreeSet::new();
    let mut linkable = Vec::new();
    for (index, event) in events.iter().enumerate() {
        if event.seq.is_null() {
            continue;
        }
        let thread = thread_text(event.thread_gen.as_ref())?;
        spelled.insert(thread.clone());
        let script = match event.member("script_function").filter(|name| name.truthy()) {
            // any hashable name (a number too) is looked up, a list or an object is an error
            Some(Slim::Text(name)) => table.slot(name).unwrap_or(UNBOUND),
            Some(name) => table.slot(&dict_key(&name.to_value())?).unwrap_or(UNBOUND),
            None => NO_SCRIPT,
        };
        let entry = event.kind.as_str() == Some("core.function.enter");
        linkable.push((event.seq.as_i64().ok_or(UNMODELLED)?, thread, event.rva.filter(|_| entry), index, script));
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
    let id_of = |index: u32| events[index as usize].event_id.to_value();
    let name_of = |index: u32| events[index as usize].member("script_function").map_or(Value::Null, Slim::to_value);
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

/// The footprint, and the attribution every `caused` row holds, apart.
fn footprint(events: &[Read<'_>], params: &Row) -> Step<(Value, Value)> {
    let mut snapshots = Vec::new();
    for key in ["baseline", "control", "intervened", "removed"] {
        snapshots.push(Value::Object(object(params.get(key), &format!("params.{key}"))?));
    }
    let writes: Vec<Value> = events
        .iter()
        .filter(|event| event.kind.as_str() == Some("core.state.write"))
        .map(|event| json!({"event_id": event.event_id.to_value(), "site": event.function.to_value()}))
        .collect();
    let of = |key: &str| params.get(key).filter(|value| !value.is_null());
    Ok(footprint_parts(&snapshots[0], &snapshots[1], &snapshots[2], &snapshots[3], Some(&writes), of("saved"), of("reloaded")))
}

fn names_report(events: &[Read<'_>], params: &Row) -> Step<Value> {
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
        for field in wanted.iter().filter_map(Value::as_str) {
            let Some(value) = event.member(field).map(Slim::to_value).filter(|value| !value.is_object() && !value.is_array()) else {
                continue;
            };
            if let Ok(number) = parse_hash(&value) {
                numbers.insert(number);
                notes.push((event.event_id.to_value(), field, number));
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

fn discovery(events: &[Read<'_>], params: &Row, gaps: Vec<Value>) -> Step<Value> {
    let mut counted: BTreeMap<(&str, &str), i64> = BTreeMap::new();
    for event in events {
        if !event.function.truthy() {
            continue;
        }
        let site = event.function.as_str().ok_or(UNMODELLED)?;
        let kind = event.kind.as_str().ok_or(UNMODELLED)?;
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

/// Where a report stopped reading a session that holds more than [`MAX_ROWS`] rows of the kinds it reads.
struct Stopped {
    read: usize,
    /// The event id of the last row read.
    last: Value,
    /// The rows of those kinds after it.
    unread: u64,
}

impl Stopped {
    /// The reply's statement of the cut: its rows, counts and verdicts hold none of the unread events.
    fn to_value(&self, next: &str) -> Value {
        let after = crate::pyvalue::str_of(&self.last);
        json!({
            "read": self.read,
            "unread": self.unread,
            "last_read": self.last,
            "next": format!(
                "a report reads at most {MAX_ROWS} events of a session: the {} after {after} are in none of its rows, counts or \
                 verdicts; {next}",
                self.unread
            ),
        })
    }
}

impl Tool<'_> {
    /// The session's pages, one engine reply at a time: ON_ROWS sees each page's rows (every one an object) while the
    /// reply is held, so a caller that keeps less than the rows never holds a whole session of them. Reading stops after
    /// [`MAX_ROWS`] rows; the answer is then where it stopped.
    fn each_page(
        &self,
        session: &str,
        kinds: &Value,
        with_symbols: &Value,
        mut on_rows: impl FnMut(&[&Row]),
        symbols: &mut HashMap<i64, Row>,
    ) -> Step<Option<Stopped>> {
        let (mut after, mut up_to) = (Value::Null, Value::Null);
        let (mut count, mut last) = (0usize, Value::Null);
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
            if let Some(row) = page.last() {
                last = row.get("event_id").cloned().unwrap_or(Value::Null);
            }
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
                return Ok(None);
            }
        }
        let total = self.count_rows(session, kinds, &up_to)?;
        Ok(Some(Stopped { read: count, last, unread: total.saturating_sub(count as u64) }))
    }

    /// How many rows of KINDS the session holds at UP_TO, from the engine's counts by kind.
    fn count_rows(&self, session: &str, kinds: &Value, up_to: &Value) -> Step<u64> {
        let (mut total, mut after) = (0u64, Value::Null);
        loop {
            let mut reply = self.client(
                "trace_query",
                fields([
                    ("session", json!(session)),
                    ("kinds", kinds.clone()),
                    ("group_by", json!("kind")),
                    ("limit", json!(PAGE)),
                    ("after", after),
                    ("up_to", up_to.clone()),
                ]),
            )?;
            for group in reply.get("groups").and_then(Value::as_array).ok_or(UNMODELLED)? {
                total += group.get("count").and_then(Value::as_u64).ok_or(UNMODELLED)?;
            }
            after = reply.remove("next").unwrap_or(Value::Null);
            if !truthy(&after) {
                return Ok(total);
            }
        }
    }

    /// [`Self::report_parts`] whole.
    #[cfg(test)]
    pub(super) fn report(&self, session: &str, options: &Map<String, Value>) -> Step<Value> {
        let (mut answer, shared) = self.report_parts(session, options)?;
        if let Some(shared) = shared {
            shared.expand(&mut answer);
        }
        Ok(answer)
    }

    /// A builder over the session's live data. Every answer carries the revision it read. A member every row of a list
    /// holds alike comes apart from the rows.
    pub(super) fn report_parts(&self, session: &str, options: &Map<String, Value>) -> Step<(Value, Option<Shared>)> {
        let kind = options.get("report").and_then(Value::as_str).filter(|kind| REPORTS.contains(kind));
        let Some(kind) = kind else {
            if options.get("report").is_some_and(|report| report.is_array() || report.is_object()) {
                return Err(UNMODELLED);
            }
            return Err(Stop::value_error(format!("options.report is one of: {}", REPORTS.join(", "))));
        };
        let params = object(options.get("params"), "options.params")?;
        let info = self.client("trace_info", fields([("session", json!(session))]))?;
        let kinds = strings_or_null(options.get("kinds"), "options.kinds")?;
        let symbols_wanted = present(options, "symbols").cloned().unwrap_or(Value::Null);
        let wanted = payload_members(kind, &params);
        let (mut reader, mut symbols) = (Reader::new(&wanted), HashMap::new());
        let stopped = self.each_page(session, &kinds, &symbols_wanted, |page| reader.page(page), &mut symbols)?;
        let names = Names::of(options.get("names"))?;
        let mut events = reader.finish(&names, &symbols)?;
        drop(symbols);
        let gaps = list_or_empty(params.get("gaps"))?;
        let mut shared = None;
        let result = match kind {
            "survival" => survival(&events, &params, &gaps)?,
            "writers" => writers(&events, &params)?,
            "bypass" => bypass(&events, &params)?,
            "links" => links(&mut events, &params)?,
            "footprint" => {
                let (result, attribution) = footprint(&events, &params)?;
                shared = Some(Shared { list: &["result", "caused"], key: "attribution", value: attribution });
                result
            }
            "names" => names_report(&events, &params)?,
            _ => {
                let mut all = list_or_empty(info.get("gaps"))?;
                all.extend(gaps);
                discovery(&events, &params, all)?
            }
        };
        let mut answer = json!({"report": kind, "result": result, "events_read": events.len(), "revision": get(&info, "revision")});
        if let Some(stopped) = stopped {
            answer["events_cut"] = stopped.to_value("next: narrow the question with options.kinds (the kinds the report reads)");
        }
        Ok((answer, shared))
    }

    /// Every row of KINDS of a session, as [`pairing::pair_report`] reads them. Each page becomes its events while it is
    /// held (an event is a small fraction of its row). Every page is still read before a row of an unmodelled shape is
    /// answered: an engine refusal on a later page comes first.
    fn pair_rows(&self, session: &str, kinds: Vec<Value>, spec_keys: [&str; 4]) -> Step<(Vec<PairEvent>, Option<Stopped>)> {
        let kinds = Value::Array(kinds);
        let mut members = Members::new(spec_keys);
        let slots = spec_keys.map(|name| members.slot(name));
        let (mut out, mut failed, mut names) = (Vec::new(), None, Vec::<Arc<str>>::new());
        let mut convert = |row: &Row| -> Step<PairEvent> {
            let (Some(event_id), Some(kind), Some(time)) = (row.get("event_id"), row.get("kind"), row.get("t_mono_ns")) else {
                return Err(UNMODELLED);
            };
            let found = match row.get("payload") {
                Some(Value::String(text)) => {
                    if !members.read(text.as_bytes()) {
                        return Err(UNMODELLED);
                    }
                    slots.map(|slot| members.get(slot))
                }
                Some(Value::Object(payload)) => spec_keys.map(|name| payload.get(name)),
                Some(other) if truthy(other) => return Err(UNMODELLED),
                _ => [None; 4],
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
            unmodelled(PairEvent::from_members(kind, EventId::of(Some(event_id.clone())), Some(time), found))
        };
        let mut ignored = HashMap::new();
        let stopped = self.each_page(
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
            None => Ok((out, stopped)),
        }
    }

    /// SESSION is the owner, the other the replica; `options.pair` names the event kinds.
    pub(super) fn pair(&self, owner: &str, replica: &str, options: &Map<String, Value>) -> Step<Value> {
        let mut spec = default_spec();
        spec.extend(object(options.get("pair"), "options.pair")?);
        let of = |names: [&str; 3]| names.iter().map(|name| get(&spec, name)).collect::<Vec<Value>>();
        let owner_kinds = of(["owner_sync", "truth", "create"]);
        let replica_kinds = of(["replica_sync", "mirror", "extrapolated"]);
        // a kind that is not text goes to the engine's query as it is, and matches no row in the report
        let text = |name: &str| spec.get(name).and_then(Value::as_str).ok_or(UNMODELLED);
        let keys = [text("sync_key")?, text("key")?, text("seq")?, text("value")?];
        let (owner_events, owner_stopped) = self.pair_rows(owner, owner_kinds, keys)?;
        let (replica_events, replica_stopped) = self.pair_rows(replica, replica_kinds, keys)?;
        let report = unmodelled(pairing::pair_report(&owner_events, &replica_events, &Value::Object(spec.clone())))?;
        let Value::Object(mut report) = report else {
            return Err(UNMODELLED);
        };
        for (name, session) in [("owner", owner), ("replica", replica)] {
            let info = self.client("trace_info", fields([("session", json!(session))]))?;
            report.insert(name.into(), json!({"session": session, "revision": get(&info, "revision")}));
        }
        let mut cut = Map::new();
        for (name, stopped) in [("owner", owner_stopped), ("replica", replica_stopped)] {
            if let Some(stopped) = stopped {
                cut.insert(name.into(), stopped.to_value("next: pair shorter captures; a pairing reads only the kinds options.pair names"));
            }
        }
        if !cut.is_empty() {
            report.insert("events_cut".into(), Value::Object(cut));
        }
        Ok(Value::Object(report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEPT: [&str; 4] = ["value", "site", "a", "frame"];

    /// [`Reader`]'s event, made from the whole payload and with the symbols at hand.
    fn plain(row: &Row, names: &Names, symbols: &HashMap<i64, Row>) -> Step<Read<'static>> {
        let payload = match row.get("payload") {
            Some(Value::String(text)) => match serde_json::from_str(text) {
                Ok(Value::Object(payload)) => payload,
                _ => return Err(UNMODELLED),
            },
            Some(Value::Object(payload)) => payload.clone(),
            Some(other) if truthy(other) => return Err(UNMODELLED),
            _ => Row::new(),
        };
        let known = row.get("seq").and_then(Value::as_i64).and_then(|seq| symbols.get(&seq));
        let function = names.rename(known.and_then(|known| known.get("function")).unwrap_or(&Value::Null))?;
        let function = if truthy(&function) { function } else { get(&payload, "site") };
        let mut stack = Vec::new();
        if let Some(entries) = known.and_then(|known| known.get("stack")).filter(|entries| truthy(entries)) {
            for entry in entries.as_array().ok_or(UNMODELLED)?.iter().filter(|entry| truthy(entry)) {
                stack.push(names.rename(entry)?.into());
            }
        }
        let thread = get(row, "thread_gen");
        Ok(Read {
            event_id: get(row, "event_id").into(),
            kind: get(row, "kind").into(),
            seq: get(row, "seq").into(),
            frame: get(&payload, "frame").into(),
            phase: get(&payload, "phase").into(),
            role: get(&payload, "role").into(),
            thread_gen: (!thread.is_null()).then(|| (get(row, "process_gen").into(), thread.into())),
            function: function.into(),
            stack,
            va: get(row, "va").into(),
            ours: payload.get("ours").is_some_and(truthy),
            rva: rva_of(&get(&payload, "rva"))?,
            payload: KEPT.into_iter().filter_map(|name| payload.get(name).map(|value| (name, value.clone().into()))).collect(),
        })
    }

    fn rows() -> Vec<Value> {
        let payloads = [
            json!({}),
            json!({"frame": 1, "phase": "update", "role": {"x": 1}, "ours": true, "site": "A::b", "rva": 4096, "value": 1.5, "a": null}),
            json!({"frame": true, "ours": 0, "rva": "0x10", "value": u64::MAX, "unread": [1, {"frame": 9}]}),
            json!({"frame": "f", "ours": [], "rva": null, "site": "", "value": [1], "a": {"b": "c"}}),
            json!({"frame": 2.0, "site": 7, "rva": " 12 "}),
            json!({"rva": "x"}),
            json!({"rva": 1.5}),
            json!({"rva": u64::MAX}),
        ];
        let mut rows: Vec<Value> = Vec::new();
        for (seq, payload) in (0..).zip(&payloads) {
            let row = json!({"event_id": format!("e{seq}"), "kind": "k", "seq": seq, "thread_gen": 3, "process_gen": 1, "va": 5, "payload": payload});
            let mut text = row.clone();
            text["payload"] = Value::String(payload.to_string());
            rows.extend([row, text]);
        }
        for payload in
            [json!(null), json!(""), json!(0), json!(5), json!([1]), json!("[]"), json!("{\"a\": 1"), json!("{\"a\": 1, \"a\": 2}")]
        {
            rows.push(json!({"seq": 1, "thread_gen": [1, 2], "payload": payload}));
        }
        rows.push(json!({}));
        rows.push(json!({"event_id": 4, "kind": 3, "seq": "1", "thread_gen": null, "va": u64::MAX}));
        rows
    }

    #[test]
    fn the_reader_gives_the_events_of_the_whole_payloads() {
        let names = Names::of(Some(&json!({"0x10": "Named"}))).unwrap();
        let tables: [&[(i64, Value)]; 3] = [
            &[],
            &[
                (0, json!({"function": "FUN_10", "stack": ["FUN_10", "", null, "FUN_20", "x"]})),
                (1, json!({"function": "", "stack": null})),
                (2, json!({"function": null, "stack": []})),
            ],
            // a bad name and a bad stack, the second on a row whose RVA is bad too
            &[(1, json!({"function": "FUN_\u{661}"})), (5, json!({"stack": 5}))],
        ];
        let rows = rows();
        let rows: Vec<&Row> = rows.iter().map(|row| row.as_object().expect("a row")).collect();
        let (mut read, mut refused) = (0, 0);
        for table in tables {
            let symbols: HashMap<i64, Row> = table.iter().map(|(seq, row)| (*seq, row.as_object().expect("a row").clone())).collect();
            for (at, row) in rows.iter().enumerate() {
                // alone, and where it is neither the first row nor the last
                for chosen in [vec![*row], vec![rows[2], *row, rows[(at + 5) % rows.len()]]] {
                    let expected: Step<Vec<Read<'_>>> = chosen.iter().map(|row| plain(row, &names, &symbols)).collect();
                    for size in [1, 2, 3] {
                        let mut reader = Reader::new(&KEPT);
                        for page in chosen.chunks(size) {
                            reader.page(page);
                        }
                        let found = reader.finish(&names, &symbols);
                        assert_eq!(format!("{found:?}"), format!("{expected:?}"), "row {at}");
                    }
                    if expected.is_ok() { read += 1 } else { refused += 1 }
                }
            }
        }
        assert!(read > 50 && refused > 30, "{read} read, {refused} refused");
    }

    #[test]
    fn a_slim_value_is_the_value() {
        for value in [
            json!(null),
            json!(true),
            json!(false),
            json!(0),
            json!(-1),
            json!(i64::MAX),
            json!(i64::MIN),
            json!(u64::MAX),
            json!(0.0),
            json!(-0.0),
            json!(1.5),
            json!(""),
            json!("text"),
            json!([]),
            json!([0]),
            json!({}),
            json!({"a": 1}),
        ] {
            let slim = Slim::from(value.clone());
            assert_eq!(slim, Slim::at(&fields([("key", value.clone())]), "key"));
            assert_eq!(slim.to_value().to_string(), value.to_string());
            assert_eq!(slim.truthy(), truthy(&value), "{value}");
            assert_eq!((slim.as_str(), slim.as_i64(), slim.as_u64()), (value.as_str(), value.as_i64(), value.as_u64()));
        }
    }
}
