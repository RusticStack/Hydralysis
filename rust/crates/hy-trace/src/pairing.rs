//! Pairing an owner session with a replica session.
//!
//! Shared sync markers give pairs of timestamps; a least-squares line maps the replica clock onto the owner clock and
//! every owner value is answered `reflected`, `not_reflected` or `unknown`. The arithmetic follows Python's operation for
//! operation (`float` additions in the same order, CPython's compensated `sum`, and its float floor division), so the
//! numbers, and the JSON they serialise to, are the same bits as the recorded ones.
//!
//! The shapes the producers emit are modelled (numeric timestamps up to 2^53, object keys and sequence numbers that are
//! integers, text or `None`, numeric values); anything else is [`Error::Unsupported`].

use crate::{Error, Result};
use serde_json::{Map, Number, Value};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

const MIN_MARKERS: usize = 3;
const MIN_DRIFT_SPAN_NS: f64 = 1_000_000_000.0;
/// Integers beyond this are not exactly representable as `f64`, so they are not modelled.
const EXACT: i64 = 1 << 53;
/// An event list shown in a report is cut at this many ids.
const SHOWN: usize = 20;
const SHOWN_EXTRAPOLATED: usize = 10;

static NULL: Value = Value::Null;

fn unsupported<T>(what: &str) -> Result<T> {
    Err(Error::unsupported(what))
}

/// An `int` or a `float`, with the type kept: `max`, `abs`, subtraction and `//` answer differently for each.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Num {
    Int(i64),
    Float(f64),
}

impl Num {
    fn from_value(value: &Value) -> Result<Num> {
        let Value::Number(number) = value else {
            return unsupported("a number was expected");
        };
        if let Some(v) = number.as_i64() {
            return if v.abs() <= EXACT { Ok(Num::Int(v)) } else { unsupported("integer beyond 2^53") };
        }
        match number.as_f64() {
            Some(v) if number.is_f64() => Ok(Num::Float(v)),
            _ => unsupported("integer beyond 2^53"),
        }
    }

    fn float(self) -> f64 {
        match self {
            Num::Int(v) => v as f64,
            Num::Float(v) => v,
        }
    }

    fn abs(self) -> Num {
        match self {
            Num::Int(v) => Num::Int(v.abs()),
            Num::Float(v) => Num::Float(v.abs()),
        }
    }

    /// `self - other`, an int only when both are.
    fn sub(self, other: Num) -> Result<Num> {
        match (self, other) {
            (Num::Int(a), Num::Int(b)) => a.checked_sub(b).map(Num::Int).ok_or_else(|| Error::unsupported("integer overflow")),
            (a, b) => Ok(Num::Float(a.float() - b.float())),
        }
    }

    /// `self > other` (exact: both are within 2^53).
    fn gt(self, other: Num) -> bool {
        match (self, other) {
            (Num::Int(a), Num::Int(b)) => a > b,
            (a, b) => a.float() > b.float(),
        }
    }

    fn to_value(self) -> Result<Value> {
        match self {
            Num::Int(v) => Ok(Value::from(v)),
            Num::Float(v) => Number::from_f64(v).map(Value::Number).ok_or_else(|| Error::unsupported("non-finite float")),
        }
    }
}

/// `int(x)` for a float: truncation, answered only where the result is a 64-bit integer.
fn trunc(x: f64) -> Result<i64> {
    if x.is_finite() && x.abs() < 9.0e18 { Ok(x as i64) } else { unsupported("int() of a float beyond 64 bits") }
}

fn int_value(x: f64) -> Result<Value> {
    trunc(x).map(Value::from)
}

/// CPython's `sum` over floats (3.12 and later): Neumaier compensated summation, starting from START (the int sum so far).
fn compensated_sum(start: f64, values: impl IntoIterator<Item = f64>) -> f64 {
    let mut sum = start;
    let mut compensation = 0.0_f64;
    for x in values {
        let t = sum + x;
        if sum.abs() >= x.abs() {
            compensation += (sum - t) + x;
        } else {
            compensation += (x - t) + sum;
        }
        sum = t;
    }
    if compensation != 0.0 && compensation.is_finite() {
        sum += compensation;
    }
    sum
}

fn py_sum(values: impl IntoIterator<Item = f64>) -> f64 {
    compensated_sum(0.0, values)
}

/// `sum(numbers)` for ints and floats: exact while the items are ints, compensated once a float is seen.
fn py_sum_nums(values: &[Num]) -> Result<Num> {
    let mut int_sum: i64 = 0;
    let mut index = 0;
    while let Some(Num::Int(v)) = values.get(index) {
        int_sum = int_sum.checked_add(*v).ok_or_else(|| Error::unsupported("integer overflow"))?;
        index += 1;
    }
    if index == values.len() {
        return Ok(Num::Int(int_sum));
    }
    Ok(Num::Float(compensated_sum(int_sum as f64, values[index..].iter().map(|n| n.float()))))
}

/// `a // b` for floats with `b` positive, as CPython's `float_floor_div` computes it.
fn py_floordiv(a: f64, b: f64) -> f64 {
    let modulus = a % b;
    let mut div = (a - modulus) / b;
    if modulus != 0.0 && (b < 0.0) != (modulus < 0.0) {
        div -= 1.0;
    }
    if div != 0.0 {
        let mut floor = div.floor();
        if div - floor > 0.5 {
            floor += 1.0;
        }
        floor
    } else {
        0.0_f64.copysign(a / b)
    }
}

/// A hashable correlation key or sequence number the producers emit.
///
/// Equality and hashing are Python's: `1`, `1.0` and `True` are one key (a dict would hold one of them), each keeping its
/// own `str()`.
#[derive(Debug, Clone)]
pub enum Key {
    Null,
    Int(i64),
    /// An integer above `i64::MAX`.
    Big(u64),
    Bool(bool),
    Float(f64),
    Str(Box<str>),
}

/// What a [`Key`] equals in Python.
#[derive(PartialEq, Eq, Hash)]
enum Class<'k> {
    Null,
    Int(i128),
    Float(u64),
    Str(&'k str),
}

impl Key {
    fn class(&self) -> Class<'_> {
        match self {
            Key::Null => Class::Null,
            Key::Int(v) => Class::Int(i128::from(*v)),
            Key::Big(v) => Class::Int(i128::from(*v)),
            Key::Bool(flag) => Class::Int(i128::from(*flag)),
            // an integral float equals the integer (no float the producers emit is past 2^127)
            #[allow(clippy::cast_possible_truncation)]
            Key::Float(v) if v.fract() == 0.0 && v.abs() < 1.7e38 => Class::Int(*v as i128),
            // 0.0 and -0.0 are integral, so every float here has one bit pattern per value
            Key::Float(v) => Class::Float(v.to_bits()),
            Key::Str(text) => Class::Str(text),
        }
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.class() == other.class()
    }
}

impl Eq for Key {}

impl std::hash::Hash for Key {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.class().hash(state);
    }
}

impl Key {
    /// The key of a JSON scalar (`null`, a number, a boolean or text).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a list or an object (Python: unhashable).
    pub fn from_value(value: &Value) -> Result<Key> {
        match value {
            Value::Null => Ok(Key::Null),
            Value::String(text) => Ok(Key::Str(text.as_str().into())),
            Value::Bool(flag) => Ok(Key::Bool(*flag)),
            Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
                (Some(v), _, _) => Ok(Key::Int(v)),
                (None, Some(v), _) => Ok(Key::Big(v)),
                (None, None, Some(v)) => Ok(Key::Float(v)),
                (None, None, None) => unsupported("a number serde cannot read"),
            },
            _ => unsupported("a key that is a list or an object"),
        }
    }

    /// Python's `str(x)`.
    fn py_str(&self) -> Cow<'_, str> {
        match self {
            Key::Null => "None".into(),
            Key::Int(v) => v.to_string().into(),
            Key::Big(v) => v.to_string().into(),
            Key::Bool(flag) => if *flag { "True" } else { "False" }.into(),
            Key::Float(v) => crate::pyfmt::float_repr(*v).into(),
            Key::Str(text) => Cow::Borrowed(text),
        }
    }
}

/// An event's `t_mono_ns` as the report reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Time {
    /// The event has no `t_mono_ns`.
    Missing,
    At(f64),
    /// Present, but not a number this module models (text, an integer beyond 2^53, ...).
    Unmodelled,
}

/// A payload's value as the report reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reading {
    /// Absent, `None` or anything that is not an `int` or `float` (the report skips it).
    Skipped,
    Number(f64, bool),
    /// An integer beyond 2^53.
    Unmodelled,
}

/// An event's id as read. Producers number their events, so an integer is held inline; anything else is boxed.
#[derive(Debug, Clone, PartialEq)]
pub enum EventId {
    Missing,
    Int(i64),
    Other(Box<Value>),
}

impl EventId {
    /// The id of an event that has VALUE at `event_id` (`None`: no such field).
    pub fn of(value: Option<Value>) -> EventId {
        match value {
            None => EventId::Missing,
            Some(Value::Number(n)) if n.is_i64() => n.as_i64().map_or(EventId::Missing, EventId::Int),
            Some(other) => EventId::Other(Box::new(other)),
        }
    }

    fn value(&self) -> Option<Value> {
        match self {
            EventId::Missing => None,
            EventId::Int(v) => Some(Value::from(*v)),
            EventId::Other(value) => Some((**value).clone()),
        }
    }
}

/// The fields of one trace event that `pair_report` reads (kept small: a session is hundreds of thousands of these).
/// `kind` is shared: a session has a handful of kinds, so a reader hands every event of one kind the same text.
#[derive(Debug, Clone)]
pub struct PairEvent {
    pub kind: Option<Arc<str>>,
    pub event_id: EventId,
    pub t_mono_ns: Time,
    pub sync_key: Key,
    pub object: Key,
    pub seq: Key,
    pub value: Reading,
}

impl PairEvent {
    /// The event as the report reads it, from a JSON object and the payload keys the spec names.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an event that is not an object, a payload that is not an object, or a key of an unmodelled
    /// shape.
    pub fn from_value(event: &Value, sync_key: &str, object: &str, seq: &str, value: &str) -> Result<PairEvent> {
        let map = event.as_object().ok_or_else(|| Error::unsupported("an event that is not an object"))?;
        let payload = match map.get("payload") {
            Some(p) if !is_falsy(p) => Some(p.as_object().ok_or_else(|| Error::unsupported("a payload that is not an object"))?),
            _ => None,
        };
        let kind = map.get("kind").and_then(Value::as_str).map(Arc::from);
        let event_id = EventId::of(map.get("event_id").cloned());
        PairEvent::from_parts(kind, event_id, map.get("t_mono_ns"), payload, sync_key, object, seq, value)
    }

    /// [`PairEvent::from_value`] of an event already taken apart: its kind, id, `t_mono_ns` (`None`: absent) and its payload
    /// (`None`: absent or empty), so a reader of engine rows builds no event object first.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a key of an unmodelled shape.
    #[allow(clippy::too_many_arguments)] // the parts of an event and the four payload keys the spec names
    pub fn from_parts(
        kind: Option<Arc<str>>,
        event_id: EventId,
        t_mono_ns: Option<&Value>,
        payload: Option<&Map<String, Value>>,
        sync_key: &str,
        object: &str,
        seq: &str,
        value: &str,
    ) -> Result<PairEvent> {
        let get = |name: &str| payload.and_then(|p| p.get(name));
        PairEvent::from_members(kind, event_id, t_mono_ns, [get(sync_key), get(object), get(seq), get(value)])
    }

    /// [`PairEvent::from_parts`] of the four payload members themselves: the sync key, the object, the sequence number and the
    /// value.
    pub(crate) fn from_members(
        kind: Option<Arc<str>>,
        event_id: EventId,
        t_mono_ns: Option<&Value>,
        members: [Option<&Value>; 4],
    ) -> Result<PairEvent> {
        let [sync_key, object, seq, value] = members.map(|member| member.unwrap_or(&NULL));
        let reading = match value {
            Value::Number(_) => match Num::from_value(value) {
                Ok(Num::Int(v)) => Reading::Number(v as f64, true),
                Ok(Num::Float(v)) => Reading::Number(v, false),
                Err(_) => Reading::Unmodelled,
            },
            // `isinstance(True, (int, float))`: a boolean is the integer 1 or 0 in the arithmetic
            Value::Bool(flag) => Reading::Number(f64::from(u8::from(*flag)), true),
            _ => Reading::Skipped,
        };
        Ok(PairEvent {
            kind,
            event_id,
            t_mono_ns: match t_mono_ns {
                None => Time::Missing,
                Some(v) => Num::from_value(v).map_or(Time::Unmodelled, |n| Time::At(n.float())),
            },
            sync_key: Key::from_value(sync_key)?,
            object: Key::from_value(object)?,
            seq: Key::from_value(seq)?,
            value: reading,
        })
    }

    fn number(&self) -> Result<Option<Num>> {
        match self.value {
            Reading::Skipped => Ok(None),
            Reading::Unmodelled => unsupported("a boolean or very large integer value"),
            Reading::Number(v, true) => Ok(Some(Num::Int(v as i64))),
            Reading::Number(v, false) => Ok(Some(Num::Float(v))),
        }
    }
}

fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(flag) => !flag,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
    }
}

fn t_mono(event: &PairEvent) -> Result<f64> {
    match event.t_mono_ns {
        Time::At(t) => Ok(t),
        Time::Missing => unsupported("an event without t_mono_ns"),
        Time::Unmodelled => unsupported("a t_mono_ns that is not a plain number"),
    }
}

fn event_id(event: &PairEvent) -> Result<Value> {
    event.event_id.value().ok_or_else(|| Error::unsupported("an event without an event_id"))
}

/// An event without an id is unsupported even where its id is not shown.
fn has_event_id(event: &PairEvent) -> Result<&PairEvent> {
    if event.event_id == EventId::Missing { unsupported("an event without an event_id") } else { Ok(event) }
}

#[derive(Debug, Clone, PartialEq)]
struct Calibration {
    ok: bool,
    offset_ns: f64,
    drift: f64,
    uncertainty_ns: f64,
    markers: usize,
    reason: String,
    drift_estimated: bool,
}

impl Calibration {
    fn failed(markers: usize, reason: String) -> Self {
        Calibration { ok: false, offset_ns: 0.0, drift: 1.0, uncertainty_ns: 0.0, markers, reason, drift_estimated: true }
    }

    fn to_owner(&self, t_replica: f64) -> f64 {
        self.offset_ns + self.drift * t_replica
    }
}

/// Pairs of events with the same non-empty key, each key seen once on each side, in the owner's order of first
/// appearance.
fn correlate<'a>(owner: &[&'a PairEvent], replica: &[&'a PairEvent]) -> Vec<(&'a PairEvent, &'a PairEvent)> {
    type Index<'e> = (Vec<Key>, HashMap<Key, Vec<&'e PairEvent>>);
    fn index<'e>(events: &[&'e PairEvent]) -> Index<'e> {
        let mut order = Vec::new();
        let mut map: HashMap<Key, Vec<&PairEvent>> = HashMap::new();
        for event in events {
            let key = event.sync_key.clone();
            if key == Key::Null {
                continue;
            }
            match map.get_mut(&key) {
                Some(list) => list.push(event),
                None => {
                    order.push(key.clone());
                    map.insert(key, vec![event]);
                }
            }
        }
        (order, map)
    }
    let (order, owners) = index(owner);
    let (_, replicas) = index(replica);
    order
        .iter()
        .filter_map(|key| match (owners.get(key), replicas.get(key)) {
            (Some(o), Some(r)) if o.len() == 1 && r.len() == 1 => Some((o[0], r[0])),
            _ => None,
        })
        .collect()
}

fn calibrate(pairs: &[(&PairEvent, &PairEvent)]) -> Result<Calibration> {
    let mut points: Vec<(f64, f64)> = Vec::with_capacity(pairs.len());
    for (owner, replica) in pairs {
        if owner.t_mono_ns != Time::Missing && replica.t_mono_ns != Time::Missing {
            points.push((t_mono(replica)?, t_mono(owner)?));
        }
    }
    let n = points.len();
    if n < MIN_MARKERS {
        return Ok(Calibration::failed(n, format!("need {MIN_MARKERS} shared markers, have {n}")));
    }
    let max_x = points.iter().map(|p| p.0).fold(f64::NEG_INFINITY, f64::max);
    let min_x = points.iter().map(|p| p.0).fold(f64::INFINITY, f64::min);
    if max_x - min_x < MIN_DRIFT_SPAN_NS {
        let mut offsets: Vec<f64> = points.iter().map(|&(x, y)| y - x).collect();
        offsets.sort_by(f64::total_cmp);
        let offset = offsets[n / 2];
        let spread = offsets.iter().map(|o| (o - offset).abs()).fold(f64::NEG_INFINITY, f64::max);
        let span = trunc(max_x - min_x)?;
        return Ok(Calibration {
            ok: true,
            offset_ns: offset,
            drift: 1.0,
            uncertainty_ns: spread,
            markers: n,
            reason: format!("drift not estimable from markers spanning {span} ns; assumed 1"),
            drift_estimated: false,
        });
    }
    let count = n as f64;
    let mx = py_sum(points.iter().map(|p| p.0)) / count;
    let my = py_sum(points.iter().map(|p| p.1)) / count;
    let sxx = py_sum(points.iter().map(|&(x, _)| (x - mx) * (x - mx)));
    if sxx == 0.0 {
        return Ok(Calibration::failed(n, "markers do not span any time".into()));
    }
    let b = py_sum(points.iter().map(|&(x, y)| (x - mx) * (y - my))) / sxx;
    let a = my - b * mx;
    let spread = points.iter().map(|&(x, y)| (y - (a + b * x)).abs()).fold(f64::NEG_INFINITY, f64::max);
    Ok(Calibration { ok: true, offset_ns: a, drift: b, uncertainty_ns: spread, markers: n, reason: String::new(), drift_estimated: true })
}

/// The report's `spec`, its defaults already merged in.
struct Spec {
    /// The event kinds; one that is not text matches no event.
    owner_sync: Option<String>,
    replica_sync: Option<String>,
    truth: Option<String>,
    mirror: Option<String>,
    extrapolated: Option<String>,
    create: Option<String>,
    gap_factor: f64,
    min_gap_ns: f64,
    max_error: Option<Num>,
    latency_allowance_ns: i64,
}

impl Spec {
    fn from_value(spec: &Value) -> Result<Spec> {
        let map = spec.as_object().ok_or_else(|| Error::unsupported("a spec that is not an object"))?;
        let text = |name: &str| -> Result<Option<String>> { Ok(map.get(name).and_then(Value::as_str).map(str::to_owned)) };
        let number = |name: &str| -> Result<Num> { Num::from_value(map.get(name).unwrap_or(&NULL)) };
        let max_error = match map.get("max_error") {
            None | Some(Value::Null) => None,
            Some(value) => Some(Num::from_value(value)?),
        };
        Ok(Spec {
            owner_sync: text("owner_sync")?,
            replica_sync: text("replica_sync")?,
            truth: text("truth")?,
            mirror: text("mirror")?,
            extrapolated: text("extrapolated")?,
            create: text("create")?,
            gap_factor: number("gap_factor")?.float(),
            min_gap_ns: number("min_gap_ns")?.float(),
            max_error,
            latency_allowance_ns: trunc(number("latency_allowance_ns")?.float())?,
        })
    }
}

fn quantile(sorted: &[f64], q: f64) -> f64 {
    sorted[(sorted.len() - 1).min((q * sorted.len() as f64) as usize)]
}

struct Outage {
    start: i64,
    end: i64,
    silent: i64,
    from_event: Value,
    to_event: Value,
}

fn selected<'a>(events: &'a [PairEvent], kind: Option<&str>) -> Vec<&'a PairEvent> {
    let Some(kind) = kind else {
        return Vec::new();
    };
    events.iter().filter(|event| event.kind.as_deref() == Some(kind)).collect()
}

fn sort_by_time<'a>(events: &[&'a PairEvent]) -> Result<Vec<&'a PairEvent>> {
    let mut keyed: Vec<(f64, &PairEvent)> = events.iter().map(|e| Ok((t_mono(e)?, *e))).collect::<Result<_>>()?;
    keyed.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
    Ok(keyed.into_iter().map(|(_, e)| e).collect())
}

/// An object on the owner: the event that shows it first (its creation before any truth) and its truths in their order.
struct OwnerSide<'e> {
    first: &'e PairEvent,
    truths: Vec<&'e PairEvent>,
}

impl<'e> OwnerSide<'e> {
    fn first_seen(first: &'e PairEvent) -> OwnerSide<'e> {
        OwnerSide { first, truths: Vec::new() }
    }
}

/// Owner and replica sessions captured at the same time, compared per correlated object. `spec` has its defaults already
/// merged in.
///
/// # Errors
///
/// [`Error::Unsupported`] for an event, key or value of a shape this module does not model.
pub fn pair_report(owner_events: &[PairEvent], replica_events: &[PairEvent], spec: &Value) -> Result<Value> {
    let spec = Spec::from_value(spec)?;
    let syncs_owner = selected(owner_events, spec.owner_sync.as_deref());
    let syncs_replica = selected(replica_events, spec.replica_sync.as_deref());
    let calibration = calibrate(&correlate(&syncs_owner, &syncs_replica))?;

    let uncertainty =
        trunc(calibration.uncertainty_ns)?.checked_add(spec.latency_allowance_ns).ok_or_else(|| Error::unsupported("overflow"))?;
    let mut cal = Map::new();
    cal.insert("ok".into(), Value::Bool(calibration.ok));
    cal.insert("markers".into(), Value::from(calibration.markers));
    cal.insert("offset_ns".into(), int_value(calibration.offset_ns)?);
    cal.insert("drift".into(), Num::Float(calibration.drift).to_value()?);
    cal.insert("drift_estimated".into(), Value::Bool(calibration.drift_estimated));
    cal.insert("uncertainty_ns".into(), Value::from(uncertainty));
    cal.insert("spread_ns".into(), int_value(calibration.uncertainty_ns)?);
    cal.insert("units".into(), "ns (monotonic clock of each side)".into());
    cal.insert("reason".into(), calibration.reason.clone().into());
    let mut out = Map::new();
    out.insert("mode".into(), "pair".into());
    out.insert("roles".into(), roles());
    out.insert("calibration".into(), Value::Object(cal));
    if !calibration.ok {
        out.insert("usable".into(), Value::Bool(false));
        out.insert("objects".into(), Value::Object(Map::new()));
        out.insert(
            "note".into(),
            format!("the clocks could not be calibrated ({}): nothing is compared, every answer is unknown", calibration.reason).into(),
        );
        return Ok(Value::Object(out));
    }

    let truths = selected(owner_events, spec.truth.as_deref());
    let creates = selected(owner_events, spec.create.as_deref());
    let mirrors = selected(replica_events, spec.mirror.as_deref());
    let extrapolated = selected(replica_events, spec.extrapolated.as_deref());

    // What each side says of an object, by the object's text. The keys `1` and `"1"` are one object here.
    let mut on_owner: HashMap<Cow<'_, str>, OwnerSide<'_>> = HashMap::new();
    for event in &creates {
        on_owner.entry(event.object.py_str()).or_insert_with(|| OwnerSide::first_seen(event));
    }
    for event in &truths {
        on_owner.entry(event.object.py_str()).or_insert_with(|| OwnerSide::first_seen(event)).truths.push(event);
    }
    let mut on_replica: HashMap<Cow<'_, str>, Vec<&PairEvent>> = HashMap::new();
    for event in &mirrors {
        on_replica.entry(event.object.py_str()).or_default().push(event);
    }
    for event in &extrapolated {
        on_replica.entry(event.object.py_str()).or_default();
    }
    let mut ids: Vec<(usize, &str)> =
        on_owner.keys().chain(on_replica.keys().filter(|id| !on_owner.contains_key(*id))).map(|id| (id.chars().count(), &**id)).collect();
    ids.sort_unstable();

    let mut objects = Map::new();
    let mut owner_only = Vec::new();
    let mut replica_only = Vec::new();
    for (_, id) in ids {
        let mut entry = Map::new();
        let (owned, mirrored) = (on_owner.get(id), on_replica.get(id));
        let mut present: Vec<Value> = Vec::new();
        if owned.is_some() {
            present.push("owner".into());
        }
        if mirrored.is_some() {
            present.push("replica".into());
        }
        entry.insert("present_on".into(), Value::Array(present));
        let (owned, mirrored) = match (owned, mirrored) {
            (Some(owned), Some(mirrored)) => (owned, mirrored),
            (Some(owned), None) => {
                entry.insert("status".into(), "owner_only".into());
                entry.insert("first_event".into(), event_id(owned.first)?);
                owner_only.push(Value::from(id));
                objects.insert(id.to_owned(), Value::Object(entry));
                continue;
            }
            (None, _) => {
                entry.insert("status".into(), "replica_only".into());
                replica_only.push(Value::from(id));
                objects.insert(id.to_owned(), Value::Object(entry));
                continue;
            }
        };
        let own = sort_by_time(&owned.truths)?;
        let rep = sort_by_time(mirrored)?;
        fill_paired(&mut entry, &own, &rep, &calibration, &spec, uncertainty)?;
        objects.insert(id.to_owned(), Value::Object(entry));
    }

    out.insert("usable".into(), Value::Bool(true));
    out.insert("objects".into(), Value::Object(objects));
    let mut extra = Map::new();
    extra.insert("count".into(), Value::from(extrapolated.len()));
    extra.insert("events".into(), Value::Array(extrapolated.iter().take(SHOWN_EXTRAPOLATED).map(|e| event_id(e)).collect::<Result<_>>()?));
    extra.insert("meaning".into(), "ticks where the replica showed a value it extrapolated, without owner data".into());
    out.insert("extrapolated".into(), Value::Object(extra));
    out.insert("owner_only".into(), Value::Array(owner_only));
    out.insert("replica_only".into(), Value::Array(replica_only));
    out.insert(
        "note".into(),
        "three-valued per owner value: reflected, not_reflected, unknown; a silent replica is never agreement".into(),
    );
    Ok(Value::Object(out))
}

fn roles() -> Value {
    let mut roles = Map::new();
    roles.insert("owner".into(), "authoritative order".into());
    roles.insert("replica".into(), "mapped onto the owner clock".into());
    Value::Object(roles)
}

/// The fields of an object with truth events on the owner and mirror events on the replica.
fn fill_paired(
    entry: &mut Map<String, Value>,
    own: &[&PairEvent],
    rep: &[&PairEvent],
    cal: &Calibration,
    spec: &Spec,
    uncertainty: i64,
) -> Result<()> {
    // The first mirror event per sequence number.
    let mut mirrored: HashMap<Key, &PairEvent> = HashMap::new();
    for event in rep {
        mirrored.entry(event.seq.clone()).or_insert(event);
    }
    let times: Vec<f64> = rep.iter().map(|e| Ok(cal.to_owner(t_mono(e)?))).collect::<Result<_>>()?;
    let mut spacing: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    spacing.sort_by(f64::total_cmp);
    let median = if spacing.is_empty() { 0.0 } else { spacing[spacing.len() / 2] };
    let candidate = spec.gap_factor * median;
    let threshold = if candidate > spec.min_gap_ns { candidate } else { spec.min_gap_ns };

    let mut outages: Vec<Outage> = Vec::new();
    for (i, pair) in times.windows(2).enumerate() {
        let (a, b) = (pair[0], pair[1]);
        if b - a > threshold {
            outages.push(Outage {
                start: trunc(a)?,
                end: trunc(b)?,
                silent: trunc(b - a)?,
                from_event: event_id(rep[i])?,
                to_event: event_id(rep[i + 1])?,
            });
        }
    }
    if outages.iter().any(|o| o.start.abs() > EXACT || o.end.abs() > EXACT) {
        return unsupported("an outage beyond 2^53 ns");
    }

    let mut lags: Vec<f64> = Vec::new();
    for event in own {
        let seq = event.seq.clone();
        if let Some(mirror) = mirrored.get(&seq) {
            lags.push(cal.to_owner(t_mono(mirror)?) - t_mono(event)?);
        }
    }
    lags.sort_by(f64::total_cmp);
    let typical = if lags.is_empty() { 0.0 } else { quantile(&lags, 0.5) };

    let (mut reflected, mut not_reflected, mut unknown) = (0_i64, 0_i64, 0_i64);
    // Only the first SHOWN ids are reported, the totals count the rest.
    let mut unknown_events: Vec<&PairEvent> = Vec::new();
    let mut not_reflected_events: Vec<&PairEvent> = Vec::new();
    for event in own {
        let seq = event.seq.clone();
        if mirrored.contains_key(&seq) {
            reflected += 1;
            continue;
        }
        let expected = t_mono(event)? + typical;
        let inside = outages.iter().any(|o| o.start as f64 <= expected && expected <= o.end as f64);
        let beyond = times.last().is_none_or(|last| expected > *last);
        if inside || beyond {
            unknown += 1;
            unknown_events.push(has_event_id(event)?);
        } else {
            not_reflected += 1;
            not_reflected_events.push(has_event_id(event)?);
        }
    }

    // The owner's latest value at each mirror time: `own` is sorted by time, so the events at or before a time are a prefix.
    let owner_values: Vec<(f64, &PairEvent)> = own.iter().map(|e| Ok((t_mono(e)?, *e))).collect::<Result<_>>()?;
    let mut errors: Vec<(f64, Num, &PairEvent)> = Vec::new();
    for (event, now) in rep.iter().zip(&times) {
        let known = owner_values.partition_point(|(t, _)| *t <= *now);
        if known == 0 {
            continue;
        }
        let latest = owner_values[known - 1].1;
        if latest.value == Reading::Skipped || event.value == Reading::Skipped {
            continue;
        }
        if let (Some(latest), Some(shown)) = (latest.number()?, event.number()?) {
            errors.push((*now, latest.sub(shown)?, has_event_id(event)?));
        }
    }

    let mut answers = Map::new();
    answers.insert("reflected".into(), reflected.into());
    answers.insert("not_reflected".into(), not_reflected.into());
    answers.insert("unknown".into(), unknown.into());
    entry.insert("status".into(), "paired".into());
    entry.insert("truth_events".into(), Value::from(own.len()));
    entry.insert("mirror_events".into(), Value::from(rep.len()));
    entry.insert("answers".into(), Value::Object(answers));
    entry.insert("lag_ns".into(), lag_summary(&lags, typical)?);
    entry.insert("delay_estimate_ns".into(), if lags.is_empty() { Value::Null } else { int_value(quantile(&lags, 0.05))? });
    entry.insert(
        "delay_estimate_basis".into(),
        "the floor (5th percentile) of the lag distribution: scheduling slop only adds to a delay".into(),
    );
    entry.insert("delay_uncertainty_ns".into(), Value::from(uncertainty));
    entry.insert(
        "delay_uncertainty_basis".into(),
        "offset spread over the sync markers plus an allowance for the one-way transport latency the markers cannot separate from the clock offset"
            .into(),
    );
    let outage_values: Vec<Value> = outages
        .iter()
        .map(|o| {
            let mut m = Map::new();
            m.insert("start_owner_ns".into(), o.start.into());
            m.insert("end_owner_ns".into(), o.end.into());
            m.insert("silent_ns".into(), o.silent.into());
            m.insert("from_event".into(), o.from_event.clone());
            m.insert("to_event".into(), o.to_event.clone());
            m.insert("answer".into(), "unknown".into());
            m.insert("meaning".into(), "the replica reported nothing here; that is not agreement".into());
            Value::Object(m)
        })
        .collect();
    entry.insert("outages".into(), Value::Array(outage_values));
    let shown = |events: &[&PairEvent]| -> Result<Value> {
        Ok(Value::Array(events.iter().take(SHOWN).map(|e| event_id(e)).collect::<Result<_>>()?))
    };
    entry.insert("unknown_events".into(), shown(&unknown_events)?);
    entry.insert("unknown_total".into(), Value::from(unknown_events.len()));
    entry.insert("not_reflected_events".into(), shown(&not_reflected_events)?);
    entry.insert("not_reflected_total".into(), Value::from(not_reflected_events.len()));
    if errors.is_empty() {
        return Ok(());
    }
    let magnitudes: Vec<Num> = errors.iter().map(|e| e.1.abs()).collect();
    let mut max_abs = magnitudes[0];
    for m in &magnitudes[1..] {
        if m.gt(max_abs) {
            max_abs = *m;
        }
    }
    let total = py_sum_nums(&magnitudes)?;
    let mean_abs = match total {
        Num::Int(v) => Num::Int(v.div_euclid(magnitudes.len() as i64)),
        Num::Float(v) => Num::Float(py_floordiv(v, magnitudes.len() as f64)),
    };
    let mut value_error = Map::new();
    value_error.insert("max_abs".into(), max_abs.to_value()?);
    value_error.insert("mean_abs".into(), mean_abs.to_value()?);
    value_error.insert("samples".into(), Value::from(errors.len()));
    value_error.insert("meaning".into(), "the owner's latest value at the mirror's mapped time minus the mirror's value".into());
    entry.insert("value_error".into(), Value::Object(value_error));
    if let Some(limit) = spec.max_error {
        entry.insert("divergence_intervals".into(), divergence(&errors, limit)?);
    }
    Ok(())
}

fn lag_summary(lags: &[f64], typical: f64) -> Result<Value> {
    if lags.is_empty() {
        return Ok(Value::Null);
    }
    let mut lag = Map::new();
    lag.insert("count".into(), Value::from(lags.len()));
    lag.insert("min".into(), int_value(lags[0])?);
    lag.insert("p50".into(), int_value(typical)?);
    lag.insert("p95".into(), int_value(quantile(lags, 0.95))?);
    lag.insert("max".into(), int_value(lags[lags.len() - 1])?);
    Ok(Value::Object(lag))
}

/// The runs of consecutive mirror samples whose error exceeds `limit`.
fn divergence(errors: &[(f64, Num, &PairEvent)], limit: Num) -> Result<Value> {
    let mut runs: Vec<Value> = Vec::new();
    let mut current: Option<Map<String, Value>> = None;
    for (t, error, id) in errors {
        if error.abs().gt(limit) {
            let run = match current.as_mut() {
                Some(run) => run,
                None => {
                    let mut run = Map::new();
                    run.insert("start_owner_ns".into(), int_value(*t)?);
                    run.insert("first_event".into(), event_id(id)?);
                    run.insert("samples".into(), 0.into());
                    current.insert(run)
                }
            };
            run.insert("end_owner_ns".into(), int_value(*t)?);
            run.insert("last_event".into(), event_id(id)?);
            let samples = run.get("samples").and_then(Value::as_i64).unwrap_or_default();
            run.insert("samples".into(), (samples + 1).into());
        } else if let Some(run) = current.take() {
            runs.push(Value::Object(run));
        }
    }
    if let Some(run) = current {
        runs.push(Value::Object(run));
    }
    Ok(Value::Array(runs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floordiv_matches_python_cases() {
        // Python: 7.5 // 2 == 3.0, 6.0 // 4 == 1.0, 0.3 // 0.1 == 2.0
        assert_eq!(py_floordiv(7.5, 2.0), 3.0);
        assert_eq!(py_floordiv(6.0, 4.0), 1.0);
        assert_eq!(py_floordiv(0.3, 0.1), 2.0);
    }

    #[test]
    fn compensated_sum_recovers_cancelled_terms() {
        // Python 3.12+: sum([0.1] * 10) == 1.0 (the naive loop gives 0.9999999999999999)
        assert_eq!(py_sum(std::iter::repeat_n(0.1, 10)), 1.0);
    }

    #[test]
    fn uncalibrated_report_says_why() {
        let spec = json!({"owner_sync": "s", "replica_sync": "r", "sync_key": "n", "truth": "t", "mirror": "m", "extrapolated": "x",
            "create": "c", "key": "obj", "seq": "seq", "value": "value", "gap_factor": 5, "min_gap_ns": 1, "max_error": null,
            "latency_allowance_ns": 20});
        let report = pair_report(&[], &[], &spec).expect("an empty pairing is modelled");
        assert_eq!(report["usable"], json!(false));
        assert_eq!(report["calibration"]["reason"], json!("need 3 shared markers, have 0"));
        assert_eq!(report["calibration"]["drift"], json!(1.0));
    }

    #[test]
    fn keys_and_ids_keep_python_equality_and_values() {
        assert_eq!(Key::from_value(&json!(5)).ok(), Some(Key::Int(5)));
        assert_eq!(Key::from_value(&json!(u64::MAX)).ok(), Some(Key::Big(u64::MAX)));
        assert_eq!(Key::Big(u64::MAX).py_str(), u64::MAX.to_string());
        assert_eq!(Key::from_value(&json!("a")).ok(), Some(Key::Str("a".into())));
        for id in [json!(7), json!(-7), json!(u64::MAX), json!("e1"), json!(null), json!(1.5)] {
            assert_eq!(EventId::of(Some(id.clone())).value(), Some(id));
        }
        assert_eq!(EventId::of(None).value(), None);
        assert!(std::mem::size_of::<PairEvent>() <= 136, "{}", std::mem::size_of::<PairEvent>());
    }

    #[test]
    fn events_of_an_unmodelled_shape_are_unsupported() {
        // a float or a boolean is a key Python's dict holds; a list is not (unhashable)
        let bad = json!({"kind": "s", "payload": {"n": [1]}, "t_mono_ns": 1});
        assert!(matches!(PairEvent::from_value(&bad, "n", "obj", "seq", "value"), Err(Error::Unsupported(_))));
        let not_object = json!([1]);
        assert!(matches!(PairEvent::from_value(&not_object, "n", "obj", "seq", "value"), Err(Error::Unsupported(_))));
    }

    /// The objects of a report against a scan of every event for each of them.
    #[test]
    fn every_object_has_the_status_and_the_first_event_a_scan_finds() {
        let spec = json!({"owner_sync": "s", "replica_sync": "r", "sync_key": "n", "truth": "t", "mirror": "m", "extrapolated": "x",
            "create": "c", "key": "obj", "seq": "seq", "value": "value", "gap_factor": 5, "min_gap_ns": 1, "max_error": null,
            "latency_allowance_ns": 0});
        let names = [
            json!(1),
            json!("1"),
            json!(1.0),
            json!(true),
            json!("True"),
            json!(null),
            json!("None"),
            json!(22),
            json!("\u{e9}\u{e9}"),
            json!("zzz"),
            json!(u64::MAX),
            json!(-3),
        ];
        let mut state = 7_u64;
        let mut next = |bound: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            usize::try_from(state >> 33).expect("31 bits") % bound
        };
        let mut seen = std::collections::BTreeSet::new();
        for round in 0..200 {
            let mut side = |prefix: &str, sync: &str, kinds: &[&str], count: usize| -> Vec<PairEvent> {
                let marks = (0..3_i64)
                    .map(|n| json!({"event_id": format!("{prefix}s{n}"), "kind": sync, "t_mono_ns": n * 10, "payload": {"n": n}}));
                let events = (0..count).map(|n| {
                    let payload = json!({"obj": names[next(names.len())], "seq": n, "value": n});
                    json!({"event_id": format!("{prefix}{n}"), "kind": kinds[next(kinds.len())], "t_mono_ns": 100 + next(50), "payload": payload})
                });
                let events: Vec<Value> = marks.chain(events).collect();
                events.iter().map(|e| PairEvent::from_value(e, "n", "obj", "seq", "value").expect("modelled")).collect()
            };
            let owner = side("o", "s", &["t", "c", "other"], round % 13);
            let replica = side("p", "r", &["m", "x", "other"], round % 11);
            let report = pair_report(&owner, &replica, &spec).expect("modelled");
            let of = |events: &'_ [PairEvent], kinds: [&str; 2]| -> Vec<(String, Option<Value>)> {
                let kind = |wanted: &str| events.iter().filter(move |e| e.kind.as_deref() == Some(wanted)).collect::<Vec<_>>();
                kinds.iter().flat_map(|wanted| kind(wanted)).map(|e| (e.object.py_str().into_owned(), e.event_id.value())).collect()
            };
            let (owned, mirrored) = (of(&owner, ["c", "t"]), of(&replica, ["m", "x"]));
            let mut ids: Vec<&String> = owned.iter().chain(&mirrored).map(|(id, _)| id).collect();
            ids.sort_by(|a, b| a.chars().count().cmp(&b.chars().count()).then_with(|| a.cmp(b)));
            ids.dedup();
            let objects = report["objects"].as_object().expect("objects");
            assert_eq!(objects.keys().collect::<Vec<_>>(), ids);
            for (id, entry) in objects {
                let first = owned.iter().find(|(known, _)| known == id);
                let status = match (first, mirrored.iter().any(|(known, _)| known == id)) {
                    (Some(_), true) => "paired",
                    (Some(_), false) => "owner_only",
                    _ => "replica_only",
                };
                assert_eq!(entry["status"], status, "{id} in {report}");
                if status == "owner_only" {
                    assert_eq!(Some(&entry["first_event"]), first.and_then(|(_, event)| event.as_ref()));
                }
                seen.insert(status);
            }
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn a_session_is_paired_and_the_replica_silence_is_unknown() {
        let spec = json!({"owner_sync": "s", "replica_sync": "r", "sync_key": "n", "truth": "t", "mirror": "m", "extrapolated": "x",
            "create": "c", "key": "obj", "seq": "seq", "value": "value", "gap_factor": 5, "min_gap_ns": 1, "max_error": 2,
            "latency_allowance_ns": 0});
        let read = |events: Vec<Value>| -> Vec<PairEvent> {
            events.iter().map(|e| PairEvent::from_value(e, "n", "obj", "seq", "value").expect("modelled")).collect()
        };
        let mut owner = Vec::new();
        let mut replica = Vec::new();
        for n in 0..3_i64 {
            owner.push(json!({"event_id": format!("o{n}"), "kind": "s", "t_mono_ns": 1000 + n * 10, "payload": {"n": n}}));
            replica.push(json!({"event_id": format!("r{n}"), "kind": "r", "t_mono_ns": 500 + n * 10, "payload": {"n": n}}));
        }
        for seq in 0..4_i64 {
            owner.push(json!({"event_id": format!("t{seq}"), "kind": "t", "t_mono_ns": 2000 + seq * 100, "payload": {"obj": 1, "seq": seq, "value": 10 + seq}}));
        }
        // the replica mirrors seq 0 and 1 (value 5 off for seq 1), then falls silent
        replica.push(json!({"event_id": "m0", "kind": "m", "t_mono_ns": 1500, "payload": {"obj": 1, "seq": 0, "value": 10}}));
        replica.push(json!({"event_id": "m1", "kind": "m", "t_mono_ns": 1600, "payload": {"obj": 1, "seq": 1, "value": 6}}));
        let report = pair_report(&read(owner), &read(replica), &spec).expect("modelled");
        assert_eq!(report["usable"], json!(true));
        let object = &report["objects"]["1"];
        assert_eq!(object["status"], json!("paired"));
        assert_eq!(object["answers"], json!({"reflected": 2, "not_reflected": 0, "unknown": 2}));
        assert_eq!(object["value_error"]["max_abs"], json!(5));
        assert_eq!(object["divergence_intervals"][0]["samples"], json!(1));
    }
}
