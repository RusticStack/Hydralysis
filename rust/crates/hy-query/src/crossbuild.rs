//! Port of `hydralysis/crossbuild.py::match`: the whole-program function matching between two builds.
//!
//! Phases and tie rules are the Python ones, including dict insertion order (an `IndexMap` stands in for each dict),
//! so the pairs come out in the same order with the same methods.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use serde_json::Value;

pub const FINGERPRINT_INSTRUCTION_LIMIT: i64 = 20000;

/// A field value of a row: text and integers (what the fingerprints hold) inline, anything else boxed. A program has tens of
/// thousands of rows, and a JSON value is 80 bytes before its contents. Equal exactly when the JSON values are equal, and it
/// serializes as the value does.
#[derive(Debug, Clone, PartialEq)]
pub enum Atom {
    Str(Box<str>),
    Int(i64),
    Other(Box<Value>),
}

impl Atom {
    pub fn of(value: Value) -> Atom {
        match value {
            Value::String(text) => Atom::Str(text.into_boxed_str()),
            Value::Number(n) if n.is_i64() => n.as_i64().map_or_else(|| Atom::Other(Box::new(Value::Number(n))), Atom::Int),
            other => Atom::Other(Box::new(other)),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Atom::Str(text) => !text.is_empty(),
            Atom::Int(v) => *v != 0,
            Atom::Other(v) => truthy(v),
        }
    }

    /// The JSON text of the value.
    fn json(&self) -> String {
        serde_json::to_string(self).expect("JSON values serialize")
    }
}

impl serde::Serialize for Atom {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Atom::Str(text) => serializer.serialize_str(text),
            Atom::Int(v) => serializer.serialize_i64(*v),
            Atom::Other(value) => value.serialize(serializer),
        }
    }
}

fn atoms(items: Vec<Value>) -> Box<[Atom]> {
    items.into_iter().map(Atom::of).collect()
}

/// One function fingerprint row. Fields are the ones `match` reads.
#[derive(Debug, Clone)]
pub struct Row {
    pub bytes: Atom,
    pub shape: Atom,
    pub size: i64,
    pub instructions: i64,
    pub strings: Box<[Atom]>,
    pub imports: Box<[Atom]>,
    pub constants: Box<[Atom]>,
    pub callees: Box<[Box<str>]>,
    pub heads: Box<[Atom]>,
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

impl Row {
    /// None when a field `match` needs is missing or has another type (Python would raise; the caller falls back).
    pub fn from_json(v: &Value) -> Option<Row> {
        let o = v.as_object()?;
        Row::from_fields(|k| o.get(k).cloned())
    }

    /// The row whose fields `field` gives: only the ones `match` reads are asked for, once each.
    pub fn from_fields(mut field: impl FnMut(&str) -> Option<Value>) -> Option<Row> {
        let mut int = |k: &str| field(k)?.as_i64();
        let (size, instructions) = (int("size")?, int("instructions")?);
        let mut list = |k: &str| match field(k)? {
            Value::Array(items) => Some(items),
            _ => None,
        };
        let (strings, imports, constants) = (atoms(list("strings")?), atoms(list("imports")?), atoms(list("constants")?));
        let callees = list("callees")?
            .into_iter()
            .map(|callee| match callee {
                Value::String(text) => Some(text.into_boxed_str()),
                _ => None,
            })
            .collect::<Option<Box<[_]>>>()?;
        let heads = match field("heads") {
            None | Some(Value::Null) => Box::default(),
            Some(Value::Array(items)) => atoms(items),
            Some(_) => return None,
        };
        Some(Row {
            bytes: Atom::of(field("bytes")?),
            shape: Atom::of(field("shape")?),
            size,
            instructions,
            strings,
            imports,
            constants,
            callees,
            heads,
        })
    }

    fn complete(&self) -> bool {
        self.instructions <= FINGERPRINT_INSTRUCTION_LIMIT
    }
}

fn similar(a: &Row, b: &Row, ratio: f64) -> bool {
    let (small, large) = if a.size <= b.size { (a.size, b.size) } else { (b.size, a.size) };
    large == 0 || (large - small) as f64 / large as f64 <= ratio
}

pub type Rows = IndexMap<String, Row>;
/// source RVA -> (destination RVA, method), in insertion order.
pub type Pairs = IndexMap<String, (String, &'static str)>;

/// `_unique`: key -> rva, None for the keys that occur more than once among the rows not excluded.
fn unique<'r>(rows: &'r Rows, key: &dyn Fn(&Row) -> Option<String>, excluded: &dyn Fn(&str) -> bool) -> IndexMap<String, Option<&'r str>> {
    let mut seen: IndexMap<String, Option<&'r str>> = IndexMap::with_capacity(rows.len());
    for (rva, row) in rows {
        if excluded(rva) {
            continue;
        }
        if let Some(value) = key(row) {
            match seen.get_mut(&value) {
                Some(slot) => *slot = None,
                None => {
                    seen.insert(value, Some(rva));
                }
            }
        }
    }
    seen
}

/// A tuple key as JSON text; the same text a JSON array of these values gives.
fn tup(values: impl serde::Serialize) -> String {
    serde_json::to_string(&values).expect("JSON values serialize")
}

fn floor_div(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

/// `match(source, destination)`: source RVA -> (destination RVA, method), in Python's insertion order.
pub fn match_builds(source: &Rows, destination: &Rows) -> Pairs {
    let mut pairs: Pairs = IndexMap::new();
    let mut taken: HashSet<String> = HashSet::new();

    // The same code for every phase: `check` compares the two rows of one candidate pair.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)] // mirrors the Python closure `phase`
    fn phase(
        method: &'static str,
        source: &Rows,
        destination: &Rows,
        pairs: &mut Pairs,
        taken: &mut HashSet<String>,
        key: &dyn Fn(&Row, &Pairs) -> Option<String>,
        right_key: Option<&dyn Fn(&Row, &Pairs) -> Option<String>>,
        check: Option<&dyn Fn(&Row, &Row) -> bool>,
    ) {
        let a = {
            let p: &Pairs = pairs;
            unique(source, &|r| key(r, p), &|rva| p.contains_key(rva))
        };
        let b = {
            let p: &Pairs = pairs;
            let t: &HashSet<String> = taken;
            let rk = right_key.unwrap_or(key);
            unique(destination, &|r| rk(r, p), &|rva| t.contains(rva))
        };
        for (value, rva) in &a {
            if let (Some(rva), Some(Some(other))) = (*rva, b.get(value))
                && !other.is_empty()
                && check.is_none_or(|c| c(&source[rva], &destination[*other]))
            {
                pairs.insert(rva.to_owned(), ((*other).to_owned(), method));
                taken.insert((*other).to_owned());
            }
        }
    }

    let k_exact1 = |r: &Row, _: &Pairs| (r.size >= 24 && r.complete() && r.bytes.truthy()).then(|| r.bytes.json());
    let k_exact2 = |r: &Row, _: &Pairs| {
        (r.size >= 8 && r.complete() && (!r.strings.is_empty() || !r.imports.is_empty())).then(|| tup((&r.bytes, &r.strings, &r.imports)))
    };
    let k_shape1 = |r: &Row, _: &Pairs| (r.instructions >= 6 && r.complete()).then(|| tup((&r.shape, r.size)));
    let k_anchor1 = |r: &Row, _: &Pairs| (!r.strings.is_empty() || r.imports.len() >= 2).then(|| tup((&r.strings, &r.imports)));
    let k_anchor2 = |r: &Row, _: &Pairs| (r.constants.len() >= 2).then(|| tup((&r.constants, floor_div(r.instructions, 4))));
    let k_shape2 = |r: &Row, _: &Pairs| (r.instructions >= 12 && r.complete() && r.shape.truthy()).then(|| r.shape.json());
    let k_heads = |r: &Row, _: &Pairs| (!r.heads.is_empty()).then(|| tup(&r.heads));
    let sim = |a: &Row, b: &Row| similar(a, b, 0.3);
    let sim9 = |a: &Row, b: &Row| similar(a, b, 0.9);

    phase("exact", source, destination, &mut pairs, &mut taken, &k_exact1, None, None);
    phase("exact", source, destination, &mut pairs, &mut taken, &k_exact2, None, None);
    phase("shape", source, destination, &mut pairs, &mut taken, &k_shape1, None, None);
    phase("anchors", source, destination, &mut pairs, &mut taken, &k_anchor1, None, Some(&sim));
    phase("anchors", source, destination, &mut pairs, &mut taken, &k_anchor2, None, Some(&sim));
    phase("shape", source, destination, &mut pairs, &mut taken, &k_shape2, None, Some(&sim));
    phase("strings", source, destination, &mut pairs, &mut taken, &k_heads, None, Some(&sim9));

    // Call graph: the k-th callee of a matched pair, when both are unmatched and alike.
    for _ in 0..8 {
        let mut added = 0;
        let snapshot: Vec<(String, String)> = pairs.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect();
        for (rva, other) in snapshot {
            let (left, right) = (&source[&rva].callees, &destination[&other].callees);
            if left.len() != right.len() {
                continue;
            }
            for (callee, counterpart) in left.iter().zip(right) {
                let (callee, counterpart) = (&**callee, &**counterpart);
                if pairs.contains_key(callee)
                    || taken.contains(counterpart)
                    || !source.contains_key(callee)
                    || !destination.contains_key(counterpart)
                {
                    continue;
                }
                if similar(&source[callee], &destination[counterpart], 0.25) {
                    pairs.insert(callee.to_owned(), (counterpart.to_owned(), "callgraph"));
                    taken.insert(counterpart.to_owned());
                    added += 1;
                }
            }
        }
        if added == 0 {
            break;
        }
    }

    // Callees: two or more direct callees, all matched, map to exactly the callees of one unmatched destination function.
    for _ in 0..4 {
        let before = pairs.len();
        let translated = |r: &Row, p: &Pairs| {
            let set: HashSet<&str> = r.callees.iter().map(|c| &**c).collect();
            if set.len() >= 2 && r.callees.iter().all(|c| p.contains_key(&**c)) {
                let mut v: Vec<&String> = set.iter().map(|c| &p[*c].0).collect();
                v.sort();
                Some(serde_json::to_string(&v).unwrap())
            } else {
                None
            }
        };
        let own = |r: &Row, _: &Pairs| {
            let set: HashSet<&str> = r.callees.iter().map(|c| &**c).collect();
            (set.len() >= 2).then(|| {
                let mut v: Vec<&str> = set.into_iter().collect();
                v.sort();
                serde_json::to_string(&v).unwrap()
            })
        };
        let sim5 = |a: &Row, b: &Row| similar(a, b, 0.5);
        phase("callees", source, destination, &mut pairs, &mut taken, &translated, Some(&own), Some(&sim5));
        if pairs.len() == before {
            break;
        }
    }

    // Callers: a function's matched callers narrow its candidates to their unmatched callees; exactly one alike candidate wins.
    let mut callers_of: HashMap<&str, HashSet<&String>> = HashMap::new();
    for (rva, row) in source {
        for callee in &row.callees {
            callers_of.entry(&**callee).or_default().insert(rva);
        }
    }
    for _ in 0..4 {
        let mut proposals: IndexMap<String, Vec<String>> = IndexMap::new();
        for (rva, row) in source {
            if pairs.contains_key(rva) {
                continue;
            }
            let known: Vec<&String> = callers_of
                .get(rva.as_str())
                .map(|set| set.iter().filter(|c| pairs.contains_key(**c)).map(|c| &pairs[*c].0).collect())
                .unwrap_or_default();
            if known.is_empty() {
                continue;
            }
            let mut candidates: Option<HashSet<&str>> = None;
            for caller in known {
                let options: HashSet<&str> = destination[caller]
                    .callees
                    .iter()
                    .map(|c| &**c)
                    .filter(|c| destination.contains_key(*c) && !taken.contains(*c) && similar(row, &destination[*c], 0.35))
                    .collect();
                candidates = Some(match candidates {
                    None => options,
                    Some(prev) => prev.intersection(&options).copied().collect(),
                });
            }
            if let Some(c) = candidates
                && c.len() == 1
            {
                let only = c.into_iter().next().unwrap().to_owned();
                proposals.entry(only).or_default().push(rva.clone());
            }
        }
        let mut added = 0;
        for (other, claimants) in proposals {
            if claimants.len() == 1 {
                pairs.insert(claimants[0].clone(), (other.clone(), "callers"));
                taken.insert(other);
                added += 1;
            }
        }
        if added == 0 {
            break;
        }
    }
    pairs
}

/// Parse a JSON object of rva -> row; None when any row is not in the shape `match` reads.
pub fn rows_from_json(v: &Value) -> Option<Rows> {
    let o = v.as_object()?;
    o.iter().map(|(k, r)| Row::from_json(r).map(|row| (k.clone(), row))).collect()
}
