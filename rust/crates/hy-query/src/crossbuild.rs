//! Port of `hydralysis/crossbuild.py::match`: the whole-program function matching between two builds.
//!
//! Phases and tie rules are the Python ones, including dict insertion order (an `IndexMap` stands in for each dict),
//! so the pairs come out in the same order with the same methods.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash, Hasher};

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

/// The multiply-rotate hash of rustc (`FxHasher`) with a finaliser: the keys here are short texts and integers of one program, hashed millions of
/// times in one match, and their order never shows (every map that is iterated is an `IndexMap`).
#[derive(Default, Clone, Copy)]
struct Fx(u64);

const FX_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

impl Fx {
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for Fx {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.add(u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(word));
        }
    }

    fn write_u8(&mut self, value: u8) {
        self.add(u64::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    fn write_i64(&mut self, value: i64) {
        self.add(value as u64);
    }

    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }

    /// The words are mixed in by one multiply each, which leaves the low bits (the bucket a table picks) of a text whose words differ
    /// only above them (`0x1010`, `0x1030`) alike; MurmurHash3's finaliser spreads every bit over all of them.
    fn finish(&self) -> u64 {
        let mut hash = self.0;
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        hash ^ (hash >> 33)
    }
}

type FxBuild = BuildHasherDefault<Fx>;
type FxMap<K, V> = HashMap<K, V, FxBuild>;
type FxSet<K> = HashSet<K, FxBuild>;
type FxIndex<K, V> = IndexMap<K, V, FxBuild>;

/// A field value as part of a matching key. Two are the same key exactly when their JSON texts are (the Python port matched on
/// those texts): text and integers compare as themselves, any other value by its text.
#[derive(Clone, Copy)]
struct A<'r>(&'r Atom);

impl PartialEq for A<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (Atom::Str(a), Atom::Str(b)) => a == b,
            (Atom::Int(a), Atom::Int(b)) => a == b,
            (Atom::Other(_), Atom::Other(_)) => self.0.json() == other.0.json(),
            _ => false,
        }
    }
}

impl Eq for A<'_> {}

impl Hash for A<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.0 {
            Atom::Str(text) => {
                state.write_u8(0);
                text.hash(state);
            }
            Atom::Int(value) => {
                state.write_u8(1);
                state.write_i64(*value);
            }
            Atom::Other(_) => {
                state.write_u8(2);
                self.0.json().hash(state);
            }
        }
    }
}

/// A list of field values as part of a key: the same exactly when the JSON arrays' texts are.
#[derive(Clone, Copy)]
struct L<'r>(&'r [Atom]);

impl PartialEq for L<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.iter().zip(other.0).all(|(a, b)| A(a) == A(b))
    }
}

impl Eq for L<'_> {}

impl Hash for L<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(self.0.len());
        for atom in self.0 {
            A(atom).hash(state);
        }
    }
}

/// The key of one phase, borrowed from the rows: the tuple whose JSON text the Python port keyed its dicts on. A phase compares
/// keys of one shape only.
#[derive(PartialEq, Eq, Hash)]
enum Key<'r> {
    One(A<'r>),
    BytesAnchors(A<'r>, L<'r>, L<'r>),
    AtomInt(A<'r>, i64),
    Anchors(L<'r>, L<'r>),
    ListInt(L<'r>, i64),
    List(L<'r>),
    /// A sorted list of rvas.
    Names(Vec<&'r str>),
}

/// The pairs while they are made: borrowed from the rows, owned at the end.
type Made<'r> = FxIndex<&'r str, (&'r str, &'static str)>;

/// `_unique`: key -> rva, None for the keys that occur more than once among the rows not excluded. The source side is iterated
/// (in row order); the destination side is only looked up.
fn unique<'r, M: Default + Extend<(Key<'r>, Option<&'r str>)>>(
    rows: &'r Rows,
    key: &dyn Fn(&'r Row) -> Option<Key<'r>>,
    excluded: &dyn Fn(&str) -> bool,
    lookup: impl Fn(&mut M, Key<'r>, &'r str),
) -> M {
    let mut seen = M::default();
    for (rva, row) in rows {
        if excluded(rva) {
            continue;
        }
        if let Some(value) = key(row) {
            lookup(&mut seen, value, rva);
        }
    }
    seen
}

fn floor_div(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

/// `match(source, destination)`: source RVA -> (destination RVA, method), in Python's insertion order.
pub fn match_builds(source: &Rows, destination: &Rows) -> Pairs {
    let pairs = match_borrowed(source, destination);
    pairs.into_iter().map(|(rva, (other, method))| (rva.to_owned(), (other.to_owned(), method))).collect()
}

#[allow(clippy::too_many_lines)] // the phases of the Python `match`, in its order
fn match_borrowed<'r>(source: &'r Rows, destination: &'r Rows) -> Made<'r> {
    let mut pairs: Made<'r> = FxIndex::default();
    let mut taken: FxSet<&'r str> = FxSet::default();

    // The same code for every phase: `check` compares the two rows of one candidate pair.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)] // mirrors the Python closure `phase`
    fn phase<'r>(
        method: &'static str,
        source: &'r Rows,
        destination: &'r Rows,
        pairs: &mut Made<'r>,
        taken: &mut FxSet<&'r str>,
        key: &dyn Fn(&'r Row, &Made<'r>) -> Option<Key<'r>>,
        right_key: Option<&dyn Fn(&'r Row, &Made<'r>) -> Option<Key<'r>>>,
        check: Option<&dyn Fn(&Row, &Row) -> bool>,
    ) {
        let a: FxIndex<Key<'r>, Option<&'r str>> =
            {
                let p: &Made<'r> = pairs;
                unique(source, &|r| key(r, p), &|rva| p.contains_key(rva), |seen: &mut FxIndex<Key<'r>, Option<&'r str>>, value, rva| {
                    match seen.get_mut(&value) {
                        Some(slot) => *slot = None,
                        None => {
                            seen.insert(value, Some(rva));
                        }
                    }
                })
            };
        let b: FxMap<Key<'r>, Option<&'r str>> = {
            let p: &Made<'r> = pairs;
            let t: &FxSet<&'r str> = taken;
            let rk = right_key.unwrap_or(key);
            unique(destination, &|r| rk(r, p), &|rva| t.contains(rva), |seen: &mut FxMap<Key<'r>, Option<&'r str>>, value, rva| {
                seen.entry(value).and_modify(|slot| *slot = None).or_insert(Some(rva));
            })
        };
        for (value, rva) in &a {
            if let (Some(rva), Some(Some(other))) = (*rva, b.get(value))
                && !other.is_empty()
                && check.is_none_or(|c| c(&source[rva], &destination[*other]))
            {
                pairs.insert(rva, (other, method));
                taken.insert(other);
            }
        }
    }

    let k_exact1 = |r: &'r Row, _: &Made<'r>| (r.size >= 24 && r.complete() && r.bytes.truthy()).then_some(Key::One(A(&r.bytes)));
    let k_exact2 = |r: &'r Row, _: &Made<'r>| {
        (r.size >= 8 && r.complete() && (!r.strings.is_empty() || !r.imports.is_empty())).then_some(Key::BytesAnchors(
            A(&r.bytes),
            L(&r.strings),
            L(&r.imports),
        ))
    };
    let k_shape1 = |r: &'r Row, _: &Made<'r>| (r.instructions >= 6 && r.complete()).then_some(Key::AtomInt(A(&r.shape), r.size));
    let k_anchor1 =
        |r: &'r Row, _: &Made<'r>| (!r.strings.is_empty() || r.imports.len() >= 2).then_some(Key::Anchors(L(&r.strings), L(&r.imports)));
    let k_anchor2 =
        |r: &'r Row, _: &Made<'r>| (r.constants.len() >= 2).then_some(Key::ListInt(L(&r.constants), floor_div(r.instructions, 4)));
    let k_shape2 = |r: &'r Row, _: &Made<'r>| (r.instructions >= 12 && r.complete() && r.shape.truthy()).then_some(Key::One(A(&r.shape)));
    let k_heads = |r: &'r Row, _: &Made<'r>| (!r.heads.is_empty()).then_some(Key::List(L(&r.heads)));
    let sim = |a: &Row, b: &Row| similar(a, b, 0.3);
    let sim9 = |a: &Row, b: &Row| similar(a, b, 0.9);

    phase("exact", source, destination, &mut pairs, &mut taken, &k_exact1, None, None);
    phase("exact", source, destination, &mut pairs, &mut taken, &k_exact2, None, None);
    phase("shape", source, destination, &mut pairs, &mut taken, &k_shape1, None, None);
    phase("anchors", source, destination, &mut pairs, &mut taken, &k_anchor1, None, Some(&sim));
    phase("anchors", source, destination, &mut pairs, &mut taken, &k_anchor2, None, Some(&sim));
    phase("shape", source, destination, &mut pairs, &mut taken, &k_shape2, None, Some(&sim));
    phase("strings", source, destination, &mut pairs, &mut taken, &k_heads, None, Some(&sim9));

    // Call graph: the k-th callee of a matched pair, when both are unmatched and alike. Each round looks at the pairs there were
    // when it began; a pair a round has looked at offers nothing to a later one (what skips a callee only grows, and an alike
    // callee is taken when it is seen), so a round looks only at the pairs the round before it made, in their order.
    let mut from = 0;
    for _ in 0..8 {
        let mut added = 0;
        let to = pairs.len();
        for index in from..to {
            let (rva, other) = pairs.get_index(index).map(|(rva, (other, _))| (*rva, *other)).expect("a pair made before this round");
            let (left, right) = (&source[rva].callees, &destination[other].callees);
            if left.len() != right.len() {
                continue;
            }
            for (callee, counterpart) in left.iter().zip(right.iter()) {
                let (callee, counterpart): (&'r str, &'r str) = (callee, counterpart);
                if pairs.contains_key(callee) || taken.contains(counterpart) {
                    continue;
                }
                let (Some(left_row), Some(right_row)) = (source.get(callee), destination.get(counterpart)) else {
                    continue;
                };
                if similar(left_row, right_row, 0.25) {
                    pairs.insert(callee, (counterpart, "callgraph"));
                    taken.insert(counterpart);
                    added += 1;
                }
            }
        }
        from = to;
        if added == 0 {
            break;
        }
    }

    // Callees: two or more direct callees, all matched, map to exactly the callees of one unmatched destination function.
    for _ in 0..4 {
        let before = pairs.len();
        let translated = |r: &'r Row, p: &Made<'r>| {
            let set: FxSet<&'r str> = r.callees.iter().map(|c| &**c).collect();
            if set.len() >= 2 && r.callees.iter().all(|c| p.contains_key(&**c)) {
                let mut v: Vec<&'r str> = set.iter().map(|c| p[c].0).collect();
                v.sort_unstable();
                Some(Key::Names(v))
            } else {
                None
            }
        };
        let own = |r: &'r Row, _: &Made<'r>| {
            let set: FxSet<&'r str> = r.callees.iter().map(|c| &**c).collect();
            (set.len() >= 2).then(|| {
                let mut v: Vec<&'r str> = set.into_iter().collect();
                v.sort_unstable();
                Key::Names(v)
            })
        };
        let sim5 = |a: &Row, b: &Row| similar(a, b, 0.5);
        phase("callees", source, destination, &mut pairs, &mut taken, &translated, Some(&own), Some(&sim5));
        if pairs.len() == before {
            break;
        }
    }

    // Callers: a function's matched callers narrow its candidates to their unmatched callees; exactly one alike candidate wins.
    let mut callers_of: FxMap<&'r str, FxSet<&'r str>> = FxMap::default();
    for (rva, row) in source {
        for callee in &row.callees {
            callers_of.entry(&**callee).or_default().insert(rva);
        }
    }
    for _ in 0..4 {
        let mut proposals: FxIndex<&'r str, Vec<&'r str>> = FxIndex::default();
        for (rva, row) in source {
            if pairs.contains_key(rva.as_str()) {
                continue;
            }
            let known: Vec<&'r str> = callers_of
                .get(rva.as_str())
                .map(|set| set.iter().filter_map(|c| pairs.get(c).map(|found| found.0)).collect())
                .unwrap_or_default();
            if known.is_empty() {
                continue;
            }
            let mut candidates: Option<FxSet<&'r str>> = None;
            for caller in known {
                let options: FxSet<&'r str> = destination[caller]
                    .callees
                    .iter()
                    .map(|c| &**c)
                    .filter(|c| !taken.contains(c) && destination.get(*c).is_some_and(|other| similar(row, other, 0.35)))
                    .collect();
                candidates = Some(match candidates {
                    None => options,
                    Some(prev) => prev.intersection(&options).copied().collect(),
                });
            }
            if let Some(c) = candidates
                && c.len() == 1
            {
                let only = c.into_iter().next().expect("one candidate");
                proposals.entry(only).or_default().push(rva);
            }
        }
        let mut added = 0;
        for (other, claimants) in proposals {
            if claimants.len() == 1 {
                pairs.insert(claimants[0], (other, "callers"));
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
