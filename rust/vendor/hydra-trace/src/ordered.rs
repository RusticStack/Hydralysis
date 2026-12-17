//! Sorted-key JSON, whatever `serde_json::Map` is built as.
//!
//! Vendoring note (not in the engine): the engine builds `serde_json` without `preserve_order`, so its `Map` is a
//! `BTreeMap` and every map it writes or walks is in key order. A workspace that turns `preserve_order` on (Hydralysis
//! does) makes `Map` keep insertion order instead. The places where that order reaches bytes on disk, in the index or on
//! the command line's output, or decides which of several problems is reported, go through this module so that the
//! output is the engine's in either build.

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Map, Value};

/// A borrowed value that serializes with every object's keys in sorted order.
#[derive(Debug, Clone, Copy)]
pub struct Sorted<'a>(pub &'a Value);

/// A borrowed map that serializes with every object's keys in sorted order.
#[derive(Debug, Clone, Copy)]
pub struct SortedMap<'a>(pub &'a Map<String, Value>);

/// The entries of `map` in key order (byte order of the keys, as `BTreeMap<String, _>` iterates).
pub fn entries(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut out: Vec<(&String, &Value)> = map.iter().collect();
    out.sort_unstable_by(|a, b| a.0.cmp(b.0));
    out
}

/// `value.to_string()` as the engine prints it: compact, keys sorted.
pub fn to_string(value: &Value) -> String {
    serde_json::to_string(&Sorted(value)).unwrap_or_default()
}

/// Rebuild every object in `value` with its keys in sorted order, so that serializing it (or a struct that holds it)
/// writes them sorted whatever `Map` is.
pub fn sort_in_place(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(sort_in_place),
        Value::Object(map) => {
            let mut taken: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            taken.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            for (key, mut item) in taken {
                sort_in_place(&mut item);
                map.insert(key, item);
            }
        }
        _ => {}
    }
}

impl Serialize for Sorted<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Sorted(item))?;
                }
                seq.end()
            }
            Value::Object(map) => SortedMap(map).serialize(serializer),
            other => other.serialize(serializer),
        }
    }
}

impl Serialize for SortedMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_map(Some(self.0.len()))?;
        for (key, item) in entries(self.0) {
            out.serialize_entry(key, &Sorted(item))?;
        }
        out.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_sorted_at_every_depth() {
        let v: Value =
            serde_json::from_str(r#"{"b":1,"a":{"z":[{"y":1,"x":2}],"c":null}}"#).unwrap();
        assert_eq!(
            to_string(&v),
            r#"{"a":{"c":null,"z":[{"x":2,"y":1}]},"b":1}"#
        );
        let mut w = v.clone();
        sort_in_place(&mut w);
        assert_eq!(serde_json::to_string(&w).unwrap(), to_string(&v));
    }
}
