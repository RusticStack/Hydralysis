//! A few members of a JSON object, read without building the rest of it.
//!
//! What is not wanted is still parsed to its end, so a text is refused here exactly when `serde_json` refuses it as a
//! `Map<String, Value>`.

use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Any JSON value, parsed and dropped. (`serde::de::IgnoredAny` skips too much for this: it passes a number past the range
/// of `f64`, a lone surrogate and any depth of nesting, which a `Value` refuses.)
struct Skip;

impl<'de> Deserialize<'de> for Skip {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(Skip)
    }
}

impl<'de> Visitor<'de> for Skip {
    type Value = Skip;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_str<E>(self, _: &str) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_unit<E>(self) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Skip, A::Error> {
        while items.next_element::<Skip>()?.is_some() {}
        Ok(Skip)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Skip, A::Error> {
        while members.next_entry::<Skip, Skip>()?.is_some() {}
        Ok(Skip)
    }
}

/// Which of NAMES a member's key is.
struct Slot<'n>(&'n [&'n str]);

impl<'de> DeserializeSeed<'de> for Slot<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_str(self)
    }
}

impl Visitor<'_> for Slot<'_> {
    type Value = Option<usize>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a member's name")
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().position(|name| *name == key))
    }
}

/// Fills `found` from an object's members.
struct Fill<'m> {
    names: &'m [&'m str],
    found: &'m mut [Option<Value>],
}

impl<'de> DeserializeSeed<'de> for Fill<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Fill<'_> {
    type Value = ();

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<(), A::Error> {
        while let Some(slot) = members.next_key_seed(Slot(self.names))? {
            match slot {
                // of a name given twice the last value counts, as in a map
                Some(slot) => self.found[slot] = Some(members.next_value()?),
                None => {
                    members.next_value::<Skip>()?;
                }
            }
        }
        Ok(())
    }
}

/// The members a reader wants of each object it is shown, and what the last object had at them.
pub(crate) struct Members<'k> {
    names: Vec<&'k str>,
    found: Vec<Option<Value>>,
}

impl<'k> Members<'k> {
    pub(crate) fn new(wanted: impl IntoIterator<Item = &'k str>) -> Self {
        let mut names: Vec<&str> = Vec::new();
        for name in wanted {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Self { found: vec![None; names.len()], names }
    }

    /// Where the member NAME is found.
    ///
    /// # Panics
    /// When NAME is none of the wanted names.
    pub(crate) fn slot(&self, name: &str) -> usize {
        self.names.iter().position(|known| *known == name).expect("a wanted member")
    }

    /// Read the object TEXT holds. False, with nothing found, when it holds anything else.
    pub(crate) fn read(&mut self, text: &[u8]) -> bool {
        self.clear();
        let mut from = serde_json::Deserializer::from_slice(text);
        let read = Fill { names: &self.names, found: &mut self.found }.deserialize(&mut from).and_then(|()| from.end()).is_ok();
        if !read {
            self.clear();
        }
        read
    }

    pub(crate) fn read_map(&mut self, map: &Map<String, Value>) {
        for (name, slot) in self.names.iter().zip(&mut self.found) {
            *slot = map.get(*name).cloned();
        }
    }

    pub(crate) fn clear(&mut self) {
        self.found.fill(None);
    }

    pub(crate) fn get(&self, slot: usize) -> Option<&Value> {
        self.found[slot].as_ref()
    }

    pub(crate) fn take(&mut self, slot: usize) -> Option<Value> {
        self.found[slot].take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WANTED: [&str; 4] = ["a", "b", "\u{e9}", ""];

    /// [`Members`] against the whole map `serde_json` builds of the same bytes.
    fn same(text: &[u8]) {
        let whole = serde_json::from_slice::<Map<String, Value>>(text).ok();
        let mut members = Members::new(WANTED);
        members.read(br#"{"a": "left over", "b": 1}"#);
        let read = members.read(text);
        assert_eq!(read, whole.is_some(), "{}", String::from_utf8_lossy(text));
        for name in WANTED {
            let expected = whole.as_ref().and_then(|map| map.get(name));
            assert_eq!(members.get(members.slot(name)), expected, "{name:?} of {}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn the_members_are_those_of_the_whole_map() {
        for text in [
            r#"{}"#,
            r#" { "a" : 1 , "x" : [1, {"a": 2}] , "b" : {"b": null} } "#,
            r#"{"a": 1, "a": 2, "b": null, "\u0061": 3}"#,
            r#"{"\u00e9": "\ud83d\ude00", "": -0.0}"#,
            r#"{"a": 18446744073709551615, "b": -9223372036854775808, "x": 1e308}"#,
            r#"{"a": 123456789012345678901234567890}"#,
        ] {
            same(text.as_bytes());
        }
    }

    #[test]
    fn a_text_is_refused_where_the_whole_map_refuses_it() {
        let nested = |depth: usize| format!("{{\"x\": {}{}}}", "[".repeat(depth), "]".repeat(depth));
        for text in [
            "",
            " ",
            "null",
            "[]",
            "1",
            r#""a""#,
            r#"{"a": 1"#,
            r#"{"a": 1,}"#,
            r#"{"a": 1} x"#,
            r#"{"a" 1}"#,
            r#"{a: 1}"#,
            r#"{1: 1}"#,
            r#"{"x": 1e999}"#,
            r#"{"x": 01}"#,
            r#"{"x": "\ud800"}"#,
            r#"{"x": "\q"}"#,
            r#"{"\ud800": 1}"#,
            r#"{"x": {"\udc00": 1}}"#,
            r#"{"x": [1, 2}"#,
            r#"{"x": {"y": tru}}"#,
            "{\"x\": \"\u{1}\"}",
            &nested(126),
            &nested(127),
            &nested(128),
            &nested(300),
        ] {
            same(text.as_bytes());
        }
        same(b"{\"x\": \"\xff\"}");
        same(b"{\"\xff\": 1}");
    }

    #[test]
    fn a_name_wanted_twice_is_one_member() {
        let mut members = Members::new(["a", "b", "a"]);
        assert!(members.read(br#"{"b": 2, "a": 1}"#));
        assert_eq!((members.slot("a"), members.slot("b")), (0, 1));
        assert_eq!(members.take(0), Some(Value::from(1)));
        assert_eq!(members.get(0), None);
    }
}
