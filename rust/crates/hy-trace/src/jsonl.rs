//! The clean case of `hydralysis.trace.read_jsonl`: a JSONL file of producer events in which every line is a JSON object
//! that satisfies the event schema and has a canonical form.
//!
//! Anything else (a torn tail, a corrupt line, an over-the-bound file, a line that is not canonical) is left to the Python
//! implementation, which writes the reasons the callers show: [`read_clean`] answers `None` and the Python reads the file
//! again from the top. A clean file is by far the common case and the one that is large.

use crate::Result;
use crate::canon::check;
use crate::pyload::{self, Py};
use crate::schema::Schema;
use hy_core::pyjson;
use serde_json::{Value, json};

/// The events of a clean file and the number of lines the Python reports (`len(lines)`).
#[derive(Debug, Clone, PartialEq)]
pub struct Clean {
    pub events: Vec<Value>,
    pub lines: usize,
}

/// `bytes.strip()` is empty: only ASCII white space.
fn blank(line: &[u8]) -> bool {
    line.iter().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// How [`read_clean_with`] stopped early.
#[derive(Debug)]
pub enum Visit<E> {
    /// The schema check could not be made.
    Schema(crate::Error),
    /// The caller's sink refused an event.
    Sink(E),
}

/// Offer each event of DATA to SINK while the file is clean; the number of lines (`len(lines)` of the Python) when it was, else
/// `None` (the caller then discards what the sink took). DATA is not blank (the Python answers `empty` for that first) and
/// has at most MAX_EVENTS events. Events are handed over one at a time so the caller never holds them all as parsed values.
pub fn read_clean_with<E>(
    data: &[u8],
    max_events: usize,
    schema: &Schema,
    mut sink: impl FnMut(Value) -> std::result::Result<(), E>,
) -> std::result::Result<Option<usize>, Visit<E>> {
    let body = data.strip_suffix(b"\n").unwrap_or(data);
    let (mut lines, mut taken) = (0usize, 0usize);
    for raw in body.split(|&b| b == b'\n') {
        lines += 1;
        if blank(raw) {
            continue;
        }
        let Ok(event) = serde_json::from_slice::<Value>(raw) else { return Ok(None) };
        if !event.is_object() || !schema.accepts(&event).map_err(Visit::Schema)? || check(&event).is_err() {
            return Ok(None);
        }
        if taken >= max_events {
            return Ok(None);
        }
        taken += 1;
        sink(event).map_err(Visit::Sink)?;
    }
    Ok(Some(lines))
}

/// The events of DATA when the file is clean, else `None`; see [`read_clean_with`].
pub fn read_clean(data: &[u8], max_events: usize, schema: &Schema) -> Result<Option<Clean>> {
    let mut events = Vec::new();
    let lines = read_clean_with(data, max_events, schema, |event| {
        events.push(event);
        Ok::<(), std::convert::Infallible>(())
    });
    match lines {
        Ok(lines) => Ok(lines.map(|lines| Clean { events, lines })),
        Err(Visit::Schema(error)) => Err(error),
        Err(Visit::Sink(never)) => match never {},
    }
}

/// What `read_jsonl` reads from a file: the valid prefix of its events, the damage that ended it, and `len(lines)`.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    pub events: Vec<Value>,
    /// `{"kind": "torn_tail" | "corrupt" | "over_bound", "line": n, "reason": text}`, in Python's words.
    pub damage: Option<Value>,
    pub lines: usize,
}

/// `read_jsonl`'s events of DATA (not blank): a clean file is read whole; any other is scanned line by line as
/// `_scan_lines` scans it, up to the first damaged line or past MAX_EVENTS events.
///
/// # Errors
///
/// [`crate::Error::Unsupported`] when the schema cannot be judged, or a line is nested deeper than Python reads (it raises
/// `RecursionError` there, and the import fails).
pub fn read_jsonl(data: &[u8], max_events: usize, schema: &Schema) -> Result<Read> {
    if let Some(clean) = read_clean(data, max_events, schema)? {
        return Ok(Read { events: clean.events, damage: None, lines: clean.lines });
    }
    let ends_clean = data.ends_with(b"\n");
    let mut lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    if ends_clean {
        lines.pop();
    }
    let count = lines.len();
    let mut events = Vec::new();
    let mut damage = None;
    for (index, raw) in lines.into_iter().enumerate() {
        let number = index + 1;
        if blank(raw) {
            continue;
        }
        let (event, problem) = judge(raw, schema)?;
        if let Some(problem) = problem {
            let kind = if number == count && !ends_clean { "torn_tail" } else { "corrupt" };
            damage = Some(json!({"kind": kind, "line": number, "reason": problem}));
            break;
        }
        if events.len() >= max_events {
            damage = Some(json!({"kind": "over_bound", "line": number, "reason": format!("more than {max_events} events")}));
            break;
        }
        events.push(event);
    }
    Ok(Read { events, damage, lines: count })
}

/// One line of `_scan_lines`: the event, or why it is not one (`None` and the reason).
fn judge(raw: &[u8], schema: &Schema) -> Result<(Value, Option<String>)> {
    let refused = |reason: String| Ok((Value::Null, Some(reason)));
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text,
        Err(_) => return refused(format!("not JSON: {}", pyjson::utf8_error(raw).unwrap_or_default())),
    };
    if let Some(error) = pyjson::decode_error(text) {
        return refused(format!("not JSON: {error}"));
    }
    let loaded = match pyload::load(text) {
        None => return Err(crate::Error::Unsupported("a line nested deeper than Python reads (RecursionError)".into())),
        Some(Err(too_long)) => return refused(format!("not JSON: {too_long}")),
        Some(Ok(loaded)) => loaded,
    };
    let reasons = if matches!(loaded, Py::Dict(_)) { schema.errors(&loaded)? } else { vec!["not an object".to_owned()] };
    if !reasons.is_empty() {
        return refused(reasons.into_iter().take(3).collect::<Vec<_>>().join("; "));
    }
    if let Some(problem) = pyload::canonical(&loaded) {
        return refused(format!("not canonical: {problem}"));
    }
    Ok((loaded.into_value(), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Schema {
        let text = include_str!("../../../../rust/crates/hydralysis-mcp/resources/trace_schema/event.schema.json");
        Schema::compile(&serde_json::from_str(text).unwrap()).unwrap()
    }

    fn line(seq: u64) -> String {
        json!({"kind": "app.tick", "source_id": "s", "source_seq": seq, "producer_gen": 1, "clock_domain": "m",
               "t_mono_ns": seq, "confidence": "exact", "payload": {"k": "\u{e9}"}})
        .to_string()
    }

    #[test]
    fn a_clean_file_gives_its_events_and_line_count() {
        let text = format!("{}\n\n  \n{}\r\n{}\n", line(0), line(1), line(2));
        let clean = read_clean(text.as_bytes(), 10, &schema()).unwrap().unwrap();
        assert_eq!(clean.events.len(), 3);
        assert_eq!(clean.lines, 5);
        let unterminated = format!("{}\n{}", line(0), line(1));
        assert_eq!(read_clean(unterminated.as_bytes(), 10, &schema()).unwrap().unwrap().lines, 2);
    }

    #[test]
    fn every_kind_of_damage_is_left_to_the_python() {
        let bad_kind = line(1).replace("app.tick", "Bad");
        let float = line(1).replace("\"source_seq\":1", "\"source_seq\":1.0");
        for text in [
            format!("{}\n{{broken", line(0)),
            format!("{}\n{}\n", line(0), bad_kind),
            format!("{}\n[1]\n", line(0)),
            format!("{}\n{}\n", line(0), float),
            format!("{}\n\u{ff}\n", line(0)),
        ] {
            assert_eq!(read_clean(text.as_bytes(), 10, &schema()).unwrap(), None, "{text:?}");
        }
        let two = format!("{}\n{}\n", line(0), line(1));
        assert_eq!(read_clean(two.as_bytes(), 1, &schema()).unwrap(), None, "over the bound");
        assert!(read_clean(two.as_bytes(), 2, &schema()).unwrap().is_some());
    }
}
