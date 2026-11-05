//! Reading a capture's segment back: `trace_capture.read_events` and `export_jsonl`, what `stop` ingests into the engine.
//!
//! A segment line is `<crc32 hex, 8 digits> <JSON>\n`. The clean prefix counts: reading stops at the first line that does
//! not parse, as the Python reader does (`durable._parse`, then `break`).

use serde_json::{Map, Value};
use std::io::{self, BufRead, BufReader};
use std::path::Path;

/// The JSON of one segment line, or `None` when it is not a whole, intact record.
fn parse_line(line: &[u8]) -> Option<Value> {
    if line.len() < 10 || line[8] != b' ' || !line[..8].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let body = &line[9..];
    let stated = u32::from_str_radix(std::str::from_utf8(&line[..8]).ok()?, 16).ok()?;
    if crc32fast::hash(body) != stated {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// A payload as an export shows it: a reference to an artifact loses its digest and path and says `omitted` (the exact
/// range stays in the store). Counts what it took out.
fn scrub(value: Value, omitted: &mut u64) -> Value {
    match value {
        Value::Object(map) => {
            let holds_artifact = map.contains_key("artifact");
            let mut out = Map::with_capacity(map.len() + 1);
            for (key, item) in map {
                if holds_artifact && key == "artifact" {
                    continue;
                }
                out.insert(key, scrub(item, omitted));
            }
            if holds_artifact {
                out.insert("payload".into(), Value::String("omitted".into()));
                *omitted += 1;
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// What came out of a segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exported {
    /// Events handed to the visitor.
    pub events: u64,
    /// Artifact references taken out of their payloads.
    pub payload_refs_omitted: u64,
}

/// Visit each event of the clean prefix of the segment at `path` in order, as an importer takes it: no producer chain
/// hash (the ingester recomputes it) and no artifact references. A missing file has no events.
///
/// # Errors
/// An I/O failure while reading, or the visitor's first error.
pub fn for_import<E: From<io::Error>>(path: &Path, mut visit: impl FnMut(Value) -> Result<(), E>) -> Result<Exported, E> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => return Ok(Exported::default()),
        Err(failure) => return Err(failure.into()),
    };
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut line = Vec::new();
    let mut exported = Exported::default();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(exported);
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        let Some(Value::Object(mut event)) = parse_line(&line) else {
            return Ok(exported);
        };
        event.remove("hash");
        if let Some(payload) = event.get_mut("payload")
            && payload.is_object()
        {
            let taken = std::mem::take(payload);
            *payload = scrub(taken, &mut exported.payload_refs_omitted);
        }
        visit(Value::Object(event))?;
        exported.events += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn line(value: &Value) -> Vec<u8> {
        let body = serde_json::to_vec(value).expect("a value serialises");
        let mut out = format!("{:08x} ", crc32fast::hash(&body)).into_bytes();
        out.extend(body);
        out.push(b'\n');
        out
    }

    fn collect(path: &Path) -> (Vec<Value>, Exported) {
        let mut seen = Vec::new();
        let done = for_import::<io::Error>(path, |event| {
            seen.push(event);
            Ok(())
        })
        .expect("the segment reads");
        (seen, done)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("hy-trace-segment-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a scratch folder");
        folder.join("agent.seg")
    }

    #[test]
    fn a_missing_file_has_no_events() {
        let (events, done) = collect(Path::new("Z:/no/such/agent.seg"));
        assert!(events.is_empty());
        assert_eq!(done, Exported::default());
    }

    #[test]
    fn the_hash_goes_and_artifact_references_are_counted_out_of_the_payload() {
        let path = scratch("scrub");
        let mut data = line(&json!({"n": 0, "hash": "h", "prev": "p", "payload": {"a": 1}}));
        data.extend(line(&json!({"n": 1, "hash": "h", "payload": {"buf": {"artifact": {"sha256": "x"}, "len": 4}}})));
        std::fs::write(&path, data).expect("the fixture is written");
        let (events, done) = collect(&path);
        assert_eq!(events[0], json!({"n": 0, "prev": "p", "payload": {"a": 1}}));
        assert_eq!(events[1], json!({"n": 1, "payload": {"buf": {"len": 4, "payload": "omitted"}}}));
        assert_eq!(done, Exported { events: 2, payload_refs_omitted: 1 });
    }

    #[test]
    fn reading_stops_at_the_first_damaged_line() {
        let path = scratch("damage");
        let mut data = line(&json!({"n": 0}));
        let mut bad = line(&json!({"n": 1}));
        bad[0] = if bad[0] == b'0' { b'1' } else { b'0' };
        data.extend(bad);
        data.extend(line(&json!({"n": 2})));
        std::fs::write(&path, data).expect("the fixture is written");
        let (events, done) = collect(&path);
        assert_eq!(events, vec![json!({"n": 0})]);
        assert_eq!(done.events, 1);
    }

    #[test]
    fn a_torn_tail_is_ignored() {
        let path = scratch("torn");
        let mut data = line(&json!({"n": 0}));
        let torn = line(&json!({"n": 1}));
        data.extend(&torn[..torn.len() - 4]);
        std::fs::write(&path, data).expect("the fixture is written");
        assert_eq!(collect(&path).1.events, 1);
    }
}
