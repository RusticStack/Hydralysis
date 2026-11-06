//! `hy_trace::wire::SegmentEncoder` (and `decode`, `redact_preview`) against the Python twin's recorded bytes
//! (`rust/tests-data/python-parity/trace_wire.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.trace_wire`; replaces the byte-identity half of `tests/test_trace_wire.py`).
//!
//! Each scenario builds the site table the way the pyo3 binding `encoder_core` did (native/src/trace.rs), replays the
//! recorded steps (a batch, a control event, a finalize) and requires Python's bytes at every step, then the same head,
//! record count, stats, source_seq and per-site hits. A batch Python refused (WireError, a ValueError) must be refused
//! here too, with the same text, and change nothing but the `bad_batches` stat.

use hy_trace::wire::{SegmentEncoder, Site, decode, redact_preview};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

const KEY: [u8; 32] = {
    let mut key = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = i as u8;
        i += 1;
    }
    key
};
const FREQ: u64 = 10_000_000;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_wire.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_wire");
    document["value"].clone()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().unwrap_or_else(|| panic!("not bytes: {value}"));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn show(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

fn text(site: &Map<String, Value>, key: &str) -> Option<String> {
    site.get(key).filter(|v| !v.is_null()).map(|v| v.as_str().unwrap_or_else(|| panic!("{key} is text: {v}")).to_owned())
}

/// `encoder_core`'s reading of one Python site dict.
fn site_of(site: &Map<String, Value>) -> Site {
    let fields = match site.get("fields") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|f| {
                let f = f.as_object().expect("a field is a dict");
                (text(f, "name").unwrap_or_default(), text(f, "type").unwrap_or_default(), text(f, "source").unwrap_or_default())
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut consts: Vec<(String, Value)> = match site.get("const") {
        Some(Value::Object(table)) => table.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => Vec::new(),
    };
    consts.sort_by(|a, b| a.0.cmp(&b.0));
    Site {
        name: text(site, "name").unwrap_or_default(),
        kind: text(site, "kind").unwrap_or_else(|| "call".into()),
        module: text(site, "module"),
        va: site.get("va").and_then(Value::as_u64).unwrap_or(0),
        payload_mode: text(site, "buf").as_deref() == Some("payload"),
        preview: site.get("preview").and_then(Value::as_u64).map_or(0, |n| usize::try_from(n).unwrap()),
        buf_arg: site.get("buf_arg").and_then(Value::as_i64).unwrap_or(-1),
        event: text(site, "event"),
        hook: text(site, "hook"),
        fields,
        consts,
    }
}

fn encoder(scenario: &Value) -> SegmentEncoder {
    let sites: HashMap<u16, Arc<Site>> = scenario["sites"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, site)| (id.parse().unwrap(), Arc::new(site_of(site.as_object().unwrap()))))
        .collect();
    let authorized = scenario["payload_authorized"].as_bool().unwrap();
    SegmentEncoder::new("seg-1", "agent", 3, 4242, sites, &KEY, FREQ, authorized, 4096).unwrap()
}

fn u64_of(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| panic!("an unsigned integer: {value}"))
}

/// One step of a scenario on ENCODER, checked against Python's output.
fn step(encoder: &mut SegmentEncoder, step: &Value, at: &str) {
    match step["op"].as_str().unwrap() {
        "batch" => {
            let mut artifacts = BTreeMap::new();
            let got = encoder.encode(&bytes(&step["data"]), &mut artifacts);
            if let Some(error) = step.get("error") {
                // WireError is a ValueError; the binding raised ValueError(message).
                assert_eq!(error[0], "WireError", "{at}");
                let message = got.expect_err(&format!("{at}: Python refused the batch"));
                assert_eq!(message, error[1].as_str().unwrap(), "{at}: the refusal's text");
                return;
            }
            let (lines, batch_seq, records) = got.unwrap_or_else(|e| panic!("{at}: Python encoded the batch, Rust refused: {e}"));
            let want = bytes(&step["lines"]);
            assert!(lines == want, "{at}: lines differ\n rust:   {}\n python: {}", show(&lines), show(&want));
            let want_artifacts: BTreeMap<String, Vec<u8>> =
                step["artifacts"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), bytes(v))).collect();
            assert_eq!(artifacts, want_artifacts, "{at}: artifacts");
            assert_eq!(json!({"records": records, "batch_seq": batch_seq}), step["info"], "{at}: info");
        }
        "event" => {
            let tid = step["tid"].as_u64().map(|t| u32::try_from(t).unwrap());
            let line = encoder.control_event(
                step["kind"].as_str().unwrap(),
                u64_of(&step["t_ns"]),
                tid,
                step["payload"].clone(),
                u64_of(&step["skip"]),
            );
            let line = line.unwrap_or_else(|e| panic!("{at}: {e}"));
            let want = bytes(&step["lines"]);
            assert!(line == want, "{at}: event line differs\n rust:   {}\n python: {}", show(&line), show(&want));
        }
        "finalize" => {
            let rows: Vec<(u16, u64, u64)> = step["rings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let get = |k: &str| row.get(k).map_or(0, u64_of);
                    (u16::try_from(get("ring")).unwrap(), get("attempted"), get("dropped"))
                })
                .collect();
            let out = encoder.finalize_rows(rows, u64_of(&step["t_ns"]), u64_of(&step["no_ring"])).unwrap_or_else(|e| panic!("{at}: {e}"));
            let want = bytes(&step["lines"]);
            assert!(out == want, "{at}: finalize lines differ\n rust:   {}\n python: {}", show(&out), show(&want));
        }
        other => panic!("{at}: unknown step {other}"),
    }
}

/// test_trace_wire.Encoding / ProfileEvents: the Rust encoder writes Python's bytes, step for step, and ends in the same
/// state (head, count, stats, source_seq, hits per site).
#[test]
fn the_encoder_writes_pythons_bytes() {
    let value = fixture();
    let scenarios = value["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 72, "10 scripted, 60 randomized, 2 profile scenarios");
    let mut steps = 0;
    for scenario in scenarios {
        let name = scenario["name"].as_str().unwrap();
        let mut encoder = encoder(scenario);
        for (index, recorded) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            step(&mut encoder, recorded, &format!("{name} step {index}"));
            steps += 1;
        }
        let want = &scenario["final"];
        assert_eq!(encoder.chain.head, want["head"].as_str().unwrap(), "{name}: head");
        assert_eq!(encoder.chain.n, u64_of(&want["count"]), "{name}: count");
        assert_eq!(encoder.source_seq, u64_of(&want["source_seq"]), "{name}: source_seq");
        let stats: Map<String, Value> = encoder.stats.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect();
        assert_eq!(Value::Object(stats), want["stats"], "{name}: stats");
        let hits: Map<String, Value> = encoder.hits.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        assert_eq!(Value::Object(hits), want["site_hits"], "{name}: site hits");
    }
    assert_eq!(steps, 77);
}

/// test_native_decoder_matches, the stack layout round trip and test_damaged_batches_are_refused: `decode` gives Python's
/// header (keys in the same order) and records, and refuses what Python refused.
#[test]
fn decode_gives_pythons_header_and_records() {
    let value = fixture();
    let cases = value["decode"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for (index, case) in cases.iter().enumerate() {
        let got = decode(&bytes(&case["data"]));
        if let Some(error) = case.get("error") {
            assert_eq!(error[0], "WireError", "case {index}");
            let message = got.err().unwrap_or_else(|| panic!("case {index}: Python refused the batch ({error}), Rust decoded it"));
            assert_eq!(message, error[1].as_str().unwrap(), "case {index}: the refusal's text");
            continue;
        }
        let (h, records) = got.unwrap_or_else(|e| panic!("case {index}: {e}"));
        // the binding's header dict, in its order
        let header = json!({"producer_gen": h.producer_gen, "batch_seq": h.batch_seq, "qpc": h.qpc, "count": h.count,
            "attempted": h.attempted, "dropped": h.dropped, "read_failed": h.read_failed, "no_ring": h.no_ring});
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&header), keys(&case["header"]), "case {index}: header key order");
        assert_eq!(header, case["header"], "case {index}: header");
        let want = case["records"].as_array().unwrap();
        assert_eq!(records.len(), want.len(), "case {index}");
        for (r, w) in records.iter().zip(want) {
            let hex: String = r.buf.iter().map(|b| format!("{b:02x}")).collect();
            let got = json!({"kind": 1, "stack": r.stack, "flags": r.flags, "site": r.site, "ring": r.ring, "qpc": r.qpc,
                "tid": r.tid, "ring_seq": r.ring_seq, "ret_addr": r.ret_addr, "qpc_end": r.qpc_end, "retval": r.retval,
                "last_error": r.last_error, "args": r.args, "buf": {"$hex": hex}, "buf_addr": r.buf_addr});
            assert_eq!(&got, w, "case {index}: record");
        }
    }
}

/// test_redaction_rules: the preview and the count of masked spans Python gave, at the Python test's limits.
#[test]
fn previews_are_redacted_as_python_redacts_them() {
    let value = fixture();
    let cases = value["redaction"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let raw = bytes(&case["raw"]);
        let limit = usize::try_from(u64_of(&case["limit"])).unwrap();
        let (text, spans) = redact_preview(&raw, case["wide"].as_bool().unwrap(), limit);
        assert_eq!(text, case["text"].as_str().unwrap(), "{}", show(&raw));
        assert_eq!(spans, u64_of(&case["spans"]), "{}", show(&raw));
    }
}
