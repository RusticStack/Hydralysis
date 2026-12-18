//! Sessions of realistic size for the reports, each row made when its page is asked for, and an engine stand-in that
//! serves them as the engine does: pages of `limit` rows behind an `after` cursor, filtered by kind.

use super::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use serde_json::{Map, Value, json};
use std::cell::Cell;

/// One session: COUNT rows, the row at an index made by ROW.
pub struct Session {
    pub name: &'static str,
    pub count: usize,
    pub row: Box<dyn Fn(usize) -> Value>,
}

pub struct Paged {
    pub sessions: Vec<Session>,
    /// The revision `trace_info` answers; a test moves it to stand for a session that changed.
    pub revision: Cell<i64>,
}

impl Engine for Paged {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        json!({"trace": 1}).as_object().cloned()
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        let name = fields.get("session").and_then(Value::as_str).unwrap_or_default();
        let session = self.sessions.iter().find(|session| session.name == name).expect("a known session");
        match command {
            "trace_info" => Ok(json!({"session": name, "revision": self.revision.get(), "gaps": []})),
            "trace_query" if fields.get("group_by").is_some_and(|by| by == "kind") => {
                let kinds = fields.get("kinds").and_then(Value::as_array);
                let mut groups: Vec<(Value, u64)> = Vec::new();
                for row in (0..session.count).map(|index| (session.row)(index)) {
                    if kinds.is_some_and(|kinds| !kinds.contains(&row["kind"])) {
                        continue;
                    }
                    match groups.iter_mut().find(|(kind, _)| *kind == row["kind"]) {
                        Some(group) => group.1 += 1,
                        None => groups.push((row["kind"].clone(), 1)),
                    }
                }
                let groups: Vec<Value> = groups.into_iter().map(|(key, count)| json!({"key": key, "count": count})).collect();
                Ok(json!({"group_by": "kind", "groups": groups, "next": null, "up_to": self.revision.get()}))
            }
            "trace_query" => {
                let kinds = fields.get("kinds").and_then(Value::as_array);
                let limit = fields.get("limit").and_then(Value::as_u64).unwrap_or(1000) as usize;
                let start = fields.get("after").and_then(Value::as_str).map_or(0, |at| at.parse().expect("a cursor of this engine"));
                let stop = (start + limit).min(session.count);
                let rows: Vec<Value> = (start..stop)
                    .map(|index| (session.row)(index))
                    .filter(|row| kinds.is_none_or(|kinds| kinds.contains(&row["kind"])))
                    .collect();
                let next = if stop < session.count { json!(stop.to_string()) } else { Value::Null };
                Ok(json!({"rows": rows, "next": next, "up_to": self.revision.get()}))
            }
            other => Err(EngineFailure::Other { kind: "AssertionError".into(), message: format!("unexpected engine call {other}") }),
        }
    }
}

pub struct NoRuntime;

impl Runtime for NoRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        false
    }

    fn call(&self, action: &str, _args: Map<String, Value>) -> Result<Value, Stop> {
        panic!("unexpected runtime call {action}")
    }
}

pub const KINDS: [&str; 8] = ["survival", "writers", "bypass", "links", "footprint", "names", "discovery", "pair"];

/// A workload: the engine's sessions, the action and its options.
pub struct Workload {
    pub engine: Paged,
    pub action: &'static str,
    pub options: Map<String, Value>,
}

impl Workload {
    pub fn run(&self, extra: &Value) -> Result<Value, Stop> {
        let state = State::default();
        let settings = json!({});
        let tool = Tool { engine: &self.engine, runtime: &NoRuntime, state: &state, settings: &settings };
        let mut options = self.options.clone();
        for (key, value) in extra.as_object().expect("extra options") {
            options.insert(key.clone(), value.clone());
        }
        tool.handle(self.action, Some(&json!("s1")), options)
    }
}

fn one(count: usize, row: impl Fn(usize) -> Value + 'static) -> Vec<Session> {
    vec![Session { name: "s1", count, row: Box::new(row) }]
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("an object")
}

/// KIND at about COUNT engine rows.
pub fn workload(kind: &str, count: usize) -> Workload {
    let (sessions, action, options) = match kind {
        "survival" => (
            one(count, |i| {
                let frame = i / 2;
                if i % 2 == 0 {
                    let ours = frame % 3 != 0;
                    json!({"event_id": format!("e{i}"), "kind": "core.state.write", "seq": i, "process_gen": 1, "thread_gen": 1,
                           "payload": {"state_key": "Actor.speed", "value": i, "frame": frame, "phase": "update",
                                       "site": if ours { "Actor_Update" } else { "Other_Update" }, "ours": ours}})
                } else {
                    json!({"event_id": format!("e{i}"), "kind": "core.state.read", "seq": i, "process_gen": 1, "thread_gen": 1,
                           "payload": {"state_key": "Actor.speed", "value": i, "frame": frame, "phase": "render", "site": "Named"}})
                }
            }),
            "query",
            json!({"report": "survival", "params": {"field": "Actor.speed", "consumer": "Named", "phases": ["update", "render"]}}),
        ),
        "writers" => (
            one(count, |i| {
                if i % 10 == 9 {
                    json!({"event_id": format!("e{i}"), "kind": "app.escape", "seq": i, "process_gen": 1, "thread_gen": 1,
                           "payload": {"object": 4096, "offset": 8, "site": format!("copy_{i}"), "callee": "memcpy"}})
                } else {
                    json!({"event_id": format!("e{i}"), "kind": "core.state.write", "seq": i, "process_gen": 1, "thread_gen": 1,
                           "payload": {"object": 4096 + (i % 4) as i64 * 8, "offset": 8, "size": 4, "site": format!("writer_{i}"), "frame": i / 7}})
                }
            }),
            "query",
            json!({"report": "writers", "params": {"object": 4096, "offset": 8, "size": 4, "static_sites": (0..40).map(|n| json!(
                {"function": format!("0x{:x}", 0x1000 + n * 16), "function_name": format!("static_{n}"), "site": format!("rva:0x{:x}", 0x1004 + n * 16), "instruction": "mov dword ptr [rcx+8], eax"})).collect::<Vec<_>>()}}),
        ),
        "bypass" => (
            one(count, |i| {
                let (thread, step, k) = (1 + (i / 3) % 4, i % 3, i / 3);
                let base = json!({"event_id": format!("e{i}"), "seq": i, "process_gen": 1, "thread_gen": thread});
                let mut row = base.as_object().cloned().unwrap();
                let (kind, payload) = match step {
                    0 => ("core.function.enter", json!({"site": "Dispatch", "receiver": 64 + (k % 2) * 8, "frame": k})),
                    1 => ("core.function.enter", json!({"site": format!("Target_{k}"), "frame": k})),
                    _ => (
                        "core.state.write",
                        json!({"state_key": "Actor.hp", "site": if k % 5 == 0 { "Hook".to_owned() } else { format!("Target_{k}") }, "frame": k}),
                    ),
                };
                row.insert("kind".into(), json!(kind));
                row.insert("payload".into(), payload);
                Value::Object(row)
            }),
            "query",
            json!({"report": "bypass", "params": {"dispatch_sites": {"Dispatch": {"slot": 2}}, "receivers": {"64": "Hero", "72": "Villain"},
                   "hook": "Hook", "field": "Actor.hp", "siblings": ["Target_3"]}}),
        ),
        "links" => (
            one(count, |i| {
                let (thread, k) = (1 + (i / 2) % 3, i / 2);
                if i % 2 == 0 {
                    let name = if k % 4 == 3 { format!("unbound_{k}") } else { format!("f{}", k % 50) };
                    json!({"event_id": format!("e{i}"), "kind": "app.script.call", "seq": i, "process_gen": 1, "thread_gen": thread,
                           "payload": {"script_function": name}})
                } else {
                    let rva = if k % 7 == 6 { 0x9000 } else { 0x1000 + (k % 50) * 16 };
                    json!({"event_id": format!("e{i}"), "kind": "core.function.enter", "seq": i, "process_gen": 1, "thread_gen": thread,
                           "payload": {"rva": rva}})
                }
            }),
            "query",
            json!({"report": "links", "params": {"window": 8, "table": {"rows": (0..50).map(|j| json!(
                {"status": "resolved", "script_name": format!("f{j}"), "native_rva": format!("rva:0x{:x}", 0x1000 + j * 16)})).collect::<Vec<_>>()}}}),
        ),
        "footprint" => {
            let snap = |changed: usize| -> Value {
                let mut map = Map::new();
                for n in 0..60 {
                    let hash = if n < changed { "1" } else { "0" };
                    map.insert(format!("C:/app/state/file_{n}.cfg"), json!({"size": 10, "sha256": hash, "readable": true}));
                }
                Value::Object(map)
            };
            (
                one(count, |i| {
                    json!({"event_id": format!("e{i}"), "kind": if i % 4 == 0 { "core.resource.write" } else { "core.state.write" }, "seq": i,
                           "process_gen": 1, "thread_gen": 1, "payload": {"site": format!("Save_{}", i % 100)}})
                }),
                "query",
                json!({"report": "footprint", "params": {"baseline": snap(0), "control": snap(2), "intervened": snap(6), "removed": snap(4)}}),
            )
        }
        "names" => (
            one(count, |i| {
                json!({"event_id": format!("e{i}"), "kind": "app.lookup", "seq": i, "process_gen": 1, "thread_gen": 1,
                       "payload": {"h": (i as u64 % 5000).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 1}})
            }),
            "query",
            json!({"report": "names", "params": {"algorithm": "fnv1a64", "fields": ["h"],
                   "dictionary": {"game": (0..300).map(|n| format!("name_{n}")).collect::<Vec<_>>()}}}),
        ),
        "discovery" => (
            one(count, |i| {
                json!({"event_id": format!("e{i}"), "kind": "core.function.enter", "seq": i, "process_gen": 1, "thread_gen": 1,
                       "payload": {"site": format!("Fn_{i}")}})
            }),
            "query",
            json!({"report": "discovery", "params": {"candidates": (0..200).map(|n| json!({"key": format!("Never_{n}")})).collect::<Vec<_>>()}}),
        ),
        "pair" => {
            // per object: one create and two truths on the owner, two mirrors on the replica; twenty sync markers each side
            let objects = count / 5;
            let owner = move |i: usize| -> Value {
                if i < 20 {
                    return json!({"event_id": format!("o{i}"), "kind": "app.sync", "seq": null, "process_gen": 1, "thread_gen": 1,
                                  "t_mono_ns": 1_000_000_000_i64 + i as i64 * 10_000_000, "payload": {"n": i}});
                }
                let (object, step) = ((i - 20) / 3, (i - 20) % 3);
                let t = 2_000_000_000_i64 + object as i64 * 1000 + step as i64 * 100;
                if step == 0 {
                    json!({"event_id": format!("o{i}"), "kind": "app.create", "seq": null, "process_gen": 1, "thread_gen": 1, "t_mono_ns": t,
                           "payload": {"obj": object}})
                } else {
                    json!({"event_id": format!("o{i}"), "kind": "app.truth", "seq": null, "process_gen": 1, "thread_gen": 1, "t_mono_ns": t,
                           "payload": {"obj": object, "seq": step, "value": object + step}})
                }
            };
            let replica = move |i: usize| -> Value {
                if i < 20 {
                    return json!({"event_id": format!("r{i}"), "kind": "app.sync_recv", "seq": null, "process_gen": 1, "thread_gen": 1,
                                  "t_mono_ns": 5_000_000_000_i64 + i as i64 * 10_000_000 + 2000, "payload": {"n": i}});
                }
                let (object, step) = ((i - 20) / 2, 1 + (i - 20) % 2);
                let t = 5_000_000_000_i64 - 1_000_000_000 + 2_000_000_000 + object as i64 * 1000 + step as i64 * 100 + 50;
                json!({"event_id": format!("r{i}"), "kind": "app.mirror", "seq": null, "process_gen": 1, "thread_gen": 1, "t_mono_ns": t,
                       "payload": {"obj": object, "seq": step, "value": object + step}})
            };
            (
                vec![
                    Session { name: "s1", count: 20 + objects * 3, row: Box::new(owner) },
                    Session { name: "s2", count: 20 + objects * 2, row: Box::new(replica) },
                ],
                "diff",
                json!({"against": "s2", "mode": "pair"}),
            )
        }
        other => panic!("no workload {other}"),
    };
    Workload { engine: Paged { sessions, revision: Cell::new(7) }, action, options: object(options) }
}
