use super::*;
use std::cell::RefCell;
use std::collections::HashMap as Table;

#[derive(Default)]
struct FakeEngine {
    calls: RefCell<Vec<(String, Map<String, Value>)>>,
    replies: Table<&'static str, Value>,
    refuse: Option<(&'static str, &'static str)>,
    no_capability: bool,
}

impl FakeEngine {
    fn with(replies: &[(&'static str, Value)]) -> FakeEngine {
        FakeEngine { replies: replies.iter().cloned().collect(), ..FakeEngine::default() }
    }

    fn commands(&self) -> Vec<String> {
        self.calls.borrow().iter().map(|(command, _)| command.clone()).collect()
    }

    fn sent(&self, index: usize) -> Map<String, Value> {
        self.calls.borrow()[index].1.clone()
    }
}

impl Engine for FakeEngine {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        (!self.no_capability).then(|| json!({"trace": 1}).as_object().expect("an object").clone())
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        self.calls.borrow_mut().push((command.to_string(), fields));
        if let Some((code, text)) = self.refuse {
            return Err(EngineFailure::Refused { code: code.into(), text: text.into(), details: Some(json!({"owner": "x"})) });
        }
        Ok(self.replies.get(command).cloned().unwrap_or_else(|| json!({})))
    }
}

#[derive(Default)]
struct FakeRuntime {
    calls: RefCell<Vec<(String, Map<String, Value>)>>,
    fail_on: Option<&'static str>,
    capture_stop: Option<Value>,
    capture_start: Option<Value>,
    not_served: bool,
}

impl FakeRuntime {
    fn actions(&self) -> Vec<String> {
        self.calls.borrow().iter().map(|(action, _)| action.clone()).collect()
    }
}

impl Runtime for FakeRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        !self.not_served
    }

    fn call(&self, action: &str, args: Map<String, Value>) -> Step<Value> {
        let op = args.get("op").and_then(Value::as_str).unwrap_or("").to_string();
        self.calls.borrow_mut().push((action.to_string(), args));
        if self.fail_on == Some(action) {
            return Err(Stop::Raise { kind: "RuntimeError".into(), message: "no such file".into() });
        }
        Ok(match (action, op.as_str()) {
            ("spawn" | "attach", _) => json!({"session": "r".repeat(32), "owner": "o", "pid": 7, "arch": "x64", "state": "spawn_paused"}),
            ("capture", "start") => self.capture_start.clone().unwrap_or_else(|| json!({"ok": true})),
            ("capture", _) => self.capture_stop.clone().unwrap_or_else(|| json!({"ok": true})),
            _ => json!({"state": "running"}),
        })
    }
}

fn opts(value: Value) -> Map<String, Value> {
    value.as_object().expect("options are an object").clone()
}

struct Rig {
    engine: FakeEngine,
    runtime: FakeRuntime,
    state: State,
    settings: Value,
}

impl Rig {
    fn new(engine: FakeEngine) -> Rig {
        Rig { engine, runtime: FakeRuntime::default(), state: State::default(), settings: json!({}) }
    }

    fn run(&self, action: &str, session: Option<&str>, options: Value) -> Step<Value> {
        let tool = Tool { engine: &self.engine, runtime: &self.runtime, state: &self.state, settings: &self.settings };
        let session = session.map(|name| Value::String(name.into()));
        tool.handle(action, session.as_ref(), opts(options))
    }

    fn ok(&self, action: &str, session: Option<&str>, options: Value) -> Value {
        self.run(action, session, options).expect("the action answers")
    }
}

fn plain() -> Rig {
    Rig::new(FakeEngine::default())
}

fn opened() -> FakeEngine {
    FakeEngine::with(&[
        ("trace_open", json!({"session": "s1", "lease": {"cap": "tok"}, "symbols": {"functions": 3}})),
        ("trace_close", json!({"closed": true, "revision": 77, "was_open": true, "sources": ["a"]})),
    ])
}

#[test]
fn test_not_available_without_the_capability() {
    let rig = Rig::new(FakeEngine { no_capability: true, ..FakeEngine::default() });
    let reply = rig.ok("query", Some("s1"), json!({}));
    assert_eq!(reply["not_available"], "trace");
    assert!(rig.engine.commands().is_empty());
}

#[test]
fn test_each_action_sends_its_command() {
    let cases = [
        ("query", Some("s1"), json!({"kinds": ["core.resource.open"], "group_by": ["resource.key"], "limit": 5}), "trace_query"),
        ("diff", Some("s1"), json!({"against": "s2", "group_by": ["kind"]}), "trace_diff"),
        ("explain", Some("s1"), json!({"event_id": "ev_s1_7", "depth": 3}), "trace_explain"),
        ("mark", Some("s1"), json!({"label": "after-login", "note": "n"}), "trace_mark"),
        ("export", Some("s1"), json!({"out": "C:/x/out.jsonl"}), "trace_export"),
        ("check", Some("s1"), json!({"assertions": [{"id": "a1"}]}), "trace_check"),
        ("resymbolize", Some("s1"), json!({"program": "p"}), "trace_resymbolize"),
        ("status", Some("s1"), json!({}), "trace_info"),
        ("status", None, json!({}), "trace_list"),
    ];
    for (action, session, options, command) in cases {
        let rig = plain();
        rig.ok(action, session, options);
        assert_eq!(rig.engine.commands(), [command], "{action}");
    }
}

#[test]
fn test_fields_reach_the_engine_and_empty_ones_do_not() {
    let rig = plain();
    rig.ok("query", Some("s1"), json!({"kinds": ["core.state.write"], "up_to": 9, "limit": 7}));
    assert_eq!(Value::Object(rig.engine.sent(0)), json!({"session": "s1", "kinds": ["core.state.write"], "up_to": 9, "limit": 7}));
    let rig = plain();
    rig.ok("diff", Some("s1"), json!({"against": "s2", "align": {"keys": ["phase"]}}));
    let sent = rig.engine.sent(0);
    assert_eq!((&sent["a"], &sent["b"], &sent["align"]), (&json!("s1"), &json!("s2"), &json!({"keys": ["phase"]})));
}

#[test]
fn test_bad_arguments_are_refused_before_the_engine_is_asked() {
    let bad = [
        ("query", None, json!({})),
        ("query", Some("bad id!"), json!({})),
        ("query", Some("s1"), json!({"limit": 0})),
        ("query", Some("s1"), json!({"limit": 999})),
        ("query", Some("s1"), json!({"kinds": "core.marker"})),
        ("explain", Some("s1"), json!({})),
        ("explain", Some("s1"), json!({"event_id": "x y"})),
        ("explain", Some("s1"), json!({"event_id": "ev_1", "depth": 99})),
        ("mark", Some("s1"), json!({})),
        ("mark", Some("s1"), json!({"label": " "})),
        ("diff", Some("s1"), json!({})),
        ("check", Some("s1"), json!({"assertions": "all"})),
    ];
    for (action, session, options) in bad {
        let rig = plain();
        let shown = options.to_string();
        match rig.run(action, session, options) {
            Err(Stop::Raise { kind, .. }) => assert_eq!(kind, "ValueError", "{action} {shown}"),
            other => panic!("{action} {shown}: {other:?}"),
        }
        assert!(rig.engine.commands().is_empty(), "{action} {shown}");
    }
}

#[test]
fn test_an_engine_refusal_is_answered_as_data() {
    let rig = Rig::new(FakeEngine { refuse: Some(("not_owner", "only the owner may mark")), ..FakeEngine::default() });
    match rig.run("mark", Some("s1"), json!({"label": "a"})) {
        Err(Stop::Answer(answer)) => {
            assert_eq!(answer["error"], "not_owner");
            assert_eq!(answer["command"], "trace_mark");
            assert_eq!(answer["details"]["owner"], "x");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn test_the_mark_carries_the_owner_the_session_was_opened_with() {
    let rig = Rig::new(FakeEngine::with(&[("trace_open", json!({"session": "s9", "lease": {"cap": "tok"}}))]));
    rig.ok("start", Some("s9"), json!({}));
    rig.ok("mark", Some("s9"), json!({"label": "x"}));
    assert_eq!(rig.engine.sent(1)["cap"], "tok");
}

#[test]
fn test_lists_are_cut_counted_and_cited() {
    let groups: Vec<Value> = (0..80).map(|i| json!({"key": format!("k{i}"), "count": i, "representative": format!("ev_s1_{i}")})).collect();
    let rig = Rig::new(FakeEngine::with(&[(
        "trace_query",
        json!({"groups": groups, "revision": 12, "total_events": 5000, "coverage": {"revision": 12, "gaps": [{"reason": "ring-overflow", "dropped": 3}]}}),
    )]));
    let reply = rig.ok("query", Some("s1"), json!({"limit": 10}));
    assert_eq!(reply["groups"].as_array().map(Vec::len), Some(10));
    assert_eq!(reply["bounds"]["truncated"]["groups"], 70);
    assert_eq!(reply["coverage"]["gaps"][0]["reason"], "ring-overflow");
    assert_eq!(reply["citations"][0], json!({"session": "s1", "event_id": "ev_s1_0", "revision": 12}));
}

#[test]
fn test_a_tampered_or_missing_scope_owner_is_answered_as_data() {
    let rig = plain();
    match rig.run("start", None, json!({"scope": {"add": ["svc"]}})) {
        Err(Stop::Answer(answer)) => assert_eq!(answer["error"], "scope_expansion_needs_owner"),
        other => panic!("{other:?}"),
    }
    assert!(rig.engine.commands().is_empty());
}

#[test]
fn test_start_delegates_the_target_to_runtime_and_stop_undoes_it() {
    let rig = Rig::new(opened());
    let started = rig.ok("start", Some("s1"), json!({"launch": {"action": "spawn", "path": "C:/x/app.exe"}}));
    assert_eq!(started["runtime"]["session"], "r".repeat(32));
    assert_eq!(rig.runtime.actions(), ["spawn", "capture"]);
    {
        let calls = rig.runtime.calls.borrow();
        assert_eq!(Value::Object(calls[0].1.clone()), json!({"path": "C:/x/app.exe"}));
        assert_eq!(calls[1].1["op"], "start");
        assert_eq!(calls[1].1["trace"]["session"], "s1");
        assert_eq!(calls[1].1["trace"]["owner"], "tok");
    }
    let stopped = rig.ok("stop", Some("s1"), json!({}));
    assert_eq!(rig.runtime.actions(), ["spawn", "capture", "capture", "detach"]);
    assert_eq!(
        Value::Object(rig.runtime.calls.borrow()[2].1.clone()),
        json!({"op": "stop", "session": "r".repeat(32), "trace_cap": "tok"})
    );
    assert_eq!(rig.engine.commands(), ["trace_open", "trace_close"]);
    assert_eq!(rig.engine.sent(1)["cap"], "tok");
    assert_eq!(stopped["closed"]["revision"], 77);
    assert!(rig.state.link("s1").is_none());
}

#[test]
fn test_a_failed_launch_closes_the_session_it_opened() {
    let mut rig = Rig::new(opened());
    rig.runtime.fail_on = Some("spawn");
    assert!(matches!(rig.run("start", Some("s1"), json!({"launch": {"path": "nope"}})), Err(Stop::Raise { .. })));
    assert_eq!(rig.engine.commands(), ["trace_open", "trace_close"]);
    assert_eq!(rig.engine.sent(1)["cap"], "tok");
    assert!(rig.state.token("s1").is_none());
}

#[test]
fn test_a_failed_capture_closes_the_session_and_detaches_the_target() {
    let mut rig = Rig::new(opened());
    rig.runtime.fail_on = Some("capture");
    assert!(rig.run("start", Some("s1"), json!({"launch": {"path": "x"}})).is_err());
    assert_eq!(rig.engine.commands(), ["trace_open", "trace_close"]);
    assert_eq!(rig.runtime.actions(), ["spawn", "capture", "detach"]);
}

#[test]
fn test_a_bad_launch_or_capture_request_opens_no_session() {
    let cases = [
        json!({"launch": "app.exe"}),
        json!({"launch": {"action": "explode", "path": "x"}}),
        json!({"launch": {"path": "x"}, "capture_options": "fast"}),
        json!({"launch": {"path": "x"}, "capture_options": {"nonsense": 1}}),
    ];
    for options in cases {
        let rig = Rig::new(opened());
        assert!(matches!(rig.run("start", Some("s1"), options), Err(Stop::Raise { .. })));
        assert!(rig.engine.commands().is_empty());
        assert!(rig.state.token("s1").is_none());
    }
}

#[test]
fn a_target_the_recorder_does_not_serve_goes_to_python_before_anything_opens() {
    let mut rig = Rig::new(opened());
    rig.runtime.not_served = true;
    assert!(matches!(rig.run("start", Some("s1"), json!({"launch": {"path": "x"}})), Err(Stop::Delegate(_))));
    assert!(rig.engine.commands().is_empty());
}

fn capture_cycle(rig: &mut Rig, start: Value, stop: Value) -> (Value, Value) {
    let probes: Vec<Value> = (0..30).map(|n| json!({"id": n, "note": "x".repeat(200)})).collect();
    rig.runtime.capture_start = Some(json!({"capture": "cap_1", "state": "open", "trace": {
        "started": true, "probes": probes, "refusals": [{"probe": "p", "reason": "r", "limitation": "l", "required": false}], "fault_context": {"text": "y".repeat(500)},
        "fault_policy": "fatal", "segment": "C:/nowhere/agent.seg", "segment_id": "seg/agent/1"}}));
    rig.runtime.capture_stop = Some(
        json!({"capture": "cap_1", "state": "closed", "baseline": {"hooks": {"h": "z".repeat(3000)}}, "trace": {
        "stopped": true, "detach": {"quiescent": true}, "safe_state": null,
        "health": {"records": 12, "producer": {"dropped": 0, "rings": ["r".repeat(3000)]}, "producer_state": "final", "reads_refused": 0, "transport": {"batches_missing": 0}, "errors": [],
                   "claims": {"attached": true}, "verify": {"outcome": "clean"}}}}),
    );
    let mut launch = opts(start);
    launch.insert("launch".into(), json!({"path": "C:/x/app.exe"}));
    let started = rig.ok("start", Some("s1"), Value::Object(launch));
    let stopped = rig.ok("stop", Some("s1"), stop);
    (started, stopped)
}

#[test]
fn test_start_and_stop_answer_compactly_by_default() {
    let mut rig = Rig::new(opened());
    let (started, stopped) = capture_cycle(&mut rig, json!({}), json!({}));
    assert!(started.to_string().len() < 2048, "{started}");
    assert!(stopped.to_string().len() < 2048, "{stopped}");
    assert_eq!(started["cap"], "tok");
    assert_eq!(started["runtime"]["owner"], "o");
    assert_eq!(started["runtime"]["pid"], 7);
    assert_eq!(started["runtime"]["capture"]["probes"], 30);
    assert_eq!(started["runtime"]["capture"]["refusals"][0]["limitation"], "l");
    assert_eq!(started["runtime"]["capture"]["segment_id"], "seg/agent/1");
    assert_eq!(started["next"]["arguments"]["action"], "resume");
    assert!(started.get("opened").is_none());
    assert_eq!(stopped["closed"]["was_open"], true);
    assert!(stopped["closed"].get("sources").is_none());
    let capture = &stopped["runtime"]["capture"];
    assert_eq!(
        (&capture["stopped"], &capture["records"], &capture["verify"], &capture["dropped"]),
        (&json!(true), &json!(12), &json!("clean"), &json!(0))
    );
    assert_eq!(stopped["next"]["arguments"]["action"], "query");
    // The reply keeps the recorded key order.
    let keys: Vec<&String> = started.as_object().expect("an object").keys().collect();
    assert_eq!(keys[..6], ["session", "scope", "limitations", "cap", "next", "runtime"]);
}

#[test]
fn test_options_detail_answers_in_full() {
    let mut rig = Rig::new(opened());
    let (started, stopped) = capture_cycle(&mut rig, json!({"detail": true}), json!({"detail": true}));
    assert_eq!(started["opened"]["symbols"]["functions"], 3);
    assert_eq!(started["runtime"]["capture"]["trace"]["probes"].as_array().map(Vec::len), Some(30));
    assert!(stopped["runtime"]["capture"].get("baseline").is_some());
}

#[test]
fn test_the_reply_is_answered_with_what_a_failed_ingest_left() {
    let mut rig = Rig::new(FakeEngine {
        replies: [("trace_open", json!({"session": "s1", "lease": {"cap": "tok"}}))].into_iter().collect(),
        ..FakeEngine::default()
    });
    let folder = std::env::temp_dir().join(format!("hy-trace-action-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a scratch folder");
    let path = folder.join("agent.seg");
    let body = br#"{"kind":"core.marker","n":0,"hash":"h"}"#;
    let mut data = format!("{:08x} ", crc32fast::hash(body)).into_bytes();
    data.extend_from_slice(body);
    data.push(b'\n');
    std::fs::write(&path, &data).expect("the fixture is written");
    rig.engine.refuse = None;
    let reply = rig.ok("stop", Some("later"), json!({"segment": path.to_string_lossy(), "segment_id": "later/agent/1", "cap": "tok"}));
    assert_eq!(rig.engine.commands(), ["trace_append", "trace_close"]);
    assert_eq!(reply["ingested"]["events"], 1);
    assert_eq!(rig.engine.sent(0)["events"], json!([{"kind": "core.marker", "n": 0}]));
}

#[test]
fn test_status_includes_the_runtime_session_it_is_linked_to() {
    let rig = Rig::new(FakeEngine::with(&[("trace_info", json!({"revision": 5, "events": 10}))]));
    locked(&rig.state.links).insert("s1".into(), "r".repeat(32));
    let reply = rig.ok("status", Some("s1"), json!({}));
    assert_eq!(reply["runtime"]["state"], "running");
    assert_eq!(reply["events"], 10);
}

#[test]
fn test_a_dead_runtime_session_is_part_of_the_status() {
    let mut rig = Rig::new(FakeEngine::with(&[("trace_info", json!({"revision": 5}))]));
    rig.runtime.fail_on = Some("status");
    locked(&rig.state.links).insert("s1".into(), "r".repeat(32));
    assert_eq!(rig.ok("status", Some("s1"), json!({}))["runtime"], json!({"error": "no such file"}));
}

#[test]
fn an_import_appends_every_event_once_in_order_at_any_number_of_batches() {
    let folder = std::env::temp_dir().join(format!("hy-trace-import-batches-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    for count in [1, BATCH_EVENTS - 1, BATCH_EVENTS, BATCH_EVENTS + 1, 2 * BATCH_EVENTS] {
        let events: Vec<Value> = (0..count)
            .map(|n| json!({"kind": "app.tick", "source_id": "s", "source_seq": n, "producer_gen": 1, "clock_domain": "m", "t_mono_ns": n, "confidence": "exact"}))
            .collect();
        let path = folder.join("events.jsonl");
        std::fs::write(&path, events.iter().map(|event| format!("{event}\n")).collect::<String>()).unwrap();
        let rig = plain();
        let reply = rig.ok("import", Some("s1"), json!({"input": path.to_str().unwrap()}));
        assert_eq!((&reply["imported"], &reply["lost_producers"]), (&json!(count), &json!(0)));
        let calls = rig.engine.calls.borrow();
        let batches: Vec<&Vec<Value>> =
            calls.iter().filter(|(command, _)| command == "trace_append").map(|(_, sent)| sent["events"].as_array().unwrap()).collect();
        assert_eq!(batches.len(), count.div_ceil(BATCH_EVENTS));
        assert!(batches.iter().all(|batch| batch.len() <= BATCH_EVENTS));
        assert_eq!(batches.into_iter().flatten().collect::<Vec<_>>(), events.iter().collect::<Vec<_>>());
    }
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_missing_or_damaged_import_and_a_report_or_a_pairing_are_answered_here() {
    let rig = plain();
    let Ok(missing) = rig.run("import", Some("s1"), json!({"input": "Z:/no/such.jsonl"})) else {
        panic!("a missing file is native");
    };
    assert_eq!(missing["outcome"], json!("missing"));
    let damaged = std::env::temp_dir().join(format!("hy-trace-damaged-{}.jsonl", std::process::id()));
    std::fs::write(&damaged, b"{nope\n{}\n").expect("write the damaged file");
    let read = rig.run("import", Some("s1"), json!({"input": damaged.to_string_lossy()}));
    let _ = std::fs::remove_file(&damaged);
    let Ok(read) = read else { panic!("a damaged file is answered: {read:?}") };
    let reason = "not JSON: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)";
    assert_eq!(read["damage"], json!({"kind": "corrupt", "line": 1, "reason": reason}), "{read}");
    assert_eq!(read["imported"], json!(0));
    assert!(!matches!(rig.run("query", Some("s1"), json!({"report": "survival"})), Err(Stop::Delegate(_))));
    assert!(!matches!(rig.run("diff", Some("s1"), json!({"against": "s2", "mode": "pair"})), Err(Stop::Delegate(_))));
}

#[test]
fn a_profile_python_module_is_refused_with_no_python_and_the_engine_is_not_asked() {
    let folder = std::env::temp_dir().join(format!("hy-trace-module-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let source = "def query(rows, params):\n    return len(rows)\n";
    std::fs::write(folder.join("q.py"), source).unwrap();
    let baseline = include_str!("../../../../rust/crates/hydralysis-mcp/resources/profiles/baseline_fixtures.toml");
    let digest = crate::profile::hex_sha256(source.as_bytes());
    let text = format!("{baseline}\n[[queries]]\nid = \"app.top\"\nmodule = \"q.py\"\nsha256 = \"{digest}\"\n");
    std::fs::write(folder.join("profile.toml"), text).unwrap();
    let rig = plain();
    let tool = Tool { engine: &rig.engine, runtime: &rig.runtime, state: &rig.state, settings: &rig.settings };
    let options = json!({"profile": folder.join("profile.toml").to_string_lossy(), "profile_query": "app.top"});
    let refused = tool.handle("query", Some(&json!("s1")), opts(options));
    let _ = std::fs::remove_dir_all(&folder);
    match refused {
        Err(Stop::Raise { kind, message }) => {
            assert_eq!(kind, "QueryModuleError");
            assert!(message.starts_with("app.top is a Python query module (q.py): hydralysis runs no Python"), "{message}");
        }
        other => panic!("not refused: {:?}", other.map_err(|stop| stop.described())),
    }
    assert!(rig.engine.commands().is_empty(), "the rows were not asked for");
}
