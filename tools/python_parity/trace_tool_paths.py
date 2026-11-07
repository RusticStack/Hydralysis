"""Python's answers for the exe's trace paths that replaced the pyo3 bindings of `link_events` and `pair_report`.

In the product the bindings were only reached through `trace.handle_action`: `query` with `options.report = "links"`
(events built by `trace_reports.from_engine_rows` from engine rows, then `trace_bindings.link_events`) and `diff` with
`options.mode = "pair"` (`trace._rows` then `trace_pairing.pair_report`). The exe answers both in
`hy_trace::action::Tool::handle` (rust/crates/hy-trace/src/action_reports.rs). The cargo test
`rust/crates/hy-trace/tests/python_parity_trace_tool_paths.rs` runs `Tool::handle` over a fake engine serving the same rows
and compares the shaped reply with Python's `handle_action` over a fake `TraceClient` serving them.

Engine rows are what an engine sends: text `event_id`, text `kind`, integer `seq`, integer `process_gen` / `thread_gen` (or
null), integer `t_mono_ns`, an object `payload`. They are made from the inputs of tests/test_rust_parity_bindings.py and
tests/test_rust_parity_pairing.py (same seeds), mapped onto those column types:

    links_synthetic    seeds 0..149 (the bindings test's `trace` and `table`): thread 1/2/3/"t4" -> process 1 thread 1/2/3/4,
                       None -> null; rva in the payload, as an int or as `0x` text alternately
    links_threads      seed 4: 60 traces with thread generations over two process generations (`(p, t)` text order)
    links_payloads     seed 5: script_function ["x"], 7, "" and a payload that is an empty object
    links_tables       seed 5: the 5 row mutations, {"rows": "no"}, {} and a missing table, as `options.params.table`
    links_windows      seed 5: window 0, -1, "3", 2.5, True
    pair_synthetic     seeds 0..119 (the pairing test's `session` and specs, `options.pair`)
    pair_values        seed 11: the 10 payload mutations on each side (20)
    pair_missing_id    seed 7: event_id null on every 5th owner event in turn
"""

from __future__ import annotations

import copy
import json
import random

from python_parity._tagged import tagged, test_module

REPLACES = "tests/test_rust_parity_bindings.py"


class FakeClient:
    """`TraceClient` over fixed rows: one page, filtered by session and kinds, as the engine answers `trace_query`."""

    def __init__(self, sessions: dict):
        self.sessions = sessions

    def available(self) -> bool:
        return True

    def info(self, session, **fields):
        return {"session": session, "revision": 7, "gaps": []}

    def query(self, session, kinds=None, limit=None, after=None, up_to=None, with_symbols=None, **fields):
        rows = [row for row in self.sessions.get(session, []) if not kinds or row["kind"] in kinds]
        return {"rows": copy.deepcopy(rows), "next": None, "up_to": 1}


def reply(action, session, options, sessions) -> dict:
    from hydralysis import trace
    try:
        return {"ok": json.dumps(trace.handle_action(action, session, copy.deepcopy(options), {}, client=FakeClient(sessions)))}
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": [type(error).__name__, str(error)]}


def link_rows(events, process=lambda thread: 1):
    rows = []
    for index, event in enumerate(events):
        thread = event.get("thread_gen")
        thread = int(thread[1:]) if isinstance(thread, str) else thread
        payload = dict(event.get("payload") or {})
        if event.get("rva") is not None:
            payload["rva"] = event["rva"] if index % 2 else hex(event["rva"])
        rows.append({"event_id": "e%d" % index, "kind": event.get("kind") or "app.script.call", "seq": event.get("seq"),
                     "process_gen": None if thread is None else process(thread), "thread_gen": thread, "t_mono_ns": 1000 + index,
                     "payload": payload})
    return rows


def links_case(rows, params):
    options = {"report": "links", "params": params}
    return {"rows": tagged(rows), "options": tagged(options), "python": reply("query", "s1", options, {"s1": rows})}


def pair_rows(events):
    return [{"event_id": "e%s" % e["event_id"] if e.get("event_id") is not None else None, "kind": e["kind"],
             "seq": None, "process_gen": 1, "thread_gen": 1, "t_mono_ns": e["t_mono_ns"], "payload": e.get("payload") or {}}
            for e in events]


def pair_case(owner, replica, spec):
    sessions = {"owner": pair_rows(owner), "replica": pair_rows(replica)}
    options = {"against": "replica", "mode": "pair", **({"pair": spec} if spec is not None else {})}
    return {"owner": tagged(sessions["owner"]), "replica": tagged(sessions["replica"]), "options": tagged(options),
            "python": reply("diff", "owner", options, sessions)}


def record():
    b = test_module("test_rust_parity_bindings")
    p = test_module("test_rust_parity_pairing")

    links_synthetic = []
    for seed in range(150):
        rng = random.Random(seed)
        events = b.trace(rng, rng.randint(0, 80))
        tab = b.table(rng)
        links_synthetic.append(links_case(link_rows(events), {"table": tab, "window": rng.choice([0, 1, 3, 8, 50])}))

    tab = {"rows": [{"script_name": "f", "status": "resolved", "native_rva": "rva:0x10"}]}
    rng = random.Random(4)
    links_threads = []
    for _ in range(60):
        events = []
        for number in range(rng.randint(0, 40)):
            thread = rng.choice([1, 9, 10, None, -1, 2])
            if rng.random() < 0.4:
                events.append({"seq": rng.randint(0, 12), "thread_gen": thread, "kind": "app.script.call",
                               "payload": {"script_function": rng.choice(["f", "g"])}})
            else:
                events.append({"seq": rng.randint(0, 12), "thread_gen": thread, "kind": "core.function.enter", "rva": rng.choice([16, 17, None])})
        links_threads.append(links_case(link_rows(events, process=lambda thread: 1 + (thread % 3 == 0) * 9),
                                        {"table": tab, "window": rng.choice([1, 2, 8])}))

    rng = random.Random(5)
    events, tab = b.trace(rng, 40), b.table(rng)
    links_payloads = []
    for payload in ({"script_function": ["x"]}, {"script_function": 7}, {"script_function": ""}, {}):
        broken = copy.deepcopy(events)
        for event in broken[::4]:
            event["payload"] = payload
        links_payloads.append(links_case(link_rows(broken), {"table": tab}))
    links_tables = []
    for key, value in (("status", None), ("script_name", ["x"]), ("native_rva", "rva:zz"), ("native_rva", "r"), ("native_rva", 5)):
        broken = copy.deepcopy(tab)
        broken["rows"][0][key] = value
        links_tables.append(links_case(link_rows(events), {"table": broken}))
    links_tables.append(links_case(link_rows(events), {"table": {"rows": "no"}}))
    links_tables.append(links_case(link_rows(events), {"table": {}}))
    links_tables.append(links_case(link_rows(events), {}))
    links_windows = [links_case(link_rows(events), {"table": tab, "window": window}) for window in (0, -1, "3", 2.5, True)]

    specs = [None, {"max_error": 4}, {"max_error": 2.5, "gap_factor": 3.5}, {"min_gap_ns": 50_000_000, "latency_allowance_ns": 1.9e7}]
    pair_synthetic = []
    for seed in range(120):
        rng = random.Random(seed)
        owner, replica = p.session(rng, objects=rng.randint(1, 6), per_object=rng.randint(1, 30), drift=rng.choice([1.0, 1.0, 1.0001, 0.9997]),
                                   offset=rng.choice([0, 250_000_000, -40_000_000]), markers=rng.choice([0, 2, 3, 5, 8]),
                                   dropped=rng.choice([0.0, 0.2, 0.7]), ints=rng.random() < 0.6, gap=rng.random() < 0.5)
        pair_synthetic.append(pair_case(owner, replica, rng.choice(specs)))

    rng = random.Random(11)
    owner, replica = p.session(rng, objects=2)
    pair_values = []
    for mutate in (lambda q: q.update(value=True), lambda q: q.update(value="3"), lambda q: q.update(value=None),
                   lambda q: q.update(seq=1.5), lambda q: q.update(seq=None), lambda q: q.update(obj=2.5), lambda q: q.update(obj=None),
                   lambda q: q.update(obj="aé"), lambda q: q.update(value=10 ** 12), lambda q: q.update(value=[1])):
        for side in (owner, replica):
            broken = copy.deepcopy(side)
            for event in broken[::3]:
                if event["kind"] in ("app.truth", "app.mirror"):
                    mutate(event["payload"])
            pair_values.append(pair_case(*(broken, replica) if side is owner else (owner, broken), None))

    rng = random.Random(7)
    owner, replica = p.session(rng, objects=3)
    pair_missing_id = []
    for index in range(0, len(owner), 5):
        broken = copy.deepcopy(owner)
        broken[index]["event_id"] = None
        pair_missing_id.append(pair_case(broken, replica, None))

    return {"links_synthetic": links_synthetic, "links_threads": links_threads, "links_payloads": links_payloads,
            "links_tables": links_tables, "links_windows": links_windows, "pair_synthetic": pair_synthetic,
            "pair_values": pair_values, "pair_missing_id": pair_missing_id}
