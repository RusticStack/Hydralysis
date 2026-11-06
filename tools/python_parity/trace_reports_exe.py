"""Python's answers for the fallback inputs of tests/test_trace_reports_native.py, as the `trace` tool serves them.

The in-process test (fixture `trace_reports`) let the pyo3 binding decline some inputs and the Python answer instead. In the
single exe there is no Python: the `trace` tool (native/hydralysis-mcp/src/trace_tool.rs -> `hy_trace::action::Tool::handle`
-> action_reports.rs) reads engine rows itself (`event_of_row`, the twin of `from_engine_rows`) and runs the builders. This
fixture records Python's `trace.handle_action("query", session, {"report": ...})` over a stand-in engine that answers
`trace_info` and one `trace_query` page from recorded rows; the cargo test
`rust/crates/hy-trace/tests/python_parity_trace_reports_exe.rs` drives `Tool::handle` with the same rows and compares.

Only rows the engine can hold are used: TRACE-1 records are canonical (native/vendor/hydra-trace/src/canon.rs refuses floats,
the envelope's `payload` is an object, `seq` an integer), so a float frame, a payload that is not an object, an integer
beyond 64 bits or `NaN` never reach the tool. Each case's answer is `{"ok": json.dumps(reply)}` or
`{"error": [type name, str(error)]}`.

Cases:
    chain_*         the rows of test_the_engine_rows_to_survival_chain_agrees (seed 5): survival and bypass reports
    weird_*         `generated(1, weird=True)` turned into engine rows the same way, minus the rows the engine cannot hold
                    (a float frame): survival and bypass reports
    frame_bool / frame_list / frame_list_one   one state write whose payload frame is true, [1, 2], [1]: survival report
    rva_hex / rva_bad                          the bad-payload rows '{"rva": "0x10", "frame": 2}' and '{"rva": "zz"}':
                                               discovery report
"""

from __future__ import annotations

import copy
import json

from python_parity._tagged import test_module

REPLACES = "tests/test_trace_reports_native.py"

SESSION = "s1"
INFO = {"session": SESSION, "revision": 4, "gaps": []}


class Engine:
    """A stand-in engine: the trace capability, `trace_info`, and every `trace_query` answered by one page."""

    def __init__(self, rows, symbols):
        self.rows, self.symbols = rows, symbols

    def capabilities(self):
        return {"trace": {}}

    def call(self, command, **fields):
        if command == "trace_info":
            return copy.deepcopy(INFO)
        if command == "trace_query":
            return {"rows": copy.deepcopy(self.rows), "symbols": {"rows": copy.deepcopy(self.symbols)}, "next": None, "up_to": None}
        raise AssertionError("unexpected engine call %s" % command)


def rows_of(events):
    """The rows of test_the_engine_rows_to_survival_chain_agrees, as JSON (a tuple is a list, as the engine gives it)."""
    rows = []
    for event in events:
        payload = dict(event["payload"], frame=event["frame"], phase=event["phase"], role=event.get("role"), ours=event.get("ours", False))
        rows.append({"event_id": event["event_id"], "kind": event["kind"], "seq": event["seq"],
                     "payload": json.dumps(payload) if event["seq"] and event["seq"] % 2 else payload,
                     "process_gen": 1, "thread_gen": event["thread_gen"] if not isinstance(event["thread_gen"], tuple) else 7,
                     "va": event["va"]})
    return json.loads(json.dumps(rows))


def holdable(row) -> bool:
    """Whether the engine can store the row's payload: canonical TRACE-1 (no float anywhere)."""
    from hydralysis import trace_canon
    payload = row["payload"]
    payload = json.loads(payload) if isinstance(payload, str) else payload
    try:
        trace_canon.canonical_bytes(payload)
    except trace_canon.NotCanonical:
        return False
    return isinstance(payload, dict)


def record():
    from hydralysis import trace

    t = test_module("test_trace_reports_native")

    def case(name, rows, symbols, options):
        options = dict(options, limit=200)
        client = trace.TraceClient(Engine(rows, symbols))
        try:
            python = {"ok": json.dumps(trace.handle_action("query", SESSION, copy.deepcopy(options), {}, client=client))}
        except Exception as error:  # noqa: BLE001 - the type and text are the comparison
            python = {"error": [type(error).__name__, str(error)]}
        return {"name": name, "rows": rows, "symbols": symbols, "options": options, "info": INFO, "python": python}

    survival = {"report": "survival", "symbols": True, "names": {"0x2000": "Actor_Update"},
                "params": {"field": "Actor.speed", "consumer": "Named", "phases": t.PHASES}}
    bypass = {"report": "bypass", "symbols": True, "names": {"0x2000": "Actor_Update"},
              "params": {"dispatch_sites": {"Named": {"slot": 2}, "Actor_Update": {"slot": None}},
                         "receivers": {"64": "Hero", "72": "Villain"}, "ignore": ["Render"],
                         "static_candidates": {"rva:0x500": ["Actor::SetHp(float)", "Actor::SetHp(double)", "Unseen"]},
                         "hook": "Actor::SetHp(int)", "field": "Actor.hp", "siblings": ["Actor::SetHp(float)"]}}

    cases = []
    for label, events in (("chain", t.generated(5)), ("weird", t.generated(1, weird=True))):
        rows = [row for row in rows_of(events) if holdable(row)]
        symbols = [{"seq": row["seq"], "function": "FUN_2000" if row["seq"] % 3 == 0 else "Named", "stack": ["FUN_20", "", "Plain", "FUN_zz"]}
                   for row in rows if row["seq"] is not None]
        cases.append(case(label + "_survival", rows, symbols, survival))
        cases.append(case(label + "_bypass", rows, symbols, bypass))

    def write(frame):
        return [{"event_id": "e0", "kind": "core.state.write", "seq": 0, "process_gen": 1, "thread_gen": 1, "va": 4096,
                 "payload": {"state_key": "Actor.speed", "value": 1, "frame": 1, "phase": "update"}},
                {"event_id": "e1", "kind": "core.state.write", "seq": 1, "process_gen": 1, "thread_gen": 1, "va": 4096,
                 "payload": {"state_key": "Actor.speed", "value": 2, "frame": frame, "phase": "update"}}]
    plain = {"report": "survival", "params": {"field": "Actor.speed", "consumer": "Named", "phases": t.PHASES}}
    for name, frame in (("frame_bool", True), ("frame_list", [1, 2]), ("frame_list_one", [1])):
        cases.append(case(name, write(frame), [], plain))
    for name, payload in (("rva_hex", '{"rva": "0x10", "frame": 2}'), ("rva_bad", '{"rva": "zz"}')):
        rows = [{"event_id": "e", "kind": "k", "seq": 1, "payload": payload, "thread_gen": 1}]
        cases.append(case(name, rows, [], {"report": "discovery", "params": {}}))
    return {"session": SESSION, "cases": cases}
