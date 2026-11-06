"""Python's answers for tests/test_trace_reports_native.py: the report builders of `hydralysis.trace_reports` (hy-trace `reports`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_reports.rs` reads each case's inputs the way the pyo3 binding
did (native/src/trace/reports.rs), runs the `hy_trace::reports` builder and compares the `json.dumps(..., default=repr)` text
with Python's (key order, int versus float). A shape the binding declined (`TraceFallback`) may fall back to Python; it must
never answer differently. Inputs are `_tagged.tagged` JSON (a tuple stays a `$tuple`, as the binding told tuples from lists).
A dict whose keys are not all text is recorded as a list of `[key, value]` pairs.

`events` holds the generated pages, `generated(seed)` and `generated(seed, weird=True)` of the Python test, by name
("plain:<seed>", "weird:<seed>"). Sections, each as in the Python test (same seeds, counts and arguments):
    native_path       seed 3: the five builders on a generated page; each must answer (no fallback)
    survival          seeds 0..29 x phases (PHASES, None, ["render","update"]), gaps by seed % 3, representatives seed % 4 (90)
    chain             seed 5 rows through Python's `from_engine_rows`, then write_survival and hook_bypass on its events (2)
    edges             seeds 0..19: observed_edges(candidates, seed % 6), hook_bypass x 3 siblings with its `observed`, and
                      hook_bypass(hook="x", field="Actor.speed") (100)
    dispatch          seeds 0..19 x 2 candidates x 3 ignores x 2 receiver_class (None, the receivers map) (240)
    writers           seeds 0..19 x 3 option sets, plus the negative offset case (61)
    discovery         the one discovery_report case
    weird             seed 1 weird page through write_survival, observed_edges, hook_bypass (3), and three single odd events
                      through write_survival (3)
    from_engine_rows  the inputs and Python's `repr` answer of test_the_engine_rows_to_survival_chain_agrees and
                      test_engine_rows_with_bad_payloads_reach_python (7). No public Rust function: the binding implemented it
                      itself in pyo3 (hy-trace's twin `action_reports::event_of_row` is private); recorded for a later test.
"""

from __future__ import annotations

import copy
import json

from python_parity._tagged import tagged, test_module

REPLACES = "tests/test_trace_reports_native.py"


def text(value):
    return json.dumps(value, default=repr)       # what the Python test compared: no sort_keys, key order is the answer


def answer(function):
    """`{"ok": text(result)}` or `{"error": [type name, str(error)]}` (the test compared the type name of what was raised)."""
    try:
        return {"ok": text(function())}
    except Exception as error:  # noqa: BLE001 - the type is the comparison
        return {"error": [type(error).__name__, str(error)]}


def pairs(mapping):
    return [[tagged(key), tagged(value)] for key, value in mapping.items()]


def record():
    from hydralysis import trace_reports as tr

    t = test_module("test_trace_reports_native")
    PHASES = t.PHASES
    pages = {}

    def page(seed, weird=False):
        name = "%s:%d" % ("weird" if weird else "plain", seed)
        if name not in pages:
            pages[name] = t.generated(seed, weird=weird)
        return name, copy.deepcopy(pages[name])

    # test_generated_pages_really_take_the_native_path
    name, events = page(3)
    native_path = [
        {"report": "write_survival", "events": name, "field": "Actor.speed", "consumer": "Render", "phases": PHASES,
         "gaps": [{"frame": 3}], "representatives": 3,
         "python": answer(lambda: tr.write_survival(copy.deepcopy(events), field="Actor.speed", consumer="Render", phases=PHASES,
                                                    gaps=[{"frame": 3}], representatives=3))},
        {"report": "observed_edges", "events": name, "static_candidates": {"a": ["b"]}, "frames_per_edge": 5,
         "python": answer(lambda: tr.observed_edges(copy.deepcopy(events), static_candidates={"a": ["b"]}, frames_per_edge=5))},
        {"report": "hook_bypass", "events": name, "hook": "h", "field": "Actor.hp", "siblings": None, "observed": None, "per_class": 5,
         "python": answer(lambda: tr.hook_bypass(copy.deepcopy(events), hook="h", field="Actor.hp", siblings=None, observed=None,
                                                 per_class=5))},
        {"report": "field_writers", "events": name, "static_sites": [], "object_addr": 0x5000, "offset": 8, "size": 4, "names": None,
         "escape_kind": "app.escape", "write_kinds": tagged(("core.state.write",)), "per_site": 3,
         "python": answer(lambda: tr.field_writers([], copy.deepcopy(events), object_addr=0x5000, offset=8, size=4, names=None,
                                                   escape_kind="app.escape", write_kinds=("core.state.write",), per_site=3))},
        {"report": "edges_from_dispatch", "events": name, "dispatch_sites": {"Wrapper": {"slot": 1}}, "receiver_class": None,
         "ignore": tagged(()), "candidates": None,
         "python": answer(lambda: tr.edges_from_dispatch(copy.deepcopy(events), {"Wrapper": {"slot": 1}}, receiver_class=None,
                                                         ignore=(), candidates=None))},
    ]

    # test_write_survival_agrees_on_generated_pages
    survival = []
    for seed in range(30):
        name, events = page(seed)
        gaps = [[{"frame": 3}, {"first_frame": 5, "last_frame": 7}, {"first_frame": 9}, {"other": 1}], None, []][seed % 3]
        for phases in (PHASES, None, ["render", "update"]):
            survival.append({"events": name, "field": "Actor.speed", "consumer": "Render", "phases": phases, "gaps": gaps,
                             "representatives": seed % 4,
                             "python": answer(lambda: tr.write_survival(copy.deepcopy(events), field="Actor.speed", consumer="Render",
                                                                        phases=phases, gaps=copy.deepcopy(gaps),
                                                                        representatives=seed % 4))})

    # test_the_engine_rows_to_survival_chain_agrees
    rows = []
    for event in t.generated(5):
        payload = dict(event["payload"], frame=event["frame"], phase=event["phase"], role=event.get("role"), ours=event.get("ours", False))
        rows.append({"event_id": event["event_id"], "kind": event["kind"], "seq": event["seq"],
                     "payload": json.dumps(payload) if event["seq"] and event["seq"] % 2 else payload,
                     "process_gen": 1, "thread_gen": event["thread_gen"] if not isinstance(event["thread_gen"], tuple) else 7,
                     "va": event["va"]})
    symbols = {row["seq"]: {"function": "FUN_2000" if row["seq"] % 3 == 0 else "Named", "stack": ["FUN_20", "", "Plain", "FUN_zz"]}
               for row in rows if row["seq"] is not None}
    names = {"0x2000": "Actor_Update", 32: "Small"}
    engine_events = tr.from_engine_rows(copy.deepcopy(rows), names=names, symbols=symbols)
    from_engine_rows = [{"rows": tagged(rows), "names": pairs(names), "symbols": pairs(symbols),
                         "python_repr": repr(engine_events)}]
    pages["engine:5"] = engine_events
    chain = [
        {"report": "write_survival", "events": "engine:5", "field": "Actor.speed", "consumer": "Named", "phases": PHASES,
         "gaps": None, "representatives": 3,
         "python": answer(lambda: tr.write_survival(copy.deepcopy(engine_events), field="Actor.speed", consumer="Named", phases=PHASES))},
        {"report": "hook_bypass", "events": "engine:5", "hook": "Named", "field": "Actor.hp", "siblings": None, "observed": None,
         "per_class": 5, "python": answer(lambda: tr.hook_bypass(copy.deepcopy(engine_events), hook="Named", field="Actor.hp"))},
    ]

    # test_engine_rows_with_bad_payloads_reach_python
    for payload in ("{not json}", "[1, 2]", '{"a": NaN}', '{"rva": "0x10", "frame": 2}', '{"rva": "zz"}', '{"big": 123456789012345678901234567890}'):
        bad = [{"event_id": "e", "kind": "k", "seq": 1, "payload": payload, "thread_gen": 1}]
        try:
            said = repr(tr.from_engine_rows(copy.deepcopy(bad)))
        except Exception as error:  # noqa: BLE001
            said = type(error).__name__
        from_engine_rows.append({"rows": tagged(bad), "names": None, "symbols": None, "python_repr": said})

    # test_edges_and_bypass_agree
    candidates = {"rva:0x500": ["Actor::SetHp(float)", "Actor::SetHp(double)", "Unseen"], "rva:0x600": ["Z", "A"]}
    edges = []
    for seed in range(20):
        name, events = page(seed)
        edges.append({"report": "observed_edges", "events": name, "static_candidates": candidates, "frames_per_edge": seed % 6,
                      "python": answer(lambda: tr.observed_edges(copy.deepcopy(events), static_candidates=copy.deepcopy(candidates),
                                                                 frames_per_edge=seed % 6))})
        observed = tr.observed_edges(copy.deepcopy(events), static_candidates=copy.deepcopy(candidates), frames_per_edge=seed % 6)["observed"]
        for siblings in (None, ["Actor::SetHp(float)"], []):
            edges.append({"report": "hook_bypass", "events": name, "hook": "Actor::SetHp(int)", "field": "Actor.hp", "siblings": siblings,
                          "observed": tagged(observed), "per_class": seed % 4,
                          "python": answer(lambda: tr.hook_bypass(copy.deepcopy(events), hook="Actor::SetHp(int)", field="Actor.hp",
                                                                  siblings=siblings, observed=copy.deepcopy(observed), per_class=seed % 4))})
        edges.append({"report": "hook_bypass", "events": name, "hook": "x", "field": "Actor.speed", "siblings": None, "observed": None,
                      "per_class": 5, "python": answer(lambda: tr.hook_bypass(copy.deepcopy(events), hook="x", field="Actor.speed"))})

    # test_dispatch_edges_agree
    sites = {"Wrapper": {"slot": 2}, "Other::Thread": {"slot": None}, "FromStatic": {}}
    receivers = {0x40: "Hero", 0x48: "Villain"}
    dispatch = []
    for seed in range(20):
        name, events = page(seed)
        for cands in (None, {"Wrapper": ["Actor::SetHp(int)", "Render"], "Other::Thread": []}):
            for ignore in ((), ("Render",), ["OurHook", "Caller"]):
                for callback in (None, lambda address: receivers.get(address)):
                    dispatch.append({"events": name, "dispatch_sites": sites, "receiver_class": None if callback is None else pairs(receivers),
                                     "ignore": tagged(ignore), "candidates": cands,
                                     "python": answer(lambda: tr.edges_from_dispatch(copy.deepcopy(events), copy.deepcopy(sites),
                                                                                     receiver_class=callback, ignore=ignore,
                                                                                     candidates=copy.deepcopy(cands)))})

    # test_field_writers_agree
    static = [{"function": "0x2000", "site": "0x2010", "instruction": "mov [rcx+8], eax"},
              {"function": 0x2100, "site": 0x2110}, {"function": "0x2200", "function_name": "Named", "site": "s"},
              {"function": "zz", "site": "bad"}, {"site": "none"}, {"function": "0x2000", "site": "again"}]
    wnames = {"0x2000": "Actor_Update", 0x2100: "Actor_Hit", "weird": "Lost"}
    defaults = {"escape_kind": "app.escape", "write_kinds": ("core.state.write",), "per_site": 3}
    writers = []
    for seed in range(20):
        name, events = page(seed)
        for kwargs in ({}, {"per_site": 1}, {"escape_kind": "other", "write_kinds": ("core.state.write", "core.function.enter")}):
            options = dict(defaults, **kwargs)
            writers.append({"events": name, "static_sites": static, "object_addr": 0x5000, "offset": 8, "size": 4, "names": pairs(wnames),
                            "escape_kind": options["escape_kind"], "write_kinds": tagged(options["write_kinds"]),
                            "per_site": options["per_site"],
                            "python": answer(lambda: tr.field_writers(copy.deepcopy(static), copy.deepcopy(events), object_addr=0x5000,
                                                                      offset=8, size=4, names=dict(wnames), **kwargs))})
    writers.append({"events": None, "static_sites": [], "object_addr": 0x5000, "offset": -8, "size": 4, "names": None,
                    "escape_kind": "app.escape", "write_kinds": tagged(("core.state.write",)), "per_site": 3,
                    "python": answer(lambda: tr.field_writers([], [], object_addr=0x5000, offset=-8, size=4))})

    # test_the_discovery_report_agrees
    exercised = [{"key": "a", "kind": "k", "count": 2}, {"key": "b"}, {"key": 3}]
    dcandidates = [{"key": "b"}, {"key": "c"}, {"key": 3}, {"key": None}, {}]
    dgaps = [{"interval": [1, 2], "reason": "observer-inactive"}]
    discovery = [{"exercised": exercised, "candidates": dcandidates, "observation_gaps": dgaps,
                  "python": answer(lambda: tr.discovery_report(exercised=copy.deepcopy(exercised), candidates=copy.deepcopy(dcandidates),
                                                               observation_gaps=copy.deepcopy(dgaps)))}]

    # test_shapes_the_port_does_not_model_give_the_python_answer
    name, events = page(1, weird=True)
    weird = [
        {"report": "write_survival", "events": name, "field": "Actor.speed", "consumer": "Render", "phases": PHASES, "gaps": None,
         "representatives": 3,
         "python": answer(lambda: tr.write_survival(copy.deepcopy(events), field="Actor.speed", consumer="Render", phases=PHASES))},
        {"report": "observed_edges", "events": name, "static_candidates": None, "frames_per_edge": 5,
         "python": answer(lambda: tr.observed_edges(copy.deepcopy(events)))},
        {"report": "hook_bypass", "events": name, "hook": "h", "field": "Actor.hp", "siblings": None, "observed": None, "per_class": 5,
         "python": answer(lambda: tr.hook_bypass(copy.deepcopy(events), hook="h", field="Actor.hp"))},
    ]
    for odd in ({"payload": [1]}, {"seq": 1.5, "frame": 1, "payload": {"state_key": "f"}, "kind": "core.state.write"},
                {"frame": [1], "kind": "core.state.write", "payload": {"state_key": "f"}}):
        key = "odd:%d" % len(weird)
        pages[key] = [odd]
        weird.append({"report": "write_survival", "events": key, "field": "f", "consumer": "c", "phases": None, "gaps": None,
                      "representatives": 3, "python": answer(lambda: tr.write_survival([copy.deepcopy(odd)], field="f", consumer="c"))})

    return {"events": {key: tagged(value) for key, value in pages.items()}, "native_path": native_path, "survival": survival,
            "chain": chain, "edges": edges, "dispatch": dispatch, "writers": writers, "discovery": discovery, "weird": weird,
            "from_engine_rows": from_engine_rows}
