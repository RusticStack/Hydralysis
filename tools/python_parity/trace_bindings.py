"""Python's answers for tests/test_rust_parity_bindings.py: `trace_bindings._link_events_py` (hy-trace `bindings`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_bindings.rs` reads each case's events, table and window, reads
them as the pyo3 binding `bindings_link_events` did (native/src/trace/bindings.rs), runs `hy_trace::bindings::link_events`
and compares the `json.dumps` text with Python's. A case the binding did not model (`TraceFallback`) may fall back; it must
never answer differently. Inputs are `_tagged.tagged` JSON (a tuple event id stays a `$tuple`).

Sections, with the seeds and generators of the Python test (imported from it):
    synthetic         seeds 0..149, `trace(rng, rng.randint(0, 80))`, `table(rng)`, window from [0, 1, 3, 8, 50]; > 120 must answer
    shapes            seed 5: 11 event mutations, 5 table-row mutations, 3 malformed inputs (19 cases)
    rva_syntax        seed 9: 5 RVA spellings
    routing_inputs    seed 2: the two inputs of test_routing_in_link_events (default window)
    thread_texts      seed 4: 60 traces whose thread generations share text or sort by text; every one must answer
    returned_objects  the input of test_event_ids_and_names_are_returned_as_the_same_objects; must answer
"""

from __future__ import annotations

import copy
import inspect
import random

from python_parity._tagged import answer, tagged, test_module

REPLACES = "tests/test_rust_parity_bindings.py"


def record():
    from hydralysis import trace_bindings

    t = test_module("test_rust_parity_bindings")
    default_window = inspect.signature(trace_bindings._link_events_py).parameters["window"].default

    def case(events, tab, window, must_answer=False):
        return {"events": tagged(events), "table": tagged(tab), "window": window, "must_answer": must_answer,
                "python": answer(lambda e, b: trace_bindings._link_events_py(e, b, window=window), events, tab)}

    synthetic = []
    for seed in range(150):
        rng = random.Random(seed)
        events = t.trace(rng, rng.randint(0, 80))
        tab = t.table(rng)
        synthetic.append(case(events, tab, rng.choice([0, 1, 3, 8, 50])))

    rng = random.Random(5)
    events, tab = t.trace(rng, 40), t.table(rng)
    shapes = []
    for change in ({"thread_gen": [1, 2]}, {"thread_gen": 1.5}, {"rva": 4096.0}, {"rva": True}, {"seq": "3"}, {"seq": 2.5},
                   {"event_id": ("a", 1)}, {"payload": [1]}, {"payload": {"script_function": ["x"]}},
                   {"payload": {"script_function": 7}}, {"kind": None}):
        broken = copy.deepcopy(events)
        for event in broken[::4]:
            event.update(change)
        shapes.append(case(broken, tab, 8))
    for key, value in (("status", None), ("script_name", ["x"]), ("native_rva", "rva:zz"), ("native_rva", "r"), ("native_rva", 5)):
        broken = copy.deepcopy(tab)
        broken["rows"][0][key] = value
        shapes.append(case(events, broken, 8))
    shapes.append(case(events, {"rows": "no"}, 8))
    shapes.append(case(events, {}, 8))
    shapes.append(case([1, 2], tab, 8))

    rng = random.Random(9)
    events = t.trace(rng, 30)
    rva_syntax = [case(events, {"rows": [{"script_name": "get_health", "status": "resolved", "native_rva": text}]}, 8)
                  for text in ("rva:0X10_00", "rva: 0x1000 ", "rva:+0x1000", "rva:1000", "rva:-0x1")]

    rng = random.Random(2)
    events, tab = t.trace(rng, 60), t.table(rng)
    routing_inputs = [case(events, tab, default_window)]
    events = copy.deepcopy(events)
    events[0]["thread_gen"] = [1, 2]
    routing_inputs.append(case(events, tab, default_window))

    tab = {"rows": [{"script_name": "f", "status": "resolved", "native_rva": "rva:0x10"}]}
    rng = random.Random(4)
    thread_texts = []
    for _ in range(60):
        events = []
        for number in range(rng.randint(0, 40)):
            thread = rng.choice([1, "1", 9, "9", 10, "10", None, "None", "", -1, "aé", "Z"])
            if rng.random() < 0.4:
                events.append({"event_id": number, "seq": rng.randint(0, 12), "thread_gen": thread,
                               "payload": {"script_function": rng.choice(["f", "g"])}})
            else:
                events.append({"event_id": number, "seq": rng.randint(0, 12), "thread_gen": thread, "kind": "core.function.enter",
                               "rva": rng.choice([16, 17, "16", None])})
        thread_texts.append(case(events, tab, rng.choice([1, 2, 8]), must_answer=True))

    marker = ("an", "id")
    events = [{"event_id": marker, "seq": 1, "thread_gen": 1, "payload": {"script_function": "f"}},
              {"seq": 2, "thread_gen": 1, "kind": "core.function.enter", "rva": 16}]
    returned_objects = [case(events, {"rows": [{"script_name": "f", "status": "resolved", "native_rva": "rva:0x10"}]}, 8,
                             must_answer=True)]

    return {"synthetic_min_answered": 121, "synthetic": synthetic, "shapes": shapes, "rva_syntax": rva_syntax,
            "routing_inputs": routing_inputs, "thread_texts": thread_texts, "returned_objects": returned_objects}
