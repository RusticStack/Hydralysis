"""Python's answers for tests/test_rust_parity_pairing.py: `trace_pairing._pair_report_py` (hy-trace `pairing`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_pairing.rs` reads each case's owner and replica events as the
pyo3 binding `pairing_pair_report` did (native/src/trace/pairing.rs), runs `hy_trace::pairing::pair_report` with the spec the
binding received (`merged_spec`: `{**DEFAULT_SPEC, **(spec or {})}`) and compares the `json.dumps` text with Python's answer
for `_pair_report_py(owner, replica, spec)`. A `TraceFallback` is allowed (never a different answer), except where a case
says `must_answer`; `must_fall_back` marks the one case the Python test required Rust to decline.

Sections, with the seeds and the generator `session` of the Python test (imported from it):
    synthetic        seeds 0..119, random session shape and one of 4 specs; > 100 must answer
    uncalibrated     the empty session and seed 1 `session(rng, markers=2)`; both must answer
    missing_field    seed 7 `session(rng, objects=3)`: event_id deleted from every 5th owner event in turn, then a text t_mono_ns
                     on a replica event (must fall back)
    exotic_values    seed 11 `session(rng, objects=2)`: 10 payload mutations on each side (20 cases)
    routing_inputs   seed 3: the two inputs of test_routing_in_pair_report_uses_the_port_and_falls_back
"""

from __future__ import annotations

import copy
import random

from python_parity._tagged import answer, tagged, test_module

REPLACES = "tests/test_rust_parity_pairing.py"


def record():
    from hydralysis import trace_pairing

    t = test_module("test_rust_parity_pairing")

    def case(owner, replica, spec=None, must_answer=False, must_fall_back=False):
        return {"owner": tagged(owner), "replica": tagged(replica), "spec": tagged(spec),
                "merged_spec": tagged({**trace_pairing.DEFAULT_SPEC, **(spec or {})}),
                "must_answer": must_answer, "must_fall_back": must_fall_back,
                "python": answer(trace_pairing._pair_report_py, owner, replica, spec)}

    specs = [None, {"max_error": 4}, {"max_error": 2.5, "gap_factor": 3.5}, {"min_gap_ns": 50_000_000, "latency_allowance_ns": 1.9e7}]
    synthetic = []
    for seed in range(120):
        rng = random.Random(seed)
        owner, replica = t.session(rng, objects=rng.randint(1, 6), per_object=rng.randint(1, 30), drift=rng.choice([1.0, 1.0, 1.0001, 0.9997]),
                                   offset=rng.choice([0, 250_000_000, -40_000_000]), markers=rng.choice([0, 2, 3, 5, 8]),
                                   dropped=rng.choice([0.0, 0.2, 0.7]), ints=rng.random() < 0.6, gap=rng.random() < 0.5)
        synthetic.append(case(owner, replica, rng.choice(specs)))

    uncalibrated = [case([], [], must_answer=True)]
    rng = random.Random(1)
    owner, replica = t.session(rng, markers=2)
    uncalibrated.append(case(owner, replica, must_answer=True))

    rng = random.Random(7)
    owner, replica = t.session(rng, objects=3)
    missing_field = []
    for index in range(0, len(owner), 5):
        broken = copy.deepcopy(owner)
        del broken[index]["event_id"]
        missing_field.append(case(broken, replica))
    broken = copy.deepcopy(replica)
    broken[0]["t_mono_ns"] = "12"
    missing_field.append(case(owner, broken, must_fall_back=True))

    rng = random.Random(11)
    owner, replica = t.session(rng, objects=2)
    exotic_values = []
    for mutate in (lambda p: p.update(value=True), lambda p: p.update(value="3"), lambda p: p.update(value=None),
                   lambda p: p.update(seq=1.5), lambda p: p.update(seq=None), lambda p: p.update(obj=2.5), lambda p: p.update(obj=None),
                   lambda p: p.update(obj="aé"), lambda p: p.update(value=10 ** 12), lambda p: p.update(value=[1])):
        for side in (owner, replica):
            broken = copy.deepcopy(side)
            for event in broken[::3]:
                if event["kind"] in ("app.truth", "app.mirror"):
                    mutate(event["payload"])
            exotic_values.append(case(*(broken, replica) if side is owner else (owner, broken)))

    rng = random.Random(3)
    owner, replica = t.session(rng)
    routing_inputs = [case(owner, replica)]
    replica = copy.deepcopy(replica)
    next(e for e in replica if e["kind"] == "app.sync_recv")["t_mono_ns"] = "7"
    routing_inputs.append(case(owner, replica))

    return {"synthetic_min_answered": 101, "synthetic": synthetic, "uncalibrated": uncalibrated, "missing_field": missing_field,
            "exotic_values": exotic_values, "routing_inputs": routing_inputs}
