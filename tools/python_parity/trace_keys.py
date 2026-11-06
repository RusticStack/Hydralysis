"""Python's answers for tests/test_trace_keys_native.py: `trace_keys.annotate_python` (frame, phase and role of each event).

The Rust twin of this function lives only in the pyo3 crate (native/src/trace/keys.rs, `annotate_events`): no `hy-*` crate
has it, and nothing outside the tests calls `trace_keys.annotate`. There is therefore no cargo test yet; this fixture is
the specification a port into `hy-trace` must meet (events and report as `json.dumps` text, so key order counts, exactly
as the Python test compared them, plus `list(report["roles"])`).

Sections, with the Python test's inputs (imported from it):
    cases       the hand-made cases of the test methods (frame with all stages, missing stage marker, resolvers by start
                address and by name, refused resolvers, no phases / no roles, the hook's own frame, stage numbering)
    strict      the refused-resolver input with strict=True (Python raises RoleResolverRefused)
    randomized  test_randomized_streams: seed 20260211, 300 rounds, the same draws in the same order
    not_a_mapping  a payload that is not a mapping (Python raises; the type name is what the test compared)
"""

from __future__ import annotations

import json
import random

from python_parity._tagged import tagged, test_module

REPLACES = "tests/test_trace_keys_native.py"


def _answer(trace_keys, events, roles, phases, strict=False):
    class Profile:
        data = {"roles": list(roles), "phases": list(phases)}

    try:
        out, report = trace_keys.annotate_python(events, Profile(), strict=strict)
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": [type(error).__name__, str(error)]}
    return {"events": json.dumps(out), "report": json.dumps(report), "roles": list(report["roles"])}


def record():
    from hydralysis import trace_keys

    t = test_module("test_trace_keys_native")
    ev, roles, frame, stages = t.event, t.ROLES, t.FRAME, t.STAGES
    full = [frame, *stages]

    def case(name, events, use_roles, phases, strict=False):
        return {"name": name, "events": tagged(events), "roles": tagged(use_roles), "phases": tagged(phases), "strict": strict,
                "python": _answer(trace_keys, events, use_roles, phases, strict)}

    cases = [
        case("a_frame_with_all_its_stages", [ev(i, thread_id=7, hook=h, **extra) for i, (h, extra) in enumerate(
            [("fb", {"frame": 4}), ("s1", {}), ("x", {}), ("s2", {}), ("x", {}), ("s3", {}), ("fe", {})])], roles, full),
        case("a_missing_stage_marker", [ev(0, thread_id=7, hook="x"), ev(1, thread_id=7, hook="fb", frame=1), ev(2, thread_id=7, hook="x"),
                                        ev(3, thread_id=7, hook="s3"), ev(4, thread_id=7, hook="x"), ev(5, thread_id=7, hook="fe"),
                                        ev(6, thread_id=7, hook="x"), ev(7, "core.marker", thread_id=7)], roles, full),
        case("resolvers_by_start_address_and_by_name",
             [ev(0, "core.thread.start", tid=7, start_rva="0x1500"), ev(1, "core.thread.start", tid=8, name="audio"),
              ev(2, "core.marker", tid=9, name="audio", thread_name=True), ev(3, "core.marker", tid=10, name="audio"),
              *[ev(4 + i, tid=7 + i, hook="h") for i in range(5)]], roles[2:4], [frame]),
        case("refused_resolvers", [ev(0, thread_id=7, hook="fb", frame=1)], roles, full),
        case("refused_resolvers_strict", [ev(0, thread_id=7, hook="fb", frame=1)], roles, full, strict=True),
        case("refused_resolvers_frame_only_strict", [ev(0, thread_id=7, hook="fb", frame=1)], roles, [frame], strict=True),
        case("no_phases_and_no_roles", [ev(0, hook="a"), ev(1, tid=2, hook="b", frame=3), ev(2, "core.module.load")], [], []),
        case("one_role_one_stage", [ev(0, hook="a"), ev(1, tid=2, hook="b", frame=3), ev(2, "core.module.load")], roles[:1], [stages[0]]),
        case("the_hooks_own_frame_argument_wins", [ev(0, hook="fb", frame=9), ev(1, hook="x", frame=True), ev(2, hook="x", frame="7"),
                                                   ev(3, hook="fe")], roles, full),
        case("the_stage_number_must_match", [ev(0, hook="fb", frame=1), ev(1, hook="s2", stage=2), ev(2, hook="s1", stage=2),
                                             ev(3, hook="s3", stage=3), ev(4, hook="fe")], roles, full),
    ]
    broken = [ev(0, hook="fb", frame=1)]
    broken[0]["payload"] = "not a mapping"
    cases.append(case("a_payload_that_is_not_a_mapping", broken, roles, [frame]))

    randomized = []
    rng = random.Random(20260211)
    hooks = ["fb", "fe", "s1", "s2", "s3", "x", "y"]
    for _round in range(300):
        events = []
        for seq in range(rng.randint(0, 80)):
            pid, tid = rng.choice([1, 2]), rng.randint(1, 4)
            roll = rng.random()
            if roll < 0.08:
                payload = rng.choice([{"start_rva": rng.choice(["0x1500", "5376", 0x1500, "zz", "0X1500", "1_500"])},
                                      {"name": rng.choice(["audio", "main"])},
                                      {"name": "audio", "thread_name": rng.choice([True, False, ""])}, {}])
                events.append(ev(seq, rng.choice(["core.thread.start", "core.marker"]), pid, tid, **payload))
            elif roll < 0.12:
                events.append({"kind": "core.module.load", "process_id": pid, "thread_id": tid, "source_seq": seq})
            else:
                payload = {"hook": rng.choice(hooks)}
                if rng.random() < 0.3:
                    payload["frame"] = rng.choice([1, 2, 3, None, True, "9"])
                if rng.random() < 0.2:
                    payload["stage"] = rng.randint(1, 4)
                events.append(ev(seq, "app.x", pid, tid, **payload))
        use_roles = rng.sample(roles, rng.randint(0, len(roles)))
        phases = full[:rng.randint(0, 4)] if rng.random() < 0.9 else []
        if rng.random() < 0.3:
            phases = [p for p in phases if p["kind"] != "frame"]
        randomized.append(case("random_%03d" % _round, events, use_roles, phases))
    return {"cases": cases, "randomized": randomized}
