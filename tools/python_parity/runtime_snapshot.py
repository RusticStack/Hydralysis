"""Python's answers for the snapshot half of tests/test_rust_parity_runtime.py: `runtime_snapshot` (hy-runtime `snapshot`).

The cargo test `rust/crates/hy-runtime/tests/python_parity_runtime_snapshot.rs` runs `hy_runtime::snapshot` on each case and
compares with Python's answer: the `json.dumps` text, or the exception type and message. `Unmodelled` may fall back (never a
different answer). Inputs are `_tagged.tagged` JSON.

For `compare`, the Python test's `rust_compare` first ran Python's own argument checks (`check_mask`, `check_predicates`, the
limit) and only then called Rust with `patterns`, `volatile`, `predicates` and `limit`: those are recorded as `rust_args`
(`null` where the Python checks raised, so Rust was never called; `pre_rust` is what they raised). `kwargs` are the arguments
of Python's `compare`, kept for the record.

Sections, with the seeds and generators of the Python test (imported from it):
    snapshot_id_random   seed 33: 600 records (`snapshot_record(rng, scale=1 + index % 4)`, 2 in 3 mutated); every one must answer
    snapshot_id_edge     5 records (big integers, float extremes, escapes, key order); every one must answer
    stable_random        seed 21: 500 records with one of 4 masks; > 350 answered
    compare_random       seed 23: 600 pairs, masks, predicate sets, default-mask flag and limit; > 400 answered, > 200 differing
    compare_edge         12 argument sets on one pair, then 4 malformed values as a and as b (8)
    stable_unmodelled    the two JSON-expressible records of test_unmodelled_snapshots_fall_back
"""

from __future__ import annotations

import os
import random
import shutil
from pathlib import Path

from python_parity._tagged import answer, tagged, test_module

REPLACES = "tests/test_rust_parity_runtime.py"


def _as_tool_json(value):
    if isinstance(value, dict):
        if set(value) == {"$tuple"}:
            return [_as_tool_json(item) for item in value["$tuple"]]
        return {key: _as_tool_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_as_tool_json(item) for item in value]
    return value


def record():
    from hydralysis import runtime_snapshot as snap

    t = test_module("test_rust_parity_runtime")

    rng = random.Random(33)
    snapshot_id_random = []
    for index in range(600):
        record = t.snapshot_record(rng, scale=1 + index % 4)
        if index % 3:
            record = t.mutate(rng, record)
        snapshot_id_random.append({"record": tagged(record), "python": answer(snap._snapshot_id_py, record)})

    big = {"snapshot": "x", "n": 2 ** 63 + 5, "m": -2 ** 63, "f": [0.1, 1e16, 1e-5, -0.0, 5e-324, 1.7976931348623157e308],
           "s": "é日\U0001F600\x7f\x00\"\\/\n", "ké": {"b": None, "a": True, "": False}, "": []}
    snapshot_id_edge = [{"record": tagged(record), "python": answer(snap._snapshot_id_py, record)}
                        for record in (big, {}, {"snapshot": 1}, {"a": {"snapshot": "kept"}},
                                       {"b": 1, "a": 2, "é": 3, "z": 4, "Z": 5, "10": 6, "9": 7})]

    rng = random.Random(21)
    stable_random = []
    for _ in range(500):
        record = t.snapshot_record(rng)
        mask = rng.choice([(), ("regions/*/bytes",), ("other/*", "modules/?/size"), ("*",)])
        stable_random.append({"record": tagged(record), "mask": list(mask), "volatile": list(snap.DEFAULT_VOLATILE + tuple(mask)),
                              "python": answer(snap._stable_sha256_py, record, mask)})

    def compare_case(a, b, **kwargs):
        case = {"a": tagged(a), "b": tagged(b), "kwargs": tagged(kwargs)}
        mask, predicates = kwargs.get("mask", ()), kwargs.get("predicates", ())
        use_default_mask, limit = kwargs.get("use_default_mask", True), kwargs.get("limit", 200)
        try:
            mask = snap.check_mask(list(mask) if isinstance(mask, tuple) else mask)
            predicates = snap.check_predicates(list(predicates) if isinstance(predicates, tuple) else predicates)
            if type(limit) is not int or limit < 0:
                raise LookupError("limit")   # the Python test raised RT.Unmodelled here: Rust is not called
            patterns = (snap.DEFAULT_VOLATILE if use_default_mask else ()) + tuple(mask)
            case["rust_args"] = {"patterns": list(patterns), "volatile": list(snap.DEFAULT_VOLATILE + tuple(mask)),
                                 "predicates": tagged(predicates), "limit": limit}
            case["pre_rust"] = None
        except LookupError:
            case["rust_args"], case["pre_rust"] = None, {"unmodelled": "limit"}
        except Exception as error:  # noqa: BLE001
            case["rust_args"], case["pre_rust"] = None, {"error": [type(error).__name__, str(error)]}
        case["python"] = answer(snap._compare_py, a, b, **kwargs)
        return case

    rng = random.Random(23)
    predicates = [[], [{"path": "counters/messages", "op": "increased"}], [{"path": "regions/config0/range/size", "op": "eq", "value": 64}],
                  [{"path": "target/exe", "op": "changed"}, {"path": "nope", "op": "absent"}, {"path": "nope", "op": "present"}],
                  [{"path": "regions/config0/fields/x/value", "op": "between", "value": [0, 1.5]},
                   {"path": "modules/game.exe/size", "op": "lt", "value": 5.5}, {"path": "other/0", "op": "ge", "value": 0}],
                  [{"path": "other/0", "op": "ne", "value": True}, {"path": "other/1", "op": "unchanged"},
                   {"path": "counters/dropped", "op": "decreased"}, {"path": "snapshot", "op": "eq", "value": None}]]
    compare_random = []
    for _ in range(600):
        a = t.snapshot_record(rng)
        b = t.mutate(rng, a) if rng.random() < 0.8 else t.snapshot_record(rng)
        mask = rng.choice([(), ["regions/*/bytes"], ("other/*", "modules/?/size")])
        kwargs = {"mask": mask, "predicates": rng.choice(predicates), "use_default_mask": rng.random() < 0.8,
                  "limit": rng.choice([200, 3, 0, 1000])}
        compare_random.append(compare_case(a, b, **kwargs))

    a = {"counters": {"n": 1}, "x": "long" * 40, "y": 1}
    b = {"counters": {"n": 2}, "x": "long" * 41, "y": True, "z": 0}
    compare_edge = [compare_case(a, b, **kwargs) for kwargs in (
        {}, {"mask": ["x"]}, {"mask": "x"}, {"mask": ["bad[ch"]}, {"mask": ["x" * 201]}, {"predicates": [{"path": "y", "op": "nope"}]},
        {"predicates": [{"path": "y", "op": "eq", "value": 1}, {"path": "q", "op": "unchanged"}, {"path": "x", "op": "increased"},
                        {"path": "x", "op": "gt", "value": 1}]},
        {"limit": -1}, {"limit": True}, {"limit": 2.0}, {"use_default_mask": 0}, {"predicates": ({"path": "y", "op": "present"},)})]
    for bad in (None, [], "x", 3):
        compare_edge.append(compare_case(bad, b))
        compare_edge.append(compare_case(a, bad))

    stable_unmodelled = [{"record": tagged(record), "mask": [], "volatile": [], "python": answer(snap._stable_sha256_py, record, ())}
                         for record in ({"hooks": [{"module": "m", "rva": 1.5, "kind": "k"}]}, {"modules": [{"name": 1.5}]})]

    # The exe compares snapshots in hy-recorder `compare_snapshots(root, session, args)`, from the session's stored files, with
    # the tool's options; Python did the same in `runtime_capture.compare_snapshots`. Every compare case whose a and b can be
    # stored (objects), with its kwargs as tool options, stored under a fixed session in the driver's work folder.
    from hydralysis import runtime_capture
    root = Path(os.environ["HYDRALYSIS_TEST_ROOT"]) / "runtime_snapshot_compare"
    session = "0" * 32
    compare_tool = []
    for name, cases in (("compare_random", compare_random), ("compare_edge", compare_edge)):
        for index, case in enumerate(cases):
            a, b = case["a"], case["b"]
            if not (isinstance(a, dict) and isinstance(b, dict)):
                continue
            shutil.rmtree(root, ignore_errors=True)
            ids = []
            for record in (a, b):
                ident = snap._snapshot_id_py(runtime_capture._finite(record))
                runtime_capture._store(root / session / runtime_capture.SNAPSHOTS / (ident + ".json"), record)
                ids.append(ident)
            kwargs = _as_tool_json(case["kwargs"])   # tool options arrive as JSON: a tuple is a list
            args = {"a": ids[0], "b": ids[1]}
            for key, option in (("mask", "mask"), ("predicates", "predicates"), ("use_default_mask", "mask_defaults"), ("limit", "limit")):
                if key in kwargs:
                    args[option] = kwargs[key]
            compare_tool.append({"source": name, "index": index, "args": tagged(args),
                                 "python": answer(runtime_capture.compare_snapshots, root, session, args)})
    shutil.rmtree(root, ignore_errors=True)

    return {"thresholds": {"stable_random_answered": 351, "compare_random_answered": 401, "compare_random_differing": 201},
            "snapshot_id_random": snapshot_id_random, "snapshot_id_edge": snapshot_id_edge, "stable_random": stable_random,
            "compare_random": compare_random, "compare_edge": compare_edge, "stable_unmodelled": stable_unmodelled,
            "compare_tool": compare_tool}
