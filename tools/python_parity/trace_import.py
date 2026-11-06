"""Python's answers for tests/test_trace_import_native.py: the trace tool's import and reply logic (hy-trace `schema`, `jsonl`,
`shape`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_import.rs` compiles the recorded event schema with
`hy_trace::schema::Schema`, reads the recorded files with `hy_trace::jsonl::read_clean` and shapes the recorded replies with
`hy_trace::shape::shape`, and compares with Python's answers as the Python test did. Inputs are `_tagged.tagged` JSON (an
integer beyond 64 bits is `{"$bigint"}`, a tuple `{"$tuple"}`: shapes the binding handed back to Python).

Sections, with the seeds and generators of the Python test (imported from it):
    schema          the text of trace_schema/event.schema.json (the file goes with the Python package)
    events          test_schema_acceptance_agrees_on_generated_and_mutated_events: seed 11, 1500 events, 0-2 mutations each;
                    then test_kind_pattern_edges (base event of seed 1, 19 kinds). Python's `validate_event` errors.
    files           test_read_jsonl_agrees_on_clean_and_damaged_files: seed 5, 16 texts x max_events 100000/7/1, 4 raw byte
                    files at the default bound. Python's `read_jsonl` answer as `json.dumps(default=repr)` text.
    native_path     test_a_clean_file_really_takes_the_native_path (seed 8, 20 lines, and the same with a broken line) and
                    test_events_come_back_with_python_key_order_and_types (seed 2, 30 lines)
    replies         test_shape_agrees_on_generated_replies: seed 21, 400 replies, sessions s1/None x limits 25/3/200/0
                    (the same draws, including the `rng.choice([None])` of each call). Python's `shape` text; an answer
                    longer than 2000 characters is kept as its SHA-256 and length, and a reply as one line of JSON text.
    tool_import     the trace tool's `action=import` (`shape(_import(...))`, session s1, limit 25) of the 16 texts and 4 raw
                    files, with a stand-in engine (open: session s1 cap-1; append: all accepted; close: closed); the exe's
                    path for the same files is hy_trace::action `import`
    over_bound      the same for a file of MAX_IMPORT_EVENTS + 1 generated events (`line` % (n, n), n = 0..count-1)
    odd_replies     test_shape_agrees_on_non_object_and_oversized_replies (8 replies, session s, trace_diff, limit 200)
    fallback_replies  the replies of test_shape_takes_the_native_path... that tagged JSON can hold (a 70-bit integer, a
                    tuple): the binding declined them, so the Rust side must decline them too
"""

from __future__ import annotations

import hashlib
import json
import os
import random

from python_parity import data
from python_parity._tagged import tagged, test_module

REPLACES = "tests/test_trace_import_native.py"


def _text(value) -> str:
    return json.dumps(value, default=repr)


def _answer(text: str):
    """A long answer as its SHA-256 and length (the same exact-text comparison, a smaller fixture); a short one as itself."""
    if len(text) <= 2000:
        return text
    return {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "chars": len(text)}


def _compact(value) -> str:
    """A large tagged input as one line of JSON text (the indent of the fixture would double it)."""
    return json.dumps(tagged(value), ensure_ascii=False, separators=(",", ":"))


OVER_BOUND_LINE = '{"kind":"a.b","source_id":"s","source_seq":%d,"producer_gen":0,"clock_domain":"m","t_mono_ns":%d,"confidence":"exact"}'


class _FakeEngine:
    """A stand-in engine for `trace._import`: the session opens, every batch is accepted whole, the close answers."""

    def __init__(self):
        self.appended = 0

    def call(self, command, **fields):
        if command == "trace_open":
            return {"session": fields.get("session") or "s1", "lease": {"cap": "cap-1"}}
        if command == "trace_append":
            self.appended += len(fields["events"])
            return {"accepted": len(fields["events"]), "total": self.appended}
        if command == "trace_close":
            return {"closed": True, "events": self.appended}
        raise AssertionError(command)


def record():
    from hydralysis import trace, trace_schema

    t = test_module("test_trace_import_native")
    schema_text = (trace_schema.DIRECTORY / "event.schema.json").read_text("utf-8")

    events = []
    rng = random.Random(11)
    for seq in range(1500):
        candidate = t.event(rng, seq)
        for _ in range(rng.randrange(3)):
            candidate = t.mutate(rng, candidate)
        events.append({"event": tagged(candidate), "errors": trace_schema.validate_event(candidate)})
    base = t.event(random.Random(1), 0)
    for kind in t.KINDS + ["core.state.write\n\n", "core.error", "core.errors", "x_y.z_9", "x-y.z", "core.", ".core", "\u00e9.b",
                           "core.capture.gap\n"]:
        candidate = dict(base, kind=kind)
        events.append({"event": tagged(candidate), "errors": trace_schema.validate_event(candidate)})

    case = t.RustMatchesPython("test_read_jsonl_agrees_on_clean_and_damaged_files")
    folder = os.path.join(os.environ["HYDRALYSIS_TEST_ROOT"], "trace_import")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "events.jsonl")

    def read(raw: bytes, max_events=None):
        with open(path, "wb") as handle:
            handle.write(raw)
        result = trace.read_jsonl(path) if max_events is None else trace.read_jsonl(path, max_events=max_events)
        return _text(result)

    rng = random.Random(5)
    good = case.lines(rng, 40)
    bad_kind = json.dumps(dict(t.event(rng, 99), kind="Bad"))
    floaty = json.dumps(dict(t.event(rng, 99), t_mono_ns=1.5))
    big = '{"kind":"a.b","source_id":"s","source_seq":1,"producer_gen":0,"clock_domain":"m","t_mono_ns":18446744073709551616,"confidence":"exact"}'
    texts = {
        "clean": "\n".join(good) + "\n", "no final newline": "\n".join(good), "crlf": "\r\n".join(good) + "\r\n",
        "blank lines": "\n\n".join(good[:5]) + "\n  \n\t\n", "only blanks": "\n \n\n", "empty": "",
        "torn tail": "\n".join(good) + '\n{"kind": "a.b", "sou', "corrupt middle": "\n".join(good[:5] + ["{broken"] + good[5:]) + "\n",
        "bad kind last": "\n".join(good + [bad_kind]) + "\n", "bad kind unterminated": "\n".join(good + [bad_kind]),
        "float": "\n".join(good[:3] + [floaty] + good[3:]) + "\n", "big int": "\n".join(good[:3] + [big]) + "\n",
        "array line": "\n".join(good[:3] + ["[1,2]"]) + "\n", "null line": "\n".join(good[:3] + ["null"]) + "\n",
        "nan": "\n".join(good[:3] + ['{"kind": NaN}']) + "\n", "duplicate keys": '{"kind":"a.b","kind":"a.c","source_id":"s","source_seq":1,"producer_gen":0,"clock_domain":"m","t_mono_ns":1,"confidence":"exact"}\n',
    }
    files = []
    for name, content in texts.items():
        raw = content.encode("utf-8")
        for max_events in (100_000, 7, 1):
            files.append({"name": name, "data": data(raw), "max_events": max_events, "python": read(raw, max_events)})
    default_bound = trace.MAX_IMPORT_EVENTS
    raws = {"bom": b"\xef\xbb\xbf" + good[0].encode() + b"\n", "invalid utf8": good[0].encode() + b"\n\xff\xfe\n",
            "surrogate escape": b'{"kind":"a.b","source_id":"\\ud800","source_seq":1,"producer_gen":0,"clock_domain":"m","t_mono_ns":1,"confidence":"exact"}\n',
            "vertical tab": good[0].encode() + b"\n\x0b\n"}
    for name, raw in raws.items():
        files.append({"name": name, "data": data(raw), "max_events": default_bound, "python": read(raw)})

    # what the trace tool answers for `action=import` of the same files (the exe's path: hy_trace::action `import`)
    def tool_import(raw: bytes) -> str:
        with open(path, "wb") as handle:
            handle.write(raw)
        client = trace.TraceClient(_FakeEngine())
        return _text(trace.shape(trace._import(client, "s1", {"input": path}), session=None, command="trace_import", limit=25))

    tool = [{"name": name, "data": data(content.encode("utf-8")), "python": tool_import(content.encode("utf-8"))}
            for name, content in texts.items()]
    tool += [{"name": name, "data": data(raw), "python": tool_import(raw)} for name, raw in raws.items()]
    over = "".join(OVER_BOUND_LINE % (n, n) + "\n" for n in range(trace.MAX_IMPORT_EVENTS + 1)).encode()
    over_bound = {"line": OVER_BOUND_LINE, "count": trace.MAX_IMPORT_EVENTS + 1, "python": tool_import(over)}
    os.remove(path)

    rng = random.Random(8)
    clean = ("\n".join(case.lines(rng, 20)) + "\n").encode()
    rng = random.Random(2)
    ordered = ("\n".join(case.lines(rng, 30)) + "\n").encode()
    native_path = {"clean": data(clean), "clean_events": 20, "broken": data(clean + b"{broken\n"),
                   "ordered": data(ordered), "ordered_max_events": 100,
                   "ordered_events": [_text(json.loads(line)) for line in ordered.decode().splitlines()]}

    shaper = t.RustMatchesPython("test_shape_agrees_on_generated_replies")
    replies = []
    rng = random.Random(21)
    for number in range(400):
        reply = shaper.reply(rng, big=number % 4 == 0)
        answers = []
        for session in ("s1", None):
            for limit in (25, 3, 200, 0):
                # the test evaluates `rng.choice([None]) if number % 3 else 7` once per implementation
                revision = rng.choice([None]) if number % 3 else 7
                answer = _text(trace.shape(reply, session=session, command="trace_query", limit=limit, requested_revision=revision))
                if number % 3:
                    rng.choice([None])
                answers.append({"session": session, "limit": limit, "requested_revision": revision, "python": _answer(answer)})
        replies.append({"reply": _compact(reply), "answers": answers})

    odd = []
    for reply in ([1, 2], "x", 5, None, {"blob": "x" * 60_000, "revision": 4}, {"blob": "\u00e9" * 20_000}, {"rows": ["y" * 60_000]},
                  {"rows": [{"n": i, "s": "z" * 30} for i in range(2000)]}):
        odd.append({"reply": _compact(reply), "python": _answer(_text(trace.shape(reply, session="s", command="trace_diff", limit=200)))})
    fallback = []
    for reply in ({"big": 2 ** 70, "rows": [1, 2, 3]}, {"t": (1, 2), "rows": [1, 2, 3]}):
        fallback.append({"reply": tagged(reply), "python": repr(trace.shape(reply, session="s", command="c", limit=2))})

    return {"schema": schema_text, "events": events, "files": files, "tool_import": tool, "over_bound": over_bound,
            "native_path": native_path, "replies": replies,
            "odd_replies": odd, "fallback_replies": fallback}
