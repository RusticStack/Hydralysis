"""`trace` in the native host against the Python server: the reply bytes and the engine requests must be equal.

Both servers run the same request list against a fake daemon (`fake_trace_daemon`, the real wire, scripted answers), each
from a fresh workspace. The native runs have no Python at all: their worker interpreter does not exist and the test checks
that the host started no process.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import fake_trace_daemon as fake
from recordings import Recording, constant
from test_mcp_differential import INITIALIZE, Pipe, Workspace, children_of, native_host, normalise, python_server, request_line, run
from test_mcp_native import needs_binary

# What the fake install and daemon claim to be: the Python implementation's release, protocol and client version, recorded.
RELEASE, PROTOCOL, CLIENT_VERSION = constant("hydra.RELEASE, PROTOCOL, CLIENT_VERSION", lambda: (
    lambda hydra: (hydra.RELEASE, hydra.PROTOCOL, hydra.CLIENT_VERSION))(__import__("hydralysis.hydra", fromlist=["RELEASE"])))


def write_segment(path: Path) -> None:
    import zlib
    lines = []
    for n in range(3):
        body = json.dumps({"kind": "core.marker", "n": n, "hash": "h%d" % n, "source_id": "agent", "payload": {"buf": {"artifact": {"sha256": "x"}}, "n": n}}).encode()
        lines.append(b"%08x " % zlib.crc32(body) + body + b"\n")
    path.write_bytes(b"".join(lines))


def write_events(path: Path, count: int, gap_at: int | None = None) -> None:
    rows = [{"kind": "core.marker", "source_id": "s", "source_seq": n + (5 if gap_at is not None and n >= gap_at else 0), "producer_gen": 1, "clock_domain": "qpc",
             "t_mono_ns": 100 + n, "confidence": "exact"} for n in range(count)]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def write_store(folder: Path) -> None:
    """The four outcomes `verify` keeps apart, and an empty segment."""
    folder.mkdir(parents=True, exist_ok=True)

    def segment(name):
        from hydralysis import trace_canon
        chain = trace_canon.Chain(name)
        return b"".join(chain.push({"kind": "core.marker", "seq": n, "note": "caf\u00e9"}) for n in range(3))

    good = segment("good")
    (folder / "good.trace").write_bytes(good)
    (folder / "torn.trace").write_bytes(segment("torn") + b"abcd")
    flipped = bytearray(segment("bad"))
    flipped[20] ^= 1
    (folder / "bad.trace").write_bytes(bytes(flipped))
    (folder / "wrong.trace").write_bytes(good)
    (folder / "none.trace").write_bytes(b"")
    (folder / "other.txt").write_bytes(b"not a segment")


# The offline verbs the native host runs in-process (the vendored hydra-trace library) where Python, with no
# hydra-trace.exe in the install, answers tool_missing.
IN_PROCESS = frozenset({"offline export no tool", "offline rebuild no tool", "offline import no tool", "offline import stream no tool",
                        "offline import dump no tool"})


def cases(root: Path) -> list:
    profile = root / "bad.toml"
    segment = root / "agent.seg"
    return [
        ("import clean", {"action": "import", "session": "i1", "options": {"input": str(root / "clean.jsonl")}}),
        ("import keep open", {"action": "import", "session": "i2", "options": {"file": str(root / "clean.jsonl"), "keep_open": True}}),
        ("import a jump", {"action": "import", "session": "i3", "options": {"input": str(root / "jump.jsonl")}}),
        ("import many batches", {"action": "import", "options": {"input": str(root / "many.jsonl")}}),
        ("offline verify none", {"action": "status", "options": {"offline": True, "op": "verify", "session": "absent", "store": str(root / "store")}}),
        ("offline verify default store", {"action": "status", "session": "absent", "options": {"offline": True, "op": "verify"}}),
        ("offline verify", {"action": "status", "session": "v1", "options": {"offline": True, "op": "verify", "store": str(root / "store")}}),
        ("offline verify some", {"action": "status", "session": "v1", "options": {"offline": True, "op": "verify", "store": str(root / "store"), "segments": ["good", "torn"]}}),
        ("offline verify segments bad", {"action": "status", "session": "v1", "options": {"offline": True, "op": "verify", "store": str(root / "store"), "segments": "good"}}),
        ("offline op bad", {"action": "status", "session": "v1", "options": {"offline": True, "op": "zap"}}),
        ("offline action bad", {"action": "query", "session": "v1", "options": {"offline": True}}),
        ("offline session bad", {"action": "status", "session": "bad id!", "options": {"offline": True, "op": "verify"}}),
        ("offline no session", {"action": "status", "options": {"offline": True, "op": "verify"}}),
        ("offline name", {"action": "status", "options": {"offline": True, "op": "verify", "name": "v1", "store": str(root / "store")}}),
        ("offline export no output", {"action": "export", "session": "s1", "options": {"offline": True}}),
        ("offline export no tool", {"action": "export", "session": "s1", "options": {"offline": True, "output": str(root / "out")}}),
        ("offline rebuild no tool", {"action": "status", "session": "s1", "options": {"offline": True, "op": "rebuild"}}),
        ("offline import gone", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(root / "gone.jsonl")}}),
        ("offline import no input", {"action": "import", "session": "o1", "options": {"offline": True}}),
        ("offline import empty", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(root / "blank.jsonl")}}),
        ("offline import no tool", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(root / "clean.jsonl")}}),
        ("offline import stream no tool", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(root / "clean.jsonl"), "stream": True}}),
        ("offline import dump no tool", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(root / "crash.dmp")}}),
        ("no action", {}),
        ("action number", {"action": 3}),
        ("action unknown", {"action": "explode"}),
        ("options a list", {"action": "status", "options": [1]}),
        ("limit in options bad", {"action": "status", "options": {"limit": 0}}),
        ("limit in options text", {"action": "status", "options": {"limit": "9"}}),
        ("limit at the top", {"action": "status", "limit": 5}),
        ("limit at the top, bool", {"action": "status", "limit": True}),
        ("status list", {"action": "status"}),
        ("status list limit", {"action": "status", "options": {"limit": 3}}),
        ("session bad", {"action": "status", "session": "bad id!"}),
        ("session number", {"action": "status", "session": 3}),
        ("session empty is none", {"action": "status", "session": ""}),
        ("status", {"action": "status", "session": "s1"}),
        ("status refused", {"action": "status", "session": "denied"}),
        ("status missing", {"action": "status", "session": "missing"}),
        ("start plain", {"action": "start", "session": "s1"}),
        ("start detail", {"action": "start", "session": "s2", "options": {"detail": True}}),
        ("start no session", {"action": "start"}),
        ("start refused", {"action": "start", "session": "denied"}),
        ("start with limit", {"action": "start", "session": "s3", "limit": 2}),
        ("start scope", {"action": "start", "session": "s4", "options": {"scope": {"process_tree": False}, "scenario": "smoke", "max_events": 10}}),
        ("start scope add", {"action": "start", "session": "s5", "options": {"scope": {"add": ["svc"]}}}),
        ("start scope add with owner", {"action": "start", "session": "s5", "options": {"scope": {"add": ["svc"]}, "owner_token": "t"}}),
        ("start scope bad", {"action": "start", "session": "s5", "options": {"scope": "all"}}),
        ("start launch not an object", {"action": "start", "session": "s6", "options": {"launch": "x.exe"}}),
        ("start launch action", {"action": "start", "session": "s6", "options": {"launch": {"action": "explode"}}}),
        ("start capture options bad", {"action": "start", "session": "s6", "options": {"launch": {"exe": "x"}, "capture_options": "fast"}}),
        ("start capture options unknown", {"action": "start", "session": "s6", "options": {"capture_options": {"nonsense": 1, "another": 2}}}),
        ("start shared scope bad", {"action": "start", "session": "s6", "options": {"shared_scope": {"name": "n"}}}),
        ("start shared scope", {"action": "start", "session": "s7", "options": {"shared_scope": {"name": "n", "key": "k"}}}),
        ("start modules bad", {"action": "start", "session": "s7", "options": {"modules": "x"}}),
        ("start program", {"action": "start", "session": "s8", "options": {"program": "/p", "project": "C:/x/y.gpr", "modules": ["a.exe"]}}),
        ("start target", {"action": "start", "session": "s9", "options": {"target": {"module": "a.exe"}}}),
        ("start profile unreadable", {"action": "start", "session": "s9", "options": {"profile": str(root / "gone.toml")}}),
        ("start profile invalid", {"action": "start", "session": "s9", "options": {"profile": str(profile)}}),
        ("start baseline", {"action": "start", "session": "s10", "options": {"profile": "baseline"}}),
        ("query no session", {"action": "query"}),
        ("query", {"action": "query", "session": "s1"}),
        ("query top limit", {"action": "query", "session": "s1", "limit": 7}),
        ("query both limits", {"action": "query", "session": "s1", "limit": 7, "options": {"limit": 3}}),
        ("query group", {"action": "query", "session": "s1", "options": {"group_by": ["kind"]}}),
        ("query group two", {"action": "query", "session": "s1", "options": {"group_by": ["kind", "state"]}}),
        ("query filter", {"action": "query", "session": "s1", "options": {"filter": {"resource_key": "k", "corr": "c"}, "kinds": ["core.marker"], "up_to": 9, "cursor": "c0"}}),
        ("query filter unknown", {"action": "query", "session": "s1", "options": {"filter": {"zzz": 1, "aaa": 2}}}),
        ("query filter not an object", {"action": "query", "session": "s1", "options": {"filter": 3}}),
        ("query kinds bad", {"action": "query", "session": "s1", "options": {"kinds": "core.marker"}}),
        ("query interp", {"action": "query", "session": "s1", "options": {"with_symbols": True, "decoded": False, "interpretation": 2, "decode_interp": 3, "lifetimes": True, "revision": 44}}),
        ("query refused", {"action": "query", "session": "denied"}),
        ("query profile_query needs profile", {"action": "query", "session": "s1", "options": {"profile_query": "x"}}),
        ("query profile_query unknown", {"action": "query", "session": "s1", "options": {"profile": "baseline", "profile_query": "zzz"}}),
        ("diff", {"action": "diff", "session": "s1", "options": {"against": "s2", "group_by": ["kind"], "kinds": ["a"], "align": {"keys": ["phase"]}}}),
        ("diff session_b", {"action": "diff", "session": "s1", "options": {"session_b": "s2", "background": True}}),
        ("diff none", {"action": "diff", "session": "s1"}),
        ("diff against bad", {"action": "diff", "session": "s1", "options": {"against": "bad id!"}}),
        ("diff group bad", {"action": "diff", "session": "s1", "options": {"against": "s2", "group_by": 3}}),
        ("diff refused", {"action": "diff", "session": "s1", "options": {"against": "s2", "group_by": ["a", "b"]}}),
        ("explain", {"action": "explain", "session": "s1", "options": {"event_id": "ev_1", "direction": "downstream", "depth": 3, "max_events": 5000}}),
        ("explain max_depth", {"action": "explain", "session": "s1", "options": {"event_id": "ev_1", "max_depth": 2}}),
        ("explain none", {"action": "explain", "session": "s1"}),
        ("explain bad id", {"action": "explain", "session": "s1", "options": {"event_id": "x y"}}),
        ("explain depth", {"action": "explain", "session": "s1", "options": {"event_id": "ev_1", "depth": 99}}),
        ("explain depth bool", {"action": "explain", "session": "s1", "options": {"event_id": "ev_1", "depth": True}}),
        ("explain direction", {"action": "explain", "session": "s1", "options": {"event_id": "ev_1", "direction": "sideways"}}),
        ("mark", {"action": "mark", "session": "s1", "options": {"label": "after-login", "phase": "p", "frame": 3}}),
        ("mark cap", {"action": "mark", "session": "other", "options": {"label": "x", "cap": "cap_other"}}),
        ("mark none", {"action": "mark", "session": "s1"}),
        ("mark blank", {"action": "mark", "session": "s1", "options": {"label": "  \u00a0"}}),
        ("mark long", {"action": "mark", "session": "s1", "options": {"label": "x" * 201}}),
        ("mark refused", {"action": "mark", "session": "denied", "options": {"label": "x"}}),
        ("check", {"action": "check", "session": "s1", "options": {"assertions": [{"type": "forbidden", "name": "a"}], "persist": True}}),
        ("check one", {"action": "check", "session": "s1", "options": {"assertion": {"type": "forbidden", "name": "a"}}}),
        ("check none", {"action": "check", "session": "s1"}),
        ("check bad", {"action": "check", "session": "s1", "options": {"assertions": "all"}}),
        ("check too many", {"action": "check", "session": "s1", "options": {"assertions": [{}] * 65}}),
        ("export", {"action": "export", "session": "s1", "options": {"name": "n", "overwrite": True, "authorized_artifacts": ["a"], "exported_at": "t"}}),
        ("export artifacts bad", {"action": "export", "session": "s1", "options": {"authorized_artifacts": 3}}),
        ("reprocess", {"action": "reprocess", "session": "s1", "options": {"codecs": {"l": {"name": "n", "fields": []}}, "kinds": ["a"], "note": "n"}}),
        ("reprocess none", {"action": "reprocess", "session": "s1"}),
        ("relations", {"action": "relations", "session": "s1"}),
        ("relations status", {"action": "relations", "session": "s1", "options": {"op": "status"}}),
        ("relations bad", {"action": "relations", "session": "s1", "options": {"op": "nope"}}),
        ("resymbolize", {"action": "resymbolize", "session": "s1", "options": {"modules": ["a"]}}),
        ("resymbolize program", {"action": "resymbolize", "session": "s1", "options": {"program": "/p", "project": "C:/y.gpr"}}),
        ("evict none", {"action": "evict"}),
        ("evict session", {"action": "evict", "session": "s1", "options": {"reason": "r"}}),
        ("evict quota", {"action": "evict", "options": {"to_quota": 100}}),
        ("bundle none", {"action": "bundle"}),
        ("bundle", {"action": "bundle", "options": {"path": "C:/x"}}),
        ("bundle empty", {"action": "bundle", "options": {"path": ""}}),
        ("stop no session", {"action": "stop"}),
        ("stop", {"action": "stop", "session": "s1"}),
        ("stop detail", {"action": "stop", "session": "s2", "options": {"detail": True}}),
        ("stop segment", {"action": "stop", "session": "s3", "options": {"segment": str(segment), "segment_id": "s3/agent/1", "cap": "cap_fixed"}}),
        ("stop segment gone", {"action": "stop", "session": "s4", "options": {"segment": str(root / "gone.seg"), "segment_id": "s4/agent/1"}}),
        ("stop refused", {"action": "stop", "session": "denied"}),
        ("mark after stop", {"action": "mark", "session": "s1", "options": {"label": "x"}}),
    ]


def report(name: str, params=None, session: str = "report1", **options) -> dict:
    return {"action": "query", "session": session, "options": {"report": name, **({} if params is None else {"params": params}), **options}}


SNAPSHOT = {"a": {"sha256": "1", "readable": True}, "b": {"sha256": "2", "readable": True}}
BINDINGS = {"rows": [{"status": "resolved", "script_name": "Spawn", "native_rva": "rva:1000"}, {"status": "resolved", "script_name": "Wait", "native_rva": "rva:9", "implementation_rva": "rva:a"},
                     {"status": "missing", "script_name": "Absent", "native_rva": "rva:2"}]}
REPORTS = [
    ("report bad", report("nope")),
    ("params not an object", report("survival", [1])),
    ("kinds refused", report("survival", {}, kinds=[1])),
    ("refused session", report("survival", {"field": "hp", "consumer": "x"}, session="denied")),
    ("survival no field", report("survival", {})),
    ("survival no consumer", report("survival", {"field": "hp"})),
    ("survival", report("survival", {"field": "hp", "consumer": "render.use"})),
    ("survival phases and gaps", report("survival", {"field": "hp", "consumer": "render.use", "phases": ["update", "render"], "gaps": [{"frame": 3}, {"first_frame": 7, "last_frame": 8}, {"first_frame": 9}, {"other": 1}]})),
    ("survival symbols and names", report("survival", {"field": "hp", "consumer": "FUN_1400"}, symbols=True, names={"1400": "Update"})),
    ("survival kinds", report("survival", {"field": "hp", "consumer": "render.use"}, kinds=["core.state.write"])),
    ("writers no object", report("writers", {})),
    ("writers no size", report("writers", {"object": 4096, "offset": 16})),
    ("writers", report("writers", {"object": 4096, "offset": 16, "size": 4})),
    ("writers text numbers", report("writers", {"object": "4096", "offset": 16.0, "size": 4})),
    ("writers static", report("writers", {"object": 4096, "offset": 16, "size": 4, "names": {"0x1400": "Update"},
                                          "static_sites": [{"function": "0x1400", "function_name": "F", "site": "s1", "instruction": "mov"}, {"function": 5, "site": "s2"}, {"function": None}]})),
    ("bypass no hook", report("bypass", {"dispatch_sites": {}})),
    ("bypass sites not an object", report("bypass", {"dispatch_sites": [1]})),
    ("bypass", report("bypass", {"hook": "hook.a", "field": "hp", "dispatch_sites": {"disp.a": {"slot": 4}}, "receivers": {"8192": "Actor"}, "siblings": ["other.b"]})),
    ("bypass candidates", report("bypass", {"hook": "hook.a", "field": "hp", "dispatch_sites": {"disp.a": {"slot": 4}}, "static_candidates": {"disp.a": ["nope"], "disp.z": ["target.q", "target.r"]}, "ignore": ["target.b"]})),
    ("links no table", report("links", {})),
    ("links", report("links", {"table": BINDINGS, "script_field": "buf.preview"})),
    ("links window", report("links", {"table": BINDINGS, "script_field": "buf.preview", "window": 1})),
    ("links no field", report("links", {"table": BINDINGS})),
    ("footprint nothing", report("footprint", {})),
    ("footprint not an object", report("footprint", {"baseline": 3})),
    ("footprint", report("footprint", {"baseline": {}, "control": SNAPSHOT, "intervened": {**SNAPSHOT, "c": {"sha256": "3", "readable": False}}, "removed": {**SNAPSHOT, "c": {"sha256": "3", "readable": True}}})),
    ("footprint round trip", report("footprint", {"baseline": {}, "control": {}, "intervened": SNAPSHOT, "removed": {}, "saved": {"x": 1, "y": 2}, "reloaded": {"x": 1, "y": 3}})),
    ("names", report("names", {"dictionary": {"b": ["door"], "a": ["door", "gate"]}, "fields": ["name_hash", "other", "site", "absent"]})),
    ("names algorithm and parent", report("names", {"algorithm": "crc32", "dictionary": {"a": ["door"]}, "fields": ["name_hash"], "parent": "hn_1"})),
    ("names unknown algorithm", report("names", {"algorithm": "nope", "dictionary": {"a": ["door"]}, "fields": ["name_hash"]})),
    ("names fields refused", report("names", {"dictionary": {}, "fields": 3})),
    ("names dictionary refused", report("names", {"dictionary": 3, "fields": []})),
    ("discovery", report("discovery", {"candidates": [{"key": "hook.a"}, {"key": "never", "why": "x"}], "gaps": [{"frame": 2}]})),
    ("discovery nothing", report("discovery")),
    ("pair", {"action": "diff", "session": "pairo", "options": {"against": "pairr", "mode": "pair"}}),
    ("pair spec", {"action": "diff", "session": "pairo", "options": {"against": "pairr", "mode": "pair", "pair": {"replica_sync": "app.never", "gap_factor": 2, "max_error": 0.1}}}),
    ("pair not an object", {"action": "diff", "session": "pairo", "options": {"against": "pairr", "mode": "pair", "pair": 3}}),
    ("pair no other", {"action": "diff", "session": "pairo", "options": {"mode": "pair"}}),
    ("pair refused", {"action": "diff", "session": "denied", "options": {"against": "pairr", "mode": "pair"}}),
]

# What a Python worker used to answer. The host has none: each is native in the same bytes, or refused on purpose (`REFUSED_HERE`).
CORNERS = [
    ("pair kinds refused", {"action": "diff", "session": "pairo", "options": {"against": "pairr", "mode": "pair", "pair": {"truth": 3}}}),
    ("offline import damaged", {"action": "import", "session": "o1", "options": {"offline": True, "input": "{root}/bad.toml"}}),
    ("import no file", {"action": "import", "session": "i1", "options": {"input": "{root}/gone.jsonl"}}),
    ("import no input", {"action": "import", "session": "i3", "options": {}}),
    ("import empty", {"action": "import", "session": "i4", "options": {"input": "{root}/blank.jsonl"}}),
    ("import a folder", {"action": "import", "options": {"file": "{root}"}}),
    ("import damaged", {"action": "import", "session": "i2", "options": {"input": "{root}/bad.toml"}}),
]


# Corners the host refuses where Python answers: label -> the start of the refusal (native/hydralysis-mcp/PORTING.md).
REFUSED_HERE: dict[str, str] = {
    # a kind that is not text in options.pair, passed on to the engine's query
    "pair kinds refused": "NotImplementedError: the native host has no exact answer for a report input",
    # `damage` needs `json`'s and the schema validator's words; the offline one is lane r/h8-tracelib's
    "offline import damaged": "NotImplementedError: the native host has no exact answer for an import file that is not clean",
    "import damaged": "NotImplementedError: the native host has no exact answer for an import file that is not clean",
}


def fill(value, root: Path):
    return json.loads(json.dumps(value).replace("{root}", str(root).replace("\\", "/")))


def strip_ids(calls: list) -> list:
    return [json.dumps(call, sort_keys=True) for call in calls]


class Rig:
    """One server, its workspace, its fake install and daemon. The paths are the same for each server, so replies compare."""

    def __init__(self, recording: Recording, root: Path, *, daemon: bool = True, capabilities: dict | None = None):
        self.root = root
        self.workspace = Workspace(root)
        self.settings = fake.install(root / "install", RELEASE, PROTOCOL, CLIENT_VERSION, capabilities)
        data = root / "data"
        (data / "backend.json").write_text(json.dumps(self.settings), encoding="utf-8")
        self.state = data / "hydra" / "state"
        self.state.mkdir(parents=True, exist_ok=True)
        (root / "bad.toml").write_text("[profile]\nid = 3\n", encoding="utf-8")
        write_segment(root / "agent.seg")
        write_events(root / "clean.jsonl", 3)
        write_events(root / "jump.jsonl", 4, gap_at=2)
        write_events(root / "many.jsonl", 1203)
        (root / "blank.jsonl").write_bytes(b" \n\n")
        (root / "crash.dmp").write_bytes(b"MDMP")
        # the segments are written by Python's `trace_canon`: recorded, and written back in replay
        segments = root / "store" / "v1" / "segments"
        recording.tree("store", segments, lambda: write_store(segments))
        self.daemon = fake.start(self.state, Path(self.settings["hydra_dir"]), RELEASE, capabilities) if daemon else None

    def env(self, python: str | None = None) -> dict:
        env = self.workspace.environment()
        env.pop("JAVA_HOME", None)
        env["HYDRA_TRACE_EXE"] = ""
        if python:
            env["HYDRALYSIS_PYTHON"] = python
        return env

    def close(self) -> None:
        if self.daemon is not None:
            self.daemon.kill()
            self.daemon.wait()


@needs_binary
class Differential(unittest.TestCase):
    maxDiff = 4000

    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="hydralysis-trace-native-")
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        self.root = Path(self.temp) / "w"

    def recording(self) -> Recording:
        return Recording(self, relocate={"FOLDER": self.temp})

    def run_both(self, listed: list, python: str | None, capabilities: dict | None = None):
        """Python's replies and engine calls (recorded, `recordings`), then the host's."""
        requests = [INITIALIZE] + [request_line(100 + index, "trace", fill(arguments, self.root)) for index, (_, arguments) in enumerate(listed)]
        recording = self.recording()

        def side(server):
            rig = Rig(recording, self.root, capabilities=capabilities)
            try:
                host = server(rig.env(python if server is native_host else None), self.root)
                return run(host, requests), fake.read_calls(rig.state)
            finally:
                rig.close()
                shutil.rmtree(self.root, ignore_errors=True)
        python_replies, python_calls = recording.reference("replies and calls", lambda: side(python_server))
        native_replies, native_calls = side(native_host)
        return [python_replies, native_replies], [python_calls, native_calls]

    def assert_same(self, labels: list, replies: list, calls: list, in_process: frozenset = frozenset()) -> None:
        """Equal replies, but for IN_PROCESS labels: there Python needs hydra-trace.exe (tool_missing) and the native host runs
        the verb in the vendored hydra-trace library (rust/crates/hy-trace/PORTING.md)."""
        for label, left, right in zip(["initialize"] + labels, replies[0], replies[1], strict=True):
            if label in in_process:
                self.assertIn(b"tool_missing", left, label)
                self.assertNotIn(b"tool_missing", right, label)
                self.assertIn(b"exit_code", right, label)
        mismatches = [(label, left, right) for label, left, right in zip(["initialize"] + labels, replies[0], replies[1], strict=True)
                      if left != right and label not in in_process]
        report = "\n".join("%s\n  python: %r\n  native: %r" % (label, left[:1500], right[:1500]) for label, left, right in mismatches[:12])
        self.assertEqual([], [item[0] for item in mismatches], "%d of %d differ\n%s" % (len(mismatches), len(labels), report))
        self.assertEqual(strip_ids(calls[0]), strip_ids(calls[1]), "the engine must be asked the same")

    def test_every_action_with_no_python(self):
        listed = cases(self.root)
        replies, calls = self.run_both(listed, str(self.root / "no-python.exe"))
        self.assert_same([label for label, _ in listed], replies, calls, IN_PROCESS)
        self.assertGreater(len(calls[0]), 30, "the daemon was asked")

    def test_the_report_builders_and_the_paired_diff_with_no_python(self):
        replies, calls = self.run_both(REPORTS, str(self.root / "no-python.exe"))
        self.assert_same([label for label, _ in REPORTS], replies, calls)
        self.assertIn(b"events_read", replies[1][7], "a report came back")

    def test_an_engine_without_the_capability(self):
        listed = [("status", {"action": "status"}), ("query", {"action": "query", "session": "s1"}), ("bad action", {"action": "explode"})]
        replies, calls = self.run_both(listed, str(self.root / "no-python.exe"), capabilities={})
        # The offline line names what runs the verbs: hydra-trace.exe for Python, the built-in library for the native host.
        self.assertIn(b"hydra-trace.exe (not found)", replies[0][1])
        self.assertIn(b"hydra-trace library of engine v12.3-hydra.6, in-process", replies[1][1])
        self.assertIn(b"hydra-trace.exe (not found)", replies[0][2])
        self.assertIn(b"hydra-trace library of engine v12.3-hydra.6, in-process", replies[1][2])
        replies = [[side[0]] + [reply.split(b"offline")[0] for reply in side[1:]] for side in replies]
        self.assert_same([label for label, _ in listed], replies, calls)
        self.assertIn(b"not_available", replies[1][1])

    @unittest.skipUnless(os.environ.get("HYDRA_TRACE_EXE", "") and Path(os.environ.get("HYDRA_TRACE_EXE", "")).is_file(), "needs the engine's hydra-trace.exe in HYDRA_TRACE_EXE")
    def test_the_offline_tool_verbs_with_the_real_tool(self):
        store = str(self.root / "ostore")
        listed = [
            ("import", {"action": "import", "session": "o1", "options": {"offline": True, "input": str(self.root / "clean.jsonl"), "store": store}}),
            ("verify with the tool", {"action": "status", "session": "o1", "options": {"offline": True, "op": "verify", "store": store, "engine": True}}),
            ("rebuild", {"action": "status", "session": "o1", "options": {"offline": True, "op": "rebuild", "store": store}}),
            ("export", {"action": "export", "session": "o1", "options": {"offline": True, "store": store, "output": str(self.root / "out")}}),
            ("export over", {"action": "export", "session": "o1", "options": {"offline": True, "store": store, "output": str(self.root / "out"), "overwrite": True}}),
            ("stream", {"action": "import", "session": "o2", "options": {"offline": True, "input": str(self.root / "many.jsonl"), "store": store, "stream": True}}),
        ]
        tool = os.environ["HYDRA_TRACE_EXE"]
        requests = [INITIALIZE] + [request_line(100 + index, "trace", arguments) for index, (_, arguments) in enumerate(listed)]
        recording = Recording(self, relocate={"FOLDER": self.temp, "TOOL": tool}, engine="hydra-trace.exe of %s" % tool)

        def side(server):
            rig = Rig(recording, self.root)
            try:
                env = rig.env(None if server is python_server else str(self.root / "no-python.exe"))
                env["HYDRA_TRACE_EXE"] = tool
                # the tool reports its own memory use, which is not the same twice
                return [re.sub(rb'peak_working_set\\": \d+', b"peak_working_set", reply) for reply in run(server(env, self.root), requests)]
            finally:
                rig.close()
                shutil.rmtree(self.root, ignore_errors=True)
        replies = [recording.reference("replies", lambda: side(python_server)), side(native_host)]
        self.assert_same([label for label, _ in listed], replies, [[], []])
        self.assertIn(b"accepted", replies[1][1])

    def test_what_a_worker_used_to_answer_with_no_python(self):
        replies, calls = self.run_both(CORNERS, str(self.root / "no-python.exe"))
        labels = [label for label, _ in CORNERS]
        for label, reply in zip(labels, replies[1][1:]):
            if label in REFUSED_HERE:
                with self.subTest(label=label):
                    result = json.loads(reply)["result"]
                    self.assertTrue(result["isError"], result)
                    self.assertTrue(result["content"][0]["text"].startswith(REFUSED_HERE[label]), result["content"][0]["text"][:400])
        kept = [0] + [index + 1 for index, label in enumerate(labels) if label not in REFUSED_HERE]
        self.assert_same([labels[index - 1] for index in kept[1:]], [[side[index] for index in kept] for side in replies],
                         calls if not REFUSED_HERE else [[], []])


@needs_binary
@unittest.skipUnless(sys.platform == "win32", "uses the Windows process snapshot")
class NoProcess(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="hydralysis-trace-noproc-")
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        self.root = Path(self.temp) / "w"

    def test_a_trace_session_against_a_running_daemon_starts_no_process(self):
        rig = Rig(Recording(self, relocate={"FOLDER": self.temp}), self.root)
        self.addCleanup(rig.close)
        env = rig.env()     # a real interpreter: nothing but the host's choice keeps it from being started
        env["HYDRALYSIS_WORKER_IDLE_S"] = "60"
        server = native_host(env, self.root)
        try:
            self.assertIn(b'"result"', server.ask(INITIALIZE))
            for index, (label, arguments) in enumerate(cases(self.root)):
                reply = server.ask(request_line(index + 10, "trace", fill(arguments, self.root)))
                self.assertIsNotNone(reply, label)
                self.assertEqual([], children_of(server.process.pid), label)
        finally:
            server.close()

    def test_with_no_daemon_the_launcher_answers_and_no_worker_starts(self):
        """The fake install's java cannot run, so the reply is the launcher's; `test_cold_session_native` starts a real one."""
        rig = Rig(Recording(self, relocate={"FOLDER": self.temp}), self.root, daemon=False)
        self.addCleanup(rig.close)
        server = native_host(rig.env(), self.root)
        try:
            self.assertIn(b'"result"', server.ask(INITIALIZE))
            first = json.loads(server.ask(request_line(10, "trace", {"action": "start", "session": "s1"})))
            self.assertRegex(first["result"]["content"][0]["text"], r"^OSError: |^RuntimeError: Hydra engine did not start: ")
            self.assertEqual([], children_of(server.process.pid))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
