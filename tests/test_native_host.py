"""`hydralysis.exe` against the Python server it replaced, on one world: `ghidra_run` here, `ghidra_query` in `test_query_native`
(which uses this module's `RunWorld`).

`fakewire` puts the fake daemon behind the wire `hydra-client` speaks, so what runs is the code a real daemon gets. Python's answers
are the ones recorded at b8dd152 (`tests/recordings`). This module runs with `python -S` and only `tests` on the path.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

import fakehydra
import fakewire
from fakehydra import IsolatingEngine
from recordings import Recording
from support import workdir
from test_mcp_differential import children_of
from test_mcp_native import Host as NativeHost, needs_binary


# ---- ghidra_run: the executable against Python's `api.call` (`userscripts.run`), on one world -------------------------------------------
def normal(text: str, root: Path) -> str:
    """What differs between two runs of the same call: the job's id and the clock."""
    text = text.replace(str(root), "<root>").replace(str(root).replace("\\", "\\\\"), "<root>")
    text = re.sub(r"job-[0-9a-f]{12}", "job-<id>", text)
    text = re.sub(r"basedOn=rev-\d+", "basedOn=<rev>", text)
    return re.sub(r"duration=[0-9.]+s", "duration=<s>", text)


def asked(commands: list[str]) -> list[str]:
    """The questions of a call. The opens are not among them: a host keeps its connection and its program open between calls."""
    return [command for command in commands if command not in ("hello", "open_project", "open_program")]


CALLS = [
    # the sealed master, then a view; the isolation the engine is asked for follows
    ("no view of mine, the master", {"script": "Names", "options": {"as": "nobody"}}),
    ("no bag", {"script": "Names.java"}),
    ("arguments as a line", {"script": "Names", "args": "a  b", "view": "alice"}),
    ("arguments as a list", {"script": "Names", "args": ["a", 3, True, None], "view": "alice"}),
    ("no arguments", {"script": "Names", "args": [], "view": "alice"}),
    ("my view by name", {"script": "Names", "options": {"as": "alice"}}),
    ("worker on a view with overlays", {"script": "Names", "view": "alice", "timeout_s": 30}),
    ("exclusive", {"script": "Names", "view": "alice", "options": {"isolation": "exclusive"}}),
    ("private", {"script": "Names", "view": "alice", "options": {"isolation": "private"}}),
    ("shared", {"script": "Names", "view": "alice", "options": {"isolation": "shared"}}),
    ("readonly that changes nothing", {"script": "Names", "view": "alice", "options": {"readonly": True}}),
    ("readonly that changes something", {"script": "Names", "args": ["mutate"], "view": "alice", "options": {"readonly": True}}),
    ("a script that fails", {"script": "Deaf", "view": "alice"}),
    # refusals, each before anything runs
    ("no such script", {"script": "Missing"}),
    ("a script of another kind", {"script": "x.txt"}),
    ("a path", {"script": "../x.java"}),
    ("no script", {}),
    ("no target", {"target": "", "script": "Names"}),
    ("unknown target", {"target": "nope", "script": "Names"}),
    ("unsafe view", {"script": "Names", "view": "../up"}),
    ("timeout zero means the default", {"script": "Names", "timeout_s": 0}),
    ("timeout under", {"script": "Names", "timeout_s": -1}),
    ("timeout over", {"script": "Names", "timeout_s": 14401}),
    ("too many arguments", {"script": "Names", "args": ["a"] * 65}),
    ("a long argument", {"script": "Names", "args": ["x" * 32769]}),
    ("options not an object", {"script": "Names", "options": 3}),
    ("isolation unknown", {"script": "Names", "options": {"isolation": "global"}}),
    ("readonly not a boolean", {"script": "Names", "options": {"readonly": "yes"}}),
    ("an agent name that is refused", {"script": "Names", "options": {"as": "../x"}}),
]
OLD_ENGINE = [
    ("isolation on an engine without it", {"script": "Names", "options": {"isolation": "private"}}),
    ("readonly on an engine without it", {"script": "Names", "options": {"readonly": True}}),
    ("no options on an engine without it", {"script": "Names"}),
]


class RunWorld(unittest.TestCase):
    """`test_userscripts.ModesCase`'s world on the socket, with a config file the host loads, and an overlay in the view `alice`.

    The files are written here and the fake daemon is the test's own. The overlay is one rename, made by a host of the world's own
    (`ghidra_query type_edit`, then a read of the view, which applies it to the view's program as Python's edit did at once when the
    recordings were made), kept running through the test as Python's runner kept its connection."""

    CAPS = {"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}

    def setUp(self):
        self.temp = workdir("userscripts")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "owned.exe"
        self.exe.write_bytes(b"MZ a small owned executable")
        self.digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.daemon = fakehydra.reset()
        self.gpr = self.root / "analysed" / "Owned" / "Owned.gpr"
        self.daemon.add_project(self.gpr, {"/owned.exe": {"sha256": self.digest}})
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for name in ("Names.java", "Deaf.java"):
            (self.scripts / name).write_text("// fixture " + name, encoding="utf-8")
        self.settings = {"root": str(self.root / "data"), "hydra_dir": "x", "hydra_client": "x",
                         "targets": {"owned": {"gpr": str(self.gpr), "program": "/owned.exe", "exe": str(self.exe),
                                               "scripts": str(self.scripts)}}}
        IsolatingEngine.CAPS = dict(self.CAPS)
        IsolatingEngine.RUNS = []
        IsolatingEngine.REVISIONS = {"n": 0}
        self.editor = None
        self.install = fakewire.fake_install(self.root / "install")
        self.settings.update(hydra_dir=str(self.install), **fakewire.fake_runtime(self.root / "runtime"))
        self.daemon.hello_extra = {"protocol": 3, "capabilities": dict(self.CAPS)}
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), self.install, engine=IsolatingEngine)
        self.addCleanup(self.wire.close)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        self.environment = {"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config)}
        self.edit()
        self.daemon.calls.clear()

    def edit(self, view="alice", name="Edited"):
        """A rename in VIEW from its current revision, by the world's own host."""
        options = {"source": "cited test evidence", "kind": "rename", "name": name, "view": view}
        if self.editor is None:
            # Python's runner keeps its connection, and the view's program open with the edit unsaved, for the whole test: so does
            # this host (a host that ended would close the program, and the engine drops unsaved work on close)
            self.editor = self.host().__enter__()
            self.addCleanup(self.editor.__exit__, None, None, None)
        host = self.editor
        status = host.call("ghidra_query", {"target": "owned", "action": "status", "options": {"view": view}})
        self.assertFalse(status.get("isError"), status)
        options["expect_revision"] = json.loads(status["content"][0]["text"])["overlays"]["revision"]
        reply = host.call("ghidra_query", {"target": "owned", "action": "type_edit", "address": "0x140001000", "options": options})
        self.assertFalse(reply.get("isError"), reply)
        # Python's edit is in the view's program at once (unsaved); the host's is applied by the next read of the view
        synced = host.call("ghidra_query", {"target": "owned", "action": "function", "address": "0x140001000", "options": {"view": view}})
        self.assertFalse(synced.get("isError"), synced)
        return json.loads(reply["content"][0]["text"])

    def calls(self) -> list[str]:
        return [command for _, command, _ in self.daemon.calls]

    def records(self) -> list[dict]:
        rows = [json.loads(path.read_text(encoding="utf-8")) for path in (Path(self.settings["root"]) / "jobs").glob("job-*.json")]
        return sorted(rows, key=lambda row: row["created_at"])

    def native(self, host: NativeHost, arguments: dict) -> tuple[bool, str]:
        reply = host.call("ghidra_run", {"target": "owned", **arguments})
        return bool(reply.get("isError")), reply["content"][0]["text"]

    def host(self) -> NativeHost:
        return NativeHost({**self.environment, "HYDRALYSIS_WORKER_IDLE_S": "60"})


@needs_binary
class GhidraRunDifferential(RunWorld):
    """Every reply of the executable, and what it asked the engine, against the Python server's on the same world."""

    def recording(self) -> Recording:
        return Recording(self, relocate={"ROOT": self.root})

    def compare(self, calls):
        recording = self.recording()
        with self.host() as host:
            self.native(host, {"script": "Names", "view": "alice"})   # the view's one save is its own test
            for label, arguments in calls:
                with self.subTest(label):
                    before = len(self.daemon.calls)
                    native_error, native_text = self.native(host, arguments)
                    native_calls = self.calls()[before:]
                    self.assertEqual([], children_of(host.process.pid), "a native ghidra_run started a worker")
                    python_error, python_text, python_calls = recording.reference(label)
                    self.assertEqual((python_error, normal(python_text, self.root)), (native_error, normal(native_text, self.root)))
                    self.assertEqual(python_calls, asked(native_calls))

    def test_a_worker_saves_the_unsaved_view_first_on_both(self):
        arguments = {"script": "Names", "view": "alice"}
        with self.host() as host:
            error, native = self.native(host, arguments)
        self.assertFalse(error, native)
        self.assertIn("view_saved=yes", native)
        native_calls = self.calls()
        self.assertIn("save", native_calls)
        self.edit(name="Again")
        self.daemon.calls.clear()
        error, python, python_calls = self.recording().reference("the saving run")
        self.assertFalse(error, python)
        self.assertEqual(normal(python, self.root).replace("Again", "Edited"), normal(native, self.root))
        self.assertEqual(python_calls, asked(native_calls))

    def test_every_reply_and_refusal_matches_the_python_server(self):
        self.compare(CALLS)

    def test_an_engine_without_isolation_gets_the_same_answers(self):
        self.daemon.hello_extra = {}
        IsolatingEngine.CAPS = {}
        self.compare(OLD_ENGINE)

    def test_the_job_records_carry_the_same_fields(self):
        wanted = ("worker on a view with overlays", "readonly that changes something", "a script that fails")
        calls = [arguments for label, arguments in CALLS if label in wanted]
        with self.host() as host:
            for arguments in calls:
                self.native(host, arguments)
        native = self.records()
        # `seal`: the digest of the record, which holds the moving fields (written by the Rust job writer in either server)
        moving = {"job_id", "started_at", "created_at", "finished_at", "duration_s", "program", "view_saves", "based_on", "seal"}
        # what was recorded of each of Python's records: its keys, and every value but the moving ones (None)
        python = self.recording().reference("records")
        for mine, theirs in zip(native, python, strict=True):
            self.assertEqual(sorted(theirs), sorted(mine))
            for key in set(theirs) - moving:
                self.assertEqual(theirs[key], normal(json.dumps(mine[key], sort_keys=True), self.root), key)


@needs_binary
@unittest.skipUnless(sys.platform == "win32", "uses the Windows process snapshot")
class GhidraRunStartsNoPython(RunWorld):
    def test_a_session_of_ghidra_run_starts_no_process_and_is_the_only_client(self):
        with self.host() as host:
            self.assertIn(b'"result"', host.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                                   "clientInfo": {"name": "t", "version": "1"}}))
            self.assertEqual([], children_of(host.process.pid))
            self.wire.commands.clear()
            for label, arguments in CALLS:
                self.native(host, arguments)
                self.assertEqual([], children_of(host.process.pid), label)
            self.assertIn("script", {command for _, command in self.wire.commands})
            self.assertEqual({"rusticre:%d" % host.process.pid}, {client for client, _ in self.wire.commands})

    def test_with_no_daemon_the_launcher_answers_and_no_worker_starts(self):
        """Starting a daemon is the Rust launcher's. On an install it cannot start, its refusal is the reply, with no worker."""
        self.wire.close()
        with self.host() as host:
            reply = host.call("ghidra_run", {"target": "owned", "options": {"isolation": "global"}})
            self.assertIn("options.isolation", reply["content"][0]["text"])
            self.assertEqual([], children_of(host.process.pid), "a refusal of the arguments needs no daemon")
            reply = host.call("ghidra_run", {"target": "owned", "script": "Names"})
            self.assertTrue(reply.get("isError"), reply)
            self.assertEqual([], children_of(host.process.pid), "no daemon is the launcher's, not a worker's")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name, value in sorted(globals().items()):
        if isinstance(value, type) and issubclass(value, unittest.TestCase) and value.__module__ == __name__:
            suite.addTests(loader.loadTestsFromTestCase(value))
    return suite


if __name__ == "__main__":
    unittest.main()
