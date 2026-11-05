"""The engine paths of views, commits and working copies on the Rust path: the native worker and the native `Host`, over a real socket.

`fakewire` puts the fake daemon behind the wire `hydra-client` speaks, so what runs here is the code a real daemon gets: leader
election, kills, crash recovery and the durable commit point of a publish, in a process that has no Python in it.

Two kinds of test:
- `Processes` is `test_views.Processes` with `hydralysis-mcp publish-job` in place of the Python worker.
- The `*Native` classes are the same-named classes of `test_views` and `test_commit` with their world on the socket and the engine
  fake flagged `native_path`: `views.rebase`, `workcopy.edit`, `commits.run_commit` and the rest take their native route.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import fakehydra
import fakewire
import test_commit
import test_userscripts
import test_views
from hydralysis import _mode, api, hydra, lineage, overlayjobs, viewnative, workcopy
from hydralysis.backends import read_json, write_json
from test_commit import A, B
from test_mcp_differential import children_of
from test_mcp_native import BINARY, Host as NativeHost, needs_binary
from test_userscripts import IsolatingEngine


class WiredEngine(fakehydra.FakeEngine):
    """What Python holds while the native path talks to the same daemon over the socket."""

    native_path = True


class Wired:
    """Mix in before a `World`: the world's fake daemon also answers on a socket, under this root's own endpoint file."""

    def setUp(self):
        super().setUp()
        install = fakewire.fake_install(self.root / "install")
        self.settings["hydra_dir"] = str(install)
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), install)
        self.addCleanup(self.wire.close)
        patcher = patch("hydralysis.hydra.Engine", WiredEngine)
        patcher.start()
        self.addCleanup(patcher.stop)


class Routed(Wired):
    """The native route is the one taken: a test of this class that fell back to Python would prove nothing."""

    def setUp(self):
        if not _mode.rust():
            self.skipTest("the native route needs Rust mode")
        super().setUp()
        self.assertIsNotNone(viewnative.native_engine(self.settings), "the native engine path is not taken")


@needs_binary
class Processes(Wired, test_views.Processes):
    """The storm, the leader kills and each exit point. A killed worker is the process itself: the host has no launcher."""

    def setUp(self):
        super().setUp()
        self.workers: dict[str, subprocess.Popen] = {}
        self.jobs: dict[int, Path] = {}

    def spawn(self, sealed, view, fault=None, extra_env=None):
        job = "overlay-" + uuid.uuid4().hex[:12]
        path = overlayjobs.job_path(self.settings, job)
        path.parent.mkdir(parents=True)
        write_json(path, {"id": job, "kind": "publish", "target": "owned", "view": view, "address": "",
                          "options": {"csid": sealed["csid"], "lineage": sealed["lineage"]}, "state": "queued", "created_at": time.time()})
        write_json(path.parent / "settings.json", self.settings)
        env = dict(os.environ)
        for name in test_views.ENV_FAULT:
            env.pop(name, None)
        env.pop("HYDRALYSIS_LAUNCH_PYTHON", None)
        if fault:
            env.update(HYDRALYSIS_TEST_MODE="1", HYDRALYSIS_TEST_FAULT=fault)
        env.update(extra_env or {})
        process = subprocess.Popen([str(BINARY), "publish-job", str(path)], env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.workers[view] = process
        self.jobs[process.pid] = path
        return process

    def finish(self, process):
        try:
            out, err = process.communicate(timeout=self.TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
            self.fail("a publisher process did not finish: %s %s" % (out[-1000:], err[-1000:]))
        record = read_json(self.jobs[process.pid])
        if record.get("state") == "done":
            line = {"ok": True, "result": record["result"]}
        else:
            line = {"ok": False, "state": record.get("state"), "error": record.get("error_payload") or record.get("error")}
        return process.returncode, json.dumps(line), err

    def worker_pid(self, view):
        process = self.workers.get(view)
        return None if process is None else process.pid

    def kill_worker(self, view, process):
        process.kill()

    def test_no_python_touched_the_publish(self):
        """Every client on the wire is the native worker: its label names its pid."""
        self.edit("Mine", A, view="one")
        sealed = self.seal("one")
        process = self.spawn(sealed, "one")
        code, out, err = self.finish(process)
        self.assertEqual(code, 0, (out, err[-1500:]))
        self.assertEqual(json.loads(out)["result"]["outcome"], "applied")
        self.assertEqual({client for client, _ in self.wire.commands}, {"rusticre:%d" % process.pid})
        self.assertTrue(lineage.verify_head(self.settings, self.lineage_id())["ok"])


# ---- ghidra_run: the host against `api.call` (`userscripts.run`), on one world ------------------------------------------------------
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


class RunWorld(test_userscripts.ModesCase):
    """`ModesCase`'s world on the socket, with a config file the host loads, and an overlay in the view `alice`."""

    def setUp(self):
        if not _mode.rust():
            self.skipTest("the native route needs Rust mode")
        super().setUp()
        self.install = fakewire.fake_install(self.root / "install")
        self.settings["hydra_dir"] = str(self.install)
        self.daemon.hello_extra = {"protocol": 3, "capabilities": dict(self.CAPS)}
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), self.install, engine=IsolatingEngine)
        self.addCleanup(self.wire.close)
        self.config = self.root / "config.json"
        write_json(self.config, self.settings)
        self.environment = {"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config)}
        self.edit()
        self.daemon.calls.clear()

    def calls(self) -> list[str]:
        return [command for _, command, _ in self.daemon.calls]

    def records(self) -> list[dict]:
        rows = [read_json(path) for path in (Path(self.settings["root"]) / "jobs").glob("job-*.json")]
        return sorted(rows, key=lambda row: row["created_at"])

    def python(self, arguments: dict) -> tuple[bool, str]:
        arguments = {"target": "owned", **arguments}
        with patch("hydralysis.api._settings", return_value=self.settings), patch.dict(os.environ, self.environment):
            try:
                return False, api.call("ghidra_run", arguments)
            except Exception as error:  # the server's own catch: the type and the words are what is compared
                return True, api.refusal_text("ghidra_run", arguments, error)

    def native(self, host: NativeHost, arguments: dict) -> tuple[bool, str]:
        reply = host.call("ghidra_run", {"target": "owned", **arguments})
        return bool(reply.get("isError")), reply["content"][0]["text"]

    def host(self) -> NativeHost:
        return NativeHost({**self.environment, "HYDRALYSIS_WORKER_IDLE_S": "60"})


@needs_binary
class GhidraRunDifferential(RunWorld):
    """Every reply of the host, and what it asked the engine, against the Python server on the same world."""

    def compare(self, calls):
        with self.host() as host:
            self.native(host, {"script": "Names", "view": "alice"})   # the view's one save is its own test
            for label, arguments in calls:
                with self.subTest(label):
                    before = len(self.daemon.calls)
                    native_error, native_text = self.native(host, arguments)
                    native_calls = self.calls()[before:]
                    self.assertEqual([], children_of(host.process.pid), "a native ghidra_run started a worker")
                    before = len(self.daemon.calls)
                    python_error, python_text = self.python(arguments)
                    self.assertEqual((python_error, normal(python_text, self.root)), (native_error, normal(native_text, self.root)))
                    self.assertEqual(asked(self.calls()[before:]), asked(native_calls))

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
        error, python = self.python(arguments)
        self.assertFalse(error, python)
        self.assertEqual(normal(python, self.root).replace("Again", "Edited"), normal(native, self.root))
        self.assertEqual(asked(self.calls()), asked(native_calls))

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
        for path in (Path(self.settings["root"]) / "jobs").glob("job-*.json"):
            path.unlink()
        for arguments in calls:
            self.python(arguments)
        python = self.records()
        moving = {"job_id", "started_at", "created_at", "finished_at", "duration_s", "program", "view_saves", "based_on"}
        for mine, theirs in zip(native, python, strict=True):
            self.assertEqual(sorted(theirs), sorted(mine))
            for key in set(theirs) - moving:
                self.assertEqual(normal(json.dumps(theirs[key], sort_keys=True), self.root), normal(json.dumps(mine[key], sort_keys=True), self.root), key)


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

    def test_with_no_daemon_the_worker_answers(self):
        """Starting a daemon takes the engine's Python launcher: this is the one path of ghidra_run with Python in it."""
        self.wire.close()
        with self.host() as host:
            host.call("ghidra_run", {"target": "owned", "script": "Missing"})
            self.assertEqual([], children_of(host.process.pid), "a refusal needs no daemon")
            host.call("ghidra_run", {"target": "owned", "script": "Names"})
            self.assertEqual(1, len(children_of(host.process.pid)))


def _routed(module, name):
    """`module.name` with its world on the socket and the native route on, as a class of this module."""
    source = getattr(module, name)
    return type(name + "Native", (Routed, source), {"__module__": __name__, "__doc__": source.__doc__})


for _module, _names in ((test_views, ("Publish", "Queue", "Batch", "PublishRecovery", "VerifyBeforeHead", "Recovery", "Rebase", "Merge",
                                      "VerificationCanFail", "MergedFrom", "Guards", "LateRecords", "DeadEnds", "Storm")),
                        (test_commit, ("Preconditions", "HappyPath", "Subsets", "ReferenceSnapshot", "Revert", "Archival", "Stale", "Busy",
                                       "Abort", "AfterPublish", "LineageCreation", "Sealing", "Tamper", "LineageLog"))):
    for _name in _names:
        _class = _routed(_module, _name)
        globals()[_class.__name__] = _class
del _module, _names, _name, _class


class RebaseNative(Routed, test_views.Rebase):
    """The tests that plant something in `views._build_rebased_copy`, a Python function the native path does not call, plant the same
    thing at the same moment on the wire: when the build asks for its fork, or when it has built and is asked to verify."""

    def during_the_build(self, planted):
        self.wire.hooks["fork_project"] = planted

    def after_the_build(self, planted):
        """The build's own `script` replays, then the verification's: the second one, with the copy complete."""
        def first():
            self.wire.hooks["script"] = planted

        def fork():
            self.wire.hooks["script"] = first
        self.during_the_build(fork)

    def test_a_rebase_whose_copy_fails_verification_changes_nothing(self):
        self.stale_view()
        before = self.store("two")

        def fail():
            raise hydra.EngineError("internal", "planted")
        self.during_the_build(fail)
        with self.assertRaises(RuntimeError):
            self.rebase("two")
        self.assertEqual(self.store("two")["base"], before["base"])
        self.assertEqual(self.name_of(B, view="two"), "FromTwo")

    def test_the_rebase_builds_outside_the_view_lock(self):
        self.stale_view()
        seen = []

        def lock():
            with patch.object(workcopy, "SYNC_LOCK_S", 0.5), workcopy.view_lock(self.settings, self.target("two")):
                seen.append(True)
        self.during_the_build(lock)
        self.assertTrue(self.rebase("two")["rebased"])
        self.assertEqual(seen, [True])

    def change_the_store(self, change):
        def planted():
            with workcopy.view_lock(self.settings, self.target("two")):
                store = workcopy.load_store(self.settings, self.target("two"))
                change(store)
                workcopy._save_store(self.settings, self.target("two"), store)
        self.during_the_build(planted)

    def test_an_edit_during_the_build_makes_the_switch_refuse_and_change_nothing(self):
        self.stale_view()
        before = self.store("two")
        self.change_the_store(lambda store: store.update(revision=store["revision"] + 1))
        body = self.error(lambda: self.rebase("two"))
        self.assertEqual((body["expected_revision"], body["current_revision"]), (before["revision"], before["revision"] + 1))
        after = self.store("two")
        self.assertEqual((after["base"], after["revision"], after["edits"]), (before["base"], before["revision"] + 1, before["edits"]))
        self.assertTrue(self.rebase("two")["rebased"])

    def test_a_published_through_mark_set_during_the_build_survives_the_switch(self):
        self.stale_view()
        self.change_the_store(lambda store: store.update(published_through={**store.get("published_through", {}), "other": 7}))
        self.assertTrue(self.rebase("two")["rebased"])
        after = self.store("two")
        self.assertEqual(after["published_through"].get("other"), 7)
        self.assertEqual(after["base"]["generation"], 1)

    def test_a_versioned_change_without_a_revision_bump_makes_the_switch_refuse(self):
        self.stale_view()
        before = self.store("two")
        self.change_the_store(lambda store: store.update(stale="planted"))
        body = self.error(lambda: self.rebase("two"))
        self.assertIn("conflict", body)
        after = self.store("two")
        self.assertEqual((after["base"], after["stale"]), (before["base"], "planted"))

    def test_a_sync_of_the_view_during_the_build_leaves_the_rebase_copy_alone(self):
        self.stale_view()
        errors = []

        def other():
            def repair():
                try:
                    workcopy.repair(self.settings, self.engine(), self.target("two"))
                except Exception as error:  # noqa: BLE001
                    errors.append(error)
            thread = threading.Thread(target=repair)
            thread.start()
            thread.join(120)
            errors.append(None if not thread.is_alive() else "still running")
        self.after_the_build(other)
        self.assertTrue(self.rebase("two")["rebased"])
        self.assertEqual(errors, [None])
        state = json.loads((workcopy._directory(self.settings, self.target("two")) / "state.json").read_text())
        self.assertTrue(Path(state["fork_gpr"]).is_file())
        self.assertNotIn(state["fork_gpr"], state.get("retired") or [])
        self.assertEqual(self.names([A, B], "two"), {A: "FromOne", B: "FromTwo"})

    def test_the_switch_refuses_a_copy_that_was_closed_while_it_was_building(self):
        self.stale_view()
        before = self.store("two")

        def closed():
            forks = [fields["path"] for _, command, fields in self.daemon.calls if command == "fork_project"]
            next(Path(forks[-1]).glob("*.gpr")).unlink()
        self.after_the_build(closed)
        body = self.error(lambda: self.rebase("two"))
        self.assertIn("closed", body["reason"])
        self.assertEqual(self.store("two")["base"], before["base"])
        self.assertTrue(self.rebase("two")["rebased"])


# The Python classes these derive from must not run a second time under this module's name.
def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name, value in sorted(globals().items()):
        if isinstance(value, type) and issubclass(value, unittest.TestCase) and value.__module__ == __name__:
            suite.addTests(loader.loadTestsFromTestCase(value))
    return suite


if __name__ == "__main__":
    unittest.main()
