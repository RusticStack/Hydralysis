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
import stat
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
from hydralysis import _mode, api, durable, hydra, lineage, overlayjobs, views, viewnative, workcopy
from hydralysis.backends import read_json, write_json
from test_commit import A, B
from test_mcp_differential import children_of
from recordings import Recording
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

    def test_a_publish_forces_what_recovery_relies_on_in_order_and_no_more(self):
        """What a power cut could cost cannot be shown by killing a process, so this reads the order of the flushes themselves. Each generation
        file is on the disk before the `CURRENT.log` line, the line before any result; a job record takes one flush, a label and a `.bak` none."""
        self.edit("Mine", A, view="one")
        sealed = self.seal("one")
        folder = self.root / "iotrace"
        folder.mkdir()
        code, out, err = self.finish(self.spawn(sealed, "one", extra_env={"HYDRALYSIS_TEST_MODE": "1", "HYDRALYSIS_IO_TRACE": str(folder)}))
        self.assertEqual(code, 0, (out, err[-1500:]))
        rows = trace_rows(folder)

        def at(kind, tail):
            found = [index for index, (seen, name) in enumerate(rows) if seen == kind and name.endswith(tail)]
            self.assertTrue(found, (kind, tail, rows))
            return found[0]

        line = at("flush-log", "/CURRENT.log")
        self.assertLess(at("rename", "/MANIFEST.json"), line)
        self.assertLess(at("flush-name", "/MANIFEST.json"), line)
        self.assertLess(at("flush-name", "/SEALED.json"), line)
        self.assertLess(line, at("rename", "%s.json" % sealed["csid"]), "a result before the commit point")
        flushes = [(kind, name.rsplit("/", 1)[-1]) for kind, name in rows if kind.startswith("flush")]
        self.assertEqual([item for item in flushes if ".bak" in item[1] or "leader" in item[1] or "settings.json" in item[1]], [])
        self.assertEqual([item for item in flushes if item[0] == "flush-name" and item[1] == "job.json"], [])
        self.assertEqual([item for item in flushes if item[0] == "flush-name" and item[1] == sealed["csid"] + ".json"], [])
        self.assertLessEqual(len(flushes), 27, flushes)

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
        self.wire.commands.clear()   # what came before is this process's own edit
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
        self.settings.update(hydra_dir=str(self.install), **fakewire.fake_runtime(self.root / "runtime"))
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

    def recording(self) -> Recording:
        return Recording(self, relocate={"ROOT": self.root})

    def python_side(self, arguments: dict) -> tuple:
        """Python's reply (taken as `normal` takes it) and what it asked the engine: recorded under the label (`recordings`)."""
        before = len(self.daemon.calls)
        python_error, python_text = self.python(arguments)
        return python_error, normal(python_text, self.root), asked(self.calls()[before:])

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
                    python_error, python_text, python_calls = recording.reference(label, lambda: self.python_side(arguments))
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
        error, python, python_calls = self.recording().reference("the saving run", lambda: self.python_side(arguments))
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
        moving = {"job_id", "started_at", "created_at", "finished_at", "duration_s", "program", "view_saves", "based_on"}

        def python_side():
            for path in (Path(self.settings["root"]) / "jobs").glob("job-*.json"):
                path.unlink()
            for arguments in calls:
                self.python(arguments)
            # what is compared of each record: its keys, and every value but the moving ones (recorded, `recordings`)
            return [{key: (normal(json.dumps(row[key], sort_keys=True), self.root) if key not in moving else None) for key in row} for row in self.records()]
        python = self.recording().reference("records", python_side)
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


@needs_binary
class FaultMatrixNative(Routed, test_commit.FaultMatrix):
    """Every exit point of a commit with the commit in its own process, `hydralysis-mcp overlay-job`: a fault in the environment stays in
    Python in this process (`viewnative._python_seams_active`), and an exit is a real one. Recovery and the resubmission run on the
    native route, in this process."""

    def commit(self, view="", **options):
        fault = os.environ.get("HYDRALYSIS_TEST_FAULT")
        if not fault:
            return super().commit(view, **options)
        job = "overlay-" + uuid.uuid4().hex[:12]
        path = overlayjobs.job_path(self.settings, job)
        path.parent.mkdir(parents=True)
        body = {**test_commit.CONFIRMED, "expect_revision": self.store(view)["revision"], **options}
        write_json(path, {"id": job, "kind": "commit", "target": "owned", "view": view, "address": "", "options": body, "state": "queued",
                          "created_at": time.time()})
        write_json(path.parent / "settings.json", self.settings)
        env = dict(os.environ)
        done = subprocess.run([str(BINARY), "overlay-job", str(path)], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        record = read_json(path)
        if record.get("state") == "done":
            return record["result"]
        if record.get("state") == "failed" and fault.split(":")[0] not in str(record.get("error")):
            raise AssertionError("the job failed by itself: %s\n%s" % (record.get("error"), done.stderr[-1500:]))
        if ":torn:" in fault:
            self.assertEqual(done.returncode, 137, done.stderr[-1500:])
            raise test_commit.Died()
        raise durable.FaultInjected(fault)

    def test_publish_torn_then_a_successful_new_commit_with_the_same_cid(self):
        self.edit("One", A)
        self.commit(cid="c-fa0100ff")
        raw = lineage.current_log(self.settings, self.lineage_id()).path.read_bytes()
        total = len(raw.rstrip(b"\n").rsplit(b"\n", 1)[-1]) + 1
        for offset in (0, 1, 9, 40, total // 2, total - 1):
            with self.subTest(offset=offset):
                self.setUp()
                self.edit("One", A)
                self.edit("Two", B)
                with patch.dict(os.environ, {"HYDRALYSIS_TEST_MODE": "1", "HYDRALYSIS_TEST_FAULT": "commit.publish_torn:torn:%d" % offset}):
                    with self.assertRaises(test_commit.Died):
                        self.commit(cid=self.CID)
                raw = lineage.current_log(self.settings, self.lineage_id()).path.read_bytes()
                fragment = raw[raw.rfind(b"\n") + 1:] if not raw.endswith(b"\n") else b""
                self.assertEqual(len(fragment), offset)
                self.assertEqual(self.head()["gen"], 0)
                self.assertEqual(self.published(self.CID), [])
                self.assertTrue(self.settle({})["ok"])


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


class Jobs:
    """A job in its own process, stopped at a named point (`pause:<folder>`, test mode only) while this process does what happened
    meanwhile: the moments the Python tests reach by replacing `commits.Intent.write` or `commits._backup`."""

    def job(self, kind, view, options, point=None):
        job = "overlay-" + uuid.uuid4().hex[:12]
        path = overlayjobs.job_path(self.settings, job)
        path.parent.mkdir(parents=True)
        write_json(path, {"id": job, "kind": kind, "target": "owned", "view": view, "address": "", "options": options, "state": "queued",
                          "created_at": time.time()})
        write_json(path.parent / "settings.json", self.settings)
        env = dict(os.environ)
        self.gate = path.parent / "gate"
        self.gate.mkdir()
        if point:
            env.update(HYDRALYSIS_TEST_MODE="1", HYDRALYSIS_TEST_FAULT="%s:pause:%s" % (point, self.gate))
        worker = "publish-job" if kind == "publish" else "overlay-job"
        process = subprocess.Popen([str(BINARY), worker, str(path)], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.kill)
        return process, path

    def commit_job(self, point, view="", **options):
        body = {**test_commit.CONFIRMED, "expect_revision": self.store(view)["revision"], **options}
        return self.job("commit", view, body, point)

    def reached(self):
        deadline = time.monotonic() + 120
        while not (self.gate / "reached").exists():
            self.assertLess(time.monotonic(), deadline, "the job never reached its point")
            time.sleep(0.02)

    def go(self):
        (self.gate / "go").write_bytes(b"")

    def finished(self, process, path) -> dict:
        self.go()
        process.wait(300)
        return read_json(path)

    def refused(self, record, code):
        self.assertEqual(record["state"], "failed", record)
        self.assertEqual(str(record.get("error")).split(":")[0], code, record)


@needs_binary
class BusyNative(Jobs, Routed, test_commit.Busy):
    def test_two_simultaneous_commits_give_one_commit_busy(self):
        self.edit("One", A)
        process, path = self.commit_job("commit.after_prepare")
        self.reached()
        with self.assertRaises(test_commit.commits.CommitError) as raised:
            self.commit()
        self.assertEqual(raised.exception.code, "commit_busy")
        self.assertEqual(self.finished(process, path)["result"]["generation"], 1)
        self.assertEqual(len([row for row in lineage.history(self.settings, self.lineage_id()) if row["reason"] == "commit"]), 1)


@needs_binary
class AbortNative(Jobs, Routed, test_commit.Abort):
    def test_commit_abort_is_honoured_before_the_publish_and_too_late_after_it(self):
        self.edit("One", A)
        cid = "c-abcd0001"
        process, path = self.commit_job("commit.after_reserve", cid=cid)
        self.reached()
        self.assertTrue(test_commit.commits.request_abort(self.settings, self.target(), cid)["requested"])
        self.refused(self.finished(process, path), "aborted")
        self.assertEqual(test_commit.commits.last_steps(self.settings, self.lineage_id(), cid)["step"], "ABORTED")


@needs_binary
class SubsetsNative(Jobs, Routed, test_commit.Subsets):
    def test_edits_made_while_the_commit_runs_stay_pending_whatever_their_seq(self):
        self.edit("One", A)
        process, path = self.commit_job("commit.after_backup")
        self.reached()
        late = self.edit("Late", B)
        answer = self.finished(process, path)["result"]
        self.assertEqual(len(answer["ids"]), 1)
        self.assertEqual(self.pending_ids(), [late["overlay_id"]])
        self.assertEqual(self.store()["revision"], 3)
        self.assertEqual(self.name_of(B), "Late")


@needs_binary
class AfterPublishNative(Jobs, Routed, test_commit.AfterPublish):
    def intent_log(self, cid) -> Path:
        return lineage.lineage_dir(self.settings, self.lineage_id()) / "commits" / (cid + ".intent.log")

    def test_a_finalize_that_fails_after_the_publish_leaves_the_log_at_published_and_recovery_rolls_forward(self):
        self.skipTest("the same path as test_a_lock_failure_in_finalize_takes_the_same_path: no Python finalize to replace")

    def test_a_lock_failure_in_finalize_takes_the_same_path(self):
        self.edit("One", A)
        cid = "c-fa5e0002"
        process, path = self.commit_job("commit.after_publish", cid=cid)
        self.reached()
        with workcopy.view_lock(self.settings, self.target()):
            self.go()
            process.wait(300)
        self.refused(read_json(path), "finalize_pending")
        self.assertEqual(test_commit.commits.last_steps(self.settings, self.lineage_id(), cid)["step"], "PUBLISHED")
        self.assertEqual(self.commit(cid=cid)["generation"], 1)
        self.assertEqual(len(self.published(cid)), 1)
        self.assertEqual(self.pending_ids(), [])

    def test_a_revert_of_a_selected_record_during_a_commit_is_refused_and_the_commit_finalizes(self):
        self.edit("One", A)
        selected_ids = self.ids()
        cid = "c-fa5e0003"
        process, path = self.commit_job("commit.after_seal", cid=cid)
        self.reached()
        with self.assertRaises(RuntimeError) as raised:
            workcopy.revert(self.settings, self.target(), selected_ids, expect=self.store()["revision"])
        seen = json.loads(str(raised.exception))
        answer = self.finished(process, path)["result"]
        self.assertEqual(seen["error"], "commit_in_flight")
        self.assertEqual(seen["ids"], selected_ids)
        self.assertEqual(answer["generation"], 1)
        self.assertEqual([entry["cid"] for entry in self.store()["commits"]], [cid])
        self.assertEqual(self.name_of(A), "One")
        self.oracle({})

    def intent_cannot_be_written(self, process, path, cid):
        """The disk refuses the FINALIZED line: the state a crash right after the store write leaves."""
        self.reached()
        log = self.intent_log(cid)
        log.chmod(stat.S_IREAD)
        self.addCleanup(log.chmod, stat.S_IWRITE | stat.S_IREAD)
        self.refused(self.finished(process, path), "finalize_pending")
        log.chmod(stat.S_IWRITE | stat.S_IREAD)

    def test_a_store_write_without_its_finalized_line_is_closed_and_the_skipped_record_can_be_reverted(self):
        self.edit("One", A)
        self.edit("Two", B)
        one, _ = self.ids()
        self.daemon.projects[self.daemon._norm(self.gpr)]["programs"]["/owned.exe"]["saved"]["names"][A] = "OutOfBand"
        cid = "c-fa5e0007"
        process, path = self.commit_job("commit.after_publish", cid=cid, on_drift="skip")
        self.intent_cannot_be_written(process, path, cid)
        lid = self.lineage_id()
        self.assertEqual(test_commit.commits.last_steps(self.settings, lid, cid)["step"], "PUBLISHED")
        self.assertEqual(self.name_of(B), "Two")
        self.assertEqual(test_commit.commits.last_steps(self.settings, lid, cid)["step"], "FINALIZED")
        revert = workcopy.revert(self.settings, self.target(), [one], expect=self.store()["revision"])
        self.assertEqual(revert["reverted"], 1)

    def test_recovery_closes_a_commit_whose_store_write_has_no_finalized_line(self):
        self.edit("One", A)
        cid = "c-fa5e0008"
        process, path = self.commit_job("commit.after_publish", cid=cid)
        self.intent_cannot_be_written(process, path, cid)
        lid = self.lineage_id()
        self.assertEqual(test_commit.commits.last_steps(self.settings, lid, cid)["step"], "PUBLISHED")
        self.assertEqual(self.name_of(A), "One")
        self.assertEqual(test_commit.commits.last_steps(self.settings, lid, cid)["step"], "FINALIZED")

    def test_an_abort_requested_just_before_the_publish_is_honoured_and_the_request_is_consumed(self):
        self.edit("One", A)
        cid = "c-fa5e0006"
        process, path = self.commit_job("commit.after_seal", cid=cid)
        self.reached()
        test_commit.commits.request_abort(self.settings, self.target(), cid)
        self.refused(self.finished(process, path), "aborted")
        self.assertEqual(self.head()["gen"], 0)
        flag = lineage.lineage_dir(self.settings, self.lineage_id()) / "commits" / (cid + ".abort")
        self.assertFalse(flag.exists())
        self.assertEqual(self.commit(cid=cid)["generation"], 2)


@needs_binary
class SealingNative(Jobs, Routed, test_commit.Sealing):
    def test_candidate_writable_until_seal(self):
        self.edit("One", A)
        process, path = self.commit_job("commit.after_manifest")
        self.reached()
        forks = [fields["path"] for _, command, fields in self.daemon.calls if command == "fork_project"]
        candidate = next(folder for folder in map(Path, forks) if "gen" in folder.parts)
        self.assertEqual(json.loads(next(candidate.glob("*.fork.json")).read_text(encoding="utf-8"))["state"], "candidate")
        self.assertEqual(self.finished(process, path)["state"], "done")
        top = self.head()
        engine = fakehydra.FakeEngine(self.settings, role="writer")
        project = engine.call("open_project", path=top["gpr"])
        for attempt in (lambda: engine.call("open_program", path="/owned.exe", project=project["id"], writable=True),
                        lambda: engine.call("save", program=project["id"] + ":/owned.exe")):
            with self.assertRaises(hydra.EngineError) as raised:
                attempt()
            self.assertEqual(raised.exception.code, "sealed")


class Tampered(Routed):
    """What the verification reads, wrong on the wire: a check that cannot fail proves nothing."""

    def lie_in_the_candidate(self, addresses=None):
        """A candidate that does not hold what was written to it, from the moment it is saved."""
        def before(fields):
            project, path = fields["program"].split(":", 1)
            found = self.daemon.project_by_id(project)
            if "gen" not in Path(found["gpr"]).parts:
                return
            names = found["programs"][path]["live"]["names"]
            for address_ in addresses or list(names):
                names[address_] = "Lie"
        self.wire.before["save"] = before

    def clone_says(self, command, change):
        """A rewrite of what the read-only open of the verification clone answers."""
        def rewrite(fields, reply):
            found = self.daemon.project_by_id(fields["project"]) if command == "open_program" else None
            if found and "publish-verify" in str(found["gpr"]).replace("\\", "/"):
                return change(fields, reply)
            return reply
        self.wire.rewrites[command] = rewrite

    def tell_the_truth(self):
        self.wire.before.clear()
        self.wire.rewrites.clear()


class VerificationCanFailNative(Tampered, test_views.VerificationCanFail):
    def test_an_applied_effect_that_the_candidate_does_not_hold_fails_verification(self):
        self.edit("Mine", A, view="one")
        self.lie_in_the_candidate()
        sealed, led = self.drain_one()
        self.assertEqual((led["failure"]["error"], led["failure"]["counted"]), ("candidate_failed", True))
        self.assertIn("applied effect(s) are not what the candidate holds", led["failure"]["message"])
        self.assertEqual(led["failure"]["mismatches"][0]["found"], "Lie")
        self.assertEqual(self.head()["gen"], 0)
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def test_an_untouched_function_that_decompiles_differently_in_the_candidate_fails_verification(self):
        self.edit("Mine", B, view="one")
        seen = {}

        def rewrite(fields, reply):
            seen[fields["address"]] = seen.get(fields["address"], 0) + 1
            return {**reply, "c": reply["c"] + " tampered"} if fields["address"] == A and seen[A] == 2 else reply
        self.wire.rewrites["decompile"] = rewrite
        sealed, led = self.drain_one()
        self.assertEqual((led["failure"]["error"], led["failure"]["counted"]), ("candidate_failed", True))
        self.assertIn("untouched function %s decompiles differently" % A, led["failure"]["message"])
        self.assertEqual(self.head()["gen"], 0)
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def test_a_candidate_with_an_invalid_database_header_fails_verification(self):
        self.edit("Mine", A, view="one")

        def damage(fields):
            project, _ = fields["program"].split(":", 1)
            gpr = Path(self.daemon.project_by_id(project)["gpr"])
            if "gen" in gpr.parts:
                database = gpr.parent / (gpr.stem + ".rep") / "idata" / "00" / "~00000000.db"
                database.mkdir(parents=True, exist_ok=True)
                (database / "db.1.gbf").write_bytes(b"not a database")
        self.wire.before["save"] = damage
        sealed, led = self.drain_one()
        self.assert_candidate_refused(sealed, led, "without a valid header")
        self.assertEqual(led["failure"]["report"]["newest_invalid"][0]["file"], "db.1.gbf")
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def test_a_candidate_with_another_function_count_than_its_parent_fails_verification(self):
        self.edit("Mine", A, view="one")
        self.clone_says("open_program", lambda fields, reply: reply if fields.get("writable") else {**reply, "functions": 999})
        sealed, led = self.drain_one()
        self.assert_candidate_refused(sealed, led, "function count or analysed flag differs")
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def test_a_candidate_with_another_analysed_flag_than_its_parent_fails_verification(self):
        self.edit("Mine", A, view="one")
        self.clone_says("open_program", lambda fields, reply: reply if fields.get("writable") else {**reply, "analyzed": False})
        sealed, led = self.drain_one()
        self.assert_candidate_refused(sealed, led, "function count or analysed flag differs")
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def refuse_writable(self, code, message):
        def change(fields, reply):
            if fields.get("writable"):
                raise hydra.EngineError(code, message)
            return reply
        self.clone_says("open_program", change)

    def test_a_clone_that_does_not_open_writable_fails_verification(self):
        self.edit("Mine", A, view="one")
        self.refuse_writable("corrupt", "planted: the database does not open for writing")
        sealed, led = self.drain_one()
        self.assert_candidate_refused(sealed, led, "does not open writable")
        self.tell_the_truth()
        self.assertEqual(self.run_job(sealed, "one")["outcome"], "applied")

    def test_an_engine_that_is_away_during_the_writable_open_is_not_held_against_the_candidate(self):
        self.edit("Mine", A, view="one")
        self.refuse_writable("closed", "the connection ended")
        _, led = self.drain_one()
        self.assertEqual((led["failure"]["error"], led["failure"]["counted"]), ("engine_refused", False))
        self.assertEqual(self.head()["gen"], 0)

    def test_a_rebased_copy_that_does_not_hold_the_kept_values_changes_nothing(self):
        record = self.edit("FromTwo", B, view="two")["overlay_id"]
        self.edit("FromOne", A, view="one")
        self.publish("one")
        before = self.store("two")

        def lie():
            forks = [fields["path"] for _, command, fields in self.daemon.calls if command == "fork_project"]
            entry = self.daemon.projects[self.daemon._norm(next(Path(forks[-1]).glob("*.gpr")))]["programs"]["/owned.exe"]
            (entry["live"] or entry["saved"])["names"][B] = "Lie"

        def first():
            self.wire.hooks["script"] = lie

        def fork():
            self.wire.hooks["script"] = first
        self.wire.hooks["fork_project"] = fork
        with self.assertRaises(views.ViewError) as raised:
            self.rebase("two")
        self.assertEqual(raised.exception.code, "rebase_verify_failed")
        self.assertEqual(raised.exception.detail["mismatches"][0]["found"], "Lie")
        after = self.store("two")
        self.assertEqual((after["base"], after["revision"], after["edits"]), (before["base"], before["revision"], before["edits"]))
        self.assertEqual(self.pending_ids("two"), [record])
        self.assertEqual(self.rebase("two")["outcome"], "clean")


@needs_binary
class VerifyBeforeHeadNative(Jobs, Tampered, test_views.VerifyBeforeHead):
    def test_a_candidate_is_sealed_and_verified_before_the_log_line_is_appended(self):
        self.edit("One", A, view="one")
        sealed = self.seal("one")
        process, path = self.job("publish", "one", {"csid": sealed["csid"], "lineage": sealed["lineage"]}, "publish.before_append")
        self.reached()
        self.assertEqual(self.head()["gen"], 0)
        self.assertIn("decompile", {command for _, command in self.wire.commands}, "the verification ran")
        folder = next(path_ for path_ in (lineage.lineage_dir(self.settings, self.lineage_id()) / "gen").iterdir() if path_.is_dir())
        self.assertTrue((folder / lineage.SEAL_MARKER).is_file())
        self.assertTrue(lineage.verify_manifest(folder)["ok"])
        self.assertEqual(json.loads(next(folder.glob("*.fork.json")).read_text(encoding="utf-8")).get("state"), "complete")
        self.assertEqual(self.finished(process, path)["state"], "done")
        self.assertEqual(self.head()["gen"], 1)

    def lacks_the_name(self):
        self.wire.rewrites["decompile"] = lambda fields, reply: {**reply, "name": "FUN_other", "c": "void FUN_other(void) {}\n", "signature": "void FUN_other(void)"}

    def test_a_decompile_that_lacks_the_applied_name_fails_verification(self):
        self.edit("One", A, view="one")
        sealed = self.seal("one")
        self.lacks_the_name()
        led = views.drain(self.settings, self.lineage_id(), self.engine(), stop_after=sealed["csid"])
        self.assertEqual(led["failure"]["error"], "candidate_failed")
        self.assertIn("current name", led["failure"]["message"])
        self.assertEqual(self.head()["gen"], 0)

    def test_a_candidate_that_fails_verification_is_never_head_and_the_records_stay_pending(self):
        record = self.edit("One", A, view="one")["overlay_id"]
        sealed = self.seal("one")
        before = self.tree_snapshot()
        self.lacks_the_name()
        for _ in range(3):
            led = views.drain(self.settings, self.lineage_id(), self.engine(), stop_after=sealed["csid"])
            self.assertEqual(led["failure"]["error"], "candidate_failed")
            self.assertEqual(self.head()["gen"], 0)
        self.tell_the_truth()
        result = self.done(sealed["csid"])
        self.assertEqual((result["outcome"], result["attempts"]), ("candidate_failed", 3))
        self.assertEqual(self.head()["gen"], 0)
        self.assertEqual(self.pending_ids("one"), [record])
        self.assertEqual(self.tree_snapshot(), before)
        again = self.publish("one")
        self.assertEqual(again["generation"], 1)
        self.assertEqual([row["gen"] for row in self.rows()], [0, 1])


class BatchNative(Tampered, test_views.Batch):
    def test_a_batch_the_engine_refuses_is_decided_one_changeset_at_a_time_and_only_the_culprit_fails(self):
        self.settings["publish_batch_max"] = 2
        self.edit("Good", A, view="one")
        bad = self.edit("Bad", B, view="two")["overlay_id"]
        sealed = [self.seal("one"), self.seal("two")]
        seen = []

        def before(fields):
            project, path = fields["program"].split(":", 1)
            found = self.daemon.project_by_id(project)
            if "gen" in Path(found["gpr"]).parts:
                names = found["programs"][path]["live"]["names"]
                seen.append(sorted(value for value in names.values() if value in ("Good", "Bad")))
                if "Bad" in names.values():
                    names[B] = "Lie"
        self.wire.before["save"] = before
        led = views.drain(self.settings, self.lineage_id(), self.engine())
        self.assertEqual(seen, [["Bad", "Good"], ["Good"], ["Bad", "Good"]])  # the batch, then one at a time: the second on the first's generation
        self.assertEqual(led["built"], [1])
        self.assertEqual(led["failure"]["error"], "candidate_failed")
        self.assertEqual(self.done(sealed[0]["csid"])["outcome"], "applied")
        self.tell_the_truth()
        self.assertEqual(self.name_of(A), "Good")
        failed = json.loads(views.failure_path(self.settings, self.lineage_id(), sealed[1]["csid"]).read_text(encoding="utf-8"))
        self.assertEqual(failed["attempts"], 1)
        self.assertEqual(self.pending_ids("two"), [bad])
        self.assertEqual(self.pending_ids("one"), [])


class ReferenceSnapshotNative(Tampered, test_commit.ReferenceSnapshot):
    def test_a_decompile_that_differs_from_the_reference_aborts_the_commit(self):
        self.edit("Alpha", A)
        calls = {"n": 0}

        def rewrite(fields, reply):
            calls["n"] += 1
            return {**reply, "c": reply["c"].replace("Alpha", "Different")} if calls["n"] > 1 else reply
        self.wire.rewrites["decompile"] = rewrite
        with self.assertRaises(test_commit.commits.CommitError) as raised:
            self.commit()
        self.assertEqual(raised.exception.code, "verify_failed")
        self.assertEqual(lineage.history(self.settings, self.lineage_id())[-1]["reason"], "register")
        self.oracle({})

    def test_the_reference_is_the_working_copy_at_the_snapshot_not_the_live_one(self):
        self.edit("Alpha", A)
        self.commit()
        asked = [fields for _, command, fields in self.daemon.calls if command == "decompile"]
        self.assertTrue(asked, "the reference is read through the engine's decompile")
        self.assertEqual(self.name_of(A), "Alpha")


def trace_rows(folder: Path) -> list[tuple[str, str]]:
    """(kind, file name) of a process's IO trace, in the order the events ended (`hy_core::iotrace`)."""
    rows = []
    for path in folder.glob("*.tsv"):
        for line in path.read_text(encoding="utf-8").splitlines():
            ended_kind_name = line.split("\t")
            rows.append((int(ended_kind_name[0]) + int(ended_kind_name[1]), ended_kind_name[2], ended_kind_name[3].replace("\\", "/")))
    return [(kind, name) for _, kind, name in sorted(rows)]


class LockQueueFullNative(Routed, test_views.ViewWorld, unittest.TestCase):
    """`busy` with `reason:"lock_queue_full"` is answered before the request runs: the host sends it again, bounded, and the
    edit lands. Any other `busy` still reaches the caller as it came."""

    def queue_full_once(self, command, reason="lock_queue_full"):
        def full():
            raise hydra.EngineError("busy", "too many requests already wait; retry", {"reason": reason}, retry_after_ms=250)
        self.wire.hooks[command] = full

    def sent(self, command):
        return sum(1 for _, seen in self.wire.commands if seen == command)

    def first_engine_command(self):
        self.edit("Probe", A, view="one")
        return next(seen for _, seen in self.wire.commands if seen not in ("hello", "ping", "cancel"))

    def test_an_edit_whose_lock_queue_is_full_is_sent_again_and_lands(self):
        command = self.first_engine_command()
        self.wire.commands.clear()
        self.queue_full_once(command)
        result = self.edit("Mine", A, view="two")
        self.assertNotIn("busy", json.dumps(result), result)
        self.assertGreaterEqual(self.sent(command), 2, self.wire.commands)

    def test_another_busy_is_not_sent_again(self):
        command = self.first_engine_command()
        self.wire.commands.clear()
        self.queue_full_once(command, reason="lock_wait")
        try:
            result = self.edit("Mine", A, view="two")
        except RuntimeError as error:
            result = str(error)
        self.assertIn("busy", json.dumps(result), result)
        self.assertEqual(self.sent(command), 1, self.wire.commands)


class PublishRecoveryNative(Routed, test_views.PublishRecovery):
    def test_start_job_does_not_hold_the_registry_lock_across_dispatch(self):
        """Stronger than the Python twin: a publish job takes `.start.lock` at no point. Another client holding it past the bound of
        any wait costs a publisher nothing: this used to be `busy` after 5 s with the changeset already sealed."""
        from hydralysis import locks
        started = time.monotonic()
        with locks.locked(workcopy.root_path(self.settings) / "overlay-jobs" / ".start.lock", what="the test"):
            job = views.start_job(self.settings, "owned", {"csid": "c-0123456789abcdef", "lineage": "L-01234567"}, view="one")
        self.assertLess(time.monotonic() - started, 4, "a publish job waited for `.start.lock`")
        self.assertEqual((job["kind"], job["view"]), ("publish", "one"))
        self.assertIn(job["state"], ("queued", "running", "failed"))
        self.assertTrue(job["owner_token"])

    def test_a_power_cut_that_loses_the_result_and_the_job_state_loses_nothing(self):
        """`done/` and a job record take one flush, so a power cut can lose their latest version. The `CURRENT.log` line is forced: the next
        leader rebuilds the result from the manifest, one generation stays one, and the job's record only said how far it had come."""
        self.edit("Mine", A, view="one")
        sealed = self.seal("one")
        job = views.start_job(self.settings, "owned", {"csid": sealed["csid"], "lineage": sealed["lineage"]}, view="one")
        path = overlayjobs.job_path(self.settings, job["id"])
        first = path.read_bytes()
        deadline = time.monotonic() + 60
        while read_json(path).get("state") not in ("done", "failed") and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(read_json(path)["state"], "done", read_json(path))
        decided = self.done(sealed["csid"])
        result = views.done_path(self.settings, self.lineage_id(), sealed["csid"])
        result.unlink()
        durable.backup_path(result).unlink(missing_ok=True)
        path.write_bytes(first)
        durable.backup_path(path).unlink(missing_ok=True)
        self.assertEqual(views.outstanding(self.settings, self.lineage_id()), [sealed["csid"]])
        led = views.drain(self.settings, self.lineage_id(), self.engine())
        self.assertEqual(led["built"], [], "the changeset was built a second time")
        again = self.done(sealed["csid"])
        self.assertEqual((again["generation"], again["outcome"], again["resolved_from"]), (decided["generation"], decided["outcome"], "manifest"))
        self.assertEqual(views.outstanding(self.settings, self.lineage_id()), [])
        self.assertEqual(self.head()["gen"], decided["generation"])

    def test_a_native_job_is_the_record_the_python_start_makes(self):
        """The same fields and settings as `views.start_job` writes, and the process that started the job can cancel it."""
        from hydralysis import jobowner
        options = {"csid": "c-0123456789abcdef", "lineage": "L-01234567"}
        native = views.start_job(self.settings, "owned", options, view="shared")
        with patch.object(views, "_start_job_native", lambda *_: None), patch.object(views, "_native_worker", lambda *_a, **_k: True):
            python = views.start_job(self.settings, "owned", options, view="shared")
        native_path = overlayjobs.job_path(self.settings, native["id"])
        python_path = overlayjobs.job_path(self.settings, python["id"])
        written = {name: read_json(name) for name in (native_path, python_path)}
        volatile = {"id", "created_at", "updated_at", "state", "worker_pid", "worker_started_ms", "started_at", "finished_at", "error", "publish_pending", "result", "error_payload"}
        kept = [{key: value for key, value in written[name].items() if key not in volatile} for name in (native_path, python_path)]
        for row in kept:
            row["owner"] = {**row["owner"], "token_sha256": "<hash>"}
        self.assertEqual(kept[0], kept[1])
        self.assertEqual(read_json(native_path.parent / "settings.json"), read_json(python_path.parent / "settings.json"))
        self.assertEqual(jobowner._TOKENS[native["id"]], native["owner_token"])
        jobowner.check(written[native_path])

    def test_publishers_on_a_slow_disk_start_their_jobs_without_a_busy(self):
        """The cause itself, on any disk: each flush takes 0.6 s (the worst seen on E: with eight writers was 0.3 s). Eight publishers
        hold nothing shared, so none waits for another's flushes: the slowest is near what one takes alone."""
        with patch.dict(os.environ, HYDRALYSIS_TEST_MODE="1", HYDRALYSIS_TEST_FLUSH_MS="600"):
            alone = time.monotonic()
            views.start_job(self.settings, "owned", {"csid": "c-0000000000000000", "lineage": "L-01234567"}, view="alone")
            alone = time.monotonic() - alone
            rows = {}

            def publisher(index):
                started = time.monotonic()
                try:
                    rows[index] = (views.start_job(self.settings, "owned", {"csid": "c-%016x" % (index + 1), "lineage": "L-01234567"}, view="v%d" % index)["kind"], time.monotonic() - started)
                except Exception as error:  # noqa: BLE001
                    rows[index] = (repr(error), time.monotonic() - started)
            threads = [threading.Thread(target=publisher, args=(index,)) for index in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(120)
        self.assertEqual({row[0] for row in rows.values()}, {"publish"}, rows)
        self.assertLess(max(row[1] for row in rows.values()), alone * 2 + 1, (alone, rows))


@needs_binary
class StormNative(Jobs, Routed, test_views.Storm):
    def test_24_publishers_on_a_slow_disk_never_get_a_busy(self):
        """Through the path an agent's publish takes (seal, start the worker), every flush 150 ms slower. Twice what `.start.lock` allowed
        before: 24 starts at two flushes each would have queued 7 s behind the 5 s bound. Each job ends done with its changeset decided."""
        plan = [("s%02d" % index, test_views.address(index), "Slow%02d" % index) for index in range(self.PUBLISHERS)]
        for view, where, name in plan:
            self.edit(name, where, view=view)
        del self.settings["publish_batch_max"]
        rows, errors = {}, []

        def publisher(view):
            try:
                sealed = self.seal(view)
                rows[view] = (sealed["csid"], views.start_job(self.settings, "owned", {"csid": sealed["csid"], "lineage": sealed["lineage"]}, view=view))
            except BaseException as error:  # noqa: BLE001
                errors.append((view, repr(error)))
        with patch.dict(os.environ, HYDRALYSIS_TEST_MODE="1", HYDRALYSIS_TEST_FLUSH_MS="150"):
            threads = [threading.Thread(target=publisher, args=(view,)) for view, _, _ in plan]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(300)
            self.assertEqual(errors, [])
            deadline = time.monotonic() + 300
            paths = {view: overlayjobs.job_path(self.settings, job["id"]) for view, (_, job) in rows.items()}
            while time.monotonic() < deadline and any(read_json(path).get("state") not in ("done", "failed") for path in paths.values()):
                time.sleep(0.1)
        self.assertEqual({read_json(path).get("state") for path in paths.values()}, {"done"}, {view: read_json(path).get("error") for view, path in paths.items()})
        self.assertEqual(views.outstanding(self.settings, self.lineage_id()), [])
        order = [item["csid"] for row in lineage.history(self.settings, self.lineage_id()) for item in row.get("changesets") or []]
        self.assertEqual(sorted(order), sorted(csid for csid, _ in rows.values()), "each changeset is in exactly one generation")

    def test_a_reader_and_an_unrelated_view_never_wait_for_the_leader(self):
        """K13: the leader is a process stopped inside its build."""
        self.edit("Publish", A, view="writer")
        self.edit("Other", B, view="other")
        sealed = self.seal("writer")
        process, path = self.job("publish", "writer", {"csid": sealed["csid"], "lineage": sealed["lineage"]}, "publish.after_backup")
        self.reached()
        started = time.monotonic()
        probes = {"master": self.name_of(A), "other": self.name_of(B, view="other"), "edit": self.edit("Edited", test_commit.C, view="other")["revision"]}
        self.edit("Late", "0x140009000", view="late")
        probes["seal"] = self.seal("late")["position"]
        probes["status"] = json.loads(self.runner.query("owned", "status", options={"show": "queue"}))["queue"]["leader"]
        self.assertLess(time.monotonic() - started, 30, "a reader or a view waited for the leader")
        self.assertEqual(probes["master"], "FUN_" + A.removeprefix("0x"))
        self.assertEqual((probes["other"], probes["edit"], probes["seal"], probes["status"]), ("Other", 2, 2, True))
        self.assertEqual(self.finished(process, path)["state"], "done")
        self.assertEqual(self.head()["gen"], 1)


# The Python classes these derive from must not run a second time under this module's name.
def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name, value in sorted(globals().items()):
        if isinstance(value, type) and issubclass(value, unittest.TestCase) and value.__module__ == __name__:
            suite.addTests(loader.loadTestsFromTestCase(value))
    return suite


if __name__ == "__main__":
    unittest.main()
