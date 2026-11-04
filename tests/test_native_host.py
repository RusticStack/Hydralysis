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
import subprocess
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import fakehydra
import fakewire
import test_commit
import test_views
from hydralysis import _mode, lineage, overlayjobs, viewnative
from hydralysis.backends import read_json, write_json
from test_commit import A
from test_mcp_native import BINARY, needs_binary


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


# The Python classes these derive from must not run a second time under this module's name.
def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name, value in sorted(globals().items()):
        if isinstance(value, type) and issubclass(value, unittest.TestCase) and value.__module__ == __name__:
            suite.addTests(loader.loadTestsFromTestCase(value))
    return suite


if __name__ == "__main__":
    unittest.main()
