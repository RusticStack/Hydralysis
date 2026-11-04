"""The engine paths of views, commits and working copies on the Rust path: the native worker and the native `Host`, over a real socket.

`fakewire` puts the fake daemon behind the wire `hydra-client` speaks, so what runs here is the code a real daemon gets: leader
election, kills, crash recovery and the durable commit point of a publish, in a process that has no Python in it.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import unittest
import uuid
from pathlib import Path

import fakewire
from hydralysis import lineage, overlayjobs
from hydralysis.backends import read_json, write_json
from test_mcp_native import BINARY, needs_binary
from test_views import ENV_FAULT, Processes as PythonProcesses


class Wired:
    """Mix in after a `World`: the world's fake daemon also answers on a socket, under this root's own endpoint file."""

    def setUp(self):
        super().setUp()
        install = fakewire.fake_install(self.root / "install")
        self.settings["hydra_dir"] = str(install)
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), install)
        self.addCleanup(self.wire.close)


@needs_binary
class Processes(Wired, PythonProcesses):
    """`test_views.Processes` with `hydralysis-mcp publish-job` in place of the Python worker: the storm, the leader kills and each
    exit point. A killed worker is the process itself: the host has no launcher."""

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
        for name in ENV_FAULT:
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
        """Every client on the wire is the native worker: its label names its pid, and the worker has no child."""
        from test_commit import A
        self.edit("Mine", A, view="one")
        sealed = self.seal("one")
        process = self.spawn(sealed, "one")
        code, out, err = self.finish(process)
        self.assertEqual(code, 0, (out, err[-1500:]))
        self.assertEqual(json.loads(out)["result"]["outcome"], "applied")
        self.assertEqual({client for client, _ in self.wire.commands}, {"rusticre:%d" % process.pid})
        self.assertTrue(lineage.verify_head(self.settings, self.lineage_id())["ok"])


del PythonProcesses


if __name__ == "__main__":
    unittest.main()
