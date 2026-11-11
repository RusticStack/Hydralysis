"""`backend action=stop` through `hydralysis.exe` when the engine refuses because other clients are connected.

A refused stop must say so: the daemon is still running, who keeps it, and the stop record that keeps background jobs from
starting the daemon again is taken back (nothing was stopped). A client that is only leaving (its process has just ended, the
engine has not read the end of its connection yet) does not make the stop fail: the refusal is asked again for a short while.
The engine is the fake daemon behind a real socket (`fakewire`), whose `shutdown` answers as the test says.
"""

from __future__ import annotations

import json
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import fakehydra
import fakewire
from fakehydra import EngineError
from support import workdir
from test_mcp_native import Host, needs_binary

OTHER = {"id": 7, "name": "hydralysis:4242", "harness": "agent-7", "connectedMs": 1500, "launcher": False, "running": []}


@needs_binary
class RefusedStop(unittest.TestCase):
    def setUp(self):
        self.temp = workdir("stop")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fakehydra.reset()
        self.install = fakewire.fake_install(self.root / "install")
        self.settings = {"root": str(self.root / "data"), "hydra_dir": str(self.install), **fakewire.fake_runtime(self.root / "runtime")}
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), self.install)
        self.addCleanup(self.wire.close)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        self.marker = Path(self.settings["root"]) / "hydra" / "state" / "rusticre.stopped"
        self.shutdowns = 0
        # the fake engine has no `shutdown` of its own: it answers, and `refuse` decides what the wire says instead
        patcher = mock.patch.object(fakehydra.FakeEngine, "_shutdown", lambda engine, **_: {"stopping": True}, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.wire.rewrites["status"] = lambda fields, reply: {**reply, "clients": [OTHER, {"id": 8, "name": "cli", "launcher": True}]}

    def stop(self, **arguments) -> tuple[dict, float]:
        with Host({"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config)}) as host:
            started = time.monotonic()
            reply = host.call("backend", {"action": "stop", **arguments})
            return reply, time.monotonic() - started

    def refuse(self, times: int):
        """`shutdown` refused TIMES times for one other client, then accepted: the daemon goes (its lock is released)."""
        def rewrite(fields, reply):
            self.shutdowns += 1
            if self.shutdowns <= times:
                raise EngineError("conflict", '1 other client(s) are connected; pass "force":true to stop anyway', {"clients": 1})
            threading.Timer(0.2, self.wire.close).start()
            return {"stopping": True}
        self.wire.rewrites["shutdown"] = rewrite

    def test_a_client_that_stays_is_reported_and_the_daemon_still_runs(self):
        self.refuse(10_000)
        reply, took = self.stop()
        text = reply["content"][0]["text"]
        self.assertTrue(reply.get("isError"), reply)
        self.assertIn("EngineError: conflict: the daemon was not stopped and is still running: 1 other client(s) are connected", text)
        self.assertIn("hydralysis:4242", text)            # who keeps it
        self.assertNotIn('"launcher": true', text)         # the launcher's own connection is not one of them
        self.assertGreaterEqual(took, 9.5, "a refusal is asked again for the grace before it is reported")
        self.assertGreater(self.shutdowns, 5)
        self.assertFalse(self.marker.exists(), "nothing was stopped: the stop record is taken back")
        self.assertFalse(self.wire.closing, "the daemon still runs")

    def test_an_earlier_stop_record_is_put_back(self):
        self.marker.parent.mkdir(parents=True, exist_ok=True)
        self.marker.write_text('{"at_ms": 1, "pid": 1}', encoding="utf-8")
        self.refuse(10_000)
        reply, _ = self.stop()
        self.assertTrue(reply.get("isError"), reply)
        self.assertEqual('{"at_ms": 1, "pid": 1}', self.marker.read_text(encoding="utf-8"))

    def test_a_client_that_is_leaving_does_not_fail_the_stop(self):
        self.refuse(3)
        reply, took = self.stop()
        self.assertFalse(reply.get("isError"), reply)
        self.assertIn('"stopped": true', reply["content"][0]["text"])
        self.assertEqual(4, self.shutdowns)
        self.assertLess(took, 9.0)
        self.assertTrue(self.marker.exists(), "a stop that stopped the daemon is recorded")

    def test_force_is_not_asked_again(self):
        self.refuse(10_000)
        reply, took = self.stop(force=True)
        self.assertTrue(reply.get("isError"), reply)
        self.assertEqual(1, self.shutdowns)
        self.assertLess(took, 5.0)


if __name__ == "__main__":
    unittest.main()
