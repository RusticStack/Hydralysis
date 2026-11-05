"""Python's RuntimeRunner drives a session whose worker is the native recorder (rust/crates/hy-recorder): the mailbox files and the
IPC wire are one format, and the segment the native worker writes reads back in Python.

Needs a built worker (`cargo build -p hy-recorder --bin hy-recorder-worker`, or HY_RECORDER_WORKER naming it), the agent library and
MSVC for the fixture."""
from __future__ import annotations

import hashlib
import os
import sys
import time
import unittest
import uuid
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
sys.path.insert(0, str(ROOT / "tests"))

import trace_fixtures as tf
from support import workdir

from hydralysis import proc, runtime, trace_capture as tc

WORKER = Path(os.environ.get("HY_RECORDER_WORKER") or ROOT / "target" / "debug" / "hy-recorder-worker.exe")
AGENT = ROOT / "src" / "hydralysis" / "bin" / "hy_agent_dll.dll"


@unittest.skipUnless(os.name == "nt" and WORKER.is_file() and AGENT.is_file() and tf.msvc_available(),
                     "needs Windows, the native worker, the agent library and MSVC")
class NativeWorkerSession(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = workdir("recorder-interop")
        cls.fx = tf.build_group("frameloop", Path(cls.temp.name) / "fx", ("x64",))["x64"]["dir"]
        cls.exe = cls.fx / "frameloop.exe"
        cls.digest = hashlib.sha256(cls.exe.read_bytes()).hexdigest()
        cls.settings = {"root": str(Path(cls.temp.name) / "data")}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.runner = runtime.RuntimeRunner(self.settings)
        self.running = []

    def tearDown(self):
        for ready in self.running:
            target = ready.get("target") or {}
            if proc.identity(ready.get("pid"), ready.get("started_ms")):
                proc.stop(ready)
            if target.get("pid") and proc.identity(target["pid"], ready.get("target_created_ms")):
                proc.run(["taskkill.exe", "/PID", str(target["pid"]), "/T", "/F"], capture_output=True, text=True, timeout=30)

    def start_worker(self, *, sha256=None, argv=("--frames=10000000", "--sleep-ms=1")):
        """What RuntimeRunner._start does, with the native worker in place of `python -m hydralysis.runtime_worker`."""
        session = uuid.uuid4().hex
        token = uuid.uuid4().hex
        directory = self.runner.root / session
        directory.mkdir()
        runtime._write(directory / "owner.json", {"client": "test", "harness": "test", "exe": str(self.exe),
                                                  "token_sha256": hashlib.sha256(token.encode()).hexdigest(), "since": "now"})
        runtime._write(directory / "start.json", {"action": "spawn", "exe": str(self.exe), "sha256": sha256 or self.digest, "argv": list(argv),
                                                  "cwd": None, "env": {"HYDRA_FX_LINGER_MS": "600"}, "pid": 0, "session": session, "idle_s": 120})
        with (directory / "worker.log").open("wb") as output:
            process = proc.popen([str(WORKER), "--runtime-worker", str(directory)], env={**os.environ, "HYDRALYSIS_AGENT_DLL": str(AGENT)},
                                 stdout=output, stderr=output)
        self.addCleanup(process.wait, 90)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ready = runtime._json(directory / "ready.json")
            if ready:
                self.running.append(ready)
                return session, token, ready, process
            self.assertIsNone(process.poll(), (directory / "worker.log").read_bytes()[-2000:])
            time.sleep(0.05)
        self.fail("the native worker published no ready.json")

    def test_status_and_detach_through_the_python_runner(self):
        session, token, ready, process = self.start_worker()
        self.assertTrue(ready["ok"], ready)
        self.assertIs(ready["concurrent_status"], True)
        self.assertEqual(ready["pid"], process.pid)                             # the worker, not the target
        status = self.runner.call("status", {"session": session})
        self.assertIs(status["worker_alive"], True)
        self.assertEqual(status["state"], "spawn_paused")
        self.assertEqual(status["pid"], ready["target"]["pid"])
        self.assertEqual(status["session"], session)
        for key in ("target_created_ms", "spawn_paused", "detached", "scripts", "paused_hooks", "last_sequence", "dropped_events", "log",
                    "messages_seen", "events", "truncated", "next_after"):
            self.assertIn(key, status)
        modules = self.runner.call("modules", {"session": session, "limit": 200})
        self.assertIn("frameloop.exe", [row["name"] for row in modules["modules"]])
        with self.assertRaisesRegex(PermissionError, "is owned by test"):
            self.runner.call("detach", {"session": session})
        with self.assertRaisesRegex(RuntimeError, "module must match exactly one loaded path/name"):      # the worker serves probes now
            self.runner.call("observe", {"session": session, "owner": token, "module": "x"})
        with self.assertRaisesRegex(ValueError, "status limit must be 1..200"):
            self.runner.call("status", {"session": session, "limit": 0})
        reply = self.runner.call("detach", {"session": session, "owner": token})
        self.assertEqual(reply["state"], "detached")
        self.assertEqual(reply["target_state"], "unknown")
        self.assertIs(reply["spawn_resumed"], True)
        self.assertEqual(process.wait(timeout=30), 0)
        after = self.runner.call("status", {"session": session})
        self.assertIs(after["worker_alive"], False)
        self.assertEqual(after["state"]["state"], "detached")
        with self.assertRaisesRegex(RuntimeError, "has ended \\(detached\\); the target was detached cleanly"):
            self.runner.call("modules", {"session": session})

    def test_a_capture_recorded_natively_verifies_in_python(self):
        import trace_live
        session, token, ready, process = self.start_worker(argv=("--frames=60",))
        self.assertTrue(ready["ok"], ready)
        specs, _ = trace_live.specs_for(self.fx, ["frameloop.exe"], ["frame-begin", "frame-end", "stage-begin"])
        started = self.runner.call("capture", {"session": session, "owner": token, "op": "start", "name": "live", "timeout_s": 60,
                                               "trace": {"session": "live", "hooks": [s["hook"] for s in specs], "probes": specs}})
        self.assertIs(started["trace"]["started"], True)
        self.assertEqual(started["trace"]["refusals"], [])
        self.runner.call("resume", {"session": session, "owner": token})
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and not self.runner.call("status", {"session": session})["detached"]:
            time.sleep(0.05)
        stopped = self.runner.call("capture", {"session": session, "owner": token, "op": "stop", "timeout_s": 60})
        health = stopped["trace"]["health"]
        self.assertEqual(health["verify"]["outcome"], "clean", stopped["trace"])
        self.assertEqual(health["producer"]["dropped"], 0)
        segment = Path(started["trace"]["segment"])
        self.assertEqual(tc.verify_segment(segment, started["trace"]["segment_id"])["outcome"], "clean")
        kinds = Counter(event["kind"] for event in tc.read_events(segment, started["trace"]["segment_id"]))
        self.assertEqual((kinds["app.frame"], kinds["app.stage"]), (120, 180))
        # The capture's files read the same with or without the worker.
        verified = self.runner.call("capture", {"session": session, "op": "verify", "capture": stopped["capture"]})
        self.assertIs(verified["ok"], True, verified)
        self.runner.call("detach", {"session": session, "owner": token})
        self.assertEqual(process.wait(timeout=30), 0)

    def test_a_startup_refusal_is_a_sealed_ready_record(self):
        session, _token, ready, process = self.start_worker(sha256="0" * 64)
        self.assertIs(ready["ok"], False)
        self.assertEqual(ready["error"], "target build changed before runtime startup")
        self.assertEqual(ready["pid"], process.pid)
        self.assertEqual(process.wait(timeout=30), 1)
        self.assertIs(self.runner.call("status", {"session": session})["worker_alive"], False)


if __name__ == "__main__":
    unittest.main()
