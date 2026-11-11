"""The frame-stall watchdog and its outside stack capture, through `hydralysis.exe` against the deadlock fixture (Windows x64).

Replaces `test_trace_stall.py` (b8dd152), which ran the Python `trace_watchdog` against the same fixture. Here the executable's
`runtime` tool spawns the fixture paused, arms a probe on its frame function (`fx_main_frame`) with the worker's watchdog on that hook,
resumes it, and reads the stall file the worker writes. No engine is involved: this is the recorder's own trace path, as
`hy-recorder/tests/frameloop.rs` drives it, here through the shipped executable.

What the Python test checked and is not here: a progress source that always moves and one that never started are `hy-trace`
`stall::tests` (they inject the progress closure, which the executable has no surface for); the VEH freeze stack capture from outside
without a stall (`veh_freeze`) has no `runtime` action of its own.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "fixtures"))

import trace_fixtures as tf  # noqa: E402
from support import workdir  # noqa: E402
from test_mcp_runtime import AGENT_DLL, EXE, Server, kill_pid  # noqa: E402

READY = sys.platform == "win32" and EXE is not None and AGENT_DLL.is_file()
WHY = "needs hydralysis.exe and the native agent: cargo xtask dev"
if not READY and sys.platform == "win32" and os.environ.get("HYDRALYSIS_REQUIRE_BINARIES"):
    raise RuntimeError("%s, and HYDRALYSIS_REQUIRE_BINARIES is set" % WHY)


def symbols(exe: Path) -> dict:
    """The fixture's `fx_` functions by RVA, from its map file."""
    base, out = 0x140000000, {}
    for line in exe.with_suffix(".map").read_text(errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("Preferred load address is "):
            base = int(stripped.rsplit(" ", 1)[1], 16)
        parts = line.split()
        if len(parts) >= 3 and parts[0].startswith("0001:") and parts[1].startswith("fx_"):
            out[parts[1]] = int(parts[2], 16) - base
    return out


def frames_of(stacks: dict) -> dict:
    return {t["tid"]: [f.get("at") or "" for f in t.get("frames", [])] for t in stacks["threads"] if t.get("state") == "captured"}


@unittest.skipUnless(READY, WHY)
@unittest.skipUnless(tf.msvc_available(), "MSVC build tools are not installed")
class StallWatchdog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = workdir("trace-stall-native")
        top = Path(cls.tmp.name)
        cls.exe = tf.build_group("deadlock", top / "deadlock", ("x64",))["x64"]["dir"] / "deadlock.exe"
        cls.digest = hashlib.sha256(cls.exe.read_bytes()).hexdigest()
        cls.rvas = symbols(cls.exe)
        cls.data = top / "data"
        cls.data.mkdir()
        cls.server = Server(cls.data)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.close()
        finally:
            cls.tmp.cleanup()

    def runtime(self, action: str, **options) -> dict:
        result, _elapsed = self.server.tool("runtime", {"action": action, "options": options})
        text = result["content"][0]["text"]
        self.assertFalse(result.get("isError"), "%s: %s" % (action, text))
        return json.loads(text)

    def probe(self) -> dict:
        return {"name": "frame", "hook": "frame", "event": "app.frame", "module": "deadlock.exe", "rva": hex(self.rvas["fx_main_frame"]),
                "expect_len": 8, "nargs": 1, "with_leave": False, "stack": 1, "required": True,
                "fields": [{"name": "frame", "type": "u32", "source": "0"}], "const": {}}

    def stall(self, *argv: str, budget_s: float = 15.0):
        """Spawns the fixture with ARGV under the watchdog; the stop's watchdog summary, the stall file (or None) and the session's folder."""
        started = self.runtime("spawn", exe=str(self.exe), sha256=self.digest, argv=list(argv))
        session, pid = started["session"], started["pid"]
        self.assertEqual(started["state"], "spawn_paused")
        try:
            trace = {"session": "live", "hooks": ["frame"], "probes": [self.probe()], "watchdog": {"hook": "frame", "stall_s": 0.5}}
            opened = self.runtime("capture", session=session, op="start", name="live", trace=trace)
            self.assertEqual(opened["trace"]["refusals"], [], opened)
            self.runtime("resume", session=session)
            folder = Path(started["log"]).parent / "trace"
            end = time.monotonic() + budget_s
            while time.monotonic() < end and not (folder.is_dir() and any(f.name.startswith("stall-") for f in folder.iterdir())):
                time.sleep(0.05)
            time.sleep(0.3)
            stopped = self.runtime("capture", session=session, op="stop")
            summary = stopped["trace"]["watchdog"]
            written = json.loads(Path(summary["last"]["file"]).read_text(encoding="utf-8")) if summary.get("last") else None
            return summary, written
        finally:
            try:
                self.runtime("detach", session=session)
            except AssertionError:
                pass
            kill_pid(pid)

    def test_a_deadlocked_main_loop_is_captured_with_the_blocked_frames(self):
        summary, stall = self.stall("--mode=deadlock", "--hold=8")
        self.assertEqual(summary["errors"], [], summary)
        self.assertEqual(summary["captures"], 1, "one stall is one capture: %s" % summary)
        self.assertEqual(summary["stall_s"], 0.5)
        self.assertEqual(summary["last"]["hook"], "frame")
        self.assertEqual(stall["hook"], "frame")
        self.assertGreaterEqual(stall["stalled_for_s"], 0.5, stall)
        self.assertEqual(stall["progress"], 20, "20 frames ran before the deadlock")
        stacks = frames_of(stall["stacks"])
        main = [chain for chain in stacks.values() if any("deadlock.exe" in at for at in chain)]
        self.assertTrue(main, stacks)
        # the unwind tables give the real chain: the wait is inside ntdll and the fixture's lock function is a caller
        self.assertTrue(any(any(at.lower().startswith("ntdll") for at in chain) for chain in main), main)
        hows = {f.get("how") for t in stall["stacks"]["threads"] for f in t.get("frames", [])}
        self.assertIn("unwind", hows)
        self.assertNotIn("stack-scan", hows)
        # the blocked function is named by the map file: a return address inside fx_main_lock_a_then_b is on a chain
        want = self.rvas["fx_main_lock_a_then_b"]
        found = [at for chain in main for at in chain
                 if at.lower().startswith("deadlock.exe+") and int(at.split("+")[1], 16) - want in range(0, 0x200)]
        self.assertTrue(found, "fx_main_lock_a_then_b is on the main thread's chain: %s" % main)

    def test_a_handler_that_suspends_every_thread_does_not_stop_the_capture(self):
        summary, stall = self.stall("--mode=suspend-all", "--hold=8")
        self.assertEqual(summary["errors"], [], summary)
        self.assertEqual(summary["captures"], 1, summary)
        captured = [t for t in stall["stacks"]["threads"] if t.get("state") == "captured"]
        self.assertGreaterEqual(len(captured), 3, stall["stacks"])  # main, faulting worker, reaper, watchdog

    def test_a_loop_that_never_started_is_not_a_stall(self):
        # without --mode the fixture prints its usage and ends before its first frame: no progress was ever made, so nothing stalled
        summary, stall = self.stall(budget_s=2.0)
        self.assertEqual(summary["errors"], [], summary)
        self.assertEqual(summary["captures"], 0, summary)
        self.assertIsNone(stall)


if __name__ == "__main__":
    unittest.main()
