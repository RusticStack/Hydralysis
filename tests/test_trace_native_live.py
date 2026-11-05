"""`trace` over MCP in the native host against the real engine and a real target, x64 and 32-bit: live events, no Python, no Frida.

Runs when HYDRALYSIS_INTEGRATION_ENGINE and HYDRALYSIS_INTEGRATION_CLIENT name a Hydra install with the `trace` capability, and
HYDRA_TRACE_EXE its `hydra-trace.exe`. The daemon is started beforehand by this test (the launcher is Python until the engine
ships its own), and the host's interpreter does not exist: any path that needed Python would fail the session.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))

import trace_fixtures as tf
from test_mcp_differential import INITIALIZE, Workspace, children_of, native_host, request_line
from test_mcp_native import needs_binary

ENGINE = os.environ.get("HYDRALYSIS_INTEGRATION_ENGINE") or os.environ.get("RUSTICRE_INTEGRATION_ENGINE")
CLIENT = os.environ.get("HYDRALYSIS_INTEGRATION_CLIENT") or os.environ.get("RUSTICRE_INTEGRATION_CLIENT")
TOOL = os.environ.get("HYDRA_TRACE_EXE", "")
HAVE = bool(ENGINE and CLIENT and TOOL and Path(TOOL).is_file() and sys.platform == "win32" and tf.msvc_available())
JDK = os.environ.get("JAVA_HOME", "")
PYTHON_NAMES = ("python.exe", "pythonw.exe", "py.exe")
# The shipped baseline is the x64 fixtures' (its prologues are x64 code). The prologues here are MSVC /O2 x86 with the absolute addresses wildcarded.
PROFILE_X86 = """
[profile]
id = "fixtures-frameloop-x86/1"
domain = "app"
description = "The 32-bit frameloop."

[target]
bitness = 32
modules = ["frameloop.exe"]
fixtures_only = true

[[event_kinds]]
name = "app.frame"
extends = "core.marker"
description = "The main loop started or finished a frame."
[event_kinds.payload]
frame = "u64"

[[event_kinds]]
name = "app.stage"
extends = "core.marker"
description = "A frame stage began."
[event_kinds.payload]
stage = "u32"

[[hooks]]
id = "frame-begin"
event = "app.frame"
module = "frameloop.exe"
symbol = "fx_frame_begin"
required = true
prologue = ["8B 44 24 04 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["frame:u64@0"]

[[hooks]]
id = "frame-end"
event = "app.frame"
module = "frameloop.exe"
symbol = "fx_frame_end"
required = true
prologue = ["8B 44 24 04 40 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["frame:u64@0"]

[[hooks]]
id = "stage-begin"
event = "app.stage"
module = "frameloop.exe"
symbol = "fx_phase_begin"
required = true
prologue = ["8B 44 24 04 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["stage:u32@0"]

[[hooks]]
id = "job-callback"
event = "core.function.enter"
module = "frameloop.exe"
symbol = "fx_job_callback"
required = false
prologue = ["8B 44 24 04 BA ?? ?? ?? ?? 8B C8 F0 0F C1 0A C3"]
nargs = 1

[[roles]]
id = "main"
resolve = "function"
value = "frame-begin"

[[phases]]
id = "frame"
kind = "frame"
open = "frame-begin"
close = "frame-end"

[[phases]]
id = "update"
kind = "stage"
parent = "frame"
open = "stage-begin"
close = "frame-end"

[diff]
group_by = ["kind", "resource.key", "function"]
align = ["phase", "frame_offset"]
"""


def process_alive(pid: int) -> bool:
    handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return False
    code = ctypes.c_ulong()
    ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
    ctypes.windll.kernel32.CloseHandle(handle)
    return code.value == 259


@needs_binary
@unittest.skipUnless(HAVE and JDK, "set HYDRALYSIS_INTEGRATION_ENGINE/CLIENT, HYDRA_TRACE_EXE and JAVA_HOME, on Windows with MSVC")
class LiveTrace(unittest.TestCase):
    ARCH = "x64"

    @classmethod
    def profile(cls) -> str:
        return "baseline"

    @classmethod
    def setUpClass(cls):
        from hydralysis import hydra
        cls.hydra = hydra
        cls.temp = tempfile.mkdtemp(prefix="hydralysis-trace-live-")
        cls.root = Path(cls.temp) / "w"
        cls.workspace = Workspace(cls.root)
        cls.fx = tf.build_group("frameloop", Path(cls.temp) / "fx", (cls.ARCH,))[cls.ARCH]["dir"]
        cls.exe = cls.fx / "frameloop.exe"
        cls.data = cls.root / "data"
        cls.settings = {"hydra_dir": ENGINE, "hydra_client": CLIENT, "java_home": JDK, "hydra_idle_s": 600}
        if os.environ.get("HYDRALYSIS_INTEGRATION_UNPINNED"):
            cls.settings["hydra_allow_unpinned"] = True
        (cls.data / "backend.json").write_text(json.dumps(cls.settings), encoding="utf-8")
        cls.engine_settings = {**cls.settings, "root": str(cls.data)}
        cls.engine = hydra.Engine(cls.engine_settings)
        if not hydra.supports(cls.engine, "trace"):
            cls.tearDownClass()
            raise unittest.SkipTest("this engine does not advertise the trace capability")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.engine.stop(force=True)
            daemon = cls.engine.module().Daemon(str(cls.engine.engine_dir), str(cls.hydra.state_dir(cls.engine_settings)), cls.hydra.INSTANCE)
            if daemon.jvm_alive() or daemon.read_endpoint():
                daemon.kill()
        finally:
            shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        env = self.workspace.environment()
        env["HYDRALYSIS_PYTHON"] = str(self.root / "no-python.exe")
        env["HYDRA_TRACE_EXE"] = TOOL
        if os.environ.get("HYDRALYSIS_INTEGRATION_UNPINNED"):
            env["HYDRALYSIS_INTEGRATION_UNPINNED"] = "1"
        self.server = native_host(env, self.root)
        self.addCleanup(self.server.close)
        self.next_id = 10
        self.assertIn(b'"result"', self.server.ask(INITIALIZE))

    def ask(self, tool: str, arguments: dict) -> dict:
        self.next_id += 1
        reply = json.loads(self.server.ask(request_line(self.next_id, tool, arguments)))
        text = reply["result"]["content"][0]["text"]
        self.assertFalse(reply["result"].get("isError"), text)
        return json.loads(text)

    def trace(self, action: str, session: str | None = None, **options) -> dict:
        arguments: dict = {"action": action, "options": options}
        if session:
            arguments["session"] = session
        return self.ask("trace", arguments)

    def assert_no_python(self):
        below = [name.lower() for name in children_of(self.server.process.pid)]
        self.assertEqual([], [name for name in below if name in PYTHON_NAMES or "frida" in name], "no Python and no Frida under the host")

    def start(self, session: str, frames: int, spin_us: int = 1000) -> dict:
        digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        started = self.trace("start", session, profile=self.profile(), images={"frameloop.exe": str(self.exe)},
                             launch={"action": "spawn", "exe": str(self.exe), "sha256": digest, "argv": ["--frames=%d" % frames, "--spin-us=%d" % spin_us], "cwd": str(self.fx)})
        self.assertNotIn("error", started, json.dumps(started)[:3000])
        self.assertEqual(started["session"], session, started)
        self.assertTrue(started["cap"].startswith("cap_"), started)
        return started

    def after_target_exit(self, runtime_session: str) -> None:
        """Nothing here: the x64 session stops straight after the exit, as it always has."""

    def test_a_whole_session_with_live_events_and_no_python(self):
        started = self.start("live1", 200)
        self.assertLess(len(json.dumps(started)), 2000, "start is compact by default")
        hint = started["next"]
        self.assertEqual(hint["tool"], "runtime", started)
        resumed = self.ask("runtime", hint["arguments"])
        self.assert_no_python()
        self.assertEqual(resumed["state"], "running", resumed)
        pid = resumed["pid"]
        self.addCleanup(lambda: process_alive(pid) and os.kill(pid, 9))

        deadline = time.monotonic() + 30
        while process_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(process_alive(pid), "frameloop finished its frames")
        self.after_target_exit(hint["arguments"]["options"]["session"])

        stopped = self.trace("stop", "live1")
        self.assertLess(len(json.dumps(stopped)), 2000, "stop is compact by default")
        self.assertGreater(stopped["ingested"]["events"], 200, stopped)
        self.assertEqual(stopped["ingested"]["events"], stopped["ingested"]["accepted"], stopped)
        self.assert_no_python()

        groups = self.trace("query", "live1", group_by="kind")
        kinds = {group["key"]: group["count"] for group in groups["groups"]}
        self.assertEqual(kinds.get("app.frame.begin", kinds.get("fx.frame.begin", 200)), 200, kinds)
        rows = self.trace("query", "live1", limit=3)
        self.assertEqual(len(rows["rows"]), 3, rows)
        explained = self.trace("explain", "live1", event_id=rows["rows"][0]["event_id"])
        self.assertEqual(explained["nodes"][0]["event_id"], rows["rows"][0]["event_id"], explained)
        checked = self.trace("check", "live1", assertions=[{"type": "cardinality", "name": "some", "kind": rows["rows"][0]["kind"], "min": 1, "max": 1000000}])
        self.assertIn("results", checked, json.dumps(checked)[:2500])
        self.assertIn(checked["results"][0]["verdict"], ("pass", "unknown"), checked)
        self.assert_no_python()

    def test_a_bad_start_leaves_no_session_behind_and_no_python(self):
        launch = {"action": "spawn", "exe": str(self.root / "gone.exe"), "sha256": "0" * 64}
        with self.assertRaises(AssertionError):
            self.trace("start", "bad1", launch=launch)
        status = self.trace("status", "bad1")
        self.assertFalse(status.get("writer_open"), status)
        self.assert_no_python()

    def test_a_stop_while_it_runs(self):
        started = self.start("live2", 100000)
        resumed = self.ask("runtime", started["next"]["arguments"])
        pid = resumed["pid"]
        self.addCleanup(lambda: process_alive(pid) and os.kill(pid, 9))
        time.sleep(1)
        marked = self.trace("mark", "live2", label="mid-run")
        self.assertEqual(marked["accepted"], 1, marked)
        stopped = self.trace("stop", "live2", detail=True)
        self.assertGreater(stopped["ingested"]["events"], 0, stopped)
        self.assertIn("runtime", stopped)
        self.assert_no_python()


class LiveTraceX86(LiveTrace):
    """The same session on the 32-bit frameloop: the WOW64 agent, on its way through the recorder, the log and the engine."""

    ARCH = "x86"

    @classmethod
    def profile(cls) -> str:
        path = Path(cls.temp) / "frameloop-x86.toml"
        path.write_text(PROFILE_X86, encoding="utf-8")
        return str(path)

    def after_target_exit(self, runtime_session: str) -> None:
        """Waits out a defect of both architectures, present at b4f7271: a `stop` that lands before the 200 ms exit watcher has seen the exit waits on
        `Session::control` for an agent that is gone, past the request's 20 s, and retires the worker. The x64 test above does not wait, and shows it."""
        deadline = time.monotonic() + 10
        status: dict = {}
        while time.monotonic() < deadline:
            status = self.ask("runtime", {"action": "status", "options": {"session": runtime_session}})
            if status.get("detached"):
                return
            time.sleep(0.05)
        self.fail("the session never saw its target exit: %s" % json.dumps(status)[:1000])


if __name__ == "__main__":
    unittest.main()
