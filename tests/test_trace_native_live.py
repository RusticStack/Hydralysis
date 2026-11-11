"""`trace` over MCP in the native host against the real engine and a real target, x64 and 32-bit: live events, no Python, no Frida.

Runs when HYDRALYSIS_INTEGRATION_ENGINE and HYDRALYSIS_INTEGRATION_CLIENT name a Hydra install with the `trace` capability. The
offline verbs run in-process on the vendored trace library, so no `hydra-trace.exe` is needed (the released engine ships none);
HYDRA_TRACE_EXE, when set, is passed on as the executable's override. The executable starts the daemon itself on the first call; the test asks the daemon for its
capabilities through the engine's own client library (`test_engine_prepare_native.engine_session`), and after each call no process
under the executable may be Python or Frida.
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
from test_engine_prepare_native import engine_client, engine_session, state_dir
from test_mcp_native import needs_binary
from testlib import INSTANCE

ENGINE = os.environ.get("HYDRALYSIS_INTEGRATION_ENGINE") or os.environ.get("RUSTICRE_INTEGRATION_ENGINE")
CLIENT = os.environ.get("HYDRALYSIS_INTEGRATION_CLIENT") or os.environ.get("RUSTICRE_INTEGRATION_CLIENT")
TOOL = os.environ.get("HYDRA_TRACE_EXE", "")
HAVE = bool(ENGINE and CLIENT and (not TOOL or Path(TOOL).is_file()) and sys.platform == "win32" and tf.msvc_available())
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
@unittest.skipUnless(HAVE and JDK, "set HYDRALYSIS_INTEGRATION_ENGINE/CLIENT and JAVA_HOME (HYDRA_TRACE_EXE, if set, must exist), on Windows with MSVC")
class LiveTrace(unittest.TestCase):
    ARCH = "x64"

    @classmethod
    def profile(cls) -> str:
        return "baseline"

    @classmethod
    def setUpClass(cls):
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
        # the executable starts the daemon (a trace call joins it or starts it); the engine says what it serves in its hello
        server = native_host(cls.environment(), cls.root)
        try:
            server.ask(INITIALIZE)
            server.ask(request_line(2, "trace", {"action": "status", "session": "probe", "options": {}}), timeout=300.0)
        finally:
            server.close()
        try:
            with engine_session(cls.engine_settings) as session:
                hello = session.hello
        except Exception as error:  # noqa: BLE001 - no daemon came up: the class cannot run
            cls.tearDownClass()
            raise AssertionError("the executable did not start a daemon: %s" % error) from error
        capabilities = hello.get("capabilities") if isinstance(hello.get("capabilities"), dict) else {}
        if "trace" not in capabilities or not isinstance(hello.get("protocol"), int) or hello["protocol"] < 3:
            cls.tearDownClass()
            raise unittest.SkipTest("this engine does not advertise the trace capability")

    @classmethod
    def environment(cls) -> dict:
        env = cls.workspace.environment()
        if TOOL:
            env["HYDRA_TRACE_EXE"] = TOOL
        if os.environ.get("HYDRALYSIS_INTEGRATION_UNPINNED"):
            env["HYDRALYSIS_INTEGRATION_UNPINNED"] = "1"
        return env

    @classmethod
    def tearDownClass(cls):
        cls.workspace.stop_workers()
        try:
            server = native_host(cls.environment(), cls.root)
            try:
                server.ask(INITIALIZE)
                server.ask(request_line(3, "backend", {"action": "stop", "force": True}), timeout=120.0)
            finally:
                server.close()
            daemon = engine_client(CLIENT).Daemon(ENGINE, str(state_dir(cls.engine_settings)), INSTANCE)
            if daemon.jvm_alive() or daemon.read_endpoint():
                daemon.kill()
        finally:
            shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        self.addCleanup(self.workspace.stop_workers)  # last, after the server has closed
        self.server = native_host(self.environment(), self.root)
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


if __name__ == "__main__":
    unittest.main()
