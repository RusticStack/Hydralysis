"""Every runtime action through the real stdio MCP server, with stdin held open, on the native agent and `hy-fixture.exe`.

An MCP client keeps the server's stdin open and the server blocks reading it. Children that inherited that pipe hung on
Windows until their timeouts (15 s and 20 s) while the CLI answered in 0.3 s. These tests keep stdin open the same way,
start real targets, and require every answer well inside those budgets.

V1.0 has no Frida: the targets are `hy-fixture.exe` (rust/crates/hy-runtime/src/bin/hy-fixture.rs) and the session runs the
native agent (`hy_agent_dll.dll`). Behaviour checked elsewhere and no longer here (the Frida stand-in versions were removed):

* `backend inspect component=runtime` and `runtime setup`: test_runtime_native.RuntimeDifferential.test_the_recorder_has_nothing_to_install
  (the native agent has nothing to install; `setup` answers `ready` at once instead of starting a job).
* the cwd and environment of a spawned session: test_rust_runtime_live.MCP.test_spawn_honours_cwd_and_env.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

from support import REPOSITORY, workdir

HY_FIXTURE = Path(os.environ.get("HYDRALYSIS_HY_FIXTURE") or REPOSITORY / "target" / "release" / "hy-fixture.exe")
AGENT_DLL = REPOSITORY / "src" / "hydralysis" / "bin" / "hy_agent_dll.dll"
READY = sys.platform == "win32" and HY_FIXTURE.is_file() and AGENT_DLL.is_file()
WHY = "needs hy-fixture.exe and the packaged native agent: python tools/build_native.py --fixtures"
if not READY and sys.platform == "win32" and os.environ.get("HYDRALYSIS_REQUIRE_BINARIES"):
    raise RuntimeError("%s, and HYDRALYSIS_REQUIRE_BINARIES is set" % WHY)
BUDGET_S = 10


class Server:
    """`python -m hydralysis mcp` on pipes. Its config is the one given, else an empty one in ROOT: never the user's own."""

    def __init__(self, root: Path, **extra):
        env = dict(os.environ)
        env.pop("HYDRALYSIS_CONFIG", None)
        # V1.0 has one runtime, the native agent behind the host. The Python server's runtime was the Frida backend, which V1.0
        # removed, so the switches that would pick that server (`run_tests.py --mode python` sets HYDRALYSIS_IMPL) are not passed on.
        for name in ("HYDRALYSIS_IMPL", "HYDRALYSIS_MCP", "HYDRALYSIS_NATIVE"):
            env.pop(name, None)
        if "HYDRALYSIS_CONFIG" not in extra:
            config = root / "hydralysis.test-config.json"
            if not config.is_file():
                config.write_text("{}", encoding="utf-8")
            extra["HYDRALYSIS_CONFIG"] = str(config)
        env.update(HYDRALYSIS_ROOT=str(root), PYTHONPATH=str(REPOSITORY / "src"), **extra)
        self.process = subprocess.Popen([sys.executable, "-m", "hydralysis", "mcp"], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(root))
        self.replies: queue.Queue = queue.Queue()
        self.readers = [threading.Thread(target=self._read, daemon=True),
                        threading.Thread(target=self.process.stderr.read, daemon=True)]
        for reader in self.readers:
            reader.start()
        self.ident = 0
        self.request("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "transport-test"}})

    def _read(self):
        for line in self.process.stdout:
            self.replies.put(json.loads(line))

    def request(self, method, params):
        self.ident += 1
        message = {"jsonrpc": "2.0", "id": self.ident, "method": method, "params": params}
        self.process.stdin.write((json.dumps(message) + "\n").encode())
        self.process.stdin.flush()
        started = time.monotonic()
        reply = self.replies.get(timeout=BUDGET_S + 20)
        return reply, time.monotonic() - started

    def tool(self, name, arguments):
        reply, elapsed = self.request("tools/call", {"name": name, "arguments": arguments})
        return reply["result"], elapsed

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=20)
        for reader in self.readers:
            reader.join(timeout=20)
        self.process.stdout.close()
        self.process.stderr.close()


def spaced(hex_text: str, count: int) -> str:
    return " ".join(hex_text[i:i + 2].upper() for i in range(0, count * 2, 2))


def wait_until(what, test, timeout=30.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = test()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("never: " + what)


def kill_pid(pid: int) -> None:
    """End a target this test started through the server (it knows it only by pid)."""
    subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, timeout=30)


@unittest.skipUnless(READY, WHY)
class FixtureCase(unittest.TestCase):
    """A work root with its own copy of `hy-fixture.exe`, the targets this class started, and the servers it ends."""

    PREFIX = "mcp-runtime"

    @classmethod
    def setUpClass(cls):
        cls.work = workdir(cls.PREFIX)
        cls.root = Path(cls.work.name)
        exe = cls.root / "hy-fixture.exe"
        shutil.copyfile(HY_FIXTURE, exe)
        cls.exe = str(exe)
        cls.module = exe.name
        cls.digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        # The first run of a file the system has not seen maps apphelp.dll into it: this is that run.
        out = subprocess.run([cls.exe, "info"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL).stdout
        cls.info = dict(word.split("=", 1) for word in out.split())
        cls.hit_rva, cls.spare_rva = int(cls.info["RVA"], 16), int(cls.info["SPARE"], 16)
        cls.hit_head = spaced(cls.info["BYTES"], 8)
        cls.spare_head = spaced(cls.info["SPAREBYTES"], 5)
        cls.file_head = " ".join("%02X" % byte for byte in exe.read_bytes()[:5])
        cls.children: list[subprocess.Popen] = []
        cls.pids: list[int] = []
        cls.servers: list[Server] = []

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.close()
        for child in cls.children:
            child.kill()
            child.wait(timeout=10)
            for stream in (child.stdout, child.stdin):
                if stream:
                    stream.close()
        for pid in cls.pids:
            kill_pid(pid)
        # A killed target releases its working directory a moment later on Windows.
        deadline = time.monotonic() + 10
        while Path(cls.work.name).exists() and time.monotonic() < deadline:
            cls.work.cleanup()
            time.sleep(0.1)

    @classmethod
    def serve(cls, root: Path | None = None, **extra) -> Server:
        server = Server(root or cls.root, **extra)
        cls.servers.append(server)
        return server

    def running(self, *argv) -> subprocess.Popen:
        """A target this test starts itself: `write` waits for a value nobody writes, so it stays until it is killed."""
        target = subprocess.Popen([self.exe, *(argv or ("write",))], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        self.children.append(target)
        target.stdout.readline()          # ADDR= or PATCHED: the target is past its start
        return target

    def tool(self, server, name, arguments, error=False):
        result, elapsed = server.tool(name, arguments)
        text = result["content"][0]["text"]
        self.assertLess(elapsed, BUDGET_S, "%s %s took %.1f s: %s" % (name, arguments.get("action"), elapsed, text[:300]))
        self.assertEqual(result["isError"], error, text[:2000])
        return text if error else json.loads(text)

    def on(self, server, action, error=False, **options):
        return self.tool(server, "runtime", {"action": action, "options": options}, error)

    def hook_events(self, server, session, hook):
        listed = self.on(server, "status", session=session, limit=200)["events"]
        return [e["message"]["payload"] for e in listed if (e["message"].get("payload") or {}).get("hook_id") == hook]

    def released(self, server, started):
        """Detach when the test ends, so a failing test cannot hold the program for the next one."""
        self.addCleanup(server.tool, "runtime", {"action": "detach", "options": {"session": started["session"], "owner": started.get("owner", "")}})
        return started


class RuntimeOverMCP(FixtureCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = cls.serve()

    def call(self, name, arguments, error=False):
        return self.tool(self.server, name, arguments, error)

    def runtime(self, action, error=False, **options):
        return self.on(self.server, action, error, **options)

    def spawned(self, *argv):
        started = self.runtime("spawn", exe=self.exe, sha256=self.digest, argv=[str(a) for a in argv])
        self.pids.append(int(started["pid"]))
        return self.released(self.server, started)

    def test_processes(self):
        listed = self.runtime("processes", limit=5)
        self.assertEqual(len(listed["processes"]), 5)
        self.assertTrue(listed["truncated"])
        self.assertGreater(listed["total"], 5)

    def test_attach_requires_the_build_hash(self):
        text = self.runtime("attach", error=True, exe=self.exe, pid=os.getpid())
        self.assertIn("options.sha256", text)

    def test_observe_without_hash_names_the_option(self):
        target = self.running()
        session = self.released(self.server, self.runtime("attach", exe=self.exe, sha256=self.digest, pid=target.pid))["session"]
        text = self.runtime("observe", error=True, session=session, module=self.module, rva=hex(self.hit_rva), expect=self.hit_head)
        self.assertIn("options.sha256", text)
        self.assertEqual(self.runtime("detach", session=session)["state"], "detached")

    def test_spawn_session_lifecycle(self):
        """status, modules, threads, read, observe, break, the break's event, unload, continue and detach of one spawned target."""
        started = self.spawned("pause")          # calls fx_hit(7) once on the main thread, then ends
        session = started["session"]
        self.assertEqual(started["state"], "spawn_paused")
        self.assertEqual(self.runtime("status", session=session)["state"], "spawn_paused")
        modules = self.runtime("modules", session=session)
        self.assertEqual(modules["modules"][0]["name"], self.module)
        self.assertGreaterEqual(self.runtime("threads", session=session)["total"], 1)
        self.assertEqual(self.runtime("read", session=session, module=self.module, rva="0x0", size=5)["bytes"], self.file_head)
        site = {"session": session, "module": self.module, "sha256": self.digest}
        observed = self.runtime("observe", **site, rva=hex(self.spare_rva), expect=self.spare_head)
        self.assertTrue(observed["verified"])
        paused = self.runtime("break", **site, rva=hex(self.hit_rva), expect=self.hit_head)
        self.assertTrue(paused["verified"])
        self.assertEqual(self.runtime("resume", session=session)["state"], "running")
        parked = wait_until("the break parks", lambda: self.runtime("status", session=session)["paused_hooks"])
        self.assertEqual(parked, [paused["hook_id"]])
        events = self.runtime("status", session=session, limit=200)["events"]
        hits = [e["message"]["payload"] for e in events if (e["message"].get("payload") or {}).get("event") == "break"]
        self.assertEqual(len(hits), 1, events)
        self.assertEqual(int(hits[0]["arguments"][0], 16), 7)
        self.assertEqual(self.runtime("unload", session=session, hook_id=observed["hook_id"])["unloaded"], observed["hook_id"])
        self.runtime("continue", session=session, hook_id=paused["hook_id"])
        self.assertEqual(self.runtime("detach", session=session)["state"], "detached")

    def test_probe_decodes_captured_arguments(self):
        go = self.root / "go-decode"
        session = self.spawned("hits", 5, go)["session"]       # five calls fx_hit(0..4) once GO exists
        site = {"session": session, "module": self.module, "rva": hex(self.hit_rva), "sha256": self.digest, "expect": self.hit_head}
        capture = [{"arg": 0, "as": "u64", "names": {"0x1": "one"}, "label": "index"},
                   {"arg": 0, "deref": [0], "size": 8, "as": "utf8", "label": "path"},
                   {"reg": "rcx", "as": "pointer", "label": "rcx"}]
        hook = self.runtime("observe", **site, limit=5, capture=capture)["hook_id"]
        self.runtime("resume", session=session)
        go.write_text("go")
        entered = wait_until("five enters", lambda: (lambda e: e if len(e) >= 5 else None)(
            [e for e in self.hook_events(self.server, session, hook) if e.get("event") == "enter"]))
        for index, event in enumerate(entered):
            rows = {row["label"]: row for row in event["decoded"]}
            self.assertEqual(rows["index"]["value"], {"value": index, "name": "one" if index == 1 else None})
            self.assertEqual(rows["path"], {"arg": 0, "label": "path", "error": "unreadable pointer at %#x" % index})
            self.assertEqual((rows["rcx"]["reg"], rows["rcx"]["value"]), ("rcx", hex(index)))
        self.assertEqual(self.runtime("detach", session=session)["state"], "detached")

    def test_probe_samples_a_numeric_capture(self):
        go = self.root / "go-sample"
        session = self.spawned("hits", 5, go)["session"]
        site = {"session": session, "module": self.module, "rva": hex(self.hit_rva), "sha256": self.digest, "expect": self.hit_head}
        refused = self.runtime("observe", error=True, **site, capture=[{"arg": 0, "as": "hex", "size": 8}], sample={"window_s": 1, "capture": 0})
        self.assertIn("decoder is a number", refused)
        refused = self.runtime("observe", error=True, **site, sample={"window_s": 1, "capture": 0})
        self.assertIn("decoder is a number", refused)
        sampled = self.runtime("observe", **site, limit=200, capture=[{"arg": 0, "as": "u64"}], sample={"window_s": 1, "capture": 0})
        self.runtime("resume", session=session)
        go.write_text("go")
        windows = wait_until("a sample window with the five hits", lambda: [
            e for e in self.hook_events(self.server, session, sampled["hook_id"]) if e.get("event") == "sample" and e.get("count")])
        self.assertEqual((windows[0]["count"], windows[0]["min"], windows[0]["max"], windows[0]["last"]), (5, 0, 4, 4), windows[0])
        self.assertEqual([e for e in self.hook_events(self.server, session, sampled["hook_id"]) if e.get("event") == "enter"], [],
                         "a sampling probe aggregates; it sends no per-hit event")
        self.assertEqual(self.runtime("detach", session=session)["state"], "detached")


class TwoHarnessesOneGame(FixtureCase):
    """One driving session per program; the other harness reads, and a project lock can refuse."""

    PREFIX = "mcp-owners"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.first = cls.serve(HYDRALYSIS_HARNESS="harness-a")
        cls.second = cls.serve(HYDRALYSIS_HARNESS="harness-b")
        refuse = cls.root / "refuse.json"
        refuse.write_text(json.dumps({"runtime_lock_check": [sys.executable, "-c", "import sys; print('held by agent-x'); sys.exit(2)"]}))
        (cls.root / "locked-root").mkdir()
        cls.locked = cls.serve(cls.root / "locked-root", HYDRALYSIS_CONFIG=str(refuse), HYDRALYSIS_HARNESS="harness-c")

    def test_the_second_harness_reads_but_cannot_drive_or_attach(self):
        target = self.running()
        started = self.released(self.first, self.on(self.first, "attach", exe=self.exe, sha256=self.digest, pid=target.pid))
        session = started["session"]
        self.assertTrue(started["owner"])
        refused = self.on(self.second, "attach", error=True, exe=self.exe, sha256=self.digest, pid=target.pid)
        self.assertIn("harness-a", refused)
        self.assertEqual(self.on(self.second, "modules", session=session)["modules"][0]["name"], self.module)
        self.assertEqual(self.on(self.second, "read", session=session, module=self.module, rva="0x0", size=2)["bytes"], "4D 5A")
        for action, options in (("detach", {}), ("resume", {}),
                                ("observe", {"module": self.module, "rva": hex(self.hit_rva), "sha256": self.digest, "expect": self.hit_head})):
            denied = self.on(self.second, action, error=True, session=session, **options)
            self.assertIn("owned by", denied, action)
            self.assertIn("harness-a", denied, action)
        self.assertEqual(self.on(self.second, "detach", session=session, owner=started["owner"])["state"], "detached")
        again = self.on(self.second, "attach", exe=self.exe, sha256=self.digest, pid=target.pid)
        self.assertEqual(self.on(self.second, "detach", session=again["session"])["state"], "detached")

    def test_the_projects_own_game_lock_can_refuse(self):
        target = self.running()
        refused = self.on(self.locked, "attach", error=True, exe=self.exe, sha256=self.digest, pid=target.pid)
        self.assertIn("held by agent-x", refused)
        refused = self.on(self.locked, "spawn", error=True, exe=self.exe, sha256=self.digest, argv=["write"])
        self.assertIn("held by agent-x", refused)
        self.assertEqual(list((self.root / "locked-root").glob("runtime-sessions/*")), [], "a refused call starts no session")


class PatchedFunctionOverMCP(FixtureCase):
    """A function another tool detoured (`hy-fixture patched`): reported with its patcher, and probed past on request."""

    PREFIX = "mcp-patch"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = cls.serve()

    def attached(self):
        go = self.root / ("go-%d" % len(self.children))
        target = subprocess.Popen([self.exe, "patched", str(go)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        self.children.append(target)
        line = target.stdout.readline().decode()
        self.assertIn("PATCHED", line)
        live = spaced(line.split("BYTES=", 1)[1].strip(), 5)
        started = self.released(self.server, self.on(self.server, "attach", exe=self.exe, sha256=self.digest, pid=target.pid))
        return started["session"], go, live

    def test_live_patch_is_reported_with_the_file_bytes_and_its_patcher(self):
        session, _, live = self.attached()
        found = self.on(self.server, "patches", session=session, sha256=self.digest,
                        rows=[{"module": self.module, "rva": hex(self.spare_rva), "size": 5}])
        row = found["rows"][0]
        self.assertTrue(row["patched"])
        self.assertEqual(row["file_bytes"], self.spare_head)
        self.assertEqual(row["live_bytes"], live)
        self.assertEqual(row["patch"]["jump"], "jmp rel32")
        self.assertEqual(row["patch"]["patcher_module"], self.module)
        self.assertEqual(row["patch"]["hops"][0]["target_rva"], hex(self.hit_rva))
        table = self.tool(self.server, "prologue", {"exe": self.exe, "session": session,
                                                    "checks": [{"address": "rva:%#x" % self.spare_rva, "expect": self.spare_head}]})
        self.assertTrue(table["matched"])
        self.assertTrue(table["rows"][0]["live_patched"])
        self.assertEqual(table["rows"][0]["live_bytes"], live)
        self.on(self.server, "detach", session=session)

    def test_probe_past_a_detour_only_with_accept_patch_and_the_original_bytes(self):
        session, go, _ = self.attached()
        site = {"session": session, "module": self.module, "rva": hex(self.spare_rva), "sha256": self.digest}
        refused = self.on(self.server, "observe", error=True, **site, expect=self.spare_head)
        self.assertIn("live detour jmp rel32", refused)
        wrong = self.on(self.server, "observe", error=True, **site, expect="90 90 90 90 90", accept_patch=True)
        self.assertIn("original prologue", wrong)
        probe = self.on(self.server, "observe", **site, expect=self.spare_head, accept_patch=True, limit=3)
        self.assertTrue(probe["verified"])
        self.assertEqual(probe["past_patch"]["jump"], "jmp rel32")
        go.write_text("go")              # the target now calls the detoured function three times, arguments 0..2
        entered = wait_until("three enters through the detour", lambda: (lambda e: e if len(e) >= 3 else None)(
            [e for e in self.hook_events(self.server, session, probe["hook_id"]) if e.get("event") == "enter"]))
        self.assertEqual(sorted(int(e["arguments"][0], 16) for e in entered), [0, 1, 2])
        self.on(self.server, "detach", session=session)


if __name__ == "__main__":
    unittest.main()
