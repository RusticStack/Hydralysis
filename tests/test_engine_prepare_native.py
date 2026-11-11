"""The guarantees of a prepare with `hydralysis.exe` and its worker, against real engines: many agents (processes of the
executable) on one target get one job and the rest `reused`, a killed worker becomes `interrupted` with its log kept and no program
imported, and preparing again works.

What the test asks the daemon itself goes through the engine's own client library (`ghidra_session.py` of the engine install, not a
part of Hydralysis), on the endpoint the executable's daemon writes: `engine_session`.

Engines (read only): HYDRALYSIS_ORCH_ENGINE has `create_project`, HYDRALYSIS_ORCH_OLD_ENGINE does not. JDK: JAVA_HOME.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import signal
import tempfile
import threading
import time
import unittest
from pathlib import Path

from test_mcp_differential import INITIALIZE, native_host, request_line
from test_mcp_native import needs_binary
from testlib import INSTANCE

NEW = Path(os.environ.get("HYDRALYSIS_ORCH_ENGINE") or r"C:\dev-overflow\hydra-engines\h8-launcher\ghidra_12.3_DEV")
OLD = Path(os.environ.get("HYDRALYSIS_ORCH_OLD_ENGINE") or r"C:\dev-overflow\hydra-engines\h7-jvm\ghidra_12.3_DEV")
CLIENT = "Ghidra/Features/HeadlessSession/support/ghidra_session.py"
SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
QUICK = SYSTEM / "where.exe"
# Long enough to be interrupted while the engine imports it.
SLOW = SYSTEM / "kernel32.dll"
HOSTS = 6

needs_engines = unittest.skipUnless(NEW.is_dir() and OLD.is_dir() and QUICK.is_file() and SLOW.is_file() and os.environ.get("HYDRALYSIS_ORCH_REAL"),
                                    "set HYDRALYSIS_ORCH_REAL: these start real daemons")


_CLIENTS: dict = {}


def engine_client(path) -> object:
    """The engine's own client library (its `ghidra_session.py`), loaded once per file."""
    path = str(path)
    if path not in _CLIENTS:
        spec = importlib.util.spec_from_file_location("ghidra_session_%d" % len(_CLIENTS), path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CLIENTS[path] = module
    return _CLIENTS[path]


def state_dir(settings: dict) -> Path:
    """Where the executable's daemon of a data root keeps its endpoint (`hy_orch::connection::state_dir`)."""
    return Path(settings["root"]) / "hydra" / "state"


def engine_session(settings: dict):
    """A connection of the engine's client library to the running daemon of SETTINGS' root (it starts none). Raises the library's
    `SessionError` on a refusal (`.code`)."""
    module = engine_client(settings["hydra_client"])
    return module.SocketSession(state_dir(settings) / (INSTANCE + ".json"), client="hydralysis-tests", harness="tests")


class Engine:
    """`call(command, **fields)` on the running daemon, one connection per call."""

    def __init__(self, settings: dict):
        self.settings = settings
        self.Error = engine_client(settings["hydra_client"]).SessionError

    def call(self, command: str, **fields) -> dict:
        with engine_session(self.settings) as session:
            return session.call(command, **fields)


class Root:
    """A data root of its own, its config, and the servers that use it."""

    def __init__(self, engine: Path):
        self.temp = tempfile.mkdtemp(prefix="hyorch-real-")
        self.root = Path(self.temp)
        self.settings = {"hydra_dir": str(engine), "hydra_client": os.environ.get("HYDRALYSIS_ORCH_CLIENT") or str(engine / CLIENT), "hydra_idle_s": 900}
        if not os.environ.get("HYDRALYSIS_INTEGRATION_PINNED"):
            self.settings["hydra_allow_unpinned"] = True
        if os.environ.get("JAVA_HOME"):
            self.settings["java_home"] = os.environ["JAVA_HOME"].rstrip("\\/")
        (self.root / "config.json").write_text(json.dumps(self.settings), encoding="utf-8")
        self.data = self.root / "data"
        self.settings["root"] = str(self.data)
        (self.root / "home").mkdir()

    def environment(self) -> dict:
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("HYDRALYSIS_", "RUSTICRE_"))}
        home = str(self.root / "home")
        env.update({"HYDRALYSIS_ROOT": str(self.data), "HYDRALYSIS_CONFIG": str(self.root / "config.json"), "APPDATA": home, "LOCALAPPDATA": home})
        return env

    def host(self):
        return Agent(native_host(self.environment(), self.root))

    def engine(self) -> Engine:
        return Engine(self.settings)

    def programs_of(self, digest: str) -> list:
        listed = self.engine().call("programs").get("programs") or []
        return [item for item in listed if str(item.get("sha256", "")).lower() == digest]

    def drained(self, timeout_s: float = 90.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            imports = self.engine().call("status")["imports"]
            if not imports["running"] and not imports["queue"]:
                return
            time.sleep(0.5)
        raise AssertionError("the import gate did not drain")

    def imports_finished(self) -> int:
        return int(self.engine().call("status")["imports"].get("history", {}).get("count", 0))

    def close(self) -> None:
        agent = self.host()
        try:
            agent.call("backend", {"action": "stop", "force": True})
        finally:
            agent.close()
        shutil.rmtree(self.temp, ignore_errors=True)


class Agent:
    """One MCP server, as one agent sees it."""

    def __init__(self, server):
        self.server = server
        self.next = 1
        self.server.ask(INITIALIZE)

    def call(self, tool: str, arguments: dict) -> str:
        self.next += 1
        reply = self.server.ask(request_line(self.next, tool, arguments), timeout=300.0)
        assert reply is not None, "the server closed"
        return json.loads(reply)["result"]["content"][0]["text"]

    def record(self, tool: str, arguments: dict) -> dict:
        text = self.call(tool, arguments)
        try:
            return json.loads(text)
        except ValueError:
            raise AssertionError("not a record: %s" % text[:1500]) from None

    def until_ended(self, job_id: str, timeout_s: float = 600.0) -> dict:
        deadline = time.monotonic() + timeout_s
        while True:
            status = self.record("job", {"id": job_id})
            if status["state"] not in ("queued", "running", "cancelling", "starting"):
                return status
            assert time.monotonic() < deadline, "still %s: %s" % (status["state"], json.dumps(status)[:1500])
            time.sleep(0.5)

    def mid_import(self, root: Root, exe: Path, target: str) -> dict:
        job = self.record("prepare", {"exe": str(exe), "target": target})
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            status = self.record("job", {"id": job["job_id"]})
            assert status["state"] not in ("done", "failed", "blocked"), json.dumps(status)[:1500]
            if status.get("engine_request"):
                try:
                    if root.engine().call("status")["imports"]["running"]:
                        return {**status, "owner_token": job["owner_token"]}
                except Exception:  # noqa: BLE001 - the daemon is still starting
                    pass
            time.sleep(0.2)
        raise AssertionError("the import never started")

    def close(self) -> None:
        self.server.close()


@needs_binary
@needs_engines
class CreateProject(unittest.TestCase):
    def run_on(self, engine: Path, *, expected: str | None) -> None:
        root = Root(engine)
        self.addCleanup(root.close)
        for name in ("first", "second"):
            agent = root.host()
            self.addCleanup(agent.close)
            job = agent.record("prepare", {"exe": str(QUICK), "target": name}) if name == "first" else None
            if job is None:
                # the same build again would be reused: the second process prepares a build of its own
                copy = root.root / "copy.exe"
                data = bytearray(QUICK.read_bytes())
                data[-1] ^= 1
                copy.write_bytes(data)
                job = agent.record("prepare", {"exe": str(copy), "target": name})
            done = agent.until_ended(job["job_id"])
            self.assertEqual("done", done["state"], json.dumps(done)[:1500])
            self.assertTrue(Path(done["project"]["gpr"]).is_file())
            self.assertGreater(done["verification"]["functions"], 0)
            self.assertIn(name, agent.record("job", {"id": job["job_id"]})["aliases"])
        probe = root.root / "probe"
        if expected is None:
            root.engine().call("create_project", directory=str(probe), name="analysis")
            self.assertTrue((probe / "analysis.gpr").is_file())
        else:
            engine = root.engine()
            with self.assertRaises(engine.Error) as caught:
                engine.call("create_project", directory=str(probe), name="analysis")
            self.assertEqual(expected, caught.exception.code)

    def test_status_adopt_doctor_and_stop_of_a_real_daemon(self):
        root = Root(NEW)
        self.addCleanup(root.close)
        agent = root.host()
        self.addCleanup(agent.close)
        self.assertEqual("not_running", agent.record("backend", {"action": "status"})["daemon"], "status starts nothing")
        job = agent.record("prepare", {"exe": str(QUICK), "target": "made"})
        done = agent.until_ended(job["job_id"])
        self.assertEqual("done", done["state"], json.dumps(done)[:1500])
        status = agent.record("backend", {"action": "status"})
        self.assertEqual("running", status["daemon"])
        self.assertTrue(status["ghidraVersion"])
        report = agent.record("backend", {"action": "doctor", "options": {"verbose": True}})
        self.assertEqual("running", report["sections"]["daemon"]["daemon"], report["sections"]["daemon"])
        self.assertTrue(report["sections"]["daemon"]["attached"])
        self.assertTrue(report["sections"]["engine"].get("hydraVersion"), report["sections"]["engine"])
        adopted = agent.record("prepare", {"action": "adopt", "path": done["project"]["gpr"], "exe": str(QUICK), "target": "adopted"})
        self.assertEqual("registered", adopted["state"], adopted)
        self.assertEqual((False, False), (adopted["copied"], adopted["imported"]), adopted)
        self.assertEqual("/" + QUICK.name, adopted["program"])
        agent.record("backend", {"action": "stop"})
        self.assertEqual("not_running", agent.record("backend", {"action": "status"})["daemon"])

    def test_the_engine_with_the_command(self):
        self.run_on(NEW, expected=None)

    def test_the_engine_before_the_command_falls_back_to_the_script(self):
        self.run_on(OLD, expected="unknown_command")


@needs_binary
@needs_engines
class ManyAgents(unittest.TestCase):
    def test_many_processes_preparing_one_target_get_one_job(self):
        root = Root(NEW)
        self.addCleanup(root.close)
        agents = [root.host() for _ in range(HOSTS)]
        for agent in agents:
            self.addCleanup(agent.close)
        before = threading.Barrier(len(agents))
        replies: list = [None] * len(agents)

        def start(index: int) -> None:
            before.wait()
            replies[index] = agents[index].record("prepare", {"exe": str(QUICK), "target": "agent%d" % index})

        threads = [threading.Thread(target=start, args=(index,)) for index in range(len(agents))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(300)
        self.assertNotIn(None, replies)
        jobs = {reply["job_id"] for reply in replies}
        self.assertEqual(1, len(jobs), replies)
        self.assertEqual(len(agents) - 1, sum(bool(reply.get("reused")) for reply in replies), replies)
        job_id = jobs.pop()
        # each process follows the job another may have started, to the same end
        ends = [agent.until_ended(job_id) for agent in agents]
        for end in ends:
            self.assertEqual("done", end["state"], json.dumps(end)[:1500])
        self.assertEqual(1, root.imports_finished())
        self.assertEqual(1, len(list((root.data / "preparation" / "jobs").iterdir())))
        registered = {name for name in json.loads(agents[0].call("job", {"id": job_id}))["aliases"]}
        self.assertEqual({"agent%d" % index for index in range(len(agents))}, registered)
        for index, agent in enumerate(agents):
            again = agent.record("prepare", {"exe": str(QUICK), "target": "agent%d" % index})
            self.assertTrue(again.get("reused"), again)
            self.assertEqual("configured", again["state"], again)


@needs_binary
@needs_engines
class Interrupted(unittest.TestCase):
    TARGET = "interrupted"

    def setUp(self):
        self.root = Root(NEW)
        self.addCleanup(self.root.close)
        self.agent = self.root.host()
        self.addCleanup(self.agent.close)

    def nothing_left(self, job: dict) -> None:
        self.root.drained()
        self.assertEqual([], self.root.programs_of(job["sha256"]), "the daemon still holds the interrupted program")
        gpr = Path(job["project_dir"]) / "project" / "analysis.gpr"
        if gpr.is_file():
            with engine_session(self.root.settings) as engine:
                opened = engine.call("open_project", path=str(gpr))
                try:
                    listing = engine.call("list", project=opened["id"], programsOnly=True, limit=50)
                    self.assertEqual([], [entry for entry in listing.get("entries", []) if entry.get("program")])
                finally:
                    engine.call("close_project", project=opened["id"])
        self.assertIn("no analysis target", self.agent.call("backend", {"action": "backups", "options": {"target": self.TARGET}}))

    def prepare_again(self, first: str) -> None:
        again = self.agent.record("prepare", {"exe": str(SLOW), "target": self.TARGET})
        self.assertNotEqual(first, again["job_id"], "the interrupted job must not be reused")
        self.assertFalse(again.get("reused"), again)
        done = self.agent.until_ended(again["job_id"], 900)
        self.assertEqual("done", done["state"], json.dumps(done)[:1500])

    def test_a_killed_rust_worker_leaves_no_program_and_preparing_again_works(self):
        job = self.agent.mid_import(self.root, SLOW, self.TARGET)
        os.kill(int(job["worker_pid"]), signal.SIGTERM)  # TerminateProcess: the worker gets no chance to clean up
        ended = self.agent.until_ended(job["job_id"], 120)
        self.assertEqual("interrupted", ended["state"], json.dumps(ended)[:1500])
        self.assertIn("worker exited", ended["error"])
        self.assertTrue(Path(ended["log_path"]).is_file(), "the log is retained")
        self.nothing_left(job)
        self.assertTrue(self.root.engine().call("ping").get("pong"), "the daemon survives a client that died mid-import")
        self.prepare_again(job["job_id"])

    def test_cancel_mid_import_leaves_no_program_and_preparing_again_works(self):
        job = self.agent.mid_import(self.root, SLOW, self.TARGET)
        self.agent.record("job", {"id": job["job_id"], "action": "cancel", "owner": job["owner_token"]})
        ended = self.agent.until_ended(job["job_id"], 180)
        self.assertEqual("cancelled", ended["state"], json.dumps(ended)[:1500])
        self.nothing_left(job)
        self.prepare_again(job["job_id"])


if __name__ == "__main__":
    unittest.main()
