"""A whole agent session on the Rust host, from a cold start with no daemon, starts no Python: `prepare`, `job`, `backend`, `ghidra_query`,
`ghidra_run`, `trace` and `runtime`, against a real engine.

After each call no process under the executable may be a Python interpreter. `java` and the
engine's decompiler are expected there: what is proved is the absence of Python, not of children. Then each of the engine paths starts
the daemon itself: `ghidra_query`, `ghidra_run` and `trace` each with no daemon up.

Set HYDRALYSIS_ORCH_REAL: these start a real daemon, which each test stops. JDK: JAVA_HOME.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import time
import unittest
from pathlib import Path

from test_engine_prepare_native import NEW, QUICK, Root, needs_engines
from test_mcp_differential import end_process, is_process
from test_mcp_native import needs_binary
from test_runtime_native import HY_FIXTURE, MARKER, PYTHON_NAMES, descendants


def read_json(path) -> dict:
    """A sealed record of the executable (`hy_core::sealed`), its seal taken off."""
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    value.pop("seal", None)
    return value


def write_json(path, value: dict) -> None:
    """VALUE as a sealed record, as the executable writes one: the SHA-256 of its canonical form (sorted keys, minimal separators,
    UTF-8) under `seal`, the previous version kept as `<file>.bak`, the file replaced whole."""
    path = Path(path)
    canonical = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    payload = json.dumps({**value, "seal": {"algo": "sha256", "value": hashlib.sha256(canonical).hexdigest()}}, indent=2).encode("utf-8")
    if path.is_file():
        path.with_name(path.name + ".bak").write_bytes(path.read_bytes())
    temp = path.with_name(path.name + ".tmp")
    temp.write_bytes(payload)
    temp.replace(path)

SCRIPT = "// a fixture of test_cold_session_native\nimport ghidra.app.script.GhidraScript;\npublic class Hello extends GhidraScript {\n    public void run() throws Exception { println(\"hello from a script\"); }\n}\n"


@needs_binary
@needs_engines
class ColdSession(unittest.TestCase):
    def setUp(self):
        self.world = Root(NEW)
        self.addCleanup(self.world.close)
        self.agent = self.world.host()
        self.addCleanup(self.agent.close)

    def no_python(self, label: str) -> None:
        names = {name.lower() for name in descendants(self.agent.server.process.pid)}
        self.assertFalse(PYTHON_NAMES & names, "%s started %s" % (label, names))

    def ask(self, tool: str, arguments: dict) -> str:
        text = self.agent.call(tool, arguments)
        self.assertNotIn("cannot start the python worker", text.lower(), (tool, arguments))
        self.no_python("%s %s" % (tool, arguments))
        return text

    def prepared(self, target: str = "quick") -> None:
        job = json.loads(self.ask("prepare", {"exe": str(QUICK), "target": target}))
        ended = self.agent.until_ended(job["job_id"])
        self.assertEqual(ended["state"], "done", json.dumps(ended)[:1500])
        self.no_python("the prepare job")
        # the prepared target gets a scripts folder, as a user's configuration gives it
        scripts = self.world.root / "scripts"
        scripts.mkdir(exist_ok=True)
        (scripts / "Hello.java").write_text(SCRIPT, encoding="utf-8")
        path = self.world.data / "targets.json"
        record = read_json(path)
        record["targets"][target]["scripts"] = str(scripts)
        write_json(path, record)

    def stop_daemon(self) -> None:
        self.assertIn("true", self.ask("backend", {"action": "stop", "force": True}).lower())
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and "running" in self.ask("backend", {"action": "status"}).split('"daemon"')[-1][:40]:
            time.sleep(0.5)

    def test_a_whole_session_starts_no_python(self):
        self.assertIn("hydra", self.ask("backend", {"action": "inspect"}).lower())
        self.ask("backend", {"action": "status"})
        self.ask("backend", {"action": "doctor"})
        self.prepared()
        listed = json.loads(self.ask("job", {}))
        self.assertTrue(listed)
        self.assertEqual(json.loads(self.ask("job", {"options": {"kind": "commit"}}))["jobs"], [])
        status = json.loads(self.ask("ghidra_query", {"target": "quick", "action": "status"}))
        self.assertEqual(status["target"]["name"], "quick")
        found = json.loads(self.ask("ghidra_query", {"target": "quick", "action": "functions", "limit": 3}))
        first = found["functions"][0]["address"]
        for action in ("function", "xrefs", "blocks", "pcode", "variables", "dossier"):
            reply = self.ask("ghidra_query", {"target": "quick", "action": action, "address": first, "limit": 3})
            self.assertNotRegex(reply, r"^[A-Za-z]*Error: ", action)
        self.ask("ghidra_query", {"target": "quick", "action": "types", "limit": 3})
        decompiled = self.ask("ghidra_query", {"target": "quick", "address": first})
        self.assertTrue(decompiled)
        ran = self.ask("ghidra_run", {"target": "quick", "script": "Hello"})
        self.assertIn("hello from a script", ran)
        # the trace tool and the runtime tool on the marked fixture
        self.assertTrue(self.ask("trace", {"action": "status"}))
        marked = self.world.root / "fixture.exe"
        marked.write_bytes(HY_FIXTURE.read_bytes() + MARKER)
        digest = hashlib.sha256(marked.read_bytes()).hexdigest()
        started = json.loads(self.ask("runtime", {"action": "spawn", "options": {"exe": str(marked), "sha256": digest,
                                                                                 "argv": ["hits", "1", str(self.world.root / "never")]}}))
        self.addCleanup(shutil.rmtree, str(self.world.root / "never"), ignore_errors=True)
        session, owner = started["session"], started["owner"]
        state = read_json(self.world.data / "runtime-sessions" / session / "state.json")
        target = (state["pid"], state["target_created_ms"])
        self.addCleanup(end_process, *target)
        self.ask("runtime", {"action": "status", "options": {"session": session}})
        self.ask("runtime", {"action": "detach", "options": {"session": session, "owner": owner, "force_tainted": True}})
        # A detach leaves the target running, so the test ends what it spawned. A running image cannot be deleted on Windows, so
        # the unlink also proves no other process was left running from it.
        end_process(*target)
        self.assertFalse(is_process(*target), "the fixture outlived the session")
        marked.unlink()
        self.ask("ghidra_query", {"target": "quick", "action": "stop"})

    def test_each_engine_path_starts_the_daemon_itself(self):
        self.prepared()
        calls = (("ghidra_query", {"target": "quick", "action": "functions", "limit": 1}),
                 ("ghidra_run", {"target": "quick", "script": "Hello"}),
                 ("trace", {"action": "status"}))
        for tool, arguments in calls:
            with self.subTest(tool):
                self.stop_daemon()
                self.agent.close()
                self.agent = self.world.host()
                self.ask(tool, arguments)
                self.ask("ghidra_query", {"target": "quick", "action": "functions", "limit": 1})
                self.assertTrue(json.loads(self.ask("backend", {"action": "status"})))


if __name__ == "__main__":
    unittest.main()
