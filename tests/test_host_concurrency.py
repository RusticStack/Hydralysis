"""Agents sharing one target through their own Rust hosts, on the real engine, from a cold start. No host starts Python.

An agent is a host process, each with its own identity, as an MCP harness starts them. What is checked is what `test_concurrency` checks
through `QueryRunner`, one level up: nothing is corrupted (one import, one winner on a same-address edit, records that read back) and
nothing blocks (a query is answered while another agent prepares; nobody's call waits for another's to end). No duration is asserted.
"""

from __future__ import annotations

import json
import threading
import unittest
from pathlib import Path

from testlib import read_json
from test_engine_prepare_native import NEW, QUICK, Root, needs_engines
from test_mcp_native import needs_binary
from test_native_host import RunWorld
from test_runtime_native import PYTHON_NAMES, descendants

OTHER = Path(r"C:\Windows\System32\sort.exe")      # analysed from nothing while the others query


def together(work: list) -> list:
    """Run each callable on a thread of its own, released at once. Returns their results; the first exception raised is raised here."""
    results: list = [None] * len(work)
    errors: list = []
    gate = threading.Barrier(len(work))

    def run(index, one):
        gate.wait()
        try:
            results[index] = one()
        except BaseException as error:  # noqa: BLE001 - raised again on the test's thread
            errors.append(error)

    threads = [threading.Thread(target=run, args=(index, one)) for index, one in enumerate(work)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]
    return results


@needs_binary
@needs_engines
class AgentsTogether(unittest.TestCase):
    def setUp(self):
        self.world = Root(NEW)
        self.addCleanup(self.world.close)
        self.agents = [self.world.host() for _ in range(6)]
        for agent in self.agents:
            self.addCleanup(agent.close)

    def no_python(self) -> None:
        for agent in self.agents:
            names = {name.lower() for name in descendants(agent.server.process.pid)}
            self.assertFalse(PYTHON_NAMES & names, names)

    def prepare_race(self, agents: list, target: str, exe: Path) -> None:
        """Every agent asks for the same target at once. Each gets a job that ends done, or is told the target is ready."""

        def one(agent):
            job = agent.record("prepare", {"exe": str(exe), "target": target})
            return agent.until_ended(job["job_id"]) if job.get("job_id") else job

        for ended in together([lambda agent=agent: one(agent) for agent in agents]):
            self.assertIn(ended["state"], ("done", "configured"), json.dumps(ended)[:1500])

    def test_agents_on_one_target_neither_corrupt_nor_block(self):
        # Cold: no daemon, and three hosts race to start it through their own launchers.
        self.prepare_race(self.agents[:3], "quick", QUICK)
        self.no_python()
        daemons = {read_json_plain(self.world.data / "hydra" / "state" / "rusticre.json")["pid"]}
        self.assertEqual(len(daemons), 1)
        record = read_json(self.world.data / "targets.json")
        self.assertEqual(list(record["targets"]), ["quick"])
        first = self.agents[0].record("ghidra_query", {"target": "quick", "action": "functions", "limit": 3})["functions"][0]["address"]

        # Queries keep being answered while another agent prepares a second target and a third prepares the first again.
        prepared = threading.Event()
        answered_during = []

        def querying(agent):
            count = 0
            while not prepared.is_set() or count < 3:
                for action in ("functions", "xrefs", "function"):
                    reply = agent.record("ghidra_query", {"target": "quick", "action": action, "address": first, "limit": 3})
                    self.assertEqual(reply.get("program"), QUICK.name, json.dumps(reply)[:800])
                count += 1
                if not prepared.is_set():
                    answered_during.append(count)
            return count

        def preparing():
            try:
                self.prepare_race(self.agents[4:], "quick2", OTHER)
            finally:
                prepared.set()

        together([lambda agent=agent: querying(agent) for agent in self.agents[:4]] + [preparing])
        self.assertTrue(answered_during, "no query was answered while another agent prepared")
        self.no_python()
        self.assertEqual(sorted(read_json(self.world.data / "targets.json")["targets"]), ["quick", "quick2"])

        # Each agent's first view at once: its own edit, its own name, and one base between them (`SingleBase`).
        def own(index):
            agent = self.agents[index]
            options = {"source": "cited: test_host_concurrency", "kind": "rename", "name": "mine_%d" % index, "view": "own%d" % index, "expect_revision": 0}
            agent.record("ghidra_query", {"target": "quick", "action": "type_edit", "address": first, "options": options})
            return agent.record("ghidra_query", {"target": "quick", "action": "function", "address": first, "options": {"view": "own%d" % index}})["function"]["name"]

        self.assertEqual(together([lambda index=index: own(index) for index in range(4)]), ["mine_%d" % index for index in range(4)])
        bases = [path for path in self.world.data.rglob("base-*") if path.is_dir()]
        self.assertEqual(len(bases), 1, bases)

        # A same-address edit of one view from four hosts at the same revision: one winner, the others told.
        def editing(index):
            options = {"source": "cited: test_host_concurrency", "kind": "rename", "name": "race_%d" % index, "view": "race", "expect_revision": 0}
            return self.agents[index].call("ghidra_query", {"target": "quick", "action": "type_edit", "address": first, "options": options})

        replies = together([lambda index=index: editing(index) for index in range(4)])
        wins = [reply for reply in replies if not reply.startswith(("RuntimeError", "ValueError"))]
        self.assertEqual(len(wins), 1, [reply[:400] for reply in replies])
        store_before = self.agents[0].record("ghidra_query", {"target": "quick", "action": "status", "options": {"show": "changes", "view": "race"}})
        self.assertIn("race_", json.dumps(store_before))
        seen ={agent.record("ghidra_query", {"target": "quick", "action": "function", "address": first, "options": {"view": "race"}})["function"]["name"] for agent in self.agents[:4]}
        self.assertEqual(len(seen), 1, seen)
        self.assertRegex(seen.pop(), r"race_\d")

        self.no_python()
        # The records read back, and the one daemon stayed the one.
        self.assertEqual(read_json_plain(self.world.data / "hydra" / "state" / "rusticre.json")["pid"], next(iter(daemons)))
        self.assertEqual(sorted(read_json(self.world.data / "targets.json")["targets"]), ["quick", "quick2"])


def read_json_plain(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def script_action(fields: dict) -> str | None:
    """The RusticQuery action a `script` call to the engine carries, or None when it is not one."""
    if fields.get("script") != "RusticQuery.java":
        return None
    args = fields.get("args") or ()
    try:
        body = str(args[0])
        if body.startswith("@"):
            body = Path(body[1:]).read_text(encoding="utf-8")
        action = json.loads(body).get("action")
    except (IndexError, OSError, ValueError, AttributeError):
        return None
    return action if isinstance(action, str) else None


@needs_binary
class KilledMidEdit(RunWorld):
    def test_a_host_killed_holding_the_views_lock_mid_edit_does_not_block_the_next_edit(self):
        """The Rust path's `test_concurrency` case: the fake holds the edit's engine step, which runs with the view's lock held."""
        held, release = threading.Event(), threading.Event()

        def hold(fields):
            if script_action(fields) == "apply_overlays" and not release.is_set():
                held.set()
                release.wait(120)

        self.wire.before["script"] = hold
        self.addCleanup(release.set)
        address = "0x140001000"
        edit = {"target": "owned", "action": "type_edit", "address": address}
        options = {"source": "cited test evidence", "kind": "rename", "view": "killed", "expect_revision": 0}
        doomed = self.host()
        doomed.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
        doomed.send({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "ghidra_query", "arguments": {**edit, "options": {**options, "name": "Doomed"}}}})
        self.assertTrue(held.wait(60), "the edit never reached its engine step")
        doomed.process.kill()
        doomed.process.wait()
        doomed.process.stdin.close()
        doomed.process.stdout.close()
        release.set()
        with self.host() as survivor:
            reply = survivor.call("ghidra_query", {**edit, "options": {**options, "name": "Survivor"}})
            self.assertFalse(reply.get("isError"), reply)
            self.assertEqual(json.loads(reply["content"][0]["text"])["revision"], 1, "the killed edit recorded nothing")


if __name__ == "__main__":
    unittest.main()
