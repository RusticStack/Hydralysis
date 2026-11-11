"""Corpus export of `hydralysis.exe` on the real engine at fixture scale: parity against the engine's own count, kill and resume,
cancel. `ghidra_query action=export` starts the job (the worker is the executable itself), `job` follows it, and the files it
writes are read under `<root>/exports/<id>/`.

Integration-gated: see engine_world. The executable port of the deleted test_engine_export.py.
"""

from __future__ import annotations

import json
import os
import signal
import time
import unittest
from pathlib import Path

from engine_world import TARGET_BINARY, World, needs_real_engine


@needs_real_engine
class EngineExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = World(Path(TARGET_BINARY), "export", "fixture")
        # The corpus size, counted independently of the export: the engine's own enumeration, page by page.
        cls.enumerated, cursor = [], ""
        while True:
            page = cls.world.ask("functions", limit=100, cursor=cursor)
            cls.enumerated.extend(item["address"] for item in page["functions"])
            cursor = page.get("next_cursor") or ""
            if not cursor:
                break

    @classmethod
    def tearDownClass(cls):
        cls.world.close()

    def start(self, options: dict) -> dict:
        return self.world.ask("export", options=options)

    def full(self, job_id: str) -> dict:
        """The job's own record, as the worker keeps it."""
        return json.loads((self.world.data / "exports" / job_id / "job.json").read_text(encoding="utf-8"))

    def rows_of(self, job_id: str) -> list:
        return [json.loads(line) for line in Path(self.full(job_id)["output_path"]).read_text(encoding="utf-8").splitlines()]

    def comparable(self, job_id: str) -> list:
        """The rows of a job without what names the job (its id, the header copy) or times it."""
        rows = []
        for row in self.rows_of(job_id):
            row = {key: value for key, value in row.items() if key not in ("job", "provenance")}
            if isinstance(row.get("result"), dict):
                row["result"].pop("query_s", None)
                row["result"].pop("engine", None)
            rows.append(row)
        return rows

    def test_the_expected_count_is_the_engines_internal_function_count(self):
        job = self.world.until_ended(self.start({"mode": "functions"})["id"])
        self.assertEqual(job["state"], "done", json.dumps(job)[-2000:])
        parity = job["parity"]
        self.assertGreater(len(self.enumerated), 0)
        self.assertEqual(parity["expected"], len(self.enumerated))
        self.assertEqual(parity["written"] + parity["failed"], parity["expected"])
        self.assertTrue(parity["ok"] and job["all_succeeded"] and job["complete"])
        snapshot = json.loads((self.world.data / "exports" / job["id"] / "snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(snapshot["keys"], self.enumerated)
        # The engine's total counts functions the enumeration does not: it can only be at least the internal count.
        total = parity["engine_function_total"]
        self.assertIsInstance(total, int)
        self.assertGreaterEqual(total, parity["expected"])
        self.assertEqual(parity["non_internal"], total - parity["expected"])

    def test_a_kill_at_half_and_a_resume_equal_an_uninterrupted_decompile_export(self):
        count = min(len(self.enumerated), 60)
        whole = self.world.until_ended(self.start({"mode": "decompile", "limit": count})["id"])
        self.assertEqual(whole["state"], "done", json.dumps(whole)[-2000:])
        self.assertEqual(whole["parity"]["expected"], count)
        # The second job differs only by its timeout, so it is not deduplicated onto the first.
        job = self.start({"mode": "decompile", "limit": count, "timeout_s": 31})
        output = Path(self.full(job["id"])["output_path"])
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            lines = len(output.read_text(encoding="utf-8").splitlines()) if output.exists() else 0
            if lines >= count // 2:
                break
            time.sleep(0.05)
        record = self.full(job["id"])
        if record["state"] == "done":
            self.skipTest("the export finished before it could be killed at 50%; the fixture is too small for this run")
        os.kill(int(record["worker_pid"]), signal.SIGTERM)  # the worker this test started
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = self.world.main.record("job", {"id": job["id"]})
            if status["state"] not in ("queued", "starting", "running", "cancelling"):
                break
            time.sleep(0.5)
        self.assertIn(status["state"], ("interrupted", "failed", "paused"), status)
        partial = len(output.read_text(encoding="utf-8").splitlines())
        self.assertLess(partial, count)
        self.assertGreater(partial, 0)
        resumed = self.world.until_ended(self.start({"resume": job["id"]})["id"])
        self.assertEqual(resumed["state"], "done", json.dumps(resumed)[-2000:])
        # The run is limited to count rows, so it is not "complete" (exhausted); parity is against the limit.
        self.assertTrue(resumed["parity"]["ok"] and resumed["limited"])
        self.assertEqual((resumed["all_succeeded"], resumed["failed"]), (whole["all_succeeded"], whole["failed"]))
        first, second = self.comparable(whole["id"]), self.comparable(resumed["id"])
        self.assertEqual([row["key"] for row in first], [row["key"] for row in second])
        self.assertEqual([(row["key"], row["state"], row.get("c_sha256"), row.get("body_sha256")) for row in first],
                         [(row["key"], row["state"], row.get("c_sha256"), row.get("body_sha256")) for row in second])

    def test_cancel_latency_on_the_engine(self):
        count = min(len(self.enumerated), 80)
        job = self.start({"mode": "decompile", "limit": count, "timeout_s": 32})
        output = Path(self.full(job["id"])["output_path"])
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if output.exists() and len(output.read_text(encoding="utf-8").splitlines()) >= 2:
                break
            time.sleep(0.05)
        started = time.monotonic()
        self.world.main.record("job", {"action": "cancel", "id": job["id"], "owner": job.get("owner_token", "")})
        final = self.world.until_ended(job["id"], 120)
        latency = time.monotonic() - started
        self.assertIn(final["state"], ("cancelled", "done"), final)
        self.assertLess(latency, 30.0)  # one bounded query (timeout_s 32 is the cap; a fixture function takes well under a second)


if __name__ == "__main__":
    unittest.main()
