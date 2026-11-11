"""`ghidra_query` on the Rust host against the Python server, on one world: the reply, the refusal, and what the engine was asked.

The world is `test_native_host.RunWorld`: the fake daemon behind a real socket. A call that starts a Python worker fails here; the
options of `diff`, bulk type imports and a batch from a file are checked natively too, before any job starts.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from recordings import Recording
from test_mcp_differential import children_of
from test_mcp_native import needs_binary
from test_native_host import PYTHON, RunWorld, asked, normal

ENTRY = "0x140001000"
# Clock, ids and the digest of a temporary path differ between two runs of the same call.
# `protocol`: the fake answers Python in-process and the host on the wire, and only the wire says 3.
MOVING = ("query_s", "script_s", "phases_ms", "boot_id", "pid", "protocol", "id", "seconds", "duration_s", "elapsed_s", "created_at", "updated_at", "last_used", "started_at")


def same(text: str, root: Path) -> str:
    """A reply with what legitimately moves taken out. JSON is compared by value, anything else by its words."""
    text = normal(text, root)
    # the agent a process is: its label and the view named after it
    text = re.sub(r"cli@[0-9a-f]{16}", "cli@<agent>", text)
    text = re.sub(r"[0-9a-f]{16}[^a-z0-9]+w-[0-9a-f]{10}", "<view>-<copy>", text)
    text = re.sub(r"rusticre:\d+", "rusticre:<pid>", text)
    text = re.sub(r"cli\.at\.[0-9a-f]{16}\.[0-9a-f]{10}", "cli.at.<agent>", text)
    text = re.sub(r'"(id|query_s|script_s)": ("[0-9a-f]{32}"|[0-9.]+)', lambda found: '"%s": "<moves>"' % found.group(1), text)
    try:
        decoded = json.loads(text)
    except ValueError:
        return text
    return json.dumps(_scrub(decoded), sort_keys=True, ensure_ascii=False, indent=1)


def _scrub(value):
    if isinstance(value, dict):
        return {key: _scrub(item) for key, item in value.items() if key not in MOVING}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str):
        return re.sub(r"[0-9a-f]{32}", "<hex>", value)
    return value


ANSWERS = [
    # every action of the tool's schema that answers at once, through the fake's own RusticQuery
    ("status", {"action": "status"}),
    ("status of the changes", {"action": "status", "options": {"show": "changes"}}),
    ("status of the queue", {"action": "status", "options": {"show": "queue"}}),
    ("status of the views", {"action": "status", "options": {"show": "views"}}),
    ("status of the lineage", {"action": "status", "options": {"show": "lineage"}}),
    ("decompile", {"address": ENTRY}),
    ("decompile by rva", {"action": "decompile", "address": "rva:0x1000"}),
    ("decompile by va", {"action": "decompile", "address": "va:" + ENTRY}),
    ("decompile capped", {"action": "decompile", "address": ENTRY, "options": {"max_characters": 10}}),
    ("function", {"action": "function", "address": ENTRY}),
    ("functions", {"action": "functions", "limit": 10}),
    ("functions containing", {"action": "functions", "contains": "fir", "limit": 10}),
    ("functions from a cursor", {"action": "functions", "cursor": "0x10", "limit": 10}),
    ("xrefs", {"action": "xrefs", "address": ENTRY, "limit": 5}),
    ("types", {"action": "types", "limit": 5}),
    ("type by path", {"action": "type", "options": {"path": "/a"}}),
    ("variables", {"action": "variables", "address": ENTRY}),
    ("dossier", {"action": "dossier", "address": ENTRY}),
    ("blocks", {"action": "blocks", "address": ENTRY}),
    ("pcode", {"action": "pcode", "address": ENTRY}),
    ("data", {"action": "data", "address": ENTRY, "limit": 5}),
    ("scan", {"action": "scan", "address": ENTRY, "options": {"mnemonic": "cmp"}, "limit": 5}),
    ("scan by a regular expression", {"action": "scan", "address": ENTRY, "options": {"regex": "^mov"}, "limit": 5}),
    ("scan by what only re reads", {"action": "scan", "address": ENTRY, "options": {"regex": "(?=mov)m(?!x)"}, "limit": 5}),
    ("vtables", {"action": "vtables", "address": ENTRY, "limit": 5}),
    ("vcalls", {"action": "vcalls", "address": ENTRY, "options": {"offset": "0xc0"}, "limit": 5}),
    ("writes", {"action": "writes", "address": ENTRY, "options": {"offset": "0x8"}, "limit": 5}),
    ("orphans", {"action": "orphans", "limit": 5}),
    ("on my view", {"action": "functions", "view": "alice", "options": {"view": "alice"}}),
    ("as an agent", {"action": "functions", "options": {"as": "alice"}}),
    ("on the master", {"action": "functions", "options": {"scope": "master"}}),
    ("following the head", {"action": "functions", "options": {"view": "alice", "follow": "head"}}),
    ("stop", {"action": "stop"}),
]
REFUSALS = [
    ("no target", {"target": ""}),
    ("unknown target", {"target": "nope", "action": "status"}),
    ("unknown action", {"action": "compile"}),
    ("limit under", {"action": "functions", "limit": 0}),
    ("limit over", {"action": "functions", "limit": 201}),
    ("limit not a number", {"action": "functions", "limit": "x"}),
    ("timeout over", {"action": "functions", "timeout_s": 301}),
    ("no address", {"action": "decompile"}),
    ("a symbol", {"action": "decompile", "address": "main"}),
    ("a bad cursor", {"action": "functions", "cursor": "main"}),
    ("no such name", {"address": "name:entry_dispatch"}),
    ("a bad hash", {"address": "hash:12"}),
    ("type with nothing", {"action": "type"}),
    ("status show unknown", {"action": "status", "options": {"show": "health"}}),
    ("status options unknown", {"action": "status", "options": {"since": "x", "state": "y", "bogus": 1}}),
    ("options not an object", {"action": "functions", "options": 3}),
    ("limit twice", {"action": "decompile", "address": ENTRY, "max_result_mb": 1, "options": {"max_result_mb": 2}}),
    ("address map path", {"action": "address_map", "options": {"path": 3}}),
    ("address map missing", {"action": "address_map"}),
    ("address map relative", {"action": "address_map", "options": {"path": "map.json"}}),
    ("scan without a filter", {"action": "scan", "address": ENTRY, "options": {"bogus": 1}}),
    ("a regular expression that does not compile", {"action": "scan", "address": ENTRY, "options": {"regex": "("}}),
    ("vcalls without an offset", {"action": "vcalls", "address": ENTRY}),
    ("writes without an offset", {"action": "writes", "address": ENTRY}),
    ("a reserved view", {"action": "functions", "options": {"view": "master"}}),
    ("an unsafe view", {"action": "functions", "options": {"view": "../up"}}),
    ("a view that is not text", {"action": "functions", "options": {"view": 3}}),
    ("edit of the master", {"action": "type_edit", "address": ENTRY, "options": {"scope": "master", "kind": "rename", "name": "x"}}),
    ("edit with no kind", {"action": "type_edit", "address": ENTRY, "options": {"source": "s"}}),
    ("edit with no revision", {"action": "type_edit", "address": ENTRY, "options": {"source": "cited", "kind": "rename", "name": "x"}}),
    ("edit with an old revision", {"action": "type_edit", "address": ENTRY, "options": {"source": "cited", "kind": "rename", "name": "x", "expect_revision": 999}}),
    ("revert of nothing", {"action": "type_edit", "options": {"kind": "revert", "ids": ["nope"], "expect_revision": 0}}),
    ("a regular expression too large", {"action": "scan", "address": ENTRY, "options": {"regex": "a{99999999999}"}}),
    ("a regular expression re refuses", {"action": "scan", "address": ENTRY, "options": {"regex": "a**"}}),
    ("diff with nothing to compare", {"action": "diff"}),
    ("diff against an unknown target", {"action": "diff", "options": {"against": "nope"}}),
    ("diff against a bad view", {"action": "diff", "options": {"against": "owned", "against_view": "-x"}}),
    ("diff with relative checks", {"action": "diff", "options": {"against": "owned", "checks": "checks.json"}}),
    ("an unhashable kind", {"action": "type_edit", "address": ENTRY, "options": {"kind": ["x"]}}),
    ("a relative corpus", {"action": "type_edit", "options": {"kind": "import_types", "source": "s", "corpus": "types.jsonl"}}),
    ("a corpus with a bad category", {"action": "type_edit", "options": {"kind": "import_types", "source": "s", "corpus": "C:/types.jsonl", "category": "/"}}),
    ("an archive that is not a gdt", {"action": "type_edit", "options": {"kind": "import_archive", "source": "s", "archive": "C:/types.jsonl"}}),
    ("a batch with a relative file", {"action": "type_edit", "options": {"kind": "batch", "source": "s", "file": "edits.json"}}),
    # The catalog names these two kinds; no route of either implementation dispatches them (docs/python-removal-inventory.md).
    ("an annotations export bundle", {"action": "type_edit", "options": {"kind": "export_bundle", "source": "s", "expect_revision": 0}}),
    ("an annotations import bundle", {"action": "type_edit", "options": {"kind": "import_bundle", "source": "s", "expect_revision": 0}}),
    # `exporting.start` and `normalized`: nothing is asked of the engine before these
    ("export options not an object", {"action": "export", "options": 3}),
    ("export unknown options", {"action": "export", "options": {"bogus": 1, "alpha": 2}}),
    ("export mode", {"action": "export", "options": {"mode": "c"}}),
    ("export limit", {"action": "export", "options": {"limit": 0}}),
    ("export timeout a boolean", {"action": "export", "options": {"timeout_s": True}}),
    ("export contains not text", {"action": "export", "options": {"contains": 3}}),
    ("export view", {"action": "export", "options": {"view": "../x"}}),
    ("export start a name", {"action": "export", "options": {"start": "main"}}),
    ("export types by range", {"action": "export", "options": {"mode": "types", "end": "0x1"}}),
    ("export end before start", {"action": "export", "options": {"start": "0x2", "end": "0x1"}}),
    ("export regex", {"action": "export", "options": {"regex": "("}}),
    ("export regex too large", {"action": "export", "options": {"regex": "a{99999999999}"}}),
    ("export out relative", {"action": "export", "options": {"out": "x.jsonl"}}),
    ("export resume a bad id", {"action": "export", "options": {"resume": "nope"}}),
    ("export resume no job", {"action": "export", "options": {"resume": "export-000000000000"}}),
    ("export of an unknown target", {"action": "export", "target": "nope"}),
]


@needs_binary
class Differential(RunWorld):
    def native_query(self, host, arguments: dict) -> tuple[bool, str]:
        reply = host.call("ghidra_query", {"target": "owned", **arguments})
        return bool(reply.get("isError")), reply["content"][0]["text"]

    def python_query(self, arguments: dict) -> tuple[bool, str]:
        from hydralysis import api
        arguments = {"target": "owned", **arguments}
        with patch("hydralysis.api._settings", return_value=self.settings), patch.dict(os.environ, self.environment):
            try:
                return False, api.call("ghidra_query", arguments)
            except Exception as error:  # the server's own catch
                return True, api.refusal_text("ghidra_query", arguments, error)

    def recording(self) -> Recording:
        return Recording(self, relocate={"ROOT": self.root})

    def python_side(self, arguments: dict) -> tuple:
        """Python's reply (taken as `same` takes it) and what it asked the engine: recorded under the label (`recordings`)."""
        before = len(self.daemon.calls)
        python_error, python_text = self.python_query(arguments)
        return python_error, same(python_text, self.root), asked(self.calls()[before:])

    def compare(self, calls):
        recording = self.recording()
        with self.host() as host:
            for label, arguments in calls:
                with self.subTest(label):
                    before = len(self.daemon.calls)
                    native_error, native_text = self.native_query(host, arguments)
                    native_calls = self.calls()[before:]
                    self.assertEqual([], children_of(host.process.pid), "a native ghidra_query started a worker")
                    python_error, python_text, python_calls = recording.reference(label, lambda: self.python_side(arguments))
                    self.assertEqual((python_error, same(python_text, self.root)), (native_error, same(native_text, self.root)))
                    self.assertEqual(python_calls, asked(native_calls))

    def test_every_answer_matches_the_python_server(self):
        self.compare(ANSWERS)

    def test_every_refusal_matches_the_python_server(self):
        self.compare(REFUSALS)

    def test_an_error_of_the_engine_matches(self):
        self.daemon.fail_script["functions"] = 2
        self.compare([("the script refuses", {"action": "functions"})])

    def test_an_edit_and_its_revision_match(self):
        """The same edit twice from the same revision: the second is refused the same way on both."""
        options = {"source": "cited test evidence", "kind": "rename", "name": "Theirs", "view": "bob", "expect_revision": 0}
        arguments = {"action": "type_edit", "address": ENTRY, "options": options}
        with self.host() as host:
            error, native = self.native_query(host, arguments)
            self.assertFalse(error, native)
            again = self.native_query(host, arguments)
            self.assertTrue(again[0], again[1])
            self.assertEqual([], children_of(host.process.pid), "a native type_edit started a worker")
        options["view"] = "carol"
        error, python = self.recording().reference("the edit", lambda: (lambda error, text: (error, same(text, self.root)))(*self.python_query(arguments)))
        self.assertFalse(error, python)
        self.assertEqual(same(python, self.root).replace("carol", "bob"), same(native, self.root))

    def test_the_files_an_edit_or_diff_reads_are_checked_the_same(self):
        """A batch file, a type corpus, a type archive and a checks table: each missing, unreadable or malformed."""
        corpus, archive, checks = (self.root / name for name in ("types.jsonl", "types.gdt", "checks.json"))
        corpus.write_text("{}\n", encoding="utf-8")
        archive.write_bytes(b"")
        checks.write_text("[]", encoding="utf-8")
        missing = str(self.root / "none.json")

        def edit(**options):
            return {"action": "type_edit", "options": {"source": "s", **options}}

        calls = [("a batch file that is missing", edit(kind="batch", file=missing))]
        for label, body in (("not JSON", b"[1,"), ("not UTF-8", b"\xff"), ("too large", b" " * (256 * 1024 + 1)),
                            ("not a list", b"{}"), ("an edit that is not an object", b"[1]")):
            path = self.root / ("batch-%d.json" % len(calls))
            path.write_bytes(body)
            calls.append(("a batch file " + label, edit(kind="batch", file=str(path))))
        calls += [
            ("a corpus that is missing", edit(kind="import_types", corpus=missing)),
            ("an archive that is missing", edit(kind="import_archive", archive=str(self.root / "none.gdt"))),
            ("an archive that is empty", edit(kind="import_archive", archive=str(archive))),
            ("checks that are missing", {"action": "diff", "options": {"against": "owned", "checks": missing}}),
        ]
        self.compare(calls)

    def test_an_address_map_imports_and_resolves_the_same(self):
        source = self.root / "map.json"
        source.write_text(json.dumps({"sha256": self.digest, "source": "the cited source",
                                      "entries": [{"name": "entry_dispatch", "hash": "0xAB", "rva": "0x1000"}]}), encoding="utf-8")
        self.compare([("import", {"action": "address_map", "options": {"path": str(source)}}),
                      ("import again", {"action": "address_map", "options": {"path": str(source)}}),
                      ("by name", {"address": "name:entry_dispatch"}),
                      ("by hash", {"address": "hash:0xab"})])


@needs_binary
@unittest.skipUnless(sys.platform == "win32", "uses the Windows process snapshot")
class ExportJob(RunWorld):
    """`ghidra_query action=export`: the worker is the host's own binary, and the Python reader accepts every file it writes."""

    def start(self, host, options: dict) -> dict:
        reply = host.call("ghidra_query", {"target": "owned", "action": "export", "options": options})
        self.assertFalse(reply.get("isError"), reply)
        self.assertFalse([name for name in children_of(host.process.pid) if "python" in name.lower()])
        return json.loads(reply["content"][0]["text"])

    def wait(self, host, job_id: str) -> dict:
        deadline = time.monotonic() + 60
        while True:
            record = json.loads(host.call("job", {"action": "status", "id": job_id})["content"][0]["text"])
            if record["state"] not in ("queued", "running", "cancelling") or time.monotonic() > deadline:
                return record
            time.sleep(0.2)

    def test_an_export_runs_in_the_host_and_python_reads_its_files(self):
        with self.host() as host:
            for mode in ("functions", "decompile"):
                with self.subTest(mode):
                    started = self.start(host, {"mode": mode})
                    self.assertTrue(started["owner_token"])
                    self.assertEqual(("export-", "starting"), (started["id"][:7], started["stage"]))
                    record = self.wait(host, started["id"])
                    self.assertEqual(("done", True, True), (record["state"], record["complete"], record["parity"]["ok"]), record)
                    path = Path(self.settings["root"]) / "exports" / started["id"] / "job.json"
                    full = json.loads(path.read_text(encoding="utf-8"))
                    if PYTHON:   # the Python reader accepts the files (it goes with the package)
                        from hydralysis import export_worker
                        export_worker.validate_completed(path, full)
                    rows = [json.loads(line) for line in Path(full["output_path"]).read_text(encoding="utf-8").splitlines()]
                    self.assertEqual((record["completed"], record["parity"]["expected"]), (len(rows), len(rows)))
                    self.assertTrue(rows and all(row["state"] == "done" and row["mode"] == mode for row in rows), rows)
                    again = self.start(host, {"mode": mode})
                    self.assertEqual((started["id"], True), (again["id"], again.get("reused")))
                    resumed = self.start(host, {"resume": started["id"]})
                    self.assertEqual((started["id"], True), (resumed["id"], resumed.get("reused")))

    def test_a_resume_right_after_the_last_record_waits_for_the_ending_worker(self):
        """The worker writes `done` and then closes its link and releases its run lock: a resume in between is not refused as
        "already running". The test fault holds the worker at that point until the resume is waiting."""
        pause = Path(self.settings["root"]) / "pause-after-last-record"
        pause.mkdir(parents=True)
        self.environment = {**self.environment, "HYDRALYSIS_TEST_MODE": "1",
                            "HYDRALYSIS_TEST_FAULT": "export.after_last_record:pause:%s" % pause}
        with self.host() as host:
            started = self.start(host, {"mode": "functions"})
            deadline = time.monotonic() + 60
            while not (pause / "reached").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue((pause / "reached").exists(), "the worker did not reach the point after its last record")
            record = self.wait(host, started["id"])
            self.assertEqual(("done", True), (record["state"], record["complete"]), record)
            self.assertFalse((pause / "go").exists(), "the worker is still held there, with its run lock")
            release = threading.Timer(1.0, lambda: (pause / "go").touch())
            release.start()
            self.addCleanup(release.cancel)
            begun = time.monotonic()
            resumed = self.start(host, {"resume": started["id"]})
            self.assertGreaterEqual(time.monotonic() - begun, 0.9, "the resume did not meet the held lock")
            self.assertEqual((started["id"], True, "done"), (resumed["id"], resumed.get("reused"), resumed["state"]), resumed)

    def test_a_resume_that_changes_the_recorded_limit_is_refused(self):
        with self.host() as host:
            # The world has one function an export selects (the other is internal): a limit of 1 reaches its end, so it is complete.
            started = self.start(host, {"mode": "functions", "limit": 1})
            record = self.wait(host, started["id"])
            self.assertEqual(("done", 1, True, False), (record["state"], record["completed"], record["complete"], record["limited"]), record)
            reply = host.call("ghidra_query", {"target": "owned", "action": "export", "options": {"resume": started["id"], "limit": 2}})
            self.assertTrue(reply.get("isError"))
            self.assertIn("resume cannot change the recorded export mode, filter, limit or timeout", reply["content"][0]["text"])


@needs_binary
@unittest.skipUnless(sys.platform == "win32", "uses the Windows process snapshot")
class StartsNoPython(RunWorld):
    def test_a_session_of_queries_starts_no_process_and_is_the_only_client(self):
        with self.host() as host:
            self.wire.commands.clear()
            for label, arguments in ANSWERS + REFUSALS:
                host.call("ghidra_query", {"target": "owned", **arguments})
                self.assertEqual([], children_of(host.process.pid), label)
            self.assertIn("script", {command for _, command in self.wire.commands})
            self.assertEqual({"rusticre:%d" % host.process.pid}, {client for client, _ in self.wire.commands})

    def test_with_no_daemon_the_launcher_refuses_and_no_worker_starts(self):
        self.wire.close()
        with self.host() as host:
            reply = host.call("ghidra_query", {"target": "owned", "action": "functions"})
            self.assertTrue(reply.get("isError"), reply)
            self.assertEqual([], children_of(host.process.pid))


if __name__ == "__main__":
    unittest.main()
