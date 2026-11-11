"""Views through `hydralysis.exe`, part two: what `test_views_native` left, ported from the deleted `tests/test_views.py` (b8dd152).

The merge spelled as a publish to a view; records merged from a published one (MergedFrom); records added while a changeset waits
(LateRecords); the conflicts `take_mine` settles (DeadEnds); 24 publishers (Storm); publish workers killed while they lead
(Processes); per-agent views (`options.as`, the default id `<client>@<boot id>`, `HYDRALYSIS_AGENT_ID`, orphans and adoption); and
agents in separate processes (AgentProcesses). Every caller is a real `hydralysis mcp` process, every publish runs in the
executable's own `publish-job` worker, and what the old tests read with Python helpers is read here from the files the executable
writes under its data root (`lineages/L-*/CURRENT.log`, `gen/NNNN/MANIFEST.json`, `done/<csid>.json`, `views/<name>.json`). Each test
names the case it ports in its own name.
"""

from __future__ import annotations

import ctypes
import json
import os
import threading
import time
import unittest
from ctypes import wintypes
from pathlib import Path

from test_mcp_native import Host
from test_views_native import A, B, C, ViewWorld, payload

# the caller's identity comes from these when they are set; a test that is about identity starts its hosts without them
CLEAN_IDENTITY = {"HYDRALYSIS_HARNESS": "", "RUSTICRE_HARNESS": "", "HYDRALYSIS_AGENT_ID": "", "RUSTICRE_AGENT_ID": "",
                  "HYDRALYSIS_TEST_MODE": "", "HYDRALYSIS_TEST_FAULT": ""}


def address(index: int) -> str:
    return hex(0x140010000 + index * 0x100)


def fun(where: str) -> str:
    return "FUN_" + where.removeprefix("0x")


# ---- processes: only the workers of this test's own hosts are ever looked at or ended ------------------------------------------
_kernel = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None
if _kernel is not None:
    _kernel.OpenProcess.restype = wintypes.HANDLE
    _kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]


def _image(handle) -> str:
    size = wintypes.DWORD(1024)
    buffer = ctypes.create_unicode_buffer(1024)
    if not _kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
        return ""
    return buffer.value


def alive(pid: int) -> bool:
    """Whether PID is a running `hydralysis` process (a pid reused by something else is not)."""
    handle = _kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        running = _kernel.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 259  # STILL_ACTIVE
        return bool(running) and Path(_image(handle)).stem.lower().startswith("hydralysis")
    finally:
        _kernel.CloseHandle(handle)


def terminate(pid: int) -> bool:
    """TerminateProcess on a `hydralysis` worker this test started: it gets no chance to clean up."""
    handle = _kernel.OpenProcess(0x0001 | 0x1000, False, pid)  # PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        if not Path(_image(handle)).stem.lower().startswith("hydralysis"):
            return False
        return bool(_kernel.TerminateProcess(handle, 1))
    finally:
        _kernel.CloseHandle(handle)


class ConcurrentHost(Host):
    """A host whose replies are matched by id, so several threads can call it at once (two sub-agents of one MCP server)."""

    def __init__(self, extra_env: dict | None = None):
        self.replies: dict = {}
        self.ready = threading.Condition()
        self.sending = threading.Lock()
        super().__init__(extra_env)

    def _pump(self):
        for line in self.process.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            with self.ready:
                self.replies[message.get("id")] = message
                self.ready.notify_all()
        with self.ready:
            self.replies["<closed>"] = True
            self.ready.notify_all()

    def request(self, method: str, params: dict | None = None, timeout: float = 120.0) -> bytes:
        with self.sending:
            self.counter += 1
            ident = self.counter
            message = {"jsonrpc": "2.0", "id": ident, "method": method}
            if params is not None:
                message["params"] = params
            self.send(message)
        deadline = time.monotonic() + timeout
        with self.ready:
            while ident not in self.replies:
                left = deadline - time.monotonic()
                if left <= 0 or "<closed>" in self.replies:
                    raise AssertionError("no reply to %s" % method)
                self.ready.wait(min(left, 0.5))
            return json.dumps(self.replies.pop(ident)).encode("utf-8")


class AgentsWorld(ViewWorld):
    """ViewWorld plus what the old tests read with Python helpers, read from the executable's files, and more host processes."""

    def setUp(self):
        super().setUp()
        self.data = Path(self.settings["root"])
        self.hosts: list = []

    # ---- more callers -----------------------------------------------------------------------------------------------------
    def spawn(self, client: str | None = None, env: dict | None = None, kind=Host) -> Host:
        """Another `hydralysis mcp` process on the same data root; CLIENT is the `clientInfo.name` its `initialize` gives."""
        host = kind({"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config), "HYDRALYSIS_WORKER_IDLE_S": "60",
                     **CLEAN_IDENTITY, **(env or {})})
        self.addCleanup(host.close)
        self.hosts.append(host)
        if client is not None:
            reply = json.loads(host.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                           "clientInfo": {"name": client, "version": "1"}}))
            self.assertIn("result", reply, reply)
            host.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return host

    def call_in(self, host: Host, agent: str | None, action: str, address: str = "", target: str = "owned", **options) -> tuple[bool, dict]:
        if agent is not None:
            options["as"] = agent
        arguments = {"target": target, "action": action, "timeout_s": 120}
        if address:
            arguments["address"] = address
        if options:
            arguments["options"] = options
        reply = host.call("ghidra_query", arguments)
        return bool(reply.get("isError")), payload(reply)

    def job_in(self, host: Host, sealed: dict, seconds: float = 180) -> dict:
        deadline = time.monotonic() + seconds
        while True:
            record = payload(host.call("job", {"id": sealed["id"]}))
            if record.get("state") not in ("queued", "running") or time.monotonic() > deadline:
                return record
            time.sleep(0.05)

    # ---- what is on disk ----------------------------------------------------------------------------------------------------
    def lineage(self) -> Path:
        found = sorted((self.data / "lineages").glob("L-*"))
        self.assertEqual(len(found), 1, found)
        return found[0]

    def rows(self) -> list:
        if not sorted((self.data / "lineages").glob("L-*")):
            return []  # no publish yet: the lineage is made by the first one that needs it
        text = (self.lineage() / "CURRENT.log").read_text(encoding="utf-8")
        # a line is `crc32-hex8 SP json` (hy_core::appendlog)
        return [json.loads(line.split(" ", 1)[1]) for line in text.splitlines() if line.strip()]

    def head(self) -> int:
        return self.rows()[-1]["gen"]

    def manifest(self, generation: int) -> dict:
        body = json.loads((self.lineage() / "gen" / ("%04d" % generation) / "MANIFEST.json").read_text(encoding="utf-8"))
        return body["value"] if "changesets" not in body and isinstance(body.get("value"), dict) else body

    def done(self, csid: str) -> dict | None:
        path = self.lineage() / "done" / (csid + ".json")
        if not path.is_file():
            return None
        body = json.loads(path.read_text(encoding="utf-8"))
        return body["value"] if "outcome" not in body and isinstance(body.get("value"), dict) else body

    def outcome(self, view: str, csid: str) -> str | None:
        """The outcome `status show=queue` gives a changeset once it is decided, None while it is not (a conflict leaves no
        `done/<csid>.json`; the queue answer is the one place every decision is named)."""
        changeset = self.ok("status", view=view, show="queue", csid=csid).get("changeset") or {}
        return changeset.get("outcome") if changeset.get("state") == "done" else None

    def order(self) -> list:
        """The changesets in CURRENT.log order."""
        return [item["csid"] for row in self.rows() for item in row.get("changesets") or []]

    def record_files(self) -> list:
        folder = self.lineage() / "views"
        return sorted(path for path in folder.glob("*.json")) if folder.is_dir() else []

    def view_record(self, name: str) -> dict:
        body = json.loads((self.lineage() / "views" / (name + ".json")).read_text(encoding="utf-8"))
        return body["value"] if "agent" not in body and isinstance(body.get("value"), dict) else body

    def tree(self, folder: Path) -> dict:
        return {str(path.relative_to(folder)): path.stat().st_size for path in sorted(folder.rglob("*")) if path.is_file()}

    def k12(self, expect_changesets: list) -> None:
        """K12: the log is linear; each generation is its parent plus the changesets its manifest lists; none is applied twice."""
        rows = self.rows()
        self.assertEqual([row["seq"] for row in rows], list(range(1, len(rows) + 1)))
        self.assertEqual([row["gen"] for row in rows], list(range(len(rows))), "the generations of CURRENT.log are not consecutive")
        parent, seen, ids = 0, [], []
        for row in rows[1:]:
            manifest = self.manifest(row["gen"])
            self.assertEqual(manifest["base"]["generation"], parent, "generation %s is not a child of %s" % (row["gen"], parent))
            self.assertEqual(manifest["changesets"], [item["csid"] for item in row["changesets"]])
            seen.extend(manifest["changesets"])
            ids.extend(manifest["store"]["ids"])
            parent = row["gen"]
        self.assertEqual(len(seen), len(set(seen)), "a changeset was applied twice")
        self.assertEqual(sorted(seen), sorted(expect_changesets))
        self.assertEqual(len(ids), len(set(ids)), "a record is in two generations")


# ---- Merge: kind=publish to=<view> ---------------------------------------------------------------------------------------------
class MergeToView(AgentsWorld):
    def test_a_publish_to_a_view_is_the_same_merge_in_the_other_direction(self):
        self.edit("One", A, view="src")
        merged = self.ok("type_edit", kind="publish", view="src", to="dst", expect_revision=0)
        self.assertEqual(merged["merged"], 1)
        self.assertEqual(self.name_of(A, "dst"), "One")
        self.assertEqual(self.name_of(A), fun(A), "a publish to a view does not touch the master")
        self.assertIn([row["gen"] for row in self.rows()], ([], [0]), "a publish to a view made a generation")


# ---- MergedFrom ----------------------------------------------------------------------------------------------------------------
class MergedFrom(AgentsWorld):
    """A record is matched by the id it was merged from: view one published X; view two holds Y, merged from X."""

    def setup_merged(self) -> tuple:
        x = self.edit("Shared", A, view="one")["overlay_id"]
        error, merged = self.merge("one", "two")
        self.assertFalse(error, merged)
        self.assertEqual(merged["merged"], 1)
        (y,) = self.pending("two")
        self.assertNotEqual(x, y)
        self.assertEqual(self.publish("one")["generation"], 1)
        self.assertIn(x, self.manifest(1)["store"]["ids"])
        self.assertNotIn(x, self.manifest(1)["store"]["merged_from_ids"])
        return x, y

    def test_a_record_merged_from_a_published_one_is_skipped_by_the_leader(self):
        _, y = self.setup_merged()
        result = self.publish("two")
        self.assertEqual((result["outcome"], result["generation"], result["record_outcomes"]), ("skipped", None, {y: "skipped"}))
        self.assertEqual([row["gen"] for row in self.rows()], [0, 1])

    def test_a_record_merged_from_a_published_one_is_dropped_by_the_rebase(self):
        _, y = self.setup_merged()
        error, result = self.rebase("two")
        self.assertFalse(error, result)
        self.assertEqual((result["dropped_in_master"], result["converged"], result["kept"]), ([y], [], []))
        self.assertEqual(self.pending("two"), [])


# ---- LateRecords ---------------------------------------------------------------------------------------------------------------
class LateRecords(AgentsWorld):
    """A record added to a view while its changeset waits, then another view's publish decided first: the remainder is classified
    against the generations the base would jump over."""

    def extra_settings(self) -> dict:
        return {"publish_batch_max": 1}  # two generations decided by one leader, which a batch would make one

    def late_scenario(self) -> tuple:
        """View two seals on A; view one seals on B, then renames A while its changeset waits. The leader publishes two's changeset
        as generation 1 and one's as generation 2 (rebased)."""
        self.edit("TwoName", A, view="two")
        self.edit("OneB", B, view="one")
        release = self.hold()
        sealed_two = self.seal("two")
        self.assertTrue(release.entered.wait(60), "the leader did not start")
        sealed_one = self.seal("one")
        late = self.edit("OneLate", A, view="one")["overlay_id"]
        self.let_go(release)
        self.assertEqual(self.job(sealed_two)["result"]["generation"], 1)
        result = self.job(sealed_one)["result"]
        self.assertEqual((result["outcome"], result["generation"]), ("rebased", 2))
        self.assertEqual(self.name_of(A), "TwoName")  # the master
        return sealed_one, late

    def test_the_base_does_not_jump_over_a_generation_the_remaining_records_were_never_checked_against(self):
        _, late = self.late_scenario()
        self.assertEqual(self.pending("one"), [late])
        reply = self.ok("decompile", A, view="one")
        self.assertEqual(reply["base"]["generation"], 0)  # not 2
        self.assertEqual(reply["stale"]["head"], 2)
        body = self.refused("type_edit", C, kind="rename", name="More", source="cited", view="one", expect_revision=self.revision("one"))
        self.assertEqual(body["error"], "stale_view")
        self.assertEqual([item["generation"] for item in body["editors"]], [1, 2])

    def test_rebase_lists_the_late_record_as_a_conflict_and_take_mine_works(self):
        self.late_scenario()
        error, listed = self.rebase("one")
        self.assertFalse(listed["ok"], listed)  # a conflict is an answer, not a refused call
        self.assertEqual(listed["outcome"], "conflict")
        conflict = listed["conflicts"][0]
        self.assertEqual((conflict["subject"], conflict["theirs"], conflict["mine"]), ("address:" + A, "TwoName", "OneLate"))
        self.assertEqual([item["generation"] for item in conflict["editors"]], [1])  # generation 2 did not touch A
        error, kept = self.rebase("one", resolve={"address:" + A: "take_mine"})
        self.assertFalse(error, kept)
        self.assertEqual((kept["outcome"], kept["to_generation"]), ("resolved", 2))
        self.assertEqual(self.names([A, B], "one"), {A: "OneLate", B: "OneB"})
        self.assertEqual(self.publish("one")["outcome"], "applied")
        self.assertEqual(self.names([A, B]), {A: "OneLate", B: "OneB"})

    def test_rebase_keep_drops_the_late_record(self):
        self.late_scenario()
        error, done = self.rebase("one", resolve={"address:" + A: "keep"})
        self.assertFalse(error, done)
        self.assertEqual((done["outcome"], len(done["dropped_keep"])), ("resolved", 1))
        self.assertEqual(self.pending("one"), [])
        self.assertEqual(self.names([A, B], "one"), {A: "TwoName", B: "OneB"})

    def test_the_conflict_of_a_publish_names_a_rebase_call_that_works(self):
        self.late_scenario()
        body = self.publish("one")
        self.assertEqual(body["error"], "publish_conflict", body)
        call = body["next"]["options"]
        self.assertEqual((call["kind"], call["expect_revision"]), ("rebase", self.revision("one")))
        self.assertEqual(sorted(call["resolve"]), ["address:" + A])
        error, done = self.rebase("one", resolve={subject: "take_mine" for subject in call["resolve"]})
        self.assertFalse(error, done)
        self.assertTrue(done["rebased"])
        self.assertEqual(self.publish("one")["outcome"], "applied")

    def test_a_view_with_nothing_left_still_moves_to_the_generation_it_published(self):
        self.edit("TwoName", A, view="two")
        self.edit("OneB", B, view="one")
        release = self.hold()
        sealed_two = self.seal("two")
        self.assertTrue(release.entered.wait(60))
        sealed_one = self.seal("one")
        self.let_go(release)
        self.job(sealed_two)
        self.assertEqual(self.job(sealed_one)["result"]["generation"], 2)
        reply = self.ok("decompile", B, view="one")
        self.assertEqual(reply["base"]["generation"], 2)
        self.assertNotIn("stale", reply)


# ---- DeadEnds ------------------------------------------------------------------------------------------------------------------
class DeadEnds(AgentsWorld):
    """`take_mine` settles every kind of conflict, and `rebase` does not answer `up_to_date` while a record still conflicts.

    The old test gave a record a second effect by rewriting the view store. A rename through the executable has one effect, and the
    store is a sealed snapshot plus an append log the executable caches, so the second effect is put where it comes from instead:
    the fake engine's report of the first application of that rename (what an engine whose rename also changed another field says)."""

    def with_second_effect(self, name: str, **effect) -> None:
        """The first `apply_overlays` that renames something to NAME reports EFFECT as well."""
        used = []

        def rewrite(fields, result):
            if used or not isinstance(result, dict) or "output" not in result:
                return result
            try:
                out = json.loads(result["output"])
            except ValueError:
                return result
            changed = False
            for row in out.get("effects") or []:
                if row["effects"] and row["effects"][0].get("field") == "name" and row["effects"][0].get("after") == name:
                    row["effects"] = row["effects"] + [effect]
                    changed = True
            if not changed:
                return result
            used.append(True)
            return {**result, "output": json.dumps(out) + "\n"}
        self.wire.rewrites["script"] = rewrite

    def test_a_partially_converged_record_is_settled_by_take_mine(self):
        self.with_second_effect("X", subject="address:" + B, field="name", before=fun(B), after="Y")
        record = self.edit("X", A, view="two")["overlay_id"]
        self.assertEqual(self.name_of(A, "two"), "X")  # the read applies the record and records its effects
        self.wire.rewrites.pop("script", None)
        self.edit("Y", B, view="one")
        self.assertEqual(self.publish("one")["outcome"], "applied")  # the master now holds B = Y, the second effect's `after`
        error, listed = self.rebase("two")
        self.assertFalse(listed["ok"], listed)  # a conflict is an answer, not a refused call
        self.assertEqual((listed["outcome"], listed["conflicts"][0]["reason"]), ("conflict", "partially_converged"))
        error, done = self.rebase("two", resolve={"address:" + B: "take_mine"})
        self.assertFalse(error, done)
        self.assertEqual((done["outcome"], done["reanchored"]), ("resolved", [record]))
        self.assertEqual(self.publish("two")["outcome"], "applied")
        self.assertEqual(self.names([A, B]), {A: "X", B: "Y"})

    def test_a_chain_conflict_on_an_up_to_date_view_is_listed_and_settled_by_take_mine(self):
        self.with_second_effect("X", subject="address:" + A, field="name", before="Z", after="X")
        record = self.edit("X", A, view="one")["overlay_id"]
        self.assertEqual(self.name_of(A, "one"), "X")
        self.wire.rewrites.pop("script", None)
        body = self.publish("one")
        self.assertEqual(body.get("error"), "publish_conflict", body)
        self.assertEqual(body["conflicts"][0]["reason"], "chain")
        # the view is on the head generation: the old answer here was `up_to_date`, a dead end
        error, listed = self.rebase("one")
        self.assertFalse(listed["ok"], listed)  # a conflict is an answer, not a refused call
        self.assertEqual((listed["outcome"], listed["conflicts"][0]["reason"]), ("conflict", "chain"))
        error, done = self.rebase("one", resolve={"address:" + A: "take_mine"})
        self.assertFalse(error, done)
        self.assertEqual((done["rebased"], done["outcome"], done["reanchored"]), (True, "resolved", [record]))
        self.assertEqual(self.publish("one")["outcome"], "applied")
        self.assertEqual(self.rebase("one")[1]["outcome"], "up_to_date")

    def test_an_up_to_date_view_with_records_that_do_not_conflict_is_still_up_to_date(self):
        self.edit("X", A, view="one")
        self.assertEqual(self.rebase("one")[1]["outcome"], "up_to_date")
        self.publish("one")
        self.edit("More", B, view="one")
        self.assertEqual(self.rebase("one")[1]["outcome"], "up_to_date")


# ---- Storm ---------------------------------------------------------------------------------------------------------------------
class Storm(AgentsWorld):
    """24 publishers (K12, K16, K13), spread over four host processes; every publish is its own worker process."""

    PUBLISHERS = 24
    HOSTS = 4

    def extra_settings(self) -> dict:
        return {"publish_batch_max": 1}  # one changeset per generation: 24 linear generations, and 6 winners on 6 subjects

    def run_publishers(self, plan: list) -> dict:
        """PLAN: (view, address, name) rows. Each host edits and seals its share at once with the others; then every job is awaited."""
        hosts = [self.host] + [self.spawn() for _ in range(self.HOSTS - 1)]
        shares = [plan[index::self.HOSTS] for index in range(self.HOSTS)]
        sealed, outcomes, errors = {}, {}, []

        def publisher(host, share):
            try:
                for view, where, name in share:
                    error, status = self.call_in(host, None, "status", view=view)
                    revision = status["overlays"]["revision"]
                    error, edited = self.call_in(host, None, "type_edit", where, kind="rename", name=name, source="cited test evidence",
                                                 view=view, expect_revision=revision)
                    if error:
                        errors.append((view, edited))
                        return
                for view, _, _ in share:
                    error, status = self.call_in(host, None, "status", view=view)
                    error, seal = self.call_in(host, None, "type_edit", kind="publish", confirm_one_way_upgrade=True, view=view,
                                               expect_revision=status["overlays"]["revision"])
                    if error:
                        errors.append((view, seal))
                        return
                    sealed[view] = seal
                for view, _, _ in share:
                    record = self.job_in(host, sealed[view])
                    outcomes[view] = (sealed[view]["csid"], record.get("result") or record.get("error_payload") or record)
            except BaseException as error:  # noqa: BLE001 - reported below
                errors.append(("host", repr(error)))
        threads = [threading.Thread(target=publisher, args=(host, share)) for host, share in zip(hosts, shares)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(300)
        self.assertFalse(any(thread.is_alive() for thread in threads), "a publisher did not finish")
        self.assertEqual(errors, [])
        return outcomes

    def k16(self, plan: list, outcomes: dict) -> list:
        """K16: fold the changesets in CURRENT.log order against a model of the names; the model equals the head."""
        by_view = {view: (where, name) for view, where, name in plan}
        model, applied = {}, []
        for csid in self.order():
            view = next(view for view, (c, _) in outcomes.items() if c == csid)
            where, name = by_view[view]
            self.assertEqual(model.get(where, fun(where)), fun(where), "the engine applied a changeset the model rejects: %s" % view)
            model[where] = name
            applied.append(view)
        for view, (_, result) in outcomes.items():
            if view not in applied:
                self.assertEqual(result.get("error"), "publish_conflict", (view, result))
                self.assertNotEqual(self.pending(view), [], "a rejected changeset's records must stay pending")
        for where in {item[1] for item in plan}:
            self.assertEqual(self.name_of(where), model.get(where, fun(where)))
        return applied

    def test_24_publishers_on_24_subjects_make_24_linear_generations(self):
        plan = [("v%02d" % index, address(index), "Name%02d" % index) for index in range(self.PUBLISHERS)]
        outcomes = self.run_publishers(plan)
        self.assertEqual({view: result.get("outcome") in ("applied", "rebased") for view, (_, result) in outcomes.items()},
                         {view: True for view, _, _ in plan}, {view: result for view, (_, result) in outcomes.items() if "outcome" not in result})
        self.assertEqual(self.head(), self.PUBLISHERS)
        self.lineage()  # 24 first publishers made one lineage
        self.k12([csid for csid, _ in outcomes.values()])
        self.assertEqual(sorted(self.k16(plan, outcomes)), sorted(view for view, _, _ in plan))
        for view, _, _ in plan:  # every view was finalized in its own store, once
            self.assertEqual(self.status(view)["overlays"]["committed"], 1, view)
            self.assertEqual(self.pending(view), [], view)

    def test_24_publishers_on_6_subjects_exactly_one_per_subject_wins_and_the_model_agrees(self):
        plan = [("w%02d" % index, address(index % 6), "Winner%02d" % index) for index in range(self.PUBLISHERS)]
        outcomes = self.run_publishers(plan)
        applied = self.k16(plan, outcomes)
        self.assertEqual(len(applied), 6)  # one winner per subject
        in_log = set(self.order())
        self.assertEqual({view: result for view, (csid, result) in outcomes.items() if csid in in_log and result.get("error")}, {},
                         "a changeset is in the log but its publisher was told it failed")
        self.k12([csid for csid, result in outcomes.values() if result.get("error") is None])
        self.assertEqual(self.head(), 6)
        for view, (csid, result) in outcomes.items():
            if view not in applied:
                self.assertEqual(self.outcome(view, csid), "conflict")
                self.assertTrue(result["conflicts"][0]["editors"])

    def test_a_reader_and_an_unrelated_view_never_wait_for_the_leader(self):
        """K13: while the leader is stopped inside its build, a read of the master, a read and an edit of another view, an edit of a
        new view, the sealing of a new changeset and `status show=queue` all complete.

        The leader is stopped by the executable's own fault point (`publish.after_fork:pause:<folder>`), in a host whose publish
        workers carry it; the fake engine is not held, so every other caller keeps its engine."""
        self.edit("Publish", A, view="writer")
        self.edit("Other", B, view="other")
        pause = self.root / "pause"
        pause.mkdir()
        writer = self.spawn(env={"HYDRALYSIS_TEST_MODE": "1", "HYDRALYSIS_TEST_FAULT": "publish.after_fork:pause:%s" % pause})
        error, sealed = self.call_in(writer, None, "type_edit", kind="publish", confirm_one_way_upgrade=True, view="writer",
                                     expect_revision=self.revision("writer"))
        self.assertFalse(error, sealed)
        deadline = time.monotonic() + 60
        while not (pause / "reached").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue((pause / "reached").exists(), "the leader did not reach its build")
        probes = {}
        started = time.monotonic()
        try:
            probes["master"] = self.name_of(A)
            probes["other"] = self.name_of(B, view="other")
            probes["edit"] = self.edit("Edited", C, view="other")["revision"]
            self.edit("Late", address(9), view="late")
            late = self.seal("late")
            probes["seal"] = late["position"]
            probes["status"] = self.ok("status", view="writer", show="queue")["queue"]["leader"]
            elapsed = time.monotonic() - started
            probes["held"] = self.job_in(writer, sealed, seconds=0)["state"]
        finally:
            (pause / "go").write_text("go", encoding="utf-8")
        self.assertLess(elapsed, 30, "a reader or a view waited for the leader")
        self.assertEqual(probes["master"], fun(A))  # the sealed master, until the publish lands
        self.assertEqual((probes["other"], probes["edit"], probes["seal"], probes["status"], probes["held"]),
                         ("Other", 2, 2, True, "running"))
        self.assertEqual(self.job_in(writer, sealed)["result"]["generation"], 1)
        self.assertEqual(self.job(late)["result"]["generation"], 2)
        self.assertEqual(self.name_of(A), "Publish")


# ---- Processes -----------------------------------------------------------------------------------------------------------------
class Processes(AgentsWorld):
    """Publish workers killed (TerminateProcess) while they lead, and at each step of a build (`HYDRALYSIS_TEST_FAULT`)."""

    def extra_settings(self) -> dict:
        return {"publish_batch_max": 1}  # every build is one changeset, so there are many builds to kill

    def worker_pid(self, sealed: dict) -> int | None:
        try:
            job = json.loads((self.data / "overlay-jobs" / sealed["id"] / "job.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        job = job.get("value", job) if "worker_pid" not in job else job
        return job.get("worker_pid")

    def leader_pid(self) -> int | None:
        try:
            return json.loads((self.lineage() / "publish.leader.json").read_text(encoding="utf-8"))["pid"]
        except (OSError, ValueError, KeyError):
            return None

    def test_a_storm_of_24_publisher_processes_with_leaders_killed(self):
        count, leader_kills, other_kills = 24, 4, 2
        plan = [("p%02d" % index, address(index % 12), "Proc%02d" % index) for index in range(count)]
        for view, where, name in plan:
            self.edit(name, where, view=view)
        sealed = {view: self.seal(view) for view, _, _ in plan}
        workers = {view: self.worker_pid(sealed[view]) for view in sealed}
        self.assertNotIn(None, workers.values(), workers)
        mine = set(workers.values())
        killed, leaders_killed = set(), 0
        deadline = time.monotonic() + 180
        while leaders_killed < leader_kills and time.monotonic() < deadline:
            leader = self.leader_pid()
            # only a worker of this test, still alive, whose own job is not decided yet, and only after its build has begun
            if leader in mine and leader not in killed and alive(leader):
                time.sleep(0.02)
                if self.leader_pid() == leader and terminate(leader):
                    killed.add(leader)
                    leaders_killed += 1
                    continue
            if all(not alive(pid) for pid in mine - killed):
                break
            time.sleep(0.01)
        for pid in sorted(mine - killed):  # then two of any kind: a follower's kill must cost nothing
            if len(killed) >= leader_kills + other_kills:
                break
            if alive(pid) and terminate(pid):
                killed.add(pid)
        deadline = time.monotonic() + 180
        while any(alive(pid) for pid in mine) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(any(alive(pid) for pid in mine), "a publish worker did not end")
        # whatever the killed workers left in the queue is drained by one more leader: the publish of an undecided changeset again
        for _ in range(3):
            undecided = [view for view in sealed if self.outcome(view, sealed[view]["csid"]) is None]
            if not undecided:
                break
            again = {}
            for view in undecided:
                reply = self.seal(view)
                self.assertEqual(reply["csid"], sealed[view]["csid"], "the same records are the same changeset")
                again[view] = reply
            for reply in again.values():
                self.job(reply)
        self.assertEqual([view for view in sealed if self.outcome(view, sealed[view]["csid"]) is None], [], "a changeset was never decided")
        order = self.order()
        self.assertEqual(len(order), len(set(order)), "a changeset was applied twice")
        model, applied = {}, set()
        for csid in order:
            view = next(name for name, item in sealed.items() if item["csid"] == csid)
            _, where, name = next(item for item in plan if item[0] == view)
            self.assertEqual(model.get(where, fun(where)), fun(where))
            model[where] = name
            applied.add(view)
        for view in sealed:
            outcome = self.outcome(view, sealed[view]["csid"])
            self.assertEqual(outcome in ("applied", "rebased"), view in applied, (view, outcome))
            if view not in applied:
                self.assertEqual(outcome, "conflict")
                self.assertNotEqual(self.pending(view), [], "a rejected changeset's records must stay pending")
        self.assertEqual(len(applied), 12)  # one winner per subject, whoever was killed
        for where, name in model.items():
            self.assertEqual(self.name_of(where), name)
        self.assertEqual([row["gen"] for row in self.rows()], list(range(len(self.rows()))), "a killed leader left a gap in the log")
        self.assertGreaterEqual(leaders_killed, leader_kills, "fewer kills of the leader than planned: the test did not exercise it")
        self.assertGreaterEqual(len(killed), leader_kills + 1)

    POINTS = ("after_fork", "after_save", "after_manifest", "after_seal", "before_append", "after_append", "after_done")

    def check_exit_point(self, point: str) -> None:
        faulty = self.spawn(env={"HYDRALYSIS_TEST_MODE": "1", "HYDRALYSIS_TEST_FAULT": "publish.%s:exit" % point})
        self.edit("Mine", A, view="one")
        error, sealed = self.call_in(faulty, None, "type_edit", kind="publish", confirm_one_way_upgrade=True, view="one",
                                     expect_revision=self.revision("one"))
        self.assertFalse(error, sealed)
        pid = self.worker_pid(sealed)
        deadline = time.monotonic() + 120
        while pid and alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(pid and alive(pid), "the faulted worker did not end")
        first = self.job_in(faulty, sealed)
        if point == "after_done":
            # the generation is committed and its done record written before the worker exited: the job is done (not
            # `interrupted`), and reading it settles the view, so nothing is left to seal again
            self.assertEqual((first.get("state"), (first.get("result") or {}).get("outcome")), ("done", "applied"), first)
        else:
            self.assertNotEqual(first.get("state"), "done", (point, first))
            again = self.seal("one")  # the next leader: a host without the fault
            result = self.job(again).get("result") or {}
            if again["csid"] == sealed["csid"]:
                self.assertEqual(result.get("outcome"), "applied", (point, result))
            else:
                # the first leader decided the changeset before it exited, but did not finalize the view: its records are still
                # pending, sealed again as a new changeset, which the next leader finds already in the master (by record id) and skips
                self.assertEqual(point, "after_append", (point, result))
                self.assertEqual((result.get("outcome"), result.get("generation")), ("skipped", None), (point, result))
        self.assertEqual([[item["csid"] for item in row["changesets"]] for row in self.rows() if row.get("changesets")],
                         [[sealed["csid"]]], point)
        self.assertEqual(self.outcome("one", sealed["csid"]), "applied", point)
        self.assertEqual(self.name_of(A), "Mine")
        self.assertEqual(self.pending("one"), [])


for _point in Processes.POINTS:
    setattr(Processes, "test_a_leader_process_that_exits_at_%s_is_replaced_by_the_next_one" % _point,
            (lambda point: lambda self: self.check_exit_point(point))(_point))


# ---- PerAgentViews (the cases test_views_native does not have) ----------------------------------------------------------------
class AgentViews(AgentsWorld):
    """Callers that name themselves with `options.as`, and callers that do not (Y5, D43, D59)."""

    def ask(self, agent, action: str, address: str = "", host=None, **options) -> tuple[bool, dict]:
        return self.call_in(host or self.host, agent, action, address, **options)

    def answer(self, agent, action: str, address: str = "", host=None, **options) -> dict:
        error, body = self.ask(agent, action, address, host, **options)
        self.assertFalse(error, body)
        return body

    def rename(self, agent, name: str, address: str = A, host=None, **options) -> dict:
        if "expect_revision" not in options:
            options["expect_revision"] = self.answer(agent, "status", host=host)["view_revision"]
        return self.answer(agent, "type_edit", address, host, kind="rename", name=name, source="cited test evidence", **options)

    def seen(self, agent, address: str = A, host=None, **options) -> str:
        return self.answer(agent, "decompile", address, host, **options)["function"]["name"]

    def session(self, host=None) -> dict:
        return self.answer(None, "status", host=host)["session"]


class PerAgentViews(AgentViews):
    def test_an_edit_names_its_view_and_agent_and_scope_master_reads_the_master(self):
        edited = self.rename("agent-1", "Mine")
        self.assertEqual((edited["view"], edited["agent"]), ("agent-1", "agent-1"))
        self.assertEqual(self.seen(None), fun(A), "a caller with no id reads the master, not another agent's view")
        self.assertEqual(self.seen("agent-1", scope="master"), fun(A))
        self.assertEqual(self.answer("agent-2", "decompile", A)["view"], "master")
        self.assertEqual(self.answer("agent-1", "decompile", A)["view"], "agent-1")

    def test_a_caller_without_a_view_reads_the_master_and_creates_nothing(self):
        before = (self.tree(self.gpr.parent), sorted(path.name for path in (self.data / "overlays").glob("*")) if (self.data / "overlays").is_dir() else [])
        reply = self.answer("nobody", "decompile", A)
        self.assertEqual((reply["view"], reply["agent"]), ("master", "nobody"))
        self.assertEqual(list((self.data / "lineages").glob("L-*")), [], "a read made a lineage")
        status = self.answer("nobody", "status")
        self.assertEqual((status["view_revision"], status["overlays"]["pending"]), (0, 0))
        self.assertEqual(self.answer("nobody", "status", show="changes").get("changes", []), [])
        after = (self.tree(self.gpr.parent), sorted(path.name for path in (self.data / "overlays").glob("*")) if (self.data / "overlays").is_dir() else [])
        self.assertEqual(after, before, "a read changed the master or made a store")

    def test_the_first_edit_creates_the_view_with_its_record_and_the_master_is_untouched(self):
        master = self.tree(self.gpr.parent)
        session = self.session()
        edited = self.rename("agent-1", "Mine", expect_revision=0)
        record = self.view_record("agent-1")
        self.assertEqual((record["agent"], record["id_kind"], record["boot_id"], record["pid"]),
                         ("agent-1", "explicit", session["boot_id"], self.host.process.pid))
        self.assertGreater(record["lease_until"], time.time())
        self.assertIn(session["boot_id"], record["holders"])
        self.assertEqual(edited["base"]["generation"], 0)
        self.assertEqual(self.tree(self.gpr.parent), master)
        self.assertEqual([row["gen"] for row in self.rows()], [0], "an edit made a generation")

    def test_the_first_edit_names_the_lineage_it_was_made_on(self):
        """`base: {lineage: <the id>, generation: 0}` for the first edit of a target with no lineage yet (the edit makes it), as
        b8dd152 answered, and on the edits after it. The target is also in the configuration file, whose entry used to replace the
        registry's row and its lineage link (`hy-host` `targets::configured`)."""
        edited = self.rename("agent-1", "Mine", expect_revision=0)
        self.assertEqual(edited["base"], {"lineage": self.lineage().name, "generation": 0})
        again = self.rename("agent-1", "Mine2", expect_revision=edited["revision"])
        self.assertEqual(again["base"], {"lineage": self.lineage().name, "generation": 0})

    def test_the_default_id_is_the_client_name_at_the_boot_id_and_never_a_process_id(self):
        host = self.spawn(client="claude-code")
        session = self.session(host)
        self.assertRegex(session["boot_id"], r"^[0-9a-f]{16}$")
        agent = "claude-code@" + session["boot_id"]
        self.assertEqual((session["agent"], session["agent_kind"]), (agent, "default"))
        self.assertNotIn(str(host.process.pid), session["boot_id"])
        edited = self.rename(None, "Default", host=host)
        self.assertEqual(edited["agent"], agent)
        self.assertEqual(self.seen(None, host=host), "Default")
        self.assertEqual(self.seen("someone-else", host=host), fun(A))
        listed = self.answer(None, "status", host=host, show="views")
        self.assertEqual([row["agent"] for row in listed["views"]], [agent])
        self.assertEqual((listed["boot_id"], listed["default_agent"], listed["default_kind"]), (session["boot_id"], agent, "default"))
        stable = self.spawn(client="claude-code", env={"HYDRALYSIS_AGENT_ID": "stable-1"})
        listed = self.answer(None, "status", host=stable, show="views")
        self.assertEqual((listed["default_agent"], listed["default_kind"]), ("stable-1", "stable"))
        self.assertEqual(self.seen(None, host=self.spawn(client="claude-code")), fun(A), "a new process is a new default id")

    def test_two_ids_that_look_alike_never_share_a_view(self):
        ids = ("a@b", "a-b", "a.at.b", "A@b", "a b")
        for index, agent in enumerate(ids):
            self.rename(agent, "Look%d" % index, address(index))
        for index, agent in enumerate(ids):
            for other in range(len(ids)):
                self.assertEqual(self.seen(agent, address(other)), "Look%d" % index if other == index else fun(address(other)), (agent, other))
        self.assertEqual(self.seen("a@b ", address(0)), "Look0", "an id is trimmed: `a@b ` is `a@b`")
        names = [path.stem for path in self.record_files()]
        self.assertEqual(len(names), len(ids))
        self.assertEqual(len({name.lower() for name in names}), len(ids))
        self.assertIn("a-b", names, "a lower-case id that is a view name is the name itself")

    def test_two_ids_that_differ_only_in_case_get_two_view_files_even_where_file_names_ignore_case(self):
        self.rename("Alice", "FromUpper")
        self.rename("alice", "FromLower", B)
        self.assertEqual(self.seen("Alice"), "FromUpper")
        self.assertEqual(self.seen("alice", B), "FromLower")
        self.assertEqual(self.seen("alice"), fun(A), "the lower-case agent does not see the upper-case agent's edit")
        self.assertEqual(self.seen("Alice", B), fun(B))
        names = [path.stem for path in self.record_files()]
        self.assertEqual(len(names), 2)
        self.assertEqual(len({name.lower() for name in names}), 2, "no two record files differ only in case")
        self.assertIn("alice", names)
        self.assertEqual(sorted(self.view_record(name)["agent"] for name in names), ["Alice", "alice"])
        status = self.answer("Alice", "status", show="views")
        self.assertEqual(sorted(row["agent"] for row in status["views"]), ["Alice", "alice"])

    def test_an_explicit_view_wins_over_the_agent_and_shared_is_named_explicitly(self):
        self.rename("agent-1", "Mine")
        team = self.answer("agent-1", "type_edit", A, kind="rename", name="Team", source="cited", view="shared", expect_revision=0)
        self.assertEqual(team["view"], "shared")
        self.assertEqual(self.seen("agent-1", view="shared"), "Team")
        self.assertEqual(self.seen("agent-2", view="shared"), "Team")
        self.assertEqual(self.seen("agent-2"), fun(A), "the shared view is not anyone's default")
        self.assertEqual(self.seen("shared"), "Team", "as:'shared' names the collaboration view")
        self.assertEqual(self.seen("agent-1"), "Mine")

    def test_status_show_views_lists_every_view_with_its_holder_and_pending_records(self):
        self.rename("agent-1", "One", A)
        self.rename("agent-2", "Two", B)
        self.rename("agent-2", "Three", C)
        listed = self.answer("agent-1", "status", show="views")
        rows = {row["agent"]: row for row in listed["views"]}
        self.assertEqual(sorted(rows), ["agent-1", "agent-2"])
        self.assertEqual((rows["agent-1"]["pending"], rows["agent-2"]["pending"]), (1, 2))
        self.assertEqual({row["state"] for row in rows.values()}, {"mine"})
        self.assertEqual(listed["you"], {"agent": "agent-1", "view": "agent-1"})
        self.assertEqual(listed["adoptable"], [])

    def test_24_agents_get_24_views_and_none_sees_anothers_tag(self):
        hosts = [self.host] + [self.spawn() for _ in range(3)]
        errors = []

        def work(host, indexes):
            try:
                for index in indexes:
                    self.rename("k11-%02d" % index, "Tag%02d" % index, address(index), host=host)
            except BaseException as error:  # noqa: BLE001 - reported below
                errors.append(repr(error))
        threads = [threading.Thread(target=work, args=(host, range(slot, 24, len(hosts)))) for slot, host in enumerate(hosts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(errors, [])
        for index in range(24):
            agent = "k11-%02d" % index
            for other in (index, (index + 1) % 24, (index + 7) % 24):
                expected = "Tag%02d" % index if other == index else fun(address(other))
                self.assertEqual(self.seen(agent, address(other)), expected, (agent, other))
        self.assertEqual(self.seen(None, address(3)), fun(address(3)), "the master shows no unpublished tag")
        self.assertEqual(len(self.answer("k11-00", "status", show="views")["views"]), 24)

    def test_a_default_id_view_of_a_live_process_is_refused_with_view_in_use_and_adopted_once_it_is_gone(self):
        owner = self.spawn(client="cli-agent")
        agent = self.session(owner)["agent"]
        self.rename(None, "Orphan", host=owner)
        error, refused = self.ask(agent, "decompile", A)
        self.assertTrue(error, refused)
        self.assertEqual(refused["error"], "view_in_use")
        self.assertEqual((refused["owner"]["pid"], refused["owner"]["agent_name"]), (owner.process.pid, "cli-agent"))
        self.assertEqual(self.seen(None), fun(A), "without the id the caller reads the master meanwhile")
        owner.close()  # its process is gone: the view is an orphan
        self.assertEqual(self.seen(agent), "Orphan", "an orphan is re-attached with options.as")
        name = self.answer(agent, "status", show="views")["you"]["view"]
        adopted = self.view_record(name)
        self.assertEqual(adopted["adopted_from"]["boot_id"], agent.split("@")[1])
        self.assertIn(self.session()["boot_id"], adopted["holders"])

    def test_a_default_id_view_whose_lease_ended_is_adopted_while_its_process_lives(self):
        settings = {**self.settings, "view_lease_s": 5}
        self.config.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        owner = self.spawn(client="cli-agent")
        agent = self.session(owner)["agent"]
        self.rename(None, "Leased", host=owner)
        reader = self.spawn()
        error, refused = self.ask(agent, "decompile", A, host=reader)
        self.assertEqual(refused.get("error"), "view_in_use", refused)
        time.sleep(5.5)  # the lease ends; the owner makes no call meanwhile
        self.assertEqual(self.seen(agent, host=reader), "Leased")
        self.assertIsNone(owner.process.poll(), "the owner still runs")

    def test_the_first_reply_of_a_default_id_process_lists_the_orphans_of_the_same_agent_once(self):
        first = self.spawn(client="cli")
        old = self.session(first)["agent"]
        self.rename(None, "Orphan", host=first)
        first.close()
        self.rename("other-agent-name-ok", "Alive")
        second = self.spawn(client="cli")
        reply = self.answer(None, "decompile", A, host=second)
        self.assertEqual([(row["agent"], row["pending"]) for row in reply["adoptable"]], [(old, 1)])
        self.assertEqual(reply["adoptable"][0]["use"], {"options": {"as": old}})
        self.assertEqual(reply["function"]["name"], fun(A), "reads the master until it adopts")
        self.assertNotIn("adoptable", self.answer(None, "decompile", A, host=second), "listed once per lineage")
        listed = self.answer(None, "status", host=second, show="views")
        self.assertEqual([row["agent"] for row in listed["adoptable"]], [old], "status always lists them")
        self.assertEqual(self.seen(old, host=second), "Orphan")
        third = self.spawn(client="cli")
        self.assertNotIn("adoptable", self.answer(None, "decompile", A, host=third), "an adopted view is no longer an orphan")

    def test_native_tools_without_an_options_bag_read_the_master_and_never_a_view(self):
        self.rename("agent-1", "Mine")
        self.assertEqual(self.seen("agent-1"), "Mine")
        before = (self.tree(self.data / "overlays"), [path.name for path in self.record_files()],
                  self.tree(self.data / "working") if (self.data / "working").is_dir() else {})
        for tool in ("fingerprint", "inspect"):
            reply = self.host.call(tool, {"exe": str(self.exe)})
            echoed = reply["content"][0]["text"].replace(str(self.exe).replace("\\", "\\\\"), "").replace(str(self.exe), "")
            self.assertNotIn("view", echoed, (tool, echoed[:400]))
        after = (self.tree(self.data / "overlays"), [path.name for path in self.record_files()],
                 self.tree(self.data / "working") if (self.data / "working").is_dir() else {})
        self.assertEqual(after, before, "a native tool touched a view")


# ---- AgentProcesses ------------------------------------------------------------------------------------------------------------
class AgentProcesses(AgentViews):
    """Agents in separate `hydralysis mcp` processes: K11 with 12 and 24 agents on 3 projects, a killed agent (K15), one-shot
    processes, sub-agents of one server, and a restart that adopts or keeps its view."""

    def setUp(self):
        super().setUp()
        for name in ("owned2", "owned3"):  # the same build imported as three projects
            gpr = self.root / "analysed" / name / (name + ".gpr")
            self.daemon.add_project(gpr, {"/owned.exe": {"sha256": self.digest, "functions": 3}})
            adopted = self.host.call("prepare", {"action": "adopt", "path": str(gpr), "exe": str(self.exe), "target": name})
            self.assertFalse(adopted.get("isError"), adopted)

    def k11(self, agents: int, projects: int) -> None:
        names = ["owned", "owned2", "owned3"][:projects]
        results, errors = {}, []

        def agent(index):
            me = "agent-%02d" % index
            own = names[index % len(names)]
            try:
                host = self.spawn()
                error, status = self.call_in(host, me, "status", target=own)
                error, edited = self.call_in(host, me, "type_edit", address(index), target=own, kind="rename", name="Tag%02d" % index,
                                             source="cited test evidence", expect_revision=status["view_revision"])
                lines = [(error, edited)]
                for other in range(agents):  # every agent reads every agent's address on every project
                    for name in names:
                        lines.append(self.call_in(host, me, "decompile", address(other), target=name))
                results[index] = lines
                host.close()
            except BaseException as error:  # noqa: BLE001 - reported below
                errors.append((me, repr(error)))
        threads = [threading.Thread(target=agent, args=(index,)) for index in range(agents)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(240)
        self.assertFalse(any(thread.is_alive() for thread in threads), "an agent process did not finish")
        self.assertEqual(errors, [])
        for index in range(agents):
            lines = results[index]
            self.assertFalse(lines[0][0], lines[0])
            self.assertNotIn("no_project", json.dumps(lines), index)
            reads = iter(lines[1:])
            for other in range(agents):
                for name in names:
                    error, body = next(reads)
                    self.assertFalse(error, (index, name, other, body))
                    mine = name == names[index % len(names)] and other == index
                    # K11: the only unpublished tag an agent ever sees is its own, on the project it edited
                    self.assertEqual(body["function"]["name"], "Tag%02d" % index if mine else fun(address(other)), (index, name, other))
        for index in range(agents):  # the master shows none of them
            for name in names:
                error, body = self.call_in(self.host, None, "decompile", address(index), target=name, scope="master")
                self.assertEqual(body["function"]["name"], fun(address(index)))

    def test_k11_12_agents_in_separate_processes_on_3_projects_see_no_unpublished_tag_of_another(self):
        self.k11(12, 3)

    def test_k11_24_agents_in_separate_processes_get_no_no_project_error_and_share_no_state(self):
        self.k11(24, 3)

    def test_a_killed_agent_process_rebuilds_its_view_from_the_store(self):
        victim = self.spawn()
        self.rename("victim", "Kept", A, host=victim, expect_revision=0)
        self.rename("victim", "Kept2", B, host=victim, expect_revision=1)
        victim.process.kill()
        victim.process.wait(30)
        self.assertEqual(len(self.answer("victim", "status", show="changes")["changes"]), 2)
        self.assertEqual((self.seen("victim", A), self.seen("victim", B)), ("Kept", "Kept2"))
        self.assertIn(self.session()["boot_id"], self.view_record("victim")["holders"], "the reader that took it over now holds it")
        self.assertEqual(self.seen("victim", A, host=self.spawn()), "Kept", "a new process rebuilds the same answer")

    def test_a_one_shot_cli_process_is_a_fresh_agent_unless_it_sets_an_id(self):
        """D59: every process is a new default id `cli@<boot id>` (the executable has no one-shot `call` command: a one-shot process is
        an MCP process that makes one call without `initialize`). An edit then a read through two processes only works with
        HYDRALYSIS_AGENT_ID or `options.as`; without them the second one reads the master and is told where the edit went."""
        first = self.spawn()
        edited = self.rename(None, "CliEdit", host=first, expect_revision=0)
        self.assertTrue(edited["agent"].startswith("cli@"), edited["agent"])
        first.close()
        reply = self.answer(None, "decompile", A, host=self.spawn())
        self.assertEqual((reply["function"]["name"], reply["view"]), (fun(A), "master"))
        self.assertNotEqual(reply["agent"], edited["agent"])
        self.assertEqual([row["agent"] for row in reply["adoptable"]], [edited["agent"]], "and it is told where the edit went")
        stable = {"HYDRALYSIS_AGENT_ID": "cli-user"}  # the documented way to keep edits across invocations
        once = self.spawn(env=stable)
        self.rename(None, "Kept", B, host=once, expect_revision=0)
        once.close()
        again = self.answer(None, "decompile", B, host=self.spawn(env=stable))
        self.assertEqual((again["function"]["name"], again["agent"]), ("Kept", "cli-user"))
        scripted = self.spawn()
        self.rename("scripted", "ByAs", C, host=scripted, expect_revision=0)
        scripted.close()
        self.assertEqual(self.seen("scripted", C, host=self.spawn()), "ByAs")

    def test_subagents_one_process(self):
        """D59, K11p: two sub-agents of one MCP server process (one clientInfo, one boot id)."""
        server = self.spawn(client="claude-code", kind=ConcurrentHost)
        errors = []

        def both(first, second, together=False):
            out = {}

            def run(key, call):
                try:
                    out[key] = call()
                except BaseException as error:  # noqa: BLE001 - reported below
                    errors.append(repr(error))
            threads = []
            for key, call in (("P", first), ("Q", second)):
                thread = threading.Thread(target=run, args=(key, call))
                thread.start()
                threads.append(thread)
                if not together:
                    thread.join(120)
            for thread in threads:
                thread.join(120)
            return out

        # (1) neither passes `as`: one id, one view, and Q sees P's unpublished rename
        session = self.session(server)
        default = "claude-code@" + session["boot_id"]
        self.assertEqual(session["agent"], default)
        edited = both(lambda: self.ask(None, "type_edit", A, server, kind="rename", name="FromP", source="cited", expect_revision=0),
                      lambda: self.ask(None, "decompile", A, server))
        self.assertEqual(errors, [])
        self.assertEqual(edited["P"][1]["agent"], default)
        self.assertEqual(edited["Q"][1]["function"]["name"], "FromP", "a shared identity shares the view: documented, not a failure")
        listed = self.answer(None, "status", host=server, show="views")
        self.assertEqual([row["agent"] for row in listed["views"]], [default], "one view")
        # a Q edit that carries a stale expect_revision is rebased subject-aware or refused naming P, never applied over P's
        failed, stale = self.ask(None, "type_edit", A, server, kind="rename", name="FromQ", source="cited", expect_revision=0)
        self.assertTrue(failed)
        self.assertIn("overlay revision changed", json.dumps(stale))
        self.assertIn("address:0x140001000", json.dumps(stale), "the conflict names the subject P changed")
        self.assertIn("latest_editor", json.dumps(stale))
        self.assertEqual(self.seen(None, A, host=server), "FromP", "no lost update")
        rebased = self.answer(None, "type_edit", B, server, kind="rename", name="FromQ2", source="cited", expect_revision=0)
        self.assertTrue(rebased["rebased"], "a stale edit on another subject is rebased")
        # (2) P passes as:"P", Q passes as:"Q": two views, no tag crosses until a publish (K11)
        both(lambda: self.ask("P", "type_edit", address(3), server, kind="rename", name="TagP", source="cited", expect_revision=0),
             lambda: self.ask("Q", "type_edit", address(4), server, kind="rename", name="TagQ", source="cited", expect_revision=0), together=True)
        seen = both(lambda: self.ask("P", "decompile", address(4), server), lambda: self.ask("Q", "decompile", address(3), server), together=True)
        self.assertEqual(errors, [])
        self.assertEqual((seen["P"][1]["function"]["name"], seen["Q"][1]["function"]["name"]), (fun(address(4)), fun(address(3))))
        self.assertEqual(self.seen("P", address(3), host=server), "TagP")
        self.assertEqual(self.seen("Q", address(4), host=server), "TagQ")
        listed = self.answer("P", "status", host=server, show="views")
        self.assertEqual(sorted(row["agent"] for row in listed["views"]), sorted([default, "P", "Q"]))
        # (3) no schema change: the bags are free-form and `backend help` lists `as`
        table = {tool["name"]: tool["inputSchema"] for tool in json.loads(server.request("tools/list", {}))["result"]["tools"]}
        for tool in ("ghidra_query", "ghidra_run"):
            self.assertNotIn("as", table[tool]["properties"])
            self.assertEqual(table[tool]["properties"]["options"], {"type": "object"})
        helped = payload(server.call("backend", {"action": "help"}))
        self.assertIn("options.as", json.dumps(helped["option_bags"]))
        self.assertEqual(set(helped["catalog"]), {"epoch", "hash"})
        # (4) a native tool call (no options bag) takes no identity: it never reaches a store
        native = server.call("fingerprint", {"exe": str(self.exe)})
        echoed = native["content"][0]["text"].replace(str(self.exe).replace("\\", "\\\\"), "").replace(str(self.exe), "")
        self.assertNotIn("view", echoed)

    def test_restart_adopts_orphaned_view(self):
        first = self.spawn(client="claude-code")
        status = self.session(first)
        old = status["agent"]
        self.rename(None, "Orphaned", host=first, expect_revision=0)
        second = self.spawn(client="claude-code")  # same clientInfo name, a new boot id, while the first still lives
        reply = self.answer(None, "decompile", A, host=second)
        self.assertEqual(reply["function"]["name"], fun(A), "reads the master")
        self.assertNotIn("adoptable", reply, "a live holder is not an orphan")
        failed, refused = self.ask(old, "decompile", A, second)
        self.assertTrue(failed)
        self.assertEqual(refused["error"], "view_in_use", "a live lease refuses")
        self.assertEqual(refused["owner"]["agent_name"], "claude-code")
        first.process.kill()
        first.process.wait(30)
        third = self.spawn(client="claude-code")  # the restart: a new process after the first one died
        reply = self.answer(None, "status", host=third)
        self.assertEqual([(row["agent"], row["pending"]) for row in reply["adoptable"]], [(old, 1)], "reported on its first call")
        self.assertNotEqual(reply["session"]["boot_id"], status["boot_id"])
        self.assertEqual(self.seen(None, A, host=third), fun(A), "it reads the master until it adopts")
        self.assertEqual(self.seen(old, A, host=third), "Orphaned", "options.as re-attaches and sees the edits")
        listed = self.answer(None, "status", host=third, show="views")
        self.assertEqual(listed["adoptable"], [])
        row = next(item for item in listed["views"] if item["agent"] == old)
        self.assertEqual((row["state"], row["adopted_from"]["boot_id"]), ("mine", status["boot_id"]))

    def test_restart_with_a_stable_agent_id_keeps_the_view_without_adopting(self):
        env = {"HYDRALYSIS_AGENT_ID": "long-lived-agent"}
        first = self.spawn(client="claude-code", env=env)
        edited = self.rename(None, "Stable", host=first, expect_revision=0)
        self.assertEqual(edited["agent"], "long-lived-agent")
        first.process.kill()
        first.process.wait(30)
        second = self.spawn(client="claude-code", env=env)
        reply = self.answer(None, "decompile", A, host=second)
        self.assertEqual(reply["function"]["name"], "Stable", "the same id: the same view")
        self.assertNotIn("adoptable", reply)
        status = self.answer(None, "status", host=second, show="views")
        self.assertEqual((status["default_agent"], status["default_kind"]), ("long-lived-agent", "stable"))
        self.assertEqual(status["adoptable"], [])


if __name__ == "__main__":
    unittest.main()
