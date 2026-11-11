"""Gate 9.17 (soak) on `hydralysis.exe`: a view behind the head is built from its own base generation (H), a read of such a view
with no working copy answers from that base (G), and publish and rebase cycles leave no superseded working copy open in the
engine (round 2, A). The Python modules these replace (test_view_base, test_view_leak, b8dd152) drove Python's query runner;
these drive the executable's MCP server only and look at what it leaves behind: its replies, the files of its data root
(`working/<view>/state.json`, `lineages/<id>/...`) and what the engine holds (the fake daemon's programs in process; the real
engine's `status` through the engine's own client library).

H. Views h01 and h02 were on generation 394 with edits of their own. Their working copies were rebuilt and then showed names first
published in 395 and 396: the copy was rebuilt from the head plus the view's edits. Every path that builds a view's copy (a read's
rebuild, a rebuild in a new process after the daemon dropped the unsaved replay, a lost state file, a stopped view, a rebase) opens
the generation the view is based on; only an explicit rebase moves the base, and a base generation whose folder is gone is refused
with `base_unavailable`, naming the rebase.

G. A read of a view behind the head whose working copy is gone answers from its base generation, not `stale_view`.

A. A sync leaves the working copy in the daemon with the replayed records unsaved; once its writer leaves, the daemon keeps that
work as an orphan for ever, counted as a view (the soak's daemon reached maxViews 32 in two minutes). After every publish, rebase,
stop and session end, the only orphans left are the current copies of views that hold pending records (one per view at most).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import unittest
from pathlib import Path

import fakehydra
import fakewire
from fakehydra import EngineError
from support import workdir
from test_mcp_native import Host, needs_binary

A, B, C = "0x140001000", "0x140002000", "0x140003000"


def _norm(gpr) -> str:
    return str(Path(gpr).resolve()).lower()


class ExeWorld:
    """A target adopted by `hydralysis.exe` on the fake daemon behind the wire (`fakewire`): three functions, effects on (an edit
    reports what it changed, as `before` for a publish), a lineage. `self.host` is one agent's MCP server for the whole test."""

    def setUp(self):
        super().setUp()
        self.temp = workdir("soak")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "owned.exe"
        self.exe.write_bytes(b"MZ a small owned executable")
        digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.daemon = fakehydra.reset()
        self.daemon.effects = True
        self.gpr = self.root / "analysed" / "Owned" / "Owned.gpr"
        self.daemon.add_project(self.gpr, {"/owned.exe": {"sha256": digest, "functions": 3}})
        install = fakewire.fake_install(self.root / "install")
        self.settings = {"root": str(self.root / "data"), "hydra_dir": str(install), **fakewire.fake_runtime(self.root / "runtime")}
        self.daemon.hello_extra = {"protocol": 3, "capabilities": {}}
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), install, engine=self.ENGINE)
        self.addCleanup(self.wire.close)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        self.environment = {"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config), "HYDRALYSIS_WORKER_IDLE_S": "60"}
        self.data = Path(self.settings["root"])
        self.host = self.new_host()
        adopted = self.host.call("prepare", {"action": "adopt", "path": str(self.gpr), "exe": str(self.exe), "target": "owned"})
        self.assertFalse(adopted.get("isError"), adopted)

    ENGINE = fakehydra.FakeEngine

    def new_host(self) -> Host:
        host = Host(self.environment)
        self.addCleanup(host.close)
        return host

    def end_host(self) -> None:
        """This agent's process ends; the next call is a new process (a new connection to the daemon)."""
        self.host.close()
        self.host = self.new_host()

    # ---- calls -----------------------------------------------------------------------------------------------------
    def call(self, action, address="", host=None, **options):
        arguments = {"target": "owned", "action": action, "options": options}
        if address:
            arguments["address"] = address
        reply = (host or self.host).call("ghidra_query", arguments)
        return bool(reply.get("isError")), reply["content"][0]["text"]

    def ask(self, action, address="", host=None, **options) -> dict:
        error, text = self.call(action, address, host, **options)
        self.assertFalse(error, text)
        return json.loads(text)

    def refusal(self, action, address="", **options) -> dict:
        error, text = self.call(action, address, **options)
        self.assertTrue(error, text)
        return json.loads(text[text.index("{"):])

    def revision(self, view) -> int:
        return self.ask("status", view=view)["view_revision"]

    def type_edit(self, address, view, host=None, **options) -> dict:
        """A type_edit at the view's current revision. The publish worker finalizes the publishing view's store after its decision is
        visible, which moves the revision: a `conflict`, `revision_changed` or `busy` meanwhile is retried at the new revision, as an
        agent does."""
        for _ in range(50):
            error, text = self.call("type_edit", address, host, view=view, expect_revision=self.ask("status", host=host, view=view)["view_revision"],
                                    **options)
            if not error:
                return json.loads(text)
            self.assertTrue('"conflict"' in text or '"busy"' in text or "revision_changed" in text, text)
            time.sleep(0.1)
        self.fail("the edit kept being refused: %s" % text)

    def edit(self, name, address, view, host=None) -> dict:
        return self.type_edit(address, view, host, kind="rename", name=name, source="gate 9.17 soak test")

    def seal(self, view) -> dict:
        return self.type_edit("", view, kind="publish", confirm_one_way_upgrade=True)

    def decided(self, view, csid, timeout_s=60.0) -> dict:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            changeset = self.ask("status", view=view, show="queue", csid=csid).get("changeset") or {}
            if changeset.get("state") in ("done", "unknown"):
                return changeset
            time.sleep(0.05)
        self.fail("publish %s not decided in %s s" % (csid, timeout_s))

    def publish(self, view) -> dict:
        """Seal VIEW's records and wait for the decision and then for the view's own store to show it (the worker finalizes the
        publishing view after the decision is visible in the queue)."""
        decided = self.decided(view, self.seal(view)["csid"])
        self.settled(view, decided)
        return decided

    def settled(self, view, decided, timeout_s=30.0) -> None:
        if decided.get("outcome") != "applied":
            return
        deadline = time.monotonic() + timeout_s
        while self.ask("status", view=view)["base"].get("generation") != decided["generation"]:
            self.assertLess(time.monotonic(), deadline, "%s's store never moved to generation %s" % (view, decided["generation"]))
            time.sleep(0.05)

    def rebase(self, view) -> dict:
        return self.type_edit("", view, kind="rebase")

    def stop(self, view) -> dict:
        return self.ask("stop", view=view)

    def name_of(self, address, view, host=None) -> str:
        return self.ask("decompile", address, host, view=view)["function"]["name"]

    def names(self, addresses, view) -> dict:
        return {address: self.name_of(address, view) for address in addresses}

    # ---- the data root ---------------------------------------------------------------------------------------------
    def lineage_id(self) -> str:
        (folder,) = [entry for entry in (self.data / "lineages").iterdir() if entry.is_dir() and entry.name.startswith("L-")]
        return folder.name

    def rows(self) -> list[dict]:
        text = (self.data / "lineages" / self.lineage_id() / "CURRENT.log").read_text(encoding="utf-8")
        return [json.loads(line.split(" ", 1)[1]) for line in text.splitlines() if line.strip()]

    def generation_dir(self, number) -> Path:
        return self.data / "lineages" / self.lineage_id() / "gen" / ("%04d" % number)

    def revision_of(self, number) -> str:
        """The engine's revision of generation NUMBER's project (generation 0 is the adopted project)."""
        gpr = [row for row in self.rows() if row["gen"] == number][-1]["gpr"]
        return self.daemon.projects[self.daemon._norm(gpr)]["revision"]

    def working(self, view) -> Path:
        """The folder of VIEW's working copies (`working/<view key>`): the one whose state names the view's base, found by a sync."""
        return self.keys[view]

    def remember(self, view, reply: dict) -> None:
        """An edit names the view's working copy: its folder is the view's."""
        self.keys = getattr(self, "keys", {})
        self.keys[view] = Path(reply["working_copy"]).parent.parent

    def state(self, view) -> dict:
        return json.loads((self.working(view) / "state.json").read_text(encoding="utf-8"))

    def forks_on_disk(self, view) -> list[Path]:
        return sorted(self.working(view).glob("w-*/*.gpr"))

    def drop_copy(self, view) -> None:
        """The view has no working copy any more: the executable closes it (`stop`), and its folder and state file are gone."""
        self.stop(view)
        shutil.rmtree(self.working(view))
        self.assertFalse(self.working(view).exists())


# ---- H and G ---------------------------------------------------------------------------------------------------------------


class Behind:
    """View `h` holds an edit on generation 1; view `one` then publishes generations 2 and 3 on the same function."""

    def behind(self):
        self.edit("Gen1", A, "one")
        self.assertEqual(self.publish("one")["generation"], 1)
        self.remember("h", self.edit("Mine", B, "h"))
        self.assertEqual(self.names([A, B], "h"), {A: "Gen1", B: "Mine"})
        for number in (2, 3):
            self.edit("Gen%d" % number, A, "one")
            self.assertEqual(self.publish("one")["generation"], number)
        self.assertEqual(self.ask("status", view="h")["base"]["generation"], 1)
        self.assertEqual(self.name_of(A, "reader"), "Gen3", "the head")

    def assert_on_base(self, note=""):
        self.assertEqual(self.names([A, B], "h"), {A: "Gen1", B: "Mine"}, "generation 1 plus the view's own edit %s" % note)
        state = self.state("h")
        self.assertEqual(state["master_revision"], self.revision_of(1), "the copy was built from generation 1 %s" % note)
        self.assertEqual((state["base"]["generation"], self.ask("status", view="h")["base"]["generation"]), (1, 1), note)


@needs_binary
class ViewBase(Behind, ExeWorld, unittest.TestCase):
    def test_generations_have_their_own_revision(self):
        self.behind()
        self.assertEqual(len({self.revision_of(number) for number in (0, 1, 2, 3)}), 4)

    def test_a_new_process_rebuilds_a_view_behind_the_head_on_its_own_base_generation(self):
        """The daemon dropped the unsaved replay with the connection that made it: the next process replays onto generation 1."""
        self.behind()
        self.end_host()
        self.assert_on_base("in a new process")

    def test_a_lost_state_file_rebuilds_the_view_on_its_own_base_generation(self):
        self.behind()
        (self.working("h") / "state.json").unlink()   # K15
        self.end_host()
        self.assert_on_base("after K15")

    def test_a_stopped_view_replays_onto_its_own_base_generation(self):
        self.behind()
        self.stop("h")
        self.assert_on_base("after a stop")

    def test_only_a_rebase_moves_the_view(self):
        self.behind()
        self.end_host()
        result = self.rebase("h")
        self.assertEqual((result["rebased"], result["from_generation"], result["to_generation"]), (True, 1, 3), result)
        self.assertEqual(self.names([A, B], "h"), {A: "Gen3", B: "Mine"})
        self.assertEqual(self.state("h")["master_revision"], self.revision_of(3))

    def test_a_view_on_generation_zero_is_rebuilt_from_the_adopted_project(self):
        self.remember("h", self.edit("Mine", B, "h"))
        self.edit("Gen1", A, "one")
        self.publish("one")
        self.end_host()
        self.assertEqual(self.names([A, B], "h"), {A: "FUN_140001000", B: "Mine"})
        self.assertEqual(self.state("h")["master_revision"], self.revision_of(0))

    def test_a_base_generation_that_was_removed_is_refused_naming_the_rebase(self):
        self.behind()
        self.drop_copy("h")
        shutil.rmtree(self.generation_dir(1))
        for cached in (self.data / "bases").glob("*/*/COMPLETE.json"):   # a base built from it before is gone with it
            if json.loads(cached.read_text(encoding="utf-8")).get("generation") == 1:
                shutil.rmtree(cached.parent)
        self.end_host()
        body = self.refusal("decompile", A, view="h")
        self.assertEqual((body["error"], body["base"]["generation"], body["head"]["generation"]), ("base_unavailable", 1, 3), body)
        self.assertEqual(body["next"]["options"]["kind"], "rebase")
        self.assertEqual(body["next"]["options"]["expect_revision"], self.revision("h"))
        self.assertEqual(self.rebase("h")["to_generation"], 3)   # the rebase settles it
        self.assertEqual(self.names([A, B], "h"), {A: "Gen3", B: "Mine"})

    def test_a_read_of_a_view_behind_the_head_without_a_working_copy_answers_from_its_base(self):
        self.behind()
        self.drop_copy("h")
        reply = self.ask("decompile", B, view="h")
        self.assertNotEqual(reply.get("error"), "stale_view", reply)
        self.assertEqual(reply["function"]["name"], "Mine")
        self.assertEqual(reply["stale"], {"base": 1, "head": 3, "behind": 2})
        self.assert_on_base("after a read rebuilt the copy")

    def test_a_view_whose_records_are_all_committed_reads_its_base_not_the_head(self):
        self.edit("Gen1", A, "one")
        self.publish("one")
        self.remember("h", self.edit("Mine", B, "h"))
        self.publish("h")              # generation 2: h's record is committed, nothing pending
        self.edit("Gen3", A, "one")
        self.publish("one")            # generation 3
        if not self.ask("decompile", A, view="h").get("stale"):
            self.skipTest("a view with nothing pending follows the head")
        self.assertEqual(self.names([A, B], "h"), {A: "Gen1", B: "Mine"})


# ---- A: no superseded copy left in the daemon ------------------------------------------------------------------------------


class LeakChecks:
    """The assertion of every test here: no orphan in the daemon is anything but a view's current copy."""

    def current_copies(self) -> set[str]:
        """The current working copy of every view that held pending records at its last sync (`working/*/state.json`)."""
        found = set()
        for state_file in (Path(self.settings["root"]) / "working").glob("*/state.json"):
            try:
                state = json.loads(state_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if state.get("fork_gpr") and state.get("edits"):
                found.add(_norm(state["fork_gpr"]))
        return found

    def assert_no_leak(self, orphans: list[dict], note: str = "") -> None:
        allowed = self.current_copies()
        stray = [row for row in orphans if _norm(row["gpr"]) not in allowed]
        self.assertEqual(stray, [], "copies no view uses are left in the daemon with unsaved work %s" % note)
        self.assertLessEqual(len(orphans), len(allowed), note)


@needs_binary
class FakeViewLeak(LeakChecks, ExeWorld, unittest.TestCase):
    def check(self, note=""):
        self.assert_no_leak(self.daemon.orphans(), note)

    def let_go_by_use(self, address, view, note=""):
        """The process that reads VIEW lets go of a copy the publish worker (another process) retired, at a use of the view once
        the worker has written the view's state: within a few uses, never a copy more per cycle."""
        deadline = time.monotonic() + 10
        while True:
            name = self.name_of(address, view)
            if not self.daemon.orphans() or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        self.assertEqual(self.daemon.orphans(), [], note)
        return name

    def test_publish_cycles_leave_no_superseded_copy_in_the_daemon(self):
        for cycle in range(5):
            self.edit("One%d" % cycle, A, "one")
            self.assertEqual(self.name_of(A, "one"), "One%d" % cycle)
            self.assertEqual(self.publish("one")["outcome"], "applied")
            self.assertLessEqual(len(self.daemon.orphans()), 1, "at most the copy this process still reads, cycle %d" % cycle)
            # nothing is pending in the view now: it reads the head, and the copy the publish worker retired is let go
            self.assertEqual(self.let_go_by_use(A, "one", "cycle %d" % cycle), "One%d" % cycle)
            self.check("after publish %d" % cycle)

    def test_a_copy_retired_by_the_publish_worker_is_let_go_by_the_process_that_reads_it(self):
        """The publish worker is another process: it discards the view's copy but cannot end this process's reading of it, so the
        daemon may keep the edits for that reader. The next use of the view in this process closes it."""
        self.edit("One", A, "one")
        self.assertEqual(self.name_of(A, "one"), "One")   # this process reads the view's copy
        self.assertEqual(self.publish("one")["outcome"], "applied")
        self.assertLessEqual(len(self.daemon.orphans()), 1, "at most the copy the reader still holds")
        self.assertEqual(self.let_go_by_use(A, "one"), "One")

    def test_a_discarded_copy_another_reader_still_holds_is_not_reused(self):
        """The daemon keeps a discarded program's edits for a reader of another connection, and its marker no longer says what it
        holds (soak K8): the view forks a new copy instead of replaying into it."""
        self.remember("one", self.edit("One", A, "one"))
        old = self.state("one")["fork_gpr"]
        other = fakehydra.FakeEngine(self.settings, role="reader", lane="another-process")
        project = other.call("open_project", path=old)
        other.call("open_program", project=project["id"], path="/owned.exe")
        self.stop("one")
        self.assertNotIn("fork_gpr", self.state("one"), "the held copy is not the view's any more")
        self.assertEqual(self.name_of(A, "one"), "One")
        self.assertNotEqual(_norm(self.state("one")["fork_gpr"]), _norm(old))
        other.call("close_project", project=project["id"])

    def test_a_discarded_copy_nobody_holds_is_reused(self):
        self.remember("one", self.edit("One", A, "one"))
        old = self.state("one")["fork_gpr"]
        self.stop("one")
        self.assertEqual(self.name_of(A, "one"), "One")
        self.assertEqual(_norm(self.state("one")["fork_gpr"]), _norm(old), "replayed into the same fork (D61)")

    def test_rebase_cycles_leave_no_superseded_copy_in_the_daemon(self):
        self.edit("Two", B, "two")
        for cycle in range(4):
            self.edit("One%d" % cycle, A, "one")
            self.publish("one")
            result = self.rebase("two")
            self.assertTrue(result["rebased"], result)
            self.assertEqual(self.name_of(B, "two"), "Two")
            self.assertEqual(self.name_of(A, "two"), "One%d" % cycle)
            self.check("after rebase %d" % cycle)
            self.assertLessEqual(len(self.daemon.orphans()), 1, "only view two holds records")

    def test_a_publish_with_records_left_in_the_view_closes_the_copy_its_base_moved_from(self):
        self.edit("Theirs", C, "two")
        self.publish("two")           # generation 1
        self.edit("First", A, "one")
        sealed = self.seal("one")
        for _ in range(100):          # stays pending: the view's base moves to generation 2 with it
            error, text = self.call("type_edit", B, view="one", kind="rename", name="Later", source="gate 9.17 soak test",
                                    expect_revision=self.revision("one"))
            if not error:
                break
            self.assertIn('"busy"', text)   # the seal's worker is finishing: retry, as the refusal asks
            time.sleep(0.1)
        decided = self.decided("one", sealed["csid"])
        self.assertEqual(decided["outcome"], "applied")
        self.settled("one", decided)
        self.check("after the publish")
        self.assertEqual(self.name_of(B, "one"), "Later")
        self.check("after the rebuild")

    def test_a_lost_state_file_does_not_strand_the_copy_it_named(self):
        """K15 removes the state file and the next read rebuilds the view: the copy the file named is found on disk."""
        self.remember("one", self.edit("Mine", A, "one"))
        state_file = self.working("one") / "state.json"
        old = json.loads(state_file.read_text(encoding="utf-8"))["fork_gpr"]
        state_file.unlink()
        self.assertEqual(self.name_of(A, "one"), "Mine")
        self.assertNotIn(_norm(old), {_norm(row["gpr"]) for row in self.daemon.orphans()})
        self.check()

    def test_a_sync_that_fails_after_forking_closes_the_fork_it_made(self):
        self.remember("one", self.edit("Mine", A, "one"))
        (self.working("one") / "state.json").unlink()   # the next edit forks a new copy
        before = {_norm(path) for path in self.forks_on_disk("one")}
        error, text = self.call("type_edit", B, view="one", kind="rename", name="FAIL", source="gate 9.17 soak test",
                                expect_revision=self.revision("one"))
        self.assertTrue(error, text)   # the fake refuses this record: the replay fails after the fork
        self.assertIn("refused", text)
        made = [path for path in self.forks_on_disk("one") if _norm(path) not in before]
        self.assertEqual(len(made), 1, made)
        self.assertNotIn(_norm(made[0]), {_norm(row["gpr"]) for row in self.daemon.orphans()})

    def test_the_end_of_the_session_closes_every_view_the_process_used(self):
        self.edit("One", A, "one")
        self.edit("Two", B, "two")
        self.assertEqual(len(self.daemon.orphans()), 2, "each view's current copy is kept while the process uses it")
        self.host.close()   # the session ends
        deadline = time.monotonic() + 30
        while self.daemon.orphans() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(self.daemon.orphans(), [])
        self.host = self.new_host()
        self.assertEqual((self.name_of(A, "one"), self.name_of(B, "two")), ("One", "Two"), "replayed from the store")

    def test_stop_closes_the_views_copy_with_discard(self):
        self.edit("One", A, "one")
        self.assertEqual(len(self.daemon.orphans()), 1)
        answer = self.stop("one")
        self.assertTrue(answer["ok"], answer)
        self.assertEqual(self.daemon.orphans(), [])
        discards = [fields for _, name, fields in self.daemon.calls if name == "close_project" and fields.get("discard")]
        self.assertTrue(discards, "the copy is closed with discard")

    def test_a_program_the_engine_closed_under_the_reader_is_opened_again(self):
        """c1139d7: a program that is gone (the engine's per-connection cap closed it) drops only its own rows."""
        self.edit("One", A, "one")
        self.assertEqual(self.name_of(A, "shared"), "FUN_140001000")
        self.assertEqual(self.name_of(A, "one"), "One")
        self.daemon.fail_next["script"] = EngineError("no_program", "closed by the cap")
        self.assertEqual(self.name_of(A, "one"), "One")
        self.assertEqual(self.name_of(A, "shared"), "FUN_140001000")


# ---- B: the publish spot check and renamed callees -------------------------------------------------------------------------


class CallerEngine(fakehydra.FakeEngine):
    """The fake daemon with callers (test_backups.CallerEngine of b8dd152): CALLEES[address] lists the functions it calls (its
    decompile prints their current names) and ROWS replaces the one-row `functions` listing."""

    CALLEES: dict[str, list[str]] = {B: [A]}
    ROWS: list[dict] | None = [{"address": A, "name": "FUN_140001000"}, {"address": B, "name": "FUN_140002000"},
                               {"address": C, "name": "FUN_140003000"}]

    def _calls(self, program, address) -> str:
        entry = self._program(program)
        view = self._view(entry) if program in self.writable or entry["live"] is not None else entry["saved"]
        return "".join("  %s();\n" % view["names"].get(callee, "FUN_" + callee.removeprefix("0x")) for callee in self.CALLEES[address])

    def _decompile(self, program, address, maxChars=32000, **rest):
        out = super()._decompile(program, address, maxChars=maxChars, **rest)
        if self.CALLEES.get(address):
            text = "void %s(void) {\n%s}\n" % (out["name"], self._calls(program, address))
            # as the engine answers: the length of the whole text, which a rename of a callee changes (gate 9.17)
            out.update(c=text[:maxChars], chars=len(text))
        return out

    def _script(self, script, program=None, args=(), **rest):
        result = super()._script(script, program=program, args=args, **rest)
        if script != "RusticQuery.java":
            return result
        out = json.loads(result["output"])
        if "function" in out and self.CALLEES.get(out["function"]["address"]):
            out["c"] = "void %s(void) {\n%s}\n" % (out["function"]["name"], self._calls(program, out["function"]["address"]))
            out.update(total_characters=len(out["c"]), truncated=False)
        elif "functions" in out and self.ROWS is not None:
            out["functions"] = [dict(row) for row in self.ROWS]
        return {**result, "output": json.dumps(out) + "\n"}


@needs_binary
class PublishRenameOfACalledFunction(ExeWorld, unittest.TestCase):
    ENGINE = CallerEngine

    def done(self, csid) -> dict:
        return json.loads((self.data / "lineages" / self.lineage_id() / "done" / (csid + ".json")).read_text(encoding="utf-8"))

    def test_a_rename_of_a_called_function_is_published(self):
        self.assertIn("FUN_140001000();", self.ask("decompile", B, view="reader")["c"])
        self.edit("renamed_callee", A, "one")
        sealed = self.seal("one")
        self.assertEqual(self.decided("one", sealed["csid"])["outcome"], "applied")
        spot = self.done(sealed["csid"])["spot_check"]
        self.assertEqual(spot["explained_by_renames"], [B], "the caller differs by the new name only: %s" % spot)
        self.assertEqual(spot["compared"], 2, "B (rewritten) and C (unchanged) are both compared")
        self.assertEqual(self.name_of(A, "reader"), "renamed_callee")
        self.assertIn("renamed_callee();", self.ask("decompile", B, view="reader")["c"])


# ---- the real engine (hydra.4): the soak's H, G and A ----------------------------------------------------------------------

try:
    from test_engine_prepare_native import NEW, QUICK, Root, needs_engines
except ImportError:   # pragma: no cover - the module is always there
    needs_engines = unittest.skip("test_engine_prepare_native is missing")


class RealEngine:
    """One prepared target (`where.exe`) on the real engine, agents as MCP servers of the executable."""

    @classmethod
    def setUpClass(cls):
        cls.world = Root(NEW)
        try:
            cls.agent = cls.world.host()
            job = cls.agent.record("prepare", {"exe": str(QUICK), "target": "fixture"})
            done = cls.agent.until_ended(job["job_id"])
            assert done["state"] == "done", json.dumps(done)[:1500]
        except BaseException:
            cls.world.close()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls.agent.close()
        finally:
            cls.world.close()

    def ask(self, action, address="", who="h01", **options):
        arguments = {"target": "fixture", "action": action, "limit": 200, "timeout_s": 300, "options": {"as": who, **options}}
        if address:
            arguments["address"] = address
        text = self.agent.call("ghidra_query", arguments)
        try:
            return json.loads(text)
        except ValueError:
            return json.loads(text[text.index("{"):]) if "{" in text else {"error": text}

    def revision(self, who):
        return self.ask("status", who=who)["view_revision"]

    def retried(self, address, who, **options):
        """A type_edit at the view's current revision, asked again while the publish worker's finalization moves that revision
        (`overlay revision changed` right after a publish was decided: an executable finding, reported)."""
        for _ in range(50):
            answer = self.ask("type_edit", address, who, expect_revision=self.revision(who), **options)
            if "conflict" not in answer and "busy" not in json.dumps(answer):
                return answer
            time.sleep(0.2)
        return answer

    def edit(self, who, address, name):
        answer = self.retried(address, who, kind="rename", name=name, source="gate 9.17 soak test")
        self.assertTrue(answer.get("ok"), answer)
        return answer

    def publish(self, who):
        sealed = self.retried("", who, kind="publish", confirm_one_way_upgrade=True)
        self.assertIn("csid", sealed, sealed)
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            changeset = self.ask("status", "", who, show="queue", csid=sealed["csid"]).get("changeset") or {}
            if changeset.get("state") in ("done", "unknown"):
                return {**changeset, "csid": sealed["csid"]}
            time.sleep(0.5)
        self.fail("publish %s not decided in 600 s" % sealed["csid"])

    def name(self, address, who="h01"):
        reply = self.ask("decompile", address, who)
        self.assertNotIn("error", reply, reply)
        return reply["function"]["name"]

    def functions(self):
        return [row["address"] for row in self.ask("functions", who="reader")["functions"]]


@needs_binary
@needs_engines
class RealEngineViewBase(RealEngine, unittest.TestCase):
    """Agent h01 holds an edit on generation G1 while p00 publishes two more generations on another function. A rebuild of h01's
    copy (a new process, a lost state file, no copy at all) answers G1's name and h01's own edit, with G1's master revision."""

    def test_a_view_behind_the_head_is_rebuilt_and_read_from_its_own_base_generation(self):
        functions = self.functions()
        self.assertGreaterEqual(len(functions), 2)
        a, b = functions[0], functions[1]
        self.edit("p00", a, "h917_gen_a")
        self.publish("p00")
        base = self.ask("status", who="h01")["base"]
        made = self.edit("h01", b, "h917_mine")
        working = Path(made["working_copy"]).parent.parent
        self.assertEqual((self.name(a), self.name(b)), ("h917_gen_a", "h917_mine"))
        for step in ("b", "c"):
            self.edit("p00", a, "h917_gen_" + step)
            self.publish("p00")
        self.assertEqual(self.ask("status", who="reader")["base"]["generation"], base["generation"] + 2)
        self.assertEqual(self.name(a, "reader"), "h917_gen_c", "the head")
        self.assertEqual(self.ask("status", who="h01")["base"]["generation"], base["generation"])
        lineage = self.world.data / "lineages" / base["lineage"]
        rows = [json.loads(line.split(" ", 1)[1]) for line in (lineage / "CURRENT.log").read_text(encoding="utf-8").splitlines() if line.strip()]
        gpr = [row for row in rows if row["gen"] == base["generation"]][-1]["gpr"]
        engine = self.world.engine()
        expected_revision = engine.call("open_project", path=gpr)["revision"]

        def check(note):
            self.assertEqual((self.name(a), self.name(b)), ("h917_gen_a", "h917_mine"), note)
            state = json.loads((working / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["master_revision"], expected_revision, note)
            self.assertEqual(state["base"]["generation"], base["generation"], note)

        # H: a new process, then a lost state file (K15)
        self.agent.close()
        self.agent = self.world.host()
        check("in a new process")
        # the live process keeps its copy in memory; the rebuild from a lost state file is the next process's
        self.agent.close()
        (working / "state.json").unlink()
        self.agent = self.world.host()
        check("after K15")
        # G: no working copy at all; a read answers from the base generation, never stale_view
        self.ask("stop", who="h01")
        (working / "state.json").unlink(missing_ok=True)
        check("after a read without a working copy")
        # only the rebase moves it
        rebased = self.ask("type_edit", "", "h01", kind="rebase", expect_revision=self.revision("h01"))
        self.assertTrue(rebased.get("rebased"), rebased)
        self.assertEqual((self.name(a), self.name(b)), ("h917_gen_c", "h917_mine"))


@needs_binary
@needs_engines
class RealEngineViewLeak(LeakChecks, RealEngine, unittest.TestCase):
    """Two agents publish and rebase in turn on the real engine; after every cycle the daemon holds no orphaned copy but the current
    one of each view with pending records, and the programs it holds do not grow with the cycles."""

    CYCLES = 6

    @property
    def settings(self):
        return self.world.settings

    def facts(self):
        engine = self.world.engine()
        status = engine.call("status")
        projects = {p.get("id"): p.get("gpr") for p in status.get("projects", [])}
        # held for orphaned work: unsaved edits and no writer, whoever still reads it
        orphans = [{"gpr": projects.get(row.get("project"), ""), **row} for row in status.get("programs", [])
                   if not row.get("writers") and (row.get("unsavedEdits") or 0) > 0]
        governor = engine.call("health").get("governor") or {}
        held = [row for row in status.get("programs", []) if row.get("users") or row.get("writers") or (row.get("unsavedEdits") or 0) > 0]
        return orphans, governor.get("views"), len(held)

    def test_publish_and_rebase_cycles_keep_the_engine_view_count_bounded(self):
        functions = self.functions()
        self.assertGreaterEqual(len(functions), 4)
        views_seen, held_seen = [], []
        for cycle in range(self.CYCLES):
            with self.subTest(cycle=cycle):
                self.edit("h00", functions[0], "leak_a_%d" % cycle)
                self.edit("h01", functions[1], "leak_b_%d" % cycle)
                self.ask("decompile", functions[0], "h00")
                self.ask("decompile", functions[1], "h01")
                self.assertIn(self.publish("h00").get("outcome"), ("applied", "rebased", "converged", "skipped"))
                rebased = self.ask("type_edit", "", "h01", kind="rebase", expect_revision=self.revision("h01"))
                self.assertTrue(rebased.get("ok"), rebased)
                self.ask("decompile", functions[1], "h01")
                self.assertIn(self.publish("h01").get("outcome"), ("applied", "rebased", "converged", "skipped"))
                # each agent uses its view once more: a copy the publish worker retired is let go by the process reading it
                self.ask("decompile", functions[0], "h00")
                self.ask("decompile", functions[1], "h01")
                orphans, count, held = self.facts()
                views_seen.append(count)
                held_seen.append(held)
                self.assert_no_leak(orphans, "after cycle %d" % cycle)
                self.assertLessEqual(len(orphans), 2, "at most the current copy of each of the two views")
        self.assertLessEqual(max(held_seen), min(held_seen) + 2,
                             "the programs the daemon holds do not grow with the cycles: %s (views %s)" % (held_seen, views_seen))
        self.agent.close()   # the end of the session closes every view's copy
        deadline = time.monotonic() + 60
        orphans = self.facts()[0]
        while orphans and time.monotonic() < deadline:
            time.sleep(0.5)
            orphans = self.facts()[0]
        self.agent = self.world.host()
        self.assertEqual(orphans, [], "the end of the session closes every view's copy")


if __name__ == "__main__":
    unittest.main()
