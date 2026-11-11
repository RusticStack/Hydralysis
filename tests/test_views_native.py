"""Views, publish, rebase and merge (PROTOCOL-3.md 4.7, 4.8, 4.10, D45) through `hydralysis.exe`, on the fake daemon behind a real socket.

These are the cases of the deleted `tests/test_views.py` (b8dd152) whose behaviour a caller of the executable can observe: what
`ghidra_query type_edit` answers for an edit, a publish (`kind=publish`), a rebase and a merge; how a changeset moves through the
publish queue (`status show=queue`) until it is decided; what the master and each view read after it; and the refusals
(`revision_changed`, `publish_conflict`, `stale_view`, `confirmation_required`, `nothing_to_commit`). Each test names the case it
ports. The publish job is the executable's own worker (`hydralysis publish-job`), which joins the fake daemon on its own connection.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import unittest
from pathlib import Path

import fakehydra
import fakewire
from support import workdir
from test_mcp_native import Host, needs_binary

A, B, C = "0x140001000", "0x140001100", "0x140001200"


def payload(reply: dict) -> dict:
    """The JSON of a reply's text: a result, or the object after a refusal's `Type: ` prefix."""
    text = reply["content"][0]["text"]
    start = text.find("{")
    if start < 0:
        return {"text": text}
    try:
        return json.loads(text[start:])
    except ValueError:
        return {"text": text}


@needs_binary
class ViewWorld(unittest.TestCase):
    """One target on the fake daemon (`fakehydra`, with effects: a rename changes what a read answers), registered in the
    configuration the executable loads, and one MCP host that every call of a test goes through."""

    def setUp(self):
        self.temp = workdir("views")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "owned.exe"
        self.exe.write_bytes(b"MZ a small owned executable")
        self.digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.daemon = fakehydra.reset()
        self.daemon.effects = True
        self.gpr = self.root / "analysed" / "Owned" / "Owned.gpr"
        self.daemon.add_project(self.gpr, {"/owned.exe": {"sha256": self.digest, "functions": 3}})
        self.install = fakewire.fake_install(self.root / "install")
        self.settings = {"root": str(self.root / "data"), "hydra_dir": str(self.install),
                         "backup_roots": [{"path": str(self.root / "backups")}],
                         **fakewire.fake_runtime(self.root / "runtime"), **self.extra_settings()}
        self.daemon.hello_extra = {"protocol": 3, "capabilities": {"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}}
        self.wire = fakewire.WireDaemon(Path(self.settings["root"]), self.install)
        self.addCleanup(self.wire.close)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        self.host = Host({"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config), "HYDRALYSIS_WORKER_IDLE_S": "60"})
        self.host.__enter__()
        self.addCleanup(self.host.__exit__, None, None, None)
        # registered as a caller registers an analysed project: adopted in place (targets.json), which gives it its lineage
        adopted = self.host.call("prepare", {"action": "adopt", "path": str(self.gpr), "exe": str(self.exe), "target": "owned"})
        self.assertFalse(adopted.get("isError"), adopted)

    def extra_settings(self) -> dict:
        return {}

    # ---- calls ----------------------------------------------------------------------------------------------------
    def query(self, action: str, address: str = "", **options) -> tuple[bool, dict]:
        arguments = {"target": "owned", "action": action, "timeout_s": 120}
        if address:
            arguments["address"] = address
        if options:
            arguments["options"] = options
        reply = self.host.call("ghidra_query", arguments)
        return bool(reply.get("isError")), payload(reply)

    def ok(self, action: str, address: str = "", **options) -> dict:
        error, body = self.query(action, address, **options)
        self.assertFalse(error, body)
        return body

    def refused(self, action: str, address: str = "", **options) -> dict:
        error, body = self.query(action, address, **options)
        self.assertTrue(error, body)
        return body

    def status(self, view: str) -> dict:
        return self.ok("status", view=view)

    def revision(self, view: str) -> int:
        return self.status(view)["overlays"]["revision"]

    def edit(self, name: str, address: str = A, view: str = "one", **fields) -> dict:
        return self.ok("type_edit", address, kind="rename", name=name, source="cited test evidence", view=view,
                       expect_revision=self.revision(view), **fields)

    def seal(self, view: str, **options) -> dict:
        body = {"kind": "publish", "confirm_one_way_upgrade": True, "view": view, "expect_revision": self.revision(view), **options}
        return self.ok("type_edit", **body)

    def job(self, sealed: dict, seconds: float = 120) -> dict:
        """The publish job's record once it has ended: `result` when the changeset was decided, `error_payload` when it was refused."""
        deadline = time.monotonic() + seconds
        while True:
            record = payload(self.host.call("job", {"id": sealed["id"]}))
            if record.get("state") not in ("queued", "running") or time.monotonic() > deadline:
                return record
            time.sleep(0.05)

    def decided(self, sealed: dict, view: str) -> dict:
        """What `status show=queue` says of the changeset, once its job ended."""
        self.job(sealed)
        return self.ok("status", view=view, show="queue", csid=sealed["csid"])["changeset"]

    def publish(self, view: str, **options) -> dict:
        """Seal and wait, as the old `ViewWorld.publish`: the decision (`result`), or the refusal (`error_payload`)."""
        record = self.job(self.seal(view, **options))
        return record.get("result") or record.get("error_payload") or record

    def rebase(self, view: str, **options) -> tuple[bool, dict]:
        revision = options.pop("expect_revision", None)
        return self.query("type_edit", kind="rebase", view=view, expect_revision=self.revision(view) if revision is None else revision, **options)

    def merge(self, source: str, destination: str, **options) -> tuple[bool, dict]:
        revision = options.pop("expect_revision", None)
        return self.query("type_edit", kind="merge", view=destination,
                          expect_revision=self.revision(destination) if revision is None else revision, **{"from": source}, **options)

    def name_of(self, address: str = A, view: str = "shared") -> str:
        return self.ok("decompile", address, view=view)["function"]["name"]

    def names(self, addresses, view: str = "shared") -> dict:
        return {address: self.name_of(address, view) for address in addresses}

    def changes(self, view: str) -> list:
        return self.ok("status", view=view, show="changes")["changes"]

    def pending(self, view: str) -> list:
        return [change["id"] for change in self.changes(view) if change["state"] == "pending"]

    def hold(self) -> threading.Event:
        """The publish leader stopped at its first engine call (`fork_project`) until the event is set: a queue forms behind it."""
        release = threading.Event()
        release.entered = threading.Event()

        def held(fields):
            release.entered.set()
            release.wait(60)
        self.wire.before["fork_project"] = held
        self.addCleanup(release.set)
        return release

    def let_go(self, release: threading.Event) -> None:
        self.wire.before.pop("fork_project", None)
        release.set()


class Publish(ViewWorld):
    def test_a_publish_makes_one_generation_that_the_manifest_and_the_log_name(self):
        self.edit("Mine", A, view="one")
        sealed = self.seal("one")
        self.assertEqual((sealed["publish_pending"]["state"], sealed["position"]), ("publish_pending", 1))
        self.assertTrue(sealed["csid"].startswith("c-"))
        result = self.job(sealed)["result"]
        self.assertEqual((result["outcome"], result["generation"], result["base_generation"]), ("applied", 1, 0))
        self.assertEqual(list(result["record_outcomes"].values()), ["applied"])
        changeset = self.ok("status", view="one", show="queue", csid=sealed["csid"])["changeset"]
        self.assertEqual((changeset["state"], changeset["outcome"], changeset["generation"]), ("done", "applied", 1))
        self.assertEqual(self.name_of(A), "Mine")  # the master now answers with it

    def test_the_publishing_view_is_finalized_in_one_store_write(self):
        record = self.edit("Mine", A, view="one")["overlay_id"]
        self.publish("one")
        status = self.status("one")
        self.assertEqual((status["overlays"]["pending"], status["overlays"]["committed"]), (0, 1))
        self.assertEqual([(change["id"], change["state"]) for change in self.changes("one")], [(record, "committed")])
        self.assertEqual(status["base"]["generation"], 1)
        self.assertNotIn("stale", status)
        self.assertEqual(self.name_of(A, view="one"), "Mine")

    def test_an_edit_read_before_the_finalize_of_its_view_is_rebased_when_its_subject_was_not_published(self):
        self.edit("Mine", A, view="one")
        before = self.revision("one")
        self.publish("one")
        result = self.ok("type_edit", B, kind="rename", name="Other", source="test", view="one", expect_revision=before)
        self.assertEqual((result["revision"], result["rebased"]), (3, True))

    def test_an_edit_read_before_the_finalize_of_its_view_still_conflicts_on_a_published_subject(self):
        self.edit("Mine", A, view="one")
        before = self.revision("one")
        self.publish("one")
        body = self.refused("type_edit", A, kind="rename", name="Again", source="test", view="one", expect_revision=before)
        self.assertEqual((body["conflict"], body["overlapping"]), ("overlay revision changed", ["address:" + A]))

    def test_the_same_pending_records_sealed_twice_are_one_changeset(self):
        self.edit("Mine", A, view="one")
        release = self.hold()
        first = self.seal("one")
        second = self.seal("one")
        self.let_go(release)
        self.assertEqual((first["csid"], second["reused"]), (second["csid"], True))
        self.assertEqual(self.decided(first, "one")["outcome"], "applied")

    def test_a_publish_needs_the_confirmation_the_revision_and_records(self):
        self.edit("Mine", A, view="one")
        body = self.refused("type_edit", kind="publish", view="one", expect_revision=self.revision("one"))
        self.assertEqual(body["error"], "confirmation_required")
        body = self.refused("type_edit", kind="publish", confirm_one_way_upgrade=True, view="one", expect_revision=0)
        self.assertEqual(body["error"], "revision_changed")
        self.refused("type_edit", kind="publish", confirm_one_way_upgrade=True, view="one")          # no expect_revision
        self.refused("type_edit", kind="publish", confirm_one_way_upgrade=True, view="one", expect_revision=1, surprise=1)
        body = self.refused("type_edit", kind="publish", confirm_one_way_upgrade=True, view="two", expect_revision=0)
        self.assertEqual(body["error"], "nothing_to_commit")  # a view with no records

    def test_records_added_while_a_changeset_waits_stay_pending(self):
        first = self.edit("First", A, view="one")["overlay_id"]
        release = self.hold()
        sealed = self.seal("one")
        later = self.edit("Later", B, view="one")["overlay_id"]
        self.let_go(release)
        result = self.job(sealed)["result"]
        self.assertEqual(list(result["record_outcomes"]), [first])
        self.assertEqual(self.pending("one"), [later])

    def test_two_views_on_different_subjects_publish_one_after_the_other_and_the_second_is_rebased(self):
        self.edit("FromOne", A, view="one")
        self.edit("FromTwo", B, view="two")
        sealed_one = self.seal("one")
        self.assertEqual(self.job(sealed_one)["result"]["outcome"], "applied")
        sealed_two = self.seal("two")
        self.assertLess(sealed_one["csid"], sealed_two["csid"])
        result = self.job(sealed_two)["result"]
        self.assertEqual((result["outcome"], result["generation"], result["base_generation"]), ("rebased", 2, 1))
        self.assertEqual(self.names([A, B]), {A: "FromOne", B: "FromTwo"})
        self.assertEqual(self.status("two")["base"]["generation"], 2)

    def test_a_conflict_publishes_nothing_names_the_editor_and_keeps_the_records_pending(self):
        self.edit("Theirs", A, view="one")
        record = self.edit("Mine", A, view="two")["overlay_id"]
        self.publish("one")
        sealed = self.seal("two")
        job = self.job(sealed)
        self.assertEqual(job["state"], "failed", job)
        body = job["error_payload"]
        self.assertEqual(body["error"], "publish_conflict")
        conflict = body["conflicts"][0]
        self.assertEqual((conflict["subject"], conflict["field"], conflict["theirs"], conflict["mine"]), ("address:" + A, "name", "Theirs", "Mine"))
        self.assertEqual([item["generation"] for item in conflict["editors"]], [1])
        self.assertEqual(conflict["editors"][0]["views"], ["one"])
        queue = self.ok("status", view="two", show="queue", csid=sealed["csid"])
        self.assertEqual(queue["changeset"]["outcome"], "conflict")
        self.assertEqual([row.get("generation") for row in queue["recent"] if row.get("generation")], [1])  # no generation was made
        self.assertEqual(self.pending("two"), [record])  # never dropped
        self.assertEqual(self.name_of(A), "Theirs")

    def test_a_changeset_with_a_conflict_and_a_clean_record_publishes_the_clean_one_and_reports_the_conflict(self):
        """Not a case of the old file: what Python's `drain` did (b8dd152 views.py, `accepted` holds every changeset with a record to
        apply, whatever its outcome), held here so that the executable keeps doing it. The clean record goes into a generation, the
        changeset's outcome is `conflict` with that generation, and the rebase lists the conflict. Intended difference from Python:
        Python's refusal said "nothing was published" with no conflict rows (its done record of an accepted changeset kept none); the
        executable's refusal names the generation, the published record and the conflicting one."""
        self.edit("Theirs", A, view="one")
        mine = self.edit("Mine", A, view="two")["overlay_id"]
        other = self.edit("Other", B, view="two")["overlay_id"]
        self.publish("one")
        sealed = self.seal("two")
        job = self.job(sealed)
        refusal = job["error_payload"]
        self.assertEqual((job["state"], refusal["error"], refusal["generation"], refusal["published"]), ("failed", "publish_conflict", 2, [other]))
        self.assertEqual([(row["id"], row["subject"]) for row in refusal["conflicts"]], [(mine, "address:" + A)])
        self.assertIn("published in generation 2", refusal["message"])
        self.assertNotIn("nothing was published", refusal["message"])
        changeset = self.ok("status", view="two", show="queue", csid=sealed["csid"])["changeset"]
        self.assertEqual((changeset["outcome"], changeset["generation"]), ("conflict", 2))
        self.assertEqual(self.names([A, B]), {A: "Theirs", B: "Other"})
        self.assertEqual([(change["address"], change["state"]) for change in self.changes("two")], [(A, "pending"), (B, "committed")])
        error, rebased = self.rebase("two")
        self.assertEqual((rebased["outcome"], [item["subject"] for item in rebased["conflicts"]]), ("conflict", ["address:" + A]))

    def test_done_means_settled_a_read_and_an_edit_right_after_it_need_no_wait(self):
        """`status show=queue` reports a changeset `done` only once it is final in the view that sealed it: the view is on the new
        generation, a read is answered, and the revision read then is the one the next edit is checked against (nothing finalizes
        the view after `done`)."""
        for cycle in range(5):
            self.edit("Mine%d" % cycle, A, view="one")
            sealed = self.seal("one")
            deadline = time.monotonic() + 60
            while True:
                changeset = self.ok("status", view="one", show="queue", csid=sealed["csid"])["changeset"]
                if changeset["state"] == "done":
                    break
                self.assertLess(time.monotonic(), deadline, changeset)
            self.assertEqual(changeset["outcome"], "applied")
            status = self.status("one")
            self.assertEqual(status["base"]["generation"], changeset["generation"], cycle)
            revision = status["overlays"]["revision"]
            self.assertEqual(self.name_of(A, "one"), "Mine%d" % cycle)
            self.ok("type_edit", B, kind="rename", name="Next%d" % cycle, source="cited test evidence", view="one", expect_revision=revision)
            self.assertEqual(self.revision("one"), revision + 1, "only the edit moved the revision")

    def test_values_the_master_already_holds_converge_and_the_records_leave_the_view(self):
        self.edit("Same", A, view="one")
        record = self.edit("Same", A, view="two")["overlay_id"]
        self.publish("one")
        result = self.publish("two")
        self.assertEqual((result["outcome"], result["generation"], result["converged"]), ("converged", None, [record]))
        self.assertEqual(self.pending("two"), [])

    def test_a_record_published_from_another_view_matches_by_merged_from(self):
        self.edit("Shared", A, view="one")
        error, merged = self.merge("one", "two")
        self.assertFalse(error, merged)
        self.assertEqual(merged["merged"], 1)
        self.assertEqual(self.publish("two")["generation"], 1)
        # the first view still holds its record; publishing it again is "already in the master", not a second application
        result = self.publish("one")
        self.assertEqual((result["outcome"], result["generation"]), ("skipped", None))

    def test_a_pending_view_edit_after_the_publish_sees_the_new_generation_as_its_base(self):
        self.edit("One", A, view="one")
        self.publish("one")
        self.assertEqual(self.edit("More", B, view="one")["revision"], 3)  # edit after a publish: the view is not stale
        self.assertEqual(self.names([A, B], "one"), {A: "One", B: "More"})

    def test_a_publish_is_refused_by_a_tampered_generation(self):
        """Old `test_a_publish_is_refused_by_a_damaged_log_and_by_a_tampered_generation`, its tampered half."""
        self.edit("One", A, view="one")
        first = self.publish("one")
        Path(first["gpr"]).write_text("someone wrote here", encoding="utf-8")
        self.edit("Two", B, view="two")
        sealed = self.seal("two")
        job = self.job(sealed, seconds=30)
        self.assertNotEqual((job.get("result") or {}).get("outcome"), "applied", job)
        changeset = self.ok("status", view="two", show="queue", csid=sealed["csid"]).get("changeset") or {}
        self.assertNotEqual(changeset.get("state"), "done", changeset)  # still queued: nothing was decided
        self.assertTrue(self.pending("two"))


class Queue(ViewWorld):
    def extra_settings(self) -> dict:
        return {"publish_batch_max": 1}   # one generation per changeset: the order is read off the generations

    def test_the_queue_is_first_in_first_out_and_position_and_eta_are_reported(self):
        """The leader is held at its first engine call, so the three changesets wait in the queue together."""
        for index, view in enumerate(("v0", "v1", "v2")):
            self.edit("Name%d" % index, [A, B, C][index], view=view)
        release = self.hold()
        sealed = [self.seal(view) for view in ("v0", "v1", "v2")]
        self.assertTrue(release.entered.wait(60), "the leader never reached the engine")
        self.assertEqual([item["position"] for item in sealed], [1, 2, 3])
        self.assertIsNone(sealed[2]["etaMs"])  # nothing was measured yet: no figure is stated
        status = self.ok("status", show="queue", view="v2")
        self.assertEqual([item["csid"] for item in status["queue"]["changesets"]], [item["csid"] for item in sealed])
        self.let_go(release)
        decided = [self.decided(item, view) for item, view in zip(sealed, ("v0", "v1", "v2"))]
        self.assertEqual([(item["state"], item["outcome"], item["generation"]) for item in decided],
                         [("done", "applied", 1), ("done", "rebased", 2), ("done", "rebased", 3)])
        self.assertEqual(self.ok("status", show="queue", view="v0")["queue"]["changesets"], [])
        self.assertEqual(self.names([A, B, C]), {A: "Name0", B: "Name1", C: "Name2"})


class Batch(ViewWorld):
    """`publish_batch_max` above 1 (D45): several changesets in one generation, each decided on its own."""

    def extra_settings(self) -> dict:
        return {"publish_batch_max": 3}

    def gathered(self, views: tuple) -> list:
        """The changesets of VIEWS sealed while the leader of a first one (view `zero`, subject C) is held inside its build: when it is
        let go, they are what the queue holds, and the next batch takes them together."""
        self.edit("Blocker", C, view="zero")
        release = self.hold()
        blocker = self.seal("zero")
        self.assertTrue(release.entered.wait(60), "the leader never reached the engine")
        sealed = [self.seal(view) for view in views]
        self.let_go(release)
        self.assertEqual(self.job(blocker)["result"]["generation"], 1)
        return [self.decided(item, view) for item, view in zip(sealed, views)]

    def test_a_batch_makes_one_generation_for_several_changesets_and_rejects_the_conflicting_one_alone(self):
        self.edit("First", A, view="one")
        self.edit("Second", B, view="two")
        self.edit("Clash", A, view="three")  # the same subject as `one`, sealed after it: it loses, the others do not
        decided = self.gathered(("one", "three", "two"))
        self.assertEqual([item["outcome"] for item in decided], ["rebased", "conflict", "rebased"])
        self.assertEqual([item.get("generation") for item in decided], [2, None, 2])  # one generation for the two that applied
        self.assertEqual(self.names([A, B, C]), {A: "First", B: "Second", C: "Blocker"})
        self.assertTrue(self.pending("three"))  # the loser's record is pending still

    def test_a_later_changeset_in_a_batch_is_checked_against_the_one_before_it(self):
        self.edit("Early", A, view="one")
        self.edit("Late", A, view="two")
        decided = self.gathered(("one", "two"))
        # `two` rests on the original value, which `one` changes inside the same batch: a conflict, not a lost update
        self.assertEqual([item["outcome"] for item in decided], ["rebased", "conflict"])
        self.assertEqual(self.name_of(A), "Early")


class Rebase(ViewWorld):
    def stale_view(self) -> str:
        """View `two` holds a record on generation 0; view `one` publishes generation 1 meanwhile."""
        self.edit("FromOne", A, view="one")
        record = self.edit("FromTwo", B, view="two")["overlay_id"]
        self.publish("one")
        return record

    def test_a_view_is_stale_after_a_publish_refuses_edits_with_next_and_the_editors_and_keeps_answering(self):
        self.edit("FromOne", A, view="one")
        self.edit("FromTwo", B, view="two")
        self.edit("AlsoTwo", A, view="two")
        self.publish("one")
        self.assertEqual(self.name_of(B, view="two"), "FromTwo")  # reads keep answering from its working copy
        revision = self.revision("two")
        body = self.refused("type_edit", C, kind="rename", name="More", source="cited test evidence", view="two", expect_revision=revision)
        self.assertEqual((body["error"], body["stale"]), ("stale_view", "master_generation_changed"))
        self.assertEqual((body["next"]["options"]["kind"], body["next"]["options"]["expect_revision"]), ("rebase", revision))
        self.assertEqual([(item["generation"], item["views"]) for item in body["editors"]], [(1, ["one"])])
        self.assertEqual(body["head"]["generation"], 1)

    def test_a_clean_rebase_keeps_the_record_and_moves_the_base(self):
        record = self.stale_view()
        error, result = self.rebase("two")
        self.assertFalse(error, result)
        self.assertEqual((result["rebased"], result["outcome"], result["kept"], result["verified"]), (True, "clean", [record], True))
        self.assertEqual((result["from_generation"], result["to_generation"]), (0, 1))
        self.assertEqual(self.status("two")["base"]["generation"], 1)
        self.assertEqual(self.names([A, B], "two"), {A: "FromOne", B: "FromTwo"})  # the new base plus the replayed record
        self.assertEqual(self.edit("Again", C, view="two")["revision"], 3)  # not stale any more (the rebase was revision 2)
        self.assertEqual(self.rebase("two")[1]["outcome"], "up_to_date")

    def test_a_rebased_view_publishes_as_applied(self):
        self.stale_view()
        self.assertFalse(self.rebase("two")[0])
        self.assertEqual(self.publish("two")["outcome"], "applied")

    def test_the_value_the_master_already_holds_converges(self):
        self.edit("Same", A, view="one")
        record = self.edit("Same", A, view="two")["overlay_id"]
        self.publish("one")
        error, result = self.rebase("two")
        self.assertFalse(error, result)
        self.assertEqual((result["converged"], result["kept"]), ([record], []))
        self.assertEqual(self.pending("two"), [])
        self.assertEqual(self.status("two")["base"]["generation"], 1)

    def test_a_conflict_changes_nothing_and_lists_what_the_master_holds(self):
        self.edit("Theirs", A, view="one")
        record = self.edit("Mine", A, view="two")["overlay_id"]
        self.publish("one")
        before = (self.changes("two"), self.revision("two"))
        error, result = self.rebase("two")
        self.assertEqual((result["ok"], result["rebased"], result["outcome"]), (False, False, "conflict"))
        conflict = result["conflicts"][0]
        self.assertEqual((conflict["id"], conflict["subject"], conflict["field"], conflict["master_now"], conflict["after"], conflict["before"]),
                         (record, "address:" + A, "name", "Theirs", "Mine", "FUN_" + A.removeprefix("0x")))
        self.assertEqual(conflict["editors"][0]["generation"], 1)
        self.assertEqual((self.changes("two"), self.revision("two")), before)  # untouched
        self.assertEqual(self.name_of(A, view="two"), "Mine")  # and the view still answers from its own copy

    def test_resolve_take_mine_keeps_the_record_re_anchored_to_the_master_value(self):
        self.edit("Theirs", A, view="one")
        record = self.edit("Mine", A, view="two")["overlay_id"]
        self.publish("one")
        error, result = self.rebase("two", resolve={"address:" + A: "take_mine"})
        self.assertFalse(error, result)
        self.assertEqual((result["outcome"], result["kept"], result["reanchored"]), ("resolved", [record], [record]))
        self.assertEqual(self.changes("two")[0]["effects"][0]["before"], "Theirs")
        self.assertEqual(self.name_of(A, view="two"), "Mine")
        self.assertEqual(self.publish("two")["outcome"], "applied")  # it now rests on the master's value
        self.assertEqual(self.name_of(A), "Mine")

    def test_resolve_keep_drops_the_record_and_the_records_that_rest_on_it(self):
        self.edit("Theirs", A, view="one")
        first = self.edit("Mine", A, view="two")["overlay_id"]
        second = self.edit("MineAgain", A, view="two")["overlay_id"]
        other = self.edit("Unrelated", B, view="two")["overlay_id"]
        self.publish("one")
        error, result = self.rebase("two", resolve={"address:" + A: "keep"})
        self.assertFalse(error, result)
        self.assertEqual((sorted(result["dropped_keep"]), result["kept"]), (sorted([first, second]), [other]))
        self.assertEqual(self.pending("two"), [other])
        self.assertEqual(self.names([A, B], "two"), {A: "Theirs", B: "Unrelated"})

    def test_the_expected_revision_must_match(self):
        self.stale_view()
        error, body = self.rebase("two", expect_revision=0)
        self.assertTrue(error, body)
        self.assertIn("conflict", body)

    def test_a_view_with_no_lineage_has_nothing_to_rebase(self):
        self.edit("Mine", A, view="one")
        self.assertEqual(self.rebase("one")[1]["outcome"], "up_to_date")


class Merge(ViewWorld):
    def test_records_move_to_the_destination_with_new_ids_and_merged_from(self):
        first = self.edit("One", A, view="src")
        second = self.edit("Two", B, view="src")
        error, result = self.merge("src", "dst")
        self.assertFalse(error, result)
        self.assertEqual((result["outcome"], result["merged"]), ("merged", 2))
        self.assertTrue(set(result["ids"]).isdisjoint({first["overlay_id"], second["overlay_id"]}))
        self.assertEqual([item["effects"][0]["after"] for item in self.changes("dst")], ["One", "Two"])
        self.assertEqual(self.names([A, B], "dst"), {A: "One", B: "Two"})
        self.assertEqual(self.revision("dst"), 2)

    def test_a_second_merge_is_idempotent_and_the_next_one_takes_only_what_is_new(self):
        self.edit("One", A, view="src")
        self.assertFalse(self.merge("src", "dst")[0])
        self.assertEqual(self.merge("src", "dst")[1]["merged"], 0)
        self.edit("Two", B, view="src")
        self.assertEqual(self.merge("src", "dst")[1]["merged"], 1)
        self.assertEqual(len(self.changes("dst")), 2)

    def test_a_conflict_is_returned_with_theirs_and_mine_and_nothing_is_merged(self):
        self.edit("Source", A, view="src")
        self.edit("Destination", A, view="dst")
        before = self.changes("dst")
        error, result = self.merge("src", "dst")
        self.assertEqual((result["ok"], result["outcome"], result["merged"]), (False, "conflict", 0))
        conflict = result["conflicts"][0]
        self.assertEqual((conflict["subject"], conflict["theirs"], conflict["mine"]), ("address:" + A, "Destination", "Source"))
        self.assertEqual(self.changes("dst"), before)

    def test_resolve_take_mine_applies_over_the_destination_and_keep_leaves_it(self):
        self.edit("Source", A, view="src")
        self.edit("Destination", A, view="dst")
        error, kept = self.merge("src", "dst", resolve={"address:" + A: "keep"})
        self.assertFalse(error, kept)
        self.assertEqual((kept["merged"], kept["kept_destination"] != []), (0, True))
        self.assertEqual(self.name_of(A, view="dst"), "Destination")
        self.assertEqual(self.merge("src", "dst")[1]["merged"], 0)  # decided, so not offered again
        self.edit("Again", A, view="src")
        error, taken = self.merge("src", "dst", resolve={"address:" + A: "take_mine"})
        self.assertFalse(error, taken)
        self.assertEqual(taken["merged"], 1)
        self.assertEqual(self.name_of(A, view="dst"), "Again")

    def test_a_value_the_destination_already_holds_is_converged_not_appended(self):
        self.edit("Same", A, view="src")
        self.edit("Same", A, view="dst")
        error, result = self.merge("src", "dst")
        self.assertFalse(error, result)
        self.assertEqual((result["merged"], len(result["converged"])), (0, 1))
        self.assertEqual(len(self.changes("dst")), 1)

    def test_two_opposite_merges_at_once_do_not_deadlock(self):
        """Two hosts (two processes) merge in opposite directions at the same moment."""
        self.edit("One", A, view="left")
        self.edit("Two", B, view="right")
        other = Host({"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config), "HYDRALYSIS_WORKER_IDLE_S": "60"})
        other.__enter__()
        self.addCleanup(other.__exit__, None, None, None)
        arguments = {source: {"target": "owned", "action": "type_edit", "timeout_s": 120,
                              "options": {"kind": "merge", "from": source, "view": destination, "expect_revision": self.revision(destination)}}
                     for source, destination in (("left", "right"), ("right", "left"))}
        outcomes = {}

        def run(host, source):
            try:
                reply = host.call("ghidra_query", arguments[source])
                outcomes[source] = payload(reply) if reply.get("isError") else payload(reply).get("merged")
            except BaseException as error:  # noqa: BLE001 - the assertion below shows it
                outcomes[source] = error
        threads = [threading.Thread(target=run, args=(self.host, "left")), threading.Thread(target=run, args=(other, "right"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertFalse(any(thread.is_alive() for thread in threads), "a merge deadlocked")
        self.assertEqual(outcomes, {"left": 1, "right": 1})
        self.assertEqual(self.names([A, B], "left"), {A: "One", B: "Two"})
        self.assertEqual(self.names([A, B], "right"), {A: "One", B: "Two"})

    def test_a_stale_view_is_refused_with_stale_view(self):
        self.edit("One", A, view="src")
        self.edit("Mine", B, view="dst")
        self.edit("Head", C, view="other")
        self.publish("other")
        error, body = self.merge("src", "dst")
        self.assertTrue(error, body)
        self.assertEqual(body["error"], "stale_view")


class PerAgentViews(ViewWorld):
    """Callers that name themselves with `options.as`: each has a view of its own (Y5, D43)."""

    def ask(self, agent: str, action: str, address: str = "", **options) -> tuple[bool, dict]:
        return self.query(action, address, **{"as": agent}, **options)

    def revision_of(self, agent: str) -> int:
        return self.ask(agent, "status")[1]["view_revision"]

    def rename(self, agent: str, name: str, address: str = A, **options) -> dict:
        revision = options.pop("expect_revision", None)
        error, body = self.ask(agent, "type_edit", address, kind="rename", name=name, source="cited test evidence",
                               expect_revision=self.revision_of(agent) if revision is None else revision, **options)
        self.assertFalse(error, body)
        return body

    def seen(self, agent: str, address: str = A, **options) -> str:
        error, body = self.ask(agent, "decompile", address, **options)
        self.assertFalse(error, body)
        return body["function"]["name"]

    def publish_as(self, agent: str) -> dict:
        error, sealed = self.ask(agent, "type_edit", kind="publish", confirm_one_way_upgrade=True, expect_revision=self.revision_of(agent))
        self.assertFalse(error, sealed)
        return self.job(sealed)

    def test_an_edit_goes_to_the_agents_own_view_and_every_other_caller_reads_the_master(self):
        self.rename("agent-1", "Mine", A)
        self.assertEqual(self.seen("agent-1"), "Mine")
        self.assertEqual(self.seen("agent-2"), "FUN_140001000")
        self.assertEqual(self.name_of(A), "FUN_140001000")

    def test_the_shared_view_and_every_agent_view_keep_the_mandatory_expect_revision(self):
        for options in ({"view": "shared"}, {}):
            error, refused = self.ask("agent-1", "type_edit", A, kind="rename", name="X", source="cited", **options)
            self.assertTrue(error, refused)
            self.assertEqual((refused["error"], refused["current_revision"]), ("expect_revision_required", 0))

    def test_a_stale_expect_revision_is_rebased_or_refused_naming_the_other_editor(self):
        self.rename("agent-1", "One", A)
        revision = self.revision_of("agent-1")
        self.rename("agent-1", "Two", A)  # a second caller of the same id edits the same subject
        self.assertTrue(self.rename("agent-1", "Three", C, expect_revision=revision)["rebased"], "a different subject is rebased")
        error, refused = self.ask("agent-1", "type_edit", A, kind="rename", name="Mine-too", source="cited", expect_revision=revision)
        self.assertTrue(error, refused)
        self.assertEqual(refused["conflict"], "overlay revision changed")
        self.assertIn("address:" + A, refused["subjects_changed_since"])
        self.assertTrue(refused["latest_editor"], "the conflict names the editor")
        self.assertEqual(self.seen("agent-1", A), "Two", "the stale edit was not applied over the other caller's")

    def test_a_reply_names_view_agent_base_and_the_staleness_when_the_view_is_behind(self):
        self.rename("agent-1", "Mine", A)
        self.rename("agent-2", "Theirs", B)
        self.assertEqual(self.publish_as("agent-2")["result"]["outcome"], "applied")
        reply = self.ask("agent-1", "decompile", A)[1]
        self.assertEqual(reply["stale"], {"base": 0, "head": 1, "behind": 1})
        self.assertEqual((reply["base"]["generation"], reply["function"]["name"]), (0, "Mine"))
        master = self.ask("agent-3", "decompile", A)[1]
        self.assertNotIn("stale", master, "a master read is never stale")
        self.assertEqual(master["base"]["generation"], 1)

    def test_an_edit_in_a_view_that_is_behind_is_rebased_first_when_that_is_clean(self):
        self.rename("agent-1", "Mine", A)
        self.rename("agent-2", "Theirs", B)
        self.publish_as("agent-2")
        edited = self.rename("agent-1", "More", C)
        self.assertEqual((edited["auto_rebased"]["to_generation"], edited["base"]["generation"]), (1, 1))
        self.assertNotIn("stale", edited)
        self.assertEqual((self.seen("agent-1", A), self.seen("agent-1", B), self.seen("agent-1", C)), ("Mine", "Theirs", "More"))

    def test_an_edit_that_would_conflict_with_the_head_is_refused_with_stale_view_naming_the_editors(self):
        self.rename("agent-1", "Mine", A)
        self.rename("agent-2", "Theirs", A)
        self.publish_as("agent-2")
        error, refused = self.ask("agent-1", "type_edit", B, kind="rename", name="More", source="cited", expect_revision=self.revision_of("agent-1"))
        self.assertTrue(error, refused)
        self.assertEqual(refused["error"], "stale_view")
        self.assertTrue(refused["editors"], "stale_view names the editors that moved the head")
        self.assertEqual(refused["next"]["options"]["kind"], "rebase")
        self.assertEqual(self.seen("agent-1", A), "Mine", "the view keeps answering from what it has")

    def test_follow_head_moves_a_clean_view_and_rebases_a_dirty_one_when_that_is_clean(self):
        self.rename("agent-1", "Mine", A)
        self.rename("agent-2", "Theirs", B)
        self.publish_as("agent-2")
        reply = self.ask("agent-1", "decompile", B, follow="head")[1]
        self.assertEqual((reply["function"]["name"], reply["base"]["generation"]), ("Theirs", 1))
        self.assertNotIn("stale", reply)
        self.assertEqual(self.seen("agent-9", B, follow="head"), "Theirs")

    def test_status_with_follow_head_answers_from_the_store_the_rebase_wrote(self):
        self.rename("agent-1", "Mine", A)
        self.rename("agent-2", "Theirs", B)
        self.publish_as("agent-2")
        reply = self.ask("agent-1", "status", follow="head")[1]
        self.assertEqual(reply["base"]["generation"], 1)
        self.assertNotIn("stale", reply)
        self.assertEqual(reply["view_revision"], self.revision_of("agent-1"))


if __name__ == "__main__":
    unittest.main()
