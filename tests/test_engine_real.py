"""End to end on the real engine through `hydralysis.exe`: prepare, query, overlays and their effects, revert, adopt, commit.

The executable ports of the real-engine classes of the deleted test_engine_integration.py (EngineIntegration, EngineCommit). Every
call is an MCP call to the executable; what the old tests read from Python's own modules (the store, the lineage) is read here from
what the executable answers, or from the files of the adopted project for the tree hash of O1. Integration-gated: see engine_world.
"""

from __future__ import annotations

import json
import re
import time
import unittest
from pathlib import Path

from engine_world import ENGINE, TARGET_BINARY, Refused, World, data_section_address, entry_bytes, needs_real_engine, tree_hash


@needs_real_engine
class EngineQueries(unittest.TestCase):
    """EngineIntegration: one prepared program, one daemon, one data root for the class."""

    @classmethod
    def setUpClass(cls):
        cls.world = World(Path(TARGET_BINARY), "engine", "fixture")

    @classmethod
    def tearDownClass(cls):
        cls.world.close()

    def ask(self, action, address="", **fields):
        return self.world.ask(action, address, **fields)

    def entry(self):
        listed = self.ask("functions", limit=5)
        self.assertTrue(listed["functions"])
        return listed["functions"][0]["address"]

    def edit(self, address, view="", **options):
        return self.world.edit(address, view, **options)

    def test_queries_answer_from_the_prepared_project(self):
        address = self.entry()
        for action in ("decompile", "dossier", "blocks", "pcode", "variables"):
            with self.subTest(action=action):
                answer = self.ask(action, address)
                self.assertTrue(answer["ok"])
                self.assertEqual(answer["engine"]["mode"], "contained")
        traced = self.ask("trace", address, options={"brief": True, "depth": 4})
        for key in ("constants", "stops", "memory_edges", "selected_operations"):
            self.assertIn(key, traced)
        self.assertNotIn("result", traced)
        scanned = self.ask("vcalls", limit=5, options={"offset": "0x8"})
        self.assertIn("callers", scanned)
        self.assertGreater(scanned["instructions_scanned"], 0)
        self.assertIn("vtables", self.ask("vtables", address))
        orphans = self.ask("orphans", limit=5)
        self.assertIn("orphans", orphans)
        self.assertGreater(orphans["instructions_scanned"], 0)
        warm = [self.ask("decompile", address)["query_s"] for _ in range(3)]
        self.assertLess(min(warm), 1.0)

    def test_a_bulk_export_runs_in_its_own_worker(self):
        job = self.ask("export", options={"mode": "decompile", "limit": 5})
        record = self.world.until_ended(job["id"], 300)
        self.assertEqual(record["state"], "done", json.dumps(record)[-2000:])
        self.assertEqual(record["succeeded"], 5)

    def test_overlay_edit_read_and_revert(self):
        address = self.entry()
        original = self.ask("decompile", address)["function"]["name"]
        edited = self.edit(address, kind="rename", name="integration_named")
        self.assertTrue(edited["ok"])
        self.assertEqual(edited["view_revision"], edited["revision"])
        self.assertIn("phases_ms", edited["sync"])
        self.assertEqual(self.ask("decompile", address)["function"]["name"], "integration_named")
        reverted = self.ask("type_edit", options={"kind": "revert", "ids": [edited["overlay_id"]], "expect_revision": self.world.revision()})
        self.assertEqual(reverted["reverted"], 1)
        self.assertEqual(self.ask("decompile", address)["function"]["name"], original)

    def test_revision_is_mandatory_and_stale_edits_are_subject_aware(self):
        listed = self.ask("functions", limit=5)["functions"]
        self.assertGreaterEqual(len(listed), 2)
        first, second = listed[0]["address"], listed[1]["address"]
        view = "concurrency-fixture"

        def rename(address, name, revision):
            return self.ask("type_edit", address, options={"kind": "rename", "name": name, "source": "integration test", "view": view,
                                                           "expect_revision": revision})
        with self.assertRaises(Refused) as missing:
            self.ask("type_edit", first, options={"kind": "rename", "name": "x", "source": "s", "view": view})
        self.assertEqual(missing.exception.payload["current_revision"], 0)
        one = rename(first, "concurrency_one", 0)
        self.assertEqual((one["revision"], one["rebased"]), (1, False))
        other = rename(second, "concurrency_two", 0)
        self.assertEqual((other["revision"], other["rebased"], other["rebased_from"]), (2, True, 0))
        with self.assertRaises(Refused) as clash:
            rename(first, "concurrency_clash", 0)
        body = clash.exception.payload
        self.assertEqual((body["current_revision"], body["overlapping"]), (2, ["address:%s" % hex(int(first, 16))]))
        self.assertEqual(self.ask("decompile", first, options={"view": view})["function"]["name"], "concurrency_one")
        self.assertEqual(self.world.revision(view), 2)

    def test_cited_data_label_is_visible_and_revertible(self):
        address = data_section_address(self.world.exe)
        edited = self.edit(address, kind="label", name="integration_global", source="fixture section table")
        data = self.ask("data", address, options={"table": True})
        self.assertIn("integration_global", [item["name"] for item in data["labels"]])
        self.ask("type_edit", options={"kind": "revert", "ids": [edited["overlay_id"]], "expect_revision": self.world.revision()})
        data = self.ask("data", address, options={"table": True})
        self.assertNotIn("integration_global", [item["name"] for item in data["labels"]])

    def test_gdt_archive_import_and_revert(self):
        archive = Path(ENGINE) / "Ghidra/Features/Base/data/pcodetest/EmuTesting.gdt"
        self.assertTrue(archive.is_file(), str(archive))
        view = "archive-fixture"

        def submit(paths, revision):
            job = self.ask("type_edit", options={"kind": "import_archive", "archive": str(archive), "paths": paths,
                                                "source": "bundled EmuTesting.gdt", "view": view, "expect_revision": revision})
            return self.world.until_ended(job["id"], 300)
        job = submit(["/u4"], 0)
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(self.ask("type", options={"path": "/u4", "view": view})["type"]["length"], 4)
        self.assertEqual(job["result"]["import_report"]["records"], 1)
        self.assertEqual(job["result"]["import_report"]["archive_types"], 1)
        # A bulk import has one effect: its report, with no per-subject before (drift is by input hash).
        (effect,) = job["result"]["effects"]
        self.assertEqual((effect["subject"], effect["field"], effect["before"]), ("*", "report", None))
        self.assertRegex(effect["after"], r"^sha256:[0-9a-f]{64}$")
        mismatch = submit(["/pointer"], 1)
        self.assertEqual(mismatch["state"], "failed", mismatch)
        self.assertIn("differs", mismatch.get("error", "").lower())
        self.assertEqual(self.ask("status", options={"view": view})["overlays"]["revision"], 1)
        self.assertEqual(self.ask("type", options={"path": "/u4", "view": view})["type"]["length"], 4)
        with self.assertRaises(Refused):
            self.ask("type", options={"path": "/u4"})
        self.ask("type_edit", options={"kind": "revert", "ids": [job["result"]["overlay_id"]], "view": view, "expect_revision": 1})
        with self.assertRaises(Refused):
            self.ask("type", options={"path": "/u4", "view": view})

    # ---- the subject record (effects), on the real engine ---------------------------------------------------------

    VIEW = "subject-record"

    def test_effects_are_reported_for_rename_comment_signature_label_and_struct(self):
        address = self.entry()
        subject = "address:%s" % hex(int(address, 16))
        original = self.ask("decompile", address, options={"view": self.VIEW})["function"]["name"]
        renamed = self.edit(address, self.VIEW, kind="rename", name="effect_one")
        self.assertEqual(renamed["effects"], [{"subject": subject, "field": "name", "before": original, "after": "effect_one"}])
        again = self.edit(address, self.VIEW, kind="rename", name="effect_two")
        self.assertEqual(again["effects"], [{"subject": subject, "field": "name", "before": "effect_one", "after": "effect_two"}])
        commented = self.edit(address, self.VIEW, kind="comment", comment="what it does")
        (effect,) = commented["effects"]
        self.assertEqual((effect["subject"], effect["field"], effect["before"]), (subject, "comment:plate", "absent"))
        self.assertTrue(effect["after"].startswith("what it does\nsource: integration test"), effect)
        signed = self.edit(address, self.VIEW, kind="signature", prototype="int effect_two(int first)")
        (effect,) = signed["effects"]
        self.assertEqual((effect["subject"], effect["field"]), (subject, "signature"))
        self.assertEqual(effect["after"], "int effect_two(int first)")
        self.assertNotEqual(effect["before"], effect["after"])
        data = data_section_address(self.world.exe)
        labelled = self.edit(data, self.VIEW, kind="label", name="effect_global")
        self.assertEqual(labelled["effects"], [{"subject": "address:%s" % hex(int(data, 16)), "field": "label:effect_global",
                                                "before": "absent", "after": "present"}])
        struct = self.edit("", self.VIEW, kind="struct", path="/RusticRE/EffectFixture", size=8,
                           fields=[{"offset": 0, "type": "int", "name": "count", "length": 4}])
        (effect,) = struct["effects"]
        self.assertEqual((effect["subject"], effect["field"], effect["before"]), ("type:/RusticRE/EffectFixture", "definition", "absent"))
        self.assertRegex(effect["after"], r"^sha256:[0-9a-f]{64}$")
        # every record of the view is numbered in order, one per edit (the store's journal, as the answers report it)
        answers = (renamed, again, commented, signed, labelled, struct)
        self.assertEqual([answer["seq"] for answer in answers], list(range(answers[0]["seq"], answers[0]["seq"] + len(answers))))
        self.assertEqual(self.ask("status", options={"view": self.VIEW})["overlays"]["edits"], len(answers))

    def test_function_edits_report_existence_body_and_name_and_chain_through_delete_and_create(self):
        row = self.ask("functions", limit=5)["functions"][0]
        entry = int(row["address"], 16)
        ranges = [tuple(int(part, 16) for part in re.findall(r"[0-9a-fA-F]+", text)) for text in row["body"]]
        if len(ranges) != 1:
            self.skipTest("the first function of the fixture has more than one body range")
        expect = entry_bytes(self.world.exe, entry)
        view, subject = "subject-function", "address:%s" % hex(entry)
        body = "0x%x-0x%x" % ranges[0]
        original = row["name"]
        deleted = self.edit(row["address"], view, kind="function_delete", expect=expect)
        self.assertEqual({(item["field"], item["before"], item["after"]) for item in deleted["effects"]},
                         {("existence", "present", "absent"), ("body", body, "absent"), ("name", original, "absent")})
        created = self.edit(row["address"], view, kind="function_create", expect=expect, name="effect_recreated",
                            ranges=[{"start": hex(ranges[0][0]), "end": hex(ranges[0][1])}])
        self.assertEqual({(item["field"], item["before"], item["after"]) for item in created["effects"]},
                         {("existence", "absent", "present"), ("body", "absent", body), ("name", "absent", "effect_recreated")})
        self.assertTrue(all(item["subject"] == subject for item in created["effects"]))
        resized = self.edit(row["address"], view, kind="function_body", expect=expect, name="effect_again",
                            ranges=[{"start": hex(ranges[0][0]), "end": hex(ranges[0][1])}])
        self.assertEqual({(item["field"], item["before"], item["after"]) for item in resized["effects"]},
                         {("body", body, body), ("name", "effect_recreated", "effect_again")})

    def test_a_data_type_applied_to_data_reports_its_type_before_and_after(self):
        data = data_section_address(self.world.exe)
        applied = self.edit(data, "subject-apply", kind="apply", type="int")
        (effect,) = applied["effects"]
        self.assertEqual((effect["subject"], effect["field"], effect["after"]), ("address:%s" % hex(int(data, 16)), "type", "int"))
        self.assertIn("before", effect)

    def test_a_variable_edit_reports_name_and_type_before_and_after(self):
        for row in self.ask("functions", limit=5)["functions"]:
            try:
                variables = self.ask("variables", row["address"], options={"view": self.VIEW}).get("variables") or []
            except Refused:
                continue
            local = next((item for item in variables if item.get("variable") and item.get("name")), None)
            if local:
                break
        else:
            self.skipTest("no decompiled variable in the first functions of the fixture")
        renamed = self.edit(row["address"], "subject-variable", kind="variable", variable=local["variable"], type=local["name"],
                            name="effect_local")
        (effect,) = renamed["effects"]
        self.assertEqual(effect["field"], "variable:%s" % local["variable"])
        self.assertTrue(effect["before"].startswith(local["variable"] + ":"), effect)
        self.assertTrue(effect["after"].startswith("effect_local:"), effect)

    def test_a_removed_main_store_with_an_intact_backup_still_serves_the_overlays(self):
        """With the store log the main file is the snapshot and `.bak` the snapshot before it; `.bak` plus the log reach the newest
        acknowledged state, so the second rename (in the log before its call returned) is served: oracle O2, "every acknowledged store
        revision is present". The overlays are never lost (spec 8.2, Y1). A fresh server reads it, with nothing cached."""
        view = "subject-backup"
        address = self.entry()
        overlays = self.world.data / "overlays"
        before = set(overlays.glob("*.json")) if overlays.is_dir() else set()
        self.edit(address, view, kind="rename", name="backup_one")
        self.edit(address, view, kind="rename", name="backup_two")
        (path,) = set(overlays.glob("*.json")) - before
        self.assertTrue(path.with_name(path.name + ".bak").is_file())
        self.assertTrue(path.with_name(path.name + ".log").is_file())
        path.unlink()
        fresh = self.world.host()
        self.assertEqual(self.world.ask("decompile", address, options={"view": view}, host=fresh)["function"]["name"], "backup_two")
        self.assertTrue(path.is_file() or path.with_name(path.name + ".bak").is_file())

    def test_adopt_registers_the_prepared_project_in_place(self):
        folder = self.world.project_folder()
        before = tree_hash(folder)
        result = self.world.main.record("prepare", {"action": "adopt", "path": str(folder), "sha256": self.world.prepared["sha256"],
                                                    "target": "adopted-fixture"})
        self.assertTrue(result["registered"], result)
        self.assertFalse(result["copied"])
        self.assertEqual(self.ask("functions", limit=1, target="adopted-fixture")["sha256"], self.world.prepared["sha256"])
        self.assertEqual(tree_hash(folder), before)


@needs_real_engine
class EngineCommit(unittest.TestCase):
    """PROTOCOL-3.md 4.6 on the real engine: a commit makes a generation the reads come from, the adopted project stays
    byte-identical (O1), a second commit follows the first, and a revert chain returns both to pending with the pointer at
    generation 0."""

    @classmethod
    def setUpClass(cls):
        cls.world = World(Path(TARGET_BINARY), "commit", "fixture")

    @classmethod
    def tearDownClass(cls):
        cls.world.close()

    def ask(self, action, address="", **fields):
        return self.world.ask(action, address, **fields)

    def commit(self, view="shared", **options):
        body = {"kind": "commit", "confirm_one_way_upgrade": True, "view": view, "expect_revision": self.world.revision(view), **options}
        answer = self.ask("type_edit", options=body)
        # a commit is a job: the answer names it, and `job` follows it to its end
        return self.world.until_ended(answer["id"], 600) if "id" in answer else answer

    def test_caller_commit_without_a_view_sees_its_own_edits(self):
        """D43/D59: a commit that names no view is the caller's own view's commit. The edit of an agent (`as`) lands in its view; the
        same agent's dry-run commit finds that record, and a commit of the `shared` view does not (isolation, K11)."""
        agent = "y6-own-edits"
        first = self.ask("functions", limit=5)["functions"][0]["address"]
        mine = self.ask("status", options={"as": agent})["view_revision"]
        edited = self.ask("type_edit", first, options={"kind": "rename", "name": "own_edit_probe", "source": "commit integration test",
                                                      "as": agent, "expect_revision": mine})
        self.assertEqual(edited["view"], agent, edited)
        plan = self.ask("type_edit", options={"kind": "commit", "dry_run": True, "confirm_one_way_upgrade": True, "as": agent,
                                             "expect_revision": edited["view_revision"]})
        self.assertTrue(plan["dry_run"] and plan["ok"], plan)
        self.assertEqual(plan["view"], agent)
        with self.assertRaises(Refused) as refused:  # the shared view holds none of it
            self.ask("type_edit", options={"kind": "commit", "dry_run": True, "confirm_one_way_upgrade": True, "view": "shared",
                                           "expect_revision": self.world.revision("shared")})
        self.assertEqual(refused.exception.payload["error"], "nothing_to_commit")
        self.assertNotEqual(self.ask("decompile", first, options={"view": "shared"})["function"]["name"], "own_edit_probe")

    def test_commit_round_trip_and_revert_chain(self):
        listed = self.ask("functions", limit=5)["functions"]
        first, second = listed[0]["address"], listed[1]["address"]
        master = self.world.project_folder()
        master_tree = tree_hash(master)
        original = self.ask("decompile", first, options={"view": "shared"})["function"]["name"]
        self.world.edit(first, "shared", kind="rename", name="committed_one", source="commit integration test")
        plan = self.ask("type_edit", options={"kind": "commit", "dry_run": True, "confirm_one_way_upgrade": True, "view": "shared",
                                             "expect_revision": self.world.revision("shared")})
        self.assertTrue(plan["dry_run"] and plan["ok"], plan)
        self.assertEqual(tree_hash(master), master_tree)
        c1 = self.commit()
        self.assertEqual(c1["state"], "done", json.dumps(c1)[:3000])
        lineage = self.ask("status", options={"show": "lineage", "view": "shared"})
        self.assertEqual((lineage["generation"], lineage["reason"]), (1, "commit"), lineage)
        self.assertEqual(tree_hash(master), master_tree, "the adopted project must stay byte-identical (O1)")
        self.assertEqual(self.ask("decompile", first, options={"view": "shared"})["function"]["name"], "committed_one")
        self.assertNotEqual(original, "committed_one")
        self.world.edit(second, "shared", kind="rename", name="committed_two", source="commit integration test")
        c2 = self.commit()
        self.assertEqual(c2["state"], "done", json.dumps(c2)[:3000])
        self.assertEqual(self.ask("status", options={"show": "lineage", "view": "shared"})["generation"], 2)
        self.assertEqual(self.ask("decompile", second, options={"view": "shared"})["function"]["name"], "committed_two")
        for _ in range(2):
            self.ask("type_edit", options={"kind": "commit_revert", "view": "shared", "expect_revision": self.world.revision("shared")})
        self.assertEqual(self.ask("status", options={"show": "lineage", "view": "shared"})["generation"], 0)
        self.assertEqual(self.ask("status", options={"view": "shared"})["overlays"]["pending"], 2)
        self.assertEqual(self.ask("decompile", first, options={"view": "shared"})["function"]["name"], "committed_one")  # replayed again
        self.assertEqual(self.ask("decompile", second, options={"view": "shared"})["function"]["name"], "committed_two")
        self.assertEqual(tree_hash(master), master_tree)

    def test_subset_missing_type_on_the_real_engine(self):
        """4.2: a subset commit of a signature without the struct it uses fails closed (nothing published, both records pending). If
        the engine accepted it and substituted an undefined type, this fails and the closure must be extended."""
        listed = self.ask("functions", limit=5)["functions"]
        address = listed[2]["address"] if len(listed) > 2 else listed[-1]["address"]
        view = "subset-missing-type"
        self.world.edit("", view, kind="struct", path="/HydralysisSubsetProbe", size=8, fields=[{"offset": 0, "type": "int", "name": "first"}],
                        source="commit integration test")
        signature = self.world.edit(address, view, kind="signature", prototype="void probe_subset(HydralysisSubsetProbe *item)",
                                    source="commit integration test")
        self.assertEqual(self.ask("status", options={"view": view})["overlays"]["edits"], 2)
        generation = self.ask("status", options={"show": "lineage", "view": view}).get("generation")
        try:
            outcome = self.commit(view, only={"ids": [signature["overlay_id"]]})
        except Refused as error:
            outcome = {"state": "refused", "error": str(error)}
        self.assertNotEqual(outcome.get("state"), "done",
                            "the engine applied a signature whose struct was not in the commit: extend the closure with type references")
        self.assertIn("apply_refused", json.dumps(outcome))
        self.assertIn("HydralysisSubsetProbe", json.dumps(outcome))
        self.assertEqual(self.ask("status", options={"show": "lineage", "view": view}).get("generation"), generation)
        self.assertEqual(self.ask("status", options={"view": view})["overlays"]["pending"], 2)


if __name__ == "__main__":
    unittest.main()
