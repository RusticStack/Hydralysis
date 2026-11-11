"""Z5 (PROTOCOL-3.md section 8): `ghidra_run` of `hydralysis.exe` on the real engine.

One prepared program, one daemon, one data root for the class; the scripts are written by the tests (a few lines of Java). The
executable stages a script into `<root>/hydra/user-scripts` (with `owners.json`) and the engine runs it; the job record is
`<root>/jobs/job-*.json`.

The .py decision: a `.py` name is accepted, staged and sent, and an engine that was not started with PyGhidra answers a typed
`script did not load` failure; the job ends `failed`, the project is not touched and the daemon takes the next script. A refusal of
the name up front is accepted too. No Python script runs on the install under test.

Integration-gated: see engine_world. The executable ports of the deleted test_engine_scripts.py ScriptStaging (the staging rules on
their own, StageUnit, are hy-views userscripts.rs unit tests).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from engine_world import TARGET_BINARY, Refused, World, needs_real_engine, tree_hash
from test_mcp_native import BINARY

NAME_OF_FIRST = """import ghidra.app.script.GhidraScript;
public class %(cls)s extends GhidraScript {
    public void run() throws Exception {
        println("first=" + currentProgram.getFunctionManager().getFunctions(true).next().getName());
    }
}
"""

MARK = """import ghidra.app.script.GhidraScript;
public class %(cls)s extends GhidraScript {
    public void run() throws Exception {
        println("%(text)s args=" + getScriptArgs().length + " program=" + currentProgram.getName());
    }
}
"""

RENAME_FIRST = """import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;
public class Mutate extends GhidraScript {
    public void run() throws Exception {
        var function = currentProgram.getFunctionManager().getFunctions(true).next();
        function.setName("zz_mutated_by_script", SourceType.USER_DEFINED);
        println("renamed=" + function.getName());
    }
}
"""

OLD_STYLE = """// Usage: OldCount <prefix>   counts the functions whose name starts with the prefix
//@category Hydralysis.Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class OldCount extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String prefix = args.length > 0 ? args[0] : "";
        int total = 0, matching = 0;
        for (Function f = getFirstFunction(); f != null; f = getFunctionAfter(f)) {
            total++;
            if (f.getName().startsWith(prefix)) matching++;
        }
        println("total=" + total + " matching=" + matching);
    }
}
"""

BROKEN = """import ghidra.app.script.GhidraScript;
public class Broken extends GhidraScript {
    public void run() throws Exception { int x = "not an int"; }
}
"""


@needs_real_engine
class ScriptStaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = World(Path(TARGET_BINARY), "scripts", "fixture")
        world = cls.world
        cls.folder = world.project_folder()
        cls.scripts = world.root / "my-scripts"
        cls.scripts.mkdir()
        target = world.ask("status")["target"]
        record = {"gpr": target["gpr"], "program": target["program"], "exe": str(world.exe), "scripts": str(cls.scripts)}
        # a COPY of the prepared project for the mutating script: the original's tree hash is the control
        cls.copy = world.root / "project-copy"
        shutil.copytree(cls.folder, cls.copy)
        copied = dict(record, gpr=str(next(cls.copy.glob("*.gpr"))))
        world.settings["targets"] = {"scripted": record, "scripted-copy": copied}
        world.write_config()
        cls.original_hash = tree_hash(cls.folder)
        # the daemon is running before any script is staged
        world.ask("functions", target="scripted", limit=3)
        cls.daemon_pid = world.engine().call("status")["pid"]
        cls.staged = world.data / "hydra" / "user-scripts"

    @classmethod
    def tearDownClass(cls):
        cls.world.close()

    def write(self, name, text, folder=None):
        path = (folder or self.scripts) / name
        path.write_text(text, encoding="utf-8")
        return path

    def run_script(self, name, *args, target="scripted"):
        return self.world.main.tool("ghidra_run", {"target": target, "script": name, "args": list(args), "timeout_s": 120})

    def latest_job(self, script):
        rows = [json.loads(path.read_text(encoding="utf-8")) for path in (self.world.data / "jobs").glob("job-*.json")]
        rows = [row for row in rows if row.get("script") == script]
        return max(rows, key=lambda row: row["started_at"])

    def daemon_pid_now(self):
        return self.world.engine().call("status")["pid"]

    def test_a_java_script_staged_after_the_daemon_started_runs(self):
        self.write("Late.java", MARK % {"cls": "Late", "text": "late-mark"})
        output = self.run_script("Late", "a", "b", "c")
        self.assertIn("late-mark args=3", output)
        self.assertIn("state=done", output)
        self.assertEqual(self.daemon_pid_now(), self.daemon_pid, "the daemon was restarted for the script")
        self.assertTrue((self.staged / "Late.java").is_file())
        self.assertEqual(self.latest_job("Late.java")["state"], "done")

    def test_a_changed_script_of_the_same_name_runs_its_new_text(self):
        self.write("Edit.java", MARK % {"cls": "Edit", "text": "version-one"})
        self.assertIn("version-one", self.run_script("Edit"))
        self.write("Edit.java", MARK % {"cls": "Edit", "text": "version-two"})
        output = self.run_script("Edit")
        self.assertIn("version-two", output)
        self.assertNotIn("version-one", output)

    def test_a_different_script_of_the_same_name_from_another_folder_is_refused(self):
        other = self.world.root / "other-scripts"
        other.mkdir(exist_ok=True)
        self.write("Same.java", MARK % {"cls": "Same", "text": "from-first"})
        self.write("Same.java", MARK % {"cls": "Same", "text": "from-other"}, folder=other)
        self.world.settings["targets"]["scripted-other"] = dict(self.world.settings["targets"]["scripted"], scripts=str(other))
        self.world.write_config()
        self.assertIn("from-first", self.run_script("Same"))
        with self.assertRaises(Refused) as caught:
            self.run_script("Same", target="scripted-other")
        self.assertIn("ValueError", str(caught.exception))
        self.assertIn("a different Same.java", str(caught.exception))
        staged = (self.staged / "Same.java").read_text(encoding="utf-8")
        self.assertIn("from-first", staged, "the refused script must not replace the staged one")
        owners = json.loads((self.staged / "owners.json").read_text(encoding="utf-8"))
        self.assertEqual(owners["Same.java"], str((self.scripts / "Same.java").resolve()))

    def test_the_name_of_a_hydralysis_script_is_refused(self):
        self.write("RusticQuery.java", MARK % {"cls": "RusticQuery", "text": "impostor"})
        with self.assertRaises(Refused) as caught:
            self.run_script("RusticQuery")
        self.assertIn("one of Hydralysis's own scripts", str(caught.exception))

    def test_a_compile_error_is_reported_with_the_compiler_text_and_the_daemon_takes_the_next_script(self):
        self.write("Broken.java", BROKEN)
        with self.assertRaises(Refused) as caught:
            self.run_script("Broken")
        message = str(caught.exception)
        self.assertIn("script did not load", message)
        self.assertIn("Broken.java:3: error: incompatible types", message)
        record = self.latest_job("Broken.java")
        self.assertEqual(record["state"], "failed")
        self.assertIn("incompatible types", record["error"])
        self.write("AfterBroken.java", MARK % {"cls": "AfterBroken", "text": "still-fine"})
        self.assertIn("still-fine", self.run_script("AfterBroken"))
        self.assertEqual(self.daemon_pid_now(), self.daemon_pid)

    def test_a_py_script_never_runs_and_changes_nothing(self):
        self.write("Snake.py", "print('hello from python')\n")
        before = tree_hash(self.folder)
        with self.assertRaises(Refused) as caught:
            self.run_script("Snake.py")
        message = str(caught.exception)
        self.assertNotIn("hello from python", message)
        if message.startswith("RuntimeError"):
            self.assertIn("script did not load", message)
            self.assertIn("PyGhidra", message)
            self.assertEqual(self.latest_job("Snake.py")["state"], "failed")
        else:
            self.assertIn(".java", message)
        self.assertEqual(tree_hash(self.folder), before)
        self.write("AfterSnake.java", MARK % {"cls": "AfterSnake", "text": "java-still-works"})
        self.assertIn("java-still-works", self.run_script("AfterSnake"))

    def test_a_representative_old_style_script_runs_with_arguments_and_is_listed_with_its_usage(self):
        """A GhidraMCP/REA-era script ported to headless use: arguments from getScriptArgs(), the listing walked through FlatProgramAPI
        calls, one line printed. The total it prints is the engine's own count of the program's functions."""
        self.write("OldCount.java", OLD_STYLE)
        listed = subprocess.run([BINARY, "ghidra-scripts", "--target", "scripted", "--filter", "OldCount"], capture_output=True, text=True,
                                timeout=120, env=self.world.environment(), cwd=self.world.root)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("OldCount.java", listed.stdout)
        self.assertIn("Usage: OldCount <prefix>", listed.stdout)
        output = self.run_script("OldCount", "FUN_")
        matching = int(output.split("matching=")[1].split()[0])
        total = int(output.split("total=")[1].split()[0])
        self.assertGreater(matching, 0)
        self.assertGreaterEqual(total, matching)
        # FlatProgramAPI walks the program's own functions: the count `ghidra_query functions` enumerates (internal functions only)
        enumerated, cursor = 0, ""
        while True:
            page = self.world.ask("functions", target="scripted", limit=200, cursor=cursor)
            enumerated += len(page["functions"])
            cursor = page.get("next_cursor") or ""
            if not cursor:
                break
        self.assertEqual(total, enumerated, "the script's count is the engine's")

    def test_a_mutating_script_on_a_copy_leaves_the_tree_hash_unchanged(self):
        self.write("Mutate.java", RENAME_FIRST)
        self.write("NameOfFirst.java", NAME_OF_FIRST % {"cls": "NameOfFirst"})
        before_copy = tree_hash(self.copy)
        original_name = self.run_script("NameOfFirst", target="scripted-copy").split("first=")[1].split()[0]
        self.assertNotEqual(original_name, "zz_mutated_by_script")
        output = self.run_script("Mutate", target="scripted-copy")
        self.assertIn("renamed=zz_mutated_by_script", output)
        # hydra.3 runs a script on a program as "contained"; hydra.4 runs it "private". Both roll the change back.
        self.assertRegex(output, r"mode=(contained|private)\b")
        self.assertEqual(tree_hash(self.copy), before_copy, "the script changed the copy's tree")
        self.assertEqual(tree_hash(self.folder), self.original_hash, "the script changed the original's tree")
        # the rename is rolled back, so the next reader sees the original name
        again = self.run_script("NameOfFirst", target="scripted-copy")
        self.assertIn("first=" + original_name, again)
        # the daemon's view: no project is open writable and no program has a writer or unsaved edits (the executable closes what
        # a run opened, so the list may be empty)
        engine = self.world.engine()
        programs = engine.call("programs").get("programs") or []
        for project in engine.call("status").get("projects") or []:
            self.assertFalse(project.get("writable"), project)
        for program in programs:
            self.assertEqual(program.get("mode"), "read_only", program)
            self.assertFalse(program.get("writer"), program)
            self.assertEqual(program.get("unsavedEdits"), 0, program)


if __name__ == "__main__":
    unittest.main()
