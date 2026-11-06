"""The same command lines to the Python CLI and to the host: exit code, stdout and stderr must be the same bytes.

Each implementation runs the whole list in order, from a fresh workspace with the same paths, so a claim added early is listed the same
way later. The host has no Python worker: `native` runs a second time, and `corners` (the commands a worker used to answer) run, against a
host whose `HYDRALYSIS_PYTHON` names no interpreter, and must still be equal. Only what differs per run is normalised (`test_mcp_differential.NORMALISED`).

Known differences are not hidden here: they are in `DIFFERS` with why, and in native/hydralysis-mcp/PORTING.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from recordings import Recording, needs_python
from test_mcp_differential import Workspace, children_of, normalise
from test_mcp_native import BINARY, REPOSITORY, needs_binary

PYTHON_CLI = "import sys; from hydralysis.cli import main; sys.exit(main(sys.argv[1:]))"


def python_version() -> str:
    from hydralysis import __version__
    return __version__


def environment(workspace: Workspace, **extra) -> dict:
    env = workspace.environment()
    env.pop("COLUMNS", None)
    env.pop("LINES", None)
    env.update(extra)
    return env


def python_cli(workspace: Workspace, argv: list[str]) -> tuple:
    done = subprocess.run([sys.executable, "-X", "utf8", "-P", "-c", PYTHON_CLI, *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=180,
                          env=environment(workspace, HYDRALYSIS_IMPL="python"), cwd=workspace.root)
    return done.returncode, normalise(done.stdout), normalise(done.stderr)


def native_cli(workspace: Workspace, argv: list[str], **extra) -> tuple:
    done = subprocess.run([BINARY, *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=180, env=environment(workspace, **extra), cwd=workspace.root)
    return done.returncode, normalise(done.stdout), normalise(done.stderr)


def parser_cases() -> list:
    """Refusals and help of the parser: every parser's -h, and each kind of argparse error."""
    commands = ["fingerprint", "sections", "imports", "exports", "disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes", "strings", "sigscan",
                "prologue", "evidence-add", "evidence-list", "ghidra-run", "ghidra-scripts", "ghidra-query", "backend", "prepare", "job", "runtime", "ghidra-jobs",
                "tools", "mcp", "mode", "call"]
    rows: list = [["-h"], ["--help"], ["--he"], ["-hx"], ["--foo"], ["bogus"], ["fingerprnt"], ["FINGERPRINT"], ["--", "tools"], ["--"], ["-"], [""], ["-x", "tools"],
                  ["tools", "--foo"], ["--foo", "tools", "--bar"], ["tools", "extra"], ["mode", "x"], ["mcp", "x"], ["-5"], ["-5", "tools"], ["a b"], ["-a b"]]
    for command in commands:
        rows.append([command, "-h"])
        rows.append([command, "--help"])
        rows.append([command, "--bogus"])
        rows.append([command, "--bogus=1", "-h"])
    rows += [
        ["fingerprint"], ["fingerprint", "--exe"], ["fingerprint", "--exe", "--limit"], ["fingerprint", "--ex", "nope.exe"], ["fingerprint", "--e", "nope.exe"],
        ["fingerprint", "--exe=nope.exe"], ["fingerprint", "--exe=nope.exe", "--limit=x"], ["fingerprint", "--exe", "a", "--limit", "1.5"], ["fingerprint", "--exe", "a", "--detail", "x"],
        ["fingerprint", "--exe", "a", "--detail", "header2"], ["fingerprint", "--exe", "a", "--d", "sections"], ["fingerprint", "--exe", "a", "extra"],
        ["disasm"], ["disasm", "--exe", "a"], ["disasm", "rva:0"], ["disasm", "--exe", "a", "b", "c"], ["disasm", "--exe", "a", "--count", "x", "b"],
        ["xrefs", "--c=1"], ["bytes", "--exe", "a", "b", "--s", "x"], ["callers", "--exe", "a", "b", "--limit", "99999999999999999999999999"],
        ["strings", "--exe", "a"], ["strings", "--exe", "a", "--", "-x"], ["strings", "--exe", "a", "--min-length", "z", "p"], ["strings", "--exe", "a", "--m", "1", "p"],
        ["prologue", "--exe", "a"], ["prologue", "--exe", "a", "rva:0"], ["prologue", "--exe", "a", "--offset-kind", "x"],
        ["evidence-add"], ["evidence-add", "--target", "t"], ["evidence-add", "--target", "t", "--build", "b", "--kind", "k", "--name", "n", "--note", "x", "--source", "s", "--supersedes", "a"],
        ["evidence-list", "--include-superseded=1"], ["evidence-list", "--limit", "x"], ["evidence-list", "--i=1"],
        ["ghidra-run"], ["ghidra-run", "--target", "t"], ["ghidra-run", "S"], ["ghidra-run", "--target", "t", "--timeout", "x", "S"],
        ["ghidra-query"], ["ghidra-query", "--target", "t", "--action", "x"], ["ghidra-query", "--target", "t", "--action", "decompil"], ["ghidra-query", "--target", "t", "--max-characters", "x"],
        ["ghidra-query", "--target", "t", "--max", "1"], ["ghidra-query", "--target", "t", "--options", "{"], ["ghidra-query", "--target", "t", "--options", "[]"],
        ["ghidra-query", "--target", "t", "--options", "{}", "--options-file", "x"], ["ghidra-query", "--target", "t", "--options-file", "x", "--options", "{}"], ["ghidra-query", "a", "b", "--target", "t"],
        ["backend", "repair"], ["backend", "--action", "repair"], ["backend", "doctor", "--action", "x"], ["backend", "--component", "x"], ["backend", "--options", "[1]"], ["backend", "--options", "nope"],
        ["backend", "--options", "{\"a\":}"], ["backend", "--options", "{\"a\": 1,}"], ["backend", "--options", "1"], ["backend", "--o", "{}"], ["backend", "--options=", "x"],
        ["prepare", "--timeout", "x"], ["prepare", "--plan=1"], ["prepare", "--p", "x"], ["job", "a", "b"], ["job", "--action", "x"], ["job", "--limit", "x"],
        ["runtime"], ["runtime", "a", "--options", "1"], ["runtime", "a", "b"],
        ["call"], ["call", "x"], ["call", "fingerprnt"], ["call", "fingerprint", "--args", "{"], ["call", "fingerprint", "--args", "[]"], ["call", "fingerprint", "--args", "{}", "--args-file", "x"],
    ]
    return rows


class Commands:
    def __init__(self, root: Path):
        self.root = root
        self.plain = str(root / "plain.exe")
        self.claims = str(root / "claims.db")

    def write(self, name: str, content: str | bytes) -> str:
        path = self.root / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return str(path)

    def native(self) -> list:
        """Commands the host answers alone."""
        plain, db = self.plain, self.claims
        too_big = self.write("big.json", "[" + " " * (1024 * 1024 + 1) + "]")
        bom = self.write("bom.json", "﻿" + json.dumps([{"address": "rva:0x1000", "expect": "00", "name": "n"}]))
        row = self.write("row.json", json.dumps([{"address": "rva:0x1000", "expect": "00", "name": "n"}]))
        legacy = self.write("legacy.json", json.dumps({"image_base": "0x140000000", "checks": [{"offset": 4096, "prologue": "00", "names": ["a", "b"]}]}))
        va = self.write("va.json", json.dumps({"image_base": "0x140000000", "hooks": [{"offset": "0x140001000", "prologues": ["00"], "name": "n"}]}))
        pinned = self.write("pinned.json", json.dumps({"sha256": "0" * 64, "checks": []}))
        nokind = self.write("nokind.json", json.dumps([{"offset": 4096, "expect": "00"}]))
        badoffset = self.write("badoffset.json", json.dumps([{"offset": True}]))
        floatoffset = self.write("float.json", json.dumps([{"offset": 1.5}]))
        badint = self.write("badint.json", json.dumps({"image_base": "0x140000000", "checks": [{"offset": "zz"}]}))
        notrow = self.write("notrow.json", "[1]")
        notarray = self.write("notarray.json", "{}")
        scalar = self.write("scalar.json", "3")
        notjson = self.write("notjson.json", "{")
        notutf8 = self.write("notutf8.json", b"\xff\xfe")
        empty = self.write("empty.json", "")
        return [
            ["fingerprint", "--exe", plain], ["fingerprint", "--exe", plain, "--detail", "sections"], ["fingerprint", "--exe", plain, "--detail", "exports"],
            ["fingerprint", "--exe", plain, "--detail", "functions"], ["fingerprint", "--exe", plain, "--detail", "exports", "--limit", "1", "--cursor", "1", "--pattern", "a"],
            ["fingerprint", "--exe", "nope.exe"], ["fingerprint", "--exe", ""], ["fingerprint", "--exe", str(self.root / "empty.exe")], ["fingerprint", "--exe", str(self.root / "short.exe")],
            ["fingerprint", "--exe", plain, "--limit", "0"], ["fingerprint", "--exe", plain, "--limit", "201"], ["fingerprint", "--exe", plain, "--limit", "99999999999999999999999"],
            ["sections", "--exe", plain], ["sections", "--exe", "nope.exe"],
            ["imports", "--exe", plain], ["imports", "--exe", plain, "--limit", "1", "--cursor", "1"], ["imports", "--exe", plain, "--pattern", "("], ["imports", "--exe", plain, "--limit", "-1"],
            ["exports", "--exe", plain], ["exports", "--exe", plain, "--pattern", "["], ["exports", "--exe", plain, "--limit", "1"], ["exports", "--exe", plain, "--cursor", "-1"],
            ["disasm", "--exe", plain, "rva:0x1000"], ["disasm", "--exe", plain, "rva:0x1000", "--count", "2"], ["disasm", "--exe", plain, "rva:0x1000", "--count", "0"], ["disasm", "--exe", plain, "x"],
            ["disasm", "--exe", plain, ""], ["disasm", "--exe", plain, "--", "-1"], ["disasm", "--exe", plain, "-1"], ["disasm", "--exe", plain, "va:0x1"],
            ["inspect", "--exe", plain, "rva:0x1000"], ["inspect", "--exe", plain, "rva:0x9999999"],
            ["xrefs", "--exe", plain, "rva:0x1000"], ["xrefs", "--exe", plain, "rva:0x1000", "--limit", "1", "--cursor", "1"], ["callers", "--exe", plain, "rva:0x1000"],
            ["callers", "--exe", plain, "rva:0x1000", "--limit", "1"], ["callees", "--exe", plain, "rva:0x1000"], ["callees", "--exe", plain, "rva:0x1000", "--cursor", "1"],
            ["function", "--exe", plain, "rva:0x1000"], ["bytes", "--exe", plain, "rva:0x1000"], ["bytes", "--exe", plain, "rva:0x1000", "--size", "2"], ["bytes", "--exe", plain, "rva:0x1000", "--size", "70000"],
            ["bytes", "--exe", plain, "rva:0x1000", "--size", "0"],
            ["strings", "--exe", plain, "."], ["strings", "--exe", plain, "a", "--limit", "1", "--cursor", "1"], ["strings", "--exe", plain, ".", "--min-length", "1"], ["strings", "--exe", plain, ".", "--min-length", "0"],
            ["strings", "--exe", plain, ".", "--min-length", "5000"], ["strings", "--exe", plain, ".", "--min-length", "4"], ["strings", "--exe", plain, "("],
            ["sigscan", "--exe", plain, "00 00"], ["sigscan", "--exe", plain, "?? ??"], ["sigscan", "--exe", plain, "zz"], ["sigscan", "--exe", plain, "00", "--limit", "1", "--cursor", "1"],
            ["prologue", "--exe", plain], ["prologue", "--exe", plain, "rva:0x1000"], ["prologue", "--exe", plain, "--expect", "00"], ["prologue", "--exe", plain, "rva:0x1000", "--expect", "00"],
            ["prologue", "--exe", plain, "rva:0x1000", "--expect", "FF"], ["prologue", "--exe", plain, "rva:0x1000", "--expect", "zz"], ["prologue", "--exe", plain, "rva:0x1000", "--checks-file", row],
            ["prologue", "--exe", plain, "--checks-file", row], ["prologue", "--exe", plain, "--checks-file", bom], ["prologue", "--exe", plain, "--checks-file", legacy], ["prologue", "--exe", plain, "--checks-file", va],
            ["prologue", "--exe", plain, "--checks-file", pinned], ["prologue", "--exe", plain, "--checks-file", nokind], ["prologue", "--exe", plain, "--checks-file", nokind, "--offset-kind", "rva"],
            ["prologue", "--exe", plain, "--checks-file", nokind, "--offset-kind", "va"], ["prologue", "--exe", plain, "--checks-file", badoffset], ["prologue", "--exe", plain, "--checks-file", floatoffset],
            ["prologue", "--exe", plain, "--checks-file", badint], ["prologue", "--exe", plain, "--checks-file", notrow], ["prologue", "--exe", plain, "--checks-file", notarray], ["prologue", "--exe", plain, "--checks-file", scalar],
            ["prologue", "--exe", plain, "--checks-file", notjson], ["prologue", "--exe", plain, "--checks-file", notutf8], ["prologue", "--exe", plain, "--checks-file", empty], ["prologue", "--exe", plain, "--checks-file", too_big],
            ["prologue", "--exe", plain, "--checks-file", "nope.json"], ["prologue", "--exe", plain, "--checks-file", str(self.root / "no" / "where.json")], ["prologue", "--exe", plain, "--checks-file", str(self.root)],
            ["evidence-add", "--db", db, "--target", "t", "--build", "b" * 64, "--kind", "function", "--name", "n", "--note", "x", "--source", "disasm: café"],
            ["evidence-add", "--db", db, "--target", "t", "--build", "b" * 64, "--kind", "function", "--name", "n2", "--note", "x", "--source", ""],
            ["evidence-add", "--db", db, "--target", "t", "--build", "b" * 64, "--kind", "function", "--name", "n3", "--note", "x", "--source", "s", "--supersedes", "999"],
            ["evidence-add", "--db", db, "--target", "t", "--build", "b" * 64, "--kind", "function", "--name", "n", "--note", "x", "--source", "s", "--address", "rva:0x1", "--prologue", "00", "--subsystem", "core"],
            ["evidence-list", "--db", db], ["evidence-list", "--db", db, "--target", "t"], ["evidence-list", "--db", db, "--subsystem", "core"], ["evidence-list", "--db", db, "--address", "rva:0x1"],
            ["evidence-list", "--db", db, "--build", "b" * 64, "--limit", "1"], ["evidence-list", "--db", db, "--include-superseded"], ["evidence-list", "--db", db, "--limit", "0"],
            ["evidence-list", "--db", db, "--export", "relative.md"], ["evidence-list", "--db", db, "--export", str(self.root / "out.txt")], ["evidence-list", "--db", db, "--export", str(self.root / "out.md"), "--target", "t"],
            ["call", "fingerprint", "--args", json.dumps({"exe": plain})], ["call", "fingerprint", "--args", json.dumps({"exe": plain, "detail": "sections"})], ["call", "fingerprint"], ["call", "fingerprint", "--args", "{}"],
            ["call", "bytes", "--args", json.dumps({"exe": plain, "address": "rva:0x1000", "size": 1.5})], ["call", "bytes", "--args", json.dumps({"exe": plain, "address": "rva:0x1000", "size": 0})],
            ["call", "fingerprint", "--args-file", row], ["call", "fingerprint", "--args-file", "nope.json"], ["call", "fingerprint", "--args-file", notjson], ["call", "fingerprint", "--args-file", notarray], ["call", "fingerprint", "--args-file", ""],
            ["call", "evidence_list", "--args", json.dumps({"db": db, "target": "t"})], ["call", "backend", "--args", json.dumps({"action": "help"})], ["call", "backend", "--args", json.dumps({"action": "nope"})],
            ["call", "job", "--args", json.dumps({"action": "cancel"})], ["call", "runtime", "--args", json.dumps({"action": "nope"})],
            ["backend", "help"], ["backend", "--action", "help"], ["backend", "help", "--action", "help"], ["backend", "help", "--component", "runtime"], ["backend", "help", "--options", "{\"topic\": \"trace\"}"],
            ["backend", "help", "--options", "{\"topic\": \"nope\"}"], ["backend", "help", "--action", "doctor"], ["backend", "backups", "--options", "{\"op\": \"delete\"}"], ["backend", "status", "--component", "runtime"], ["backend", "stop", "--component", "runtime"],
            ["backend", "--options-file", "nope.json"], ["backend", "--options-file", notjson], ["backend", "--options-file", notarray, "help"], ["backend", "--options-file", row], ["backend", "help", "--options-file", notutf8], ["backend", "help", "--options-file", self.write("huge.json", "{" + " " * (256 * 1024 + 1) + "}")],
            ["prepare"], ["prepare", "--plan"], ["job", "--action", "cancel"], ["job", "job-0123456789ab"], ["job", "job-zz"], ["job", "job-000000000000"], ["job", "--limit", "101"],
            ["runtime", "nope"], ["runtime", "status", "--options-file", "nope.json"],
            ["tools"], ["ghidra-scripts", "--target", "t", "--options"], ["--", "tools", "--"],
        ]

    def corners(self) -> list:
        """Commands a Python worker used to answer: native now, with no Python, in the same bytes."""
        plain = self.plain
        return [
            ["fingerprint", "--exe", plain, "--detail", "exports", "--pattern", "(?P<a>x)"], ["imports", "--exe", plain, "--pattern", r"(a)\1"], ["disasm", "--exe", plain, "hash:0x12"], ["disasm", "--exe", plain, "name:nope"], ["disasm", "--exe", plain, "1_000"],
            ["backend"], ["backend", "inspect"], ["backend", "status"], ["backend", "doctor"], ["backend", "backups"], ["backend", "doctor", "--options", "{\"sections\": [\"root\"]}"],
            ["prepare", "--exe", plain, "--plan", "--target", "t"], ["prepare", "--exe", plain, "--plan", "--install"], ["prepare", "--adopt", str(self.root / "nowhere")],
            ["job"], ["job", "--limit", "1"], ["job", "prepare-0123456789ab"], ["job", "prepare-zz"], ["ghidra-jobs"],
            ["ghidra-run", "--target", "t", "S"], ["ghidra-run", "--target", "t", "--view", "v", "S", "a", "b", "--timeout", "5"], ["ghidra-scripts", "--target", "t"], ["ghidra-scripts", "--target", "t", "--filter", "x"],
            ["ghidra-query", "--target", "t"], ["ghidra-query", "--target", "t", "--wait", "0", "0x1000"], ["ghidra-query", "--target", "t", "--action", "functions"], ["ghidra-query", "--target", "t", "--action", "status"], ["ghidra-query", "--target", "t", "--max-characters", "1", "--options", "{\"max_characters\": 2}"],
            ["ghidra-query", "--target", "t", "--max-characters", "1", "--options", "{\"max_characters\": 1}"], ["ghidra-query", "--target", "t", "--max-result-mb", "1", "--max-result-kb", "1", "--offset", "1"], ["ghidra-query", "--target", "t", "--action", "export", "--options-file", "nope.json"],
            ["call", "ghidra_query", "--args", json.dumps({"target": "t"})], ["call", "prepare", "--args", json.dumps({"exe": plain, "action": "plan"})], ["call", "job"], ["call", "trace", "--args", json.dumps({"action": "status"})],
            ["runtime", "status"], ["runtime", "processes", "--options", "{\"limit\": 0}"], ["call", "runtime", "--args", json.dumps({"action": "status"})],
        ]


# (command, what differs on purpose). `hydralysis mode` is not compared: see `ModeReport`. `backend --component runtime` differs on
# purpose too, and is held by `test_runtime_native.test_the_recorder_has_nothing_to_install`.
DIFFERS: list = []


@needs_binary
class CommandLine(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp(prefix="hydralysis-cli-"))
        cls.workspace = Workspace(cls.folder / "w")

    @classmethod
    def tearDownClass(cls):
        cls.workspace.stop_workers()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def compare(self, cases: list, **extra) -> None:
        """All of CASES in order on one implementation, then on the other, each on a fresh workspace. Python's side is a recording
        once Python is gone (`recordings`)."""
        def python_side():
            self.workspace.rebuild()
            self.prepare_files()
            return [python_cli(self.workspace, argv) for argv in cases]
        reference = Recording(self, relocate={"FOLDER": self.folder}).reference("replies", python_side)
        self.workspace.rebuild()
        self.prepare_files()
        answers = [native_cli(self.workspace, argv, **extra) for argv in cases]
        for argv, want, got in zip(cases, reference, answers):
            with self.subTest(argv=argv):
                self.assertEqual(want, got)

    def prepare_files(self) -> None:
        self.commands = Commands(self.workspace.root)
        self.native_rows = self.commands.native()
        self.corner_rows = self.commands.corners()

    @needs_python("the help is generated from the Python parsers")
    def test_generated_help_is_current(self):
        done = subprocess.run([sys.executable, str(REPOSITORY / "tools" / "gen_cli_help.py"), "--check"], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_parser_refusals_and_help(self):
        # With no interpreter: none of these may start Python.
        self.compare(parser_cases(), HYDRALYSIS_PYTHON=str(self.folder / "no-python.exe"))

    def test_commands_the_host_answers(self):
        self.workspace.rebuild()
        self.prepare_files()
        self.compare(self.native_rows)

    def test_the_same_commands_with_no_python(self):
        self.workspace.rebuild()
        self.prepare_files()
        self.compare(self.native_rows, HYDRALYSIS_PYTHON=str(self.folder / "no-python.exe"))

    def test_the_former_worker_commands_with_no_python(self):
        self.workspace.rebuild()
        self.prepare_files()
        self.compare(self.corner_rows, HYDRALYSIS_PYTHON=str(self.folder / "no-python.exe"))


def _masked(part, volatile):
    for pattern in volatile:
        part = re.sub(pattern, b"*", part) if isinstance(part, bytes) else part
    return part


@needs_binary
class ExtraCommands(unittest.TestCase):
    """`hydralysis environment` and `evidence-bundle` against `environment.main` and `evidence_bundle.main` under cli.py."""

    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="hydralysis-extra-")
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)

    def same(self, rows, volatile=()):
        """Each row in a fresh folder at the same path, Python then the host; rows in order share that folder."""
        root = Path(self.temp) / "w"

        def masked(answers):
            # the per-run values are masked on Python's side before it is recorded; the comparison below masks both sides again
            return [tuple(_masked(part, volatile) for part in answer) for answer in answers]
        reference = Recording(self, relocate={"FOLDER": self.temp}).reference("replies", lambda: masked(self.side(root, rows, "python")))
        sides = [reference, self.side(root, rows, "native")]
        differ = []
        for row, left, right in zip(rows, *sides, strict=True):
            for pattern in volatile:
                left, right = tuple(re.sub(pattern, b"*", part) if isinstance(part, bytes) else part for part in left), tuple(re.sub(pattern, b"*", part) if isinstance(part, bytes) else part for part in right)
            if left != right:
                differ.append("%r\n  python: %r\n  native: %r" % (row, left, right))
        self.assertEqual([], differ, "\n".join(differ))
        return sides[1]

    @staticmethod
    def side(root: Path, rows, side: str) -> list:
        """ROWS on one implementation, in order, in a fresh folder at ROOT."""
        shutil.rmtree(root, ignore_errors=True)
        (root / "data").mkdir(parents=True)
        (root / "home").mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("HYDRALYSIS_", "RUSTICRE_"))}
        env |= {"HYDRALYSIS_ROOT": str(root / "data"), "HYDRALYSIS_CONFIG": str(root / "home" / "hydralysis.local.json"), "NO_COLOR": "1", "COLUMNS": "80",
                "PYTHONPATH": str(Path(REPOSITORY) / "src"), "PYTHONUTF8": "1"}
        answers = []
        for row in rows:
            words = [word.replace("{root}", str(root)) for word in row]
            if side == "python":
                command = [sys.executable, "-c", "import sys\nfrom hydralysis import cli\nsys.exit(cli.main(sys.argv[1:]))", *words]
                done = subprocess.run(command, env={**env, "HYDRALYSIS_IMPL": "python"}, capture_output=True, timeout=120, cwd=root)
            else:
                done = subprocess.run([BINARY, *words], env={**env, "HYDRALYSIS_PYTHON": str(root / "no-python.exe")}, capture_output=True, timeout=60, cwd=root)
            answers.append((done.returncode, done.stdout, done.stderr))
        return answers

    def test_environment(self):
        answers = self.same([["environment"], ["environment", "describe"], ["environment", "banner"], ["environment", "doctor"], ["environment", "-h"], ["environment", "init", "-h"],
                             ["environment", "nope"], ["environment", "init", "--nope"], ["environment", "init"], ["environment", "init"], ["environment", "init", "--force", "--root", "{root}/other"],
                             ["environment", "describe"], ["environment", "init", "--config", "{root}/a/b.json", "--root", "{root}/.hidden"],
                             ["environment", "init", "--config", "{root}/a/c.json", "--root", "{root}/third"]])
        self.assertEqual(answers[8][0], 0)
        self.assertIn(b'"written": true', answers[8][1])

    def test_the_config_file_init_writes(self):
        self.same([["environment", "init", "--root", "{root}/kept"]])
        self.assertEqual(json.loads((Path(self.temp) / "w" / "home" / "hydralysis.local.json").read_text(encoding="utf-8"))["root"], str(Path(self.temp) / "w" / "kept"))

    def test_evidence_bundle(self):
        rows = [["evidence-bundle"], ["evidence-bundle", "-h"], ["evidence-bundle", "export", "-h"], ["evidence-bundle", "nope"], ["evidence-bundle", "verify"],
                ["evidence-bundle", "verify", "{root}/gone"], ["evidence-bundle", "compare", "{root}/gone", "{root}/gone2"], ["evidence-bundle", "import", "{root}/gone"],
                ["evidence-add", "--target", "t", "--build", "b", "--kind", "k", "--name", "n", "--note", "x", "--source", "s"],
                ["evidence-bundle", "export", "{root}/out"], ["evidence-bundle", "export", "{root}/out"], ["evidence-bundle", "export", "{root}/out", "--overwrite", "--game", "g", "--subsystem", "s", "--build", "b"],
                ["evidence-bundle", "verify", "{root}/out"], ["evidence-bundle", "compare", "{root}/out", "{root}/out"], ["evidence-bundle", "export", "{root}/out2", "--target", "other"],
                ["evidence-bundle", "compare", "{root}/out", "{root}/out2"], ["evidence-bundle", "import", "{root}/out", "--db", "{root}/copy.db"]]
        answers = self.same(rows, volatile=[rb'"exported_at": "[^"]*"', rb'"bundle_id": "[^"]*"', rb'"[a-z_]*sha256": "[^"]*"'])
        self.assertEqual(answers[12][0], 0, answers[12])


class NoPython(unittest.TestCase):
    """The executable, under the name it will ship with, and what it starts."""

    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp(prefix="hydralysis-cli-"))
        cls.workspace = Workspace(cls.folder / "w")
        cls.named = cls.folder / "hydralysis.exe"
        shutil.copy2(BINARY, cls.named)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def env(self, **extra):
        return environment(self.workspace, HYDRALYSIS_PYTHON=str(self.folder / "no-python.exe"), **extra)

    def test_with_no_arguments_it_prints_the_help_as_python_does(self):
        done = subprocess.run([self.named], capture_output=True, stdin=subprocess.DEVNULL, timeout=60, env=self.env())
        reference = Recording(self, relocate={"FOLDER": self.folder}).reference("reply", lambda: python_cli(self.workspace, []))
        self.assertEqual(reference, (done.returncode, done.stdout, done.stderr))
        self.assertEqual(done.returncode, 2)

    def test_the_old_name_with_no_arguments_is_still_the_server(self):
        renamed = self.folder / "hydralysis-mcp.exe"
        shutil.copy2(BINARY, renamed)
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode() + b"\n"
        done = subprocess.run([renamed], input=request, capture_output=True, timeout=60, env=self.env())
        self.assertIn(b'"result"', done.stdout)

    def test_hydralysis_mcp_serves_in_this_process_with_no_python(self):
        request = b"".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": {}}).encode() + b"\n" for n, method in ((1, "ping"), (2, "tools/list")))
        with subprocess.Popen([self.named, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.env()) as process:
            process.stdin.write(request)
            process.stdin.flush()
            self.assertIn(b'"id": 1', process.stdout.readline())
            self.assertIn(b'"tools"', process.stdout.readline())
            self.assertEqual([], children_of(process.pid))
            process.stdin.close()
            self.assertEqual(process.wait(timeout=30), 0)

    def test_version(self):
        done = subprocess.run([self.named, "--version"], capture_output=True, timeout=60, env=self.env())
        __version__ = Recording(self).reference("version", python_version)
        self.assertEqual((done.returncode, done.stdout), (0, ("hydralysis %s\n" % __version__).encode()))

    def test_a_native_command_starts_no_process(self):
        """The command prints only when it is done, so its children are checked while it holds a slow reader: a Python worker would show."""
        plain = str(self.workspace.root / "plain.exe")
        with subprocess.Popen([self.named, "disasm", "--exe", plain, "rva:0x1000"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=self.env()) as process:
            seen = children_of(process.pid)
            out, err = process.communicate(timeout=60)
        self.assertEqual(seen, [])
        self.assertEqual((process.returncode, err), (0, b""))
        self.assertIn(b"rva:0x1000".replace(b"rva:", b""), out.lower().replace(b"0x", b"0x"))

    def test_asking_for_python_changes_nothing(self):
        """The executable has one implementation: HYDRALYSIS_IMPL, HYDRALYSIS_MCP and HYDRALYSIS_NATIVE are not read, and nothing starts."""
        plain = subprocess.run([self.named, "tools"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60, env=self.env())
        for extra in ({"HYDRALYSIS_IMPL": "python"}, {"HYDRALYSIS_MCP": "python"}, {"HYDRALYSIS_NATIVE": "0"}):
            asked = subprocess.run([self.named, "tools"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60, env=self.env(**extra))
            self.assertEqual((asked.returncode, asked.stdout, asked.stderr), (plain.returncode, plain.stdout, plain.stderr), extra)
        self.assertEqual(plain.returncode, 0)


@needs_binary
class ModeReport(unittest.TestCase):
    """`hydralysis mode` names this process's own files: same fields as Python's, no extension to name (PORTING.md)."""

    def test_the_fields_and_what_they_say(self):
        folder = Path(tempfile.mkdtemp(prefix="hydralysis-cli-"))
        try:
            workspace = Workspace(folder / "w")
            done = subprocess.run([BINARY, "mode"], capture_output=True, timeout=60, env=environment(workspace))
            self.assertEqual(done.returncode, 0)
            reply = json.loads(done.stdout)
            reference = json.loads(Recording(self, relocate={"FOLDER": folder}).reference("reply", lambda: python_cli(workspace, ["mode"])[1]))
            self.assertEqual(list(reference), list(reply))
            self.assertEqual((reply["mode"], reply["reason"], reply["extension"], reply["extension_stamp"]), ("rust", None, None, None))
            self.assertEqual(reply["package_version"], reference["package_version"])
            self.assertEqual(reply["mcp"], "native")
            self.assertEqual(Path(reply["mcp_host"]).resolve(), Path(BINARY).resolve())
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_asking_for_python_still_reports_the_one_implementation(self):
        folder = Path(tempfile.mkdtemp(prefix="hydralysis-cli-"))
        try:
            workspace = Workspace(folder / "w")
            env = environment(workspace, HYDRALYSIS_IMPL="python", HYDRALYSIS_MCP="python")
            done = subprocess.run([BINARY, "mode"], capture_output=True, timeout=60, env=env)
            self.assertEqual(done.returncode, 0)
            self.assertEqual((json.loads(done.stdout)["mode"], json.loads(done.stdout)["mcp"]), ("rust", "native"))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
