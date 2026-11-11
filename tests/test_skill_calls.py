"""What an agent sees, on `hydralysis.exe`: every call the skills show runs, and the agent-facing surface around it (listings that say
whether more exists, refusals that name the next call, descriptions, help topics, the command-line flags the skills use).

The skills (`skills/*/SKILL.md`) show calls as `> tool key=value ...` lines in `text` blocks, each followed by the reply pasted when
the example was written. Here every one of them:

* names a tool the executable lists, arguments of that tool's input schema and, where the schema has an `action` enum, one of its
  actions (`tools/list` of the executable, not a checked-in file);
* is run against the executable, in a world where it can answer: the checked-in `flow_fixture.exe`, a data root of its own per
  skill (the evidence examples number their claims from 1), a fake engine on the wire for `prepare`, `job`, `ghidra_query` and
  `trace`, and a real runtime session of the x86 `trace_app.exe` fixture for the `runtime` examples when the fixtures are built.
  No call may be refused for its form (an unknown tool, action or option, a value of the wrong type, a missing argument), and a
  pasted refusal is answered with the same first line;
* the file tools (no engine, no target process) reproduce their pasted reply line for line (`...` stands for any lines).

The engine, runtime and trace examples were pasted from a real engine and a real x64 target, which this suite does not have: their
replies are not compared, only that each call is taken as written. Ported from tests/test_agent_surface.py of b8dd152, where the
calls were checked against Python's own tool table and the file tools run in process.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import unittest
from pathlib import Path

import fakehydra
import fakewire
from support import workdir
from test_mcp_native import BINARY, REPOSITORY, Host, needs_binary

FLOW = REPOSITORY / "rust" / "crates" / "hy-static" / "tests" / "fixtures" / "flow_fixture.exe"
SHOWN_FLOW = "D:/re/flow_fixture.exe"
KERNEL32 = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32" / "kernel32.dll"
X86_FIXTURES = Path(os.environ["HY_FIXTURES_X86"]) if os.environ.get("HY_FIXTURES_X86") else None
TRACE_APP = X86_FIXTURES / "trace_app.exe" if X86_FIXTURES else None
SKILLS = sorted((REPOSITORY / "skills").glob("*/SKILL.md"))
FILE_TOOLS = ("fingerprint", "imports", "strings", "inspect", "function", "xrefs", "sigscan", "prologue", "disasm", "bytes")
MORE = re.compile(r"^\[limit reached; results may be incomplete\] truncated=true next_cursor=(\d+)$", re.M)
# A refusal of the call's form rather than of its subject: what a wrong example in a skill would get.
FORM = re.compile(r"unknown tool|action must be|must be one of|invalid literal|must be an? (object|string|integer|boolean|list|array)\b"
                  r"|unknown [\w ]*options?\b|accepted: |requires options\.|is required|no help topic|unexpected argument", re.I)
ERROR = re.compile(r"^[A-Z]\w*(Error|Exception|Busy): ")


# ---- the call form of the skills and of `next:` lines --------------------------------------------------------------------------------

def skill_calls(text: str) -> list[tuple[str, dict, list[str]]]:
    """The worked examples of a SKILL.md: (tool, arguments, pasted reply lines) of each `> tool key=value` line in a text block."""
    calls = []
    for block in re.findall(r"```text\n(.*?)```", text, re.S):
        for chunk in re.split(r"^> ", block, flags=re.M)[1:]:
            line, _, reply = chunk.partition("\n")
            calls.append((*parse_call(line), reply.splitlines()))
    return calls


def parse_call(line: str) -> tuple[str, dict]:
    """`tool key=value key="a b" key={"json":1}`, the form the skills and `next:` lines write calls in."""
    tool, _, rest = line.partition(" ")
    arguments, at = {}, 0
    decoder = json.JSONDecoder()
    while at < len(rest):
        key = re.compile(r"\s*(\w+)=").match(rest, at)
        assert key, (line, rest[at:])
        at = key.end()
        if rest[at] in '{["':
            value, at = decoder.raw_decode(rest, at)
        else:
            end = rest.find(" ", at)
            end = len(rest) if end < 0 else end
            value = rest[at:end]
            at = end
            value = {"true": True, "false": False}.get(value, int(value) if value.isdigit() else value)
        arguments[key.group(1)] = value
    return tool, arguments


def matches_pasted(actual: list[str], pasted: list[str]) -> str:
    """"" when the pasted lines appear in order and exactly, `...` standing for any number of lines; else what differs."""
    position, skipping = 0, False
    for line in pasted:
        if line == "...":
            skipping = True
            continue
        if skipping:
            while position < len(actual) and actual[position] != line:
                position += 1
        if position >= len(actual) or actual[position] != line:
            return "expected %r at line %d of %r" % (line, position, actual[:position + 2])
        position, skipping = position + 1, False
    if not skipping and position != len(actual):
        return "unexpected %r" % actual[position]
    return ""


def line_matches(actual: str, pasted: str) -> bool:
    """A pasted line, `...` inside it standing for any text (an id, an owner, a time)."""
    return re.fullmatch(".*".join(re.escape(part) for part in pasted.split("...")), actual) is not None


def body(text: str) -> list[str]:
    """The rows of a PE listing: no `# header`, count line or continuation line."""
    return [line for line in text.splitlines() if line.startswith("rva:")]


def substitute(value, mapping: dict):
    """VALUE with each shown path or placeholder replaced by this run's (strings, keys untouched)."""
    if isinstance(value, str):
        for shown, real in mapping.items():
            value = value.replace(shown, real)
        return value
    if isinstance(value, list):
        return [substitute(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, mapping) for key, item in value.items()}
    return value


class Exe:
    """One `hydralysis.exe mcp` with its own data root and configuration: `call` gives (refused, text)."""

    def __init__(self, test: unittest.TestCase, settings: dict | None = None, prefix: str = "skills"):
        temp = workdir(prefix)
        test.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.settings = {"root": str(self.folder / "data"), **(settings or {})}
        self.config = self.folder / "config.json"
        self.config.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        self.environment = {"HYDRALYSIS_ROOT": self.settings["root"], "HYDRALYSIS_CONFIG": str(self.config)}
        self.host = Host(self.environment)
        test.addCleanup(self.host.close)

    def call(self, tool: str, arguments: dict) -> tuple[bool, str]:
        result = self.host.call(tool, arguments)
        return bool(result.get("isError")), result["content"][0]["text"]

    def text(self, tool: str, arguments: dict) -> str:
        refused, text = self.call(tool, arguments)
        if refused:
            raise AssertionError("%s %s refused: %s" % (tool, arguments, text[:600]))
        return text


def tool_table() -> dict[str, dict]:
    with Host() as host:
        listed = json.loads(host.request("tools/list", {}))["result"]["tools"]
    return {tool["name"]: tool for tool in listed}


# ---- the skills -----------------------------------------------------------------------------------------------------------------------

@needs_binary
class Skills(unittest.TestCase):
    """Every call a skill shows is a real call of the executable, and runs."""

    @classmethod
    def setUpClass(cls):
        cls.tools = tool_table()
        cls.calls = [(path.parent.name, tool, arguments, pasted)
                     for path in SKILLS for tool, arguments, pasted in skill_calls(path.read_text(encoding="utf-8"))]

    def test_calls_use_real_tools_and_real_arguments(self):
        for skill, tool, arguments, _ in self.calls:
            with self.subTest(skill=skill, tool=tool, arguments=arguments):
                self.assertIn(tool, self.tools)
                properties = self.tools[tool]["inputSchema"]["properties"]
                self.assertLessEqual(set(arguments), set(properties))
                allowed = properties.get("action", {}).get("enum")
                if arguments.get("action") and allowed:
                    self.assertIn(arguments["action"], allowed)
        self.assertGreater(len(self.calls), 25)

    def test_every_skill_says_when_to_trigger_and_how_to_call(self):
        for path in SKILLS:
            with self.subTest(skill=path.parent.name):
                text = path.read_text(encoding="utf-8")
                description = re.search(r"^description: (.*)$", text, re.M).group(1)
                self.assertIn("Use ", description)
                self.assertIn("hydralysis call <tool> --args", text)
                self.assertTrue(skill_calls(text), "a worked example")

    def test_the_file_tool_examples_reproduce_their_pasted_replies(self):
        exe = Exe(self)
        checked = 0
        for skill, tool, arguments, pasted in self.calls:
            if tool not in FILE_TOOLS:
                continue
            checked += 1
            with self.subTest(skill=skill, tool=tool, arguments=arguments):
                self.assertEqual(arguments["exe"], SHOWN_FLOW)
                _, text = exe.call(tool, {**arguments, "exe": str(FLOW)})
                actual = text.replace(str(FLOW), SHOWN_FLOW).splitlines()
                self.assertEqual(matches_pasted(actual, pasted), "")
        self.assertGreaterEqual(checked, 10)

    def assert_taken(self, skill: str, tool: str, arguments: dict, pasted: list[str], refused: bool, text: str) -> None:
        """The call is taken as written: no refusal of its form, and a pasted refusal is the same refusal."""
        first = pasted[0] if pasted else ""
        if ERROR.match(first):
            self.assertTrue(refused, "%s %s: the skill shows a refusal: %s" % (skill, tool, first))
            self.assertEqual(text.splitlines()[0], first)
            return
        if refused:
            self.assertIsNone(FORM.search(text.splitlines()[0]), "%s %s %s refused for its form: %s" % (skill, tool, arguments, text[:400]))

    def test_the_evidence_examples_run_in_order(self):
        """Each skill's evidence calls in their own root, in the order shown: claims are numbered as pasted."""
        ran = 0
        for path in SKILLS:
            calls = [call for call in skill_calls(path.read_text(encoding="utf-8")) if call[0].startswith("evidence_")]
            if not calls:
                continue
            exe = Exe(self, prefix="evidence")
            for tool, arguments, pasted in calls:
                ran += 1
                with self.subTest(skill=path.parent.name, tool=tool, arguments=arguments):
                    refused, text = exe.call(tool, arguments)
                    self.assert_taken(path.parent.name, tool, arguments, pasted, refused, text)
                    if not refused:
                        # the claims as numbered and worded; the evidence id is a digest that includes the time it was stored
                        actual = [re.sub(r" evidence_id=\S+", "", line) for line in text.splitlines()]
                        for index, shown in enumerate(pasted):
                            shown = re.sub(r" evidence_id=\S+", "", shown)
                            self.assertLess(index, len(actual), "the pasted reply has more lines: %r" % pasted)
                            self.assertTrue(line_matches(actual[index], shown), "%r is not the pasted %r" % (actual[index], shown))
        self.assertGreaterEqual(ran, 6)

    def test_the_engine_examples_run_on_an_engine(self):
        """`prepare`, `job`, `ghidra_query` and `trace` on the fake engine of the suite, with the shown target `flow` registered."""
        world = workdir("skill-engine")
        self.addCleanup(world.cleanup)
        root = Path(world.name)
        digest = hashlib.sha256(FLOW.read_bytes()).hexdigest()
        daemon = fakehydra.reset()
        gpr = root / "analysed" / "Flow" / "Flow.gpr"
        daemon.add_project(gpr, {"/flow_fixture.exe": {"sha256": digest}})
        install = fakewire.fake_install(root / "install")
        settings = {"hydra_dir": str(install), "hydra_client": "x", **fakewire.fake_runtime(root / "runtime"),
                    "targets": {"flow": {"gpr": str(gpr), "program": "/flow_fixture.exe", "exe": str(FLOW)}}}
        daemon.hello_extra = {"protocol": 3, "capabilities": {"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}}
        exe = Exe(self, settings, prefix="skill-engine-host")
        wire = fakewire.WireDaemon(Path(exe.settings["root"]), install)
        self.addCleanup(wire.close)
        mapping = {SHOWN_FLOW: str(FLOW)}
        ran = answered = 0
        for skill, tool, arguments, pasted in self.calls:
            if tool not in ("prepare", "job", "ghidra_query", "trace"):
                continue
            ran += 1
            with self.subTest(skill=skill, tool=tool, arguments=arguments):
                call = substitute(arguments, mapping)
                if tool == "ghidra_query" and call.get("action") == "type_edit":
                    # the example shows the edit as the skill tells it: after a status, at that status's revision
                    status = json.loads(exe.text("ghidra_query", {"target": "flow", "action": "status", "options": {"as": call["options"]["as"]}}))
                    call["options"] = {**call["options"], "expect_revision": status.get("view_revision", 0)}
                refused, text = exe.call(tool, call)
                self.assert_taken(skill, tool, arguments, pasted, refused, text)
                if tool == "ghidra_query" and call.get("action") in ("status", "type_edit", "functions"):
                    self.assertFalse(refused, text[:400])
                answered += not refused
        self.assertGreaterEqual(ran, 15)
        self.assertGreater(answered, 0, "the fake engine answered none of the engine examples")

    @unittest.skipUnless(TRACE_APP and TRACE_APP.is_file(), "HY_FIXTURES_X86 names no built trace_app.exe (tests/fixtures/build_fixtures.py)")
    def test_the_runtime_examples_run_on_a_live_session(self):
        """The `runtime` examples on a real session of the x86 trace_app.exe fixture: spawn, observe, resume, status, detach.

        The skill pasted an x64 build, so a shown `expect` is not the bytes of this build: an observe is refused for its bytes (the
        verification the example is about), never for its form."""
        work = workdir("skill-runtime")
        self.addCleanup(work.cleanup)
        digest = hashlib.sha256(TRACE_APP.read_bytes()).hexdigest()
        exe = Exe(self, prefix="skill-runtime-host")
        mapping = {"D:/re/trace_app.exe": str(TRACE_APP), "D:/re/work": work.name, "<sha256>": digest}
        ran, session = 0, None
        try:
            for skill, tool, arguments, pasted in self.calls:
                if tool != "runtime":
                    continue
                ran += 1
                call = substitute(arguments, mapping)
                options = call.get("options") or {}
                ours = "<session>" in json.dumps(options)
                if call["action"] == "spawn" and session:
                    exe.call("runtime", {"action": "detach", "options": {"session": session}})
                    session = None
                if ours:
                    if not session:
                        continue      # no session of ours to act on (the spawn of this example was refused)
                    call["options"] = {**options, "session": session}
                with self.subTest(skill=skill, action=call["action"]):
                    refused, text = exe.call("runtime", call)
                    self.assert_taken(skill, tool, arguments, pasted, refused, text)
                    if call["action"] == "spawn":
                        self.assertFalse(refused, text[:400])
                        session = json.loads(text)["session"]
                    elif ours and call["action"] in ("resume", "status", "detach"):
                        self.assertFalse(refused, text[:400])
                        if call["action"] == "detach":
                            session = None
        finally:
            if session:
                exe.call("runtime", {"action": "detach", "options": {"session": session}})
        self.assertGreaterEqual(ran, 5)

    def test_the_shell_form_the_skills_name_works(self):
        done = subprocess.run([BINARY, "call", "fingerprint", "--args", json.dumps({"exe": str(FLOW), "detail": "sections"})],
                              capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(json.loads(done.stdout)["ok"])


# ---- the surface around the calls ---------------------------------------------------------------------------------------------------

@needs_binary
class Listings(unittest.TestCase):
    """A listing says whether more exists and where it continues."""

    @classmethod
    def setUpClass(cls):
        cls.host = Host()
        cls.exe = str(FLOW)

    @classmethod
    def tearDownClass(cls):
        cls.host.close()

    def call(self, tool: str, arguments: dict) -> str:
        result = self.host.call(tool, {"exe": self.exe, **arguments})
        if result.get("isError"):
            raise AssertionError(result["content"][0]["text"])
        return result["content"][0]["text"]

    def refusal(self, tool: str, arguments: dict) -> str:
        result = self.host.call(tool, {"exe": self.exe, **arguments})
        self.assertTrue(result.get("isError"), result)
        return result["content"][0]["text"]

    def walk(self, tool: str, arguments: dict, limit: int) -> tuple[list[str], int]:
        rows, cursor, calls = [], 0, 0
        while True:
            text = self.call(tool, {**arguments, "limit": limit, **({"cursor": cursor} if cursor else {})})
            calls += 1
            rows += body(text)
            found = MORE.search(text)
            if not found:
                return rows, calls
            cursor = int(found.group(1))

    def test_following_next_cursor_gives_the_whole_listing_once(self):
        for tool, arguments in (("imports", {}), ("sigscan", {"pattern": "48 89 5C 24 ??"}),
                                ("strings", {"pattern": "^[a-z]{5,}$"}), ("callers", {"address": "rva:0x1000"}),
                                ("xrefs", {"address": "rva:0x10008"})):
            with self.subTest(tool=tool):
                whole = body(self.call(tool, {**arguments, "limit": 200}))
                self.assertLess(len(whole), 200, "the fixture must fit one page for this comparison")
                self.assertTrue(whole, "the listing is empty on this fixture")
                pages, calls = self.walk(tool, arguments, 3)
                self.assertEqual(pages, whole)
                self.assertEqual(calls, (len(whole) + 2) // 3)

    def test_a_page_that_holds_everything_is_not_marked_truncated(self):
        whole = body(self.call("imports", {"limit": 200}))
        exact = self.call("imports", {"limit": len(whole)})
        self.assertNotIn("truncated", exact)
        self.assertEqual(body(exact), whole)
        short = self.call("imports", {"limit": len(whole) - 1})
        self.assertEqual(MORE.search(short).group(1), str(len(whole) - 1))

    def test_a_cursor_past_the_end_says_so(self):
        for tool, arguments in (("imports", {}), ("sigscan", {"pattern": "48 89 5C 24 ??"})):
            text = self.call(tool, {**arguments, "cursor": 100000})
            self.assertFalse(body(text))
            self.assertNotIn("truncated", text)

    def test_the_header_is_two_lines(self):
        lines = self.call("imports", {"limit": 1}).splitlines()
        self.assertTrue(lines[0].startswith("# exe flow_fixture.exe"))
        self.assertTrue(lines[1].startswith("# bits 64"))
        self.assertFalse(lines[2].startswith("#"))

    def test_imports_with_a_filter_says_nothing_matched(self):
        self.assertIn("(no imports match NoSuchImport)", self.call("imports", {"pattern": "NoSuchImport"}))

    def test_xrefs_finds_the_calls_through_an_import_slot(self):
        slot = next(line.split()[0] for line in self.call("imports", {"pattern": "Sleep"}).splitlines() if line.startswith("rva:"))
        rows = body(self.call("xrefs", {"address": slot}))
        self.assertTrue(rows, "an import slot's callers go through rip-relative FF 15")
        start = int(rows[0].split()[0].split(":")[1], 16)
        self.assertRegex(self.call("disasm", {"address": "rva:%#x" % start, "count": 1}), r"(call|jmp|mov|lea).*rip")

    def test_strings_lists_data_sections_before_code(self):
        rows = body(self.call("strings", {"pattern": ".", "limit": 40}))
        self.assertEqual(len(rows), 40)
        self.assertNotIn(int(rows[0].split()[0].split(":")[1], 16), range(0x1000, 0x10000))

    def test_strings_min_length_is_the_floor(self):
        call = {"pattern": "^[a-z]+$", "limit": 200}

        def lengths(text):
            return [len(line.split(" ", 2)[2]) for line in body(text)]
        self.assertGreaterEqual(min(lengths(self.call("strings", {**call, "min_length": 8}))), 8)
        self.assertEqual(min(lengths(self.call("strings", call))), 4)
        self.assertLessEqual(min(lengths(self.call("strings", {**call, "min_length": 2}))), 3)
        self.assertIn("min_length must be 1..4096", self.refusal("strings", {**call, "min_length": 0}))

    def test_functions_enumerates_pdata_without_an_engine(self):
        text = self.call("fingerprint", {"detail": "functions", "limit": 2})
        self.assertIn("341 pdata function(s); leaf functions have no row; limit 2", text)
        self.assertEqual(body(text), ["rva:0x1030-0x1075 size 0x45", "rva:0x10f0-0x1271 size 0x181"])
        self.assertEqual(MORE.search(text).group(1), "2")
        self.assertEqual(body(self.call("fingerprint", {"detail": "functions", "limit": 1, "cursor": 2})), ["rva:0x1280-0x1336 size 0xb6"])

    def test_callees_of_a_leaf_stop_at_its_padding(self):
        text = self.call("callees", {"address": "rva:0x1000"})
        self.assertIn("stops at int3 padding", text)
        self.assertIn("0 decoded direct call(s)", text)

    def test_disasm_says_where_to_continue(self):
        text = self.call("disasm", {"address": "rva:0x1000", "count": 2})
        self.assertRegex(text.splitlines()[-1], r"^\[count reached; continue at rva:0x[0-9a-f]+\]$")
        follow = re.search(r"continue at (rva:0x[0-9a-f]+)", text).group(1)
        self.assertTrue(self.call("disasm", {"address": follow, "count": 1}))

    def test_a_start_that_does_not_decode_says_where_to_start(self):
        # 0x06 is no instruction in 64-bit code; sigscan finds one inside an instruction.
        rva = next(line for line in self.call("sigscan", {"pattern": "06"}).splitlines() if line.startswith("rva:"))
        text = self.call("disasm", {"address": rva, "count": 1})
        self.assertIn("(no instructions at %#x)\nnext: " % int(rva[4:], 16), text)

    def test_function_outside_pdata_says_what_reads_it(self):
        self.assertIn("disasm reads it", self.call("function", {"address": "rva:0x1000"}))

    def test_inspect_repeats_no_header(self):
        text = self.call("inspect", {"address": "rva:0x1030"})
        self.assertEqual(text.count("# exe "), 1)
        self.assertNotIn("next: ", text)

    def test_empty_results_say_why_and_what_next(self):
        self.assertIn("next: ", self.call("strings", {"pattern": "NoSuchTextAnywhere"}))
        self.assertIn("next: ", self.call("xrefs", {"address": "rva:0x1000"}))

    def test_the_refused_regex_names_the_pattern_problem(self):
        self.assertIn("pattern is not a valid regular expression", self.refusal("strings", {"pattern": "["}))
        self.assertIn("pattern is not a valid regular expression", self.refusal("imports", {"pattern": "("}))

    def test_not_a_pe_is_a_plain_refusal(self):
        result = self.host.call("fingerprint", {"exe": str(Path(__file__).resolve())})
        self.assertTrue(result.get("isError"))
        self.assertIn("is not a PE file", result["content"][0]["text"])


@needs_binary
@unittest.skipUnless(KERNEL32.is_file(), "no system image with exports")
class Exports(unittest.TestCase):
    """A name resolves through the file's own export table; a configured engine is there, as a name that is not an export is looked
    up in the address maps of the data root."""

    def setUp(self):
        temp = workdir("exports")
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        settings = {"hydra_dir": str(fakewire.fake_install(folder / "install")), **fakewire.fake_runtime(folder / "runtime")}
        self.exe = Exe(self, settings, prefix="exports-host")
        self.k32 = str(KERNEL32)

    def test_exports_page_past_any_cap_and_filter(self):
        first = self.exe.text("fingerprint", {"exe": self.k32, "detail": "exports", "limit": 2})
        second = self.exe.text("fingerprint", {"exe": self.k32, "detail": "exports", "limit": 2, "cursor": 2})
        self.assertEqual(MORE.search(first).group(1), "2")
        self.assertEqual(MORE.search(second).group(1), "4")
        self.assertFalse(set(body(first)) & set(body(second)))
        filtered = self.exe.text("fingerprint", {"exe": self.k32, "detail": "exports", "pattern": "^CreateFileW$"})
        self.assertEqual(len(body(filtered)), 1)
        self.assertIn("(no exports match zzzqq)", self.exe.text("fingerprint", {"exe": self.k32, "detail": "exports", "pattern": "zzzqq"}))

    def test_name_resolves_an_export_of_the_file(self):
        row = body(self.exe.text("fingerprint", {"exe": self.k32, "detail": "exports", "pattern": "^CreateFileW$"}))[0]
        by_name = self.exe.text("bytes", {"exe": self.k32, "address": "name:CreateFileW", "size": 8})
        by_rva = self.exe.text("bytes", {"exe": self.k32, "address": row.split()[0], "size": 8})
        self.assertEqual(by_name.splitlines()[-1], by_rva.splitlines()[-1])
        self.assertIn('"source": "PE export table"', by_name, "the reply says where the address came from")

    def test_an_unknown_name_is_refused_with_where_names_are(self):
        refused, text = self.exe.call("bytes", {"exe": self.k32, "address": "name:NoSuchExport"})
        self.assertTrue(refused)
        hint = text.split("\nnext: ", 1)[1]
        self.assertIn("detail=exports", hint)
        self.assertIn(self.k32, hint)


@needs_binary
@unittest.skipUnless(FLOW.is_file(), "flow_fixture.exe is not in this checkout")
class Refusals(unittest.TestCase):
    """A common mistake is refused with the call to make next, after `Type: message`."""

    def setUp(self):
        self.exe = Exe(self, prefix="refusals")

    def expect(self, tool, arguments, needle):
        refused, text = self.exe.call(tool, arguments)
        self.assertTrue(refused, text)
        self.assertIn("\nnext: ", text, text)
        self.assertIn(needle, text.split("\nnext: ", 1)[1])
        self.assertRegex(text, r"^[A-Z]\w*: ")

    def test_every_common_mistake_names_the_next_call(self):
        exe = str(FLOW)
        self.expect("fingerprint", {}, "fingerprint exe=")
        self.expect("fingerprint", {"exe": "D:/nope/absent.exe"}, "check the path")
        self.expect("fingerprint", {"exe": str(Path(__file__).resolve())}, "PE")
        self.expect("job", {"id": "bad id"}, "job with no arguments")
        self.expect("prepare", {"action": "nonsense"}, "prepare action=plan")
        self.expect("backend", {"action": "nonsense"}, "backend action=")
        self.expect("disasm", {"exe": exe, "address": "main"}, "name:<export>")
        self.expect("disasm", {"exe": exe}, "rva:0x1000")
        self.expect("disasm", {"exe": exe, "address": "rva:0x900000"}, "fingerprint")
        self.expect("sigscan", {"exe": exe, "pattern": "zz"}, 'pattern="48 8B ?? 24 10"')
        self.expect("strings", {"exe": exe, "pattern": "[", "limit": 3}, "Python")
        self.expect("prologue", {"exe": exe, "address": "rva:0x1000"}, "function exe=")
        self.expect("prologue", {"exe": exe, "address": "rva:0x1000", "expect": "90 90"}, "do not hook")

    def test_a_hint_quotes_the_callers_arguments_and_never_a_placeholder_it_has(self):
        exe = str(FLOW)
        refused, text = self.exe.call("sigscan", {"exe": exe, "pattern": "zz"})
        hint = text.split("\nnext: ", 1)[1]
        self.assertNotIn("{exe}", hint)
        self.assertNotRegex(hint.replace("{}", ""), r"\{\w+\}")

    def test_an_unknown_message_has_no_next_line(self):
        refused, text = self.exe.call("evidence_list", {"include_superseded": True, "subsystem": "nothing-here"})
        self.assertFalse(refused, text)
        self.assertNotIn("\nnext: ", text)

    def test_the_server_sends_the_next_line(self):
        self.assertEqual(self.exe.call("fingerprint", {}), (True, "ValueError: exe is required\nnext: fingerprint exe=<absolute path of a PE>"))

    def test_hints_are_well_formed(self):
        catalog = json.loads((REPOSITORY / "native" / "hydralysis-mcp" / "catalog.json").read_text(encoding="utf-8"))
        names = set(catalog["tool_names"])
        # a hint fills its `{field}`s from the caller's arguments: each is an argument of some tool, or the tool's name
        fields = {name for tool in catalog["tools"] for name in tool["inputSchema"]["properties"]} | {"tool"}
        for scope, needle, hint in catalog["error_hints"]:
            with self.subTest(needle=needle):
                self.assertTrue(needle and hint)
                self.assertTrue(scope == "*" or scope in names or scope in ("evidence-add", "evidence-list"), scope)
                self.assertLessEqual(set(re.findall(r"\{(\w+)\}", hint)), fields, hint)


@needs_binary
class Descriptions(unittest.TestCase):
    PROMOTION = re.compile(r"\b(best|always use|prefer this|powerful|must use|never use another|superior)\b", re.I)

    def test_each_description_says_when_to_use_and_promotes_nothing(self):
        tools = tool_table()
        self.assertEqual(len(tools), 21)
        for name, tool in tools.items():
            with self.subTest(tool=name):
                self.assertTrue(tool["description"].startswith(("Use ", "Use to ", "Use for ")), tool["description"][:40])
                self.assertIsNone(self.PROMOTION.search(tool["description"]))

    def test_the_listed_tools_are_the_catalog_file(self):
        catalog = json.loads((REPOSITORY / "native" / "hydralysis-mcp" / "catalog.json").read_text(encoding="utf-8"))
        self.assertEqual(list(tool_table().values()), catalog["tools"])


@needs_binary
class Help(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host = Host()

    @classmethod
    def tearDownClass(cls):
        cls.host.close()

    def help(self, topic: str | None = None) -> str:
        arguments = {"action": "help", **({"options": {"topic": topic}} if topic else {})}
        result = self.host.call("backend", arguments)
        if result.get("isError"):
            raise AssertionError(result["content"][0]["text"])
        return result["content"][0]["text"]

    def test_a_topic_returns_one_section_at_a_fraction_of_the_whole(self):
        whole = self.help()
        for topic in ("type_edit", "trace", "runtime", "actions"):
            with self.subTest(topic=topic):
                part = self.help(topic)
                self.assertLess(len(part), len(whole) * 0.7)
                json.loads(part)

    def test_a_topic_answers_to_each_name_of_its_section(self):
        def helped(topic):
            return json.loads(self.help(topic))["help"]
        self.assertEqual(helped("decompile"), helped("xrefs"))
        self.assertIn("exe", helped("spawn"), "a runtime action needs no component=runtime")
        self.assertIn("runtime_actions", helped("runtime"))

    def test_the_trace_topic_covers_the_tool_and_the_query_action(self):
        helped = json.loads(self.help("trace"))["help"]
        self.assertIn("event_id", helped["trace tool"]["explain"])
        self.assertIn("seed", helped["ghidra_query action=trace"])

    def test_every_action_of_the_trace_tool_is_documented(self):
        listed = tool_table()["trace"]["inputSchema"]["properties"]["action"]["enum"]
        text = json.dumps(json.loads(self.help("trace"))["help"]["trace tool"])
        for action in listed:
            self.assertIn(action, text)

    def test_an_unknown_topic_lists_the_topics(self):
        result = self.host.call("backend", {"action": "help", "options": {"topic": "nope"}})
        self.assertTrue(result.get("isError"))
        for topic in ("actions", "trace", "type_edit"):
            self.assertIn(topic, result["content"][0]["text"])


@needs_binary
@unittest.skipUnless(FLOW.is_file(), "flow_fixture.exe is not in this checkout")
class CommandLine(unittest.TestCase):
    """The flags the skills use reach the tools: the command line gives the rows the MCP call gives."""

    def run_cli(self, *argv) -> tuple[int, str]:
        done = subprocess.run([BINARY, *argv], capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        return done.returncode, done.stdout.decode("utf-8")

    def test_paging_flags(self):
        exe = str(FLOW)
        code, text = self.run_cli("imports", "--exe", exe, "--limit", "1", "--cursor", "1", "--pattern", "KERNEL32")
        self.assertEqual(code, 0)
        with Host() as host:
            mcp = host.call("imports", {"exe": exe, "limit": 1, "cursor": 1, "pattern": "KERNEL32"})["content"][0]["text"]
        self.assertEqual(body(text), body(mcp))
        code, text = self.run_cli("fingerprint", "--exe", exe, "--detail", "functions", "--limit", "1", "--cursor", "1")
        self.assertEqual(body(text), ["rva:0x10f0-0x1271 size 0x181"])
        code, text = self.run_cli("strings", "--exe", exe, "^[a-z]+$", "--min-length", "8", "--limit", "1", "--cursor", "1")
        self.assertEqual(code, 0)
        self.assertEqual(len(body(text)), 1)
        code, text = self.run_cli("xrefs", "--exe", exe, "rva:0x10008", "--limit", "1", "--cursor", "1")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
