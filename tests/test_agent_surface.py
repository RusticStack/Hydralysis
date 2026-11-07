"""What an agent sees: listings say whether more exists and where it continues, refusals name the next call, descriptions say
when to use a tool. These run in both modes (HYDRALYSIS_IMPL=python and rust); tests/test_rust_parity.py compares the two
implementations line by line on real PEs, and tests/test_mcp_native.py compares the native host to them.
"""

import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fakewire
from hydralysis import api, pe

REPOSITORY = Path(__file__).resolve().parents[1]
FLOW = REPOSITORY / "rust" / "crates" / "hy-static" / "tests" / "fixtures" / "flow_fixture.exe"
KERNEL32 = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32" / "kernel32.dll"
MORE = re.compile(r"^\[limit reached; results may be incomplete\] truncated=true next_cursor=(\d+)$", re.M)


def body(text: str) -> list[str]:
    """The rows of a PE listing: no `# header`, count line or continuation line."""
    return [line for line in text.splitlines() if line.startswith("rva:")]


def walk(tool: str, arguments: dict, limit: int) -> tuple[list[str], int]:
    """Follow next_cursor to the end; the rows and how many calls it took."""
    rows, cursor, calls = [], 0, 0
    while True:
        text = api.call(tool, {**arguments, "limit": limit, **({"cursor": cursor} if cursor else {})})
        calls += 1
        rows += body(text)
        found = MORE.search(text)
        if not found:
            return rows, calls
        cursor = int(found.group(1))


@unittest.skipUnless(FLOW.is_file(), "flow_fixture.exe is not in this checkout")
class Listings(unittest.TestCase):
    exe = str(FLOW)

    def test_following_next_cursor_gives_the_whole_listing_once(self):
        for tool, arguments in (("imports", {}), ("sigscan", {"pattern": "48 89 5C 24 ??"}),
                                ("strings", {"pattern": "^[a-z]{5,}$"}), ("callers", {"address": "rva:0x1000"}),
                                ("xrefs", {"address": "rva:0x10008"})):
            with self.subTest(tool=tool):
                call = {"exe": self.exe, **arguments}
                whole = body(api.call(tool, {**call, "limit": 200}))
                self.assertLess(len(whole), 200, "the fixture must fit one page for this comparison")
                self.assertTrue(whole, "the listing is empty on this fixture")
                pages, calls = walk(tool, call, 3)
                self.assertEqual(pages, whole)
                self.assertEqual(calls, (len(whole) + 2) // 3)

    def test_a_page_that_holds_everything_is_not_marked_truncated(self):
        whole = body(api.call("imports", {"exe": self.exe, "limit": 200}))
        exact = api.call("imports", {"exe": self.exe, "limit": len(whole)})
        self.assertNotIn("truncated", exact)
        self.assertEqual(body(exact), whole)
        short = api.call("imports", {"exe": self.exe, "limit": len(whole) - 1})
        self.assertEqual(MORE.search(short).group(1), str(len(whole) - 1))

    def test_a_cursor_past_the_end_says_so(self):
        for tool, arguments in (("imports", {}), ("sigscan", {"pattern": "48 89 5C 24 ??"})):
            text = api.call(tool, {"exe": self.exe, **arguments, "cursor": 100000})
            self.assertFalse(body(text))
            self.assertNotIn("truncated", text)

    def test_the_header_is_two_lines(self):
        lines = api.call("imports", {"exe": self.exe, "limit": 1}).splitlines()
        self.assertTrue(lines[0].startswith("# exe flow_fixture.exe"))
        self.assertTrue(lines[1].startswith("# bits 64"))
        self.assertFalse(lines[2].startswith("#"))

    def test_imports_with_a_filter_says_nothing_matched(self):
        self.assertIn("(no imports match NoSuchImport)", api.call("imports", {"exe": self.exe, "pattern": "NoSuchImport"}))

    def test_xrefs_finds_the_calls_through_an_import_slot(self):
        slot = next(line.split()[0] for line in api.call("imports", {"exe": self.exe, "pattern": "Sleep"}).splitlines()
                    if line.startswith("rva:"))
        rows = body(api.call("xrefs", {"exe": self.exe, "address": slot}))
        self.assertTrue(rows, "an import slot's callers go through rip-relative FF 15")
        start = int(rows[0].split()[0].split(":")[1], 16)
        decoded = api.call("disasm", {"exe": self.exe, "address": "rva:%#x" % start, "count": 1})
        self.assertRegex(decoded, r"(call|jmp|mov|lea).*rip")

    def test_strings_lists_data_sections_before_code(self):
        rows = body(api.call("strings", {"exe": self.exe, "pattern": ".", "limit": 40}))
        self.assertEqual(len(rows), 40)
        text_section = range(0x1000, 0x10000)
        self.assertNotIn(int(rows[0].split()[0].split(":")[1], 16), text_section)

    def test_strings_min_length_is_the_floor(self):
        call = {"exe": self.exe, "pattern": "^[a-z]+$", "limit": 200}
        def lengths(text):
            return [len(line.split(" ", 2)[2]) for line in body(text)]
        self.assertGreaterEqual(min(lengths(api.call("strings", {**call, "min_length": 8}))), 8)
        self.assertEqual(min(lengths(api.call("strings", call))), 4)
        self.assertLessEqual(min(lengths(api.call("strings", {**call, "min_length": 2}))), 3)
        with self.assertRaisesRegex(ValueError, "min_length must be 1..4096"):
            api.call("strings", {**call, "min_length": 0})

    def test_functions_enumerates_pdata_without_an_engine(self):
        text = api.call("fingerprint", {"exe": self.exe, "detail": "functions", "limit": 2})
        self.assertIn("341 pdata function(s); leaf functions have no row; limit 2", text)
        self.assertEqual(body(text), ["rva:0x1030-0x1075 size 0x45", "rva:0x10f0-0x1271 size 0x181"])
        self.assertEqual(MORE.search(text).group(1), "2")
        self.assertEqual(body(api.call("fingerprint", {"exe": self.exe, "detail": "functions", "limit": 1, "cursor": 2})),
                         ["rva:0x1280-0x1336 size 0xb6"])

    def test_callees_of_a_leaf_stop_at_its_padding(self):
        text = api.call("callees", {"exe": self.exe, "address": "rva:0x1000"})
        self.assertIn("stops at int3 padding", text)
        self.assertIn("0 decoded direct call(s)", text)

    def test_disasm_says_where_to_continue(self):
        text = api.call("disasm", {"exe": self.exe, "address": "rva:0x1000", "count": 2})
        self.assertRegex(text.splitlines()[-1], r"^\[count reached; continue at rva:0x[0-9a-f]+\]$")
        follow = re.search(r"continue at (rva:0x[0-9a-f]+)", text).group(1)
        self.assertTrue(api.call("disasm", {"exe": self.exe, "address": follow, "count": 1}))

    def test_a_start_that_does_not_decode_says_where_to_start(self):
        # 0x06 is no instruction in 64-bit code; sigscan finds one inside an instruction.
        reply = api.call("sigscan", {"exe": self.exe, "pattern": "06"})
        rva = next(line for line in reply.splitlines() if line.startswith("rva:"))
        text = api.call("disasm", {"exe": self.exe, "address": rva, "count": 1})
        self.assertIn("(no instructions at %#x)\nnext: " % int(rva[4:], 16), text)

    def test_function_outside_pdata_says_what_reads_it(self):
        self.assertIn("disasm reads it", api.call("function", {"exe": self.exe, "address": "rva:0x1000"}))

    def test_inspect_repeats_no_header(self):
        text = api.call("inspect", {"exe": self.exe, "address": "rva:0x1030"})
        self.assertEqual(text.count("# exe "), 1)
        self.assertNotIn("next: ", text)

    def test_empty_results_say_why_and_what_next(self):
        self.assertIn("next: ", api.call("strings", {"exe": self.exe, "pattern": "NoSuchTextAnywhere"}))
        self.assertIn("next: ", api.call("xrefs", {"exe": self.exe, "address": "rva:0x1000"}))

    def test_the_refused_regex_names_the_pattern_problem(self):
        with self.assertRaisesRegex(ValueError, "pattern is not a valid regular expression"):
            api.call("strings", {"exe": self.exe, "pattern": "["})
        with self.assertRaisesRegex(ValueError, "pattern is not a valid regular expression"):
            api.call("imports", {"exe": self.exe, "pattern": "("})

    def test_not_a_pe_is_a_plain_refusal(self):
        source = str(Path(__file__).resolve())
        with self.assertRaisesRegex(ValueError, "is not a PE file"):
            api.call("fingerprint", {"exe": source})


@unittest.skipUnless(KERNEL32.is_file(), "no system image with exports")
class Exports(unittest.TestCase):
    exe = str(KERNEL32)

    @classmethod
    def setUpClass(cls):
        """Its own configuration with an engine in it (the suite's fake install): a name that is not an export is looked up in the
        address maps of the data root, which needs a configured engine, whatever the machine's own configuration holds."""
        cls.temp = Path(tempfile.mkdtemp(prefix="hydralysis-exports-", dir=os.environ.get("HYDRALYSIS_TEST_DIR")))
        settings = {"root": str(cls.temp / "root"), "hydra_dir": str(fakewire.fake_install(cls.temp / "install")),
                    **fakewire.fake_runtime(cls.temp / "runtime")}
        (cls.temp / "config.json").write_text(json.dumps(settings), encoding="utf-8")
        cls.environment = {"HYDRALYSIS_CONFIG": str(cls.temp / "config.json"), "HYDRALYSIS_ROOT": settings["root"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        isolated = patch.dict(os.environ, self.environment)
        isolated.start()
        self.addCleanup(isolated.stop)

    def test_exports_page_past_any_cap_and_filter(self):
        first = api.call("fingerprint", {"exe": self.exe, "detail": "exports", "limit": 2})
        second = api.call("fingerprint", {"exe": self.exe, "detail": "exports", "limit": 2, "cursor": 2})
        self.assertEqual(MORE.search(first).group(1), "2")
        self.assertEqual(MORE.search(second).group(1), "4")
        self.assertFalse(set(body(first)) & set(body(second)))
        filtered = api.call("fingerprint", {"exe": self.exe, "detail": "exports", "pattern": "^CreateFileW$"})
        self.assertEqual(len(body(filtered)), 1)
        self.assertIn("(no exports match zzzqq)", api.call("fingerprint", {"exe": self.exe, "detail": "exports", "pattern": "zzzqq"}))

    def test_name_resolves_an_export_of_the_file(self):
        row = body(api.call("fingerprint", {"exe": self.exe, "detail": "exports", "pattern": "^CreateFileW$"}))[0]
        rva = row.split()[0]
        by_name = api.call("bytes", {"exe": self.exe, "address": "name:CreateFileW", "size": 8})
        self.assertEqual(by_name.splitlines()[-1], api.call("bytes", {"exe": self.exe, "address": rva, "size": 8}).splitlines()[-1])
        self.assertIn('"source": "PE export table"', by_name, "the reply says where the address came from")

    def test_an_unknown_name_is_refused_with_where_names_are(self):
        with self.assertRaises(ValueError) as caught:
            api.call("bytes", {"exe": self.exe, "address": "name:NoSuchExport"})
        hint = api.refusal_next("bytes", str(caught.exception), {"exe": self.exe})
        self.assertIn("detail=exports", hint)
        self.assertIn(self.exe, hint)


class Refusals(unittest.TestCase):
    def expect(self, tool, arguments, needle):
        with self.assertRaises(Exception) as caught:
            api.call(tool, arguments)
        text = api.refusal_text(tool, arguments, caught.exception)
        self.assertIn("\nnext: ", text, text)
        self.assertIn(needle, text.split("\nnext: ", 1)[1])
        self.assertTrue(text.startswith(type(caught.exception).__name__ + ": "), text)

    def test_every_common_mistake_names_the_next_call(self):
        exe = str(FLOW)
        self.expect("fingerprint", {}, "fingerprint exe=")
        self.expect("fingerprint", {"exe": "D:/nope/absent.exe"}, "check the path")
        self.expect("fingerprint", {"exe": str(Path(__file__).resolve())}, "PE")
        self.expect("job", {"id": "bad id"}, "job with no arguments")
        self.expect("prepare", {"action": "nonsense"}, "prepare action=plan")
        self.expect("backend", {"action": "nonsense"}, "backend action=")
        if FLOW.is_file():
            self.expect("disasm", {"exe": exe, "address": "main"}, "name:<export>")
            self.expect("disasm", {"exe": exe}, "rva:0x1000")
            self.expect("disasm", {"exe": exe, "address": "rva:0x900000"}, "fingerprint")
            self.expect("sigscan", {"exe": exe, "pattern": "zz"}, 'pattern="48 8B ?? 24 10"')
            self.expect("strings", {"exe": exe, "pattern": "[", "limit": 3}, "Python")
            self.expect("prologue", {"exe": exe, "address": "rva:0x1000"}, "function exe=")
            self.expect("prologue", {"exe": exe, "address": "rva:0x1000", "expect": "90 90"}, "do not hook")

    def test_a_hint_quotes_the_callers_arguments_and_never_a_placeholder_it_has(self):
        hint = api.refusal_next("sigscan", "prologue requires whole hexadecimal bytes", {"exe": "C:/a.exe"})
        self.assertIn("C:/a.exe", hint)
        self.assertNotIn("{exe}", hint)
        self.assertNotIn("{", api.refusal_next("disasm", "invalid literal for int() with base 0: 'x'", None).replace("{}", ""))

    def test_a_structured_refusal_keeps_its_own_next(self):
        self.assertEqual(api.refusal_next("ghidra_query", json.dumps({"code": "stale_view", "next": {}}), {}), "")

    def test_an_unknown_message_has_no_next_line(self):
        self.assertEqual(api.refusal_text("job", {}, ValueError("something new")), "ValueError: something new")

    def test_hints_are_well_formed(self):
        for scope, needle, hint in api.ERROR_HINTS:
            with self.subTest(needle=needle):
                self.assertTrue(needle and hint)
                self.assertTrue(scope == "*" or scope in api.TOOL_NAMES or scope in api.CLI_ONLY, scope)
                self.assertLessEqual(set(re.findall(r"\{(\w+)\}", hint)), set(api._HINT_FIELDS), hint)

    def test_the_server_sends_the_next_line(self):
        from hydralysis.mcp import Server
        reply = Server().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "fingerprint", "arguments": {}}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["content"][0]["text"],
                         "ValueError: exe is required\nnext: fingerprint exe=<absolute path of a PE>")

    def test_in_process_callers_keep_the_exception_text(self):
        with self.assertRaises(ValueError) as caught:
            api.call("fingerprint", {})
        self.assertEqual(str(caught.exception), "exe is required")


class Descriptions(unittest.TestCase):
    PROMOTION = re.compile(r"\b(best|always use|prefer this|powerful|must use|never use another|superior)\b", re.I)

    def test_each_description_says_when_to_use_and_promotes_nothing(self):
        table = api.tool_table()
        self.assertEqual(len(table), 21)
        for tool in table:
            with self.subTest(tool=tool["name"]):
                self.assertTrue(tool["description"].startswith(("Use ", "Use to ", "Use for ")), tool["description"][:40])
                self.assertIsNone(self.PROMOTION.search(tool["description"]))

    def test_the_catalog_file_is_this_table(self):
        text = (REPOSITORY / "native" / "hydralysis-mcp" / "catalog.json").read_text(encoding="utf-8")
        catalog = json.loads(text)
        self.assertEqual(catalog["tools"], api.tool_table())
        self.assertEqual(catalog["error_hints"], [list(row) for row in api.ERROR_HINTS])


class Help(unittest.TestCase):
    def test_a_topic_returns_one_section_at_a_fraction_of_the_whole(self):
        whole = api.call("backend", {"action": "help"})
        for topic in ("type_edit", "trace", "runtime", "actions"):
            with self.subTest(topic=topic):
                part = api.call("backend", {"action": "help", "options": {"topic": topic}})
                self.assertLess(len(part), len(whole) * 0.7)
                json.loads(part)

    def test_a_topic_answers_to_each_name_of_its_section(self):
        def helped(topic):
            return json.loads(api.call("backend", {"action": "help", "options": {"topic": topic}}))["help"]
        self.assertEqual(helped("decompile"), helped("xrefs"))
        self.assertIn("exe", helped("spawn"), "a runtime action needs no component=runtime")
        self.assertIn("runtime_actions", helped("runtime"))

    def test_the_trace_topic_covers_the_tool_and_the_query_action(self):
        helped = json.loads(api.call("backend", {"action": "help", "options": {"topic": "trace"}}))["help"]
        self.assertIn("event_id", helped["trace tool"]["explain"])
        self.assertIn("seed", helped["ghidra_query action=trace"])

    def test_every_action_of_the_trace_tool_is_documented(self):
        from hydralysis import trace, workflow_help
        text = json.dumps(workflow_help.TRACE_TOOL)
        for action in trace.ACTIONS:
            self.assertIn(action, text)

    def test_an_unknown_topic_lists_the_topics(self):
        with self.assertRaises(ValueError) as caught:
            api.call("backend", {"action": "help", "options": {"topic": "nope"}})
        for topic in ("actions", "trace", "type_edit"):
            self.assertIn(topic, str(caught.exception))


class PrepareNext(unittest.TestCase):
    def test_a_running_job_points_at_its_poll_and_a_done_one_at_the_query(self):
        running = api._with_next({"kind": "prepare", "job_id": "prepare-1", "state": "running"})
        self.assertEqual(running["next"], {"tool": "job", "arguments": {"id": "prepare-1"}})
        done = api._with_next({"kind": "prepare", "job_id": "prepare-1", "state": "done", "target": "t"})
        self.assertEqual(done["next"], {"tool": "ghidra_query", "arguments": {"target": "t", "action": "functions"}})
        reused = api._with_next({"kind": "prepare", "state": "configured", "reused": True, "target": "t"})
        self.assertEqual(reused["next"]["tool"], "ghidra_query")
        failed = {"kind": "prepare", "job_id": "prepare-1", "state": "failed"}
        self.assertEqual(api._with_next(failed), failed)
        other = {"kind": "export", "job_id": "e", "state": "running"}
        self.assertEqual(api._with_next(other), other)


class TraceStop(unittest.TestCase):
    """A capture started through the tool reaches the store when it stops; the engine run is in the skill's worked example."""

    class Client:
        def __init__(self, fail=False):
            self.batches, self.fail = [], fail

        def append(self, session, events, cap=None):
            if self.fail:
                raise RuntimeError("engine gone")
            self.batches.append((session, len(events), cap))
            return {"accepted": len(events)}

    def test_the_segment_goes_into_the_store_in_batches(self):
        from hydralysis import trace, trace_capture
        lines = [json.dumps({"seq": index}) for index in range(trace.BATCH_EVENTS + 1)]
        with patch.object(trace_capture, "export_jsonl", return_value=(lines, 2)) as export:
            client = self.Client()
            reply = trace._ingest_segment(client, "s", "cap", "C:/x.seg", "id")
        export.assert_called_once_with(Path("C:/x.seg"), "id", for_import=True)
        self.assertEqual(reply, {"events": trace.BATCH_EVENTS + 1, "accepted": trace.BATCH_EVENTS + 1, "payload_refs_omitted": 2})
        self.assertEqual(client.batches, [("s", trace.BATCH_EVENTS, "cap"), ("s", 1, "cap")])

    def test_a_failed_ingest_says_where_the_segment_is(self):
        from hydralysis import trace, trace_capture
        with patch.object(trace_capture, "export_jsonl", return_value=(["{}"], 0)):
            reply = trace._ingest_segment(self.Client(fail=True), "s", "cap", "C:/x.seg", "id")
        self.assertEqual(reply["segment"], "C:/x.seg")
        self.assertIn("engine gone", reply["error"])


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


class Skills(unittest.TestCase):
    """Every call a skill shows is a real call; the file tools' examples reproduce their pasted reply on the checked-in fixture.
    (The engine, runtime and trace examples were run on the same fixtures when written: they need an engine to re-run.)"""

    FILE_TOOLS = ("fingerprint", "imports", "strings", "inspect", "function", "xrefs", "sigscan", "prologue", "disasm", "bytes")
    SKILLS = sorted((REPOSITORY / "skills").glob("*/SKILL.md"))

    def test_calls_use_real_tools_and_real_arguments(self):
        tables = {tool["name"]: tool["inputSchema"]["properties"] for tool in api.tool_table()}
        seen = 0
        for path in self.SKILLS:
            for tool, arguments, _ in skill_calls(path.read_text(encoding="utf-8")):
                seen += 1
                with self.subTest(skill=path.parent.name, tool=tool, arguments=arguments):
                    self.assertIn(tool, tables)
                    self.assertLessEqual(set(arguments), set(tables[tool]))
                    action = arguments.get("action")
                    allowed = tables[tool].get("action", {}).get("enum")
                    if action and allowed:
                        self.assertIn(action, allowed)
        self.assertGreater(seen, 25)

    def test_every_skill_says_when_to_trigger_and_how_to_call(self):
        for path in self.SKILLS:
            with self.subTest(skill=path.parent.name):
                text = path.read_text(encoding="utf-8")
                description = re.search(r"^description: (.*)$", text, re.M).group(1)
                self.assertIn("Use ", description)
                self.assertIn("hydralysis call <tool> --args", text)
                self.assertTrue(skill_calls(text), "a worked example")

    @unittest.skipUnless(FLOW.is_file(), "flow_fixture.exe is not in this checkout")
    def test_the_file_tool_examples_reproduce_their_pasted_replies(self):
        checked = 0
        for path in self.SKILLS:
            for tool, arguments, pasted in skill_calls(path.read_text(encoding="utf-8")):
                if tool not in self.FILE_TOOLS:
                    continue
                checked += 1
                with self.subTest(skill=path.parent.name, tool=tool, arguments=arguments):
                    self.assertEqual(arguments.pop("exe"), "D:/re/flow_fixture.exe")
                    call = {"exe": str(FLOW), **arguments}
                    try:
                        text = api.call(tool, call)
                    except Exception as exc:  # noqa: BLE001 - a refusal is pasted too
                        text = api.refusal_text(tool, call, exc)
                    actual = text.replace(str(FLOW), "D:/re/flow_fixture.exe").splitlines()
                    self.assertEqual(matches_pasted(actual, pasted), "")
        self.assertGreaterEqual(checked, 10)

    def test_the_shell_form_the_skills_name_works(self):
        import contextlib, io
        from hydralysis import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["call", "fingerprint", "--args", json.dumps({"exe": str(FLOW), "detail": "sections"})])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])


class CommandLine(unittest.TestCase):
    """The flags the skills use reach the tools."""

    def run_cli(self, *argv):
        import contextlib, io
        from hydralysis import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    @unittest.skipUnless(FLOW.is_file(), "flow_fixture.exe is not in this checkout")
    def test_paging_flags(self):
        exe = str(FLOW)
        code, text = self.run_cli("imports", "--exe", exe, "--limit", "1", "--cursor", "1", "--pattern", "KERNEL32")
        self.assertEqual(code, 0)
        self.assertEqual(body(text), body(api.call("imports", {"exe": exe, "limit": 1, "cursor": 1, "pattern": "KERNEL32"})))
        code, text = self.run_cli("fingerprint", "--exe", exe, "--detail", "functions", "--limit", "1", "--cursor", "1")
        self.assertEqual(body(text), ["rva:0x10f0-0x1271 size 0x181"])
        code, text = self.run_cli("strings", "--exe", exe, "^[a-z]+$", "--min-length", "8", "--limit", "1", "--cursor", "1")
        self.assertEqual(code, 0)
        self.assertEqual(len(body(text)), 1)
        code, text = self.run_cli("xrefs", "--exe", exe, "rva:0x10008", "--limit", "1", "--cursor", "1")
        self.assertEqual(code, 0)


class NativeMethods(unittest.TestCase):
    """A method the Rust image answers exists on both sides with the same signature."""

    def test_new_methods_are_routed(self):
        self.assertIn("functions_text", pe._NATIVE_METHODS)


if __name__ == "__main__":
    unittest.main()
