"""The `runtime` tool of a 32-bit session: the executable, with no Python and no Frida, on a WOW64 fixture.

Frida is not installed in this environment, so Python on Frida cannot be the reference, and no comparison with it happened. The reference
is the host's own x64 session on the same fixture source: every scenario of `test_runtime_native.py` runs on `hy-fixture.exe` and on
`hy-fixture32.exe`, and every reply must be the same except for what the table `X86_DIFFERS` names, each with the value it must have.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import test_runtime_native as native_tests
from test_mcp_differential import INITIALIZE
from test_runtime_native import (BINARY, HY_FIXTURE, PACKAGED_DLL, PYTHON_NAMES, SCENARIOS, Pipe, READY, Root, Script,
                                 descendants, native, paths_apart, processes_of_this_test, snapshot_processes)

HY_FIXTURE32 = HY_FIXTURE.with_name("hy-fixture32.exe")
PACKAGED_DLL32 = PACKAGED_DLL.with_name("hy_agent_dll32.dll")
HERE = READY and HY_FIXTURE32.is_file() and PACKAGED_DLL32.is_file()
WHY = "needs target/release/hydralysis.exe, hy-fixture32.exe and both agent libraries: cargo xtask dev --fixtures"

# Two different builds of one source: code bytes, sizes and hashes differ by nature, so these are compared by the reply having them, not by value.
BUILD_KEYS = {"bytes", "before", "after", "verified_bytes", "expect", "found", "expected", "rva", "size", "sha256", "exe_sha256", "file_sha256",
              "stable_sha256", "hex", "value", "file_bytes", "live_bytes",
              # a snapshot's rows include one per module, and a WOW64 process has others than an x64 one
              "rows_compared"}


def without_build(value):
    if isinstance(value, dict):
        return {key: "<BUILD>" if key in BUILD_KEYS else without_build(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [without_build(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"\b[0-9a-f]{64}\b", "<SHA256>", value)
        value = re.sub(r"<ADDRESS>|\b0x[0-9a-f]+\b", "<NUMBER>", value)
        return re.sub(r"(?<![\w<])[0-9A-F]{2}(?![\w>])", "<HEX>", value)
    return value


def file_bytes_at(path: Path, rva: int, count: int) -> bytes:
    """COUNT bytes of the PE file PATH at RVA, read through its section table."""
    data = path.read_bytes()
    header = int.from_bytes(data[0x3C:0x40], "little")
    sections = int.from_bytes(data[header + 6:header + 8], "little")
    table = header + 24 + int.from_bytes(data[header + 20:header + 22], "little")
    for index in range(sections):
        at = table + 40 * index
        size, address, raw_size, raw = (int.from_bytes(data[at + offset:at + offset + 4], "little") for offset in (8, 12, 16, 20))
        if address <= rva < address + max(size, raw_size):
            start = raw + rva - address
            return data[start:start + count]
    raise ValueError("RVA %#x is in no section of %s" % (rva, path))


class X86Root(Root):
    FIXTURE = HY_FIXTURE32
    STAMP_ARCH = "x86"


def named_ia32(x64, x86) -> bool:
    return x86["arch"] == "ia32" and x86["pointer_size"] == 4 and without_build({**x64, "arch": 0, "pointer_size": 0}) == without_build({**x86, "arch": 0, "pointer_size": 0})


def target_named_ia32(x64, x86) -> bool:
    return (x86["target"]["arch"], x86["target"]["pointer_size"]) == ("ia32", 4) and (
        without_build({**x64, "target": 0}) == without_build({**x86, "target": 0}))


# label: why a 32-bit reply differs from the x64 reply, and what is asserted about it. A label not named here must be equal.
X86_DIFFERS = {
    # The arch names a reply has always carried: Frida's `Process.arch` and `Process.pointerSize`.
    "spawn": named_ia32,
    "spawn pause": named_ia32,
    "spawn to give up on": named_ia32,
    "spawn for writes": named_ia32,
    "spawn unmarked": named_ia32,
    "spawn for a watch": named_ia32,
    "hits in the log": lambda x64, x86: without_build(x64) == json.loads(json.dumps(without_build(x86)).replace('"ia32"', '"x64"')),
    "snapshot": target_named_ia32,
    "snapshot again": target_named_ia32,
    # A convention for 32-bit functions is refused on x64 and installs here (the scenario unloads it again).
    "observe x86 convention": lambda x64, x86: "for 32-bit x86" in str(x64) and x86.get("verified") is True,
    # The stamp of this architecture is called x86 (`watch-stamps/x86.json`), and the x64 one x64.
    "arm without a stamp": lambda x64, x86: "stamp for x64" in str(x64) and "stamp for x86" in str(x86),
    "watch without a stamp": lambda x64, x86: "(x64," in str(x64) and "(x86," in str(x86),
}


@unittest.skipUnless(HERE, WHY)
class WorkersEnd(native_tests.WorkersEnd):
    """The same on a 32-bit target."""

    ROOT = X86Root


class Base(unittest.TestCase):
    maxDiff = 4000

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.mkdtemp(prefix="hydralysis-x86-", dir=os.environ.get("HYDRALYSIS_TEST_DIR"))
        cls.root = Path(cls.temp) / "w"
        cls.x86 = X86Root(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.x86.stop_workers()
        shutil.rmtree(cls.temp, ignore_errors=True)

    def env(self, **extra) -> dict:
        return {**self.x86.environment(), "HYDRALYSIS_WORKER_IDLE_S": "120", **extra}

    def session(self, workspace, env_extra=None, after_each=None):
        """A host with one script, closed at the end of the test."""
        workspace.rebuild()
        workspace.settings()
        server = native(self.env(**(env_extra or {})), workspace.root)
        script = Script(server, workspace, after_each(server) if after_each else None)
        self.addCleanup(workspace.stop_workers)
        self.addCleanup(server.close)
        self.addCleanup(script.finish)
        self.assertIsNotNone(server.ask(INITIALIZE))
        return script


@unittest.skipUnless(HERE, WHY)
class Differential(Base):
    def run_on(self, workspace, scenario):
        workspace.rebuild()
        workspace.settings()
        server = native(self.env(), workspace.root)
        script = Script(server, workspace)
        try:
            self.assertIsNotNone(server.ask(INITIALIZE))
            scenario(script)
        finally:
            try:
                script.finish()
                server.close()
            finally:
                workspace.stop_workers()
        return script.rows

    def against_x64(self, name: str) -> None:
        scenario = SCENARIOS[name]
        x64 = self.run_on(Root(self.root), scenario)
        x86 = self.run_on(self.x86, scenario)
        self.assertEqual([row[0] for row in x64], [row[0] for row in x86])
        out = []
        for left, right in zip(x64, x86):
            label = left[0]
            if label in X86_DIFFERS:
                ok = False
                try:
                    ok = X86_DIFFERS[label](left[2], right[2])
                except (KeyError, TypeError, AttributeError) as exc:
                    out.append("%s: the table's check failed: %s\nx86: %s" % (label, exc, json.dumps(right[2])[:800]))
                    continue
                if not ok:
                    out.append("%s: not what the table says\nx64: %s\nx86: %s" % (label, json.dumps(left[2])[:800], json.dumps(right[2])[:800]))
                continue
            a, b = without_build(left[1:]), without_build(right[1:])
            if a != b:
                out.append("%s\n%s" % (label, "\n".join(paths_apart(a, b)).replace("python ", "x64 ").replace("native ", "x86 ")))
        report = os.environ.get("HYDRALYSIS_DIFF_REPORT")
        if report:
            Path(report + "." + name).write_text("\n\n".join(out), encoding="utf-8")
        self.assertEqual("", "\n\n".join(out)[:9000], "%d of %d differ" % (len(out), len(x64)))

    def test_refusals_with_no_session(self):
        self.against_x64("refusals")

    def test_probes_captures_and_snapshots(self):
        self.against_x64("probes")

    def test_breakpoints(self):
        self.against_x64("breakpoints")

    def test_memory_writes(self):
        self.against_x64("writes")

    def test_authorized_targets(self):
        self.against_x64("authorized")

    def test_watches(self):
        self.against_x64("watches")


@unittest.skipUnless(HERE, WHY)
class NoPythonNoFrida(Base):
    def test_a_whole_x86_session_starts_no_python_and_no_frida(self):
        """Frida is nowhere under the root, and no process under the executable may ever be Python or Frida."""
        seen: list[str] = []

        def watcher(server):
            def after(action):
                names = {name.lower() for name in descendants(server.process.pid)}
                seen.extend(names)
                self.assertFalse(PYTHON_NAMES & names, "%s started Python" % action)
                self.assertFalse([name for name in names if "frida" in name], "%s started Frida" % action)
            return after

        for name, scenario in SCENARIOS.items():
            with self.subTest(name):
                self.x86.rebuild()
                self.x86.settings()
                server = native(self.env(), self.root)
                script = Script(server, self.x86, watcher(server))
                try:
                    self.assertIsNotNone(server.ask(INITIALIZE))
                    scenario(script)
                finally:
                    script.finish()
                    server.close()
                needed = [label for label, _, value in script.rows if "python worker" in json.dumps(value).lower()]
                self.assertEqual([], needed, "these calls needed Python")
                self.assertFalse((self.root / "data" / "runtime-backend").exists(), "no backend was installed or asked for")
        self.assertIn("fixture.exe", {name.lower() for name in seen})

    def test_the_target_holds_the_32_bit_agent_and_nothing_of_frida(self):
        script = self.session(self.x86, {})
        session = script.spawn("spawn", self.x86.marked, self.x86.digest, "pause")
        _, listed = script.quiet("modules", {"session": session, "limit": 200})
        names = [row["name"].lower() for row in listed["modules"]]
        self.assertIn("hy_agent_dll32.dll", names)
        self.assertNotIn("hy_agent_dll.dll", names)
        self.assertFalse([name for name in names if "frida" in name], names)
        self.assertTrue(all(int(row["base"], 16) < 1 << 32 for row in listed["modules"]), "what a 32-bit program can reach")


@unittest.skipUnless(HERE, WHY)
class ThirtyTwoBitReplies(Base):
    """What only a 32-bit reply has: registers, conventions, pointer width."""

    def rvas(self) -> dict:
        import subprocess
        out = subprocess.run([str(self.x86.marked), "info"], capture_output=True, text=True, timeout=60).stdout
        fields = dict(word.split("=", 1) for word in out.split())
        return {key: int(value, 16) for key, value in fields.items() if key != "BYTES" and not key.endswith("BYTES")}

    def expect_of(self, rva: int) -> str:
        return " ".join("%02X" % byte for byte in file_bytes_at(HY_FIXTURE32, rva, 8))

    def hook(self, script, session, name, **options):
        rva = self.rvas()[name]
        site = {"session": session, "module": self.x86.marked.name, "rva": hex(rva), "sha256": self.x86.digest, "expect": self.expect_of(rva), "limit": 3}
        refused, value = script.quiet("observe", {**site, **options})
        self.assertFalse(refused, value)
        return value["hook_id"]

    def events(self, script, session, hook, count):
        def enough():
            _, status = script.quiet("status", {"session": session, "limit": 200})
            payloads = [row.get("message", {}).get("payload", {}) for row in status.get("events") or []]
            rows = [row for row in payloads if row.get("hook_id") == hook]
            return rows if len([row for row in rows if row.get("event") == "enter"]) >= count else None
        return script.until("%d events of %s" % (count, hook), enough)

    def test_every_convention_through_the_tool(self):
        script = self.session(self.x86)
        session = script.spawn("spawn", self.x86.marked, self.x86.digest, "conv", 3)
        wanted = {"CDECL": ("native", 3), "STDCALL": ("native", 3), "THISCALL": ("thiscall", 3), "FASTCALL": ("fastcall", 4)}
        hooks = {name: self.hook(script, session, name, convention=convention) for name, (convention, _) in wanted.items()}
        script.quiet("resume", {"session": session})
        for name, (_, count) in wanted.items():
            rows = self.events(script, session, hooks[name], 3)
            enters = [row for row in rows if row["event"] == "enter"]
            for index, row in enumerate(enters):
                expected = [index, index ^ 0x1111, index ^ 0x2222, index ^ 0x3333][:count]
                self.assertEqual([int(text, 16) for text in row["arguments"][:count]], expected, name)
            self.assertTrue([row for row in rows if row["event"] == "return"], "%s returned through the stub" % name)

    def test_the_context_and_register_captures_are_the_32_bit_ones(self):
        script = self.session(self.x86)
        session = script.spawn("spawn", self.x86.marked, self.x86.digest, "conv", 3)
        captures = [{"reg": "ecx", "as": "u32"}, {"reg": "esp", "as": "pointer"}, {"reg": "rcx", "as": "u32"}]
        refused, value = script.quiet("observe", {"session": session, "module": self.x86.marked.name, "rva": hex(self.rvas()["FASTCALL"]), "sha256": self.x86.digest,
                                                  "expect": self.expect_of(self.rvas()["FASTCALL"]), "limit": 3, "convention": "fastcall", "capture": captures})
        self.assertFalse(refused, value)
        script.quiet("resume", {"session": session})
        rows = self.events(script, session, value["hook_id"], 2)
        enter = [row for row in rows if row["event"] == "enter"][1]
        self.assertEqual(sorted(enter["context"]), sorted(["pc", "sp", "eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi", "edi"]))
        self.assertEqual(enter["context"]["ecx"], enter["arguments"][0], "fastcall's first argument is in ecx")
        self.assertEqual(enter["context"]["pc"], enter["context"]["eip"])
        self.assertEqual(enter["context"]["sp"], enter["context"]["esp"])
        self.assertLess(int(enter["context"]["esp"], 16), 1 << 32)
        shown = json.dumps(enter)
        self.assertIn("no register rcx on ia32", shown)

    def test_a_parked_thread_and_threads_show_32_bit_registers(self):
        script = self.session(self.x86)
        session = script.spawn("spawn", self.x86.marked, self.x86.digest, "pause")
        _, listed = script.quiet("threads", {"session": session, "limit": 10})
        context = listed["threads"][0]["context"]
        self.assertIn("eip", context)
        self.assertNotIn("rip", context)
        self.assertLess(int(context["esp"], 16), 1 << 32)


@unittest.skipUnless(HERE, WHY)
class Library(Base):
    """The 32-bit library has its own hash record, on the same check as the x64 one."""

    def setUp(self):
        self.x86.rebuild()
        self.x86.settings()
        self.library = self.root / "agent32.dll"
        shutil.copyfile(PACKAGED_DLL32, self.library)
        self.record = self.root / "agent32.dll.sha256"
        self.record.unlink(missing_ok=True)

    def spawn(self, make, **env):
        server = make({**self.x86.environment(), **env}, self.root)
        script = Script(server, self.x86)
        try:
            server.ask(INITIALIZE)
            refused, value = script.ask({"action": "spawn", "options": {"exe": str(self.x86.marked), "sha256": self.x86.digest,
                                                                       "argv": ["hits", "1", str(self.root / "never")]}})
            if not refused:
                script.pids.add(value["pid"])
                script.owned.append((value["session"], value["owner"]))
            return refused, value, processes_of_this_test(self.root)
        finally:
            script.finish()
            server.close()

    @staticmethod
    def no_target(rows) -> bool:
        return not any(row[2].lower() == "fixture.exe" for row in rows)

    def test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs(self):
        self.record.write_text("0" * 64 + "\n", encoding="ascii")
        refused, value, processes = self.spawn(native, HYDRALYSIS_AGENT_DLL32=str(self.library))
        self.assertTrue(refused, value)
        self.assertIn("does not match the hash recorded for it at build time (recorded %s," % ("0" * 64), value)
        self.assertIn("nothing was injected", value)
        self.assertTrue(self.no_target(processes), "a refused library left a target")

    def test_a_named_library_without_a_record_runs_and_one_that_matches_runs(self):
        refused, value, _ = self.spawn(native, HYDRALYSIS_AGENT_DLL32=str(self.library))
        self.assertFalse(refused, value)
        self.record.write_text(hashlib.sha256(self.library.read_bytes()).hexdigest() + "\n", encoding="ascii")
        refused, value, _ = self.spawn(native, HYDRALYSIS_AGENT_DLL32=str(self.library))
        self.assertFalse(refused, value)

    def test_a_packaged_library_needs_its_record_and_a_missing_one_is_named(self):
        package = self.root / "pkg"
        shutil.rmtree(package, ignore_errors=True)
        package.mkdir()
        host = package / "hydralysis.exe"
        shutil.copyfile(BINARY, host)
        shutil.copyfile(PACKAGED_DLL, package / "hy_agent_dll.dll")

        def make(env, cwd):
            return Pipe([str(host), "mcp"], env, cwd)

        refused, value, processes = self.spawn(make)
        self.assertTrue(refused, value)
        self.assertIn("the agent library hy_agent_dll32.dll is missing: this executable embeds none and none is beside it", value)
        self.assertIn("HYDRALYSIS_AGENT_DLL32", value)
        self.assertTrue(self.no_target(processes))
        shutil.copyfile(PACKAGED_DLL32, package / "hy_agent_dll32.dll")
        refused, value, processes = self.spawn(make)
        self.assertTrue(refused, value)
        self.assertIn("has no recorded hash (hy_agent_dll32.dll.sha256); nothing was injected", value)
        self.assertTrue(self.no_target(processes))
        (package / "hy_agent_dll32.dll.sha256").write_text(hashlib.sha256(PACKAGED_DLL32.read_bytes()).hexdigest() + "\n", encoding="ascii")
        refused, value, _ = self.spawn(make)
        self.assertFalse(refused, value)

    def test_the_package_ships_its_record(self):
        record = PACKAGED_DLL32.with_name(PACKAGED_DLL32.name + ".sha256")
        self.assertEqual(record.read_text(encoding="ascii").strip(), hashlib.sha256(PACKAGED_DLL32.read_bytes()).hexdigest())
        data = PACKAGED_DLL32.read_bytes()
        header = int.from_bytes(data[0x3C:0x40], "little")
        self.assertEqual(int.from_bytes(data[header + 4:header + 6], "little"), 0x14C, "an i386 image")


if __name__ == "__main__":
    unittest.main()
