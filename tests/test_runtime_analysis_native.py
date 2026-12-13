"""The `runtime` calls that read a target's saved analysis, on `hydralysis.exe` against the Python server it replaced (its rows recorded at
b8dd152, `tests/recordings`): a typed read, a snapshot region naming a type, and `writers`. The target is the live fixture; the analysis is
the fake daemon on a real socket, answering as it answered Python.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import fakehydra
import fakewire
from recordings import Recording
from test_runtime_native import READY, WHY, Root, Script, built_values, descendants, native, paths_apart, stable_apart
from test_mcp_differential import INITIALIZE

INTERPRETERS = {"python.exe", "pythonw.exe", "py.exe"}

TYPES = {
    "/Declared": {"path": "/Declared", "length": 8, "fields": [
        {"field": "first", "offset": 0, "name": "uint", "length": 4, "kind": "BuiltIn"},
        {"offset": 4, "name": "Mode", "length": 4, "kind": "EnumDB", "path": "/Mode"}]},
    "/Mode": {"path": "/Mode", "length": 4, "values": [{"value": "0x1", "name": "ONE"}, {"value": "2", "name": "TWO"}]},
    "/Empty": {"path": "/Empty", "length": 0, "fields": []},
}


class AnalysisEngine(fakehydra.FakeEngine):
    """What `writers` and a typed read ask of the analysis. LANDINGS and CALLERS are per test."""

    LANDINGS: set = set()
    CALLERS: dict = {}

    def _script(self, script, program=None, args=(), **fields):
        reply = super()._script(script, program=program, args=args, **fields)
        if script != "RusticQuery.java":
            return reply
        body = args[0]
        request = json.loads(Path(body[1:]).read_text(encoding="utf-8") if body.startswith("@") else body)
        out = json.loads(reply["output"])
        out.pop("result", None)
        action, address = request["action"], request.get("address", "")
        if action == "type":
            path = request["options"]["path"]
            if path in TYPES:
                out["type"] = TYPES[path]
            else:
                out.update(ok=False, error="no data type " + path, recoverable=True)
        elif action == "xrefs":
            value = int(address.split(":")[-1], 16)
            rows = [{"from": "0x1", "type": "UNCONDITIONAL_JUMP"}] if value in self.LANDINGS else self.CALLERS.get(value, [])
            out["references"] = rows
        elif action == "function":
            out["function"] = {"address": address, "name": "f"}
        elif action == "scan":
            out["instructions"] = []
        return {**reply, "output": json.dumps(out) + "\n"}


def analysis(s: Script) -> None:
    root = s.root
    AnalysisEngine.LANDINGS = set()
    AnalysisEngine.CALLERS = {}
    session = s.spawn("spawn", root.marked, root.digest, "hits", 1, root.root / "never")
    owner = s.owned[-1][1]
    module = {"session": session, "module": root.marked.name, "rva": hex(root.site_rva)}
    # a typed read: its layout, an enum among the fields, and every refusal
    s.call("read a type", "read", {**module, "type": "/Declared", "target": "fx"})
    s.call("read a type, a size", "read", {**module, "type": "/Declared", "target": "fx", "size": 4})
    s.call("read a type on a view", "read", {**module, "type": "/Declared", "target": "fx", "view": "alice"})
    s.call("read a type, no target", "read", {**module, "type": "/Declared"})
    s.call("read a type, unknown target", "read", {**module, "type": "/Declared", "target": "nope"})
    s.call("read a type nobody defines", "read", {**module, "type": "/Missing", "target": "fx"})
    s.call("read a type with no fields", "read", {**module, "type": "/Empty", "target": "fx"})
    # a snapshot of regions that name a type
    region = {"name": "cell", "module": root.marked.name, "rva": hex(root.cell_rva), "type": "/Declared", "target": "fx"}
    s.call("snapshot of a typed region", "snapshot", {"session": session, "regions": [region]})
    s.call("snapshot of a sized typed region", "snapshot", {"session": session, "regions": [{**region, "size": 4}]})
    s.call("snapshot, a region with no target", "snapshot", {"session": session, "regions": [{k: v for k, v in region.items() if k != "target"}]})
    # writers: refusals
    driving = {"session": session, "owner": owner}
    site = {"rva": hex(root.site_rva), "instruction": "MOV dword ptr [RCX + 0x8],EAX"}
    good = {**driving, "target": "fx", "object": "0x1000", "offset": "0x8", "window_s": 1}
    s.call("writers, not the owner", "writers", {"session": session, "owner": "x"})
    s.call("writers, no rows", "writers", {**good})
    s.call("writers, too many rows", "writers", {**good, "rows": [site] * 33})
    s.call("writers, no target", "writers", {**good, "target": "", "rows": [site]})
    s.call("writers, no object", "writers", {**driving, "target": "fx", "rows": [site], "offset": "0x8"})
    s.call("writers, bad offset", "writers", {**good, "rows": [site], "offset": "zz"})
    s.call("writers, bad size", "writers", {**good, "rows": [site], "size": 65})
    s.call("writers, bad window", "writers", {**good, "rows": [site], "window_s": 61})
    # writers: the report of each kind of site
    s.call("writers, an instruction with no such operand", "writers", {**good, "rows": [{**site, "instruction": "MOV EAX, EBX"}]})
    s.call("writers, another offset", "writers", {**good, "rows": [{**site, "instruction": "MOV dword ptr [RCX + 0x10],EAX"}]})
    base = root.base
    AnalysisEngine.LANDINGS = {base + root.site_rva + 3}
    s.call("writers, a jump lands inside", "writers", {**good, "rows": [site]})
    AnalysisEngine.LANDINGS = set()
    s.call("writers, a site by VA is probed", "writers", {**good, "rows": [{"site": hex(base + root.site_rva), "instruction": site["instruction"]}]})
    s.call("writers, a probed site", "writers", {**good, "rows": [site]})
    s.call("writers, a bad expected byte falls back and finds no argument", "writers", {**good, "rows": [{**site, "rva": hex(root.cell_rva)}]})
    status = s.quiet("status", {"session": session})[1]
    s.note("no probe is left behind", status.get("hooks") if isinstance(status, dict) else status)


@unittest.skipUnless(READY, WHY)
class AnalysisDifferential(unittest.TestCase):
    maxDiff = 4000

    def setUp(self):
        temp = tempfile.mkdtemp(prefix="hydralysis-analysis-", dir=str(Path.cwd() / "test-work") if (Path.cwd() / "test-work").is_dir() else None)
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        self.temp = Path(temp)
        self.root = self.temp / "w"
        self.workspace = Root(self.root)
        self.addCleanup(self.workspace.stop_workers)
        self.daemon = fakehydra.reset()

    def run_on(self, make, watch=False):
        self.workspace.rebuild()
        root = self.workspace
        machine = root.marked.read_bytes()
        at = int.from_bytes(machine[0x3C:0x40], "little")
        root.base = int.from_bytes(machine[at + 24 + 24:at + 24 + 32], "little")
        gpr = self.root / "analysed" / "Fx" / "Fx.gpr"
        self.daemon.add_project(gpr, {"/fixture.exe": {"sha256": root.digest}})
        install = fakewire.fake_install(self.temp / "install")
        runtime = fakewire.fake_runtime(self.temp / "runtime")
        root.settings(hydra_dir=str(install), **runtime)
        (self.root / "data" / "targets.json").write_text(json.dumps({"targets": {"fx": {"gpr": str(gpr), "program": "/fixture.exe", "exe": str(root.marked)}}}), encoding="utf-8")
        wire = fakewire.WireDaemon(self.root / "data", install, engine=AnalysisEngine)
        self.addCleanup(wire.close)
        environment = {**root.environment(), "HYDRALYSIS_WORKER_IDLE_S": "120"}
        server = make(environment, self.root)
        seen = []

        def after(action):
            seen.extend(name.lower() for name in descendants(server.process.pid))

        script = Script(server, root, after if watch else None)
        try:
            self.assertIsNotNone(server.ask(INITIALIZE))
            analysis(script)
        finally:
            try:
                script.finish()
                server.close()
            finally:
                root.stop_workers()
                wire.close()
        return script.rows, seen

    def test_every_reply_matches_the_python_server_and_the_host_starts_no_python(self):   # the name of its recording
        def threads_masked(rows):
            # A snapshot counts the fixture's threads at that moment, and Windows starts and ends loader and thread-pool
            # workers on its own schedule (seen: 4 in one run, 5 in the other). Only that count is masked, and it must be one.
            for row in rows:
                threads = row[2].get("threads") if len(row) > 2 and isinstance(row[2], dict) else None
                if isinstance(threads, dict) and "count" in threads:
                    self.assertIsInstance(threads["count"], int, row[0])
                    self.assertGreaterEqual(threads["count"], 1, row[0])
                    threads["count"] = "<THREADS>"
            return rows
        # Python's rows were recorded with that count already masked, the snapshots' stable hashes set apart (`stable_apart`), and a
        # query's time set to one value that `plain` reads as it reads any other
        recording = Recording(self, relocate={"FOLDER": self.temp, **built_values()})
        python = recording.reference("rows")
        host, seen = self.run_on(native, watch=True)
        host, _ = stable_apart(host)
        self.assertFalse(INTERPRETERS & set(seen), "the executable started an interpreter")
        self.assertEqual([row[0] for row in python], [row[0] for row in host])
        # the agent library's folder differs by how a server finds it, and the fake numbers each project it is given
        def plain(rows):
            # The module inventory proves that the snapshot walks the target's modules. The exact build and on-disk
            # spelling of Windows' own DLLs belongs to the runner image, and the agent DLL's size belongs to the current
            # Rust build rather than the deleted Python build; neither is what this comparison tests.
            for row in rows:
                modules = row[2].get("modules") if len(row) > 2 and isinstance(row[2], dict) else None
                for module in modules or []:
                    path = str(module.get("path", ""))
                    if "\\system32\\" in path.lower():
                        module["path"] = "<SYSTEM32>\\" + module.get("name", "")
                        module["size"] = "<SYSTEM-IMAGE-SIZE>"
                    if str(module.get("name", "")).lower() == "hy_agent_dll.dll":
                        module["size"] = "<AGENT-SIZE>"
            text = re.sub(r"[^ \"]*hy_agent_dll[.]dll", "<agent>", json.dumps(rows))
            text = re.sub(r"p[0-9]+:/fixture", "p:/fixture", text)
            return json.loads(re.sub(r"query_s[^0-9]{1,8}[0-9.]+", "query_s", text))
        python, host = plain(python), plain(threads_masked(host))
        different = [(p[0], p[1:], h[1:]) for p, h in zip(python, host) if p != h]
        report = "\n".join("%s\n%s" % (label, "\n".join(paths_apart(left, right))) for label, left, right in different)
        self.assertEqual([], [row[0] for row in different], "%d of %d differ\n%s" % (len(different), len(python), report[:8000]))


if __name__ == "__main__":
    unittest.main()
