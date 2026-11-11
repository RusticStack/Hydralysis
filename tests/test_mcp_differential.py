"""The same requests to the Python MCP server and to the native host: the reply bytes must be equal.

Both servers run the whole request list in order against the same paths, each from a fresh workspace, so a claim added
early is listed the same way later. Only what differs per run is normalised (see NORMALISED): the process id and the time
in a claim. Nothing else is touched: every other byte of every reply is compared.

Every request runs against a host whose `HYDRALYSIS_PYTHON` names no interpreter: the host has no Python worker, so an equal reply
is a native one. `corner_cases` are the corners a Python worker used to answer; the few the host answers differently on purpose are
`DIFFERS_HERE`, each with whether it is an error and the start of its text (native/hydralysis-mcp/PORTING.md, "Deliberate differences").
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from ctypes import wintypes
from pathlib import Path
from unittest.mock import patch

from recordings import Recording, needs_python
from test_mcp_native import BINARY, REPOSITORY, SOURCE, build_pe, needs_binary

# (what, pattern, replacement): the per-run parts of a reply. A claim's id hashes its content, so it needs no entry.
NORMALISED = (
    ("the server's process id in a claim's author", re.compile(rb"rusticre:\d+"), b"rusticre:<PID>"),
    ("the creation time of a claim", re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)"), b"<TIME>"),
)


def normalise(raw: bytes) -> bytes:
    for _, pattern, replacement in NORMALISED:
        raw = pattern.sub(replacement, raw)
    return raw


SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
SYSTEM_IMAGES = ("kernel32.dll", "ntdll.dll", "user32.dll", "notepad.exe", "cmd.exe", "shell32.dll", "d3d11.dll")
# Where the files Python seals (a lineage's lines, an address map's record) say their project and source are. Their hashes cover the
# path, so it cannot be this run's folder, which a replay moves: it is one fixed path, which no run has.
SEALED = Path(r"C:\hydralysis-recorded")


def system_images() -> dict[str, str]:
    """The SHA-256 of each system image a case reads: a recording of replies on them holds for these bytes only."""
    return {name: hashlib.sha256((SYSTEM / name).read_bytes()).hexdigest() for name in SYSTEM_IMAGES if (SYSTEM / name).is_file()}


def changed_images(recorded: dict[str, str]) -> set[str]:
    """The system images whose bytes are not the recording's (a Windows update)."""
    now = system_images()
    return {name for name, digest in recorded.items() if now.get(name) != digest}


def request_line(ident: int, tool, arguments=None, *, omit_arguments: bool = False) -> bytes:
    params = {"name": tool}
    if not omit_arguments:
        params["arguments"] = arguments
    return json.dumps({"jsonrpc": "2.0", "id": ident, "method": "tools/call", "params": params}).encode("utf-8") + b"\n"


def is_process(pid: int, created_ms: int) -> bool:
    return _opened_process(pid, created_ms, end=False)


def end_process(pid: int, created_ms: int) -> bool:
    """Ends PID if it is still the process that started at CREATED_MS: a number used again since then is somebody else's process."""
    return _opened_process(pid, created_ms, end=True)


def _opened_process(pid: int, created_ms: int, end: bool) -> bool:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    # PROCESS_TERMINATE, PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE
    handle = kernel.OpenProcess(0x0001 | 0x1000 | 0x00100000, False, pid)
    if not handle:
        return False
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *[ctypes.byref(time) for time in times]):
            return False
        ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        if ticks // 10_000 - 11_644_473_600_000 != created_ms or kernel.WaitForSingleObject(handle, 0) == 0:
            return False
        if end:
            kernel.TerminateProcess(handle, 1)
            kernel.WaitForSingleObject(handle, 10_000)
        return True
    finally:
        kernel.CloseHandle(handle)


class Workspace:
    """Fixed paths under one temp folder, rebuilt for each server, so paths in replies are equal."""

    def __init__(self, root: Path):
        self.root = root
        self.rebuild()

    def stop_workers(self) -> list[str]:
        """Ends the runtime workers and targets of this workspace's sessions, each by its identity: a test that fails before it detaches leaves
        them running, and the worker's binary cannot be rebuilt while it runs. What it ended, for a test to look at."""
        ended = []
        for folder in (self.root / "data" / "runtime-sessions").glob("*"):
            records = {}
            for name in ("ready", "state"):
                try:
                    records[name] = json.loads((folder / (name + ".json")).read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    records[name] = {}
            ready, state = records["ready"], records["state"]
            if isinstance(ready.get("pid"), int) and end_process(ready["pid"], ready.get("started_ms", 0)):
                ended.append("worker")
            target = state.get("pid") or ready.get("target", {}).get("pid")
            created = state.get("target_created_ms") or ready.get("target_created_ms")
            if isinstance(target, int) and isinstance(created, int) and end_process(target, created):
                ended.append("target")
        return ended

    def rebuild(self) -> None:
        self.stop_workers()
        shutil.rmtree(self.root, ignore_errors=True)
        (self.root / "home").mkdir(parents=True)
        (self.root / "home" / "hydralysis.local.json").write_text("{}", encoding="utf-8")
        (self.root / "data" / "jobs").mkdir(parents=True)
        pe = self.root / "plain.exe"
        build_pe(pe, version="1.2.3.4")
        build_pe(self.root / "noversion.exe")
        self.mutants(pe.read_bytes())
        (self.root / "data" / "jobs" / "job-0123456789ab.json").write_text(
            json.dumps({"id": "job-0123456789ab", "state": "done", "note": "caf\u00e9"}), encoding="utf-8")
        (self.root / "broken.json").write_text("{", encoding="utf-8")

    def mutants(self, data: bytes) -> None:
        def write(name: str, content: bytes) -> None:
            (self.root / name).write_bytes(content)

        def patched(*edits) -> bytes:
            blob = bytearray(data)
            for offset, raw in edits:
                blob[offset:offset + len(raw)] = raw
            return bytes(blob)

        table = 0x98 + 240
        write("empty.exe", b"")
        write("short.exe", b"MZ")
        write("zm.exe", b"ZM" + bytes(62))
        write("magic.exe", b"XX" + bytes(62))
        write("lfanew.exe", b"MZ" + bytes(58) + struct.pack("<I", 0xFFFF))
        write("nosig.exe", b"MZ" + bytes(58) + struct.pack("<I", 0x40))
        for kind, mark in (("ne", b"NE\0\0"), ("le", b"LE\0\0"), ("lx", b"LX\0\0"), ("te", b"VZ\0\0"), ("xx", b"XY\0\0")):
            write(kind + ".exe", b"MZ" + bytes(58) + struct.pack("<I", 0x40) + mark + bytes(32))
        write("nofile.exe", b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\0\0")
        write("noopt.exe", b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\0\0" + bytes(20))
        write("nosections.exe", patched((0x86, struct.pack("<H", 0))))
        # layouts pefile reads in its own way: the host must give the same answer, by whichever route
        write("unsorted.exe", patched((table + 12, struct.pack("<I", 0x3000)), (table + 92, struct.pack("<I", 0x1000))))
        write("lowalign.exe", patched((0x98 + 32, struct.pack("<II", 0x200, 0x10))))
        write("nullsection.exe", patched((table + 40, bytes(40))))
        write("badname.exe", patched((table, b"\xff\xfe.txt\0\0")))
        write("smallbase.exe", patched((0x98 + 24, struct.pack("<Q", 0x1000))))
        write("oddptr.exe", patched((table + 20, struct.pack("<I", 0x401))))

    def environment(self) -> dict:
        env = dict(os.environ)
        for name in list(env):
            if name.upper().startswith(("HYDRALYSIS_", "RUSTICRE_")):
                del env[name]
        home = str(self.root / "home")
        env.update({"HYDRALYSIS_ROOT": str(self.root / "data"), "HYDRALYSIS_CONFIG": str(self.root / "home" / "hydralysis.local.json"), "APPDATA": home, "LOCALAPPDATA": home, "USERPROFILE": home,
                    "HOME": home, "PYTHONPATH": str(SOURCE), "PYTHONUTF8": "1", "HYDRALYSIS_PYTHON": sys.executable})
        return env


class Pipe:
    """A server on pipes, read by a thread so a test can wait with a timeout."""

    def __init__(self, command: list[str], env: dict, cwd: Path):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        env=env, cwd=str(cwd))
        self.lines: queue.Queue = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def ask(self, raw: bytes, timeout: float = 120.0) -> bytes | None:
        self.process.stdin.write(raw)
        self.process.stdin.flush()
        return self.lines.get(timeout=timeout)

    def close(self) -> None:
        try:
            self.process.stdin.close()
            self.process.wait(timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()


def python_server(env: dict, cwd: Path) -> Pipe:
    # the reference is the Python implementation; with no switch this server would run the Rust bodies too
    return Pipe([sys.executable, "-X", "utf8", "-P", "-c", "from hydralysis.mcp import Server; Server().serve()"],
                {**env, "HYDRALYSIS_IMPL": "python"}, cwd)


def native_host(env: dict, cwd: Path) -> Pipe:
    return Pipe([BINARY, "mcp"], env, cwd)


def bounds(tool: str, key: str, maximum: int, **base) -> list:
    """Every way `_check_call` can refuse KEY, and its int() conversions."""
    rows = [("%s %s=%r" % (tool, key, value), tool, {**base, key: value})
            for value in (True, False, 0, -1, maximum + 1, "abc", "", None, [], {}, 0.5)]
    return rows


def native_cases(root: Path) -> list:
    plain, noversion = str(root / "plain.exe"), str(root / "noversion.exe")
    db = str(root / "evidence.db")
    pe_tools = ["fingerprint", "imports", "disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes", "strings",
                "sigscan", "prologue"]
    cases: list = []
    for tool in pe_tools:
        cases += [("%s without exe" % tool, tool, {}), ("%s no arguments" % tool, tool, None),
                  ("%s not an object" % tool, tool, [1]), ("%s exe not found" % tool, tool, {"exe": str(root / "gone.exe")}),
                  ("%s exe is a folder" % tool, tool, {"exe": str(root)}),
                  ("%s exe with forward slashes" % tool, tool, {"exe": str(root / "gone.exe").replace("\\", "/")}),
                  ("%s exe number" % tool, tool, {"exe": 123})]
        for name in ("empty", "short", "zm", "magic", "lfanew", "nosig", "ne", "le", "lx", "te", "xx", "nofile", "noopt", "nosections"):
            cases.append(("%s %s.exe" % (tool, name), tool, {"exe": str(root / (name + ".exe")), "address": "rva:0x1000", "expect": "48"}))
    addressed = ["disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes"]
    for tool in addressed:
        cases.append(("%s address missing" % tool, tool, {"exe": plain}))
        for address in ("rva:0x1000", "0x1000", 4096, "va:0x140001000", "0x140001000", "rva:0x1100", "  RVA:0X1000  ", "0x140001005"):
            cases.append(("%s %r" % (tool, address), tool, {"exe": plain, "address": address}))
        for address in ("nope:1", "rva:zz", "zz", "-1", "rva:-1", "va:0x10", "", "rva:", "010", "rva: 0x1000", 1.5, None, True,
                        [1], "--1", "+-1", "0x", "rva:0x7fffffff"):
            cases.append(("%s bad %r" % (tool, address), tool, {"exe": plain, "address": address}))
        cases.append(("%s ambiguous" % tool, tool, {"exe": str(root / "smallbase.exe"), "address": "0x1000"}))
    cases += bounds("imports", "limit", 200, exe=plain) + bounds("strings", "limit", 200, exe=plain)
    cases += bounds("sigscan", "limit", 200, exe=plain, pattern="48") + bounds("disasm", "count", 200, exe=plain, address="rva:0x1000")
    cases += bounds("bytes", "size", 65536, exe=plain, address="rva:0x1000") + bounds("xrefs", "limit", 200, exe=plain, address="rva:0x1000")
    cases += bounds("callers", "limit", 200, exe=plain, address="rva:0x1100") + bounds("callees", "limit", 200, exe=plain, address="rva:0x1000")
    cases += bounds("evidence_list", "limit", 200, db=db)
    cases += [
        ("fingerprint header", "fingerprint", {"exe": plain}),
        ("fingerprint no version", "fingerprint", {"exe": noversion}),
        ("fingerprint sections", "fingerprint", {"exe": plain, "detail": "sections"}),
        ("fingerprint exports", "fingerprint", {"exe": plain, "detail": "exports"}),
        ("fingerprint bad detail", "fingerprint", {"exe": plain, "detail": "nope"}),
        ("fingerprint null detail", "fingerprint", {"exe": plain, "detail": None}),
        ("fingerprint number detail", "fingerprint", {"exe": plain, "detail": 3}),
        ("imports", "imports", {"exe": plain}),
        ("imports limit", "imports", {"exe": plain, "limit": 1}),
        ("imports limit text", "imports", {"exe": plain, "limit": "1"}),
        ("imports limit float", "imports", {"exe": plain, "limit": 1.9}),
        ("imports pattern", "imports", {"exe": plain, "pattern": "exit"}),
        ("imports no match", "imports", {"exe": plain, "pattern": "^zzz$"}),
        ("imports pattern number", "imports", {"exe": plain, "pattern": 0}),
        ("strings", "strings", {"exe": plain}),
        ("strings pattern", "strings", {"exe": plain, "pattern": "Hello|Wide"}),
        ("strings no match", "strings", {"exe": plain, "pattern": "^zzz$"}),
        ("strings limit", "strings", {"exe": plain, "limit": 1}),
        ("sigscan", "sigscan", {"exe": plain, "pattern": "48 89 ?? 24"}),
        ("sigscan compact", "sigscan", {"exe": plain, "pattern": "4889??24"}),
        ("sigscan no match", "sigscan", {"exe": plain, "pattern": "de ad be ef"}),
        ("sigscan empty", "sigscan", {"exe": plain}),
        ("sigscan wildcards only", "sigscan", {"exe": plain, "pattern": "?? ??"}),
        ("sigscan odd", "sigscan", {"exe": plain, "pattern": "123"}),
        ("sigscan bad", "sigscan", {"exe": plain, "pattern": "zz"}),
        ("disasm count", "disasm", {"exe": plain, "address": "rva:0x1000", "count": 3}),
        ("disasm past the end", "disasm", {"exe": plain, "address": "rva:0x1ffe"}),
        ("disasm unmapped", "disasm", {"exe": plain, "address": "rva:0x900000"}),
        ("bytes size", "bytes", {"exe": plain, "address": "rva:0x2000", "size": 18}),
        ("bytes past the end", "bytes", {"exe": plain, "address": "rva:0x1ffe", "size": 65536}),
        ("bytes unmapped", "bytes", {"exe": plain, "address": "rva:0x900000"}),
        ("callers", "callers", {"exe": plain, "address": "rva:0x1100"}),
        ("xrefs string", "xrefs", {"exe": plain, "address": "rva:0x2000"}),
        ("callees limit", "callees", {"exe": plain, "address": "rva:0x1000", "limit": 1}),
        ("prologue match", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48 89 5C 24 08"}),
        ("prologue wildcard", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48 ?? 5C"}),
        ("prologue mismatch", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "90 90"}),
        ("prologue no expect", "prologue", {"exe": plain, "address": "rva:0x1000"}),
        ("prologue empty expect", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": ""}),
        ("prologue bad expect", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "zz"}),
        ("prologue long expect", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "90 " * 4097}),
        ("prologue no address", "prologue", {"exe": plain, "expect": "48"}),
        ("prologue bad address", "prologue", {"exe": plain, "address": "nope:1", "expect": "48"}),
        ("prologue unmapped", "prologue", {"exe": plain, "address": "rva:0x900000", "expect": "48"}),
        ("prologue bad sha", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "sha256": "abc"}),
        ("prologue other sha", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "sha256": "0" * 64}),
        ("prologue sha number", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "sha256": 1}),
        ("prologue other base", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "image_base": "0x10"}),
        ("prologue base", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "image_base": "0x140000000"}),
        ("prologue bad base", "prologue", {"exe": plain, "address": "rva:0x1000", "expect": "48", "image_base": "zz"}),
        ("prologue checks and address", "prologue", {"exe": plain, "checks": [], "address": "rva:0x1000"}),
        ("prologue checks and expect", "prologue", {"exe": plain, "checks": [], "expect": "48"}),
        ("prologue checks empty", "prologue", {"exe": plain, "checks": []}),
        ("prologue checks not a list", "prologue", {"exe": plain, "checks": 3}),
        ("prologue checks too many", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x1000", "expect": "48"}] * 201}),
        ("prologue checks bad row", "prologue", {"exe": plain, "checks": [3]}),
        ("prologue checks extra key", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x1000", "expect": "48", "x": 1}]}),
        ("prologue checks match", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x1000", "expect": "48 89"},
                                                                         {"name": "b", "address": "rva:0x1100", "expect": "48"}]}),
        ("prologue checks mismatch", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x1000", "expect": "90"}]}),
        ("prologue checks bad address", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "nope:1", "expect": "48"}]}),
        ("prologue checks bad expect", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x1000", "expect": "zz"}]}),
        ("prologue checks unmapped", "prologue", {"exe": plain, "checks": [{"name": "a", "address": "rva:0x900000", "expect": "48"}]}),
    ]
    cases += surface_cases(root)
    claim = {"db": db, "game": "g", "build": "b", "kind": "function", "name": "n", "note": "a note", "source": "ghidra"}
    cases += [
        ("evidence_list empty", "evidence_list", {"db": db}),
        ("evidence_add", "evidence_add", claim),
        ("evidence_add target wins", "evidence_add", {**claim, "target": "t", "name": "other", "address": "rva:0x10", "subsystem": "s"}),
        ("evidence_add prologue", "evidence_add", {**claim, "name": "p", "prologue": "48 89"}),
        ("evidence_add no game", "evidence_add", {**claim, "game": ""}),
        ("evidence_add no build", "evidence_add", {**claim, "build": ""}),
        ("evidence_add no kind", "evidence_add", {**claim, "kind": ""}),
        ("evidence_add bad kind", "evidence_add", {**claim, "kind": "nope"}),
        ("evidence_add no name", "evidence_add", {**claim, "name": ""}),
        ("evidence_add no note", "evidence_add", {**claim, "note": ""}),
        ("evidence_add no source", "evidence_add", {**claim, "source": ""}),
        ("evidence_add supersedes", "evidence_add", {**claim, "name": "s", "supersedes": 1}),
        ("evidence_add supersedes text", "evidence_add", {**claim, "name": "st", "supersedes": "abc"}),
        ("evidence_add supersedes missing row", "evidence_add", {**claim, "name": "sm", "supersedes": 9999}),
        ("evidence_add supersedes list", "evidence_add", {**claim, "name": "sl", "supersedes": []}),
        ("evidence_add bad from_trace", "evidence_add", {**claim, "name": "ft", "from_trace": {"x": 1}}),
        ("evidence_add from_trace text", "evidence_add", {**claim, "name": "ft2", "from_trace": "text"}),
        ("evidence_list", "evidence_list", {"db": db}),
        ("evidence_list game", "evidence_list", {"db": db, "game": "g"}),
        ("evidence_list target", "evidence_list", {"db": db, "target": "t"}),
        ("evidence_list unknown", "evidence_list", {"db": db, "target": "zz"}),
        ("evidence_list subsystem", "evidence_list", {"db": db, "subsystem": "s"}),
        ("evidence_list address", "evidence_list", {"db": db, "address": "rva:0x10"}),
        ("evidence_list build", "evidence_list", {"db": db, "build": "b"}),
        ("evidence_list superseded", "evidence_list", {"db": db, "include_superseded": True}),
        ("evidence_list limit", "evidence_list", {"db": db, "limit": 1}),
        ("evidence_list export relative", "evidence_list", {"db": db, "export": "out.md"}),
        ("evidence_list export not md", "evidence_list", {"db": db, "export": str(root / "out.txt")}),
        ("evidence_list export", "evidence_list", {"db": db, "game": "g", "export": str(root / "out.md")}),
        ("evidence_list export slashes", "evidence_list", {"db": db, "game": "g", "export": str(root / "out2.md").replace("\\", "/")}),
        ("backend help", "backend", {"action": "help"}),
        ("backend help runtime", "backend", {"action": "help", "component": "runtime"}),
        ("backend bad component", "backend", {"component": "nope"}),
        ("backend null component", "backend", {"component": None}),
        ("backend bad options", "backend", {"action": "help", "options": 3}),
        ("backend bad action", "backend", {"action": "nope"}),
        ("backend null action", "backend", {"action": None}),
        ("backend runtime status", "backend", {"action": "status", "component": "runtime"}),
        ("backend runtime stop", "backend", {"action": "stop", "component": "runtime"}),
        ("backend bad backups", "backend", {"action": "backups", "options": {"op": "nope"}}),
        ("prepare bad action", "prepare", {"action": "nope"}),
        ("prepare null action", "prepare", {"action": None}),
        ("prepare start no exe", "prepare", {}),
        ("prepare plan no exe", "prepare", {"action": "plan"}),
        ("prepare bad install", "prepare", {"action": "plan", "exe": plain, "install": 1}),
        ("job bad action", "job", {"action": "nope"}),
        ("job cancel no id", "job", {"action": "cancel"}),
        ("job limit over", "job", {"limit": 101}),
        ("job bad options", "job", {"options": 3}),
        ("job bad script id", "job", {"id": "job-xyz"}),
        ("job no script", "job", {"id": "job-000000000000"}),
        ("job script", "job", {"id": "job-0123456789ab"}),
        ("ghidra_run bad options", "ghidra_run", {"options": 3}),
    ]
    return cases


def surface_cases(root: Path) -> list:
    """The agent surface the host answers itself: paging, listing options, regex refusals, exported names, help topics."""
    plain = str(root / "plain.exe")
    cases: list = []
    listings = [("imports", {}), ("strings", {"pattern": "."}), ("sigscan", {"pattern": "48"}), ("xrefs", {"address": "rva:0x2000"}),
                ("callers", {"address": "rva:0x1100"}), ("callees", {"address": "rva:0x1000"}),
                ("fingerprint", {"detail": "exports"}), ("fingerprint", {"detail": "functions"})]
    for tool, base in listings:
        for cursor in (0, 1, "1", "", None, 1000, True, False, -1, "x", 1.5, "\u0663", [], {}):
            cases.append(("%s %s cursor=%r" % (tool, base, cursor), tool, {"exe": plain, **base, "limit": 1, "cursor": cursor}))
    for value in (1, 12, 4096, 0, 4097, True, False, "4", None, 4.0, []):
        cases.append(("strings min_length=%r" % (value,), "strings", {"exe": plain, "pattern": ".", "min_length": value}))
    cases.append(("strings min_length before exe", "strings", {"min_length": 0}))
    cases += [
        ("fingerprint exports limit", "fingerprint", {"exe": plain, "detail": "exports", "limit": 1}),
        ("fingerprint exports pattern", "fingerprint", {"exe": plain, "detail": "exports", "pattern": "^zzz$"}),
        ("fingerprint exports bad pattern", "fingerprint", {"exe": plain, "detail": "exports", "pattern": "("}),
        ("fingerprint exports cursor before pattern", "fingerprint", {"exe": plain, "detail": "exports", "pattern": "(", "cursor": "x"}),
        ("fingerprint functions", "fingerprint", {"exe": plain, "detail": "functions"}),
        ("fingerprint functions limit", "fingerprint", {"exe": plain, "detail": "functions", "limit": 1}),
        ("fingerprint header ignores limit", "fingerprint", {"exe": plain, "limit": 1, "pattern": "("}),
        ("fingerprint sections ignore limit", "fingerprint", {"exe": plain, "detail": "sections", "limit": 1, "cursor": "x"}),
    ]
    for pattern in ("a(", "(a(b)", "a)", "[", "[]", "x[^]", "*a", "a|?", "(*)", "^*", "$+", "\\b*", "a**", "a+*", "a{2}{3}", "a*??",
                    "a\\", "\\q", "a\\yb", "{2}", "a{1}"):
        for tool in ("strings", "imports"):
            cases.append(("%s pattern %r" % (tool, pattern), tool, {"exe": plain, "pattern": pattern}))
    cases.append(("strings bad pattern, exe first", "strings", {"exe": str(root / "gone.exe"), "pattern": "("}))
    # What only Python's `re` read before `hy_query::pyre`: extensions, backreferences, lookaround, possessive and atomic repeats,
    # literal braces, sets that the regex crate reads as classes or operators, and the refusals of each.
    for pattern in ("(?i)hello", "a*+", "a?+*", "a{,2}x", "H(?=ello)", "(?<=H)ello", "(?<!x)ello", "(?!zzz)Hel", r"(l)\1", "(?P<l>l)(?P=l)",
                    "(?>He|H)llo", r"(?a)\w+", r"\x48ello", r"\110ello", "[[:alpha:]]", "[a&&b]", "a{", "x{1,}?", "(?x) H e l", "(?#c)H",
                    "(?s)H.", "(?i:WIDE)", "(l)?(?(1)l|x)", "[z-a]", r"[\d-a]", "(?Q)", "(?<n>x)", "a(?i)b", "(?L)a", "(?P=n)", r"\8",
                    "(?P<1>a)", r"(a\1)", r"\x4", "a{2,1}", "a{99999999999}", "(?P<", "(?(0)a)"):
        for tool in ("strings", "imports"):
            cases.append(("%s re-only pattern %r" % (tool, pattern), tool, {"exe": plain, "pattern": pattern}))
    cases.append(("fingerprint exports re-only pattern", "fingerprint", {"exe": plain, "detail": "exports", "pattern": "(?i)^(?!zzz)"}))
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
    if system.is_file():
        exe = str(system)
        for tool in ("disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes"):
            cases.append(("%s name:Sleep" % tool, tool, {"exe": exe, "address": "name:Sleep", **({"count": 3} if tool == "disasm" else {})}))
        cases.append(("spaced name", "bytes", {"exe": exe, "address": "  name:Sleep  ", "size": 4}))
        cases.append(("prologue name, single", "prologue", {"exe": exe, "address": "name:Sleep", "expect": "48"}))
        cases.append(("prologue name, checks", "prologue", {"exe": exe, "checks": [{"name": "a", "address": "name:Sleep", "expect": "48"}]}))
        cases.append(("kernel32 exports page", "fingerprint", {"exe": exe, "detail": "exports", "limit": 5, "cursor": 5, "pattern": "^create"}))
        cases.append(("kernel32 functions page", "fingerprint", {"exe": exe, "detail": "functions", "limit": 5, "cursor": 5}))
        cases.append(("kernel32 strings", "strings", {"exe": exe, "pattern": "Kernel", "limit": 3, "cursor": 1, "min_length": 8}))
    for component in ("analysis", "runtime"):
        for topic in ("trace", "runtime", "actions", "type_edit", "decompile", "nope", "a'b", 'q"', "ghidra_query"):
            cases.append(("help %s topic %r" % (component, topic), "backend", {"action": "help", "component": component, "options": {"topic": topic}}))
    return cases


def corner_cases(root: Path) -> list:
    plain = str(root / "plain.exe")
    cases = [
        ("help topic not text", "backend", {"action": "help", "options": {"topic": 3}}),
        ("disasm hash address", "disasm", {"exe": plain, "address": "hash:0x12"}),
        ("disasm name: alone", "disasm", {"exe": plain, "address": "name:"}),
        ("disasm name address", "disasm", {"exe": plain, "address": "name:nope"}),
        ("cursor past the arithmetic", "imports", {"exe": plain, "cursor": str(2 ** 80)}),
        ("disasm underscore address", "disasm", {"exe": plain, "address": "0x1_000"}),
        ("disasm quoted address", "disasm", {"exe": plain, "address": "rva:'"}),
        ("disasm double-quoted address", "disasm", {"exe": plain, "address": 'va:"x\'\\'}),
        ("disasm address with a tab", "disasm", {"exe": plain, "address": "rva:1\t2"}),
        ("disasm underscore after the prefix", "disasm", {"exe": plain, "address": "rva:0x_1000", "count": 2}),
        ("disasm bare underscore address", "disasm", {"exe": plain, "address": "4_096", "count": 2}),
        ("disasm doubled underscore", "disasm", {"exe": plain, "address": "rva:0x1__000"}),
        ("disasm trailing underscore", "disasm", {"exe": plain, "address": "rva:0x1000_"}),
        ("disasm decimal underscore after zero", "disasm", {"exe": plain, "address": "rva:0_1"}),
        ("prologue image_base underscore", "prologue", {"sha256": "0" * 64, "image_base": "0x1_4000_0000", "address": "rva:0x1000", "expect": "48"}),
        ("prologue image_base quoted", "prologue", {"sha256": "0" * 64, "image_base": "0x'1", "address": "rva:0x1000", "expect": "48"}),
        ("help topic null", "backend", {"action": "help", "options": {"topic": None}}),
        ("help topic list", "backend", {"action": "help", "options": {"topic": ["a", 1, None, True]}}),
        ("help topic object", "backend", {"action": "help", "options": {"topic": {"a": 1.5}}}),
        ("help topic float", "backend", {"action": "help", "options": {"topic": 2.5}}),
        ("help topic accented", "backend", {"action": "help", "component": "runtime", "options": {"topic": "café"}}),
        ("evidence_list unopenable db", "evidence_list", {"db": str(root / "nowhere" / "deeper" / "e.db")}),
        ("evidence_add bad db", "evidence_add", {"db": str(root), "game": "g", "build": "b", "kind": "function", "name": "n", "note": "x", "source": "s"}),
        ("evidence_list bad db", "evidence_list", {"db": str(root)}),
        ("exe UNC", "fingerprint", {"exe": "\\\\nowhere\\share\\a.exe"}),
        ("backend inspect", "backend", {}),
        ("backend doctor", "backend", {"action": "doctor"}),
        ("backend backups", "backend", {"action": "backups"}),
        ("backend status", "backend", {"action": "status"}),
        ("prepare adopt", "prepare", {"action": "adopt"}),
        ("prepare plan", "prepare", {"action": "plan", "exe": str(root / "gone.exe")}),
        ("job list", "job", {}),
        ("job unknown", "job", {"id": "prep-nope"}),
        ("job cancel", "job", {"action": "cancel", "id": "export-nope"}),
        ("job options", "job", {"options": {"a": 1}}),
        ("ghidra_query", "ghidra_query", {"target": "nope", "action": "decompile", "address": "rva:0x1000"}),
        ("ghidra_query bad action", "ghidra_query", {"target": "nope", "action": "nope"}),
        ("ghidra_run", "ghidra_run", {"target": "nope", "script": "nope"}),
        ("ghidra_run private", "ghidra_run", {"target": "nope", "options": {"isolation": "nope"}}),
        ("ghidra_run readonly", "ghidra_run", {"target": "nope", "options": {"readonly": "yes"}}),
        ("ghidra_run bad agent", "ghidra_run", {"target": "nope", "options": {"as": "../x"}}),
        ("ghidra_run bad timeout", "ghidra_run", {"target": "nope", "script": "a", "timeout_s": "soon"}),
        ("ghidra_run no target", "ghidra_run", {"script": "a"}),
        ("ghidra_run no script", "ghidra_run", {"target": "nope"}),
        ("runtime no action", "runtime", {}),
        ("runtime bad action", "runtime", {"action": "nope"}),
        ("trace no action", "trace", {}),
        ("trace status", "trace", {"action": "status", "session": "nope"}),
    ]
    tools = ("ghidra_query", "ghidra_run", "ghidra_scripts", "ghidra_jobs", "runtime", "trace")
    for tool in tools:
        cases += [("%s not an object" % tool, tool, 3)]
    for name in ("unsorted", "lowalign", "nullsection", "badname", "oddptr"):
        exe = str(root / (name + ".exe"))
        cases += [("%s %s" % (name, tool), tool, args) for tool, args in (
            ("fingerprint", {"exe": exe}), ("fingerprint", {"exe": exe, "detail": "sections"}), ("imports", {"exe": exe}),
            ("disasm", {"exe": exe, "address": "rva:0x1000", "count": 3}), ("bytes", {"exe": exe, "address": "rva:0x2000"}))]
    return [case for case in cases if case[1] in ALL_TOOLS]


# Corners the host answers differently on purpose: (label of `corner_cases`) -> (isError, the start of the host's text).
# An image `hy-pe` calls `Unsure` (a layout pefile reads its own way) is answered from hy-pe's lenient reading, not pefile's.
DIFFERS_HERE: dict[str, tuple[bool, str]] = {
    "unsorted fingerprint": (False, "# exe unsorted.exe "),
    "nullsection fingerprint": (False, "# exe nullsection.exe "),
    "nullsection imports": (False, "# exe nullsection.exe "),
    "nullsection disasm": (False, "# exe nullsection.exe "),
}

ALL_TOOLS: set = set(json.loads((REPOSITORY / "native" / "hydralysis-mcp" / "catalog.json").read_text(encoding="utf-8"))["tool_names"])

ENVELOPES = [
    ("parse error", b"{nope\n"),
    ("parse error, empty string key", b'{"a" 1}\n'),
    ("parse error, comma", b'{"a":1 "b":2}\n'),
    ("parse error, trailing comma", b'{"a":1,}\n'),
    ("parse error, array comma", b'[1 2]\n'),
    ("parse error, array trailing comma", b'[1,]\n'),
    ("parse error, extra data", b'{} {}\n'),
    ("parse error, value", b'{"a":}\n'),
    ("parse error, literal", b'nul\n'),
    ("parse error, minus", b'-\n'),
    ("parse error, number tail", b'01\n'),
    ("parse error, string", b'"abc\n'),
    ("parse error, control", b'"a\tb"\n'),
    ("parse error, escape", b'"\\q"\n'),
    ("parse error, short unicode", b'"\\u12"\n'),
    ("parse error, bad unicode", b'"\\u12zz  "\n'),
    ("parse error, bad low surrogate", b'"\\ud800\\uzzzz    "\n'),
    ("parse error, utf-8 start", b'\xff\n'),
    ("parse error, utf-8 continuation", b'"\xe2\x28"\n'),
    ("parse error, utf-8 end", b'"\xe2\x82\n'),
    ("parse error, non-ascii position", '{"\u00e9":}\n'.encode("utf-8")),
    ("parse error, bom", b'\xef\xbb\xbf{}\n'),
    ("null request", b'null\n'),
    ("number request", b'3\n'),
    ("not an object", b"[1]\n"),
    ("no method", b'{"jsonrpc":"2.0","id":1}\n'),
    ("method not a string", b'{"jsonrpc":"2.0","id":1,"method":3}\n'),
    ("params not an object", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":3}\n'),
    ("unknown method", b'{"jsonrpc":"2.0","id":1,"method":"nope"}\n'),
    ("ping", b'{"jsonrpc":"2.0","id":"p","method":"ping"}\n'),
    ("tools/list", b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'),
    ("resources/list", b'{"jsonrpc":"2.0","id":3,"method":"resources/list"}\n'),
    ("templates", b'{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}\n'),
    ("prompts/list", b'{"jsonrpc":"2.0","id":5,"method":"prompts/list"}\n'),
    ("unknown tool", b'{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}\n'),
    ("no tool name", b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{}}\n'),
    ("tool name number", b'{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":3}}\n'),
    ("tool name list", b'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":["a",1,null,true]}}\n'),
    ("tool name object", b'{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":{"a":1.5}}}\n'),
]

INITIALIZE = (b'{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18",'
              b'"clientInfo":{"name":"difftest/1"}}}\n')


def run(server: Pipe, requests: list[bytes]) -> list[bytes]:
    replies = []
    try:
        for raw in requests:
            reply = server.ask(raw)
            replies.append(b"<closed>" if reply is None else normalise(reply))
    finally:
        server.close()
    return replies


def requests_of(cases: list, start: int) -> list[bytes]:
    return [request_line(start + index, tool, arguments, omit_arguments=arguments is None)
            for index, (_, tool, arguments) in enumerate(cases)]


@needs_binary
class Differential(unittest.TestCase):
    maxDiff = 2000

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.mkdtemp(prefix="hydralysis-mcp-diff-")
        cls.root = Path(cls.temp) / "w"
        cls.workspace = Workspace(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.temp, ignore_errors=True)

    def compare(self, labels: list[str], expected: list[bytes], actual: list[bytes]) -> None:
        mismatches = [(label, left, right) for label, left, right in zip(labels, expected, actual) if left != right]
        report = "\n".join("%s\n  python: %r\n  native: %r" % (label, left[:1200], right[:1200]) for label, left, right in mismatches[:25])
        if os.environ.get("HYDRALYSIS_DIFF_REPORT"):
            Path(os.environ["HYDRALYSIS_DIFF_REPORT"]).write_text(
                "\n".join("%s\n  python: %r\n  native: %r" % item for item in mismatches), encoding="utf-8")
        self.assertEqual([], [item[0] for item in mismatches], "%d of %d differ\n%s" % (len(mismatches), len(labels), report))

    def recording(self) -> Recording:
        return Recording(self, relocate={"FOLDER": self.temp})

    def python_side(self, requests: list[bytes]) -> list[bytes]:
        self.workspace.rebuild()
        return run(python_server(self.workspace.environment(), self.root), requests)

    def both(self, requests: list[bytes], *, python_for_host: str | None = None) -> tuple[list[bytes], list[bytes]]:
        """Python's replies (recorded, `recordings`), then the host's. A request on a system image that changed since the recording
        is left out of both, by name (a Windows update changes the image; its copy is not ours to keep)."""
        recorded = self.recording().reference("replies", lambda: {"system_images": system_images(), "replies": self.python_side(requests)})
        expected = recorded["replies"]
        self.workspace.rebuild()
        env = self.workspace.environment()
        if python_for_host:
            env["HYDRALYSIS_PYTHON"] = python_for_host
        actual = run(native_host(env, self.root), requests)
        changed = changed_images(recorded["system_images"])
        if changed:
            left_out = {index for index, raw in enumerate(requests) if any(name.encode() in raw for name in changed)}
            print("\n%s: %d requests on changed system images %s are not compared" % (self.id(), len(left_out), sorted(changed)), file=sys.stderr)
            expected = [b"<changed system image>" if index in left_out else reply for index, reply in enumerate(expected)]
            actual = [b"<changed system image>" if index in left_out else reply for index, reply in enumerate(actual)]
        return expected, actual

    def test_initialize_and_envelopes(self):
        labels = ["initialize"] + [label for label, _ in ENVELOPES]
        self.compare(labels, *self.both([INITIALIZE] + [raw for _, raw in ENVELOPES], python_for_host=str(self.root / "no-python.exe")))

    def test_native_tools_with_no_python_at_all(self):
        cases = native_cases(self.root)
        requests = [INITIALIZE] + requests_of(cases, 100)
        labels = ["initialize"] + [case[0] for case in cases]
        self.compare(labels, *self.both(requests, python_for_host=str(self.root / "no-python.exe")))

    def test_address_maps_with_no_engine(self):
        """`hash:` and mapped `name:` selectors with no engine installed: `_settings()` refuses before a map is read, on the host too and with
        no Python. `test_mcp_differential_orch` compares the maps themselves, with an engine ready."""
        plain = self.root / "plain.exe"
        address = lambda selector, **others: {"exe": str(plain), "address": selector, **others}
        unmapped = [("hash, no map", address("hash:0x12")), ("name alone", address("name:")), ("hash alone", address("hash:")),
                    ("hash not hex", address("hash:12")), ("name, no map", address("name:nope"))]
        mapped = [("mapped name", address("name:Mapped", size=8)), ("mapped hash", address("hash:0x00AB", size=8)), ("spaced", address("  name:Mapped ", size=8)),
                  ("two maps agree", address("name:Both", size=8)), ("a conflict", address("name:Clash", size=8)), ("not in the maps", address("name:nope", size=8)),
                  ("hash not in the maps", address("hash:0xdead", size=8))]
        requests = [INITIALIZE] + [request_line(100 + n, "bytes", arguments) for n, (_, arguments) in enumerate(unmapped + mapped)]
        labels = ["initialize"] + [label for label, _ in unmapped + mapped]

        def with_maps(env: dict):
            from hydralysis import address_maps, pe
            digest = pe.Image(plain).fingerprint()["sha256"]
            settings = {"root": str(self.root / "data")}
            normalize = address_maps._normalize
            for number, rows in enumerate(([{"name": "Mapped", "hash": "0xab", "rva": "0x10"}, {"name": "Both", "rva": "0x20"}, {"name": "Clash", "rva": "0x30"}],
                                           [{"name": "Both", "rva": "0x20"}, {"name": "Clash", "rva": "0x40"}])):
                source = self.root / ("map%d.json" % number)
                source.write_text(json.dumps({"sha256": digest, "source": "a citation", "entries": rows}), encoding="utf-8")
                # the record names its source at the sealed path, not this run's
                with patch("hydralysis.address_maps._normalize", lambda raw, sha256, path: normalize(raw, sha256, SEALED / path.name)):
                    address_maps.import_map(settings, digest, str(source))
            return env
        recording = self.recording()

        def python_side():
            self.workspace.rebuild()
            return run(python_server(with_maps(self.workspace.environment()), self.root), requests)
        expected = recording.reference("replies", python_side)
        self.workspace.rebuild()
        env = self.workspace.environment()
        # the maps are imported by Python's `address_maps` (the files are recorded, and written back in replay)
        recording.tree("maps", self.root / "data" / "address-maps", lambda: with_maps(env), verbatim=True)
        env["HYDRALYSIS_PYTHON"] = str(self.root / "no-python.exe")
        self.compare(labels, expected, run(native_host(env, self.root), requests))

    def test_the_former_worker_corners_with_no_python(self):
        cases = corner_cases(self.root)
        requests = [INITIALIZE] + requests_of(cases, 100)
        labels = ["initialize"] + [case[0] for case in cases]
        expected, actual = self.both(requests, python_for_host=str(self.root / "no-python.exe"))
        kept = [index for index, label in enumerate(labels) if label not in DIFFERS_HERE]
        self.compare([labels[i] for i in kept], [expected[i] for i in kept], [actual[i] for i in kept])
        for label, reply in zip(labels, actual):
            if label in DIFFERS_HERE:
                with self.subTest(label=label):
                    result = json.loads(reply)["result"]
                    error, start = DIFFERS_HERE[label]
                    self.assertEqual(error, result["isError"], result)
                    self.assertTrue(result["content"][0]["text"].startswith(start), result["content"][0]["text"][:400])
        self.assertLessEqual(set(DIFFERS_HERE), set(labels), "a differing corner no longer in the list")

    def test_every_tool_refuses_arguments_that_are_not_an_object_and_bad_bounds(self):
        requests, labels = [INITIALIZE], ["initialize"]
        for tool in sorted(ALL_TOOLS):
            for label, arguments in (("list", [1]), ("text", "x"), ("false", False), ("zero", 0), ("limit", {"limit": 0}),
                                     ("count", {"count": 201}), ("size", {"size": True}), ("limit text", {"limit": "abc"}),
                                     ("limit null", {"limit": None})):
                labels.append("%s %s" % (tool, label))
                requests.append(request_line(len(requests) + 100, tool, arguments))
        self.compare(labels, *self.both(requests, python_for_host=str(self.root / "no-python.exe")))

    @unittest.skipUnless(sys.platform == "win32", "system images")
    def test_system_images(self):
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        requests, labels = [], []
        for name in ("kernel32.dll", "ntdll.dll", "user32.dll", "notepad.exe", "cmd.exe", "shell32.dll", "d3d11.dll"):
            exe = system / name
            if not exe.is_file():
                continue
            for tool, arguments in (("fingerprint", {}), ("fingerprint", {"detail": "sections"}), ("fingerprint", {"detail": "exports"}),
                                    ("imports", {"limit": 200}), ("strings", {"pattern": "Windows", "limit": 20}),
                                    ("sigscan", {"pattern": "48 89 5C 24", "limit": 20}),
                                    ("disasm", {"address": "rva:0x1000", "count": 40}), ("function", {"address": "rva:0x1000"}),
                                    ("inspect", {"address": "rva:0x1000"}), ("bytes", {"address": "rva:0x1000", "size": 64})):
                labels.append("%s %s %s" % (name, tool, arguments))
                requests.append(request_line(len(requests) + 100, tool, {"exe": str(exe), **arguments}))
        self.compare(labels, *self.both(requests))

    @needs_python("the help is generated from the Python implementation")
    def test_the_help_file_is_current(self):
        checked = subprocess.run([sys.executable, str(REPOSITORY / "tools" / "gen_mcp_help.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(0, checked.returncode, checked.stderr)


# --- no python.exe at all ------------------------------------------------------------------------------------------

class _Entry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def created_at(pid: int) -> int | None:
    """When the process started (FILETIME ticks); None when it cannot be asked (gone, or not ours to open)."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    kernel.GetProcessTimes.argtypes = (ctypes.c_void_p,) + (ctypes.POINTER(ctypes.c_ulonglong),) * 4
    handle = kernel.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        times = [ctypes.c_ulonglong() for _ in range(4)]
        return times[0].value if kernel.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]) else None
    finally:
        kernel.CloseHandle(handle)


def started_by(child: int, parent_created: int | None) -> bool:
    """A snapshot row's parent id is the id its creator had, and Windows reuses ids: a process that started before the parent
    (another test's, whose creator has ended and whose id this parent now has) is not its child. Unknown times count as a child."""
    if parent_created is None:
        return True
    child_created = created_at(child)
    return child_created is None or child_created >= parent_created


def children_of(pid: int) -> list[str]:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    names = []
    parent_created = created_at(pid)
    ok = kernel.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    while ok:
        if entry.th32ParentProcessID == pid and started_by(entry.th32ProcessID, parent_created):
            names.append(entry.szExeFile)
        ok = kernel.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    kernel.CloseHandle(wintypes.HANDLE(snapshot))
    return names


@needs_binary
@unittest.skipUnless(sys.platform == "win32", "uses the Windows process snapshot")
class NoPython(unittest.TestCase):
    def test_no_call_starts_a_process(self):
        """Every native case and every corner a Python worker used to answer, with a real interpreter named: none starts a child."""
        with tempfile.TemporaryDirectory(prefix="hydralysis-mcp-nopy-") as temp:
            root = Path(temp) / "w"
            workspace = Workspace(root)
            env = workspace.environment()
            env["HYDRALYSIS_PYTHON"] = sys.executable
            server = native_host(env, root)
            try:
                self.assertIn(b'"result"', server.ask(INITIALIZE))
                self.assertIn(b'"tools"', server.ask(b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'))
                self.assertEqual([], children_of(server.process.pid))
                for index, (_, tool, arguments) in enumerate(native_cases(root)[-120:] + corner_cases(root)):
                    self.assertIsNotNone(server.ask(request_line(index + 10, tool, arguments, omit_arguments=arguments is None)))
                    self.assertEqual([], children_of(server.process.pid), tool)
                # A regular expression only Python's `re` read is native too (`hy_query::pyre`).
                answered = server.ask(request_line(9000, "strings", {"exe": str(root / "plain.exe"), "pattern": "(?i)hello"}))
                self.assertIn(b'"result"', answered)
                self.assertEqual([], children_of(server.process.pid))
            finally:
                server.close()


if __name__ == "__main__":
    unittest.main()
