"""The `runtime` tool of an x64 session: the native host against the Python server, and proof the host starts no Python.

Python here runs in Rust mode (`HYDRALYSIS_IMPL=rust`), with the Rust device and no Frida: the same agent in the same target, so what
is compared is the tool's layer, every reply by label. Frida itself cannot be compared here: it is not installed in a test root, and
the agent it would load is not this one. What differs per run is masked by key (`MASKED`) and by pattern (`PATTERNS`); everything
else of every reply must be equal, refusals included.

Each scenario runs from the same paths, rebuilt, once for each server, and a third time on a host whose Python does not exist, whose
every process is listed after every call.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from ctypes import wintypes
from pathlib import Path

from recordings import Recording, needs_python, replaying
from test_mcp_differential import BINARY, INITIALIZE, Pipe, Workspace, _Entry, created_at, end_process, is_process, request_line, started_by
from test_mcp_native import REPOSITORY, SOURCE

HY_FIXTURE = REPOSITORY / "target" / "release" / "hy-fixture.exe"
PACKAGED_DLL = SOURCE / "hydralysis" / "bin" / "hy_agent_dll.dll"
NATIVE_PYD = SOURCE / "hydralysis" / "_native.pyd"
MARKER = b"HYDRALYSIS_FIXTURE_ONLY"
PYTHON_NAMES = {"python.exe", "pythonw.exe", "py.exe"}
# The extension is what the Python side runs on; in replay there is no Python side.
READY = sys.platform == "win32" and Path(BINARY).is_file() and HY_FIXTURE.is_file() and PACKAGED_DLL.is_file() and (replaying() or NATIVE_PYD.is_file())
WHY = "needs target/release/hydralysis.exe and hy-fixture.exe and the packaged runtime: python tools/build_native.py --fixtures"

# A key whose value differs per run, or per process, whatever the implementation.
MASKED = {"t_ms", "session", "owner", "pid", "target_created_ms", "created_ms", "started_ms", "ended_ms", "at_ms", "since", "log", "worker", "address",
          "base", "pointer", "pc", "thread", "id", "head", "hash", "prev", "t", "times", "hook_id", "capture", "from_capture", "start_hash",
          "end_hash", "snapshot", "taken_at_ms", "log_head", "stack", "return_address", "context", "backtrace", "dr7", "tid", "threads_read",
          "unset", "attempts", "script", "unloaded", "group_id", "port", "next_after", "last_sequence", "sequence", "n", "from_sequence",
          "to_sequence", "records", "messages_seen", "scripts", "paused_hooks", "seq", "recorded_at", "ms", "hooks_at_start_ids", "at",
          # deliberate: the hash of a probe's parameters here, of its generated script in Python (PORTING.md)
          "script_sha256"}
PATTERNS = ((re.compile(r"snap_[0-9a-f]{64}"), "<SNAP>"), (re.compile(r"cap_[0-9a-f]{64}"), "<CAP>"), (re.compile(r"\b[0-9a-f]{32}\b"), "<ID>"),
            (re.compile(r"rusticre:\d+"), "rusticre:<PID>"), (re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d"), "<TIME>"),
            (re.compile(r"\bpid \d+"), "pid <PID>"), (re.compile(r"\b0x[0-9a-f]{9,16}\b"), "<ADDRESS>"),
            (re.compile(r"\b[0-9a-f]{12}\b"), "<SHORT-ID>"))


def stable_apart(rows):
    """ROWS with every `stable_sha256` masked, and the hashes in their order. A snapshot's stable hash covers what the fixture's
    memory held (its regions, how many and how big), which differs between two runs of the fixture: a recording holds it masked.
    Where Python runs (live, record) the hashes are still compared, Python's with the host's, in their order."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if key == "stable_sha256" and isinstance(item, str) and item != "<STABLE_SHA256>":
                    found.append(item)
                    out[key] = "<STABLE_SHA256>"
                else:
                    out[key] = walk(item)
            return out
        if isinstance(value, (list, tuple)):
            return type(value)(walk(item) for item in value)
        return value
    return walk(rows), found


def masked(value, root: str, extra=()):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "arguments" and isinstance(item, list):      # the first is what the fixture passes; the rest is whatever the registers held
                out[key] = item[:1]
            else:
                out[masked(key, root)] = "<MASKED>" if key in MASKED or key in extra else masked(item, root, extra)
        return out
    if isinstance(value, list):
        return [masked(item, root, extra) for item in value]
    if isinstance(value, str):
        text = value.replace(root, "<ROOT>").replace(root.replace("\\", "\\\\"), "<ROOT>")
        for pattern, replacement in PATTERNS:
            text = pattern.sub(replacement, text)
        return text
    return value


def paths_apart(left, right, at: str = "") -> list[str]:
    """Where two replies differ, for a report that can be read."""
    if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)) and len(left) == len(right):
        return [line for index, (a, b) in enumerate(zip(left, right)) for line in paths_apart(a, b, "%s/%d" % (at, index))]
    if isinstance(left, dict) and isinstance(right, dict):
        if list(left) != list(right):
            return ["%s keys: python %s native %s" % (at, list(left), list(right))]
        return [line for key in left for line in paths_apart(left[key], right[key], "%s/%s" % (at, key))]
    if left == right:
        return []
    return ["%s: python %s native %s" % (at, json.dumps(left)[:400], json.dumps(right)[:400])]


def image_of(pid: int) -> str | None:
    """The file a process runs from; None when it cannot be asked."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    kernel.QueryFullProcessImageNameW.argtypes = (ctypes.c_void_p, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
    handle = kernel.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        text = ctypes.create_unicode_buffer(size.value)
        return text.value if kernel.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size)) else None
    finally:
        kernel.CloseHandle(handle)


def gone(pid: int) -> bool:
    """The process has ended since the snapshot: no process has the id any more, or the one that has it has exited. Any other
    answer (a process that cannot be opened for another reason) is not taken as gone."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    kernel.WaitForSingleObject.argtypes = (ctypes.c_void_p, wintypes.DWORD)
    handle = kernel.OpenProcess(0x00100000 | 0x1000, False, pid)   # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ctypes.get_last_error() == 87   # ERROR_INVALID_PARAMETER: no process has this id
    try:
        return kernel.WaitForSingleObject(handle, 0) == 0   # WAIT_OBJECT_0: it has exited
    finally:
        kernel.CloseHandle(handle)


def processes_of_this_test(root: Path) -> list[tuple[int, int, str]]:
    """The process table without what runs from a known other folder: every test's target is called fixture.exe, and other tests run
    at the same time. One whose file cannot be asked for stays in, so a target of this test is never left out, unless it has ended
    since the snapshot: another test's target that exits between the snapshot and the question is no target left by this one."""
    inside = os.path.normcase(os.path.realpath(root)) + os.sep

    def elsewhere(pid):
        image = image_of(pid)
        if image is None:
            return gone(pid)
        return not os.path.normcase(os.path.realpath(image)).startswith(inside)
    return [row for row in snapshot_processes() if not (row[2].lower() == "fixture.exe" and elsewhere(row[0]))]


def snapshot_processes() -> list[tuple[int, int, str]]:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    rows = []
    more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
    while more:
        rows.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
        more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    kernel.CloseHandle(snapshot)
    return rows


def descendants(pid: int) -> list[str]:
    """Every process under PID, by name. A worker outlives nothing here: the tests detach before they ask. A row whose parent id
    is reused (it started before the process that now has that id) is not under PID (`started_by`)."""
    rows = snapshot_processes()
    found, frontier = [], {pid: created_at(pid)}
    while frontier:
        below = [row for row in rows if row[1] in frontier and row[0] not in frontier and started_by(row[0], frontier[row[1]])]
        frontier = {row[0]: created_at(row[0]) for row in below}
        found += [row[2] for row in below]
    return found


def alive(pid: int) -> bool:
    return any(row[0] == pid for row in snapshot_processes())


class Root(Workspace):
    """The test workspace plus the targets: a marked fixture (fixture mode) and an unmarked one (authorized mode)."""

    FIXTURE = HY_FIXTURE
    STAMP_ARCH = "x64"

    def rebuild(self) -> None:
        super().rebuild()
        self.marked = self.root / "fixture.exe"
        self.plain = self.root / "plainfix.exe"
        shutil.copyfile(self.FIXTURE, self.plain)
        self.marked.write_bytes(self.FIXTURE.read_bytes() + MARKER)
        self.digest = hashlib.sha256(self.marked.read_bytes()).hexdigest()
        self.plain_digest = hashlib.sha256(self.plain.read_bytes()).hexdigest()
        info = subprocess.run([str(self.marked), "info"], capture_output=True, text=True, timeout=60).stdout
        # The system's application-compatibility check maps apphelp.dll into the first run of a file it has not seen: this run is that one.
        subprocess.run([str(self.plain), "info"], capture_output=True, timeout=60)
        fields = dict(word.split("=", 1) for word in info.split())
        self.site_rva, self.cell_rva = int(fields["RVA"], 16), int(fields["CELL"], 16)
        self.prologue = " ".join(fields["BYTES"][i:i + 2].upper() for i in range(0, 16, 2))

    def settings(self, **values) -> None:
        (self.root / "data" / "backend.json").write_text(json.dumps({"runtime_idle_s": 120, **values}), encoding="utf-8")

    def stamp(self) -> None:
        folder = self.root / "data" / "watch-stamps"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = {"result": "pass", "arch": self.STAMP_ARCH, "fixture_sha256": self.digest, "frida": "17.24.3", "iterations": 100}
        (folder / (self.STAMP_ARCH + ".json")).write_text(json.dumps(stamp), encoding="utf-8")

    def clear_stamp(self) -> None:
        (self.root / "data" / "watch-stamps" / (self.STAMP_ARCH + ".json")).unlink(missing_ok=True)


class Script:
    """One server through one scenario: every reply, masked, by label."""

    def __init__(self, server: Pipe, root: Root, after_each=None):
        self.server, self.root, self.after_each = server, root, after_each
        self.rows: list[tuple[str, bool, object]] = []
        self.number = 100
        self.pids: set[int] = set()
        self.owned: list[tuple[str, str]] = []

    def ask(self, arguments):
        self.number += 1
        reply = json.loads(self.server.ask(request_line(self.number, "runtime", arguments), timeout=90))
        result = reply.get("result")
        if result is None:
            return True, reply
        text = result["content"][0]["text"]
        try:
            value = json.loads(text)
        except ValueError:
            value = text
        if self.after_each:
            self.after_each(str(arguments.get("action")) if isinstance(arguments, dict) else "?")
        return bool(result.get("isError")), value

    def raw(self, label: str, arguments):
        refused, value = self.ask(arguments)
        self.rows.append((label, refused, masked(value, str(self.root.root))))
        return value

    def call(self, label: str, action: str, options=None, *, mask=()):
        refused, value = self.ask({"action": action, "options": options if options is not None else {}})
        self.rows.append((label, refused, masked(value, str(self.root.root), mask)))
        return value

    def quiet(self, action: str, options=None):
        return self.ask({"action": action, "options": options or {}})

    def note(self, label: str, value) -> None:
        self.rows.append((label, False, value))

    def spawn(self, label: str, exe: Path, digest: str, *argv):
        started = self.call(label, "spawn", {"exe": str(exe), "sha256": digest, "argv": [str(a) for a in argv]})
        if not isinstance(started, dict) or "session" not in started:
            raise AssertionError("%s: %r" % (label, started))
        self.pids.add(started["pid"])
        self.owned.append((started["session"], started["owner"]))
        return started["session"]

    def until(self, what: str, test, timeout: float = 30.0):
        end = time.monotonic() + timeout
        last = None
        while time.monotonic() < end:
            last = test()
            if last:
                return last
            time.sleep(0.05)
        raise AssertionError("never: %s (%r)" % (what, last))

    def gone(self, session: str) -> None:
        """The worker answers its detach and then exits: a call in between races it, in either implementation."""
        self.until("the worker exits", lambda: (lambda status: isinstance(status, dict) and status.get("worker_alive") is False)(
            self.quiet("status", {"session": session})[1]))

    def finish(self) -> None:
        for session, owner in self.owned:
            try:
                self.quiet("detach", {"session": session, "owner": owner, "force_tainted": True})
                self.gone(session)      # a worker that is still leaving holds its log open
            except Exception:  # noqa: BLE001 - cleanup of a run that already failed
                pass
        for pid in self.pids:
            if alive(pid):
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass


def refusals_with_no_session(s: Script) -> None:
    root, bad = s.root, "f" * 32
    s.raw("no arguments", None)
    s.raw("empty arguments", {})
    s.raw("no action", {"options": {}})
    s.raw("action null", {"action": None})
    s.raw("action a list", {"action": ["status"]})
    s.raw("action not text, options not an object", {"action": 1, "options": [1]})
    s.raw("action not text", {"action": 1, "options": {}})
    s.call("unknown action", "nope")
    s.raw("options not an object", {"action": "status", "options": [1]})
    s.raw("options text", {"action": "status", "options": "x"})
    s.raw("options false", {"action": "status", "options": False})
    s.raw("options null", {"action": "status", "options": None})
    s.call("status needs a session", "status")
    s.call("status bad session", "status", {"session": "ABC"})
    s.call("status of a session nobody knows", "status", {"session": bad})
    s.call("detach of a session nobody knows", "detach", {"session": bad})
    s.call("modules of a session nobody knows", "modules", {"session": bad})
    s.call("compare in a session nobody knows", "compare", {"session": bad, "a": "x"})
    s.call("compare bad other session", "compare", {"session": bad, "other_session": "x"})
    s.call("compare snapshot not there", "compare", {"session": bad, "a": "snap_" + "a" * 64, "b": "snap_" + "a" * 64})
    s.call("snapshot list of nothing", "snapshot", {"session": bad, "op": "list"})
    s.call("capture list of nothing", "capture", {"session": bad, "op": "list"})
    s.call("capture read of nothing", "capture", {"session": bad, "op": "read"})
    s.call("capture verify of nothing", "capture", {"session": bad, "op": "verify"})
    s.call("processes limit 0", "processes", {"limit": 0})
    s.call("processes limit text", "processes", {"limit": "x"})
    s.call("processes one", "processes", {"limit": 1}, mask=("processes", "total", "truncated"))
    fixture = str(root.marked)
    good = {"exe": fixture, "sha256": root.digest}
    s.call("spawn unknown option", "spawn", {**good, "bad": 1})
    s.call("attach unknown option", "attach", {**good, "argv": []})
    s.call("spawn no exe", "spawn")
    s.call("spawn no such exe", "spawn", {"exe": str(root.root / "none.exe"), "sha256": root.digest})
    s.call("spawn no hash", "spawn", {"exe": fixture})
    s.call("spawn short hash", "spawn", {"exe": fixture, "sha256": "ab"})
    s.call("spawn wrong hash", "spawn", {"exe": fixture, "sha256": "0" * 64})
    s.call("spawn bad argv", "spawn", {**good, "argv": "x"})
    s.call("spawn bad cwd", "spawn", {**good, "cwd": "relative"})
    s.call("spawn bad env", "spawn", {**good, "env": {"A=B": "x"}})
    s.call("attach no pid", "attach", good)
    s.call("attach bool pid", "attach", {**good, "pid": True})
    s.call("attach of another program", "attach", {**good, "pid": os.getpid()})


def probes_and_captures(s: Script) -> None:
    root = s.root
    go = root.root / "go"
    session = s.spawn("spawn", root.marked, root.digest, "hits", 5, go)
    name, digest = root.marked.name, root.digest
    site = {"session": session, "module": name, "rva": hex(root.site_rva), "sha256": digest}
    good = {**site, "expect": root.prologue, "limit": 3}
    s.call("status paused", "status", {"session": session}, mask=("events",))
    s.call("status bad limit", "status", {"session": session, "limit": 0})
    s.call("status bad after", "status", {"session": session, "after": -1})
    s.call("modules limit", "modules", {"session": session, "limit": 0})
    s.call("modules one", "modules", {"session": session, "limit": 1}, mask=("total", "truncated"))
    s.call("threads limit", "threads", {"session": session, "limit": 201})
    s.call("threads one", "threads", {"session": session, "limit": 1}, mask=("threads", "total", "truncated"))
    s.call("read by rva", "read", {"session": session, "module": name, "rva": hex(root.site_rva), "size": 8})
    s.call("read size", "read", {"session": session, "module": name, "rva": "0x0", "size": 0})
    s.call("read both", "read", {"session": session, "module": name, "address": "0x1000"})
    s.call("read no module", "read", {"session": session})
    s.call("read outside", "read", {"session": session, "module": name, "rva": "0xfffffff"})
    s.call("read bad rva", "read", {"session": session, "module": name, "rva": "zz"})
    s.call("read wrong hash", "read", {"session": session, "module": name, "rva": "0x0", "sha256": "0" * 64})
    s.call("read overflow", "read", {"session": session, "address": hex((1 << 64) - 1), "size": 64})
    s.call("read bad address", "read", {"session": session, "address": "zz"})
    fields = [{"name": "first", "offset": 0, "type": "u32"}, {"name": "raw", "offset": 4, "type": "bytes", "size": 4}]
    s.call("read typed by layout", "read", {"session": session, "module": name, "rva": hex(root.site_rva), "size": 8, "layout": fields,
                                             "type_name": "Declared", "layout_source": {"by": "test"}})
    s.call("read bad layout", "read", {"session": session, "module": name, "rva": "0x0", "layout": 1})
    s.call("read bad layout field", "read", {"session": session, "module": name, "rva": "0x0", "layout": [{"name": "x", "offset": 0, "type": "nope"}]})
    s.call("patches no rows", "patches", {"session": session})
    s.call("patches clean", "patches", {"session": session, "rows": [{"module": name, "rva": hex(root.site_rva), "size": 8, "name": "site"}]})
    s.call("patches size", "patches", {"session": session, "rows": [{"module": name, "rva": "0x0", "size": 65}]})
    s.call("patches row not an object", "patches", {"session": session, "rows": [1]})
    s.call("wrong owner", "observe", {**good, "owner": "wrong"})
    s.call("observe no hash", "observe", {"session": session, "module": name, "rva": hex(root.site_rva), "expect": root.prologue})
    s.call("observe no expect", "observe", site)
    s.call("observe mismatch", "observe", {**good, "expect": "00 00 00 00 00"})
    s.call("observe limit", "observe", {**good, "limit": 0})
    s.call("observe bad capture", "observe", {**good, "capture": 1})
    s.call("observe sample for a break", "break", {**good, "sample": {}})
    s.call("observe bad sample", "observe", {**good, "sample": {"window_s": 0}, "capture": [{"arg": 0, "size": 4, "as": "u32"}]})
    s.call("observe bad convention", "observe", {**good, "convention": "pascal"})
    s.call("observe no such export", "observe", {"session": session, "module": name, "export": "nope", "sha256": digest})
    s.call("resume", "resume", {"session": session})
    s.call("resume twice", "resume", {"session": session})
    s.call("continue a hook that is not paused", "continue", {"session": session, "hook_id": "x"})
    s.call("continue nothing", "continue", {"session": session})
    s.call("unload nothing", "unload", {"session": session})
    captures = [{"arg": 0, "as": "u64", "label": "index"}]
    hook = s.call("observe", "observe", {**good, "capture": captures})["hook_id"]
    s.call("capture bad option", "capture", {"session": session, "op": "start", "nope": 1})
    s.call("capture bad op", "capture", {"session": session, "op": "nope"})
    s.call("capture bad name", "capture", {"session": session, "op": "start", "name": ".bad"})
    s.call("capture stop none open", "capture", {"session": session, "op": "stop"})
    s.call("capture start", "capture", {"session": session, "op": "start", "name": "win"})
    s.call("capture start twice", "capture", {"session": session, "op": "start"})
    s.call("capture stop wrong", "capture", {"session": session, "op": "stop", "capture": "other"})
    s.call("capture read while open", "capture", {"session": session, "op": "read", "name": "win", "limit": 0})
    go.write_text("go", encoding="utf-8")

    def counted():
        _, counters = s.quiet("capture", {"session": session, "op": "counters"})
        return (counters.get("hooks", {}).get(hook) or {}).get("seen") == 5

    s.until("all five hits counted", counted)
    time.sleep(0.3)
    s.call("capture counters", "capture", {"session": session, "op": "counters"}, mask=("counters", "log"))
    s.call("status has the hook", "status", {"session": session, "limit": 200})
    s.call("capture stop", "capture", {"session": session, "op": "stop", "capture": "win"})
    s.call("capture read", "capture", {"session": session, "op": "read", "capture": "win", "limit": 200})
    s.call("capture read page", "capture", {"session": session, "op": "read", "capture": "win", "limit": 1})
    s.call("capture read bad limit", "capture", {"session": session, "op": "read", "capture": "win", "limit": 0})
    s.call("capture verify", "capture", {"session": session, "op": "verify", "capture": "win"})
    s.call("capture verify log", "capture", {"session": session, "op": "verify"})
    s.call("capture list", "capture", {"session": session, "op": "list"})
    s.call("unload wrong", "unload", {"session": session, "hook_id": "x"})
    s.call("unload", "unload", {"session": session, "hook_id": hook})
    s.call("unload twice", "unload", {"session": session, "hook_id": hook})
    s.call("snapshot bad option", "snapshot", {"session": session, "nope": 1})
    s.call("snapshot bad op", "snapshot", {"session": session, "op": "x"})
    s.call("snapshot bad name", "snapshot", {"session": session, "name": ".x"})
    s.call("snapshot bad regions", "snapshot", {"session": session, "regions": 1})
    s.call("snapshot bad modules limit", "snapshot", {"session": session, "modules_limit": 0})
    s.call("snapshot bad hash modules", "snapshot", {"session": session, "hash_modules": 1})
    s.call("snapshot bad region", "snapshot", {"session": session, "regions": [1]})
    s.call("snapshot unknown region field", "snapshot", {"session": session, "regions": [{"name": "a", "nope": 1}]})
    s.call("snapshot region no name", "snapshot", {"session": session, "regions": [{"size": 4}]})
    s.call("snapshot region size", "snapshot", {"session": session, "regions": [{"name": "a", "size": 0}]})
    s.call("snapshot region twice", "snapshot", {"session": session, "regions": [{"name": "a", "module": name, "rva": "0x0", "size": 4, "sha256": digest},
                                                                                  {"name": "a", "module": name, "rva": "0x0", "size": 4, "sha256": digest}]})
    region = {"name": "cell", "module": name, "rva": hex(root.cell_rva), "size": 8, "sha256": digest, "layout": [{"name": "value", "offset": 0, "type": "u64"}]}
    unread = {"name": "gone", "address": "0x10", "size": 4}
    first = s.call("snapshot", "snapshot", {"session": session, "name": "one", "regions": [region, unread]}, mask=("modules", "counters", "threads"))
    second = s.call("snapshot again", "snapshot", {"session": session, "name": "two", "regions": [region]}, mask=("modules", "counters", "threads"))
    s.call("snapshot list", "snapshot", {"session": session, "op": "list"}, mask=("stable_sha256",))
    a, b = first["snapshot"], second["snapshot"]
    s.call("compare", "compare", {"session": session, "a": a, "b": b}, mask=("a", "b", "stable_sha256"))
    s.call("compare predicate", "compare", {"session": session, "a": a, "b": b, "predicates": [{"path": "name", "op": "changed"}, {"path": "version", "op": "unchanged"}]},
           mask=("a", "b", "stable_sha256"))
    s.call("compare bad predicate", "compare", {"session": session, "a": a, "b": b, "predicates": [{"path": "x", "op": "nope"}]})
    s.call("compare bad mask", "compare", {"session": session, "a": a, "b": b, "mask": 1})
    s.call("compare unknown option", "compare", {"session": session, "a": a, "b": b, "nope": 1})
    s.call("observe x86 convention", "observe", {**good, "convention": "thiscall"})     # last: a 32-bit target takes it (test_runtime_x86.py)
    s.call("detach", "detach", {"session": session})
    s.gone(session)
    s.call("status after detach", "status", {"session": session}, mask=("state",))
    s.call("modules after detach", "modules", {"session": session})
    s.call("capture list after detach", "capture", {"session": session, "op": "list"})
    s.call("compare after detach", "compare", {"session": session, "a": a, "b": b}, mask=("a", "b", "stable_sha256"))
    s.owned.clear()


def breakpoints(s: Script) -> None:
    root = s.root
    session = s.spawn("spawn pause", root.marked, root.digest, "pause")
    pid = next(iter(p for p in s.pids if alive(p)))
    good = {"session": session, "module": root.marked.name, "rva": hex(root.site_rva), "sha256": root.digest, "expect": root.prologue, "limit": 3}
    s.call("break", "break", good)
    s.call("resume into the break", "resume", {"session": session})

    def parked():
        _, status = s.quiet("status", {"session": session})
        return status.get("paused_hooks")

    hook = s.until("the break parks", parked)[0]
    s.call("break event", "status", {"session": session, "limit": 200}, mask=("spawn_paused",))
    s.call("capture counters while parked", "capture", {"session": session, "op": "counters"}, mask=("counters", "log"))
    s.call("continue wrong", "continue", {"session": session, "hook_id": "x"})
    s.call("continue", "continue", {"session": session, "hook_id": hook}, mask=("state",))      # the target may already have run to its end
    s.until("the target goes on and exits", lambda: not alive(pid))
    s.note("target exited after continue", True)
    s.until("the session sees it", lambda: s.quiet("status", {"session": session})[1].get("detached"))
    s.call("resume after exit", "resume", {"session": session})
    s.call("detach after exit", "detach", {"session": session})
    s.gone(session)
    s.owned.clear()
    # c: a paused spawn given up on is resumed, or it would stay suspended for good.
    session = s.spawn("spawn to give up on", root.marked, root.digest, "pause")
    pid = max(s.pids, key=lambda p: alive(p))
    s.call("detach a paused spawn", "detach", {"session": session})
    s.gone(session)
    s.until("the resumed target runs to its end", lambda: not alive(pid))
    s.note("a paused spawn detached runs to its end", True)
    s.owned.clear()


def memory_writes(s: Script) -> None:
    root = s.root
    name, digest = root.marked.name, root.digest
    session = s.spawn("spawn for writes", root.marked, digest, "hits", 1, root.root / "never")
    s.call("resume", "resume", {"session": session})
    cell = {"session": session, "module": name, "rva": hex(root.cell_rva)}
    before = s.call("read the cell", "read", {**cell, "size": 8})["bytes"]
    other = "11 22 33 44 55 66 77 88"
    change = {**cell, "reason": "a test changes this cell", "expect": before, "bytes": other}
    s.call("write not listed", "write", change)
    s.call("watch not listed", "watch", {"session": session})
    root.settings(runtime_fixture_sha256=[digest])
    s.call("write bad op", "write", {**change, "op": "x"})
    s.call("write no reason", "write", {**cell, "expect": before, "bytes": other})
    s.call("write short reason", "write", {**change, "reason": "short"})
    s.call("write bad hex", "write", {**change, "bytes": "zz"})
    s.call("write too long", "write", {**change, "bytes": " ".join(["00"] * 65)})
    s.call("write lengths differ", "write", {**change, "bytes": "00"})
    s.call("write both", "write", {**change, "address": "0x1000"})
    s.call("write bad address", "write", {"session": session, "address": "zz", "reason": change["reason"], "expect": before, "bytes": other})
    s.call("write unmapped", "write", {"session": session, "address": "0x10", "reason": change["reason"], "expect": before, "bytes": other})
    s.call("write over the top", "write", {"session": session, "address": hex((1 << 64) - 1), "reason": change["reason"], "expect": before, "bytes": other})
    s.call("write mismatch", "write", {**change, "expect": "99 99 99 99 99 99 99 99"})
    s.call("write in code", "write", {"session": session, "module": name, "rva": hex(root.site_rva), "reason": change["reason"], "expect": root.prologue, "bytes": root.prologue})
    s.call("write", "write", change)
    s.call("the write is there", "read", {**cell, "size": 8})
    log = s.call("write log", "write", {"session": session, "op": "log"})
    s.call("status counts writes", "status", {"session": session, "limit": 1}, mask=("events", "truncated"))
    s.call("undo unknown", "write", {"session": session, "op": "undo", "id": "x"})
    entry = log["writes"][0]["id"]
    s.call("undo", "write", {"session": session, "op": "undo", "id": entry})
    s.call("the undo is there", "read", {**cell, "size": 8})
    s.call("undo twice", "write", {"session": session, "op": "undo", "id": entry})
    s.call("write again", "write", change)
    s.call("change behind it", "write", {**cell, "reason": change["reason"], "expect": other, "bytes": "01 01 01 01 01 01 01 01"})
    s.call("undo the middle one", "write", {"session": session, "op": "undo", "id": s.quiet("write", {"session": session, "op": "log"})[1]["writes"][1]["id"]})
    s.call("write log after", "write", {"session": session, "op": "log"})
    s.call("detach writes", "detach", {"session": session})
    s.gone(session)
    s.owned.clear()
    for pid in list(s.pids):
        if alive(pid):
            os.kill(pid, signal.SIGTERM)
    root.settings()


def authorized_targets(s: Script) -> None:
    root = s.root
    name, digest = root.plain.name, root.plain_digest
    root.settings(runtime_fixture_sha256=[digest])
    session = s.spawn("spawn unmarked", root.plain, digest, "hits", 1, root.root / "never")
    s.call("resume", "resume", {"session": session})
    cell = {"session": session, "module": name, "rva": hex(root.cell_rva)}
    before = s.call("read the cell", "read", {**cell, "size": 8})["bytes"]
    change = {**cell, "reason": "a test changes this cell", "expect": before, "bytes": before}
    s.call("listed but not marked", "write", change)
    s.call("watch listed but not marked", "watch", {"session": session})
    allowed = {"sha256": digest, "actions": ["write"], "max_size": 8,
               "ranges": [{"module": name, "rva_start": hex(root.cell_rva), "rva_end": hex(root.cell_rva + 8)}]}
    root.settings(runtime_authorized_targets=[{"sha256": "0" * 64, "actions": ["write"], "max_size": 8, "ranges": allowed["ranges"]}])
    s.call("another build is authorized", "write", change)
    root.settings(runtime_authorized_targets=[{"sha256": digest}])
    s.call("a broken authorization", "write", change)
    root.settings(runtime_authorized_targets=[allowed])
    s.call("authorized write", "write", change)
    s.call("authorized log", "write", {"session": session, "op": "log"})
    s.call("outside the range", "write", {**change, "rva": hex(root.cell_rva + 8)})
    s.call("watch without a stamp", "watch", {"session": session, "op": "arm", "reason": "watching this cell", **{k: cell[k] for k in ("module", "rva")}, "size": 8})
    s.call("authorized watch list", "watch", {"session": session})
    s.call("detach authorized", "detach", {"session": session})
    s.gone(session)
    s.owned.clear()
    for pid in list(s.pids):
        if alive(pid):
            os.kill(pid, signal.SIGTERM)
    root.settings()


def watches(s: Script) -> None:
    root = s.root
    name, digest = root.marked.name, root.digest
    root.settings(runtime_fixture_sha256=[digest])
    session = s.spawn("spawn for a watch", root.marked, digest, "watch", 4000)
    cell = {"session": session, "module": name, "rva": hex(root.cell_rva)}
    arm = {**cell, "op": "arm", "reason": "watching this cell", "size": 8, "limit": 3}
    s.call("watch list empty", "watch", {"session": session})
    s.call("watch bad op", "watch", {"session": session, "op": "x"})
    s.call("arm without a stamp", "watch", arm)
    root.stamp()
    s.call("arm short reason", "watch", {**arm, "reason": "short"})
    s.call("arm bad size", "watch", {**arm, "size": 3})
    s.call("arm bad access", "watch", {**arm, "access": "read"})
    s.call("arm bad limit", "watch", {**arm, "limit": 0})
    s.call("arm unaligned", "watch", {**arm, "rva": hex(root.cell_rva + 1)})
    s.call("arm in code", "watch", {**arm, "rva": hex(root.site_rva & ~7), "size": 8})
    s.call("arm unmapped", "watch", {"session": session, "op": "arm", "reason": arm["reason"], "address": "0x10", "size": 8})
    s.call("rearm unknown", "watch", {"session": session, "op": "rearm", "watch": "x"})
    s.call("disarm unknown", "watch", {"session": session, "op": "disarm", "watch": "x"})
    armed = s.call("arm", "watch", arm, mask=("threads",))
    watch = armed["watch"]["id"]
    s.call("status names the watch", "status", {"session": session, "limit": 1}, mask=("events", "truncated"))
    s.call("resume", "resume", {"session": session})

    def full():
        _, listed = s.quiet("watch", {"session": session})
        if not isinstance(listed, dict):
            raise AssertionError("the watch list failed: %s" % listed)
        return any(row.get("id") == watch and row.get("seen", 0) >= 5 for row in listed.get("watches") or [])

    s.until("the five writes of the first thread are seen", full)
    time.sleep(0.2)
    s.call("watch list", "watch", {"session": session}, mask=("threads", "failed"))
    s.call("hits in the log", "status", {"session": session, "limit": 200}, mask=("spawn_paused",))
    s.call("rearm", "watch", {"session": session, "op": "rearm", "watch": watch}, mask=("threads", "added", "seen"))
    s.call("disarm", "watch", {"session": session, "op": "disarm", "watch": watch}, mask=("threads", "still_enabled", "seen"))
    s.call("disarm again", "watch", {"session": session, "op": "disarm", "watch": watch}, mask=("threads", "still_enabled", "seen"))
    s.call("rearm a clear one", "watch", {"session": session, "op": "rearm", "watch": watch})
    s.call("detach after the watch", "detach", {"session": session})
    s.gone(session)
    s.owned.clear()
    root.clear_stamp()
    root.settings()
    for pid in list(s.pids):
        if alive(pid):
            os.kill(pid, signal.SIGTERM)


SCENARIOS = {"refusals": refusals_with_no_session, "probes": probes_and_captures, "breakpoints": breakpoints, "writes": memory_writes,
             "authorized": authorized_targets, "watches": watches}


def pe_stamp(data: bytes) -> str:
    """The COFF header's TimeDateStamp as a reply shows it (`0x...`). The build links with /Brepro, so it is a hash of the image."""
    header = int.from_bytes(data[0x3C:0x40], "little")
    return hex(int.from_bytes(data[header + 8:header + 12], "little"))


def built_values(fixture: Path = HY_FIXTURE, library: Path = PACKAGED_DLL) -> dict:
    """What a reply can hold of this machine's build (the fixture's and the agent library's digests, the fixture's PE stamp):
    relocated in a recording, so a recording stands for any build of the fixture."""
    data = fixture.read_bytes()
    return {"FIXTURE_SHA256": hashlib.sha256(data + MARKER).hexdigest(), "PLAIN_FIXTURE_SHA256": hashlib.sha256(data).hexdigest(),
            "AGENT_SHA256": hashlib.sha256(library.read_bytes()).hexdigest(), "FIXTURE_STAMP": pe_stamp(data)}


def python_rust_mode(env: dict, cwd: Path) -> Pipe:
    return Pipe([sys.executable, "-X", "utf8", "-P", "-c", "from hydralysis.mcp import Server; Server().serve()"],
                {**env, "HYDRALYSIS_IMPL": "rust"}, cwd)


def native(env: dict, cwd: Path) -> Pipe:
    return Pipe([str(BINARY), "mcp"], env, cwd)


@unittest.skipUnless(READY, WHY)
class WorkersEnd(unittest.TestCase):
    """What ends a worker nobody detached: the harness when a test fails, the idle limit when a host just goes away."""

    ROOT = Root
    IDLE_S = 2
    # The idle limit, the worker's accept loop and its cleanup. Far under the default limit of 600 s, so a pass is the limit working.
    WITHIN_S = 30

    def setUp(self):
        temp = tempfile.mkdtemp(prefix="hydralysis-workers-", dir=os.environ.get("HYDRALYSIS_TEST_DIR"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        self.workspace = self.ROOT(Path(temp) / "w")
        self.addCleanup(self.workspace.stop_workers)
        self.gate = self.workspace.root / "never"

    def spawned(self, **settings) -> tuple[Pipe, dict, dict]:
        """A session that nobody detaches: its host, and the worker's and the target's identities."""
        self.workspace.settings(**settings)
        server = native({**self.workspace.environment(), "HYDRALYSIS_WORKER_IDLE_S": "120"}, self.workspace.root)
        self.addCleanup(server.close)
        self.assertIsNotNone(server.ask(INITIALIZE))
        options = {"exe": str(self.workspace.marked), "sha256": self.workspace.digest, "argv": ["hits", "1", str(self.gate)]}
        reply = json.loads(server.ask(request_line(1, "runtime", {"action": "spawn", "options": options}), timeout=90))
        started = json.loads(reply["result"]["content"][0]["text"])
        self.assertEqual(started["state"], "spawn_paused", started)
        resumed = json.loads(server.ask(request_line(2, "runtime", {"action": "resume", "options": {"session": started["session"]}}), timeout=90))
        self.assertFalse(resumed["result"].get("isError"), resumed)
        folder = self.workspace.root / "data" / "runtime-sessions" / started["session"]
        ready = json.loads((folder / "ready.json").read_text(encoding="utf-8"))
        state = json.loads((folder / "state.json").read_text(encoding="utf-8"))
        worker = {"pid": ready["pid"], "created_ms": ready["started_ms"], "folder": folder}
        target = {"pid": state["pid"], "created_ms": state["target_created_ms"]}
        self.assertTrue(is_process(worker["pid"], worker["created_ms"]), "the worker runs")
        self.assertTrue(is_process(target["pid"], target["created_ms"]), "the target runs")
        return server, worker, target

    def wait_gone(self, worker: dict) -> float:
        started = time.monotonic()
        while is_process(worker["pid"], worker["created_ms"]):
            self.assertLess(time.monotonic() - started, self.WITHIN_S, "the worker outlived its idle limit")
            time.sleep(0.05)
        return time.monotonic() - started

    def test_the_harness_ends_what_a_failed_test_left(self):
        server, worker, target = self.spawned()
        server.close()
        self.assertTrue(is_process(worker["pid"], worker["created_ms"]), "a host that goes away leaves the worker: that is what the harness is for")
        self.assertEqual(sorted(self.workspace.stop_workers()), ["target", "worker"])
        self.assertFalse(is_process(worker["pid"], worker["created_ms"]))
        self.assertFalse(is_process(target["pid"], target["created_ms"]))
        self.assertEqual(self.workspace.stop_workers(), [], "nothing is left the second time")

    def test_the_identity_guards_a_number_used_again(self):
        self.assertFalse(end_process(os.getpid(), 1), "the same pid with another start time is another process")
        self.assertTrue(is_process(os.getpid(), self._own_start()), "and the right pair is found")

    def _own_start(self) -> int:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        times = [wintypes.FILETIME() for _ in range(4)]
        self.assertTrue(kernel.GetProcessTimes(kernel.GetCurrentProcess(), *[ctypes.byref(time) for time in times]))
        return ((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) // 10_000 - 11_644_473_600_000

    def test_the_idle_limit_ends_a_worker_whose_host_and_target_have_gone(self):
        server, worker, target = self.spawned(runtime_idle_s=self.IDLE_S)
        server.close()
        self.assertTrue(end_process(target["pid"], target["created_ms"]))
        self.wait_gone(worker)
        state = json.loads((worker["folder"] / "state.json").read_text(encoding="utf-8"))
        self.assertTrue(state["detached"], state)

    def test_the_idle_limit_ends_a_worker_whose_host_has_gone_and_leaves_the_target_running(self):
        server, worker, target = self.spawned(runtime_idle_s=self.IDLE_S)
        server.close()
        self.wait_gone(worker)
        state = json.loads((worker["folder"] / "state.json").read_text(encoding="utf-8"))
        self.assertIn("idle", state.get("ended", ""), state)
        self.assertTrue(is_process(target["pid"], target["created_ms"]), "a detach at the idle limit leaves the target as it found it")
        self.assertEqual(self.workspace.stop_workers(), ["target"], "only the target is left to end")


@unittest.skipUnless(READY, WHY)
class RuntimeDifferential(unittest.TestCase):
    maxDiff = 4000

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.mkdtemp(prefix="hydralysis-runtime-", dir=os.environ.get("HYDRALYSIS_TEST_DIR"))
        cls.root = Path(cls.temp) / "w"
        cls.workspace = Root(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.workspace.stop_workers()
        shutil.rmtree(cls.temp, ignore_errors=True)

    def env(self, **extra) -> dict:
        return {**self.workspace.environment(), "HYDRALYSIS_WORKER_IDLE_S": "120", **extra}

    def run_on(self, make, env_extra, scenario, after_each=None):
        self.workspace.rebuild()
        self.workspace.settings()
        server = make(self.env(**env_extra), self.root)
        script = Script(server, self.workspace, after_each(server) if after_each else None)
        try:
            self.assertIsNotNone(server.ask(INITIALIZE))
            scenario(script)
        finally:
            try:
                script.finish()
                server.close()
            finally:
                self.workspace.stop_workers()
        return script.rows

    def recording(self) -> Recording:
        return Recording(self, relocate={"FOLDER": self.temp, **built_values()})

    def differential(self, name: str) -> None:
        scenario = SCENARIOS[name]
        hashes = []

        def python_side():
            rows, found = stable_apart(self.run_on(python_rust_mode, {}, scenario))
            hashes.append(found)
            return rows
        python = self.recording().reference("rows", python_side)
        host, found = stable_apart(self.run_on(native, {}, scenario))
        if hashes:
            self.assertEqual(hashes[0], found, "the stable hashes differ")
        self.assertEqual([row[0] for row in python], [row[0] for row in host])
        different = [(p[0], p[1:], h[1:]) for p, h in zip(python, host) if p != h]
        report = "\n".join("%s\n%s" % (label, "\n".join(paths_apart(left, right))) for label, left, right in different)
        out = os.environ.get("HYDRALYSIS_DIFF_REPORT")
        if out:
            Path(out + "." + name).write_text(report, encoding="utf-8")
        self.assertEqual([], [row[0] for row in different], "%d of %d differ\n%s" % (len(different), len(python), report[:6000]))

    def test_refusals_with_no_session(self):
        self.differential("refusals")

    def test_probes_captures_and_snapshots(self):
        self.differential("probes")

    def test_breakpoints(self):
        self.differential("breakpoints")

    def test_memory_writes(self):
        self.differential("writes")

    def test_authorized_targets(self):
        self.differential("authorized")

    def test_watches(self):
        self.differential("watches")

    def test_a_whole_x64_session_starts_no_python(self):
        """Python does not exist for this host, and no process under it may ever be Python; every scenario must still answer."""
        seen: list[str] = []

        def watcher(server):
            def after(action):
                names = descendants(server.process.pid)
                seen.extend(names)
                python = PYTHON_NAMES & {name.lower() for name in names}
                self.assertFalse(python, "%s started %s" % (action, python))
            return after

        no_python = {"HYDRALYSIS_PYTHON": str(self.root / "no-python.exe")}
        for name, scenario in SCENARIOS.items():
            with self.subTest(name):
                rows = self.run_on(native, no_python, scenario, watcher)
                needed = [label for label, _, value in rows if "python worker" in json.dumps(value).lower()]
                self.assertEqual([], needed, "these calls needed Python")
        self.assertIn("fixture.exe", {name.lower() for name in seen})      # the watcher did see the live tree

    def test_the_recorder_has_nothing_to_install(self):
        """`setup` and `backend inspect|install component=runtime` start no Python and name the package's library. Deliberately not Frida."""
        self.workspace.rebuild()
        self.workspace.settings()
        server = native({**self.workspace.environment(), "HYDRALYSIS_PYTHON": str(self.root / "no-python.exe")}, self.root)
        try:
            server.ask(INITIALIZE)
            texts = []
            for number, (tool, arguments) in enumerate((("runtime", {"action": "setup"}), ("backend", {"action": "inspect", "component": "runtime"}), ("backend", {"action": "install", "component": "runtime"}))):
                result = json.loads(server.ask(request_line(900 + number, tool, arguments), timeout=30))["result"]
                self.assertFalse(result.get("isError"), result)
                texts.append(json.loads(result["content"][0]["text"]))
            self.assertEqual(texts[0]["state"], "ready")
            self.assertTrue(texts[1]["ready"])
            self.assertIn("hash", texts[1]["catalog"])
            self.assertEqual(texts[2]["state"], "ready")
            self.assertTrue(texts[0]["path"].lower().endswith("hy_agent_dll.dll"))
        finally:
            server.close()

    def test_prologue_with_a_session_starts_no_python(self):
        """`prologue session=` on the host's recorder against the Python server's: the live columns are the same."""
        replies = []
        recording = self.recording()

        def run(side):
            self.workspace.rebuild()
            self.workspace.settings()
            env = self.workspace.environment()
            if side == "python":
                server = python_rust_mode(env, self.root)
            else:
                server = native({**env, "HYDRALYSIS_PYTHON": str(self.root / "no-python.exe")}, self.root)
            script = Script(server, self.workspace)
            try:
                server.ask(INITIALIZE)
                session = script.spawn("spawn", self.workspace.marked, self.workspace.digest, "hits", 1, self.root / "never")
                checks = [{"name": "site", "address": "rva:" + hex(self.workspace.site_rva), "expect": self.workspace.prologue}]
                exe = str(self.workspace.marked)
                rows = []
                for number, arguments in enumerate(({"exe": exe, "checks": checks, "session": session}, {"exe": exe, "checks": checks, "session": "nope"},
                                                    {"exe": exe, "checks": [{**checks[0], "expect": "00 00"}], "session": session})):
                    reply = json.loads(server.ask(request_line(800 + number, "prologue", arguments), timeout=60))["result"]
                    rows.append((reply.get("isError"), masked(reply["content"][0]["text"].replace(session, "<session>"), str(self.root))))
                return rows
            finally:
                script.finish()
                server.close()
        replies = [recording.reference("rows", lambda: run("python")), run("native")]
        self.assertEqual(replies[0], replies[1])
        self.assertIn("live_bytes", replies[1][0][1])

    def test_what_still_goes_to_python_is_this_and_says_so(self):
        """The calls that read the target's saved analysis stay on the host, whatever they answer. `setup` is covered with the ready answer."""
        self.workspace.rebuild()
        self.workspace.settings()
        server = native({**self.workspace.environment(), "HYDRALYSIS_PYTHON": str(self.root / "no-python.exe")}, self.root)
        script = Script(server, self.workspace)
        try:
            server.ask(INITIALIZE)
            session = script.spawn("spawn", self.workspace.marked, self.workspace.digest, "hits", 1, self.root / "never")
            module = {"session": session, "module": self.workspace.marked.name, "rva": hex(self.workspace.site_rva)}
            for action, options in (("writers", {"session": session}), ("read", {**module, "type": "Declared", "target": "x"}),
                                    ("snapshot", {"session": session, "regions": [{**module, "type": "Declared", "target": "x"}]})):
                with self.subTest(action):
                    _, value = script.quiet(action, options)
                    self.assertNotIn("python worker", str(value).lower())
            _, status = script.quiet("status", {"session": session})
            self.assertEqual(status["state"], "spawn_paused")       # handing a call over did not disturb the native session
        finally:
            script.finish()
            server.close()


@unittest.skipUnless(READY, WHY)
class AgentLibrary(unittest.TestCase):
    """The agent library is checked against its build's record before anything is spawned, in both implementations."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="hydralysis-agentdll-", dir=os.environ.get("HYDRALYSIS_TEST_DIR"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "w"
        self.workspace = Root(self.root)
        self.workspace.settings()
        self.library = self.root / "agent.dll"
        shutil.copyfile(PACKAGED_DLL, self.library)
        self.record = self.root / "agent.dll.sha256"

    def spawn(self, make, **env):
        server = make({**self.workspace.environment(), **env}, self.root)
        script = Script(server, self.workspace)
        try:
            server.ask(INITIALIZE)
            refused, value = script.ask({"action": "spawn", "options": {"exe": str(self.workspace.marked), "sha256": self.workspace.digest,
                                                                       "argv": ["hits", "1", str(self.root / "never")]}})
            if not refused:
                script.pids.add(value["pid"])
                script.owned.append((value["session"], value["owner"]))
            return refused, value, processes_of_this_test(self.root)
        finally:
            script.finish()
            server.close()

    def no_target(self, rows) -> bool:
        return not any(row[2].lower() == "fixture.exe" for row in rows)

    def test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs(self):
        self.record.write_text("0" * 64 + "\n", encoding="ascii")
        named = {"HYDRALYSIS_AGENT_DLL": str(self.library)}

        def answer(make):
            refused, value, processes = self.spawn(make, **named)
            self.assertTrue(refused, value)
            self.assertIn("does not match the hash recorded for it at build time (recorded %s," % ("0" * 64), value)
            self.assertIn("nothing was injected; reinstall the package, or rebuild it with python tools/build_native.py", value)
            self.assertTrue(self.no_target(processes), "a refused library left a target")
            return masked(value, str(self.root))
        recording = Recording(self, relocate={"FOLDER": str(self.root.parent), **built_values()})
        answers = [recording.reference("refusal", lambda: answer(python_rust_mode)), answer(native)]
        self.assertEqual(answers[0], answers[1])

    def test_a_library_that_matches_or_was_named_without_a_record_runs(self):
        """Python's side only asserts (the library runs there too); in replay it is the host's alone."""
        named = {"HYDRALYSIS_AGENT_DLL": str(self.library)}
        makers = (native,) if replaying() else (python_rust_mode, native)
        for make in makers:
            refused, value, _ = self.spawn(make, **named)          # named, with no record: the caller's choice
            self.assertFalse(refused, value)
        self.record.write_text(hashlib.sha256(self.library.read_bytes()).hexdigest() + "\n", encoding="ascii")
        for make in makers:
            refused, value, _ = self.spawn(make, **named)
            self.assertFalse(refused, value)

    def test_a_packaged_library_needs_its_record(self):
        package = self.root / "pkg"
        package.mkdir()
        host = package / "hydralysis.exe"
        shutil.copyfile(BINARY, host)
        shutil.copyfile(PACKAGED_DLL, package / "hy_agent_dll.dll")

        def make(env, cwd):
            return Pipe([str(host), "mcp"], env, cwd)

        refused, value, processes = self.spawn(make)
        self.assertTrue(refused, value)
        self.assertIn("has no recorded hash (hy_agent_dll.dll.sha256); nothing was injected", value)
        self.assertTrue(self.no_target(processes))
        (package / "hy_agent_dll.dll.sha256").write_text(hashlib.sha256(PACKAGED_DLL.read_bytes()).hexdigest() + "\n", encoding="ascii")
        refused, value, _ = self.spawn(make)
        self.assertFalse(refused, value)

    def test_the_package_ships_its_record(self):
        record = PACKAGED_DLL.with_name(PACKAGED_DLL.name + ".sha256")
        self.assertEqual(record.read_text(encoding="ascii").strip(), hashlib.sha256(PACKAGED_DLL.read_bytes()).hexdigest())


@needs_python("`runtime._missing` of the Python implementation is what is tested")
class MissingBackend(unittest.TestCase):
    """`runtime._missing`: the Frida device needs its backend; the Rust device needs none, and leaves a 32-bit target to the native host."""

    def setUp(self):
        from hydralysis import runtime
        temp = tempfile.TemporaryDirectory(prefix="hydralysis-missing-")
        self.addCleanup(temp.cleanup)
        self.runtime = runtime
        self.folder = Path(temp.name)
        self.settings = {"root": temp.name}
        self.x64 = self.folder / "x64.exe"
        self.x64.write_bytes(self.image(0x8664))
        self.x86 = self.folder / "x86.exe"
        self.x86.write_bytes(self.image(0x14C))

    @staticmethod
    def image(machine: int) -> bytes:
        head = bytearray(256)
        head[:2] = b"MZ"
        head[60] = 128
        head[128:132] = b"PE\0\0"
        head[132:134] = machine.to_bytes(2, "little")
        return bytes(head)

    def implementation(self, name: str):
        from unittest.mock import patch
        patcher = patch("hydralysis.runtime_device.implementation", return_value=name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_frida_device_needs_its_backend(self):
        self.implementation("frida")
        self.assertIn("optional runtime backend is not installed", self.runtime._missing(self.settings, exe=self.x64))

    def test_the_rust_device_needs_none_for_an_x64_target(self):
        self.implementation("rust")
        self.assertIsNone(self.runtime._missing(self.settings, exe=self.x64))
        self.assertIsNone(self.runtime._missing(self.settings, exe=self.x64, pid=os.getpid()))
        self.assertIsNone(self.runtime._missing(self.settings))

    def test_a_32bit_target_is_the_native_hosts(self):
        self.implementation("rust")
        self.assertIn("the native host serves", self.runtime._missing(self.settings, exe=self.x86))
        (self.folder / "runtime-backend" / ("frida-" + self.runtime.FRIDA_VERSION) / "frida").mkdir(parents=True)
        self.assertIn("the native host serves", self.runtime._missing(self.settings, exe=self.x86), "an installed Frida changes nothing")

    def test_an_installed_backend_is_never_missing(self):
        self.implementation("frida")
        (self.folder / "runtime-backend" / ("frida-" + self.runtime.FRIDA_VERSION) / "frida").mkdir(parents=True)
        self.assertIsNone(self.runtime._missing(self.settings, exe=self.x86))

    def test_inspect_still_reports_the_backend_itself(self):
        self.implementation("rust")
        answer = self.runtime.inspect(self.settings)
        self.assertFalse(answer["ready"])
        self.assertIn("optional runtime backend is not installed", answer["reason"])


@needs_python("the Python runtime worker is what is tested")
class DetachOfAPausedSpawn(unittest.TestCase):
    """A paused spawn is resumed before the session goes: on the Rust device the session holds the only handle that can resume it."""

    def agent(self, failing_resume=False):
        from unittest.mock import patch
        from hydralysis.runtime_worker import RuntimeAgent
        temp = tempfile.TemporaryDirectory(prefix="hydralysis-detach-")
        self.addCleanup(temp.cleanup)
        calls = []

        class Device:
            def resume(self, pid):
                calls.append("resume")
                if failing_resume:
                    raise RuntimeError("no such process")

        class Session:
            def detach(self):
                calls.append("detach")

        created = patch("hydralysis.runtime_worker._created_ms", return_value=5)
        created.start()
        self.addCleanup(created.stop)
        agent = RuntimeAgent(Path(temp.name), Device())
        self.addCleanup(agent.log.close)
        agent.session, agent.pid, agent.target_created_ms, agent.paused_spawn = Session(), 7, 5, True
        return agent, calls

    def test_the_resume_comes_first(self):
        agent, calls = self.agent()
        self.assertTrue(agent.cleanup()["spawn_resumed"])
        self.assertEqual(calls, ["resume", "detach"])

    def test_a_failed_resume_is_reported_once_and_the_session_still_goes(self):
        agent, calls = self.agent(failing_resume=True)
        with self.assertRaisesRegex(RuntimeError, r"runtime cleanup incomplete: resume owned spawn: no such process$"):
            agent.cleanup()
        self.assertEqual(calls, ["resume", "detach"])
        self.assertEqual(agent.state, "cleanup_failed")

    def test_a_target_already_running_is_not_resumed(self):
        agent, calls = self.agent()
        agent.paused_spawn = False
        self.assertTrue(agent.cleanup()["spawn_resumed"])
        self.assertEqual(calls, ["detach"])


if __name__ == "__main__":
    unittest.main()
