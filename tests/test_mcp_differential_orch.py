"""`prepare`, `job` and `backend`: the same calls to the Python MCP server (its replies recorded at b8dd152, `tests/recordings`)
and to `hydralysis.exe`, the bytes must be equal.

Each scenario runs against a workspace rebuilt with the paths Python had. What differs per run is normalised and listed in
`PER_RUN`; every other byte is compared. A fake daemon (a loopback socket and a held instance lock) makes the engine's
answers deterministic: the executable and its workers see the ones Python saw.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import msvcrt
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from recordings import Recording
from test_mcp_differential import INITIALIZE, Workspace, native_host, normalise, request_line
from test_mcp_native import needs_binary
from testlib import CLIENT_VERSION, PROTOCOL, RELEASE

OLD = 1_000_000_000.0
TOKEN = "f" * 32
TERMINAL = ("done", "failed", "cancelled", "interrupted", "blocked")
# The unit job has no engine checkout. Python's side of these tests replays frozen answers rather than importing the client,
# so the file only needs the release, protocol and client-version stamps the executable validates.
CLIENT_SOURCE = 'PROTOCOL = %d\nCLIENT_VERSION = "%s"\nHYDRA_RELEASE = "%s"\n' % (PROTOCOL, CLIENT_VERSION, RELEASE)


def timed(name: str) -> tuple:
    return re.compile(rb'(\\"%s\\": )-?[0-9.e+]+' % name.encode()), rb"\1<N>"


# The parts of a reply that differ per run: ids and tokens are random, times are times, pids and the port are the machine's.
PER_RUN = (
    (re.compile(rb'^\{"jsonrpc": "2.0", "id": \d+'), b'{"jsonrpc": "2.0", "id": <POLLS>'),
    (re.compile(rb"\b(prepare|setup)-[0-9a-f]{12}\b"), rb"\1-<ID>"),
    (re.compile(rb'(\\"token_sha256\\": \\")[0-9a-f]{64}'), rb"\1<HASH>"),
    (re.compile(rb'(\\"owner_token\\": \\")[0-9a-f]{32}'), rb"\1<TOKEN>"),
    (re.compile(rb'(\\"client\\": \\")[^"\\]*'), rb"\1<CLIENT>"),
    (re.compile(rb"\b\d\d:\d\d:\d\d (?=\S)"), b"<CLOCK> "),
    # ghidra_session.py polls a pid: -1 once the exited process cannot be opened, its real code while it still can. Both servers answer
    # through that one client and both draw both values (measured over ten runs each: python 8 and 2, host 9 and 1): the number is a race.
    (re.compile(rb"(the daemon exited with code )-?\d+"), rb"\1<CODE>"),
    *(timed(name) for name in ("adopted_at", "created_at", "finished_at", "analysis_started_at", "updated_at", "elapsed_s", "worker_pid",
                               "worker_started_ms", "port", "started_at", "queued_at")),
)
# A worker runs while its start replies: how far it got is a race, its final record is compared instead.
RACE = (
    (re.compile(rb'(\\"(?:state|stage)\\": \\")[a-z ]+'), rb"\1<RACE>"),
    (re.compile(rb'\\n\s*\\"worker_(?:pid|started_ms)\\": (?:<N>|\d+),?'), b""),
    (re.compile(rb'\\n\s*\\"next\\": \{.*?\}\}?'), b""),
    (re.compile(rb",(\\n\s*\})"), rb"\1"),
)


def stable(raw: bytes, *, racing: bool = False) -> bytes:
    raw = normalise(raw)
    for pattern, replacement in PER_RUN:
        raw = pattern.sub(replacement, raw)
    if racing:
        for pattern, replacement in RACE:
            raw = pattern.sub(replacement, raw)
    return raw


def reply_text(raw: bytes) -> str:
    return json.loads(raw)["result"]["content"][0]["text"]


def process_start_ms(pid: int) -> int | None:
    """When PID started, in ms since the epoch, while it runs; None once it has ended or cannot be opened."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x1000 | 0x00100000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE
    if not handle:
        return None
    try:
        times = [ctypes.c_ulonglong() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *[ctypes.byref(time) for time in times]) or kernel.WaitForSingleObject(handle, 0) == 0:
            return None
        return times[0].value // 10_000 - 11_644_473_600_000
    finally:
        kernel.CloseHandle(handle)


# ---- the fake engine ----------------------------------------------------------------------------------------------

# The scripted daemon (formerly `test_engine_client.Daemon`): one socket, the engine's line protocol, an answer per request.
HELLO = {"protocol": 3, "protocolMin": 2, "protocolMax": 3, "minClient": "1.0.0", "hydraVersion": "12.3-test", "ghidraVersion": "12.3"}


class Daemon:
    """A scripted daemon: ANSWER(msg) gives the lines to write for one request (a list of dicts or raw strings)."""

    def __init__(self, answer=None, hello=None):
        self.answer = answer or (lambda msg: [{"id": msg["id"], "ok": True, "result": {"echo": msg}}])
        self.hello = HELLO if hello is None else hello
        self.token = "tok"
        self.requests: list[dict] = []
        self.raw: list[str] = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.connections: list[socket.socket] = []
        self.stopped = False
        self.write_lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def endpoint(self) -> dict:
        return {"host": "127.0.0.1", "port": self.port, "token": self.token, "pid": 1}

    def _accept(self):
        while not self.stopped:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.connections.append(connection)
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        buffer = b""
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    return
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    self.raw.append(line.decode("utf-8"))
                    message = json.loads(line)
                    self.requests.append(message)
                    threading.Thread(target=self._answer, args=(connection, message), daemon=True).start()
        except OSError:
            return

    def _answer(self, connection, message):
        """One thread per request, so that a request the script holds back does not hold back the ones behind it."""
        if message["cmd"] == "hello":
            lines = [{"id": message["id"], "ok": True, "result": self.hello}]
        else:
            lines = self.answer(message)
        try:
            for item in lines or []:
                text = item if isinstance(item, str) else json.dumps(item)
                with self.write_lock:
                    connection.sendall(text.encode("utf-8") + b"\n")
        except OSError:
            return

    def drop_all(self):
        for connection in self.connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()

    def stop(self):
        self.stopped = True
        self.listener.close()
        self.drop_all()



class FakeEngine:
    """Answers the commands of a prepare, a status and a doctor. MODE picks the path a job takes."""

    STATUS = {"protocol": 3, "hydraVersion": RELEASE, "ghidraVersion": "12.3", "installId": "fake", "pid": 4242, "startedAt": 5,
              "memory": {"usedMb": 1}, "youAre": "c1",
              "projects": [{"id": "p1", "name": "analysis", "gpr": "x.gpr", "writable": True, "revision": 2, "stale": False, "users": 1}],
              "programs": [{"key": "p1:/a", "mode": "read", "owner": None, "users": 1, "busy": False}],
              "clients": [{"id": "c1", "name": "n", "harness": "h", "protocol": 2}], "imports": {"running": [], "queue": []}}

    def __init__(self, state: Path, mode: str = "ok", install: Path | None = None):
        self.mode = mode
        self.hello = {**HELLO, "hydraVersion": "12.3-hydra.3" if mode == "old_engine" else RELEASE,
                      "paths": {"state": "S"}, "platform": "windows-x64", "analysisIdentity": {"decompilerHash": "abc"}}
        self.digest = ""
        self.adopted = ""
        self.cancelled = threading.Event()
        self.daemon = Daemon(self.answer, hello=self.hello)
        state.mkdir(parents=True, exist_ok=True)
        self.state = state
        (state / "rusticre.json").write_text(json.dumps({**self.daemon.endpoint, "pid": 4242, "install": str(install or ""), "protocol": 3}), encoding="utf-8")
        self.lock = (state / "rusticre.lock").open("a+b")
        self.lock.seek(0)
        msvcrt.locking(self.lock.fileno(), msvcrt.LK_NBLCK, 1)
        self.held = True

    def release(self) -> None:
        if self.held:
            self.lock.seek(0)
            msvcrt.locking(self.lock.fileno(), msvcrt.LK_UNLCK, 1)
            self.held = False
        self.lock.close()

    def stop(self) -> None:
        self.daemon.stop()
        self.release()

    @staticmethod
    def good(message: dict, result) -> list:
        return [{"id": message["id"], "ok": True, "result": result}]

    @staticmethod
    def bad(message: dict, code: str, text: str) -> list:
        return [{"id": message["id"], "ok": False, "error": {"code": code, "message": text}}]

    def answer(self, message: dict) -> list:
        command = message["cmd"]
        if command == "status":
            return self.good(message, self.STATUS)
        if command == "health":
            if self.mode == "no_health":
                return self.bad(message, "unknown_command", "unknown command: health")
            if self.mode == "health_fails":
                return self.bad(message, "internal", "the health check broke")
            state = "suspect" if self.mode == "suspect" else "ok"
            return self.good(message, {"state": state, "schedulerLockOk": self.mode != "suspect", "memory": {"usedMb": 2},
                                       "lanes": {"read": {"starving": True}, "write": {"abandonedHolders": 1}, "skip": 1}})
        if command == "shutdown":
            self.release()
            (self.state / "rusticre.json").unlink(missing_ok=True)
            return self.good(message, {"stopping": True})
        if command == "create_project":
            if self.mode != "no_create_command":
                return self.make_project(message, Path(message["directory"]), message["name"])
            return self.bad(message, "unknown_command", "unknown command: create_project")
        if command == "script":
            return self.make_project(message, Path(message["args"][0]), message["args"][1])
        if command == "open_project":
            if self.mode == "open_fails":
                return self.bad(message, "not_found", "no project")
            return self.good(message, {"id": "p1", "gpr": message["path"], "revision": 3})
        if command == "list":
            digest = self.adopted or self.digest
            entries = [{"program": True, "path": "/plain.exe", "name": "plain.exe", "sha256": digest, "format": "PE", "language": "x86"}]
            if self.mode == "two_programs":
                entries.append({**entries[0], "path": "/copy.exe", "name": "copy.exe"})
            if message.get("sha256") and message["sha256"] != digest:
                entries = []
            return self.good(message, {"entries": entries})
        if command == "open_program":
            reported = "0" * 64 if self.mode == "other_hash" else self.adopted
            return self.good(message, {"sha256": reported, "analyzed": self.mode != "not_analyzed", "functions": 3, "imageBase": "0x140000000"})
        if command == "cancel":
            self.cancelled.set()
            return self.good(message, {"cancelled": True})
        if command == "import":
            if self.mode == "hold":
                self.cancelled.wait(60)
                return self.bad(message, "cancelled", "the import was cancelled")
            if self.mode == "busy":
                return self.bad(message, "busy", "the engine is busy")
            if self.mode == "not_imported":
                return self.good(message, {"imported": False, "reason": "nope"})
            self.digest = hashlib.sha256(Path(message["file"]).read_bytes()).hexdigest()
            return [{"event": "progress", "id": message["id"], "message": "analysing", "progress": 1, "maximum": 2},
                    {"id": message["id"], "ok": True, "result": {"imported": True, "path": "/plain.exe", "key": "p1:/plain.exe",
                                                                "analysis": {"cancelled": self.mode == "analysis_cancelled"}, "importSeconds": 1.5}}]
        if command == "info":
            return self.good(message, {"sha256": self.digest.upper(), "functions": 3, "analyzed": self.mode != "not_analyzed"})
        if command in ("close_project", "ping"):
            return self.good(message, {})
        return self.bad(message, "unknown_command", "unknown command: %s" % command)

    def make_project(self, message: dict, directory: Path, name: str) -> list:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / (name + ".gpr")).write_text("", encoding="utf-8")
        return self.good(message, {"output": "created"})


# ---- the workspace ------------------------------------------------------------------------------------------------


class Seeded(Workspace):
    """The workspace of the differential, with an installed fake backend, a config naming it, and job records of every kind."""

    def __init__(self, root: Path, *, install: bool = False, jobs: bool = False, wear: bool = False, java: str = "25.0.4.1",
                 recording: Recording | None = None):
        self.install, self.jobs, self.wear, self.java = install, jobs, wear, java
        self.recording = recording
        self.worn = root.parent / "worn"
        super().__init__(root)

    def rebuild(self) -> None:
        super().rebuild()
        if self.install:
            self.installed()
        if self.jobs:
            self.records()
        if self.wear:
            # A lineage id is random: the second server gets the same tree, not another one like it.
            if not self.worn.exists():
                self.worn_data()
                shutil.copytree(self.root / "data", self.worn)
            else:
                shutil.rmtree(self.root / "data")
                shutil.copytree(self.worn, self.root / "data")

    def worn_data(self) -> None:
        """What sessions leave behind, one finding each. The lineage and its commit intents (one finalized, one aborted, one
        published and left unfinished) are the files Python's `lineage` and `commits` wrote with the lineage id and clock fixed,
        for the project `test_mcp_differential.SEALED`: their recorded bytes."""
        lineages = self.root / "data" / "lineages"
        self.recording.tree("worn lineage", lineages, verbatim=True)
        folder, = [path for path in lineages.iterdir() if path.is_dir()]
        for number in range(1, 6):
            (folder / "gen" / ("%04d" % number)).mkdir(parents=True, exist_ok=True)
        with open(folder / "CURRENT.log", "ab") as handle:
            handle.write(b"{torn")
        data = self.root / "data"
        old = data / "x.json.abc.tmp"
        old.write_text("x", encoding="utf-8")
        os.utime(old, (OLD, OLD))
        state = data / "hydra" / "state"
        state.mkdir(parents=True, exist_ok=True)
        (state / "rusticre.launch.json").write_text(json.dumps({"spawn": "ok", "survival": "daemon_dies_with_harness", "processJob": {"killOnClose": True}}), encoding="utf-8")
        (state / "supervisor.json").write_text(json.dumps({"events": [{"event": "daemon_unhealthy"}, {"event": "restart", "n": 2}]}), encoding="utf-8")
        (state / "other.json").write_text(json.dumps({"host": "127.0.0.1", "port": 1, "token": "t", "pid": 1}), encoding="utf-8")

    def environment(self) -> dict:
        env = super().environment()
        if self.install:
            env["HYDRALYSIS_CONFIG"] = str(self.root / "config.json")
        return env

    def installed(self) -> None:
        engine, java = self.root / "hydra-engine", self.root / "jdk"
        native = engine / "Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe"
        native.parent.mkdir(parents=True)
        executable = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0\x64\x86"
        native.write_bytes(executable)
        (engine / "Ghidra/application.properties").write_text("application.version=12.3\napplication.java.min=25\n", encoding="utf-8")
        utility = engine / "Ghidra/Framework/Utility/lib"
        utility.mkdir(parents=True)
        (utility / "Utility.jar").write_bytes(b"")
        lib = engine / "Ghidra/Features/HeadlessSession/lib"
        lib.mkdir(parents=True)
        with zipfile.ZipFile(lib / "HeadlessSession.jar", "w") as jar:
            jar.writestr("hydra.properties", "hydra.version=%s\n" % RELEASE)
        client = self.root / "client" / "ghidra_session.py"
        client.parent.mkdir()
        client.write_text(CLIENT_SOURCE, encoding="utf-8")
        (java / "bin").mkdir(parents=True)
        for name in ("java.exe", "javac.exe"):
            (java / "bin" / name).write_bytes(executable)
        (java / "release").write_text('JAVA_VERSION="%s"\n' % self.java, encoding="utf-8")
        (self.root / "config.json").write_text(json.dumps({"hydra_dir": str(engine), "hydra_client": str(client), "java_home": str(java), "generation_warn": 3}), encoding="utf-8")

    def record(self, folder: str, name: str, age: int, **fields) -> None:
        path = self.root / "data" / folder / name / "job.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        log = path.parent / "worker.log"
        log.write_bytes(b"12:00:00 the log of %s\r\n" % name.encode())
        path.write_text(json.dumps({"job_id": name, "created_at": OLD, "log_path": str(log), **fields}), encoding="utf-8")
        os.utime(path, (OLD + age, OLD + age))

    def decompiled(self, name: str) -> dict:
        path = self.root / "data" / "decompile-jobs" / name / "result.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"code": "int f(void);"}), encoding="utf-8")
        return {"result_path": str(path)}

    def records(self) -> None:
        dead = {"worker_pid": 999999, "worker_started_ms": 5}
        owner = {"owner": {"client": "someone", "harness": "other", "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest()}}
        for age, (name, fields) in enumerate((
            ("prepare-00000000000a", {"state": "done", "kind": "prepare", "target": "seeded", "sha256": "0" * 64, "finished_at": OLD + 9}),
            ("prepare-00000000000b", {"state": "running", "kind": "prepare", "target": "dead", **dead}),
            ("prepare-00000000000c", {"state": "failed", "kind": "prepare", "error": "ValueError: nope", "finished_at": OLD + 2}),
            ("prepare-00000000000d", {"state": "queued", "kind": "prepare", "target": "owned", **dead, **owner}),
            ("setup-00000000000e", {"state": "cancelled", "kind": "install", "component": "analysis", "finished_at": OLD + 1}),
        )):
            self.record("preparation/jobs", name, age, **fields)
        for age, (name, fields) in enumerate((
            ("export-00000000000a", {"state": "done", "stage": "done", "complete": True, "settings": {"hidden": 1}, "finished_at": OLD + 9}),
            ("export-00000000000b", {"state": "running", "stage": "exporting", "settings": {}, **dead}),
            ("export-00000000000c", {"state": "paused", "stage": "paused", "settings": {}}),
            ("export-00000000000d", {"state": "interrupted", "stage": "interrupted", "settings": {}, **owner}),
            ("export-00000000000e", {"state": "queued", "stage": "queued", "queued_at": OLD + 5, "settings": {}, **dead}),
        )):
            self.record("exports", name, age, **fields)
        for age, (name, fields) in enumerate((
            ("overlay-00000000000a", {"state": "done", "finished_at": OLD + 3, "result": {"changed": 1}}),
            ("overlay-00000000000b", {"state": "running", **dead}),
            ("overlay-00000000000c", {"state": "queued", **dead, **owner}),
        )):
            self.record("overlay-jobs", name, age, **fields)
        for age, (name, fields) in enumerate((
            ("decompile-00000000000a", {"state": "done", "finished_at": OLD + 3, **self.decompiled("decompile-00000000000a")}),
            ("decompile-00000000000b", {"state": "running", **dead, **self.decompiled("decompile-00000000000b")}),
        )):
            self.record("decompile-jobs", name, age, **fields)


# ---- the calls ----------------------------------------------------------------------------------------------------


def backend_calls(root: Path) -> list:
    rows = [{}, {"action": "inspect"}, {"component": "other"}, {"component": 5}, {"action": "other"}, {"action": 5}, {"action": None},
            {"action": "status"}, {"action": "status", "component": "runtime"}, {"action": "stop", "component": "runtime"},
            {"action": "doctor"}, {"action": "doctor", "options": {"verbose": True}},
            {"action": "doctor", "options": {"sections": ["root", "jdk"], "verbose": True}},
            {"action": "doctor", "options": {"sections": []}}, {"action": "doctor", "options": {"sections": "root"}},
            {"action": "doctor", "options": {"sections": [1]}}, {"action": "doctor", "options": {"sections": ["nope", "root"]}},
            {"action": "doctor", "options": "text"}, {"action": "backups"}, {"action": "backups", "options": {"op": "nope"}},
            {"action": "backups", "options": {"target": "unknown"}}, {"action": "backups", "options": {"lineage": "../x"}},
            {"action": "backups", "options": {"lineage": "0" * 32}}, {"action": "backups", "options": {"op": "list", "lineage": "0" * 32}},
            {"action": "help"}, {"action": "help", "component": "runtime"}, {"action": "help", "options": {"topic": "nope"}}]
    return [("backend", row) for row in rows]


def prepare_calls(root: Path) -> list:
    plain = str(root / "plain.exe")
    rows = [{}, {"action": "plan"}, {"action": "other"}, {"action": 5}, {"action": "plan", "exe": plain}, {"action": "plan", "exe": plain, "target": "named"},
            {"action": "plan", "exe": plain, "install": True}, {"action": "plan", "exe": plain, "install": "yes"}, {"action": "plan", "exe": plain, "timeout_s": "abc"},
            {"action": "plan", "exe": plain, "timeout_s": 0}, {"action": "plan", "exe": plain, "timeout_s": 1.5}, {"action": "plan", "exe": plain, "target": "../bad"},
            {"action": "plan", "exe": str(root / "missing.exe")}, {"action": "plan", "exe": str(root)},
            {"action": "adopt"}, {"action": "adopt", "path": str(root / "missing")},
            {"action": "adopt", "path": str(root / "missing.gpr"), "exe": plain}, {"action": "adopt", "path": str(root / "missing.gpr"), "sha256": "zz"}]
    rows += [{"action": "plan", "exe": str(root / name)} for name in ("empty.exe", "short.exe", "magic.exe", "nosig.exe", "ne.exe")]
    return [("prepare", row) for row in rows]


def job_calls() -> list:
    zero = "000000000000"
    rows = [{}, {"limit": 0}, {"limit": 101}, {"limit": "abc"}, {"limit": None}, {"limit": 1}, {"action": "other"}, {"action": 5}, {"action": "cancel"},
            {"options": {"commits": 1}} if False else {"id": ""}]
    for name in ("prepare-" + zero, "setup-" + zero, "export-" + zero, "overlay-" + zero, "decompile-" + zero, "job-" + zero, "bad", "export-bad", "overlay-bad",
                 "decompile-bad", "job-bad", "../x"):
        rows += [{"id": name}, {"id": name, "action": "cancel"}, {"id": name, "limit": 0}]
    return [("job", row) for row in rows]


def seeded_calls() -> list:
    rows: list = [{}, {"limit": 1}, {"limit": 3}]
    for name in ("prepare-00000000000a", "prepare-00000000000c", "setup-00000000000e", "export-00000000000a", "export-00000000000c",
                 "export-00000000000e", "overlay-00000000000a", "decompile-00000000000a", "job-0123456789ab"):
        rows.append({"id": name})
    for name in ("prepare-00000000000b", "export-00000000000b", "overlay-00000000000b", "decompile-00000000000b"):
        rows += [{"id": name}, {"id": name}]  # the first read finds the dead worker, the second the record it left
    for name, kind in (("prepare-00000000000d", "owned prepare"), ("export-00000000000d", "owned export"), ("overlay-00000000000c", "owned overlay")):
        rows += [{"id": name, "action": "cancel"}, {"id": name, "action": "cancel", "owner": "wrong"}, {"id": name, "action": "cancel", "owner": TOKEN}, {"id": name}]
        del kind
    for name in ("prepare-00000000000a", "export-00000000000a", "export-00000000000c", "overlay-00000000000a", "decompile-00000000000a"):
        rows += [{"id": name, "action": "cancel"}, {"id": name}]
    rows.append({})
    return [("job", row) for row in rows]


# ---- running them -------------------------------------------------------------------------------------------------


class Session:
    """One server, one fresh numbering, every reply stable."""

    def __init__(self, server):
        self.server = server
        self.next = 100
        self.server.ask(INITIALIZE)

    def raw(self, tool: str, arguments: dict) -> bytes:
        self.next += 1
        reply = self.server.ask(request_line(self.next, tool, arguments), timeout=180.0)
        return b"<closed>" if reply is None else reply

    def ask(self, tool: str, arguments: dict, *, racing: bool = False) -> bytes:
        return stable(self.raw(tool, arguments), racing=racing)

    def job_to_the_end(self, raw_start: bytes) -> bytes:
        started = json.loads(reply_text(raw_start))
        deadline = time.monotonic() + 90
        while True:
            reply = self.raw("job", {"id": started["job_id"]})
            if json.loads(reply_text(reply))["state"] in TERMINAL or time.monotonic() > deadline:
                return stable(reply)
            time.sleep(0.1)


@needs_binary
class OrchDifferential(unittest.TestCase):
    maxDiff = 2000

    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="hyorch-diff-")
        self.root = Path(self.temp) / "w"
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        # Python's side of every scenario, recorded (`recordings`); the fake daemon answers, the client library is the one named here
        self.recording = Recording(self, relocate={"FOLDER": self.temp}, engine="none: the test's fake daemon, with the generated client library")

    def compare(self, labels: list, expected: list, actual: list) -> None:
        mismatches = [(label, left, right) for label, left, right in zip(labels, expected, actual) if left != right]
        report = "\n".join("%s\n  python: %r\n  native: %r" % (label, left[:1500], right[:1500]) for label, left, right in mismatches[:30])
        if os.environ.get("HYDRALYSIS_DIFF_REPORT"):
            Path(os.environ["HYDRALYSIS_DIFF_REPORT"]).write_text(
                "\n".join("%s\n  python: %r\n  native: %r" % item for item in mismatches), encoding="utf-8")
        self.assertEqual(len(labels), len(actual))
        self.assertEqual([], [item[0] for item in mismatches], "%d of %d differ\n%s" % (len(mismatches), len(labels), report))

    def run_both(self, workspace: Seeded, script, *, mode: str | None = None, key: str = "replies") -> None:
        """SCRIPT(session) gives (labels, replies): Python's (recorded), then the executable's."""
        workspace.recording = self.recording
        labels, expected = self.recording.reference(key)
        omitted = getattr(self, "omit_labels", set())
        workspace.rebuild()
        env = workspace.environment()
        fake = FakeEngine(self.root / "data" / "hydra" / "state", mode, self.root / "hydra-engine") if mode else None
        self.fake = fake
        server = native_host(env, self.root)
        try:
            result = script(Session(server))
            self.settled()
        finally:
            server.close()
            if fake:
                fake.stop()
        actual = result[1]
        self.assertEqual(len(labels), len(actual))
        if omitted:
            rows = [(label, want, got) for label, want, got in zip(labels, expected, actual) if label not in omitted]
            labels, expected, actual = [row[0] for row in rows], [row[1] for row in rows], [row[2] for row in rows]
        self.compare(labels, expected, actual)

    def adopting(self, mode: str, state: str, *calls: dict) -> None:
        """`prepare action=adopt` on a project the fake engine lists, every way it ends."""
        def script(session: Session):
            plain = self.root / "plain.exe"
            self.fake.adopted = hashlib.sha256(plain.read_bytes()).hexdigest()
            project = self.root / "saved" / "analysis.gpr"
            project.parent.mkdir()
            project.write_text("", encoding="utf-8")
            replies = []
            for call in calls:
                raw = session.raw("prepare", {"action": "adopt", "path": str(project), **{key: str(plain) if value == "PLAIN" else value for key, value in call.items()}})
                replies.append(stable(raw))
                last = reply_text(raw)
            self.assertIn(state, last)
            return ["adopt %s" % (call,) for call in calls], replies
        self.run_both(Seeded(self.root, install=True), script, mode=mode)

    def test_adopt_registers_a_program_of_this_build(self):
        self.adopting("ok", '"registered": true', {"exe": "PLAIN"}, {"exe": "PLAIN", "target": "named"}, {"exe": "PLAIN", "program": "plain.exe", "target": "other"})

    def test_adopt_with_no_build_named_lists_the_candidates(self):
        self.adopting("ok", "needs_build_hash", {})

    def test_adopt_of_another_build_matches_nothing(self):
        self.adopting("ok", "no_match", {"sha256": "1" * 64})

    def test_adopt_of_two_programs_asks_which(self):
        self.adopting("two_programs", "ambiguous", {"exe": "PLAIN"})

    def test_adopt_refuses_a_program_reporting_another_hash(self):
        self.adopting("other_hash", "nothing registered", {"exe": "PLAIN"})

    def test_adopt_refuses_a_program_not_analysed(self):
        self.adopting("not_analyzed", "not analysed", {"exe": "PLAIN"})

    def test_backups_of_a_lineage(self):
        def script(session: Session):
            lineages = [path.name for path in (self.root / "data" / "lineages").iterdir() if path.is_dir()]
            self.assertEqual(1, len(lineages), lineages)
            rows = [{"lineage": lineages[0]}, {"op": "list", "lineage": lineages[0], "verify_all": True}, {"op": "verify", "lineage": lineages[0]},
                    {"op": "remove", "lineage": lineages[0]}, {"op": "remove", "lineage": lineages[0], "backup": "nope"}]
            replies = [session.ask("backend", {"action": "backups", "options": row}) for row in rows]
            self.assertIn('"op": "list"', reply_text(session.raw("backend", {"action": "backups", "options": rows[0]})))
            return ["backups %s" % (row,) for row in rows], replies
        self.run_both(Seeded(self.root, install=True, wear=True, recording=self.recording), script)

    def settled(self) -> None:
        """Waits for the workers of this run: one left running would write its record into the next server's tree."""
        deadline = time.monotonic() + 90
        pids = set()
        while time.monotonic() < deadline:
            active = []
            for path in (self.root / "data" / "preparation" / "jobs").glob("*/job.json"):
                try:
                    record = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    active.append(path)
                    continue
                if record.get("worker_pid"):
                    pids.add(int(record["worker_pid"]))
                if record.get("state") not in TERMINAL:
                    active.append(path)
            if not active:
                break
            time.sleep(0.05)
        else:
            self.fail("workers did not end: %s" % active)
        while time.monotonic() < deadline and any(process_start_ms(pid) for pid in pids):
            time.sleep(0.05)

    def calls(self, workspace: Seeded, rows: list, mode: str | None = None) -> None:
        def script(session: Session):
            return ["%s %s" % row for row in rows], [session.ask(tool, arguments) for tool, arguments in rows]
        self.run_both(workspace, script, mode=mode)

    def test_no_engine_installed(self):
        self.calls(Seeded(self.root), backend_calls(self.root) + prepare_calls(self.root) + job_calls())

    def test_address_maps_with_an_engine_ready(self):
        """`api._addr` with `backends.resolved` satisfied: the maps answer, a name they do not hold falls to the export table, and every refusal
        is the same."""
        # Keep the input path's recording spelling stable (`C:\WINDOWS` on the recording machine; Windows paths are
        # case-insensitive). The export row itself depends on kernel32's exact bytes, so only the recording's build can
        # replay it; the refusal rows are build-independent because their hash is already relocated.
        kernel32 = Path(r"C:\WINDOWS\System32\kernel32.dll")
        recorded_kernel32 = "11db2fee643262b9c7916fac0b2ed592cb51d1ec480cac6a0fcc81492d6c7167"
        self.omit_labels = set()
        if hashlib.sha256(kernel32.read_bytes()).hexdigest() != recorded_kernel32:
            print("\n%s: changed kernel32 is not compared for the export row" % self.id(), file=sys.stderr)
            self.omit_labels.add("an export, no map for this build")

        def script(session: Session):
            plain = self.root / "plain.exe"
            digest = hashlib.sha256(plain.read_bytes()).hexdigest()
            # two maps of this build, as Python's `address_maps.import_map` wrote them (their source named at
            # `test_mcp_differential.SEALED`): Mapped 0xab and Clash at 0x1000, Both at 0x1100 in the first; Both and Clash at 0x1100 in the
            # second. Their recorded bytes.
            self.recording.tree("maps", self.root / "data" / "address-maps", verbatim=True)
            address = lambda selector, **others: {"exe": str(plain), "address": selector, **others}
            calls = [("mapped name", address("name:Mapped", size=8)), ("mapped hash", address("hash:0x00AB", size=8)), ("spaced", address("  name:Mapped ", size=8)),
                     ("two maps agree", address("name:Both", size=8)), ("a conflict", address("name:Clash", size=8)), ("not in the maps", address("name:nope", size=8)),
                     ("hash not in the maps", address("hash:0xdead", size=8)), ("hash alone", address("hash:")), ("hash not hex", address("hash:12")), ("name alone", address("name:"))]
            calls.append(("an export, no map for this build", {"exe": str(kernel32), "address": "name:Sleep", "size": 8}))
            calls.append(("a hash, no map for this build", {"exe": str(kernel32), "address": "hash:0x12", "size": 8}))
            replies = [session.ask("bytes", arguments) for _, arguments in calls]
            # a record that is not the one its name says: the provenance refusal
            folder = self.root / "data" / "address-maps" / digest
            first = sorted(folder.glob("*.json"))[0]
            first.rename(folder / ("0" * 64 + ".json"))
            calls.append(("a renamed map", address("name:Mapped", size=8)))
            replies.append(session.ask("bytes", calls[-1][1]))
            return [label for label, _ in calls], replies
        self.run_both(Seeded(self.root, install=True), script)

    def test_job_records_of_every_kind(self):
        self.calls(Seeded(self.root, jobs=True), seeded_calls())

    def test_installed_with_no_daemon(self):
        self.calls(Seeded(self.root, install=True), backend_calls(self.root) + prepare_calls(self.root))

    def test_a_running_daemon(self):
        rows = backend_calls(self.root) + [("backend", {"action": "stop"}), ("backend", {"action": "status"}), ("backend", {"action": "stop", "force": True})]
        self.calls(Seeded(self.root, install=True), rows, mode="ok")

    def prepared(self, mode: str, state: str, sent: tuple, error: str = "", key: str = "replies", **start) -> None:
        """A whole job against the fake engine. STATE, SENT and ERROR are asserted on both servers, so that equal replies
        cannot be two equal failures of something else."""
        def script(session: Session):
            arguments = {"exe": str(self.root / "plain.exe"), **start}
            plan = session.ask("prepare", {"action": "plan", **arguments})
            raw = session.raw("prepare", arguments)
            final = session.job_to_the_end(raw)
            record = json.loads(reply_text(session.raw("job", {"id": json.loads(reply_text(raw))["job_id"]})))
            self.assertEqual(state, record["state"], record)
            self.assertIn(error, record.get("error", ""), record)
            commands = [message["cmd"] for message in self.fake.daemon.requests]
            for command in sent:
                self.assertIn(command, commands)
            self.assertEqual("create_project" in sent, "script" not in commands, commands)
            again = session.ask("prepare", arguments, racing=True)
            listing = session.ask("job", {}, racing=True)
            return (["plan", "start", "final", "again", "listing"], [plan, stable(raw, racing=True), final, again, listing])
        self.run_both(Seeded(self.root, install=True), script, mode=mode, key=key)

    DOCTOR = [("backend", {"action": "doctor"}), ("backend", {"action": "doctor", "options": {"verbose": True}}),
              ("backend", {"action": "doctor", "options": {"sections": ["lineage", "tmp"], "verbose": True}}),
              ("backend", {"action": "doctor", "options": {"sections": ["daemon", "other_daemons", "engine"], "verbose": True}})]

    def findings_of(self, workspace: Seeded, mode: str | None, wanted: tuple) -> None:
        """The doctor on both servers, equal, and naming WANTED: an empty report on both is not what is being compared."""
        def script(session: Session):
            replies = [session.ask(tool, arguments) for tool, arguments in self.DOCTOR]
            found = [item["id"] for item in json.loads(reply_text(session.raw(*self.DOCTOR[0])))["findings"]]
            for name in wanted:
                self.assertIn(name, found)
            return ["%s %s" % row for row in self.DOCTOR], replies
        self.run_both(workspace, script, mode=mode)

    def test_doctor_on_what_sessions_leave_behind(self):
        self.findings_of(Seeded(self.root, install=True, wear=True, recording=self.recording), None,
                         ("lineage_torn_tail", "lineage_unfinished_candidates", "generation_retention", "backups_none", "tmp_leftovers",
                          "daemon_dies_with_harness", "daemon_in_kill_on_close_job", "daemon_unhealthy"))

    def test_doctor_on_an_old_jdk_with_a_good_one_to_discover(self):
        # A quirk kept: `_settings` is `backends.resolved`, which sets the old JDK aside and finds JAVA_HOME's. No finding.
        os.environ.setdefault("JAVA_HOME", r"C:\Program Files\Eclipse Adoptium\jdk-25.0.4.101-hotspot")
        self.findings_of(Seeded(self.root, install=True, java="21.0.2"), None, ())

    def test_jdk_too_old_is_not_reported_through_a_server_because_it_would_be_false(self):
        """Decided, and kept as in Python: the finding says "the daemon will not start". With another JDK to discover it is set aside and
        the daemon starts on the one the section names, so reporting it would be false."""
        os.environ.setdefault("JAVA_HOME", r"C:\Program Files\Eclipse Adoptium\jdk-25.0.4.101-hotspot")
        verbose = ("backend", {"action": "doctor", "options": {"sections": ["jdk"], "verbose": True}})

        def script(session: Session):
            reply = json.loads(reply_text(session.raw(*verbose)))
            self.assertNotIn("jdk_too_old", [item["id"] for item in reply["findings"]])
            self.assertNotIn("21.0.2", json.dumps(reply["sections"]["jdk"]), "the section names the JDK the daemon uses")
            return ["doctor jdk"], [session.ask(*verbose)]
        self.run_both(Seeded(self.root, install=True, java="21.0.2"), script)

    def test_doctor_joins_a_running_daemon(self):
        self.findings_of(Seeded(self.root, install=True), "ok", ("lane_starving", "lane_abandoned_holder", "clients_old_protocol"))

    def test_doctor_on_a_suspect_daemon(self):
        self.findings_of(Seeded(self.root, install=True), "suspect", ("daemon_suspect", "daemon_scheduler_lock"))

    def test_doctor_on_an_engine_without_health(self):
        self.findings_of(Seeded(self.root, install=True), "no_health", ())

    def test_doctor_when_a_read_only_call_fails(self):
        self.findings_of(Seeded(self.root, install=True), "health_fails", ("daemon_call_failed",))

    def test_doctor_on_an_engine_older_than_hydra4(self):
        self.findings_of(Seeded(self.root, install=True), "old_engine", ("engine_older_than_hydra4",))

    def test_prepare_through_create_project(self):
        self.prepared("ok", "done", ("create_project", "open_project", "import", "info", "close_project"), target="named")

    def test_prepare_falls_back_to_the_setup_script(self):
        self.prepared("no_create_command", "done", ("script", "open_project", "import", "info", "close_project"), target="named")

    def test_prepare_with_the_default_name(self):
        self.prepared("ok", "done", ("create_project", "import"))

    def test_prepare_refused_by_the_engine(self):
        for mode, sent, error in (("open_fails", ("create_project", "open_project"), "not_found"),
                                  ("busy", ("create_project", "import"), "busy"),
                                  ("not_imported", ("create_project", "import"), "engine did not import"),
                                  ("not_analyzed", ("create_project", "info"), "analysis did not verify"),
                                  ("analysis_cancelled", ("create_project", "info"), "cancelled or timed out")):
            with self.subTest(mode=mode):
                self.prepared(mode, "failed", sent, error, target="named", key=mode)

    def test_install_finds_the_backend_ready(self):
        def script(session: Session):
            raw = session.raw("backend", {"action": "install"})
            return ["install", "final"], [stable(raw, racing=True), session.job_to_the_end(raw)]
        self.run_both(Seeded(self.root, install=True), script)

    def test_start_and_cancel_in_one_session_needs_no_owner(self):
        def script(session: Session):
            raw = session.raw("prepare", {"exe": str(self.root / "plain.exe"), "target": "gone"})
            started = json.loads(reply_text(raw))
            deadline = time.monotonic() + 60
            while not json.loads(reply_text(session.raw("job", {"id": started["job_id"]}))).get("engine_request"):
                self.assertLess(time.monotonic(), deadline, "the import never started")
                time.sleep(0.02)
            cancelled = session.ask("job", {"id": started["job_id"], "action": "cancel"}, racing=True)
            final = session.job_to_the_end(raw)
            record = json.loads(reply_text(session.raw("job", {"id": started["job_id"]})))
            self.assertEqual(("cancelled", "analysis cancelled; the engine discarded the unsaved import"), (record["state"], record["error"]), record)
            self.assertIn("cancel", [message["cmd"] for message in self.fake.daemon.requests])
            return ["cancel", "final", "nothing registered"], [cancelled, final, session.ask("backend", {"action": "backups", "options": {"target": "gone"}})]
        self.run_both(Seeded(self.root, install=True), script, mode="hold")

    def test_adopt_launching_a_stub_java_needs_no_python(self):   # no recording; the name is kept
        """A java Windows will not load. There is no comparison: the two servers do not take the same route.

        The reference runs under the venv's launcher, so in a job, and goes through WMI, whose wrapper exits at once: "the daemon
        exited". The host is in no job (unless its harness has one): the spawn itself fails and the reply is the OS's. Python out of a
        job raises the same OSError from the same `spawn_daemon` step, in its own words ("[WinError 216]"); see PORTING.md.
        """
        workspace = Seeded(self.root, install=True)
        arguments = {"action": "adopt", "path": str(self.root / "broken.json")}
        server = native_host(workspace.environment(), self.root)
        try:
            self.assertRegex(reply_text(Session(server).raw("prepare", arguments)), r"^OSError: .*\(os error \d+\)|Hydra engine did not start: the daemon exited with code")
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
