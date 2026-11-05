"""A stand-in for the Hydra daemon's `trace_*` commands, for tests that compare the Python server and the native host.

It is a process of its own that speaks the real wire (one JSON object per line, `hello` with the endpoint's token), writes
the endpoint file `<state>/rusticre.json`, answers from a script and appends every request to `<state>/calls.jsonl`. `install`
writes a fake engine install beside it, with a `ghidra_session.py` that speaks the same wire, so the Python side reaches the
same daemon through its usual `hydra.Engine`.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

LABELS = ("client", "harness", "parallel")
ROWS = [{"event_id": "ev_%d" % n, "kind": "core.marker", "seq": n, "t_mono_ns": 100 + n, "payload": {"note": "caf\u00e9 %d" % n}} for n in range(40)]


def _row(n: int, kind: str, payload, thread: int | None = 2, va: int | None = None) -> dict:
    row = {"event_id": "ev_%d" % n, "kind": kind, "seq": n, "t_mono_ns": 1000 * n, "process_gen": 1, "thread_gen": thread, "payload": payload}
    return {**row, "va": va} if va is not None else row


# What a session named report* holds: two pages over the shapes the report builders read.
REPORT_PAGES = [[
    _row(1, "core.state.write", {"key": "hp", "frame": 1, "phase": "update", "role": "owner", "site": "hook.a", "ours": True, "value": 5}),
    _row(2, "core.state.read", {"state_key": "hp", "frame": 1, "phase": "render", "site": "render.use", "value": 5}),
    _row(3, "core.state.write", {"key": "hp", "frame": 2, "phase": "update", "site": "other.b", "value": 6}, va=0x140001000),
    _row(4, "core.state.read", '{"key": "hp", "frame": 2, "phase": "render", "site": "render.use", "value": 6}'),
    _row(5, "core.state.read", {"key": "hp", "frame": 3, "phase": "render", "site": "render.use", "value": 6}),
], [
    _row(6, "core.state.write", {"object": 4096, "offset": 16, "size": 4, "site": "writer.c", "callee": "callee.x"}, thread=3),
    _row(7, "app.escape", {"object": 4096, "offset": 0, "size": 8, "site": "escape.d", "callee": "callee.y"}, thread=3),
    _row(8, "app.dispatch", {"site": "disp.a", "receiver": 8192, "frame": 4}, thread=4),
    _row(9, "core.function.enter", {"site": "target.b", "rva": "0x1000", "buf": {"preview": "Spawn now"}, "script_function_id": "0x77"}, thread=4),
    _row(10, "app.edge", {"site": "disp.z", "target": "target.q", "receiver_class": "Actor", "slot": 3, "frame": 5}, thread=5),
    _row(11, "core.marker", {"site": "hook.a", "name_hash": "0xaf63dc4c8601ec8c", "other": [1]}, thread=None),
    _row(12, "core.function.enter", {"site": "target.c", "rva": 8192, "buf": {"preview": "Absent call"}}, thread=4),
    _row(13, "core.marker", None),
]]
REPORT_SYMBOLS = {"rows": [{"seq": 1, "function": "FUN_1400", "stack": ["FUN_1400", "", "main"]}, {"seq": 3, "function": "FUN_zz", "stack": []}]}
# What a session named pair* holds, by the kind asked for.
PAIR_ROWS = {
    "app.sync": [{"event_id": "o1", "kind": "app.sync", "seq": 1, "t_mono_ns": 100, "payload": {"n": 1}}, {"event_id": "o2", "kind": "app.sync", "seq": 2, "t_mono_ns": 200, "payload": '{"n": 2}'}],
    "app.sync_recv": [{"event_id": "r1", "kind": "app.sync_recv", "seq": 1, "t_mono_ns": 150, "payload": {"n": 1}}],
    "app.truth": [{"event_id": "o3", "kind": "app.truth", "seq": 3, "t_mono_ns": 300, "payload": {"obj": "a", "seq": 1, "value": 1.5}}],
    "app.mirror": [{"event_id": "r2", "kind": "app.mirror", "seq": 2, "t_mono_ns": 350, "payload": {"obj": "a", "seq": 1, "value": 2.0}}],
    "app.create": [{"event_id": "o4", "kind": "app.create", "seq": 4, "t_mono_ns": 90, "payload": {"obj": "a"}}],
}


def report_query(session: str, fields: dict) -> dict:
    if session.startswith("pair"):
        rows = [row for kind in fields.get("kinds") or [] for row in PAIR_ROWS.get(kind, [])]
        return {"rows": rows, "revision": 8 if session.endswith("o") else 9}
    page = 1 if fields.get("after") else 0
    wanted = fields.get("kinds")
    rows = [row for row in REPORT_PAGES[page] if not wanted or row["kind"] in wanted]
    reply = {"rows": rows, "revision": 5, "up_to": 13}
    if not page:
        reply["next"] = "page-2"
    if fields.get("with_symbols"):
        reply["symbols"] = REPORT_SYMBOLS
    return reply


def answer(command: str, fields: dict) -> tuple[dict | None, dict | None]:
    """(result, error) of one command. A session named `denied` is refused the way the engine refuses a non-owner."""
    if fields.get("session") == "denied":
        return None, {"code": "not_owner", "message": "only the owner may do that", "details": {"holder": "someone", "heldMs": 5},
                      "retryAfterMs": 250, "next": {"tool": "trace", "arguments": {"action": "status"}}}
    if fields.get("session") == "missing":
        return None, {"code": "not_found", "message": "no such session", "details": {}}
    session = fields.get("session", "auto_1")
    if command == "trace_open":
        return {"session": session, "lease": {"cap": "cap_fixed", "expires_ms": 1000}, "symbols": {"functions": 3}, "created": True}, None
    if command == "trace_close":
        return {"closed": True, "was_open": True, "revision": 7, "events": 2, "sources": ["agent"]}, None
    if command == "trace_append":
        return {"accepted": len(fields.get("events") or []), "rejected": []}, None
    if command == "trace_mark":
        return {"accepted": 1, "event_id": "ev_mark", "revision": 6}, None
    if command == "trace_query":
        if session.startswith(("report", "pair")):
            return report_query(session, fields), None
        if fields.get("group_by"):
            return {"groups": [{"key": "core.marker", "count": 40, "representative": "ev_0"}], "revision": 5, "coverage": {"revision": 5, "gaps": []}}, None
        return {"rows": ROWS, "next": "cursor-1", "up_to": 5, "revision": 5, "coverage": {"revision": 5, "gaps": [{"reason": "ring-overflow", "dropped": 3}]}}, None
    if command == "trace_info":
        return {"session": session, "revision": 5, "events": 10, "writer_open": True, "gaps": [], "sources": [{"id": "agent"}]}, None
    if command == "trace_list":
        return {"sessions": [{"session": "s%d" % n} for n in range(30)], "count": 30}, None
    if command == "trace_diff":
        return {"diff": {"entries": [{"key": "core.marker", "class": "same", "first_a": "ev_1", "first_b": "ev_2"}], "gaps_a": [], "gaps_b": [], "revision_a": 1, "revision_b": 2}, "revision": 3}, None
    if command == "trace_explain":
        return {"root": fields.get("event_id"), "nodes": [{"event_id": fields.get("event_id")}], "edges": [], "boundaries": [], "revision": 4}, None
    if command == "trace_check":
        return {"results": [{"name": "a", "verdict": "pass", "counterexamples": ["ev_3"]}], "persisted": bool(fields.get("cap")), "revision": 4}, None
    if command == "trace_export":
        return {"bundle_id": "b1", "out": "C:/nowhere/export", "files": ["manifest.json"], "revision": 4}, None
    if command in ("trace_reprocess", "trace_relations", "trace_resymbolize", "trace_evict", "trace_bundle"):
        return {"job": "job-1", "state": "queued", "command": command}, None
    if command == "open_project":
        return {"id": "project-1"}, None
    if command == "open_program":
        return {"key": "program-1"}, None
    if command == "ping":
        return {"pong": True}, None
    return None, {"code": "failed", "message": "unknown command " + command, "details": {}}


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        for line in self.rfile:
            request = json.loads(line)
            ident, command = request.pop("id"), request.pop("cmd")
            if command == "hello":
                if request.get("token") != self.server.token:
                    reply = {"id": ident, "ok": False, "error": {"code": "bad_token", "message": "bad token"}}
                else:
                    reply = {"id": ident, "ok": True, "result": {"protocol": 3, "protocolMin": 2, "protocolMax": 3, "hydraVersion": self.server.release,
                                                                 "ghidraVersion": "12.3", "capabilities": dict(self.server.capabilities)}}
            else:
                fields = {key: value for key, value in request.items() if key not in LABELS}
                with self.server.log_lock, open(self.server.log, "a", encoding="utf-8") as log:
                    log.write(json.dumps({"command": command, "fields": fields}, sort_keys=True) + "\n")
                result, error = answer(command, fields)
                reply = {"id": ident, "ok": error is None, **({"error": error} if error else {"result": result})}
            self.wfile.write(json.dumps(reply).encode("utf-8") + b"\n")
            self.wfile.flush()


class Daemon(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(state: Path, install: Path, release: str, capabilities: dict) -> None:
    state.mkdir(parents=True, exist_ok=True)
    daemon = Daemon(("127.0.0.1", 0), Handler)
    daemon.token, daemon.release, daemon.capabilities = secrets.token_hex(16), release, capabilities
    daemon.log, daemon.log_lock = state / "calls.jsonl", threading.Lock()
    endpoint = {"host": "127.0.0.1", "port": daemon.server_address[1], "token": daemon.token, "install": str(install), "pid": os.getpid(),
                "protocol": 3, "protocolMin": 2, "protocolMax": 3}
    # What says a daemon lives is its held lock, as for the real one: without it the client goes to the launcher.
    lock = (state / "rusticre.lock").open("a+b")
    lock.seek(0)
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.lockf(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB, 1)
    scratch = state / "rusticre.json.tmp"
    scratch.write_text(json.dumps(endpoint), encoding="utf-8")
    os.replace(scratch, state / "rusticre.json")
    daemon.serve_forever()


def start(state: Path, install: Path, release: str, capabilities: dict | None = None) -> subprocess.Popen:
    """The daemon as a process, once its endpoint file is there."""
    (state / "rusticre.json").unlink(missing_ok=True)
    process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), str(state), str(install), release, json.dumps({"trace": 1} if capabilities is None else capabilities)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 30
    while not (state / "rusticre.json").is_file():
        if time.monotonic() > deadline or process.poll() is not None:
            raise RuntimeError("the fake daemon did not start")
        time.sleep(0.02)
    return process


CLIENT = '''"""The wire of a Hydra daemon, for tests: the same requests as the engine's ghidra_session.py."""
import json, os, socket, subprocess, sys, threading, time
PROTOCOL = %(protocol)d
CLIENT_VERSION = "%(client_version)s"
HYDRA_RELEASE = "%(release)s"

class SessionError(Exception):
    def __init__(self, code, message, details=None, trace=None, error=None):
        super().__init__(message)
        self.code, self.message, self.details, self.trace, self.error = code, message, details or {}, trace, error

class IncompatibleError(SessionError):
    pass

class LaunchError(SessionError):
    pass

class Session:
    def __init__(self, endpoint, client, harness):
        self.sock = socket.create_connection((endpoint["host"], endpoint["port"]))
        self.file = self.sock.makefile("rb")
        self.lock, self.next_id, self._closed, self.last_response = threading.Lock(), 0, False, None
        self.endpoint = endpoint
        self.launch, self.started, self.warnings = {}, False, []
        self.hello = self.call("hello", token=endpoint["token"], client=client, harness=harness, clientVersion=CLIENT_VERSION, protocol=PROTOCOL)

    def call(self, cmd, **fields):
        with self.lock:
            self.next_id += 1
            try:
                self.sock.sendall(json.dumps({"id": self.next_id, "cmd": cmd, **fields}).encode() + b"\\n")
                line = self.file.readline()
            except OSError as exc:
                self._closed = True
                raise SessionError("closed", str(exc))
        if not line:
            self._closed = True
            raise SessionError("closed", "the session connection ended")
        reply = json.loads(line)
        self.last_response = reply
        if not reply.get("ok"):
            error = reply["error"]
            raise SessionError(error["code"], error["message"], error.get("details"), None, error)
        return reply["result"]

    def close(self):
        self._closed = True
        self.sock.close()

def connect(client="", harness="", ghidra=None, state=None, instance="default", start=True, **cfg):
    path = os.path.join(state, instance + ".json")
    if not os.path.isfile(path):
        if not start:
            raise LaunchError("no_daemon", "no daemon is running")
        subprocess.Popen([sys.executable, %(script)r, state, ghidra, HYDRA_RELEASE, %(capabilities)r], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x00000208)
        deadline = time.monotonic() + 30
        while not os.path.isfile(path):
            if time.monotonic() > deadline:
                raise LaunchError("start_failed", "the daemon did not start")
            time.sleep(0.02)
    with open(path, encoding="utf-8") as file:
        return Session(json.load(file), client, harness)
'''


def install(folder: Path, release: str, protocol: int, client_version: str, capabilities: dict | None = None) -> dict:
    """A fake engine install and JDK that pass `backends.inspect`. Returns the settings that name them. The executables are
    any 64-bit PE: `inspect` reads their headers and nothing runs them."""
    from test_mcp_native import build_pe
    engine = folder / "engine"
    for relative in ("Ghidra/Framework/Utility/lib", "Ghidra/Features/HeadlessSession/lib", "Ghidra/Features/HeadlessSession/support", "Ghidra/Features/Decompiler/os/win_x86_64"):
        (engine / relative).mkdir(parents=True, exist_ok=True)
    (engine / "Ghidra" / "application.properties").write_text("application.version=12.3\napplication.java.min=21\n", encoding="utf-8")
    (engine / "Ghidra/Framework/Utility/lib/Utility.jar").write_bytes(b"PK")
    with zipfile.ZipFile(engine / "Ghidra/Features/HeadlessSession/lib/HeadlessSession.jar", "w") as jar:
        jar.writestr("hydra.properties", "hydra.version=%s\n" % release)
    (engine / "Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe").write_bytes(b"MZ")
    client = engine / "Ghidra/Features/HeadlessSession/support/ghidra_session.py"
    client.write_text(CLIENT % {"protocol": protocol, "client_version": client_version, "release": release, "script": str(Path(__file__).resolve()),
                                "capabilities": json.dumps({"trace": 1} if capabilities is None else capabilities)}, encoding="utf-8")
    jdk = folder / "jdk"
    (jdk / "bin").mkdir(parents=True, exist_ok=True)
    (jdk / "release").write_text('JAVA_VERSION="25.0.1"\n', encoding="utf-8")
    build_pe(jdk / "bin" / "java.exe")
    build_pe(jdk / "bin" / "javac.exe")
    return {"hydra_dir": str(engine), "hydra_client": str(client), "java_home": str(jdk)}


def read_calls(state: Path) -> list[dict]:
    path = state / "calls.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []


if __name__ == "__main__":
    serve(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4]))
