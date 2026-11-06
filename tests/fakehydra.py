"""An in-process stand-in for Hydra Engine's daemon, for unit tests.

It models what Hydralysis relies on, not Ghidra: projects opened by path, programs
with a SHA-256 and an overlay marker, contained (rolled back) versus owner script
runs, forks that copy a project's state, saves, and shared-mode changes that stay
in the daemon after their writer disconnects. RusticQuery requests are answered
with small canned results; apply_overlays records renames so reads can see them.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import shutil
import threading
import time
from pathlib import Path

try:
    from hydralysis import hydra as _hydra
    from hydralysis.hydra import EngineError
except ImportError:
    # No Python implementation (it is deleted, or this is a replay run without it): the wire daemon still answers the native host.
    # Only the in-process `WiredEngine` path needs the real Engine.
    _hydra = None

    class EngineError(RuntimeError):
        """`hydralysis.hydra.EngineError`'s fields, for the fake's refusals on the wire."""

        def __init__(self, code: str, message: str, details: dict | None = None, command: str = "",
                     retry_after_ms: int | None = None, next: dict | None = None, queue: dict | None = None):
            super().__init__(message)
            self.code, self.message, self.command, self.details = code, message, command, details or {}
            self.retry_after_ms, self.next, self.queue = retry_after_ms, next, queue

_RealEngine = _hydra.Engine if _hydra else None   # captured here: tests patch `hydralysis.hydra.Engine` with the fake


class Daemon:
    def __init__(self, connection_scoped: bool = False):
        self.projects: dict[str, dict] = {}   # normalized gpr -> project
        self.ids = 0
        self.calls: list[tuple[str, str, dict]] = []
        self.lock = threading.RLock()
        self.fail_next: dict[str, EngineError] = {}
        # What hello reports; tests change it to model an engine upgrade between syncs.
        self.release = {"hydraVersion": "12.3-hydra.6", "ghidraVersion": "12.3"}
        self.fork_copy_ms = 7
        # What a real hydra.Engine sees through FakeClientModule (see FakeSession):
        # drops: connection losses to inject, {"command", "when": "before"|"after", "action": a script
        #   action or None, "times", "oserror": raise ConnectionResetError instead of SessionError}. "after" runs the command in the daemon and then loses the reply.
        # replies: ok:false envelopes to answer once, by command: the whole `error` object of a reply
        #   ({"code", "message", "details", "retryAfterMs", "next"}); library 1.0.0 keeps only code,
        #   message and details on SessionError and the rest on session.last_response.
        # hello_extra: merged into hello (a protocol-3 engine adds "protocol": 3 and "capabilities").
        self.drops: list[dict] = []
        self.replies: dict[str, dict] = {}
        self.hello_extra: dict = {}
        self.sessions = 0
        # Y2 (commit, backups): `effects` makes the fake report what an edit changed, answer annotation_probe and enforce
        # verify_before, like the new RusticQuery; `sealed_predicate` is the engine's notion of "sealed" (D38/D66):
        # "union" = SEALED.json or a generation/backup sidecar with state "complete"; "rev6" = disposable:false alone
        # (the predicate the review rejected: it seals a candidate before it is verified); "none" = hydra.2/3 itself.
        self.effects = False
        self.sealed_predicate = "union"
        self.pre_apply_names: dict = {}
        self.fail_script: dict[str, int] = {}   # script action -> remaining calls that fail (a deliberate engine refusal)
        # Type names that a signature may only use once a struct record defined them (fail closed otherwise): models the
        # engine refusing a prototype with an undefined type, so a subset commit that leaves the struct behind aborts.
        self.typed_names: set[str] = set()
        # Y4a (deadlines, pool, supervisor). All of it is opt-in and off by default, so that no frozen test changes.
        # scoped: a connection-scoped context like the engine's (a call on a connection that has not seen open_project and
        #   open_program answers no_project / no_program). holds: command -> {"event", "cooperative", "times"}: a request of
        #   that command blocks in `wait` until the event is set (a cooperative one also ends on `cancel`). The log lists
        #   what reached a connection: cancels, closes (time, session id, reads in flight) and violations (a close or a
        #   shutdown while a request of the session is in flight: the mechanism of 7.6 must never do either).
        self.scoped = connection_scoped
        self.holds: dict[str, dict] = {}
        self.cancels: list[tuple[int, int]] = []
        self.close_log: list[tuple[float, int, int]] = []
        self.violations: list[str] = []
        self.reads_in_flight = 0
        self.session_ids = itertools.count(1)
        self.sessions_open: set[int] = set()
        self.queue_info = False   # models a v3 engine that reports queue information and the lane hint
        # E2 surface for Y4d's tests: `format` in project info, `backup_required` on the upgrade gate and a backup written by
        # the engine (`fork_project purpose:"backup"`, manifest with writer "engine").
        # format_info: what `open_project` and `info` report as `format` (3.4, v3); None = a hydra.2/3 engine, no `format`.
        # backup_required: a writable `upgrade` open of a non-disposable project without a `backup` is refused (the upgrade
        #   gate, D12): code `backup_required` on a protocol-3 connection, `conflict` with details.reason on protocol 2.
        # health_extra: merged into the `health` reply (only an engine that has queue_info, i.e. hydra.4, answers `health`).
        self.format_info: dict | None = None
        self.backup_required = False
        self.health_extra: dict = {}
        self.refused_closed = 0   # requests that reached a session whose connection had ended (answered `closed`)
        self.backup_seq = itertools.count(1)

    def add_project(self, gpr: Path, programs: dict[str, dict]) -> dict:
        gpr.parent.mkdir(parents=True, exist_ok=True)
        gpr.write_text("project", encoding="utf-8")
        (gpr.parent / (gpr.stem + ".rep")).mkdir(exist_ok=True)
        project = {"gpr": str(gpr), "revision": "rev-1", "programs": {}}
        for path, info in programs.items():
            project["programs"][path] = {"sha256": info["sha256"], "analyzed": info.get("analyzed", True),
                                         "functions": info.get("functions", 2), "imageBase": "0x140000000",
                                         "saved": {"marker": "", "names": {}}, "live": None, "writers": set(), "users": set()}
        self.projects[self._norm(gpr)] = project
        return project

    # --- what the real daemon reports of its programs (9.17's leak check reads the same: `status` programs) -------------
    @staticmethod
    def _unsaved(program: dict) -> bool:
        return program["live"] is not None and program["live"] != program["saved"]

    def program_rows(self) -> list[dict]:
        """Every program the daemon holds: one somebody uses, or one that keeps unsaved work nobody uses (an orphan)."""
        rows = []
        for project in self.projects.values():
            for path, program in project["programs"].items():
                if program.setdefault("users", set()) or program["writers"] or self._unsaved(program):
                    rows.append({"project": project.get("id"), "path": path, "gpr": project["gpr"], "users": sorted(program.setdefault("users", set())),
                                 "writers": sorted(program["writers"]), "unsavedEdits": 1 if self._unsaved(program) else 0})
        return rows

    def orphans(self) -> list[dict]:
        """Programs that hold unsaved edits and no writer (ProgramEntry.holdsOrphanedWork): the daemon keeps them for ever
        (orphanKeepS 0), as views, whether readers still use them or not; once the readers leave nobody uses them (K7)."""
        return [row for row in self.program_rows() if not row["writers"] and row["unsavedEdits"]]

    @staticmethod
    def _norm(path) -> str:
        path = Path(path)
        if path.suffix != ".gpr":
            found = sorted(path.glob("*.gpr")) or sorted(path.glob("*/*.gpr"))
            if len(found) == 1:
                path = found[0]
        return str(path.resolve()).lower()

    def project_by_id(self, ident: str) -> dict:
        for project in self.projects.values():
            if project.get("id") == ident:
                return project
        raise EngineError("no_project", "no project " + ident)


DAEMON = Daemon()


def reset() -> Daemon:
    global DAEMON
    DAEMON = Daemon()
    return DAEMON


def busy_with_holder(retry_after_ms: int = 1000, held_ms: int = 4200, running: int = 7) -> dict:
    """A v3 `busy` error object: who holds the program, the queue, and the retry hint beside details."""
    holder = {"client": 3, "name": "hydralysis", "harness": "codex", "command": "script", "heldMs": held_ms}
    return {"code": "busy", "message": "program p1:/owned.exe is held by client 3 (hydralysis, codex) script",
            "details": {"reason": "lock_wait", "holder": "client 3 (hydralysis, codex) script", "holderInfo": holder,
                        "queue": {"lane": "long", "position": 2, "ahead": 1, "estimatedWaitMs": None, "estimate": True},
                        "running": ["client %d script X.java" % number for number in range(running)]},
            "retryAfterMs": retry_after_ms, "next": {"cmd": "status"}}


class FakeSession:
    """The part of the Hydra client library's session that hydra.Engine uses (library 1.0.0).

    It answers through a FakeEngine, so every command that reaches the daemon lands in
    daemon.calls, a re-sent one twice. A lost reply is injected from daemon.drops: after one the
    session is closed, the writer has left (changes made in shared mode stay in the daemon), and
    the Engine must decide whether to send it again.
    """

    def __init__(self, module, daemon, client="", harness=""):
        self.module = module
        self.daemon = daemon
        self.engine = FakeEngine({}, "session%d" % daemon.sessions)
        self.engine.daemon = daemon
        daemon.sessions += 1
        self._closed = False
        self.last_response = None
        self.on_event = None
        self.hello = {"protocol": 2, **daemon.release, "installId": "fake", **daemon.hello_extra}
        self.id = next(daemon.session_ids)
        daemon.sessions_open.add(self.id)
        self.supports_deadline = False
        self._rids = itertools.count(1)
        self._pending: dict[int, tuple[str, dict]] = {}
        self._cancel_events: dict[int, threading.Event] = {}
        self._blocked = 0
        self.joined_projects: set[str] = set()
        self.opened_programs: set[str] = set()
        self.closes = 0

    # --- send / wait: what the abandon helper of 7.6 uses (library 1.0.0) --------------------------------------------
    def send(self, command, **fields):
        rid = next(self._rids)
        if command == "cancel":
            self.daemon.cancels.append((self.id, fields.get("target")))
            event = self._cancel_events.get(fields.get("target"))
            if event is not None:
                event.set()
            return rid
        self._pending[rid] = (command, fields)
        self._cancel_events[rid] = threading.Event()
        return rid

    def wait(self, rid):
        command, fields = self._pending.pop(rid)
        cancelled = self._cancel_events[rid]
        hold = self.daemon.holds.get(command)
        if hold is not None and hold.get("times", 1) > 0:
            hold["times"] = hold.get("times", 1) - 1
            self._blocked += 1
            if command == "script":
                with self.daemon.lock:
                    self.daemon.reads_in_flight += 1
            try:
                end = time.monotonic() + hold.get("timeout", 30)
                while not hold["event"].is_set() and time.monotonic() < end:
                    if hold.get("cooperative") and cancelled.is_set():
                        break
                    hold["event"].wait(0.01)
            finally:
                self._blocked -= 1
                if command == "script":
                    with self.daemon.lock:
                        self.daemon.reads_in_flight -= 1
            if cancelled.is_set() and hold.get("cooperative"):
                raise self.module.SessionError("cancelled", "the request was cancelled")
        return self.call(command, **fields)

    def shutdown(self, *_):
        if self._blocked:
            self.daemon.violations.append("shutdown while a request is in flight")

    @staticmethod
    def _action(fields):
        try:
            body = fields["args"][0]
            if body.startswith("@"):
                body = Path(body[1:]).read_text(encoding="utf-8")
            return json.loads(body).get("action")
        except (KeyError, IndexError, OSError, ValueError, AttributeError):
            return None

    def _lose(self, oserror=False):
        self._closed = True
        self.engine.reset()
        if oserror:
            raise ConnectionResetError("the connection was reset")
        raise self.module.SessionError("closed", "the session connection ended")

    def _check_scope(self, command, fields):
        """The engine's rule (opt-in): a project or a program a connection has not opened is refused."""
        if not self.daemon.scoped:
            return
        if command == "open_program" and fields.get("project") not in self.joined_projects:
            raise self.module.SessionError("no_project", "this client has not joined project %s; send open_project" % fields.get("project"))
        if command == "script" and fields.get("program") and fields["program"] not in self.opened_programs:
            raise self.module.SessionError("no_program", "%s is not open for this client; send open_program first" % fields["program"])

    def call(self, command, **fields):
        if self._closed:
            self.daemon.refused_closed += 1
            raise self.module.SessionError("closed", "the session connection ended")
        self._check_scope(command, fields)
        result = self._call(command, **fields)
        if self.daemon.scoped and isinstance(result, dict):
            if command == "open_project" and result.get("id"):
                self.joined_projects.add(result["id"])
            if command == "open_program" and result.get("key"):
                self.opened_programs.add(result["key"])
        return result

    def _call(self, command, **fields):
        labels = {key: fields.pop(key) for key in ("client", "harness", "parallel") if key in fields}
        drop = next((item for item in self.daemon.drops if item["command"] == command and
                     item.get("action") in (None, self._action(fields))), None)
        if drop is not None:
            drop["times"] = drop.get("times", 1) - 1
            if drop["times"] <= 0:
                self.daemon.drops.remove(drop)
            if drop["when"] == "before":
                self._lose(drop.get("oserror", False))
            try:
                self.engine.call(command, **labels, **fields)
            except EngineError:
                pass
            self._lose(drop.get("oserror", False))
        reply = self.daemon.replies.pop(command, None)
        if reply is not None:
            self.daemon.calls.append((self.engine.role, command, fields))
            self.last_response = {"id": 1, "ok": False, "error": reply}
            raise self.module.SessionError(reply["code"], reply["message"], reply.get("details"))
        try:
            return self.engine.call(command, **labels, **fields)
        except EngineError as exc:
            error = {"code": exc.code, "message": exc.message, "details": exc.details}
            if exc.next is not None:
                error["next"] = exc.next
            if exc.retry_after_ms is not None:
                error["retryAfterMs"] = exc.retry_after_ms
            self.last_response = {"id": 1, "ok": False, "error": error}
            raise self.module.SessionError(exc.code, exc.message, exc.details) from exc

    call_raw = call

    def close(self):
        if self._blocked:
            self.daemon.violations.append("close while a request is in flight")
        self.closes += 1
        self.daemon.close_log.append((time.monotonic(), self.id, self.daemon.reads_in_flight))
        self.daemon.sessions_open.discard(self.id)
        self._closed = True
        self.engine.reset()


class FakeClientModule:
    """Stands in for the engine install's ghidra_session.py (hydra.load_client returns it)."""

    class LaunchError(RuntimeError):
        pass

    class IncompatibleError(LaunchError):
        pass

    class SessionError(Exception):
        def __init__(self, code, message, details=None, trace=None):
            super().__init__("%s: %s" % (code, message))
            self.code, self.message, self.details, self.trace = code, message, details or {}, trace

    @classmethod
    def connect(cls, client="", harness="", **_):
        return FakeSession(cls, DAEMON, client, harness)


class FakePooledEngine:
    """What the abandon helper, the pool and `QueryRunner` need from a real hydra.Engine, over the fake daemon (Y4a, opt-in).

    The shared connection is a FakeEngine; entries are FakeSessions with send/wait (library 1.0.0). `pool` and `reset` are
    hydra.Engine's own functions (not a copy): the production wiring of retired entries (I2) and of a daemon restart is
    what the tests run."""

    _guard = threading.Lock()

    def __init__(self, settings: dict | None = None, role: str = "reader"):
        self.shared = FakeEngine(settings or {}, role)
        self.role = role
        self.key = "fake|" + role
        self.settings = settings or {}
        self._pools: dict = {}
        self._connections: dict = {}
        self._used: dict = {}
        self.pool = lambda: _RealEngine.pool(self)

    def module(self):
        return FakeClientModule

    def connect_entry(self):
        return FakeSession(FakeClientModule, DAEMON)

    def _error(self, session, exc, command):
        reply = getattr(session, "last_response", None)
        envelope = reply.get("error") if isinstance(reply, dict) and reply.get("ok") is False else None
        envelope = envelope if isinstance(envelope, dict) and envelope.get("code") == exc.code else {}
        return EngineError(exc.code, exc.message, dict(exc.details or {}), command, retry_after_ms=envelope.get("retryAfterMs"),
                           next=envelope.get("next"))

    def capabilities(self):
        if not DAEMON.queue_info:
            return {}
        return {"laneHint": 1, "queueInfo": 1, "health": 1}

    def deadline_mode(self):
        return "helper"

    def reset(self):
        """A daemon restart as the Engine sees it: the shared connection is dropped and so is every pool entry."""
        self.shared.reset()
        _RealEngine.reset(self)

    def __getattr__(self, name):   # call, hello, stop ... on the shared connection
        if name in ("shared", "_pools", "_connections", "_used"):
            raise AttributeError(name)
        return getattr(self.shared, name)


class FakeEngine:
    """The interface Hydralysis uses from hydra.Engine."""

    def __init__(self, settings: dict, role: str = "reader", start: bool = True, lane: str = ""):
        self.settings = settings
        self.role = role
        self.lane = lane
        # One daemon connection per (role, lane): a writer of one view leaving does not release another view's programs.
        self.conn = role + ("|" + lane if lane else "")
        self.key = "fake|" + self.conn
        self.daemon = DAEMON
        self.writable: set[str] = set()  # program keys this connection may write

    # --- connection -------------------------------------------------------------------------
    def reset(self):
        # Like the real daemon: committed changes in shared mode stay, the writer leaves (and every use of the connection ends:
        # a program kept for its unsaved work with no user left is an orphan, `Daemon.orphans`).
        for key in self.writable:
            program = self._program(key)
            program["writers"].discard(self.conn)
        self.writable.clear()
        with self.daemon.lock:
            for project in self.daemon.projects.values():
                for program in project["programs"].values():
                    program.setdefault("users", set()).discard(self.conn)
                    program["writers"].discard(self.conn)

    def hello(self):
        return {"protocol": 2, **self.daemon.release, "installId": "fake"}

    def stop(self, force=False):
        return {"stopped": True}

    def on_event(self, callback):
        self.callback = callback

    # --- helpers ---------------------------------------------------------------------------
    def _program(self, key: str) -> dict:
        ident, path = key.split(":", 1)
        return self.daemon.project_by_id(ident)["programs"][path]

    def _view(self, program: dict) -> dict:
        return program["live"] if program["live"] is not None else program["saved"]

    # --- commands --------------------------------------------------------------------------
    def call(self, command: str, raw: bool = False, **fields):
        with self.daemon.lock:
            self.daemon.calls.append((self.role, command, fields))
            failure = self.daemon.fail_next.pop(command, None)
            if failure:
                raise failure
            return getattr(self, "_" + command)(**fields)

    def _ping(self, **_):
        return {"pong": True}

    def _create_project(self, **_):
        # The engines this fake models predate the command; the worker falls back to RusticSetup.java.
        raise EngineError("unknown_command", "unknown command: create_project")

    def _open_project(self, path, writable=False, **_):
        norm = self.daemon._norm(path)
        if norm not in self.daemon.projects:
            raise EngineError("not_found", "no project at %s" % path)
        project = self.daemon.projects[norm]
        if "id" not in project:
            self.daemon.ids += 1
            project["id"] = "p%d" % self.daemon.ids
        reply = {"id": project["id"], "gpr": project["gpr"], "revision": project["revision"], "writable": writable}
        if self.daemon.format_info is not None:
            reply["format"] = copy.deepcopy(self.daemon.format_info)
        return reply

    def _list(self, project, sha256=None, **_):
        entries = []
        for path, program in self.daemon.project_by_id(project)["programs"].items():
            if sha256 and program["sha256"] != sha256:
                continue
            entries.append({"path": path, "name": path.lstrip("/"), "program": True, "sha256": program["sha256"],
                            "format": "Portable Executable (PE)", "language": "x86:LE:64:default"})
        return {"entries": entries}

    def _upgrade_gate(self, project, key, upgrade, backup):
        """D12: a writable upgrading open of a non-disposable project needs a backup (E2 surface, opt-in: `backup_required`)."""
        if not (self.daemon.backup_required and upgrade) or backup:
            return
        sidecar = self._sidecar(project)
        if sidecar is not None and sidecar.get("disposable", True) is not False:
            return   # a disposable fork is upgraded without a backup
        details = {"project": project["id"], "program": key, "format": copy.deepcopy(self.daemon.format_info or {}),
                   "suggest": "fork_project purpose backup"}
        reply_next = {"cmd": "fork_project", "project": project["id"], "purpose": "backup", "open": False, "verify": "hash"}
        if self.daemon.hello_extra.get("protocol", 2) >= 3:
            raise EngineError("backup_required", "upgrading %s is one-way and the project is not a disposable fork" % key, details,
                              next=reply_next)
        raise EngineError("conflict", "upgrading %s is one-way and the project is not a disposable fork" % key,
                          {**details, "reason": "backup_required"})

    def _open_program(self, path, project, writable=False, share=False, upgrade=False, backup=None, **_):
        programs = self.daemon.project_by_id(project)["programs"]
        program = programs.get(path) or programs.get("/" + path.lstrip("/"))
        if program is None:
            raise EngineError("not_found", "no program " + path)
        key = "%s:%s" % (project, "/" + path.lstrip("/"))
        if writable:
            self._upgrade_gate(self.daemon.project_by_id(project), key, upgrade, backup)
            self._refuse_if_sealed(self.daemon.project_by_id(project), "a writable open")
            program["writers"].add(self.conn)
            self.writable.add(key)
            if program["live"] is None:
                program["live"] = copy.deepcopy(program["saved"])
        program.setdefault("users", set()).add(self.conn)
        return {"key": key, "sha256": program["sha256"], "analyzed": program["analyzed"], "functions": program["functions"],
                "imageBase": program["imageBase"], "mode": "shared" if writable else "read_only", "revision": "r"}

    def _info(self, program, **_):
        entry = self._program(program)
        reply = {"key": program, "sha256": entry["sha256"], "analyzed": entry["analyzed"],
                 "changed": entry["live"] is not None and entry["live"] != entry["saved"]}
        if self.daemon.format_info is not None:
            reply["format"] = copy.deepcopy(self.daemon.format_info)
        return reply

    def _save(self, program, **_):
        entry = self._program(program)
        project = self.daemon.project_by_id(program.split(":", 1)[0])
        self._refuse_if_sealed(project, "save")
        if entry["live"] is not None:
            entry["saved"] = copy.deepcopy(entry["live"])
            self._persist(project)
            # As the real engine: the revision names the saved content, so two generations never share one (gate 9.17 H).
            saved = {path: item["saved"] for path, item in project["programs"].items()}
            project["revision"] = "rev-" + hashlib.sha256(json.dumps(saved, sort_keys=True).encode()).hexdigest()[:12]
        return {"revision": project["revision"]}

    @staticmethod
    def _persist(project):
        """Write the saved state of every program into the project's .rep folder (the fake's database files)."""
        gpr = Path(project["gpr"])
        rep = gpr.parent / (gpr.stem + ".rep")
        rep.mkdir(parents=True, exist_ok=True)
        state = {path: program["saved"] for path, program in project["programs"].items()}
        (rep / "programs.json").write_text(json.dumps(state, sort_keys=True), encoding="utf-8")

    def _sidecar(self, project):
        gpr = Path(project["gpr"])
        try:
            return json.loads((gpr.parent / (gpr.stem + ".fork.json")).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _is_sealed(self, project) -> bool:
        predicate = self.daemon.sealed_predicate
        if predicate == "none":
            return False
        gpr = Path(project["gpr"])
        sidecar = self._sidecar(project)
        if predicate == "rev6":
            return bool(sidecar) and sidecar.get("disposable") is False
        if (gpr.parent / "SEALED.json").is_file():
            return True
        return bool(sidecar) and sidecar.get("purpose") in ("generation", "backup") and sidecar.get("state") == "complete"

    def _refuse_if_sealed(self, project, what):
        if self._is_sealed(project):
            raise EngineError("sealed", "%s refused: %s is sealed" % (what, project["gpr"]),
                              {"reason": "sealed", "project": project["gpr"]})

    def _close_project(self, project, discard=False, **_):
        """This connection leaves the project (ProjectCommands.leaveProject). With discard, a program it was the last writer of
        loses its unsaved changes; a reader's discard discards nothing (a reader has nothing to discard, and the work a
        writer left in a shared program stays, as on the real daemon). The folder is kept."""
        for path, program in self.daemon.project_by_id(project)["programs"].items():
            key = "%s:%s" % (project, path)
            writer = self.conn in program["writers"] or key in self.writable
            # as on the real daemon (gate 9.17 probe): while another connection still reads the program, it keeps the edits
            # it shows that reader; only a discard by the last user disposes of them
            others = (program["writers"] | program.setdefault("users", set())) - {self.conn}
            if discard and writer and not others:
                program["live"] = None
            program["writers"].discard(self.conn)
            program.setdefault("users", set()).discard(self.conn)
            self.writable.discard(key)
        return {"closed": True}

    def _close_program(self, program, **_):
        self.writable.discard(program)
        try:
            entry = self._program(program)
        except (EngineError, KeyError):
            return {"closed": True}
        entry.setdefault("users", set()).discard(self.conn)
        entry["writers"].discard(self.conn)
        return {"closed": True}

    def _fork_project(self, project, path, writable=True, mode="auto", purpose=None, reason="manual", **_):
        source = (self.daemon.project_by_id(project) if not Path(project).suffix and not Path(project).exists()
                  else self.daemon.projects[self.daemon._norm(project)])
        destination = Path(path)
        if destination.exists() and any(destination.iterdir()):
            raise EngineError("exists", "the destination already exists: %s" % destination)
        name = Path(source["gpr"]).stem
        gpr = destination / (name + ".gpr")
        programs = {item: {"sha256": entry["sha256"], "analyzed": entry["analyzed"], "functions": entry["functions"]}
                    for item, entry in source["programs"].items()}
        origin = Path(source["gpr"]).parent
        destination.mkdir(parents=True, exist_ok=True)
        for item in origin.iterdir():  # the files of the source, as a clone has them (never its locks or its seal)
            if item.name in ("SEALED.json", "backup.json", "MANIFEST.json") or item.name.endswith((".lock", ".lock~", ".fork.json")):
                continue
            if item.is_dir():
                shutil.copytree(item, destination / item.name)
            else:
                shutil.copy2(item, destination / item.name)
        fork = self.daemon.add_project(gpr, programs)
        for item, entry in source["programs"].items():
            fork["programs"][item]["saved"] = copy.deepcopy(entry["saved"])
        sidecar = {"format": 1, "purpose": purpose or "fork", "disposable": purpose not in ("generation", "backup"),
                   "source": source["gpr"]}
        if purpose == "generation":
            sidecar["state"] = "candidate"
        if purpose == "backup":
            sidecar["state"] = "complete"
        (destination / (name + ".fork.json")).write_text(json.dumps(sidecar), encoding="utf-8")
        opened = self._open_project(str(gpr), writable=True)
        reply = {"project": opened["id"], "gpr": str(gpr), "method": "clone", "cloned": True, "bytes": 1,
                 "copyMs": self.daemon.fork_copy_ms, "purpose": purpose or "fork"}
        if purpose == "backup":
            reply["manifest"] = self._write_backup(source, destination, name, reason)
        return reply

    def _write_backup(self, source, destination: Path, name: str, reason: str) -> dict:
        """The manifest an engine writes for `fork_project purpose:"backup"` (3.4): `writer:"engine"`, the one schema of
        Hydralysis's own backups, written last and never changed (so `backups.verify` accepts it)."""
        from hydralysis import lineage
        files = lineage.tree_files(destination)
        number = next(self.daemon.backup_seq)
        manifest = {"format": 1, "kind": "ghidra-session-backup", "writer": "engine",
                    "id": "20261029T000000Z-%08x-%s" % (number, reason), "purpose": reason,
                    "createdAt": "2026-10-29T00:00:00Z", "createdBy": {"client": "hydralysis", "harness": "fake"},
                    "source": {"gpr": source["gpr"], "name": name, "revision": source["revision"]},
                    "engine": {**self.daemon.release, "dbVersions": {"program": 33, "dataTypes": 3}},
                    "stored": {"programDb": {"min": 32, "max": 32}, "programs": len(source["programs"]),
                               "scanned": len(source["programs"]), "truncated": False},
                    "files": files, "filesetSha256": lineage.fileset_sha256(files),
                    "copy": {"method": "clone", "sameVolume": True, "independent": False, "ms": self.daemon.fork_copy_ms},
                    "verify": {"level": "hash", "ok": True, "at": "2026-10-29T00:00:01Z", "sourceRevisionAfter": source["revision"]}}
        manifest["selfSha256"] = lineage.self_hash(manifest)
        (destination / "backup.json").write_bytes(lineage.canonical(manifest))
        return manifest

    def _health(self, **_):
        """The v3 `health` command (hydra.4): an engine without queue information answers like hydra.2/3 (no such command)."""
        if not self.daemon.queue_info:
            raise EngineError("bad_request", "unknown command: health", {"command": "health"})
        return {"state": "ok", "tick": {"ageMs": 10}, "watchdogStallMs": 30000, "schedulerLockOk": True,
                "queue": {"lanes": {"quick": {"running": 0, "waiting": 0}, "long": {"running": 0, "waiting": 0}}},
                **self.daemon.health_extra}

    def _status(self, **_):
        return {"projects": [{"gpr": item["gpr"], "id": item.get("id")} for item in self.daemon.projects.values()
                             if item.get("id")],
                "programs": [{key: row[key] for key in ("project", "path", "users", "writers", "unsavedEdits")}
                             for row in self.daemon.program_rows()], "clients": []}

    def _refresh(self, project, **_):
        return {"refreshed": False}

    def _cancel(self, target=None, **_):
        return {"cancelled": True}

    def _decompile(self, program, address, maxChars=32000, **_):
        """The engine's own `decompile` command (the publish verification's path): the same text the
        RusticQuery decompile action returns, without the script wrapper."""
        entry = self._program(program)
        view = self._view(entry) if program in self.writable or entry["live"] is not None else entry["saved"]
        name = view["names"].get(address, "FUN_" + address.removeprefix("0x"))
        text = "void %s(void) {}\n" % name
        return {"entry": address, "name": name, "c": text[:maxChars], "chars": len(text),
                "completed": True, "signature": "void %s(void)" % name}

    def _script(self, script, program=None, args=(), **_):
        if script != "RusticQuery.java":
            return {"output": "user script ran\n", "mode": "contained", "truncated": False}
        body = args[0]
        if body.startswith("@"):
            body = Path(body[1:]).read_text(encoding="utf-8")
        request = json.loads(body)
        entry = self._program(program)
        owner = program in self.writable
        view = self._view(entry) if owner or entry["live"] is not None else entry["saved"]
        out = {"id": request["id"], "ok": True, "sha256": entry["sha256"], "image_base": entry["imageBase"],
               "address_kind": "VA", "overlay_state": view["marker"]}
        action = request["action"]
        pending_failure = self.daemon.fail_script.get(action, 0)
        if pending_failure:
            self.daemon.fail_script[action] = pending_failure - 1
            out.update(ok=False, error="deliberate refusal of %s" % action, recoverable=True)
        elif request.get("expected_sha256") and request["expected_sha256"] != entry["sha256"]:
            out.update(ok=False, error="program SHA-256 differs", recoverable=False)
        elif action == "annotation_probe" and self.daemon.effects:
            values = []
            for item in request["options"]["probes"]:
                row = {"subject": item["subject"], "field": item["field"]}
                if item["subject"] != "*":
                    if item["field"] == "name":
                        address = item["subject"].removeprefix("address:")
                        row["value"] = view["names"].get(address, "FUN_" + address.removeprefix("0x"))
                    elif item["field"] == "signature":
                        row["value"] = view.get("sigs", {}).get(item["subject"], "absent")
                    elif item["field"] == "definition":
                        path = item["subject"].removeprefix("type:")
                        row["value"] = "sha256:" + path.strip("/") if path in view.get("types", []) else "absent"
                    else:
                        row["value"] = "absent"
                values.append(row)
            out["values"] = values
        elif action == "apply_overlays":
            if not owner:
                out.update(ok=False, error="not a writer")
            elif self._is_sealed(self.daemon.project_by_id(program.split(":", 1)[0])):
                out.update(ok=False, error="sealed", recoverable=False)
            else:
                batch = json.loads(Path(request["edits_file"]).read_text(encoding="utf-8"))
                staged = copy.deepcopy(view)
                rows = []
                seen = set()
                for edit in batch["edits"]:
                    options = edit["options"]
                    if options.get("name") == "FAIL":
                        out.update(ok=False, error="java.lang.IllegalArgumentException: overlay record refused",
                                   recoverable=True)
                        break
                    if options.get("kind") == "struct" and self.daemon.effects:
                        path = options["path"]
                        staged.setdefault("types", [])
                        rows.append({"id": edit["id"], "effects": [{"subject": "type:" + path, "field": "definition",
                                                                    "before": "absent" if path not in staged["types"] else "sha256:old",
                                                                    "after": "sha256:" + path.strip("/")}]})
                        if path not in staged["types"]:
                            staged["types"].append(path)
                        continue
                    if options.get("kind") == "signature" and self.daemon.effects:
                        address = edit["address"]
                        subject = "address:" + hex(int(address, 16))
                        used = [name for name in self.daemon.typed_names if name in options["prototype"]]
                        undefined = [name for name in used if "/" + name not in staged.get("types", [])]
                        if undefined:
                            out.update(ok=False, error="overlay record refused, nothing applied: unknown data type %s" % undefined[0],
                                       recoverable=True)
                            break
                        staged.setdefault("sigs", {})
                        rows.append({"id": edit["id"], "effects": [{"subject": subject, "field": "signature",
                                                                    "before": staged["sigs"].get(subject, "absent"),
                                                                    "after": options["prototype"]}]})
                        staged["sigs"][subject] = options["prototype"]
                        continue
                    if options.get("kind") == "rename":
                        address = edit["address"]
                        before = staged["names"].get(address, "FUN_" + address.removeprefix("0x"))
                        subject = "address:" + hex(int(address, 16))
                        if batch.get("verify_before") and self.daemon.effects and edit.get("effects") and (subject, "name") not in seen:
                            expected = edit["effects"][0]["before"]
                            if expected != before:
                                out.update(ok=False, error="verify_before mismatch: %s name expected '%s' found '%s'"
                                           % (subject, expected, before),
                                           verify_mismatch={"id": edit["id"], "subject": subject, "field": "name",
                                                            "expected": expected, "found": before})
                                break
                        seen.add((subject, "name"))
                        rows.append({"id": edit["id"], "effects": [{"subject": subject, "field": "name", "before": before,
                                                                    "after": options["name"]}]})
                        staged["names"][address] = options["name"]
                else:
                    staged["marker"] = "" if batch["state"] is None else json.dumps(batch["state"], separators=(",", ":"))
                    entry["live"] = staged
                    out["overlay_state"] = staged["marker"]
                    if self.daemon.effects:
                        out["effects"] = rows
        elif action == "decompile":
            address = request["address"]
            name = view["names"].get(address, "FUN_" + address.removeprefix("0x"))
            out.update(function={"address": address, "name": name}, c="void %s(void) {}\n" % name)
        elif action == "overlay_state":
            pass
        elif action == "functions":
            out.update(functions=[{"address": "0x140001000", "name": "first"}], truncated=False)
        else:
            out.update(result=action)
        return {"output": json.dumps(out) + "\n", "mode": "owner" if owner else "contained", "truncated": False,
                "seconds": 0.001}


class IsolatingEngine(FakeEngine):
    """FakeEngine plus the E4/E7 script-isolation surface (opt-in through CAPS)."""

    CAPS: dict = {}
    RUNS: list = []
    REVISIONS = {"n": 0}

    def capabilities(self):
        return dict(self.CAPS)

    def _info(self, program, **fields):
        reply = super()._info(program, **fields)
        reply["revision"] = self._program(program).get("rev", "rev-0")
        return reply

    def _save(self, program, **fields):
        reply = super()._save(program, **fields)
        self.REVISIONS["n"] += 1
        self._program(program)["rev"] = "rev-%d" % self.REVISIONS["n"]
        return {**reply, "revision": self._program(program)["rev"]}

    def _script(self, script, program=None, args=(), isolation=None, **fields):
        if script == "RusticQuery.java" or isolation is None:
            return super()._script(script, program=program, args=args, **fields)
        entry = self._program(program)
        unsaved = entry["live"] is not None and entry["live"] != entry["saved"]
        self.RUNS.append({"script": script, "isolation": isolation, "program": program, "basedOn": fields.get("basedOn"),
                          "unsaved": unsaved})
        if isolation == "worker":
            if not self.CAPS.get("scriptIsolation", 0) >= 2:
                raise EngineError("bad_request", "isolation must be one of [shared, exclusive, private]", {"field": "isolation"})
            if unsaved:
                raise EngineError("conflict", "%s has 1 unsaved edit(s); save it first" % program,
                                  {"reason": "unsaved", "program": program, "unsavedEdits": 1}, "script",
                                  next={"cmd": "save", "program": program})
            if script == "Deaf.java":
                raise EngineError("cancelled", "script timed out; its worker process was killed", {}, "script")
        seen = entry["saved"] if isolation in ("private", "worker") else self._view(entry)
        attempted = 1 if "mutate" in args else 0
        reply = {"output": "names=%s\n" % json.dumps(seen["names"], sort_keys=True), "truncated": False,
                 "mode": {"exclusive": "contained"}.get(isolation, isolation), "changed": False, "isolation": isolation,
                 "attemptedChanges": attempted > 0, "attemptedChangesCount": attempted,
                 "basedOn": {"saved": True, "programRevision": entry.get("rev", "rev-0")}, "unsavedIgnored": 0}
        if isolation == "private" and unsaved:
            reply["unsavedIgnored"] = 1
        if isolation == "worker":
            reply["worker"] = {"pid": 4242, "totalMs": 900, "startMs": 400, "cloneMs": 20, "killed": False}
        return reply
