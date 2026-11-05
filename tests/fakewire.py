"""The fake daemon of `fakehydra` on a real socket, as far as a Rust client can tell.

A `hydra-client` session talks to it the way it talks to the engine: an endpoint file under `<root>/hydra/state`, a held lock file,
an install folder that looks like a release, and one JSON line per message. Each connection is one `FakeEngine`, and a connection
that ends (its process was killed) is `reset`, so what it left unsaved stays in the daemon exactly as it does in the real one.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import threading
from pathlib import Path

import fakehydra
from hydralysis.hydra import EngineError

LABELS = ("id", "cmd", "client", "harness", "parallel")


def fake_install(folder: Path) -> Path:
    """The files that make a folder look like a Hydra release to `install_ok`."""
    for name in (Path("Ghidra") / "application.properties",
                 Path("Ghidra") / "Framework" / "Utility" / "lib" / "Utility.jar",
                 Path("Ghidra") / "Features" / "HeadlessSession" / "lib" / "HeadlessSession.jar"):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(b"fake")
    return folder


class WireDaemon:
    def __init__(self, root: Path, install: Path, instance: str = "rusticre", release: str = "12.3-hydra.6", engine=fakehydra.FakeEngine):
        self.engine = engine
        self.token = secrets.token_hex(16)
        self.release = release
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.connections: set[socket.socket] = set()
        self.commands: list[tuple[str, str]] = []   # (client, command) as the wire saw them
        self.hooks: dict = {}   # command -> runs once, before the first such command is answered: what happens meanwhile, or what it raises
        self.before: dict = {}   # command -> runs before each such command, with its fields
        self.rewrites: dict = {}   # command -> what the daemon says instead: (fields, reply) -> reply, or raises
        self.clients: set[str] = set()
        self.next = 0
        self.guard = threading.Lock()
        self.closing = False
        state = Path(root) / "hydra" / "state"
        state.mkdir(parents=True, exist_ok=True)
        self.lock_file = (state / (instance + ".lock")).open("a+b")
        self.lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(self.lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.lockf(self.lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB, 1)
        self.endpoint = state / (instance + ".json")
        self.endpoint.write_text(json.dumps({"host": "127.0.0.1", "port": self.port, "token": self.token, "protocol": 2,
                                             "install": str(install), "pid": os.getpid()}), encoding="utf-8")
        self.acceptor = threading.Thread(target=self._accept, name="fakewire-accept", daemon=True)
        self.acceptor.start()

    def close(self) -> None:
        if self.closing:
            return
        self.closing = True
        self.server.close()
        with self.guard:
            connections = list(self.connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        self.endpoint.unlink(missing_ok=True)
        if os.name == "nt":
            import msvcrt
            self.lock_file.seek(0)
            try:
                msvcrt.locking(self.lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        self.lock_file.close()

    def _accept(self) -> None:
        while not self.closing:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with self.guard:
                self.connections.add(connection)
            threading.Thread(target=self._serve, args=(connection,), name="fakewire-conn", daemon=True).start()

    def _hello(self, message: dict) -> dict:
        if message.get("token") != self.token:
            raise EngineError("unauthorized", "the token does not match")
        with self.guard:
            self.clients.add(str(message.get("client")))
        daemon = fakehydra.DAEMON
        return {"protocol": 2, **daemon.release, "hydraVersion": self.release, "installId": "fake", **daemon.hello_extra}

    def _serve(self, connection: socket.socket) -> None:
        with self.guard:
            self.next += 1
            name = "wire%d" % self.next
        engine = self.engine({}, role=name)
        reader = connection.makefile("rb")
        writing = threading.Lock()
        client = ""

        def answer(message: dict, reply: dict) -> None:
            data = json.dumps({"id": message.get("id"), **reply}).encode() + b"\n"
            with writing:
                connection.sendall(data)

        try:
            for line in reader:
                message = json.loads(line)
                command = message.get("cmd")
                client = str(message.get("client") or client)
                with self.guard:
                    self.commands.append((client, command))
                try:
                    hook = self.hooks.pop(command, None)
                    if hook:
                        hook()
                    if command == "hello":
                        result = self._hello(message)
                    elif command == "cancel":
                        result = {"cancelled": False}
                    else:
                        fields = {key: value for key, value in message.items() if key not in LABELS}
                        if command in self.before:
                            self.before[command](fields)
                        result = engine.call(command, **fields)
                        if command in self.rewrites:
                            result = self.rewrites[command](fields, result)
                    answer(message, {"ok": True, "result": result})
                except EngineError as error:
                    payload = {"code": error.code, "message": error.message, "details": dict(error.details or {})}
                    if getattr(error, "retry_after_ms", None) is not None:
                        payload["retryAfterMs"] = error.retry_after_ms
                    answer(message, {"ok": False, "error": payload})
                except Exception as error:  # a fake's bug must reach the test as a failed call, not as a hung client
                    answer(message, {"ok": False, "error": {"code": "fake_bug", "message": "%s: %s" % (type(error).__name__, error),
                                                            "details": {}}})
        except (OSError, ValueError):
            pass
        finally:
            engine.reset()
            with self.guard:
                self.connections.discard(connection)
            try:
                connection.close()
            except OSError:
                pass
