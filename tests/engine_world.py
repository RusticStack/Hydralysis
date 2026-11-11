"""A prepared target on the real engine, driven through `hydralysis.exe` only: the shared world of the real-engine modules
(test_engine_real, test_engine_scripts, test_engine_export, test_engine_options).

Integration-gated: HYDRALYSIS_INTEGRATION_ENGINE names a Hydra install and HYDRALYSIS_INTEGRATION_CLIENT its `ghidra_session.py`
(HYDRALYSIS_INTEGRATION_UNPINNED=1 for an engine that is not the pinned release, HYDRALYSIS_INTEGRATION_JAVA or JAVA_HOME a JDK,
HYDRALYSIS_INTEGRATION_BINARY the PE to prepare, default Windows' whoami.exe). Every world has its own data root (under
HYDRALYSIS_TEST_ROOT), its own configuration and its own daemon, stopped through the executable at the end.

What a test asks the daemon itself goes through the engine's own client library (`test_engine_prepare_native.Engine`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import struct
import time
import unittest
from pathlib import Path

from support import workdir
from test_engine_prepare_native import Engine, engine_session
from test_mcp_differential import INITIALIZE, native_host, request_line
from test_mcp_native import BINARY


def _env(name: str) -> str | None:
    return os.environ.get("HYDRALYSIS_" + name) or os.environ.get("RUSTICRE_" + name)


ENGINE = _env("INTEGRATION_ENGINE")
CLIENT = _env("INTEGRATION_CLIENT")
TARGET_BINARY = _env("INTEGRATION_BINARY") or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "whoami.exe")
FIXTURES = _env("INTEGRATION_FIXTURES")
READY = bool(BINARY and ENGINE and CLIENT and Path(ENGINE).is_dir() and Path(CLIENT).is_file())
WHY = "set HYDRALYSIS_INTEGRATION_ENGINE and HYDRALYSIS_INTEGRATION_CLIENT (a real Hydra install); the executable must be built"
needs_real_engine = unittest.skipUnless(READY, WHY)
ACTIVE = ("queued", "starting", "running", "cancelling")


class Refused(RuntimeError):
    """A tool answer with isError: the text is the refusal; `payload` its JSON object, when it holds one."""

    @property
    def payload(self) -> dict:
        text = str(self)
        start = text.find("{")
        try:
            return json.loads(text[start:]) if start >= 0 else {}
        except ValueError:
            return {}


class Host:
    """One `hydralysis.exe mcp`, as one agent sees it."""

    def __init__(self, env: dict, cwd: Path):
        self.server = native_host(env, cwd)
        self.next = 1
        self.server.ask(INITIALIZE)

    def tool(self, name: str, arguments: dict, timeout: float = 600.0) -> str:
        self.next += 1
        reply = self.server.ask(request_line(self.next, name, arguments), timeout=timeout)
        assert reply is not None, "the server closed"
        result = json.loads(reply)["result"]
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise Refused(text)
        return text

    def record(self, name: str, arguments: dict, timeout: float = 600.0) -> dict:
        text = self.tool(name, arguments, timeout)
        try:
            return json.loads(text)
        except ValueError:
            raise AssertionError("not a record: %s" % text[:1500]) from None

    def close(self) -> None:
        self.server.close()


EXCLUDED_NAMES = {"MANIFEST.json", "SEALED.json", "projectState", "backup.json"}


def tree_hash(folder: Path) -> str:
    """A project tree's content hash, the oracle O1 of the lineage: every file's relative path and bytes, in path order, without what
    is state of the engine or of a lock (projectState, *.lock, the manifests) and with a fork sidecar's lifecycle `state` left out."""
    digest = hashlib.sha256()
    for path in sorted(p for p in Path(folder).rglob("*") if p.is_file()):
        if path.name in EXCLUDED_NAMES or path.name.endswith((".lock", ".lock~")):
            continue
        body = path.read_bytes()
        if path.name.endswith(".fork.json"):
            try:
                record = json.loads(body)
                body = json.dumps({key: item for key, item in record.items() if key != "state"}, sort_keys=True).encode("utf-8")
            except ValueError:
                pass
        digest.update(path.relative_to(folder).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(body).digest())
    return digest.hexdigest()


def data_section_address(exe: Path) -> str:
    """The VA of the first initialised non-code section of a PE: a mapped data address to label."""
    data = exe.read_bytes()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, header + 6)[0]
    optional_size = struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    base = struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, optional + 28)[0]
    for index in range(count):
        at = optional + optional_size + 40 * index
        _, address, raw_size, _ = struct.unpack_from("<IIII", data, at + 8)
        characteristics = struct.unpack_from("<I", data, at + 36)[0]
        if not characteristics & 0x20000000 and raw_size:
            return hex(base + address)
    raise AssertionError("%s has no initialised data section" % exe)


def entry_bytes(exe: Path, va: int, count: int = 3) -> str:
    """COUNT bytes of the file image at VA, as `AA BB CC` (an `expect` for function edits)."""
    data = exe.read_bytes()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    sections = struct.unpack_from("<H", data, header + 6)[0]
    optional_size = struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    base = struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, optional + 28)[0]
    rva = va - base
    for index in range(sections):
        at = optional + optional_size + 40 * index
        size, address, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
        if address <= rva < address + max(size, raw_size):
            offset = raw + rva - address
            return " ".join("%02X" % byte for byte in data[offset:offset + count])
    raise AssertionError("VA %#x is in no section" % va)


class World:
    """SOURCE prepared once as TARGET under a data root of its own; `host()` starts a server on it."""

    def __init__(self, source: Path, label: str, target: str, extra_settings: dict | None = None):
        self.work = workdir(label)
        self.root = Path(self.work.name)
        self.target = target
        self.exe = self.root / ("fixture" + Path(source).suffix)
        shutil.copy2(source, self.exe)
        self.data = self.root / "data"
        self.settings = {"root": str(self.data), "hydra_dir": ENGINE, "hydra_client": CLIENT, "hydra_idle_s": 900}
        if _env("INTEGRATION_UNPINNED") and not _env("INTEGRATION_PINNED"):
            self.settings["hydra_allow_unpinned"] = True
        java = _env("INTEGRATION_JAVA") or os.environ.get("JAVA_HOME")
        if java:
            self.settings["java_home"] = java.rstrip("\\/")
        self.settings.update(extra_settings or {})
        self.config = self.root / "config.json"
        self.write_config()
        (self.root / "home").mkdir()
        self.hosts: list[Host] = []
        self.main = self.host()
        job = self.main.record("prepare", {"exe": str(self.exe), "target": target})
        self.prepared = self.until_ended(job["job_id"], 900)
        if self.prepared["state"] != "done":
            raise AssertionError("prepare did not finish: %s" % json.dumps(self.prepared)[:3000])

    def write_config(self) -> None:
        self.config.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")

    def environment(self) -> dict:
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("HYDRALYSIS_", "RUSTICRE_"))}
        home = str(self.root / "home")
        env.update({"HYDRALYSIS_ROOT": str(self.data), "HYDRALYSIS_CONFIG": str(self.config), "APPDATA": home, "LOCALAPPDATA": home})
        return env

    def host(self) -> Host:
        host = Host(self.environment(), self.root)
        self.hosts.append(host)
        return host

    def until_ended(self, job_id: str, timeout_s: float = 600.0, host: Host | None = None) -> dict:
        host = host or self.main
        deadline = time.monotonic() + timeout_s
        while True:
            status = host.record("job", {"id": job_id})
            if status["state"] not in ACTIVE:
                return status
            if time.monotonic() > deadline:
                raise AssertionError("still %s: %s" % (status["state"], json.dumps(status)[:1500]))
            time.sleep(0.5)

    def ask(self, action: str, address: str = "", *, target: str | None = None, host: Host | None = None, timeout_s: int = 300,
            **fields) -> dict:
        arguments = {"target": target or self.target, "action": action, "timeout_s": timeout_s}
        if address:
            arguments["address"] = address
        for key in ("limit", "cursor", "contains"):
            if key in fields:
                arguments[key] = fields.pop(key)
        if fields.get("options") is not None:
            arguments["options"] = fields.pop("options")
        assert not fields, fields
        return (host or self.main).record("ghidra_query", arguments)

    def revision(self, view: str = "", host: Host | None = None) -> int:
        return self.ask("status", options={"view": view} if view else {}, host=host)["view_revision"]

    def edit(self, address: str, view: str = "", host: Host | None = None, **options) -> dict:
        """A type_edit at the view's current revision."""
        body = {"source": "integration test", "expect_revision": self.revision(view, host), **options}
        if view:
            body["view"] = view
        return self.ask("type_edit", address, options=body, host=host)

    def engine(self) -> Engine:
        return Engine(self.settings)

    def project_folder(self) -> Path:
        return Path(self.prepared["project"]["gpr"]).parent

    def close(self) -> None:
        try:
            try:
                self.main.tool("backend", {"action": "stop", "force": True}, timeout=180)
            except Exception:  # noqa: BLE001 - a daemon that ignored the stop is killed below
                pass
            for host in self.hosts:
                host.close()
            try:
                with engine_session(self.settings):
                    alive = True
            except Exception:  # noqa: BLE001 - nothing answers: it is gone
                alive = False
            if alive:
                from test_engine_prepare_native import engine_client
                module = engine_client(CLIENT)
                daemon = module.Daemon(ENGINE, str(self.data / "hydra" / "state"), "rusticre")
                daemon.kill()
        finally:
            time.sleep(1)
            # a backup's files are read-only (the executable seals them): writable again before they are removed
            def writable(function, path, _error):
                os.chmod(path, stat.S_IWRITE)
                function(path)
            shutil.rmtree(self.work.name, onexc=writable)
