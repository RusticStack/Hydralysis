"""The executable's MCP server (native/hydralysis-mcp) against the Python server it replaced: the same wire bytes for the same
requests. Python's replies are the ones recorded at b8dd152 (`tests/recordings`).

The tests that need the binary skip when it is not built (`cargo xtask dev`, or HYDRALYSIS_MCP_BIN), unless
HYDRALYSIS_REQUIRE_BINARIES is set: the test matrix sets it, so that these tests cannot silently stop running.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import struct
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from recordings import Recording
from support import WorkDir
from testlib import REPOSITORY, exe_path  # noqa: F401 - other modules import REPOSITORY from here

BINARY = exe_path()
if not BINARY and os.environ.get("HYDRALYSIS_REQUIRE_BINARIES"):
    raise RuntimeError("hydralysis.exe is not built and HYDRALYSIS_REQUIRE_BINARIES is set (cargo xtask dev, or HYDRALYSIS_MCP_BIN)")
needs_binary = unittest.skipUnless(BINARY, "hydralysis.exe is not built (cargo xtask dev, or HYDRALYSIS_MCP_BIN)")


# ---- a small PE32+ with code, strings, pdata, imports and (optionally) a version resource -------------------------

def _utf16(text: str) -> bytes:
    return text.encode("utf-16le") + b"\0\0"


def _pad4(blob: bytes) -> bytes:
    return blob + b"\0" * (-len(blob) % 4)


def _block(key: str, value: bytes, children: bytes, kind: int, value_length: int) -> bytes:
    head = _pad4(struct.pack("<HHH", 0, value_length, kind) + _utf16(key))
    body = _pad4(head + value) + children
    return struct.pack("<H", len(body)) + body[2:]


def version_resource(version: str, copyright_text: str) -> bytes:
    def string(key, value):
        return _pad4(_block(key, _utf16(value), b"", 1, len(value) + 1))
    table = _block("040904B0", b"", string("FileVersion", version) + string("LegalCopyright", copyright_text), 1, 0)
    info = _block("StringFileInfo", b"", _pad4(table), 1, 0)
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    return _block("VS_VERSION_INFO", fixed, _pad4(info), 0, len(fixed))


def build_pe(path: Path, *, version: str | None = None) -> Path:
    """A strictly aligned PE32+ whose .text calls 0x1100, loads a string and returns; imports from KERNEL32."""
    text = bytearray(0x200)
    text[0:5] = bytes.fromhex("48895c2408")                                   # mov [rsp+8], rbx
    text[5:10] = b"\xe8" + struct.pack("<i", 0x1100 - (0x1005 + 5))           # call 0x1100
    text[10:17] = b"\x48\x8d\x05" + struct.pack("<i", 0x2000 - (0x100A + 7))  # lea rax, [rip+...] -> 0x2000
    text[17] = 0xC3
    text[0x100:0x107] = bytes.fromhex("48895c240857c3")
    rdata = bytearray(0x200)
    rdata[0:18] = b"Hello Native Host\0"
    wide = "Wide String Value".encode("utf-16le") + b"\0\0"
    rdata[0x40:0x40 + len(wide)] = wide
    pdata = bytearray(0x200)
    struct.pack_into("<IIIIII", pdata, 0, 0x1000, 0x1020, 0x2100, 0x1100, 0x1110, 0x2100)
    idata = bytearray(0x200)
    struct.pack_into("<IIIII", idata, 0, 0x4040, 0, 0, 0x40C0, 0x4060)
    struct.pack_into("<QQ", idata, 0x40, 0x4080, 0x40A0)
    struct.pack_into("<QQ", idata, 0x60, 0x4080, 0x40A0)
    idata[0x80:0x80 + 2 + 12] = struct.pack("<H", 1) + b"ExitProcess\0"
    idata[0xA0:0xA0 + 2 + 13] = struct.pack("<H", 2) + b"GetLastError\0"
    idata[0xC0:0xC0 + 13] = b"KERNEL32.dll\0"
    sections = [(b".text", 0x1000, text, 0x60000020), (b".rdata", 0x2000, rdata, 0x40000040),
                (b".pdata", 0x3000, pdata, 0x40000040), (b".idata", 0x4000, idata, 0xC0000040)]
    resource_dir = (0, 0)
    if version is not None:
        blob = version_resource(version, "(c) caf\u00e9 Corp")
        rsrc = bytearray(0x400)
        struct.pack_into("<IIHHHH", rsrc, 0, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, 16, 16, 0x80000018)                      # type 16 -> dir at 0x18
        struct.pack_into("<IIHHHH", rsrc, 0x18, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, 0x28, 1, 0x80000030)                     # id 1 -> dir at 0x30
        struct.pack_into("<IIHHHH", rsrc, 0x30, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, 0x40, 0x409, 0x48)                       # lang -> data entry at 0x48
        struct.pack_into("<IIII", rsrc, 0x48, 0x5000 + 0x60, len(blob), 0, 0)
        rsrc[0x60:0x60 + len(blob)] = blob
        sections.append((b".rsrc", 0x5000, rsrc, 0x40000040))
        resource_dir = (0x5000, 0x400)
    header = bytearray(0x400)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x84, 0x8664, len(sections), 0x5F5E1000, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into("<HBB", header, optional, 0x20B, 14, 0)
    struct.pack_into("<IIIII", header, optional + 4, 0x200, 0x600, 0, 0x1000, 0x1000)
    struct.pack_into("<Q", header, optional + 24, 0x140000000)
    struct.pack_into("<II", header, optional + 32, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", header, optional + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", header, optional + 56, 0x6000, 0x400, 0, 3)
    struct.pack_into("<I", header, optional + 108, 16)
    directories = optional + 112
    struct.pack_into("<II", header, directories + 8, 0x4000, 0x28)           # import
    struct.pack_into("<II", header, directories + 16, *resource_dir)        # resource
    struct.pack_into("<II", header, directories + 24, 0x3000, 0x18)         # exception
    table = optional + 240
    data = bytearray(header)
    offset = 0x400
    for index, (name, rva, content, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", data, table + 40 * index, name, len(content), rva, len(content), offset,
                         0, 0, 0, 0, flags)
        data += content
        offset += len(content)
    path.write_bytes(bytes(data))
    return path


def recorded(recording: Recording, tool: str, arguments: dict) -> str:
    """What the Python server said for the call (the text, or `Type: message` and `next:` of the error it raised), recorded under
    the call itself."""
    return recording.reference("%s %s" % (tool, json.dumps(arguments, sort_keys=True)))


class Host:
    """The native host on pipes; replies are read by a thread so a test can wait with a timeout."""

    def __init__(self, extra_env: dict | None = None):
        env = dict(os.environ)
        env.update({"HYDRALYSIS_MCP_ENV_TTL_S": "0"})
        env.update(extra_env or {})
        # the checkout is the working folder, as it was when Python's answers were recorded: a relative path in a request resolves there
        self.process = subprocess.Popen([BINARY, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=REPOSITORY)
        self.lines: queue.Queue = queue.Queue()
        self.counter = 0
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, message: dict | bytes) -> None:
        raw = message if isinstance(message, bytes) else json.dumps(message).encode("utf-8") + b"\n"
        self.process.stdin.write(raw)
        self.process.stdin.flush()

    def line(self, timeout: float = 60.0) -> bytes | None:
        return self.lines.get(timeout=timeout)

    def request(self, method: str, params: dict | None = None, timeout: float = 60.0) -> bytes:
        self.counter += 1
        message = {"jsonrpc": "2.0", "id": self.counter, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        return self.line(timeout)

    def call(self, tool: str, arguments: dict | None = None) -> dict:
        params = {"name": tool}
        if arguments is not None:
            params["arguments"] = arguments
        return json.loads(self.request("tools/call", params))["result"]

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=30)
        finally:
            if self.process.poll() is None:
                self.process.kill()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class CatalogFile(unittest.TestCase):
    def test_catalog_epoch_and_budget_are_unchanged(self):
        data = json.loads((REPOSITORY / "native" / "hydralysis-mcp" / "catalog.json").read_text(encoding="utf-8"))
        python = Recording(self).reference("epoch and hash")
        self.assertEqual((data["epoch"], data["hash"]), python)
        self.assertLess(len(json.dumps(data["tools"]).encode("utf-8")), 13312)


ENVIRONMENT_META = re.compile(rb'"hydralysis/environment": (\{.*\})(\}\}\}\n)$')


def apart(raw: bytes) -> tuple[bytes, dict | None]:
    """An `initialize` reply as its bytes with the environment report (the last item of `_meta`) taken out, and that report."""
    found = ENVIRONMENT_META.search(raw)
    if not found:
        return raw, None
    return raw[:found.start(1)] + b"<ENVIRONMENT>" + found.group(2), json.loads(found.group(1))


@needs_binary
class Wire(unittest.TestCase):
    def test_control_messages_are_byte_identical_to_the_python_server(self):
        with WorkDir("wire") as work:
            root = str(Path(work) / "data")
            config = str(Path(work) / "config.json")
            recording = Recording(self, relocate={"HYDRALYSIS_ROOT": root, "HYDRALYSIS_CONFIG": config})
            with Host({"HYDRALYSIS_ROOT": root, "HYDRALYSIS_CONFIG": config}) as host:
                for method, params in (("ping", None), ("tools/list", None), ("resources/list", None),
                                       ("resources/templates/list", None), ("prompts/list", None),
                                       ("nonsense/method", None),
                                       ("initialize", {"protocolVersion": "2025-06-18"}),
                                       ("initialize", {"protocolVersion": "1999-01-01", "capabilities": {}})):
                    with self.subTest(method=method, params=params):
                        message = {"jsonrpc": "2.0", "id": 1, "method": method}
                        if params is not None:
                            message["params"] = params
                        host.send(message)
                        mine, theirs = apart(host.line()), apart(recording.reference(json.dumps(message)))
                        self.assertEqual(mine[0], theirs[0])
                        # the environment describes the machine and the data root of the run (its drive, its file system, the
                        # warnings that follow from them): the same report, not the same machine
                        self.assertEqual(list(mine[1] or {}), list(theirs[1] or {}))

    def test_notifications_and_requests_without_a_reply_stay_silent(self):
        with Host() as host:
            host.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            host.send({"jsonrpc": "2.0", "id": 9, "method": "notifications/initialized"})
            host.send({"jsonrpc": "2.0", "id": None, "method": "no/such"})
            host.send({"jsonrpc": "2.0", "method": "no/such"})
            self.assertEqual(json.loads(host.request("ping"))["id"], 1)   # the first line out is the ping's

    def test_ids_of_every_json_type_are_echoed_like_python(self):
        recording = Recording(self)
        with Host() as host:
            for ident in ("a", 7, None, 1.5, "ü"):
                message = {"jsonrpc": "2.0", "id": ident, "method": "ping"}
                host.send(message)
                self.assertEqual(host.line(), recording.reference(json.dumps(message)))

    def test_tools_list_is_the_python_table_with_the_python_separators(self):
        with Host() as host:
            line = host.request("tools/list")
        table = Recording(self).reference("tool table")
        expected = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": table}}, ensure_ascii=False)
        self.assertEqual(line.decode("utf-8"), expected + "\n")

    def test_malformed_input_gets_the_json_rpc_errors_of_the_python_server(self):
        with Host() as host:
            host.send(b"{not json\n")
            self.assertEqual(json.loads(host.line())["error"]["code"], -32700)
            host.send(b"[]\n")
            self.assertEqual(host.line(), b'{"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "invalid request"}}\n')
            host.send(b"null\n")
            self.assertEqual(json.loads(host.line())["error"]["code"], -32600)
            host.send(b'{"jsonrpc":"2.0","id":5,"method":"ping","params":[1]}\n')
            self.assertEqual(host.line(), b'{"jsonrpc": "2.0", "id": 5, "error": {"code": -32602, "message": "params must be an object"}}\n')
            host.send(b'{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}\n')
            reply = json.loads(host.line())["result"]
            refusal = Recording(self).reference("unknown tool")
            self.assertEqual((reply["isError"], reply["content"][0]["text"]), (True, refusal))
            # The session survives all of it.
            self.assertEqual(json.loads(host.request("ping"))["result"], {})

    def test_framed_input_gets_a_framed_reply(self):
        process = subprocess.Popen([BINARY, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ))
        try:
            body = b'{"jsonrpc":"2.0","id":3,"method":"ping"}'
            process.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
            process.stdin.flush()
            reply = b'{"jsonrpc": "2.0", "id": 3, "result": {}}'
            expected = b"Content-Length: %d\r\n\r\n" % len(reply) + reply
            self.assertEqual(process.stdout.read(len(expected)), expected)
        finally:
            process.stdin.close()
            process.wait(timeout=30)


@needs_binary
class NativeTools(unittest.TestCase):
    """Replies of the ported tools equal the Python implementation's."""

    @classmethod
    def setUpClass(cls):
        cls.work = WorkDir("native")
        cls.plain = build_pe(Path(cls.work.name) / "plain.exe")
        cls.versioned = build_pe(Path(cls.work.name) / "versioned.exe", version="9.8.7.6")

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def cases(self, exe: Path) -> list[tuple[str, dict]]:
        e = str(exe)
        return [
            ("fingerprint", {"exe": e}), ("fingerprint", {"exe": e, "detail": "sections"}),
            ("imports", {"exe": e}), ("imports", {"exe": e, "pattern": "exit", "limit": 1}),
            ("imports", {"exe": e, "pattern": "^nothing$"}), ("imports", {"exe": e, "limit": 1}),
            ("function", {"exe": e, "address": "rva:0x1004"}), ("function", {"exe": e, "address": "va:0x140001100"}),
            ("function", {"exe": e, "address": "0x1100"}), ("function", {"exe": e, "address": 4352}),
            ("function", {"exe": e, "address": "rva:0x2000"}),
            ("bytes", {"exe": e, "address": "rva:0x1000"}), ("bytes", {"exe": e, "address": "rva:0x1000", "size": 64}),
            ("bytes", {"exe": e, "address": "0x2000", "size": 5}),
            ("strings", {"exe": e, "pattern": "Hello|Wide"}), ("strings", {"exe": e, "pattern": "Wide", "limit": 1}),
            ("strings", {"exe": e, "pattern": "^[A-Z]"}), ("strings", {"exe": e, "pattern": "zzzz"}),
            ("strings", {"exe": e, "pattern": ""}),
            ("sigscan", {"exe": e, "pattern": "48 89 5C 24 ??"}), ("sigscan", {"exe": e, "pattern": "48895c24", "limit": 1}),
            ("sigscan", {"exe": e, "pattern": "de ad be ef"}),
            ("callers", {"exe": e, "address": "rva:0x1100"}), ("callers", {"exe": e, "address": "0x1100", "limit": 1}),
            ("xrefs", {"exe": e, "address": "rva:0x2000"}), ("xrefs", {"exe": e, "address": "rva:0x2040", "limit": 1}),
            ("xrefs", {"exe": e, "address": "va:0x140002000"}),
            ("imports", {"exe": e, "limit": 1, "cursor": 1}), ("imports", {"exe": e, "cursor": 1000}),
            ("strings", {"exe": e, "pattern": "Hello|Wide", "limit": 1, "cursor": 1}),
            ("strings", {"exe": e, "pattern": "Hello|Wide", "min_length": 12}),
            ("strings", {"exe": e, "pattern": "^.+$", "min_length": 1, "limit": 3}),
            ("sigscan", {"exe": e, "pattern": "48 89 5C 24 ??", "limit": 1}),
            ("sigscan", {"exe": e, "pattern": "48 89 5C 24 ??", "limit": 1, "cursor": 1}),
            ("callers", {"exe": e, "address": "rva:0x1100", "cursor": 1}),
            ("xrefs", {"exe": e, "address": "rva:0x2000", "cursor": 1}),
        ]

    def recording(self) -> Recording:
        return Recording(self, relocate={"WORK": self.work.name})

    def test_ported_tools_equal_the_python_replies(self):
        recording = self.recording()
        with Host() as host:
            for exe in (self.plain, self.versioned):
                for tool, arguments in self.cases(exe):
                    with self.subTest(tool=tool, arguments=arguments):
                        expected = recorded(recording, tool, arguments)
                        reply = host.call(tool, arguments)
                        self.assertFalse(reply["isError"], reply["content"][0]["text"][:200])
                        self.assertEqual(reply["content"][0]["text"], expected)

    def test_the_version_resource_reaches_the_header(self):
        with Host() as host:
            text = host.call("fingerprint", {"exe": str(self.versioned)})["content"][0]["text"]
        self.assertIn(" version 9.8.7.6\n", text)
        self.assertIn('"file_version": "9.8.7.6"', text)

    def test_system_images_match_when_present(self):
        root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        names = [name for name in ("notepad.exe", "kernel32.dll", "ntdll.dll", "calc.exe", "cmd.exe", "user32.dll")
                 if (root / name).is_file()]
        if not names:
            self.skipTest("no system images")
        recording = self.recording()
        # a recording on a system image holds for its bytes only: one a Windows update changed is left out, by name
        digests = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
        recorded_digests = recording.reference("system images")
        changed = sorted(name for name in names if recorded_digests.get(name) != digests[name])
        if changed:
            print("\n%s: changed system images %s are not compared" % (self.id(), changed), file=sys.stderr)
        names = [name for name in names if name not in changed]
        if not names:
            self.skipTest("every system image changed since the recording")
        with Host() as host:
            for name in names:
                exe = str(root / name)
                header = recorded(recording, "fingerprint", {"exe": exe})
                entry = header.split("entry_rva ")[1].split()[0]
                for tool, arguments in (("fingerprint", {"exe": exe}), ("imports", {"exe": exe, "limit": 200}),
                                        ("function", {"exe": exe, "address": "rva:" + entry}),
                                        ("bytes", {"exe": exe, "address": "rva:" + entry, "size": 48}),
                                        ("strings", {"exe": exe, "pattern": "Microsoft", "limit": 5}),
                                        ("strings", {"exe": exe, "pattern": "Microsoft", "limit": 5, "cursor": 2, "min_length": 12}),
                                        ("imports", {"exe": exe, "limit": 5, "cursor": 5}),
                                        ("sigscan", {"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5}),
                                        ("sigscan", {"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5, "cursor": 5}),
                                        ("callers", {"exe": exe, "address": "rva:" + entry, "limit": 5}),
                                        ("xrefs", {"exe": exe, "address": "rva:" + entry, "limit": 5})):
                    with self.subTest(image=name, tool=tool):
                        self.assertEqual(host.call(tool, arguments)["content"][0]["text"], recorded(recording, tool, arguments))


@needs_binary
class ErrorPaths(unittest.TestCase):
    """The error paths and corners a Python worker used to answer, byte for byte."""

    @classmethod
    def setUpClass(cls):
        cls.work = WorkDir("delegate")
        cls.exe = build_pe(Path(cls.work.name) / "plain.exe")

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def test_unported_tools_and_error_paths_equal_the_python_replies(self):
        e = str(self.exe)
        calls = [("disasm", {"exe": e, "address": "rva:0x1000", "count": 4}), ("inspect", {"exe": e, "address": "rva:0x1100"}),
                 ("callees", {"exe": e, "address": "rva:0x1000"}), ("fingerprint", {"exe": e, "detail": "exports"}),
                 ("fingerprint", {"exe": e, "detail": "functions", "limit": 1}),
                 ("disasm", {"exe": e, "address": "main"}), ("disasm", {"exe": e}), ("fingerprint", {}),
                 ("strings", {"exe": e, "pattern": "x", "min_length": 0}),
                 ("function", {"exe": e, "address": "rva:0xffffffff"}),       # not in a section: a ValueError
                 ("function", {"exe": str(self.exe) + ".missing", "address": "rva:0x1000"}),
                 ("bytes", {"exe": e, "address": "rva:0x1000", "size": 0}),   # limit out of range
                 ("strings", {"exe": e, "pattern": "(?i)hello"}), ("strings", {"exe": e, "pattern": "("}),
                 ("sigscan", {"exe": e, "pattern": "zz"}),
                 ("evidence_list", {"db": str(Path(self.work.name) / "evidence.db")})]
        recording = Recording(self, relocate={"WORK": self.work.name})
        with Host() as host:
            for tool, arguments in calls:
                with self.subTest(tool=tool, arguments=arguments):
                    reply = host.call(tool, arguments)
                    expected, succeeds = recording.reference("%s %s" % (tool, json.dumps(arguments, sort_keys=True)))
                    self.assertEqual(reply["content"][0]["text"], expected)
                    self.assertEqual(reply["isError"], not succeeds)

@needs_binary
def granted_cpus() -> int:
    """The CPU count the server inherits, following the Python implementation's lane sizing."""
    override = os.environ.get("PYTHON_CPU_COUNT")
    if override and int(override) > 0:
        return int(override)
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            process_mask, system_mask = ctypes.c_size_t(0), ctypes.c_size_t(0)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.GetProcessAffinityMask.argtypes = (wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t))
            if kernel32.GetProcessAffinityMask(kernel32.GetCurrentProcess(), ctypes.byref(process_mask), ctypes.byref(system_mask)) and process_mask.value:
                return bin(process_mask.value).count("1")
            kernel32.GetActiveProcessorCount.restype = wintypes.DWORD
            count = int(kernel32.GetActiveProcessorCount(0xFFFF))
            if count:
                return count
        except (OSError, AttributeError, ValueError):
            pass
    count = os.process_cpu_count() if hasattr(os, "process_cpu_count") else None
    if count is None and hasattr(os, "sched_getaffinity"):
        count = len(os.sched_getaffinity(0))
    return max(1, int(count or os.cpu_count() or 1))


def fast_lane_limit() -> int:
    fast = min(16, max(4, granted_cpus()))
    return max(8, 2 * fast)


class Lanes(unittest.TestCase):
    """No call starts a process, cancellation and lane limits. A call is held by an evidence ledger another connection holds
    exclusively: `evidence_add` waits for it (`BUSY_TIMEOUT_MS`) on the fast lane."""

    def setUp(self):
        self.work = WorkDir("lanes")
        self.env = {"HYDRALYSIS_ROOT": str(Path(self.work.name) / "data"),
                    "HYDRALYSIS_CONFIG": str(Path(self.work.name) / "config.json")}
        (Path(self.work.name) / "config.json").write_text("{}", encoding="utf-8")
        self.db = str(Path(self.work.name) / "ledger.db")

    def tearDown(self):
        self.work.cleanup()

    def wait_for(self, predicate, seconds=15.0):
        import time
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if predicate():
                return True
            time.sleep(0.1)
        return False

    def claim(self, ident: int) -> dict:
        return {"jsonrpc": "2.0", "id": ident, "method": "tools/call",
                "params": {"name": "evidence_add", "arguments": {"db": self.db, "game": "g", "build": "b", "kind": "function",
                                                                 "name": "n%d" % ident, "note": "x", "source": "s"}}}

    def held(self):
        """The ledger, created and then held exclusively until the connection it returns commits."""
        import sqlite3
        with Host(self.env) as host:
            self.assertFalse(host.call("evidence_add", self.claim(1)["params"]["arguments"])["isError"])
        holder = sqlite3.connect(self.db, isolation_level=None, check_same_thread=False)
        holder.execute("BEGIN EXCLUSIVE")
        return holder

    def test_no_call_starts_a_worker(self):
        """The calls a Python worker used to answer: each is answered, and the server starts no process for any of them."""
        e = str(build_pe(Path(self.work.name) / "plain.exe"))
        calls = [("ghidra_run", {"target": "nope", "script": "S"}), ("ghidra_query", {"target": "nope", "action": "decompile", "address": "rva:0x1000"}),
                 ("ghidra_query", {"target": "nope", "action": "export"}), ("runtime", {"action": "status"}), ("runtime", {}),
                 ("trace", {"action": "status", "session": "nope"}), ("backend", {}), ("backend", {"action": "help", "options": {"topic": 3}}),
                 ("job", {}), ("prepare", {"action": "plan", "exe": e}), ("disasm", {"exe": e, "address": "hash:0x12"}),
                 ("imports", {"exe": e, "cursor": str(2 ** 80)}), ("prologue", {"exe": e, "address": "rva:0x1000", "expect": "48", "session": "nope"})]
        from test_mcp_differential import children_of
        with Host(self.env) as host:
            self.assertIn("hydralysis/environment", json.loads(host.request("initialize"))["result"]["_meta"])
            for tool, arguments in calls:
                with self.subTest(tool=tool, arguments=arguments):
                    self.assertIn("content", host.call(tool, arguments))
            self.assertEqual([], children_of(host.process.pid))

    def test_cancelled_calls_are_not_answered(self):
        holder = self.held()
        try:
            with Host(self.env) as host:
                host.send(self.claim(41))
                import time
                time.sleep(0.5)
                host.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41, "reason": "test"}})
                self.assertEqual(json.loads(host.request("ping"))["id"], host.counter)   # the next line is the ping, not 41
                holder.execute("COMMIT")
                time.sleep(2.0)
                self.assertTrue(host.lines.empty())
        finally:
            holder.close()

    def test_a_full_lane_answers_server_busy_with_the_retry_hint(self):
        holder = self.held()
        try:
            # Lane capacity is sized from the CPUs granted to this process, so the frozen 16-CPU recording cannot be
            # replayed literally on a smaller runner. The formula itself is fixed by the Python implementation.
            limits = (fast_lane_limit(), 2000)
            with Host(self.env) as host:
                held = limits[0]
                for number in range(held):
                    host.send(self.claim(100 + number))
                host.send(self.claim(200))
                reply = json.loads(host.line())
                self.assertEqual(reply["id"], 200)
                self.assertTrue(reply["result"]["isError"])
                self.assertEqual(reply["result"]["structuredContent"],
                                 {"error": "busy", "lane": "fast", "outstanding": held, "retryAfterMs": limits[1]})
                self.assertIn("retryAfterMs=%d" % limits[1], reply["result"]["content"][0]["text"])
                # The engine lane is separate: an engine tool is still answered.
                self.assertIn("content", host.call("job", {}))
                holder.execute("COMMIT")
                answered = sorted(json.loads(host.line())["id"] for _ in range(held))
                self.assertEqual(list(range(100, 100 + held)), answered)
        finally:
            holder.close()


if __name__ == "__main__":
    unittest.main()
