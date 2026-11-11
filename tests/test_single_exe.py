"""The single executable on its own: `hydralysis.exe` copied alone into an empty folder, run with no Python on PATH and its data root and
configuration in that folder, answers the command line and the MCP server, unpacks its embedded agent libraries, and starts no process
of its own except the runtime worker it is (itself).

HYDRALYSIS_SINGLE_EXE names the built file (`cargo xtask dist`); the class is skipped without it. HYDRALYSIS_SINGLE_EXE_WORK is the
parent of the run folders (default C:/dev-overflow/hydralysis-int/exe-empty); HYDRALYSIS_SINGLE_EXE_FIXTURES names a folder with
hy-fixture.exe and hy-fixture32.exe (`tools/build_native.py --fixtures` puts them in <target>/release) for the runtime sessions, which are
skipped without it. This file imports nothing from the `hydralysis` package: it drives the executable only."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = os.environ.get("HYDRALYSIS_SINGLE_EXE", "")
WORK = Path(os.environ.get("HYDRALYSIS_SINGLE_EXE_WORK") or r"C:\dev-overflow\hydralysis-int\exe-empty")
FIXTURES = os.environ.get("HYDRALYSIS_SINGLE_EXE_FIXTURES", "")
VERSION = tomllib.loads((ROOT / "native" / "hydralysis-mcp" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
# What a static C runtime and no Python leave out of the import table.
FORBIDDEN_IMPORT = re.compile(r"^(python\d*|vcruntime\d*|msvcp\d*|ucrtbase|concrt\d*|api-ms-win-crt-.*)\.dll$", re.I)


def pe_imports(path: Path) -> list[str]:
    """The DLL names of a PE's import directory (dumpbin /dependents without dumpbin), delay-loaded ones included."""
    data = path.read_bytes()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    if data[header:header + 4] != b"PE\0\0":
        raise ValueError("%s is not a PE file" % path)
    sections_count = struct.unpack_from("<H", data, header + 6)[0]
    optional_size = struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    directories = optional + (112 if magic == 0x20B else 96)
    sections = []
    for index in range(sections_count):
        at = optional + optional_size + 40 * index
        size, address, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
        sections.append((address, max(size, raw_size), raw))

    def offset(rva: int) -> int:
        for address, size, raw in sections:
            if address <= rva < address + size:
                return raw + rva - address
        raise ValueError("RVA %#x is in no section" % rva)

    def text(rva: int) -> str:
        start = offset(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    names = []
    for directory, entry_size, name_at in ((1, 20, 12), (13, 32, 4)):
        rva = struct.unpack_from("<I", data, directories + 8 * directory)[0]
        if not rva:
            continue
        at = offset(rva)
        while True:
            entry = data[at:at + entry_size]
            if entry == b"\0" * entry_size:
                break
            names.append(text(struct.unpack_from("<I", entry, name_at)[0]))
            at += entry_size
    return names


class _Entry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def processes() -> list[tuple[int, int, str]]:
    """(pid, parent pid, image name) of every process."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    rows = []
    ok = kernel.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    while ok:
        rows.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
        ok = kernel.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    kernel.CloseHandle(wintypes.HANDLE(snapshot))
    return rows


def descendants(pid: int) -> list[tuple[int, str]]:
    rows = processes()
    found, frontier = [], {pid}
    while frontier:
        children = [(child, name) for child, parent, name in rows if parent in frontier and child not in frontier]
        found += children
        frontier = {child for child, _ in children}
    return found


def no_python_path() -> str:
    """PATH without any folder that holds a Python: System32 only (the Windows folder itself holds the py.exe launcher), checked."""
    system = os.environ.get("SystemRoot", r"C:\Windows")
    kept = [system + r"\System32", system + r"\System32\Wbem"]
    for folder in kept:
        for name in ("python.exe", "python3.exe", "py.exe", "pythonw.exe"):
            if (Path(folder) / name).exists():
                raise AssertionError("%s holds %s" % (folder, name))
    return os.pathsep.join(kept)


@unittest.skipUnless(sys.platform == "win32", "Windows x64 only")
@unittest.skipUnless(EXE, "HYDRALYSIS_SINGLE_EXE does not name a built hydralysis.exe (cargo xtask dist)")
class EmptyFolder(unittest.TestCase):
    """One run folder per test: bin/hydralysis.exe alone, data/ as HYDRALYSIS_ROOT, home/ for the configuration and the profile."""

    def setUp(self):
        WORK.mkdir(parents=True, exist_ok=True)
        self.folder = Path(tempfile.mkdtemp(prefix="run-", dir=WORK))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)   # after tearDown, and also when setUp fails
        (self.folder / "bin").mkdir()
        (self.folder / "home").mkdir()
        self.exe = self.folder / "bin" / "hydralysis.exe"
        shutil.copy2(EXE, self.exe)
        self.root = self.folder / "data"
        home = str(self.folder / "home")
        system = os.environ.get("SystemRoot", r"C:\Windows")
        self.env = {"SystemRoot": system, "windir": system, "PATH": no_python_path(), "TEMP": home, "TMP": home,
                    "USERPROFILE": home, "HOME": home, "APPDATA": home, "LOCALAPPDATA": home,
                    "HYDRALYSIS_ROOT": str(self.root), "HYDRALYSIS_CONFIG": str(self.folder / "home" / "hydralysis.local.json"),
                    "NO_COLOR": "1"}
        self.started: list[int] = []

    def tearDown(self):
        for pid in self.started:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)

    def run_exe(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.exe), *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, env=self.env,
                              cwd=self.folder)

    def test_the_folder_holds_one_file_and_no_python_is_on_path(self):
        self.assertEqual([p.name for p in self.folder.rglob("*") if p.is_file()], ["hydralysis.exe"])
        self.assertIsNone(shutil.which("python", path=self.env["PATH"]))
        self.assertIsNone(shutil.which("py", path=self.env["PATH"]))

    def test_the_import_table_names_no_c_runtime_and_no_python(self):
        imports = pe_imports(self.exe)
        self.assertIn("KERNEL32.dll".lower(), [name.lower() for name in imports])
        self.assertEqual([name for name in imports if FORBIDDEN_IMPORT.match(name)], [], imports)

    def test_version(self):
        done = self.run_exe("--version")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, ("hydralysis %s\n" % VERSION).encode(), b""))

    def agent(self) -> Path:
        """`runtime setup`: the agent library this executable injects, unpacked under the root on first use."""
        done = self.run_exe("runtime", "setup")
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(done.stdout)
        self.assertEqual(report["state"], "ready", report)
        return Path(report["path"])

    def test_there_is_no_mode_command(self):
        """`mode` chose between the Rust and the Python implementations; there is only this executable."""
        done = self.run_exe("mode")
        self.assertEqual(done.returncode, 2, done)
        self.assertIn(b"invalid choice: 'mode'", done.stderr)

    def test_runtime_setup_unpacks_the_agent_into_the_root_by_its_hash(self):
        agent = self.agent()
        self.assertEqual(agent.parent.parent, self.root / "unpacked")
        self.assertEqual(agent.name, "hy_agent_dll.dll")
        self.assertEqual(hashlib.sha256(agent.read_bytes()).hexdigest(), agent.parent.name)

    def test_sixteen_processes_at_once_unpack_one_whole_file(self):
        children = [subprocess.Popen([str(self.exe), "runtime", "setup"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     stdin=subprocess.DEVNULL, env=self.env, cwd=self.folder) for _ in range(16)]
        answers = [child.communicate(timeout=120) + (child.returncode,) for child in children]
        self.assertEqual([code for _, _, code in answers], [0] * 16, [err for _, err, _ in answers])
        agents = {json.loads(out)["path"] for out, _, _ in answers}
        self.assertEqual(len(agents), 1)
        agent = Path(agents.pop())
        self.assertEqual([p.name for p in agent.parent.iterdir()], ["hy_agent_dll.dll"], "no temporary file is left")
        self.assertEqual(hashlib.sha256(agent.read_bytes()).hexdigest(), agent.parent.name)

    def test_a_damaged_unpacked_agent_is_found_by_its_hash_and_written_again(self):
        if not FIXTURES:
            self.skipTest("HYDRALYSIS_SINGLE_EXE_FIXTURES does not name the runtime fixtures")
        agent = self.agent()
        agent.write_bytes(b"MZ damaged")
        fixture = self.folder / "hy-fixture.exe"
        shutil.copy2(Path(FIXTURES) / "hy-fixture.exe", fixture)
        replies = self.runtime_session(fixture)
        self.assertIn("hy_agent_dll.dll", json.dumps(replies["modules"]).lower())
        self.assertEqual(hashlib.sha256(agent.read_bytes()).hexdigest(), agent.parent.name)

    def test_environment_doctor_answers_without_an_engine(self):
        done = self.run_exe("environment", "doctor")
        self.assertIn(done.returncode, (0, 1), done.stderr)
        report = json.loads(done.stdout)
        self.assertIn("findings", report)
        self.assertIn(str(self.root), report["banner"])

    def test_a_static_command_on_a_fixture(self):
        fixture = self.folder / "fixture.exe"
        shutil.copy2(Path(FIXTURES) / "hy-fixture.exe" if FIXTURES else self.exe, fixture)
        digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
        with subprocess.Popen([str(self.exe), "fingerprint", "--exe", str(fixture)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, env=self.env, cwd=self.folder) as process:
            seen = descendants(process.pid)
            out, err = process.communicate(timeout=120)
        self.assertEqual((process.returncode, err), (0, b""))
        self.assertIn(digest.encode(), out)
        self.assertEqual(seen, [])

    def test_the_mcp_server_initializes_lists_and_answers_a_native_tool_with_no_child(self):
        fixture = self.folder / "fixture.exe"
        shutil.copy2(self.exe, fixture)
        with subprocess.Popen([str(self.exe), "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env,
                              cwd=self.folder) as server:
            def ask(number: int, method: str, params: dict) -> dict:
                server.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}).encode() + b"\n")
                server.stdin.flush()
                reply = json.loads(server.stdout.readline())
                self.assertEqual(reply.get("id"), number, reply)
                return reply

            initialized = ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "single-exe", "version": "1"}})
            self.assertEqual(initialized["result"]["serverInfo"]["name"], "hydralysis")
            server.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            listed = ask(2, "tools/list", {})
            names = [tool["name"] for tool in listed["result"]["tools"]]
            self.assertEqual(len(names), 21, names)
            called = ask(3, "tools/call", {"name": "fingerprint", "arguments": {"exe": str(fixture)}})
            self.assertFalse(called["result"].get("isError"), called)
            self.assertIn(hashlib.sha256(fixture.read_bytes()).hexdigest(), called["result"]["content"][0]["text"])
            refused = ask(4, "tools/call", {"name": "nope", "arguments": {}})
            self.assertIn("\nnext: ", refused["result"]["content"][0]["text"], "the server's refusals carry the call to make")
            self.assertEqual(descendants(server.pid), [])
            server.stdin.close()
            self.assertEqual(server.wait(timeout=60), 0)

    def runtime_session(self, fixture: Path) -> dict:
        """spawn, modules, detach over MCP; every process the session starts is a hydralysis.exe or the fixture, and is gone after."""
        digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
        replies: dict = {}
        with subprocess.Popen([str(self.exe), "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env,
                              cwd=self.folder) as server:
            number = 0

            def call(action: str, options: dict) -> dict:
                nonlocal number
                number += 1
                request = {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": "runtime", "arguments": {"action": action, "options": options}}}
                server.stdin.write(json.dumps(request).encode() + b"\n")
                server.stdin.flush()
                reply = json.loads(server.stdout.readline())
                text = reply["result"]["content"][0]["text"]
                self.assertFalse(reply["result"].get("isError"), text)
                return json.loads(text)

            server.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
                               "capabilities": {}, "clientInfo": {"name": "single-exe", "version": "1"}}}).encode() + b"\n")
            server.stdin.flush()
            server.stdout.readline()
            spawned = call("spawn", {"exe": str(fixture), "sha256": digest})
            replies["spawn"] = spawned
            self.started.append(spawned["pid"])
            replies["tree"] = descendants(server.pid)
            replies["modules"] = call("modules", {"session": spawned["session"], "limit": 200})
            replies["detach"] = call("detach", {"session": spawned["session"]})
            server.stdin.close()
            server.wait(timeout=60)
        images = {name.lower() for _, name in replies["tree"]}
        self.assertFalse([name for name in images if name.startswith("python")], replies["tree"])
        self.assertLessEqual(images, {"hydralysis.exe", fixture.name.lower(), "conhost.exe"}, replies["tree"])
        return replies

    def test_runtime_sessions_inject_the_embedded_agents_x64_and_x86(self):
        if not FIXTURES:
            self.skipTest("HYDRALYSIS_SINGLE_EXE_FIXTURES does not name the runtime fixtures")
        for name, library in (("hy-fixture.exe", "hy_agent_dll.dll"), ("hy-fixture32.exe", "hy_agent_dll32.dll")):
            with self.subTest(name):
                fixture = self.folder / name
                shutil.copy2(Path(FIXTURES) / name, fixture)
                replies = self.runtime_session(fixture)
                shown = json.dumps(replies["modules"]).lower()
                self.assertIn(library, shown, replies["modules"])
                unpacked = list((self.root / "unpacked").glob("*/" + library))
                self.assertEqual(len(unpacked), 1, unpacked)
                self.assertEqual(hashlib.sha256(unpacked[0].read_bytes()).hexdigest(), unpacked[0].parent.name)


if __name__ == "__main__":
    unittest.main()
