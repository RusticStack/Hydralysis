"""The native MCP host against the Python server, in same-window rotated pairs.

    python benchmarks/mcp_host_compare.py --out <logs> [--rounds 5] [--binary <PE>] [--calls 30] [--spawns 15]

Each round measures both servers, one after the other, and the order swaps every round. It records:

* `initialize`: process start to the initialize reply, with no earlier client (a cold server, warm file cache);
* each native tool: warm calls on one running server, the first call of each tool discarded;
* private memory per agent (`PrivateUsage`, the server's whole process tree, which for a venv's python.exe is its launcher
  plus the interpreter): 1 and 16 servers side by side, after initialize and after a session that calls every native tool
  once.

Everything reported is measured on this machine. Not covered: delegated tools (their body is the same Python in both),
engine calls, a client's own overhead, a cold file cache, and a `hydralysis mcp` launcher process beside the binary.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

import mcp_latency as common

REPOSITORY = Path(__file__).resolve().parent.parent
SOURCE = REPOSITORY / "src"


class _Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t), ("PrivateUsage", ctypes.c_size_t)]


class _Entry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def _parents() -> dict[int, int]:
    """Process id to parent id, for every process."""
    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    found = {}
    more = kernel.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    while more:
        found[entry.th32ProcessID] = entry.th32ParentProcessID
        more = kernel.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    kernel.CloseHandle(wintypes.HANDLE(snapshot))
    return found


def _private_of(pid: int) -> int:
    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL("psapi")
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Memory), wintypes.DWORD]
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return 0
    memory = _Memory()
    memory.cb = ctypes.sizeof(memory)
    done = psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb)
    kernel.CloseHandle(wintypes.HANDLE(handle))
    return memory.PrivateUsage if done else 0


def private_bytes(process: subprocess.Popen) -> int:
    """`PrivateUsage` summed over the process and its descendants."""
    parents = _parents()
    tree = {process.pid}
    grew = True
    while grew:
        grew = False
        for pid, parent in parents.items():
            if parent in tree and pid not in tree:
                tree.add(pid)
                grew = True
    return sum(_private_of(pid) for pid in tree)


class Server:
    def __init__(self, kind: str, binary: str, env: dict, cwd: Path):
        command = [binary] if kind == "native" else [sys.executable, "-X", "utf8", "-P", "-c", "from hydralysis.mcp import Server; Server().serve()"]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=str(cwd))
        self.ident = 0

    def ask(self, method: str, params: dict | None = None) -> bytes:
        self.ident += 1
        message = {"jsonrpc": "2.0", "id": self.ident, "method": method}
        if params is not None:
            message["params"] = params
        self.process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self.process.stdin.flush()
        return self.process.stdout.readline()

    def initialize(self) -> bytes:
        return self.ask("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "bench"}})

    def call(self, tool: str, arguments: dict) -> bytes:
        return self.ask("tools/call", {"name": tool, "arguments": arguments})

    def close(self) -> None:
        self.process.stdin.close()
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def expected_bytes(exe: str) -> str:
    """The first section's first 16 file bytes at rva:0x1000, as a prologue pattern that matches."""
    from hydralysis.pe import Image
    return " ".join("%02X" % byte for byte in Image(exe).read_rva(0x1000, 16))


def workload(exe: str, db: str) -> list[tuple[str, dict]]:
    address = "rva:0x1000"
    claim = {"db": db, "game": "bench", "build": "b", "kind": "function", "name": "n", "note": "x", "source": "bench"}
    return [
        ("fingerprint", {"exe": exe}),
        ("imports", {"exe": exe, "limit": 80}),
        ("disasm", {"exe": exe, "address": address, "count": 40}),
        ("inspect", {"exe": exe, "address": address}),
        ("xrefs", {"exe": exe, "address": address, "limit": 40}),
        ("callers", {"exe": exe, "address": address, "limit": 50}),
        ("callees", {"exe": exe, "address": address, "limit": 30}),
        ("function", {"exe": exe, "address": address}),
        ("bytes", {"exe": exe, "address": address, "size": 32}),
        ("strings", {"exe": exe, "pattern": "Windows", "limit": 30}),
        ("sigscan", {"exe": exe, "pattern": "48 89 5C 24", "limit": 20}),
        ("prologue", {"exe": exe, "address": address, "expect": expected_bytes(exe)}),
        ("evidence_add", claim),
        ("evidence_list", {"db": db, "game": "bench", "limit": 50}),
    ]


def measure_initialize(kind: str, binary: str, env: dict, cwd: Path, spawns: int) -> list[float]:
    samples = []
    for _ in range(spawns):
        started = time.perf_counter()
        server = Server(kind, binary, env, cwd)
        server.initialize()
        samples.append((time.perf_counter() - started) * 1000)
        server.close()
    return samples


def measure_tools(kind: str, binary: str, env: dict, cwd: Path, exe: str, calls: int) -> dict:
    db = cwd / ("%s-latency.db" % kind)
    for stale in cwd.glob(db.name + "*"):
        stale.unlink()
    db = str(db)
    server = Server(kind, binary, env, cwd)
    server.initialize()
    results = {}
    try:
        for tool, arguments in workload(exe, db):
            server.call(tool, arguments)
            samples = []
            for index in range(calls):
                current = {**arguments, "name": "n%d" % index} if tool == "evidence_add" else arguments
                started = time.perf_counter()
                server.call(tool, current)
                samples.append((time.perf_counter() - started) * 1000)
            results[tool] = samples
    finally:
        server.close()
    return results


def measure_memory(kind: str, binary: str, env: dict, cwd: Path, exe: str, agents: int) -> dict:
    servers = [Server(kind, binary, env, cwd) for _ in range(agents)]
    try:
        for server in servers:
            server.initialize()
        after_initialize = [private_bytes(server.process) for server in servers]
        for index, server in enumerate(servers):
            for tool, arguments in workload(exe, str(cwd / ("%s-agent-%d.db" % (kind, index)))):
                server.call(tool, arguments)
        after_session = [private_bytes(server.process) for server in servers]
    finally:
        for server in servers:
            server.close()
    mib = 1024 * 1024
    return {"agents": agents,
            "after_initialize_mib_per_agent": sum(after_initialize) / agents / mib,
            "after_session_mib_per_agent": sum(after_session) / agents / mib,
            "after_session_total_mib": sum(after_session) / mib}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--spawns", type=int, default=15)
    parser.add_argument("--calls", type=int, default=30)
    parser.add_argument("--binary", default=str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"))
    parser.add_argument("--host", default=str(REPOSITORY / "native" / "hydralysis-mcp" / "target" / "release" / "hydralysis-mcp.exe"))
    args = parser.parse_args()
    out = common.output_dir(args.out)
    work = Path(tempfile.mkdtemp(prefix="hydralysis-mcp-bench-", dir=args.out))
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith(("HYDRALYSIS_", "RUSTICRE_"))}
    env.update({"HYDRALYSIS_ROOT": str(work / "data"), "PYTHONPATH": str(SOURCE), "PYTHONUTF8": "1", "HYDRALYSIS_PYTHON": str(work / "no-python.exe")})
    (work / "data").mkdir()
    exe = str(work / Path(args.binary).name)
    shutil.copy2(args.binary, exe)
    report: dict = {"machine": common.machine(), "load_before": common.foreign_load(), "fixture": {"name": Path(args.binary).name, "bytes": Path(exe).stat().st_size},
                    "host_bytes": Path(args.host).stat().st_size, "rounds": [], "file_system": common.file_system(work),
                    "tagged": "measured", "worker": "the host ran with no Python available: a delegated call would have failed"}
    try:
        for index in range(args.rounds):
            order = ("native", "python") if index % 2 == 0 else ("python", "native")
            round_report: dict = {"order": order, "initialize_ms": {}, "tools_ms": {}, "memory": {}}
            for kind in order:
                round_report["initialize_ms"][kind] = measure_initialize(kind, args.host, env, work, args.spawns)
            for kind in order:
                round_report["tools_ms"][kind] = measure_tools(kind, args.host, env, work, exe, args.calls)
            for agents in (1, 16):
                for kind in order:
                    round_report["memory"]["%s-%d" % (kind, agents)] = measure_memory(kind, args.host, env, work, exe, agents)
            report["rounds"].append(round_report)
            print("round %d done" % index, flush=True)
    finally:
        report["load_after"] = common.foreign_load()
        shutil.rmtree(work, ignore_errors=True)
    summary: dict = {"initialize_ms": {}, "tools_ms": {}, "memory_mib": {}}
    for kind in ("native", "python"):
        summary["initialize_ms"][kind] = common.summarize([value for item in report["rounds"] for value in item["initialize_ms"][kind]])
        tools = report["rounds"][0]["tools_ms"][kind]
        summary["tools_ms"][kind] = {tool: common.summarize([value for item in report["rounds"] for value in item["tools_ms"][kind][tool]]) for tool in tools}
        for agents in (1, 16):
            rows = [item["memory"]["%s-%d" % (kind, agents)] for item in report["rounds"]]
            summary["memory_mib"]["%s-%d" % (kind, agents)] = {
                key: common.summarize([row[key] for row in rows])["median"]
                for key in ("after_initialize_mib_per_agent", "after_session_mib_per_agent", "after_session_total_mib")}
    report["summary"] = summary
    path = common.write_report(out, "mcp-host-compare", report)
    lines = ["initialize (start to reply), ms: median / p95",
             "  native %.1f / %.1f   python %.1f / %.1f   n=%d each" % (
                 summary["initialize_ms"]["native"]["median"], summary["initialize_ms"]["native"]["p95"],
                 summary["initialize_ms"]["python"]["median"], summary["initialize_ms"]["python"]["p95"],
                 summary["initialize_ms"]["native"]["n"]), "", "warm call, ms: median native / python  (p95 native / python)"]
    for tool in summary["tools_ms"]["native"]:
        native, python = summary["tools_ms"]["native"][tool], summary["tools_ms"]["python"][tool]
        lines.append("  %-14s %8.2f / %8.2f  (%8.2f / %8.2f)  n=%d" % (tool, native["median"], python["median"], native["p95"], python["p95"], native["n"]))
    lines += ["", "private memory per agent, MiB: after initialize / after a session of every native tool"]
    for key, row in summary["memory_mib"].items():
        lines.append("  %-10s %7.2f / %7.2f  (session total %.1f)" % (key, row["after_initialize_mib_per_agent"], row["after_session_mib_per_agent"], row["after_session_total_mib"]))
    text = "\n".join(lines) + "\n"
    (out / "mcp-host-compare.txt").write_text(text + "\nsource: %s\n" % path.name, encoding="utf-8")
    print(text)
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
