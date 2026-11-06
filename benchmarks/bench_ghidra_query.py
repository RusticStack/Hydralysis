"""`ghidra_query` through a whole MCP server, Rust host against Python server, in same-window pairs with the order rotating each round.

    python benchmarks/bench_ghidra_query.py --out <dir> [--rounds 4] [--warm 40]      # HYDRALYSIS_ORCH_REAL=1, JAVA_HOME as for the tests

One data root, one target (`where.exe`, prepared once), the real engine. Per server, per round:

- `cold_daemon_ms`: no daemon, a fresh server, its first query: the server's start is apart (`start_ms`), the daemon's start is in this.
- `cold_server_ms`: daemon up, a fresh server, its first query.
- `warm_ms`: then WARM queries on that server, half `functions`, half `decompile` of one address: p50 and p95.
- `session_peak_mb`: the sum of the peak working sets of the server's process tree after that (the daemon and conhost excluded).

The daemon is the same process for both servers in the warm part, so these figures are about the client side. This is a small fixture on one
machine; it does not establish a whole-session speedup. Nothing here makes the machine quiet; a pair's two sides ran one after the other.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import statistics
import sys
import time
from ctypes import wintypes
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPOSITORY / "src"), str(REPOSITORY / "tests")]

from test_engine_prepare_native import NEW, QUICK, Agent, Root  # noqa: E402
from test_mcp_differential import native_host, python_server  # noqa: E402

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]


class Entry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


class Counters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t)]


def tree(root: int) -> list[tuple[int, str]]:
    snapshot = kernel32.CreateToolhelp32Snapshot(2, 0)
    entry = Entry()
    entry.dwSize = ctypes.sizeof(entry)
    rows = []
    ok = kernel32.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    while ok:
        rows.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
        ok = kernel32.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    kernel32.CloseHandle(wintypes.HANDLE(snapshot))
    found, frontier = [], [root]
    names = {pid: name for pid, _, name in rows}
    while frontier:
        pid = frontier.pop()
        found.append((pid, names.get(pid, "?")))
        frontier.extend(child for child, parent, _ in rows if parent == pid and child != pid)
    return found


def peak_mb(root: int) -> tuple[float, dict]:
    total, seen = 0, {}
    for pid, name in tree(root):
        if name.lower() in ("java.exe", "conhost.exe"):
            continue
        handle = kernel32.OpenProcess(0x1000 | 0x10, False, pid)
        if not handle:
            continue
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            total += counters.PeakWorkingSetSize
            seen[name] = seen.get(name, 0) + counters.PeakWorkingSetSize // (1024 * 1024)
        kernel32.CloseHandle(handle)
    return total / (1024 * 1024), seen


def server(world: Root, mode: str):
    env = world.environment()
    if mode == "python":
        env.update({"HYDRALYSIS_IMPL": "python", "HYDRALYSIS_NATIVE": "0", "HYDRALYSIS_MCP": "python"})
        return python_server(env, world.root)
    env["HYDRALYSIS_IMPL"] = "rust"
    env["HYDRALYSIS_PYTHON"] = str(world.root / "no-python.exe")     # a worker would show as a failed call
    return native_host(env, world.root)


def timed(agent: Agent, tool: str, arguments: dict) -> tuple[float, str]:
    started = time.perf_counter()
    text = agent.call(tool, arguments)
    return (time.perf_counter() - started) * 1000, text


def fresh(world: Root, mode: str) -> tuple[Agent, float]:
    started = time.perf_counter()
    agent = Agent(server(world, mode))
    return agent, (time.perf_counter() - started) * 1000


def stop_daemon(world: Root, mode: str) -> None:
    agent, _ = fresh(world, mode)
    try:
        agent.call("backend", {"action": "stop", "force": True})
        deadline = time.monotonic() + 60
        while (world.data / "hydra" / "state" / "rusticre.json").exists() and time.monotonic() < deadline:
            time.sleep(0.2)
    finally:
        agent.server.close()


QUERY = {"target": "quick", "action": "functions", "limit": 5}


def one_side(world: Root, mode: str, first: str, warm: int) -> dict:
    stop_daemon(world, mode)
    agent, start_ms = fresh(world, mode)
    cold_daemon_ms, text = timed(agent, "ghidra_query", QUERY)
    assert json.loads(text)["functions"], text[:400]
    agent.server.close()

    agent, start_again_ms = fresh(world, mode)
    cold_server_ms, text = timed(agent, "ghidra_query", QUERY)
    assert json.loads(text)["functions"], text[:400]
    times = []
    for index in range(warm):
        arguments = QUERY if index % 2 == 0 else {"target": "quick", "action": "decompile", "address": first}
        taken, text = timed(agent, "ghidra_query", arguments)
        assert not text.startswith(("RuntimeError", "ValueError", "OSError")), text[:400]
        times.append(taken)
    times.sort()
    peak, seen = peak_mb(agent.server.process.pid)
    agent.server.close()
    return {"mode": mode, "start_ms": round(start_ms, 1), "start_again_ms": round(start_again_ms, 1), "cold_daemon_ms": round(cold_daemon_ms, 1),
            "cold_server_ms": round(cold_server_ms, 1), "warm_p50_ms": round(statistics.median(times), 2), "warm_p95_ms": round(times[int(len(times) * 0.95)], 2),
            "session_peak_mb": round(peak, 1), "processes_mb": seen}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--warm", type=int, default=40)
    options = parser.parse_args()
    options.out.mkdir(parents=True, exist_ok=True)
    world = Root(NEW)
    rows = []
    try:
        agent, _ = fresh(world, "rust")
        job = agent.record("prepare", {"exe": str(QUICK), "target": "quick"})
        ended = agent.until_ended(job["job_id"])
        assert ended["state"] == "done", ended
        first = agent.record("ghidra_query", QUERY)["functions"][0]["address"]
        agent.server.close()
        for number in range(options.rounds):
            order = ("rust", "python") if number % 2 == 0 else ("python", "rust")
            for mode in order:
                row = {"round": number, **one_side(world, mode, first, options.warm)}
                rows.append(row)
                print(json.dumps(row), flush=True)
    finally:
        world.close()
    summary = {}
    for mode in ("rust", "python"):
        mine = [row for row in rows if row["mode"] == mode]
        summary[mode] = {key: {"median": statistics.median(row[key] for row in mine), "min": min(row[key] for row in mine), "max": max(row[key] for row in mine)}
                         for key in ("start_ms", "cold_daemon_ms", "cold_server_ms", "warm_p50_ms", "warm_p95_ms", "session_peak_mb")}
    (options.out / "bench_ghidra_query.json").write_text(json.dumps({"rows": rows, "summary": summary}, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
