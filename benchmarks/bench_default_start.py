"""Cold start and memory of the default against the previous default, in an environment with the wheel installed.

    python benchmarks/bench_default_start.py --python <venv>/Scripts/python.exe --previous-src <checkout of the old tree>/src
        [--rounds 5] [--per-round 5] [--out result.json]

Variants, rotated within each round so that drift hits them evenly:
    rust      the installed wheel, no variable set (the default now)
    python    the installed wheel, HYDRALYSIS_IMPL=python (the fallback)
    previous  the old tree's src/ on PYTHONPATH, which has no extension and no MCP host: what a plain `pip install` ran before

Rows:
    cli       `hydralysis tools` as `python -c` of the console script's entry: process start to exit; peak working set. The base
              interpreter runs with the venv's site-packages on PYTHONPATH: a venv's python.exe is a redirector that starts the real
              one as a child, so its own peak says nothing, and it and the console script's launcher add about the same to all variants.
    mcp       `hydralysis mcp`: process start to the reply to tools/list; then the working set of the whole process tree
              (launcher and host, or the Python server) while idle, and its peak

"Cold" means a new process each time, with the files in the OS cache after the first run: it is not a first run after a reboot.
Medians over all runs. Python worker processes are not started: no delegated tool is called, so a session that uses one pays for
the worker on top (and the host closes it when idle).
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


class Counters(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t)]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
psapi.GetProcessMemoryInfo.argtypes = (wt.HANDLE, ctypes.POINTER(Counters), wt.DWORD)
kernel32.CloseHandle.argtypes = (wt.HANDLE,)


def memory_of_handle(handle) -> tuple[int, int]:
    counters = Counters()
    counters.cb = ctypes.sizeof(Counters)
    psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
    return counters.WorkingSetSize, counters.PeakWorkingSetSize


def memory_of_pid(pid: int) -> tuple[int, int]:
    handle = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
    if not handle:
        return 0, 0
    try:
        return memory_of_handle(handle)
    finally:
        kernel32.CloseHandle(handle)


class Entry(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", wt.LONG),
                ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_char * 260)]


def tree(root: int) -> list[int]:
    kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    snapshot = kernel32.CreateToolhelp32Snapshot(2, 0)
    entry = Entry()
    entry.dwSize = ctypes.sizeof(Entry)
    children: dict[int, list[int]] = {}
    more = kernel32.Process32First(snapshot, ctypes.byref(entry))
    while more:
        children.setdefault(entry.th32ParentProcessID, []).append(entry.th32ProcessID)
        more = kernel32.Process32Next(snapshot, ctypes.byref(entry))
    kernel32.CloseHandle(snapshot)
    out, pending = [], [root]
    while pending:
        pid = pending.pop()
        out.append(pid)
        pending.extend(children.get(pid, ()))
    return out


# What the console script does; the previous tree has no _entry and its script called the command line directly.
ENTRY = "import sys\ntry:\n    from hydralysis._entry import main\nexcept ImportError:\n    from hydralysis.cli import main\nsys.exit(main(%r))"
CLI, MCP = ENTRY % ["tools"], ENTRY % ["mcp"]
REQUESTS = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize",
     "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "bench", "version": "0"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
]


def cli_once(python: str, env: dict, cwd: str) -> dict:
    started = time.perf_counter()
    child = subprocess.Popen([python, "-c", CLI], env=env, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    handle = int(child._handle)
    code = child.wait(timeout=120)
    elapsed = time.perf_counter() - started
    if code:
        raise RuntimeError("cli exit %s" % code)
    return {"ms": elapsed * 1000, "peak_mb": memory_of_handle(handle)[1] / 1048576}


def mcp_once(python: str, env: dict, cwd: str) -> dict:
    started = time.perf_counter()
    child = subprocess.Popen([python, "-c", MCP], env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for request in REQUESTS:
            child.stdin.write((json.dumps(request) + "\n").encode())
        child.stdin.flush()
        seen = 0
        while seen < 2:
            line = child.stdout.readline()
            if not line:
                raise RuntimeError("the server ended early")
            seen += 1
        elapsed = time.perf_counter() - started
        time.sleep(0.5)
        pids = tree(child.pid)
        rows = [memory_of_pid(pid) for pid in pids]
        return {"ms": elapsed * 1000, "processes": len(pids), "idle_mb": sum(r[0] for r in rows) / 1048576, "peak_mb": sum(r[1] for r in rows) / 1048576}
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--python", required=True)
    parser.add_argument("--previous-src", required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--per-round", type=int, default=5)
    parser.add_argument("--out")
    args = parser.parse_args()
    base = {k: v for k, v in os.environ.items() if not k.startswith(("HYDRALYSIS_", "RUSTICRE_")) and k not in ("PYTHONPATH", "PYTHONHOME")}
    home = Path(args.python).resolve().parent.parent
    config = dict(line.split(" = ", 1) for line in (home / "pyvenv.cfg").read_text().splitlines() if " = " in line)
    args.python = str(Path(config["home"]) / "python.exe")
    site = str(home / "Lib" / "site-packages")
    base["PYTHONPATH"] = site
    with tempfile.TemporaryDirectory(prefix="bench-default-") as cwd:
        base["HYDRALYSIS_ROOT"] = str(Path(cwd) / "root")
        variants = {"rust": base, "python": {**base, "HYDRALYSIS_IMPL": "python"}, "previous": {**base, "PYTHONPATH": args.previous_src + os.pathsep + site}}
        names = list(variants)
        rows: dict = {(n, r): [] for n in names for r in ("cli", "mcp")}
        for name in names:      # warm the OS cache and the bytecode of every variant first; these runs do not count
            cli_once(args.python, variants[name], cwd)
        for number in range(args.rounds):
            order = names[number % 3:] + names[:number % 3]
            for name in order:
                for _ in range(args.per_round):
                    rows[name, "cli"].append(cli_once(args.python, variants[name], cwd))
                    rows[name, "mcp"].append(mcp_once(args.python, variants[name], cwd))
    out: dict = {"rounds": args.rounds, "per_round": args.per_round}
    for (name, row), runs in rows.items():
        keys = runs[0].keys()
        out["%s/%s" % (name, row)] = {key: round(statistics.median(run[key] for run in runs), 1) for key in keys}
        out["%s/%s" % (name, row)]["ms_per_round"] = [round(statistics.median(run["ms"] for run in runs[i:i + args.per_round]), 1)
                                                      for i in range(0, len(runs), args.per_round)]
    text = json.dumps(out, indent=1)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
