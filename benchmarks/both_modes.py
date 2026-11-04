"""Every benchmark of this folder in Python mode and in Rust mode, in same-window pairs with the order rotating each round.

    python benchmarks/both_modes.py --out <dir> [--rounds 3] [--only NAME] [--engine ...]   # the engine ones need an install

Python mode is `HYDRALYSIS_IMPL=python HYDRALYSIS_NATIVE=0 HYDRALYSIS_MCP=python`; Rust mode is `HYDRALYSIS_IMPL=rust`. Each run
is a whole benchmark process in a Windows job object, so the figures cover the process tree: CPU is the job's user+kernel time,
wall is the process's, and memory is the peak working set of the largest process per image name (sampled four times a second, so
a process that lives less than that may be missed). The engine daemon a benchmark starts is in its job too, which is why memory is
per image. Each run's output goes to `<out>/<name>.<round>.<mode>.log`. The benchmarks that make their own pairs (`bench_trace_reports`,
`bench_workcopy`, `bench_trace_ports`, `bench_runtime_decode`) run once and report per case in their own JSON; the table holds
those rows. A failed or skipped run is listed as such, never left out. Load before each run is recorded; nothing here makes the
machine quiet. This measures a benchmark's own workload: fixture numbers do not establish a whole-session speedup.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
MODES = {"python": {"HYDRALYSIS_IMPL": "python", "HYDRALYSIS_NATIVE": "0", "HYDRALYSIS_MCP": "python"},
         "rust": {"HYDRALYSIS_IMPL": "rust"}}

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel32.CreateJobObjectW.restype = wintypes.HANDLE
kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
CREATE_SUSPENDED = 0x4
PROCESS_QUERY_LIMITED = 0x1000
PROCESS_VM_READ = 0x10


class Accounting(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64), ("ThisPeriodUser", ctypes.c_int64),
                ("ThisPeriodKernel", ctypes.c_int64), ("TotalPageFaults", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD), ("TotalTerminated", wintypes.DWORD)]


class Counters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t),
                ("d", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]


def job_pids(job) -> list[int]:
    size = 8 + 4096 * ctypes.sizeof(ctypes.c_size_t)
    buffer = ctypes.create_string_buffer(size)
    if not kernel32.QueryInformationJobObject(job, 3, buffer, size, None):  # JobObjectBasicProcessIdList
        return []
    count = int.from_bytes(buffer.raw[4:8], "little")
    width = ctypes.sizeof(ctypes.c_size_t)
    return [int.from_bytes(buffer.raw[8 + i * width:8 + (i + 1) * width], "little") for i in range(count)]


def sample(job, peaks: dict) -> None:
    for pid in job_pids(job):
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED | PROCESS_VM_READ, False, pid)
        if not handle:
            continue
        try:
            name = ctypes.create_unicode_buffer(1024)
            length = wintypes.DWORD(1024)
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            if kernel32.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(length)) and \
                    psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                image = name.value.rsplit("\\", 1)[-1].lower()
                peaks[image] = max(peaks.get(image, 0), counters.PeakWorkingSetSize)
        finally:
            kernel32.CloseHandle(handle)


def load_now() -> dict:
    """The machine's load at this moment, measured with `typeperf`-free counters: CPU percent and free memory."""
    script = "$o = Get-CimInstance Win32_OperatingSystem; $c = (Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average; " \
             "$p = @(Get-Process rustc,cargo,java,python -ErrorAction SilentlyContinue).Count; '{0} {1} {2}' -f $c, [int]($o.FreePhysicalMemory/1024), $p"
    try:
        done = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=30)
        cpu, free, others = done.stdout.split()
        return {"cpu_percent": float(cpu), "free_mib": int(free), "build_or_python_processes": int(others)}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def run(command: list[str], env: dict, log: Path, timeout_s: float) -> dict:
    job = kernel32.CreateJobObjectW(None, None)
    peaks: dict = {}
    load = load_now()
    with open(log, "wb") as out:
        started = time.perf_counter()
        process = subprocess.Popen(command, env=env, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=str(REPOSITORY),
                                   creationflags=CREATE_SUSPENDED)
        kernel32.AssignProcessToJobObject(job, int(process._handle))
        resume(process.pid)
        stop = threading.Event()

        def watch():
            while not stop.wait(0.25):
                sample(job, peaks)

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        timed_out = False
        try:
            code = process.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out, code = True, -1
        wall = time.perf_counter() - started
        stop.set()
        watcher.join()
    sample(job, peaks)
    accounting = Accounting()
    kernel32.QueryInformationJobObject(job, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None)
    left = job_pids(job)
    kernel32.TerminateJobObject(job, 1)  # what this benchmark left behind: its daemon, its fixtures
    kernel32.CloseHandle(job)
    return {"exit": code, "timed_out": timed_out, "wall_s": wall, "cpu_s": (accounting.TotalUserTime + accounting.TotalKernelTime) / 1e7,
            "peak_mib": {image: size / 2 ** 20 for image, size in sorted(peaks.items())}, "left_running": len(left), "load": load,
            "log": log.name}


def resume(pid: int) -> None:
    """Resume the main thread of a process created suspended (the job must hold it before it can start a child)."""
    ntdll = ctypes.WinDLL("ntdll")
    handle = kernel32.OpenProcess(0x0800, False, pid)  # PROCESS_SUSPEND_RESUME
    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess(handle)
    kernel32.CloseHandle(handle)


def entries(args, out: Path) -> list[dict]:
    py = [sys.executable, "-X", "utf8"]
    bench = lambda name: str(HERE / name)  # noqa: E731
    engine = ["--engine", args.engine, "--client", args.client, "--java", args.java, "--unpinned"] if args.engine else None
    own = [{"name": "bench_trace_reports", "own": ["--rounds", str(args.rounds), "--out"], "script": "bench_trace_reports.py"},
           {"name": "bench_trace_ports", "own": ["--rounds", str(args.rounds), "--out"], "script": "bench_trace_ports.py"},
           {"name": "bench_runtime_decode", "own": ["--rounds", str(args.rounds), "--out"], "script": "bench_runtime_decode.py"},
           {"name": "bench_workcopy", "own": ["-n", str(args.rounds), "--out"], "script": "bench_workcopy.py"}]
    for item in own:
        item["command"] = py + [bench(item["script"])] + item["own"]
    pairs = [{"name": "crossbuild_match", "command": py + [bench("crossbuild_match.py")]},
             {"name": "trace_pump_bench", "command": py + [bench("trace_pump_bench.py"), "--rounds", "1"]},
             {"name": "trace_overhead", "command": py + [bench("trace_overhead.py"), "--rounds", "1", "--workloads", "paced",
                                                         "--out", str(out / "trace_overhead")]}]
    if engine:
        scratch = lambda name: ["--root", str(Path(args.scratch) / name), "--out", str(out / name)]  # noqa: E731
        pairs += [{"name": "mcp_latency", "command": py + [bench("mcp_latency.py")] + engine + scratch("mcp") + ["--runs", "30"]},
                  {"name": "bench_cold_start", "command": py + [bench("bench_cold_start.py")] + engine + scratch("cold") + ["--runs", "1"]},
                  {"name": "concurrency_bench", "command": py + [bench("concurrency_bench.py")] + engine + scratch("conc")
                   + ["--clients", "2,4", "--per-client", "4", "--runs", "1"]},
                  {"name": "named_view_cost", "command": py + [bench("named_view_cost.py")] + engine + scratch("view")
                   + ["--runs", "1", "--views", "1,4", "--modes", "shared"]},
                  {"name": "bench_install", "command": py + [bench("bench_install.py"), "--cached-archives", args.archives, "--runs", "1",
                                                             "--root", str(Path(args.scratch) / "install"), "--out", str(out / "install")]}]
    return own + pairs


def child_env(mode: dict | None, args) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("HYDRALYSIS_")}
    env.update(PYTHONPATH=os.pathsep.join([str(REPOSITORY / "src"), str(REPOSITORY / "tests"), str(HERE)]), PYTHONIOENCODING="utf-8")
    env.update(mode or {})
    return env


def median(runs: list[dict], key: str) -> float | None:
    good = [run[key] for run in runs if run["exit"] == 0]
    return statistics.median(good) if good else None


def peak_of(runs: list[dict]) -> dict:
    images = {image for run in runs if run["exit"] == 0 for image in run["peak_mib"]}
    return {image: statistics.median(run["peak_mib"].get(image, 0) for run in runs if run["exit"] == 0) for image in sorted(images)}


def rows_of(out: Path, summary: dict) -> list[dict]:
    """One row per benchmark case: (benchmark, case, rounds, python and rust cpu_s, wall_s, peak_mib, logs)."""
    rows = []
    for name, item in summary.items():
        if item["kind"] == "own pairs":
            report = out / item["report"]
            if item["exit"] or not report.is_file():
                rows.append({"benchmark": name, "case": "FAILED exit %s" % item["exit"], "log": item["log"]})
                continue
            data = json.loads(report.read_text(encoding="utf-8"))
            if isinstance(data, dict):  # bench_workcopy: {"workload/impl": [runs]}
                for workload in sorted({key.split("/")[0] for key in data}):
                    python, rust = data[workload + "/python"], data[workload + "/rust"]
                    side = lambda runs: {"cpu_s": statistics.median(r["cpu"] for r in runs), "wall_s": statistics.median(r["wall"] for r in runs),  # noqa: E731
                                         "peak_mib": statistics.median(r["peak_mib"] for r in runs)}
                    rows.append({"benchmark": name, "case": workload, "rounds": len(python), "python": side(python), "rust": side(rust), "log": item["log"]})
            else:
                for row in data:
                    side = lambda r: {"cpu_s": r["cpu_ms"] / 1000, "wall_s": r["wall_ms"] / 1000, "peak_mib": r["peak_mb"]}  # noqa: E731
                    rows.append({"benchmark": name, "case": "%s %s" % (row["case"], row["size"]), "rounds": row["rounds"],
                                 "python": side(row["python"]), "rust": side(row["rust"]), "log": item["log"]})
        else:
            median_of = item["median"]
            if median_of["python"]["cpu_s"] is None or median_of["rust"]["cpu_s"] is None:
                codes = {mode: [run["exit"] for run in item["runs"][mode]] for mode in MODES}
                rows.append({"benchmark": name, "case": "FAILED exits %s" % codes, "log": item["runs"]["rust"][0]["log"]})
                continue
            images = set(median_of["python"]["peak_mib"]) | set(median_of["rust"]["peak_mib"])
            for image in sorted(images) or [""]:
                side = lambda mode, first: {"cpu_s": median_of[mode]["cpu_s"] if first else None, "wall_s": median_of[mode]["wall_s"] if first else None,  # noqa: E731
                                            "peak_mib": median_of[mode]["peak_mib"].get(image, 0)}
                first = image == sorted(images)[0]
                rows.append({"benchmark": name, "case": "tree; peak of " + image, "rounds": item["rounds"], "python": side("python", first),
                             "rust": side("rust", first), "log": item["runs"]["rust"][0]["log"]})
    return rows


def table(out: Path, summary: dict) -> str:
    """The table, then the cases where Rust lost: by more than 3% and one clock tick (16 ms) of CPU or wall, or 0.5 MiB of memory."""
    def number(value, form):
        return "-" if value is None else form % value
    lines = ["| benchmark | case | rounds | py CPU s | rs CPU s | py wall s | rs wall s | py peak MiB | rs peak MiB | log |", "|---|---|---|---|---|---|---|---|---|---|"]
    losses = []
    for row in rows_of(out, summary):
        if "python" not in row:
            lines.append("| %s | %s | | | | | | | | %s |" % (row["benchmark"], row["case"], row["log"]))
            losses.append("%s: %s" % (row["benchmark"], row["case"]))
            continue
        p, r = row["python"], row["rust"]
        lines.append("| %s | %s | %d | %s | %s | %s | %s | %.1f | %.1f | %s |" % (
            row["benchmark"], row["case"], row["rounds"], number(p["cpu_s"], "%.4f"), number(r["cpu_s"], "%.4f"), number(p["wall_s"], "%.4f"),
            number(r["wall_s"], "%.4f"), p["peak_mib"], r["peak_mib"], row["log"]))
        for key, label in (("cpu_s", "CPU"), ("wall_s", "wall")):
            if p[key] is not None and r[key] is not None and r[key] > p[key] * 1.03 and r[key] - p[key] > 0.016:
                losses.append("%s %s: %s %.3f s against %.3f s" % (row["benchmark"], row["case"], label, r[key], p[key]))
        if r["peak_mib"] > p["peak_mib"] + 0.5:
            losses.append("%s %s: peak %.1f MiB against %.1f MiB" % (row["benchmark"], row["case"], r["peak_mib"], p["peak_mib"]))
    return "\n".join(lines) + "\n\n## Rust loses\n\n" + "\n".join("- " + loss for loss in losses) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--only", help="comma separated benchmark names")
    parser.add_argument("--engine")
    parser.add_argument("--client")
    parser.add_argument("--java", default="")
    parser.add_argument("--archives", default="")
    parser.add_argument("--scratch", default="")
    parser.add_argument("--timeout", type=float, default=2400)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    summary_path = out / "both_modes.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
    wanted = args.only.split(",") if args.only else None
    for entry in entries(args, out):
        name = entry["name"]
        if wanted and name not in wanted:
            continue
        if "own" in entry:
            target = out / (name + ".json")
            result = run(entry["command"] + [str(target)], child_env(None, args), out / (name + ".log"), args.timeout)
            summary[name] = {"kind": "own pairs", **result, "report": target.name}
            print(name, result["exit"], "wall %.1f" % result["wall_s"], flush=True)
        else:
            runs: dict = {mode: [] for mode in MODES}
            order = list(MODES)
            for number in range(args.rounds):
                turn = number % len(order)
                for mode in order[turn:] + order[:turn]:
                    log = out / ("%s.%d.%s.log" % (name, number, mode))
                    result = run(entry["command"], child_env(MODES[mode], args), log, args.timeout)
                    if args.scratch:
                        shutil.rmtree(Path(args.scratch), ignore_errors=True)
                    runs[mode].append(result)
                    print(name, number, mode, "exit", result["exit"], "cpu %.2f wall %.2f" % (result["cpu_s"], result["wall_s"]), result["peak_mib"], flush=True)
            summary[name] = {"kind": "pairs", "rounds": args.rounds, "runs": runs,
                             "median": {mode: {"cpu_s": median(runs[mode], "cpu_s"), "wall_s": median(runs[mode], "wall_s"), "peak_mib": peak_of(runs[mode])}
                                        for mode in MODES}}
        summary_path.write_text(json.dumps(summary, indent=1), encoding="utf-8")
        (out / "table.md").write_text(table(out, summary), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
