"""CPU of the recording path on the real `frameloop` fixture: no capture, the Python worker's recorder, the native host's recorder.

    python benchmarks/trace_native_overhead.py [--rounds 5] [--out DIR] [--workload paced] [--fixtures DIR]

Method (D:/Projects/global-rules/references/perf-evidence.md):
* One round runs the three arms back to back, in an order that rotates each round, so drift in the machine hits all alike.
  The figures are medians over rounds; the per-round values are in the JSON written to --out.
* `tree_cpu_s` is user + kernel CPU from the resume to the target's exit: the target (its agent threads included) plus the process
  that records. The Python arm is `tests/trace_live.Live` in this process, as `benchmarks/trace_overhead.py` runs it. The native arm
  is `hydralysis-mcp.exe` and its `--runtime-worker` child.
* The native arm's engine is `tests/fake_trace_daemon.py`, so no JVM is in the figures. What the JVM spends on a trace is not measured
  here and neither arm changes it. `stop` (ingest included) is reported apart, and only for the native arm: the Python arm has no
  engine to ingest into.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import shutil
import statistics
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "benchmarks"), str(ROOT / "tests"), str(ROOT / "tests" / "fixtures"), str(ROOT / "src")]

import fake_trace_daemon as fake  # noqa: E402
import trace_fixtures as tf  # noqa: E402
import trace_overhead as bench  # noqa: E402
from test_mcp_differential import INITIALIZE, Workspace, children_of, native_host, request_line  # noqa: E402

from hydralysis import hydra  # noqa: E402

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
QUERY_LIMITED = 0x1000
STILL_ACTIVE = 259


def process_cpu(handle) -> float:
    return bench._cpu_seconds(int(handle), False)


def alive(handle) -> bool:
    code = wintypes.DWORD()
    KERNEL.GetExitCodeProcess(wintypes.HANDLE(handle), ctypes.byref(code))
    return code.value == STILL_ACTIVE


def open_process(pid: int):
    handle = KERNEL.OpenProcess(QUERY_LIMITED, False, pid)
    if not handle:
        raise OSError("cannot open process %d" % pid)
    return handle


class _Entry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


def child_pid(parent: int) -> int:
    """The recorder: the host's only child, a copy of its own executable."""
    snapshot = KERNEL.CreateToolhelp32Snapshot(2, 0)
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    found = 0
    ok = KERNEL.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    while ok:
        if entry.th32ParentProcessID == parent and entry.szExeFile.lower() != "conhost.exe":
            found = entry.th32ProcessID
        ok = KERNEL.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
    KERNEL.CloseHandle(wintypes.HANDLE(snapshot))
    if not found:
        raise OSError("no recorder under %d: %s" % (parent, children_of(parent)))
    return found


class NativeArm:
    """The native host with its recorder, against the fake daemon. A fresh workspace each run."""

    def __init__(self, fixtures: Path, temp: Path):
        self.exe = fixtures / "frameloop.exe"
        self.digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.temp = temp

    def run(self, args: list[str], work: Path) -> dict:
        root = work / "w"
        workspace = Workspace(root)
        settings = fake.install(root / "install", hydra.RELEASE, hydra.PROTOCOL, hydra.CLIENT_VERSION)
        data = root / "data"
        (data / "backend.json").write_text(json.dumps(settings), encoding="utf-8")
        state = data / "hydra" / "state"
        state.mkdir(parents=True, exist_ok=True)
        daemon = fake.start(state, Path(settings["hydra_dir"]), hydra.RELEASE)
        env = workspace.environment()
        env["HYDRA_TRACE_EXE"] = ""
        env["HYDRALYSIS_PYTHON"] = str(root / "no-python.exe")
        env["HYDRA_FX_LINGER_MS"] = "1500"
        host = native_host(env, root)
        times = work / "times.bin"
        ident = [10]

        def trace(tool: str, arguments: dict) -> dict:
            ident[0] += 1
            reply = json.loads(host.ask(request_line(ident[0], tool, arguments)))
            text = reply["result"]["content"][0]["text"]
            assert not reply["result"].get("isError"), text
            return json.loads(text)

        try:
            host.ask(INITIALIZE)
            started = trace("trace", {"action": "start", "session": "bench", "options": {
                "profile": "baseline", "images": {"frameloop.exe": str(self.exe)},
                "launch": {"action": "spawn", "exe": str(self.exe), "sha256": self.digest, "argv": [*args, "--times=" + str(times)], "cwd": str(work)}}})
            assert "error" not in started, started
            target = open_process(started["runtime"]["pid"])
            worker = open_process(child_pid(host.process.pid))
            server = open_process(host.process.pid)
            target0, worker0, server0 = process_cpu(target), process_cpu(worker), process_cpu(server)
            wall0 = time.perf_counter()
            trace("runtime", started["next"]["arguments"])
            while alive(target):
                time.sleep(0.02)
            wall = time.perf_counter() - wall0
            target_cpu = process_cpu(target) - target0
            worker_cpu, server_cpu = process_cpu(worker) - worker0, process_cpu(server) - server0
            recorder_cpu = worker_cpu + server_cpu
            worker_before, server_before = process_cpu(worker), process_cpu(server)
            stop0 = time.perf_counter()
            stopped = trace("trace", {"action": "stop", "session": "bench"})
            stop_wall = time.perf_counter() - stop0
            stop_worker, stop_server = process_cpu(worker) - worker_before, process_cpu(server) - server_before
            stop_cpu = stop_worker + stop_server
            capture = stopped["runtime"]["capture"]
            for handle in (target, worker, server):
                KERNEL.CloseHandle(wintypes.HANDLE(handle))
            return {"wall_s": wall, "frames": bench.summarize(bench.read_times(times)), "target_cpu_s": target_cpu, "recorder_cpu_s": recorder_cpu, "worker_cpu_s": worker_cpu, "server_cpu_s": server_cpu,
                    "tree_cpu_s": target_cpu + recorder_cpu, "stop_wall_s": stop_wall, "stop_cpu_s": stop_cpu, "stop_worker_cpu_s": stop_worker, "stop_server_cpu_s": stop_server, "records": capture.get("records"),
                    "dropped": capture.get("dropped"), "verify": capture.get("verify"), "ingested": stopped.get("ingested")}
        finally:
            host.close()
            daemon.kill()
            daemon.wait()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--out", default="E:/Projects/Hydra/_logs/h8/trace")
    parser.add_argument("--workload", default="paced", choices=sorted(bench.WORKLOADS))
    parser.add_argument("--fixtures", default="")
    arguments = parser.parse_args()
    temp = Path(tempfile.mkdtemp(prefix="trace-native-bench-"))
    try:
        fixtures = Path(arguments.fixtures) if arguments.fixtures else tf.build_group("frameloop", temp / "fx", ("x64",))["x64"]["dir"]
        args = bench.WORKLOADS[arguments.workload]
        native = NativeArm(fixtures, temp)
        exe = fixtures / "frameloop.exe"
        arms = {
            "off": lambda work: bench.run_off(exe, args, work),
            "python": lambda work: bench.run_on(fixtures, "frameloop.exe", args, work, None, {}),
            "native": lambda work: native.run(args, work),
        }
        order = list(arms)
        results: dict = {name: [] for name in arms}
        for index in range(arguments.rounds):
            rotated = order[index % 3:] + order[: index % 3]
            for name in rotated:
                work = temp / ("%d-%s" % (index, name))
                work.mkdir()
                result = arms[name](work)
                results[name].append(result)
                print(index, name, "tree_cpu %.3f s, mean frame %.2f us, p99 %.2f us" % (result["tree_cpu_s"], result["frames"]["mean_us"], result["frames"]["p99_us"]), flush=True)
        summary = {name: {"tree_cpu_s": statistics.median(row["tree_cpu_s"] for row in rows),
                          "mean_us": statistics.median(row["frames"]["mean_us"] for row in rows),
                          "p99_us": statistics.median(row["frames"]["p99_us"] for row in rows)} for name, rows in results.items()}
        pairs = [(p["tree_cpu_s"], n["tree_cpu_s"], o["tree_cpu_s"]) for p, n, o in zip(results["python"], results["native"], results["off"], strict=True)]
        summary["python_over_off_median"] = statistics.median((p - o) / o for p, _, o in pairs)
        summary["native_over_off_median"] = statistics.median((n - o) / o for _, n, o in pairs)
        summary["native_over_python_median"] = statistics.median((n - p) / p for p, n, _ in pairs)
        summary["native_recorder_cpu_s"] = statistics.median(row["recorder_cpu_s"] for row in results["native"])
        summary["python_recorder_cpu_s"] = statistics.median(row["worker_cpu_s_during_run"] for row in results["python"])
        summary["native_worker_cpu_s"] = statistics.median(row["worker_cpu_s"] for row in results["native"])
        summary["native_server_cpu_s"] = statistics.median(row["server_cpu_s"] for row in results["native"])
        summary["native_stop_cpu_s"] = statistics.median(row["stop_cpu_s"] for row in results["native"])
        summary["native_stop_wall_s"] = statistics.median(row["stop_wall_s"] for row in results["native"])
        out = Path(arguments.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("native-overhead-%s.json" % arguments.workload)).write_text(json.dumps({"summary": summary, "runs": results}, indent=1), encoding="utf-8")
        print(json.dumps(summary, indent=1))
        return 0
    finally:
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
