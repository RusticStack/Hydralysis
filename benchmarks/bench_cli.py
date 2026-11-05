"""Start and memory of the native command line against the Python one, in the same window.

    python benchmarks/bench_cli.py --host src/hydralysis/bin/hydralysis-mcp.exe --python <base python.exe> --site <venv>/Lib/site-packages
        [--rounds 5] [--per-round 5] [--out result.json]

Variants, rotated within each round so that drift hits them evenly:
    native    the binary alone, named hydralysis.exe in a folder of its own: what one executable is
    forward   `_entry.main` under Python, which starts the binary: a console script of a Python install today
    python    `_entry.main` with HYDRALYSIS_IMPL=python: cli.py, or the Python MCP server

Rows:
    version   `hydralysis --version`. Python's parser has no such flag and refuses it with exit 2: the row is its parser's cost
    tools     `hydralysis tools`, a small command that reads no file
    sections  `hydralysis sections --exe <the binary>`, a small command that parses a PE
    mcp       `hydralysis mcp`: process start to the reply to tools/list; then the working set of the process tree idle, and its peak

The base interpreter runs with the venv's site-packages on PYTHONPATH: a venv's python.exe is a redirector that starts the real one
as a child, so its own peak says nothing. `peak_mb` of a `forward` row is the Python parent's only: the host has exited by then and
this does not hold its handle. Each run is a new process, with the files in the OS cache after the first: not a first run after a
reboot. Medians over all runs, and the median of each round's native/python ratio.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_default_start import REQUESTS, memory_of_handle, memory_of_pid, tree  # noqa: E402

ENTRY = "import sys\nfrom hydralysis._entry import main\nsys.exit(main(%r))"
VARIANTS = ("native", "forward", "python")
ROWS = ("version", "tools", "sections", "mcp")


def command_of(variant: str, words: list, exe: str, python: str) -> list:
    return [exe, *words] if variant == "native" else [python, "-c", ENTRY % (words,)]


def once(command: list, env: dict, cwd: str, allowed: tuple) -> dict:
    started = time.perf_counter()
    child = subprocess.Popen(command, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    handle = int(child._handle)
    code = child.wait(timeout=120)
    elapsed = time.perf_counter() - started
    if code not in allowed:
        raise RuntimeError("%r exited %s" % (command, code))
    return {"ms": elapsed * 1000, "peak_mb": memory_of_handle(handle)[1] / 1048576}


def serve_once(command: list, env: dict, cwd: str) -> dict:
    started = time.perf_counter()
    child = subprocess.Popen(command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for request in REQUESTS:
            child.stdin.write((json.dumps(request) + "\n").encode())
        child.stdin.flush()
        for _ in range(2):
            if not child.stdout.readline():
                raise RuntimeError("the server ended early")
        elapsed = time.perf_counter() - started
        time.sleep(0.5)
        pids = tree(child.pid)
        rows = [memory_of_pid(pid) for pid in pids]
        return {"ms": elapsed * 1000, "processes": len(pids), "idle_mb": sum(r[0] for r in rows) / 1048576,
                "peak_mb": sum(r[1] for r in rows) / 1048576}
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", required=True)
    parser.add_argument("--python", required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--per-round", type=int, default=5)
    parser.add_argument("--out")
    args = parser.parse_args()
    source = Path(__file__).resolve().parent.parent / "src"
    with tempfile.TemporaryDirectory(prefix="bench-cli-") as scratch:
        alone = Path(scratch) / "alone"
        alone.mkdir()
        exe = str(alone / "hydralysis.exe")
        shutil.copy2(args.host, exe)
        base = {k: v for k, v in os.environ.items() if not k.startswith(("HYDRALYSIS_", "RUSTICRE_")) and k != "PYTHONPATH"}
        base |= {"HYDRALYSIS_ROOT": str(Path(scratch) / "root")}
        python_path = {"PYTHONPATH": os.pathsep.join((str(source), args.site))}
        environments = {"native": base, "forward": {**base, **python_path},
                        "python": {**base, **python_path, "HYDRALYSIS_IMPL": "python"}}
        words = {"version": ["--version"], "tools": ["tools"], "sections": ["sections", "--exe", str(Path(args.host).resolve())], "mcp": ["mcp"]}
        runs: dict = {row: {variant: [] for variant in VARIANTS} for row in ROWS}
        ratios: dict = {row: [] for row in ROWS}
        for number in range(args.rounds):
            shift = number % len(VARIANTS)
            order = VARIANTS[shift:] + VARIANTS[:shift]
            medians: dict = {row: {} for row in ROWS}
            for row in ROWS:
                for variant in order:
                    command = command_of(variant, words[row], exe, args.python)
                    samples = []
                    for _ in range(args.per_round):
                        if row == "mcp":
                            samples.append(serve_once(command, environments[variant], scratch))
                        else:
                            # Python's parser refuses --version; the row is the cost of getting that far.
                            allowed = (0, 2) if row == "version" and variant == "python" else (0,)
                            samples.append(once(command, environments[variant], scratch, allowed))
                    runs[row][variant].extend(samples)
                    medians[row][variant] = statistics.median(sample["ms"] for sample in samples)
                ratios[row].append(medians[row]["python"] / medians[row]["native"])
            print("round", number + 1, json.dumps({row: {k: round(v, 1) for k, v in values.items()} for row, values in medians.items()}), flush=True)
    report: dict = {"rounds": args.rounds, "per_round": args.per_round, "rows": {}}
    for row in ROWS:
        report["rows"][row] = {"python_over_native_median_of_rounds": round(statistics.median(ratios[row]), 2),
                               "round_ratios": [round(ratio, 2) for ratio in ratios[row]]}
        for variant in VARIANTS:
            samples = runs[row][variant]
            keys = sorted({key for sample in samples for key in sample})
            report["rows"][row][variant] = {key: round(statistics.median(sample[key] for sample in samples), 2) for key in keys}
    text = json.dumps(report, indent=1)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
