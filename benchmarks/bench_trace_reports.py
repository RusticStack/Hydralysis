"""Time and peak memory of the trace report builders and `trace.shape`: Python against HYDRALYSIS_IMPL=rust.

    PYTHONPATH=src;tests python benchmarks/bench_trace_reports.py [--rounds 3] [--repeat 5] [--only NAME] [--out FILE]

Each (case, implementation) runs in a fresh child process. A round runs every case in both implementations, one straight
after the other (a same-window pair), and the order swaps each round, so shared-machine load falls on both. The child builds
its input with a fixed seed before the timer, calls the function once to warm up, then REPEAT times, and reports the median
wall and process-CPU time per call, the peak working set (`PeakWorkingSetSize`, interpreter and input included) and the digest of the
answer as JSON text with key order: python and rust must agree, and a difference fails the run.

Cases: `mixed` events have the shapes `tests/test_trace_reports_native.py` generates, a fraction of them relevant to the report;
`hot` events are all relevant (the worst case for a port that filters first). `small`/`large` shape replies are about 1 KB and
45 KB. Generated data: this says nothing about a real capture's mix, or about the whole-session cost of a trace tool call.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import statistics
import subprocess
import sys
import time
import zlib
from ctypes import wintypes

PHASES = ["input", "update", "late", "render"]
SITES = ["OurHook", "HostAnimator::Tick", "Other::Thread", "Wrapper", "Actor::SetHp(int)", "Actor::SetHp(float)", None]


def peak_working_set() -> int:
    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t)]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise OSError("GetProcessMemoryInfo failed")
    return counters.PeakWorkingSetSize


def mixed_events(count: int) -> list[dict]:
    rng = random.Random(7)
    events = []
    for number in range(count):
        kind = rng.choice(["core.state.write", "core.state.write", "core.state.read", "app.escape", "core.function.enter", "other"])
        payload = {"state_key": rng.choice(["Actor.speed", "Actor.speed", "Actor.hp", None]), "value": rng.randrange(5),
                   "receiver": rng.choice([0x40, 0x48, None])}
        if rng.random() < .5:
            payload.update(object=rng.choice([0x5000, 0x5000, 0x9000]), offset=rng.choice([0, 4, 8]), size=rng.choice([4, 8]))
        if rng.random() < .3:
            payload.update(site="rva:0x500", target=rng.choice(["Actor::SetHp(float)", "Target"]),
                           receiver_class=rng.choice([None, "Hero"]), slot=rng.choice([None, 3]))
        if kind == "app.escape":
            payload["callee"] = "memcpy"
        events.append({"event_id": "e%d" % number, "kind": kind, "seq": number, "frame": number // 40,
                       "phase": rng.choice(PHASES), "role": rng.choice(["main", "render"]),
                       "thread_gen": (1, rng.choice([1, 2])), "function": rng.choice(SITES) if kind != "core.state.read" else "Render",
                       "stack": rng.choice([[], ["Caller"], ["Actor::SetHp(int)", "Caller"]]), "va": rng.choice([None, 0x1000]),
                       "ours": rng.random() < .4, "payload": payload})
    return events


def hot_events(count: int) -> list[dict]:
    """Every event writes the field the report asks about, from a dispatch site, on the object it selects."""
    rng = random.Random(9)
    events = []
    for number in range(count):
        payload = {"state_key": "Actor.speed", "value": number, "object": 0x5000, "offset": 8, "size": 4, "site": "site%d" % (number % 16),
                   "target": "target%d" % (number % 8), "receiver": 0x40, "receiver_class": "Hero", "slot": number % 4}
        events.append({"event_id": "e%d" % number, "kind": "core.state.write" if number % 4 else "core.state.read", "seq": number,
                       "frame": number // 8, "phase": PHASES[number % 4], "role": "main", "thread_gen": (1, 1 + number % 2),
                       "function": "Render" if number % 4 == 0 else "Wrapper" if number % 3 == 0 else "Other::Thread",
                       "stack": ["Caller", "Root"], "va": 0x1000 + number, "ours": number % 5 == 0, "payload": payload})
    return events


def engine_rows(events: list[dict]) -> list[dict]:
    rows = []
    for event in events:
        payload = dict(event["payload"], frame=event["frame"], phase=event["phase"], role=event["role"], ours=event["ours"])
        rows.append({"event_id": event["event_id"], "kind": event["kind"], "seq": event["seq"], "payload": json.dumps(payload),
                     "process_gen": 1, "thread_gen": event["thread_gen"][1], "va": event["va"]})
    return rows


def reply_of(rows: int, text: int) -> dict:
    rng = random.Random(21)
    return {"revision": 5, "coverage": {"revision": 5, "gaps": [], "complete": True},
            "rows": [{"event_id": "e%d" % rng.randrange(1000), "kind": "core.state.write", "seq": number, "frame": number // 4,
                      "text": "x" * text, "value": rng.choice([1, -5, 2 ** 40, 1.5, None, True]),
                      "payload": {"site": "s%d" % number, "weights": [1, 2, 3], "note": "été"}} for number in range(rows)]}


def calls(case: str, size: int):
    from hydralysis import trace, trace_reports as tr
    events = (hot_events if case.endswith("_hot") else mixed_events)(size) if size else []
    name = case.removesuffix("_hot").removesuffix("_mixed")
    if name == "write_survival":
        return lambda: tr.write_survival(events, field="Actor.speed", consumer="Render", phases=PHASES)
    if name == "observed_edges":
        candidates = {"rva:0x500": ["Target", "Unseen"]}
        return lambda: tr.observed_edges(events, static_candidates=candidates)
    if name == "hook_bypass":
        observed = [{"target": "Wrapper", "site": "rva:0x500", "slot": 3, "receiver_class": "Hero"}]
        return lambda: tr.hook_bypass(events, hook="OurHook", field="Actor.speed", siblings=["Actor::SetHp(float)"], observed=observed)
    if name == "field_writers":
        static = [{"function": "0x2000", "site": "0x2010", "instruction": "mov"}, {"function": 0x2100, "site": 0x2110}]
        return lambda: tr.field_writers(static, events, object_addr=0x5000, offset=8, size=4, names={"0x2000": "Wrapper"})
    if name == "edges_from_dispatch":
        sites = {"Wrapper": {"slot": 2}, "Other::Thread": {"slot": None}}
        return lambda: tr.edges_from_dispatch(events, sites)
    if name == "from_engine_rows":
        rows = engine_rows(events)
        return lambda: tr.from_engine_rows(rows)
    if name == "discovery_report":
        exercised = [{"key": "k%d" % n, "count": n} for n in range(size)]
        candidates = [{"key": "k%d" % (2 * n)} for n in range(size)]
        return lambda: tr.discovery_report(exercised=exercised, candidates=candidates, observation_gaps=[{"interval": [1, 2]}])
    if name == "shape_small":
        reply = reply_of(8, 8)
        return lambda: trace.shape(reply, session="s1", command="trace_query", limit=25)
    if name == "shape_large":
        reply = reply_of(180, 150)
        return lambda: trace.shape(reply, session="s1", command="trace_query", limit=200)
    if name == "shape_over":
        reply = reply_of(2000, 100)
        return lambda: trace.shape(reply, session="s1", command="trace_query", limit=200)
    raise SystemExit("unknown case " + case)


def child(case: str, size: int, repeat: int) -> None:
    call = calls(case, size)
    answer = call()
    wall, cpu = [], []
    for _ in range(repeat):
        w, c = time.perf_counter(), time.process_time()
        call()
        wall.append(time.perf_counter() - w)
        cpu.append(time.process_time() - c)
    print(json.dumps({"wall_ms": statistics.median(wall) * 1000, "cpu_ms": statistics.median(cpu) * 1000,
                      "peak_mb": peak_working_set() / 2 ** 20, "digest": zlib.crc32(json.dumps(answer).encode())}))


CASES = [("shape_small", 0, 400), ("shape_large", 0, 40), ("shape_over", 0, 10), ("from_engine_rows", 200, 40), ("from_engine_rows", 20000, 5)]
for _name in ("write_survival", "observed_edges", "hook_bypass", "field_writers", "edges_from_dispatch"):
    CASES += [(_name + "_mixed", 200, 100), (_name + "_mixed", 120000, 5), (_name + "_hot", 200, 100), (_name + "_hot", 120000, 5)]
CASES += [("discovery_report", 200, 100), ("discovery_report", 20000, 5)]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--repeat", type=int, default=0, help="calls per child (default: per case)")
    parser.add_argument("--only", help="only the cases whose name contains this")
    parser.add_argument("--out")
    parser.add_argument("--child", nargs=2, metavar=("CASE", "SIZE"))
    args = parser.parse_args()
    if args.child:
        child(args.child[0], int(args.child[1]), args.repeat or 5)
        return
    rows = []
    print("%-28s %7s %10s %10s %8s | %10s %10s %8s | %7s %7s" % ("case", "size", "py wall", "py cpu", "py MB", "rs wall", "rs cpu", "rs MB", "wall x", "cpu x"), flush=True)
    for case, size, repeat in CASES:
        if args.only and args.only not in case:
            continue
        runs = {"python": [], "rust": []}
        for number in range(args.rounds):
            for impl in (("python", "rust") if number % 2 == 0 else ("rust", "python")):
                env = dict(os.environ, HYDRALYSIS_IMPL="rust" if impl == "rust" else "python", PYTHONHASHSEED="0")
                done = subprocess.run([sys.executable, __file__, "--child", case, str(size), "--repeat", str(args.repeat or repeat)],
                                      env=env, capture_output=True, text=True, timeout=900)
                if done.returncode:
                    raise SystemExit("child failed (%s %s):\n%s" % (case, impl, done.stderr[-2000:]))
                runs[impl].append(json.loads(done.stdout.strip().splitlines()[-1]))
        same = {run["digest"] for run in runs["python"] + runs["rust"]}
        if len(same) != 1:
            raise SystemExit("different answers for %s %d: %s" % (case, size, same))
        med = {impl: {key: statistics.median(run[key] for run in runs[impl]) for key in ("wall_ms", "cpu_ms", "peak_mb")} for impl in runs}
        p, r = med["python"], med["rust"]
        print("%-28s %7d %10.3f %10.3f %8.1f | %10.3f %10.3f %8.1f | %7.2f %7.2f" % (
            case, size, p["wall_ms"], p["cpu_ms"], p["peak_mb"], r["wall_ms"], r["cpu_ms"], r["peak_mb"],
            p["wall_ms"] / max(r["wall_ms"], 1e-9), p["cpu_ms"] / max(r["cpu_ms"], 1e-9)), flush=True)
        rows.append({"case": case, "size": size, "rounds": args.rounds, "python": med["python"], "rust": med["rust"], "runs": runs})
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(rows, handle, indent=1)


if __name__ == "__main__":
    main()
