"""Read the IO trace of a `publish_bench.py --trace` run: per burst, what was flushed and how long it took, the stages and the engine calls.

  publish_trace.py <label>.json [<label>-trace folder]

Every number is measured inside the traced Rust code: Python's own time, the engine's own flushes and the time a process waits for the CPU
are not separated out here. Spans of different processes overlap, so a sum is work done, not elapsed time.
"""
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path


def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def shape(name):
    text = name.replace("\\", "/")
    marker = text.find("/hy/data/")
    if marker >= 0:
        text = text[marker + len("/hy/data/"):]
    text = re.sub(r"overlay-[0-9a-f]{12}", "overlay-*", text)
    text = re.sub(r"c-[0-9a-f]{16}", "c-*", text)
    text = re.sub(r"L-[0-9a-f]{8}", "L-*", text)
    text = re.sub(r"\.[0-9a-f]{32}\.tmp", ".*.tmp", text)
    text = re.sub(r"[0-9a-f]{16,}", "*", text)
    text = re.sub(r"publish-[0-9a-f-]+", "publish-*", text)
    text = re.sub(r"generations/\d+", "generations/N", text)
    text = re.sub(r"/\d{4}(/|$)", r"/N\1", text)
    text = re.sub(r"~[0-9a-f]+\.db", "~*.db", text)
    text = re.sub(r"db\.\d+\.gbf", "db.N.gbf", text)
    return text


def load(folder):
    rows = []
    for path in Path(folder).glob("*.tsv"):
        pid = path.stem
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) == 4:
                rows.append((int(parts[0]) / 1e6, int(parts[1]) / 1000.0, parts[2], parts[3], pid))
    rows.sort()
    return rows


def spans(values):
    return {"n": len(values), "p50": round(statistics.median(values), 2), "p99": round(pct(values, 0.99), 2), "max": round(max(values), 2), "sum": round(sum(values), 1)}


def burst_report(events, agents):
    out = {"processes": len({row[4] for row in events})}
    flushes = defaultdict(list)
    by_file = defaultdict(list)
    for at, ms, kind, name, _ in events:
        if kind.startswith("flush"):
            flushes[kind].append(ms)
            by_file[shape(name)].append(ms)
    out["flushes"] = sum(len(v) for v in flushes.values())
    out["flushes_per_publish"] = round(out["flushes"] / max(1, agents), 1)
    out["flush_by_kind"] = {kind: spans(values) for kind, values in sorted(flushes.items())}
    out["flush_by_file"] = {name: spans(values) for name, values in sorted(by_file.items(), key=lambda item: -sum(item[1]))[:25]}
    other = defaultdict(list)
    for at, ms, kind, name, _ in events:
        if kind in ("rename", "create", "open"):
            other[kind].append(ms)
        elif kind == "lock":
            other["lock " + Path(shape(name)).name].append(ms)
        elif kind == "engine":
            other["engine " + name].append(ms)
    out["other"] = {name: spans(values) for name, values in sorted(other.items(), key=lambda item: -sum(item[1]))}
    start = events[0][0] if events else 0
    stages = defaultdict(list)
    for at, ms, kind, name, _ in events:
        if kind == "point":
            stages[name].append(round((at - start) * 1000, 1))
    out["stage_ms_after_first_event"] = {name: (values[0] if len(values) == 1 else [min(values), max(values)]) for name, values in sorted(stages.items(), key=lambda item: item[1][0])}
    return out


def main():
    report_path = Path(sys.argv[1])
    folder = Path(sys.argv[2]) if len(sys.argv) > 2 else report_path.with_name(report_path.stem + "-trace")
    result = json.loads(report_path.read_text(encoding="utf-8"))
    rows = load(folder)
    released = result.get("released") or []
    marks = released + [float("inf")]
    out = {"label": result["label"], "p50_ms": result.get("p50_ms"), "p99_ms": result.get("p99_ms"), "seal_p50_ms": result.get("seal_p50_ms"), "busy": result.get("busy"), "bursts": []}
    for index, begin in enumerate(released):
        events = [row for row in rows if begin <= row[0] < marks[index + 1]]
        # stop at the last publish of this burst: the next round's edits are not part of it
        burst_rows = [row for row in result["rows"] if row["round"] == index]
        window = max(row["ms"] for row in burst_rows) / 1000.0
        events = [row for row in events if row[0] < begin + window]
        report = {"burst": index, "elapsed_ms": round(window * 1000, 1), "publish_ms": spans([row["ms"] for row in burst_rows]), "seal_ms": spans([row["seal_ms"] for row in burst_rows]), "status_ms": spans([row["status_ms"] for row in burst_rows])}
        report.update(burst_report(events, len(burst_rows)))
        out["bursts"].append(report)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
