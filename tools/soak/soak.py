"""Multi-agent soak of `hydralysis.exe`: AGENTS agents, each holding its own `hydralysis.exe mcp`, mixing engine queries (decompile,
xrefs, function, functions, dossier), the static tools (inspect, disasm, xrefs), status calls, edits sealed by a publish and followed
in the queue, and runtime sessions on `hy-fixture.exe`, for MINUTES minutes against one engine daemon.

Recorded in OUT:
  calls.jsonl      every call: agent, kind, ms, ok, error class, retries
  samples.jsonl    every SAMPLE_S seconds: private bytes, working set and handle count of every hydralysis.exe of the run (the
                   executable is copied into the run's folder, so its path tells the run's processes from any other session's)
                   and of the run's engine JVM (its command line names the run's data root)
  report.json      errors by class, p50/p95/p99 per call kind, memory and handle trend per server, leftovers after the end
  report.md        the same as tables

Error classes: a `busy` refusal is asked again after its retryAfterMs and a `revision_changed` refusal re-reads the revision, as
an agent does; both count as retries, and only as errors when the retries run out. Everything else is an error.

Only the processes of this run are ever ended: the servers it started, their job workers (the copied executable) and the engine
daemon it started (its data root), and the runtime targets it started.

  python tools/soak/soak.py --exe hydralysis.exe --engine <install> --out DIR [--work DIR] [--agents 16] [--minutes 30]
      [--client ghidra_session.py] [--java-home DIR] [--fixture hy-fixture.exe] [--project <analysed .gpr folder>] [--project-exe EXE]
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import queue
import random
import shutil
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

GOLDEN = Path("D:/Projects/Hydra/_golden")
SAMPLE_S = 15
CALL_TIMEOUT_S = 600
SUBJECTS = 2  # functions each agent renames, in turn
RETRIED = ("busy", "revision_changed")


class ServerEnded(Exception):
    pass


class CallTimeout(Exception):
    pass


class Refused(Exception):
    """A tool's error reply: its text and, when it carries one, the refusal's JSON object."""

    def __init__(self, text: str):
        super().__init__(text)
        self.text = text
        self.said = None
        start = text.find("{")
        if start >= 0:
            with contextlib.suppress(ValueError):
                self.said = json.loads(text[start:])

    @property
    def kind(self) -> str:
        if isinstance(self.said, dict) and isinstance(self.said.get("error"), str):
            return self.said["error"]
        head = self.text.split(":", 1)[0].strip()
        return head if head and len(head) < 40 and " " not in head else "error"


class Mcp:
    """`hydralysis.exe mcp` on pipes; one request at a time, each bounded by CALL_TIMEOUT_S."""

    def __init__(self, exe: str, env: dict, log: Path, name: str):
        self.log = log.open("ab")
        self.child = subprocess.Popen([exe, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, env=env)
        self.replies: queue.Queue = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.ident = 0
        self.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": name, "version": "1"}})

    def _read(self):
        for line in self.child.stdout:
            with contextlib.suppress(ValueError):
                self.replies.put(json.loads(line))
        self.replies.put(None)

    def send(self, method, params, timeout=CALL_TIMEOUT_S):
        self.ident += 1
        try:
            self.child.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.ident, "method": method, "params": params}).encode() + b"\n")
            self.child.stdin.flush()
        except OSError as error:
            raise ServerEnded(repr(error)) from error
        deadline = time.monotonic() + timeout
        while True:
            try:
                reply = self.replies.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise CallTimeout("%s: no reply in %d s" % (method, timeout)) from None
            if reply is None:
                raise ServerEnded("the server ended during %s (exit %s)" % (method, self.child.poll()))
            if reply.get("id") == self.ident:
                return reply

    def tool(self, name, arguments, timeout=CALL_TIMEOUT_S):
        result = self.send("tools/call", {"name": name, "arguments": arguments}, timeout)["result"]
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise Refused(text)
        try:
            return json.loads(text)
        except ValueError:
            return text

    def close(self, wait=60):
        with contextlib.suppress(Exception):
            self.child.stdin.close()
        try:
            return self.child.wait(wait)
        except subprocess.TimeoutExpired:
            return None
        finally:
            self.log.close()


class Recorder:
    def __init__(self, path: Path):
        self.file = path.open("a", encoding="utf-8")
        self.lock = threading.Lock()

    def row(self, **row):
        with self.lock:
            self.file.write(json.dumps(row) + "\n")
            self.file.flush()


class Agent:
    def __init__(self, run, index):
        self.run = run
        self.name = "agent-%d" % index
        self.random = random.Random(index)
        self.server = None
        self.subjects = []
        self.renames = 0
        self.targets = []
        # one session drives a program (by path) at a time: each agent has its own copy of the fixture
        self.fixture = str(run.bin / ("hy-fixture-%d.exe" % index))
        shutil.copy2(run.fixture, self.fixture)

    # -- calls ----------------------------------------------------------------------------------------------------------------------
    def call(self, kind, name, arguments, retry=True):
        """One tool call, timed and recorded; `busy` is asked again after its retryAfterMs (a retry, not an error)."""
        retries = {"busy": 0}
        started = time.perf_counter()
        error = None
        try:
            while True:
                try:
                    return self.server.tool(name, arguments)
                except Refused as refusal:
                    if retry and refusal.kind == "busy" and retries["busy"] < 120:
                        retries["busy"] += 1
                        time.sleep(((refusal.said or {}).get("retryAfterMs") or 1000) / 1000)
                        continue
                    error = refusal
                    raise
                except (ServerEnded, CallTimeout) as failure:
                    error = failure
                    raise
        finally:
            klass = None if error is None else (error.kind if isinstance(error, Refused) else type(error).__name__)
            self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind=kind,
                               ms=round((time.perf_counter() - started) * 1000, 2), ok=error is None, error=klass,
                               detail=None if error is None else str(error)[:400], retries=retries["busy"])

    def query(self, action, address="", kind=None, **options):
        arguments = {"target": "fx", "action": action, "limit": 40, "timeout_s": 300}
        if address:
            arguments["address"] = address
        if options:
            arguments["options"] = options
        return self.call(kind or "q:" + action, "ghidra_query", arguments)

    # -- operations -----------------------------------------------------------------------------------------------------------------
    def op_query(self):
        address = self.random.choice(self.run.functions)
        action = self.random.choices(["decompile", "xrefs", "function", "functions", "dossier"], [4, 3, 2, 1, 1])[0]
        if action == "functions":
            self.query("functions")
        else:
            self.query(action, address)

    def op_static(self):
        address = "va:0x" + self.random.choice(self.run.functions).lower().removeprefix("0x")
        tool = self.random.choice(["inspect", "disasm", "xrefs"])
        self.call("s:" + tool, tool, {"exe": self.run.project_exe, "address": address})

    def op_status(self):
        if self.random.random() < 0.7:
            self.query("status", kind="status", **{"as": self.name})
        else:
            self.call("backend_status", "backend", {"action": "status"})

    def edit(self, label, address="", **options):
        """A type_edit at the view's current revision; `revision_changed` reads it again (a retry, not an error)."""
        for attempt in range(20):
            revision = self.query("status", kind="status", **{"as": self.name}).get("view_revision", 0)
            try:
                arguments = {"target": "fx", "action": "type_edit", "limit": 40, "timeout_s": 300,
                             "options": {**options, "expect_revision": revision, "as": self.name}}
                if address:
                    arguments["address"] = address
                return self.call(label, "ghidra_query", arguments)
            except Refused as refusal:
                if refusal.kind != "revision_changed" or attempt == 19:
                    raise
                self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind=label + ":retry", ms=0, ok=True,
                                   error=None, detail="revision_changed", retries=1)
        raise AssertionError("unreachable")

    def op_publish(self):
        subject = self.subjects[self.renames % len(self.subjects)]
        self.renames += 1
        started = time.perf_counter()
        self.edit("rename", subject, kind="rename", name="hy_soak_%s_%d" % (self.name.replace("-", "_"), self.renames), source="soak")
        sealed = self.edit("publish_seal", kind="publish", confirm_one_way_upgrade=True)
        deadline = time.monotonic() + 900
        while True:
            state = self.query("status", kind="publish_poll", show="queue", csid=sealed.get("csid"), **{"as": self.name}).get("changeset") or {}
            if state.get("state") in ("done", "unknown"):
                break
            if time.monotonic() > deadline:
                raise CallTimeout("publish %s not done after 900 s: %s" % (sealed.get("csid"), state))
            time.sleep(0.25)
        ok = state.get("outcome") in ("applied", "rebased")  # rebased: applied on top of a generation that moved under it
        self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind="publish", ok=ok,
                           ms=round((time.perf_counter() - started) * 1000, 2), error=None if ok else "outcome:%s" % state.get("outcome"),
                           detail=None if ok else json.dumps(state)[:400], retries=0)

    def op_runtime(self):
        """A session on a target this agent starts (its own copy of the fixture): attach, status, modules, threads, read, detach; the target is ended after."""
        fixture = self.fixture
        target = subprocess.Popen([fixture, "write"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.targets.append(target)
        started = time.perf_counter()
        session = None
        try:
            target.stdout.readline()
            opened = self.call("rt:attach", "runtime", {"action": "attach", "options": {"exe": fixture, "sha256": self.run.fixture_sha,
                                                                                       "pid": target.pid}})
            session = opened["session"]
            self.call("rt:status", "runtime", {"action": "status", "options": {"session": session}})
            modules = self.call("rt:modules", "runtime", {"action": "modules", "options": {"session": session}})
            self.call("rt:threads", "runtime", {"action": "threads", "options": {"session": session}})
            module = modules["modules"][0]["name"]
            self.call("rt:read", "runtime", {"action": "read", "options": {"session": session, "module": module, "rva": "0x0", "size": 64}})
        finally:
            if session:
                self.call("rt:detach", "runtime", {"action": "detach", "options": {"session": session}})
            with contextlib.suppress(Exception):
                target.kill()
                target.wait(10)
            with contextlib.suppress(Exception):
                target.stdout.close()
            self.targets.remove(target)
        self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind="rt:session", ok=True,
                           ms=round((time.perf_counter() - started) * 1000, 2), error=None, detail=None, retries=0)

    OPS = (("query", 40), ("static", 15), ("status", 15), ("publish", 15), ("runtime", 10))

    def main(self):
        self.server = Mcp(self.run.exe, self.run.env, self.run.logs / (self.name + ".log"), self.name)
        try:
            self.query("status", kind="status", **{"as": self.name})
            names, weights = zip(*self.OPS)
            while time.time() < self.run.deadline:
                op = self.random.choices(names, weights)[0]
                try:
                    getattr(self, "op_" + op)()
                except (Refused, CallTimeout):  # recorded by call(); the agent goes on, as an agent would
                    pass
                except ServerEnded:
                    raise
                except Exception as error:  # noqa: BLE001 - a reply of an unexpected shape: recorded, and the agent goes on
                    self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind="op:" + op, ok=False,
                                       error="harness:" + type(error).__name__, detail=repr(error)[:400], ms=0, retries=0)
                time.sleep(self.random.uniform(0.05, 0.5))
        except ServerEnded as error:
            self.run.calls.row(t=round(time.time() - self.run.started, 3), agent=self.name, kind="server", ok=False, error="ServerEnded",
                               detail=str(error)[:400], ms=0, retries=0)
        finally:
            code = self.server.close()
            self.run.exits[self.name] = code
            for target in self.targets:
                with contextlib.suppress(Exception):
                    target.kill()


# -- processes --------------------------------------------------------------------------------------------------------------------

PS = (
    "Get-CimInstance Win32_Process -Filter \"Name='hydralysis.exe' or Name='java.exe' or Name like 'hy-fixture%'\" | "
    "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,PrivatePageCount,WorkingSetSize,HandleCount | "
    "ConvertTo-Json -Compress"
)


def processes(run) -> list[dict]:
    """This run's hydralysis.exe (the copied executable), JVM (its data root) and runtime targets (the copied fixture)."""
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", PS], capture_output=True, text=True, encoding="utf-8",
                         errors="replace", timeout=60, stdin=subprocess.DEVNULL).stdout.strip()
    rows = json.loads(out) if out else []
    rows = rows if isinstance(rows, list) else [rows]
    mine = []
    bin_dir = str(run.bin).lower()
    data = str(run.data).lower()
    for row in rows:
        path = (row.get("ExecutablePath") or "").lower()
        line = (row.get("CommandLine") or "").lower()
        if path.startswith(bin_dir) or (row["Name"] == "java.exe" and data in line):
            mine.append({"pid": row["ProcessId"], "ppid": row["ParentProcessId"], "name": row["Name"],
                         "role": role_of(row, run), "private": int(row.get("PrivatePageCount") or 0),
                         "ws": int(row.get("WorkingSetSize") or 0), "handles": int(row.get("HandleCount") or 0),
                         "cmd": (row.get("CommandLine") or "")[:200]})
    return mine


def role_of(row, run):
    if row["Name"] == "java.exe":
        return "engine"
    if (row["ExecutablePath"] or "").lower().endswith(".exe") and "hy-fixture" in (row["ExecutablePath"] or "").lower():
        return "target"
    line = row.get("CommandLine") or ""
    for word in ("publish-job", "overlay-job", "export-job", "prepare-job"):
        if word in line:
            return word
    return "mcp" if line.rstrip().endswith(" mcp") or line.rstrip().endswith('" mcp') else "other"


def sampler(run, stop: threading.Event):
    while not stop.wait(0 if not run.samples_taken else SAMPLE_S):
        with contextlib.suppress(Exception):
            rows = processes(run)
            run.samples.row(t=round(time.time() - run.started, 1), procs=rows)
            run.samples_taken += 1


# -- report -----------------------------------------------------------------------------------------------------------------------

def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))] if values else None


def slope(points):
    """Least-squares slope of (t, v) per hour."""
    if len(points) < 3:
        return None
    n = len(points)
    mt = sum(t for t, _ in points) / n
    mv = sum(v for _, v in points) / n
    den = sum((t - mt) ** 2 for t, _ in points)
    return 0.0 if den == 0 else sum((t - mt) * (v - mv) for t, v in points) / den * 3600


def report(out: Path, meta: dict) -> dict:
    calls = [json.loads(line) for line in (out / "calls.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    samples = [json.loads(line) for line in (out / "samples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    kinds = {}
    for row in calls:
        kinds.setdefault(row["kind"], []).append(row)
    latency = {}
    for kind, rows in sorted(kinds.items()):
        ok = [row["ms"] for row in rows if row["ok"]]
        latency[kind] = {"n": len(rows), "ok": len(ok), "p50_ms": pct(ok, 0.5), "p95_ms": pct(ok, 0.95), "p99_ms": pct(ok, 0.99),
                         "max_ms": max(ok) if ok else None, "busy_retries": sum(row.get("retries") or 0 for row in rows)}
    errors = {}
    for row in calls:
        if not row["ok"]:
            errors.setdefault(row["error"], []).append({"kind": row["kind"], "agent": row["agent"], "t": row["t"], "detail": row.get("detail")})
    retries = {"busy": sum(row.get("retries") or 0 for row in calls if not row["kind"].endswith(":retry")),
               "revision_changed": sum(1 for row in calls if row["kind"].endswith(":retry"))}
    # memory and handles per process over time: the servers live the whole run; trend over the part after the first 20 %
    series = {}
    for sample in samples:
        for proc in sample["procs"]:
            series.setdefault((proc["pid"], proc["role"]), []).append((sample["t"], proc["private"], proc["handles"], proc["ws"]))
    trend = []
    span = meta.get("minutes", 0) * 60
    for (pid, role), points in sorted(series.items(), key=lambda item: (item[0][1], item[0][0])):
        if role not in ("mcp", "engine") or len(points) < 6:
            continue
        settled = [p for p in points if p[0] >= points[0][0] + 0.2 * (points[-1][0] - points[0][0])]
        first = settled[: max(1, len(settled) // 4)]
        last = settled[-max(1, len(settled) // 4):]
        trend.append({"pid": pid, "role": role, "samples": len(points), "seconds": round(points[-1][0] - points[0][0]),
                      "private_mib_first": round(statistics.median(p[1] for p in first) / 2**20, 2),
                      "private_mib_last": round(statistics.median(p[1] for p in last) / 2**20, 2),
                      "private_mib_max": round(max(p[1] for p in points) / 2**20, 2),
                      "private_mib_per_h": round((slope([(p[0], p[1]) for p in settled]) or 0) / 2**20, 2),
                      "handles_first": statistics.median(p[2] for p in first), "handles_last": statistics.median(p[2] for p in last),
                      "handles_max": max(p[2] for p in points),
                      "handles_per_h": round(slope([(p[0], p[2]) for p in settled]) or 0, 1)})
    unexpected = {klass: len(rows) for klass, rows in errors.items()}
    result = {**meta, "calls": len(calls), "errors": unexpected, "error_samples": {k: v[:5] for k, v in errors.items()}, "retries": retries,
              "latency": latency, "trend": trend, "span_s": span}
    (out / "report.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    lines = ["# Soak %s" % meta.get("label", ""), "",
             "exe `%s` (sha256 %s), engine `%s`, %d agents, %s min, %d calls" % (meta["exe"], meta["exe_sha256"][:16], meta["engine"],
                                                                                meta["agents"], meta["minutes"], len(calls)), "",
             "## Errors by class", "", "| class | count | example |", "|---|---|---|"]
    for klass, rows in sorted(errors.items()):
        lines.append("| %s | %d | %s %s |" % (klass, len(rows), rows[0]["kind"], (rows[0]["detail"] or "")[:160].replace("|", "/").replace("\n", " ")))
    if not errors:
        lines.append("| (none) | 0 | |")
    lines += ["", "Retries (asked again and then answered): busy %d, revision_changed %d" % (retries["busy"], retries["revision_changed"]), "",
              "## Latency per call kind (successful calls, ms)", "", "| kind | n | ok | p50 | p95 | p99 | max |", "|---|---|---|---|---|---|---|"]
    for kind, row in latency.items():
        lines.append("| %s | %d | %d | %s | %s | %s | %s |" % (kind, row["n"], row["ok"], row["p50_ms"], row["p95_ms"], row["p99_ms"], row["max_ms"]))
    lines += ["", "## Memory and handles (servers and engine, after the first 20 %)", "",
              "| pid | role | samples | private MiB first->last (max) | MiB/h | handles first->last (max) | handles/h |", "|---|---|---|---|---|---|---|"]
    for row in trend:
        lines.append("| %d | %s | %d | %.2f -> %.2f (%.2f) | %+.2f | %s -> %s (%s) | %+.1f |" % (
            row["pid"], row["role"], row["samples"], row["private_mib_first"], row["private_mib_last"], row["private_mib_max"],
            row["private_mib_per_h"], row["handles_first"], row["handles_last"], row["handles_max"], row["handles_per_h"]))
    lines += ["", "## After the end", "", "```", json.dumps(meta.get("after"), indent=1), "```"]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result


# -- run --------------------------------------------------------------------------------------------------------------------------

class Run:
    pass


def free_functions(run, server, needed):
    """Functions no code refers to: renaming one cannot move another agent's caller."""
    names, cursor = [], ""
    for _ in range(50):
        reply = server.tool("ghidra_query", {"target": "fx", "action": "functions", "limit": 200, "cursor": cursor, "timeout_s": 300})
        names += [row["address"] for row in reply.get("functions", [])]
        cursor = reply.get("next_cursor") or ""
        if not cursor:
            break
    free = []
    for address in sorted(names):
        if len(free) >= needed:
            break
        refs = server.tool("ghidra_query", {"target": "fx", "action": "xrefs", "address": address, "limit": 200, "timeout_s": 300})
        if not any(ref.get("type", "DATA") != "DATA" for ref in refs.get("references") or []):
            free.append(address)
    return names, free


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--exe", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--work", default="D:/Projects/Hydra/_data/soak")
    parser.add_argument("--label", default="soak")
    parser.add_argument("--agents", type=int, default=16)
    parser.add_argument("--minutes", type=float, default=30)
    parser.add_argument("--client", default="")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME", "C:/dev-overflow/jdk/jdk-25.0.5+8"))
    parser.add_argument("--fixture", required=True, help="hy-fixture.exe (cargo xtask dev --fixtures)")
    parser.add_argument("--project", default=str(GOLDEN / "projects/fixtures/fx-x64-diff1"), help="an analysed project folder (analysis.gpr)")
    parser.add_argument("--project-exe", default=str(GOLDEN / "fixtures-build/x64/diff1.exe"))
    a = parser.parse_args()

    run = Run()
    work = Path(a.work) / ("%s-%d" % (a.label, int(time.time())))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for name in ("calls.jsonl", "samples.jsonl"):
        (out / name).unlink(missing_ok=True)
    run.bin, run.data, run.logs = work / "bin", work / "data", out / "logs"
    for folder in (run.bin, run.data, run.logs, work / "exe"):
        folder.mkdir(parents=True, exist_ok=True)
    run.exe = str(run.bin / "hydralysis.exe")
    shutil.copy2(a.exe, run.exe)
    run.fixture = str(run.bin / "hy-fixture.exe")
    shutil.copy2(a.fixture, run.fixture)
    run.fixture_sha = sha256(run.fixture)
    shutil.copytree(a.project, work / "fx")
    run.project_exe = str(work / "exe" / Path(a.project_exe).name)
    shutil.copy2(a.project_exe, run.project_exe)
    config = {"root": str(run.data), "hydra_dir": a.engine, "hydra_idle_s": 1800, "java_home": a.java_home, "expected_agents": a.agents + 2}
    if a.client:
        config["hydra_client"] = a.client
    else:
        config["hydra_allow_unpinned"] = True
    (work / "config.json").write_text(json.dumps(config), encoding="utf-8")
    run.env = dict(os.environ, HYDRALYSIS_ROOT=str(run.data), HYDRALYSIS_CONFIG=str(work / "config.json"))
    run.env.pop("HYDRALYSIS_AGENT_ID", None)
    run.calls = Recorder(out / "calls.jsonl")
    run.samples = Recorder(out / "samples.jsonl")
    run.samples_taken = 0
    run.exits = {}
    meta = {"label": a.label, "exe": a.exe, "exe_sha256": sha256(a.exe), "engine": a.engine, "agents": a.agents, "minutes": a.minutes,
            "work": str(work), "started": time.strftime("%Y-%m-%d %H:%M:%S")}
    print("work", work, flush=True)

    setup = Mcp(run.exe, run.env, run.logs / "setup.log", "soak-setup")
    try:
        print(setup.tool("prepare", {"action": "adopt", "path": str(work / "fx" / "analysis.gpr"), "exe": run.project_exe, "target": "fx"},
                         timeout=1800), flush=True)
        run.functions, free = free_functions(run, setup, a.agents * SUBJECTS)
    finally:
        setup.close()
    if len(free) < a.agents * SUBJECTS:
        raise SystemExit("only %d functions without code references; %d needed" % (len(free), a.agents * SUBJECTS))
    meta["functions"] = len(run.functions)

    stop = threading.Event()
    run.started = time.time()
    run.deadline = run.started + a.minutes * 60
    watcher = threading.Thread(target=sampler, args=(run, stop), daemon=True)
    watcher.start()
    agents = []
    for index in range(a.agents):
        agent = Agent(run, index)
        agent.subjects = free[index * SUBJECTS:(index + 1) * SUBJECTS]
        agents.append(agent)
    threads = [threading.Thread(target=agent.main, name=agent.name) for agent in agents]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(a.minutes * 60 + CALL_TIMEOUT_S + 1200)
    meta["agents_alive_after_join"] = sum(thread.is_alive() for thread in threads)
    meta["server_exits"] = run.exits
    stop.set()
    watcher.join(120)
    run.samples.row(t=round(time.time() - run.started, 1), procs=processes(run), phase="agents-ended")

    # stop the run's engine daemon through the executable, then look for anything of the run still alive
    after = {}
    try:
        stopper = Mcp(run.exe, run.env, run.logs / "stop.log", "soak-stop")
        try:
            t0 = time.time()
            after["stop"] = stopper.tool("backend", {"action": "stop"}, timeout=300)
            after["stop_s"] = round(time.time() - t0, 2)
        finally:
            after["stop_server_exit"] = stopper.close()
    except Exception as error:  # noqa: BLE001 - the report says what happened
        after["stop_error"] = repr(error)[:2000]
    left = []
    for _ in range(30):  # the servers and workers end at once; the JVM may take a few seconds after its stop answer
        left = processes(run)
        if not left:
            break
        time.sleep(2)
    after["leftover_hydralysis"] = [p for p in left if p["name"] == "hydralysis.exe"]
    after["leftover_jvm"] = [p for p in left if p["name"] == "java.exe"]
    after["leftover_targets"] = [p for p in left if p["role"] == "target"]
    for proc in left:  # this run's own processes only (the copied executable, this run's data root)
        subprocess.run(["taskkill", "/F", "/PID", str(proc["pid"])], capture_output=True)
    meta["after"] = after
    meta["ended"] = time.strftime("%Y-%m-%d %H:%M:%S")
    result = report(out, meta)
    print(json.dumps({k: result[k] for k in ("calls", "errors", "retries")}), flush=True)
    print((out / "report.md").read_text(encoding="utf-8"), flush=True)
    if not (result["errors"] or left or after.get("stop_error")):
        shutil.rmtree(work, ignore_errors=True)
        return 0
    print("kept", work, flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
