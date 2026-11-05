"""hy_publish on a real engine: AGENTS Hydralysis processes each edit and publish ROUNDS times on the fx fixture, each round released
together, so AGENTS publishes are in the air at once. The op is `multiagent_bench.py`'s (seal, then a poll of the queue every POLL s).

  publish_bench.py run --src <tree/src> --engine <install> --work <folder on the drive under test> --label L --out DIR
                       [--agents 8] [--rounds 3] [--poll 0.25] [--trace] [--preimport]

--work holds the project and the data root, so it is the drive being measured; keep --src on one drive for every run, because a
tree on a slow drive measures that drive's imports too. --trace turns on the test-mode IO trace (`hy_core::iotrace`): one TSV per
process in <out>/<label>-trace, kept. --preimport imports the modules a publish imports lazily before the clock starts, which
separates that cost from the first publish.

A `busy` reply does not stop an agent: it is counted in the row, and the row goes on to follow the changeset the reply names.

No other load than what the machine has: this is not the 16-agent mix, whose KotOR input is gone from the machine.
"""
import argparse
import contextlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

GOLDEN = Path("D:/Projects/Hydra/_golden")
FX_PROJECT = GOLDEN / "projects/fixtures/fx-x64-diff1"
FX_EXE = GOLDEN / "fixtures-build/x64/diff1.exe"
JAVA = "C:/dev-overflow/jdk/jdk-25.0.5+8"


def boot(spec):
    sys.path.insert(0, spec["src"])
    os.environ["HYDRALYSIS_ROOT"] = spec["root"]
    os.environ["HYDRALYSIS_CONFIG"] = spec["config"]
    os.environ.pop("HYDRALYSIS_AGENT_ID", None)
    return json.loads(Path(spec["config"]).read_text(encoding="utf-8"))


def asker(settings):
    from hydralysis import query
    runner = query.QueryRunner(settings)

    def ask(action, address="", limit=40, cursor="", **opts):
        return json.loads(runner.query("fx", action, address, limit=limit, cursor=cursor, timeout_s=120, options=opts or None))
    return ask


def setup(spec_path):
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    settings = boot(spec)
    from hydralysis import preparation
    preparation.adopt(settings, spec["gpr"], exe=spec["exe"], target="fx")
    ask = asker(settings)
    names, cursor = {}, ""
    for _ in range(20):
        reply = ask("functions", limit=200, cursor=cursor)
        for row in reply.get("functions", []):
            names[row["address"]] = row["name"]
        cursor = reply.get("next_cursor") or ""
        if not cursor:
            break
    free = []
    for address in sorted(names):
        if len(free) >= spec["needed"]:
            break
        refs = ask("xrefs", address, limit=200)
        if not any(ref.get("type", "DATA") != "DATA" for ref in refs.get("references") or []):
            free.append(address)
    Path(spec["out"]).write_text(json.dumps({"free": free, "functions": len(names)}), encoding="utf-8")


def agent(spec_path):
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    settings = boot(spec)
    ask = asker(settings)
    me = spec["name"]
    rows = []
    gate = Path(spec["gate"])
    ask("status", **{"as": me})   # warm: the connection is not what is measured
    if spec.get("preimport"):
        t = time.perf_counter()
        from hydralysis import commits, views  # noqa: F401
        rows_import = round((time.perf_counter() - t) * 1000, 2)
    else:
        rows_import = None
    for n, subject in enumerate(spec["subjects"]):
        tag = "hy_%s_%d" % (me.replace("-", "_"), n)
        ask("type_edit", subject, kind="rename", name=tag, source="bench",
            expect_revision=ask("status", **{"as": me}).get("view_revision", 0), **{"as": me})
        (gate / ("%s.%d.ready" % (me, n))).write_bytes(b"")
        while not (gate / ("go.%d" % n)).exists():
            time.sleep(0.002)
        modules_before = set(sys.modules)
        t0 = time.perf_counter()
        revision = ask("status", **{"as": me}).get("view_revision", 0)
        t_status = time.perf_counter()
        busy = None
        try:
            sealed = ask("type_edit", kind="publish", expect_revision=revision, confirm_one_way_upgrade=True, **{"as": me})
        except RuntimeError as error:
            try:
                sealed = json.loads(str(error))
            except ValueError:
                raise error from None
            if sealed.get("error") != "busy":
                raise
            busy = sealed
        t1 = time.perf_counter()
        polls = 0
        state = {}
        while sealed.get("csid"):
            polls += 1
            state = (ask("status", show="queue", csid=sealed.get("csid"), **{"as": me}).get("changeset") or {})
            if state.get("state") in ("done", "unknown"):
                break
            time.sleep(spec["poll"])
        t2 = time.perf_counter()
        rows.append({"agent": me, "round": n, "ms": round((t2 - t0) * 1000, 2), "seal_ms": round((t1 - t0) * 1000, 2), "status_ms": round((t_status - t0) * 1000, 2), "polls": polls,
                     "outcome": state.get("outcome"), "state": state.get("state"), "generation": state.get("generation"), "busy": busy, "import_ms": rows_import, "new_modules": sorted(set(sys.modules) - modules_before)})
    Path(spec["rows"]).write_text(json.dumps(rows), encoding="utf-8")


def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def run(a):
    root = Path(a.work) / ("%s-%d" % (a.label, int(time.time())))
    root.mkdir(parents=True)
    shutil.copytree(FX_PROJECT, root / "fx")
    (root / "exe").mkdir()
    shutil.copy2(FX_EXE, root / "exe" / "diff1.exe")
    data = root / "hy" / "data"
    data.mkdir(parents=True)
    client = Path(a.engine) / "Ghidra/Features/HeadlessSession/support/ghidra_session.py"
    config = root / "hy" / "config.json"
    config.write_text(json.dumps({"root": str(data), "hydra_dir": a.engine, "hydra_client": str(client), "hydra_idle_s": 1800, "java_home": JAVA,
                                  "expected_agents": 16, "hydra_allow_unpinned": True}), encoding="utf-8")
    base = {"src": a.src, "root": str(data), "config": str(config), "preimport": a.preimport}
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.trace:
        trace = out / (a.label + "-trace")
        trace.mkdir(exist_ok=True)
        env.update(HYDRALYSIS_TEST_MODE="1", HYDRALYSIS_IO_TRACE=str(trace))
    (root / "logs").mkdir()
    spec_path = root / "setup.json"
    spec_path.write_text(json.dumps({**base, "gpr": str(root / "fx" / "analysis.gpr"), "exe": str(root / "exe" / "diff1.exe"), "out": str(root / "setup.out.json"),
                                     "needed": a.agents * a.rounds}), encoding="utf-8")
    started = time.time()
    with (root / "logs" / "setup.log").open("wb") as log:
        code = subprocess.run([sys.executable, __file__, "setup", str(spec_path)], env=env, stdout=log, stderr=log, timeout=900, stdin=subprocess.DEVNULL).returncode
    result = {"label": a.label, "src": a.src, "engine": a.engine, "work": a.work, "agents": a.agents, "rounds": a.rounds, "poll": a.poll, "setup_rc": code, "setup_s": round(time.time() - started, 1)}
    children = []
    try:
        free = json.loads((root / "setup.out.json").read_text(encoding="utf-8"))["free"]
        result["free"] = len(free)
        if len(free) < a.agents * a.rounds:
            raise RuntimeError("not enough free subjects: %d" % len(free))
        gate = root / "gate"
        gate.mkdir()
        released = []
        for index in range(a.agents):
            spec = {**base, "name": "agent-%d" % index, "gate": str(gate), "poll": a.poll, "rows": str(root / ("rows-%d.json" % index)),
                    "subjects": free[index * a.rounds:(index + 1) * a.rounds]}
            path = root / ("agent-%d.json" % index)
            path.write_text(json.dumps(spec), encoding="utf-8")
            log = (root / "logs" / ("agent-%d.log" % index)).open("wb")
            children.append(subprocess.Popen([sys.executable, __file__, "agent", str(path)], env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL))
        for n in range(a.rounds):
            deadline = time.time() + 300
            while sum(1 for _ in gate.glob("*.%d.ready" % n)) < a.agents and time.time() < deadline and all(c.poll() is None for c in children):
                time.sleep(0.01)
            released.append(time.time())
            (gate / ("go.%d" % n)).write_bytes(b"")
        for child in children:
            child.wait(600)
        rows = []
        for index in range(a.agents):
            rows += json.loads((root / ("rows-%d.json" % index)).read_text(encoding="utf-8"))
        ms = [row["ms"] for row in rows]
        result.update(n=len(ms), p50_ms=round(statistics.median(ms), 1), p99_ms=pct(ms, 0.99), max_ms=max(ms), over_1s=sum(1 for value in ms if value > 1000),
                      seal_p50_ms=round(statistics.median(row["seal_ms"] for row in rows), 1), busy=sum(1 for row in rows if row["busy"]), released=released,
                      polls_p50=statistics.median(row["polls"] for row in rows), outcomes=sorted({str(row["outcome"]) for row in rows}), rows=rows)
    except Exception as error:  # noqa: BLE001 - the report says what happened
        result["error"] = repr(error)
        for index in range(a.agents):
            with contextlib.suppress(OSError):
                text = (root / "logs" / ("agent-%d.log" % index)).read_text(encoding="utf-8", errors="replace")
                if text:
                    result.setdefault("agent_logs", {})[index] = text[-3000:]
    finally:
        for child in children:
            with contextlib.suppress(Exception):
                child.kill()
        sys.path.insert(0, str(client.parent))
        import ghidra_session as gs
        daemon = gs.Daemon(a.engine, str(data / "hydra" / "state"), "rusticre")
        try:
            result["stopped"] = bool(daemon.stop(force=True, timeout=120))
        except Exception as error:  # noqa: BLE001
            result["stopped"] = repr(error)
            with contextlib.suppress(Exception):
                daemon.kill()
    (out / (a.label + ".json")).write_text(json.dumps(result, indent=1), encoding="utf-8")
    print({key: value for key, value in result.items() if key not in ("rows", "agent_logs")}, flush=True)
    shutil.rmtree(root, ignore_errors=True)


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "setup":
        return setup(sys.argv[2])
    if len(sys.argv) > 2 and sys.argv[1] == "agent":
        return agent(sys.argv[2])
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd")
    parser.add_argument("--src", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--agents", type=int, default=8)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--poll", type=float, default=0.25)
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--preimport", action="store_true")
    return run(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
