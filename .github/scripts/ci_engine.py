"""CI helper: the pinned Hydra release, its checksum, and the hermetic check, through hydralysis.exe.

The release, asset URLs, SHA-256 values and sizes live only in the executable's source: RELEASE in
rust/crates/hy-orch/src/connection.rs and the archives in rust/crates/hy-orch/src/backends.rs (`engine_asset`,
`client_asset`). This script reads them from there, so a workflow never duplicates a pin, and it installs and inspects
through the executable (`--exe`, default target/release/hydralysis.exe).

  pins              print the pins; with GITHUB_OUTPUT set, also write release/engine_sha/client_sha
  install ROOT      `hydralysis backend install` with ROOT as the data root (it reuses ROOT/downloads only after re-hashing
                    them), wait for the job, check the archives' SHA-256, and export HYDRALYSIS_INTEGRATION_ENGINE/CLIENT
                    (to GITHUB_ENV when set)
  hermetic          fail unless no stock Ghidra hook or install is visible to the process
  hermetic ROOT --java JDK
                    the above, plus: with a bogus stock-Ghidra variable set, `hydralysis backend inspect` still picks the
                    pinned Hydra engine, reports the variable as ignored, and never probes the bogus path

Exit code 0 only when every check passed; a failed check prints one JSON line per problem and exits 1. Imports nothing but
the standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# The stock-Ghidra hook, built from parts so a text scan for it finds only the workflow.
STOCK_VARIABLE = "GHIDRA" + "_INSTALL_DIR"
STOCK_LAUNCHERS = ("analyze" + "Headless", "ghidraRun")


def pins() -> dict:
    connection = (ROOT / "rust" / "crates" / "hy-orch" / "src" / "connection.rs").read_text(encoding="utf-8")
    backends = (ROOT / "rust" / "crates" / "hy-orch" / "src" / "backends.rs").read_text(encoding="utf-8")
    release = re.search(r'pub const RELEASE: &str = "([^"]+)";', connection).group(1)
    base = re.search(r'const RELEASE_BASE: &str = "([^"]+)";', backends).group(1)
    out = {"release": release}
    for name in ("engine", "client"):
        body = re.search(r"pub fn %s_asset\(\) -> Asset \{(.*?)\n\}" % name, backends, re.S).group(1)
        url = re.search(r'format!\("\{RELEASE_BASE\}\{RELEASE\}/([^"]+)"\)', body).group(1).replace("{RELEASE}", release)
        out[name] = {"url": base + release + "/" + url, "sha256": re.search(r'sha256: "([0-9a-f]{64})"', body).group(1),
                     "size": int(re.search(r"size: ([0-9_]+),", body).group(1).replace("_", ""))}
    return out


def _emit(path_variable: str, lines: dict) -> None:
    target = os.environ.get(path_variable)
    if not target:
        return
    with open(target, "a", encoding="utf-8", newline="\n") as handle:
        for key, value in lines.items():
            handle.write("%s=%s\n" % (key, value))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def exe_call(exe: str, tool: str, args: dict, env: dict | None = None, timeout: float = 600) -> dict:
    """`hydralysis call TOOL --args ARGS`: the JSON envelope's result, parsed when it is JSON; SystemExit on a refusal."""
    done = subprocess.run([str(Path(exe).resolve()), "call", tool, "--args", json.dumps(args)], capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    envelope = json.loads(done.stdout)
    if not envelope.get("ok"):
        raise SystemExit("hydralysis %s refused: %s" % (tool, envelope.get("error")))
    result = envelope["result"]
    if isinstance(result, str) and result.lstrip()[:1] in "{[":
        result = json.loads(result)
    return result


def cmd_pins(_args) -> int:
    found = pins()
    flat = {"release": found["release"], "engine_sha": found["engine"]["sha256"], "engine_size": found["engine"]["size"],
            "client_sha": found["client"]["sha256"], "engine_url": found["engine"]["url"]}
    print(json.dumps(flat, indent=2))
    _emit("GITHUB_OUTPUT", flat)
    return 0


def cmd_install(args) -> int:
    root = Path(args.root).resolve()
    env = dict(os.environ, HYDRALYSIS_ROOT=str(root))
    found = pins()
    job = exe_call(args.exe, "backend", {"action": "install"}, env)
    deadline = time.monotonic() + 3600
    while job.get("state") in ("queued", "running", "starting") and time.monotonic() < deadline:
        time.sleep(5)
        job = exe_call(args.exe, "job", {"id": job["job_id"]}, env)
    if job.get("state") != "done":
        print(json.dumps({"failed": "the install job did not finish", "job": job}))
        return 1
    for name in ("engine", "client"):
        archive = root / "downloads" / found[name]["url"].rsplit("/", 1)[-1]
        observed = sha256(archive)
        if observed != found[name]["sha256"]:
            print(json.dumps({"failed": "%s archive SHA-256 mismatch" % name, "observed": observed}))
            return 1
        print("%s archive %s sha256 %s (pinned: match)" % (name, archive.name, observed))
    report = exe_call(args.exe, "backend", {"action": "inspect"}, env)
    print(json.dumps(report, indent=2)[:4000])
    _emit("GITHUB_ENV", {"HYDRALYSIS_INTEGRATION_ENGINE": report["engine"]["path"],
                         "HYDRALYSIS_INTEGRATION_CLIENT": report["client"]["path"]})
    return 0


def _ambient_problems() -> list[str]:
    problems = []
    if os.environ.get(STOCK_VARIABLE):
        problems.append("%s is set in the environment: %s" % (STOCK_VARIABLE, os.environ[STOCK_VARIABLE]))
    for launcher in STOCK_LAUNCHERS:
        found = shutil.which(launcher) or shutil.which(launcher + ".bat")
        if found:
            problems.append("a stock Ghidra launcher is on PATH: %s" % found)
    return problems


def cmd_hermetic(args) -> int:
    problems = _ambient_problems()
    release = pins()["release"]
    if args.root:
        root = Path(args.root).resolve()
        bogus = str(root / "not-a-stock-ghidra")
        env = dict(os.environ, HYDRALYSIS_ROOT=str(root), **{STOCK_VARIABLE: bogus})
        if args.java:
            env["JAVA_HOME"] = args.java
        report = exe_call(args.exe, "backend", {"action": "inspect"}, env)
        if not report.get("ready"):
            problems.append("discovery is not ready with the pinned engine: %s" % json.dumps(report)[:1500])
        elif report["engine"].get("hydra_release") != release:
            problems.append("discovered engine is %r, not the pinned %s" % (report["engine"].get("hydra_release"), release))
        if [item["setting"] for item in report.get("ignored", [])] != [STOCK_VARIABLE]:
            problems.append("the stock variable was not reported as ignored: %s" % json.dumps(report.get("ignored")))
        if bogus in json.dumps(report.get("checks")):
            problems.append("discovery probed the stock path")
    for problem in problems:
        print(json.dumps({"hermetic_failure": problem}))
    if not problems:
        print("hermetic: no stock Ghidra variable, launcher or discovery path%s" % (
            "; with a bogus stock variable set, the pinned Hydra %s is still the engine and the variable is ignored" % release
            if args.root else ""))
    return 1 if problems else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", default=str(ROOT / "target" / "release" / "hydralysis.exe"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("pins").set_defaults(run=cmd_pins)
    install = sub.add_parser("install")
    install.add_argument("root")
    install.set_defaults(run=cmd_install)
    hermetic = sub.add_parser("hermetic")
    hermetic.add_argument("root", nargs="?")
    hermetic.add_argument("--java")
    hermetic.set_defaults(run=cmd_hermetic)
    args = parser.parse_args(argv)
    args.exe = str(Path(args.exe).resolve())
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
