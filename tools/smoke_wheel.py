"""A built wheel in a fresh environment, with no checkout on the path: the CLI and the MCP server start in Rust mode, the agent and the
host are found inside the package, and a read tool answers through both servers.

    python tools/smoke_wheel.py dist/hydralysis-*.whl [--venv DIR]

Exit 0 when everything held; the checks and their results are printed as JSON lines.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path


def clean_environment(cwd: str) -> dict:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("HYDRALYSIS_", "RUSTICRE_")) and key not in ("PYTHONPATH", "PYTHONHOME")}
    env["HYDRALYSIS_ROOT"] = str(Path(cwd) / "root")
    return env


def run_mcp(command: list[str], env: dict, cwd: str, target: str) -> dict:
    """initialize, tools/list and one read tool over stdio, one JSON message per line."""
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fingerprint", "arguments": {"exe": target}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "backend", "arguments": {"action": "help"}}},
    ]
    text = "".join(json.dumps(request) + "\n" for request in requests)
    done = subprocess.run(command, input=text, env=env, cwd=cwd, capture_output=True, text=True, timeout=120, check=False)
    replies = {}
    for line in done.stdout.splitlines():
        message = json.loads(line)
        replies[message.get("id")] = message
    return {"exit": done.returncode, "server": replies[1]["result"]["serverInfo"], "tools": len(replies[2]["result"]["tools"]),
            "read_ok": replies[3]["result"].get("isError") is False, "read": json.dumps(replies[3]["result"])[:200],
            "delegated_ok": replies[4]["result"].get("isError") is False, "stderr": done.stderr[-400:]}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("wheel")
    parser.add_argument("--venv", help="the environment to create (default: a temporary one)")
    args = parser.parse_args(argv)
    wheel = str(Path(args.wheel).resolve())
    with tempfile.TemporaryDirectory(prefix="hydralysis-smoke-") as cwd:
        home = Path(args.venv).resolve() if args.venv else Path(cwd) / "venv"
        venv.create(home, with_pip=True)
        python, cli = str(home / "Scripts" / "python.exe"), str(home / "Scripts" / "hydralysis.exe")
        env = clean_environment(cwd)
        subprocess.run([python, "-m", "pip", "--disable-pip-version-check", "install", "--quiet", wheel], check=True, env=env, cwd=cwd, timeout=300)
        package = Path(subprocess.run([python, "-c", "import hydralysis; print(hydralysis.__file__)"], env=env, cwd=cwd, check=True,
                                      capture_output=True, text=True).stdout.strip()).parent
        print(json.dumps({"package": str(package)}))
        mode = json.loads(subprocess.run([cli, "mode"], env=env, cwd=cwd, check=True, capture_output=True, text=True, timeout=60).stdout)
        print(json.dumps(mode))
        failures = []
        if mode["mode"] != "rust":
            failures.append("mode is %s: %s" % (mode["mode"], mode["reason"]))
        # `hydralysis mode` is answered by the Rust CLI, which holds no extension: ask Python where it loads from.
        mode["extension"] = subprocess.run([python, "-c", "import hydralysis._native as m; print(m.__file__)"], env=env, cwd=cwd,
                                           capture_output=True, text=True, timeout=60).stdout.strip() or None
        for key in ("extension", "agent_dll", "mcp_host"):
            if not mode[key] or not Path(mode[key]).resolve().is_relative_to(package):
                failures.append("%s is not in the package: %s" % (key, mode[key]))
        listed = subprocess.run([cli, "tools"], env=env, cwd=cwd, capture_output=True, text=True, timeout=60)
        if listed.returncode or "fingerprint" not in listed.stdout:
            failures.append("hydralysis tools: %s %s" % (listed.returncode, listed.stderr[-400:]))
        for name, variables in (("rust-host", {}), ("python-server", {"HYDRALYSIS_IMPL": "python"})):
            result = run_mcp([cli, "mcp"], {**env, **variables}, cwd, python)
            print(json.dumps({name: result}))
            if not result["read_ok"] or not result["delegated_ok"] or result["tools"] < 1:
                failures.append("%s: %s" % (name, result))
        print(json.dumps({"failures": failures}))
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
