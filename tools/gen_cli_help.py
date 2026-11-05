"""Write native/hydralysis-mcp/cli_help.json: the usage line and the help of every parser of cli.py, at the width of a pipe (80 columns).

The native command line prints these bytes instead of formatting its own, so `-h` and a usage error are Python's. Run it whenever the
parser of cli.py changes; tests/test_cli_differential.py fails when the file is stale.

    python tools/gen_cli_help.py [--check]
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
os.environ["HYDRALYSIS_IMPL"] = "python"
os.environ["COLUMNS"] = "80"
os.environ["NO_COLOR"] = "1"

TARGET = ROOT / "native" / "hydralysis-mcp" / "cli_help.json"

COMMANDS = ("fingerprint", "sections", "imports", "exports", "disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes", "strings", "sigscan", "prologue",
            "evidence-add", "evidence-list", "ghidra-run", "ghidra-scripts", "ghidra-query", "backend", "prepare", "job", "runtime", "ghidra-jobs", "tools", "mcp", "mode", "call")

NESTED = (("environment",), ("environment", "describe"), ("environment", "banner"), ("environment", "doctor"), ("environment", "init"),
          ("evidence-bundle",), ("evidence-bundle", "export"), ("evidence-bundle", "verify"), ("evidence-bundle", "compare"), ("evidence-bundle", "import"))


def _help(*argv: str) -> str:
    from hydralysis import cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
        cli.main(list(argv) + ["-h"])
    return out.getvalue()


def _entry(*argv: str) -> dict:
    text = _help(*argv)
    # format_help: the usage, one empty line, the rest.
    return {"usage": text.split("\n\n", 1)[0] + "\n", "help": text}


def build() -> dict:
    return {"hydralysis": _entry(), **{"hydralysis " + command: _entry(command) for command in COMMANDS},
            **{" ".join(("hydralysis",) + command): _entry(*command) for command in NESTED}}


def text() -> str:
    return json.dumps(build(), indent=1, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    if "--check" in argv:
        current = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
        if current != text():
            print("%s is stale: run python tools/gen_cli_help.py" % TARGET, file=sys.stderr)
            return 1
        return 0
    TARGET.write_text(text(), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
