"""Write native/hydralysis-mcp/help.json: the reply of `backend action=help` for each component.

The native host answers that action from this file, so the text is exactly the Python server's. Run it whenever
workflow_help.py, OPTION_BAGS or the catalog change; tests/test_mcp_differential.py fails when the file is stale.

    python tools/gen_mcp_help.py [--check]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

TARGET = ROOT / "native" / "hydralysis-mcp" / "help.json"


def build() -> dict:
    from hydralysis import api
    return {component: api.call("backend", {"action": "help", "component": component}) for component in ("analysis", "runtime")}


def text() -> str:
    return json.dumps(build(), indent=1, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    if "--check" in argv:
        if TARGET.read_text(encoding="utf-8") != text():
            print("%s is stale: run python tools/gen_mcp_help.py" % TARGET, file=sys.stderr)
            return 1
        return 0
    TARGET.write_text(text(), encoding="utf-8", newline="\n")
    print(TARGET)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
