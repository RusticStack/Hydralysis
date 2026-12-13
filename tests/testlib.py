"""Small helpers the tests share in place of what they used to import from the deleted Python package.

Test code only: nothing here is product code, and nothing imports a product package. The engine pins are read from the
executable's own source (`rust/crates/hy-orch/src/connection.rs`), so a bump of the pin (`cargo xtask bump-hydra`) moves them too.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR") or REPOSITORY / "target")
#: `cargo xtask dev`: the host and both agent libraries with their hash records, as an installed folder holds them.
DEV_BIN = TARGET / "dev-bin"
#: `cargo xtask dev`: the build tree (the host with the libraries beside it, and the runtime fixtures with `--fixtures`).
RELEASE_DIR = TARGET / "release"
BINARY_NAME = "hydralysis.exe"


def exe_path() -> str | None:
    """The executable the suites drive: HYDRALYSIS_MCP_BIN (any build, the shipped `cargo xtask dist` one included), else the
    development build of `cargo xtask dev`."""
    explicit = os.environ.get("HYDRALYSIS_MCP_BIN")
    if explicit:
        return explicit if Path(explicit).is_file() else None
    for candidate in (RELEASE_DIR / BINARY_NAME, DEV_BIN / BINARY_NAME):
        if candidate.is_file():
            return str(candidate)
    return None


def _pin(name: str) -> str:
    text = (REPOSITORY / "rust" / "crates" / "hy-orch" / "src" / "connection.rs").read_text(encoding="utf-8")
    found = re.search(r"pub const %s: [^=]+= (.+);" % name, text)
    if not found:
        raise RuntimeError("no pin %s in hy-orch/src/connection.rs" % name)
    return found.group(1).strip().strip('"')


RELEASE = _pin("RELEASE")
PROTOCOL = int(_pin("PROTOCOL"))
PROTOCOL_MIN = int(_pin("PROTOCOL_MIN"))
CLIENT_VERSION = _pin("CLIENT_VERSION")
INSTANCE = _pin("INSTANCE")


def read_json(path) -> dict:
    """A JSON object file, as the executable writes them (UTF-8)."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, value) -> None:
    """VALUE as PATH, replaced whole: written beside it and renamed over it, as the executable writes its records."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("%s.%s.tmp" % (path.name, uuid.uuid4().hex[:8]))
    temp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, path)
