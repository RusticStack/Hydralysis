"""The tool calls of the fixture scripts, through hydralysis.exe (`hydralysis call <tool> --args-file <json>`).

The same facade the Python package's `Client` was (the deleted `hydralysis.client`, last at b8dd152): JSON answers come back
parsed, text answers as text, a refusal raises `RusticError`. Test code only; it runs the executable and imports no product
package. HYDRALYSIS_MCP_BIN names the executable, else the development build of `cargo xtask dev` (see tests/testlib.py).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from testlib import exe_path  # noqa: E402

TABLE_ROWS = 200
PROLOGUE_MISMATCH = "PROLOGUE TABLE MISMATCH\n"


class RusticError(RuntimeError):
    """A tool refused the request; `result` holds a structured answer when it had one."""

    def __init__(self, message: str, result: dict | None = None):
        super().__init__(message)
        self.result = result


def parse(text: str):
    """A tool's answer as data: JSON when it is JSON, else the text."""
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            return json.loads(text)
        except ValueError:
            pass
    return text


class Client:
    """hydralysis.exe as a library. `config` names a config file (as HYDRALYSIS_CONFIG does) for analysis targets."""

    def __init__(self, config: str | None = None, exe: str | None = None):
        self.config = config
        self.exe = exe or exe_path()
        if not self.exe:
            raise RuntimeError("hydralysis.exe is not built (cargo xtask dev) and HYDRALYSIS_MCP_BIN names none")

    def call(self, tool: str, **args):
        """Any tool by its MCP name, with its MCP arguments."""
        arguments = {key: value for key, value in args.items() if value is not None}
        env = dict(os.environ)
        if self.config:
            env["HYDRALYSIS_CONFIG"] = self.config
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(arguments, handle)
        try:
            done = subprocess.run([self.exe, "call", tool, "--args-file", handle.name], capture_output=True, env=env,
                                  stdin=subprocess.DEVNULL, timeout=3600)
        finally:
            os.unlink(handle.name)
        try:
            envelope = json.loads(done.stdout.decode("utf-8"))
        except ValueError as error:
            raise RusticError("hydralysis call %s printed no envelope (exit %d): %s" % (tool, done.returncode,
                                                                                         done.stderr.decode("utf-8", "replace")[-800:])) from error
        if envelope.get("ok"):
            result = envelope.get("result")
            return parse(result) if isinstance(result, str) else result
        text = str(envelope.get("error", ""))
        # An engine refusal is its JSON answer (error_kind says not_found, timeout, ...), after the exception's class.
        detail = text.split(": ", 1)[1] if ": " in text else text
        answer = parse(detail)
        error = RusticError(text, answer if isinstance(answer, dict) else None)
        error.detail = detail
        raise error

    def query(self, target: str, action: str, address: str = "", **options) -> dict:
        """ghidra_query; limit, cursor, contains and timeout_s are top level, the rest are options."""
        lifted = ("timeout_s",) if action == "export" else ("limit", "cursor", "contains", "timeout_s")
        top = {key: options.pop(key) for key in lifted if key in options}
        return self.call("ghidra_query", target=target, action=action, address=address, options=options or None, **top)

    def try_query(self, target: str, action: str, address: str = "", **options) -> dict | None:
        """query, but None when the engine answers not_found (no function there, no such type)."""
        try:
            return self.query(target, action, address, **options)
        except RusticError as exc:
            if (exc.result or {}).get("error_kind") == "not_found":
                return None
            raise

    def fingerprint(self, exe: str) -> dict:
        text = self.call("fingerprint", exe=exe)
        return json.loads(text[text.index("\n{") + 1:])

    def read(self, exe: str, address: str, size: int = 32) -> bytes:
        """File bytes at an rva:/va: address."""
        text = self.call("bytes", exe=exe, address=address, size=size)
        return bytes.fromhex(text.rsplit("\n", 1)[1])

    def check_prologues(self, exe: str, rows: list[dict], sha256: str | None = None) -> dict:
        """Verify [{address, expect, name?}] in one PE open; the table result whether or not every row matched."""
        if not rows:
            raise RusticError("ValueError: no rows to check")
        merged = None
        for start in range(0, len(rows), TABLE_ROWS):
            result = self._table(exe, rows[start:start + TABLE_ROWS], sha256)
            if merged is None:
                merged = result
                continue
            merged["rows"] += result["rows"]
            for key in ("checked", "matched", "failed"):
                merged["summary"][key] += result["summary"][key]
            merged["matched"] = merged["matched"] and result["matched"]
        return merged

    def _table(self, exe, rows, sha256):
        try:
            return self.call("prologue", exe=exe, checks=rows, sha256=sha256)
        except RusticError as exc:
            text = getattr(exc, "detail", "")
            if PROLOGUE_MISMATCH in text:
                return json.loads(text[text.index(PROLOGUE_MISMATCH) + len(PROLOGUE_MISMATCH):].split("\nnext:")[0])
            raise

    def sigscan(self, exe: str, pattern: str, limit: int = 20) -> str:
        return self.call("sigscan", exe=exe, pattern=pattern, limit=limit)

    def runtime(self, action: str, **options):
        return self.call("runtime", action=action, options=options)
