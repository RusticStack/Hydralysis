"""The one place that decides which implementation runs: Rust (the default) or Python (the fallback).

`mode()` is `rust` unless Python is asked for or the extension cannot serve:

* `HYDRALYSIS_IMPL=python` (or any value other than `rust`, `auto` and empty) forces Python everywhere. `HYDRALYSIS_NATIVE=0`
  is an older spelling of the same thing and wins over `HYDRALYSIS_IMPL`.
* `hydralysis._native` missing, failing to load, or stamped with another version than this package: Python, with one notice
  on stderr per process. Nothing raises because of it.

`HYDRALYSIS_ROUTE_HOSTED` and `HYDRALYSIS_TRACE_HELD` are finer switches read by their own routes, on top of `mode()`.

The environment is read at each call (tests and tools change it inside one process); the extension is loaded once, and only
when something needs it. This module imports only the standard library: `mcp_launch` is a lean launcher.
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

from hydralysis import __version__

_FORCES_RUST = ("", "auto", "rust")
BIN = Path(__file__).resolve().parent / "bin"
AGENT_DLL = "hy_agent_dll.dll"

_UNSET = object()
_module = _UNSET
_why_not: str | None = None
_noticed = False


def requested(environ=None) -> str:
    """What the environment asks for, without touching the extension: `rust` or `python`."""
    environ = os.environ if environ is None else environ
    if environ.get("HYDRALYSIS_NATIVE", "").strip() == "0":
        return "python"
    return "rust" if environ.get("HYDRALYSIS_IMPL", "").strip().lower() in _FORCES_RUST else "python"


def _load():
    global _why_not
    try:
        module = importlib.import_module("hydralysis._native")
    except ImportError as exc:
        _why_not = "the extension hydralysis._native is not available (%s)" % exc
        return None
    stamp = getattr(module, "STAMP", None)
    if stamp != __version__:
        _why_not = "the extension hydralysis._native is stamped %s and this package is %s" % (stamp, __version__)
        return None
    return module


def native():
    """The extension when it is usable, whatever the mode says, else None. Direct use is for callers already under `rust()`
    and for the tests that compare the two implementations."""
    global _module
    if _module is _UNSET:
        _module = _load()
    return _module


def load():
    """`native()` for a caller that treats an unusable extension like a failed import."""
    module = native()
    if module is None:
        raise ImportError(_why_not or "the extension hydralysis._native is not available")
    return module


def mode() -> str:
    """`rust` or `python`: the implementation this process runs now."""
    if requested() == "python":
        return "python"
    if native() is None:
        _notice()
        return "python"
    return "rust"


def rust() -> bool:
    return mode() == "rust"


def rust_module():
    """The extension when the mode is `rust`, else None (and in Python mode the file is not even loaded)."""
    return native() if rust() else None


def _notice() -> None:
    global _noticed
    if not _noticed:
        _noticed = True
        print("hydralysis: using the Python implementation: %s" % _why_not, file=sys.stderr, flush=True)


def why_not_rust(environ=None) -> str | None:
    """Why the mode is `python`, or None when it is `rust`."""
    if requested(environ) == "python":
        return "HYDRALYSIS_IMPL=python" if (os.environ if environ is None else environ).get("HYDRALYSIS_NATIVE", "").strip() != "0" \
            else "HYDRALYSIS_NATIVE=0"
    return None if native() is not None else _why_not


def mcp_mode(environ=None) -> str:
    """The MCP server: `native` (the host is required), `python`, or `auto` (the host when it is found, else Python).
    `HYDRALYSIS_MCP` (older name `RUSTICRE_MCP`) chooses; unset, it follows `requested()`. Never loads the extension."""
    environ = os.environ if environ is None else environ
    value = (environ.get("HYDRALYSIS_MCP") or environ.get("RUSTICRE_MCP") or "").strip().lower()
    if value in ("python", "native"):
        return value
    return "python" if requested(environ) == "python" else "auto"


def agent_dll(environ=None) -> str | None:
    """The injected agent library: `HYDRALYSIS_AGENT_DLL`, else the package's bin/ folder. None when neither exists."""
    environ = os.environ if environ is None else environ
    path = Path(environ.get("HYDRALYSIS_AGENT_DLL") or BIN / AGENT_DLL)
    return str(path) if path.is_file() else None


def report(environ=None) -> dict:
    """What `hydralysis mode` prints."""
    from hydralysis import mcp_launch
    module = native()
    current = "rust" if requested(environ) == "rust" and module is not None else "python"
    binary = mcp_launch.find_binary(environ)
    return {
        "mode": current,
        "reason": why_not_rust(environ),
        "package_version": __version__,
        "extension": getattr(module, "__file__", None),
        "extension_stamp": getattr(module, "STAMP", None),
        "agent_dll": agent_dll(environ),
        "mcp": mcp_mode(environ),
        "mcp_host": binary,
    }
