"""The console scripts: `hydralysis` is the native host's command line, and this launcher only hands over, until packaging makes the host
the executable. The host next to the package is the one that ships with it; an older one found elsewhere would take the arguments for
a server's and wait on stdin. Asked for Python (`_mode.requested`), or with no host, the Python command line runs.

`hydralysis mcp` goes through the lean launcher: that process stays resident beside the native host for the whole session, so it must
not carry the imports of the command line."""

from __future__ import annotations

import os
import sys


def _host() -> str | None:
    from hydralysis import _mode
    if _mode.requested() == "python":
        return None
    candidate = _mode.BIN / ("hydralysis-mcp.exe" if os.name == "nt" else "hydralysis-mcp")
    return str(candidate) if candidate.is_file() else None


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments == ["mcp"]:
        from hydralysis.mcp_launch import main as launch
        return launch()
    host = _host()
    if host is not None:
        from hydralysis import proc
        environ = dict(os.environ)
        environ.setdefault("HYDRALYSIS_PYTHON", sys.executable)
        try:
            child = proc.popen_host([host, *arguments], env=environ)
        except OSError:
            child = None
        if child is not None:
            try:
                return child.wait()
            except KeyboardInterrupt:
                child.terminate()
                return child.wait()
    from hydralysis.cli import main as command_line
    return command_line(arguments)
