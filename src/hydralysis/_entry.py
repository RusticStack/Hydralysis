"""The console scripts. `hydralysis mcp` goes straight to the lean launcher: the launcher process stays resident beside the native
host for the whole session, so it must not carry the imports of the command line."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments == ["mcp"]:
        from hydralysis.mcp_launch import main as launch
        return launch()
    from hydralysis.cli import main as command_line
    return command_line(arguments)
