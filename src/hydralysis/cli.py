"""Command line. Every subcommand calls the same function the MCP server calls."""

from __future__ import annotations

import argparse
import json
import sys

from hydralysis import _mode
from hydralysis.api import TOOL_NAMES, call
from hydralysis.mcp import Server
from hydralysis.analysis import ADVANCED_ACTIONS, MAX_RESULT_MB, with_decompile_limits


# The same enum as the MCP tool (api.py): doctor and backups answer `not_available` until Y4b and Y2 land their handlers.
BACKEND_ACTIONS = ("inspect", "install", "status", "stop", "help", "doctor", "backups")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hydralysis", description="Reverse engineering for a PE you own.")
    sub = parser.add_subparsers(dest="command")

    for name in ("fingerprint", "sections", "imports", "exports"):
        command = sub.add_parser(name)
        command.add_argument("--exe", required=True)
        if name != "sections":
            command.add_argument("--limit", type=int, default=None if name == "fingerprint" else 80)
            command.add_argument("--cursor", type=int, default=0, help="continue a listing: its next_cursor")
            command.add_argument("--pattern", default="", help="case-insensitive regex over 'DLL name'" if name == "imports"
                                 else "case-insensitive regex over the export name")
        if name == "fingerprint":
            command.add_argument("--detail", choices=("header", "sections", "exports", "functions"), default="header")

    for name in ("disasm", "inspect", "xrefs", "callers", "callees", "function", "bytes"):
        command = sub.add_parser(name)
        command.add_argument("--exe", required=True)
        command.add_argument("address", help="rva:0x... or va:0x...; unprefixed addresses must be unambiguous")
        if name == "disasm":
            command.add_argument("--count", type=int, default=40)
        if name in ("xrefs", "callers", "callees"):
            command.add_argument("--limit", type=int, default=40)
            command.add_argument("--cursor", type=int, default=0, help="continue a listing: its next_cursor")
        if name == "bytes":
            command.add_argument("--size", type=int, default=32)

    for name in ("strings", "sigscan"):
        command = sub.add_parser(name)
        command.add_argument("--exe", required=True)
        command.add_argument("pattern")
        command.add_argument("--limit", type=int, default=30)
        command.add_argument("--cursor", type=int, default=0, help="continue a listing: its next_cursor")
        if name == "strings":
            command.add_argument("--min-length", type=int, default=4, help="shortest string, in characters")

    prologue = sub.add_parser("prologue")
    prologue.add_argument("--exe", required=True)
    prologue.add_argument("address", nargs="?", help="rva:0x... or va:0x...; unprefixed addresses must be unambiguous")
    prologue.add_argument("--expect")
    prologue.add_argument("--checks-file", help="JSON array of address/expect/name rows or offset/prologue/names rows")
    prologue.add_argument("--offset-kind", choices=("rva", "va"), help="Explicit interpretation for legacy table offsets")

    add = sub.add_parser("evidence-add")
    add.add_argument("--target", required=True)
    for flag in ("build", "kind", "name", "note", "source"):
        add.add_argument("--" + flag, required=True)
    add.add_argument("--address", default="")
    add.add_argument("--prologue", default="")
    add.add_argument("--subsystem", default="")
    add.add_argument("--supersedes", type=int)
    add.add_argument("--db", default="")

    listed = sub.add_parser("evidence-list")
    listed.add_argument("--target", default="")
    listed.add_argument("--limit", type=int, default=50)
    listed.add_argument("--subsystem", default="")
    listed.add_argument("--address", default="")
    listed.add_argument("--build", default="")
    listed.add_argument("--include-superseded", action="store_true")
    listed.add_argument("--export", default="", help="Absolute .md path: the subsystem's claims (and a .jsonl)")
    listed.add_argument("--db", default="")

    grun = sub.add_parser("ghidra-run")
    grun.add_argument("--target", required=True)
    grun.add_argument("--view", default="", help="named annotation view (default: shared)")
    grun.add_argument("script")
    grun.add_argument("script_args", nargs="*")
    grun.add_argument("--timeout", type=int, default=600)

    gscripts = sub.add_parser("ghidra-scripts")
    gscripts.add_argument("--target", required=True)
    gscripts.add_argument("--filter", default="")

    query = sub.add_parser("ghidra-query", help="Warm read-only Ghidra query; numeric addresses are VAs")
    query.add_argument("--target", required=True)
    query.add_argument("address", nargs="?", default="")
    query.add_argument("--action", choices=sorted({"decompile", "function", "functions", "xrefs", "status", "stop", "export", "address_map"} | ADVANCED_ACTIONS), default="decompile")
    query.add_argument("--limit", type=int, default=40)
    query.add_argument("--cursor", default="")
    query.add_argument("--contains", default="")
    query.add_argument("--timeout", type=int, default=30)
    query.add_argument("--max-characters", type=int, default=None, metavar="N",
                       help="decompile: keep at most N characters (1..2097152, default 32000) of the C text; the rest is cut "
                            "and the reply says truncated with total_characters. A presentation clip of one function's text")
    query.add_argument("--max-result-mb", type=int, default=None, metavar="MB",
                       help="decompile: bound the engine's WHOLE reply (C text, fragments, metadata) to MB MiB (1..%d). "
                            "Unlike --max-characters, which only clips the text after decompiling, this stops the engine "
                            "early on a huge function; the reply is then partial (truncated, bytes_emitted, reason, "
                            "fragments of class code/data/unknown), not a failure. Omit it for the engine's adaptive budget" % MAX_RESULT_MB)
    query.add_argument("--max-result-kb", type=int, default=None, metavar="KB",
                       help="decompile: like --max-result-mb in KiB (1..1048576); wins when both are given")
    query.add_argument("--offset", type=int, default=None, metavar="N",
                       help="decompile: return the page of the C text from character N (pages are --max-characters long); "
                            "the reply's next_offset is where the next page starts")
    query.add_argument("--wait", type=int, default=3600, metavar="SECONDS",
                       help="decompile: a function the script cannot decompile runs as an engine job; wait for it up to SECONDS, "
                            "reporting progress on stderr (0 = print the job and return)")
    _options_arguments(query)

    backend = sub.add_parser("backend", help="Discover or privately install analysis/runtime engines; doctor and backups "
                                             "take --options (the tool's options object)")
    backend.add_argument("action", nargs="?", choices=BACKEND_ACTIONS, default=None,
                         help="same as --action; default inspect")
    backend.add_argument("--action", dest="action_flag", choices=BACKEND_ACTIONS, default=None)
    backend.add_argument("--component", choices=("analysis", "runtime"), default="analysis")
    _options_arguments(backend)

    prepare = sub.add_parser("prepare", help="Adopt an analysed project in place, or import/analyse once as a background job")
    prepare.add_argument("--exe", default="")
    prepare.add_argument("--adopt", metavar="PATH", help="Register an analysed project (.gpr, its folder or a parent) without importing or copying it")
    prepare.add_argument("--sha256", default="", help="With --adopt: the build hash, when the executable is not at hand")
    prepare.add_argument("--program", default="", help="With --adopt: the program path when the project holds several")
    prepare.add_argument("--target", default="")
    prepare.add_argument("--timeout", type=int, default=3600)
    prepare.add_argument("--install", action="store_true", help="Also download and install missing engines (about 700 MB); off by default")
    prepare.add_argument("--plan", action="store_true", help="Inspect the proposed setup/analysis without creating a job or importing")

    job = sub.add_parser("job", help="Durable setup/analysis status or cancellation")
    job.add_argument("id", nargs="?", default="")
    job.add_argument("--action", choices=("status", "cancel"), default="status")
    job.add_argument("--limit", type=int, default=20)
    job.add_argument("--owner", default="", help="the owner_token the job's start returned (needed to cancel it)")

    runtime = sub.add_parser("runtime", help="Generic runtime debugging/instrumentation; backend help documents options")
    runtime.add_argument("action")
    _options_arguments(runtime)

    sub.add_parser("ghidra-jobs")
    sub.add_parser("tools")
    sub.add_parser("environment", help="Report or pin where Hydralysis runs: describe, banner, doctor, init")
    sub.add_parser("evidence-bundle", help="Export, verify, compare or import evidence bundles")
    sub.add_parser("mcp")
    sub.add_parser("mode", help="Which implementation runs (rust or python, and why), and where its binaries were found")
    called = sub.add_parser("call", help="Any MCP tool with its MCP arguments; prints one JSON envelope")
    called.add_argument("tool", choices=TOOL_NAMES)
    given = called.add_mutually_exclusive_group()
    given.add_argument("--args", type=_json_options, default={})
    given.add_argument("--args-file", help="UTF-8 JSON object of the tool's arguments")

    words = sys.argv[1:] if argv is None else list(argv)
    if words[:1] == ["environment"]:
        from hydralysis import environment
        return environment.main(words[1:], prog="hydralysis environment")
    if words[:1] == ["evidence-bundle"]:
        from hydralysis import evidence_bundle
        return evidence_bundle.main(words[1:], prog="hydralysis evidence-bundle")
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command == "mcp":
            from hydralysis import mcp_launch
            code = mcp_launch.run_native()
            if code is not None:
                return code
            Server().serve()
            return 0
        if args.command == "mode":
            print(json.dumps(_mode.report(), indent=2))
            return 0
        if args.command == "tools":
            print("\n".join(TOOL_NAMES))
            return 0
        if args.command == "call":
            return _call_json(args)
        output = call(*_pair(args))
        if args.command == "ghidra-query" and getattr(args, "wait", 0):
            output = _await_decompile_job(output, args.wait)
        print(output)
        return 0
    except (ValueError, OSError, KeyError, RuntimeError) as exc:
        print("%s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1


def _await_decompile_job(output: str, wait_s: int) -> str:
    """A decompile that became an engine job (the script could not answer): follow it, progress on stderr, and give its result."""
    import json
    import time
    try:
        reply = json.loads(output)
    except ValueError:
        return output
    if not isinstance(reply, dict) or not str(reply.get("id", "")).startswith("decompile-"):
        return output
    deadline = time.monotonic() + wait_s
    shown = ""
    while reply.get("state") in ("queued", "running"):
        line = "%s %s: %s" % (reply["id"], reply["state"], reply.get("stage", ""))
        if line != shown:
            print(line, file=sys.stderr, flush=True)
            shown = line
        if time.monotonic() >= deadline:
            return json.dumps({**reply, "waiting_stopped": "still running after %d s; `job` with this id reports it" % wait_s},
                              ensure_ascii=False, indent=2)
        time.sleep(5)
        reply = json.loads(call("job", {"id": reply["id"]}))
    if reply.get("state") != "done":
        raise RuntimeError("decompile job %s %s: %s" % (reply["id"], reply.get("state"), reply.get("error", "")))
    return json.dumps(reply["result"], ensure_ascii=False, indent=2)


def _pair(args: argparse.Namespace) -> tuple[str, dict]:
    command = args.command.replace("-", "_")
    if command == "backend":
        if args.action and args.action_flag and args.action != args.action_flag:
            raise ValueError("backend got two actions (%s and --action %s); give one" % (args.action, args.action_flag))
        payload = {"action": args.action or args.action_flag or "inspect", "component": args.component}
        options = _options(args)
        if options:  # absent options leave the call exactly as before; the dispatcher refuses what a bag may not carry
            payload["options"] = options
        return command, payload
    if command == "prepare":
        if args.adopt:
            return command, {"action": "adopt", "path": args.adopt, "exe": args.exe, "sha256": args.sha256,
                             "program": args.program, "target": args.target}
        if not args.exe:
            raise ValueError("prepare needs --exe (a fresh analysis) or --adopt PATH (an analysed project)")
        return command, {"exe": args.exe, "target": args.target, "timeout_s": args.timeout, "install": args.install,
                         "action": "plan" if args.plan else "start"}
    if command == "job":
        return command, {"action": args.action, "id": args.id, "limit": args.limit, "owner": args.owner}
    if command == "runtime":
        return command, {"action": args.action, "options": _options(args)}
    if command == "evidence_add":
        return command, {
            "target": args.target, "build": args.build, "kind": args.kind, "name": args.name,
            "note": args.note, "source": args.source, "address": args.address,
            "prologue": args.prologue, "db": args.db, "subsystem": args.subsystem, "supersedes": args.supersedes,
        }
    if command == "evidence_list":
        return command, {"target": args.target, "limit": args.limit, "db": args.db, "subsystem": args.subsystem,
                         "address": args.address, "build": args.build, "include_superseded": args.include_superseded,
                         "export": args.export}
    if command == "ghidra_run":
        return "ghidra_run", {
            "target": args.target, "script": args.script, "args": args.script_args,
            "timeout_s": args.timeout, "view": args.view,
        }
    if command == "ghidra_scripts":
        return command, {"target": args.target, "filter": args.filter}
    if command == "ghidra_query":
        return command, {"target": args.target, "action": args.action, "address": args.address,
                         "limit": args.limit, "cursor": args.cursor, "contains": args.contains,
                         "timeout_s": args.timeout,
                         "options": with_decompile_limits(_options(args), max_characters=args.max_characters,
                                                          max_result_mb=args.max_result_mb,
                                                          max_result_kb=args.max_result_kb, offset=args.offset)}
    if command == "ghidra_jobs":
        return command, {}
    if command in ("fingerprint", "sections", "imports", "exports"):
        payload = {"exe": args.exe}
        if getattr(args, "limit", None) is not None:
            payload["limit"] = args.limit
        if getattr(args, "cursor", 0):
            payload["cursor"] = args.cursor
        if getattr(args, "pattern", ""):
            payload["pattern"] = args.pattern
        if command == "fingerprint":
            payload["detail"] = args.detail
        return command, payload
    if command in ("strings", "sigscan"):
        payload = {"exe": args.exe, "pattern": args.pattern, "limit": args.limit}
        if args.cursor:
            payload["cursor"] = args.cursor
        if command == "strings" and args.min_length != 4:
            payload["min_length"] = args.min_length
        return command, payload
    if command == "prologue":
        if args.checks_file:
            if args.address or args.expect:
                raise ValueError("use --checks-file or a single address/--expect pair")
            return command, {"exe": args.exe, **_checks_file(args.checks_file, args.offset_kind)}
        if not args.address or not args.expect:
            raise ValueError("prologue needs an address/--expect pair or --checks-file")
        return command, {"exe": args.exe, "address": args.address, "expect": args.expect}
    payload = {"exe": args.exe, "address": args.address}
    if hasattr(args, "count"):
        payload["count"] = args.count
    if hasattr(args, "limit"):
        payload["limit"] = args.limit
    if getattr(args, "cursor", 0):
        payload["cursor"] = args.cursor
    if hasattr(args, "size"):
        payload["size"] = args.size
    return command, payload


def _call_json(args: argparse.Namespace) -> int:
    """The stable machine contract: exit 0 with {"ok": true, "result"}, exit 1 with {"ok": false, "error"}."""
    import json
    from hydralysis.client import parse

    try:
        payload = args.args
        if args.args_file:
            args.options_file = args.args_file
            payload = _options(args)
        result = parse(call(args.tool, payload))
    except (ValueError, OSError, KeyError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}))
        return 1
    print(json.dumps({"ok": True, "result": result}))
    return 0


def _json_options(value: str) -> dict:
    import json

    try:
        result = json.loads(value)
        if not isinstance(result, dict):
            raise ValueError("options must be a JSON object")
        return result
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _options_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--options", type=_json_options, default={})
    group.add_argument("--options-file", help="UTF-8 JSON object; avoids shell quoting and command length limits")


def _options(args: argparse.Namespace) -> dict:
    if not args.options_file:
        return args.options
    from pathlib import Path
    path = Path(args.options_file)
    if path.stat().st_size > 256 * 1024:
        raise ValueError("options file must be at most 256 KiB")
    try:
        return _json_options(path.read_text(encoding="utf-8-sig"))
    except argparse.ArgumentTypeError as exc:
        raise ValueError(str(exc)) from exc


def _checks_file(filename: str, offset_kind: str | None) -> dict:
    import json
    from pathlib import Path
    path = Path(filename)
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("checks file must be at most 1 MiB")
    rows = json.loads(path.read_text(encoding="utf-8-sig"))
    envelope = {}
    if isinstance(rows, dict):
        envelope, rows = rows, rows.get("checks", rows.get("hooks"))
    if not isinstance(rows, list):
        raise ValueError("checks file must contain a JSON array or an object with checks[]/hooks[]")
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("each check must be an object")
        if "offset" not in row:
            normalized.append({key: row[key] for key in ("address", "expect", "name") if key in row})
            continue
        offset = row["offset"]
        if isinstance(offset, int) and not isinstance(offset, bool):
            offset = hex(offset)
        if not isinstance(offset, str):
            raise ValueError("offset must be a number or address string")
        if not offset.startswith(("rva:", "va:")):
            kind = offset_kind
            if not kind and "image_base" in envelope:
                # An offset below the declared image base cannot be a VA of that image.
                kind = "rva" if int(offset, 0) < int(str(envelope["image_base"]), 0) else "va"
            if not kind:
                raise ValueError("legacy offsets need --offset-kind rva or va (or an envelope image_base)")
            offset = kind + ":" + offset
        names = row.get("names", row.get("name", ""))
        if isinstance(names, list) and all(isinstance(name, str) for name in names):
            names = ", ".join(names)
        expect = row.get("prologues") or row.get("prologue") or row.get("expect")
        normalized.append({"address": offset, "expect": expect, "name": names})
    payload = {"checks": normalized}
    if "build_sha256" in envelope:
        payload["sha256"] = envelope["build_sha256"]
    elif "sha256" in envelope:
        payload["sha256"] = envelope["sha256"]
    if "image_base" in envelope:
        payload["image_base"] = envelope["image_base"]
    return payload
