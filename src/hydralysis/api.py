"""One dispatch table for the CLI and the MCP server."""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
from pathlib import Path

from hydralysis import _mode
from hydralysis import __version__
from hydralysis.config import evidence_path, load

# The PE reader (capstone + pefile), the evidence store and the engine client are imported by the branch that uses
# them, not here: `hydralysis mcp`, `hydralysis call` and the CLI all import this module, and an agent that only
# queries the engine, or only reads a PE, should not pay for the other stacks. Measured on the shipped MCP server:
# 22.6 MB private -> 15.4 MB with capstone/pefile deferred, -> ~10.5 MB with the query stack deferred too.

_LAZY_IMPORTS = {
    "Image": ("hydralysis.pe", "Image"),
    "parse_rva": ("hydralysis.pe", "parse_rva"),
    "compare": ("hydralysis.prologue", "compare"),
    "QueryRunner": ("hydralysis.query", "QueryRunner"),
    "add_claim": ("hydralysis.evidence", "add_claim"),
    "list_claims": ("hydralysis.evidence", "list_claims"),
}


def __getattr__(name):
    """Import a stack the first time a tool of that family runs, then keep it as a module global (PEP 562)."""
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    value = getattr(importlib.import_module(target[0]), target[1])
    globals()[name] = value
    return value


def _lazy_analysis():
    return importlib.import_module("hydralysis.analysis")


def _lazy(name):
    """The lazily imported NAME, with a module global set first (a test's `patch.object(api, name)`) taking precedence."""
    value = globals().get(name)
    return __getattr__(name) if value is None else value

# Chosen from what agents actually called, mapped onto generic operations.
# REA's function dossier -> inspect. Ghidra decompile/xrefs/bytes -> the
# matching tools plus ghidra_run. Hook work -> sigscan and prologue.
# Android, browser, firmware and the rest of REA are not registered.
TOOL_NAMES = (
    "fingerprint",
    "imports",
    "disasm",
    "inspect",
    "xrefs",
    "callers",
    "callees",
    "function",
    "bytes",
    "strings",
    "sigscan",
    "prologue",
    "evidence_add",
    "evidence_list",
    "ghidra_run",
    "ghidra_query",
    "backend",
    "prepare",
    "job",
    "runtime",
    "trace",
)

# Backward-compatible terminal commands; these are not extra MCP tools.
CLI_ONLY = ("sections", "exports", "ghidra_scripts", "ghidra_jobs")

# Names that must never appear. They are the REA surface this server exists to avoid.
REJECTED = (
    "adb",
    "android",
    "apk",
    "browser",
    "electron",
    "firmware",
    "frida",
    "hopper",
    "jeb",
    "objc",
    "swift",
)


# The advertised tool table is cached by running MCP sessions (listChanged is False), so it may
# change only through a catalog epoch: bump CATALOG_EPOCH together with an entry in
# tests/test_contracts.py CATALOG_HISTORY, and tell users a harness restart is needed once.
# Epoch 2 brought back the refusal clause of the pe_address description ("ambiguous unprefixed addresses are
# refused", epoch 0), which epoch 1 had weakened to "(bare values may be refused)". It is NOT the epoch-0 text:
# epoch 0 said "Use rva:0x... or va:0x...; ..." and the "0x..." examples stay dropped, because the eight tools that
# carry the description would then cost 104 bytes more (8276 against 8172 advertised bytes, json.dumps with default
# separators), over the 8192 budget of tests/test_contracts.py test_catalog_stays_small_in_bytes_as_well_as_count.
# Where the catalog is reported: backend status, backend help and backend inspect (api.py), and the
# MCP initialize result under _meta (mcp.py). ghidra_query status is built in query.py and does not carry it.
# Everything added after epoch 1 rides the free-form `options` objects (see OPTION_BAGS).
# Epoch 3 adds the `trace` tool (Hydralysis 0.8.0: the 21st tool) and the `from_trace` source of evidence_add.
# Epoch 6 rewrites every description to say when to use the tool, what it costs, its limits and what to call next, and adds
# the additive arguments cursor (PE listings), min_length (strings) and limit/cursor/pattern plus detail=functions (fingerprint).
# Epoch 7 adds `limit` to `trace` (it was silently ignored) and says that start and stop answer compactly.
CATALOG_EPOCH = 7

# What a refusal should say next: (tool or "*", text the error contains, the next call). tools/gen_mcp_catalog.py writes this
# table into catalog.json, the one source of the Rust twins (hy-engine api::refusal_next, the host's catalog.rs). {exe}, {address},
# {target}, {session}, {id}, {action} and {pattern} take the call's own arguments, `<name>` when it did not have one.
ERROR_HINTS = (
    ("*", "exe is required", "fingerprint exe=<absolute path of a PE>"),
    ("*", "exe not found", "check the path, then fingerprint exe=<absolute path of a PE>"),
    ("*", "is not a PE file", "Hydralysis reads PE (.exe, .dll, .sys) files only: fingerprint exe=<absolute path of a PE>"),
    ("*", "not a valid regular expression", "Python regex syntax; escape literal ( [ . with a backslash, for example pattern=\"Create(File|Thread)\""),
    ("*", "cursor must be", "repeat the call with cursor=<next_cursor of the reply before>, or without cursor for the first page"),
    ("*", "min_length must be", "strings exe={exe} pattern={pattern} min_length=4"),
    ("*", "address is required", "address=rva:0x1000 or va:0x140001000; strings, imports, sigscan and fingerprint detail=functions print RVAs"),
    ("*", "invalid literal for int() with base 0", "address is rva:0x..., va:0x... or name:<export>; list names: fingerprint exe={exe} detail=exports, or ghidra_query action=functions contains=<text>"),
    ("*", "no address map entry for", "list names: fingerprint exe={exe} detail=exports, or ghidra_query target={target} action=functions contains=<text>; import cited names: ghidra_query target={target} action=address_map options={\"path\":\"<map.json>\"}"),
    ("*", "address prefix must be", "address=rva:0x1000 or va:0x140001000"),
    ("*", "VA is below this image's base", "the image base is in the reply header of fingerprint exe={exe}; use rva: for an offset"),
    ("*", "is not in a section of", "the address is outside the file: fingerprint exe={exe} detail=sections shows the ranges"),
    ("*", "crosses the file-backed section boundary", "ask for fewer bytes; fingerprint exe={exe} detail=sections shows where the section ends"),
    ("*", "no exception directory", "x86 and some x64 images have no pdata: ghidra_query action=function gives analysed bounds; disasm exe={exe} address={address} reads the code"),
    ("job", "limit must be 1..", "use limit=100 at most; a job listing has no cursor"),
    ("*", "limit must be 1..200", "use limit=200 at most and continue with cursor=<next_cursor> from the reply"),
    ("*", "count must be 1..200", "use count=200 at most; the last line of a disasm reply says where to continue"),
    ("*", "size must be 1..65536", "use size=65536 at most and read the rest from the next address"),
    ("*", "unknown tool", "the tools are in tools/list; decompilation and analysed queries are ghidra_query, for example ghidra_query target=<name> action=decompile address=<VA>"),
    ("fingerprint", "fingerprint detail must be", "fingerprint exe={exe} detail=sections"),
    ("sigscan", "prologue requires whole hexadecimal", "sigscan exe={exe} pattern=\"48 8B ?? 24 10\" (hex bytes, ?? is a wildcard)"),
    ("sigscan", "expect prologue", "sigscan exe={exe} pattern=\"48 8B ?? 24 10\" (at least one concrete byte)"),
    ("prologue", "expect is required", "read the bytes first: function exe={exe} address={address}, then prologue exe={exe} address={address} expect=\"<hex bytes>\""),
    ("prologue", "prologue requires whole hexadecimal", "expect=\"48 89 5C 24 ??\" (hex bytes, ?? is a wildcard)"),
    ("prologue", "expect prologue", "expect=\"48 89 5C 24 ??\" (at least one concrete byte)"),
    ("prologue", "SHA-256 mismatch", "this file is another build: fingerprint exe={exe}, then find the site again with sigscan"),
    ("prologue", "image base mismatch", "fingerprint exe={exe} shows this build's image base"),
    ("prologue", "sha256 must be", "fingerprint exe={exe} prints the full 64-digit hash"),
    ("prologue", "PROLOGUE TABLE MISMATCH", "do not hook the failed rows: find them in this build with sigscan exe={exe} pattern=<stable bytes, ?? for the rest>"),
    ("prologue", "PROLOGUE MISMATCH", "do not hook: find the site in this build with sigscan exe={exe} pattern=<stable bytes, ?? for the rest>, then prologue again"),
    ("evidence_add", "is required; a claim without evidence", "evidence_add needs target, build (fingerprint sha256), kind, name, note and source, the line that proves it, for example source=\"disasm rva:0x1000: mov eax, [rcx+4]\""),
    ("evidence_add", "no claim", "list the ids: evidence_list target={target} include_superseded=true"),
    ("evidence_list", "export must be", "evidence_list target={target} export=D:/notes/claims.md"),
    ("prepare", "requires exe", "prepare action=plan exe=<absolute path> target=<name> previews it without starting work"),
    ("prepare", "prepare action must be", "prepare action=plan exe=<absolute path> target=<name>"),
    ("job", "no preparation job", "list the jobs: job with no arguments"),
    ("job", "no script job", "list the jobs: job with no arguments"),
    ("job", "invalid preparation job id", "ids look like prepare-0123456789ab; list them: job with no arguments"),
    ("job", "job id is required", "list the jobs: job with no arguments"),
    ("ghidra_query", "not a symbol name", "name:<function name> resolves analysed names: ghidra_query target={target} address=name:{address}; or search: ghidra_query target={target} action=functions contains={address}"),
    ("ghidra_query", "address is required", "find one: ghidra_query target={target} action=functions contains=<text>"),
    ("ghidra_query", "unknown saved-analysis query action", "the actions are in the tool schema; options of one: backend action=help options={\"topic\":\"actions\"}"),
    ("ghidra_query", "unknown type_edit kind", "options.kind is required: backend action=help options={\"topic\":\"type_edit\"}"),
    ("ghidra_query", "source is required", "every edit cites its evidence: options.source=\"<the line that proves it>\""),
    ("ghidra_query", "offset is required", "ghidra_query target={target} action={action} options={\"offset\":\"0x10\"} (a field or slot byte offset)"),
    ("ghidra_query", "against is required", "ghidra_query target={target} action=diff options={\"against\":\"<target of the other build>\"}"),
    ("ghidra_query", "type requires options.path", "list the paths: ghidra_query target={target} action=types contains=<text>"),
    ("ghidra_query", "no analysed function contains", "find the function: ghidra_query target={target} action=functions contains=<text>; or read the bytes with disasm"),
    ("ghidra_run", "scripts directory", "put the script there, or set scripts for the target in the config; ghidra_query covers most questions without a script (backend action=help)"),
    ("trace", "requires session", "list the sessions: trace action=status"),
    ("trace", "trace_start needs 1..48 probes", "name what to record: options.profile=<path> and options.images={module: path}, or options.capture_options={\"builtin\":[\"driver-boundary\"]}"),
    ("trace", "trace action must be", "options per action: backend action=help options={\"topic\":\"trace\"}"),
    ("runtime", "session must be the runtime session id", "start one: runtime action=spawn options={\"exe\":\"<path>\",\"sha256\":\"<from fingerprint>\"}"),
    ("runtime", "requires options.sha256", "fingerprint exe=<the exe> prints the full hash"),
    ("runtime", "runtime action must be", "options per action: backend action=help component=runtime"),
    ("backend", "backend action must be", "backend action=help"),
)
_HINT_FIELDS = ("exe", "address", "target", "session", "id", "action", "pattern")


def refusal_next(tool: str, message: str, args: dict | None = None) -> str:
    """The next call for the refusal MESSAGE of TOOL, or "". A reply that is a JSON object carries its own `next` or `suggest`."""
    if not isinstance(message, str) or message.startswith("{"):
        return ""
    for scope, needle, hint in ERROR_HINTS:
        if scope in ("*", tool) and needle in message:
            for field in _HINT_FIELDS:
                value = (args or {}).get(field) if isinstance(args, dict) else None
                text = str(value) if isinstance(value, str) and value else "<%s>" % field
                hint = hint.replace("{%s}" % field, text)
            return hint
    return ""


def refusal_text(tool: str, args, error: Exception) -> str:
    """The text an MCP client gets for a refused call: the error, then `next: ` and the call to make when one is known."""
    detail = "%s: %s" % (type(error).__name__, error)
    hint = refusal_next(tool, str(error), args if isinstance(args, dict) else None)
    return "%s\nnext: %s" % (detail, hint) if hint else detail

# Which `options` bag carries which feature (PROTOCOL-3.md 7.7). The bags are free-form objects
# in the schema, so a later package changes a handler, never the schema.
OPTION_BAGS = {
    "ghidra_query": "type_edit options.kind (commit, commit_revert, rebase, publish, merge, export_bundle, "
                    "import_bundle, plus today's kinds), options.view, options.expect_revision, options.as (the agent "
                    "identity of the call, D59); status options.show (changes, views, lineage, queue, health)",
    "backend": "action=backups options.op (list, verify, remove: remove is a dry run unless confirm:true) and "
               "selectors; action=doctor options (sections, verbose)",
    "ghidra_run": "options.isolation (private, shared, exclusive), options.readonly, options.as (the agent identity "
                  "of the call, D59)",
    "job": "status/cancel filters (kind, cid) for commit and backup jobs",
    "runtime": "per-action options (exists)",
    "trace": "per-action options: start (profile, images, scope, launch, program), query (kinds, filter, group_by, "
             "cursor, up_to, interpretation, profile_query), diff (against, group_by, align), explain (event_id, depth, "
             "direction), mark (label, phase), export (name, overwrite), check (assertions), import (input), resymbolize "
             "(program), reprocess (codecs, context|contexts, kinds, note), relations (op), evict (to_quota), bundle (path); "
             "start also takes meta fields (target, scenario, capture_options, shared_scope); writes use the cap that start returned; offline=true runs import/verify/rebuild/export on files; "
             "every action takes limit",
}

# The handler registry (PROTOCOL-3.md 8.2, D34). A capability name maps to the module that implements it. The module is
# imported lazily, at call time, so a test can patch this table and a later package registers its handler by creating
# its module, never by editing this file. A module that does not exist yet, or that has no `handle`, answers
# `not_available` (a result, not an error). `handle(capability, request)` returns the reply text; `request` carries
# `tool`, `action`, `options`, `args` and `settings`.
HANDLER_MODULES = {
    "backups": "hydralysis.backups",
    "doctor": "hydralysis.doctor",
    "jobOptions": "hydralysis.commits",
    "scriptIsolation": "hydralysis.userscripts",
    "views": "hydralysis.views",
    "publish": "hydralysis.publish",
    "environment": "hydralysis.environment",
    "evidenceBundle": "hydralysis.evidence_bundle",
}


def handler(capability: str):
    """The module registered for CAPABILITY, or None while it does not exist (or has no `handle`)."""
    name = HANDLER_MODULES.get(capability)
    if not name:
        return None
    try:
        module = importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name and (name == exc.name or name.startswith(exc.name + ".")):
            return None
        raise
    return module if callable(getattr(module, "handle", None)) else None


def dispatch(capability: str, message: str, request: dict, **detail) -> str:
    """Hand REQUEST to the registered handler; `not_available` with MESSAGE when there is none."""
    module = handler(capability)
    if module is None:
        return not_available(capability, message, **detail)
    return module.handle(capability, request)


def catalog_hash(table: list[dict] | None = None) -> str:
    """SHA-256 over the canonical JSON of the advertised tools (names, descriptions, schemas)."""
    canonical = json.dumps(tool_table() if table is None else table, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def catalog() -> dict:
    return {"epoch": CATALOG_EPOCH, "hash": catalog_hash()}


def not_available(capability: str, message: str, **detail) -> str:
    """The reply of a carrier whose engine or Hydralysis capability is not there yet (a result, not an error)."""
    return json.dumps({"not_available": capability, "message": message, **detail, "catalog": catalog()}, indent=2)


def tool_table() -> list[dict]:
    def tool(name: str, description: str, properties: dict, required: list[str] | None = None) -> dict:
        schema: dict = {"type": "object", "properties": properties}
        if required:
            schema["required"] = required
        return {"name": name, "description": description, "inputSchema": schema}

    string = {"type": "string"}
    integer = {"type": "integer"}
    pe_address = {"type": "string", "description": "Use rva:/va: or name:<export>; ambiguous unprefixed addresses are refused."}
    options = {"type": "object"}
    return [
        tool("fingerprint", "Use first on any PE: build identity (the sha256 to quote with addresses), architecture, packing triage. detail=sections|exports|functions lists that table instead (functions: x64 pdata bounds, no leaf functions); pattern filters exports; limit, cursor. No engine. Next: imports, strings.", {
            "exe": string, "detail": {"type": "string", "enum": ["header", "sections", "exports", "functions"]},
            "limit": integer, "cursor": string, "pattern": string}, ["exe"]),
        tool("imports", "Use to see which DLL functions a PE calls: one line per import with its IAT slot RVA. pattern is a case-insensitive regex over \"dll name\"; limit (80), cursor. No engine. Next: xrefs on a slot lists its call sites; callers cannot.", {
            "exe": string, "limit": integer, "pattern": string, "cursor": string}, ["exe"]),
        tool("disasm", "Use to read instructions at a known address. Linear decode: a wrong start gives garbage. count defaults to 40 (about 1.2 KB); the last line says where to continue. Jump targets are RVAs. No engine. For C use ghidra_query.", {
            "exe": string, "address": pe_address, "count": integer,
        }, ["exe", "address"]),
        tool("inspect", "Use for a first look at one function without an engine: x64 pdata bounds, prologue, 16 instructions, up to 12 call and 12 data references (about 1 KB). Byte candidates, not a call graph. Continue with callers, xrefs or disasm; analysed bounds and C come from ghidra_query.", {
            "exe": string, "address": pe_address,
        }, ["exe", "address"]),
        tool("xrefs", "Use to find code that references an address (string, global, IAT slot) without an engine. Byte scan of executable sections: x64 rip-relative operands (lea, mov, cmp, call [slot], SSE loads), x86 absolute addresses. Candidates; misses computed and data references: ghidra_query action=xrefs is the analysed list. limit (40), cursor.", {
            "exe": string, "address": pe_address, "limit": integer, "cursor": string,
        }, ["exe", "address"]),
        tool("callers", "Use to find direct calls and jumps to a function without an engine: E8/E9 bytes that land on the address. Candidates, boundaries unverified. Misses calls through pointers and import slots (use xrefs); analysed: ghidra_query action=dossier. limit (50), cursor.", {
            "exe": string, "address": pe_address, "limit": integer, "cursor": string,
        }, ["exe", "address"]),
        tool("callees", "Use to list the direct calls a function makes without an engine: decodes its pdata range, or from the address to int3 padding when it has none. Misses indirect calls; analysed: ghidra_query action=dossier. limit (30), cursor.", {
            "exe": string, "address": pe_address, "limit": integer, "cursor": string,
        }, ["exe", "address"]),
        tool("function", "Use to get the bounds and first 32 bytes of the x64 pdata function containing an address, for example for a prologue check. Leaf functions and x86 images have no pdata: use disasm or ghidra_query action=function.", {
            "exe": string, "address": pe_address,
        }, ["exe", "address"]),
        tool("bytes", "Use to read raw file bytes at an address (size 32 by default, at most 65536; 3 characters per byte). Not relocated or live memory: that is runtime action=read.", {"exe": string, "address": pe_address, "size": integer}, ["exe", "address"]),
        tool("strings", "Use to find text in a PE and its RVA; xrefs on that RVA then finds the code that uses it. pattern is a case-sensitive Python regex over whole ASCII and UTF-16LE runs of min_length (4)+ characters. Data sections come first; matches in code are mostly noise. limit (30), cursor. No engine.", {
            "exe": string, "pattern": string, "limit": integer, "cursor": string, "min_length": integer,
        }, ["exe", "pattern"]),
        tool("sigscan", "Use to locate a byte pattern in executable sections, typically a hook site in a new build: 48 8B ?? 24 10, where ?? is a wildcard. limit (20), cursor. No engine. Next: inspect a hit, then prologue.", {
            "exe": string, "pattern": string, "limit": integer, "cursor": string,
        }, ["exe", "pattern"]),
        tool("prologue", "Use to verify a PE build's file bytes before hooking: one address and expect, or checks[{address,expect (or a list),name?}]. Bytes come from function or bytes. Any mismatch is an error: do not hook. sha256 and image_base pin the build; session adds live bytes and who patched them.", {
            "exe": string, "address": pe_address, "expect": string,
            "checks": {"type": "array", "items": {"type": "object"}},
            "sha256": string, "image_base": string, "session": string,
        }, ["exe"]),
        tool("evidence_add", "Use to record one proved claim so it survives sessions and builds. target is your name for the binary, build its fingerprint sha256, kind for example function or hook, source the line that proves it (empty is refused). prologue stores bytes to re-check; subsystem groups; supersedes=<id> replaces an older claim, keeping it; from_trace cites a trace.", {
            "target": string, "build": string, "kind": string, "name": string,
            "note": string, "source": string, "address": string, "prologue": string, "db": string,
            "subsystem": string, "supersedes": integer, "from_trace": options,
        }, ["target", "build", "kind", "name", "note", "source"]),
        tool("evidence_list", "Use to read recorded claims before deriving them again: newest first, by target, subsystem, address or build; superseded ones on request. export=<absolute path.md> writes a subsystem (and .jsonl). limit (50).", {
            "target": string, "limit": integer, "db": string, "subsystem": string, "address": string, "build": string,
            "include_superseded": {"type": "boolean"}, "export": string}),
        tool("ghidra_run", "Use only when no ghidra_query action can answer: runs a trusted script from the target's scripts directory on saved analysis. Changes are rolled back, but other clients can see them while it runs. Up to timeout_s (600).", {
            "target": string, "script": string, "view": string,
            "args": {"type": "array", "items": string},
            "timeout_s": integer, "options": options,
        }, ["target", "script"]),
        tool("ghidra_query", "Use for decompiled C, analysed functions, references and types of a target registered with prepare. action defaults to decompile; address is a VA, rva:, va: or name:<function>. Milliseconds to seconds on the warm engine. functions (contains; 40 rows is about 7 KB) and other pages use next_cursor; dossier is a function with callers and callees; type_edit needs options.source and expect_revision (from status). decompile: options.max_characters clips the C text, max_result_mb bounds the whole reply; truncated/fragments mark a partial result; a reply with a job id is polled with job. export starts a bulk job; address_map imports cited name/hash maps. Options: backend action=help options.topic=<action>.", {
            "target": string,
            "action": {"type": "string", "enum": ["decompile", "function", "functions", "xrefs", "types", "type", "data", "scan", "variables", "dossier", "blocks", "pcode", "trace", "type_edit", "diff", "vcalls", "vtables", "writes", "orphans", "export", "address_map", "status", "stop"]},
            "address": string, "limit": integer, "cursor": string, "contains": string, "timeout_s": integer,
            "max_result_mb": integer, "options": options,
        }, ["target"]),
        tool("backend", "Use for setup, when a tool reports a missing engine, or to look up options. inspect: what is installed; install: a durable job (private engines, never other MCPs); status, stop: the shared engine; doctor and backups take options. help lists all options (about 10 KB); options.topic returns one section.", {
            "action": {"type": "string", "enum": ["inspect", "install", "status", "stop", "help", "doctor", "backups"]},
            "component": {"type": "string", "enum": ["analysis", "runtime"]}, "options": options,
        }),
        tool("prepare", "Use once per build before ghidra_query. action=plan is a read-only preview; adopt registers an analysed project in place (path=.gpr or folder; hash-checked, no copy); start, the default, imports and analyses as a durable job: seconds for a small PE, possibly hours for a large one. Poll the reply's next.", {
            "exe": string, "target": string, "timeout_s": integer, "install": {"type": "boolean"},
            "action": {"type": "string", "enum": ["plan", "start", "adopt"]},
            "path": string, "sha256": string, "program": string,
        }),
        tool("job", "Use to poll what prepare, export, decompile or install started: status with id gives state, stage and a bounded log, plus next once a build is ready. No id lists every client's jobs. cancel needs owner, its start's owner_token.", {
            "action": {"type": "string", "enum": ["status", "cancel"]}, "id": string, "limit": integer, "owner": string,
            "options": options,
        }),
        tool("runtime", "Use to observe your own process live: spawn/attach, modules, memory reads, verified probes and breakpoints, registers, continue, detach. Probes need the module sha256 and matching live bytes; no CPU stepping. Options: backend action=help component=runtime.", {
            "action": string, "options": options,
        }, ["action"]),
        tool("trace", "Use to ask what a recorded or running program did: bounded answers citing event ids, revision and coverage gaps, never a raw trace. Actions start/stop (capture via runtime), status, query, diff, explain, mark, export, check, import, resymbolize, reprocess, relations, evict, bundle. No event proves nothing without coverage. start and stop answer compactly; options.detail=true answers in full. Options: backend action=help options.topic=trace.", {
            "action": {"type": "string", "enum": ["start", "stop", "status", "query", "diff", "explain", "mark", "export", "check", "import", "resymbolize", "reprocess", "relations", "evict", "bundle"]},
            "session": string, "limit": integer, "options": options,
        }, ["action"]),
    ]


def _check_call(name: str, args: dict | None) -> dict:
    """The arguments of a call as a dict, after the checks that come before any tool runs."""
    if args is not None and not isinstance(args, dict):
        raise ValueError("tool arguments must be an object")
    args = args or {}
    if name not in TOOL_NAMES + CLI_ONLY:
        raise ValueError("unknown tool %s" % name)
    for key, maximum in (("limit", 200), ("count", 200), ("size", 65536)):
        if key in args and (isinstance(args[key], bool) or not 1 <= int(args[key]) <= maximum):
            raise ValueError("%s must be 1..%d" % (key, maximum))
    return args


def _hex(data) -> str:
    return " ".join("%02X" % byte for byte in data)


def _cursor(args: dict) -> int:
    """The `cursor` of a PE listing: how many rows to skip, the next_cursor of the page before."""
    value = args.get("cursor")
    if value in (None, ""):
        return 0
    text = str(value)
    if isinstance(value, bool) or not text.isascii() or not text.isdigit():
        raise ValueError("cursor must be the next_cursor of the page before, a non-negative integer")
    return int(text)


def _regex(args: dict) -> str:
    """The `pattern` argument, refused here when it does not compile so every implementation refuses it alike."""
    import re
    pattern = str(args.get("pattern") or "")
    try:
        re.compile(pattern)
    except re.error as error:
        raise ValueError("pattern is not a valid regular expression: %s" % error) from None
    return pattern


def _sha256_arg(value) -> str:
    """The `sha256` argument of prologue: a full hexadecimal build hash, lowercased."""
    import re
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("sha256 must be a full hexadecimal build hash")
    return value.lower()


def _image_base_arg(value) -> int:
    return int(str(value), 0)


def _md_path(text: str) -> bool:
    """Whether TEXT is an absolute path ending in .md."""
    out = Path(text)
    return out.is_absolute() and out.suffix == ".md"


def call(name: str, args: dict | None) -> str:
    args = _check_call(name, args)
    if name == "fingerprint":
        image = _image(args)
        detail = args.get("detail", "header")
        if detail == "sections":
            return image.sections_text()
        if detail == "exports":
            return image.exports_text(int(args.get("limit") or 200), _cursor(args), _regex(args))
        if detail == "functions":
            return image.functions_text(int(args.get("limit") or 80), _cursor(args))
        if detail != "header":
            raise ValueError("fingerprint detail must be header, sections, exports or functions")
        return image.header() + "\n" + json.dumps(image.fingerprint(), indent=2)
    if name in ("backend", "prepare", "job", "runtime"):
        return _workflow(name, args)
    if name == "trace":
        from hydralysis import trace
        return trace.call(args, _settings())
    if name == "sections":
        return _image(args).sections_text()
    if name == "imports":
        return _image(args).imports_text(int(args.get("limit") or 80), _regex(args), _cursor(args))
    if name == "exports":
        return _image(args).exports_text(int(args.get("limit") or 80), _cursor(args), _regex(args))
    if name == "disasm":
        image = _image(args)
        return image.disasm(_addr(image, args), int(args.get("count") or 40))
    if name == "inspect":
        image = _image(args)
        return image.inspect(_addr(image, args))
    if name == "xrefs":
        image = _image(args)
        return image.xrefs(_addr(image, args), int(args.get("limit") or 40), _cursor(args))
    if name == "callers":
        image = _image(args)
        return image.callers(_addr(image, args), int(args.get("limit") or 50), _cursor(args))
    if name == "callees":
        image = _image(args)
        return image.callees(_addr(image, args), int(args.get("limit") or 30), _cursor(args))
    if name == "function":
        image = _image(args)
        return image.function_of(_addr(image, args))
    if name == "bytes":
        image = _image(args)
        data = image.read_rva(_addr(image, args), int(args.get("size") or 32))
        return image.header() + "\n" + _hex(data)
    if name == "strings":
        minimum = args.get("min_length", 4)
        if isinstance(minimum, bool) or not isinstance(minimum, int) or not 1 <= minimum <= 4096:
            raise ValueError("min_length must be 1..4096")
        return _image(args).find_strings(_regex(args), int(args.get("limit") or 30), _cursor(args), minimum)
    if name == "sigscan":
        return _image(args).sigscan(str(args.get("pattern") or ""), int(args.get("limit") or 20), _cursor(args))
    if name == "prologue":
        from hydralysis.prologue import compare_table, parse_expect
        image = _image(args)
        if "sha256" in args:
            if _sha256_arg(args["sha256"]) != image.fingerprint()["sha256"]:
                raise ValueError("prologue table build SHA-256 mismatch; no rows verified")
        if "image_base" in args and _image_base_arg(args["image_base"]) != image.base:
            raise ValueError("prologue table image base mismatch; no rows verified")
        if "checks" in args:
            if "address" in args or "expect" in args:
                raise ValueError("use checks or a single address/expect pair")
            result = compare_table(image, args["checks"], lambda text: _addr(image, {"address": text}))
            if args.get("session"):
                _live(result, args, image)
            if not result["matched"]:
                raise ValueError("PROLOGUE TABLE MISMATCH\n" + json.dumps(result, indent=2))
            return json.dumps(result, indent=2)
        if not args.get("expect"):
            raise ValueError("expect is required for a single prologue")
        expected = parse_expect(str(args["expect"]))
        if len(expected) > 4096:
            raise ValueError("expect must be at most 4096 bytes")
        data = image.read_rva(_addr(image, args), len(expected))
        result = image.header() + "\n" + _lazy("compare")(data, str(args["expect"]))
        if "PROLOGUE MISMATCH" in result:
            raise ValueError(result)
        return result
    if name == "evidence_add":
        return _lazy("add_claim")(
            evidence_path(str(args.get("db") or "")),
            game=str(args.get("target") or args.get("game") or ""),
            build=str(args.get("build") or ""),
            kind=str(args.get("kind") or ""),
            name=str(args.get("name") or ""),
            note=str(args.get("note") or ""),
            source=str(args.get("source") or ""),
            address=str(args.get("address") or ""),
            prologue=str(args.get("prologue") or ""),
            subsystem=str(args.get("subsystem") or ""),
            supersedes=int(args["supersedes"]) if args.get("supersedes") is not None else None,
            from_trace=args.get("from_trace") or None,
        )
    if name == "evidence_list":
        path = evidence_path(str(args.get("db") or ""))
        target = str(args.get("target") or args.get("game") or "")
        if args.get("export"):
            from hydralysis.evidence import export
            out = Path(str(args["export"]))
            if not _md_path(str(args["export"])):
                raise ValueError("export must be an absolute path ending in .md")
            return json.dumps(export(path, out, target, str(args.get("subsystem") or "")), indent=2)
        return _lazy("list_claims")(path, target, int(args.get("limit") or 50), subsystem=str(args.get("subsystem") or ""),
                           address=str(args.get("address") or ""), build=str(args.get("build") or ""),
                           include_superseded=bool(args.get("include_superseded")))
    target = str(args.get("target") or args.get("game") or "")
    if name == "ghidra_query":
        settings = _settings()
        if args.get("action") == "export":
            from hydralysis.exporting import start
            return json.dumps(start(settings, target, args.get("options")), indent=2)
        runner = _lazy("QueryRunner")(settings)
        if args.get("action") == "address_map":
            from hydralysis.address_maps import import_map
            options = args.get("options")
            if not isinstance(options, dict) or set(options) != {"path"} or not isinstance(options["path"], str):
                raise ValueError("address_map requires options.path to a cited JSON map")
            return json.dumps(import_map(settings, runner.target(target)["sha256"], options["path"]), indent=2)
        address = str(args.get("address") or "")
        resolution = None
        if address.startswith(("name:", "hash:")):
            from hydralysis.address_maps import resolve
            try:
                resolution = resolve(settings, runner.target(target)["sha256"], address)
            except ValueError:
                resolution = _analysed_name(runner, target, address, args.get("options"))
                if resolution is None:
                    raise
            address = "rva:" + resolution["rva"]
        result = runner.query(
            target, str(args.get("action") or "decompile"), address,
            int(args.get("limit", 40)), str(args.get("cursor") or ""), str(args.get("contains") or ""),
            int(args.get("timeout_s", 30)),
            _lazy_analysis().with_decompile_limits(args.get("options"), max_result_mb=args.get("max_result_mb")),
        )
        if resolution:
            decoded = json.loads(result)
            decoded["address_resolution"] = resolution
            return json.dumps(decoded, ensure_ascii=False)
        return result
    if name == "ghidra_run":
        options = args.get("options")
        if options is not None and not isinstance(options, dict):
            raise ValueError("options must be an object")
        options = dict(options or {})
        from hydralysis import views
        who = views.identify(options)  # `options.as` rides this bag too (D59); it is not an option of the script itself
        stub = _script_options(options)
        if stub:
            return stub
        from hydralysis.userscripts import run
        return run(_settings(), target, str(args.get("script") or ""),
                   [str(item) for item in _list(args.get("args"))], int(args.get("timeout_s") or 600),
                   args.get("view", ""), who=who)
    if name == "ghidra_scripts":
        from hydralysis.userscripts import list_scripts
        return list_scripts(load(), target, str(args.get("filter") or ""))
    if name == "ghidra_jobs":
        return _workflow("job", {"limit": int(args.get("limit") or 20)})
    raise ValueError("unknown tool %s" % name)


def _analysed_name(runner, target: str, selector: str, options) -> dict | None:
    """`name:<function>` that no address map holds: the function of that exact name in the saved analysis, read in the caller's
    view so a name set by type_edit resolves. None when there is none."""
    kind, _, name = selector.partition(":")
    if kind != "name" or not name:
        return None
    scope = {key: options[key] for key in ("as", "view", "scope") if key in options} if isinstance(options, dict) else {}
    reply = json.loads(runner.query(target, "functions", "", 200, "", name, 30, scope or None))
    found = {row["address"] for row in reply.get("functions", []) if row.get("name") == name}
    if not found:
        return None
    if len(found) > 1:
        raise ValueError("ambiguous function name %s: %s; use one address" % (name, ", ".join(sorted(found))))
    rva = int(found.pop(), 16) - int(reply["image_base"], 16)
    return {"selector": selector, "sha256": reply.get("sha256", ""), "rva": hex(rva),
            "evidence": [{"source": "function name in the saved analysis", "view": reply.get("view", "")}]}


def _exported_name(image: "Image", text: str) -> dict | None:
    """`name:<export>` that no address map holds: the row of the PE's own export table. None when there is none."""
    kind, _, name = text.partition(":")
    if kind != "name" or not name:
        return None
    rva = image.exported_rva(name)
    if rva is None:
        return None
    return {"selector": text, "sha256": image.fingerprint()["sha256"], "rva": hex(rva),
            "evidence": [{"source": "PE export table"}]}


def instructions() -> str:
    return (
        "Hydralysis %s. Twenty-one tools for any PE you own. "
        "Instant, from the file, no engine: fingerprint, imports, strings, sigscan, inspect (the function picture: bounds, "
        "prologue, instructions, callers; it does not start a JVM), disasm, function, bytes, xrefs, callers, callees, prologue. "
        "Their results are byte candidates unless a reply says otherwise. sigscan and prologue are how a hook site is found and checked. "
        "Saved analysis: prepare registers a build once (plan previews; adopt an analysed project in place; start imports and "
        "analyses as a durable job, and job reports progress). Do not re-import the binary. Then prefer ghidra_query for decompiled C, "
        "analysed references and types: one warm engine serves CLI, MCP and script clients; export writes bulk artifacts as a job. "
        "ghidra_run runs one of your scripts contained, so it cannot change the project. "
        "Live: runtime manages verified debugging/instrumentation sessions; trace records and queries what a program did "
        "(cited, bounded, with coverage gaps); capture itself is runtime. "
        "evidence_add stores a claim only with a source; evidence_list reads claims back. backend discovers/installs the engines, never their MCPs, "
        "and backend action=help options={\"topic\":...} gives the options of one action. "
        "Addresses: PE replies print RVAs, pass them as rva:0x...; ghidra_query also takes VAs; name:<symbol> works where a name is known. "
        "A reply cut by a limit says truncated=true and gives next_cursor, to pass back as cursor. A refusal ends with next: and the call to make."
        % __version__
    )


def _workflow(name: str, args: dict) -> str:
    settings = load()
    if name == "backend":
        action, component = args.get("action", "inspect"), args.get("component", "analysis")
        if component not in ("analysis", "runtime"):
            raise ValueError("component must be analysis or runtime")
        options = _options_bag(args)
        if action in ("doctor", "backups"):
            return _backend_action(action, options, args)
        if action == "help":
            from hydralysis.workflow_help import help_topic, operation_help
            if "topic" in options:
                return json.dumps({**help_topic(component, options["topic"], OPTION_BAGS), "catalog": catalog()}, indent=2)
            return json.dumps({**operation_help(component), "catalog": catalog(), "option_bags": OPTION_BAGS}, indent=2)
        if action == "install":
            from hydralysis.preparation import start_install
            return json.dumps(start_install(settings, component), indent=2)
        if action == "status":
            if component != "analysis":
                raise ValueError("status/stop apply to the shared analysis engine")
            # Joins a running daemon and never starts one; the environment handler (environment.py, Z3) answers.
            return dispatch("environment", "backend action=status is not available in this release",
                            {"tool": "backend", "action": action, "options": options, "args": args, "settings": None},
                            tool="backend", action=action)
        if action == "stop":
            if component != "analysis":
                raise ValueError("status/stop apply to the shared analysis engine")
            from hydralysis import hydra
            engine = hydra.Engine(_settings())
            return json.dumps(engine.stop(force=bool(args.get("force"))), indent=2)
        if action != "inspect":
            raise ValueError("backend action must be inspect, install, status, stop, help, doctor or backups")
        if component == "runtime":
            from hydralysis.runtime import inspect
        else:
            from hydralysis.backends import inspect
        report = {**inspect(settings), "catalog": catalog()}
        from hydralysis import compat
        if compat.deprecations():
            # Names inherited from RusticRE that this process still honoured (one release).
            report = {**report, "deprecated": compat.deprecations()}
        return json.dumps(report, indent=2)
    if name == "prepare":
        from hydralysis.preparation import adopt, plan, prepare
        action = args.get("action", "start")
        if action not in ("plan", "start", "adopt"):
            raise ValueError("prepare action must be plan, start or adopt")
        if action == "adopt":
            return json.dumps(adopt(settings, str(args.get("path") or ""), str(args.get("exe") or ""),
                                    str(args.get("sha256") or ""), str(args.get("program") or ""),
                                    str(args.get("target") or "")), indent=2)
        if not args.get("exe"):
            raise ValueError("prepare %s requires exe" % action)
        install = args.get("install", False)
        if not isinstance(install, bool):
            raise ValueError("install must be a boolean")
        operation = plan if action == "plan" else prepare
        return json.dumps(_with_next(operation(settings, str(args.get("exe") or ""), str(args.get("target") or ""),
                                               int(args.get("timeout_s", 3600)), install)), indent=2)
    if name == "job":
        options = _options_bag(args)
        if options:
            return dispatch("jobOptions", "job options are not implemented in this release; call job without options",
                            {"tool": "job", "action": args.get("action", "status"), "options": options, "args": args,
                             "settings": settings}, tool="job", options=sorted(options))
        from hydralysis.preparation import cancel, status
        job_id = str(args.get("id") or "")
        action = args.get("action", "status")
        if action == "cancel":
            if not job_id:
                raise ValueError("job id is required for cancellation")
            if job_id.startswith("export-"):
                from hydralysis.exporting import cancel as cancel_export
                return json.dumps(cancel_export(settings, job_id, str(args.get("owner") or "")), indent=2)
            if job_id.startswith("overlay-"):
                from hydralysis.overlayjobs import cancel as cancel_overlay
                return json.dumps(cancel_overlay(settings, job_id, str(args.get("owner") or "")), indent=2)
            return json.dumps(cancel(settings, job_id, str(args.get("owner") or "")), indent=2)
        if action != "status":
            raise ValueError("job action must be status or cancel")
        if not job_id:
            from hydralysis.backends import read_json
            from hydralysis.exporting import status as export_status
            limit = int(args.get("limit", 20))
            if not 1 <= limit <= 100:
                raise ValueError("job limit must be 1..100")
            records = status(settings, limit=limit)["jobs"]
            paths = sorted((Path(settings["root"]) / "exports").glob("export-*/job.json"),
                           key=lambda item: item.stat().st_mtime_ns, reverse=True)[:limit]
            records.extend(export_status(settings, item.parent.name) for item in paths)
            scripts = sorted((Path(settings["root"]) / "jobs").glob("job-*.json"),
                             key=lambda item: item.stat().st_mtime_ns, reverse=True)[:limit]
            records.extend(read_json(item) for item in scripts)
            from hydralysis.decompile_job import status as decompile_status
            decompiles = sorted((Path(settings["root"]) / "decompile-jobs").glob("decompile-*/job.json"),
                                key=lambda item: item.stat().st_mtime_ns, reverse=True)[:limit]
            records.extend({key: value for key, value in decompile_status(settings, item.parent.name).items() if key != "result"}
                           for item in decompiles)
            from hydralysis.overlayjobs import status as overlay_status
            overlays = sorted((Path(settings["root"]) / "overlay-jobs").glob("overlay-*/job.json"),
                              key=lambda item: item.stat().st_mtime_ns, reverse=True)[:limit]
            records.extend(overlay_status(settings, item.parent.name) for item in overlays)
            return _job_listing(records, limit)
        if job_id.startswith("export-"):
            from hydralysis.exporting import status as export_status
            return json.dumps(export_status(settings, job_id), indent=2)
        if job_id.startswith("decompile-"):
            from hydralysis.decompile_job import status as decompile_status
            return json.dumps(decompile_status(settings, job_id), indent=2)
        if job_id.startswith("overlay-"):
            from hydralysis.overlayjobs import status as overlay_status
            return json.dumps(overlay_status(settings, job_id), indent=2)
        if job_id.startswith("job-"):
            import re
            if not re.fullmatch(r"job-[0-9a-f]{12}", job_id):
                raise ValueError("invalid script job id")
            from hydralysis.backends import read_json
            record = read_json(Path(settings["root"]) / "jobs" / (job_id + ".json"))
            if not record:
                raise ValueError("no script job %s" % job_id)
            return json.dumps(record, indent=2)
        return json.dumps(_with_next(status(settings, job_id, int(args.get("limit", 20)))), indent=2)
    if args.get("action") == "setup":
        from hydralysis.preparation import start_install
        return json.dumps(start_install(settings, "runtime"), indent=2)
    from hydralysis.runtime import runtime
    return runtime(str(args.get("action") or ""), args.get("options") or {}, settings)


def _with_next(record: dict) -> dict:
    """A prepare job's record with the call to make next: poll it while it runs, query the target once it is ready."""
    if isinstance(record, dict) and record.get("kind") == "prepare" and record.get("reused") and record.get("target"):
        return {**record, "next": {"tool": "ghidra_query", "arguments": {"target": record["target"], "action": "functions"}}}
    if not isinstance(record, dict) or record.get("kind") != "prepare" or not record.get("job_id"):
        return record
    if record.get("state") in ("queued", "running", "cancelling", "starting"):
        return {**record, "next": {"tool": "job", "arguments": {"id": record["job_id"]}}}
    if record.get("state") == "done" and record.get("target"):
        return {**record, "next": {"tool": "ghidra_query", "arguments": {"target": record["target"], "action": "functions"}}}
    return record


def _job_listing(records: list, limit: int) -> str:
    """The newest LIMIT job records, projected onto the fields every kind of job shares."""
    records.sort(key=lambda item: item.get("created_at", item.get("started_at", 0)), reverse=True)
    fields = ("id", "job_id", "kind", "component", "state", "stage", "target", "game", "script", "owner",
              "created_at", "started_at", "elapsed_s", "duration_s", "completed", "failed", "complete", "log_path")
    return json.dumps({"jobs": [{key: item[key] for key in fields if key in item} for item in records[:limit]],
                       "detail": "Pass an id to job status for bounded logs and full metadata."}, indent=2)


def _options_bag(args: dict) -> dict:
    """The tool's free-form `options` object ({} when absent); anything else is refused."""
    options = args.get("options")
    if options is None:
        return {}
    if not isinstance(options, dict):
        raise ValueError("options must be an object")
    return options


def _backend_action(action: str, options: dict, args: dict) -> str:
    """doctor and backups: validated here, then handed to the registered handler (backups.py, doctor.py)."""
    if action == "backups":
        op = options.get("op", "list")
        if op not in ("list", "verify", "remove"):
            raise ValueError("backups options.op must be list, verify or remove")
        return dispatch("backups", "backend action=backups is not implemented in this release; no backup was listed or verified",
                        {"tool": "backend", "action": action, "options": options, "args": args, "settings": None},
                        tool="backend", action=action, op=op)
    return dispatch("doctor", "backend action=doctor is not implemented in this release; use backend status and inspect",
                    {"tool": "backend", "action": action, "options": options, "args": args, "settings": None},
                    tool="backend", action=action)


def _script_options(options) -> str:
    """ghidra_run options.{isolation, readonly}: validated, then not_available until the engine capability exists.

    Empty or absent options run the script exactly as before. Options are never silently ignored: a
    request for private isolation or a read-only run must not turn into a different mode."""
    if options is None:
        return ""
    if not isinstance(options, dict):
        raise ValueError("options must be an object")
    if not options:
        return ""
    isolation = options.get("isolation")
    if isolation is not None and isolation not in ("private", "shared", "exclusive"):
        raise ValueError("ghidra_run options.isolation must be private, shared or exclusive")
    if "readonly" in options and not isinstance(options["readonly"], bool):
        raise ValueError("ghidra_run options.readonly must be a boolean")
    return dispatch("scriptIsolation", "ghidra_run options are not implemented in this release; the script was not run. "
                    "Call ghidra_run without options for today's contained mode",
                    {"tool": "ghidra_run", "action": "run", "options": options, "args": {}, "settings": None},
                    tool="ghidra_run", options=sorted(options))


def _live(result: dict, args: dict, image: "Image") -> None:
    """With a runtime session: each row's live bytes, and who patched them if they differ."""
    from hydralysis.runtime import RuntimeRunner
    module = Path(str(args["exe"])).name
    rows = [{"name": row["name"], "module": module, "rva": row["rva"].split(":", 1)[1],
             "size": max(1, min(64, len(row["actual"].split())))} for row in result["rows"]]
    live = RuntimeRunner(load()).call("patches", {"session": str(args["session"]), "rows": rows,
                                                  "sha256": image.fingerprint()["sha256"]})
    for row, observed in zip(result["rows"], live["rows"]):
        row["live_bytes"] = observed["live_bytes"]
        row["live_patched"] = observed["patched"]
        if observed.get("patch"):
            row["live_patch"] = observed["patch"]
    result["summary"]["live_patched"] = live["patched"]
    result["live_provenance"] = live["provenance"]


def _image(args: dict) -> "Image":
    exe = args.get("exe") or os_exe()
    if not exe:
        raise ValueError("exe is required")
    path = Path(str(exe))
    if not path.is_file():
        raise ValueError("exe not found: %s" % path)
    try:
        return _lazy("Image")(path)
    except ValueError:
        raise
    except Exception as error:
        if type(error).__name__ == "PEFormatError":
            raise ValueError("%s is not a PE file: %s" % (path, error.value)) from None
        raise


def os_exe() -> str:
    from hydralysis import compat
    return compat.env("EXE", "")


def _addr(image: "Image", args: dict) -> int:
    if "address" not in args:
        raise ValueError("address is required")
    text = str(args["address"]).strip()
    if text.startswith(("name:", "hash:")):
        from hydralysis.address_maps import resolve
        try:
            image._address_resolution = resolve(_settings(), image.fingerprint()["sha256"], text)
        except ValueError as error:
            image._address_resolution = _exported_name(image, text)
            if image._address_resolution is None:
                raise error
        return int(image._address_resolution["rva"], 16)
    rva = _lazy("parse_rva")(text, image.base)
    if ":" not in text:
        value = int(text, 0)
        if value >= image.base:
            raw_mapped = image.rva_to_offset(value) is not None
            va_mapped = image.rva_to_offset(rva) is not None
            if raw_mapped and va_mapped:
                raise ValueError("ambiguous address %s: RVA %#x and VA %#x (RVA %#x) both map to this image; use rva:%s or va:%s"
                                 % (text, value, value, rva, text, text))
            if raw_mapped:
                return value
    return rva


def _list(value) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return value.split()
    return list(value)


def _settings() -> dict:
    from hydralysis.backends import resolved
    return resolved(load())


# --- Rust mode --------------------------------------------------------------------------------------------------
# The catalog (hash, not_available), the checks before a tool runs and the pure shaping of answers run in Rust
# (rust/crates/hy-engine, bound in native/src/hyapi.rs); an input Rust does not model exactly runs the code above.
if _mode.rust():
    from hydralysis import _rust_engine
    _rust_engine.install_api(sys.modules[__name__])
