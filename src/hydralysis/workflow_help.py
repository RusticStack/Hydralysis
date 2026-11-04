"""Operation details are retrieved on demand instead of bloating MCP schemas."""

# The `trace` tool's actions and their `options`. session= is a top-level argument of the tool.
TRACE_TOOL = {
    "start": {"session": "a new session name", "profile": "a profile's absolute path (baseline: the fixtures' profile)", "images": "{module: path}: a build-bound profile is verified against them before capture; a required hook that does not match refuses the session",
              "launch": "{action: spawn|attach, ...runtime options}: the program stays suspended until runtime action=resume options.session=<runtime.session of the reply>", "program/project": "optional analysis to symbolize against",
              "capture_options": "recorder settings; builtin=['driver-boundary'] records without a profile", "answer": "cap, the token writes need (this process remembers it)"},
    "stop": {"session": "id", "detach": "default true: also ends the runtime session", "runtime_session/owner/cap": "only from a process other than the one that started it: the ids and tokens start returned"},
    "status": {"session": "optional: without it, the sessions"},
    "query": {"session": "id", "kinds": "event kinds", "filter": "{resource_key, state_key, corr, process_gen}", "group_by": "kind|resource|state|module|source", "cursor": "the reply's next_cursor",
              "up_to": "revision to read at", "decoded": "true: events under the latest reprocess", "report": "optional named report instead of rows", "limit": "bounded rows"},
    "explain": {"session": "id", "event_id": "the event", "depth": "default 4", "direction": "upstream (default) or downstream"},
    "diff": {"session": "run A", "against": "run B", "group_by": "as query", "kinds": "event kinds", "answer": "only_a, only_b, different_under_matched_coverage, not_comparable"},
    "mark": {"session": "id", "label": "the moment", "phase": "optional", "cap": "from start, unless this process started it"},
    "check": {"session": "id", "assertions": "[{type, name, ...}]: cardinality, forbidden, request_completion, ordered_transitions...", "answer": "pass, fail or unknown; no eligible case, a missing observer or an overlapping gap is unknown"},
    "export": {"session": "id", "name": "file name; the engine writes <session>/export/<name>"},
    "import": {"session": "a new session name", "input": "absolute JSONL path; a damaged file imports its valid prefix and says where it stopped"},
    "long requests": "export, import, resymbolize, reprocess, relations (op=materialize) and evict can take minutes",
    "bundle": {"path": "says whether an export can still be reproduced"},
    "offline": "options.offline=true with op verify, import, rebuild or export runs on files with no daemon",
}


def operation_help(component: str = "analysis") -> dict:
    if component == "runtime":
        return {
            "setup": "backend action=install component=runtime returns a job id; poll job status",
            "runtime_actions": {
                "processes": {"limit": "1..200"},
                "spawn": {"exe": "absolute owned executable", "sha256": "required full SHA-256 of exe", "argv": "optional argument array",
                          "cwd": "optional absolute working directory (games resolve data relative to it)",
                          "env": "optional {name: value} added to the caller's environment"},
                "attach": {"pid": "explicit process id", "exe": "expected executable path", "sha256": "required full SHA-256 of exe"},
                "status": {"session": "returned session id", "after": "event cursor", "limit": "bounded event count"},
                "modules": {"session": "id", "limit": "bounded rows"},
                "threads": {"session": "id", "limit": "bounded rows"},
                "read": {"session": "id", "module": "exact loaded module name with rva, OR address for absolute heap/stack", "rva": "module-relative hex offset", "address": "absolute readable target address; mutually exclusive with module/rva", "size": "1..4096 bytes",
                         "layout": "optional [{name, offset, type, size?}]: decode the read as fields", "type": "optional type name from target's analysis (imported/overlay types) as the layout", "target": "the analysis target that defines type"},
                "observe/break": {"session": "id", "module": "exact loaded module", "rva": "offset", "sha256": "module file build hash", "expect": "exact live bytes before installing a probe", "limit": "event count",
                                  "accept_patch": "true: expect is the file's original prologue; a live detour another tool wrote is decoded, reported (patcher module) and probed past",
                                  "instruction": "true for a probe inside a function (no return hook; [sp] is not a return address there); automatic on x64 off a pdata function start",
                                  "convention": "native (default; x64 registers then stack, ia32 stack slots) | thiscall (32-bit: arg 0 = this in ecx) | fastcall (32-bit: ecx, edx, then stack)",
                                  "capture": "up to 4 [{arg 0..7 under the convention, or reg (a register name; x64 xmm0..xmm15 hold float arguments: {reg: xmm2, as: f32}), deref?: [offsets: read a pointer at each], size?, as: utf8|utf16|hex|i8..u64|f32|f64|pointer|struct, fields? (struct), names? {value: name}, label?}]: bounded, range-checked copies decoded in the worker (events carry decoded)",
                                  "sample": "observe only: {window_s 1..300, capture: index of a numeric capture}: one summary per window (count, rate, min, max, last) instead of an event per call"},
                "writers": {"session": "id", "target": "analysis target (checks every site before probing)", "rows": "1..32 sites from ghidra_query action=writes",
                            "object": "the live object's address", "offset": "the field's offset", "size": "1..64", "window_s": "1..60",
                            "answer": "which sites wrote object+offset in the window; a site too short for a probe is counted at its function's return sites; sites a jump lands in, or whose bytes hold a call, are refused with the reason"},
                "patches": {"session": "id", "rows": "[{module, rva, size?, name?}] 1..200: live vs file bytes, decoded detour and its module", "sha256": "module file build hash"},
                "continue": {"session": "id", "hook_id": "optional breakpoint id"},
                "unload": {"session": "id", "hook_id": "probe id"},
                "resume/detach": {"session": "id"},
            },
            "semantics": "Breakpoints capture observed registers, arguments and stack context; bounded automatic release prevents abandoned pauses. Detach removes instrumentation. CPU single-step is not supplied by this instrumentation backend.",
            "trust": "Every built-in probe requires module build identity and matching live bytes. Unrestricted injected scripts are not exposed because they could bypass that gate. No remote target or other MCP server is implied.",
        }
    return {
        "setup": "backend inspect discovers the pinned Hydra Engine, its client and a JDK; backend install starts a private, verified installation job; backend status/stop show or stop the shared engine",
        "prepare": "action=adopt path=<.gpr, its folder or a parent> exe|sha256 [program] [target]: register an analysed project in place (no copy, no import). action=plan exe: read-only preflight. action=start exe [install=true]: one-time import/analysis job; identical builds reuse one result",
        "jobs": "job status with id returns stage, elapsed time and bounded progress log; job cancel requests owned-process cleanup",
        "queries": "ghidra_query uses configured or prepared target, numeric VA or rva:/va:, action, limit/cursor/contains/timeout_s and options. Imported address maps also permit name:<name> and hash:0x<hex>. options.view selects a named annotation view; shared is the default. Views isolate edits, not access control.",
        "prologue": "Single address/expect or checks[{address,expect,name?}], 1..200 rows, one PE open/hash. CLI --checks-file accepts canonical rows or legacy offset/prologue/names with explicit --offset-kind.",
        "actions": {
            "decompile/function/functions/xrefs": "read-only analysed results with bounded continuation",
            "address_map": {"path": "options.path: absolute path to JSON {sha256, source, entries:[{name?, hash?, rva, source?}]}; maps are build-bound and conflicting RVAs are refused"},
            "types": "paged types, optional contains and cursor",
            "type": {"path": "exact database category path, or use address for typed data"},
            "data": {"table": "optional bool: bounded pointer candidates at address; inferred vtables require further evidence"},
            "scan": {"end": "optional inclusive numeric VA", "mnemonic": "literal substring", "operand": "literal substring", "regex": "optional case-insensitive regex over MNEMONIC operands; decoded listing, at most 2000 instructions/page; use next_cursor"},
            "variables": "recovered local/parameter types for address's function",
            "dossier": "bounded function picture with references/callers/callees",
            "blocks": "basic blocks and their observed static edges",
            "pcode": {"nodes": "1..200; stable op/varnode IDs seed a trace"},
            "trace": {"seed": "op/varnode id from pcode", "direction": "backward or forward", "depth": "1..32", "nodes": "1..200", "functions": "1..8"},
            "type_edit": {
                "kind": "struct/signature/variable/apply/rename/label/comment/function_create/function_body/function_delete/batch/import_types/import_archive/revert",
                "shape": "all options are flat, next to kind: {\"kind\": \"struct\", \"path\": ..., \"size\": ..., \"fields\": [...]}, never {\"struct\": {...}}",
                "source": "required supporting evidence", "expect_revision": "REQUIRED for every edit and revert, on the shared view and on named views: the view_revision you read (ghidra_query status, or any edit answer). A missing value is an error that names the current revision. A stale one is rebased automatically (answer rebased:true, rebased_from, subjects_changed_since) when no edit after it touched this edit's subject (address, struct path, or function structure); otherwise it is a conflict {conflict, current_revision, latest_editor {by, at}, subjects_changed_since, overlapping, history_complete}. A type import touches every subject. Subjects are addresses and type paths; dependencies between them are not tracked. A view that predates the journal cannot be rebased until you re-read it. An edit refused with stale_view (master_generation_changed: another view published a generation and this view holds records on the older one) recorded nothing and is never retried by Hydralysis: rebase with type_edit kind=rebase (the call in the refusal's next), then send the edit again with the revision the rebase answers",
                "view_revision": "every status and edit/revert answer reports it (status: view_revision and overlays.latest_editor); a named-view edit reports sync.phases_ms {master_open, fork, copy (part of fork: the engine's clone/copy time), base_upgrade, open, replay, total}, all whole milliseconds",
                "concurrency": "shared view: expect_revision is mandatory and stale edits conflict unless their subjects are untouched. Named views: per-agent isolation (one agent per view name); they are not merged back. Per-agent views by default is deferred until publish/merge exists",
                "struct": "path, size, fields=[{offset, type, name, length?}]", "signature": "prototype",
                "variable": "variable, type, name?", "apply": "type", "rename": "function name", "label": "name at a mapped address (including data)", "comment": "comment",
                "function_create/function_body": "expect=exact entry bytes, ranges=[{start,end}] numeric inclusive VAs; optional name",
                "function_delete": "expect=exact entry bytes; explicit entry VA",
                "batch": "edits=[{address,options}] OR file=JSON array path, 1..200 nonbatch children, atomic; source inherited if absent",
                "import_types": "corpus=absolute JSONL path (docs/type-corpus.md), category?; runs as a job; revertible in one step",
                "import_archive": "archive=absolute .gdt path; source required; paths=[exact type paths] optional. Whole archive requires matching data organization; selected types use strict recursive layout checks. Runs as a job and reverts as one edit",
                "revert": "ids=[overlay ids]: one step; the working copy is rebuilt from the master",
            },
            "vtables": "address = a function: the tables of code pointers that hold it, and its slot",
            "vcalls": {"offset": "slot byte offset (0xc0)", "vtable": "optional: names the implementation and its direct callers", "receiver_from/receiver_type/receiver_global": "optional: verify each site's receiver on p-code"},
            "writes": {"offset": "field offset", "receiver_type": "optional struct name to verify the store's base", "coverage": "direct [reg+offset] stores; the answer lists what it does not cover"},
            "orphans": {"referenced_only": "optional bool: only runs something refers to", "use": "decoded code no function contains, with references to each run's start: evidence for type_edit function_create"},
            "diff": {"against": "the other build's target (the source)", "against_view": "optional source annotation view; shared by default", "view": "optional destination annotation view; shared by default", "checks": "optional source prologue table; destination candidates require independent review, not ready-to-install checks; runs as a job"},
            "export": {"mode": "decompile/functions/types", "limit": "maximum records, default 100000", "contains": "optional function/type filter", "regex": "optional name/path regex", "start/end": "optional inclusive function VA range", "out": "optional absolute .jsonl output path", "timeout_s": "per-query deadline 1..300", "resume": "existing export job id; source/options identity must match"},
        },
        "catalog": "backend help, status and inspect, and the MCP initialize result (_meta), report catalog {epoch, hash}: the epoch counts changes to the advertised tool table and the hash fingerprints it. Running MCP sessions cache the tool list, so after an epoch change restart the harness once; features after epoch 2 arrive only through options and never change the table again",
        "carriers": {
            "note": "Where later features live. A carrier whose capability is not implemented answers {not_available: <capability>, message} as a result, not an error, and does nothing. The options objects are free-form in the schema.",
            "backend action=doctor": "read-only health findings [{id, level, what, why, fix}]; options.sections/verbose; not_available until the doctor ships",
            "backend action=backups": "options.op = list (default) | verify, plus selectors; lists and re-hashes backups and generations; unfinished candidates are listed, never deleted; not_available until backups ship",
            "ghidra_run options": "{isolation: private|exclusive|worker, readonly: bool}; shared is refused. On an engine that reports scriptIsolation a script on a view runs as worker (the view is saved once if changed and passed as basedOn), on a program as private; readonly:true fails the job when the script attempted changes. On an engine without it, options answer not_available (the script is not run) and no options = the contained mode",
            "job options": "reserved for status/cancel filters of commit and backup jobs (kind, cid); non-empty options answer not_available today",
            "ghidra_query options": "planned: type_edit kinds commit, commit_revert, rebase, publish, merge, export_bundle, import_bundle (no address needed); status options.show = changes|views|lineage|queue|health; carried by the existing options object, not yet implemented unless listed under actions",
        },
        "trace_tool": TRACE_TOOL,
        "type_persistence": "Edits are full-build-hash-bound overlays replayed only in worker memory. The canonical project is not saved or mutated.",
        "flow_limits": "Recovered high-pcode dependencies and direct-call bindings are evidence, not proof of runtime reachability, complete aliasing, or indirect targets.",
    }


def help_topics(component: str, bags: dict) -> dict:
    """Every section an agent can ask for by name: the top-level keys, the actions, and the option bags under `<tool> options`."""
    report = operation_help(component)
    other = operation_help("runtime" if component != "runtime" else "analysis")
    topics = {key: value for key, value in report.items()}
    for group in ("actions", "runtime_actions"):
        for source in (report, other):
            for key, value in (source.get(group) or {}).items():
                topics.setdefault(key, value)
                for alias in key.split("/"):     # decompile/function/... answers to each name
                    topics.setdefault(alias, value)
    for tool, text in bags.items():
        topics.setdefault(tool, text)
    actions = operation_help("analysis")["actions"]
    # `trace` names a tool and a ghidra_query action; `runtime` is the whole of the other component.
    topics["trace"] = {"trace tool": TRACE_TOOL, "ghidra_query action=trace": actions["trace"]}
    topics["runtime"] = operation_help("runtime")
    return topics


def help_topic(component: str, topic, bags: dict) -> dict:
    """`backend action=help options.topic=NAME`: one section of the help instead of all of it."""
    topics = help_topics(component, bags)
    if not isinstance(topic, str) or topic not in topics:
        raise ValueError("no help topic %r; topics: %s" % (topic, ", ".join(sorted(topics))))
    return {"topic": topic, "help": topics[topic]}
