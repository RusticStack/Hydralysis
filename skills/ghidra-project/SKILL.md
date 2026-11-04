---
name: ghidra-project
description: Decompile, rename, retype or trace value flow in saved analysis of a PE, without re-importing it. Use when disassembly is not enough and the task needs C, analysed callers and callees, types or annotations, or when an analysed Ghidra project already exists for the binary.
---

# Decompile and annotate saved analysis

Calls are written `tool key=value`, the arguments of the MCP tool. From a shell: `hydralysis call <tool> --args "<json>"`. A refusal ends in `next:`, the call to make instead. The analysis engine is Hydra Engine, a Ghidra fork; no stock Ghidra is used or needed.

## 1. Register the build, once

An analysed project: `prepare action=adopt path=<.gpr, its folder or a parent> exe=<path> target=<name>`; nothing is copied or imported, and the stored hash and analysed flag must match. A new executable: `prepare action=plan exe=<path> target=<name>` previews, and `prepare exe=<path> target=<name>` starts a durable job. Poll the `next` of its reply; a build already registered answers `reused: true` and starts nothing. This fixture analysed in 14 s; a large binary can take hours, so start one only when the task needs analysis.

```text
> prepare exe=D:/re/flow_fixture.exe target=flow
{
  "job_id": "prepare-58c5773eb53d",
  "kind": "prepare",
  "state": "queued",
  ...
  "next": {
    "tool": "job",
    "arguments": {
      "id": "prepare-58c5773eb53d"
    }
  }
}
> job id=prepare-58c5773eb53d
{
  "state": "done",
  ...
    "functions": 472,
  ...
}
```

## 2. Read

Addresses are `rva:0x...`, `va:0x...`, a bare VA, or `name:<function>`. A decompile costs the C text plus about 400 bytes of envelope; `options={"max_characters":N}` clips it. A page continues with its `next_cursor`.

```text
> ghidra_query target=flow address=rva:0x1030
{... "function": {"address": "0x140001030", "name": "FUN_140001030", ... "c": "\r\nvoid FUN_140001030(void)\r\n\r\n{ ...  FUN_1400010b0((longlong)local_18,0x2a);\r\n  FUN_1400010a0((longlong)local_18);\r\n  return;\r\n}\r\n\r\n", "truncated": false, ...}
> ghidra_query target=flow action=functions contains=FUN_1400010 limit=2
{... "functions": [{"address": "0x140001000", "name": "FUN_140001000", ...}, {"address": "0x140001030", ...}], "scanned": 2, "truncated": true, "next_cursor": "0x140001031", ...}
> ghidra_query target=flow action=xrefs address=rva:0x10b0 limit=2
{... "references": [{"from": "0x140001061", "to": "0x1400010b0", "type": "UNCONDITIONAL_CALL"}], "truncated": false, ...}
```

Other actions: `dossier` (2.5 KB here: a function with callers, callees, blocks and C), `blocks`, `variables`, `types`, `type`, `data`, `scan`, `vtables` and `vcalls` (virtual calls), `writes` (field stores), `orphans`. `backend action=help options={"topic":"<action>"}` gives an action's options.

## 3. Annotate

Read the revision, edit citing your evidence, and keep passing the same `options.as`: an agent with no view reads the sealed master and does not see its own edits.

```text
> ghidra_query target=flow action=status options={"as":"doc-a"}
{... "view_revision": 0, ...}
> ghidra_query target=flow action=type_edit address=rva:0x10b0 options={"as":"doc-a","kind":"rename","name":"fx_store","source":"disasm rva:0x10b0: passes [rcx+8] to rva:0x10d0","expect_revision":0}
{"ok": true, "overlay_id": "...", "revision": 1, "view_revision": 1, "rebased": false, ... "persistence": "cited, build-bound overlay applied to the working copy; the canonical project is unchanged", ...}
> ghidra_query target=flow address=name:fx_store options={"as":"doc-a"}
{... "function": {"address": "0x1400010b0", "name": "fx_store", ...}, "c": "\r\nvoid fx_store(longlong param_1,undefined4 param_2)\r\n\r\n{\r\n  FUN_1400010d0(*(longlong *)(param_1 + 8),param_2);\r\n  return;\r\n}\r\n\r\n", ...}
> ghidra_query target=flow address=rva:0x1030 options={"as":"doc-a"}
{... "c": "... fx_store((longlong)local_18,0x2a); ...", ...}
```

`type_edit` kinds: `struct`, `signature`, `variable`, `apply`, `rename`, `label`, `comment`, `function_create`, `function_body`, `function_delete`, `batch`, `import_types`, `import_archive`, `revert`; their options are flat, next to `kind`: `backend action=help options={"topic":"type_edit"}`. Edits never write the analysed project.

A missing `expect_revision` is refused with the current revision to retry with. A stale one is rebased if no later edit touched its subject, else it is a conflict naming the editor. An edit refused with `stale_view` recorded nothing and is not retried: send the `type_edit kind=rebase` in its `next`, then the edit again with the revision the rebase answers. Concurrent edits are serialized (no corruption was seen in the tests listed in the README). Named views isolate one agent's annotations; they are not merged back.

**Agent identity.** Pass a distinct `options.as` for each editing sub-agent: without it every sub-agent of one MCP server process shares the process default view `<client name>@<boot id>` (it is not the `shared` view), sees the others' unpublished edits, and is protected from overwriting them only by `expect_revision` and the subject-aware rebase, which is conflict control and not isolation. An agent without a view reads the sealed master; `HYDRALYSIS_AGENT_ID` keeps one id across restarts, and `status show=views` lists the orphaned views a restarted server can adopt with `options.as`. A one-shot `hydralysis` command is a new agent: every invocation is a new process with a new default id `cli@<boot id>`, so an edit made by one command is not read by the next one (it reads the master and lists the earlier view as `adoptable`). Scripts and people who edit through the CLI or `hydralysis call` must set `HYDRALYSIS_AGENT_ID` or pass `options.as` on every call to keep one view across invocations.

## 4. Deeper

- Value flow: `action=pcode address=<VA> options={"nodes":3}` gives stable op and varnode ids (3 operations cost about 3.9 KB); `action=trace options={"seed":"<id>","direction":"backward"}` follows them through memory and into callers. A stop is not a proof of absence.
- Two builds: `action=diff options={"against":"<older target>"}` runs as a job and proposes destinations that still need review.
- Bulk results: `action=export options={"mode":"decompile"}` writes a resumable file job (poll with `job`) rather than sending a corpus through replies.
- A deliberate script: `ghidra_run target=<name> script=Script.java`; its changes are rolled back and never saved, but while it runs, other clients can see them. Use it only when no action can answer.

A timeout or truncated page is not a result: narrow the query. `backend action=status` shows the shared engine and `backend action=stop` stops it. No project directory component may start with a period. A proved result belongs in the evidence ledger (evidence skill).
