---
name: hydralysis
description: First look at a Windows PE (.exe, .dll, .sys) you own, or choosing which Hydralysis tool answers a reverse-engineering question. Use when given a binary to understand, when asked what a program imports, contains or calls, or when unsure which of the twenty-two tools fits. For decompile and rename see ghidra-project; hook sites see hooks; recording claims see evidence; what a program did at run time see trace.
---

# Hydralysis: first look at a binary

Calls below are written `tool key=value`, the arguments of the MCP tool. From a shell the same call is `hydralysis call <tool> --args "<json>"`, which prints one JSON envelope.

Start from the file. These answer in milliseconds, with no engine and no project:

```text
> fingerprint exe=D:/re/flow_fixture.exe detail=sections
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
bits 64
.text    rva=0x1000 vsize=0xe1f0 raw=0xe200 xr
.rdata   rva=0x10000 vsize=0x993e raw=0x9a00 r
.data    rva=0x1a000 vsize=0x15c8 raw=0xc00 rw
.pdata   rva=0x1c000 vsize=0xffc raw=0x1000 r
.fptable rva=0x1d000 vsize=0x100 raw=0x200 rw
.reloc   rva=0x1e000 vsize=0x654 raw=0x800 r
> imports exe=D:/re/flow_fixture.exe limit=2
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
rva:0x10000 KERNEL32.dll GetFileAttributesA
rva:0x10008 KERNEL32.dll Sleep
[limit reached; results may be incomplete] truncated=true next_cursor=2
> strings exe=D:/re/flow_fixture.exe pattern=(?i)error|fail limit=4
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
rva:0x19514 ascii GetLastError
rva:0x19524 ascii SetLastError
> fingerprint exe=D:/re/flow_fixture.exe detail=functions limit=2
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
341 pdata function(s); leaf functions have no row; limit 2
rva:0x1030-0x1075 size 0x45
rva:0x10f0-0x1271 size 0x181
[limit reached; results may be incomplete] truncated=true next_cursor=2
> inspect exe=D:/re/flow_fixture.exe address=rva:0x1030
...
function 0x1030-0x1075 size 0x45
prologue 48 83 EC 48 48 8D 44 24 20 48 C7 44 24 20 01 00 00 00 BA 2A 00 00 00 48 89 44 24 38 48 8D 4C 24
rva:0x00001030: sub rsp, 0x48
...
rva:0x00001061: call 0x10b0
...
[count reached; continue at rva:0x1078]
--- call candidates ---
1 byte candidate(s) -> 0x1030; instruction boundaries unverified; limit 12
rva:0x11bd E8 call candidate -> rva:0x1030
...
```

A listing that says `truncated=true` continues by repeating the call with `cursor=<next_cursor>`; a listing without that line is complete. A refusal ends with `next:`, the call to make instead. Use the sha256 of the first line as the build in everything you record.

## Which tool

| Question | Call | Limits |
|---|---|---|
| What is this file, which build | `fingerprint` | |
| Sections, exports, function bounds | `fingerprint detail=sections\|exports\|functions` | functions: x64 pdata only, no leaf functions |
| What does it import | `imports pattern=` | a slot is a `rva:` address for xrefs |
| Where is this text | `strings pattern=`, then `xrefs` on its rva | packed or runtime-built text is not in the file |
| One function, all at once | `inspect address=` | candidates; x64 bounds only |
| Exact instructions | `disasm address= count=` | linear: a wrong start gives garbage |
| Who refers to an address, including import slots | `xrefs address=` | byte scan of code; candidates; misses computed and data references |
| Direct calls to a function | `callers address=` | E8/E9 candidates; misses calls through pointers |
| Direct calls from a function | `callees address=` | misses indirect calls |
| Raw bytes | `bytes address= size=` | file contents, not live memory |
| Find or check bytes | `sigscan pattern=`, `prologue address= expect=` | see the hooks skill |
| C, analysed callers, types | `ghidra_query` after `prepare` | see the ghidra-project skill |
| The same question to an installed IDA Pro 9 | `ida action=decompile target= address=` | optional; `state: analyzing` means call again; use it to check a doubtful decompile |
| What it did when it ran | `runtime`, `trace` | see the trace skill |

Addresses are `rva:0x1000`, `va:0x140001000` or `name:<export>`. On `ghidra_query`, `name:` also finds analysed function names and a bare number is a VA; on the file tools an ambiguous bare number is refused. A timeout, a truncated page or a byte-scan candidate is not a proved result.

## When the file tools are not enough

`prepare action=plan exe=<path> target=<name>` previews the work without starting it (about 2 KB). `prepare exe=<path> target=<name>` starts a durable job: seconds for a small PE, possibly hours for a large one, so start it only when the task needs analysis. Its reply's `next` is the poll, `job id=<id>`; a finished job's `next` is the first query. `prepare action=adopt path=<.gpr or folder> exe=<path> target=<name>` registers an analysed project in place, without copying or importing. Never re-import a binary to answer a query.

Option details are on demand: `backend action=help options={"topic":"<name>"}` returns one section, such as `type_edit`, `trace` or `spawn`; without a topic the reply is about 10 KB. `backend action=inspect` shows what is installed, and `backend action=install` starts a job that installs engines only, never other MCP packages. The analysis engine is Hydra Engine (a Ghidra fork); stock Ghidra is neither used nor needed, and a stock-Ghidra setting in the config or environment is ignored (`backend action=inspect` lists it under `ignored`). There is no GUI: Hydra Engine is headless only.

`ghidra_run` runs a trusted script for what no query action covers: its changes are rolled back and never saved, but while it runs, other clients can see them. Scripts that drive Hydralysis use `hydralysis call <tool> --args '<json>'`, which prints one JSON envelope.

## Editing analysis alongside other agents

Edits are serialized (no corruption was seen in the tests listed in docs/ci.md), and `expect_revision` is mandatory on each. An edit refused with `stale_view` recorded nothing: its `next` is the rebase. **Agent identity.** Pass a distinct `options.as` for each editing sub-agent: without it every sub-agent of one MCP server process shares the process default view `<client name>@<boot id>` (it is not the `shared` view), sees the others' unpublished edits, and is protected from overwriting them only by `expect_revision` and the subject-aware rebase, which is conflict control and not isolation. An agent without a view reads the sealed master; `HYDRALYSIS_AGENT_ID` keeps one id across restarts, and `status show=views` lists the orphaned views a restarted server can adopt with `options.as`. A one-shot `hydralysis` command is a new agent: every invocation is a new process with a new default id `cli@<boot id>`, so an edit made by one command is not read by the next one (it reads the master and lists the earlier view as `adoptable`). Scripts and people who edit through the CLI or `hydralysis call` must set `HYDRALYSIS_AGENT_ID` or pass `options.as` on every call to keep one view across invocations.

## Live memory policy

`runtime` `write` and `watch` are fixture-only unless the owner lists the exact build in `runtime_authorized_targets` with bounded ranges; a refusal carries a code such as `[not_authorized]`, and the supported path for any other build is the static `writes` action plus a live probe (docs/runtime-memory-policy.md). CPU stepping is unavailable.
