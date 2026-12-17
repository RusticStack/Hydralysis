# Register the server

The release is one file, `hydralysis.exe` (Windows x64, `cargo xtask dist` builds it): the command line and the MCP server in one
Rust executable with both agent libraries embedded and a static C runtime. It needs no Python and no Visual C++ redistributable, and
runs from any folder:

```text
<folder>\hydralysis.exe mcp
```

On first use of the runtime it writes the agent library it injects to `<data root>\unpacked\<sha256>\` and checks that hash before
every injection.

From a checkout, `cargo xtask dev` builds a development copy (the agent libraries beside it instead of embedded):

```text
<checkout>\target\release\hydralysis.exe mcp
```

Set `HYDRALYSIS_ROOT` to a dot-free directory on your development drive for private engines, prepared projects, evidence and logs. Existing target configuration is optional: `prepare` registers a fresh executable after its explicit one-time analysis. `HYDRALYSIS_CONFIG` can still select a JSON file for existing projects.

Use a Hydralysis-only profile for the covered workflow: setup, initial preparation, saved analysis, cited overlays, bounded flow and verified runtime evidence. Keeping REA and two Ghidra servers enabled still loads their catalogs; adding a small server does not remove that cost. No client settings are changed by Hydralysis. Review [capability limits](reference.md#limits) before removing a fallback you still need.

The server is named `hydralysis`, so a harness that prefixes tool names with the server name shows `mcp__hydralysis__prepare`, `mcp__hydralysis__ghidra_query` and so on. A registration under the earlier name, `rusticre`, must be made again under the new one, with any allow-list, hook matcher or prompt that spells `mcp__rusticre__`.

For a client that accepts the common `mcpServers` configuration shape:

```json
{
  "mcpServers": {
    "hydralysis": {
      "command": "<folder>/hydralysis.exe",
      "args": ["mcp"],
      "env": {"HYDRALYSIS_ROOT": "<data root>"}
    }
  }
}
```

The server speaks newline-delimited UTF-8 JSON on stdio; legacy framed input gets a framed reply. Diagnostics stay off stdout. Tool errors do not close the session, and control messages remain responsive during bounded tool work. Oversized answers explicitly report truncation; narrow the query or page it.

In a client with no MCP connection, use the same operations from its terminal:

```text
hydralysis ghidra-query --target sample 0x140001000
hydralysis inspect --exe C:/binaries/sample.exe rva:0x1000
hydralysis prepare --exe C:/binaries/sample.exe --target sample --plan
hydralysis prepare --exe C:/binaries/sample.exe --target sample
hydralysis job <prepare-id>
```

Install or reference this repository's `skills/hydralysis/SKILL.md` in that client's agent guidance so the short command is discoverable. Prefer `ghidra-query` over hand-written headless Ghidra runs: CLI, MCP and scripts share one warm engine. Use `--options-file` for trace/edit/runtime JSON and bulk work. In Qoder, explicit preparation/export commands can run later without changing the MCP catalog or importing per query. `sections`, `exports`, `ghidra-scripts` and `ghidra-jobs` are CLI aliases; use fingerprint detail and `job` in MCP.

Restart the client after the edit. A session that is already open keeps the tool list it started with.

## From scripts

Scripts call the same operations through the JSON command instead of reimplementing PE reading or prologue checks. It goes
through the dispatch the MCP server uses, so names, arguments, bounds and refusals are the MCP contract. It prints one envelope
and exits 0 or 1:

```text
hydralysis call prologue --args-file checks.json
{"ok": true, "result": {"fingerprint": {...}, "rows": [...], "matched": true}}
{"ok": false, "error": "ValueError: prologue table build SHA-256 mismatch; no rows verified"}
```

```powershell
$answer = hydralysis call bytes --args '{"exe": "D:/Game/bin/x64/Game.exe", "address": "rva:0x1000", "size": 16}' | ConvertFrom-Json
if (-not $answer.ok) { throw $answer.error }
```

## The MCP server

`hydralysis mcp` speaks stdio MCP (initialize, `tools/list`, `tools/call`, ping, cancellation, the fast/engine/long lanes, the
128 KiB output cap and the error envelopes) and advertises the catalog in `rust/crates/hydralysis-mcp/catalog.json` (its epoch, hash
and bytes), which the executable embeds. That file and `help.json`/`cli_help.json` beside it are edited by hand and versioned with
the executable; `rust/crates/hydralysis-mcp/tests/tool_mapping.rs` checks that the catalog's hash is the hash of its tool table.

Every tool is native: `fingerprint`, `imports`, `disasm`, `inspect`, `xrefs`, `callers`, `callees`, `function`, `bytes`,
`strings`, `sigscan`, `prologue`, `evidence_add`, `evidence_list`, `ghidra_query` (with `export`), `ghidra_run`, `ida`, `runtime`,
`trace`, `backend`, `prepare` and `job`. An input the readers do not model exactly
is refused with `NotImplementedError` and changes nothing. `rust/crates/hydralysis-mcp/tests/mcp_differential.rs` holds the server to
recorded reply bytes (`tests/recordings/`).

Measured on one machine (kernel32.dll as the fixture, NTFS): process start to the `initialize` reply 9 ms (median, n=75), a warm
`imports` 2.1 ms, `strings` 5.4 ms, `disasm` 1.8 ms; `evidence_add` about 117 ms, because the durable write dominates it. Private
memory per agent: 1.1 MiB after `initialize`, 2 MiB after a session that calls each file tool once. Not covered: engine calls, a
cold file cache and a client's own overhead.

Building it needs a C compiler as well as Rust: the tools link capstone and SQLite.

| Variable | Meaning |
| --- | --- |
| `HYDRALYSIS_MCP_BIN` | the executable the test suites drive (default: the `cargo xtask dev` build) |
