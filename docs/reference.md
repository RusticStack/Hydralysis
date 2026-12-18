# Reference

How Hydralysis behaves in detail: setup, questions, edits, runtime sessions, the tool catalog and the limits. Start with the
[README](../README.md) for what it is and how to install it, and with [clients.md](clients.md) to register the MCP server.

## Set up

Select a data directory with no dot-prefixed path components using `HYDRALYSIS_ROOT`, or set `root` in `hydralysis.local.json` in the per-user Hydralysis folder (or the file `HYDRALYSIS_CONFIG` names). The working directory is never searched for a configuration, so every harness launch gets the same root; `hydralysis environment init` writes that file, `describe` and `doctor` report the root, configuration, engine release and file system without starting a JVM, and the same one-line banner is on stderr when the MCP server starts. The default is per user: `%LOCALAPPDATA%\Hydralysis`. Any drive is accepted; a machine that keeps data off some drives says so with `forbidden_drives` in the config or `HYDRALYSIS_FORBIDDEN_DRIVES=C:,D:`.

```text
hydralysis backend inspect
hydralysis backend install
hydralysis job <setup-id>
```

`backend install` is a background job that installs the pinned Hydra Engine release and its client (the README names the version) privately under the root, verifying each archive's full SHA-256 before extraction, and finds or installs a full JDK. It needs no administrator rights and changes no machine settings. Existing installs are used when `hydra_dir`, `hydra_client` and `java_home` name them.

## Prepare a program

An analysed project is adopted where it is, with no copy and no import:

```text
hydralysis prepare --adopt C:/re/MyGame --exe C:/games/MyGame/MyGame.exe --target mygame
hydralysis prepare --adopt C:/re/MyGame/MyGame.gpr --sha256 <full build hash> --program MyGame.exe --target mygame
```

The path may be the `.gpr`, its folder or a parent. The program's stored executable hash and analysed flag must match the build before it is registered. A project saved by an older Ghidra opens with its upgrade done in memory only; the files on disk are not touched, and other tools can keep reading them.

A fresh executable is analysed once, as a job:

```text
hydralysis prepare --exe C:/binaries/sample.exe --target sample --plan
hydralysis prepare --exe C:/binaries/sample.exe --target sample
hydralysis job <prepare-id>
hydralysis job <prepare-id> --action cancel
```

`--plan` performs no import, download or job creation. `prepare` reports stages, logs, failure, timeout and cancellation; identical builds reuse one result. Known wrapper sections such as `.bind` and UPX block preparation with `needs_unwrapped_artifact`. Hydralysis does not launch or unpack the program for you. Entropy alone is a warning, not a packing verdict.

## Ask bounded questions

```text
hydralysis inspect --exe C:/binaries/sample.exe rva:0x1000
hydralysis ghidra-query --target sample rva:0x1000
hydralysis ghidra-query --target sample va:0x140001000 --action dossier
hydralysis ghidra-query --target sample --action functions --contains Render --limit 20
hydralysis ghidra-query --target sample --action functions --cursor <next_cursor>
hydralysis ghidra-query --target sample --action trace 0x140001000 --options-file trace.json
hydralysis backend help
```

PE tools accept `rva:` or `va:` prefixes; ambiguous bare addresses are refused. Saved-analysis queries accept the same prefixes and interpret bare addresses as VAs. Their replies include the analysed image base and full executable hash. Cheap byte-based callers/xrefs (no engine) remain candidates; engine queries use the decoded listing and references.

Query actions:

- Reading: decompilation, function ranges, paged functions/xrefs/types, type layouts, recovered variables, dossiers, basic blocks, high p-code, decoded-listing scans.
- Address maps: import cited, build-specific name/hash-to-RVA maps and resolve them through the same address tools. See [address maps](address-maps.md).
- Value flow: `trace` follows a p-code value backward or forward. It goes through memory: stack slots, stores to a field, out-parameters. It also goes into callers and callees, cheapest path first. `brief` returns only the constants, stops and memory edges it reached. Every step cites its instruction and operation.
- Virtual calls: `vtables` names the tables and slot that hold a function. `vcalls` lists the call sites of a slot offset and can verify each receiver on p-code.
- Field writes: `writes` lists the direct stores to a field offset and says what it does not cover.
- Missed code: `orphans` pages through decoded instructions that no function contains, with what refers to each run's start. Cite one in a `function_create` correction.
- Two builds: `diff` proposes function matches and hook-table candidates as a job. Review correspondence independently before using the destination bytes in a hook table; see [cross-build transfer](crossbuild-transfer.md).

Traces report unknown aliasing, indirect calls and runtime reachability; they do not prove source types or feasible paths.

Function/xref/type pages and scans disclose truncation and continuation. Default decompiler output is capped at 32,000 characters. Each query runs contained: its changes are rolled back and never saved, but while it runs, other clients can see them. The engine's read actions do not modify the program. Queries have a 30-second default deadline, capped at 300. The engine stops after `hydra_idle_s` idle seconds (default two hours) and keeps programs warm for `hydra_keep_warm_s`.

## Correct the analysis

`type_edit` records cited structures, prototypes, local types, function names, data labels, comments, data definitions and exact-byte-checked function definitions. Batches take up to 200 edits, including a JSON file, and roll back as a unit. `import_types` loads a whole type corpus (JSONL, see [type corpus](type-corpus.md)) as one job and one revertible step. `expect_revision` is mandatory on every edit and revert (see Concurrency policy below).

Edits are bound to the build's hash and applied to a working copy forked from the analysed project. Every agent edits in a view of its own. The view of a call is `(lineage, agent id)`: the agent id is `options.as` when the call carries it, otherwise the process default `<MCP client name>@<boot id>`, where the boot id is 16 random hex digits generated when the server process starts (set `HYDRALYSIS_AGENT_ID` to keep one id across restarts). An agent without a view reads the sealed master, and its first edit creates its view (`view_revision` 0); `options.scope:"master"` reads the master even when the agent has a view, and `options.view:"shared"` names the collaboration view that anyone can use explicitly. Callers that present the same agent id share one view, including every sub-agent of one MCP server process that passes no `as`: they see each other's unpublished edits, and `expect_revision` with the subject-aware rebase keeps one from overwriting the other. That is conflict control, not isolation; a harness that starts editing sub-agents must pass a distinct `options.as` for each. Isolation holds between distinct agent ids and between distinct processes, and is shown by the tests, not promised beyond them. A restarted server has a new default id; the orphaned view of the old one is listed as `adoptable` in its first reply and re-attached with `options.as`. **A one-shot `hydralysis` command is a new agent**: every invocation is a new process with a new default id `cli@<boot id>`, so an edit made by one command is not read by the next one (it reads the master and lists the earlier view as `adoptable`). Scripts and people who edit through the CLI or `hydralysis call` must set `HYDRALYSIS_AGENT_ID` or pass `options.as` on every call to keep one view across invocations. `ghidra_query action=status options.show=views` lists the views, and an idle view is closed (its records stay in the store and a later call replays them, answering once with `view_rebuilt`). Every edit needs the revision reported by status (`view_revision`). Views isolate annotations, not access. The working copy is a cache and nothing saves it: an edit is written to the store before it is acknowledged, and a change the engine lost with a restart is replayed from the store at the next query. The store is flushed and sealed; no power-loss test has been run. `revert` removes overlays in one step by rebuilding the working copy.

**Durability.** Corrections persist in the overlay store under the data root (bound to the build's hash, written atomically, kept across restarts) and are replayed into the working copy. The analysed project itself is never written: nothing yet commits those corrections back into it. `type_edit` with `kind=commit` writes the pending records of a view into a new generation instead, a verified copy in the Hydralysis root with a re-hashed backup of the generation it started from; `commit_revert` returns to the generation before. A commit asks for `confirm_one_way_upgrade`, because an older engine may not open the new generation. Generations, backups and views are never removed automatically; `backend action=backups` lists, verifies and, with `confirm:true`, removes them (see [versioning](versioning.md#upgrade-and-backup-policy)).

**Concurrency policy.** Several agents can work on several projects (tested with up to 4 clients). Writers are serialized, and no corruption was seen in the tests listed in [CI](ci.md); that is a test result, not a guarantee. Hydralysis takes a per-view lock (waiting at most 30 s, then answering a structured `busy`) and the engine holds the program's exclusive lock while one edit applies, so simultaneous edits are applied one at a time. Serialization alone would let the last writer win, so detection is mandatory:

- **Shared view: `expect_revision` is mandatory** on every `type_edit` and `revert`. Leaving it out is an error that names the current revision, so the agent can retry. `view_revision` is in every `status`, edit and revert answer.
- **Stale revisions are subject-aware.** The overlay store keeps a journal of what each revision touched (an address, a struct path, function structure; a type import touches everything). If no edit after your revision touched your edit's subject, it is rebased onto the current revision and the answer says `rebased: true` with `subjects_changed_since`. Otherwise it is a conflict with `current_revision`, `latest_editor` (who and when), `subjects_changed_since` and `overlapping`. Subjects are addresses and type paths; a dependency between them (an `apply` of a struct someone else redefined) is not tracked. A store written before the journal existed, or a journal older than its 1024 newest entries, cannot prove independence and conflicts.
- **An edit that races a publish is the client's to rebase.** When another view publishes a generation, a view that holds records on the older one is stale. Before an edit Hydralysis rebases such a view once by itself, and only when that rebase is clean (no record conflicts with the head); otherwise, or when a publish lands between that rebase and the edit, the edit is refused with `stale_view` (`stale: "master_generation_changed"`), naming the generations and the views that moved the head (`editors`). Nothing was recorded. This is the contract: the client rebases, with `ghidra_query action=type_edit options.kind=rebase` and the `expect_revision` given in the refusal's `next` (resolving any `conflicts` it lists with `take_mine` or `keep`), and then sends its edit again with the revision the rebase answers. Hydralysis never retries an agent's edit on its own.
- **A stale view keeps reading its own base generation.** Reads of a view behind the head are never refused with `stale_view` and never answered from the head: the view's working copy (rebuilt when it is lost, evicted or out of step) is always built from the generation the view is based on plus its own records, and a view without pending records reads that generation. Only a rebase moves a view to a newer generation. If the base generation's folder is gone (removed with `backups remove`, or no longer the sealed folder its log line names), the read is refused with `base_unavailable`, whose `next` is the rebase call.
- **Sharing results.** `type_edit` with `kind=publish` makes a view's edits the new generation that others read; agents that work on the same annotations at once can name the shared view (`options.view:"shared"`) and follow the policy above.
- **Cost is attributable.** A work-copy build reports `last_sync.phases_ms` (`master_open`, `fork`, `copy` (the engine's clone or copy time, part of `fork`), `base_upgrade`, `open`, `replay`, `total`; whole milliseconds, field names stable), so a slow named-view first edit can be traced to a phase. The shared base is keyed by master revision and engine release (`hydraVersion` and `ghidraVersion` from `hello`); the engine does not report a database format number, so the release stands in for it, and a base built by an unrecorded release is rebuilt once.

**Limits today.**

- Native commands stay in the quick lane while imports and analyses run in the long lane. Questions asked through Hydralysis use the quick lane; `ghidra_run` scripts and exports use the long lane, where a full lane delays them. Readers of the program being analysed wait for its lock.
- Each program and project has its own lock. They share the daemon's lane slots and import gate, so enough long work anywhere can delay a save or fork elsewhere.
- A disconnected client's requests are cancelled and its uncommitted changes rolled back when its running request ends. A request waiting for a program lock stops waiting; a script that ignores cancel keeps its place until the script ends.
- An import waits in the import queue; at the front it still needs a long slot and fails `busy` after `wait` (10 s default).
- `cancel` stops requests waiting for a slot or a program lock, and cooperative scripts; it does not end the overlay lifecycle waits (open, rebuild, drop, promote of an overlay), which are untimed.

[The protocol](https://github.com/RusticStack/hydra-engine/blob/main/Ghidra/Features/HeadlessSession/PROTOCOL-3.md) and `backend help` describe the options.

`ghidra-query --target sample --action export --options-file export.json` writes a durable JSONL artifact. Use `job <export-id>` for status/cancel and `{"resume":"<export-id>"}` to continue the same selection. Resume refuses changed builds, source analysis, implementation or overlays. See [export options and limits](exports.md).

## No GUI

There is no GUI. Hydra Engine is headless only; projects it writes cannot be opened by Ghidra 12.2 or 12.1.4. Other processes can read a project directory the engine is not using; record corrections through `type_edit`.

## Measured, not promised

Numbers here come from the owner's KotOR baseline and depend on the function and the machine; treat them as examples, not guarantees. The baseline corpus is KotOR 1: `function_counts` total 8,966, internal 8,616, thunks 60. A warm decompile measured 0.7-2.1 ms for a 1-byte function and 35-45 ms for a 6.7 KB function: native decompile about 1 to 45 ms by function size; through Hydralysis about 25 ms on a small program and about 60 ms on KotOR (single runs). The tool counts in [the tool mapping](tool-mapping.md) are sourced there, with what is still unverified marked.

**System requirements.** What the engine and the semantic trace need, with the reference machine (Intel Core i7-13700KF) and the recorded runs behind each row, is in the engine README: [System requirements](https://github.com/RusticStack/hydra-engine#system-requirements). It lists the minimum, reference, recommended and optional-capability requirements (capture with the kernel ETW consumer needs an elevated process), the support matrix, and how a smaller machine is refused or answered with an explicit partial result rather than different evidence.

## Verify runtime evidence

```text
hydralysis prologue --exe C:/binaries/sample.exe rva:0x1000 --expect "48895C2408"
hydralysis prologue --exe C:/binaries/sample.exe --checks-file hooks.json
hydralysis backend install --component runtime
hydralysis backend help --component runtime
hydralysis runtime attach --options-file attach.json
```

A prologue table opens one PE and reports all rows; any mismatch fails the CLI/MCP result. A row may list accepted alternatives. Compact, spaced, comma-separated and escaped hexadecimal forms and `??` wildcards are accepted. Legacy `offset/prologue/names` rows require explicit `--offset-kind rva|va` unless already prefixed.

`runtime` needs nothing installed: the executable injects its own agent library into an x64 or a 32-bit target (`backend install --component runtime` answers `ready`). It supports verified attach/spawn (with working directory and environment), modules/threads and bounded reads. A read can be decoded with a layout or one of the target's analysed types. They also support observations and cooperative breakpoints with registers, arguments, return values and backtraces.

Probes:

- `capture` copies and decodes arguments and the memory they point to. On 32-bit targets `convention` (`thiscall`, `fastcall`) maps the arguments, and a capture can name a register instead (`ecx`, or `xmm0`..`xmm15` for x64 float arguments).
- `sample` summarizes a per-frame call per time window instead of sending one event per call.
- `patches` compares live code with the file and decodes a detour another tool installed. `accept_patch` probes past it.

Hooks require the module's full hash and **matching exact live bytes** before installation. Wildcards and unrestricted injected scripts cannot bypass that gate. The client that spawned or attached owns the session; others may look but not drive it, and one executable has one driving session. `runtime_lock_check` names a project's own lock command, which is asked before a spawn or attach. Continue, unload and detach release instrumentation; abandoned breakpoint pauses have a watchdog. This backend does not supply CPU instruction stepping. `runtime write` (compare-and-swap with undo) and `runtime watch` (hardware data watchpoints with a verified disarm) are **fixture-only by default**; an owner can authorize one named build with a declared, bounded address range in the `runtime_authorized_targets` setting, and a watch then also needs that build's conformance stamp (a `watch-stamps` record; no tool of this release writes one, see the policy). A build with no entry is refused with a coded reason; its supported path is the static `writes` action plus a live store probe. See [docs/runtime-memory-policy.md](runtime-memory-policy.md).

## The tool catalog

| MCP tools | Purpose |
| --- | --- |
| `fingerprint`, `imports` | Identity, packing triage and tables (imports with their IAT slots); fingerprint `detail=sections\|exports\|functions` |
| `inspect`, `disasm`, `function`, `bytes`, `strings`, `xrefs`, `callers`, `callees` | Cheap PE evidence |
| `sigscan`, `prologue` | Locate candidates and verify bytes/tables |
| `evidence_add`, `evidence_list` | Claims with mandatory sources, attributed to their client, grouped by subsystem, superseded rather than deleted |
| `backend`, `prepare`, `job` | Setup, adoption, explicit analysis once, progress and recovery |
| `ghidra_query`, `ghidra_run` | Saved analysis, overlays, diffs, exports and deliberate scripts |
| `ida` | Your installed IDA Pro 9, one process per database, for PE, ELF, Mach-O and raw images: open/close, functions, decompile, disassembly, xrefs, strings, types, scripts, edits (rename, comment, patch, set_type, define, save) and an offline search of IDA's Python API |
| `runtime` | Controlled local runtime sessions |
| `trace` | Ask what a program did, from a recorded or live semantic trace: bounded, cited answers with revision and coverage gaps; `start` and `stop` capture through `runtime` |

The CLI retains `sections`, `exports`, `ghidra-scripts` and `ghidra-jobs` aliases. They are not advertised as additional MCP tools. The catalog has regression budgets for tool count, total JSON bytes and individual schemas: 22 tools in about 14 KB of schema (14,332 bytes as the catalog test counts them; the limit is 25,600). `rust/crates/hydralysis-mcp/tests/claims.rs` checks these numbers against the catalog. Listings say whether more exists and where to continue, and a refusal names the next call ([what an agent can rely on](tool-mapping.md#what-an-agent-can-rely-on)). [Client setup](clients.md) explains registration, the terminal path and scripting (`hydralysis call <tool> --args`). No client configuration or other MCP registration is changed automatically.

`ida` is optional: every other tool works without IDA. It needs IDA Pro 9 with IDAPython and the Hex-Rays decompiler, and finds the installation itself (the `IDADIR` variable, IDA's own `ida-config.json`, then `Program Files`); `ida action=install options={"ida_dir":"C:/IDA Pro 9.5"}` names another one, and `ida action=status` shows which is used. Name the program with `target`, `options.exe` or `options.idb`: every action opens the database itself. A database that lies beside the program is used; otherwise a new one is made and kept under the data root (`ida/db`). The first analysis of a large program takes minutes: the answer then says `state: analyzing`, IDA goes on in the background, and `action=open` again waits for it. An analysis that has started is finished and saved even if the client ends. One IDA works on a database at a time; an idle one is closed when another agent asks for the same database. A database you have open in an IDA window is used through that IDA window once `ida action=install` has put the Hydralysis plugin in your IDA plugins folder (`ida action=status` reports it as current, stale or missing): requests run on IDA's main thread, `close` leaves that IDA window open, and `reanalyze` is refused there. Without the plugin such a database is refused as busy. A program that is not a PE opens the same way; a raw image takes `processor`, `loader` and `base` (IDA's `-p`, `-T` and `-b`) on the call that makes its database. `ida action=databases` lists the databases the server has open, and while only one is open, a call that names none is about that one.

`script` runs IDAPython with `readonly` on unless you set it to false: changes are rolled back. A script gets `db`, the [ida-domain](https://github.com/HexRaysSA/ida-domain) `Database` of the open database, when IDA's Python has that package; `session` names a namespace that keeps what earlier scripts of the same session defined. `ida action=reference query=...` searches the signatures and documentation of IDAPython and ida-domain offline, from an index built once per IDA installation. Edits have their own actions, each checked before it is made: `rename` (with `local`, a local variable in the function's pseudocode), `comment`, `patch` (hex bytes; with `expect`, nothing is written unless those bytes are there; `revert` puts the original bytes back; the reply shows before, after and original), `set_type`, `define` (function, code, data, string or undefine) and `save`. Each one drops the cached C of that build, and renames, comments and types reach Hydra like the changes below. Renames, labels, comments and structs made with `ghidra_query action=type_edit` are written into the IDA database at its next `open`. Renames, comments and local types changed in IDA (by a script with `readonly` false, a type applied with `types`, or by hand in a window) are recorded in the shared change log and applied to Hydra before the next `ghidra_query` on that build, as edits of the asking agent's view: the reply says what in `ida_sync`, and a struct keeps every field at its offset (IDA's go to `/ida/<name>`). `ghidra_query action=decompile options={"engine":"both"}`, or `ida action=decompile engine=both` for a registered target, shows both versions of a function, decompiling it in IDA first when IDA has not; `action=diff options={"rvas":[...]}` lists where the engines disagree on what has been asked of each engine before. Every answer carries the binary `sha256`, `engine="ida"`, the IDA version and RVA-based citations; decompile answers are cached by `(sha256, RVA, revision)`. `worker_command` replaces the built-in worker with a program of your own that speaks the newline-JSON protocol of `hy-ida`. `backend action=help options={"topic":"ida"}` lists every argument.

`ghidra-run` is an escape hatch for deliberate trusted local scripts. The script is staged into Hydralysis's script folder and runs contained on the warm engine: its changes are rolled back and never saved, but while it runs, other clients can see them. Scripts that use the headless API run unchanged; extensions that need an interactive window do not apply. Engine containment does not stop a script from writing other files. Use the query actions for routine work.

## Limits

[Verification on fixtures](verification-fixtures.md) describes the programs with known answers each capability is checked against; [the golden harness](golden-harness.md) is the decompiler-diff gate for engine changes.

Hydralysis covers native PE inspection and saved analysis. It is not a replacement for every upstream Android/browser/firmware feature. Runtime stepping, watchpoints on builds the owner has not authorized (see [docs/runtime-memory-policy.md](runtime-memory-policy.md)), graphics debugging, automatic unpacking and universal type recovery remain outside the implemented contract. Games that need protocol or engine work still require their own implementations; those do not become game-specific server tools. No finite test corpus establishes that a remaster or multiplayer framework can be completed automatically.

**Limits with the pinned engine.** The engine's [module README](https://github.com/RusticStack/hydra-engine/blob/main/Ghidra/Features/HeadlessSession/README.md) lists every limit of the engine and its protocol. The ones this client owns or sees first:

- **A trace report reads at most 200,000 events of a session.** A longer session is cut there and the reply says so: `events_cut` gives the events read and left and the last one read, `bounds.truncated.events_cut` counts the rest, and its `next:` says how to narrow the question (`options.kinds`). A report or a pairing too large for one reply comes in pages: `truncated` and `next_cursor` (passed back as `options.cursor`), with `page.of` giving each list's length; a cursor of a report that changed since is refused as `stale_cursor`.
- **History is capped.** A store with 4096 pending records, or 20 MiB of them, takes no further edit until some are committed (a subset commit works) or exported as a bundle; pending records are not compacted and nothing is dropped automatically.
- **An append log has no rotation yet.** `CURRENT.log` and `backups.log` are read in full by the lineage open, `verify` and the doctor (linear in their size, one line per commit or backup).
- **A stalled call is bounded, not stopped.** The deadline sends `cancel`, then abandons the connection, and the engine releases the dead client after its grace period (`cleanupGraceS + abandonWaitS`). A script that never polls for cancellation still runs to its own end.
- **A leave can stall other readers of a program.** When the owner or a writer of an open program leaves, its release queues the program's exclusive lock, for a bounded time. A plain reader's leave takes no exclusive lock. The stall is a visible `busy`, not a hang.
- **The `lane:"quick"` hint is trust-based.** The engine's `query` polls for cancellation; a user script that claims `quick` is not policed, and one that never polls keeps its quick slot past its timeout.
- **Bulk edits have no per-subject `before`** (`import_types`, `import_archive`); drift is detected by the input hash. A struct and a prototype that uses it are different subjects, and a subset commit (`only`) can ship an edit without the pending struct it uses: subset commits have no semantic dependency tracking.
- **`Revision.of` is metadata for large files** (size and modification time above 1 MiB): it shows that the saved state is the same, not that the bytes are intact; integrity is the manifest hash.
- **A backup verifies the bytes it reads back through the OS cache after a flush**, not the media. Re-hash with `backend --action backups` (verify) and keep an independent copy.
- **The upgrade gate and the backup check are guards against accidents**, not a security boundary: a local process with the engine's rights can forge a manifest.
- **`private` script isolation reads the stored file**, not unsaved edits; in `shared` isolation `attemptedChanges` is program-wide. An ETA is a rough estimate (`null` without history, or when a long job dominates the lane).
- **Platform.** Windows x64 and JDK 25 only; no Linux or macOS claim is made. Copy-on-write is ReFS only (a full copy on NTFS), and nothing about ReFS is tested: NTFS is the release file system. A clone is not protection against the loss of the volume. There is no power-cut test: durability rests on flags, process kills and torn-file tests.
- **Numbers.** The measurements behind the design are single runs or a handful on one machine under other load, on KotOR only; they do not transfer to a much larger program.

Tool counts: Hydralysis registers 22 tools (counted from the executable's catalog, `rust/crates/hydralysis-mcp/catalog.json`). The two figures it is compared with, 30 GhidraMCP tools and 207 for the `reverse-engineer-anything` skill, are third-party figures that were not reproduced; see [the tool mapping](tool-mapping.md) and [the dated table](tool-mapping.md#owner-reported-third-party-figures-2026-10-28). One MCP process sizes its lanes from the CPUs the OS grants it (its affinity, not the machine's count): the engine lane accepts 2 calls per CPU, at least 8 and at most 24 outstanding calls, each on its own thread; `ghidra_run` and `prepare` have their own long lane of 8, so they never hold up queries; together the two engine lanes stay within the engine's 32 parallel requests per connection. The offline lane runs 4 to 16 workers. The next concurrent call on a full lane from one client gets `Server busy` with `retryAfterMs=2000`, by design: retry it, or wait for a result. A `notifications/cancelled` stops a call that is waiting on the engine in this process (`ghidra_run`, `ghidra_query`, `job` and `backend` engine calls): `cancel` is sent, and after a 5 s grace the call returns and frees its slot. `prepare` (its import runs in a subprocess), offline tools and runtime requests run to their end and hold their slot until then. Either way, as MCP says, the cancelled request gets no reply.

## Names kept from RusticRE

Hydralysis was called RusticRE before 0.5.0. The engine daemon's instance id and the client attribution prefix are still `rusticre`,
so a daemon that is already running is reused, and `RUSTICRE_*` variables and `rusticre.local.json` are read when the
`HYDRALYSIS_*` one is absent. `backend inspect` lists each old name it used under `deprecated`.
