# Changelog

Hydralysis follows the version policy in [docs/versioning.md](docs/versioning.md): which release pins which
engine, what 0.x means, and how to roll back a pin. Every release states only the claims whose tests pass.
Nothing here is a tag: a release is tagged by the owner.

## Unreleased

- The limit on the size of the tool list rises from 14,336 to 25,600 bytes, so new tool arguments can be declared in the schema.

## 0.12.0

Released 2026-12-18. This release (0.12.0) pins Hydra Engine `12.3-hydra.8` (protocol 3), as 0.11.0 does. The tool list changed (catalog
epoch 10): replace `hydralysis.exe`, restart your MCP client, and run `ida action=install` once so that the IDA window plugin is current.

### Added

- **Edits by name in `ida`.** `rename` (with `local`, a local variable in the function's pseudocode), `comment`, `patch`, `set_type`,
  `define` (function, code, data, string or undefine) and `save`. A patch with `expect` writes nothing unless those bytes are there, and
  every patch replies with the bytes before, after and in the original file; `revert` puts the original back. Each edit drops the cached
  C of that build, and renames, comments and types reach Hydra through the change log, as edits in IDA already did.
- **`ida action=reference`.** Searches the signatures and documentation of IDAPython and ida-domain offline, with no database open. The
  index is built once per IDA installation.
- **Scripts get `db` and sessions.** A script sees `db`, the ida-domain `Database` of the open database, when IDA's Python has
  ida-domain. `session` names a namespace that keeps what earlier scripts of that session defined.
- **`ida action=databases`.** Lists the databases the server has open, worker or IDA window. While only one is open, a call that names no
  program is about that one.
- **Any file IDA loads.** ELF, Mach-O and other formats open as PE files do. A raw image takes `processor`, `loader` and `base`, which
  become IDA's `-p`, `-T` and `-b` when its database is made.

The tool list grows to 14,332 bytes; its limit stays 14,336.

## 0.11.0

Released 2026-12-18. This release (0.11.0) pins Hydra Engine `12.3-hydra.8` (protocol 3), as 0.10.2 does. The tool list changed (catalog
epoch 9): replace `hydralysis.exe` and restart your MCP client. To work with a database open in an IDA window, run `ida action=install`
once and open the database in IDA again.

### Added

- **The `ida` tool describes itself.** Its description says what it answers and how, and its schema declares its arguments (`exe`,
  `target`, `address`, `engine`, `limit`, `cursor`, `contains`, `code`, `readonly`, `options`); the rest are in `backend action=help
  options={"topic":"ida"}`. The tool list grows to 14,121 bytes, and its limit from 13,312 to 14,336.
- **A database open in an IDA window.** `ida action=install` also puts a plugin in IDA's plugins folder (`status` reports it as current,
  stale or missing). An IDA window that opens a database with it lets Hydralysis work through that IDA window instead of refusing the database
  as busy: requests run on IDA's main thread, `close` leaves that IDA window open, and `reanalyze` is refused there.
- **Changes cross between IDA and Hydra.** Renames, comments and local types changed in IDA (by a script with `readonly` false, a type
  applied with `types`, or by hand in a window) go to the shared change log and are applied to Hydra before its next `ghidra_query` on
  that build, as edits of the asking agent's view (`ida_sync` in the reply). Comments and structs made with `ghidra_query
  action=type_edit` now reach IDA too, as renames did. A struct keeps every field at its offset in both directions.
- **`decompile` with `engine=both` decompiles in IDA first** when IDA has not decompiled that function, so both halves are filled; a
  reason is given in `ida_error` when IDA cannot. `ida action=decompile engine=both` answers the same for a registered target.

### Fixed

- **A command piped to another program waited for the engine.** `hydralysis call prepare … | jq` returned only when the engine daemon
  it started went idle (15 minutes by default): the job worker passed the command's output pipe on to the daemon. Background workers, the
  engine and IDA no longer get the command's own handles.
- **A plugin copy of the IDA worker could serve before the database was open**, which an `ida` open reported as `no_digest`. A
  `no_digest` refusal now says what IDA had loaded, and an existing database that gives it is opened once more.

## 0.10.2

Released 2026-12-18. This release (0.10.2) pins Hydra Engine `12.3-hydra.8` (protocol 3), as 0.10.1 does. The tool list is unchanged (catalog
epoch 8): replace `hydralysis.exe` and restart your MCP client.

### Fixed

- **`ida` after another server ended.** A server that ends leaves its IDA to save the database. An open right after it could take that
  database for free and fail with "IDA ended before its worker started … Permission denied", and in Hydralysis's own folder it deleted
  files IDA was still saving. Each IDA now names itself beside the database (`<database>.running`) and an open waits for it; an IDA
  that cannot open a file of the database for a moment is started again, up to three times.
- **`ghidra_query` on a program whose function table cannot be read** refuses the question. It answered "no functions" and kept that
  answer until the file changed.
- **A `trace` footprint report over many paths and writes** holds the writes once instead of once per caused path, so it no longer needs
  memory for paths times writes. Its pages are the same.
- **The `trace` recorder** writes its `agent.seg.head` sidecar every 250 ms instead of every 20 ms (the last one, at close, as before).

## 0.10.1

Released 2026-12-18. This release (0.10.1) pins Hydra Engine `12.3-hydra.8` (protocol 3), as 0.10.0 does. The tool list is unchanged (catalog
epoch 8): replace `hydralysis.exe` and restart your MCP client.

### Faster

Same answers, byte for byte, measured on the shipped build against 0.10.0:

- **The instant tools on large files.** Repeated calls on a 319 MB DLL: 200 ms to 40 ms for most tools; `strings` with no match 1.6 s to
  77 ms (and 461 MB to 331 MB peak), `inspect` 441 ms to 57 ms, `xrefs` and `callers` about 320 ms to 48 ms. The sections are scanned in
  parallel, and the file's SHA-256 is known again from digests of its parts; every byte is still read on every call.
- **`ghidra_query`.** `functions` 137 ms to 10 ms (facts of one reply are written in one transaction), `data` 33 ms to 1.3 ms and `blocks`
  about 25 times faster (the tables they read whole are kept with the cached program), `status` 4.4 ms to 0.5 ms. Views with thousands of
  edits read their store in place, and merging records into a view is no longer quadratic.
- **`ida`.** A page of functions reads only that page (550 ms to 15 ms with its facts), `types` 300 ms to 7–36 ms, cached decompiles and
  `xrefs` about 3 times faster, and `strings` keeps the text it decoded.
- **`trace`.** Reports over 200,000 events take 3 to 8 times less time and a third of the memory; the recorder writes about 22% more events
  per second and drops fewer.

### Fixed

- **`trace` reports and `diff mode=pair` on real sessions.** A report too large for one reply came back as `reply_too_large`; it now
  answers a page of its head with every count and verdict, says what was cut, and gives `next_cursor` to page through every row. A cursor
  from a report that changed since is refused. A session longer than the 200,000 events a report reads says so (`events_cut`) instead of
  answering as if whole.
- **A rebase under a path with a short (8.3) name** no longer takes its own folder for another rebase's.
- **A publish that was cut short is finished again.** After a crash between the new generation and its log line, the next repair settles the
  publish before it reads the project, as 0.8.0 did. 0.9.0 and 0.10.0 left that step out.
- **`ghidra_query action=type_edit` checks the options of a recorded edit again** before it writes the record.
- **A view rebase takes the lane lock, and rebase, merge and seal record who asked for them.**
- **Windows error texts are English on every Windows**, as they were before 0.9.0. They followed the display language.
- **An external IDA worker that stops answering is ended** at the time limit or when the call is cancelled. The call used to wait on.
- **A target that names its predecessor keeps that link** in `lineage` when it is configured again.
- **Instruction lengths.** A VEX instruction behind a prefix and a REX byte behind a legacy prefix were measured wrongly, so a prologue check
  could cut such an instruction in two.
- **A removed memory watch could stay armed on a thread.** The agent re-armed it from a list it had read before the removal, while the answer said
  the watch was clear; a detach after that could end the target. The two now take turns.
- **Recorder.** A memory watch that is removed delivers its pending hits first, and signed 8-bit and 64-bit samples keep their sign.
- The evidence bundle names the version that wrote it, and messages no longer name a Python worker.

### For contributors

- `cargo xtask golden capture` turns the file `GoldenExport.java` writes into a capture directory, which `golden diff` needs.
- `rust-toolchain.toml` selects the compiler CI uses, so a plain `cargo` builds and tests with it.
- `cargo xtask run-tests` is gone: it drove the Python suite. Use `cargo nextest run`.

## 0.10.0

Released 2026-12-17. This release (0.10.0) pins Hydra Engine `12.3-hydra.8` (protocol 3), as 0.9.0 does. The tool list is unchanged (catalog epoch
8): replace `hydralysis.exe` and restart your MCP client.

### Changes in 0.10.0

- **`ida` works with an installed IDA Pro 9, with nothing to set up.** The worker it needed is now part of the executable and runs inside
  `idat`. Hydralysis finds IDA itself, opens the database at the first question, keeps one IDA per database and saves it when it ends.
  Checked against IDA Pro 9.5: functions, decompile, disassembly, references, strings, types and scripts. IDA stays optional: every other
  tool works without it.
- **Long analyses.** An `ida` call answers `state: analyzing` after 45 seconds instead of failing, and the same call again waits on. A started
  analysis is finished and saved even when the client ends.
- **Several agents on one database.** An idle IDA is closed when another agent asks for the same database.
- **`ida` takes a `target`**, `options.exe` or `options.idb`, and a script no longer keeps IDA busy after its time limit.

### Fixed in 0.10.0

- `ghidra_query action=diff` between Hydra and IDA reported a disagreement for functions both describe alike: the two count a function's end
  differently, cut short prologues differently and name their sources differently. Names an engine makes up from the address are no longer
  compared, and callers only one engine was asked for are reported as missing, not as a count.
- `backend action=status` says `no_answer`, not `not_running`, for an engine that runs but is too busy to answer.

## 0.9.0

Released 2026-12-17. This release (0.9.0) pins Hydra Engine `12.3-hydra.8` (protocol 3). Hydralysis is now one Windows executable written
in Rust: no Python, no pip, no Java files of its own. The engine still needs a JDK 25, which is found or installed for you.

**Upgrading from 0.8.0.** Uninstall the Python package, copy `hydralysis.exe` anywhere, point your MCP client at
`hydralysis.exe mcp` and restart it once (catalog epoch 8). Then run `hydralysis backend install`. It uses the same data
folder (`%LOCALAPPDATA%\Hydralysis` unless you set another).

### Changes in 0.9.0

- **One executable.** `hydralysis.exe` holds the MCP server, the command line and both agent libraries. The Python package, its wheel, the
  `rusticre` script, `hydralysis.client` and the variables `HYDRALYSIS_IMPL`, `HYDRALYSIS_MCP`, `HYDRALYSIS_NATIVE` and
  `HYDRALYSIS_PYTHON` are gone. Script it with `hydralysis call <tool> --args '<json>'`. `hydralysis --version`,
  `hydralysis environment` and `hydralysis evidence-bundle` are new; `hydralysis mode` is removed.
- **The query code lives in the engine.** 12.3-hydra.8 brings the `query` and `create_project` commands that two bundled Java scripts used to
  supply. An older engine is refused with the install command to run. Answers and cached fingerprints are unchanged, and a user script may
  now be called `RusticQuery.java`.
- **Reads without Java.** `functions`, `types`, `xrefs`, `data`, `blocks`, `orphans` and `scan` are answered from the saved analysis when they can be answered
  exactly there, and by the engine otherwise.
- **The runtime tools are native.** The recorder and its agent are part of the executable; Frida is no longer used or installed.
  `runtime action=setup` is ready at once.
- **`trace` works end to end through MCP.** `stop` now stores the capture, and a failed `start` no longer leaves the program suspended.
  `start` and `stop` answer in about 1 KB (`options.detail=true` for everything). Import, rebuild, export and verify run inside the
  executable.
- **Paged PE listings.** `imports`, `strings`, `sigscan`, `xrefs`, `callers`, `callees`, exports and functions take a `cursor` and say when more
  exists. New: `fingerprint detail=functions`, a `pattern` for exports, `strings min_length`, and `name:` addresses.
- **Changed replies.** PE text output lost its third header line and `inspect` its repeated header. `strings` lists data sections first.
  `xrefs` recognizes every rip-relative operand, so it also finds callers of an import slot. `decompile` outside any function is refused.
  A refusal ends with `next: <call>` when one is known; a client that compares whole error texts must allow that line.
- **`ida` (new tool, experimental).** A connector for IDA Pro that needs a worker program of your own: none is included yet, and it has not
  been tested against a real IDA installation. Everything else works without IDA.

### Fixed

- `scan`, `data` and `orphans` ignored several options (`mnemonic`, `operand`, `regex`, `end`, `table`, `referenced_only`, the `data` cursor).
  Compared with the former Java query on 1,087 requests over two programs: no answer differs.
- `status show=queue` no longer reports a publish `done` before its view is settled.
- The engine launcher keeps the caller's `HYDRA_*` variables when it starts the engine outside the caller's job object.

The README is new; the details it held are in [docs/reference.md](docs/reference.md). Limits: Windows x64 only; see the README.

## 0.8.0

Released 2026-11-02. This release (0.8.0) pins Hydra Engine `12.3-hydra.6` (protocol 3), released 2026-11-02; the pin statements, version strings
and archive hashes were written by `tools/bump_hydra.py` from the published release zips.

Test runs for 0.8.0: unit plus engine-gated suite 2,020 of 2,020 against a locally assembled 12.3-hydra.6 install (the `final2` install, not
the `final2b` install the engine's last gates ran on, and not the published zip): 0 failed alone, 2 failed only under load and passed alone
(`test_trace_e2e.M1` failure-mode tests); two earlier runs of the same suite on the same install had 1 failed alone and 0 failed alone with
2 load-only failures, and the unit run `hyd-unit.log` had 3 failed alone (`test_durable.WriteGate`, `test_trace_extras.Watchdog`,
`test_views.Processes`); fixes followed (store-load cache, phantom budget gap, decompile job write gate, test readiness) and the suite was not
re-run on the final commit. `bump_hydra.py` was not run because the release zips do not exist yet. Details in `.github/local-test-record.json`
and the engine's `docs/release-notes-12.3-hydra.6.md`.

Not met or not run: the bare-loop trace overhead with every hit kept; aggregate counters (not built); hosted CI; reproduction of the
issue-6 overflow on the reporter's real binary; the soak on the final engine install.

Semantic trace (for 0.8.0, which pins engine 12.3-hydra.6; the version is bumped at release with `tools/bump_hydra.py`).

- New tool `trace` (the 21st; catalog epoch 3, schema budget 8,192 -> 9,216 bytes): start, stop, status, query, diff, explain, mark,
  export, check, import and resymbolize. Routed to the engine lane; export, import and resymbolize ride the long lane. Replies are
  bounded and carry counts, event ids, the revision and the coverage gaps. Offline: segment verify and JSONL import in Python,
  rebuild and export through the engine install's `hydra-trace.exe`.
- Evidence: source kind `from_trace` (session, event ids, revision); bundles gain `traces/<session>.json`.
  Trace limitation codes join the evidence catalog (underscored: `producer_lost`, `optional_hook_refused`, ...).
- `hydralysis.trace_canon`: Python twin of the TRACE-1 canonical JSON, record hash and segment framing, pinned to vectors.
- Vendored TRACE-1 schemas (`trace_schema/`) with a validator and a test that they equal the engine's.
- `hydralysis.profiles`: TOML profile loader, validator, build-bound hook verification, query modules; `docs/trace-profiles.md`.
- `trace_hashes` (FNV, CRC32, Murmur3, profile codecs, dictionary, interpretation revisions), `trace_bindings` (script/native
  tables), `trace_corpus_diff` (corpus diff and invalidation report), `trace_reports` (write survival, hook bypass).
- Runtime memory policy (GitHub issue #7): `write` and `watch` stay fixture-only by default (existing behaviour and tests unchanged). New owner-authorized mode: the local setting `runtime_authorized_targets` lists an exact build SHA-256 with its actions, a maximum size and bounded address ranges (module+RVA or absolute); the compare-and-swap write, undo log, executable-range refusal and disarm readback are unchanged, and a watch also needs the build's own conformance stamp (`tools/watch_conformance.py --bind-build <exe>` writes `watch-stamps/authorized/<sha256>.json`). No authorization is a coded refusal (`[not_authorized]`, `[outside_authorized_range]`, `[conformance_stamp_missing]`, ...); the fallback for an unverified build is documented as the static `writes` action plus a live probe. See `docs/runtime-memory-policy.md`; `config.example.json` lists both settings.
- `ghidra-query` / `ghidra_query`: decompile option `max_result_mb` (CLI `--max-result-mb`, MCP argument or `options`) bounds the engine's whole reply, unlike `max_characters`, which only clips the C text; `--max-characters` is now a CLI flag too, and `--help` states the difference.
- Partial decompile results: the engine fields `fragments` (`[{start,end,class: code|data|unknown}]`), `truncated`, `bytes_emitted` and `reason` are carried through unchanged and summarised (`decompile`); a decompile the engine stopped on purpose is a partial result, not a failure (`query.accepted`, export rows). New `hydralysis.decompile_result` turns them into evidence coverage, and two limitation codes join the evidence catalog: `decompile_truncated` (bounds coverage) and `non_code_fragments`. Tested against fake engine replies only; the engine side is on the engine's `trace/issues-eng`.
- Decompile end to end through Hydralysis (hydra-engine issues 6 and 7, engine PROTOCOL-3 8.21). When the RusticQuery script cannot answer ("No pcode could be generated", a timeout, a buffer overflow) `ghidra_query decompile` retries with the engine's own `decompile` command, labelled `fallback` (`via`, `reason`, `engine_s`, `timeout_s`, `job`), so partial C and `fragments` reach the caller. That retry can take minutes, so it runs as a decompile job (`decompile-<id>`, `hydralysis.decompile_job`): the call returns the job at once, `job` with the id reports progress and then the `result`, and the CLI follows it itself (progress on stderr, `--wait SECONDS`, default 3600, 0 = print the job and return). Ranges now match the engine: `max_result_mb` 1..1024 (omitted = the engine's adaptive budget), new `max_result_kb` 1..1048576 (wins over MB; CLI `--max-result-kb`) and `offset` (characters; CLI `--offset`) for paging. Replies carry `partial`, `cut`, `budget`, `offset` and `next_offset` (summarised in `decompile`). Evidence: `decompile_truncated` is a cut by a cap the caller named, new `decompile_budget_limited` a cut by the engine's auto budget, new `decompile_paged` a page with `next_offset`. MCP catalog unchanged (options carry the new fields). Real target (Cyberpunk2077.exe 2.5): see `docs/decompile-e2e.md`.
- Docs: the README links to the engine README's "System requirements" (spec 14.13): minimum, reference, recommended and optional-capability requirements with the recorded i7-13700KF runs, the support matrix and the resource-constrained behaviour (refused or explicitly partial, never different evidence). The 16-agent and multi-project measurements behind the trace daemon-impact gate are in the engine's `docs/release-notes-12.3-hydra.6.md` (four of the 16 agents there are Hydralysis agents).

## 0.7.0

This release (0.7.0) pins Hydra Engine `12.3-hydra.5` (protocol 3), released 2026-11-01. It is a
minor step: it changes the publish queue's reply (`failed`, `unled`, `sealed`, `next`), journals the
subjects a publish actually applied, and moves the engine pin.

The engine and client archives are the `12.3-hydra.5` release files, written by
`tools/bump_hydra.py` together with the pin statements in `README.md` and `THIRD_PARTY.md`.
The client stays 1.1.0 on protocol 3.

### Changes in 0.7.0

- **Warm publish worker pool.** A publish hands its job file to a warm worker (`python -m hydralysis.viewpool --serve`) instead of
  spawning `python -m hydralysis.views <job.json>` for every publish, so the package import (0.06 s of CPU, 0.12-0.17 s
  of wall per worker here) is paid once per process and not once per publish. The worker is still a separate process,
  runs the same `views.run_job` and writes the same job record; one job runs per worker at a time, at most
  `publish_batch_max` workers exist per client, at most one is kept idle and an idle one exits after 2 s. A client with
  every worker busy, or one whose pool cannot start, takes the one-shot worker exactly as before; test-fault runs never
  pool. Output, job records, ownership, cancellation and kill isolation are unchanged.
- **Publish verification through the engine's `decompile` command.** It used 51 `script` calls per
  publish (6.08 ms each) and now uses the command (0.39 ms each) with a window of 8 in flight, same
  text, same 25 functions in listing order, first difference refused. A publish's folder flush
  forces only the files the save wrote (14 -> 5 fsyncs, 27-35 -> 12.5 ms), not the fork's
  already-forced copies; the manifest is still written after every byte of the generation is forced
  and the `CURRENT.log` append remains the commit point.
- **The view finalize journals the subjects the generation applied, not a wildcard.** This fixes the
  self-publish edit conflict: the lazy finalize's `subjects:["*"]` overlapped every subject, so an
  agent's next `type_edit` could conflict with its own publish. The subjects now come from the
  sealed manifest (union across crossed generations); an edit on a subject the publish did not touch
  rebases, and an edit on a published subject still conflicts. No retry loop and no weakened
  validation. `commits.finalize` does the same from its manifest ids.
- **A dead publish worker or leader fails fast, and an unappended generation rolls forward.**
  `status show=queue csid=` answers `state:"failed"` with the job's `job_state`, exact error and a
  `next` when the worker is gone (10 s), and `state:"unled"` when no job and no leader exist for
  10 s. The next publish moves a sealed-but-never-appended generation aside
  (`gen/NNNN.abandoned-<uuid>`) and rebuilds it; nothing is retried or dropped by `status`. The
  job-registry lock no longer covers the warm-worker dispatch, so a slow handover cannot time out
  another publisher after its changeset was sealed; a remaining lock gives a structured `busy` that
  names the sealed changeset.
- **Engine pin `12.3-hydra.5`** (protocol 3), replacing `12.3-hydra.4`.
- `backend status` (and every backend report) reads the CPU architecture from `PROCESSOR_ARCHITEW6432` /
  `PROCESSOR_ARCHITECTURE` on Windows instead of `platform.machine()`, which could start `cmd /c ver` when its WMI
  query failed on a loaded machine; status now starts no process in that case either.
- Publish pipeline: a leader waits for `.commit.lock` in a first-come queue instead of polling; decided changesets are
  settled in their views after the commit lock is released. A changeset with a generation does not wait for a busy
  view (the view's next call replays it from `CURRENT.log`); one decided without a generation (already in master,
  converged) keeps the bounded view wait, since no log row replays it. A lineage the registry already names is found
  without a lock. The `.bak` copy of a sealed record is no longer fsynced (the new version still is).
- New setting `tampered_cache_s` (default `0`, off). The 4.7 tamper check re-hashes every published generation before
  each publish. With a value above 0, a generation whose manifest hash and content files' size, modification time and
  file id are unchanged since its last full re-hash is not re-hashed again, for up to that many seconds. The verified
  signatures are kept in `lineages/<id>/.tamper-checks.json`, so they reach every publish worker (the setting is passed
  to the worker). Weaker than a re-hash: a write into a generation that puts back the size, time and file id is found
  by the next full re-hash, at most `tampered_cache_s` seconds later.
- MCP request handling (H5): three lanes sized from the CPUs the OS grants the process (the affinity mask on
  Windows, `os.process_cpu_count()` elsewhere): `fast` (offline tools, 4..16 workers), `engine` (short engine tools,
  2 per CPU, 8..24, a thread per accepted call) and `long` (`ghidra_run`, `prepare`, 8), so long tools no longer hold
  the threads queries need. Engine + long never pass the engine's 32 parallel requests per connection. Every budget is
  at least the 0.6.0 one. `notifications/cancelled` is honoured: a queued call never starts; a running engine wait in
  this process (pooled attempt, plain hydra.4 call, the wait for a pool entry) sends `cancel` to the engine and returns
  after the grace, freeing its slot; `prepare`, offline and runtime tools run to their end and only their reply is
  dropped. The cancelled request gets no reply (MCP). Everything else on the wire is unchanged.
- Runtime sessions (H9): the worker serves each IPC connection on its own thread; `status` is answered beside a running
  request and is sent without the session request lock when the worker's ready.json says `concurrent_status` (an older
  worker still alive gets the lock as before); every other action stays one at a time. A request that outlasts the
  idle time no longer lets the worker retire as idle.

### Measured for this release

All numbers are from the engine's round-4 reports and the Hydralysis lanes named here.

- Warm publish workers, 16 agents, 15 interleaved runs: **Python CPU 6.57 -> 6.07 s (-7.6 %)** and
  Python processes at peak **45-47 -> 37-39**, with 8 publish jobs over 4 worker pids; tree CPU,
  tree memory and `hy_publish` inside the session noise (round-4 `hyviews` report).
- Publish verification and flush, 16 agents, six interleaved runs: leader `build_ms` **922 -> 690 ms**
  and `hy_publish` p50 **1,274 -> 1,105 ms**, with 3 of 6 runs under 1 s (845/960/994 ms); the
  remaining time is eight concurrent publishes over about 1.5 builds plus the harness' 250 ms poll
  (round-4 `io` report).
- Edit reliability, 13 interleaved sessions per engine: **208 edits, 0 failures** (104 on the exact
  final commit) and **208 publishes, 0 failures** in the two series; 412/412 reply keys and the
  canonical digest in 13/13 final-series runs; the h4 control is 104 edits, 0 failures
  (round-4 `hyedit` report).
- Hydralysis suite: **1,640 test results, 0 failed** alone or only under load; engine-gated
  integration against the `12.3-hydra.5` build: **17/17, OK** (round-4 `hyedit` report).

### Test runs for this release

- Unit suite: 1,640 test results, 0 failed. The one task-plan problem
  (`test_runtime_scenario_fixture`: "ran 23 tests, 1 were planned") is pre-existing and reproduces
  identically on the base worktree; all its tests ran.
- Real-engine suite against the `12.3-hydra.5` build: 17 of 17 engine-gated tests, OK.
- The 16-agent series: 208 edits, 0 failed; 208 publishes, 0 failed; 412/412 reply keys and the
  canonical digest in the final series.
- `tools/bump_hydra.py --release 12.3-hydra.5 --dist <dir> --check` exits 0 on the release
  artifacts, so every pin statement agrees with the archive hashes.

### Limits of this release

- Windows x64 only. Copy-on-write cloning exists only on a ReFS volume; on NTFS a full copy is made.
  Nothing about ReFS is tested for this line (no ReFS volume on the release machine); NTFS is the
  release file system.
- The one-way upgrade: a commit may write a generation that older engines cannot open.
- A harness restart is needed once, for the catalog epoch.
- `hy_publish` is 1.1-1.5 s median at 16 agents under eight concurrent publishes, not below 1 s; a
  publish with no queue is 845-994 ms end to end in the same runs.
- Every limit of PROTOCOL-3.md 6.2 is stated in the engine module README ("Limits of 12.3-hydra.4
  and protocol 3"; the protocol is unchanged in 12.3-hydra.5); the ones this client owns or sees
  first (the history cap of 4096 records or 20 MiB, no rotation of the append logs, abandoned calls
  on hydra.2/3, the leave stall, the trusted quick hint, no semantic dependency tracking in subset
  commits, backups verified through the OS cache, the upgrade gate is not a security boundary) are
  in [docs/reference.md](docs/reference.md#limits).

## 0.6.0

This release (0.6.0, label OD11) pins Hydra Engine `12.3-hydra.4` (protocol 3), released 2026-10-30. Hydralysis
still speaks protocol 2 to a released hydra.3 engine when `hydra_allow_unpinned` is set (the hydra.3 degraded set
below). The pin is the published engine zip, SHA-256 `f0f2844c…`, written by `tools/bump_hydra.py`.

### Changes in 0.6.0

- Adoption of the engine's capabilities: protocol negotiation, engine-written backups and `generation` candidates
  for commits, the script worker for `ghidra_run` (`isolation`), the deadline helper for hydra.2/3 with its
  abandoned-call budget, and the supervisor.
- Catalog epoch 2 (as in 0.5.0, which was not tagged): restart the MCP harness once when updating from 0.4.x.

### Fixed during the release gates

Each fix has a test that failed before it and passes with it.

- **Per-connection view cap.** hydra.4 caps a connection at 4 open programs (`maxViewsPerClient`). On that refusal
  the client now closes its least recently used read-only program on the connection and opens again; writable
  programs are never closed for it. Test `test_query.ClientCap`.
- **Shared manifest vector.** `tests/vectors/canonical-manifest.json` is now the engine's file byte for byte, and
  both sides reproduce each other's hashes. Test `test_lineage.SharedVector`.
- **The hydra.3 degraded set.** Against a protocol 2 engine, the tests of classes that need a hydra.4 feature skip
  one by one with a reason that starts `hydra.3 degraded set:`; against a protocol 3 engine they never skip. The
  classes are listed in `docs/versioning.md`. Test `test_degraded_set`.
- **Bounded pool connect.** Making a connection (up to its `hello`) is bounded by the probe's or the request's
  deadline, with a floor of 5 s, so a suspended engine daemon costs a missed probe instead of a hang. Tests in
  `test_deadline.Mechanism`.
- **View leak.** Superseded working copies are discarded in the engine (after a sync, a publish, a rebase, an
  eviction, a stop and at process exit) instead of staying open as orphaned work until `maxViews` was reached, and a
  copy the daemon still holds for a reader is not reused. Tests `test_view_leak`, `RealEngineViewLeak` (hydra.4).
- **Rename-aware spot check.** The publish spot check accepts an untouched caller whose decompiled text differs
  only by the changeset's renames; any other difference still fails with `candidate_failed`. Test `test_view_leak`.
- **Views are built from their own base generation.** A view behind the head that was rebuilt used to get the head's
  content with its own records on top. It is now built, and read, from the generation it is based on; a base that
  is gone answers `base_unavailable` with the rebase as `next`. A read of a stale view keeps answering from its
  base. Tests `test_view_base`, `RealEngineViewBase` (hydra.4).
- **Fair store lock.** Writers of the store wait in arrival order (a queued lock on Windows) instead of polling, so
  one writer can no longer keep the others waiting until `LockBusy`; the wait stays bounded. Tests
  `LockedIsFair`, `LockedSurvivesAKilledHolder`.
- `stale_view` says that the client rebases (`type_edit kind=rebase`) and that Hydralysis does not retry the edit.

### Test runs for this release

- Unit suite: 1511 of 1511 passed. Real-engine suite against the `12.3-hydra.4` install: 1511 of 1511, 0 failed.
- Against the released hydra.3 (degraded set): 1477 of 1477 on the gate branch; not re-run on the final tree.
- The engine's soak (gate 9.17): its PR lane passed; its one nightly run (16 agents on 4 projects, 1 h 47 min,
  stopped early) failed on the view defect fixed above, which was not re-run in a nightly.

### Limits of this release

- Windows x64 only. Copy-on-write cloning exists only on a ReFS volume; on NTFS a full copy is made. Nothing about
  ReFS is tested for the hydra.4 line (no ReFS volume on the release machine); NTFS is the release file system.
- The one-way upgrade: a commit may write a generation that older engines cannot open.
- A harness restart is needed once, for the catalog epoch.
- Every limit of PROTOCOL-3.md 6.2 is stated in the engine module README ("Limits of 12.3-hydra.4 and protocol 3");
  the ones this client owns or sees first (the history cap of 4096 records or 20 MiB, no rotation of the append
  logs, abandoned calls on hydra.2/3, the leave stall, the trusted quick hint, no semantic dependency tracking in
  subset commits, backups verified through the OS cache, the upgrade gate is not a security boundary) are in
  [docs/reference.md](docs/reference.md#limits).

## 0.5.0 ("qualified", not tagged)

Client only. The 0.5.0 release is pinned to the Hydra Engine `12.3-hydra.3` line (protocol 2); the current tree already carries the `12.3-hydra.4` pin (protocol 3), see 0.6.0 above. A 0.5.0 tag therefore has to be cut from a commit before that pin bump; the tree as it stands is 0.6.0 material. The engine's locking is the engine's;
heavy parallel use is something to measure, not something this release promises.

### Changes in 0.5.0

- The `saved` key of `ghidra_query action=status` and the setting `overlay_save_debounce_s` are removed, and the
  background saver process is gone: a working copy is no longer saved after edits pause, and unsaved changes are
  replayed from the store.
- The per-target `.sync.lock` is replaced by a per-view lock; a wait that runs out answers a structured `busy`
  (with `retryAfterMs`).
- Default views are per agent (`options.as`); callers that share an id share a view.
- `generationKeep` and `viewIdleDeleteS` in `config.example.json` are reserved: no code reads them yet. Generations
  and views are never removed automatically; `backend action=backups options.op=remove` removes one only with
  `confirm:true`.
- Views of one master share one base (built once per master revision, generation and engine release), and each sync
  uses a connection of its own.
- A working copy's folder is checked before it is opened; a damaged one is moved aside and rebuilt from the store.
- The engine daemon this client launches gets `maxLong` and `maxQuick` from the new `expected_agents` setting
  (default 16); a daemon that is already running keeps the limits it started with.
- `ghidra_query action=type_edit options.kind=commit` writes pending records into a new generation of a copy of the
  analysed project; `commit_revert` returns to the generation before. A commit asks for
  `confirm_one_way_upgrade`. These are client features, not engine guarantees.
- `backend action=backups` lists, verifies and (as a dry run unless `confirm:true`) removes backups and
  generations. A block clone protects against a bad commit, not against loss of the volume.
- The engine-side sealing and admission need hydra.4.
- Catalog epoch 2: restart the MCP harness once to see the new tool schema.

### Limits of this release

- Windows x64 only.
- Copy-on-write cloning of a project exists only on a ReFS volume; on NTFS a full copy is made. Nothing about ReFS is
  tested for the hydra.4 line (no ReFS volume on the release machine); NTFS is the release file system.
- The one-way upgrade: a commit may write a generation that older engines cannot open.
- A harness restart is needed once, for the catalog epoch.
