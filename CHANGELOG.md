# Changelog

Hydralysis follows the version policy in [docs/versioning.md](docs/versioning.md): which release pins which
engine, what 0.x means, and how to roll back a pin. Every release states only the claims whose tests pass.
Nothing here is a tag: a release is tagged by the owner.

## Unreleased

The README is new: what Hydralysis is, a quick start that was run as written, and the limits. The details it used to hold are in
[docs/reference.md](docs/reference.md), corrected for the pinned engine: questions use the quick lane, and `cancel` ends a wait for a
program lock.

The `native/` folder is gone. The executable's crate is `rust/crates/hydralysis-mcp` and the vendored engine code is `rust/vendor`;
nothing about the program changes. Removed: the metadata of the old Python package, the porting notes and test maps, the language and
Python-removal inventories, and the overhead measurements of the removed Frida recorder.

Hydralysis no longer carries Java: `RusticQuery.java` and `RusticSetup.java` are removed. Queries use the engine's `query` command and
`prepare` its `create_project`, both new in 12.3-hydra.8, so an older engine is refused with the install command to run. Answers and cached fingerprints are unchanged. A user script may now be called `RusticQuery.java`.

The native read plane honours every option of `ghidra_query` `scan`, `data` and `orphans`. Since the plane took these actions
over, `mnemonic`, `operand`, `regex`, `end`, `table`, `referenced_only` and the `data` cursor were ignored without a word: a filtered
scan answered unfiltered rows. Also fixed: `image_base` was printed in decimal in the `data` refusal, orphan references came in
address order instead of the stored order, and a referenced address inside a data item or in undefined bytes lost its label.
`type` by a typed-data address is now answered natively. Verified against `RusticQuery.java` on 12.3-hydra.7 with 1,087 requests
on two programs: no answer differs, and what the plane cannot answer exactly goes to the engine.

The engine pin moves from 12.3-hydra.7 to **12.3-hydra.8**; run `hydralysis backend install` once. Protocol 3 and client 1.1.0 are
unchanged. Checked with `backend install` of the published release and the real-engine suites against it (30 tests, all pass).
`cargo xtask bump-hydra` overflowed the stack on every real archive (a 1 MiB buffer on a 1 MiB stack); fixed.

The `engine` CI job now runs the `prepare`, cold-session and concurrent-host tests. They looked for engines in folders of one
developer machine and skipped elsewhere, so they counted as passed. Run for the first time, they showed faults of the tests only: one
data root shared by tests that run together, and a test client that could not read the engine's `hello`.

The real-engine suites no longer pass without running: a refused `prepare` counted as a pass. Running them showed three mistakes
of their port to Rust, now fixed: a query timeout the host refuses, one folder shared by every test of a binary, and a path compared in
its verbatim form.

`status show=queue` no longer reports a publish `done` before its view is settled. It settled first and read the queue again for the
answer, so a decision between the two was reported `done` while the view was still on its old generation. This was the occasional
"a publish reported done is settled in its view" failure of `view_soak`.

The vendored `hydra-client` launcher's `env_to_carry` now carries the caller's `HYDRA_*`
variables onto the command line of the environment-free daemon routes (WMI, scheduled task),
matching the same fix in the engine's Python `ghidra_session.py` (`HYDRA_CPU_PROFILE` and the
`HYDRA_TEST_*` hooks were lost when the caller sat inside a job object). A duplicate-daemon hint
now names `hydralysis backend action=stop` instead of the Python CLI. Verified:
`cargo test -p hydra-client` green including a new `env_to_carry` case that asserts the carry set.

The engine pin moves to **12.3-hydra.7** (the upstream-sync release): `tools/bump_hydra.py` rewrote
`RELEASE`/`PROTOCOL`/`CLIENT_VERSION` in `hy-orch`/`hy-host`, the archive SHA-256 and sizes in
`backends.rs`, `hydra_release`/`hydra_protocol` in `catalog.json`, the `fakehydra` stamp, and the
pin sentences of `README.md`/`THIRD_PARTY.md`, verified against the published archives themselves.
Verification: `cargo check` on the touched crates, `tests/test_bump_hydra.py` 22/22, and a real
`backend install` of the pinned release followed by `backend inspect` reporting `ready` for
engine, client and JDK. No tool behavior changes; protocol stays 3, client 1.1.0.

The Rust port-of-Ghidra campaign is removed from this repository. Hydralysis is the twenty-one-tool
CLI/MCP product built on Hydra Engine (the Ghidra fork); it is not and was never a reimplementation
of Ghidra. Removed: the `hy-decomp` crate (the byte-exact decompiler data-feed lane), the static
decompile path in `hy-static` (decompile is the engine's own command again; the static read plane —
xrefs, functions, types, data, blocks, orphans, scan — is unchanged), the `hy-fixture32` crate,
`sweep_out/` and the sweep harness artifacts, `PORT-STATUS.md`, the probe examples that only served
the lane, and committed debris files. Also fixed: `probe_sla` now declares its required `sla`
feature (pre-existing broken test compilation), the unused `hy-static` dependency of `hy-orch` is
dropped, and `oracle_diff`/`python_parity` tests expect `supports(decompile)` to be false.
Verification: `cargo check --workspace` and `cargo test --workspace --no-run` both pass. Runtime
behavior against a live engine was not re-tested for this change; the static read plane's own
differential tests (`oracle_diff`, `python_parity_static_plane`) are unchanged in what they assert
for the read actions.

- **`hydralysis.exe` is the product, and the Python product is gone.** The Python package (`src/hydralysis`), its extension
  `hydralysis._native`, the wheel (`pip install` of `hydralysis-<v>-cp313-abi3-win_amd64.whl`) and the `rusticre` console script
  are removed. Install by copying `hydralysis.exe` (the release attaches it with its `.pdb` and `SHA256SUMS`); script it with
  `hydralysis call <tool> --args '<json>'` in place of `hydralysis.client`. `HYDRALYSIS_IMPL`, `HYDRALYSIS_MCP`,
  `HYDRALYSIS_NATIVE` and `HYDRALYSIS_PYTHON` select nothing any more.
- The `mode` command is removed: it reported which implementation ran, and there is one. `hydralysis mode` is refused as an
  invalid choice, and the root help no longer lists it.
- Two refusal hints no longer name deleted Python tools: an agent library that does not match its hash record now ends
  `reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev`, and the watch conformance-stamp refusals
  end `; none matches` without `run tools/watch_conformance.py ...`. The environment findings suggest `hydralysis environment init`.
- A trace profile's query `module` is validated as before but never run: the executable starts no interpreter, so such a
  query is refused with `QueryModuleError` (it already was in the native host).
- Building: `cargo xtask dist` makes the release executable; `cargo xtask dev [--fixtures]` builds the development layout the
  tests drive (it replaces `tools/build_native.py`). The tests stay Python and need only the standard library.

- `hydralysis` is one Rust executable: `hydralysis mcp` and every command run with no interpreter unless a tool still hands a call to the Python worker. Same commands, flags, exit codes and bytes as before; `hydralysis --version` is new. `hydralysis environment` and `hydralysis evidence-bundle` are the new names of `python -m hydralysis.environment` and `python -m hydralysis.evidence_bundle`.
- `runtime action=setup` and `backend inspect|install component=runtime` answer `ready` and name the package's agent library: nothing is installed and no job starts. `HYDRALYSIS_IMPL=python` still installs the pinned Frida.

- `trace`: `start` and `stop` answer compactly by default (about 1 KB in place of 6 to 8 KB); `options.detail=true` answers in full.
  A top-level `limit` is now honoured; it was silently ignored. A bad `options.launch` or `options.capture_options` is refused before
  a session opens, so no failed start leaves an orphan writer lease. Catalog epoch 7: restart MCP clients once.
- Removed `trace_corpus_diff` and `trace_dumps`: no tool or command reached them.
- `trace` offline verbs (`import` of JSONL or a minidump, `rebuild`, `export`, `verify` with `engine`) run in-process on the engine
  v12.3-hydra.6 trace library, vendored in `native/vendor/hydra-trace`. The released engine does not ship `hydra-trace.exe`, so
  they used to answer `tool_missing`; in the native host they no longer do (`HYDRALYSIS_IMPL=python` still needs the executable). `HYDRA_TRACE_EXE` still overrides with an executable. A `timeout_s` now
  stops an import or export between chunks instead of killing a process; a rebuild or verify runs to the end.

- Catalog epoch 6, so restart the MCP harness once. No tool or field is renamed or removed. Every description now says when to use the tool, its cost, its limits and what comes next; the catalog grew from 9,049 to about 13 KB.
- PE listings (`imports`, `strings`, `sigscan`, `xrefs`, `callers`, `callees`, exports, functions) take `cursor` and mark `truncated=true next_cursor=N` only when more exists; before, a page that fit exactly also said `[limit reached]`, and exports stopped at 200. `disasm` says where it stopped.
- New: `fingerprint detail=functions` (x64 pdata bounds, no engine), a `pattern` for exports, `strings min_length`, and `name:` addresses that resolve the PE's exports and, on `ghidra_query`, the analysed names of the caller's view. `backend action=help options.topic` returns one section; the `trace` tool's options are in the help for the first time.
- Changed replies: PE text output lost its third header line (`# instruction/reference/string addresses are RVAs; ...`, 96 bytes per reply) and `inspect` its repeated header. `strings` lists data sections before code, so the same pattern can return other rows first. `xrefs` recognizes rip-relative operands of every decoded opcode, including `call [slot]`: it now finds the callers of an import slot, and can return more candidates. `callees` of a leaf stops at its int3 padding instead of reporting its neighbours' calls. `decompile` of an address outside any function is refused instead of starting a job that fails. An invalid regex or a non-PE file is a `ValueError` naming the problem.
- MCP refusals end with `next: <call>` when one is known. The first line and error type are unchanged; in-process callers see only the exception text. A client that compares a whole error reply must allow the second line.
- `prepare` and `job` replies gain `next`.
- `trace` through MCP works end to end. `stop` was refused (it sent the trace cap as the runtime session's owner), and nothing moved the capture into the store, so `query` answered zero events; `stop` now ingests the segment and reports `ingested`. A failed `start` no longer leaves the program suspended. `start` and `stop` replies gain `next`.
- The skills are rewritten around worked examples run on a fixture; `tests/test_agent_surface.py` checks every call they show.
- **Rust is the default.** `pip install` of the Windows wheel (`cp313-abi3-win_amd64`, built with maturin) gives one extension inside
  the package (`hydralysis._native`, replacing the top-level `hydralysis_native`, `hydralysis_rs` and `hydralysis_rt`), with
  `hy_agent_dll.dll` and `hydralysis-mcp.exe` in `hydralysis/bin/`. One resolver (`hydralysis._mode`) decides: `HYDRALYSIS_IMPL=python`
  forces the Python fallback, a missing extension or one stamped with another version falls back to Python with one notice instead of an
  `ImportError`. `HYDRALYSIS_NATIVE=0` is an older spelling of `HYDRALYSIS_IMPL=python` and now turns off everything, and
  `HYDRALYSIS_IMPL=python` now also turns off what used to follow only `HYDRALYSIS_NATIVE`. `HYDRALYSIS_RS_DIR`, `HYDRALYSIS_RT_PYD` and
  the repo-relative DLL lookups are gone. `hydralysis mode` reports the result. A 32-bit target is handed to the optional Frida binding.
  One Cargo workspace at the repository root (one `Cargo.lock`, one `target/`); `tools/build_native.py` and `tools/build_wheel.py` replace
  `tools/build_mcp_host.py` and the hand-copied extensions.
- Releases no longer carry the tests: the sdist keeps `tests/` (about 2 MB of the 4 MB sdist) and the other working directories out of the sdist; the wheel never held them. `tests/test_packaging.py` pins both.

- The engine client is native by default. With the optional `hydralysis_native` extension built (`native/`, `maturin develop --release`), `hydra.load_client` returns `hydralysis.engine_client.NativeClient` instead of importing the engine's `ghidra_session.py`: the request framing, ids, `hello` negotiation, deadlines (library 1.1.0 semantics), the pinned-release and protocol 3/2 checks and the mapping of an engine answer to `SessionError` run in Rust (a vendored copy of the engine's `hydra-client` session core), with the GIL released for every wait. A running daemon is joined without the library; a daemon that must be started, a wedged one and every launcher error still go through `ghidra_session.py`, which is then imported. `HYDRALYSIS_NATIVE=0`, a missing extension, or a library that is not 1.1.0 of protocol 3 keeps the Python client, with the same results (`tests/test_engine_client.py` runs the same script through both). Measured on one agent process against a running daemon: private bytes after connecting 13.9 MB -> 11.0 MB (median of 8), 40 fewer imported modules, connect CPU 39 ms -> 16 ms; per-call cost is the daemon's and does not change. The interpreter itself (8.4 MB) is what remains until the MCP host is native.
- Native MCP host (`native/hydralysis-mcp`, optional): a Rust build of the stdio server that keeps a few megabytes resident instead of a
  Python interpreter. Same catalog (epoch 5, same hash and bytes, from `native/hydralysis-mcp/catalog.json`), lanes, output cap and error
  envelopes. It answers `initialize`, `tools/list` and 14 tools (`fingerprint`, `imports`, `disasm`, `inspect`, `xrefs`, `callers`, `callees`,
  `function`, `bytes`, `strings`, `sigscan`, `prologue`, `evidence_add`, `evidence_list`) with no Python started, and runs the rest in
  `python -m hydralysis.worker`, started on the first such call and closed when idle. Measured against the Python server (5 rotated rounds,
  kernel32.dll): `initialize` 9 ms against 120 ms; private memory per agent 2 MiB against 29 MiB after a session of those tools.
  `hydralysis mcp` starts the binary when `src/hydralysis/bin/` (or `HYDRALYSIS_MCP_BIN`) has it and falls back to the Python server
  otherwise; `HYDRALYSIS_MCP=python` forces the Python server. Build with `tools/build_mcp_host.py`. See docs/clients.md.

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
issue-6 overflow on the reporter's real binary; the soak on the final engine install. See `docs/trace-overhead.md`.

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
  in `README.md`, "Limits of this client with hydra.4".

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
  `README.md`, "Limits of this client with hydra.4".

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
