# Tests removed with the Python product

The Python implementation (`src/hydralysis`), its extension and its wheel were deleted: `hydralysis.exe` is the product, and the
tests are Python that drive it. A test that tested the Python package's own code, with no behaviour of the executable behind it,
went with the package. Each row names what it tested and what covers that behaviour now. "none" is said where nothing does.
Every file listed here still exists at b8dd152, the last tree with the Python package.

## Python test modules

| File | Tests | What it tested | Cover now |
| --- | --- | --- | --- |
| `tests/test_address_maps.py` | 4 | address_maps.py: importing and resolving cited name maps | hy-engine unit tests (address_map.rs); test_mcp_differential_orch.test_address_maps_with_an_engine_ready and test_mcp_differential.test_address_maps_with_no_engine on the executable |
| `tests/test_addresses.py` | 7 | PE RVA/VA intent through api.call, cli.main and the Python MCP server | hy-pe unit tests; test_mcp_differential native cases and test_cli_differential (every command against Python's recorded answers) |
| `tests/test_agent_cost.py` | 24 | the CPU of a Python agent process while it queries and waits | none: it measured the Python process, which no longer exists |
| `tests/test_agent_surface.py` | 43 | listings, refusals and descriptions as api.py and mcp.py produced them, and the calls the skills show | tests/test_skill_calls.py on the executable: every call shown in skills/ (42) runs and answers in form, listings, refusals' next hints, descriptions, help topics; hy-query tests/agent_surface.rs. Not ported: two refusal checks internal to Python, PrepareNext (a private helper), TraceStop and NativeMethods (Python code) |
| `tests/test_analysis.py` | 18 | analysis.py: option validation and the edit helpers | hy-query python_parity_decompile_logic.rs (validate_options); hy-views workcopy unit tests |
| `tests/test_archive_import.py` | 4 | analysis/workcopy import of a project archive | hy-views workcopy.rs unit tests (store_archive, verify_archive); no executable-level test |
| `tests/test_atomic_stress.py` | 4 | durable.py sealed and atomic writes under concurrent writers and readers | hy-core tests/atomic_stress.rs |
| `tests/test_backends.py` | 14 | backends.py discovery and install | hy-orch tests/backends.rs; test_engine_prepare_native |
| `tests/test_backups.py` | 58 | backups.py on hydra.2/3: forks, re-hash, backup.json | hy-store tests/backups_engine.rs, backups_make.rs, backups_remove.rs |
| `tests/test_bundles.py` | 20 | annotation bundles (annotations.py), called in-process | none needed for the executable: at b8dd152 no tool, command or client reached `annotations.export_bundle`/`import_bundle` (`ghidra_query type_edit` refused both kinds before any engine call; the help listed them as planned). tests/test_bundles_native.py holds the executable to that recorded refusal for every form of the call |
| `tests/test_cli.py` | 12 | cli.py reaching api.call | test_cli_differential (every parser and command against Python's recorded answers) |
| `tests/test_client.py` | 29 | client.py, the in-process Python API | hy-query python_parity_client_facade.rs; the Python API itself is gone (`hydralysis call` is the scripting surface) |
| `tests/test_commit.py` | 71 | commits.py: generations, subset commits, revert, archival | hy-views unit tests (commits.rs, workcopy.rs); test_native_host and test_query_native (the executable on the views, commits and working copies of a fake engine, against Python's recorded answers) |
| `tests/test_compat.py` | 6 | RUSTICRE_* names and the old console script, in Python | hy-store config.rs unit tests (the RUSTICRE_* fallbacks); test_single_exe |
| `tests/test_concurrency.py` | 14 | lane locks and revisions under concurrency, Python processes | hy-views locks.rs unit tests; test_host_concurrency (six executables on one target) |
| `tests/test_contracts.py` | 28 | api.py/mcp.py contracts: catalog, config paths, CLI and MCP agreement | test_tool_mapping (catalog size and hash, from catalog.json); test_mcp_native; test_cli_differential |
| `tests/test_crossbuild.py` | 18 | crossbuild.py build matching | hy-host crossbuild unit tests; hy-query python_parity_export_worker.rs (crossbuild.match cases) |
| `tests/test_darwin_process.py` | 4 | darwin_process.py (process helpers for macOS) | none: no macOS code ships |
| `tests/test_deadline.py` | 62 | protocol negotiation, lane hints and deadlines in hydra.py/query.py | hy-engine tests/hydra.rs; native/vendor/hydra-client tests; test_mcp_native |
| `tests/test_decompile_e2e.py` | 13 | decompile_job.py/decompile_result.py on the engine's reply shapes | hy-query tests/decompile_job.rs, python_parity_decompile_logic.rs; test_query_native |
| `tests/test_decompile_partial.py` | 15 | partial decompile results (decompile_result.py) | hy-query python_parity_decompile_logic.rs |
| `tests/test_degraded_set.py` | 4 | support.Hydra4Only/hydra4_missing and the hydra.3 degraded-set table | none needed: no remaining test class uses the helper (all users were deleted above), so the helper was removed from tests/support.py |
| `tests/test_doctor.py` | 14 | doctor.py: `backend action=doctor` | hy-orch tests/doctor.rs; test_mcp_differential_orch |
| `tests/test_durable.py` | 72 | durable.py: atomic writes, sealed JSON, the append log | hy-core tests/durable.rs, durable_twins.rs, flush_levels.rs, python_parity_durable.rs |
| `tests/test_engine_client.py` | 31 | engine_client.py over the extension's Session | native/vendor/hydra-client tests (python_parity_engine_client.rs, engine_client_session.rs) |
| `tests/test_engine_export.py` | 3 | exporting.py on the real engine | ported to the executable under the same name (tests/test_engine_export.py, real engine, integration-gated): parity, kill at half and resume, cancel latency |
| `tests/test_engine_integration.py` | 17 | prepare, query, overlays, revert, adopt end to end through the Python package on the real engine | tests/test_engine_real.py on the executable (real engine, integration-gated): EngineQueries (15) and EngineCommit (3). Not ported: the annotation-bundle export/import (it called the in-process library `annotations`, which no tool reached; the tool surface refused both kinds at b8dd152 as the executable does, tests/test_bundles_native.py), the probe/verify_before internals |
| `tests/test_engine_nostock.py` | 16 | no stock Ghidra, end to end through the Python package | test_no_stock_ghidra (source scan of what the executable is built from); .github/scripts/ci_engine.py hermetic (through the executable); hy-orch tests/backends.rs (the ignored notice) |
| `tests/test_engine_options.py` | 2 | RusticQuery's decompiler options on the real engine (it reused test_engine_integration's Python preparation) | ported to the executable under the same name (tests/test_engine_options.py, real engine, integration-gated, HYDRALYSIS_INTEGRATION_FIXTURES) |
| `tests/test_engine_prepare.py` | 13 | the real-engine prepare/adopt matrix through the Python package | test_engine_prepare_native |
| `tests/test_engine_scripts.py` | 11 | ghidra_run (userscripts.py) on the real engine | ported to the executable under the same name (tests/test_engine_scripts.py, ScriptStaging, real engine, integration-gated); StageUnit rules: hy-views userscripts.rs and test_native_host.GhidraRunDifferential |
| `tests/test_environment.py` | 21 | environment.py, config.py, paths.py | hy-engine environment.rs unit tests; test_cli_differential.ExtraCommands (`hydralysis environment`) |
| `tests/test_evidence.py` | 4 | evidence.py ledger under several writers | hy-store tests/evidence_ledger.rs |
| `tests/test_evidence_bundle.py` | 26 | evidence_bundle.py | hy-store tests/bundle_tests.rs; test_cli_differential (`hydralysis evidence-bundle`) |
| `tests/test_evidence_model.py` | 23 | evidence v2 model in evidence.py | hy-store tests/evidence_ledger.rs, python_parity_evidence.rs |
| `tests/test_evidence_parity.py` | 7 | evidence.py against the reference checkout | hy-store tests/evidence_parity.rs |
| `tests/test_exporting.py` | 40 | exporting.py/export_worker.py | hydralysis-mcp export_job.rs unit tests; hy-query python_parity_export_worker.rs |
| `tests/test_hydralysis.py` | 8 | api/cli/evidence/pe helpers of the package | the executable's MCP suites (test_mcp_differential, test_mcp_native) and the tool golden (tests/tool_golden.py) |
| `tests/test_import_cost.py` | 3 | the import cost of the Python MCP server | none: there is no Python process to start (test_single_exe checks the executable alone) |
| `tests/test_integrity.py` | 17 | integrity.py header checks and quarantine | hy-engine leaf tests (tests/leaf.rs, python_parity_engine.rs) |
| `tests/test_jobowner.py` | 2 | jobowner.py | hy-views jobowner.rs unit tests |
| `tests/test_lineage.py` | 24 | lineage.py generations and CURRENT.log | hy-store tests/lineage_log.rs, lineage_manifest.rs |
| `tests/test_localio.py` | 8 | localio.py | hy-core fsio.rs unit tests |
| `tests/test_locks.py` | 9 | locks.py | hy-views locks.rs unit tests |
| `tests/test_mcp_lanes.py` | 27 | the Python MCP server's lanes, cancellation and busy refusals | hydralysis-mcp server.rs/catalog.rs unit tests (lane sizes); test_mcp_native (the executable's lanes) |
| `tests/test_mcp_transport.py` | 12 | the Python MCP server's stdio boundary | test_mcp_native, test_mcp_runtime (the executable's stdio server) |
| `tests/test_mode.py` | 17 | _mode.py: HYDRALYSIS_IMPL and the Python fallback | none needed: there is one implementation; the `mode` command is gone (test_cli_differential checks it is refused) |
| `tests/test_native.py` | 2 | the pure-Python twin of the extension's log scan | hy-core python_parity_native_scan.rs |
| `tests/test_native_host_routed.py` | 42 | Python's views/commits/workcopy calling into the extension and the native worker | test_native_host and test_query_native (the executable on the views, commits and working copies of a fake engine, against Python's recorded answers); hy-views unit tests |
| `tests/test_output_size.py` | 15 | output budgets of the Python server and the benchmark harness | test_tool_mapping (catalog budget); the tool golden; hydralysis-mcp unit tests of MAX_OUTPUT_BYTES |
| `tests/test_overlayjobs.py` | 7 | overlayjobs.py launcher races | test_native_host and test_query_native (the executable on the views, commits and working copies of a fake engine, against Python's recorded answers); no unit test of the launcher races in Rust |
| `tests/test_packaging.py` | 16 | the wheel and sdist contents (maturin) | none needed: no wheel is built; test_release checks the release workflow builds hydralysis.exe with cargo xtask dist |
| `tests/test_paths.py` | 9 | paths.py data root policy | hy-store config.rs unit tests |
| `tests/test_pe.py` | 12 | pe.py (pefile and capstone) | hy-pe and hy-disasm unit tests; hy-query python_parity_pe_tools.rs; test_mcp_native.NativeTools |
| `tests/test_pe_relocations.py` | 1 | pe.Image.loaded_bytes with relocations | hy-pe unit tests; hy-recorder relocation unit tests |
| `tests/test_preparation.py` | 14 | preparation.py/preparation_worker.py | hy-orch tests/preparation.rs; test_engine_prepare_native |
| `tests/test_proc.py` | 5 | proc.py | hy-query proc unit tests |
| `tests/test_prologue_table.py` | 9 | prologue.py table checks through cli | hy-query python_parity_pe_tools.rs; test_cli_differential (prologue command) |
| `tests/test_query.py` | 83 | query.py against a fake daemon: queries, adopt, overlays | hy-query tests/session.rs, python_parity_query_session.rs; test_native_host and test_query_native (the executable on the views, commits and working copies of a fake engine, against Python's recorded answers) |
| `tests/test_recorder_interop.py` | 3 | Python's RuntimeRunner driving the native recorder | none needed: the Python runner is gone; hy-recorder tests/frameloop.rs drive the recorder from Rust |
| `tests/test_revisions.py` | 21 | revisions.py | hy-views revisions.rs unit tests |
| `tests/test_runtime.py` | 41 | runtime.py/runtime_worker.py (the Python runtime layer) | test_runtime_native, test_runtime_x86 (the executable's sessions against Python's recorded answers); hy-recorder unit tests |
| `tests/test_runtime_authorized.py` | 15 | runtime_authorize.py | hy-runtime authorize.rs unit tests; test_runtime_native (authorized targets) |
| `tests/test_runtime_capture.py` | 50 | runtime_capture.py | hy-recorder capture.rs unit tests; test_runtime_native |
| `tests/test_runtime_decode.py` | 8 | runtime_decode.py | hy-runtime python_parity_runtime_decode.rs; hy-recorder python_parity_runtime_exe.rs |
| `tests/test_runtime_device.py` | 5 | runtime_device.py: Frida or the Rust device | none needed: there is one device (the native agent) |
| `tests/test_runtime_scenario_fixture.py` | 23 | the runtime scenario on the Frida stand-in | test_runtime_native and test_runtime_x86 on hy-fixture; no scenario-level test |
| `tests/test_runtime_snapshot.py` | 25 | runtime_snapshot.py | hy-runtime python_parity_runtime_snapshot.rs; test_runtime_native |
| `tests/test_runtime_watch.py` | 33 | runtime_memory.py watchpoints | hy-recorder memory.rs unit tests; test_runtime_native (watches) |
| `tests/test_runtime_write.py` | 19 | runtime_memory.py writes | hy-recorder memory.rs unit tests; test_runtime_native |
| `tests/test_rust_parity.py` | 3 | Rust PE tools through the extension against Python | hy-query python_parity_pe_tools.rs |
| `tests/test_rust_parity_bindings.py` | 6 | trace_bindings: extension against Python | hy-trace python_parity_trace_bindings.rs |
| `tests/test_rust_parity_client.py` | 5 | the client facade: extension against Python | hy-query python_parity_client_facade.rs |
| `tests/test_rust_parity_engine.py` | 25 | hydra.py/api.py leaves: extension against Python | hy-engine python_parity_engine.rs |
| `tests/test_rust_parity_export.py` | 5 | export worker and crossbuild: extension against Python | hy-query python_parity_export_worker.rs |
| `tests/test_rust_parity_logic.py` | 4 | decompile_result/validate_options: extension against Python | hy-query python_parity_decompile_logic.rs |
| `tests/test_rust_parity_pairing.py` | 5 | trace_pairing: extension against Python | hy-trace python_parity_trace_pairing.rs |
| `tests/test_rust_parity_runtime.py` | 17 | runtime_decode/runtime_snapshot: extension against Python | hy-runtime python_parity_runtime_decode.rs, python_parity_runtime_snapshot.rs |
| `tests/test_rust_parity_session.py` | 9 | query.py engine-facing core: extension against Python | hy-query python_parity_query_session.rs |
| `tests/test_rust_parity_system.py` | 6 | backends.py/doctor.py leaves: extension against Python | hy-query python_parity_system_leaves.rs |
| `tests/test_rust_pyjson.py` | 3 | unreadable record wording: extension against Python | hy-core python_parity_pyjson.rs |
| `tests/test_rust_runtime.py` | 21 | the Rust runtime through the Python runtime layer and pyo3 | test_runtime_native, test_runtime_x86; hy-recorder unit tests |
| `tests/test_rust_runtime_live.py` | 14 | the Rust device on the scenarios the Frida stand-in covered | test_runtime_native, test_runtime_x86, test_single_exe (live x64 and x86 sessions); hy-runtime tests/live.rs, live_x86.rs |
| `tests/test_rust_storage_parity.py` | 13 | durable/storelog: extension against Python | hy-core python_parity_durable.rs; hy-store python_parity_storelog.rs |
| `tests/test_static_plane.py` | 9 | staticplane.py through the extension | hy-static python_parity_static_plane.rs, oracle_diff.rs |
| `tests/test_store_v3.py` | 30 | the store v3 subject record, migration, sealing | hy-views store.rs unit tests; tests/held_store.rs, tampered.rs |
| `tests/test_storelog.py` | 23 | storelog.py | hy-store tests/storelog.rs, storelog_twins.rs, python_parity_storelog.rs |
| `tests/test_supervisor.py` | 15 | hydra.py supervisor policy | hy-engine tests/hydra.rs; hy-orch connection unit tests |
| `tests/test_trace.py` | 49 | trace.py, the Python `trace` tool | test_trace_native (the executable against Python's recorded answers), test_trace_native_live; hy-trace unit tests |
| `tests/test_trace_canon.py` | 12 | trace_canon.py | hy-trace canon unit tests; python_parity_trace_hashes.rs |
| `tests/test_trace_capture.py` | 32 | trace_capture.py and the Frida recorder | hy-recorder tests/frameloop.rs; test_trace_native_live |
| `tests/test_trace_e2e.py` | 13 | gate M1 through the Python runtime device | test_trace_native_live; hy-recorder tests/frameloop.rs |
| `tests/test_trace_engine.py` | 4 | the Python `trace` tool on a real engine | test_trace_native_live (the executable on the real engine) |
| `tests/test_trace_extras.py` | 10 | ETW, watchdog, footprint, pairing in Python | hy-trace python_parity_trace_watchdog.rs, python_parity_trace_pairing.rs, footprint unit tests |
| `tests/test_trace_footprint.py` | 6 | trace_footprint.py with the registry | hy-trace footprint.rs unit tests (registry snapshot cases). Not ported to the executable: no path of the executable takes a registry snapshot (the footprint functions are called only by their unit tests; `trace report=footprint` takes snapshots as parameters and needs a trace-capable engine) |
| `tests/test_trace_g2.py` | 9 | gates M0/M2 through the Python trace tool | test_trace_native; hy-trace unit tests |
| `tests/test_trace_g2_live.py` | 3 | gate M1 extras with Frida | test_trace_native_live; no ETW live capture test |
| `tests/test_trace_gates.py` | 10 | gates M2-M4/S/I through trace_keys.py on the real engine | test_trace_native_live; trace_keys has no Rust path in the executable (rust/tests-data/python-parity/trace_keys.json keeps Python's answers) |
| `tests/test_trace_gates3.py` | 6 | gates M3/M4/S/I through the Python trace tool | test_trace_native_live; hy-trace unit tests |
| `tests/test_trace_gates4.py` | 29 | gates M4/S/I: checks, field writers, hash names | hy-trace python_parity_trace_hashes.rs, python_parity_trace_bindings.rs; test_trace_native |
| `tests/test_trace_hashes_native.py` | 14 | trace_hashes: extension against Python | hy-trace python_parity_trace_hashes.rs |
| `tests/test_trace_import_native.py` | 9 | trace import/reply logic: extension against Python | hy-trace python_parity_trace_import.rs, python_parity_trace_import_exe.rs |
| `tests/test_trace_keys_native.py` | 9 | trace_keys annotate: extension against Python | none: no path of the executable annotates keys; Python's answers stay in rust/tests-data/python-parity/trace_keys.json |
| `tests/test_trace_profiles.py` | 32 | profiles/ (the Python profile SDK) and query modules | hy-trace profile unit tests (src/profile/tests.rs); query modules are refused by the executable |
| `tests/test_trace_reports_native.py` | 9 | trace_reports: extension against Python | hy-trace python_parity_trace_reports.rs, python_parity_trace_reports_exe.rs |
| `tests/test_trace_schema.py` | 5 | the vendored TRACE-1 schemas and the Python validator | hy-trace schema.rs unit tests |
| `tests/test_trace_stall.py` | 6 | trace_watchdog.py against deadlock fixtures | tests/test_trace_stall_native.py on the executable (the recorder's own trace path, no engine): the deadlock capture with the blocked frame, a handler that suspends every thread, a loop that never started; hy-trace stall unit tests for an injected progress source |
| `tests/test_trace_static.py` | 26 | hash registry, binding tables, reports in Python | hy-trace python_parity_trace_hashes.rs, python_parity_trace_bindings.rs, python_parity_trace_reports.rs |
| `tests/test_trace_watchdog_native.py` | 4 | stack capture: extension against Python | hy-trace python_parity_trace_watchdog.rs |
| `tests/test_trace_wire.py` | 29 | trace_wire.py and the extension's encoder | hy-trace python_parity_trace_wire.rs |
| `tests/test_userscripts.py` | 24 | userscripts.py: ghidra_run modes | test_native_host.GhidraRunDifferential; hy-views userscripts.rs unit tests |
| `tests/test_view_base.py` | 11 | gate 9.17: a view built from its base generation, through the Python query runner | tests/test_view_soak.py ViewBase (fake engine, 8) and RealEngineViewBase (real engine, integration-gated) on the executable. Not ported: a copy failing verification during a rebase (fault injected into Python's probe) |
| `tests/test_view_leak.py` | 20 | gate 9.17 round 2: superseded working copies left open, Python query runner | tests/test_view_soak.py FakeViewLeak (11), PublishRenameOfACalledFunction and RealEngineViewLeak (real engine) on the executable. Not ported: the pure rename helpers, two decompile-divergence cases patched inside Python's publish worker, the eviction-lane internals |
| `tests/test_viewgov.py` | 23 | viewgov.py | hy-views viewgov.rs unit tests |
| `tests/test_viewpool.py` | 12 | viewpool.py, the Python publish worker pool | none needed: the pool is gone (the executable is its own publish worker) |
| `tests/test_views.py` | 125 | views.py: rebase, publish, merge, the publish queue | tests/test_views_native.py (41) and tests/test_views_native_agents.py (43) on the executable: publish, queue, batch, rebase, merge (and to a view), merged_from, late records, dead ends, storms of 24 publishers with leaders killed at every exit point, per-agent views, agent processes. Not ported: exe-internal fault seams with no exe surface (PublishRecovery, VerifyBeforeHead, Recovery, VerificationCanFail, Guards, lock/leader seams), Classify (hy-views classify unit tests) |
| `tests/test_writers.py` | 11 | runtime `writers` through the Python worker | test_runtime_native (writers) |

## Test helpers

| File | Why |
| --- | --- |
| `tests/fakememory.py` | the in-memory runtime target of the deleted runtime tests; nothing else used it |
| `tests/fakefrida/` | the Frida stand-in of the Python runtime layer; there is no Frida path |
| `tests/trace_gate_support.py`, `tests/trace_live.py`, `tests/trace_agent_proc.py` | the trace gate helpers of the deleted trace modules; they imported the package |
| `tests/python_parity.py` | skipped modules that compared the extension with Python; those modules are deleted |
| `tests/support.py`: `hydra4_missing`, `Hydra4Only` | no remaining user (see test_degraded_set above) |
| `tests/fixtures/verify_fixtures.py`: `check_scenario` | ran `tools/scenarios/kotor_vfs_lookup.py` and `evidence_bundle`, both of the package; the other checks now go through `tests/fixtures/exe_client.py` (hydralysis.exe) |

## Cargo tests and crates

| File | What it tested | Cover now |
| --- | --- | --- |
| `rust/crates/hy-views/tests/py_commits.rs, py_diff.rs, py_drain.rs, py_formats.rs, py_interop.rs, py_lifecycle.rs, py_merge.rs, py_rebase.rs, py_seal.rs, py_settle.rs, py_store.rs, py_workcopy.rs` | ran the Python package live (`HYDRALYSIS_IMPL=python`, PYTHONPATH=src) beside the Rust code on generated cases | hy-views unit tests and tests/held_store.rs, tampered.rs, python_parity_engine_owner.rs; test_native_host and test_query_native (the executable on the views, commits and working copies of a fake engine, against Python's recorded answers). The comparison itself held at b8dd152 (lane logs); re-running it needs that tree |
| `rust/crates/hy-views/tests/viewpool.rs and src/viewpool.rs` | the warm pool of Python publish workers (hydralysis.viewpool); only the deleted extension used it | none needed: the executable is its own publish worker |
| `rust/crates/hy-trace/tests/profile_diff.rs` | the profile SDK's Rust twins against the live Python package | hy-trace src/profile/tests.rs |
| `rust/crates/hy-trace/src/profile/tests.rs: test_a_pinned_module_runs_contained_over_rows, test_a_changed_module_is_not_run, test_a_module_that_fails_or_hangs_or_floods_is_stopped, a_module_that_prints_is_not_json_and_too_many_rows_are_refused` | `profile::run_module`, which ran a profile's Python query module in an interpreter; the executable never called it (it passed no interpreter) and it is removed | test_a_query_that_names_a_module_does_not_compile; action_tests.rs a_profile_python_module_is_refused_with_no_python_and_the_engine_is_not_asked |
| `rust/crates/hy-store/tests/diff_python.rs, tests/diff/ (gen_evidence.py, claims.json)` | the evidence ledger and bundles against the live Python package | hy-store tests/evidence_ledger.rs, bundle_tests.rs, python_parity_evidence.rs |
| `rust/crates/hy-store/tests/lineage_diff_python.rs, tests/py/diff.py` | lineage, backups and runtime events against the live Python package | hy-store tests/lineage_log.rs, lineage_manifest.rs, backups_*.rs, events_log.rs |
| `rust/crates/hy-recorder/tests/frameloop.rs: the_runner_drives_a_python_worker_session` | the native Runner driving `python -m hydralysis.runtime_worker` | none needed: there is no Python worker; the other frameloop.rs tests drive the native worker |
| `rust/crates/hy-orch/tests/backends.rs: the_pinned_assets_are_the_ones_python_names` | that the Rust asset pins equal the ones in src/hydralysis/hydra.py and backends.py | none needed: the Rust pins are the only pins (tools/bump_hydra.py edits them; tests/test_bump_hydra.py RealTree checks every anchor) |
| `rust/crates/hy-py, rust/crates/hy-rt-py (crates)` | the pyo3 bindings of the extension | none needed: nothing in the executable depended on them |
| `native/Cargo.toml, native/src (crate hydralysis-native, the extension hydralysis._native)` | the Python extension and its unit tests | none needed for the executable, which never linked it: what it served lives in the rust/crates the executable links, with their tests. Its own trace-keys `annotate` (src/trace/keys.rs) had no executable path; Python's answers stay in rust/tests-data/python-parity/trace_keys.json for a port |

## Tests removed from the kept modules

Recorded Python answers that these modules still compare with are transformed, in the test and with the reason beside it, where the
executable deliberately says something else now: the `mode` command is gone (`test_cli_differential.without_mode`), and two hints
name tools that no longer exist (`test_runtime_native.RENAMED_HINTS`). See `native/hydralysis-mcp/PORTING.md`.

| Test | Why | Cover now |
| --- | --- | --- |
| `test_mcp_native.CatalogFile.test_checked_in_catalog_matches_api_and_mcp` | Rendered `catalog.json` from Python's tool table (`gen_mcp_catalog`), which is gone; the catalog is now edited with the executable. | `test_mcp_native` still checks the catalog's epoch and hash against the recording. |
| `test_mcp_native.Launcher.test_mode_and_binary_lookup`, `test_python_mode_and_missing_binary_fall_back_to_the_python_server`, `test_hydralysis_mcp_command_prefers_the_native_host_then_the_python_server` | Tested the Python launcher (`mcp_launch`, `cli.main`), deleted with the package. | `test_single_exe`, `test_cli_differential.NoPython` (the executable is the command). |
| `test_mcp_differential.Differential.test_the_help_file_is_current` | Ran `gen_mcp_help.py --check`, which generated `help.json` from Python. | `help.json` is edited with the executable; its replies are compared with the recording by the other cases. |
| `test_cli_differential.CommandLine.test_generated_help_is_current` | Ran `gen_cli_help.py --check` on Python's parsers. | Every help text is still compared byte for byte with Python's recorded one (`mode` removed, `without_mode`). |
| `test_cli_differential.ModeReport.test_the_fields_and_what_they_say`, `test_asking_for_python_still_reports_the_one_implementation` | The `mode` command was removed from the executable. | `CommandLine.test_there_is_no_mode_command`. |
| `test_mcp_native.Lanes.test_no_call_starts_the_worker_python_used_to_run` | Renamed `test_no_call_starts_a_worker`: no child process at all, not a stand-in `hydralysis.worker`. | itself |
| `test_query_native.ExportJob.test_an_export_runs_in_the_host_and_python_reads_its_files` | Renamed `test_an_export_runs_in_the_executable_and_writes_every_row`; Python's `export_worker.validate_completed` read is gone. | itself (rows and parity checks kept) |
| `test_runtime_native.MissingBackend` (5 tests: `test_the_frida_device_needs_its_backend`, `test_the_rust_device_needs_none_for_an_x64_target`, `test_a_32bit_target_is_the_native_hosts`, `test_an_installed_backend_is_never_missing`, `test_inspect_still_reports_the_backend_itself`) | Tested `runtime._missing` and `runtime.inspect` of the deleted Python runtime (Frida backend checks). | `test_runtime_native.RuntimeDifferential.test_the_recorder_has_nothing_to_install` (the executable's answer); `test_runtime_x86` for 32-bit targets. |
| `test_runtime_native.DetachOfAPausedSpawn` (3 tests: `test_the_resume_comes_first`, `test_a_failed_resume_is_reported_once_and_the_session_still_goes`, `test_a_target_already_running_is_not_resumed`) | Tested `RuntimeAgent.cleanup` of the deleted Python runtime worker. | hy-recorder's own detach tests (tests/frameloop.rs, tests/target_exit.rs); the executable's detach replies in `test_runtime_native` and `test_runtime_x86`. |
| `test_runtime_native.RuntimeDifferential.test_what_still_goes_to_python_is_this_and_says_so` | Renamed `test_what_used_to_go_to_python_is_answered_by_the_executable`. | itself |
| `test_single_exe.EmptyFolder.test_mode_unpacks_the_agent_into_the_root_by_its_hash` | Renamed `test_runtime_setup_unpacks_the_agent_into_the_root_by_its_hash`: `runtime setup` is the surface now that `mode` is gone; the 16-process and damaged-copy tests use it too. | itself; `test_there_is_no_mode_command` |
| `test_engine_prepare_native.ManyAgents` (4 hosts and 2 Python processes) | Now 6 hosts: there is no Python process to prepare beside them. | itself |
