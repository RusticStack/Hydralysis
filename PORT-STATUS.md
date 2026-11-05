# Hydralysis Python to Rust: port status

State of the tree at `h7/integration` 7fd4646, checked against the code on 2026-11-04. Nothing was run to produce this page; the
routing statements come from reading `src/hydralysis/*.py`, the performance figures from the sources named next to them.
Updated by lane `r/h8-slowpaths` for the routes it changed, with the figures from its benchmark run.
`src/hydralysis/*.py` is 92 files, 1,972,375 bytes (1.97 MB; measured with `cat src/hydralysis/*.py | wc -c`).

The Rust route is **not the default** for the ported functions. The default for them is the Python code, which stays the
specification and the fallback. The exceptions are the parts that follow `HYDRALYSIS_NATIVE` and `HYDRALYSIS_MCP` (below); they
need the extension or the host binary to be present, and neither is built or packaged by the release workflow
(`pyproject.toml` uses setuptools, no workflow runs cargo or maturin), so a plain `pip install` runs Python everywhere.

## Switches

| Variable | Default | What it does (code) |
|---|---|---|
| `HYDRALYSIS_IMPL=rust` | unset: Python | Routes the functions in the tables below to the extensions (`hydralysis_native`, `hydralysis_rs`, `hydralysis_rt`). Most modules accept any case; `durable`, `backups`, `evidence`, `evidence_bundle`, `lineage`, `storelog`, `runtime_events` compare the exact string `rust`. If `hydralysis_rs` is missing the storage modules raise `ImportError` at import; the other routes fall back to Python for a missing extension or binding, or for an input the Rust code does not model. |
| `HYDRALYSIS_NATIVE` | on (`0` turns it off) | Independent of `IMPL`. With `hydralysis_native` importable, uses Rust for: the engine client (`engine_client.NativeClient`, also needs library 1.1.0 / protocol 3 and matching pins), `durable.frame_lines`, the trace chain walk (`trace_pump.scan_chain`), `TracePump` and segment verify in `trace_capture`, and `trace_keys.annotate_events`. `0` also switches off the trace routing that `IMPL=rust` enables (`trace_native`). `trace_wire.make_encoder` uses the native `SegmentEncoder` whenever the extension has one, regardless of this variable. |
| `HYDRALYSIS_MCP` (also `RUSTICRE_MCP`) | auto | `python`: Python server. `native`: requires the `hydralysis-mcp` binary (exit 2 if absent). Anything else (auto): the native host if the binary is found (`HYDRALYSIS_MCP_BIN`, `src/hydralysis/bin/`, the interpreter's folder, `PATH`), else the Python server. `src/hydralysis/bin/` does not exist until `tools/build_mcp_host.py` runs. The host answers 8 of the 21 tools itself (`native/hydralysis-mcp/src/tools.rs` `NATIVE_TOOLS`); the other 13 go to a Python worker. |

The runtime device is Frida unless `IMPL=rust` is set and no Frida stand-in is configured (`runtime_device.py`).

## Routed under `HYDRALYSIS_IMPL=rust`

| Area | Modules | Rust |
|---|---|---|
| Storage and logs | durable, backups, evidence, evidence_bundle, lineage, storelog, localio, runtime_events, backends and doctor leaves | hy-core, hy-store, hy-py |
| Client and engine leaves | client, query (session twins), api, hydra (pure parts), address_maps, red4ext, integrity, jobowner (`check` only), analysis (option validation), decompile_result, decompile_job, crossbuild, exporting, export_worker, pe, proc | hy-query, hy-engine, hy-pe, native |
| Views and working copy | views: `live_generations`, `master_ids`, `editors_since`, `outstanding`, `reserve_generation`, `validate`; commits: `recover`, `in_flight_ids`, `request_abort`, `revert`; revisions: `dependents`; workcopy: `edit`, `revert`, `add_proposals` (Rust holds the parsed store, `_sync` and `heal` stay in Python; see `rust/crates/hy-views/PORTING.md`), `base_master_gpr`, `read_gpr`, `store_corpus`, `store_archive`, `verify_archive`, `_replayable`, load/save of the store; userscripts: `check_options`, `choose`, `list_scripts`, `_stage`; viewpool: `NativePool` | hy-views, native/src/views.rs |
| Static read plane | staticplane | hy-static |
| Trace | trace_pairing, trace_bindings, trace_hashes, trace_schema, trace_reports, `trace.shape`, `trace.read_jsonl`, `trace_watchdog.capture_stacks` | hy-trace, native/src/trace |
| Runtime | runtime_decode, runtime_snapshot (`compare`, `stable_sha256`, `snapshot_id`), runtime_device and rust_frida (Rust device) | hy-runtime, hy-rt-py |

Ported in Rust and tested there, but **not routed** from Python:

| Module | Status |
|---|---|
| `locks.py`, `viewgov.py` | Have Rust twins in `hy-views` (`locks.rs`, `viewgov.rs`, unit tested). The Python modules contain no call into native code and `native/src/views.rs` binds neither, so Python runs them in every mode. |
| `trace_canon.py` | The Python module is never replaced. Rust canonical JSON is used inside the extension's chain walk and pump (`NATIVE`) and the importer, not through this module. `trace_pump` still calls `trace_canon` on its Python path. |
| Engine-driven publish, lifecycle and the rest of the working-copy code in `hy-views` | Implemented and tested differentially in Rust only. Not called: `views.py`, `commits.py` and the rest of `workcopy.py` still run in Python. |

## Measurements

Performance figures here were recorded by the benchmark scripts in `benchmarks/`; the raw logs under
`E:\Projects\Hydra\_logs\h7\` (`py2rs`, `rt2`) were deleted in the 2026-11-03 cleanup and are **not retained**, so the numbers below are
as recorded, not re-run. Machines were shared with other builds: read the ratios, not the absolute times. Fixture and
micro ratios do not establish a whole-session speedup.

`benchmarks/bench_trace_ports.py`: release build, median of 5, fresh child process per row, peak working set, input built before
the timer.

| function | size | Python ms / MB | Rust ms / MB | ratio |
|---|---|---|---|---|
| pair_report | 2k events | 9.4 / 30.0 | 1.8 / 31.1 | 5.3x |
| pair_report | 20k | 342 / 42 | 26 / 51 | 13x |
| pair_report | 100k | 7774 / 90 | 216 / 126 | 36x (+36 MB) |
| link_events | 5k | 3.4 / 31.8 | 0.8 / 31.8 | 4.2x |
| link_events | 50k | 64 / 54.8 | 26 / 54.3 | 2.5x |
| link_events | 300k | 650 / 194 | 203 / 174 | 3.2x |

`pair_report` wins because the Python scans the owner events once per mirror event (quadratic) and the Rust bisects the sorted
owner events (same answer). `link_events` is linear in both; it reads five fields per event in place into a compact record
instead of copying events out of Python.

`benchmarks/bench_runtime_decode.py` (same method): `runtime_decode` 1.3x to 2.5x at every benchmark size, same peak memory;
single calls 0.8 us against 1.5 us (`normalize`), 0.75 against 1.8 (`decode_event`). `runtime_snapshot`: `compare` 3x, `stable_sha256`
3.8x to 6x, `snapshot_id` 1.6x to 3.7x. `runtime_snapshot.flatten` is not routed (only the routed functions call it).

`benchmarks/both_modes.py`, 3 rotated rounds in one window on a machine shared with other sessions (`E:\Projects\Hydra\_archive\h8-evidence\slowpaths\table.md`, measured; load per run in `both_modes.json`). `bench_workcopy`, 3000-record view, Python against Rust: `edit` 4.92 s to 0.53 s CPU, 88.0 to 60.7 MiB; `proposals` 0.58 s to 0.13 s, 45.1 to 47.2 MiB (the one goal left unmet: +2.1 MiB; Rust before this work 67.4 MiB, `final-extra\proposals-*.json`, so no route is below it); `files` 0.58 s to 0.45 s, 35.0 to 31.8 MiB; `scripts` 0.28 s to 0.08 s, 28.9 to 26.8 MiB; `viewpool` no difference beyond the 16 ms clock tick, 26.4 to 27.2 MiB.

The +32 MiB of the Rust route was the Windows heap keeping small freed blocks plus whole-store copies per call. `hydralysis_native` now uses mimalloc with a 1 ms purge delay and Rust holds the parsed store (`rust/crates/hy-views/PORTING.md`).

Trace report builders and `trace.shape` are routed with no switch. `bench_trace_reports`, 120000 events, hot capture: `write_survival` 0.47 s to 0.19 s CPU, 283.9 to 284.5 MiB; `edges_from_dispatch` 0.36 s to 0.14 s, 249.8 to 254.0 MiB; `observed_edges` 0.11 s to 0.05 s, 154.8 to 156.4 MiB. Rust costs about 1.5 MiB more on the small cases: that is the extension loading.

`crossbuild.match` takes the Python dicts directly: 1.73 s CPU in both modes on `benchmarks/crossbuild_match.py` (Rust was 3.02 s through JSON), 112.4 against 166.5 MiB, because the rows are copied. Where Rust still loses in that table: memory in `runtime_snapshot.compare` (5000: 108.0 against 207.3 MiB), `stable_sha256` (5000: 69.1 against 117.7 MiB), `pair_report` (100000: 91.1 against 125.3 MiB), and about 4 MiB of Python process in the engine benchmarks (the extensions). `trace_overhead` has no pair: Python mode needs `frida`, which this venv lacks.

The first static `function` call of a program version costs about 3.6 ms against 0.55 ms after it (`final-extra\static_plane.json`): `ghidra-progdb` reads the whole symbol, function, data type and row tables once, then they are cached. A warm engine answers in 1.2 ms a call, so the plane pays that back within about 4 calls. The figures cover the benchmarks' own fixtures, not a whole session.

Other recorded figures: `revisions.dependents` per call, Python / native: 8 records 0.57x, 16 0.73x, 32 0.95x, 48 0.99x, 64 1.24x,
96 2.5x, 256 4.5x, 3000 36x (hence `DEPENDENTS_NATIVE_MIN_RECORDS = 64`, below it Python runs; the constant's comment in
`revisions.py` carries the same numbers). Other workcopy workloads are in the TESTMAP table: file stores 0.516 s to 0.375 s CPU,
script listing 0.297 s to 0.109 s, viewpool no difference beyond the 16 ms clock tick. (An earlier version of this page quoted
1.26x, 1.3x and 2.4x for these; they do not match that table and are not repeated.)

## Not routed (Python only)

Sizes are bytes of the file, in kB. "Hot" is a judgment from the call graph; no module was profiled.

| Files | Notes |
|---|---|
| `runtime_agents` (62 kB, Frida JS templates), `runtime` (48), `runtime_memory` (32), `runtime_capture` (31), `runtime_worker` (28), `runtime_trace` (26), `runtime_actions` (20) | Live Frida session code. Their time is mostly Frida RPC and the target's; the event decode and the device are already covered by hy-runtime / hy-rt-py (`tests/test_rust_runtime_live.py`). |
| `workcopy` (93), `userscripts` (18), `viewpool` (21), `views` (139), `commits` (99), `hydra` (86) | Orchestration around the routed leaves: engine IPC, heal, sync, publish. The engine does the work in these, so a Rust port is expected to move little CPU or memory (estimate, not measured). |
| `trace` (63) | Command dispatch. |
| Cold tooling: `annotations` (18), `trace_corpus_diff` (18; no caller in `src`, tests only), `trace_footprint` (10), `trace_dumps` (10), `trace_etw` (5), `environment`, `preparation*`, `workflow_help`, `cli`, `paths`, `targets` | Not on a request path. `mcp` is served by the native host when present. |

## Remaining before a default flip

From a review of this tree on 2026-11-04, each item checked against the code:

1. **One shipped extension.** There are three Python extensions (`hydralysis_native` built from `native/`, `hydralysis_rs` from `rust/crates/hy-py`, `hydralysis_rt` from `hy-rt-py`, which has no `pyproject.toml` and is loaded from `rust/target/release`), plus `hy_agent_dll.dll` and `hydralysis-mcp.exe`. None is in the wheel. They need to become one extension plus package data.
2. **Release job.** `release.yml` builds a pure wheel; no cargo or maturin step exists. The sdist must also keep Rust tests out (`tests/test_packaging.py` pins the current pruning).
3. **A single resolver.** `HYDRALYSIS_IMPL` is read separately in more than a dozen modules; a default needs one decision (extension present and matching the version, else Python), and `HYDRALYSIS_NATIVE` and `MCP` folded into it.
4. **Test matrix.** Python, rust and auto, with the binary-gated MCP tests (`needs_binary` in `tests/test_mcp_native.py`) actually run.

The wider plan, including removing Python from the shipped product, is in `plans/rust-migration/README.md` in the hydra-workspace
repo (not part of this repository).

## Must stay outside Rust

C, C++ and Sleigh (the decompiler and the Ghidra analysis core) are outside this repository. The Frida JS agent could be converted
but needs a Frida-side runtime; not attempted. Test fakes (`tests/fake*.py`) and the Frida stand-in stay Python.
