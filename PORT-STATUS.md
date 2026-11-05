# Hydralysis Python to Rust: port status

State of the tree at `r/h8-default` (lane h8-default, on top of `h7/integration` e1f8410), 2026-11-04. The routing statements come from
reading `src/hydralysis/*.py`. `src/hydralysis/*.py` was 92 files, 1,972,375 bytes before this lane.

**Rust is the default** for the functions routed below, with the Python code as the fallback and, where a differential test says so, the
specification. A plain `pip install` of the Windows wheel (`hydralysis-<v>-cp313-abi3-win_amd64.whl`, built by `release.yml` through
`tools/build_wheel.py`) holds one extension, `hydralysis._native`, and `bin/hy_agent_dll.dll` and `bin/hydralysis-mcp.exe`.

## Switches

One resolver decides: `hydralysis._mode` (`mode()`, `rust()`, `rust_module()`, `mcp_mode()`). `hydralysis mode` prints the result as JSON. No
other module reads `HYDRALYSIS_IMPL`, `HYDRALYSIS_NATIVE` or `HYDRALYSIS_MCP` (`tests/test_mode.py` holds that).

| Variable | Default | What it does (code) |
|---|---|---|
| `HYDRALYSIS_IMPL` | unset: Rust | Unset, empty, `auto` or `rust`: the functions in the tables below go to `hydralysis._native`. `python` (or any other value): Python everywhere, and the extension is not loaded. With the extension missing, failing to load, or stamped with a version other than `hydralysis.__version__`, the mode is Python with one notice on stderr, whatever this variable says; nothing raises `ImportError`. |
| `HYDRALYSIS_NATIVE` | unset | `0` is an older spelling of `HYDRALYSIS_IMPL=python` and wins over it. The parts it used to gate alone (engine client `engine_client.NativeClient`, `durable.frame_lines`, trace chain walk `trace_pump.scan_chain`, `TracePump` and segment verify in `trace_capture`, `trace_keys.annotate_events`, `trace_wire.make_encoder`) follow the mode. |
| `HYDRALYSIS_MCP` (also `RUSTICRE_MCP`) | auto | `python`: Python server. `native`: requires the `hydralysis-mcp` binary (exit 2 if absent). Unset or anything else: Python server when the mode asked for is Python, else the native host if the binary is found (`HYDRALYSIS_MCP_BIN`, the package's `bin/`, the interpreter's folder, `PATH`), else the Python server. The host answers 15 of the 21 tools itself, and parts of `backend`, `prepare` and `job` (`native/hydralysis-mcp/PORTING.md`); the rest go to a Python worker it starts on the first such call. |
| `HYDRALYSIS_ROUTE_HOSTED=1` | off | Only in Rust mode, for a Python-held engine: routes `workcopy.edit`, `revert`, `add_proposals` through Python callbacks (`viewnative.hosted`). Off by default because of its memory use (see Measurements). With a real engine install those calls take the native route below instead. |
| `HYDRALYSIS_TRACE_HELD=1` | off | Only in Rust mode: routes the ported but held-back functions. `trace_native.HELD_BACK = ("reports_", "trace_shape")`, so this gates only the report builders and `trace.shape`. `link_events` and `pair_report` are routed in Rust mode. |
| `HYDRALYSIS_AGENT_DLL` | unset | Names the agent library instead of the package's `bin/hy_agent_dll.dll`. |

The runtime device is the Rust one in Rust mode when the agent library is there and no Frida stand-in is configured, else Frida
(`runtime_device.py`). The Rust device hands a 32-bit target to the optional Frida binding, or refuses it with the reason when that is not
installed (`rust_frida.RustDevice`): no x86 agent exists. `runtime.py` still asks for the Frida backend to be installed before it starts a
session on either device (`_missing`), see below.

## Routed in Rust mode

| Area | Modules | Rust |
|---|---|---|
| Storage and logs | durable, backups, evidence, evidence_bundle, lineage, storelog, localio, runtime_events, backends and doctor leaves | hy-core, hy-store, hy-py |
| Client and engine leaves | client, query (session twins), api, hydra (pure parts), address_maps, red4ext, integrity, jobowner (`check` only), analysis (option validation), decompile_result, decompile_job, crossbuild, exporting, export_worker, pe, proc | hy-query, hy-engine, hy-pe, native |
| Views and working copy (disk level) | views: `live_generations`, `master_ids`, `editors_since`, `outstanding`, `reserve_generation`, `validate`; commits: `recover`, `in_flight_ids`, `request_abort`, `revert`; revisions: `dependents`; workcopy: `base_master_gpr`, `read_gpr`, `store_corpus`, `store_archive`, `verify_archive`, `_replayable`, load/save of the store; userscripts: `check_options`, `choose`, `list_scripts`, `_stage`; viewpool: `NativePool` | hy-views, native/src/views.rs |
| Static read plane | staticplane | hy-static |
| Trace | trace_pairing, trace_bindings, trace_hashes, trace_schema, `trace.read_jsonl`, `trace_watchdog.capture_stacks` | hy-trace, native/src/trace |
| Runtime | runtime_decode, runtime_snapshot (`compare`, `stable_sha256`, `snapshot_id`), runtime_device and rust_frida (Rust device) | hy-runtime, hy-rt-py |
| Views, commits and working copy (engine paths) | views: `rebase`, `merge`, `seal_changeset`, `drain`, `run_publish_job`, `start_job` (a native worker); commits: `run_commit`; workcopy: `edit`, `revert`, `add_proposals`, `repair`, `_sync`; overlayjobs: `start` (a native worker, every kind but `diff`) | hy-host, hy-views, native/src/hosted.rs, `hydralysis-mcp publish-job`, `overlay-job`; `viewnative.engine_routed` |
| `ghidra_run` | userscripts: `run`, on the MCP host | hy-host, native/hydralysis-mcp |

Ported in Rust and tested there, but **not routed** from Python:

| Module | Status |
|---|---|
| `locks.py`, `viewgov.py` | Have Rust twins in `hy-views` (`locks.rs`, `viewgov.rs`, unit tested). The Python modules contain no call into native code and `native/src/views.rs` binds neither, so Python runs them in every mode. |
| `trace_canon.py` | The Python module is never replaced. Rust canonical JSON is used inside the extension's chain walk and pump and the importer, not through this module. `trace_pump` still calls `trace_canon` on its Python path. |
| `trace_reports.py`, `trace.shape` | Routed only with `HYDRALYSIS_TRACE_HELD=1`: measured no faster (see Measurements). |
| The Python bodies of the routed engine paths | Stay as the fallback: `HYDRALYSIS_IMPL=python`, a fake engine that answers in the process, a Python seam replaced (fault injection, a patched `workcopy` function), or a `progress` callback or a held lane lock passed in. `native_engine` decides, and `tests/test_native_host.py` holds the Rust path to the Python tests. |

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

`benchmarks/bench_workcopy.py` on a 3000-record view (40 edits, 10 reverts, summary/changes, engine stubbed):

| Run | Python | Rust | Source |
|---|---|---|---|
| Default route (`IMPL=rust`: `load_store`, `_save_store`, `dependents`; Python `edit`/`revert`) | CPU 5.0 s, 87 MiB peak | CPU 4.4 s, 119 MiB peak (1.1x to 1.3x faster in CPU, +32 MiB) | commit 508f35d message; `viewnative.py` docstring |
| Hosted (`ROUTE_HOSTED=1`), later run | CPU 5.0 s, 87 MiB | CPU 4.5 s, 164 MiB | `viewnative.py:195-205`, commit 508f35d |
| Hosted, earlier run | CPU 5.1 to 6.7 s, 87 MiB | CPU 9.7 to 10.1 s, 172 MiB (about 1.9x the CPU) | `rust/crates/hy-views/TESTMAP.md`, commit 1b1744c |

The two hosted figures are the same benchmark at different commits, so they are not a contradiction: the later one follows the
store-path changes of 508f35d (streamed log, rows taking the record's values) that the hosted path also uses. Whether the hosted
benchmark itself was re-run after 508f35d or the CPU figure was carried over is not recorded and the log is gone, so the current
hosted CPU is **unverified**; the memory (164 MiB against 87 MiB) is the reason it stays off. `TESTMAP.md` still carries the older
figure.

Other recorded figures: `revisions.dependents` per call, Python / native: 8 records 0.57x, 16 0.73x, 32 0.95x, 48 0.99x, 64 1.24x,
96 2.5x, 256 4.5x, 3000 36x (hence `DEPENDENTS_NATIVE_MIN_RECORDS = 64`, below it Python runs; the constant's comment in
`revisions.py` carries the same numbers). Other workcopy workloads are in the TESTMAP table: file stores 0.516 s to 0.375 s CPU,
script listing 0.297 s to 0.109 s, viewpool no difference beyond the 16 ms clock tick. (An earlier version of this page quoted
1.26x, 1.3x and 2.4x for these; they do not match that table and are not repeated.) Report builders and `trace.shape` measured
about 0.7x to 0.9x with more memory (`rust/crates/hy-trace/PORTING.md`), which is why they are held back.

`benchmarks/bench_default_start.py` (2026-11-04, measured; same window, variants rotated in 6 rounds of 5, medians of 30, shared machine; log
`E:\Projects\Hydra\_archive\h8-evidence\default\start.json`). The installed wheel with no variable, against the old tree's `src/` with no extension and no
host, which is what a plain `pip install` ran before. "Cold" is a new process with the files in the OS cache, not a first run after a reboot.
The console script's own launcher and the venv redirector are not counted. No delegated tool is called: a session that uses one also pays for the
Python worker while it lives.

| Row | Previous | Rust default | `IMPL=python` |
|---|---|---|---|
| `hydralysis tools` start to exit | 121.6 ms, 22.3 MB peak | 126.6 ms, 23.5 MB peak | 120.8 ms, 22.4 MB peak |
| `hydralysis mcp` start to the `tools/list` reply | 139.8 ms | 88.3 ms | 132.3 ms |
| `hydralysis mcp` idle, working set of the process tree | 24.9 MB (1 process) | 21.2 MB (2: launcher and host) | 25.0 MB (1 process) |

So the CLI gets about 5 ms and 1 MB slower (it loads the extension and gains nothing on a command this small), and MCP start gets 1.6x faster with
3.7 MB less. The wheel is 7.6 MB, of which `_native.pyd` is 17.9 MB unpacked, the host 2.0 MB and the agent 0.5 MB.

### `hy_publish` on the native leader (2026-11-05)

Measured, same window, rotated pairs on a real engine (`h7-scope`, stamped DEV), 8 agents publishing at once on the fx fixture, 3 bursts per run, 4 runs per side
(`publish_bench.py`, `E:\Projects\Hydra\_archive\h8-evidence\views\publish2`). Base is h8/integration 66972db, the warm Python worker. The op is `multiagent_bench.py`'s, with its 250 ms poll.

| | p50 ms | p99 ms | Over 1 s |
|---|---|---|---|
| Base | 937 | 1,419 | 36 of 96 |
| Native leader | 865 | 1,910 (one run; the other three 914 to 1,041) | 16 of 96 |

One publish alone (3 runs, 18 samples, 20 ms poll): 643 against 691 ms p50, so about 48 ms more for the group-commit step; p99 1,481 against 884 ms. Not covered: the 16-agent mix of
the hydra.5 figure (p50 1,034 ms), whose KotOR input is no longer on this machine, so that figure cannot be compared with this table. The machine ran other builds meanwhile. The 1 s rule is met at p50 here, not at p99.

## Not routed (Python only)

Sizes are bytes of the file, in kB. "Hot" is a judgment from the call graph; no module was profiled.

| Files | Notes |
|---|---|
| `runtime_agents` (62 kB, Frida JS templates), `runtime` (48), `runtime_memory` (32), `runtime_capture` (31), `runtime_worker` (28), `runtime_trace` (26), `runtime_actions` (20) | Live Frida session code. Their time is mostly Frida RPC and the target's; the event decode and the device are already covered by hy-runtime / hy-rt-py (`tests/test_rust_runtime_live.py`). |
| The rest of `workcopy` (93), `userscripts` (18), `views` (139), `commits` (99), `hydra` (86); `viewpool` (21) | Query-side readers (`QueryRunner` holds a Python engine), `heal`, and the Python fallback of the routed engine paths. `viewpool` is the Python worker pool, unused on the Rust path. |
| `trace` (63), `trace_reports` (29, ported, held back) | Command dispatch and report builders. |
| Cold tooling: `annotations` (18), `trace_corpus_diff` (18; no caller in `src`, tests only), `trace_footprint` (10), `trace_dumps` (10), `trace_etw` (5), `environment`, `preparation*`, `workflow_help`, `cli`, `paths`, `targets` | Not on a request path. `mcp` is served by the native host when present. |

## Remaining after the default flip

The flip itself is done: one extension and package data in the wheel, a release job that runs cargo and maturin, one resolver, and a test
matrix (`tests.yml`: Rust on every Python, Python on the oldest, `HYDRALYSIS_EXPECT_MODE` and `HYDRALYSIS_REQUIRE_BINARIES` so neither can
quietly degrade; locally `tools/run_tests.py --mode rust|python`, after `tools/build_native.py --fixtures`). What is left:

1. **Slow or fat paths** (lane h8 slow-paths). Hosted workcopy edit (164 MiB against 87 MiB), the default route's +32 MiB, and the held-back
   report builders and `trace.shape`.
2. **Runtime without Frida.** `runtime._missing` still requires `backend install component=runtime` before a session starts, even on the Rust
   device; `action=processes` uses Frida's enumeration. Lifting the first changes the reply that `tests/data/tool_golden` pins for an
   install without the backend, so it is a deliberate change of its own.
3. **Agent library integrity.** `rust_frida.agent_dll` only checks that the file exists; nothing pins its hash before it is injected into a target.
4. **Other platforms.** There is one wheel, Windows x64. The sdist needs a Rust toolchain, and `hy-agent-dll` and the runtime do not build elsewhere.

The wider plan, including removing Python from the shipped product, is in `plans/rust-migration/README.md` in the hydra-workspace
repo (not part of this repository).

## Must stay outside Rust

C, C++ and Sleigh (the decompiler and the Ghidra analysis core) are outside this repository. The Frida JS agent could be converted
but needs a Frida-side runtime; not attempted. Test fakes (`tests/fake*.py`) and the Frida stand-in stay Python.
