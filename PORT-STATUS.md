# Hydralysis Python to Rust: port status

State of the tree at `r/h8-default` (lane h8-default, on top of `h7/integration` e1f8410), 2026-11-04. The routing statements come from
reading `src/hydralysis/*.py`. `src/hydralysis/*.py` was 92 files, 1,972,375 bytes before this lane.
Updated by lane `r/h8-slowpaths` for the routes it changed, with the figures from its benchmark run.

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
| `HYDRALYSIS_MCP` (also `RUSTICRE_MCP`) | auto | `python`: Python server. `native`: requires the `hydralysis-mcp` binary (exit 2 if absent). Unset or anything else: Python server when the mode asked for is Python, else the native host if the binary is found (`HYDRALYSIS_MCP_BIN`, the package's `bin/`, the interpreter's folder, `PATH`), else the Python server. The host answers 14 of the 21 tools itself, and parts of `backend`, `prepare`, `job` and `ghidra_run` (`native/hydralysis-mcp/PORTING.md`); the rest go to a Python worker it starts on the first such call. |
| `HYDRALYSIS_AGENT_DLL` | unset | Names the agent library instead of the package's `bin/hy_agent_dll.dll`. Checked against `<file>.sha256` when that file exists; the package's own library must have its record. |

The runtime device is the Rust one in Rust mode when the agent library is there and no Frida stand-in is configured, else Frida
(`runtime_device.py`). The Rust device hands a 32-bit target to the optional Frida binding, or refuses it with the reason when that is not
installed (`rust_frida.RustDevice`): no x86 agent exists. `runtime._missing` asks for the Frida backend only when the target needs it: the
Frida device, or a 32-bit target on the Rust device. Under the native host an x64 session starts no Python
(`native/hydralysis-mcp/PORTING.md`, `tests/test_runtime_native.py`).

## Routed in Rust mode

| Area | Modules | Rust |
|---|---|---|
| Storage and logs | durable, backups, evidence, evidence_bundle, lineage, storelog, localio, runtime_events, backends and doctor leaves | hy-core, hy-store, hy-py |
| Client and engine leaves | client, query (session twins), api, hydra (pure parts), address_maps, red4ext, integrity, jobowner (`check` only), analysis (option validation), decompile_result, decompile_job, crossbuild, exporting, export_worker, pe, proc | hy-query, hy-engine, hy-pe, native |
| Views and working copy | views: `live_generations`, `master_ids`, `editors_since`, `outstanding`, `reserve_generation`, `validate`; commits: `recover`, `in_flight_ids`, `request_abort`, `revert`; revisions: `dependents`; workcopy: `edit`, `revert`, `add_proposals` (Rust holds the parsed store, `_sync` and `heal` stay in Python; see `rust/crates/hy-views/PORTING.md`), `base_master_gpr`, `read_gpr`, `store_corpus`, `store_archive`, `verify_archive`, `_replayable`, load/save of the store; userscripts: `check_options`, `choose`, `list_scripts`, `_stage`; viewpool: `NativePool` | hy-views, native/src/views.rs |
| Static read plane | staticplane | hy-static |
| Trace | trace_pairing, trace_bindings, trace_hashes, trace_schema, trace_reports, `trace.shape`, `trace.read_jsonl`, `trace_watchdog.capture_stacks` | hy-trace, native/src/trace |
| Runtime | runtime_decode, runtime_snapshot (`compare`, `stable_sha256`, `snapshot_id`), runtime_device and rust_frida (Rust device) | hy-runtime, hy-rt-py |
| Views, commits and working copy (engine paths) | views: `rebase`, `merge`, `seal_changeset`, `drain`, `run_publish_job`, `start_job` (a native worker); commits: `run_commit`; workcopy: `edit`, `revert`, `add_proposals`, `repair`, `_sync`; overlayjobs: `start` (a native worker, every kind but `diff`) | hy-host, hy-views, native/src/hosted.rs, `hydralysis-mcp publish-job`, `overlay-job`; `viewnative.engine_routed` |
| `ghidra_run` | userscripts: `run`, on the MCP host | hy-host, native/hydralysis-mcp |

Ported in Rust and tested there, but **not routed** from Python:

| Module | Status |
|---|---|
| `locks.py`, `viewgov.py` | Have Rust twins in `hy-views` (`locks.rs`, `viewgov.rs`, unit tested). The Python modules contain no call into native code and `native/src/views.rs` binds neither, so Python runs them in every mode. |
| `trace_canon.py` | The Python module is never replaced. Rust canonical JSON is used inside the extension's chain walk and pump (`NATIVE`) and the importer, not through this module. `trace_pump` still calls `trace_canon` on its Python path. |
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

`runtime` session, native host against the Python server, both on the Rust device (measured, 2026-11-05, 6 rotated pairs in one window on a
machine with other builds running; `hy-fixture` as the target, server already warm, target's own memory left out):

| | Spawn to first read, median (min..max) | Attach to first read, median (min..max) | Server and worker, working set | Private |
|---|---|---|---|---|
| Native host | 74 ms (71..126) | 80 ms (75..125) | 21 MiB | 4 MiB |
| Python server | 196 ms (187..217) | 197 ms (184..232) | 75 MiB | 40 MiB |

Not covered: the Frida device, which is not installed where this ran, so "Python" here is not the `HYDRALYSIS_IMPL=python` path; a target larger than the
fixture; a session that has run for long. The cold start of each server is not in these numbers. Both rows include one `conhost.exe` of the test's console (about 8 MiB).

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
| `runtime_agents` (62 kB, Frida JS templates), `runtime` (48), `runtime_memory` (32), `runtime_capture` (31), `runtime_worker` (28), `runtime_trace` (26), `runtime_actions` (20) | Also ported, except the Frida JS (`hy_recorder`, what the native host runs for an x64 target). Python stays for `HYDRALYSIS_IMPL=python`, 32-bit targets, `setup`, and `writers` and typed reads, which need the saved analysis through `QueryRunner`. |
| The rest of `workcopy` (93), `userscripts` (18), `views` (139), `commits` (99), `hydra` (86); `viewpool` (21) | Query-side readers (`QueryRunner` holds a Python engine), `heal`, and the Python fallback of the routed engine paths. `viewpool` is the Python worker pool, unused on the Rust path. |
| `trace` (63, also ported: `hy_trace::action`, what the native host runs) | Command dispatch. Python stays for `HYDRALYSIS_IMPL=python`, 32-bit targets and what the host's `trace` delegates (`native/hydralysis-mcp/PORTING.md`). |
| Cold tooling: `annotations` (18), `trace_footprint` (10), `trace_etw` (5), `environment`, `preparation*`, `workflow_help`, `cli`, `paths`, `targets` | Not on a request path. `mcp` is served by the native host when present. |

## Remaining after the default flip

The flip itself is done: one extension and package data in the wheel, a release job that runs cargo and maturin, one resolver, and a test
matrix (`tests.yml`: Rust on every Python, Python on the oldest, `HYDRALYSIS_EXPECT_MODE` and `HYDRALYSIS_REQUIRE_BINARIES` so neither can
quietly degrade; locally `tools/run_tests.py --mode rust|python`, after `tools/build_native.py --fixtures`). What is left:

1. **Runtime: what still starts Python** under the native host. `setup`; `writers`, a `read` and a snapshot region that name a `type`, which
   can go native once `hy_recorder::Runner` can reach a native `QueryRunner`; and a 32-bit target, below.
2. **A 32-bit target** stays on the optional Frida worker: no x86 agent exists. The size of one is below.
3. **Other platforms.** There is one wheel, Windows x64. The sdist needs a Rust toolchain, and `hy-agent-dll` and the runtime do not build
   elsewhere. The native host itself still type-checks for `x86_64-unknown-linux-musl`, with the recorder left out: every call that would need
   it goes to Python. That check is `cargo check` with a C compiler that does nothing, since none for that target is installed here: nothing
   was linked or run on another system.

### What an x86 agent would take

Tried on 2026-11-05 with what is installed: `i686-pc-windows-msvc` links a Rust program, and `hy-agent-dll` with its stop removed fails `cargo
check` with 28 errors, which is only the first layer: the type errors hide the assembly. `iced_x86` assembles and relocates 32-bit code.

- **The hook engine, `hook.rs` (572 lines), is x64 throughout**: the stub (`emit_main`, `make_return_stub`), the register frame and `arg`, and the
  stack walk, which uses `RtlLookupFunctionEntry` and `RtlVirtualUnwind`. Neither exists on x86: `walk` needs an EBP chain, which frame-pointer-less
  code breaks. Arguments need `cdecl`, `stdcall`, `thiscall` and `fastcall`, and a return stub must honour a callee that cleans its stack.
- **The rest of the agent**: `ring.rs` reads the TEB through `gs:` (`fs:` and other offsets on x86), and `pause`, `threads` and `watch` read x64 `CONTEXT`.
- **The host stays 64-bit and needs**: `LoadLibraryW` of the 32-bit `kernel32`, whose address is not the host's and which is not yet loaded in a
  suspended WOW64 spawn, so `inject.rs` needs its own way in; `Wow64GetThreadContext`, `Wow64SetThreadContext` and `WOW64_CONTEXT` in `threadinfo.rs`
  and `watch.rs`; the recorder's register names (`ecx`, `esp`) and `convention`; and a second library with its record in `tools/build_native.py` and the wheel.
- **Tests**: a 32-bit `hy-fixture`, and the differential of `tests/test_runtime_native.py` on it. `tests/fixtures/flow_fixture.c` builds for x86 by
  `tests/fixtures/build_fixtures.py`, which covers a static site but not the fixture modes those scenarios use.

This did not fit the lane that sized it. A hook engine for another instruction set is new injected code, not a port of an existing behaviour: its faults
crash the target. Until it exists a 32-bit target needs `backend action=install component=runtime`, as the owner accepted. Estimate, not measured:
about as much code again as `hook.rs`, plus some hundreds of lines in the host, and most of the time in testing it.

The wider plan, including removing Python from the shipped product, is in `plans/rust-migration/README.md` in the hydra-workspace
repo (not part of this repository).

## Must stay outside Rust

C, C++ and Sleigh (the decompiler and the Ghidra analysis core) are outside this repository. The Frida JS agent could be converted
but needs a Frida-side runtime; not attempted. Test fakes (`tests/fake*.py`) and the Frida stand-in stay Python.
