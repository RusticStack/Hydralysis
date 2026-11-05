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
| `HYDRALYSIS_MCP` (also `RUSTICRE_MCP`) | auto | `python`: Python server. `native`: requires the `hydralysis-mcp` binary (exit 2 if absent). Unset or anything else: Python server when the mode asked for is Python, else the native host if the binary is found (`HYDRALYSIS_MCP_BIN`, the package's `bin/`, the interpreter's folder, `PATH`), else the Python server. The host answers 14 of the 21 tools itself, and parts of `backend`, `prepare`, `job` and `ghidra_run` (`native/hydralysis-mcp/PORTING.md`); the rest go to a Python worker it starts on the first such call. |
| `HYDRALYSIS_ROUTE_HOSTED=1` | off | Only in Rust mode: routes `workcopy.edit`, `revert`, `add_proposals` (`viewnative.hosted`). Off by default because of its memory use (see Measurements). |
| `HYDRALYSIS_TRACE_HELD=1` | off | Only in Rust mode: routes the ported but held-back functions. `trace_native.HELD_BACK = ("reports_", "trace_shape")`, so this gates only the report builders and `trace.shape`. `link_events` and `pair_report` are routed in Rust mode. |
| `HYDRALYSIS_AGENT_DLL` | unset | Names the agent library instead of the package's `bin/hy_agent_dll.dll`. Checked against `<file>.sha256` when that file exists; the package's own library must have its record. |
| `HYDRALYSIS_AGENT_DLL32` | unset | The same for a 32-bit target's library, `bin/hy_agent_dll32.dll`. Read by the native recorder. |

The runtime device is the Rust one in Rust mode when the agent library is there and no Frida stand-in is configured, else Frida
(`runtime_device.py`). Python's Rust device speaks to the x64 agent and refuses a 32-bit target with the reason (`rust_frida.RustDevice`). `runtime._missing` asks for
the Frida backend only on the Frida device. Under the native host a session of either architecture starts no Python
(`native/hydralysis-mcp/PORTING.md`, `tests/test_runtime_native.py`, `tests/test_runtime_x86.py`).

## Routed in Rust mode

| Area | Modules | Rust |
|---|---|---|
| Storage and logs | durable, backups, evidence, evidence_bundle, lineage, storelog, localio, runtime_events, backends and doctor leaves | hy-core, hy-store, hy-py |
| Client and engine leaves | client, query (session twins), api, hydra (pure parts), address_maps, red4ext, integrity, jobowner (`check` only), analysis (option validation), decompile_result, decompile_job, crossbuild, exporting, export_worker, pe, proc | hy-query, hy-engine, hy-pe, native |
| Views and working copy (disk level) | views: `live_generations`, `master_ids`, `editors_since`, `outstanding`, `reserve_generation`, `validate`; commits: `recover`, `in_flight_ids`, `request_abort`, `revert`; revisions: `dependents`; workcopy: `base_master_gpr`, `read_gpr`, `store_corpus`, `store_archive`, `verify_archive`, `_replayable`, load/save of the store; userscripts: `check_options`, `choose`, `list_scripts`, `_stage`; viewpool: `NativePool` | hy-views, native/src/views.rs |
| Static read plane | staticplane | hy-static |
| Trace | trace_pairing, trace_bindings, trace_hashes, trace_schema, `trace.read_jsonl`, `trace_watchdog.capture_stacks` | hy-trace, native/src/trace |
| Runtime | runtime_decode, runtime_snapshot (`compare`, `stable_sha256`, `snapshot_id`), runtime_device and rust_frida (Rust device) | hy-runtime, hy-rt-py |

Ported in Rust and tested there, but **not routed** from Python:

| Module | Status |
|---|---|
| `locks.py`, `viewgov.py` | Have Rust twins in `hy-views` (`locks.rs`, `viewgov.rs`, unit tested). The Python modules contain no call into native code and `native/src/views.rs` binds neither, so Python runs them in every mode. |
| `trace_canon.py` | The Python module is never replaced. Rust canonical JSON is used inside the extension's chain walk and pump and the importer, not through this module. `trace_pump` still calls `trace_canon` on its Python path. |
| `trace_reports.py`, `trace.shape` | Routed only with `HYDRALYSIS_TRACE_HELD=1`: measured no faster (see Measurements). |
| `workcopy.edit/revert/add_proposals` | Routed only with `HYDRALYSIS_ROUTE_HOSTED=1`. |
| Engine-driven publish, lifecycle and working-copy code in `hy-views` | Implemented and tested differentially in Rust only. Not called: it needs a `Host` implemented by Python callbacks (`WorkcopyHost`), and `views.py`, `commits.py` and the rest of `workcopy.py` still run in Python. |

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

`runtime` session, native host against the Python server, both on the Rust device (measured, 2026-11-05, 6 rotated pairs in one window on a
machine with other builds running; `hy-fixture` as the target, server already warm, target's own memory left out):

| | Spawn to first read, median (min..max) | Attach to first read, median (min..max) | Server and worker, working set | Private |
|---|---|---|---|---|
| Native host | 74 ms (71..126) | 80 ms (75..125) | 21 MiB | 4 MiB |
| Python server | 196 ms (187..217) | 197 ms (184..232) | 75 MiB | 40 MiB |

Not covered: the Frida device, which is not installed where this ran, so "Python" here is not the `HYDRALYSIS_IMPL=python` path; a target larger than the
fixture; a session that has run for long. The cold start of each server is not in these numbers. Both rows include one `conhost.exe` of the test's console (about 8 MiB).

## Not routed (Python only)

Sizes are bytes of the file, in kB. "Hot" is a judgment from the call graph; no module was profiled.

| Files | Notes |
|---|---|
| `runtime_agents` (62 kB, Frida JS templates), `runtime` (48), `runtime_memory` (32), `runtime_capture` (31), `runtime_worker` (28), `runtime_trace` (26), `runtime_actions` (20) | Also ported, except the Frida JS (`hy_recorder`, what the native host runs for either architecture). Python stays for `HYDRALYSIS_IMPL=python`, `setup`, and `writers` and typed reads, which need the saved analysis through `QueryRunner`. |
| `workcopy` (93), `userscripts` (18), `viewpool` (21), `views` (139), `commits` (99), `hydra` (86) | Orchestration around the routed leaves: engine IPC, heal, sync, publish. The engine does the work in these, so a Rust port is expected to move little CPU or memory (estimate, not measured). |
| `trace` (63, also ported: `hy_trace::action`, what the native host runs), `trace_reports` (29, ported, held back) | Command dispatch and report builders. Python stays for `HYDRALYSIS_IMPL=python` and what the host's `trace` delegates (`native/hydralysis-mcp/PORTING.md`). |
| Cold tooling: `annotations` (18), `trace_footprint` (10), `trace_etw` (5), `environment`, `preparation*`, `workflow_help`, `cli`, `paths`, `targets` | Not on a request path. `mcp` is served by the native host when present. |

## Remaining after the default flip

The flip itself is done: one extension and package data in the wheel, a release job that runs cargo and maturin, one resolver, and a test
matrix (`tests.yml`: Rust on every Python, Python on the oldest, `HYDRALYSIS_EXPECT_MODE` and `HYDRALYSIS_REQUIRE_BINARIES` so neither can
quietly degrade; locally `tools/run_tests.py --mode rust|python`, after `tools/build_native.py --fixtures`). What is left:

1. **Slow or fat paths** (lane h8 slow-paths). Hosted workcopy edit (164 MiB against 87 MiB), the default route's +32 MiB, and the held-back
   report builders and `trace.shape`.
2. **Runtime: what still starts Python** under the native host. `setup`; `writers`, a `read` and a snapshot region that name a `type`, which
   can go native once `hy_recorder::Runner` can reach a native `QueryRunner`.
3. **Other platforms.** There is one wheel, Windows x64. The sdist needs a Rust toolchain, and `hy-agent-dll` and the runtime do not build
   elsewhere. The native host itself still type-checks for `x86_64-unknown-linux-musl`, with the recorder left out: every call that would need
   it goes to Python. That check is `cargo check` with a C compiler that does nothing, since none for that target is installed here: nothing
   was linked or run on another system.

### The x86 agent

A 32-bit (WOW64) target has its own agent, `hy_agent_dll32.dll`: crate `hy-agent-dll` built for `i686-pc-windows-msvc`, with its own hash record on the same
check as the x64 library. `arch/x64.rs` holds the x64 engine as it was and `arch/x86.rs` the 32-bit one; `hook.rs` keeps what the two share. The host stays
64-bit (`inject.rs`, `threadinfo.rs`, `watch.rs`) and picks the library from the target's image. A suspended spawn has no 32-bit `kernel32` yet: the host starts a
thread on a stub of its own, which runs the 32-bit loader with the primary thread still suspended, and then calls `LoadLibraryW`, whose address comes from the
file's export table and the target's module list.

Under the native host a 32-bit `runtime` or `trace` session starts no Python and no Frida (`tests/test_runtime_x86.py`, `LiveTraceX86` in
`tests/test_trace_native_live.py`). In Python's Rust mode a 32-bit target is refused with that reason. Frida runs a target only under `HYDRALYSIS_IMPL=python`; the
Python removal lane takes that path away.

What x86 cannot do that x64 can, and where its replies differ:

- **The stack walk follows frame pointers.** x64 unwinds with `pdata`; a 32-bit image has none. The walk proves each link (inside the thread's stack, aligned, rising,
  a return address in executable memory) and stops at the first that fails, so code built without frame pointers is missing from a `backtrace`, or ends it. The
  caller of the hooked function is always there, being read from the stack. Pinned by `the_walk_skips_a_function_without_a_frame_pointer`.
- **A site inside a function must say `instruction=true`.** x64 finds that out from `pdata`.
- **A return value is `eax`.** The high half of a 64-bit return (`edx`) is not recorded.
- **More sites are refused.** A hook's five bytes cannot take a call (`call $+5`, `__SEH_prolog4` as the first instruction: the tool's `call_in_span`, then the agent),
  non-padding code past a function's end, or a branch into the bytes it moves (scanned up to 256 bytes or the first `ret`). x64 reads the function's extent from
  `pdata`, and has the same refusal for calls. A refusal writes nothing.
- **`expect` holds relocated bytes.** A 32-bit prologue can hold an absolute address (`push offset table` in `WriteFile`). The tool accepts the file's bytes when the
  live ones differ by the module's relocations only, as on x64; 32-bit code is where it comes up.
- **Addresses past 4 GiB answer OS error 87.** The 64-bit layer that runs a WOW64 process is up there; a `modules` list leaves it out.
- **33 MB of shared section** sits in a 2 GiB address space, more of it than in an x64 target.
- **No conformance stamp of its own yet.** A watch needs `watch-stamps/x86.json`, and `tools/watch_conformance.py` needs Frida. The tests write a stamp by hand, as the x64
  ones do. The watch itself passes the same scenario as on x64. A real one is for the lane that ports that tool.
- **A hit counter is `add`/`adc`.** Exact on its thread's ring; the host can read a torn value at a 4 G carry.

Replies name the architecture `ia32`, with `pointer_size: 4`, as they did under Frida. The context of a hit has `pc sp eip esp ebp eax ebx ecx edx esi edi`, as
`captureContext` had; a capture of any other register answers `no register rcx on ia32`.

Compared: every scenario of `tests/test_runtime_native.py` against the host's own x64 session on the same fixture source, reply by reply, with what differs named in
`X86_DIFFERS`. Frida is not installed here and nothing was installed, so **no Frida comparison happened**: Python on Frida was not a reference for any of this.

Measured with `hy-arch-bench` on the same fixture source: 5 rounds, the architecture order rotated each round, on a machine other jobs were using (about 40% CPU), through the agent directly and not through MCP.
Log: `E:\Projects\Hydra\_archive\h8-evidence\x86\arch-bench.log`.

| Measured, median of 5 | x64 | x86 | How far to trust it |
| --- | --- | --- | --- |
| spawn to first read | 83.8 ms (28.9 to 98.5) | 46.7 ms (32.1 to 644) | no difference shown: the ranges overlap and the x86 median being lower is noise |
| attach to first read | 56.0 ms (21.9 to 89.8) | 74.2 ms (24.4 to 142.6) | no difference shown, for the same reason |
| entry hook, added per call | 32.5 ns | 45.3 ns | x86 slower; per-round ratio median 1.19, one round in five inverted |
| return hook, added per call | 58.2 ns | 88.3 ns | x86 slower; per-round ratio median 1.31, one round in five inverted |
| working set of the target | 5716 KiB | 6880 KiB | stable across rounds |
| private memory of the target | 2040 KiB | 2420 KiB | stable across rounds |

Not covered: a real game, captures or backtraces on a hit, contended rings, calls through MCP, and Frida, which is not installed. These numbers predate the x64 tail-call fix below, which adds one comparison to
an entry that wants a return record, per entry already on the shadow stack at or under its slot. They were not measured again.

Defects this lane found and fixed:

- **A request after the target's exit, before the exit watcher saw it,** waited out the agent's 30 s timeout past the request's 20 s, and the worker was retired. `Session::control` waited for the answer alone; it now
  waits for the answer and the process together, so every verb (`ping`, `arm`, `retire`, `detach`) ends when the target does. A running target whose agent does not answer still gets the verb's timeout. Reproduced on demand by
  `rust/crates/hy-recorder/tests/target_exit.rs`, which holds the watcher. The whole-session test, 6 runs with no wait: x64 4 failures before, 0 after; x86 4 of 4 before, 0 of 6 after. Logs: `isolate_stop.log`, `proof_stop.log`, `pre_recorder.log`
  and `fix_recorder.log` in `E:\Projects\Hydra\_archive\h8-evidence\x86`.
- **The same window with a watch armed** marked the watch tainted, which refuses the detach and keeps the worker past the idle limit for good. A session now counts its target as gone by the process itself and not by what the watcher has
  published, and a gone target holds no worker.
- **x64 only: a tail call between two hooked functions ended the target** with `0xC000001D`, on the agent's `ud2`: see `rust/crates/hy-runtime/PORTING.md`. Both architectures now keep the target's record and count the outer call as `unreturned`.

The wider plan, including removing Python from the shipped product, is in `plans/rust-migration/README.md` in the hydra-workspace
repo (not part of this repository).

## Must stay outside Rust

C, C++ and Sleigh (the decompiler and the Ghidra analysis core) are outside this repository. The Frida JS agent could be converted
but needs a Frida-side runtime; not attempted. Test fakes (`tests/fake*.py`) and the Frida stand-in stay Python.
