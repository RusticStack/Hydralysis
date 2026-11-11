# Hydralysis Python to Rust: port status

**The port is finished and the Python product is gone (lane `r/h8-nopy`).** `hydralysis.exe` (crate `native/hydralysis-mcp`,
bin `hydralysis`, built by `cargo xtask dist`) is the whole product: the command line, the MCP server, the job workers and both
embedded agent libraries. `src/hydralysis`, the extension `hydralysis._native` (crate `native/`, with `hy-py` and `hy-rt-py`),
`pyproject.toml`, the wheel and its tooling are deleted; there is no `HYDRALYSIS_IMPL`, no Python fallback, no Python worker and no
`mode` command. The tests stay Python: they drive the executable (`cargo xtask dev --fixtures` builds the layout they use) and
compare it with Python's answers frozen in `tests/recordings/` and `rust/tests-data/python-parity/`. What went with the package
is in `tests/REMOVED.md`. Everything below is the record of the port as it stood with the Python package (b8dd152 is the last
tree that has it): its switches, routes and measurements describe that tree, not this one.

**`r/h8-orch` (merged) adds:** on Windows the host answers `prepare`, `job`, `backend` and `ghidra_query` with no Python worker (`rust/crates/hy-orch`, with a Rust worker behind
`hydralysis-mcp --preparation-worker`; `rust/crates/hy-host/src/query.rs`), and starts a daemon itself: in Rust mode nothing imports the engine's `ghidra_session.py`, in the host or in a
Python process (`engine_client.NativeClient` goes to the Rust launcher). `runtime` `writers`, typed `read` and typed snapshot regions are native too. Still delegated, with the reason
in `native/hydralysis-mcp/PORTING.md`: `ghidra_query` `export`, `diff`, a batch `file` and bulk type imports, a Python-only scan regex;
`trace` damaged imports and report inputs the builders do not model; and the corners listed there. `backend component=runtime` inspect and install and `runtime setup` answer ready from the agent library. `list_classes` and `list_namespaces` still need an engine action: no query route answers them
(`docs/tool-mapping.md`, `tests/test_parity_surface.py`). Statements below about these tools being Python's are older than this.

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
| `HYDRALYSIS_MCP` (also `RUSTICRE_MCP`) | auto | `python`: Python server. `native`: requires the `hydralysis-mcp` binary (exit 2 if absent). Unset or anything else: Python server when the mode asked for is Python, else the native host if the binary is found (`HYDRALYSIS_MCP_BIN`, the package's `bin/`, the interpreter's folder, `PATH`), else the Python server. The host answers most tools itself, in full or in part (`native/hydralysis-mcp/PORTING.md` lists what it hands on); the rest go to a Python worker it starts on the first such call. |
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
| Views and working copy | views: `live_generations`, `master_ids`, `editors_since`, `outstanding`, `reserve_generation`, `validate`; commits: `recover`, `in_flight_ids`, `request_abort`, `revert`; revisions: `dependents`; workcopy: `edit`, `revert`, `add_proposals` (Rust holds the parsed store, `_sync` and `heal` stay in Python; see `rust/crates/hy-views/PORTING.md`), `base_master_gpr`, `read_gpr`, `store_corpus`, `store_archive`, `verify_archive`, `_replayable`, load/save of the store; userscripts: `check_options`, `choose`, `list_scripts`, `_stage`; viewpool: `NativePool` | hy-views, native/src/views.rs |
| Static read plane | staticplane | hy-static |
| Trace | trace_pairing, trace_bindings, trace_hashes, trace_schema, trace_reports, `trace.shape`, `trace.read_jsonl`, `trace_watchdog.capture_stacks` | hy-trace, native/src/trace |
| Runtime | runtime_decode, runtime_snapshot (`compare`, `stable_sha256`, `snapshot_id`), runtime_device and rust_frida (Rust device) | hy-runtime, hy-rt-py |
| Views, commits and working copy (engine paths) | views: `rebase`, `merge`, `seal_changeset`, `drain`, `run_publish_job`, `start_job` (a native worker; `views.start_job` starts it through `hy_host::jobs::start_publish`, hosted verb `views_start_job`, with no `.start.lock`); commits: `run_commit`; workcopy: `edit`, `revert`, `add_proposals`, `repair`, `_sync`; overlayjobs: `start` (a native worker, every kind but `diff`) | hy-host, hy-views, native/src/hosted.rs, `hydralysis-mcp publish-job`, `overlay-job`; `viewnative.engine_routed` |
| `ghidra_run` | userscripts: `run`, on the MCP host | hy-host, native/hydralysis-mcp |

Ported in Rust and tested there, but **not routed** from Python:

| Module | Status |
|---|---|
| `locks.py`, `viewgov.py` | Have Rust twins in `hy-views` (`locks.rs`, `viewgov.rs`, unit tested). The Python modules contain no call into native code and `native/src/views.rs` binds neither, so Python runs them in every mode. |
| `trace_canon.py` | The Python module is never replaced. Rust canonical JSON is used inside the extension's chain walk and pump (`NATIVE`) and the importer, not through this module. `trace_pump` still calls `trace_canon` on its Python path. |
| The Python bodies of the routed engine paths | Stay as the fallback: `HYDRALYSIS_IMPL=python`, a fake engine that answers in the process, a Python seam replaced (fault injection, a patched `workcopy` function), or a `progress` callback or a held lane lock passed in. `native_engine` decides, and `tests/test_native_host.py` holds the Rust path to the Python tests. |

## Command line (lane `r/h8-cli`)

`hydralysis` is the host binary (`native/hydralysis-mcp/src/cli`). `_entry.py` forwards to `bin/hydralysis-mcp.exe` when the package has one and keeps `cli.py` for `HYDRALYSIS_IMPL=python` or no host. A command is native exactly when its tool is; what a tool delegates goes to the worker's op `api`. `tests/test_cli_differential.py` compares every parser's refusals and help and every command's success, refusal and error with `cli.py`, byte for byte, with `DIFFERS` empty, and `NoPython` proves no process starts. Deliberate differences: `native/hydralysis-mcp/PORTING.md`. Every module is classified in `docs/python-removal-inventory.md`.

New native routes in this lane: `trace options.report` (survival, writers, bypass, links, footprint, names, discovery) and `mode=pair`, `prologue session=`, `ghidra-scripts`, `sections`, `exports`, `runtime setup` and `backend inspect|install component=runtime` (deliberately no Frida), `hydralysis environment` and `hydralysis evidence-bundle` (new names for `python -m hydralysis.environment` and `.evidence_bundle`).

`benchmarks/bench_cli.py`, this machine with other lanes building, 5 rounds of 5 fresh processes, three variants rotated within each round, median over 25 runs each. Measured; log `E:\Projects\Hydra\_archive\h8-evidence\cli\bench-cli.json`. `native` is the binary alone, `forward` is the console script of a Python install today (Python, then the binary), `python` is `HYDRALYSIS_IMPL=python`. Python here has no `--version`: that row is its parser refusing the flag.

| row | native ms / peak MB | forward ms | python ms / peak MB | python / native, median of the rounds' medians |
|---|---|---|---|---|
| `--version` | 10.1 / 5.4 | 87 | 202 / 23.8 | 19x |
| `tools` | 9.2 / 5.4 | 98 | 169 / 21.5 | 19x |
| `sections --exe <the host>` | 36 / 24.6 | 107 | 230 / 52.6 | 8.4x |
| `mcp`, start to the reply to tools/list | 11.6 / 6.3, 1 process | 100 | 185 / 24.0, 1 process | 16x |

Not covered: a first run after a reboot, a command that delegates (that pays for the worker on top), and any run on a quiet machine. `forward`'s peak is not shown: it would be the Python parent alone.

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

On the merged tree, measured, same window, 6 rotated pairs against the lane's tip (`E:\Projects\Hydra\_archive\h8-evidence\int3\v\publish`): p50 856 against 857 ms, p99 1,042 against 3,522 ms (that run; the other five 891 to 1,016), 8 against 17 of 144 over 1 s.
The slow p99 is always the first burst, the view's first publish: every agent waits in the seal together (2,653 and 855 ms) and later bursts are normal; base shows it too. Registry writes do not cause it: none during any burst on either side.
A fresh copy of the tree seals that burst 170 to 480 ms slower than the warm tree (5 pairs of 5, measured, under outside load; only the paired seal is usable from that run). What takes the time, and the 2.6 s worst case, are not established.

### `hy_publish` under load: `.start.lock`, flushes, where the time goes (h8-publock, 2026-11-05)

Base is h8/integration 70cf7a8. Measured, same window, rotated pairs on a real engine (`h7-scope`), fx fixture, 8 agents, 3 bursts per run, 250 ms poll (`publish_bench.py`). The data dir and the project copy are on the
drive named; the engine, the JDK and both source trees are on C: for every run. An ETW run on D: confirms it for the JVM: its 115 flushes are all on D:, and 5,015 of its 5,203 writes map to D:, 158 to no name and 30 to names on C: under the install, where a reused file object is the likely reason (not resolved). Earlier tables in this file recorded no data placement and ran the source tree from E:, so they do not compare with this one.
Evidence: `E:\Projects\Hydra\_archive\h8-evidence\publock`: `pairs` (tags: `quiet8` and `solo2` are the windows with builds only, the name is not a claim of an idle machine; `eight` and `solo` the windows with the game; `storm24` E:), `fixprof` and `prof` (traces), `etw` (the JVM's files), `logs` (`load.tsv` from `quiet8` on, `flushprobe.jsonl`, `estorm`, `gates1`), `scripts`. The JVM on C: and E: rests on `daemon_config`, which puts its tmp, settings and cache under the data root; only D: had an ETW run.

| Drive, window | Side | p50 ms | p99 ms | Over 1 s | `busy` |
|---|---|---|---|---|---|
| D:, other lanes' builds running (CPU median 44%) | Base | 980 | 1,513 | 46 of 96 | 0 |
| | This lane | 1,027 | 1,316 | 54 of 96 | 0 |
| C:, same window | Base | 963 | 1,423 | 40 of 96 | 0 |
| | This lane | 872 | 1,042 | 11 of 96 | 0 |
| D:, with a game and builds running | Base | 1,385 | 1,808 | 96 of 96 | 0 |
| | This lane | 1,348 | 1,725 | 96 of 96 | 0 |
| C:, same window | Base | 1,674 | 2,809 | 96 of 96 | 0 |
| | This lane | 1,632 | 1,986 | 96 of 96 | 0 |
| D:, one publish alone (3 pairs, 18 samples, 20 ms poll) | Base | 680 | 1,135 | 1 of 18 | 0 |
| | This lane | 655 | 877 | 0 of 18 | 0 |
| C:, one publish alone | Base | 735 | 886 | 0 of 18 | 0 |
| | This lane | 754 | 995 | 0 of 18 | 0 |
| E: (HDD), for information, 2 pairs | Base | 7,735 | 11,557 | 48 of 48 | 3 of 48 |
| | This lane | 4,108 | 5,163 | 48 of 48 | 0 |
| E:, 24 agents, 1 burst, 2 pairs | Base | 16,992 | 24,920 | 48 of 48 | 27 of 48 |
| | This lane | 11,543 | 23,957 | 48 of 48 | 0 |

The 1 s limit: **not met on D: or C: with eight agents** (D: p50 over 1 s in this window; C: p50 under, p99 just over, and with a game running neither comes close). Met for one publish alone on both, in the window without the game. Single unpaired runs of this lane in a calmer moment gave D: 853 / 1,009 and C: 847 / 956 ms, so the limit is close and depends on what else the machine runs. A paired gain on D: is not shown (differences of -118 to +104 ms per pair); C: gains in 3 of 4 pairs. The seal, which every publisher waits for, halves on D: (130 to 65 ms p50) and drops on C: (84 to 53).

**The `busy`.** Cause reproduced: each job start held `.start.lock` for its sealed writes with a 5 s wait, so on a slow disk the starts of a burst stood in line (workers started one every 200 to 700 ms, all changesets sealed by 230 ms) and the last ones timed out with the work sealed. `start_publish` takes no lock. `test_publishers_on_a_slow_disk_start_their_jobs_without_a_busy` and `test_24_publishers_on_a_slow_disk_never_get_a_busy` prove it, also with TEMP on E:. A `busy` after a seal, still possible in Python mode, now says the changeset is sealed and safe, nothing needs redoing, and how to follow it.

**Flushes per publish, Hydralysis's own** (measured, traced run, flushes of a burst divided by its publishes): D: 23 to 27 down to 12 to 16, C: 22 down to 11 to 15, alone 33 to 37 down to 24 to 27. The JVM adds about 5.5 per publish in a burst (one ETW run on D:). `Processes.test_a_publish_forces_what_recovery_relies_on_in_order_and_no_more` holds the order and the count.

**Where a burst of eight goes** (measured, one traced run per drive, one burst, ms; D: / C:): worker start and lock 55 / 51, backup 185 / 190, fork 63 / 62, replay and save 94 / 92, force 11 / 9, manifest 19 / 15, verification 233 / 256, seal and `CURRENT.log` 10 / 5, warm base and results 69 / 63, then the client's poll and reply, about 110. Flush time summed across all processes, largely in parallel: 196 / 75. So on D: and C: the drive is not the limit: the same stages take the same time on both, and the largest are engine work: 72 sequential decompiles for verification (sum 480 to 490), four `fork_project` (sum 157 to 169). What moves the numbers most is what else the machine runs: one publish alone took about 1,500 ms with the game running and about 700 ms without, on both drives. Estimated, not done: writing the results before `warm_base` would cut about 60 ms from every publisher and move that cost to the first read after a publish.

**E:** is the drive's fsync and seek cost, as the per-stage trace shows (base: about 235 flushes per burst of eight at about 100 ms p50 with eight writers, sum 19 to 29 s across processes, while C: and D: stay under 1 s for the same flushes). Slower, and no longer failing.

**The first publish of a run** (burst 0 is 60 to 200 ms slower than later bursts in a warm tree). A fresh copy of `hydralysis-mcp.exe` costs about 500 ms on first launch against about 10 ms after, on all three drives, which fits the 170 to 480 ms a fresh tree cost, since the spawn is in the seal; a first-seen scan is the likely cause, inferred and not proven. In a warm tree: nine lazily imported Python modules (+50 to 100 ms in status, +60 ms in the seal, measured) and cold decompiles in verification (+140 to 200 ms; JVM warm-up is inferred). Ruled out as the main cause: bytecode (3 pairs, no clear difference) and registry writes. The 2.6 s worst case was not reproduced: not established. On a release install, which is launched many times, the fresh-copy part does not apply.

Not covered: the 16-agent mix, whose KotOR input is gone; a target larger than the fixture; a machine with nothing else running (other lanes were building throughout, and the owner's programs ran in part); a real power cut (the crash tests kill processes and drop the files the flushes do not guarantee).

## Not routed (Python only)

Sizes are bytes of the file, in kB. "Hot" is a judgment from the call graph; no module was profiled.

| Files | Notes |
|---|---|
| `runtime_agents` (62 kB, Frida JS templates), `runtime` (48), `runtime_memory` (32), `runtime_capture` (31), `runtime_worker` (28), `runtime_trace` (26), `runtime_actions` (20) | Also ported, except the Frida JS (`hy_recorder`, what the native host runs for either architecture). Python stays for `HYDRALYSIS_IMPL=python`, `setup`, and `writers` and typed reads, which need the saved analysis through `QueryRunner`. |
| The rest of `workcopy` (93), `userscripts` (18), `views` (139), `commits` (99), `hydra` (86); `viewpool` (21) | Query-side readers (`QueryRunner` holds a Python engine), `heal`, and the Python fallback of the routed engine paths. `viewpool` is the Python worker pool, unused on the Rust path. |
| `trace` (63, also ported: `hy_trace::action`, what the native host runs) | Command dispatch. Python stays for `HYDRALYSIS_IMPL=python` and what the host's `trace` delegates (`native/hydralysis-mcp/PORTING.md`). |
| Cold tooling: `annotations` (18), `trace_footprint` (10), `trace_etw` (5), `environment`, `preparation*`, `workflow_help`, `cli`, `paths`, `targets` | Not on a request path. `mcp` is served by the native host when present. |

## Remaining after the default flip

The flip itself is done: one extension and package data in the wheel, a release job that runs cargo and maturin, one resolver, and a test
matrix (`tests.yml`: Rust on every Python, Python on the oldest, `HYDRALYSIS_EXPECT_MODE` and `HYDRALYSIS_REQUIRE_BINARIES` so neither can
quietly degrade; locally `tools/run_tests.py --mode rust|python`, after `tools/build_native.py --fixtures`). What is left:

1. **Runtime: what still starts Python** under the native host. `setup`; `writers`, a `read` and a snapshot region that name a `type`, which
   can go native once `hy_recorder::Runner` can reach a native `QueryRunner`.
2. **Other platforms.** There is one wheel, Windows x64. The sdist needs a Rust toolchain, and `hy-agent-dll` and the runtime do not build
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

Measured with `hy-arch-bench` on the same fixture source on the merged tree (after the tail-call fix): 7 rounds, the architecture order rotated each round, through the agent directly and not through MCP.
Log: `E:\Projects\Hydra\_archive\h8-evidence\int3\x\arch-bench.log`.

| Measured, median of 7 | x64 | x86 | How far to trust it |
| --- | --- | --- | --- |
| spawn to first read | 30.2 ms (28.2 to 33.0) | 32.4 ms (28.8 to 37.8) | no difference shown: the ranges overlap |
| attach to first read | 23.9 ms (22.3 to 38.4) | 38.3 ms (24.9 to 39.4) | no difference shown: the ranges overlap |
| entry hook, added per call | 24.7 ns | 29.4 ns | x86 slower; per-round ratio median 1.21, no round in 7 inverted |
| return hook, added per call | 47.0 ns | 60.1 ns | x86 slower; per-round ratio median 1.24, no round in 7 inverted |
| working set of the target | 5740 KiB | 6884 KiB | stable across rounds |
| private memory of the target | 2084 KiB | 2472 KiB | stable across rounds |

The lane's earlier run (32.5 and 58.2 ns on x64, 45.3 and 88.3 ns on x86; `E:\Projects\Hydra\_archive\h8-evidence\x86\arch-bench.log`) was on a machine at about 40% CPU and in another window, so the lower figures here are not a gain.
Not covered: a real game, captures or backtraces on a hit, contended rings, calls through MCP, and Frida, which is not installed. The bench hooks one function that is not nested, so the tail-call fix's one compare per entry already on the shadow stack at or under its slot is not exercised at depth: that cost is not measured.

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
