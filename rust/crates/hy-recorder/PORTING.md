# hy-recorder porting notes

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

The runtime worker and its client without Python, for an x64 or a 32-bit (WOW64) target: every `runtime` action except the ones listed under Deliberate
differences. The native MCP host runs it as
`hydralysis-mcp.exe --runtime-worker <session dir>`; the crate's own `hy-recorder-worker` does the same for tests. Same mailbox files
and IPC wire as `hydralysis.runtime_worker`, in both directions: `tests/test_recorder_interop.py` has Python's `RuntimeRunner` drive a
native worker, and `the_runner_drives_a_python_worker_session` has `Runner` drive a Python worker.

## API mapping

| Python | Rust |
| --- | --- |
| `runtime_worker.main`, `RequestGate`, the deadline guards | `worker::worker_main`, `worker::RequestGate`, `worker::guarded` |
| `runtime_worker.RuntimeAgent` (`startup`, `snapshot`, `publish`, `cleanup`) | `agent::Agent` |
| `runtime_actions.ActionsMixin.handle`, `_module`, `_site`, `_patcher` | `Agent::handle`, `Agent::module`, the module branch of `Agent::read`, `Agent::patcher` |
| `runtime_trace.TraceMixin` (`trace_start`, `trace_stop`, `trace_cleanup`, `_trace_probe`, `_start_etw`, `_start_watchdog`) | `Agent`, same names |
| `runtime_trace.trace_plan`, `parameters`, `normalize_sampling`, `check_hooking`, `expected_bytes` | `plan::trace_plan`, `plan::RecorderDefaults`, the same functions in `plan` |
| `runtime_capture.CaptureMixin` (`capture`, `_trace_option`, `_capture_start`, `_capture_stop`) | `Agent`, same names |
| `runtime_capture.capture_host_op`, `summarize`, `list_captures`, `read_capture`, `verify_capture` | `capture::host_op` and the same names |
| `trace_capture.TraceSource` | `source::TraceSource` |
| `trace_capture` encoder, pump and verifier | `hy_trace::wire`, `hy_trace::writer` |
| `rust_frida.RustSession`, `RustRecorder` | `target::Control`, `recorder::Recorder` |
| `runtime_ipc` | `ipc` |
| `durable`, `locks.LaneLock` | `mailbox` |
| `runtime.RuntimeRunner.call`, `_start`, `_claim`, `_release`, `_external_lock`, `_memory_gate` | `runner::Runner` |
| `runtime_worker.main --processes` | `runner::processes` over `target::processes` (toolhelp) |
| `runtime_actions` `observe`, `break`, `continue`, `unload`, `patches` and `runtime_agents`' probe source | `hooks` |
| `runtime_memory` `write`, `watch`, `memory_gate`, `runtime_memory_policy` | `memory` |
| `runtime_snapshot` take, `capture.compare_snapshots`, `list_snapshots` | `snapshot`, `capture` |
| `runtime_decode` | `decode` |
| `_mode.agent_dll` | `agent::agent_dll`, also beside the running exe and in its `bin/` |
| `rust_frida.verified_agent_dll` | `agent::verified_agent_dll`, which holds the file open across the injection |
| exceptions by class (`ValueError`, `PermissionError`, ...) | `RunnerError { kind, message }`; `Display` is `kind: message` |
| - | `pe::is_32bit_image`, new |

## Test mapping

| Python | Rust |
| --- | --- |
| `TraceSourceTests` in `tests/test_trace_capture.py` | `source::tests` (one test per behaviour; the source of each is named above the group) |
| `tests/test_trace_capture.py`: the plan, policy and shape refusals | `plan::tests` |
| `tests/test_runtime_capture.py` | `capture::tests`, `agent::tests::a_capture_window_runs_without_a_target` |
| `RuntimeCase` in `tests/test_runtime.py`: status, limits, owner, ended sessions, claims | `agent::tests`, `runner::tests` |
| `LocalIPC` in `tests/test_runtime.py` | `ipc::tests` |
| `tests/test_durable.py`, the mailbox half | `mailbox::tests` |
| `test_trace_e2e`: `test_frameloop_every_frame_and_stage_is_recorded_without_loss` | `tests/frameloop.rs`: `every_frame_and_stage_is_recorded_without_loss` |
| `test_trace_e2e`: `test_a_deadlocked_frame_loop_is_captured_by_the_worker_watchdog` | `tests/frameloop.rs`: `a_stalled_frame_loop_is_captured_by_the_worker_watchdog` (frameloop's end, not the deadlock fixture) |
| `test_trace_e2e`: `test_etw_without_elevation_is_visible_as_missing_coverage` | `tests/frameloop.rs`: `an_etw_source_is_running_or_recorded_as_refused` (both outcomes) |
| - | `tests/frameloop.rs`: `a_running_target_is_recorded_stopped_and_left_running`, `a_running_program_is_attached_and_recorded`, `the_runner_drives_a_python_worker_session` |
| `tests/test_runtime.py`, `test_runtime_write.py`, `test_runtime_watch.py`, `test_runtime_snapshot.py`, `test_runtime_authorized.py`: the refusals and shapes | `tests/test_runtime_native.py`: the same calls against both servers, reply by reply, on a live fixture |

## Deliberate differences

- **Handed to Python.** `Runner` answers `RunnerError` kind `NotNative`, and the host delegates, for `setup` (it installs the Python
  binding) and for a runner with no `Analysis` asked for `writers`, a `read` naming a `type` or a snapshot region naming a `type`. The host gives its runner one
  (`SavedAnalysis`, on `hy_host::query`), so through the host those three are native; `src/writers.rs` is `runtime.writers`, `runtime._layout` and their helpers.
- **`script_sha256`** of a probe is the SHA-256 of its canonical parameters, since no JavaScript source exists here. It is as stable
  and as specific; it does not equal Python's value on the Frida device, nor is it comparable with one.
- **Non-finite floats in a snapshot** are their `repr` strings, and a negative `compare` limit is clamped: JSON has no such numbers, and
  a negative limit is otherwise an index from the end, which no caller means.
- **`scripts` lists the recorder first**, then the probes.
- **The order of `processes`** is toolhelp's, in both the host and Python's Rust device. Frida's own order was not compared: Frida is not
  there to compare.
- **Tainted watches.** A session with a debug register not proved clear keeps its worker past the idle limit, as Python does, for as long as its target exists: Python keeps it even then. The path
  to a real tainted state cannot be reached on a live fixture, so it has a unit test over injected watch state only.
- **The target's exit does not wait for the exit watcher.** `target_gone` asks the session's process handle as well as the watcher's published state, and an `unload` whose target goes during the wait succeeds, as one that found it gone does. A
  request in the watcher's 200 ms window answers at once on every action (`tests/target_exit.rs`, which holds the watcher, on both architectures). `Agent::hold_exit_watch` exists for that test only.
- **The idle limit ends a worker whose host has gone**, with the target running or gone (`WorkersEnd` in `tests/test_runtime_native.py` and `tests/test_runtime_x86.py`). A test that fails before it detaches has its worker and target ended by
  `Workspace.stop_workers`, each by pid and start time.
- **32-bit targets** run here, on the agent `hy_agent_dll32.dll`, where Python's Rust device refuses them and `HYDRALYSIS_IMPL=python` has Frida. `AgentLibrary::for_image`
  picks the library; the host checks the running process against it before anything is written. What differs from an x64 session, and why, is in `PORT-STATUS.md` (The x86
  agent). Against Frida's replies: the same names (`ia32`, `pointer_size: 4`, the context's registers, `no register X on ia32`) by reading `runtime_agents.py`, not by running
  it, since Frida is not installed.
- **The watch stamp of a 32-bit target is looked up as `x86`**, the name `runner.rs` reads and the conformance tool writes. Python looks it up by `Process.arch`, `ia32`, under
  which no stamp is ever filed: a watch on a 32-bit target could never pass there. A Python defect, left for the removal lane.
- **No `_missing` check.** Nothing optional is needed, so no "install the backend" refusal precedes the claim. The worker-exit message
  keeps its words, which mention `action=setup`, so the texts stay comparable. Python now asks the same way: only a target the Frida
  device must serve needs the backend (`runtime._missing`).
- **The agent library is held open across the injection.** Both check it against the build's record (`hy_agent_dll.dll.sha256`) before
  anything is spawned or stopped, with the same refusal. Python checks and then injects, so a small window remains there; here the file
  stays open share-read-only until the target has loaded it. The check catches corruption and a stale or swapped library. It does not
  stop someone who can write to the package's folder, since the record sits beside the library. A library named by
  `HYDRALYSIS_AGENT_DLL` is checked when it has a record, and a build in a cargo target folder needs none.
- **IPC failures say `errno=None winerror=None`.** The os error's numbers are not carried through `ipc`; the OS text after the colon is.
- **Settings order.** `hooking`, `sampling` and the integer settings are read before the plan, not after: a request wrong in both a
  probe and one of those says the settings refusal first. The ring checks are at the head in both.
- **The accept loop polls** a nonblocking listener every 5 ms rather than a 0.25 s socket timeout. Not visible on the wire.
- **`hook` and `file` of a stall.** Python mutates the result the watchdog then keeps as `last`; here the summary's `last` is recorded by
  the receiver, since the watchdog's copy is not writable. The file on disk has `hook` and no `file`, as in Python.
- **Module events.** `int(message["size"])` of a non-numeric size is 0 here, not an exception out of the message thread.

## Preserved quirks

- `capture` read, verify and list go through the session's files with no worker, even for a session that does not exist
  (`{"captures": []}`, "this session has no capture").
- The segment id is `<runtime session id>/agent/<gen>`, not `trace.session`; `trace.session` only has to be present.
- `status` answers `worker_alive: false` with `state` being the whole published record, so `state.state` is a nested key.
- `ready.pid` is the worker's, not the target's, and `ready.target.pid` is the target's.
- A runner's `TimeoutError` retires the identity-checked worker, leaving the target's state unknown.
- `trace.owner` is only in memory: never in a capture record, a log or `state.json`.
- `HYDRALYSIS_AGENT_DLL` naming a missing file is a refusal, not a fall-through to the package's copy.
- A paused spawn given up on is resumed before its session closes, in both implementations (`spawn_resumed: true`). A target that already
  exited still reports "resume owned spawn: session is closed". Python used to close first, which left that detach in `cleanup_failed`;
  it now matches, in `RuntimeAgent.cleanup` (`DetachOfAPausedSpawn` in `tests/test_runtime_native.py`).
- A later process's `stop` of a capture stops the capture and then the engine answers `not_owner`. Documented and left as it is.

## Verification

Run on Windows x64 with `cargo --offline --jobs 2` and `RUSTC_WRAPPER=` empty:

- `cargo test -p hy-recorder`: unit and live tests. The live tests need `HY_RECORDER_FRAMELOOP` naming a built frameloop.exe with its
  .map; unset, they print why and pass. `the_runner_drives_a_python_worker_session` also needs `HY_RECORDER_PYTHON`; all the others
  involve no Python process.
- `tests/test_recorder_interop.py` with `PYTHONPATH="src;tests"`: three tests, including a natively recorded segment verified and read by
  `trace_capture`.
- `tests/test_runtime_native.py` with `PYTHONPATH="src;tests"`: six scenarios, each run by the Python server on the same Rust device and by
  the native host, reply by reply; Frida itself is not compared, because no binding is installed where the tests run. The same scenarios
  then run with no Python reachable, and every process under the host is checked after each call.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` for this crate, `hy-trace` and the native extension.
- `tests/test_runtime_x86.py`: the same scenarios on `hy-fixture32.exe` against the host's x64 session, reply by reply, and with no Python or Frida reachable.
- Not run: the ported probes on hosts other than the frameloop fixture, and the Python worker's 32-bit path on Frida, which is not installed. Bases above the fixture's load the
  same way but no game was traced.
