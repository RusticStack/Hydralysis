# hy-recorder porting notes

The trace path of the runtime worker without Python, for an x64 target. The native MCP host runs it as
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
| `runtime.RuntimeRunner.call`, `_start`, `_claim`, `_release`, `_external_lock` | `runner::Runner` |
| `_mode.agent_dll` | `agent::agent_dll`, also beside the running exe and in its `bin/` |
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

## Deliberate differences

- **Not served yet.** `observe`, `break`, `continue`, `unload`, `patches`, `snapshot`, `write`, `watch` answer ValueError
  "the native recorder does not serve X yet; ..." at the worker; `setup`, `processes`, `compare`, `writers`, a `snapshot` list and a
  typed read (`layout`, `type`) the same at the runner or worker. The worker has no scripts besides the recorder, so `scripts_released`
  is true once it is gone and `paused_hooks` and a status's memory state are empty.
- **32-bit targets.** `Runner` answers `RunnerError` kind `NotNative` after the input checks and before the claim, so the host can fall
  back. A worker started by hand refuses the same image at startup.
- **A paused spawn is resumed before the session closes.** Python's `rust_frida` closes the session first and its resume then fails with
  "session is closed", which leaves a detach of a paused spawn in `cleanup_failed`. Here the same detach resumes and answers
  `spawn_resumed: true`. This is a bug fix in the port; the Python keeps its order. A target that already exited still reports
  "resume owned spawn: session is closed".
- **No `_missing` check.** Nothing optional is needed, so no "install the backend" refusal precedes the claim. The worker-exit message
  keeps its words, which mention `action=setup`, so the texts stay comparable.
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

## Verification

Run on Windows x64 with `cargo --offline --jobs 2` and `RUSTC_WRAPPER=` empty:

- `cargo test -p hy-recorder`: unit and live tests. The live tests need `HY_RECORDER_FRAMELOOP` naming a built frameloop.exe with its
  .map; unset, they print why and pass. `the_runner_drives_a_python_worker_session` also needs `HY_RECORDER_PYTHON`; all the others
  involve no Python process.
- `tests/test_recorder_interop.py` with `PYTHONPATH="src;tests"`: three tests, including a natively recorded segment verified and read by
  `trace_capture`.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` for this crate, `hy-trace` and the native extension.
- Not run: the ported probes on hosts other than the frameloop fixture, and the 32-bit path of the Python worker, which this crate does
  not have. Bases above the fixture's load the same way but no game was traced.
