# hy-host porting notes

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

The engine side of `views.py`, `commits.py`, `workcopy.py` and `userscripts.py`: a native `hy_views::views::Host` over the vendored
`hydra-client`. Everything `hy-views` decides (leader election, the commit point, settling, recovery) stays in `hy-views`; this crate
is the part that talks to the engine and the worker processes that run it.

## API map

| Python | Rust |
| --- | --- |
| `hydra.Engine` (one connection per role and lane), `hydra.set_harness`, the client label | `link::Link`, `link::identity` |
| `query._keys`, `query.forget`, `workcopy` copy building, sync, abandon and adopt | `copies` |
| `workcopy` proof of a copy (`shown` names, the reference snapshot) | `proof` |
| `views._build_candidate`, the apply and verify of a publish candidate | `candidate` |
| `targets.resolve` | `targets` |
| the callbacks a `Host` needs (`workcopy.heal`, `open_program`, `probe`, attribution) | `host::NativeHost` |
| `viewpool` and `python -m hydralysis.views` (the publish job), `overlayjobs` (sync, rebuild, repair and commit jobs) | `jobs`, `hydralysis-mcp publish-job`, `hydralysis-mcp overlay-job` |
| `commits.run_commit` and its steps | `commit` |
| `userscripts.run`, `QueryRunner.program_for`, `workcopy.reader`, `userscripts._save_view` | `run` |

From Python, `native/src/hosted.rs` binds these as `hosted_call_rs(name, args_json, host)`, and `viewnative.engine_routed` routes the Python
functions to it when `viewnative.native_engine(settings)` says the engine is the real client of a real install.

## Test map

| Python tests | On the Rust path |
| --- | --- |
| `test_views.Processes` (the 24-publisher storm with leaders killed, exit at each stage) | `test_native_host.Processes`: same tests, `hydralysis-mcp publish-job` is the publisher, no Python on the wire (`test_no_python_touched_the_publish`) |
| `test_views`: Publish, Queue, Batch, PublishRecovery, VerifyBeforeHead, Recovery, Rebase, Merge, VerificationCanFail, MergedFrom, Guards, LateRecords, DeadEnds, Storm | `test_native_host.<Name>Native` |
| `test_commit`: Preconditions, HappyPath, Subsets, ReferenceSnapshot, Revert, Archival, Stale, Busy, Abort, AfterPublish, LineageCreation, Sealing, Tamper, LineageLog | `test_native_host.<Name>Native` |
| `test_commit.FaultMatrix` (every exit point, torn publish and intent lines) | `test_native_host.FaultMatrixNative`: the commit is `hydralysis-mcp overlay-job` in its own process, and an exit is a real one |
| The tests that replace a Python function to reach a moment (`commits.Intent.write`, `_backup`, `_verify_candidate`, `_decompile`, `views._build_rebased_copy`) | The same-named test in `test_native_host`, the moment planted on the wire (`fakewire` `hooks`, `before`, `rewrites`) or in a job stopped at a fault point (`pause:<folder>`). `AfterPublishNative.test_a_finalize_that_fails...` is skipped: it is the path of `test_a_lock_failure_in_finalize...`. `test_the_reference_is_the_working_copy...` only checks the outcome, not the reference's contents |
| (no Python test: a Rust-only behaviour) a job worker after `backend action=stop` | `tests/stop_is_final.rs` (no engine); the live reproduction is `E:\Projects\Hydra\_logs\h8\daemon\live_stop.py` |
| `test_userscripts`, `api` `ghidra_run` | `test_native_host.GhidraRunDifferential` (each reply and refusal, what the engine was asked, the job record, against the Python server on the same world); `GhidraRunStartsNoPython` |

The wire is `tests/fakewire.py`: `fakehydra` behind the socket `hydra-client` speaks, so what runs is what a real daemon gets.

## Deliberate differences

- **The native worker is one process per job, not a warm pool.** `viewpool` keeps warm Python interpreters because starting one costs
  more than the publish; `hydralysis-mcp` starts in milliseconds. `viewpool` is not used on this path.
- **A new leader gathers a burst before its first build** (`hy_views::publish::gather`: 40 ms steps, at most 4, while the queue grows). A
  warm Python worker took long enough to start that a burst had sealed by then; a native worker built alone and the others waited for a
  second build (p99 1,733 ms in `publish1-before`). A publish with nobody behind it pays one step. The outcome of each changeset is decided as before.
- **A publish job takes no lock to start** (`jobs::start_publish`, `views.start_job` in Rust mode). Python holds `.start.lock` across its two
  sealed writes, a lock with nothing to protect here: the job's folder is its own and no check depends on it. On an HDD the eight job starts of a
  burst stood in line behind it (one worker started every 200 to 700 ms) and past 5 s a publisher got `busy` with its changeset sealed. The Python
  body keeps the lock: it only runs in Python mode, or without the binary. `start_overlay` holds it for its check and the record, not across the
  settings and the process start, where Python's `overlayjobs.start` still holds it for both.
- **Job records and job settings take fewer flushes than Python's** (`hy_core::fsio::Durability`): one for a job record, none for `settings.json`,
  where Python's `write_json` forces both. A power cut can then show an older state of a job, whose worker it has ended anyway.
- **A cold daemon is the Rust launcher's** (`hydra_client::launcher`, in-process): `link::launch`, whose failures keep `engine_client`'s words
  (`Hydra engine did not start: ...; log ...`, `Hydra engine refused: ...`). `start_daemon` is the same for a client that holds its own connection.
- **A job worker does not start the daemon again after a stop** (`hy_engine::stops`). `publish-job`, `overlay-job` and `decompile-job`
  mark themselves background workers; when such a worker finds no daemon and a `backend action=stop` was recorded at or after it began,
  `link::launch`/`start_daemon`/`Link::connect` answer `_not_connected` with the stop's words instead of starting one, and a daemon it
  started in the instant the stop was recorded is stopped again. Python's workers start a new, detached daemon that outlives the stop
  for `hydra_idle_s`: a publish worker still settling its changeset (`settle_own`, `retire_copies` on a fresh writer link) after the
  agent saw the outcome is the cause of the surviving daemons, shown live (`E:\Projects\Hydra\_archive\h8-evidence\daemon`: on the
  pre-fix binary a `publish-job` worker spawned the surviving JVM after `backend stop`, at once or after `ENDPOINT_WAIT_S`; none with the fix). Interactive processes are unchanged.
- **Cancellation goes through the engine's `cancel`**, on the worker's own connection; `ghidra_run` watches the host's call state.
- **The stamp check of `hydra.load_client` is not repeated at attach.** A worker joins a daemon that the host already checked; the pin
  check on `hello` is kept (`hydra_allow_unpinned` included).
- **The store's default validator is the identity on objects in the worker.** Stored records that are clean are fixed points of it, and the
  extension keeps the Python validator.
- **A host keeps its reader connection and open programs between calls.** The Python server starts a `QueryRunner` per call and opens
  again. The questions asked of the engine are otherwise the same, and `test_native_host.asked` compares them.
- **The extension holds connections of its own.** A Python process with `hosted_call_rs` has its Python `Engine` connections and the
  native ones side by side, both ordinary clients of the daemon.

## Preserved quirks

- `hydra.EngineError` is a `RuntimeError` in Python, so `except (ValueError, RuntimeError)` around the replay of a candidate also takes
  an engine refusal: `candidate_failed`, counted. `candidate.rs` does the same on `Error::Engine`.
- A `ghidra_run` with a `readonly` run that attempted changes is `state=failed` and raises `script job ... failed`, with the job record written first.

## Verification

`tests/test_native_host.py` in Rust mode; `cargo fmt`, `clippy` and `test` on this crate. Publish measurements: `PORT-STATUS.md`, evidence in
`E:\Projects\Hydra\_archive\h8-evidence\views`.
