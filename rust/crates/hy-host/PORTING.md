# hy-host porting notes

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
| `test_userscripts`, `api` `ghidra_run` | `test_native_host.GhidraRunDifferential` (each reply and refusal, what the engine was asked, the job record, against the Python server on the same world); `GhidraRunStartsNoPython` |

The wire is `tests/fakewire.py`: `fakehydra` behind the socket `hydra-client` speaks, so what runs is what a real daemon gets.

## Deliberate differences

- **The native worker is one process per job, not a warm pool.** `viewpool` keeps warm Python interpreters because starting one costs
  more than the publish; `hydralysis-mcp` starts in milliseconds. `viewpool` is not used on this path.
- **A cold daemon goes to Python.** Starting the daemon takes the engine's Python launcher (`HYDRALYSIS_LAUNCH_PYTHON`, `<py> <hydra_client>
  ensure`). `ghidra_run` with no daemon to join answers through the Python worker; a publish worker uses that launcher itself. When the
  engine ships a native launcher this goes.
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

See `PORT-STATUS.md` and the lane report (`E:\Projects\Hydra\_archive\h8-evidence\views`).
