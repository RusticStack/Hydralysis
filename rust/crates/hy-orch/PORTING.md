# hy-orch: porting notes

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

`prepare`, `job` and `backend` with no Python worker, byte-identical to the Python server (`HYDRALYSIS_IMPL=python`). Python stays the
reference. Windows only (`#![cfg(windows)]`): elsewhere the host delegates these tools as before.

## API mapping

| Python | Rust |
| --- | --- |
| exceptions a tool raises | `fail::Fail::Raise { class, message }`; what only Python can word is `Fail::Delegate(why)` |
| `backends.inspect`, `resolved` (`_RESOLVED`, `_stamp`), `ensure` | `backends::inspect`, `resolved`, `ensure` |
| `backends._download`, `hydra.install`, `urllib` | `backends::download`, `http::{Fetch, WinHttp}` (WinHTTP through windows-sys) |
| `backends._extract` | `backends::extract` (`zip`, plus an own central-directory read for the external attributes) |
| `targets.*` | `targets::*`; ORCH-Q uses `targets::resolve`, `configured`, `target_key` |
| `preparation.plan`, `prepare`, `adopt`, `status`, `cancel`, `start_install`, `_launch`, `locked`, `process_start_ms`, `update_job` | `preparation::*`, `_launch` private as `launch` |
| `proc.popen([python, -m, preparation_worker])` | `preparation::{Launcher, SelfWorker}`: `hydralysis-mcp --preparation-worker <job.json>` |
| `preparation_worker.py` | `worker::run`, `run_with` |
| `exporting.status`, `cancel` | `jobs::export_status`, `export_cancel` (starting an export is not here) |
| `overlayjobs.status`, `cancel` | `jobs::overlay_status`, `overlay_cancel` |
| `decompile_job.status` | `jobs::decompile_status` over `hy_query::decompile_job` |
| `api._workflow` `prepare`, `job`, `backend`, `_with_next` | `tools::prepare`, `job`, `backend`, `with_next` |
| `environment.daemon_status` | `tools::daemon_status` |
| `backups.handle` | `tools::run_backups` over `hy_store::backups` |
| `doctor.handle`, `diagnose` | `doctor::handle` |

The record files, the lock files and their timeouts and the worker's progress lines are the same files in the same bytes: a job started by
either implementation is followed and cancelled by the other (`test_many_processes_preparing_one_target_get_one_job` shares one root
between Rust hosts and Python servers). `create_project` is in both workers, with the fall back to `RusticSetup.java` on `unknown_command`.

## Test mapping

| Python | Here |
| --- | --- |
| `test_backends.py` (all 14) | `tests/backends.rs`, same names. `resolved_names_what_is_missing...` takes the client away, not the JDK (see "Not exercised"); `resolved_is_kept...` observes the memo instead of counting `inspect` calls |
| `test_preparation.py` `PreparationTests` (all 12) | `tests/preparation.rs`, same names but for `venv` (no venv launcher in Rust: `fast_worker_identity_is_not_replaced_by_the_launcher_pid`) |
| `test_preparation.py` `WorkerTests` | `test_mcp_differential_orch.py` `test_prepare_*` (fake engine), `test_engine_prepare_native.py` (real) |
| `test_doctor.py` without a daemon | `tests/doctor.rs` |
| `test_doctor.py` with a daemon, retention, torn tail, unfinished candidates | `test_mcp_differential_orch.py` `test_doctor_*`, each asserting the finding on both servers |
| `test_doctor.py` `test_abandoned_connections_of_both_budgets_are_listed` | not ported: the host keeps no such registry, the section is always empty |
| `test_environment.py` `StatusSpawnsNothing` | `test_a_running_daemon`, `test_installed_with_no_daemon`, `test_status_adopt_doctor_and_stop_of_a_real_daemon` |
| `test_environment.py` the rest (banner, init, roots) | not this crate: `hy_engine::environment` and the host's `env.rs`, tested there |
| `test_engine_prepare.py` `BackendEnsureRace`, `PrepareMatrix` | `ManyAgents` in `test_engine_prepare_native.py` (the mixed-host case, not the matrix) |
| `test_engine_prepare.py` `CancelMidImport`, `KilledWorker` | `Interrupted` in `test_engine_prepare_native.py` |

Added, with no Python counterpart: WinHTTP against a local socket, a cancelled download, the pinned assets compared to the Python source,
a foreign unsealed record read and resealed, owner refusal of a cancel.

## Deliberate differences

- A failing worker's OS error reads `OSError: <text>` where Python names the subclass and its `[WinError n]` words. Only a job's `error`
  field, only for a failure of the file system during a job.
- A failed download or a corrupt archive is worded by WinHTTP and the `zip` crate, not by `urllib` and `zipfile`.
- A client library file is read for its stamps and never imported: a file with the right stamps that Python could not import is not noticed
  here. Other stamps go to Python.
- `job`, `backend status` and `doctor` keep no client pool: one connection per call that needs one.
- `backend action=stop` (`Engine::stop`) does more than `hydra.Engine.stop`, so that no daemon survives it: it holds
  `<state>/rusticre.start.lock` for the whole stop (no launcher is half-way through a start it cannot see), records the stop in
  `<state>/rusticre.stopped` before the shutdown (`hy_engine::stops`), and waits for the JVM's process to end, not only for its
  instance lock. The reply is unchanged (`{"stopped": ...}`). The preparation worker marks itself a background job: once a stop is
  recorded after it began, it joins a running daemon only and never starts one (Python's worker would start a new, detached daemon).

## Preserved quirks

- A reused active job's reply is the raw `update_job` record: it shows the owner's `token_sha256`. `cancel` losing a race gives the raw record too.
- `merge` on a record that is gone writes only the changes (`update_job` does): a worker outliving its root recreates a partial record.
- `doctor` through a server runs on `backends.resolved` settings: a configured JDK too old is set aside for the discovered one and no
  `jdk_too_old` finding appears. Kept: the finding says the daemon will not start, which would be false there, as the daemon starts on the JDK the section names
  (`test_mcp_differential_orch.test_jdk_too_old_is_not_reported_through_a_server_because_it_would_be_false`). The finding appears with settings handed in directly (`tests/doctor.rs`).
  A too-old JDK with no other to discover, through a server, is not exercised: this machine has one in Program Files and `ProgramFiles` cannot be overridden for a child.
- An empty `unpack-*` folder stays behind when an archive is refused.
- `PEFormatError: <repr(value)>` in a prepare's preflight refusal.

## Not exercised

- The real download: `install` is tested against a stub and a local plain-HTTP socket, never TLS or the pinned GitHub assets. `ensure`
  past "already installed" (the whole install branch) has no test in Python or here, its parts do.
- The words `jdk missing`: this machine's JDK in Program Files is always discovered, and Rust has no seam for Python's patch of `_children`.
- `decompile_job` tolerates a record with no `result_path`, where Python raises `KeyError`: `hy-query`'s, not changed here. Workers always
  write that field.

## Verification

See `native/hydralysis-mcp/PORTING.md`, "Verification of prepare, job and backend".
