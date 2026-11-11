# hydralysis-mcp porting notes

The Python implementation these notes compare with (`src/hydralysis`) was deleted after its answers were recorded; b8dd152 is the
last tree with it. "Python" below is that reference: the differential tests now read its answers from `tests/recordings/`, and
nothing in this crate falls back to Python, starts it or reads a variable that selects it. The sections that describe Python
modes, workers and launchers are the port's history.

The host answers the same stdio MCP as `hydralysis/mcp.py`. `src/tools.rs` follows `hydralysis.api.call`, on `hy-pe`,
`hy-query`, `hy-store` and `hy-engine`. `tests/test_mcp_differential.py` is the definition of "same": it sends the same
requests to the Python server and to the host and compares reply bytes.

## API mapping

| Python | Rust |
| --- | --- |
| `mcp.Server.handle`, `serve`, `_read_envelope` | `server.rs`, `wire.rs` |
| the `json.loads` and UTF-8 error texts of a bad message | `pyerror.rs` |
| `api._check_call` | `hy_engine::api::validate_call` |
| `api._image`, `_addr`, `_exported_name` | `tools::image_of`, `resolve_address`, `exported_address` |
| `api._cursor`, `_regex`, `refusal_text` | `tools::cursor_of`, `hy_query::pyre`, `tools::refusal_text` |
| Python's `re` (compile errors, `re.I`, `(?a)`, lookarounds, backreferences) | `hy_query::pyre`: a translation to `regex`, or to `fancy-regex` for what only a backtracker reads |
| `crossbuild.run` (`ghidra_query action=diff`) | `hy_host::crossbuild`, run by the `overlay-job` worker as kind `diff` |
| `exporting.start`, `export_worker.run` (`ghidra_query action=export`) | `export_job.rs`: `start` in the host, `hydralysis-mcp export-job <job.json> <generation>` as the worker |
| `api.call` PE branches | `hy_query::tools`, `hy_query::prologue` through `tools::body` |
| `api.call` evidence branches | `hy_store::evidence` through `tools::evidence_add`, `evidence_list` |
| `api._workflow` checks, `backend action=help` | `tools::backend`, `prepare`, `job`, `help.json` |
| `api._workflow` bodies of `prepare`, `job`, `backend`; `preparation_worker.py` | `hy_orch::tools`, `hy_orch::worker` (see `rust/crates/hy-orch/PORTING.md`), through `tools::orchestrated`; `--preparation-worker` in `main.rs` |
| `environment.describe`, `banner`, `announce` | `hy_engine::environment`, `env.rs` |
| `hydra.set_harness` | `tools::harness_label` |

## Native, with no Python worker

There is no Python worker: `worker.rs` and `python -m hydralysis.worker` are no longer started by anything, and the host has no code that
could start one. Every tool call and every command is answered by the host. An input the Rust readers do not model exactly is refused
as `NotImplementedError: the native host has no exact answer for <what>` (`tools::unmodelled`) and changes nothing; a panic in a native
body is refused as `RuntimeError: the native <tool> body failed (a bug in the host): <message>` (`tools::panicked`).

Fully native: `fingerprint`, `imports`, `disasm`, `inspect`, `xrefs`, `callers`, `callees`, `function`,
`bytes`, `strings`, `sigscan`, `prologue`, `evidence_add`, `evidence_list`, `ghidra_run` (`hy_host::run`), `ghidra_query` (`hy_host::query`), on Windows `prepare`, `job`, `backend` (`hy_orch`), and the CLI names `sections`, `exports`, `ghidra_scripts`.

No path of the host imports the engine's `ghidra_session.py`, and no Python worker does either in Rust mode: `engine_client.NativeClient` goes to the Rust
launcher for a missing or wedged daemon and for a mismatched install, and `hydra.load_client` gives no library in Rust mode. A daemon the host has to start is started
by the host's `hydra_client::launcher::Daemon` (`hy_host::link`). `tests/test_cold_session_native.py` proves it: one session with `ghidra_query`, `prepare`, `job`, `backend`,
`ghidra_run`, `trace` and `runtime` from no daemon on the real engine, and no process under the host is Python.

`ghidra_query` is compared with the Python server action by action in `tests/test_query_native.py`: answer, refusal, engine error, edit, address map, the requests
the engine receives, no worker. `tests/test_host_concurrency.py` has six hosts share one target from a cold start.

`ghidra_run` with a daemon up does not repeat the engine-readiness check of `backends.resolved`: a client or JDK path gone from the config while its daemon runs is not
refused. Arguments that are neither a line nor a list and a `view` that is not a string are worded as Python's. `test_native_host.GhidraRunDifferential` compares each reply,
refusal, engine question and job record with the Python server; `GhidraRunStartsNoPython` proves the session starts no process.

The host is also the publish and overlay worker: `hydralysis-mcp publish-job <job.json>` and `hydralysis-mcp overlay-job <job.json>`
(`hy_host::jobs`), which `views.start_job` and `overlayjobs.start` launch instead of a Python worker.

Every tool's `_check_call` refusals are native.

`ghidra_query action=export` is `export_job.rs`: the option checks, provenance, reuse and resume of `exporting.start`, and the worker
`export_worker.run` as `hydralysis-mcp export-job`. Python's `export_worker.validate_completed` and `exporting` read the files it writes
(`tests/test_query_native.py`, `ExportJob`). A `decompile` job is `hy_host::jobs` (`decompile-job`), as before.

Refused instead of delegated, with what is missing in Rust:

| What | Refusal |
| --- | --- |
| `runtime` and `prologue session=` with the test suite's Frida stand-in | `NotImplementedError` (Frida) |
| `runtime` on a package with no agent library | `RuntimeError: this package has no runtime agent library: ...` |
| `trace`: a report input of a shape the builders do not model (a frame that is a float), an install the host cannot read plainly | `NotImplementedError`, naming the input |
| `backend` and the launch report on a configuration `describe` cannot word | `NotImplementedError`; the launch report says `unavailable` |
| `prepare`, `job`, `backend`: a record a worker never writes (no `log_path`, a non-numeric `created_at`, `targets.json` holding a non-object) | `NotImplementedError` |
| A PE that `hy-pe` cannot read at all where pefile can (`PeError::Format`) | `NotImplementedError` |

`type_edit` kinds `export_bundle` and `import_bundle` are named by the catalog and dispatched by neither implementation: both answer
`unknown type_edit kind` (`tests/test_query_native.py` compares them). Porting or dropping them is an owner decision.

`writers`, a `read` naming a `type` and a snapshot region naming a `type` are `hy_recorder::writers` over `SavedAnalysis` (`src/trace_tool.rs`), which asks `hy_host::query`.
`tests/test_runtime_analysis_native.py` compares them with the Python server. `job` with `options` is `hy_orch::jobs::filtered`.
`backend component=runtime`, `inspect` and `install`, and `runtime setup` answer ready from the package's agent library (`tools::runtime_backend`): there is nothing to fetch.

`prologue session=` asks this host's recorder (`patches`) for the live bytes (`TraceHost::prologue_call`), as `api._live` does.

Corners that used to go to Python and are native now, each in Python's words unless listed under "Deliberate differences": a `hash:`
address, a `name:` address on a build with an address map, a help topic that is not text (`repr` of any JSON value), a `cursor` past
half of `i64`, an image `hy-pe` calls `Unsure`, a device path, an address or `image_base` with PEP 515 underscores, quotes, backslashes or
control characters (`int()`'s `repr` in the refusal), a configuration that cannot be read, and I/O and SQLite failures (an evidence
ledger that cannot be opened is `OperationalError: unable to open database file`, with rusqlite's `: <path>` removed).
`tests/test_mcp_differential.py` (`test_the_former_worker_corners_with_no_python`) sends them to both servers.

Still refused (`NotImplementedError`), each on an input no caller has sent: an address or `image_base` holding a non-ASCII character
(`int()` takes any Unicode decimal digit) or longer than 30 characters, and a help topic holding a non-ASCII character that is not
alphanumeric (Python's `repr` escapes those by Unicode category).

`cursor`, `truncated=true next_cursor=N`, `min_length`, `fingerprint limit/pattern/detail=functions`, `name:<export>`, every `next:`
line of a refusal (`api.refusal_next` in `hy_engine`, from the catalog's table) and `options.topic` are native.

`trace` is `hy_trace::action` over `src/trace_tool.rs`: a connection of its own to the running daemon (`hydra-client`) and the recorder
(`hy_recorder`, in a child `hydralysis-mcp.exe --runtime-worker <folder>`). A session of an x64 target starts no Python, ingest at
`stop` included (`tests/test_trace_native.py`, `tests/test_trace_native_live.py`).

`runtime` is `hy_recorder::Runner` over the same worker, for every other action on an x64 target. `tests/test_runtime_native.py` compares
each action's success, refusals and errors with the Python server on the same device, and proves the no-Python claim: with
`HYDRALYSIS_PYTHON` naming nothing, all its scenarios still answer and no process under the host is Python. There is no session a
Python worker started: nothing starts one.

## The command line

`hydralysis <command>` is this binary: `src/cli/` is `hydralysis/cli.py` and `_entry.py`. `_entry.py` stays only so the console script of a Python install reaches it.
`tests/test_cli_differential.py` is the definition of "same": every parser's refusals and help, every command's success, refusal and error, in the same bytes
as `cli.py`, with `DIFFERS` empty; a copy of the binary named `hydralysis.exe` beside no Python proves the rest (`NoPython`).

| Python | Rust |
| --- | --- |
| `argparse`, as Python 3.15 behaves | `cli/argparse.rs` |
| `cli.main`'s parser tables | `cli/table.rs`, and the help text `cli_help.json` (generated by `tools/gen_cli_help.py` until the Python package went; edited by hand since, with the parser table) |
| `cli._pair`, `_options`, reading a checks file | `cli/payload.rs` |
| the `OSError` words | `cli/pyos.rs` |
| `cli.main`'s commands, `_await_decompile_job` | `cli/mod.rs` |
| `_entry.main`, `mcp_launch` for `hydralysis mcp` | `main.rs`, `cli::main` |

A command runs on the tool the MCP host would answer with (`tools::body`), so every command is native and none starts Python. Without a host in the package `_entry.py` keeps the Python `cli.py`; `HYDRALYSIS_IMPL=python` asks for it and exits 2 when there is no Python to ask.

Differences of the command line:

- `hydralysis --version` is new; Python's parser refuses it with exit 2.
- `hydralysis environment` and `hydralysis evidence-bundle` are new names for `python -m hydralysis.environment` and `.evidence_bundle`, in `cli/extra.rs` and in `cli.py` alike. `ExtraCommands` compares them; only the `exported_at`, ids and digests of a bundle are masked, because they differ per run.
- Help and usage are the bytes of Python 3.15's `argparse` at 80 columns with no colour, whatever `COLUMNS` or the terminal say. Python's own text moves between 3.13, 3.14 and 3.15.
- Output is always UTF-8. Python writes the console's code page, or `?` and a `UnicodeEncodeError` when a name does not fit it.
- A Python exception nothing catches (`TypeError` on `--options 5`, `OverflowError` on a huge offset) is `Type: message` and exit 1, or `call`'s JSON envelope. Python prints a traceback.
- `hydralysis mode` is gone: it reported which implementation ran, and there is one. It is refused as an invalid choice, the root help no longer lists it, and the recorded Python help is compared with `mode` taken out of it (`test_cli_differential`).
- `int()` takes ASCII digits here, not any Unicode digit. `--options` refuses `NaN` and `Infinity`. `difflib`'s autojunk rule is not applied (it needs 200 characters).
- `hydralysis-mcp --help` is now the command line's help (was one line), and `hydralysis-mcp` with no arguments still serves MCP. `hydralysis` with no arguments prints help.
- An argument holding a lone surrogate is read lossily.
## Deliberate differences

- Two hints name tools that went with the Python package, so the host no longer names them. An agent library that does not match
  its hash record ends `nothing was injected; reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev`
  (Python: `reinstall the package, or rebuild it with python tools/build_native.py`); a missing library says `cargo xtask dist`
  embeds both and `cargo xtask dev` puts them beside the executable. The watch-stamp refusals (`conformance_stamp_missing` and
  the fixture-build one) end `...; none matches`, without `: run tools/watch_conformance.py [--bind-build <exe>]`.
  `test_runtime_native` compares them with the recorded Python words, those hints replaced.
- The environment's `legacy_root` and `root_unpinned` findings suggest `hydralysis environment init`, not `python -m hydralysis.environment init`.

- `runtime action=setup` and `backend inspect|install component=runtime`, on a package with its agent library: the host answers `ready` and names the library, and starts no job.
  The Python installed a pinned Frida with pip and, for `install`, answered a job record: with no Python there is no pip and no Frida, and the recorder needs neither.
- A request holding a lone surrogate escape or the literals `NaN` and `Infinity` is a -32700 parse error: serde_json does
  not take them, Python does. A lone surrogate is also the only way to reach Python's `-32603`: its reply cannot be encoded
  as UTF-8. No client sends these.
- The launch report is no longer cached in the temp folder: computing it natively takes less time than reading the cache
  did, so `HYDRALYSIS_MCP_ENV_TTL_S` is gone. It costs nothing to keep setting it.

- `trace` joining the daemon: the check is TCP plus the token's `hello`, where the Python also reads the JVM's lock file; it does not
  copy scripts or write the daemon configuration, which only starting a daemon needs. None, or another install's, goes to the launcher.
- A launch that fails with something other than a `LaunchError` (a `java.exe` Windows will not load, when the caller is in no job): `OSError: <system text> (os error 216)`, where
  Python's `OSError` reads `[WinError 216] <system text>`. The class and the system's text are the same; the number sits elsewhere. A `backend action=stop` failing that way too.
- A client library whose stamps are not (protocol 3, client 1.1.0) used to go to a worker that spoke that library. There is no such worker now: `require_native_client` refuses it in the
  words of the stamp check. The releases this host pins all carry those stamps.
- `trace` and cancellation: `notifications/cancelled` during a native `trace` call stops nothing in the engine. The Python sends the
  engine a `cancel`. Native `trace` calls are bounded by the engine's own patience, and long work comes back as a job.
- A profile that is not valid TOML: `profile_unreadable` in both, with the Rust parser's words after `not valid TOML: `.
- Regular expressions (`hy_query::pyre`, every tool and action that takes a pattern): a pattern `re` refuses is refused with `re`'s words and position;
  `(?a)` makes only `\w`, `\d`, `\s` and `\b` ASCII. Differences from `re`, each on a pattern no caller has sent: `\N{name}` is refused; a repeated
  lookaround (`(?=a)*`) is refused with `fancy-regex`'s words; a lookbehind of variable width (`(?<=a+)b`) is accepted where `re` refuses it; an error
  only `fancy-regex` finds is worded as it words it; a match that reaches the backtracking limit (one million steps) counts as no match, where `re` would
  keep going. `HY_PYRE_CASES` runs `pyre`'s ignored test against a table of `re`'s own answers (`differential::answers_as_python_re`).
- `ghidra_query action=diff`: a checks file that is not JSON is `ValueError` with `json`'s words; Python raises `JSONDecodeError` with the same words.
- `ghidra_query` options that read a file (`diff` checks, a batch `file`, a corpus, an archive): an operating system failure other than a missing file
  or a denied one is worded `[WinError n]` with the system's text, as `os.stat` words it.
- What a Python worker used to answer and the Rust readers do not model exactly is refused (`NotImplementedError`, table above) rather
  than answered in Python's words. The corners `test_mcp_differential.REFUSED_HERE` lists are the ones a test sends.
- A panic in a native body is a `RuntimeError` refusal naming the tool; it used to be handed to the worker.
- An I/O failure of a native tool (reading an image, an evidence ledger) is worded `<class>: [WinError n] <system text>` (`hy_store::pyos::os_error`),
  as Python's `OSError` words it; an SQLite failure is `OperationalError: <SQLite text>`.
- An image `hy-pe` calls `Unsure` (a layout pefile reads its own way) is answered from `hy-pe`'s lenient reading, where Python
  answers from pefile's. The export's `imports` row uses the same lenient reading.
- A `cursor` past half of `i64` is clamped to `i64::MAX / 2`: the page is the same (empty) one Python gives.
- `ghidra_query action=export`: `code_sha256` in the provenance is the SHA-256 of this executable, where Python hashes its own exporter
  modules; a job either wrote is reused only by the same implementation. An `OSError` writing the job is `OSError: <words>`.
  The worker's log (`log_tail` in the record) words a PE body hash it cannot compute with `hy-pe`'s error (`Format("...")`), where
  Python prints `repr()` of pefile's exception.
- `ghidra_query action=decompile`: an option number past 64 bits is `OverflowError`, and an `int()` of a non-ASCII digit string is
  `ValueError: invalid literal for int() with base 10: '<text>'`, where Python's `int()` takes any Unicode digit.
- The launch report (`hydralysis/environment` in `initialize`) on a configuration `environment.describe` does not model is
  `unavailable`, naming why; Python described it.
- `backend action=inspect component=runtime` keeps `expected_version` in its ready reply: Python's own ready reply in `runtime.inspect`
  carries it too, so the golden reference without it is the Python server's other path, not a difference to remove.
- The golden `gq-*` replies differ in `engine.mode` and `program` on purpose: the reference ran with `HYDRALYSIS_IMPL=python`, where
  `ghidra_query` asks the engine; the Rust path answers static reads from the static plane (`hy_static`). The signature
  `undefined entry()` against `undefined entry(void)` was a bug, now fixed: `hy_static::rows` prints `void` for an empty parameter list
  only when the signature's source is not `DEFAULT`, as Ghidra's `FunctionDB.getPrototypeString` does.

## Preserved quirks

- `resolve` failing for any reason falls back to the export table, so a `name:` the file exports needs no engine. The host assumes
  that failure when the build has no map; `backends.resolved` raising something other than `ValueError` on a broken engine install
  would be an error in Python and an answer here.
- A tool's limits accept what `int()` takes: `"5"` and `5.9` pass, `true` is refused, `null` is a `TypeError`.
- `PEFormatError: 'text'`: `str()` of that exception is the `repr` of its value.
- A VA-looking bare address that maps both ways is refused as ambiguous.

## Verification

`python tools/run_tests.py -k test_mcp`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
`NORMALISED` in the differential test lists what is normalised: the process id and the time in a claim.

No call reaches a Python worker, checked three ways on the release build (`tools/build_native.py --fixtures --jobs 2`, both copies
checked with `cmp`): `worker.rs` is gone and nothing in `native/hydralysis-mcp/src` spawns `hydralysis.worker`; with
`python -m hydralysis.worker` resolving to a stand-in that logs its start, no call of any tool starts it
(`test_mcp_native.Lanes.test_no_call_starts_the_worker_python_used_to_run`); and the former worker corners answer with
`HYDRALYSIS_PYTHON` naming no interpreter (`test_mcp_differential`, `test_cli_differential`, `test_trace_native`), while
`NoPython.test_no_call_starts_a_process` sees no child process under the host for any native case or corner.

Results of the ports lane (Rust mode, `HYDRALYSIS_ROOT` and `HYDRALYSIS_CONFIG` in a work folder): `test_query_native`,
`test_mcp_differential`, `test_mcp_native`, `test_cli_differential`, `test_rust_parity_logic`, `test_runtime_native`,
`test_runtime_analysis_native`, `test_mcp_differential_orch` and `test_trace_native` in one process, 312 tests OK; `test_native_host`
alone, 195 OK (1 skipped by design; run after the others in one process, its `Routed` classes skip on the mode). `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --jobs 2 -- -D warnings`, and `cargo test` of `hydralysis-mcp`, `hy-query`, `hy-engine`,
`hy-store`, `hy-trace`, `hy-static`, `hy-host` and `hy-orch` pass.

## Verification of prepare, job and backend

Results on the release host of this branch (`tools/build_native.py --fixtures --jobs 2`, the copies checked with `cmp`), each Python module
run in the default mode and with `HYDRALYSIS_IMPL=python`, same counts in both:

| Module | Tests | Result |
| --- | --- | --- |
| `test_preparation` | 14 | OK |
| `test_backends` | 14 | OK |
| `test_doctor` | 14 | OK |
| `test_environment` | 21 | OK, 3 skipped |
| `test_mcp_native` | 18 | OK |
| `test_mcp_differential` | 7 | OK |
| `test_mcp_differential_orch` | 25 | OK |
| `test_engine_prepare_native` (`HYDRALYSIS_ORCH_REAL=1`, real engines, run once) | 6 | OK in 117 s |

`test_engine_prepare_native`: `create_project` on the h8-launcher engine and the `script RusticSetup.java` fallback on h7-jvm; status, doctor,
adopt and stop of a real daemon; 4 Rust and 2 Python processes preparing one target get one job; a killed worker turns `interrupted` and
prepare-again works; cancel in the middle of an import, also followed by prepare-again.

`cargo fmt --check`, `cargo clippy -p hy-orch -p hydralysis-mcp --all-targets --jobs 2 -- -D warnings`, and
`cargo test -p hy-orch -p hydralysis-mcp --jobs 2` (backends 20, doctor 7, preparation 17, host 14) pass.

Normalised in `test_mcp_differential_orch`, besides ids, times and hashes: the number in `the daemon exited with code N`.
`ghidra_session.py` gives -1 once the exited process cannot be opened and the real code while it still can; over ten runs per server
Python gave -1 eight times and 1 twice, the host nine times and once.

Unexplained: `test_preparation` failed once (1 of 14), on its first run, during a cargo build. The output was discarded, so which test is
not known. It did not recur in about 15 further runs, 6 of them under build load.

Not exercised is listed in `rust/crates/hy-orch/PORTING.md`.
