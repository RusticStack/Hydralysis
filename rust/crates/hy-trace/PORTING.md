# hy-trace: porting notes

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

Port of the Hydralysis trace tool's pure logic from Python to Rust, bound into `hydralysis_native` (`native/src/trace/`)
and routed from Python behind `HYDRALYSIS_IMPL=rust`. The Python stays the specification and the fallback: an input the
port does not model raises `hydralysis_native.TraceFallback` and the Python implementation answers (or raises) as it
always did. `HYDRALYSIS_NATIVE=0` turns the routing off again. Windows x64 only.

## What is ported, and what is routed

| Python | Rust | Routed (`HYDRALYSIS_IMPL=rust`) |
|---|---|---|
| `trace_hashes`: `fnv`, `crc_generic`, `murmur3_32`, `Algorithm`, `Dictionary` (add, resolve, collisions, digest), `annotate_constants`, `interpretation`, `interpret_events`, `scan_constants` | `hashes.rs`, `pyfmt.rs`; binding `native/src/trace/hashes.rs` | yes |
| `trace_reports`: `write_survival`, `observed_edges`, `hook_bypass`, `discovery_report`, `field_writers`, `edges_from_dispatch`, `from_engine_rows` | `reports.rs`; binding `native/src/trace/reports.rs` | routed |
| `trace_watchdog`: `Unwinder`, `_walk`, `capture_stacks`, `modules`, `thread_ids` | `unwind.rs`, `capture.rs` (the only `unsafe`, FFI to Win32); binding `native/src/trace/watchdog.rs` | yes (`capture_stacks`) |
| `trace_watchdog.FrameStallWatchdog`, `write_stall` | `stall.rs` | no binding yet |
| `trace_watchdog.counter_reader` | not ported | A progress source that reads an integer from the target through `pe.Image` and process memory; not part of this step. |
| `profiles/loader.py`, `verify.py`, `queries.py`, `probes.py` | `profile/` (`mod.rs`, `validate.rs`, `verify.rs`, `queries.rs`, `probes.rs`), `pyvalue.rs` | no binding yet |
| `trace_hashes.Registry.add_codec` | `hashes.rs` `Registry` | no binding yet |
| `trace_footprint` | `footprint.rs` (the registry walk is the only `unsafe`, FFI to Win32) | no binding yet |
| `trace_etw.EtwConsumer` | `etw.rs` | no binding yet |
| `trace.read_jsonl` (clean files), `trace_schema.validate_event` (the yes answer), `trace_canon.canonical_bytes` (as `check`) | `jsonl.rs`, `schema.rs`, `canon.rs`; binding `native/src/trace/importer.rs` | yes |
| `trace.shape` (with `_collect_ids`, `_size`) | `shape.rs` for the logic; the binding `native/src/trace/shape_py.rs` works over the Python objects | routed |
| `trace.py` client layer, argument handling, actions, `offline_verify`, `run_tool` | `action.rs`, `action_offline.rs` (see "The tool itself" and "Offline verbs in-process") | through the MCP host (`native/hydralysis-mcp/src/trace_tool.rs`) |
| `trace_pairing`, `trace_bindings` | not ported | Small per-session data, floating point least squares (exactness risk) or file and process plumbing; nothing for the Rust to win. |

`trace_wire`, `trace_capture`, `trace_keys` and `trace_pump` were already Rust (`native/src/trace*.rs`) and are untouched. `runtime_*.py` is untouched.

## Test mapping

Original tests are `tests/test_trace_static.py` (they run against both implementations: `tools/run_tests.py -k test_trace`
with `HYDRALYSIS_IMPL` unset and `=rust`). The Rust tests keep one test per original, named after it.

| Python test | Rust test |
|---|---|
| `HashRegistry.test_builtin_vectors_all_reproduce` | `hashes::tests::builtin_vectors_all_reproduce` |
| `HashRegistry.test_known_values` | `hashes::tests::known_values` |
| `HashRegistry.test_a_profile_codec_needs_vectors_it_reproduces` | `hashes::tests::a_codec_is_accepted_only_with_vectors_it_reproduces`, `codec_refusals_have_the_python_codes_and_texts`, `seeded_and_parameterised_codecs_hash_from_their_params` |
| `HashRegistry.test_corpus_names_feed_the_dictionary` | no Rust twin: `corpus_names` stays Python and uses the ported hashes; the test runs in both modes |
| `HashRegistry.test_a_custom_basis_and_a_seeded_murmur` | `hashes::tests::the_unmasked_basis_survives_empty_input_and_widths_are_checked`, `a_case_folded_codec_hashes_the_folded_text` |
| `HashRegistry.test_entries_record_their_sources_and_resolve` | `hashes::tests::entries_record_their_sources_and_resolve` |
| `HashRegistry.test_a_deliberate_collision_is_ambiguous_and_never_resolved` | `hashes::tests::a_deliberate_collision_is_ambiguous_and_never_resolved` |
| `HashRegistry.test_annotating_constants` | `hashes::tests::annotating_constants` |
| `HashRegistry.test_an_interpretation_revision_keeps_the_raw_value_and_changes_with_the_dictionary` | `hashes::tests::an_interpretation_revision_changes_with_the_dictionary`, `the_digest_is_the_python_canonical_text` |
| `HashRegistry.test_a_name_search_finds_the_code_that_uses_its_hash` | `hashes::tests::a_name_search_finds_the_code_that_uses_its_hash`, `overlapping_matches_are_all_found` |
| `Reports.test_a_later_stage_overwrites_on_most_frames_and_the_report_names_it` | `reports::tests::a_later_stage_overwrites_on_most_frames_and_the_report_names_it` |
| `Reports.test_removing_the_overwrite_turns_every_frame_to_survived` | `reports::tests::removing_the_overwrite_turns_every_frame_to_survived` |
| `Reports.test_a_mixed_run_gives_the_ratio` | `reports::tests::a_mixed_run_gives_the_ratio` |
| `Reports.test_a_consumer_that_reads_before_our_write` | `reports::tests::a_consumer_that_reads_before_our_write` |
| `Reports.test_unknown_is_never_pass_gaps_missing_reads_and_unordered_writes` | `reports::tests::unknown_is_never_pass_gaps_missing_reads_and_unordered_writes` |
| `Reports.test_the_report_is_deterministic` | `reports::tests::the_report_is_deterministic` |
| `Reports.test_hooking_one_overload_reports_the_other_as_a_bypass_with_its_path_and_class` | `reports::tests::hooking_one_overload_reports_the_other_as_a_bypass_with_its_path_and_class` |
| `Reports.test_no_bypass_and_no_writes_are_different_answers` | `reports::tests::no_bypass_and_no_writes_are_different_answers` |
| `Reports.test_the_discovery_report_keeps_three_kinds_of_answer_apart` | `reports::tests::the_discovery_report_keeps_three_kinds_of_answer_apart` |
| `test_trace_extras.Watchdog` (live capture of a child) | `capture::tests::a_capture_of_another_process_walks_its_threads_and_resumes_them`, `a_process_that_does_not_exist_is_refused` |
| (no Python unit tests of the unwinder) | `unwind::tests::*` (push and alloc, leaf, unmapped, malformed codes, chained entries, frame-pointer and stack-scan fallback) written from the behavior list |
| (the rest had no unit tests) | `canon::tests`, `schema::tests`, `jsonl::tests`, `shape::tests`, `pyfmt::tests`: characterization tests from the behavior list |

Differential tests against the Python (generated and mutated input, equal down to dict key order):
`tests/test_trace_hashes_native.py`, `tests/test_trace_reports_native.py`, `tests/test_trace_import_native.py`,
`tests/test_trace_watchdog_native.py` (a live capture of a sleeping child by both).

## Deliberate differences

* **A strict input model.** Reports, shape and the schema check accept only plain JSON shapes (None, bool, int in the 64-bit
  range, finite float, str, list, dict with str keys; a tuple only where a report keeps it, `thread_gen`). Anything else
  is `TraceFallback` and runs in Python: integers beyond 64 bits (serde_json would read them as floats), NaN and
  infinity, non-text keys, lone surrogates, tuples in `shape`.
* **Yes from Rust, reasons from Python.** `validate_event` and `read_jsonl` decide in Rust only that an event or a file is
  valid. For a refusal (and for a damaged file) the Python runs and words the reasons, so the messages are the Python's.
* **Schema patterns.** Python `re` patterns are translated to `fancy-regex` for the constructs the TRACE-1 schema uses
  (`^ $ ( ) (?: ) (?! ) [ ] { } * + ?`, escaped punctuation); `$` becomes "end, or before one final newline" as in Python.
  Anything else in a pattern (letter escapes, flags, nested classes, possessive quantifiers) makes the schema
  unsupported and the Python validator is used.
* **Atomic failed add.** A `Dictionary.add` that raises leaves the Rust dictionary unchanged. The Python leaves the name
  half indexed (see Python quirks).
* **Unicode.** Text predicates use Rust's `char` tables where the Python uses its own (digits and spaces outside ASCII in
  `int(text, 0)`, case mapping of folds) except where emulated in `pyfmt.rs` (`str.strip` emptiness, JSON `ensure_ascii`,
  `float.__repr__`, `int(text, 0)` / `int(text, 16)` for ASCII). A non-ASCII digit string is `NotAscii` and falls back.
* **Message text.** `UnicodeEncodeError` text for an unencodable name is rebuilt by the binding with the same arguments.

## Preserved quirks (do not fix by accident)

* `fnv` with an explicit basis returns the unmasked basis for empty input.
* `scan_constants` returns its hits unsorted when it hit the limit (truncated); sorted otherwise. Hits are found at
  overlapping offsets (`find(form, start + 1)`).
* `find_name_users` reports `truncated` as `len(hits) >= limit`.
* The unwinder over-pops a pc inside an epilogue and raises `IndexError`/`struct.error` on unwind data that is cut short;
  the Rust walk reports that as `Malformed` and the binding raises `IndexError`. A thread is resumed first.
* `max()` over equal keys keeps the first; the Rust uses an explicit first-wins loop where `max_by_key` would keep the last.
* Ints sort before strings in report keys; `None` first.
* `capture_stacks` of the calling process would suspend the calling thread for good (both implementations).
* `shape`: a `coverage` of the reply that is an empty dict counts as reported; the event-id pattern accepts one trailing
  newline (Python `$`); `truncated` keeps the first position of a key; key order of the answer is the Python's.

## Python bugs and oddities found (not fixed)

* `Dictionary.add` in Python indexes some algorithms before a later one raises (an unencodable name), leaving a partial entry.
* `Unwinder._unwind_one` raises `IndexError`/`struct.error` instead of treating truncated unwind codes as "stop".
* `scan_constants` truncation returns unsorted hits, so the first hits depend on section order, not RVA order.

## Measurements

CPU seconds (process time of the operation) and the process peak working set, Windows x64, each workload in its own
process, single runs on generated data (the benchmark scripts are `trace_bench*.py` in the session scratchpad; results in
`E:\Projects\Hydra\_logs\h7\trace\bench.jsonl`). The peak includes building the input, which is the same in both modes. The
outputs of the two modes were compared and are identical.

| Workload | Python CPU | Rust CPU | Python peak WS | Rust peak WS |
|---|---|---|---|---|
| Dictionary of 300k names x 4 algorithms: add, 60k resolves, digest, collisions, 60k event interpretations | 9.91 s | 0.91 s | 669 MB | 302 MB |
| `scan_constants` of a 48 MiB image, 40 constants | 0.52 s | 0.09 s | 164 MB | 119 MB |
| 200k single hashes (fnv1a32 / fnv1a64 / murmur3_32) | 0.33 / 0.34 / 0.48 s | 0.19 / 0.20 / 0.20 s | | |
| 200k single CRC-32 | 0.047 s (`zlib`) | not routed (0.17 s through the extension) | | |
| `read_jsonl` of 100k events (22 MB) | 2.33 s | 0.41 s | 204 MB | 177 MB |
| `capture_stacks` of an 8-thread process, 20 captures | 0.94 s | 0.66 s | | |
| Report builders on 120k events (six functions) | 0.11 to 0.28 s each | 0.16 to 0.33 s each | 243 MB | 288 MB |
| `shape` of 300 replies of about 45 KB | 0.45 s | 0.50 s | 58 MB | 59 MB |

The table above is the first port, which moved whole dicts across the extension boundary and back and was no faster. What
changed, and is now routed with no switch (figures in `PORT-STATUS.md`):

* `observed_edges`, `hook_bypass` and `field_writers` read the events one at a time (`*_each`), so an aggregate never holds them.
* `write_survival` and `edges_from_dispatch` build `reports::Out`, a tree that borrows from the events and has static keys, and
  it becomes Python objects directly; no `serde_json` tree with a hash table per row exists in between.
* A row is read only as far as the report can use it, and only the payload keys it reads.
* `shape` and `discovery_report` and `from_engine_rows` work on the Python objects, which the answer shares as the Python's does.

## Verification

Measured during the h7 port (run logs in `E:\Projects\Hydra\_logs\h7\trace\`, outside this repository):

* `rust/`: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`: all exit 0
  (59 tests in `hy-trace`).
* `native/`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`: all exit 0.
* `tools/run_tests.py -k test_trace` (385 tests, including the four `*_native` parity files): `HYDRALYSIS_IMPL` unset, OK;
  `HYDRALYSIS_IMPL=rust`, OK. (The failures once known in `test_trace_e2e` M1 and `test_trace_gates` M2 did not occur.)
* Extensions built with `cargo build --release` in `native/` (`hydralysis_native.dll` copied to `src\hydralysis_native.pyd`).

## Pairing and bindings (added during the h7 port)

| Python | Rust |
|---|---|
| `trace_pairing.pair_report` | `pairing::pair_report` (binding `pairing_pair_report`; routed with `HYDRALYSIS_IMPL=rust`) |
| `trace_bindings.link_events` | `bindings::link_events` (binding `bindings_link_events`; routed with `HYDRALYSIS_IMPL=rust` since the speed-up pass: the events are read in place into 40-byte records, 2.5x to 4.2x faster than Python, no more memory) |

Tests: `tests/test_rust_parity_pairing.py`, `tests/test_rust_parity_bindings.py` (seeded sessions, shape mutations, JSON text compared
with key order) and the unit tests in each module.

Preserved quirks: CPython's compensated `sum` (3.12+) and float `//` are reproduced operation for operation, so the `mean_abs` and
calibration numbers have the same bits; `max()` keeps the first of equal values; outages and the report keys keep the Python's order.

Deliberate difference: the owner's latest value at each mirror time is found by bisection over the time-sorted owner events instead
of a scan per mirror event (same answer, no longer quadratic).

Not modelled (the Rust raises `TraceFallback` and the Python answers or raises as before): numeric text in `t_mono_ns`, integers
beyond 2^53, float or boolean keys and sequence numbers, a payload that is not a dict, a thread generation that is a pair, an RVA
that is not `int(text[4:], 16)` text, any missing required field (the Python raises `KeyError`; the fallback reproduces that).

## Profiles, footprint, ETW and the stall watchdog (h8)

Twins without PyO3: nothing routes to them yet. `Value` replies keep the Python's keys and key order (`preserve_order`).

API additions to the Python shape: `profile::verify_profile_at` takes `(module, Image, path)` because `hy_pe::Image` has no path and
the fixtures `.map` is read beside the image (`verify_profile` without a path finds no map); `pyvalue` holds `repr`, `str`, truthiness,
`==` and the JSON layouts of the Python.

Tests, one per Python test under its name where it can be, `test_` prefix kept:

| Python tests | Rust tests |
|---|---|
| `test_trace_profiles.py` Loading, Codecs, Verification, Queries | `profile::tests::*`, same names; plus shapes of the error, wrong-typed values, limits, probes |
| `test_trace_profiles.py` BaselineAgainstTheRealFixtures | same names over a synthetic `frameloop.exe` with its `.map`: the real MSVC frames stay Python tests |
| `test_the_limitation_code_is_a_trace_limitation`, `test_the_fixture_functions_are_internal_not_exports` | no twin: they read `trace.LIMITATIONS` and a real fixture |
| `test_trace_footprint.py` RegistrySnapshot | `footprint::tests::*`, same names, on a live HKCU scratch key |
| `test_trace_footprint.py` FixtureRoundTrips | `test_trace_app_registry_value_is_seen_while_the_run_is_in_progress` as a value in a scratch key; the fixture runs stay Python tests |
| `test_trace_extras.py` `test_diff_classify_and_round_trip` | `footprint::tests`, same name |
| `test_trace_extras.py` EtwSupervisor | `etw::tests`, same names, over stand-in `.cmd` tools (`verify_segment` is the Python's) |
| `test_trace_extras.py` Watchdog | `stall::tests`, same names, on a live `ping` |
| `test_trace_stall.py` loop never started, keeps advancing, deadlock | `stall::tests`, same names, with an injected progress closure and a live target |
| `test_trace_stall.py` blocked function named by the map, suspending handler, VEH freeze | no twin: they run compiled fixtures through the Python trace |

Differential: `tests/profile_diff.rs` drives `RusticRE\.venv` under `HYDRALYSIS_IMPL=python` and compares JSON text: the baseline (`data`,
`files`, `sha256`, `session_record`, kinds, builds), 59 manifests (`errors` lists in order), 12 verifications with probe specs and fault
policy, 9 queries, a file snapshot, a registry snapshot of every value type, 2 footprint reports, the stall file. It skips with a message
when that Python is absent.

Deliberate differences:

* **TOML reader.** `toml` crate, not `tomllib`. The text after `not valid TOML: ` differs for a syntax error (the code `profile_unreadable`
  is the same); bad UTF-8 and a BOM give the Python's text. Pinned in `the_toml_differences_are_the_documented_ones`:
  * An integer past i64 is a syntax error, so `profile_unreadable`. The Python reads it, and a `const` or a codec `output` written as a bare
    `0xcbf29ce484222325` loads there and not here. Write it as a string, which both accept.
  * `nan` and `inf` have no JSON form: `profile_unreadable` here, `profile_invalid` or accepted by the validator there.
  * A date or time becomes its RFC 3339 text. A `const` of a date is refused by the Python and kept as a string here. Where the Python keeps
    the date (`note`), it would crash its own `json.dumps` later; the Rust holds a string, with a `T` where `str(datetime)` has a space, and
    `repr` quotes it where the Python prints `datetime.date(...)`.
* **The Python raises, the Rust refuses.** Where a wrong-typed value reaches a set lookup or an attribute (`TypeError`, `AttributeError`: a
  list or table as a hook's event, an identity value, a role, phase, binding or query reference, a scalar `payload`), the Rust adds the
  ordinary refusal. Pinned on both sides in `python_raises`. An unreadable module file is "does not exist", where the Python raises `OSError`.
* **Integers and text.** Non-ASCII digits in `int(x, 0)` are invalid; a digit string beyond i128 is "is not a hash", not the range message;
  case mapping is Rust's; `repr` treats unassigned code points as printable; `OSError` text is exact for Errno 2 and 13 and the system's
  otherwise. Big integers in a module's JSON reply become floats. Lone surrogates in registry strings are lossy.
* **`run_module`** kills the whole tree on timeout (a venv launcher has a child) and waits at most 5 s more for the pipes, where the Python
  would wait for them.
* **ETW.** A second `stop` after a failed one answers `failed` with an empty stderr where the Python raises `ValueError`; a failed `start` is
  an `io::Error`.
* **Stall.** A progress or capture error is a `String` holding `Type: message` whole. `load_baseline().directory` is `None`, the manifest
  being inside the binary. `snapshot` keys come in `read_dir` order (the Python's `rglob` order may differ; `diff` sorts).

Preserved quirks:

* `_rows` names a bad section by its bare key (`builds`, not `target.builds`).
* A hook without an id reports `hooks[N].id:  is declared twice` when a second one lacks it too.
* `bitness = 32.0` passes (`32.0 in (32, 64)`), and `1 == 1.0 == True` holds wherever the Python compares values (`values_round_trip`).
* `$` in the name patterns accepts one trailing newline, so `"h\n"` is a valid id.
* `_map_rva` and `_export_rva` are ported as they are.

## Trace pump (`native/src/trace/`, already Rust)

What the capture writer's Rust twin covers, what stayed in Python, and how equality is checked (formerly `docs/trace-pump-porting.md`).

| Python (the specification) | Rust twin | Use |
|---|---|---|
| `trace_capture.TraceSource` writer half (decode, redact, encode, chain, append, head sidecar, artifacts) | `pump.rs` `TracePump` | batch write with the GIL released; fsync batched on a background thread |
| `trace_pump.SegmentTail` chain walk (CRC, numbering, back link, record hash) | `segment.rs` `scan_chain` | fast path; stops in front of any line it cannot vouch for |
| `trace_capture.verify_segment` | `segment.rs` `verify_segment_file` | whole-file check |
| `trace_keys.annotate` (frame, phase, role keys) | `keys.rs` `annotate_events` | `annotate` tries it, `annotate_python` is the fallback |

Behaviour rules:

* Native is used only when `hydralysis_native` imports and `HYDRALYSIS_NATIVE` is not `0`.
* The native scan never rejects: on anything unusual (bad hash, odd shape, unknown role resolver) it stops or refuses and the Python code
  decides, so accepted and rejected input are unchanged.
* Same observable output: segment bytes, record hashes and head, key ordering, report contents.
* Lock, transport counters and the Frida callbacks stay in Python.

Where equality is tested:

* `tests/test_trace_keys_native.py`: native vs `annotate_python` on hand-made and randomized streams.
* `tests/test_trace_capture.py`: segment bytes/hashes written by the native pump vs the Python writer, tail and verify paths.
* Run each suite three ways: new `.pyd`, the previous `.pyd`, and no `.pyd` (all must pass).

Measuring: `python benchmarks/trace_pump_bench.py --label NAME --out FILE` (synthetic batches through `TraceSource.on_batch`, no Frida).

Known limits: the native crate has no Rust unit tests; equality is proven from Python against the Python twin.

## The tool itself: `action`, `action_offline`, `segment` (h8)

`trace.handle_action` and `_offline` as `hy_trace::action::Tool`, over two traits the host implements: `Engine` (the daemon) and
`Runtime` (the recorder). `native/hydralysis-mcp/src/trace_tool.rs` is the only caller. `action_tests.rs` ports `tests/test_trace.py`
(same test names); `tests/test_trace_native.py` compares every action byte for byte with the Python server, including the engine
requests, over a fake daemon on the real wire.

Stops with `Stop::Delegate`, so Python answers the whole call: `options.report` builders, `mode=pair`, an import file that is not clean
(Python words the damage), a 32-bit target, and arguments only exotic input can reach (`str()` of a nested value).

Deliberate differences:

- An offline import hands `hydra-trace` the canonical bytes of each event, where Python wrote `json.dumps(sort_keys=True,
  ensure_ascii=False)`. The tool reads the same events.
- `scan` reads a segment line with `serde_json` and strict hex for the CRC. Python's `int(text, 16)` also takes `+1234567` and spaces,
  and `json.loads` takes `NaN` and integers past 64 bits. Those lines are `corrupt` or `torn_tail` here. The engine never writes them.
- `run_tool` starts a tool that does not start (an empty file) through Python, which words the `OSError`.

## Offline verbs in-process: the vendored `hydra-trace` library (h8, tracelib)

The released engine v12.3-hydra.6 does not ship `hydra-trace.exe`, so `_offline`'s `run_tool` answered `tool_missing` in every
user's install. The engine's `hydra-trace` crate at tag `v12.3-hydra.6` (commit 5a1d8db393) is now vendored in
`native/vendor/hydra-trace` (what was changed and why: its `PROVENANCE.md`), and `run_tool` calls `hydra_trace::tool::run` on
the calling thread with the same arguments the executable got. The reply fields are unchanged: `verb`, `exit_code`, `stdout`
(last 8000 characters), `stderr` (last 2000), `ok`, and the `report` taken from the last JSON object line of `stdout`.

| Python (`trace.py`) | Rust |
|---|---|
| `find_tool(settings)`: `HYDRA_TRACE_EXE`, else `hydra-trace.exe` beside the engine, else `None` | `action::find_tool() -> TraceTool`: `Exe(path)` when `HYDRA_TRACE_EXE` names a file, else `Library` |
| `run_tool` (`proc.run`, timeout) | `action_offline::run_tool` over `run_library` (default) or `run_exe` (the override, the earlier code) |
| `tool_missing` (`run_tool`, streamed import, offline import) | gone: the library is always there |
| `tool_timeout` (`subprocess.TimeoutExpired`, the child killed) | the same error and text; in-process it is a cooperative deadline (below) |
| `not_available` reply, `offline` status | `TraceTool::describe` |

Verbs now in-process: `import` (a clean JSONL file, rewritten canonically as before; a streamed or oversized JSONL file; a `.dmp`
minidump), `rebuild`, `export` (with `--overwrite`), and `verify` with `options.engine` (the session check against a rebuild; the
segment scan stays this crate's own `verify`).

Deliberate differences from the Python (and from this crate before):

- **No `tool_missing`.** The three places that answered it (`run_tool`, a streamed import, an offline import of a clean file) run the
  verb. `verify` with `engine: true` always adds the `engine` field (Python adds it only when it finds a tool).
  `test_trace.test_the_tool_verbs_need_the_engine_install` and the `tool_missing` half of
  `test_trace.test_import_hands_the_valid_prefix_to_the_tool_and_needs_it` stay Python-only, and the `... no tool` cases of
  `tests/test_trace_native.py` (`offline export no tool`, `offline rebuild no tool`, `offline import no tool`,
  `offline import stream no tool`, `offline import dump no tool`) and the `not_available` reply now differ between the Python
  server and the native host by design.
- **The `offline` line of the `not_available` reply** is `{"verify": "built in", "import": "built in (JSONL -> segment), then <tool>",
  "rebuild/export": "<tool>"}` with `<tool>` = `hydra-trace library of engine v12.3-hydra.6, in-process`, or `<path> (HYDRA_TRACE_EXE)`
  with the override. Python says `Python`, `Python (JSONL -> segment)` and `hydra-trace.exe` / `hydra-trace.exe (not found)`.
- **`HYDRA_TRACE_EXE` stays, as an override only.** It is cheap (the spawn code was already here) and it is what the live tests and a
  differential run against a release-built tool use. An empty value or one that names no file means the library (Python: `None`,
  so `tool_missing`). Nothing is looked up beside the engine any more (`hydra_dir`): the pinned release has no such file, and the
  library is the release's format.
- **`tool_timeout` is cooperative.** The executable was killed at the deadline. In-process, a cancel check (`hydra_trace::cancel`)
  is installed on the calling thread for the call: `import` stops before its next chunk (at most 10 000 events; a deadline of 0
  stops before the first), `export` between its units of work (the bundle is staged and renamed, so nothing partial is left).
  `rebuild` and `verify` have no cancel point in the library and run to the end however long they take. The reply is `tool_timeout`
  with the same text only when the check fired and the verb failed; a verb that finished past the deadline answers its result.
- **`peak_working_set`** in an import report is the host process's peak working set, not the tool's.
- **A panic in the library** is caught at the call (`catch_unwind`): the reply is the verb with `exit_code` 101 and
  `hydra-trace panicked: <message>` in `stderr`, as a crashed executable would give a non-zero exit, and the host keeps running.
  The panic hook still prints the panic to the host's stderr.
- **Output bytes.** `stdout` and `stderr` are what the release executable prints. That needs the library's JSON maps written with
  sorted keys although this workspace unifies `serde_json`'s `preserve_order` on; the vendored crate sorts wherever map order
  reaches bytes (its `PROVENANCE.md`, change 2), and the test below checks it against the release-built executable.

Tests (`src/action_offline_tests.rs`, no executable and no engine involved, `TraceTool::Library` explicitly):
`import_verify_rebuild_and_export_run_in_process`, `a_streamed_import_keeps_the_valid_prefix_and_names_the_damage`,
`a_minidump_that_does_not_parse_is_the_tools_own_failure`, `a_rebuild_of_a_session_that_is_not_there_fails_as_the_tool_does`,
`the_deadline_stops_an_import_and_answers_tool_timeout`, `with_no_override_the_library_runs_the_verbs`, and
`the_library_writes_what_the_release_executable_writes`: with `HYDRA_TRACE_REFERENCE_EXE` naming a `hydra-trace.exe` built from
5a1d8db393 with the engine's own lockfile, the same requests (import clean, streamed and minidump; verify of both sessions; rebuild of
both; export twice) through the executable and the library give equal replies (paths and `peak_working_set` masked) and
byte-identical files (every file of the store and the export bundle except the SQLite `index.db`, whose rows the digests in the
replies compare). It skips without the variable. A mutation check (the `payload` column written in insertion order) made it fail at
the streamed session's verify, so it does see map order.

Not covered: a minidump that parses (the library's own tests build one in a private test module; the differential above uses a
truncated dump), and Python-side tests: `src/hydralysis/_native.pyd` and the MCP host binary were not rebuilt in this lane, so
`tests/test_trace_native.py` was not rerun; its `... no tool` cases need their expectations moved to the in-process answers when it is.
