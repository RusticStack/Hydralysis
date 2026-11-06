# hydra-trace: vendored from the Hydra Engine

Original: `Ghidra/Framework/HydraNative/crates/hydra-trace` of the Hydra Engine (RusticStack/hydra-engine, a fork of
NationalSecurityAgency/ghidra), Apache-2.0 (`LICENSE`, `NOTICE` copied from the engine root at the same commit).
Source commit: `5a1d8db393a7151463404b5291b36e60a7f5d553`, the commit of tag `v12.3-hydra.6` (the release Hydralysis pins),
taken with `git archive`, so the snapshot is the committed tree and not the engine's working tree.

Why: the released engine does not ship `hydra-trace.exe` (its `Ghidra/Features/HeadlessSession/support` holds only
`hydra-agent.exe` and `hydra-etw.exe`), so the `trace` tool's offline verbs (import, rebuild, export, verify with
`engine`) had nothing to run in a user's install. `rust/crates/hy-trace` now calls this library in-process through
`tool::run`; see `rust/crates/hy-trace/PORTING.md`.

Kept: every file of the crate: `src/` (the library and `main.rs`), `tests/` (`crash.rs`, `golden_bytes.rs`,
`import_cli.rs`, `privacy.rs`, `scale.rs`). Nothing was dropped.

## Changes against the original

The trace store format (segments, the batch manifest, `session.json`, the decode journal, the index rows and their
digest, export bundles) is the release's. Each change below exists to keep it so in this workspace, or to make the
command line callable as a library.

1. **Manifest** (`Cargo.toml`). The engine's workspace manifest is gone (this crate is a member of the repository's one
   workspace), so the manifest states its own package fields and the engine's lints (`unsafe_op_in_unsafe_fn = "deny"`,
   clippy `undocumented_unsafe_blocks = "warn"`), not the workspace's. Dependencies:
   - `rusqlite` 0.37 (`bundled`, `hooks`) instead of the engine's 0.32: one binary links one SQLite and the workspace
     already uses 0.37. The bundled SQLite is 3.50.2 here, 3.46.0 in the release. The schema, the SQL and the rows are
     the same; the index file's pages need not be byte-identical, and nothing compares them (the index digest hashes the
     rows, and it is equal: see Verification).
   - `serde_json` comes from the workspace, where `preserve_order` and `float_roundtrip` are on (feature unification).
     `float_roundtrip` only changes float parsing; TRACE-1 records carry no floats. `preserve_order` is change 2.
   - `serde`, `hmac`, `memchr`: same requirements as the engine's. `sha2`, `crc32fast`, `memmap2`, `windows-sys` (same
     features as the engine's): from the workspace, the same versions the release locked.
2. **Sorted keys** (new `src/ordered.rs`). The engine builds `serde_json` without `preserve_order`, so its `Map` is a
   `BTreeMap` and every map is written and walked in key order; `canon.rs` said so in a comment and relied on it. With
   `preserve_order` a `Map` keeps insertion order. Every place where that order reaches bytes or picks which problem is
   reported now sorts explicitly:
   - `canon.rs` `write_object`: the canonical bytes of every chained record (segments, record hashes, export files);
   - `store.rs`: the `payload` column of an event row, and the text of a non-string resource or state key;
   - `session.rs`: `session.json` (both writes), the batch manifest line, the order the envelope keys are checked in
     (`prepare`), and the key order of the record that is deserialized (so a schema error names the same field);
   - `interp.rs`: the decode journal line, the decoded field text, `_layout` and `_unconsumed`, a non-string layout key;
   - `retention.rs`: the tombstone file and the order of its bundle ids;
   - `checks.rs` (a non-string payload field), `relations.rs` (a non-string function name), `artifact.rs` (which dangling
     artifact reference is reported first), `service.rs` (the reply bytes).
   Struct serialization (`#[derive(Serialize)]`) is field order in both builds and is unchanged.
3. **The command line as a library** (new `src/tool.rs`, `src/main.rs`). The verbs of the engine's `main.rs` moved to
   `tool::run(args, out, err) -> u8`, which writes what the executable prints to the writers it is given and returns the
   exit code; `main.rs` is a wrapper over it. The text, the exit codes and the files are the executable's, with two
   additions that change nothing for the command line:
   - the JSON it prints from a `Value` (`import`, `resymbolize`, `dump`, the `not_reproducible` entries of `export`) has
     its keys sorted, as the release prints them (change 2);
   - `import` calls `cancel::check()` before each chunk of at most 10 000 events, so a host that installs a cancel check
     (`cancel::set`) can stop it; the command line never installs one. `export` already had cancel points; `rebuild` and
     `verify` have none.
   `peak_working_set` in the `import` report is the calling process's: the tool's own as an executable, the host's
   in-process.

No other source line is changed. `git diff --no-index` against `git -C <engine> archive 5a1d8db393` shows exactly the
above.

## Verification

- `cargo test -p hydra-trace`: the crate's own 118 unit tests and its integration tests (`crash`, `golden_bytes`,
  `import_cli`, `privacy`, `scale` smoke) pass in this workspace, with `preserve_order` on. `golden_bytes` pins the
  segment bytes and the index digests of five synthetic recipes.
- `rust/crates/hy-trace` test `the_library_writes_what_the_release_executable_writes`: with `HYDRA_TRACE_REFERENCE_EXE`
  naming a `hydra-trace.exe` built from this commit with the engine's own lockfile (rusqlite 0.32, no `preserve_order`),
  the in-process verbs and the executable give the same replies (but for paths and `peak_working_set`) and write the
  same files, byte for byte (all but the SQLite index file, whose rows are compared through the digest in the replies).

## To refresh

`git -C <engine> archive <commit> Ghidra/Framework/HydraNative/crates/hydra-trace`, copy it here, then reapply changes
1 to 3 (a `git diff --no-index` of this folder against the old snapshot lists them), update the commit above and the
row in `THIRD_PARTY.md`, and run `cargo test -p hydra-trace -p hy-trace` (with `HYDRA_TRACE_REFERENCE_EXE` set to the
new release's tool, built from the same commit). Audit new `serde_json::to_*`, `Value::to_string`, `json!(..)` display
and `Map` iteration for change 2.
