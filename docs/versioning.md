# Versioning, pins, upgrade and backup policy

## What a version means

Hydralysis uses `MAJOR.MINOR.PATCH`. While `MAJOR` is 0:

- a MINOR step may change a tool's reply, a setting or an on-disk format; every such change is named in
  `CHANGELOG.md` under "Changes in X.Y.0";
- a PATCH step fixes defects and changes no setting, no reply key and no format;
- the tool catalog carries an epoch. A change of the epoch means MCP clients must be restarted once.

The version lives in `rust/crates/hydralysis-mcp/Cargo.toml` (what `hydralysis --version` prints) and in the `version` of
`rust/crates/hydralysis-mcp/catalog.json`; both must be equal, and a release tag `vX.Y.Z` must equal them. A `.devN` suffix marks an unreleased tree. `rust/crates/hydralysis-mcp/tests/release.rs` checks this.

## Which release pins which engine

The engine release, protocol and client archive are pinned in the executable's source: `RELEASE`, `PROTOCOL` and
`CLIENT_VERSION` in `rust/crates/hy-orch/src/connection.rs` (and `RELEASE`, `PROTOCOL` in `rust/crates/hy-host/src/link.rs`),
the archives' SHA-256 and size in `rust/crates/hy-orch/src/backends.rs`, and `hydra_release`/`hydra_protocol` in
`rust/crates/hydralysis-mcp/catalog.json`. Only `cargo xtask bump-hydra` changes them, together with the two pin statements in
`README.md` and `THIRD_PARTY.md`.

| Hydralysis | Pinned engine | Protocol | Notes |
|---|---|---|---|
| 0.5.0 | `12.3-hydra.3` | 2 | client only; the engine's locking is hydra.3's |
| 0.6.0 | `12.3-hydra.4` | 3 (2 accepted with `hydra_allow_unpinned`) | adoption of the engine's capabilities |
| 0.7.0 | `12.3-hydra.5` | 3 (2 accepted with `hydra_allow_unpinned`) | publish reliability and warm publish workers |
| 0.8.0 | `12.3-hydra.6` | 3 (2 accepted with `hydra_allow_unpinned`) | semantic trace, owner-authorized runtime mode, decompile fallback jobs, adaptive trace sampling |
| 0.9.0 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | the engine's `query` and `create_project` replace the Java scripts; an engine without them is refused |
| 0.10.0 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | no engine change: the `ida` tool works with an installed IDA Pro 9 |
| 0.10.1 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | no engine change: faster tools, `trace` reports in pages |
| 0.10.2 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | no engine change: fixes to `ida` handover, static function reads and `trace` footprint memory |
| 0.11.0 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | no engine change: `ida` described in the catalog (epoch 9), IDA windows, changes crossing between IDA and Hydra |
| 0.12.0 | `12.3-hydra.8` | 3 (2 accepted with `hydra_allow_unpinned`) | no engine change: `ida` edits, API reference, script sessions, other file formats (catalog epoch 10) |

A pinned client refuses an engine whose release stamp differs, unless `hydra_allow_unpinned` is set; then it accepts
library protocols 2 to 3.

## Which engine client runs

One: the Rust session of `rust/vendor/hydra-client`, linked into the executable. It is `CLIENT_VERSION` 1.1.0 of protocol 3
and checks the stamps of the engine's `ghidra_session.py` (`PROTOCOL`, `CLIENT_VERSION`, `HYDRA_RELEASE`) against the pin; a
library with other stamps is refused. The engine's own Python client is never imported.
`rust/vendor/hydra-client/tests/python_parity_engine_client.rs` compares this session with recorded answers of that library.

## Rolling back a pin

1. Check out the Hydralysis release that carries the older pin (`git checkout vX.Y.Z`), or run
   `cargo xtask bump-hydra --release <older release> --dist <folder> --write` against the older engine's distribution and
   review the diff.
2. Run `cargo xtask bump-hydra --release <older release> --dist <folder> --check`: exit 0 means the pin statements agree.
3. Run `hydralysis backend install`, then `hydralysis backend inspect`.
4. Read "Upgrade and backup policy" below before opening a project with the older engine.

## Upgrade and backup policy

- A project analysed or committed by a newer engine may not open in an older one. A commit therefore asks for
  `confirm_one_way_upgrade`, and the older generation is kept as a re-hashed backup.
- Hydralysis never removes a generation, backup or view on its own. `backend action=backups options.op=remove`
  removes one only with `confirm:true` and refuses generation 0, the head, every generation the revert chain can reach
  and the base of a live view.
- Before changing the engine pin on a machine with projects you care about, list the backups
  (`options.op=list`) and verify them (`options.op=verify`). A block clone (ReFS) protects against a bad commit, not
  against loss of the volume: keep an independent copy of the project folder on another volume.
- State formats written by newer releases carry a `format` number; a reader that finds a newer `format` refuses and
  says which writer wrote it. It does not guess.
- Restart the MCP harness once after a release that changes the catalog epoch.

## Release process

`.github/workflows/release.yml`:

- `workflow_dispatch` is the dry run: it first runs the `rust` and `engine` jobs of `tests.yml` (called as a reusable
  workflow), unless `.github/local-test-record.json` covers the commit, then builds `hydralysis.exe` with `cargo xtask dist`, copies it alone into an empty folder, checks that it
  reports the version and that `backend inspect` reports `ready: true`, writes `SHA256SUMS` and attaches the executable,
  its `.pdb` and the sums as a workflow artifact. Nothing is published.
- A tag push `v*` runs the same steps, requires the tag to equal the executable's version, and creates a **draft**
  GitHub release with the files and `SHA256SUMS`. The owner decides whether to tag and whether to publish.

Release notes come from `CHANGELOG.md` and carry the limits: Windows x64, copy-on-write only on ReFS (a full copy
on NTFS), the one-way upgrade, a harness restart once.
