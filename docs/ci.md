# Continuous integration

One workflow, `.github/workflows/tests.yml`, runs on every pull request, on demand (`gh workflow run
tests.yml`) and from `release.yml` on every release (`workflow_call`). It does not run on pushes to `main`:
main is tested locally before a push. Everything runs on GitHub-hosted `windows-latest`, because Hydralysis
targets Windows PEs and the engine ships as a Windows build. There are three jobs. The product is `hydralysis.exe`;
Python is only the language of the tests, which drive the executable and import nothing but `tests/`.

## What runs where

| Job | Runs | Needs | Does not need |
| --- | --- | --- | --- |
| `rust` | `cargo fmt --check`, `cargo clippy -D warnings`, the workspace build, `cargo xtask dev --fixtures`, `cargo test --workspace` | a Rust toolchain with the `i686-pc-windows-msvc` target, MSVC (on the image) | an engine, a JDK, game data |
| `unit` (Python 3.15) | `cargo xtask dev --fixtures`, then `python -m unittest discover -s tests` with `PYTHONPATH=tests`: the executable's suites (Python's answers come from `tests/recordings/`), the synthetic golden-harness tests (`tests/test_golden.py`) and the no-stock-Ghidra source scan (now Rust: `native/hydralysis-mcp/tests/no_stock_ghidra.rs`, in the `rust` job) | the toolchain and Python (no package is installed) | an engine, a JDK, game data |
| `engine` (Python 3.13) | `cargo xtask dev --fixtures`; the pinned engine installed through `hydralysis backend install`; then the executable on the real engine: `test_engine_prepare_native`, `test_cold_session_native`, `test_host_concurrency` | JDK 25 (Temurin, `actions/setup-java`), the pinned engine and client archives | game data, a stock Ghidra |

Each engine-backed test uses its own private data root and daemon and stops it at the end.

### The pinned release is read, not copied

The executable's source is the only place that names the Hydra release, its asset URLs, SHA-256 values and sizes
(`RELEASE` in `rust/crates/hy-orch/src/connection.rs`, `engine_asset` and `client_asset` in
`rust/crates/hy-orch/src/backends.rs`). The workflow never repeats them. `cargo xtask ci-engine` reads them from there:

1. `pins` writes the release and the two SHA-256 values to the step outputs.
2. `actions/cache` keeps `hydra-root/downloads` (the ~380 MB engine zip and the small client zip) under the key
   `hydra-archives-<engine sha>-<client sha>`. Bumping the pin (`cargo xtask bump-hydra`) changes the key, so the old archive
   is never reused.
3. `install` runs the product's own installer, `hydralysis backend install` with that folder as the data root, and waits
   for the job. A cache hit is re-hashed against the pin before use; a cold download is checked for size and SHA-256 before it
   is renamed into place. The script then hashes both archives a second time and fails on any mismatch. It exports
   `HYDRALYSIS_INTEGRATION_ENGINE` and `HYDRALYSIS_INTEGRATION_CLIENT` (from `backend inspect`) for the test step.
4. The test step also sets `HYDRALYSIS_INTEGRATION_JAVA` (the setup-java JDK) and `HYDRALYSIS_TEST_ROOT`.

To upgrade the engine: run `cargo xtask bump-hydra` against the release files. CI follows.

### The hermetic check: no stock Ghidra

Hydralysis never uses a stock Ghidra. CI proves it in three places:

- `unit` and `engine` set the stock-Ghidra environment hook to an empty value at job level, and
  `cargo xtask ci-engine hermetic` fails if the hook is set, or if a stock launcher is on `PATH`.
- `engine` then runs `cargo xtask ci-engine hermetic <root> --java <jdk>`: with a deliberately bogus stock hook set, `hydralysis
  backend inspect` must still select the pinned Hydra engine, must report the hook as ignored, and must not have probed the
  bogus path.
- `native/hydralysis-mcp/tests/no_stock_ghidra.rs` (in `rust`) scans what the executable is built from (its crate and resources, the source
  of every library crate), the skills, the documentation and the tools for the stock hooks.

The end-to-end no-stock proof with a planted decoy install (`tests/test_engine_nostock.py`) and the harness audit
(`tools/audit_harness.py`) drove the deleted Python package and were removed with it (`tests/REMOVED.md`); b8dd152 is the
last tree with them.

The CI helper is part of `cargo xtask`; it builds the forbidden hook names from fragments so the shipped-source scan still proves that no shipped execution path names them directly.

## Limits

- **Not yet run on GitHub Actions.** The workflow was validated for YAML syntax and its commands were run
  by hand against the same pinned release (download with `gh release download`, SHA-256 check, `cargo xtask ci-engine`,
  the integration tests). It has not run on GitHub Actions. The first hosted run may still find a problem that
  only the hosted image shows, for example a different default shell quoting or Temurin 25 availability in
  `setup-java`.
- **ReFS-only claims cannot be validated here.** Hosted runners use NTFS. Anything that depends on ReFS
  (Dev Drive behaviour, block cloning, the speed of a project copy on a ReFS volume) is not checked by this CI and
  must not be claimed from a green run. Those claims stay local, measured on the Dev Drive, and are labelled as such.
- **No real-engine options-parity test.** `tests/test_engine_options.py`, the only engine test that failed on the old
  `RusticQuery` options, drove the Python package and was removed; `tests/test_query_script.py` guards the script's
  structure only.
- **No game data.** CI never sees a game binary, a decompile of one, or a golden baseline. The golden harness
  (`docs/golden-harness.md`) runs in CI only through its synthetic unit tests. Capturing and diffing real baselines
  stays a local step.
- **Cold-cache cost.** The first run after a pin change downloads ~380 MB. Later runs restore it from the cache
  (GitHub evicts caches that go unused for 7 days, which only costs a re-download).
- **Third-party actions** are pinned by full commit SHA, each read with
  `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` and named in a comment in the workflow
  (checkout v4.4.0, setup-python v5.6.0, setup-java v4.9.1, cache v4.3.0). Update them deliberately and
  re-verify the SHA the same way.
