# Verification on fixtures with known answers

The capabilities of Hydralysis are checked here on small programs whose answers are known exactly, for both x64 and
32-bit x86, instead of on one game's data. Each fixture is built by MSVC without a PDB,
so the analysis sees what it sees in a shipped program; the linker map of each build is the
ground truth for every address. Builds are reproducible (`/Brepro`).

| Fixture | What is known |
| --- | --- |
| `tests/fixtures/flow_fixture.c` | `fx_flow` stores `0x2A` into `Config.limit` two calls away (`fx_relay` -> `fx_store`) and reads it back with `fx_read`; exactly `fx_store`, `fx_reset` and `fx_clamp` write `Config.limit`; at start the program writes a `jmp` from `fx_hooked` to `fx_detour`; `fx_tick(Config *, float dt)` runs once per ~50 ms frame with `dt` in {0.25, 0.375, 0.5, 0.625}. |
| `tests/fixtures/vcall_fixture.cpp` | `Shape` and `Gadget` both have a virtual method in slot 1; calls through it with receivers known by construction (a global object, a factory's result, a parameter). |
| `tests/fixtures/diff_fixture.c` | Two builds (`-DV2`): identical functions (some moved), two changed ones (`df_limit`, `df_banner`), one added (`df_added`), one removed (`df_removed`); build 2 also inserts a `Record` field that shifts what `df_decode_amount` reads. |

The semantic-trace fixtures (`trace_app`, `interleave`, `layouts`, `frameloop`, `veh_freeze`, `replica_a/b`, `fnv_names`, `minivm`, `persist`, `deadlock`, `ioctl_client`, plus extensions of `vcall_fixture` and `diff_fixture`) are described in `docs/trace-fixtures.md`.

The linker folds identical code (`/OPT:ICF`), as it does in shipped games: on x86
`fx_pair` shares `fx_store`'s bytes, and `fx_sides_of`/`fx_gadget_run` are one
`jmp [rcx+8]`. The checks expect that.

## Running

```text
cargo xtask fixtures build <build-dir>
HYDRALYSIS_FIXTURES=<build-dir> cargo test -p hydralysis-mcp --test verify_fixtures -- --ignored prepare_fixtures
HYDRALYSIS_FIXTURES=<build-dir> cargo test -p hydralysis-mcp --test verify_fixtures -- --ignored verify_fixtures
```

`build` needs the MSVC build tools (found with `vswhere`). `prepare` registers each build
as a target named `fx-<arch>-<name>-<sha8>` (one analysis per build, never re-imported).
`verify` prints PASS or FAIL with its evidence per check and architecture; the runtime
checks spawn the fixture under a Hydralysis session and stop it through a stop file. Both drive
`hydralysis.exe` through `hydralysis call <tool>`.

## Not covered

- Hardware data watchpoints on a build that is neither a fixture nor owner-authorized
  (`runtime_authorized_targets`, see runtime-memory-policy.md): refused; the field-writer check uses the
  static write sites plus probes on them, and states what that does not cover.
- A probe over a call instruction is refused: in testing it could not be released again.
- `receiver_type` verification of virtual calls needs a typed receiver (an imported type
  on the parameter); the fixtures check the global and factory forms.
