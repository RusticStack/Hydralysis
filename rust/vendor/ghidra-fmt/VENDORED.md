# ghidra-fmt: vendored Rust readers for Ghidra project databases

Original: `Ghidra/Framework/HydraFormats` of the Hydra Engine (RusticStack/hydra-engine, a fork of
NationalSecurityAgency/ghidra), Apache-2.0 (`LICENSE`, `NOTICE` copied from the engine root).
Source commit: `13e7458cc3` (`Merge branch 'r/engine-fmt' into h7/integration`; round 1 was `75f489388b`), taken with `git archive`, so the
snapshot is the committed tree, not the moving working tree of the lane.

Kept: `ghidra-fmt-bytes`, `-gbf`, `-chain`, `-field`, `-btree`, `-db` and `ghidra-progdb` with their `PORTING.md`.
`ghidra-lang` (compiler-spec/prototype assignment, byte-perfect against the Java engine in the engine repo) joined at
engine commit `6d550f5536` for the automatic-parameter work in `hy-static`; it is a pristine copy, no additions.
Dropped: `ghidra-fmt-pack` (packed `.pdb` import/export, not needed to read a project in place), every crate's `tests/`
directory and the engine's `testdata/` and `oracle/` (they need the engine's fixtures; Hydralysis checks the same
reader through `rust/crates/hy-static/tests`, against its own copies of the fixtures and of the Java oracle output).

Changes against the original. These crates are members of the repository's one Cargo workspace (root `Cargo.toml`, which holds
their `ghidra-fmt-*` dependency entries; a nested workspace under a member directory is not possible), so the engine's workspace
manifest is gone and each crate manifest states what the root would otherwise override: `license = "Apache-2.0"` and the engine's
lints (`unsafe_code = "forbid"`, `missing_docs = "warn"`, clippy `all`). Source files carry no licence header in the original; the licence is
the `LICENSE` in this folder. Three small additions to `ghidra-progdb`, each marked `HYDRALYSIS ADDITION` in the source,
because the snapshot reads whole reference tables and Hydralysis needs a lookup of one address:

- `AddressMap::encode_default(offset)` in `addrmap.rs`: `AddressMapDB.getKey(addr, false)` for the default space;
- `references::read_one` in `references.rs`: one reference list found by key in "TO REFS" / "FROM REFS";
- `ProgramDb::references_to_at` / `references_from_at` in `lib.rs`.

Nothing else is changed in the sources. This snapshot has the engine's `query::Program` facade with lazy open (`open_file_lazy`);
`rust/crates/hy-static` uses it for functions, bodies, parameters and data types. The facade's `xrefs_to` builds the whole
reference table on first use, so xrefs keep using the additions above (one key lookup). On the next refresh, drop the
additions if the engine grows an equivalent, and keep `rust/crates/hy-static/tests` passing (they compare against the Java
oracle output and the real engine, not against this code).

To refresh: `git -C <engine> archive <commit> Ghidra/Framework/HydraFormats`, copy the same seven crates, update the
commit above and the row in `THIRD_PARTY.md`, keep the manifest changes above, rerun `cargo test -p hy-static`.

2026-11-30: `symbols.rs`, `externals.rs` and the version lines of `lib.rs` of `ghidra-progdb` were taken from the
engine at `9e1749ea4e` (the `r/progdb-v34` lane): database version 34 / GP-7111 symbol schema v6 support, validated
byte-identical against the Java engine on the engine's `progdb-synth-34.gbf` oracle. The rest of the crate is still
the `13e7458cc3` snapshot and is behind the engine in other ways (`memory.rs`, `memread.rs`, `references.rs`,
`addrmap.rs`, `query.rs` evolved there); a full re-vendor, re-applying the three HYDRALYSIS ADDITIONs, is a follow-up
lane.
