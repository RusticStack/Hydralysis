# hy-pe porting notes

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

`hy-pe` reads a PE the way `hydralysis/pe.py` does on top of pefile 2024.8.26 with `fast_load`. `src/pefile.rs` is the part
that must answer exactly like pefile; the rest of the crate parses headers and serves the tools.

## API mapping

| Python | Rust |
| --- | --- |
| `pefile.PE(path, fast_load=True)` errors in `__parse__` | `Image::open_checked` -> `OpenError::Format` (the PEFormatError value) |
| `Image.__init__` "PE has no sections" | `OpenError::Value` |
| `pe.get_section_by_rva` + `contains_rva` | `Image::section_of` |
| `pe.get_data`, `get_offset_from_rva`, `get_string_at_rva`, `get_string_u_at_rva` | `get_data`, `offset_of`, `string_of`, `wide_string` |
| `pe.get_import_table`, `parse_imports`, `parse_import_directory` | `thunk_table`, `import_items`, `Image::pefile_imports` |
| `pe.parse_export_directory` | `Image::pefile_exports` |
| `pe.parse_resources_directory` (RT_VERSION only), `parse_version_information` | `version_resources`, `version_information`, `Image::pefile_version` |

## What `Unsure` means

`open_checked` returns `OpenError::Unsure` for an image whose reading only pefile knows: unaligned or low-alignment
sections (pefile adjusts offsets), an unsorted table (pefile sorts it), null entries, more than 96 sections, an unusual
optional header size or number of directories, a section name that is not UTF-8, a section pefile distrusts, and a version
resource or import hint read outside what is modelled. The MCP host hands those to Python. The other callers keep the
lenient reading (`imports_lenient`, `exports_lenient`, `file_version`) they always had when the exact walk is `Unsure`.

## Deliberate differences

- The walks collect no warnings; pefile's `get_warnings` has no reader in Hydralysis.
- A version string with a lone UTF-16 surrogate is `Unsure` rather than a Python string holding the surrogate: Rust text
  cannot hold it.

## Preserved quirks

- Names are limited to 0x200 bytes; a function name outside pefile's charset becomes `*invalid*` and is skipped with its
  index still counted, so the following slots stay correct. A DLL name outside its charset is shown as `*invalid*`.
- More than 5 empty import tables stop the walk, checked before the count grows; 15 repeated symbols or a spread above
  128 MiB makes a table empty; 0x2000 symbols ends a table.
- An export name that fails the check ends the named walk; an unnamed ordinal with address 0 is skipped.

## Verification

- `tests/test_mcp_differential.py` (mutated fixtures, System32 images) compares replies with the Python server byte for byte.
- `cargo test -p hy-pe`, `cargo clippy -p hy-pe --all-targets -- -D warnings`, `cargo fmt --check`.
