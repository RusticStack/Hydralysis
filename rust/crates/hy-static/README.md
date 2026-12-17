# hy-static: answers from the saved analysis, without Java

Answers some `ghidra_query` questions straight from the project's database, with no engine running. `hy_static` opens the
program's `db.N.gbf` read-only through the vendored `ghidra-progdb` (`rust/vendor/ghidra-fmt`, see its `VENDORED.md`). It answers
exactly what the Hydra Engine's `query` command would, or declines; a declined question goes to the engine.

## What is answered here, what goes to the engine

| Question | Native? | Notes |
| --- | --- | --- |
| `ghidra_query action=xrefs` (to an address, `limit`, `cursor`, `va:`/`rva:`/`0x`) | yes | Same JSON as the engine's `query` command: envelope, `references[from,to,type]`, `truncated`, `next_cursor`. Compared with answers recorded from Ghidra (2648 lists, 13034 empty) and with the real engine (200 addresses, equal). Lists holding offset, shifted, external or stack references, or from/to outside the default space, are declined. |
| `ghidra_query action=function` (address inside a function) | yes | `{address,name,signature,body,body_truncated}` built from the stored tables: `getFunctionContaining`, `getPrototypeString(false,false)` from the return type and the stored parameters, body ranges. Compared with 405 rows recorded from the real engine: 397 equal, 8 declined, 0 different. |
| `ghidra_query action=functions` (`limit`, `cursor`, `contains`) | yes | Internal functions in entry order with the engine's scan cap and `next_cursor`. A page is declined as a whole when any returned row needs a declined function. Real engine pages: 1 of 3 answered and equal, 2 declined (thiscall rows). |
| `types`, `type` (by path or by a typed-data address), `blocks` | yes | Compared with the real engine on two programs. `DataTypeParser`-only type names are declined. |
| `scan` (`end`, `mnemonic`, `operand`, `regex`, `cursor`), `orphans` (`referenced_only`, `cursor`), `data` (`table`, `cursor`) | yes | Every option is honoured or the request is declined: regexes outside the syntax Java and Rust read alike (`src/javare.rs`), dynamic labels of code addresses and of addresses inside a data item, and a scan `end` before its start go to the engine. |
| `decompile`, `variables`, `dossier`, `pcode`, `trace`, `vcalls`, `vtables`, `writes`, `fingerprints`, every mutation | no, engine | They need the decompiler, SLEIGH operand objects or the program's own write path. |
| symbols by stored name, xrefs from, bytes | library calls only | No `ghidra_query` action asks them. Compared with the oracle (every symbol row; every function; every memory block against the PE the project was analysed from). |
| Views with pending overlays, working copies | engine | The stored database does not hold those edits. |

Declined, never guessed: language other than `x86:LE:64:default`; database version outside `MIN_READABLE_VERSION..=DB_VERSION` of `ghidra-progdb`; table versions the
progdb crate refuses; address-map entries for spaces other than the language's (overlays); memory blocks outside `ram`;
uninitialised and mapped memory; programs not marked analysed; a hash different from the target's; a project folder with a
journal or unknown files beside the database (a save in progress); a database file whose size or mtime changed while it was
read; default (`FUN_`, `LAB_`, `DAT_`, `PTR_`...) symbol names.

Extra declines for `function`/`functions` (the prototype is Ghidra's, not just the stored rows): thunks (of externals; a thunk
of an internal function takes that function's return type and parameters), custom variable storage, inline, variadic,
calling conventions other than `__fastcall`/`__stdcall`/`__cdecl`/`unknown`/`default` (`__thiscall` adds `this`: automatic
parameters are not ported), return types that are structures, unions, arrays or unresolved (hidden `__return_storage_ptr__`),
non-ASCII names (Java clips UTF-16 units), database files over 48 MiB when the rows must be
built (building reads the whole symbol and function tables; rows already cached are served at any size), and programs whose
rows alone exceed the cache budget.

## Cache and handles

A process-local cache (`cache.rs`) keeps, per program, what was parsed: the identity, memory blocks and file-bytes ids
(`Meta`), after the first function question every internal function's finished row with its body ranges (`FunctionData`),
and the tables `blocks`, `data`, `type` by address, `scan` and `orphans` read whole (`Kept`: instruction addresses,
function bodies, references, symbols, data rows; about 25 MB for a program of 440,000 instructions). All are plain memory.
**No file handle is kept**: the program is opened lazily (`open_file_lazy`) only when a question must read the file
(references, bytes, or a cache fill), and closed when the call ends; a hit on `function`/`functions` opens nothing.
Windows can rename, replace or delete the project at any time (tested).

* Key: canonical project path plus program path.
* Validation before every use, `stat` only: size and write time of `db.N.gbf`, `~index.dat`, the `.prp` file, and the
  *absence* of `~index.jrn`; write time of the `~<id>.db` folder and of `idata` (they move when a new version, a save file or
  a journal appears). Any difference drops the entry and the files are read again; a project with a save in progress (an
  unknown file beside the database, a journal) is then declined exactly as on a first read. The marks are taken before the
  read and compared after it, so a change during the read is a `Failed`, never an answer.
* Budget: entries are charged by an estimate of their bytes (fixture: about 140 KB for 405 functions) and evicted least
  recently used first, the `Kept` tables of every program before any entry. Default 64 MiB; `HYDRALYSIS_STATIC_CACHE_MB`
  sets it (the global cache reads it once). Function rows that alone exceed the budget are not kept, and the plane declines `function`/`functions` for that program version (remembered,
  so the build is not repeated) and the engine answers; budget 0 means the same for function questions, while `xrefs` is still
  answered. The cache keeps counters (entries, bytes, budget, hits, misses, evictions,
  invalidations, builds).

## Layout resolved

`<name>.gpr` (or its folder, or `<name>.rep`) -> `idata/~index.dat` (folders and items) -> `idata/<bucket>/<id>.prp`
(`CONTENT_TYPE` must be `Program`) -> `idata/<bucket>/~<id>.db/db.<N>.gbf`, highest `N`. Packed `.pdb` files are not read.

## Rules checked against Ghidra

Blocks (`blocks.rs`):

- A block starts at any address that has references to it, also when no label is stored there.
- A block ends at an instruction whose flow is a jump or terminal, or that has such a reference from it.
- Flow overrides are stored in bits 1 to 3 of the instruction flags: none, branch, call, call-return, return. A `jmp` overridden to
  call-return, and a call to a function stored as `NoReturn`, end their block.
- `int3`, `int n` and `int1` fall through.
- A reference to an external prints as `0xEXTERNAL:00000005`.

Listing text (`scan.rs`):

- Mnemonic aliases: capstone canonical → Ghidra canonical: JE→JZ, JNE→JNZ, JB→JC, JAE→JNC,
  MOVABS→MOV, CMOVE/CMOVNE/CMOVAE/CMOVB→CMOVZ/CMOVNZ/CMOVNC/CMOVC, SETE/SETNE/SETB/SETAE→SETZ/SETNZ/SETC/SETNC, JPE/JPO→JP/JNP.
- LOCK/REP/REPE/REPNE prefixes print as mnemonic suffixes: `CMPXCHG.LOCK`, `MOVSB.REP`.
- Memory operand ordering: `[base + index*0xSCALE + disp]` — scale ALWAYS hex with 0x even when 1;
  displacement comes FIRST when there is no base register (`[0x1 + RCX*0x2]`);
  negative displacement prints as `+ -0xNN` (never ` - `); rip-relative prints the resolved
  absolute target `[0x140001080]`; segment overrides print `GS:[..]` after `ptr`.
- Size annotations (`dword ptr` etc.) dropped for LEA and BT/BTC/BTR/BTS memory operands.
- String ops (MOVS*/STOS*/LODS*/SCAS*/CMPS*) print bare index registers only (`MOVSB.REP RDI,RSI`),
  dropping accumulator operands; distinguished from SSE MOVSD by the mem base being SI/DI-class.
- NOP width: exactly ONE leading 0x66 prefix → `word ptr`; zero or multiple → `dword ptr`
  (empirical, oracle rows cover 0/1/2/4-prefix forms).
- Negative immediates print as `-0x..` (sign-extended i64).
- `instruction` field joins operands with `,` (no space); the `operands` field joins with `, `.

## Tests

- `tests/oracle_diff.rs`: against answers recorded from Ghidra (`tests/fixtures/oracle`).
- `tests/engine_truth.rs`: every answer equals the one recorded from the real engine (`tests/fixtures/engine`) or is declined.
- `tests/cache.rs`: what drops a cached answer, the byte budget, and that no file handle is kept.
