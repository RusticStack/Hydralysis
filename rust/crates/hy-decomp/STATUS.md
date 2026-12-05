## Current state (2026-12-05, lane h8/integration)

**Full sweep: exact=358, diff=47, stuck=0 of 405** at commit `579fae7` (flow overrides).
Progression this session: 320 -> 358 exact.

### Newly pinned facts
- FlowOverride ordinal lives in instruction-flags bits 1-3 (`(flags & 0x0e) >> 1`):
  NONE=0 BRANCH=1 CALL=2 CALL_RETURN=3 RETURN=4. Tail-jump instructions carry a
  UNCONDITIONAL_CALL reference and the ordinal; encode `<override>`(223) with
  `<flow type="callreturn">`(219, ATTRIB_TYPE=22) + `<addr>` children into the function
  document (child of element 116, after prototype). The decompiler applies
  Override::CallReturn::performOverride to freshly decoded ops: BRANCH->CALL + null RETURN.
- Struct/union/enum datatype label prefixes (committed after 579fae7, sweep pending):
  StructureDB.getDefaultLabelPrefix = type name as-is; UnionDB = "UNION_"+name;
  EnumDataType = name as-is; TypeDefDataType = own name unless auto-named (then base).
  Validated: 14000dd70 exact (IMAGE_DOS_HEADER prefix).
- No stored symbols exist at dynamically-named data cells; oracle names like
  IMAGE_SECTION_HEADER_140000208 are dynamic fabrications including datatype prefixes.
- `_LocaleUpdate::_LocaleUpdate` at 0x1400071c8: conv=__thiscall, sigsrc=Imported, 1 stored
  param with <UNASSIGNED> storage. `hasThis` comes from the prototype MODEL (cspec, already
  in the decompiler); FuncProto::updateThisPointer marks input0 as this. Oracle renders
  `_LocaleUpdate *this` + `__crt_locale_pointers *param_1` (2 params); mine renders 1 arg
  with wrong cast. 10 localeupdate diffs outstanding — needs unassigned-storage param
  assignment semantics through the model.
- Indirect-call argument recovery: oracle renders (*pFVar1)(args...) for untyped indirect
  calls, mine renders (*pFVar1)(). 5+ cases (1400050e0, 1400098fc, 1400099a4, 140009a9c,
  140009b90). Deep param-id/register-use semantics — high effort, unpinned.
- rawhex-vs-symbol rendering: oracle prints raw hex constants for in-function code address
  stores (SEH landing pads); mine resolves them to &LAB_ symbols (14000b794, 1400064c4).
  Type-derivation divergence (integer vs pointer), unpinned.
- rust-anything assessment complete (reported to user): go-loop ran against
  benchmarks/bench_ghidra_query.py after moving TEMP to D: (JVM engine demands 47GB disk
  reserve, C: only has 23GB). It picked bench-driver fn one_side whose Root-object argument
  can't be fabricated — 242/242 record cases threw. Empirical confirmation the incremental
  FFI-bridge model has nothing to grab in this project; whole-app app_record/app_replay
  would duplicate the existing oracle-fixture methodology.

### Frontier (47 diffs): data-symbol 14, undef1ptr 11, localeupdate 10, gs-offset 4, other 17
### Regression controls: 140001000 140001030 140004320 — all byte-exact

# hy-decomp lane status

## Verified baseline

Full 405-function oracle sweep after the namespace/byte/isnameused/coretypes fixes:

`exact=65 close=0 diff=340 stuck=0 of 405`

This is the current zero-stuck baseline after production-shaped localdb/program-datatype encoding, function-definition datatypes, and string-data answers. `FUN_140001000` remains byte-exact after the corrected coretypes table. The sweep artifacts are in `sweep_out/`; logs are local scratch files and are not authoritative source state.

Recent committed states:

- `68f5612` production-shaped holes and function mapsyms: one-byte holes in the queried space, entry mapsym preseeding, MAX_FUNCTION_OFFCUT size clamp, empty localdb rangelist, stored function/parent ids.
- `aea0bc9` namespace paths and strict byte answers: `command_getnamespacepath`; `command_getbytes` only when the image covers the entire request. Former stuck functions `0x140003c60` and `0x14000de50` complete.
- `d939a13` `command_isnameused`; before this fix the full sweep had exactly seven root-239 stuck functions, after it a representative one completes.
- `35bf1ed` real builtin type ids in coretypes; `FUN_140001000` still exact.
- `18a277c` stored scalar return typerefs in prototypes; empty return storage for stored void. First-60 remains exact=16 diff=44 stuck=0 and `FUN_140001000` remains exact.

## Callfixup injection milestone

`2d87404` implements root-241 `command_getcallfixup` answers for the three stock x86-64 Windows payloads and re-enables prototype `<inject>` metadata. The implementation directly encodes the fixed raw pcode payload documents:

- `security_check_cookie`: COPY constant zero into a unique 4-byte scratch temporary (`uniqbase+0x200`; x86-64 fixture `0x361500`)
- `alloca_probe`: `RSP = RSP + 8`
- `guard_dispatch_icall`: indirect call through RAX

Packed address spaces in raw pcode use the decompiler positional table: const=0, unique=2, ram=3, register=4, with stack as the special-space marker. `<inst>` carries the base call instruction address and a fall-through offset derived from the next listing instruction start.

Verified state after the implementation:

- full 405 sweep: **`exact=87 close=0 diff=318 stuck=0`**
- first-60 sweep: `exact=28 close=0 diff=32 stuck=0`
- regression controls `0x140001000`, `0x140001030`, `0x140004320`: byte-exact
- `0x14000e240` (`_guard_dispatch_icall`): byte-exact in a fresh targeted run
- `0x140002910` and `0x14000b794`: complete with correct injection warnings, no root-241 misses; remaining differences are semantic type/local recovery

This preserves the hard zero-stuck invariant while matching the earlier experimental exact=87 ceiling. The next lane is classifying the remaining 318 output diffs by frequency: structure/field type propagation, stack-local recovery, integer width/sign fidelity, data/global expressions, indirect-control-flow recovery, and prototype details.

## Coretypes replacement milestone

After correcting the core builtin table to match `PcodeDataTypeManager.generateCoreTypes` for the x86-64 Windows data organization, the full sweep is:

**`exact=140 close=0 diff=265 stuck=0 of 405`**

First-60 improved to `exact=32 close=0 diff=28 stuck=0`. The regression controls and `_guard_dispatch_icall` remain byte-exact.

The critical correction is that the data organization replaces machine-width aliases rather than adding them alongside the C types: `dword` is replaced by `uint`, `qword` by `ulonglong`, signed dword/qword by `int`/`longlong`, and word-sized signed types by `short`. Encoding the aliases as independent coretypes made the type propagator choose non-oracle names. `DataType.DEFAULT`/`undefined` is likewise not a coretype; the real unknown builtins are `undefined1` through `undefined8`, including odd widths 3/5/6/7. Signed/unsigned odd-width integer builtins (`int3`, `uint3`, etc.) are required for partial-register recovery.

Odd-width builtins are absent from the analyzed program database, so their low ids currently use stable harness-local values 200+. This is internally consistent and does not collide with fixture builtin ids 100-129, but exact Ghidra built-in archive ids remain a fidelity follow-up if those types ever appear as stored program datatype references.

Dynamic pointer labels now implement the `PointerDataType.getLabelString` cleanup rule: default target symbols are reduced to their prefix at the target address, producing `PTR_DAT_`, `PTR_LAB_`, deep-pointer `PTR_PTR_`, and named-target forms such as `PTR__guard_dispatch_icall_`. Representative diffs now carry oracle-identical names including `PTR_DAT_14001a610`, `PTR_PTR_14001a768` and `PTR_DAT_14001a770`; full sweep remains zero-stuck. After sanitizing decompiler-visible function names by replacing `@` with `_`, `Unwind@1400021b0` became byte-exact and the full sweep is `exact=141 diff=264 stuck=0`.

## Dynamic label and string-frame milestone

The label fallback now implements the Java `SymbolManager.getPrimarySymbol` dynamic-symbol rule: when no stored symbol exists but a memory address has references, fabricate the same dynamic `DAT_`/`LAB_`/subroutine label rather than a hole. This is the major missing global-symbol path for undefined bytes. The string-data byte frame was also corrected to match Java exactly: the encoded size includes a terminating NUL and the payload ends with encoded `AA`.

Verified results:

- first-60 sweep: **`exact=40 close=0 diff=20 stuck=0`** (up from 32)
- full sweep: **`exact=160 close=0 diff=245 stuck=0`** (up from 141)
- `0x140001870` became byte-exact through `&DAT_14001ab10`
- regression controls remain byte-exact

Remaining high-frequency semantic gaps are external API prototypes, indirect-call/injection recovery, structure/local type propagation, string literal triggering, and small control-flow/thunk differences.

## External function prototype milestone

`command_getexternalref` now follows the Java lookup order: resolve the external location to a real external function when one exists and encode that prototype, anchored at the RAM reference cell because the harness space table has no `EXTERNAL` space; otherwise fall back to the one-byte function shell. The external function is rooted in global scope, matching the shell behavior and avoiding unresolved library-scope ids. Probe support (`HY_PROBE_EXTERNALS=1`) confirms external functions exist in progdb even though their program addresses are not memory functions.

Verified results:

- `0x1400024a0` became byte-exact, including the `LPCRITICAL_SECTION` cast
- first-60 sweep: **`exact=42 close=0 diff=18 stuck=0`** (up from 40)
- full sweep: **`exact=197 close=0 diff=208 stuck=0`** (up from 160)
- regression controls remain byte-exact

Operational note: sweep artifacts are now rewritten for exact and diffing functions alike, so stale exact functions no longer appear as current differences. Sweep snapshots are per-process (`hy-decomp-sweep-<pid>.hysnap`), removing the concurrent-run file-lock conflict.

Best next experiment after this state: rerun the full sweep once with fresh artifacts, then classify the true smallest diffs. The visible one/two-line frontier is guard-dispatch injection recovery inside callers, missing thunk/callee preservation, `undefined` vs `undefined1` type recovery, and string literal triggering.

## Prototype/comment/string/register milestone

Several independent production-fidelity gaps are now closed:

- thunk functions resolve their effective prototype through `thunk_target`, matching `FunctionDB` delegation
- exact register reverse lookups no longer leak narrow aliases such as `AH` into wider anonymous slices
- `word` is no longer exposed as a competing x86-64 Windows core alias; `ushort` is selected as in production
- variable-length string data is encoded as Ghidra's contextual char array, enabling string-literal recovery
- listing comments are encoded in `command_getcomments`, including plate/header comments

Verified results:

- first-60 sweep: **`exact=47 close=0 diff=13 stuck=0`** (up from 42)
- full sweep: **`exact=274 close=0 diff=131 stuck=0`** (up from 197)
- regression controls remain byte-exact
- targeted fixes include thunk argument counts, `"bad exception"`, `"Unknown exception"`, `extraout_var`, and `ushort`

## String width and undefined-local milestone

Two additional production rules are now encoded:

- Unicode/UTF-16 string data is encoded as an array of the platform `wchar_t` coretype with
  `arraysize=size/2`, so literals such as `L"CONOUT$"` render correctly.
- Stored undefined arrays are not typelocked, matching `Undefined.isUndefined`; this permits
  prototype-driven structure recovery such as `GetCPInfo`'s `_cpinfo` output object.

Verified results:

- `14000d970` and `14000d900` became byte-exact
- `140007d30` now recovers `_cpinfo`; remaining divergence is pointer-indirected wide strings and
  unrelated inference details
- regression controls `140001000`, `140001030`, `140004320` remain byte-exact
- first-60 remains `exact=47 close=0 diff=13 stuck=0`
- full sweep: **`exact=283 close=0 diff=122 stuck=0`** (up from 274)

Major new diagnosis: the harness passes an empty options document, so the native default
`readonlypropagate=false` remains active. Production explicitly sends `<readonly>on</readonly>`;
this likely explains missing constant propagation through read-only pointer cells, including some
wide-string and guard-dispatch recovery.

## Readonly propagation milestone

The harness now emits the production baseline `<optionslist>` document:

- `<readonly>on</readonly>`
- `<setlanguage>c-language</setlanguage>`

This is essential because the native default is `readonlypropagate=false`, while production enables
it. Enabling it lets the decompiler replace reads from read-only pointer cells with their pointed-to
constants. This immediately made guard-dispatch repro `140001a10` and readonly-switch repro
`14000cfbc` byte-exact.

A newly exposed malformed-type failure was also fixed: unsupported builtin/pointer-typedef field
forms inside structures now emit explicit size-matched undefined types rather than omitting the
mandatory field type child. This prevents the native `Marshalling error: Attribute metatype is not
present` result at `140001640`.

Verified results:

- regression controls `140001000`, `140001030`, `140004320` remain byte-exact
- first-60: **`exact=53 close=0 diff=7 stuck=0`** (up from 47)
- full sweep: **`exact=295 close=0 diff=110 stuck=0`** (up from 283)

## External library scope milestone

ProgramDB represents external-library parents as namespace ids, but the JVM decompiler model does
not display those libraries as C++ namespace qualifiers. Functions whose parent namespace is an
external library are now rooted in the decompiler global scope, and external reference pseudo-symbols
use leaf names. This removes incorrect output forms such as `KERNEL32.DLL::FlsGetValue` while
preserving real prototypes.

Verified results:

- `140005fc0` and `140005e40` became byte-exact
- regression controls `140001000`, `140001030`, `140004320` remain byte-exact
- first-60 remains `exact=53 close=0 diff=7 stuck=0`
- full sweep: **`exact=308 close=0 diff=97 stuck=0`** (up from 295)

## Important wire facts

- x86-64 Sleigh context words are `[0x89000000, 0]`. Do not regress this.
- Miss/refill queries and answers are length-prefixed packed documents inside the answer table. String answers use frames `[0,0,1,14]` / `[0,0,1,15]`; byte answers use `[0,0,1,12]` / `[0,0,1,13]` with two A-based nibble characters per byte.
- Holes are one byte `[addr,addr]`, carry `readonly`/`volatile` when applicable, and must preserve the queried space. Never expand ordinary holes to the end of a memory block.
- Function mapsym pseudo-size is clamped to `MAX_FUNCTION_OFFCUT = 8`; localdb scope rangelist is empty.
- `getbytes` failure must be an empty optional response. Zero-filling out-of-image reads creates false pointers and unbounded indirect analysis.
- Namespace-path documents are `<parent><val/>...` where the first empty val is global and following vals carry namespace ids/name content.
- Boolean answers are one-character string streams: `t` or `f`.

## Coretypes facts

Builtin ids are `(0xC000000000000000 | stable_builtin_low_id)`, never ordinals. `undefined` owns bare `0xC000000000000000`; internal `code` owns `0xE000000000000001`. Low ids read from the fixture include: char 100, word 101, dword 102, byte 103, qword 106, uint 109, int 110, void 111, uchar 112, wchar16 113, ushort 115, undefined4 116, undefined8 117, undefined1 118, ulong 121, ulonglong 122, longlong 123, long 124, wchar_t 125, bool 126, short 127, float 128, undefined2 129.

`coretypes_xml` in `examples/sweep.rs` now uses these ids. Missing builtins such as double/longdouble still need exact ids before being added; do not guess by contiguous allocation.

## Latest zero-stuck semantic baseline

After adding function-definition datatype encoding and `command_getstringdata` answers, the full sweep is:

`exact=65 close=0 diff=340 stuck=0 of 405`

Regression checks: first-60 remains `exact=24 close=0 diff=36 stuck=0`; `FUN_140001000`, `FUN_140001030`, and `FUN_140004320` are byte-exact. The former hardware-exception cluster around `0x140009710..0x140009c24` was caused by malformed/incomplete datatype answers for typedefs bottoms in function definitions; encoding function-definition datatypes removed the crashes. `FUN_140004320` became exact once string data was answerable.

String-data wire facts: the response is a byte-alignment burst `[0,0,1,12]` / `[0,0,1,13]`; after the start marker are two size bytes (`0x20 + low6`, `0x20 + next6`), one raw truncation byte, then two A-based nibble characters per UTF-8 byte. The current implementation scans raw memory as char/wchar_t/wchar32 null-terminated strings; listing-defined string instances and translations remain future fidelity work.

## Latest semantic prototype/localdb progress (uncommitted until this lane commit)

The harness now encodes production-shaped `<localdb>` parameter and valid stack-local symbols, storage addresses, first-use ranges, prototype flags/model/extrapop, and scalar/compound-aware type references. It also recursively encodes typedefs, pointers, arrays, structures, unions and enums for `getdatatype` answers.

Verified regressions/repros:

- `FUN_140001000` byte-exact.
- `FUN_140001030` byte-exact (previously a locals diff).
- first-60 sweep: `exact=24 close=0 diff=36 stuck=0`, up from the pre-localdb `exact=16 diff=44 stuck=0` baseline.

Important datatype caveats:

- Char and wide-char builtins are not `AbstractIntegerDataType`; they must remain typerefs in `encodeTypeRef`. Encoding a full char type collides with immutable coretypes (`Trying to alter definition of type: char`).
- Pointer rows with stored length <= 0 must inherit the contextual/pointer size (8 on x86-64). Treating them as size 1 produces CONCAT high-byte artifacts in parameter use.
- Mixed locked/unlocked parameter sets are not production-shaped. Until every parameter type is supported, typelock must remain off for the whole set; recursive program type support now covers the common typedef/pointer/array/composite/enum cases.

Remaining semantic frontier is unchanged but narrower: external/data/import mapped symbols, exact datatype edge cases (enum signedness, function definitions, bitfields/pointer typedef settings), custom/compound storage, callfixup injection and indirect control-flow recovery.

## Active frontier: semantic diff fidelity

The protocol no longer stalls; almost all remaining work is answer content. Highest-value gaps:

1. Finish real function prototypes in `encode_function`: parameter typerefs/storage/model assignment, locked/unlocked parameters, extrapop/no-return flags and custom/nonstandard return storage. Scalar return typerefs are now encoded; `FUN_140001350` still diverges because oracle treats it as void with a different recovered body.
2. Real localdb symbols: parameters/locals with typerefs, storage addresses, first-use ranges, name/type locks. Example `FUN_140001030` should recover `local_28`, `local_20`, `local_18[2]`, `local_10` instead of unnamed stack expressions.
3. Program datatype answers: recursive encoding of arrays, pointers, typedefs, structures, enums and function definitions, using positive program database ids. This is required before real typerefs can resolve.
4. Data/external/symbol mappedsymbols cases. Current path is essentially function-or-hole; Java has distinct data, external-reference and label encodings. This drives output names such as `PTR_DAT_...`, imports, thunks, strings and jump tables.
5. Indirect control flow/callfixups: x86 cspec has `alloca_probe`, `guard_dispatch_icall`, `security_check_cookie`; query 241 and injection behavior still need checking after prototype/datatype fidelity improves.

Useful repros:

- `HY_SWEEP_ONLY=140001000` — must remain exact.
- `HY_SWEEP_ONLY=140001030` — simple locals/type repro; oracle has four named stack locals and two direct calls.
- `HY_SWEEP_ONLY=140001350` — semantic prototype/control-flow repro; oracle returns void and calls `FUN_1400019a0`, `FUN_140001840`, `FUN_140005360`.
- `HY_SWEEP_LIMIT=60` — quick regression sweep.
- full sweep — currently exact 140, diff 265, stuck 0.

## Data, label and external mapped symbols

`encode_mappedsymbols` now implements the production lookup order for the common RAM cases: external reference, function, containing defined data, global label, then one-byte hole. Defined-data lookup scans all data rows and uses datatype or dynamic lengths rather than exact-start lookup. Dynamic data names use datatype prefixes when available and the reference-level fallback (`DAT_`, `LAB_`, ...). Data storage covers the whole data object and carries the encoded datatype, typelock/namelock, readonly/volatile and empty first-use rangelist.

Generic database pointers store base id -1. Java treats that as a null pointee and encodes `DataType.DEFAULT` (id 0); encoding the negative id directly produced malformed answers and decompiler hardware exceptions. Do not regress this.

External references are two-stage on the wire: `getmappedsymbols` answers a one-byte `<externrefsymbol>` shell at the reference cell, then the decompiler issues `command_getexternalref` and expects the detailed function shell. For unresolved imports Java passes null as the shell namespace, so the document id is global 0 even though the backing `ExternalLocation` belongs to `KERNEL32.DLL` etc. Using the library parent id causes namespace-path queries and downstream crashes.

Current regression after data/external symbols: first-60 `exact=28 close=0 diff=32 stuck=0` (up from 24). `FUN_140001000`, `FUN_140001030`, `FUN_140004320` remain byte-exact. Import calls in `FUN_1400010f0` now render as `VirtualProtect`, `GetCurrentProcess`, `FlushInstructionCache`, `GetFileAttributesA` and `Sleep`; remaining differences there are prototype/type/control-flow fidelity rather than missing symbol names.

## Call fixups and result rendering

`CallFixup` property-map entries are now encoded as `<inject XMLcontent="...">` children in function prototypes. The fixture carries `security_check_cookie`, `alloca_probe` and `guard_dispatch_icall` at `0x14000e040`, `0x14000e0f0` and `0x14000e240`.

The decompiler result document echoes the input function metadata beside the clang markup. Both are `<function>` elements; the metadata copy has name/size plus `<localdb>`/`<prototype>`, while the clang copy contains syntax/funcproto/block tokens. The renderer must skip the metadata copy or injection names leak into output as stray text. After this fix `_guard_dispatch_icall` (`0x14000e240`) is byte-exact. Regression controls `0x140001000`, `0x140001030` and `0x140004320` remain byte-exact; first-60 remains `exact=28 diff=32 stuck=0` because the injection-heavy functions are later in the oracle ordering.

## Diagnostics

`examples/probe_instr.rs` has extra diagnostics: function row ids, parameter/local datatype ids/storage, and `HY_PROBE_TYPES=1` prints low builtin datatype ids. A read-only subagent investigation of exact prototype/local encoding was still running when this note was written; use its output if available, otherwise read `FunctionPrototype.encodePrototype`, `HighSymbol.encode`, `HighFunction.encodeMapSym`, `VariableStorage`, and native `database.cc` decode paths.
