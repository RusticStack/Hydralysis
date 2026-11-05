---
name: hooks
description: Find a hook site in a PE you own and prove its bytes before installing anything. Use when attaching a detour, a vtable slot or an import hook, when porting a hook table to a new build, or when asked whether a known address still holds in this build.
---

# Hooks: find a site, verify it, re-verify on every build

Calls are written `tool key=value`, the arguments of the MCP tool. From a shell: `hydralysis call <tool> --args "<json>"`. A `next:` line in a refusal is the call to make instead. Addresses are `rva:0x...` or `va:0x...`.

## 1. Find the site

- An import: `imports pattern=` gives the slot, and `xrefs` on the slot lists its call sites. `callers` cannot see these: they go through the slot.
- A log message: `strings pattern=`, then `xrefs` on the string's rva, then `inspect` the function around the hit.
- Bytes from the last build: `sigscan pattern=`, where `??` is a wildcard.

```text
> imports exe=D:/re/flow_fixture.exe pattern=Sleep
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
rva:0x10008 KERNEL32.dll Sleep
> xrefs exe=D:/re/flow_fixture.exe address=rva:0x10008
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
1 RIP-relative byte candidate(s) -> 0x10008 ; instruction boundaries unverified; limit 40
rva:0x1248 -> rva:0x10008
```

These are byte-scan candidates. Confirm a hit by reading it (`disasm address=rva:0x1248 count=1`) before relying on it.

## 2. Take the bytes and check them

`function` gives the bounds and first 32 bytes of an x64 pdata function. A leaf function has no pdata row: read it with `bytes` or `disasm`. `expect` is always bytes you just read from your binary, not the bytes shown here.

```text
> function exe=D:/re/flow_fixture.exe address=rva:0x1030
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
function 0x1030-0x1075 size 0x45
prologue 48 83 EC 48 48 8D 44 24 20 48 C7 44 24 20 01 00 00 00 BA 2A 00 00 00 48 89 44 24 38 48 8D 4C 24
> prologue exe=D:/re/flow_fixture.exe address=rva:0x1030 expect="48 83 EC 48 48 8D 44 24"
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
PROLOGUE MATCH 48 83 EC 48 48 8D 44 24
```

Wildcard (`??`) what moves between builds, such as rip displacements. A mismatch is an error and means do not hook:

```text
> prologue exe=D:/re/flow_fixture.exe address=rva:0x1030 expect="90 90"
ValueError: # exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
PROLOGUE MISMATCH expect 90 90 got 48 83
next: do not hook: find the site in this build with sigscan exe=D:/re/flow_fixture.exe pattern=<stable bytes, ?? for the rest>, then prologue again
```

## 3. Record it

Record what `function` and `prologue` printed for your binary. The sha256, address and bytes here are `flow_fixture.exe`'s and match nothing else: evidence_add does not check them against the file.

```text
> evidence_add target=flow build=d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b kind=hook name=fx_exported address=rva:0x1030 prologue="48 83 EC 48 48 8D 44 24" note="sets up a local struct and calls fx_store" source="disasm rva:0x1061: call 0x10b0"
claim 1 stored flow hook fx_exported evidence_id=ev_0ee061d500df2ef7f2b59255ad59855070746ca60f4fb48f76ebfac9a3bed16f
```

The source is the line that proves it; an empty one is refused.

## 4. On the next build

Check the recorded bytes before anything else. When the site moved, scan for them and verify at the new address:

```text
> sigscan exe=D:/re/flow_fixture.exe pattern="48 83 EC 48 48 8D 44 24"
# exe flow_fixture.exe size 108032 tds 0x81fa4a5c sha256 d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b
# bits 64 image_base 0x140000000 entry_rva 0x14f0
1 hit(s) for 48 83 EC 48 48 8D 44 24
rva:0x1030
```

One hit is the site to verify; several mean the pattern is too short. Check many sites at once with `prologue checks=[{"address":"rva:0x1030","expect":"48 83 EC 48","name":"fx_exported"}] sha256=<build>`: the sha256 pins the build, and any failed row makes the whole call an error that lists every row. Two analysed builds: `ghidra_query action=diff options={"against":"<older target>"}` proposes destinations, which still need this verification.

## 5. Live

A runtime probe needs the module's sha256 and matching live bytes, and refuses otherwise. Neither an x64 nor a 32-bit target needs anything installed:

```text
> runtime action=spawn options={"exe":"D:/re/trace_app.exe","sha256":"<sha256>","argv":["D:/re/work","A"],"cwd":"D:/re/work"}
{"session": "89059cb1e98243c39dcc05c0d8617c45", "owner": "b857853916fcc45752c02d0318afb6b4", "pid": 19844, "arch": "x64", "pointer_size": 8, "state": "spawn_paused", ...
> runtime action=observe options={"session":"<session>","module":"trace_app.exe","rva":"0x14a0","sha256":"<sha256>","expect":"48 89 5C 24 08 48 89 74","limit":5}
{"hook_id": "1d29c2db32d84f00a6fe2295bf3c06d2", "verified": true, ...
> runtime action=resume options={"session":"<session>"}
{"state": "running", "pid": 19844}
> runtime action=status options={"session":"<session>","limit":3}
... "events": [{"sequence": 1, ... "event": "probe_installed", ...
> runtime action=detach options={"session":"<session>"}
{"state": "detached", "target_state": "unknown", "pid": 19844, "spawn_resumed": true, "scripts_released": true}
```

A 32-bit target is the same session with `"arch": "ia32", "pointer_size": 4`, its own registers, and a `convention` for functions that take arguments in registers (`native`, the default, is stack slots: cdecl and stdcall; `thiscall`; `fastcall`):

```text
> runtime action=observe options={"session":"<session>","module":"fixture.exe","rva":"0x11280","sha256":"<sha256>","expect":"56 50 89 CE 8B 44 24 0C","limit":2,"convention":"fastcall","capture":[{"reg":"edx","as":"u32","label":"second"}]}
{"hook_id": "621d32cefc7440428c9409d8e374f4bb", "verified": true, ... "instruction": false, "address": "0x3b1280", ...
> runtime action=status options={"session":"<session>","limit":4}
... "event": "enter", ... "return_address": "0x3abeb6", "context": {"pc": "0x3b1280", "sp": "0x12ff634", "eip": "0x3b1280", "esp": "0x12ff634", "ebp": "0x12ff784", "eax": "0x3333", "ebx": "0x1111", "ecx": "0x0", "edx": "0x1111", "esi": "0x12ff640", "edi": "0x2222"}, "arguments": ["0x0", "0x1111", "0x2222", "0x3333", ...], "backtrace": ["0x3abeb6", "0x3aaab2", "0x3b1491", ...], "decoded": [{"reg": "edx", "label": "second", "pointer": "0x1111", "value": 4369}]}
... "event": "return", ... "value": "0xf9996"
```

On 32-bit code `backtrace` follows frame pointers: a function built without one is missing from it, and the walk ends where a link does not hold. The first entry, the caller, is always there. `return` is `eax`, without the high half of a 64-bit value. A site inside a function needs `instruction=true`, and a hook whose five bytes would hold a call, run past the function's end or be a branch's target is refused.

`prologue` with `session=<id>` also compares the live bytes and names who patched them. A hook is one site; a scan of every function is not a hook list.
