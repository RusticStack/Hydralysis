---
name: evidence
description: Record a reverse-engineering claim so it survives sessions, a re-analysis and new builds, or look up what is already known about a binary. Use after proving a function, hook, field or behaviour, and before deriving something again.
---

# Evidence: record what is proved, read it back

Calls are written `tool key=value`, the arguments of the MCP tool. From a shell: `hydralysis call <tool> --args "<json>"`. The analysis project is a cache; the row is the record.

## Read first

`evidence_list` takes `target`, `subsystem`, `address` or `build` and `limit` (50), newest first. Check it before working out something again.

## Record

Required: `target` (your name for the binary), `build` (the fingerprint sha256), `kind` (free text, for example `function`, `hook`, `behaviour`), `name`, `note`, `source`. The source is the disassembly, script or capture line that proves the claim. Optional: `address`, `prologue` (bytes to re-check on later builds), `subsystem`.

The values below belong to the example binary, `flow_fixture.exe`: never copy them. Get each from your binary: `build` from `fingerprint`, `prologue` from `function` or `bytes` at your address (the first bytes of its `prologue` line), then confirm with `prologue exe=<your binary> address=<address> expect="<those bytes>"`. Nothing checks a `prologue` against the file when it is stored, so a wrong one stays wrong until a later check fails. `source` is a line you read in a reply.

```text
> evidence_add target=flow build=d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b kind=hook name=fx_exported address=rva:0x1030 prologue="48 83 EC 48 48 8D 44 24" subsystem=demo note="sets up a local struct and calls fx_store" source="disasm rva:0x1061: call 0x10b0"
claim 1 stored flow hook fx_exported evidence_id=ev_0ee061d500df2ef7f2b59255ad59855070746ca60f4fb48f76ebfac9a3bed16f
> evidence_list target=flow
#1 flow d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b hook fx_exported addr=rva:0x1030 prologue=48 83 EC 48 48 8D 44 24 subsystem=demo by=... coverage=unknown limitations=coverage_unknown
  evidence_id: ev_0ee061d500df2ef7f2b59255ad59855070746ca60f4fb48f76ebfac9a3bed16f
  note: sets up a local struct and calls fx_store
  source: disasm rva:0x1061: call 0x10b0
```

An empty source is refused, and nothing is stored:

```text
> evidence_add target=flow build=d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b kind=hook name=x note=n source=""
ValueError: source is required; a claim without evidence is not stored
next: evidence_add needs target, build (fingerprint sha256), kind, name, note and source, the line that proves it, for example source="disasm rva:0x1000: mov eax, [rcx+4]"
```

## Correct

A later claim replaces an older one and keeps it. The list then hides it unless asked:

```text
> evidence_add target=flow build=d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b kind=hook name=fx_exported_v2 address=rva:0x1030 note="renamed after reading the caller" source="decompile rva:0x1030" supersedes=1
claim 2 stored flow hook fx_exported_v2 (supersedes 1) evidence_id=ev_99d3d092ad7a505bba8bdc90119998ba83bcdc7d36726a78e1b7d374060844b1
> evidence_list subsystem=demo include_superseded=true
#1 flow d105b8ad8a5f549a8a2c205e95f71e1b84bcc7ec183f63ea9804442be855179b hook fx_exported addr=rva:0x1030 prologue=48 83 EC 48 48 8D 44 24 subsystem=demo SUPERSEDED by #2 by=... coverage=unknown limitations=coverage_unknown
...
```

## A new build

Claims name one build. Re-check the stored bytes on the new one: `prologue exe=<new build> address=<address> expect="<prologue>"`. `PROLOGUE MISMATCH` means the claim does not carry over; find the site again (hooks skill) and record it under the new sha256.

## Citing a trace

A claim read from a semantic trace cites it with `from_trace`, `{session, events, revision}` (plus `interpretation` when a reinterpretation mattered); a trace claim without events and a revision is refused.

```text
> evidence_add target=trace_app build=bd4abd38ee829e322373b9e0ee0b73714ff4d3209caf0fbad5218fbb4cac8d01 kind=behaviour name="config A reads feature" note="config A enables the feature" source="trace teee5A ev_teee5A_15" from_trace={"session":"teee5A","events":["ev_teee5A_15"],"revision":1}
claim 3 stored trace_app behaviour config A reads feature evidence_id=ev_7aa1570d9bde7d55d3e5cd89ce1e91305de7cd2bf532a3f08bc1945eaf7d141b
```

## Sharing

`evidence_list subsystem=demo export=<absolute path.md>` writes the subsystem's claims to that file and a `.jsonl` beside it, and replies with the paths and counts. In a bundle, `traces/<session>.json` pins the revision and the authorized artifact ranges, or lists what cannot be reproduced. `db=<path>` selects another ledger than the default.
