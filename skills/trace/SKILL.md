---
name: trace
description: Find out what a program did when it ran, or compare two runs, with bounded answers citing event ids and coverage gaps. Use when asked which files, registry keys or plugins a run touched, why two configurations behave differently, or to assert a sequence happened. Direct control of a process (reads, probes, breakpoints) is the runtime tool.
---

# Trace: record a behaviour and ask about it

Calls are written `tool key=value`, the arguments of the MCP tool. From a shell: `hydralysis call <tool> --args "<json>"`. `trace` answers from the engine's store of semantic events and never returns a raw trace: replies hold counts, groups, a few events, event ids as citations, the `revision` they were read at, the coverage and what was cut. Its options go in `options`; `limit` also works beside them. All options: `backend action=help options={"topic":"trace"}`.

## 1. Record

A capture needs something to record: a profile (`options.profile`, the absolute path of your profile; `baseline` is the profile of the Hydralysis test fixtures) verified against the exact `options.images` before anything runs, or `options.capture_options={"builtin":["driver-boundary"]}`. A required hook that does not match refuses the session (`required_hook_refused`, listing each hook and why); an optional one is recorded as a coverage limitation. The program starts suspended, so resume it, as the reply's `next` says. `stop` ends capture, detaches, and moves the events into the store.

```text
> trace action=start session=runA options={"profile":"baseline","images":{"trace_app.exe":"D:/re/trace_app.exe"},"launch":{"action":"spawn","exe":"D:/re/trace_app.exe","sha256":"<sha256 from fingerprint>","argv":["D:/re/work","A"],"cwd":"D:/re/work"}}
{
  "session": "runA",
  "scope": {"process_tree": true},
  "limitations": [],
  "cap": "cap_...",
  "next": {"tool": "runtime", "arguments": {"action": "resume", "options": {"session": "b5907242e18f44619e4bdaff27b70373"}}},
  "profile": {"profile": "fixtures-baseline/1", "counts": {"verified": 6, "refused_required": 0, "refused_optional": 0}, "enabled": ["file-write", ...]},
  "runtime": {
    "session": "b5907242e18f44619e4bdaff27b70373",
    "owner": "ce7477595de99675f18f082e15273e92",
    "state": "spawn_paused",
    "capture": {"state": "open", "probes": 6, "refusals": [], "segment": "...agent.seg", "segment_id": ".../agent/1", ...},
    ...
  },
  ...
}
> runtime action=resume options={"session":"b5907242e18f44619e4bdaff27b70373"}
{"state": "running", "pid": 17748}
> trace action=stop session=runA
{
  "session": "runA",
  "runtime": {"session": "b590...", "capture": {"state": "closed", "records": 27, "verify": "clean", "dropped": 0, ...}, "detach": {"state": "detached", ...}},
  "ingested": {"events": 27, "accepted": 27, "payload_refs_omitted": 0},
  "closed": {"ok": true, "session": "runA", "was_open": true},
  "next": {"tool": "trace", "arguments": {"action": "query", "session": "runA", "options": {"group_by": "kind"}}},
  ...
}
```

The replies to `start` and `stop` run under 2 KB; `options.detail=true` answers in full (probes, capture statistics, engine replies). A trace session of an x64 or a 32-bit target needs nothing installed. The session's writer lease belongs to the connection that opened it: a `stop` from a later process, even with `options.cap`, `options.owner`, `options.runtime_session`, `options.segment` and `options.segment_id` from the `start` reply, stops the capture and detaches, then the engine answers `not_owner` with `suggest: takeover`; the events stay in the segment. Or skip capture: `trace action=import session=<name> options={"input":"<absolute path.jsonl>"}`; a damaged file imports its valid prefix and says where it stopped.

## 2. Look

Group first, then read a few events, then walk back from the one that matters:

```text
> trace action=query session=runA options={"group_by":"kind"}
{
  "group_by": "kind",
  "groups": [
    {"count": 1, "first_event": "ev_runA_15", "key": "app.feature"},
    ...
    {"count": 2, "first_event": "ev_runA_16", "key": "core.resource.write"}
  ],
  "revision": 1,
  "coverage": {"revision": 1, "gaps": [], "reported": true},
  ...
}
> trace action=query session=runA options={"kinds":["app.feature"],"limit":1}
{
  "rows": [
    {"event_id": "ev_runA_15", "kind": "app.feature", "payload": "{\"call\":\"0:2\",\"enabled\":true,...}", ...}
  ],
  ...
}
> trace action=explain session=runA options={"event_id":"ev_runA_15"}
{"direction": "upstream", "edges": [], "nodes": [{"depth": 0, "event_id": "ev_runA_15", ...}], "paths": 1, "revision": 1, ...}
```

`query` also takes `filter` (`resource_key`, `state_key`, `corr`, `process_gen`), `cursor` and `up_to`. `mark` (`label`, `phase`) labels a moment; a write needs the `cap` that `start` returned, which this process remembers. `status` lists sessions and capture health. No events means nothing only when coverage says the observer was there.

`query` with `options.report` (`survival`, `writers`, `bypass`, `links`, `footprint`, `names`, `discovery`, with its `params`) and `diff` with `options.mode="pair"` build one answer over the whole session. One too large for a reply comes in pages: the first rows of each list, every count and verdict whole, `page.of` with each list's length, `truncated` and `next_cursor`, which you pass back as `options.cursor`. A cursor of a report whose session or options changed since is refused as `stale_cursor`. A report reads at most 200,000 events of a session: a longer one is cut there, and `events_cut` says how many events were read and left, the last one read, and with `next:` how to narrow the question.

## 3. Compare

Record the other run the same way, then:

```text
> trace action=diff session=runA options={"against":"runB","group_by":"kind"}
{
  "diff": {
    "entries": [
      {"class": "same", "count_a": 1, "count_b": 1, "key": "app.feature", ...},
      {"class": "different_under_matched_coverage", "count_a": 2, "count_b": 3, "first_a": "ev_runA_17", "first_b": "ev_runB_18", "key": "core.resource.read"},
      ...
```

Classes are `same`, `only_a`, `only_b`, `different_under_matched_coverage` and `not_comparable`. Absence in one run is not unreachability.

## 4. Assert

```text
> trace action=check session=runA options={"assertions":[{"type":"cardinality","name":"one-feature-read","kind":"app.feature","min":1,"max":1}]}
{
  "results": [
    {"assertion": "one-feature-read/1", "checked": 1, "coverage": "complete", "verdict": "pass", ...}
  ],
  ...
}
```

Other types include `forbidden`, `request_completion` and `ordered_transitions` (TRACE-1 section 14.8). A verdict is pass, fail or unknown; zero eligible cases, a missing observer or an overlapping gap is `unknown`.

## 5. Keep

`export` (`options.name`; the engine writes `<session>/export/<name>`, you do not choose the folder), `resymbolize`, `reprocess` (decode event bytes under a corrected codec as a new revision; `query` with `decoded=true` reads it, unconsumed bytes stay visible), `relations` with `op=materialize`, `evict` and `import` are long requests. `bundle` with `path=` says whether an export can still be reproduced. Cite a finding with `evidence_add` and `from_trace={session, events, revision}`; an evidence bundle then carries `traces/<session>.json` with the pinned revision and authorized artifact ranges, or lists what cannot be reproduced.

Read gaps before conclusions. A zero-loss counter with no active observer is not coverage, and a replay that cannot be reproduced is said so. With no daemon, `options.offline=true` runs `op` verify, import, rebuild or export on files.
