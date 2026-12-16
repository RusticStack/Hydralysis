# Soak verify

exe `x.exe` (sha256 abababababababab), engine `eng`, 2 agents, 1.5 min, 4 calls

## Errors by class

| class | count | example |
|---|---|---|
| outcome:conflict | 1 | publish x/y |

Retries (asked again and then answered): busy 1, revision_changed 1

## Latency per call kind (successful calls, ms)

| kind | n | ok | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| publish | 1 | 0 | None | None | None | None |
| q:decompile | 2 | 2 | 10.0 | 30.0 | 30.0 | 30.0 |
| rename:retry | 1 | 1 | 0 | 0 | 0 | 0 |

## Memory and handles (servers and engine, after the first 20 %)

| pid | role | samples | private MiB first->last (max) | MiB/h | handles first->last (max) | handles/h |
|---|---|---|---|---|---|---|
| 100 | mcp | 10 | 0.96 -> 0.96 (0.96) | +0.23 | 102.5 -> 108.5 (109) | +240.0 |

## After the end

```
{
 "stop": "ok"
}
```
