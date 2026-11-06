"""Python's answers for tests/test_trace_wire.py: the bytes of `trace_wire.SegmentEncoder` (hy-trace `wire::SegmentEncoder`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_wire.rs` builds the site table the way the pyo3 binding did
(`encoder_core` in native/src/trace.rs), replays each scenario's steps on `hy_trace::wire::SegmentEncoder` and requires the
bytes Python wrote at every step, then the same head, count, stats, source_seq and site hits. Sections:

    scenarios   one per byte-identity test of the Python module (Encoding.run_both scripts, the refusal and unresolved
                handle tests, the wrong producer generation, ProfileEvents with EVENT_SITES) and the 60 randomized batches
                of test_randomized_batches_agree (seed 20261101, the same draws in the same order)
    decode      `decode_batch` of the batches test_native_decoder_matches / the stack layout test decoded, and the five
                damaged batches of test_damaged_batches_are_refused (each raises WireError)
    redaction   `redact_preview` of the cases of test_redaction_rules (with the Python test's limits)

The first part of the Python module (canonical form, chain, keyed id, device path detection: the pure-Python twin checked on
its own) has no Rust counterpart to compare and is not recorded.
"""

from __future__ import annotations

import random

from python_parity import data
from python_parity._tagged import test_module

REPLACES = "tests/test_trace_wire.py"


def _sites(sites: dict) -> dict:
    return {str(key): value for key, value in sites.items()}


class _Recorder:
    """Runs a scenario on a Python encoder and keeps every step with Python's output."""

    def __init__(self, tw, t, name, sites, payload_authorized=False):
        self.tw = tw
        self.encoder = tw.SegmentEncoder("seg-1", "agent", 3, 4242, sites, t.KEY, t.FREQ, payload_authorized=payload_authorized)
        self.scenario = {"name": name, "sites": _sites(sites), "payload_authorized": payload_authorized, "steps": []}

    def batch(self, raw: bytes):
        step = {"op": "batch", "data": data(raw)}
        try:
            lines, artifacts, info = self.encoder.encode_batch(raw)
        except Exception as error:  # noqa: BLE001 - the type and text are the comparison
            step["error"] = [type(error).__name__, str(error)]
        else:
            step["lines"] = data(bytes(lines))
            step["artifacts"] = {key: data(bytes(value)) for key, value in artifacts.items()}
            step["info"] = dict(info)
        self.scenario["steps"].append(step)

    def event(self, kind, t_ns, payload, tid=None, skip=0):
        line = self.encoder.encode_event(kind, t_ns, payload, tid=tid, skip=skip)
        self.scenario["steps"].append({"op": "event", "kind": kind, "t_ns": t_ns, "payload": payload, "tid": tid, "skip": skip,
                                       "lines": data(bytes(line))})

    def finalize(self, rings, t_ns, no_ring=0):
        out = self.encoder.finalize(rings, t_ns, no_ring=no_ring)
        self.scenario["steps"].append({"op": "finalize", "rings": rings, "t_ns": t_ns, "no_ring": no_ring, "lines": data(bytes(out))})

    def done(self) -> dict:
        e = self.encoder
        self.scenario["final"] = {"head": e.head, "count": e.count, "stats": dict(e.stats), "source_seq": e.source_seq,
                                  "site_hits": {str(key): value for key, value in e.site_hits().items()}}
        return self.scenario


def _scenarios(tw, t) -> list:
    out = []
    bb = tw.build_batch

    def new(name, sites=None, payload_authorized=False):
        return _Recorder(tw, t, name, t.SITES if sites is None else sites, payload_authorized)

    r = new("device_open_and_ioctl", payload_authorized=True)
    r.batch(bb(3, 0, 1000, (2, 0, 0, 0), [t.open_rec(0, 0, 100, "\\\\.\\Beep", 0x88), t.ioctl_rec(0, 1, 200, 0x88, 0x00010004)]))
    out.append(r.done())

    r = new("payload_refused_without_authorization")
    r.batch(bb(3, 0, 1, (1, 0, 0, 0), [t.ioctl_rec(0, 0, 5, 1, 4)]))
    out.append(r.done())

    r = new("ioctl_on_an_unseen_handle")
    r.batch(bb(3, 0, 1, (1, 0, 0, 0), [t.ioctl_rec(0, 0, 5, 0x1234, 4)]))
    out.append(r.done())

    r = new("ring_overflow", payload_authorized=True)
    r.batch(bb(3, 0, 10, (1, 0, 0, 0), [t.open_rec(0, 0, 10, "a", 5)]))
    r.batch(bb(3, 1, 20, (8, 6, 0, 0), [t.open_rec(0, 7, 90, "b", 6)]))
    out.append(r.done())

    r = new("producer_lost", payload_authorized=True)
    r.batch(bb(3, 0, 10, (1, 0, 0, 0), [t.open_rec(0, 0, 10, "a", 5)]))
    r.batch(bb(3, 1, 20, (5, 0, 0, 0), [t.open_rec(0, 4, 90, "b", 6)]))
    out.append(r.done())

    r = new("missing_batch", payload_authorized=True)
    r.batch(bb(3, 0, 10, (1, 0, 0, 0), [t.open_rec(0, 0, 10, "a", 5)]))
    r.batch(bb(3, 3, 20, (2, 0, 0, 0), [t.open_rec(0, 1, 30, "b", 6)]))
    out.append(r.done())

    r = new("tail_loss_out_of_band", payload_authorized=True)
    r.batch(bb(3, 0, 10, (1, 0, 0, 0), [t.open_rec(0, 0, 10, "a", 5)]))
    r.finalize([{"ring": 0, "attempted": 11, "dropped": 10}, {"ring": 1, "attempted": 0, "dropped": 0}], 500, no_ring=3)
    out.append(r.done())

    r = new("failed_read", payload_authorized=True)
    rec = {"site": 4, "ring": 0, "ring_seq": 0, "qpc": 10, "tid": 7, "flags": tw.F_READ_FAILED | tw.F_BUF, "args": [1],
           "buf_addr": 0xDEAD0000, "buf": b""}
    r.batch(bb(3, 0, 10, (1, 0, 1, 0), [rec]))
    out.append(r.done())

    r = new("wrong_producer_generation")
    r.batch(bb(9, 0, 1, (0, 0, 0, 0), []))
    out.append(r.done())

    r = new("control_events", payload_authorized=True)
    r.event("core.capture.source", 5, {"source_type": "inprocess-frida", "refused": []})
    r.event("core.capture.gap", 6, {"reason": "restart"}, skip=2)
    out.append(r.done())

    rng = random.Random(20261101)
    for number in range(60):
        nxt, records, seqs = 0, [], {}
        for _ in range(rng.randrange(1, 14)):
            ring = rng.randrange(4)
            seqs[ring] = seqs.get(ring, 0) + rng.choice((1, 1, 1, 1, 3))
            path = rng.choice(["C:\\Users\\Ünï\\a.txt", "\\\\.\\NUL", "\\\\?\\C:\\x", "d:/Mixed/Case", "", "😀"])
            kind = rng.choice((1, 2, 3, 4, 5, 9))
            rec = {"site": kind, "ring": ring, "ring_seq": seqs[ring] - 1, "qpc": rng.randrange(10 ** 9), "tid": rng.randrange(1 << 20),
                   "ret_addr": rng.choice((0, rng.getrandbits(47))), "qpc_end": rng.choice((0, rng.randrange(10 ** 9))),
                   "retval": rng.getrandbits(64), "last_error": rng.randrange(1 << 16), "args": [rng.getrandbits(64) for _ in range(rng.randrange(7))],
                   "flags": rng.choice((0, tw.F_RET)) | rng.choice((0, tw.F_WIDE, tw.F_TRUNCATED, tw.F_READ_FAILED)),
                   "buf": t.wide(path) if rng.random() < 0.6 else bytes(rng.randrange(256) for _ in range(rng.randrange(40))), "buf_addr": rng.getrandbits(47)}
            records.append(rec)
        attempted = sum(seqs.values())
        batch = bb(3, nxt, rng.randrange(10 ** 9), (attempted, rng.randrange(3), rng.randrange(3), rng.randrange(2)), records)
        r = new("randomized_%02d" % number, payload_authorized=rng.random() < 0.5)
        r.batch(batch)
        out.append(r.done())

    profile = t.ProfileEvents()
    r = new("profile_events", t.EVENT_SITES)
    r.batch(bb(3, 0, 99, (5, 0, 0, 0), profile.records()))
    out.append(r.done())

    sampled = [{"site": 4, "ring": 1, "ring_seq": 0, "qpc": 25, "tid": 101, "ret_addr": 0x140002100, "args": [41], "flags": tw.F_SAMPLED},
               {"site": 4, "ring": 1, "ring_seq": 1, "qpc": 26, "tid": 101, "ret_addr": 0x140002100, "args": [42]}]
    r = new("profile_sampled", t.EVENT_SITES)
    r.batch(bb(3, 0, 99, (2, 0, 0, 0), sampled))
    out.append(r.done())
    return out


def _decoded(tw, raw: bytes) -> dict:
    try:
        header, records = tw.decode_batch(raw)
    except Exception as error:  # noqa: BLE001
        return {"data": data(raw), "error": [type(error).__name__, str(error)]}
    rows = [{key: (data(value) if isinstance(value, bytes) else value) for key, value in record.items()} for record in records]
    return {"data": data(raw), "header": header, "records": rows}


def record():
    from hydralysis import trace_wire as tw

    t = test_module("test_trace_wire")
    decode = [_decoded(tw, tw.build_batch(3, 5, 77, (9, 1, 0, 0), [t.open_rec(2, 7, 10, "C:\\a", 0x44), t.ioctl_rec(1, 0, 11, 1, 5)])),
              _decoded(tw, tw.build_batch(3, 0, 99, (1, 0, 0, 0), [{**t.open_rec(0, 0, 10, "a", 1), "stack": [1, 2, 3, 4]}]))]
    good = tw.build_batch(3, 0, 1, (1, 0, 0, 0), [t.open_rec(0, 0, 10, "a", 1)])
    for bad in (good[:-1], good + b"\0", b"x" * 64, b"", bytes([good[0] ^ 1]) + good[1:]):
        decode.append(_decoded(tw, bad))
    cases = [
        (b"password=hunter2&user=bob", False), (b"Authorization: Bearer abc123def456ghi789jkl", False),
        (b"GET /index.html?sessionid=12345 HTTP", False), (b"key=\"AKIAABCDEFGHIJKLMNOP12\" end", False),
        (b"C:\\Users\\me\\Documents\\app.cfg", False), ("token : abc".encode("utf-16le") + b"\0\0", True),
        (b"\x01\x02ok\xff", False), (b"A" * 600, False),
    ]
    redaction = []
    for raw, wide in cases:
        text, spans = tw.redact_preview(raw, wide)
        redaction.append({"raw": data(raw), "wide": wide, "limit": tw.PREVIEW_MAX, "text": text, "spans": spans})
    for limit in (1000, 10):
        text, spans = tw.redact_preview(b"x" * 600, False, limit)
        redaction.append({"raw": data(b"x" * 600), "wide": False, "limit": limit, "text": text, "spans": spans})
    return {"scenarios": _scenarios(tw, t), "decode": decode, "redaction": redaction}
