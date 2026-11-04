//! The agent's records as TRACE-1 wire batches (the format of `trace_wire.py`), so the encoder on the host takes the same
//! bytes the CModule recorder produced.

use crate::clock::Clock;
use crate::proto;

const W_RET: u8 = 1;
const W_FAILED: u8 = 2;
const W_TRUNC: u8 = 4;
const W_WIDE: u8 = 8;
const W_BUF: u8 = 16;
const W_SAMPLED: u8 = 32;
/// `HTB1`, the wire magic.
const MAGIC: u32 = 0x3142_5448;

/// The cumulative counters every batch header carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderCounters {
    pub attempted: u64,
    pub dropped: u64,
    pub read_failed: u64,
    pub no_ring: u64,
}

/// One record in the wire format. `times` is `(entry, exit)` in QueryPerformanceCounter ticks.
pub fn wire_record(times: (u64, u64), h: &proto::Hit) -> Vec<u8> {
    let mut flags = 0u8;
    if h.flags & proto::RF_RETURNED != 0 {
        flags |= W_RET;
    }
    if h.flags & proto::RF_BUF_FAILED != 0 {
        flags |= W_FAILED | W_BUF;
    }
    if h.flags & proto::RF_BUF_TRUNC != 0 {
        flags |= W_TRUNC;
    }
    if h.flags & proto::RF_BUF_WIDE != 0 {
        flags |= W_WIDE;
    }
    if !h.buf.is_empty() {
        flags |= W_BUF;
    }
    if h.flags & proto::RF_SAMPLED != 0 {
        flags |= W_SAMPLED;
    }
    let nstack = h.stack.len().min(15);
    let padded = h.buf.len().div_ceil(8) * 8;
    let size = 64 + 8 * h.args.len() + 8 * nstack + padded;
    let mut o = Vec::with_capacity(size);
    o.extend_from_slice(&(size as u16).to_le_bytes());
    o.push(1 | ((nstack as u8) << 4));
    o.push(flags);
    // Site ids on the wire are 1-based (the plan numbers its probes from 1).
    o.extend_from_slice(&(h.site + 1).to_le_bytes());
    o.extend_from_slice(&h.ring.to_le_bytes());
    o.extend_from_slice(&times.0.to_le_bytes());
    o.extend_from_slice(&h.tid.to_le_bytes());
    o.extend_from_slice(&h.ring_seq.to_le_bytes());
    o.extend_from_slice(&h.ret_addr.to_le_bytes());
    o.extend_from_slice(&times.1.to_le_bytes());
    o.extend_from_slice(&h.retval.to_le_bytes());
    o.extend_from_slice(&h.last_error.to_le_bytes());
    o.extend_from_slice(&(h.args.len() as u16).to_le_bytes());
    o.extend_from_slice(&(h.buf.len() as u16).to_le_bytes());
    o.extend_from_slice(&h.buf_addr.to_le_bytes());
    for a in &h.args {
        o.extend_from_slice(&a.to_le_bytes());
    }
    for a in h.stack.iter().take(nstack) {
        o.extend_from_slice(&a.to_le_bytes());
    }
    o.extend_from_slice(&h.buf);
    o.resize(size, 0);
    o
}

/// HITS as batches of at most `max_bytes` of records, numbered from `first_seq`. Empty when there is nothing. `now` is the
/// header's QueryPerformanceCounter stamp.
pub fn batches(
    hits: &[proto::Hit],
    clock: &Clock,
    counters: HeaderCounters,
    producer_gen: u32,
    first_seq: u32,
    max_bytes: usize,
    now: impl Fn() -> u64,
) -> Vec<Vec<u8>> {
    let cap = max_bytes.clamp(4096, 1 << 24);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let mut n = 0u32;
    let mut seq = first_seq;
    let mut flush = |body: &mut Vec<u8>, n: &mut u32, seq: &mut u32| {
        if *n == 0 {
            return;
        }
        let mut b = Vec::with_capacity(64 + body.len());
        b.extend_from_slice(&MAGIC.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&64u16.to_le_bytes());
        b.extend_from_slice(&producer_gen.to_le_bytes());
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&now().to_le_bytes());
        b.extend_from_slice(&n.to_le_bytes());
        b.extend_from_slice(&(body.len() as u32).to_le_bytes());
        b.extend_from_slice(&counters.attempted.to_le_bytes());
        b.extend_from_slice(&counters.dropped.to_le_bytes());
        b.extend_from_slice(&counters.read_failed.to_le_bytes());
        b.extend_from_slice(&counters.no_ring.to_le_bytes());
        b.extend_from_slice(body);
        out.push(b);
        body.clear();
        *n = 0;
        *seq = seq.wrapping_add(1);
    };
    for h in hits {
        let times = (clock.to_qpc(h.tsc), if h.tsc_end == 0 { 0 } else { clock.to_qpc(h.tsc_end) });
        let rec = wire_record(times, h);
        if !body.is_empty() && body.len() + rec.len() > cap {
            flush(&mut body, &mut n, &mut seq);
        }
        body.extend_from_slice(&rec);
        n += 1;
    }
    flush(&mut body, &mut n, &mut seq);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(site: u16, buf: Vec<u8>) -> proto::Hit {
        proto::Hit {
            site,
            ring: 2,
            flags: proto::RF_RETURNED,
            tsc: 100,
            tid: 7,
            ring_seq: 3,
            ret_addr: 0x4000,
            tsc_end: 150,
            retval: 9,
            last_error: 0,
            buf_addr: 0,
            args: vec![1, 2],
            stack: Vec::new(),
            buf,
        }
    }

    #[test]
    fn a_record_is_padded_and_numbers_its_site_from_one() {
        let r = wire_record((5, 6), &hit(0, vec![1, 2, 3]));
        assert_eq!(r.len(), 64 + 16 + 8);
        assert_eq!(u16::from_le_bytes([r[0], r[1]]) as usize, r.len());
        assert_eq!(u16::from_le_bytes([r[4], r[5]]), 1);
        assert_eq!(r[3], W_RET | W_BUF);
    }

    #[test]
    fn batches_split_at_the_cap_and_number_on() {
        let clock = Clock::new(true, 0, 0, 10_000_000);
        let hits: Vec<_> = (0..200).map(|_| hit(0, Vec::new())).collect();
        let out = batches(&hits, &clock, HeaderCounters::default(), 1, 5, 4096, || 42);
        assert!(out.len() > 1);
        for (i, b) in out.iter().enumerate() {
            assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), MAGIC);
            assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), 5 + i as u32);
            assert!(b.len() <= 64 + 4096);
        }
        assert!(batches(&[], &clock, HeaderCounters::default(), 1, 5, 4096, || 42).is_empty());
    }
}
