//! The SHA-256 of a whole image, known again from the digests of its parts.
//!
//! One SHA-256 is serial, the digests of a file's parts are not. A process that answers many calls about one file keeps, per
//! file, the digest of the part digests beside the whole-file digest: equal parts are equal bytes, so the whole-file digest
//! is the kept one. Every byte is read again on every call. No fact about the file (size, times, USN) can stand in for that:
//! NTFS leaves all of them as they were while a program writes through a mapped view, and can even after it has unmapped it.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

type Hash = [u8; 32];

const PART: usize = 256 << 10;
/// What [`learn`] copies at a time; whole parts.
const BLOCK: usize = 16 * PART;
/// Below this one serial digest takes about as long as waking the threads.
const SMALLEST: usize = 2 << 20;
const MAX_KEPT: usize = 32;

/// A file's length, and the digest of its parts and of the whole.
type Entry = (usize, Option<(Hash, Hash)>);

/// The files seen last, the newest at the back: length, and the parts' and the whole's digest. The first call about a length
/// leaves only the length: a process that asks once does not pay for the parts.
struct Known(Mutex<VecDeque<Entry>>);

static KNOWN: Known = Known(Mutex::new(VecDeque::new()));

pub(crate) fn sha256(data: &[u8]) -> Hash {
    if data.len() < SMALLEST { Sha256::digest(data).into() } else { KNOWN.sha256(data) }
}

impl Known {
    fn sha256(&self, data: &[u8]) -> Hash {
        let len = data.len();
        let (mut seen, mut learned) = (false, false);
        for (_, digests) in self.kept().iter().filter(|(kept, _)| *kept == len) {
            seen = true;
            learned |= digests.is_some();
        }
        if !seen {
            self.keep(len, None);
            return pages_ahead(data, || Sha256::digest(data).into());
        }
        if learned {
            let parts = of_parts(data);
            let found = self.kept().iter().find_map(|(kept, digests)| digests.filter(|(of, _)| *kept == len && *of == parts));
            if let Some((_, whole)) = found {
                return whole;
            }
        }
        let (parts, whole) = pages_ahead(data, || learn(data));
        self.keep(len, Some((parts, whole)));
        whole
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, VecDeque<Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, len: usize, digests: Option<(Hash, Hash)>) {
        let mut kept = self.kept();
        kept.retain(|entry| *entry != (len, None) && *entry != (len, digests));
        if kept.len() >= MAX_KEPT {
            kept.pop_front();
        }
        kept.push_back((len, digests));
    }
}

/// WORK, which reads DATA from front to back, with a second thread ahead of it touching every page: the first touch of a mapped
/// page is a fault, and those take as long as the digest itself.
fn pages_ahead<R>(data: &[u8], work: impl FnOnce() -> R) -> R {
    std::thread::scope(|scope| {
        let touch = || {
            for page in data.chunks(4096) {
                std::hint::black_box(page[0]);
            }
        };
        // Without the thread WORK takes the faults itself.
        let _ = std::thread::Builder::new().spawn_scoped(scope, touch);
        work()
    })
}

/// The digest of the digests of every part, in order.
fn of_parts(data: &[u8]) -> Hash {
    let parts: Vec<Hash> = data.par_chunks(PART).map(|part| Sha256::digest(part).into()).collect();
    Sha256::digest(parts.as_flattened()).into()
}

/// Both digests, of the same bytes: a mapped file can change between two reads, so each block is copied once and both are
/// taken from the copy.
fn learn(data: &[u8]) -> (Hash, Hash) {
    let (mut whole, mut parts) = (Sha256::new(), Sha256::new());
    let mut copy = Vec::with_capacity(BLOCK.min(data.len()));
    for block in data.chunks(BLOCK) {
        copy.clear();
        copy.extend_from_slice(block);
        let digests = rayon::join(
            || whole.update(&copy),
            || -> Vec<Hash> { copy.par_chunks(PART).map(|part| Sha256::digest(part).into()).collect() },
        )
        .1;
        parts.update(digests.as_flattened());
    }
    (parts.finalize().into(), whole.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(data: &[u8]) -> Hash {
        Sha256::digest(data).into()
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|at| (at.wrapping_mul(0x9E37_79B9) >> 13) as u8).collect()
    }

    fn fresh() -> Known {
        Known(Mutex::new(VecDeque::new()))
    }

    #[test]
    fn both_digests_come_out_at_every_boundary() {
        for len in [0, 1, PART - 1, PART, PART + 1, BLOCK - 1, BLOCK, BLOCK + 1, BLOCK + PART, 2 * BLOCK + 77] {
            let data = bytes(len);
            assert_eq!(learn(&data), (of_parts(&data), plain(&data)), "{len}");
            assert_eq!(sha256(&data), plain(&data), "{len}");
        }
    }

    #[test]
    fn a_kept_digest_is_given_only_for_the_same_bytes() {
        let known = fresh();
        let mut data = bytes(3 * PART + 5);
        for _ in 0..4 {
            assert_eq!(known.sha256(&data), plain(&data));
        }
        assert!(matches!(known.kept().back(), Some((_, Some(_)))));
        // one bit of a same-length file, in the first, a middle and the last part, and back
        for at in [0, PART, 2 * PART - 1, data.len() - 1] {
            data[at] ^= 1;
            assert_eq!(known.sha256(&data), plain(&data), "{at}");
            data[at] ^= 1;
            assert_eq!(known.sha256(&data), plain(&data), "{at}");
        }
        data.swap_with_slice(&mut bytes(3 * PART + 5));
        let (first, rest) = data.split_at_mut(PART);
        first.swap_with_slice(&mut rest[..PART]);
        assert_eq!(known.sha256(&data), plain(&data), "two parts exchanged");
        data.pop();
        assert_eq!(known.sha256(&data), plain(&data), "shorter");
    }

    /// Writes that leave the file's size and times as they were, or that reach it through a mapped view.
    #[test]
    fn a_file_changed_in_place_gets_its_new_digest() {
        use std::io::{Seek, SeekFrom, Write};
        let path = std::env::temp_dir().join(format!("hy-pe-digest-{}.bin", std::process::id()));
        std::fs::write(&path, bytes(SMALLEST + 3 * PART)).unwrap();
        let file = std::fs::File::options().read(true).write(true).open(&path).unwrap();
        let written = file.metadata().unwrap().modified().unwrap();
        // SAFETY: only this test writes the file, and never while a slice of a map is in use
        let map = || unsafe { memmap2::Mmap::map(&file).unwrap() };
        let same = |why: &str| {
            for _ in 0..3 {
                assert_eq!(sha256(&map()), plain(&std::fs::read(&path).unwrap()), "{why}");
            }
        };
        same("as written");
        (&file).seek(SeekFrom::Start(PART as u64)).unwrap();
        (&file).write_all(b"changed").unwrap();
        file.set_modified(written).unwrap();
        same("rewritten, the write time put back");
        // SAFETY: as above
        let mut view = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        view[2 * PART] ^= 0xff;
        same("written through a view that is still open");
        drop(view);
        same("after the view");
        drop(file);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let known = fresh();
        let data = bytes(3 * MAX_KEPT);
        for _ in 0..3 {
            for len in 0..data.len() {
                assert_eq!(known.sha256(&data[..len]), plain(&data[..len]));
            }
        }
        assert_eq!(known.kept().len(), MAX_KEPT);
        for turn in 0..3 * MAX_KEPT {
            let same_length = vec![turn as u8; 100];
            assert_eq!(known.sha256(&same_length), plain(&same_length));
        }
        assert_eq!(known.kept().len(), MAX_KEPT);
    }
}
