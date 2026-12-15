//! CPython's `random.Random` for the exact integer sequences `stratified_sample` consumes:
//! MT19937 seeded the way CPython seeds it from an int, `getrandbits`/`randbelow` and `sample`
//! with CPython's pool-vs-set switch. Python's sequences reproduce only if every bit lines up,
//! so this follows Modules/_randommodule.c and Lib/random.py literally, verified against CPython
//! oracles in this crate's tests.

pub struct PyRandom {
    mt: [u32; 624],
    index: usize,
}

impl PyRandom {
    /// `random.Random(seed)` for a non-negative int seed: CPython's init_by_array, the key the
    /// integer in 32-bit little-endian chunks (the tests' small seeds are one word).
    pub fn new(seed: u64) -> Self {
        let key: Vec<u32> = {
            let mut words = Vec::new();
            let mut v = seed;
            while v > 0 {
                words.push((v & 0xFFFF_FFFF) as u32);
                v >>= 32;
            }
            if words.is_empty() {
                words.push(0);
            }
            words
        };
        let mut mt = [0u32; 624];
        mt[0] = 19650218;
        for i in 1..624 {
            let prev = mt[i - 1] ^ (mt[i - 1] >> 30);
            mt[i] = (1812433253u32.wrapping_mul(prev)).wrapping_add(i as u32);
        }
        let mut i = 1usize;
        let mut j = 0usize;
        for _ in 0..624usize.max(key.len()) {
            let prev = mt[i - 1] ^ (mt[i - 1] >> 30);
            mt[i] = (mt[i] ^ (1664525u32.wrapping_mul(prev))).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..623 {
            let prev = mt[i - 1] ^ (mt[i - 1] >> 30);
            mt[i] = (mt[i] ^ (1566083941u32.wrapping_mul(prev))).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { mt, index: 624 }
    }

    fn twist(&mut self) {
        const MATRIX_A: u32 = 0x9908_b0df;
        const UPPER: u32 = 0x8000_0000;
        const LOWER: u32 = 0x7fff_ffff;
        for k in 0..624 {
            let y = (self.mt[k] & UPPER) | (self.mt[(k + 1) % 624] & LOWER);
            let mut x = y >> 1;
            if y & 1 != 0 {
                x ^= MATRIX_A;
            }
            self.mt[k] = self.mt[(k + 397) % 624] ^ x;
        }
        self.index = 0;
    }

    pub fn genrand_uint32(&mut self) -> u32 {
        if self.index >= 624 {
            self.twist();
        }
        let mut y = self.mt[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }

    /// CPython `getrandbits(k)` for k <= 32: one word, high bits dropped. (CPython assembles
    /// multi-word results little-endian; no use here needs more than 32 bits — a bucket never
    /// exceeds 2^32 rows.)
    fn getrandbits(&mut self, k: u32) -> u64 {
        debug_assert!(k <= 32);
        if k == 0 {
            return 0;
        }
        (self.genrand_uint32() >> (32 - k)) as u64
    }

    /// CPython `_randbelow_with_getrandbits`: rejection sampling over bit_length(n) bits.
    pub fn randbelow(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        let bits = (usize::BITS - n.leading_zeros()).max(1);
        loop {
            let r = self.getrandbits(bits) as usize;
            if r < n {
                return r;
            }
        }
    }

    /// CPython `random.sample(population, k)`: the pool-vs-set decision is part of the sequence.
    pub fn sample<T: Clone>(&mut self, population: &[T], k: usize) -> Vec<T> {
        let n = population.len();
        let mut result: Vec<Option<T>> = (0..k).map(|_| None).collect();
        let mut setsize = 21usize;
        if k > 5 {
            // setsize += 4 ** ceil(log(k * 3, 4))
            let log4 = ((k * 3) as f64).log(4.0).ceil();
            setsize += 4usize.pow(log4 as u32);
        }
        if n <= setsize {
            // pool path: invariant non-selected at pool[0 : n-i]
            let mut pool: Vec<T> = population.to_vec();
            for (i, slot) in result.iter_mut().enumerate() {
                let j = self.randbelow(n - i);
                *slot = Some(pool[j].clone());
                pool[j] = pool[n - i - 1].clone();
            }
        } else {
            let mut selected = std::collections::HashSet::new();
            for slot in result.iter_mut() {
                let mut j = self.randbelow(n);
                while selected.contains(&j) {
                    j = self.randbelow(n);
                }
                selected.insert(j);
                *slot = Some(population[j].clone());
            }
        }
        result.into_iter().map(Option::unwrap).collect()
    }
}
