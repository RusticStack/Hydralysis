//! The `hydra_decomp_host` driver: the dynamic binding to the fork's callback-free decompile
//! backend, exactly the ABI v4 the Java FFM consumer in `HostDecompiler.java` binds.
//!
//! The library is the production artifact of the hydra engine distribution
//! (`Ghidra/Features/Decompiler/os/<platform>/hydra_decomp_host.dll`); no JVM, no engine runtime
//! and no C++ build are needed to drive it. A [`Library`] starts the worker pool, a [`Store`]
//! holds one program generation's spec strings, byte snapshot and answer table, and a decompile
//! job returns the native response document (PackedFormat, decoded with `ghidra-packed`).
//!
//! The lane design and the extracted ABI evidence live in `plans/rust-migration/DECOMPILE-LANE.md`.

pub mod feed;
pub mod session;
pub mod render;
pub mod specs;
pub(crate) mod x86len;

use std::ffi::{c_char, c_int, c_longlong, c_void};
use std::path::Path;
use std::sync::Arc;

/// The ABI version the Java consumer expects; the binding refuses any other.
pub const ABI_VERSION: i32 = 4;

/// The command response is complete.
pub const OK: i32 = 0;
/// At least one query was not in the store; the run was discarded or fed neutral answers.
pub const MISSES: i32 = 1;
/// Registration or the host failed.
pub const FAILED: i32 = 2;
/// A hardware exception was caught in the decompiler.
pub const CRASHED: i32 = 3;

/// A binding or host failure.
#[derive(Debug)]
pub struct DecompError(pub String);

impl std::fmt::Display for DecompError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecompError {}

type AbiVersionFn = unsafe extern "C" fn() -> c_int;
type StartFn = unsafe extern "C" fn(c_int) -> c_int;
type QueueCapacityFn = unsafe extern "C" fn() -> c_int;
type StoreNewFn = unsafe extern "C" fn(
    *const c_char, usize, *const c_char, usize, *const c_char, usize, *const c_char, usize,
    *const c_char, usize, *const c_char, usize, *const c_char, usize,
) -> *mut c_void;
type StorePutBulkFn = unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> c_int;
type StorePutContextFn = unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> c_int;
type StorePutDecodeFn = unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> c_int;
type StoreNativeFn = unsafe extern "C" fn(*mut c_void, *mut *mut c_char, *mut usize) -> c_int;
type StoreProgramFn = unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> c_int;
type StoreCloseFn = unsafe extern "C" fn(*mut c_void);
type DecompileFn = unsafe extern "C" fn(
    *mut c_void, *const c_char, c_longlong, *mut *mut c_void, *mut c_longlong,
    *mut *mut c_void, *mut c_longlong, *mut c_longlong,
) -> c_int;
type FreeFn = unsafe extern "C" fn(*mut c_void);

struct Raw {
    // Keeps the library loaded for the struct's lifetime. The library is deliberately never
    // unloaded: the worker pool's threads are live inside it and an unload while they run faults
    // the process (the same reason the JVM consumer never closes it). `ManuallyDrop` leaks the
    // handle, which is correct for a process-lifetime resource.
    #[allow(dead_code)]
    lib: std::mem::ManuallyDrop<libloading::Library>,
    abi_version: AbiVersionFn,
    start: StartFn,
    queue_capacity: QueueCapacityFn,
    store_new: StoreNewFn,
    store_put_bulk: StorePutBulkFn,
    store_put_context: StorePutContextFn,
    store_put_decode: StorePutDecodeFn,
    store_native: StoreNativeFn,
    store_program: StoreProgramFn,
    store_close: StoreCloseFn,
    decompile: DecompileFn,
    free: FreeFn,
}

/// One loaded host library with its worker pool started.
#[derive(Clone)]
pub struct Library {
    raw: Arc<Raw>,
    /// Workers the pool started with.
    pub threads: i32,
}

impl Library {
    /// Load the host dll/so and start its worker pool, asking for `want` workers (0: the host's
    /// own sizing). Refuses an ABI other than v4 and a pool that does not start.
    pub fn load(path: &Path, want: i32) -> Result<Self, DecompError> {
        unsafe {
            let lib = libloading::Library::new(path)
                .map_err(|e| DecompError(format!("{}: {e}", path.display())))?;
            macro_rules! sym {
                ($name:literal, $ty:ty) => {
                    *lib.get::<$ty>($name.as_bytes())
                        .map_err(|e| DecompError(format!("{}: {e}", $name)))?
                };
            }
            let raw = Raw {
                abi_version: sym!("hydra_dhost_abi_version", AbiVersionFn),
                start: sym!("hydra_dhost_start", StartFn),
                queue_capacity: sym!("hydra_dhost_queue_capacity", QueueCapacityFn),
                store_new: sym!("hydra_dhost_store_new", StoreNewFn),
                store_put_bulk: sym!("hydra_dhost_store_put_bulk", StorePutBulkFn),
                store_put_context: sym!("hydra_dhost_store_put_context", StorePutContextFn),
                store_put_decode: sym!("hydra_dhost_store_put_decode", StorePutDecodeFn),
                store_native: sym!("hydra_dhost_store_native", StoreNativeFn),
                store_program: sym!("hydra_dhost_store_program", StoreProgramFn),
                store_close: sym!("hydra_dhost_store_close", StoreCloseFn),
                decompile: sym!("hydra_dhost_decompile", DecompileFn),
                free: sym!("hydra_dhost_free", FreeFn),
                lib: std::mem::ManuallyDrop::new(lib),
            };
            let abi = (raw.abi_version)();
            if abi != ABI_VERSION {
                return Err(DecompError(format!("{}: ABI {abi}, expected {ABI_VERSION}", path.display())));
            }
            let threads = (raw.start)(want);
            if threads <= 0 {
                return Err(DecompError(format!("{}: the host did not start ({threads})", path.display())));
            }
            Ok(Self { raw: Arc::new(raw), threads })
        }
    }

    /// The host's bounded completion-queue capacity.
    pub fn queue_capacity(&self) -> i32 {
        unsafe { (self.raw.queue_capacity)() }
    }

    /// Create a store for one program generation. The seven buffers are the registerProgram spec
    /// strings (pspec/cspec/tspec/coretypes), the encoded options, the byte snapshot file and the
    /// `.sla` of the language, exactly as the Java fill assembles them.
    #[allow(clippy::too_many_arguments)]
    pub fn store_new(
        &self,
        pspec: &[u8],
        cspec: &[u8],
        tspec: &[u8],
        coretypes: &[u8],
        options: &[u8],
        snapshot: &[u8],
        sla: &[u8],
    ) -> Result<Store, DecompError> {
        unsafe {
            let handle = (self.raw.store_new)(
                pspec.as_ptr() as *const c_char, pspec.len(),
                cspec.as_ptr() as *const c_char, cspec.len(),
                tspec.as_ptr() as *const c_char, tspec.len(),
                coretypes.as_ptr() as *const c_char, coretypes.len(),
                options.as_ptr() as *const c_char, options.len(),
                snapshot.as_ptr() as *const c_char, snapshot.len(),
                sla.as_ptr() as *const c_char, sla.len(),
            );
            if handle.is_null() {
                return Err(DecompError("store_new returned null (registration failed)".into()));
            }
            Ok(Store { raw: self.raw.clone(), handle })
        }
    }
}

/// One program generation's store; closed on drop.
pub struct Store {
    raw: Arc<Raw>,
    handle: *mut c_void,
}

unsafe impl Send for Store {}

impl Store {
    /// Add the answers of one packed block (`u32 scope len + scope, u32 query len + query,
    /// u32 response len + response` per answer, little-endian lengths).
    pub fn put_bulk(&self, block: &[u8]) -> Result<(), DecompError> {
        unsafe {
            let rc = (self.raw.store_put_bulk)(self.handle, block.as_ptr() as *const c_char, block.len());
            if rc != OK {
                return Err(DecompError(format!("store_put_bulk: {rc}")));
            }
            Ok(())
        }
    }

    /// Export the generation's instruction context (`u32 words, words x u32 default, u32 ranges,
    /// per range u32 namelen + space, u64 first, u64 last, words x u32 value`, little-endian).
    pub fn put_context(&self, blob: &[u8]) -> Result<(), DecompError> {
        unsafe {
            let rc = (self.raw.store_put_context)(self.handle, blob.as_ptr() as *const c_char, blob.len());
            if rc != OK {
                return Err(DecompError(format!("store_put_context: {rc}")));
            }
            Ok(())
        }
    }

    /// Register the instruction start offsets the host decodes natively (`u32 namelen + space,
    /// u32 count, count x u64 offset`, little-endian).
    pub fn put_decode(&self, blob: &[u8]) -> Result<(), DecompError> {
        unsafe {
            let rc = (self.raw.store_put_decode)(self.handle, blob.as_ptr() as *const c_char, blob.len());
            if rc != OK {
                return Err(DecompError(format!("store_put_decode: {rc}")));
            }
            Ok(())
        }
    }

    /// The host profile counters (HYDRA_HOST_PROFILE): native decode attempts and store lookups.
    /// Returns (decodes, finds) or None when the export is absent.
    pub fn profile_counts(&self) -> Option<(u64, u64)> {
        type ProfileFn = unsafe extern "C" fn(*mut u64, *mut u64, *mut u64, *mut u64, *mut u64, *mut u64, *mut u64, *mut u64, *mut u64);
        unsafe {
            let sym = self.raw.lib.get::<ProfileFn>(b"hydra_snapshot_profile").ok()?;
            let mut zero = 0u64;
            let mut decodes = 0u64;
            let mut finds = 0u64;
            sym(&mut zero, &mut zero, &mut zero, &mut zero, &mut decodes, &mut finds, &mut zero, &mut zero, &mut zero);
            Some((decodes, finds))
        }
    }

    /// Per-command hit counters (HYDRA_HOST_PROFILE): out[i] = queries of command i answered.
    /// Returns the 256-entry table or None when the export is absent.
    pub fn hits(&self) -> Option<[u64; 256]> {
        type HitsFn = unsafe extern "C" fn(*mut u64);
        unsafe {
            let sym = self.raw.lib.get::<HitsFn>(b"hydra_snapshot_hits").ok()?;
            let mut out = [0u64; 256];
            sym(out.as_mut_ptr());
            Some(out)
        }
    }

    /// Set the program identity of the generation. Stores of one program share a worker's
    /// Architecture across generations; the reuse path (rebind) is what loads the byte snapshot,
    /// so a stable key is what lets a fresh store reach the snapshot-bearing architecture.
    pub fn set_program(&self, key: &[u8]) {
        unsafe {
            (self.raw.store_program)(self.handle, key.as_ptr() as *const c_char, key.len());
        }
    }

    /// The native decode state of the store: negative means disabled (the reason is the string),
    /// zero or positive means the native sleigh decode path is live.
    pub fn native_state(&self) -> (i32, Option<String>) {
        unsafe {
            let mut msg: *mut c_char = std::ptr::null_mut();
            let mut len: usize = 0;
            let state = (self.raw.store_native)(self.handle, &mut msg, &mut len);
            let reason = if msg.is_null() || len == 0 {
                None
            } else {
                let bytes = std::slice::from_raw_parts(msg as *const u8, len).to_vec();
                (self.raw.free)(msg as *mut c_void);
                String::from_utf8(bytes).ok()
            };
            (state, reason)
        }
    }

    /// The native decode state of the store: the disable reason when native sleigh decode is off.
    pub fn native_reason(&self) -> Option<String> {
        self.native_state().1
    }

    /// Decompile the function whose packed entry address is `entry`. On success the returned
    /// bytes are the native response document (PackedFormat). The miss records alternate
    /// query/answer-fed pairs as length-prefixed blobs, exactly as the Java decodeRun reads them.
    pub fn decompile(&self, entry: &[u8]) -> Result<DecompileOutcome, DecompError> {
        unsafe {
            let mut out: *mut c_void = std::ptr::null_mut();
            let mut outlen: c_longlong = 0;
            let mut miss: *mut c_void = std::ptr::null_mut();
            let mut misslen: c_longlong = 0;
            let mut answered: c_longlong = 0;
            let rc = (self.raw.decompile)(
                self.handle,
                entry.as_ptr() as *const c_char,
                entry.len() as c_longlong,
                &mut out,
                &mut outlen,
                &mut miss,
                &mut misslen,
                &mut answered,
            );
            let result = if !out.is_null() && outlen > 0 {
                let bytes = std::slice::from_raw_parts(out as *const u8, outlen as usize).to_vec();
                (self.raw.free)(out);
                Some(bytes)
            } else {
                None
            };
            let misses = if !miss.is_null() && misslen > 0 {
                let bytes = std::slice::from_raw_parts(miss as *const u8, misslen as usize).to_vec();
                (self.raw.free)(miss);
                split_records(&bytes)
            } else {
                Vec::new()
            };
            Ok(DecompileOutcome { rc, result, misses, answered })
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            (self.raw.store_close)(self.handle);
        }
    }
}

/// What one native run produced.
pub struct DecompileOutcome {
    /// One of [`OK`], [`MISSES`], [`FAILED`], [`CRASHED`].
    pub rc: i32,
    /// The response document when the run produced one.
    pub result: Option<Vec<u8>>,
    /// Length-prefixed records alternating missed-query / answer-fed, flattened in order.
    pub misses: Vec<Vec<u8>>,
    /// How many store answers the run consumed.
    pub answered: i64,
}

/// Split the miss buffer's little-endian-u32-length-prefixed records, as the Java decodeRun does.
fn split_records(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let n = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        if n > bytes.len() - pos {
            break;
        }
        out.push(bytes[pos..pos + n].to_vec());
        pos += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The smoke test of DECOMPILE-LANE.md, in Rust: the dll loads, the ABI matches, the pool
    /// starts. Skipped without the engine install (a recording-machine path).
    #[test]
    fn the_host_library_loads_and_starts() {
        let path = Path::new(
            r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6\Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll",
        );
        if !path.is_file() {
            eprintln!("engine install not present; skipping");
            return;
        }
        let lib = Library::load(path, 2).unwrap();
        assert_eq!(lib.threads, 2);
        assert!(lib.queue_capacity() > 0);
    }

    #[test]
    fn record_splitting_matches_the_java_layout() {
        let mut buf = Vec::new();
        for rec in [b"abc".as_slice(), b"".as_slice(), b"z".as_slice()] {
            buf.extend_from_slice(&(rec.len() as u32).to_le_bytes());
            buf.extend_from_slice(rec);
        }
        let parts = split_records(&buf);
        assert_eq!(parts, vec![b"abc".to_vec(), Vec::new(), b"z".to_vec()]);
    }
}
