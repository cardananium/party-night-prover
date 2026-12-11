//! The paged prover on the browser host.
//!
//! Everything of size `n` lives in OPFS: the key index (both forms of every
//! key column), the SRS (the published file, read where it lies) and the
//! scratch the prover streams through. What the module holds is the
//! [`KeyHead`] — kilobytes — plus one block or one window at a time, sized
//! from the budget the host hands in.
//!
//! # The blob
//!
//! [`HostStoreBlob`] is `pnp_store::Blob` over the five `pnpw_blob_*` imports
//! `pnp_web::host` already declares — the same OPFS synchronous access handle
//! the journal writes through, reached by the small integer id the host
//! opened it under. `&self`, positional, no cursor: the store above it reads
//! a block on the calling thread and runs rayon inside the block, which is
//! the structural rule that makes this work on the threads build at all.
//!
//! On that build a spawned worker's instance is given `threadStubs` for these
//! imports — every call answers `-1`. That is deliberate, and this module
//! keeps it diagnosable: `-1` becomes an `io::Error` that names the rule
//! ("blob I/O off the entering instance"), never an `expect()`. The panic is
//! the hang: a worker that traps inside a rayon job leaves the entering
//! instance waiting on the join latch for ever, with no error to read.
//!
//! # Handles
//!
//! Stores, keys and SRS sources are held in tables and crossed as `i32`
//! handles, monotonically increasing so a stale one is refused rather than
//! silently reused. A key handle owns its index store (also visible as a
//! store handle, for the stats); the scratch store is the host's, opened
//! before the proof and read after it.
//!
//! # The index header
//!
//! The key index blob starts with a 64 KiB header — the digest of the key
//! bytes it was installed from, the store's layout and the head's four id
//! vectors, the three things a reopen needs — and the store's bytes follow it
//! through an [`OffsetBlob`]. [`pnpw_key_open`] reads the header, recomputes
//! the digest over the key bytes and rebuilds the head from their first
//! kilobytes, so a proof after the first pays no install.

use std::io;
#[cfg(feature = "stand")]
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "stand")]
use midnight_proofs::circuit::Value;
#[cfg(feature = "stand")]
use midnight_proofs::transcript::{CircuitTranscript, Transcript};
#[cfg(feature = "stand")]
use midnight_proofs::utils::SerdeFormat;
#[cfg(feature = "stand")]
use midnight_zk_stdlib::{MidnightCircuit, Relation};
use pnp_keygen::v2::Forms;
#[cfg(feature = "stand")]
use pnp_keygen::v2::{index_digest, install_pk_with, read_head, KeyHead, PagedSrs, SrsSource};
use pnp_store::{Blob, FloorOverheads, SealKey, Sealing};
#[cfg(feature = "stand")]
use pnp_store::{
    Budget, ColId, ColumnLayout, MemBlob, PhaseShape, Scratch, SealedBlob, Store, TieredBlob,
};
use pnp_web::host::HostError;
#[cfg(feature = "stand")]
use pnp_workload::dynamic::{params, ShaPreImageDyn};
#[cfg(feature = "stand")]
use rand::{Rng, SeedableRng};
#[cfg(feature = "stand")]
use rand_chacha::{ChaCha20Rng, ChaCha8Rng};

#[cfg(feature = "stand")]
use crate::run_journalled;
use crate::{err, lock, publish, INPUT};

#[cfg(feature = "stand")]
type F = midnight_curves::Fq;

/// Error codes this module returns, beside [`crate::err`]'s.
pub mod codes {
    /// `pnpw_key_open` found no valid index for these key bytes: install.
    pub const NOT_INSTALLED: i32 = -11;
    /// A store, install or SRS operation failed; `pnpw_paged_error` says why.
    pub const STORE: i32 = -12;
    /// The paged proof failed; `pnpw_paged_error` says why.
    pub const PROVE: i32 = -13;
}

// ---------------------------------------------------------------------------
// The blob
// ---------------------------------------------------------------------------

/// `pnp_store::Blob` over a `pnp_web::Blob` — the five host calls behind a
/// lock, `&self` outside it.
///
/// The length is cached: read once at open (on the entering thread, where the
/// host answers) and kept current by every write and truncate through this
/// handle. `Blob::len` is infallible and is asked by `PagedSrs::open` and by
/// nothing on a hot path, so a cached length is both the honest and the cheap
/// answer; two handles over one file each see their own writes only, which is
/// fine for the read-only uses that share a file here (the key bytes and the
/// SRS inside them).
pub struct HostStoreBlob<B> {
    inner: Mutex<B>,
    len: AtomicU64,
    id: u32,
    /// Where a prime's bytes land ([`Blob::prime`]): [`PRIME_BYTES`], taken
    /// at the first prime.
    primed: Mutex<Vec<u8>>,
}

/// What a prime reads ([`Blob::prime`]): the bytes just before the read it
/// primes — two pages where a page is 16 KiB (macOS on Apple silicon,
/// iOS), eight where it is 4 KiB — so that read starts on the page where
/// the file's last read ended or on the one after, which the kernel's
/// read-ahead takes for a continuation either way.
pub const PRIME_BYTES: usize = 32 * 1024;

impl<B: pnp_web::Blob + Send> HostStoreBlob<B> {
    /// Over `inner`, identified as `id` in error messages.
    pub fn new(mut inner: B, id: u32) -> io::Result<Self> {
        let len = inner.size().map_err(|e| host_err(id, e))?;
        Ok(HostStoreBlob {
            inner: Mutex::new(inner),
            len: AtomicU64::new(len),
            id,
            primed: Mutex::new(Vec::new()),
        })
    }

    /// The host id this blob is reached by.
    pub fn id(&self) -> u32 {
        self.id
    }
}

/// The host's error as `std::io`'s, with the one code that matters spelled
/// out: `-1` is what a spawned thread's instance answers, and what a module
/// with no store attached answers.
fn host_err(id: u32, e: HostError) -> io::Error {
    match e {
        HostError::Host(-1) => io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "pnp-wasm: blob {id}: blob I/O off the entering instance — the host answered -1, \
                 which is what a spawned thread's instance returns (store I/O belongs on the \
                 thread that entered the module; rayon runs inside the block) and what a module \
                 loaded with no store returns"
            ),
        ),
        HostError::Host(c) => {
            io::Error::other(format!("pnp-wasm: blob {id}: host store error {c}"))
        }
        HostError::Short { wanted, got } => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "pnp-wasm: blob {id}: read past the end of the blob (wanted {wanted}, got {got})"
            ),
        ),
        HostError::Unavailable => io::Error::new(
            io::ErrorKind::NotFound,
            format!("pnp-wasm: blob {id}: no durable store on this host"),
        ),
    }
}

impl<B: pnp_web::Blob + Send> Blob for HostStoreBlob<B> {
    fn len(&self) -> u64 {
        self.len.load(Ordering::Acquire)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        lock(&self.inner)
            .truncate(len)
            .map_err(|e| host_err(self.id, e))?;
        self.len.store(len, Ordering::Release);
        Ok(())
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        if into.is_empty() {
            return Ok(());
        }
        lock(&self.inner)
            .read_at(off, into)
            .map_err(|e| host_err(self.id, e))
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        if from.is_empty() {
            return Ok(());
        }
        lock(&self.inner)
            .write_at(off, from)
            .map_err(|e| host_err(self.id, e))?;
        let end = off + from.len() as u64;
        self.len.fetch_max(end, Ordering::AcqRel);
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        lock(&self.inner).flush().map_err(|e| host_err(self.id, e))
    }
    /// One host read of `[off − PRIME_BYTES, off)`, from 0 at the least
    /// and short of the end at the most, into the blob's own buffer and
    /// thrown away; a host that refuses it is ignored. On OPFS that read
    /// is a `pread` of the file, which the host's meter counts as one.
    fn prime(&self, off: u64) {
        let off = off.min(self.len());
        let from = off.saturating_sub(PRIME_BYTES as u64);
        if from == off {
            return;
        }
        let mut buf = lock(&self.primed);
        buf.resize(PRIME_BYTES, 0);
        let _ = lock(&self.inner).read_at(from, &mut buf[..(off - from) as usize]);
    }
    /// A prime is a host read of the file.
    fn has_primer(&self) -> bool {
        true
    }
}

/// The OPFS synchronous access handle as a store blob.
#[cfg(target_arch = "wasm32")]
pub type OpfsBlob = HostStoreBlob<pnp_web::host::OpfsBlob>;

/// A window onto a blob from `base` on: the SRS inside a key file, or a
/// store's bytes after an index header.
pub struct OffsetBlob<B> {
    inner: B,
    base: u64,
}

impl<B: Blob> OffsetBlob<B> {
    /// `inner` from byte `base`.
    pub fn new(inner: B, base: u64) -> Self {
        OffsetBlob { inner, base }
    }
}

impl<B: Blob> Blob for OffsetBlob<B> {
    fn len(&self) -> u64 {
        self.inner.len().saturating_sub(self.base)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(self.base + len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(self.base + off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        self.inner.write_at(self.base + off, from)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
    /// The blob beneath primes at its own offset: what precedes the
    /// window's start is the blob's bytes before `base`.
    fn prime(&self, off: u64) {
        self.inner.prime(self.base + off)
    }
    fn set_priming(&self, on: bool) -> bool {
        self.inner.set_priming(on)
    }
    fn has_primer(&self) -> bool {
        self.inner.has_primer()
    }
}

/// `std::io::Read` over a store blob from `at` to `end`, for the readers that
/// want a stream (`install_pk`, `read_head`, `index_digest`). Wrap it in a
/// `BufReader`: the key's elements are read 32 bytes at a time.
#[cfg(feature = "stand")]
struct BlobReader<'a> {
    blob: &'a dyn Blob,
    at: u64,
    end: u64,
}

#[cfg(feature = "stand")]
impl<'a> BlobReader<'a> {
    fn new(blob: &'a dyn Blob, at: u64) -> Self {
        BlobReader {
            blob,
            at,
            end: blob.len(),
        }
    }
}

#[cfg(feature = "stand")]
impl Read for BlobReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Clamp in u64 BEFORE narrowing: on wasm32 `usize` is 32 bits, and a
        // key file above 4 GiB (k ≥ 22) has `end - at` pass through 2^32 —
        // which `as usize` reads as 0, an EOF two gigabytes in (measured
        // at k=22: `install_pk: failed to fill whole buffer`).
        let n = self.end.saturating_sub(self.at).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.blob.read_at(self.at, &mut buf[..n])?;
        self.at += n as u64;
        Ok(n)
    }
}

/// `std::io::Write` over a store blob from `at` on.
#[cfg(feature = "stand")]
struct BlobWriter<'a> {
    blob: &'a dyn Blob,
    at: u64,
}

#[cfg(feature = "stand")]
impl Write for BlobWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.blob.write_at(self.at, buf)?;
        self.at += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.blob.flush()
    }
}

// ---------------------------------------------------------------------------
// The host's blobs, by id
// ---------------------------------------------------------------------------

/// The blob the host opened under `id`.
///
/// On wasm32 that is the OPFS handle behind the `pnpw_blob_*` imports. Off
/// target it is a process-wide in-memory blob under the same id, so the
/// export chain — write a key, install it, open the SRS, prove — runs in
/// `cargo test` on this machine exactly as it runs in a worker.
pub fn host_store_blob(id: u32) -> io::Result<Arc<dyn Blob>> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok(Arc::new(HostStoreBlob::new(
            pnp_web::host::OpfsBlob::new(id),
            id,
        )?))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(Arc::new(HostStoreBlob::new(native::MemHost::open(id), id)?))
    }
}

// ---------------------------------------------------------------------------
// The sealed scratch and its entropy
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "pnpw_host")]
extern "C" {
    /// The host's CSPRNG: `crypto.getRandomValues` over `len` bytes of linear
    /// memory at `ptr`, `0` when the bytes are there and negative when the host
    /// has none. The one import the sealed scratch needs — `OsRng` has no path
    /// to the browser's entropy here: `getrandom`'s `js` backend reaches it
    /// through wasm-bindgen's placeholder imports, which this module is not
    /// linked with (the loader stubs them to throw). The threads build's
    /// workers answer `-1`, as they do for every store call: a scratch is
    /// opened on the entering instance.
    fn pnpw_entropy(ptr: *mut u8, len: u32) -> i32;
}

/// Off target the process CSPRNG stands in for the host's, so the export
/// chain seals its scratch in `cargo test` exactly as it does in a worker.
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_entropy(ptr: *mut u8, len: u32) -> i32 {
    use rand::RngCore;
    // SAFETY: the caller passes a live `&mut [u8]` of `len` bytes.
    let buf = std::slice::from_raw_parts_mut(ptr, len as usize);
    match rand::rngs::OsRng.try_fill_bytes(buf) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Fill `buf` from the host's CSPRNG, or say why not.
pub(crate) fn host_entropy(buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: `buf` is a live mutable slice for the duration of the call;
    // the host writes at most `len` bytes into it.
    let rc = unsafe { pnpw_entropy(buf.as_mut_ptr(), buf.len() as u32) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "pnp-wasm: no entropy for the sealed scratch: the host's pnpw_entropy answered {rc} \
             (−1 is a spawned thread's instance or a loader without the import; the scratch \
             is opened on the entering instance, and a sealed scratch never falls back to plaintext)"
        )))
    }
}

/// The instance's scratch sealing policy: what every scratch
/// opened from now on follows — [`pnpw_store_open`], [`pnpw_store_open_tiered`],
/// the resumable set of [`pnpw_prove_paged_resumable`] and the transaction
/// host's slots. `Sealing::Fresh` until [`pnpw_scratch_sealing`] says
/// otherwise: a fresh key per scratch from the host's
/// CSPRNG.
static SEALING: Mutex<Sealing> = Mutex::new(Sealing::Fresh);

/// The policy's modes as they cross the export: the default, the host's
/// key, plain.
pub mod sealing {
    /// A fresh key per scratch from `pnpw_entropy`.
    pub const FRESH: u32 = 0;
    /// The host's 32-byte key, read from the input buffer at the call.
    pub const KEY: u32 = 1;
    /// No cipher: the rows reach the host blob as they are.
    pub const PLAIN: u32 = 2;
    /// For one store ([`super::pnpw_store_open_with`]) and not
    /// the instance's policy: the rows reach the host blob as they are,
    /// each 64 KiB chunk with its tag under a fresh key — altered,
    /// replayed or moved, a chunk is an error before the prover reads it
    /// (`SealedBlob::authenticated_only`). For the key's own class forms.
    pub const AUTHENTICATED: u32 = 3;
}

/// The instance's current policy.
pub(crate) fn scratch_sealing() -> Sealing {
    lock(&SEALING).clone()
}

/// A [`Sealing`] from a `(mode, key_len)` pair: under [`sealing::KEY`] the
/// key is the first 32 bytes of the input buffer (`key_len` must be 32),
/// which are zeroed once copied; the other modes take no key.
fn sealing_from(mode: u32, key_len: u32) -> Result<Sealing, String> {
    match mode {
        sealing::FRESH => Ok(Sealing::Fresh),
        sealing::PLAIN => Ok(Sealing::Plain),
        sealing::KEY => {
            if key_len != 32 {
                return Err(format!("pnp-wasm: a scratch key is 32 bytes (got {key_len})"));
            }
            let mut input = lock(&INPUT);
            if input.len() < 32 {
                return Err("pnp-wasm: the input buffer holds no 32-byte scratch key".into());
            }
            let key: [u8; 32] = input[..32].try_into().unwrap();
            // The module's copy is the cipher's; the buffer need not keep one.
            input[..32].fill(0);
            Ok(Sealing::Key(SealKey::new(key)))
        }
        _ => Err(format!("pnp-wasm: unknown scratch sealing mode {mode} (0 fresh, 1 key, 2 plain; 3 authenticated for one store)")),
    }
}

/// Set the instance's scratch sealing policy for every scratch
/// opened from now on: `mode` [`sealing::FRESH`] (the default),
/// [`sealing::KEY`] (the host's 32-byte key at [`crate::pnpw_input_ptr`],
/// `key_len` = 32; the bytes are zeroed once taken) or [`sealing::PLAIN`]
/// (no cipher: a proof's witness-derived rows reach OPFS in the clear —
/// the host has decided its storage needs none). A store already open
/// keeps the policy it was opened under. Returns 0, or a negative code
/// with the reason in [`pnpw_paged_error`]; a refused call leaves the
/// policy as it was.
#[no_mangle]
pub extern "C" fn pnpw_scratch_sealing(mode: u32, key_len: u32) -> i32 {
    match sealing_from(mode, key_len) {
        Ok(s) => {
            *lock(&SEALING) = s;
            0
        }
        Err(e) => fail(err::BAD_JSON, e),
    }
}

/// The scratch blob: the host's blob under `id`, truncated, under
/// `sealing` — sealed by default (the file holds
/// ciphertext under a session key drawn from the host's CSPRNG and held
/// only in this instance's memory), plain when the host said so.
/// A RAM tier belongs *above* this (plaintext where the policy allows
/// it, the counters seeing the split), which is how
/// [`pnpw_store_open_tiered`] composes it.
#[cfg(feature = "stand")]
fn scratch_blob(id: u32, sealing: &Sealing) -> io::Result<Scratch<Arc<dyn Blob>>> {
    let blob = host_store_blob(id)?;
    Scratch::open(blob, sealing, host_entropy)
}

/// Off-target blobs by id — the test double for the host's pool.
#[cfg(not(target_arch = "wasm32"))]
pub mod native {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use pnp_web::host::{HostError, Result};

    type Shared = Arc<Mutex<Vec<u8>>>;
    static BLOBS: Mutex<Option<HashMap<u32, Shared>>> = Mutex::new(None);

    fn table() -> std::sync::MutexGuard<'static, Option<HashMap<u32, Shared>>> {
        BLOBS.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn shared(id: u32) -> Shared {
        table()
            .get_or_insert_with(HashMap::new)
            .entry(id)
            .or_default()
            .clone()
    }

    /// A `pnp_web::Blob` over a shared in-memory file, one per id.
    pub struct MemHost(Shared);

    impl MemHost {
        /// The blob under `id`, created empty if new.
        pub fn open(id: u32) -> Self {
            MemHost(shared(id))
        }
    }

    /// Replace blob `id`'s bytes.
    pub fn put(id: u32, bytes: Vec<u8>) {
        *shared(id).lock().unwrap_or_else(|e| e.into_inner()) = bytes;
    }

    /// A copy of blob `id`'s bytes.
    pub fn get(id: u32) -> Vec<u8> {
        shared(id).lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Drop every blob.
    pub fn reset() {
        *table() = None;
    }

    impl pnp_web::Blob for MemHost {
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
            let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let off = off as usize;
            let avail = bytes.len().saturating_sub(off);
            if avail < buf.len() {
                return Err(HostError::Short {
                    wanted: buf.len(),
                    got: avail,
                });
            }
            buf.copy_from_slice(&bytes[off..off + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()> {
            let mut bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let off = off as usize;
            if bytes.len() < off + buf.len() {
                bytes.resize(off + buf.len(), 0);
            }
            bytes[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
        fn size(&mut self) -> Result<u64> {
            Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).len() as u64)
        }
        fn truncate(&mut self, len: u64) -> Result<()> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .resize(len as usize, 0);
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

#[cfg(feature = "stand")]
struct Table<T> {
    next: i32,
    live: Vec<(i32, T)>,
}

#[cfg(feature = "stand")]
impl<T> Table<T> {
    const fn new() -> Self {
        Table {
            next: 1,
            live: Vec::new(),
        }
    }
    fn insert(&mut self, v: T) -> i32 {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.live.push((id, v));
        id
    }
    fn get(&self, h: i32) -> Option<&T> {
        self.live.iter().find(|(id, _)| *id == h).map(|(_, v)| v)
    }
    fn remove(&mut self, h: i32) -> Option<T> {
        let i = self.live.iter().position(|(id, _)| *id == h)?;
        Some(self.live.swap_remove(i).1)
    }
    /// Put `v` under an existing handle, returning what was there.
    fn replace(&mut self, h: i32, v: T) -> Option<T> {
        let slot = self.live.iter_mut().find(|(id, _)| *id == h)?;
        Some(std::mem::replace(&mut slot.1, v))
    }
}

/// Which relation a key was installed for, and how its proof's witness is
/// produced.
#[cfg(feature = "stand")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `pnp_workload::dynamic::ShaPreImageDyn { bytes }`: the production-shaped
    /// circuit, `k` from the witness length. Its files carry
    /// `[u64 bytes][u32 k][SRS RawBytes][pk RawBytes]`, what `real_key` writes.
    ShaDyn,
}

#[cfg(feature = "stand")]
pub(crate) struct KeyEntry {
    pub(crate) head: KeyHead,
    pub(crate) store: Arc<Store<F>>,
    store_handle: i32,
    kind: Kind,
    /// Witness length in bytes.
    bytes: usize,
    k: u32,
    digest: [u8; 32],
    /// Whether this handle came from an install (true) or a reopen (false).
    installed: bool,
    /// Whether the index was copied into linear memory ([`pnpw_key_to_ram`]).
    in_ram: bool,
}

#[cfg(feature = "stand")]
static STORES: Mutex<Table<Arc<Store<F>>>> = Mutex::new(Table::new());
#[cfg(feature = "stand")]
static KEYS: Mutex<Table<Arc<KeyEntry>>> = Mutex::new(Table::new());
#[cfg(feature = "stand")]
static SRSS: Mutex<Table<Arc<SrsSource>>> = Mutex::new(Table::new());
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
/// The seeded witnesses of the golden keys this module wrote, by
/// `(witness_bytes, seed)`: the proof through the paged path needs the
/// witness `Prepared::seeded` drew after the SRS, and only the builder knows it.
#[cfg(feature = "stand")]
static GOLDEN: Mutex<Vec<GoldenWitness>> = Mutex::new(Vec::new());
/// `((witness_bytes, seed), witness)`.
#[cfg(feature = "stand")]
type GoldenWitness = ((u32, u64), Vec<u8>);

fn fail(code: i32, e: impl std::fmt::Display) -> i32 {
    *lock(&LAST_ERROR) = e.to_string();
    code
}

/// The reason for the last negative code from this module, as text in the
/// result buffer. Returns its length.
#[no_mangle]
pub extern "C" fn pnpw_paged_error() -> i32 {
    publish(lock(&LAST_ERROR).clone());
    lock(&crate::RESULT).len() as i32
}

// ---------------------------------------------------------------------------
// Stores
// ---------------------------------------------------------------------------

#[cfg(feature = "stand")]
fn register_store(store: Arc<Store<F>>) -> i32 {
    lock(&STORES).insert(store)
}

#[cfg(feature = "stand")]
fn store_of(handle: i32) -> Option<Arc<Store<F>>> {
    lock(&STORES).get(handle).cloned()
}

/// A scratch store over host blob `blob_id`, truncated. Returns its handle.
///
/// Scratch, so the blob's old bytes are dropped: the store lays out from
/// zero and reads unwritten rows as zero anyway, but a truncated file is what
/// the host's disk accounting should see between proofs.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_store_open(blob_id: u32) -> i32 {
    // Under the instance's policy (sealed by default): a new
    // session truncates the blob itself.
    open_store(blob_id, 0.0, &scratch_sealing())
}

/// [`pnpw_store_open`] (`ram_tier` 0) or [`pnpw_store_open_tiered`]
/// (`ram_tier` > 0) under an explicit policy for THIS store — `mode` and
/// `key_len` as [`pnpw_scratch_sealing`] takes them — leaving the
/// instance's default as it is.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_store_open_with(
    blob_id: u32,
    ram_tier: f64,
    mode: u32,
    key_len: u32,
) -> i32 {
    if !(ram_tier.is_finite() && ram_tier >= 0.0) {
        return fail(err::BAD_JSON, "pnp-wasm: bad RAM tier");
    }
    if mode == sealing::AUTHENTICATED {
        return open_authenticated(blob_id, ram_tier);
    }
    let sealing = match sealing_from(mode, key_len) {
        Ok(s) => s,
        Err(e) => return fail(err::BAD_JSON, e),
    };
    open_store(blob_id, ram_tier, &sealing)
}

/// [`sealing::AUTHENTICATED`]: the host blob truncated, its chunks tagged
/// and not encrypted under a key from the host's CSPRNG held only here.
#[cfg(feature = "stand")]
fn open_authenticated(blob_id: u32, ram_tier: f64) -> i32 {
    let blob =
        match host_store_blob(blob_id).and_then(|b| SealedBlob::with_entropy(b, host_entropy)) {
            Ok(b) => Scratch::Sealed(b.authenticated_only()),
            Err(e) => return fail(codes::STORE, e),
        };
    register_scratch(blob, ram_tier)
}

/// The one store open: over the host blob under `sealing`, a RAM tier of
/// `ram_tier` bytes in front of it when `ram_tier > 0`.
#[cfg(feature = "stand")]
fn open_store(blob_id: u32, ram_tier: f64, sealing: &Sealing) -> i32 {
    let blob = match scratch_blob(blob_id, sealing) {
        Ok(b) => b,
        Err(e) => return fail(codes::STORE, e),
    };
    register_scratch(blob, ram_tier)
}

/// A store over `blob`, a RAM tier of `ram_tier` bytes in front of it when
/// `ram_tier > 0`; its handle.
#[cfg(feature = "stand")]
fn register_scratch(blob: Scratch<Arc<dyn Blob>>, ram_tier: f64) -> i32 {
    if ram_tier == 0.0 {
        return register_store(Arc::new(Store::new(Box::new(blob))));
    }
    let tier = match TieredBlob::new(blob, ram_tier as u64) {
        Ok(t) => Arc::new(t),
        Err(e) => return fail(codes::STORE, e),
    };
    let handle = register_store(Arc::new(Store::new(Box::new(tier.clone()))));
    lock(&TIERS).push((handle, tier));
    handle
}

/// Drop a store handle. A key's index store stays alive with its key; a
/// store that was the public store ([`pnpw_public_store`]) stops being it.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_store_release(handle: i32) -> i32 {
    lock(&TIERS).retain(|(h, _)| *h != handle);
    match lock(&STORES).remove(handle) {
        Some(store) => {
            if pnp_prover::v2::public_store().is_some_and(|p| Arc::ptr_eq(&p, &store)) {
                pnp_prover::v2::set_public_store(None);
            }
            0
        }
        None => err::BAD_HANDLE,
    }
}

/// The store the class forms of the key's own columns go to —
/// the fixed and the permutation columns' (functions of the proving key
/// alone, which is public and already in OPFS in the clear as the key
/// index) — for every paged proof of this instance from now on, instead
/// of the scratch, where every witness-derived column stays sealed. A
/// store handle (a plain one: `pnpw_store_open_with(id, 0, 2, 0)`), or 0
/// to go back to the one scratch. The proof's bytes are the same either
/// way; what changes is how much of the scratch's volume goes through the
/// cipher (on wasm32 XChaCha20-Poly1305: no AES instructions).
/// Only the numerator uses it, and nothing of it outlives the phase, so a
/// resumed proof may be given a fresh one. Returns 0, or
/// [`err::BAD_HANDLE`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_public_store(handle: i32) -> i32 {
    if handle == 0 {
        pnp_prover::v2::set_public_store(None);
        return 0;
    }
    let Some(store) = store_of(handle) else {
        return err::BAD_HANDLE;
    };
    pnp_prover::v2::set_public_store(Some(store));
    0
}

/// `{"bytes","high_water","reserved","io_read","io_written","columns",
/// "ram_tier","ram_bytes","ram_read","ram_written","disk_read","disk_written"}`
/// for a store, as JSON in the result buffer. Returns its length.
///
/// The last six are the tier's: over a store
/// [`pnpw_store_open_tiered`] opened, `disk_read`/`disk_written` are the
/// bytes that reached the host blob and `ram_*` the bytes the tier
/// answered — a proof with `disk_read == disk_written == 0` did its
/// scratch in linear memory. Over a plain store every byte is the disk's,
/// `ram_tier` is 0.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_store_stats(handle: i32) -> i32 {
    let Some(store) = store_of(handle) else {
        return err::BAD_HANDLE;
    };
    let (r, w) = store.io_bytes();
    let split = store.io_split().unwrap_or(pnp_store::IoSplit {
        ram_read: 0,
        ram_written: 0,
        disk_read: r,
        disk_written: w,
    });
    let (ram_tier, ram_bytes) = lock(&TIERS)
        .iter()
        .find(|(h, _)| *h == handle)
        .map(|(_, t)| (t.ram_cap(), t.ram_bytes()))
        .unwrap_or((0, 0));
    publish(format!(
        "{{\"bytes\":{},\"high_water\":{},\"reserved\":{},\"io_read\":{},\"io_written\":{},\"columns\":{},\"ram_tier\":{ram_tier},\"ram_bytes\":{ram_bytes},\"ram_read\":{},\"ram_written\":{},\"disk_read\":{},\"disk_written\":{}}}",
        store.bytes(),
        store.high_water(),
        store.reserved(),
        r,
        w,
        store.layout().len(),
        split.ram_read,
        split.ram_written,
        split.disk_read,
        split.disk_written
    ));
    lock(&crate::RESULT).len() as i32
}

/// The RAM tier of a store [`pnpw_store_open_tiered`] opened, by store
/// handle — kept beside the store so the stats can say what the tier holds.
#[cfg(feature = "stand")]
type HostTier = TieredBlob<Scratch<Arc<dyn Blob>>>;
#[cfg(feature = "stand")]
static TIERS: Mutex<Vec<(i32, Arc<HostTier>)>> = Mutex::new(Vec::new());

/// A scratch store over host blob `blob_id` with a RAM tier of `ram_tier`
/// bytes in front of it (`pnp_store::TieredBlob`): the first `ram_tier`
/// bytes of the store's address space live in
/// linear memory — allocated a 1 MiB chunk at a time as they are written,
/// under the module's `maxPages` — and only what lands past them reaches
/// the host blob — **sealed** on its way there under the instance's
/// policy (sealed by default; the tier is plaintext, the file is not —
/// unless [`pnpw_scratch_sealing`] made it plain). The blob is
/// truncated, as [`pnpw_store_open`] truncates it. Returns the store
/// handle; [`pnpw_store_stats`] reports the split.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_store_open_tiered(blob_id: u32, ram_tier: f64) -> i32 {
    if !(ram_tier.is_finite() && ram_tier >= 0.0) {
        return fail(err::BAD_JSON, "pnp-wasm: bad RAM tier");
    }
    open_store(blob_id, ram_tier, &scratch_sealing())
}

/// Which of the numerator's window loops prime the OS read-ahead of the
/// files they read (`pnp_prover::window::set_prime_mask`): bit `2c` the
/// scratch's in class `c` (mod 4), bit `2c + 1` the key index's; 0 none.
/// A prime is one host read of the [`PRIME_BYTES`] before a
/// read that does not continue the file's previous one, thrown away: the
/// proof's bytes do not change, its host's count of reads and bytes does.
/// `0x100` is the switch's third state, "auto", and the module's default
/// (`pnp_prover::window::set_prime_auto`): each proof tries priming in its
/// first window loop and keeps what pays; `pnpw_gpu_stats`' `prime` says
/// what it tried and chose. A stand's A/B, for every proof from here on.
/// Returns 0, or -1 for anything else past eight bits (and so does a module
/// from before "auto"). Additive, no import.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_window_prime(mask: u32) -> i32 {
    match mask {
        0..=0xFF => pnp_prover::window::set_prime_mask(mask),
        0x100 => pnp_prover::window::set_prime_auto(),
        _ => return -1,
    }
    0
}

// ---------------------------------------------------------------------------
// The key file and the index header
// ---------------------------------------------------------------------------

/// Bytes at the start of a key index blob reserved for the header; the
/// store's bytes start here. One column alignment, so the store's own
/// offsets stay aligned on the file.
pub const KEY_INDEX_HEADER_BYTES: u64 = pnp_store::COLUMN_ALIGN;
/// The header's magic and format (`pnp_keygen::index::KEY_INDEX_MAGIC`): a
/// header of another format — one written before an index could leave a
/// Lagrange column out, or after this module — reads as no header, and the
/// host's next move is [`pnpw_key_install`], over the same blob.
#[cfg(feature = "stand")]
const HEADER_MAGIC: &[u8; 8] = pnp_keygen::index::KEY_INDEX_MAGIC;
/// The framing `real_key` and [`pnpw_golden_key_write`] put before the SRS.
#[cfg(feature = "stand")]
const KEY_FILE_HEADER: u64 = 12;

/// What a key file's first twelve bytes say, and where its parts are.
#[cfg(feature = "stand")]
struct KeyFile {
    bytes: usize,
    k: u32,
    pk_off: u64,
}

#[cfg(feature = "stand")]
fn parse_key_file(blob: &dyn Blob) -> io::Result<KeyFile> {
    let mut hdr = [0u8; 12];
    blob.read_at(0, &mut hdr)?;
    let bytes = u64::from_le_bytes(hdr[..8].try_into().unwrap()) as usize;
    let k = u32::from_le_bytes(hdr[8..].try_into().unwrap());
    if !(2..=32).contains(&k) || bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pnp-wasm: not a key file (bad witness length or k)",
        ));
    }
    let srs_bytes = pnp_admit::srs_bytes(k);
    let pk_off = KEY_FILE_HEADER + srs_bytes;
    if blob.len() <= pk_off {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pnp-wasm: key file shorter than its SRS",
        ));
    }
    Ok(KeyFile { bytes, k, pk_off })
}

/// The persisted part of an index: what [`pnpw_key_open`] needs beside the
/// key's own first kilobytes.
#[cfg(feature = "stand")]
struct IndexHeader {
    digest: [u8; 32],
    bytes: u64,
    k: u32,
    kind: u32,
    layout: Vec<(u32, u64, u64, u64)>,
    /// The head's four id vectors, raw; a fixed column's Lagrange id is
    /// `pnp_keygen::index::ABSENT` where the index holds none.
    ids: [Vec<u32>; 4],
    /// The class forms' ids (`Forms::WithClasses`): the fixed columns'
    /// `c` vectors, then the permutation columns' `c`; empty otherwise. An
    /// older header has none and decodes as before.
    class_ids: Vec<Vec<u32>>,
}

#[cfg(feature = "stand")]
impl IndexHeader {
    fn encode(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(
            64 + self.layout.len() * 28 + self.ids.iter().map(|v| 4 + v.len() * 4).sum::<usize>(),
        );
        p.extend_from_slice(&self.digest);
        p.extend_from_slice(&self.bytes.to_le_bytes());
        p.extend_from_slice(&self.k.to_le_bytes());
        p.extend_from_slice(&self.kind.to_le_bytes());
        p.extend_from_slice(&(self.layout.len() as u32).to_le_bytes());
        for (id, off, len, extent) in &self.layout {
            p.extend_from_slice(&id.to_le_bytes());
            p.extend_from_slice(&off.to_le_bytes());
            p.extend_from_slice(&len.to_le_bytes());
            p.extend_from_slice(&extent.to_le_bytes());
        }
        for v in &self.ids {
            p.extend_from_slice(&(v.len() as u32).to_le_bytes());
            for id in v {
                p.extend_from_slice(&id.to_le_bytes());
            }
        }
        if !self.class_ids.is_empty() {
            p.extend_from_slice(&(self.class_ids.len() as u32).to_le_bytes());
            for v in &self.class_ids {
                p.extend_from_slice(&(v.len() as u32).to_le_bytes());
                for id in v {
                    p.extend_from_slice(&id.to_le_bytes());
                }
            }
        }
        let mut out = Vec::with_capacity(16 + p.len() + 32);
        out.extend_from_slice(HEADER_MAGIC);
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(&p);
        out.extend_from_slice(&sha256(&p));
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 12 || &raw[..8] != HEADER_MAGIC {
            return None;
        }
        let plen = u32::from_le_bytes(raw[8..12].try_into().ok()?) as usize;
        let p = raw.get(12..12 + plen)?;
        let sum = raw.get(12 + plen..12 + plen + 32)?;
        if sum != sha256(p) {
            return None;
        }
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = p.get(at..at + n)?;
            at += n;
            Some(s)
        };
        let mut digest = [0u8; 32];
        digest.copy_from_slice(take(32)?);
        let bytes = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let k = u32::from_le_bytes(take(4)?.try_into().ok()?);
        let kind = u32::from_le_bytes(take(4)?.try_into().ok()?);
        let n = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut layout = Vec::with_capacity(n);
        for _ in 0..n {
            let id = u32::from_le_bytes(take(4)?.try_into().ok()?);
            let off = u64::from_le_bytes(take(8)?.try_into().ok()?);
            let len = u64::from_le_bytes(take(8)?.try_into().ok()?);
            let extent = u64::from_le_bytes(take(8)?.try_into().ok()?);
            layout.push((id, off, len, extent));
        }
        let mut ids: [Vec<u32>; 4] = Default::default();
        for v in ids.iter_mut() {
            let c = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            v.reserve(c);
            for _ in 0..c {
                v.push(u32::from_le_bytes(take(4)?.try_into().ok()?));
            }
        }
        let mut class_ids: Vec<Vec<u32>> = Vec::new();
        // Older headers end here; a count follows only when there are class ids.
        if let Some(mb) = take(4) {
            let m = u32::from_le_bytes(mb.try_into().ok()?) as usize;
            if m > 64 {
                return None;
            }
            for _ in 0..m {
                let c = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
                let mut v = Vec::with_capacity(c);
                for _ in 0..c {
                    v.push(u32::from_le_bytes(take(4)?.try_into().ok()?));
                }
                class_ids.push(v);
            }
        }
        Some(IndexHeader {
            digest,
            bytes,
            k,
            kind,
            layout,
            ids,
            class_ids,
        })
    }
}

#[cfg(feature = "stand")]
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

#[cfg(feature = "stand")]
fn write_header(blob: &dyn Blob, h: &IndexHeader) -> io::Result<()> {
    let enc = h.encode();
    if enc.len() as u64 > KEY_INDEX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("pnp-wasm: index header of {} bytes exceeds the {KEY_INDEX_HEADER_BYTES}-byte region", enc.len()),
        ));
    }
    // The bytes first, the magic last: a header cut mid-write has no magic
    // and reads as "not installed".
    blob.write_at(8, &enc[8..])?;
    blob.flush()?;
    blob.write_at(0, &enc[..8])?;
    blob.flush()
}

#[cfg(feature = "stand")]
fn read_header(blob: &dyn Blob) -> Option<IndexHeader> {
    let have = blob.len().min(KEY_INDEX_HEADER_BYTES) as usize;
    if have < 12 {
        return None;
    }
    let mut raw = vec![0u8; have];
    blob.read_at(0, &mut raw).ok()?;
    IndexHeader::decode(&raw)
}

#[cfg(feature = "stand")]
fn ids_raw(ids: &[ColId]) -> Vec<u32> {
    ids.iter().map(|c| c.raw()).collect()
}

#[cfg(feature = "stand")]
fn digest_of(blob: &dyn Blob) -> io::Result<[u8; 32]> {
    index_digest(&mut io::BufReader::with_capacity(
        1 << 20,
        BlobReader::new(blob, 0),
    ))
}

#[cfg(feature = "stand")]
type Circuit<'a> = MidnightCircuit<'a, ShaPreImageDyn>;

#[cfg(feature = "stand")]
fn register_key(entry: KeyEntry) -> i32 {
    lock(&KEYS).insert(Arc::new(entry))
}

#[cfg(feature = "stand")]
pub(crate) fn key_of(handle: i32) -> Option<Arc<KeyEntry>> {
    lock(&KEYS).get(handle).cloned()
}

/// Install the key in host blob `src_blob_id` into an index over host blob
/// `index_blob_id`, `block` rows at a time, and keep its head. Returns the
/// key handle.
///
/// The key file is `[u64 witness bytes][u32 k][SRS RawBytes][pk RawBytes]`
/// — what `pnp-workload`'s `real_key` writes and [`pnpw_golden_key_write`]
/// writes — for the production-shaped circuit. Both forms of every column go
/// into the index (`Forms::Both`); the header that lets [`pnpw_key_open`]
/// skip this next time is written last, after the store is flushed.
///
/// **A deployed `.prover`** (the network's own framing,
/// `midnight:prover-key…`, gzip, `ProverKey<IrSource>`) is accepted too
/// when its location was attached with `pnpw_tx_attach` (the `.bzkir`
/// comes from there): the index is `pnp_tx::install_index`'s — the same
/// bytes `pnp_artefacts::index::install` writes natively — behind a
/// header holding the native head, in the slot the transaction's
/// contexts reopen (`tx::install_deployed`); `block` 0 is the install
/// budget's rule. Its handle is at or above `tx::DEPLOYED_HANDLE_BASE`
/// and answers `pnpw_key_info` / `pnpw_key_release`, not the proving
/// exports (a deployed key proves through `pnpw_prove_tx`).
///
/// The index blob is truncated first: a stale header over freshly written
/// bytes would be a valid-looking index of the wrong key.
///
/// Returns [`codes::STORE`] with the reason in [`pnpw_paged_error`] (a
/// deployed key: the transaction codes, the reason in `pnpw_tx_error`).
/// The forms `pnpw_key_install` and the transaction host's installs write
/// from now on — the browser's `PNP_KEY_INDEX_FORMS`: 0 auto (the default:
/// `Forms::default_for(k)` — the class forms up to k=15, both above), 1
/// Lagrange only (half the index), 2 both plus the class forms of every key
/// column (`Forms::WithClasses`: `c` more columns per key column on disk,
/// written once; the paged numerator then transforms only the witness's
/// bands), 3 both. An index reopened by `pnpw_key_open` keeps the forms it
/// was installed with, and `pnpw_key_info` names them. Returns 0, or -1 for
/// an unknown mode.
#[no_mangle]
pub extern "C" fn pnpw_key_index_forms(mode: u32) -> i32 {
    if mode > 3 {
        return -1;
    }
    KEY_INDEX_FORMS.store(mode as u8, std::sync::atomic::Ordering::Relaxed);
    0
}

/// What `pnpw_key_index_forms` set: auto unless told otherwise.
static KEY_INDEX_FORMS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The host's choice, or `None` for `Forms::default_for(k)`.
pub(crate) fn key_index_forms() -> Option<Forms> {
    match KEY_INDEX_FORMS.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(Forms::LagrangeOnly),
        2 => Some(Forms::WithClasses),
        3 => Some(Forms::Both),
        _ => None,
    }
}

#[no_mangle]
pub extern "C" fn pnpw_key_install(src_blob_id: u32, index_blob_id: u32, block: u32) -> i32 {
    if let Ok(src) = host_store_blob(src_blob_id) {
        if crate::tx::is_deployed_framing(&*src) {
            return crate::tx::install_deployed(src_blob_id, index_blob_id, block as usize);
        }
    }
    #[cfg(feature = "stand")]
    {
        match install(src_blob_id, index_blob_id, block as usize) {
            Ok(entry) => register_key(entry),
            Err(e) => fail(codes::STORE, e),
        }
    }
    #[cfg(not(feature = "stand"))]
    {
        fail(codes::STORE, NOT_A_DEPLOYED_KEY)
    }
}

/// What a module without the `stand` feature says of a key file that is not
/// a deployed `.prover`: the key-file layout `[u64 witness bytes][u32
/// k][SRS][pk]` belongs to the conformance circuit, which only a stand
/// module carries.
#[cfg(not(feature = "stand"))]
const NOT_A_DEPLOYED_KEY: &str = "pnp-wasm: this blob is not a deployed .prover, and this module carries no conformance circuit (that is the stand build's)";

#[cfg(feature = "stand")]
fn install(src_blob_id: u32, index_blob_id: u32, block: usize) -> io::Result<KeyEntry> {
    let src = host_store_blob(src_blob_id)?;
    let file = parse_key_file(&*src)?;
    let digest = digest_of(&*src)?;
    let index = host_store_blob(index_blob_id)?;
    index.set_len(0)?;
    let store = Arc::new(Store::<F>::new(Box::new(OffsetBlob::new(
        index.clone(),
        KEY_INDEX_HEADER_BYTES,
    ))));
    let mut r = io::BufReader::with_capacity(1 << 20, BlobReader::new(&*src, file.pk_off));
    let head = install_pk_with::<_, Circuit<'static>>(
        &mut r,
        SerdeFormat::RawBytes,
        params(file.bytes, file.k),
        &store,
        block,
        |k| key_index_forms().unwrap_or_else(|| Forms::default_for(k)),
    )
    .map_err(|e| io::Error::other(format!("install_pk: {e}")))?;
    if r.bytes().next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pnp-wasm: bytes after the last key column",
        ));
    }
    let header = IndexHeader {
        digest,
        bytes: file.bytes as u64,
        k: file.k,
        kind: 0,
        layout: store
            .layout()
            .iter()
            .map(|l| (l.id.raw(), l.off, l.len as u64, l.extent as u64))
            .collect(),
        ids: [
            pnp_keygen::index::raw_lagrange_ids(&head.fixed_lagrange),
            ids_raw(&head.fixed_coeff),
            ids_raw(&head.perm_lagrange),
            ids_raw(&head.perm_coeff),
        ],
        class_ids: head
            .fixed_class
            .iter()
            .chain(head.perm_class.iter())
            .map(|v| ids_raw(v))
            .collect(),
    };
    write_header(&*index, &header)?;
    let store_handle = register_store(store.clone());
    Ok(KeyEntry {
        head,
        store,
        store_handle,
        kind: Kind::ShaDyn,
        bytes: file.bytes,
        k: file.k,
        digest,
        installed: true,
        in_ram: false,
    })
}

/// Reopen the index in host blob `index_blob_id` for the key in
/// `src_blob_id` without installing: the header's digest must equal the key
/// bytes' digest, the head is rebuilt from the key's first kilobytes, the
/// store from the header's layout, and the head is checked against it.
/// Returns the key handle, or [`codes::NOT_INSTALLED`] when any of that
/// fails — the caller's move is [`pnpw_key_install`].
#[no_mangle]
pub extern "C" fn pnpw_key_open(src_blob_id: u32, index_blob_id: u32) -> i32 {
    key_open_with(src_blob_id, index_blob_id, None)
}

/// [`pnpw_key_open`] with the key's `index_digest` as the host remembers
/// it: `hint_len` 32 and the 32 bytes at `hint_ptr` in this module's
/// linear memory (`pnpw_input_ptr(32)` serves), or `hint_len` 0 for none
/// (then exactly `pnpw_key_open`); another length is [`err::BAD_JSON`].
///
/// When the index's header names the hinted digest, the key bytes are not
/// streamed to recompute what the header states — the whole cost of a
/// reopen at k ≥ 18 (1.4 s at k=20 in the browser). When it
/// names another, or there is no header, the bytes are streamed exactly
/// as `pnpw_key_open` streams them, so a wrong hint can only cost the
/// hash it meant to save, never open the wrong index. The digest actually
/// used is [`pnpw_index_digest`]'s, for the host to remember.
#[no_mangle]
pub extern "C" fn pnpw_key_open_hinted(
    src_blob_id: u32,
    index_blob_id: u32,
    hint_ptr: *const u8,
    hint_len: u32,
) -> i32 {
    match read_hint(hint_ptr, hint_len) {
        Ok(hint) => key_open_with(src_blob_id, index_blob_id, hint),
        Err(code) => code,
    }
}

fn key_open_with(src_blob_id: u32, index_blob_id: u32, hint: Option<[u8; 32]>) -> i32 {
    crate::tx::begin_call();
    if let Ok(src) = host_store_blob(src_blob_id) {
        if crate::tx::is_deployed_framing(&*src) {
            // A refusal is the transaction's, with its reason where the
            // loader reads it (`pnpw_tx_error`): a location that is not
            // attached, an IR that does not decode.
            return match crate::tx::reopen_deployed(src_blob_id, index_blob_id, hint) {
                Ok(Some(h)) => h,
                Ok(None) => codes::NOT_INSTALLED,
                Err(e) => crate::tx::fail(e),
            };
        }
    }
    #[cfg(feature = "stand")]
    {
        match reopen(src_blob_id, index_blob_id, hint) {
            Ok(Some(entry)) => register_key(entry),
            Ok(None) => codes::NOT_INSTALLED,
            Err(e) => fail(codes::STORE, e),
        }
    }
    #[cfg(not(feature = "stand"))]
    {
        // Nothing but a deployed key reopens here; the caller's move is
        // `pnpw_key_install`, which names the reason.
        let _ = (index_blob_id, hint);
        codes::NOT_INSTALLED
    }
}

/// A 32-byte digest hint at `ptr` (`len` 32), or none (`len` 0); another
/// length is [`err::BAD_JSON`].
pub(crate) fn read_hint(ptr: *const u8, len: u32) -> Result<Option<[u8; 32]>, i32> {
    match len {
        0 => Ok(None),
        32 if !ptr.is_null() => {
            let mut d = [0u8; 32];
            // SAFETY: the host wrote 32 bytes at `ptr` in this module's
            // linear memory (`pnpw_input_ptr`), as it writes every input;
            // the length was checked above.
            d.copy_from_slice(unsafe { std::slice::from_raw_parts(ptr, 32) });
            Ok(Some(d))
        }
        _ => Err(err::BAD_JSON),
    }
}

/// Write `digest` at `out`, 32 bytes in this module's linear memory
/// (`pnpw_input_ptr(32)` serves). A null `out` writes nothing.
pub(crate) fn write_digest(out: *mut u8, digest: &[u8; 32]) {
    if out.is_null() {
        return;
    }
    // SAFETY: the host reserved 32 bytes at `out` in this module's linear
    // memory for the answer.
    unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32) };
}

/// The `index_digest` a key handle's index is keyed by — what
/// [`pnpw_key_install`] computed or [`pnpw_key_open`] /
/// [`pnpw_key_open_hinted`] found — written as 32 bytes at `out_ptr`
/// (`pnpw_input_ptr(32)` serves). A deployed key's handle
/// answers too. Returns 0, or [`err::BAD_HANDLE`]. The host keeps it
/// against the key bytes' own identity (the artefact's verified SHA-256)
/// and hands it back as the hint next load.
#[no_mangle]
pub extern "C" fn pnpw_index_digest(handle: i32, out_ptr: *mut u8) -> i32 {
    let digest = if handle >= crate::tx::DEPLOYED_HANDLE_BASE {
        match crate::tx::deployed_of(handle) {
            Some(d) => d.digest,
            None => return err::BAD_HANDLE,
        }
    } else {
        #[cfg(feature = "stand")]
        {
            match key_of(handle) {
                Some(e) => e.digest,
                None => return err::BAD_HANDLE,
            }
        }
        #[cfg(not(feature = "stand"))]
        {
            return err::BAD_HANDLE;
        }
    };
    write_digest(out_ptr, &digest);
    0
}

#[cfg(feature = "stand")]
fn reopen(
    src_blob_id: u32,
    index_blob_id: u32,
    hint: Option<[u8; 32]>,
) -> io::Result<Option<KeyEntry>> {
    let src = host_store_blob(src_blob_id)?;
    let file = parse_key_file(&*src)?;
    let index = host_store_blob(index_blob_id)?;
    let Some(header) = read_header(&*index) else {
        return Ok(None);
    };
    if header.kind != 0 || header.bytes != file.bytes as u64 || header.k != file.k {
        return Ok(None);
    }
    // The header's digest is what the key bytes must hash to. A hint that
    // is the header's spares the hash; any other hint is just streamed
    // past, as no hint is.
    let digest = match hint {
        Some(h) if h == header.digest => h,
        _ => digest_of(&*src)?,
    };
    if digest != header.digest {
        return Ok(None);
    }
    let mut r = io::BufReader::with_capacity(1 << 16, BlobReader::new(&*src, file.pk_off));
    let mut head =
        read_head::<_, Circuit<'static>>(&mut r, SerdeFormat::RawBytes, params(file.bytes, file.k))
            .map_err(|e| io::Error::other(format!("read_head: {e}")))?;
    // The header's numbers are the store's ids (`raw()` at install time);
    // `ColId::from_raw` gives them back, and `KeyHead::check` below is what
    // says whether each still names a live column of the right length.
    let pick = |raw: &[u32]| -> Vec<ColId> { raw.iter().map(|&i| ColId::from_raw(i)).collect() };
    head.fixed_lagrange = pnp_keygen::index::lagrange_ids_from_raw(&header.ids[0]);
    head.fixed_coeff = pick(&header.ids[1]);
    head.perm_lagrange = pick(&header.ids[2]);
    head.perm_coeff = pick(&header.ids[3]);
    // The class forms, when the index was installed with them: the fixed
    // columns' `c` vectors, then the permutation columns'.
    let classes = head.domain.extended_classes();
    if header.class_ids.len() == 2 * classes {
        head.fixed_class = header.class_ids[..classes]
            .iter()
            .map(|v| pick(v))
            .collect();
        head.perm_class = header.class_ids[classes..]
            .iter()
            .map(|v| pick(v))
            .collect();
    } else if !header.class_ids.is_empty() {
        return Ok(None);
    }
    let layout: Vec<ColumnLayout> = header
        .layout
        .iter()
        .map(|&(id, off, len, extent)| {
            ColumnLayout::from_raw(id, off, len as usize, extent as usize)
        })
        .collect();
    let store = match Store::<F>::open(
        Box::new(OffsetBlob::new(index, KEY_INDEX_HEADER_BYTES)),
        &layout,
    ) {
        Ok(s) => Arc::new(s),
        Err(_) => return Ok(None),
    };
    if head.check(&store).is_err() {
        return Ok(None);
    }
    let store_handle = register_store(store.clone());
    Ok(Some(KeyEntry {
        head,
        store,
        store_handle,
        kind: Kind::ShaDyn,
        bytes: file.bytes,
        k: file.k,
        digest,
        installed: false,
        in_ram: false,
    }))
}

/// Drop a key and its index store handle. The index blob keeps its bytes:
/// [`pnpw_key_open`] finds them again.
#[no_mangle]
pub extern "C" fn pnpw_key_release(handle: i32) -> i32 {
    if handle >= crate::tx::DEPLOYED_HANDLE_BASE {
        return if crate::tx::deployed_release(handle) {
            0
        } else {
            err::BAD_HANDLE
        };
    }
    #[cfg(feature = "stand")]
    {
        let Some(entry) = lock(&KEYS).remove(handle) else {
            return err::BAD_HANDLE;
        };
        lock(&STORES).remove(entry.store_handle);
        0
    }
    #[cfg(not(feature = "stand"))]
    {
        err::BAD_HANDLE
    }
}

/// The store handle of a key's index, for [`pnpw_store_stats`]. A deployed
/// key's index store is the transaction context's, not a store handle:
/// [`err::BAD_HANDLE`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_key_store(handle: i32) -> i32 {
    match key_of(handle) {
        Some(e) => e.store_handle,
        None => err::BAD_HANDLE,
    }
}

/// `{"k","bytes","columns","forms","store","digest","installed"}` for a key,
/// as JSON in the result buffer. Returns its length. A deployed key
/// answers `{"k","bytes":0,"columns","forms":"both","store":-9,
/// "digest","installed","in_ram","index_bytes","deployed":true,"location",
/// "slot"}`.
#[no_mangle]
pub extern "C" fn pnpw_key_info(handle: i32) -> i32 {
    if handle >= crate::tx::DEPLOYED_HANDLE_BASE {
        let Some(d) = crate::tx::deployed_of(handle) else {
            return err::BAD_HANDLE;
        };
        publish(format!(
            "{{\"k\":{},\"bytes\":0,\"columns\":{},\"forms\":\"both\",\"store\":{},\"digest\":\"{}\",\"installed\":{},\"in_ram\":{},\"index_bytes\":{},\"deployed\":true,\"location\":\"{}\",\"slot\":{}}}",
            d.k,
            d.columns,
            err::BAD_HANDLE,
            crate::hex(&d.digest),
            d.installed,
            d.slot.is_none(),
            d.index_bytes,
            d.location,
            d.slot.map_or("null".to_string(), |s| s.to_string())
        ));
        return lock(&crate::RESULT).len() as i32;
    }
    #[cfg(feature = "stand")]
    {
        let Some(e) = key_of(handle) else {
            return err::BAD_HANDLE;
        };
        let forms = match e.head.forms() {
            pnp_keygen::v2::Forms::Both => "both",
            pnp_keygen::v2::Forms::LagrangeOnly => "lagrange",
            pnp_keygen::v2::Forms::WithClasses => "classes",
        };
        publish(format!(
            "{{\"k\":{},\"bytes\":{},\"columns\":{},\"forms\":\"{forms}\",\"store\":{},\"digest\":\"{}\",\"installed\":{},\"in_ram\":{},\"index_bytes\":{}}}",
            e.k,
            e.bytes,
            e.head.columns().len(),
            e.store_handle,
            crate::hex(&e.digest),
            e.installed,
            e.in_ram,
            e.store.reserved()
        ));
        lock(&crate::RESULT).len() as i32
    }
    #[cfg(not(feature = "stand"))]
    {
        err::BAD_HANDLE
    }
}

// ---------------------------------------------------------------------------
// The SRS
// ---------------------------------------------------------------------------

/// Open the published SRS at byte `offset` of host blob `blob_id` as a paged
/// source: read where it lies, decoded a block at a time, never resident.
/// `offset` is 0 for a `bls_midnight_2p<k>` file and 12 for the SRS inside a
/// key file. Returns the SRS handle, or [`codes::STORE`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_srs_open(blob_id: u32, offset: f64) -> i32 {
    if !(offset.is_finite() && (0.0..=9_007_199_254_740_992.0).contains(&offset)) {
        return fail(codes::STORE, "pnp-wasm: bad SRS offset");
    }
    let blob = match host_store_blob(blob_id) {
        Ok(b) => b,
        Err(e) => return fail(codes::STORE, e),
    };
    match PagedSrs::open(Box::new(OffsetBlob::new(blob, offset as u64))) {
        Ok(p) => lock(&SRSS).insert(Arc::new(SrsSource::Paged(p))),
        Err(e) => fail(codes::STORE, e),
    }
}

/// Drop an SRS handle.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_srs_release(handle: i32) -> i32 {
    match lock(&SRSS).remove(handle) {
        Some(_) => 0,
        None => err::BAD_HANDLE,
    }
}

/// `{"k","paged","bytes_read"}` for an SRS handle, as JSON in the result
/// buffer. Returns its length.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_srs_info(handle: i32) -> i32 {
    let Some(s) = lock(&SRSS).get(handle).cloned() else {
        return err::BAD_HANDLE;
    };
    let (paged, read) = match &*s {
        SrsSource::Paged(p) => (true, p.bytes_read()),
        _ => (false, 0),
    };
    publish(format!(
        "{{\"k\":{},\"paged\":{paged},\"bytes_read\":{read}}}",
        s.k()
    ));
    lock(&crate::RESULT).len() as i32
}

// ---------------------------------------------------------------------------
// The golden key, as a file
// ---------------------------------------------------------------------------

/// Build the conformance key for `witness_bytes` at `seed` — the same
/// `Prepared::seeded` the committed goldens were recorded through — and
/// write it to host blob `blob_id` in the key-file layout, keeping only the
/// seeded witness. Returns `k`, or [`err::BAD_WITNESS`] / [`codes::STORE`].
///
/// This is what makes `e2e/node/gate.mjs --paged` a byte gate: the key that
/// is installed, paged and proved is the goldens' key, and the witness is
/// the goldens' witness. The relation it is installed as is
/// `ShaPreImageDyn { bytes }`, which lays out the same gates as
/// `ShaPreImage<N>` — the gate is what says so.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_golden_key_write(witness_bytes: u32, seed: f64, blob_id: u32) -> i32 {
    let seed = seed as u64;
    let r = match witness_bytes {
        24 => golden_write::<24>(seed, blob_id),
        128 => golden_write::<128>(seed, blob_id),
        512 => golden_write::<512>(seed, blob_id),
        _ => return err::BAD_WITNESS,
    };
    match r {
        Ok(k) => k as i32,
        Err(e) => fail(codes::STORE, e),
    }
}

#[cfg(feature = "stand")]
fn golden_write<const N: usize>(seed: u64, blob_id: u32) -> io::Result<u32> {
    let prepared = pnp_workload::Prepared::<N>::seeded(seed);
    let k = prepared.k;
    let blob = host_store_blob(blob_id)?;
    blob.set_len(0)?;
    {
        let mut w = io::BufWriter::with_capacity(
            1 << 20,
            BlobWriter {
                blob: &*blob,
                at: 0,
            },
        );
        w.write_all(&(N as u64).to_le_bytes())?;
        w.write_all(&k.to_le_bytes())?;
        prepared.srs().write(&mut w, SerdeFormat::RawBytes)?;
        pnp_keygen::v2::write_pk(prepared.pk(), &mut w, SerdeFormat::RawBytes)?;
        w.flush()?;
    }
    let mut g = lock(&GOLDEN);
    g.retain(|(key, _)| *key != (N as u32, seed));
    g.push(((N as u32, seed), prepared.witness().to_vec()));
    Ok(k)
}

// ---------------------------------------------------------------------------
// The proof
// ---------------------------------------------------------------------------

/// How [`pnpw_prove_paged`] gets its witness.
#[cfg(feature = "stand")]
pub mod witness {
    /// `pnp_workload::dynamic::prove`'s: `ChaCha8Rng(seed)` draws the bytes,
    /// the proof RNG is seeded `seed ^ 0x5_DEEC_E66D` — what
    /// `pnpw_real_prove_prepared` does, so the digests compare.
    pub const REAL: u32 = 0;
    /// The golden's: the witness `pnpw_golden_key_write` kept for
    /// `(bytes, seed)`, the proof RNG seeded `seed ^ 0x9E37_79B9_7F4A_7C15`
    /// — what `pnpw_prove` does, so the digest compares to `proofs.txt`.
    pub const GOLDEN: u32 = 1;
}

/// Prove the production-shaped circuit through the paged prover.
///
/// `key` from [`pnpw_key_install`] / [`pnpw_key_open`], `srs` from
/// [`pnpw_srs_open`], `scratch` from [`pnpw_store_open`]; `budget_bytes` is
/// what the prover may hold resident, `threads` the pool it may use inside a
/// block (0: the pool [`crate::threads::pnpw_threads`] reports); `seed` and `mode`
/// (see [`witness`]) decide the witness and the proof RNG; `t_ms` is the
/// host's clock for the journal, as [`crate::pnpw_prove`] takes it.
///
/// Journalled like every other proof here — the intent flushed before the
/// attempt. Returns the proof length (bytes at `pnpw_proof_ptr`, digest at
/// `pnpw_digest_hex_ptr`), or a negative code with the reason in
/// [`pnpw_paged_error`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_prove_paged(
    key: i32,
    srs: i32,
    scratch: i32,
    budget_bytes: f64,
    threads: u32,
    seed: f64,
    mode: u32,
    t_ms: f64,
) -> i32 {
    let seed = seed as u64;
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    let (witness, rng) = match mode {
        witness::REAL => {
            let mut wr = ChaCha8Rng::seed_from_u64(seed);
            let w: Vec<u8> = (0..entry.bytes).map(|_| wr.gen()).collect();
            #[allow(clippy::unusual_byte_groupings)]
            let rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5_DEEC_E66D);
            (w, rng)
        }
        witness::GOLDEN => {
            let Some(w) = lock(&GOLDEN)
                .iter()
                .find(|(k, _)| *k == (entry.bytes as u32, seed))
                .map(|(_, w)| w.clone())
            else {
                return fail(err::BAD_WITNESS, "pnp-wasm: no golden witness kept for these bytes and seed; call pnpw_golden_key_write first");
            };
            (w, ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15))
        }
        _ => return fail(err::BAD_WITNESS, "pnp-wasm: unknown witness mode"),
    };
    prove_entry(
        entry,
        srs,
        scratch,
        budget_bytes,
        threads,
        seed,
        witness,
        rng,
        t_ms,
    )
}

/// [`pnpw_prove_paged`] with the witness and 32 bytes of proof randomness
/// from the input buffer: `[32 randomness][witness]`, `input_len` bytes, as
/// `pnpw_prove_prepared` takes them. The caller supplies fresh
/// cryptographic randomness for every non-test proof. The production RNG is
/// a `ChaCha20Rng` seeded once from those 32 bytes (the
/// seed is what a resumable session persists) — the seeded golden paths
/// above keep their `ChaCha8Rng`, so the goldens do not move.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_prove_paged_input(
    key: i32,
    srs: i32,
    scratch: i32,
    budget_bytes: f64,
    threads: u32,
    input_len: u32,
    t_ms: f64,
) -> i32 {
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    let (witness, randomness) = {
        let input = lock(&INPUT);
        if input_len as usize != 32 + entry.bytes || input.len() < input_len as usize {
            return fail(
                err::BAD_WITNESS,
                format!("pnp-wasm: expected 32 + {} input bytes", entry.bytes),
            );
        }
        let randomness: [u8; 32] = input[..32].try_into().unwrap();
        (input[32..input_len as usize].to_vec(), randomness)
    };
    prove_entry(
        entry,
        srs,
        scratch,
        budget_bytes,
        threads,
        0,
        witness,
        ChaCha20Rng::from_seed(randomness),
        t_ms,
    )
}

#[cfg(feature = "stand")]
#[allow(clippy::too_many_arguments)]
fn prove_entry(
    entry: Arc<KeyEntry>,
    srs: i32,
    scratch: i32,
    budget_bytes: f64,
    threads: u32,
    seed: u64,
    witness: Vec<u8>,
    mut rng: impl rand::RngCore + rand::CryptoRng,
    t_ms: f64,
) -> i32 {
    // The cancel cell is read from the first block on (ABI 6).
    crate::cancel::arm();
    // The two progress imports are called from the first block on.
    crate::progress::arm();
    let scratch_handle = scratch;
    let Some(srs) = lock(&SRSS).get(srs).cloned() else {
        return err::BAD_HANDLE;
    };
    let Some(scratch) = store_of(scratch) else {
        return err::BAD_HANDLE;
    };
    if !(budget_bytes.is_finite() && budget_bytes >= 0.0) {
        return fail(err::BAD_JSON, "pnp-wasm: bad budget");
    }
    let budget = Budget {
        resident_bytes: if budget_bytes == 0.0 {
            u64::MAX
        } else {
            budget_bytes as u64
        },
        threads: if threads == 0 {
            crate::threads::pnpw_threads() as usize
        } else {
            threads as usize
        },
    };
    let bytes = entry.bytes;
    let k = entry.k;
    // The progress channel's plan and route: the model's bytes at
    // this budget's blocks, and whether the scratch's RAM tier covers the
    // model's scratch estimate.
    let ram_tier = lock(&TIERS)
        .iter()
        .find(|(h, _)| *h == scratch_handle)
        .map(|(_, t)| t.ram_cap())
        .unwrap_or(0);
    crate::progress::plan(&entry.head, &budget, ram_tier);
    // Journalled as every proof here is: intent first, flushed. The step and
    // transaction are the host's business; the paged path records the
    // witness length and the seed as `pnpw_prove` does.
    let rc = run_journalled(
        bytes as u32,
        seed,
        0,
        0,
        k as u16,
        t_ms,
        || match prove_paged_sha(&entry, &srs, &scratch, &budget, &witness, &mut rng) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                *lock(&LAST_ERROR) = e;
                None
            }
        },
    );
    crate::progress::finish();
    rc
}

/// The production-shaped proof over the store: what
/// `pnp_workload::dynamic::prove` does with the resident prover, done with the
/// paged one. Same relation, same instances, same transcript.
#[cfg(feature = "stand")]
fn prove_paged_sha(
    entry: &KeyEntry,
    srs: &SrsSource,
    scratch: &Store<F>,
    budget: &Budget,
    witness: &[u8],
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> Result<Vec<u8>, String> {
    debug_assert_eq!(entry.kind, Kind::ShaDyn);
    let relation = ShaPreImageDyn { bytes: entry.bytes };
    let instance: [u8; 32] = sha256(witness);
    let circuit = MidnightCircuit::new(
        &relation,
        Value::known(instance),
        Value::known(witness.to_vec()),
        Some(entry.k),
    );
    let com_inst = <ShaPreImageDyn as Relation>::format_committed_instances(&witness.to_vec());
    let pi = <ShaPreImageDyn as Relation>::format_instance(&instance)
        .map_err(|e| format!("instance: {e:?}"))?;
    let mut t = CircuitTranscript::<blake2b_simd::State>::init();
    pnp_prover::v2::prove_paged(
        srs,
        &entry.head,
        &entry.store,
        scratch,
        budget,
        &circuit,
        1,
        &[&com_inst[..], &pi[..]],
        &mut t,
        rng,
    )
    .map_err(|e| format!("prove_paged: {e}"))?;
    Ok(t.finalize())
}

/// The counts `pnp_store::Budget::split` reads, off a key's head — the
/// lowered circuit, kilobytes — as `pnp-ffi`'s `Shape::of_circuit` reads
/// them: bands = every classified column at once, reach = the largest
/// query rotation and never less than `bf + 1`, point sets = the distinct
/// rotations the multi-open groups by, the arguments' three included.
#[cfg(feature = "stand")]
fn phase_shape(head: &KeyHead) -> PhaseShape {
    let c = &head.circuit;
    let degree = c.degree.max(2);
    let chunk = (degree - 2).max(1);
    let rotations = c
        .advice_queries
        .iter()
        .chain(c.instance_queries.iter())
        .chain(c.fixed_queries.iter())
        .map(|(_, r)| r.0);
    let reach = rotations
        .clone()
        .map(|r| r.unsigned_abs() as usize)
        .max()
        .unwrap_or(0)
        .max(c.blinding_factors + 1);
    let mut rots: Vec<i32> = rotations.collect();
    rots.extend([0, 1, -1, -((c.blinding_factors as i32) + 1)]);
    rots.sort_unstable();
    rots.dedup();
    let perm_sets = c.permutation_columns.len().div_ceil(chunk);
    PhaseShape {
        bands: c.num_fixed
            + c.num_advice
            + c.num_instance
            + c.permutation_columns.len()
            + perm_sets
            + 3 * c.lookups.len()
            + c.trashcans.len(),
        reach,
        advice: c.num_advice,
        lookups: c.lookups.len(),
        degree,
        point_sets: rots.len(),
    }
}

/// The floor's overheads on this host: `pnp-admit`'s wasm calibration, so
/// the split and the loader's admission read the same constants — and the
/// tier slack of a wasm host (`pnp_store::TIER_SLACK_PERCENT_WASM`, 8 % of
/// the tier: dlmalloc's `linear − live` over the tier's chunks, measured),
/// which the split leaves beside the tier.
pub(crate) fn floor_overheads() -> FloorOverheads {
    let cal = pnp_admit::Calibration::wasm();
    FloorOverheads {
        msm_copy_bytes_per_row: cal.msm_copy_bytes_per_row.value.max(0.0) as u64,
        msm_tile_bucket_bytes: cal.msm_tile_bucket_bytes.value.max(0.0) as u64,
        fixed_bytes: cal.fixed_resident_bytes.value.max(0.0) as u64,
        bytes_per_extra_thread: cal.bytes_per_extra_thread.value.max(0.0) as u64,
        tier_slack_percent: pnp_store::TIER_SLACK_PERCENT_WASM,
    }
}

/// Divide `total_bytes` of linear memory between the paged prover's blocks
/// and the scratch's RAM tier for the key behind `key`
/// (`pnp_store::Budget::split_with` on this host's overheads), as
/// JSON in the result buffer:
/// `{"total","budget","floor","largest_phase","need","scratch_estimate",
/// "ram_tier","spare","index_bytes","index_in_ram","route","fits",
/// "block_rows","window_rows","msm_block_rows","sort_run_rows"}`.
/// `budget` is what to hand [`pnpw_prove_paged`], `ram_tier` what to open
/// the scratch with ([`pnpw_store_open_tiered`]); `index_in_ram` says the
/// spare holds the key index ([`pnpw_key_to_ram`]); `route` is
/// `"in-core (tiered)"` when the tier covers the scratch estimate, else
/// `"paged"`. `threads` 0 is the pool the module has. Returns the length.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_budget_split(key: i32, total_bytes: f64, threads: u32) -> i32 {
    pnpw_budget_split_reserving(key, total_bytes, 0.0, threads)
}

/// [`pnpw_budget_split`] with `gpu_reserved_bytes` — what an accelerator
/// holds beside the prover that the host has *not* already taken out of the
/// total — off the total before the split (`pnp_store::Budget::split_with_reserving`).
/// The browser's WebGPU ring and agent copy live outside linear
/// memory and are in the loader's `memoryBudget` already, so the loader
/// passes 0 unless a host says otherwise. The JSON gains
/// `"gpu_reserved"`, `"tier_slack"` (the allocator's slack left beside the
/// tier: 8 % of it on this host), `"blocks_per_column"`, `"transform_path"`
/// (`"InMemory"` at one block, `"FourStep"` from two blocks up at a block
/// of at least `√n`, `"Blocked"` below) and `"io_volumes"` (the modelled
/// transform I/O at the chosen block, in column volumes of `32·n` bytes);
/// `"total"` is the total as given, the reservation included, and
/// `fits`, `floor`, `ram_tier` and `spare` read against what it leaves.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_budget_split_reserving(
    key: i32,
    total_bytes: f64,
    gpu_reserved_bytes: f64,
    threads: u32,
) -> i32 {
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    if !(total_bytes.is_finite()
        && total_bytes >= 0.0
        && gpu_reserved_bytes.is_finite()
        && gpu_reserved_bytes >= 0.0)
    {
        return err::BAD_JSON;
    }
    let threads = if threads == 0 {
        crate::threads::pnpw_threads().max(1) as usize
    } else {
        threads as usize
    };
    let n = entry.head.n();
    let shape = phase_shape(&entry.head);
    let split = Budget::split_with_reserving(
        total_bytes as u64,
        gpu_reserved_bytes as u64,
        n,
        &shape,
        threads,
        &floor_overheads(),
    );
    let index_bytes = entry.store.reserved();
    let index_in_ram = index_bytes > 0 && split.spare >= index_bytes;
    let b = &split.budget;
    publish(format!(
        "{{\"total\":{},\"gpu_reserved\":{},\"budget\":{},\"floor\":{},\"largest_phase\":\"{}\",\"need\":{},\"scratch_estimate\":{},\"ram_tier\":{},\"tier_slack\":{},\"spare\":{},\"index_bytes\":{index_bytes},\"index_in_ram\":{index_in_ram},\"route\":\"{}\",\"fits\":{},\"block_rows\":{},\"blocks_per_column\":{},\"transform_path\":\"{:?}\",\"io_volumes\":{},\"window_rows\":{},\"msm_block_rows\":{},\"sort_run_rows\":{}}}",
        split.total_bytes,
        split.gpu_reserved_bytes,
        b.resident_bytes,
        split.floor,
        split.largest_phase,
        split.need,
        split.scratch_estimate,
        split.ram_tier,
        split.tier_slack,
        split.spare,
        if split.ram_tier >= split.scratch_estimate { "in-core (tiered)" } else { "paged" },
        split.fits(),
        split.block,
        split.blocks_per_column,
        split.transform_path,
        split.io_volumes,
        b.window_rows(shape.bands, shape.reach).min(n),
        b.msm_block_rows(n),
        b.sort_run_rows().min(n)
    ));
    lock(&crate::RESULT).len() as i32
}

/// Copy a key's index into linear memory: the same head over a store on a
/// `MemBlob` holding the index's bytes, under the same handle, so every
/// read of the key during a proof is answered from memory (the index
/// goes to RAM when the split's spare holds
/// it). The host blob keeps its bytes for the next open. Returns the bytes
/// copied, or [`codes::STORE`]; a key already in memory is a no-op.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_key_to_ram(key: i32) -> i32 {
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    if entry.in_ram {
        return 0;
    }
    match index_into_ram(&entry) {
        Ok(fresh) => {
            let bytes = fresh.store.reserved();
            let old_handle = entry.store_handle;
            lock(&KEYS).replace(key, Arc::new(fresh));
            lock(&STORES).remove(old_handle);
            bytes.min(i32::MAX as u64) as i32
        }
        Err(e) => fail(codes::STORE, e),
    }
}

#[cfg(feature = "stand")]
fn index_into_ram(entry: &KeyEntry) -> io::Result<KeyEntry> {
    let layout = entry.store.layout();
    let len = entry.store.reserved();
    let mem = MemBlob::new();
    // One allocation of exactly the index's size, up front: a blob grown
    // write by write would double its way there, and under `maxPages` a
    // transient twice the index is a trap.
    mem.set_len(len)?;
    // Column by column through the store — which answers a never-written
    // row as zero without touching the blob, and never reads past a
    // column's extent — re-encoded as the store lays rows out (32 bytes,
    // the curve's raw form), 32 K rows a stage.
    let mut rows_buf = vec![<F as pnp_store::Element>::zero(); 1 << 15];
    let mut bytes = vec![0u8; rows_buf.len() * 32];
    for l in &layout {
        let mut rows = 0usize;
        while rows < l.len {
            let take = rows_buf.len().min(l.len - rows);
            entry.store.read(l.id, rows, &mut rows_buf[..take])?;
            for (i, e) in rows_buf[..take].iter().enumerate() {
                pnp_store::Element::encode(e, &mut bytes[i * 32..i * 32 + 32]);
            }
            mem.write_at(l.off + rows as u64 * 32, &bytes[..take * 32])?;
            rows += take;
        }
    }
    let store = Arc::new(Store::<F>::open(Box::new(mem), &layout)?);
    entry
        .head
        .check(&store)
        .map_err(|e| io::Error::other(format!("check after copy: {e}")))?;
    let store_handle = register_store(store.clone());
    Ok(KeyEntry {
        head: entry.head.clone(),
        store,
        store_handle,
        kind: entry.kind,
        bytes: entry.bytes,
        k: entry.k,
        digest: entry.digest,
        installed: entry.installed,
        in_ram: true,
    })
}

/// What a budget buys at `k`, from `pnp_store::Budget`'s derivations — the
/// same functions the prover uses — as JSON in the result buffer:
/// `{"n","block_rows","sort_run_rows","msm_block_rows"}`. Returns its length.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_budget_plan(k: u32, budget_bytes: f64, threads: u32) -> i32 {
    if !(2..=32).contains(&k) || !(budget_bytes.is_finite() && budget_bytes >= 0.0) {
        return err::BAD_JSON;
    }
    let n = 1usize << k;
    let b = Budget {
        resident_bytes: if budget_bytes == 0.0 {
            u64::MAX
        } else {
            budget_bytes as u64
        },
        threads: threads.max(1) as usize,
    };
    // `msm_ring_rows` (additive): the largest MSM block any
    // commitment of this budget issues — `msm_block_rows_for(n, 1)`, a
    // single column's; K columns share one base block and get fewer rows —
    // which is what a GPU ring must hold whole for the bridge to answer a
    // streamed commitment (`packages/core/src/pnp-loader.mjs`, `executionProfile`
    // with `msmBlockRows`, and `pagedMsmBlockRows`, its JS twin, pinned to
    // this number by `e2e/node/tests/paged-ring.test.mjs`).
    publish(format!(
        "{{\"n\":{n},\"block_rows\":{},\"sort_run_rows\":{},\"msm_block_rows\":{},\"msm_ring_rows\":{}}}",
        b.block_rows(n),
        b.sort_run_rows(),
        b.msm_block_rows(n),
        b.msm_block_rows_for(n, 1)
    ));
    lock(&crate::RESULT).len() as i32
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "stand"))]
mod tests {
    use super::*;
    use pnp_web::host::Result as HostResult;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::test_lock::serial()
    }

    fn golden(prefix: &str) -> String {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test/pnp-conformance/goldens/proofs.txt"
        ))
        .expect("the goldens file");
        text.lines()
            .find(|l| l.starts_with(prefix))
            .expect("golden line")
            .rsplit(' ')
            .next()
            .unwrap()
            .to_string()
    }

    /// The store, over the host shim: rows round-trip, unwritten rows are
    /// zero, the length is tracked, a read past the end is `UnexpectedEof`.
    #[test]
    fn a_store_over_the_host_blob_round_trips_through_mem_and_file() {
        use ff::Field;
        let dir = std::env::temp_dir().join(format!("pnp-wasm-hostblob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = pnp_web::host::FileBlob::create(&dir.join("blob")).unwrap();
        let mem = pnp_web::host::MemBlob::default();
        let blobs: Vec<Box<dyn Blob>> = vec![
            Box::new(HostStoreBlob::new(mem, 7).unwrap()),
            Box::new(HostStoreBlob::new(file, 8).unwrap()),
        ];
        for blob in blobs {
            assert_eq!(blob.len(), 0);
            let store = Store::<F>::new(Box::new(Arc::new(blob)));
            let rows: Vec<F> = (0..1000u64).map(F::from).collect();
            let c = store.create(3000).unwrap();
            store.write(c, 1000, &rows).unwrap();
            let mut back = vec![F::ZERO; 3000];
            store.read(c, 0, &mut back).unwrap();
            assert!(back[..1000].iter().all(|x| *x == F::ZERO));
            assert_eq!(&back[1000..2000], &rows[..]);
            assert!(back[2000..].iter().all(|x| *x == F::ZERO));
            let mut wrapped = vec![F::ZERO; 10];
            store.read_wrapped(c, 2995, &mut wrapped).unwrap();
            assert_eq!(wrapped[5], F::ZERO);
            store.release(c);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The thread stub's `-1` is an error that names the rule, not a panic.
    #[test]
    fn a_thread_stubbed_host_answers_with_the_rule_not_a_panic() {
        struct Stub;
        impl pnp_web::Blob for Stub {
            fn read_at(&mut self, _: u64, _: &mut [u8]) -> HostResult<()> {
                Err(HostError::Host(-1))
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> HostResult<()> {
                Err(HostError::Host(-1))
            }
            fn flush(&mut self) -> HostResult<()> {
                Err(HostError::Host(-1))
            }
            fn size(&mut self) -> HostResult<u64> {
                Ok(4096)
            }
            fn truncate(&mut self, _: u64) -> HostResult<()> {
                Err(HostError::Host(-1))
            }
        }
        let blob = HostStoreBlob::new(Stub, 5).unwrap();
        assert_eq!(blob.len(), 4096);
        let e = blob.read_at(0, &mut [0u8; 16]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(
            e.to_string().contains("blob I/O off the entering instance"),
            "{e}"
        );
        assert!(e.to_string().contains("blob 5"), "{e}");
        let store = Store::<F>::new(Box::new(blob));
        let c = store.create(8).unwrap();
        // A write through the store reaches the host and comes back as the
        // same named error — through `Store::write`, not a panic.
        let e = store.write(c, 0, &[F::from(1u64)]).unwrap_err();
        assert!(e.to_string().contains("entering instance"), "{e}");
        // A short read is EOF, never a short slice.
        struct Short;
        impl pnp_web::Blob for Short {
            fn read_at(&mut self, _: u64, buf: &mut [u8]) -> HostResult<()> {
                Err(HostError::Short {
                    wanted: buf.len(),
                    got: 3,
                })
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> HostResult<()> {
                Ok(())
            }
            fn flush(&mut self) -> HostResult<()> {
                Ok(())
            }
            fn size(&mut self) -> HostResult<u64> {
                Ok(3)
            }
            fn truncate(&mut self, _: u64) -> HostResult<()> {
                Ok(())
            }
        }
        let e = HostStoreBlob::new(Short, 6)
            .unwrap()
            .read_at(0, &mut [0u8; 16])
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn an_offset_blob_is_a_window() {
        let inner = Arc::new(HostStoreBlob::new(pnp_web::host::MemBlob::default(), 1).unwrap());
        inner.write_at(0, &[9u8; 100]).unwrap();
        let win = OffsetBlob::new(inner.clone(), 40);
        assert_eq!(win.len(), 60);
        win.write_at(10, &[1, 2, 3]).unwrap();
        let mut b = [0u8; 3];
        inner.read_at(50, &mut b).unwrap();
        assert_eq!(b, [1, 2, 3]);
        win.set_len(100).unwrap();
        assert_eq!(inner.len(), 140);
        assert!(win.read_at(99, &mut [0u8; 2]).is_err());
    }

    /// A prime is one host read of what precedes the offset, at most
    /// `PRIME_BYTES`, from 0 at the least and short of the end at the most —
    /// through an offset blob at the blob's own offset — and a host that
    /// refuses it is swallowed: the hint never fails and changes no byte.
    #[test]
    fn a_prime_reads_what_precedes_in_bounds_and_never_fails() {
        #[derive(Clone, Default)]
        struct Logged {
            bytes: Arc<Mutex<Vec<u8>>>,
            reads: Arc<Mutex<Vec<(u64, usize)>>>,
            refuse: Arc<std::sync::atomic::AtomicBool>,
        }
        impl pnp_web::Blob for Logged {
            fn read_at(&mut self, off: u64, buf: &mut [u8]) -> HostResult<()> {
                if self.refuse.load(Ordering::Relaxed) {
                    return Err(HostError::Host(-1));
                }
                self.reads.lock().unwrap().push((off, buf.len()));
                let b = self.bytes.lock().unwrap();
                let end = off as usize + buf.len();
                if end > b.len() {
                    return Err(HostError::Short {
                        wanted: buf.len(),
                        got: b.len().saturating_sub(off as usize),
                    });
                }
                buf.copy_from_slice(&b[off as usize..end]);
                Ok(())
            }
            fn write_at(&mut self, off: u64, buf: &[u8]) -> HostResult<()> {
                let mut b = self.bytes.lock().unwrap();
                if b.len() < off as usize + buf.len() {
                    b.resize(off as usize + buf.len(), 0);
                }
                b[off as usize..off as usize + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            fn flush(&mut self) -> HostResult<()> {
                Ok(())
            }
            fn size(&mut self) -> HostResult<u64> {
                Ok(self.bytes.lock().unwrap().len() as u64)
            }
            fn truncate(&mut self, len: u64) -> HostResult<()> {
                self.bytes.lock().unwrap().resize(len as usize, 0);
                Ok(())
            }
        }
        let host = Logged::default();
        let blob = Arc::new(HostStoreBlob::new(host.clone(), 9).unwrap());
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + 3) as u8).collect();
        blob.write_at(0, &data).unwrap();
        let p = PRIME_BYTES as u64;
        let take = |h: &Logged| std::mem::take(&mut *h.reads.lock().unwrap());
        // At 0 nothing precedes: no read. Under PRIME_BYTES: from 0. Past
        // it: PRIME_BYTES. Past the end: up to the end.
        for (off, want) in [
            (0u64, vec![]),
            (1, vec![(0, 1)]),
            (p - 1, vec![(0, PRIME_BYTES - 1)]),
            (p, vec![(0, PRIME_BYTES)]),
            (100_000, vec![(100_000 - p, PRIME_BYTES)]),
            (300_000, vec![(200_000 - p, PRIME_BYTES)]),
        ] {
            blob.prime(off);
            assert_eq!(take(&host), want, "prime at {off}");
        }
        // Through an offset blob: the blob's offset is where its window
        // starts, so a prime at 0 reads before it, and a base under
        // PRIME_BYTES reads from 0.
        for (base, off, want) in [
            (65_536u64, 0u64, (65_536 - p, PRIME_BYTES)),
            (65_536, 10, (65_546 - p, PRIME_BYTES)),
            (1000, 0, (0, 1000)),
        ] {
            OffsetBlob::new(blob.clone(), base).prime(off);
            assert_eq!(take(&host), vec![want], "base {base}, prime at {off}");
        }
        // A host that refuses is ignored; the reads after it are the bytes.
        host.refuse.store(true, Ordering::Relaxed);
        blob.prime(100_000);
        host.refuse.store(false, Ordering::Relaxed);
        let mut back = vec![0u8; 1000];
        blob.read_at(99_500, &mut back).unwrap();
        assert_eq!(&back[..], &data[99_500..100_500]);
        // Through a store with the primer on: a read that does not follow
        // the last is primed just before it, one that does is not, and
        // the rows are the same.
        let store = Store::<F>::new(Box::new(OffsetBlob::new(blob.clone(), 64)));
        // A prime reaches the host, through the offset blob too: the
        // window loop's trial tries such a store.
        assert!(blob.has_primer() && store.has_primer());
        let c = store
            .create_from(&(0..4096u64).map(F::from).collect::<Vec<_>>())
            .unwrap();
        take(&host);
        store.set_prime(true);
        let mut rows = vec![F::from(0u64); 1024];
        store.read(c, 2048, &mut rows).unwrap();
        store.read(c, 3072, &mut rows).unwrap();
        store.set_prime(false);
        store.read(c, 0, &mut rows).unwrap();
        let at = |row: u64| 64 + row * 32;
        assert_eq!(
            take(&host),
            vec![
                (at(2048) - p, PRIME_BYTES),
                (at(2048), 32 * 1024),
                (at(3072), 32 * 1024),
                (at(0), 32 * 1024)
            ]
        );
        assert_eq!(rows, (0..1024u64).map(F::from).collect::<Vec<_>>());
    }

    #[test]
    fn the_index_header_round_trips_and_a_cut_one_is_not_installed() {
        let h = IndexHeader {
            digest: [7u8; 32],
            bytes: 24,
            k: 13,
            kind: 0,
            layout: (0..54u32)
                .map(|i| {
                    (
                        i,
                        i as u64 * 262144,
                        8192,
                        if i % 2 == 0 { 8192 } else { 100 },
                    )
                })
                .collect(),
            // The second fixed column without its Lagrange form.
            ids: [
                (0..27)
                    .map(|i| {
                        if i == 1 {
                            pnp_keygen::index::ABSENT
                        } else {
                            2 * i
                        }
                    })
                    .collect(),
                (0..27).map(|i| 2 * i + 1).collect(),
                vec![],
                vec![],
            ],
            // Four class forms of three fixed columns, as a `Forms::WithClasses` index carries them.
            class_ids: (0..3)
                .map(|i| (0..4u32).map(|s| 100 + 4 * i + s).collect())
                .collect(),
        };
        let blob = HostStoreBlob::new(pnp_web::host::MemBlob::default(), 2).unwrap();
        write_header(&blob, &h).unwrap();
        assert!(blob.len() <= KEY_INDEX_HEADER_BYTES);
        let back = read_header(&blob).expect("a header");
        assert_eq!(back.digest, h.digest);
        assert_eq!(back.layout, h.layout);
        assert_eq!(back.ids, h.ids);
        assert_eq!(
            back.class_ids, h.class_ids,
            "the class forms' ids round-trip"
        );
        assert_eq!((back.bytes, back.k, back.kind), (24, 13, 0));
        // A flipped payload byte fails the checksum; no magic is "nothing".
        let mut raw = vec![0u8; blob.len() as usize];
        blob.read_at(0, &mut raw).unwrap();
        raw[20] ^= 1;
        assert!(IndexHeader::decode(&raw).is_none());
        blob.set_len(0).unwrap();
        assert!(read_header(&blob).is_none());
    }

    /// The export chain off-target, against the committed golden: write the
    /// golden key as a file, install it into an index, open the SRS paged
    /// inside the same file, prove through the paged prover at two budgets,
    /// reopen the index without installing and prove once more.
    #[test]
    fn the_paged_export_chain_reproduces_the_golden_and_reopens() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        const SCRATCH: u32 = 5;
        let k = pnpw_golden_key_write(24, 7.0, KEY);
        assert_eq!(k, 13, "{}", lock(&LAST_ERROR));
        let file = native::get(KEY);
        assert_eq!(&file[..8], &24u64.to_le_bytes());
        assert_eq!(&file[8..12], &13u32.to_le_bytes());

        // Not installed yet.
        assert_eq!(pnpw_key_open(KEY, INDEX), codes::NOT_INSTALLED);
        let key = pnpw_key_install(KEY, INDEX, 1024);
        assert!(key > 0, "install: {}", lock(&LAST_ERROR));
        let srs = pnpw_srs_open(KEY, 12.0);
        assert!(srs > 0, "srs: {}", lock(&LAST_ERROR));
        let want = golden("24 7 ");
        for budget in [256.0 * 1024.0, 64.0 * 1048576.0] {
            let scratch = pnpw_store_open(SCRATCH);
            assert!(scratch > 0);
            let len = pnpw_prove_paged(key, srs, scratch, budget, 1, 7.0, witness::GOLDEN, 0.0);
            assert!(len > 0, "prove at {budget}: {}", lock(&LAST_ERROR));
            let hex = lock(&crate::DIGEST_HEX).clone();
            assert_eq!(
                hex, want,
                "the paged path left the golden at budget {budget}"
            );
            let n = pnpw_store_stats(scratch);
            let stats = lock(&crate::RESULT).clone();
            assert!(n > 0 && stats.contains("high_water"), "{stats}");
            eprintln!("budget {budget}: scratch {stats}");
            assert_eq!(pnpw_store_release(scratch), 0);
        }
        let n = pnpw_srs_info(srs);
        assert!(n > 0 && lock(&crate::RESULT).contains("\"paged\":true"));

        // Reopen: same digest, no install, same ids.
        let again = pnpw_key_open(KEY, INDEX);
        assert!(again > 0, "reopen: {}", lock(&LAST_ERROR));
        assert_eq!(pnpw_key_release(key), 0);
        assert_eq!(pnpw_key_release(key), err::BAD_HANDLE);
        let scratch = pnpw_store_open(SCRATCH);
        let len = pnpw_prove_paged(again, srs, scratch, 1048576.0, 1, 7.0, witness::GOLDEN, 0.0);
        assert!(len > 0, "prove after reopen: {}", lock(&LAST_ERROR));
        assert_eq!(lock(&crate::DIGEST_HEX).clone(), want);
        pnpw_key_info(again);
        let info = lock(&crate::RESULT).clone();
        assert!(
            info.contains("\"installed\":false") && info.contains("\"k\":13"),
            "{info}"
        );

        // A different witness through the input form: a proof, not the golden.
        let ptr = crate::pnpw_input_ptr(56);
        // SAFETY: `ptr` addresses the 56 bytes `pnpw_input_ptr` reserved.
        unsafe { std::ptr::write_bytes(ptr, 9, 56) };
        let len = pnpw_prove_paged_input(again, srs, scratch, 1048576.0, 1, 56, 0.0);
        assert!(len > 0, "input prove: {}", lock(&LAST_ERROR));
        assert_ne!(lock(&crate::DIGEST_HEX).clone(), want);

        // A corrupted key byte invalidates the index: the digest moved.
        let mut bytes = native::get(KEY);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        native::put(KEY, bytes);
        assert_eq!(pnpw_key_open(KEY, INDEX), codes::NOT_INSTALLED);
        assert_eq!(pnpw_store_release(scratch), 0);
        assert_eq!(pnpw_srs_release(srs), 0);
        assert_eq!(pnpw_key_release(again), 0);
    }

    /// An index of the format before (its header's magic `PNPKIDX\x01`, a
    /// Lagrange column for every fixed column) is not reopened: the host's
    /// move is the install, over the same blob, which writes this format and
    /// proves the golden. And a header of this format that leaves out a
    /// Lagrange column something reads is refused by the head's check.
    #[test]
    fn an_index_of_the_format_before_is_reinstalled_not_read() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        const SCRATCH: u32 = 5;
        assert_eq!(
            pnpw_golden_key_write(24, 7.0, KEY),
            13,
            "{}",
            lock(&LAST_ERROR)
        );
        // An index as the code before wrote it: every Lagrange column
        // (a Lagrange-only install holds them all, as every index did then),
        // under the header's old magic.
        assert_eq!(pnpw_key_index_forms(1), 0);
        let key = pnpw_key_install(KEY, INDEX, 1024);
        assert_eq!(pnpw_key_index_forms(0), 0);
        assert!(key > 0, "install: {}", lock(&LAST_ERROR));
        assert_eq!(pnpw_key_release(key), 0);
        let blob = host_store_blob(INDEX).unwrap();
        let mut magic = [0u8; 8];
        blob.read_at(0, &mut magic).unwrap();
        assert_eq!(&magic, HEADER_MAGIC);
        let reopened = pnpw_key_open(KEY, INDEX);
        assert!(reopened > 0, "this format reopens: {}", lock(&LAST_ERROR));
        assert_eq!(pnpw_key_release(reopened), 0);
        let mut old = *HEADER_MAGIC;
        old[7] = 1;
        blob.write_at(0, &old).unwrap();
        assert_eq!(
            pnpw_key_open(KEY, INDEX),
            codes::NOT_INSTALLED,
            "a format-1 index is not read"
        );
        // The host reinstalls into the same blob: the auto forms (the class
        // forms at k=13), the unread Lagrange columns left out, the golden.
        let key = pnpw_key_install(KEY, INDEX, 1024);
        assert!(key > 0, "reinstall: {}", lock(&LAST_ERROR));
        let entry = key_of(key).unwrap();
        assert_eq!(entry.head.forms(), Forms::WithClasses);
        assert_eq!(
            entry
                .head
                .fixed_lagrange
                .iter()
                .filter(|l| l.is_none())
                .count(),
            21
        );
        let srs = pnpw_srs_open(KEY, 12.0);
        assert!(srs > 0, "srs: {}", lock(&LAST_ERROR));
        let scratch = pnpw_store_open(SCRATCH);
        let len = pnpw_prove_paged(key, srs, scratch, 1048576.0, 1, 7.0, witness::GOLDEN, 0.0);
        assert!(len > 0, "prove: {}", lock(&LAST_ERROR));
        assert_eq!(lock(&crate::DIGEST_HEX).clone(), golden("24 7 "));
        assert_eq!(pnpw_store_release(scratch), 0);
        assert_eq!(pnpw_srs_release(srs), 0);
        assert_eq!(pnpw_key_release(key), 0);
        let again = pnpw_key_open(KEY, INDEX);
        assert!(
            again > 0,
            "the reinstalled index reopens: {}",
            lock(&LAST_ERROR)
        );
        assert_eq!(pnpw_key_release(again), 0);

        // A header of this format whose head leaves out a Lagrange column a
        // lookup, a trash argument or the permutation reads: not installed.
        let mut header = read_header(&*blob).expect("a header");
        let read = pnp_keygen::lagrange_readers(&entry.head.circuit)
            .iter()
            .position(|&r| r)
            .unwrap();
        header.ids[0][read] = pnp_keygen::index::ABSENT;
        write_header(&*blob, &header).unwrap();
        assert_eq!(
            pnpw_key_open(KEY, INDEX),
            codes::NOT_INSTALLED,
            "an absent Lagrange column with a reader accepted"
        );
    }

    /// A reopen with the digest the host remembered (`pnpw_index_digest`
    /// after the install, `pnpw_key_open_hinted` next time) finds the same
    /// index without streaming the key; a wrong hint, a null one and a
    /// bad length behave as `pnpw_key_open` does.
    #[test]
    fn a_hinted_reopen_finds_the_index_and_a_wrong_hint_is_just_streamed_past() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        assert_eq!(
            pnpw_golden_key_write(24, 7.0, KEY),
            13,
            "{}",
            lock(&LAST_ERROR)
        );
        let key = pnpw_key_install(KEY, INDEX, 1024);
        assert!(key > 0, "install: {}", lock(&LAST_ERROR));
        let ptr = crate::pnpw_input_ptr(32);
        assert_eq!(pnpw_index_digest(key, ptr), 0);
        // SAFETY: `ptr` addresses the 32 bytes `pnpw_input_ptr` reserved.
        let digest: [u8; 32] = unsafe { std::slice::from_raw_parts(ptr, 32) }
            .try_into()
            .unwrap();
        assert_eq!(digest, key_of(key).unwrap().digest);
        assert_eq!(pnpw_index_digest(-5, ptr), err::BAD_HANDLE);
        assert_eq!(pnpw_key_release(key), 0);

        let hinted = pnpw_key_open_hinted(KEY, INDEX, ptr, 32);
        assert!(hinted > 0, "hinted reopen: {}", lock(&LAST_ERROR));
        assert_eq!(key_of(hinted).unwrap().digest, digest);
        assert!(!key_of(hinted).unwrap().installed);
        assert_eq!(pnpw_key_release(hinted), 0);

        // A wrong hint: streamed past, the true digest found, the index reopened.
        let mut wrong = digest;
        wrong[0] ^= 0xff;
        let wrong_ptr = crate::pnpw_input_ptr(32);
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(wrong.as_ptr(), wrong_ptr, 32) };
        let again = pnpw_key_open_hinted(KEY, INDEX, wrong_ptr, 32);
        assert!(again > 0, "reopen past a wrong hint: {}", lock(&LAST_ERROR));
        assert_eq!(key_of(again).unwrap().digest, digest);
        assert_eq!(pnpw_key_release(again), 0);

        // No hint and a bad length.
        let none = pnpw_key_open_hinted(KEY, INDEX, std::ptr::null(), 0);
        assert!(none > 0, "{}", lock(&LAST_ERROR));
        assert_eq!(pnpw_key_release(none), 0);
        assert_eq!(
            pnpw_key_open_hinted(KEY, INDEX, wrong_ptr, 16),
            err::BAD_JSON
        );

        // A changed key under a hint that is not its header's: streamed,
        // the digest moved, not installed — as `pnpw_key_open` says.
        let mut bytes = native::get(KEY);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        native::put(KEY, bytes);
        assert_eq!(
            pnpw_key_open_hinted(KEY, INDEX, wrong_ptr, 32),
            codes::NOT_INSTALLED
        );
    }

    /// The fastest path through the exports: a
    /// 1 GiB total split by `pnpw_budget_split`, the index copied to memory,
    /// the scratch opened tiered at the split's tier — the golden bytes, no
    /// byte to the host blob; and at a total below the scratch the same
    /// bytes with disk I/O the stats count.
    #[test]
    fn the_tiered_export_chain_reproduces_the_golden_without_touching_the_host_blob() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        const SCRATCH: u32 = 5;
        let k = pnpw_golden_key_write(24, 7.0, KEY);
        assert_eq!(k, 13, "{}", lock(&LAST_ERROR));
        let key = pnpw_key_install(KEY, INDEX, 8192);
        assert!(key > 0, "install: {}", lock(&LAST_ERROR));
        let srs = pnpw_srs_open(KEY, 12.0);
        assert!(srs > 0, "srs: {}", lock(&LAST_ERROR));
        let want = golden("24 7 ");
        let field = |json: &str, name: &str| -> u64 {
            let at = json
                .find(&format!("\"{name}\":"))
                .unwrap_or_else(|| panic!("{name} in {json}"))
                + name.len()
                + 3;
            json[at..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap()
        };

        // Plenty: 1 GiB.
        let n = pnpw_budget_split(key, 1024.0 * 1048576.0, 1);
        assert!(n > 0, "split: {}", lock(&LAST_ERROR));
        let split = lock(&crate::RESULT).clone();
        eprintln!("split at 1 GiB: {split}");
        assert!(
            split.contains("\"route\":\"in-core (tiered)\"")
                && split.contains("\"index_in_ram\":true"),
            "{split}"
        );
        assert!(split.contains("\"fits\":true"), "{split}");
        let (budget, tier) = (field(&split, "budget"), field(&split, "ram_tier"));
        assert_eq!(field(&split, "block_rows"), 8192);
        assert_eq!(field(&split, "ram_tier"), field(&split, "scratch_estimate"));
        // The reservation, the slack and the block's path are in
        // the JSON; one block at k=13 is the in-memory transform, and the
        // tier's slack is 8 % of it on this host.
        assert_eq!(field(&split, "gpu_reserved"), 0);
        assert_eq!(field(&split, "blocks_per_column"), 1);
        assert!(split.contains("\"transform_path\":\"InMemory\""), "{split}");
        assert_eq!(
            field(&split, "tier_slack"),
            (tier * pnp_store::TIER_SLACK_PERCENT_WASM).div_ceil(100)
        );
        assert_eq!(
            field(&split, "floor") + tier + field(&split, "tier_slack") + field(&split, "spare"),
            1024 << 20
        );
        // A reservation comes off the total: the split is that of a smaller
        // total, the reservation reported.
        let n = pnpw_budget_split_reserving(key, 1024.0 * 1048576.0, 256.0 * 1048576.0, 1);
        assert!(n > 0, "split reserving: {}", lock(&LAST_ERROR));
        let reserving = lock(&crate::RESULT).clone();
        assert_eq!(field(&reserving, "gpu_reserved"), 256 << 20);
        assert_eq!(field(&reserving, "total"), 1024 << 20);
        assert_eq!(
            field(&reserving, "floor")
                + field(&reserving, "ram_tier")
                + field(&reserving, "tier_slack")
                + field(&reserving, "spare"),
            768 << 20
        );
        let n = pnpw_budget_split(key, 768.0 * 1048576.0, 1);
        assert!(n > 0);
        let smaller = lock(&crate::RESULT).clone();
        assert_eq!(
            (
                field(&reserving, "budget"),
                field(&reserving, "ram_tier"),
                field(&reserving, "spare")
            ),
            (
                field(&smaller, "budget"),
                field(&smaller, "ram_tier"),
                field(&smaller, "spare")
            )
        );
        assert_eq!(
            pnpw_budget_split_reserving(key, 1024.0, f64::NAN, 1),
            err::BAD_JSON
        );
        let copied = pnpw_key_to_ram(key);
        assert!(copied > 0, "to ram: {}", lock(&LAST_ERROR));
        assert_eq!(pnpw_key_to_ram(key), 0, "a second copy is a no-op");
        pnpw_key_info(key);
        let info = lock(&crate::RESULT).clone();
        assert!(info.contains("\"in_ram\":true"), "{info}");
        let scratch = pnpw_store_open_tiered(SCRATCH, tier as f64);
        assert!(scratch > 0, "tiered store: {}", lock(&LAST_ERROR));
        let len = pnpw_prove_paged(
            key,
            srs,
            scratch,
            budget as f64,
            1,
            7.0,
            witness::GOLDEN,
            0.0,
        );
        assert!(len > 0, "prove tiered: {}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            want,
            "the tiered path left the golden"
        );
        pnpw_store_stats(scratch);
        let stats = lock(&crate::RESULT).clone();
        eprintln!("tiered scratch at 1 GiB: {stats}");
        assert_eq!(field(&stats, "disk_read"), 0, "{stats}");
        assert_eq!(field(&stats, "disk_written"), 0, "{stats}");
        assert!(
            field(&stats, "ram_read") > 0 && field(&stats, "ram_written") > 0,
            "{stats}"
        );
        assert!(
            field(&stats, "ram_bytes") >= field(&stats, "high_water"),
            "{stats}"
        );
        assert_eq!(field(&stats, "ram_tier"), tier);
        assert_eq!(
            native::get(SCRATCH).len(),
            0,
            "nothing reached the host blob"
        );
        // The index store: read in memory, not from the host blob.
        let index_store = pnpw_key_store(key);
        pnpw_store_stats(index_store);
        let istats = lock(&crate::RESULT).clone();
        assert!(field(&istats, "io_read") > 0, "{istats}");
        assert_eq!(
            field(&istats, "disk_read"),
            0,
            "the index in memory: {istats}"
        );
        assert_eq!(pnpw_store_release(scratch), 0);

        // Short: a total that leaves the tier below the scratch.
        let floor = field(&split, "floor");
        let n = pnpw_budget_split(key, (floor + (4 << 20)) as f64, 1);
        assert!(n > 0, "split: {}", lock(&LAST_ERROR));
        let small = lock(&crate::RESULT).clone();
        eprintln!("split at floor + 4 MiB: {small}");
        assert!(small.contains("\"route\":\"paged\""), "{small}");
        let (budget, tier) = (field(&small, "budget"), field(&small, "ram_tier"));
        assert!(tier < field(&small, "scratch_estimate"));
        let scratch = pnpw_store_open_tiered(SCRATCH, tier as f64);
        let len = pnpw_prove_paged(
            key,
            srs,
            scratch,
            budget as f64,
            1,
            7.0,
            witness::GOLDEN,
            0.0,
        );
        assert!(len > 0, "prove small: {}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            want,
            "the small tier left the golden"
        );
        pnpw_store_stats(scratch);
        let stats = lock(&crate::RESULT).clone();
        eprintln!("tiered scratch at floor + 4 MiB: {stats}");
        assert!(
            field(&stats, "disk_read") > 0 && field(&stats, "disk_written") > 0,
            "{stats}"
        );
        assert!(
            !native::get(SCRATCH).is_empty(),
            "the rest reached the host blob"
        );
        assert_eq!(pnpw_store_release(scratch), 0);
        assert_eq!(pnpw_srs_release(srs), 0);
        assert_eq!(pnpw_key_release(key), 0);
    }

    #[test]
    fn the_budget_plan_is_the_stores_derivation() {
        let n = pnpw_budget_plan(15, 256.0 * 1048576.0, 4);
        assert!(n > 0);
        let plan = lock(&crate::RESULT).clone();
        let b = Budget {
            resident_bytes: 256 << 20,
            threads: 4,
        };
        assert!(
            plan.contains(&format!("\"block_rows\":{}", b.block_rows(1 << 15))),
            "{plan}"
        );
        assert!(
            plan.contains(&format!("\"sort_run_rows\":{}", b.sort_run_rows())),
            "{plan}"
        );
        assert_eq!(pnpw_budget_plan(40, 1.0, 1), err::BAD_JSON);
    }

    /// The progress channel on the export chain,
    /// through the stub imports: a paged proof of the golden makes ≥ 12
    /// `pnpw_progress` calls with monotone bytes ending at the plan ± the
    /// model's slack, every one of the 14 marks as a `pnpw_event`, the
    /// route first — and the bytes are still the golden's.
    #[test]
    fn the_progress_channel_reports_the_export_chain() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        const SCRATCH: u32 = 5;
        assert_eq!(
            pnpw_golden_key_write(24, 7.0, KEY),
            13,
            "{}",
            lock(&LAST_ERROR)
        );
        // An install outside a proof: its transforms' passes are mark
        // events and nothing else, the host is sent no progress.
        let install_outside_a_proof = |index: u32| {
            crate::progress::arm();
            crate::progress::taken();
            let key = pnpw_key_install(KEY, index, 8192);
            assert!(key > 0, "install: {}", lock(&LAST_ERROR));
            let (progress, events) = crate::progress::taken();
            assert!(
                progress.is_empty(),
                "progress outside a proof: {} calls, first {:?}",
                progress.len(),
                progress.first()
            );
            assert!(
                !events.is_empty()
                    && events
                        .iter()
                        .all(|e| e.0 == pnp_accel::progress::EventKind::Mark as u32),
                "{events:?}"
            );
            key
        };
        let key = install_outside_a_proof(INDEX);
        let srs = pnpw_srs_open(KEY, 12.0);
        assert!(srs > 0, "srs: {}", lock(&LAST_ERROR));
        let want = golden("24 7 ");
        // The install reads the index back (the coefficient IFFT): the
        // proof's index reads are counted from here.
        pnpw_store_stats(pnpw_key_store(key));
        let mut index_read0: f64 = {
            let s = lock(&crate::RESULT).clone();
            let at = s.find("\"io_read\":").unwrap() + 10;
            s[at..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap()
        };
        for (budget, tier) in [(0.0, 0.0), (1048576.0, 0.0), (0.0, 64.0 * 1048576.0)] {
            let scratch = if tier > 0.0 {
                pnpw_store_open_tiered(SCRATCH, tier)
            } else {
                pnpw_store_open(SCRATCH)
            };
            assert!(scratch > 0, "store: {}", lock(&LAST_ERROR));
            crate::progress::taken();
            let len = pnpw_prove_paged(key, srs, scratch, budget, 1, 7.0, witness::GOLDEN, 0.0);
            assert!(len > 0, "prove: {}", lock(&LAST_ERROR));
            assert_eq!(
                lock(&crate::DIGEST_HEX).clone(),
                want,
                "the channel changed a byte (budget {budget}, tier {tier})"
            );
            let (progress, events) = crate::progress::taken();
            eprintln!(
                "budget {budget} tier {tier}: {} progress calls, {} events, stride {}, last {:?}",
                progress.len(),
                events.len(),
                crate::progress::stride(),
                progress.last()
            );
            assert!(progress.len() >= 12, "{} progress calls", progress.len());
            for w in progress.windows(2) {
                assert!(
                    w[1].1 >= w[0].1 && w[1].3 >= w[0].3 && w[1].0 >= w[0].0,
                    "not monotone: {:?} -> {:?}",
                    w[0],
                    w[1]
                );
            }
            let last = progress.last().unwrap();
            assert_eq!(
                last.0,
                pnp_accel::progress::PHASE_DONE,
                "the last call is proof.done's"
            );
            assert!(last.2 > 0.0, "a plan was set");
            let ratio = last.1 / last.2;
            // The model's band (progress.rs): on this key, the class index
            // gives 1.014 at block = n (with the 64 MiB tier
            // too) and 0.802 at a 1 MiB budget.
            assert!(
                (ratio - 1.0).abs() <= 0.25,
                "bytes_done {} vs planned {}: {ratio:.3}",
                last.1,
                last.2
            );
            let field = |json: &str, name: &str| -> f64 {
                let at = json.find(&format!("\"{name}\":")).unwrap() + name.len() + 3;
                json[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap()
            };
            pnpw_store_stats(scratch);
            let stats = lock(&crate::RESULT).clone();
            pnpw_store_stats(pnpw_key_store(key));
            let istats = lock(&crate::RESULT).clone();
            assert_eq!(
                last.1,
                field(&stats, "io_read") + field(&stats, "io_written") + field(&istats, "io_read")
                    - index_read0,
                "bytes_done is the scratch's io_read + io_written and the index's reads"
            );
            index_read0 = field(&istats, "io_read");
            let marks: Vec<u32> = events
                .iter()
                .filter(|e| e.0 == 5)
                .map(|e| e.1 as u32)
                .collect();
            for i in 0..pnp_accel::progress::PHASE_COUNT {
                assert!(
                    marks.contains(&i),
                    "mark {i} ({}) never emitted: {marks:?}",
                    pnp_accel::progress::PHASES[i as usize]
                );
            }
            assert_eq!(events[0].0, 1, "the route comes first: {events:?}");
            assert_eq!(
                events[0].1,
                if tier > 0.0 { 1.0 } else { 2.0 },
                "route: {:?}",
                events[0]
            );
            assert_eq!(pnpw_store_release(scratch), 0);
            // The polled snapshot agrees with the last call.
            let n = crate::progress::pnpw_progress_snapshot();
            let snap = lock(&crate::RESULT).clone();
            assert!(
                n > 0
                    && snap.contains("\"running\":false")
                    && snap.contains(&format!("\"bytes_done\":{}", last.1 as u64)),
                "{snap}"
            );
        }
        // After a proof, too (its snapshot is frozen, not idle).
        assert_eq!(pnpw_key_release(install_outside_a_proof(6)), 0);
        assert_eq!(pnpw_srs_release(srs), 0);
        assert_eq!(pnpw_key_release(key), 0);
    }

    /// Scratch sealing through the exports: a store opened plain and one opened
    /// under the host's key prove the golden's bytes exactly as the sealed
    /// default does; the plain store's host blob holds the rows it wrote
    /// (the sealed one's does not); a bad mode or key length is refused and
    /// `pnpw_scratch_sealing` leaves the instance's policy as it was.
    #[test]
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn a_plain_or_host_keyed_scratch_proves_the_same_golden() {
        let _g = serial();
        native::reset();
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        const KEY: u32 = 2;
        const INDEX: u32 = 3;
        const SCRATCH: u32 = 5;
        assert_eq!(
            pnpw_golden_key_write(24, 7.0, KEY),
            13,
            "{}",
            lock(&LAST_ERROR)
        );
        let key = pnpw_key_install(KEY, INDEX, 1024);
        assert!(key > 0, "install: {}", lock(&LAST_ERROR));
        let srs = pnpw_srs_open(KEY, 12.0);
        assert!(srs > 0, "srs: {}", lock(&LAST_ERROR));
        let want = golden("24 7 ");
        let before = scratch_sealing();

        // Plain, untiered: the golden, and the rows on the host blob.
        let plain = pnpw_store_open_with(SCRATCH, 0.0, sealing::PLAIN, 0);
        assert!(plain > 0, "plain open: {}", lock(&LAST_ERROR));
        let len = pnpw_prove_paged(key, srs, plain, 1048576.0, 1, 7.0, witness::GOLDEN, 0.0);
        assert!(len > 0, "plain prove: {}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            want,
            "a plain scratch proves the golden"
        );
        store_of(plain).unwrap().flush().unwrap();
        let bytes = native::get(SCRATCH);
        assert!(bytes.len() >= 64, "the plain store reached the host blob");
        // The plain blob holds the store's rows as encoded: the first row it
        // wrote. (Not the blob's first bytes: the store's first column is
        // this circuit's committed instance column, which has no values and
        // is never written — a hole on a plain blob, a chunk never sealed
        // on a sealed one.)
        let first: [u8; 32] = bytes
            .chunks_exact(32)
            .find(|r| r.iter().any(|b| *b != 0))
            .expect("the plain store wrote a row")
            .try_into()
            .unwrap();
        assert_eq!(pnpw_store_release(plain), 0);

        // Under the host's key, tiered: the golden, and ciphertext on the blob.
        let ptr = crate::pnpw_input_ptr(32);
        unsafe { std::ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), ptr, 32) };
        let keyed = pnpw_store_open_with(SCRATCH, 65536.0, sealing::KEY, 32);
        assert!(keyed > 0, "keyed open: {}", lock(&LAST_ERROR));
        assert!(
            lock(&INPUT)[..32].iter().all(|b| *b == 0),
            "the key bytes are zeroed once taken"
        );
        let len = pnpw_prove_paged(key, srs, keyed, 1048576.0, 1, 7.0, witness::GOLDEN, 0.0);
        assert!(len > 0, "keyed prove: {}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            want,
            "a host-keyed scratch proves the golden"
        );
        store_of(keyed).unwrap().flush().unwrap();
        let sealed_bytes = native::get(SCRATCH);
        assert!(
            sealed_bytes.iter().any(|b| *b != 0),
            "the sealed store reached the host blob"
        );
        assert!(
            !sealed_bytes.windows(32).any(|w| w == first),
            "the sealed blob does not hold the plain store's first row, anywhere"
        );
        assert_eq!(pnpw_store_release(keyed), 0);

        // Refusals, and the default untouched.
        assert!(
            pnpw_store_open_with(SCRATCH, 0.0, 9, 0) < 0,
            "an unknown mode is refused"
        );
        assert!(lock(&LAST_ERROR).contains("unknown scratch sealing mode"));
        assert!(
            pnpw_store_open_with(SCRATCH, 0.0, sealing::KEY, 16) < 0,
            "a 16-byte key is refused"
        );
        assert!(pnpw_scratch_sealing(9, 0) < 0 && pnpw_scratch_sealing(sealing::KEY, 31) < 0);
        assert_eq!(
            scratch_sealing(),
            before,
            "a refused call leaves the policy as it was"
        );
        assert_eq!(pnpw_scratch_sealing(sealing::FRESH, 0), 0);
        assert_eq!(scratch_sealing(), Sealing::Fresh);

        assert_eq!(pnpw_srs_release(srs), 0);
        assert_eq!(pnpw_key_release(key), 0);
    }

    /// The golden through the resumable entry, twice: once from the start
    /// (every checkpoint written, the set cleared), then — a record planted
    /// by a proof interrupted in-process is the prover's test; here — the
    /// second proof finds no record and proves the golden again.
    #[test]
    fn the_resumable_entry_proves_the_golden_and_clears_its_set() {
        let _g = serial();
        native::reset();
        let bytes = 24u32;
        let rc = pnpw_golden_key_write(bytes, 7.0, 10);
        assert!(rc > 0, "{}", lock(&LAST_ERROR));
        let key = pnpw_key_install(10, 11, 1 << 12);
        assert!(key >= 0, "{}", lock(&LAST_ERROR));
        let srs = pnpw_srs_open(10, 12.0);
        assert!(srs >= 0, "{}", lock(&LAST_ERROR));
        let session_key = [0x5cu8; 32];
        let ptr = crate::pnpw_input_ptr(32);
        // SAFETY: `ptr` addresses the 32 bytes `pnpw_input_ptr` reserved.
        unsafe { std::ptr::copy_nonoverlapping(session_key.as_ptr(), ptr, 32) };
        let len = pnpw_prove_paged_resumable(
            key,
            srs,
            20,
            21,
            4.0 * 1048576.0,
            1048576.0,
            1,
            7.0,
            resumable::GOLDEN,
            32,
            0.0,
        );
        assert!(len > 0, "resumable golden: {}", lock(&LAST_ERROR));
        let golden_digest = lock(&crate::DIGEST_HEX).clone();
        let n = pnpw_resume_stats();
        assert!(n > 0);
        let stats = lock(&crate::RESULT).clone();
        assert!(stats.contains("\"resumed_from_phase\":null"), "{stats}");
        assert!(
            stats.contains("\"checkpoints\":31"),
            "31 records at this shape: {stats}"
        );
        // The plain golden path gives the same digest.
        let scratch = pnpw_store_open(22);
        let plain = pnpw_prove_paged(key, srs, scratch, 1048576.0, 1, 7.0, witness::GOLDEN, 0.0);
        assert!(plain > 0, "{}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            golden_digest,
            "the resumable proof is the golden"
        );
        // The set is cleared: the journal holds nothing, so the next proof
        // starts from the start again.
        let ptr = crate::pnpw_input_ptr(32);
        unsafe { std::ptr::copy_nonoverlapping(session_key.as_ptr(), ptr, 32) };
        let again = pnpw_prove_paged_resumable(
            key,
            srs,
            20,
            21,
            4.0 * 1048576.0,
            1048576.0,
            1,
            7.0,
            resumable::GOLDEN,
            32,
            0.0,
        );
        assert!(again > 0, "{}", lock(&LAST_ERROR));
        assert_eq!(lock(&crate::DIGEST_HEX).clone(), golden_digest);
        pnpw_resume_stats();
        assert!(lock(&crate::RESULT).contains("\"resumed_from_phase\":null"));
    }
}

// ---------------------------------------------------------------------------
// Resume after the process dies
// ---------------------------------------------------------------------------

/// The last resumable proof's report, for [`pnpw_resume_stats`].
#[cfg(feature = "stand")]
static LAST_RESUME: Mutex<String> = Mutex::new(String::new());

/// The witness digest a record carries, keyed under the session key —
/// `pnp-ffi`'s `resume::witness_digest`, the same bytes.
#[cfg(feature = "stand")]
fn resume_witness_digest(key: &[u8; 32], witness: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"pnp-resume-witness\x01");
    h.update(key);
    h.update(witness);
    h.finalize().into()
}

/// The sink `pnp-ffi` runs, on the host's blobs: the write-through tier
/// flushed, the sealed state for the record's columns (the plain marker
/// under a plain policy), both into the journal under the set's policy.
#[cfg(feature = "stand")]
struct ResumeSink {
    tier: Arc<HostTier>,
    journal: pnp_store::CheckpointJournal<Arc<dyn Blob>>,
}

#[cfg(feature = "stand")]
impl pnp_prover::v2::resume::CheckpointSink for ResumeSink {
    fn checkpoint(
        &mut self,
        _: pnp_prover::v2::resume::Phase,
        _: u32,
        record: &[u8],
        layout: &[ColumnLayout],
    ) -> io::Result<()> {
        self.tier.flush()?;
        let live: Vec<(u64, u64)> = layout
            .iter()
            .map(|l| (l.off, l.len as u64 * pnp_store::FIELD_BYTES))
            .collect();
        let state = self.tier.inner().state_for(&live)?;
        let mut env = state.encode();
        env.extend_from_slice(record);
        self.journal.write(&env)
    }
}

/// How [`pnpw_prove_paged_resumable`] gets its witness and its RNG.
#[cfg(feature = "stand")]
pub mod resumable {
    /// The golden's witness (`pnpw_golden_key_write` kept it for `(bytes,
    /// seed)`) and the goldens' `ChaCha8Rng::seed_from_u64(seed ^ …)`; the
    /// input is the 32-byte session key alone. What holds the resumed
    /// browser proof to `proofs.txt`.
    pub const GOLDEN: u32 = 1;
    /// The input is `[32 session key][32 randomness][witness]` and the RNG
    /// the production `ChaCha20Rng` seeded from the randomness.
    pub const INPUT: u32 = 2;
}

/// [`pnpw_prove_paged`] under a resumable session: the scratch
/// is host blob `scratch_id` **sealed under the session key** the input
/// begins with, under a write-through RAM tier of `ram_tier` bytes (what
/// `pnpw_budget_split` chose), the checkpoint journal is host blob
/// `journal_id` (sealed under the same key), and a record the journal
/// holds for this key index and witness resumes the proof from it —
/// byte-identical. Under a **plain** instance policy
/// ([`pnpw_scratch_sealing`]) the set is plain — the scratch
/// and the journal hold their bytes as they are — and the 32 key bytes the
/// input carries key only the witness digest; a set written the other way
/// is refused by name and the proof runs fresh. Neither blob is truncated on open: a killed worker's
/// files are what a resume reads. On success both are cleared. The host
/// keeps the session key outside the page (a non-extractable WebCrypto
/// key wraps it; the loader's `sessionKeys`), never the module.
///
/// `mode` is [`resumable::GOLDEN`] (`seed` and the kept golden witness) or
/// [`resumable::INPUT`]; `input_len` bytes at [`crate::pnpw_input_ptr`].
/// Returns the proof length as [`pnpw_prove_paged`] does;
/// [`pnpw_resume_stats`] then says where it resumed from. No new import:
/// the key crosses as data, so the ABI stays 6.
#[cfg(feature = "stand")]
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn pnpw_prove_paged_resumable(
    key: i32,
    srs: i32,
    scratch_id: u32,
    journal_id: u32,
    ram_tier: f64,
    budget_bytes: f64,
    threads: u32,
    seed: f64,
    mode: u32,
    input_len: u32,
    t_ms: f64,
) -> i32 {
    use pnp_prover::v2::resume::{Checkpoint, Session};
    use pnp_store::{CheckpointJournal, SealedState};
    let seed = seed as u64;
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    if !(ram_tier.is_finite() && ram_tier >= 0.0)
        || !(budget_bytes.is_finite() && budget_bytes >= 0.0)
    {
        return fail(err::BAD_JSON, "pnp-wasm: bad tier or budget");
    }
    let (session_key, witness, rng_seed): ([u8; 32], Vec<u8>, [u8; 32]) = {
        let input = lock(&INPUT);
        let need = match mode {
            resumable::GOLDEN => 32,
            resumable::INPUT => 64 + entry.bytes,
            _ => return fail(err::BAD_WITNESS, "pnp-wasm: unknown resumable mode"),
        };
        if input_len as usize != need || input.len() < input_len as usize {
            return fail(
                err::BAD_WITNESS,
                format!("pnp-wasm: expected {need} input bytes"),
            );
        }
        let session_key: [u8; 32] = input[..32].try_into().unwrap();
        match mode {
            resumable::GOLDEN => {
                let Some(w) = lock(&GOLDEN)
                    .iter()
                    .find(|(k, _)| *k == (entry.bytes as u32, seed))
                    .map(|(_, w)| w.clone())
                else {
                    return fail(err::BAD_WITNESS, "pnp-wasm: no golden witness kept for these bytes and seed; call pnpw_golden_key_write first");
                };
                (
                    session_key,
                    w,
                    ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15).get_seed(),
                )
            }
            _ => (
                session_key,
                input[64..input_len as usize].to_vec(),
                input[32..64].try_into().unwrap(),
            ),
        }
    };
    crate::cancel::arm();
    crate::progress::arm();
    let Some(srs_src) = lock(&SRSS).get(srs).cloned() else {
        return err::BAD_HANDLE;
    };
    let budget = Budget {
        resident_bytes: if budget_bytes == 0.0 {
            u64::MAX
        } else {
            budget_bytes as u64
        },
        threads: if threads == 0 {
            crate::threads::pnpw_threads() as usize
        } else {
            threads as usize
        },
    };
    let ram_tier = ram_tier as u64;
    crate::progress::plan(&entry.head, &budget, ram_tier);
    let witness_digest = resume_witness_digest(&session_key, &witness);
    let key_digest = entry.digest;

    // The set: the journal's newest record, if it is this key index's and
    // this witness's, reopens the sealed scratch at its state; else fresh.
    // The set's policy: the session key the input carries, or
    // plain when the instance says so.
    let set_sealing = match scratch_sealing() {
        Sealing::Plain => Sealing::Plain,
        _ => Sealing::Key(SealKey::new(session_key)),
    };
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    let open = || -> io::Result<(Option<Checkpoint>, Arc<HostTier>, Store<F>, CheckpointJournal<Arc<dyn Blob>>, Option<String>)> {
        let mut journal = CheckpointJournal::open_with_key(host_store_blob(journal_id)?, set_sealing.key().map(SealKey::as_bytes), host_entropy)?;
        let mut discarded = None;
        if let Some(env) = journal.read_latest()? {
            let r = (|| -> Result<(Checkpoint, Arc<HostTier>, Store<F>), String> {
                let (state, used) = SealedState::decode(&env).map_err(|e| e.to_string())?;
                let cp = Checkpoint::decode(&env[used..]).map_err(|e| e.to_string())?;
                if cp.key_digest != key_digest || cp.witness_digest != witness_digest {
                    return Err("another key index or witness".into());
                }
                let blob = host_store_blob(scratch_id).map_err(|e| e.to_string())?;
                let scratch = Scratch::reopen(blob, &set_sealing, &state, host_entropy).map_err(|e| format!("sealed scratch: {e}"))?;
                let tier = Arc::new(TieredBlob::write_through(scratch, ram_tier).map_err(|e| e.to_string())?);
                let store = Store::<F>::open(Box::new(tier.clone()), &cp.layout()).map_err(|e| format!("store: {e}"))?;
                Ok((cp, tier, store))
            })();
            match r {
                Ok((cp, tier, store)) => return Ok((Some(cp), tier, store, journal, None)),
                Err(why) => discarded = Some(why),
            }
        }
        journal.clear()?;
        let blob = host_store_blob(scratch_id)?;
        let scratch = Scratch::open(blob, &set_sealing, host_entropy)?;
        let tier = Arc::new(TieredBlob::write_through(scratch, ram_tier)?);
        let store = Store::<F>::new(Box::new(tier.clone()));
        Ok((None, tier, store, journal, discarded))
    };
    let (record, tier, store, journal, discarded) = match open() {
        Ok(o) => o,
        Err(e) => {
            crate::progress::finish();
            return fail(codes::STORE, e);
        }
    };
    let resumed_from = record.as_ref().map(|cp| (cp.phase, cp.step));
    let bytes = entry.bytes;
    let k = entry.k;
    let mut sink = ResumeSink {
        tier: tier.clone(),
        journal,
    };
    let mut stats = None;
    let rc = run_journalled(bytes as u32, seed, 0, 0, k as u16, t_ms, || {
        let mut session = Session::new(&mut sink, rng_seed, key_digest, witness_digest);
        if let Some(cp) = record {
            session = session.resuming(cp);
        }
        let r = if mode == resumable::GOLDEN {
            let mut rng = ChaCha8Rng::from_seed(rng_seed);
            prove_paged_sha_resumable(
                &entry,
                &srs_src,
                &store,
                &budget,
                &witness,
                &mut rng,
                &mut session,
            )
        } else {
            let mut rng = ChaCha20Rng::from_seed(rng_seed);
            prove_paged_sha_resumable(
                &entry,
                &srs_src,
                &store,
                &budget,
                &witness,
                &mut rng,
                &mut session,
            )
        };
        stats = Some(session.stats.clone());
        match r {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                *lock(&LAST_ERROR) = e;
                None
            }
        }
    });
    crate::progress::finish();
    let (r, w) = store.io_bytes();
    let split = store.io_split().unwrap_or_default();
    let st = stats.unwrap_or_default();
    *lock(&LAST_RESUME) = format!(
        "{{\"resumed_from_phase\":{},\"resumed_from_phase_id\":{},\"resumed_from_step\":{},\"checkpoints\":{},\"tier_flushed\":{},\"discarded\":{},\"bytes\":{},\"high_water\":{},\"reserved\":{},\"io_read\":{},\"io_written\":{},\"ram_tier\":{},\"ram_bytes\":{},\"ram_read\":{},\"ram_written\":{},\"disk_read\":{},\"disk_written\":{}}}",
        resumed_from.map_or("null".to_string(), |(p, _)| format!("{:?}", p.name())),
        resumed_from.map_or("null".to_string(), |(p, _)| p.id().to_string()),
        resumed_from.map_or("null".to_string(), |(_, s)| s.to_string()),
        st.checkpoints,
        tier.flushed_bytes(),
        discarded.map_or("null".to_string(), |d| format!("{:?}", d)),
        store.bytes(),
        store.high_water(),
        store.reserved(),
        r,
        w,
        tier.ram_cap(),
        tier.ram_bytes(),
        split.ram_read,
        split.ram_written,
        split.disk_read,
        split.disk_written,
    );
    if rc >= 0 {
        // The proof is out: nothing to resume. The blobs are cleared, not
        // closed — the host owns the handles.
        let _ = sink.journal.clear();
        drop(store);
        if let Ok(blob) = host_store_blob(scratch_id) {
            let _ = blob.set_len(0);
        }
    }
    rc
}

/// [`prove_paged_sha`] under a session.
#[cfg(feature = "stand")]
fn prove_paged_sha_resumable<R: pnp_prover::v2::resume::ResumableRng>(
    entry: &KeyEntry,
    srs: &SrsSource,
    scratch: &Store<F>,
    budget: &Budget,
    witness: &[u8],
    rng: &mut R,
    session: &mut pnp_prover::v2::resume::Session<'_>,
) -> Result<Vec<u8>, String> {
    debug_assert_eq!(entry.kind, Kind::ShaDyn);
    let relation = ShaPreImageDyn { bytes: entry.bytes };
    let instance: [u8; 32] = sha256(witness);
    let circuit = MidnightCircuit::new(
        &relation,
        Value::known(instance),
        Value::known(witness.to_vec()),
        Some(entry.k),
    );
    let com_inst = <ShaPreImageDyn as Relation>::format_committed_instances(&witness.to_vec());
    let pi = <ShaPreImageDyn as Relation>::format_instance(&instance)
        .map_err(|e| format!("instance: {e:?}"))?;
    let mut t = CircuitTranscript::<blake2b_simd::State>::init();
    pnp_prover::v2::prove_paged_resumable(
        srs,
        &entry.head,
        &entry.store,
        scratch,
        budget,
        &circuit,
        1,
        &[&com_inst[..], &pi[..]],
        &mut t,
        rng,
        session,
    )
    .map_err(|e| format!("prove_paged_resumable: {e}"))?;
    Ok(t.finalize())
}

/// What the last [`pnpw_prove_paged_resumable`] did, as JSON in the result
/// buffer: `{"resumed_from_phase","resumed_from_phase_id","resumed_from_step",
/// "checkpoints","tier_flushed","discarded",` and the store's counters as
/// [`pnpw_store_stats`] reports them`}`. `resumed_from_phase` is `null` for
/// a proof that ran from the start. Returns the length.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_resume_stats() -> i32 {
    let s = lock(&LAST_RESUME).clone();
    if s.is_empty() {
        return fail(err::BAD_HANDLE, "pnp-wasm: no resumable proof has run");
    }
    publish(s);
    lock(&crate::RESULT).len() as i32
}
