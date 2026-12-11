//! The host interface: everything `pnp-tx` needs from the platform, behind
//! one trait.
//!
//! The trait covers what is a property of the platform and not of the proof.
//! The same `Prover` therefore runs on two kinds of platform, with the same
//! walk, the same paged contexts, the same `PnpProvider` and the same bytes:
//!
//! * where there are files, OS threads and `flock` ([`NativeHost`]);
//! * where there are OPFS blobs that the loader opened, one thread, and a
//!   poll that computes (the `OpfsHost` of `pnp-wasm`).
//!
//! # The shape
//!
//! The trait is **object-safe**, and a `Prover` holds an `Arc<dyn Host>`.
//! `Prover`, `Contexts`, `Context`, `Session` and `PnpProvider` keep their
//! names and shapes on every host. The blobs cross as `Box<dyn Blob>`, which
//! is what `pnp_store::Store` and `PagedSrs` take. The sealed and tiered
//! wrappers go over the box.
//!
//! The trait covers, by kind:
//!
//! * **Blobs.** The scratch, the key index (opened, created, committed or
//!   discarded), the head file, the index directory, and the scratch,
//!   journal, lock and kept proof of a resumable set: [`Host::scratch`],
//!   [`Host::index_open`], [`Host::index_create`], [`Host::index_commit`],
//!   [`Host::index_discard`], [`Host::set_open`], [`Host::set_exists`],
//!   [`Host::set_remove`].
//! * **The lock.** `libc::flock` natively: [`Host::set_lock`].
//! * **Threads.** One `Executor` per slot on a separate `std::thread`, the
//!   preparation pool and the deadline watchdog thread: [`Host::slots`],
//!   [`Host::run_blocking`], [`Host::deadline`].
//! * **The clock.** `std::time::Instant`, which does not exist on
//!   `wasm32-unknown-unknown`: [`Host::now_ms`].
//! * **Entropy.** `rand_core::OsRng`, whose wasm32 backend is a wasm-bindgen
//!   placeholder that the loader stubs: [`Host::entropy`].
//! * **The device.** `pnp_caps::Capabilities::probe` and the policy's
//!   reserve, `logical_cpus`, the native calibration and the overheads of the
//!   memory floor: [`Host::memory_budget`], [`Host::max_slots`],
//!   [`Host::calibration`], [`Host::floor_overheads`].
//!
//! Two more are items of this module, outside the trait:
//!
//! * **The pause.**
//!   `execution::{pause, resume, is_paused, wake_parked, reset_pause, paused_ms}`
//!   are absent on wasm32, and [`park`] wraps them. It is a thin wrapper and
//!   not a host policy: the pause is process-wide by design.
//! * **Blocking on the walk.** `pollster::block_on` parks the thread, which a
//!   wasm32 build without atomics cannot do. [`block_on`] is pollster
//!   natively, and a poll loop with a no-op waker on wasm32. Every future is
//!   ready when polled there, because the provider computes inside the poll.
//!   The `drive` function of `pnp-tx-host` established this model.
//!
//! The key source keeps the `.prover` stream and the SRS
//! ([`KeySource::srs_blob`](crate::KeySource::srs_blob)). The host's rule
//! determines where a key index lives, given the key ([`ProverKey::path`]).
//!
//! # `NativeHost`
//!
//! The native host provides the temporary file in the scratch directory,
//! `pnp-key-index/` beside the artefact with its fallback, the `.head.tmp`
//! and rename, the `flock`, one executor thread per slot and the watchdog.
//! `tests/tx.rs` of the FFI and the `gate3` test of `pnp-proof-server`
//! exercise it.

use std::{any::Any, future::Future, io, sync::Arc, time::Duration};

use pnp_accel_core::{execution::CancelToken, pool::PowerMode};
use pnp_admit::Calibration;
use pnp_keygen::v1::KeyHead;
use pnp_store::{Blob, ColId, ColumnLayout, FloorOverheads};

#[cfg(target_arch = "wasm32")]
use crate::Kind;
use crate::{context::Proved, exec::Submitted, keys::ProverKey, plan::BudgetSource, TxError};

/// A part of a resumable proof's set (`resume.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetPart {
    /// The named, sealed scratch the proof runs on.
    Scratch,
    /// The two-slot checkpoint journal.
    Journal,
    /// The finished proof's record, kept for a call after a kill.
    Proof,
    /// The lock's own file (natively; taken through [`Host::set_lock`],
    /// removed with the running parts).
    Lock,
}

impl SetPart {
    /// The file extension natively.
    pub fn ext(self) -> &'static str {
        match self {
            SetPart::Scratch => "scratch",
            SetPart::Journal => "journal",
            SetPart::Proof => "proof",
            SetPart::Lock => "lock",
        }
    }
}

/// The lock of a set, held while its proof runs.
///
/// Natively it is `flock` on the lock file. On OPFS it is a unit, because the
/// sync access handle is exclusive already: Chrome grants one
/// `FileSystemSyncAccessHandle` per file, so a second worker cannot open the
/// journal of the pool at all.
pub struct Lock(#[allow(dead_code)] Box<dyn Any + Send + Sync>);

impl Lock {
    pub fn new(held: impl Any + Send + Sync) -> Lock {
        Lock(Box::new(held))
    }
}

/// Where the job of a proof runs.
///
/// Natively there are `c` executors behind a queue (`exec::Slots`). On wasm32
/// the job runs inline (the `InlineSlots` of `pnp-wasm`): the poll computes
/// one proof at a time, and the rayon pool of the threads build runs inside
/// it.
pub trait ProofSlots: Send + Sync {
    /// Queue `job`; the future resolves to its result, `Kind::Cancelled`
    /// when the token was set before it started.
    fn submit(
        &self,
        job: Box<dyn FnOnce() -> Result<Proved, TxError> + Send + 'static>,
    ) -> Submitted<Proved>;
    /// [`submit`](Self::submit) with the modelled cost of the job
    /// (`Assigned::wall_ms`).
    ///
    /// A host with a real queue runs the costliest queued job first
    /// (`exec.rs`). A host that runs the job inside `submit` (wasm32) ignores
    /// the cost, as this default does.
    fn submit_at(
        &self,
        job: Box<dyn FnOnce() -> Result<Proved, TxError> + Send + 'static>,
        cost_ms: u64,
    ) -> Submitted<Proved> {
        let _ = cost_ms;
        self.submit(job)
    }
    /// Tells the host that the walk has submitted its burst: its future
    /// first returned `Pending`.
    ///
    /// A host that held the queue to order it may now start. This default
    /// does nothing, for a host that holds nothing.
    fn release(&self) {}
    fn count(&self) -> usize;
    fn threads_per_slot(&self) -> usize;
    fn token(&self) -> &CancelToken;
}

/// A deadline armed for a call (`Options::deadline`).
///
/// Natively it is a watchdog thread. On wasm32 there is none: the loader's
/// cell is the deadline, a cancel that a clock sets and the same import
/// reads.
pub trait Deadline: Send {
    /// Whether it fired (the token was set by this deadline).
    fn has_fired(&self) -> bool;
    /// Stop it; whether it had fired.
    fn disarm(self: Box<Self>) -> bool;
}

/// The host: what the platform gives the prover.
pub trait Host: Send + Sync + 'static {
    // -- blobs ----------------------------------------------------------------

    /// A fresh, empty scratch blob for one proof.
    ///
    /// Natively it is a temporary file in the scratch directory, unlinked
    /// when dropped. In the browser it is the pool's scratch slot, truncated.
    /// The code that takes the blob seals and tiers it.
    fn scratch(&self) -> Result<Box<dyn Blob>, TxError>;

    /// The key index of `digest` that an earlier install left, or `None`.
    ///
    /// The index comes as its head bytes ([`encode_head`]) and the index
    /// blob. Where the index lives depends on what `key` is: the index of a
    /// file lives beside the file, and the index of bytes or of a blob lives
    /// where the host's rule puts it. `Err` is for an index that is there and
    /// unreadable.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    fn index_open(
        &self,
        key: &ProverKey,
        digest: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, Box<dyn Blob>)>, TxError>;

    /// A fresh, truncated index blob for `digest`, to install into.
    fn index_create(&self, key: &ProverKey, digest: &[u8; 32]) -> Result<Box<dyn Blob>, TxError>;

    /// Keeps `head` beside an index that is installed and flushed, so that
    /// [`index_open`](Self::index_open) finds both.
    ///
    /// Natively the write is atomic: `.head.tmp`, then a rename.
    fn index_commit(&self, key: &ProverKey, digest: &[u8; 32], head: &[u8]) -> Result<(), TxError>;

    /// Remove an index that is unusable or half-installed.
    fn index_discard(&self, key: &ProverKey, digest: &[u8; 32]);

    /// Hold the key index of `digest` from the first look at it to its
    /// commit, so that two provers do not reopen, install or discard the
    /// same index at once; released when the returned value is dropped.
    /// Natively it is a file lock beside the index
    /// (`pnp_keygen::index_sweep::lock`), which every native path that
    /// writes an index takes; a host whose index store has one owner holds
    /// nothing.
    fn index_lock(
        &self,
        _key: &ProverKey,
        _digest: &[u8; 32],
    ) -> Result<Box<dyn std::any::Any>, TxError> {
        Ok(Box::new(()))
    }

    /// The directory where this host keeps the record of a key file's digest
    /// when the record must not go beside the file.
    ///
    /// That is the case for an artefact whose directory cannot be written (an
    /// application bundle) and for every file the application supplied
    /// ([`ProverKey::Supplied`]). With the record, a later open reads the
    /// digest and does not stream the key again. `None` means the host has no
    /// such directory.
    fn key_records_dir(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Sweep what keys no longer there and processes that are gone left in
    /// the host's scratch directory (`resume::sweep_scratch_due`): what a
    /// call does as it opens a key's context, never removing the index of
    /// `opening`, that key's digest. Nothing by default.
    fn sweep_scratch(&self, opening: &[u8; 32]) {
        let _ = opening;
    }

    /// Mark the index of `key` (`digest`) as used now: a context the host's
    /// prover holds is used without being reopened. Nothing by default.
    fn index_touch(&self, key: &ProverKey, digest: &[u8; 32]) {
        let _ = (key, digest);
    }

    // -- a resumable set --------------------------------------------------------

    /// One part of the set named `set` (`resume::ProofSet`), created if
    /// absent, truncated when asked.
    fn set_open(&self, set: &str, part: SetPart, truncate: bool) -> Result<Box<dyn Blob>, TxError>;
    fn set_exists(&self, set: &str, part: SetPart) -> bool;
    fn set_remove(&self, set: &str, part: SetPart);
    /// Take the set's lock, exclusive, for the proof.
    fn set_lock(&self, set: &str) -> Result<Lock, TxError>;

    // -- running ----------------------------------------------------------------

    /// Runs `job` to completion under `token` on a pool of `threads`.
    ///
    /// The job is the check, the warm-up and the plan. A cancel, a deadline
    /// and a pause therefore reach a first-ever key index install as they
    /// reach a proof. The result is `Kind::Cancelled` when the token unwound
    /// the job.
    fn run_blocking(
        &self,
        threads: usize,
        mode: PowerMode,
        token: &CancelToken,
        job: &mut (dyn FnMut() + Send),
    ) -> Result<(), TxError>;

    /// The slots the proofs of one call are submitted to.
    fn slots(
        &self,
        count: usize,
        threads_per_slot: usize,
        mode: PowerMode,
        token: CancelToken,
    ) -> Result<Arc<dyn ProofSlots>, TxError>;

    /// Arms a deadline that sets `token` after `after`.
    ///
    /// `None` is returned where the host has no clock to arm (wasm32).
    fn deadline(&self, token: &CancelToken, after: Duration) -> Option<Box<dyn Deadline>>;

    // -- the platform ------------------------------------------------------------

    /// Fill `buf` from the platform CSPRNG (the root seed, the sealing
    /// keys, the session ids), or fail: no fallback.
    fn entropy(&self, buf: &mut [u8]) -> io::Result<()>;

    /// A monotonic clock in milliseconds from any epoch.
    fn now_ms(&self) -> u64;

    /// The memory budget the call runs under.
    ///
    /// Where the host can read the device, it is `min(device, caller)`
    /// (`plan::total_budget`). Where it cannot, it is `caller`, or the
    /// assumed 256 MiB when there is none.
    fn memory_budget(&self, caller: Option<u64>) -> (u64, BudgetSource, Option<u64>);

    /// The most proofs in flight at once this host can run: one per
    /// logical CPU natively, one on wasm32.
    fn max_slots(&self) -> usize;

    /// The admission model's calibration for this host.
    fn calibration(&self) -> Calibration;

    /// The overheads of the memory floor, for `Budget::split_with`.
    fn floor_overheads(&self) -> FloorOverheads;
}

// ---------------------------------------------------------------------------
// The head codec: one format with the FFI and pnp-artefacts.
// ---------------------------------------------------------------------------

/// The magic and format of the head file
/// (`pnp_keygen::index::KEY_INDEX_MAGIC`), as `pnp_artefacts::index` and
/// `pnp-ffi` write it.
///
/// A head of another format decodes as an error, and the key index is then
/// installed again.
pub const HEAD_MAGIC: &[u8; 8] = pnp_keygen::index::KEY_INDEX_MAGIC;

/// Encodes the head that is kept beside a key index.
///
/// The encoding is that of `pnp_artefacts::index::encode_head` and of
/// `write_index_head` in `pnp-ffi/src/paged.rs`: the magic, the digest of the
/// artefact, `k`, the layout of the store and the four id vectors of the
/// head. The Lagrange id of a fixed column is `pnp_keygen::index::ABSENT`
/// where the index holds none.
///
/// The bytes equal those of the artefacts crate, and
/// `tests::head_codec_is_pnp_artefacts` pins that natively. The function is
/// here because that crate is native-only, and the wasm host writes the same
/// bytes into its pool slot.
pub fn encode_head(digest: &[u8; 32], k: u32, layout: &[ColumnLayout], head: &KeyHead) -> Vec<u8> {
    fn put_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn put_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn put_raws(out: &mut Vec<u8>, raws: &[u32]) {
        put_u32(out, raws.len() as u32);
        for &r in raws {
            put_u32(out, r);
        }
    }
    fn put_ids(out: &mut Vec<u8>, ids: &[ColId]) {
        put_raws(out, &ids.iter().map(|c| c.raw()).collect::<Vec<_>>());
    }
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(HEAD_MAGIC);
    out.extend_from_slice(digest);
    put_u32(&mut out, k);
    put_u32(&mut out, layout.len() as u32);
    for l in layout {
        let (id, off, len, extent) = l.to_raw();
        put_u32(&mut out, id);
        put_u64(&mut out, off);
        put_u64(&mut out, len as u64);
        put_u64(&mut out, extent as u64);
    }
    put_raws(
        &mut out,
        &pnp_keygen::index::raw_lagrange_ids(&head.fixed_lagrange),
    );
    put_ids(&mut out, &head.fixed_coeff);
    put_ids(&mut out, &head.perm_lagrange);
    put_ids(&mut out, &head.perm_coeff);
    // The class forms, when there are any: a count, then each vector.
    if !head.fixed_class.is_empty() || !head.perm_class.is_empty() {
        put_u32(
            &mut out,
            (head.fixed_class.len() + head.perm_class.len()) as u32,
        );
        for ids in head.fixed_class.iter().chain(head.perm_class.iter()) {
            put_ids(&mut out, ids);
        }
    }
    out
}

/// What a head holds beside the index.
pub struct HeadFile {
    pub layout: Vec<ColumnLayout>,
    /// `None` where the index holds no Lagrange form of the column.
    pub fixed_lagrange: Vec<Option<ColId>>,
    pub fixed_coeff: Vec<ColId>,
    pub perm_lagrange: Vec<ColId>,
    pub perm_coeff: Vec<ColId>,
    /// The class forms' ids (`Forms::WithClasses`): the fixed columns'
    /// `c` vectors, then the permutation columns'; empty otherwise, and
    /// absent from a head written before them.
    pub class_ids: Vec<Vec<ColId>>,
}

/// Decodes a head written for `digest` and `k`.
///
/// Any mismatch is `InvalidData`, and the key index is then installed again.
/// This is the inverse of [`encode_head`], and it reads a head as
/// `pnp_artefacts::index::decode_head` does.
pub fn decode_head(bytes: &[u8], digest: &[u8; 32], k: u32) -> io::Result<HeadFile> {
    struct Cursor<'a>(&'a [u8]);
    impl Cursor<'_> {
        fn bad(what: &str) -> io::Error {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("key index head: {what}"),
            )
        }
        fn take(&mut self, n: usize) -> io::Result<&[u8]> {
            if self.0.len() < n {
                return Err(Self::bad("truncated"));
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn u32(&mut self) -> io::Result<u32> {
            Ok(u32::from_le_bytes(
                self.take(4)?.try_into().expect("4 bytes"),
            ))
        }
        fn u64(&mut self) -> io::Result<u64> {
            Ok(u64::from_le_bytes(
                self.take(8)?.try_into().expect("8 bytes"),
            ))
        }
        fn raws(&mut self) -> io::Result<Vec<u32>> {
            let n = self.u32()? as usize;
            if n > 1 << 16 {
                return Err(Self::bad("absurd column count"));
            }
            (0..n).map(|_| self.u32()).collect()
        }
        fn ids(&mut self) -> io::Result<Vec<ColId>> {
            Ok(self.raws()?.into_iter().map(ColId::from_raw).collect())
        }
    }
    let mut c = Cursor(bytes);
    if c.take(8)? != HEAD_MAGIC {
        return Err(Cursor::bad("not a head file"));
    }
    if c.take(32)? != digest {
        return Err(Cursor::bad("another artefact's index"));
    }
    if c.u32()? != k {
        return Err(Cursor::bad("another k"));
    }
    let count = c.u32()? as usize;
    if count > 1 << 16 {
        return Err(Cursor::bad("absurd column count"));
    }
    let mut layout = Vec::with_capacity(count);
    for _ in 0..count {
        let id = c.u32()?;
        let off = c.u64()?;
        let len = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column length"))?;
        let extent = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column extent"))?;
        layout.push(ColumnLayout::from_raw(id, off, len, extent));
    }
    let fixed_lagrange = pnp_keygen::index::lagrange_ids_from_raw(&c.raws()?);
    let fixed_coeff = c.ids()?;
    let perm_lagrange = c.ids()?;
    let perm_coeff = c.ids()?;
    let mut class_ids = Vec::new();
    if !c.0.is_empty() {
        let m = c.u32()? as usize;
        if m > 64 {
            return Err(Cursor::bad("absurd class count"));
        }
        for _ in 0..m {
            class_ids.push(c.ids()?);
        }
    }
    if !c.0.is_empty() {
        return Err(Cursor::bad("trailing bytes"));
    }
    Ok(HeadFile {
        layout,
        fixed_lagrange,
        fixed_coeff,
        perm_lagrange,
        perm_coeff,
        class_ids,
    })
}

/// The hex of a digest, as the index files are named.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Blocking on the walk, and the pause shim
// ---------------------------------------------------------------------------

/// Drives the walk to completion on this thread.
///
/// Natively this is `pollster`. The providers await oneshots that the slot
/// threads fill, and the waker unparks this thread.
///
/// On wasm32 it is a bounded poll loop with a no-op waker. Every provider
/// computes inside `poll`, so `join_all` settles in one poll. This is the
/// model that `pnp-tx-host::drive` established for the interim provider. A
/// future that stays pending is reported as an error, and the loop does not
/// spin on it.
pub fn block_on<F: Future>(fut: F) -> Result<F::Output, TxError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(pollster::block_on(fut))
    }
    #[cfg(target_arch = "wasm32")]
    {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: the vtable's functions ignore the pointer and never free.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        for _ in 0..1_000_000u32 {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return Ok(v);
            }
        }
        Err(TxError::new(
            Kind::Io,
            "the walk's provider never became ready",
        ))
    }
}

/// The process-wide pause (`pnp_accel_core::execution`'s park),
/// which wasm32 does not have: a worker in a background tab keeps running
/// (the pause does not apply there), so every function here is a no-op there.
pub mod park {
    /// Park every proof in flight at its next checkpoint. `true` when it
    /// was not already requested.
    pub fn pause() -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            pnp_accel_core::execution::pause()
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }
    /// Release the parked proofs. `true` when a pause was on.
    pub fn resume() -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            pnp_accel_core::execution::resume()
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }
    pub fn is_paused() -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            pnp_accel_core::execution::is_paused()
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }
    /// Wake the parked threads so each re-reads the token.
    pub fn wake() {
        #[cfg(not(target_arch = "wasm32"))]
        pnp_accel_core::execution::wake_parked();
    }
    /// Clear the pause state at a call's boundary.
    pub fn reset() {
        #[cfg(not(target_arch = "wasm32"))]
        pnp_accel_core::execution::reset_pause();
    }
    /// Milliseconds the current (or last) job spent parked.
    pub fn paused_ms() -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            pnp_accel_core::execution::paused_ms()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }
}

// ---------------------------------------------------------------------------
// NativeHost
// ---------------------------------------------------------------------------

/// The scratch directory of a prover or context given none: `<name>-<uid>`
/// under the process's temp directory (`pnp-tx-<uid>` for a transaction
/// prover, `pnp-scratch-<uid>` for a paged context), which the host makes
/// the user's own ([`private_dir`]). On Linux the temp directory is the
/// shared `/tmp`, where another user could otherwise own the directory, or
/// leave links, under a name the prover writes.
#[cfg(not(target_arch = "wasm32"))]
pub fn default_scratch_dir(name: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        // SAFETY: getuid cannot fail and has no memory effects.
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir().join(format!("{name}-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join(name)
    }
}

/// `dir` made, or found, as this user's own directory with no access for
/// anyone else (mode 0700); a directory of that name that is a link, or
/// another user's, is refused.
#[cfg(not(target_arch = "wasm32"))]
pub fn private_dir(dir: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        // SAFETY: getuid cannot fail and has no memory effects.
        let uid = unsafe { libc::getuid() };
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let md = std::fs::symlink_metadata(dir)?;
        if !md.is_dir() || md.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: not this user's own directory", dir.display()),
            ));
        }
        if md.mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::{
        fs::{File, OpenOptions},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Condvar, Mutex,
        },
        time::{Duration, Instant},
    };

    use pnp_accel_core::{
        execution::{CancelToken, Executor},
        pool::PowerMode,
    };
    use pnp_admit::Calibration;
    use pnp_store::{Blob, FileBlob, FloorOverheads};

    use super::{Deadline, Host, Lock, ProofSlots, SetPart};
    use crate::{exec::Slots, keys::ProverKey, plan::BudgetSource, Kind, TxError};

    /// The native host: files under the scratch directory, the key index
    /// beside the artefact, OS threads, `flock`, `Instant`, `OsRng` and
    /// `pnp-caps`.
    pub struct NativeHost {
        scratch_dir: PathBuf,
        anchor: Instant,
        /// Over the default scratch directory ([`super::default_scratch_dir`])
        /// and it is not this user's own: why. Nothing is written there.
        unusable: Option<String>,
    }

    impl NativeHost {
        /// Over `scratch_dir`: every proof's sealed scratch, a bytes-backed
        /// key's index (under `pnp-key-index/`) and the resumable sets go
        /// there.
        ///
        /// The default directory ([`super::default_scratch_dir`]`("pnp-tx")`,
        /// what a prover given none gets) is made the user's own, mode
        /// 0700, here; when it is another user's, every call that would
        /// write there fails (`Kind::Io`) and nothing is written.
        pub fn new(scratch_dir: impl Into<PathBuf>) -> NativeHost {
            let scratch_dir = scratch_dir.into();
            let unusable = (scratch_dir == super::default_scratch_dir("pnp-tx"))
                .then(|| super::private_dir(&scratch_dir).err())
                .flatten()
                .map(|e| format!("{}: {e}", scratch_dir.display()));
            NativeHost {
                scratch_dir,
                anchor: Instant::now(),
                unusable,
            }
        }

        /// The scratch directory, there and usable.
        fn ready(&self) -> Result<(), TxError> {
            if let Some(why) = &self.unusable {
                return Err(TxError::new(Kind::Io, why.clone()));
            }
            std::fs::create_dir_all(&self.scratch_dir)
                .map_err(|e| Self::io(&self.scratch_dir.display().to_string(), e))
        }

        pub fn scratch_dir(&self) -> &Path {
            &self.scratch_dir
        }

        fn io(what: &str, e: io::Error) -> TxError {
            TxError::new(Kind::Io, format!("{what}: {e}"))
        }

        /// The index directory for `key`: `pnp-key-index/` beside a
        /// file-backed artefact when that directory can be written; under
        /// the scratch directory otherwise, for bytes, and always for a
        /// file the caller supplied, beside which nothing is written
        /// (`context.rs` at HEAD 28bda54, lines 321–331).
        fn index_dir(&self, key: &ProverKey) -> Result<PathBuf, TxError> {
            self.ready()?;
            let mut dir = match key {
                ProverKey::File(p) => pnp_artefacts::index::index_dir_beside(p),
                _ => self.scratch_dir.join("pnp-key-index"),
            };
            if std::fs::create_dir_all(&dir).is_err() {
                dir = self.scratch_dir.join("pnp-key-index");
                std::fs::create_dir_all(&dir)
                    .map_err(|e| Self::io(&dir.display().to_string(), e))?;
            }
            Ok(dir)
        }

        fn index_paths(
            &self,
            key: &ProverKey,
            digest: &[u8; 32],
        ) -> Result<(PathBuf, PathBuf), TxError> {
            Ok(pnp_artefacts::index::index_paths(
                &self.index_dir(key)?,
                digest,
            ))
        }

        fn set_path(&self, set: &str, part: SetPart) -> PathBuf {
            self.scratch_dir.join(format!("{set}.{}", part.ext()))
        }

        fn open_rw(path: &Path, truncate: bool) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(truncate)
                .open(path)
        }
    }

    impl Host for NativeHost {
        fn scratch(&self) -> Result<Box<dyn Blob>, TxError> {
            self.ready()?;
            Ok(Box::new(
                FileBlob::temp_in(&self.scratch_dir).map_err(|e| Self::io("scratch", e))?,
            ))
        }

        fn index_open(
            &self,
            key: &ProverKey,
            digest: &[u8; 32],
        ) -> Result<Option<(Vec<u8>, Box<dyn Blob>)>, TxError> {
            let (index_path, head_path) = self.index_paths(key, digest)?;
            if !(index_path.is_file() && head_path.is_file()) {
                return Ok(None);
            }
            let bad =
                |what: String| TxError::new(Kind::Io, format!("{}: {what}", index_path.display()));
            let mut bytes = Vec::new();
            File::open(&head_path)
                .and_then(|f| f.take(1 << 24).read_to_end(&mut bytes))
                .map_err(|e| bad(format!("read head: {e}")))?;
            let blob = FileBlob::open(&index_path).map_err(|e| bad(format!("open index: {e}")))?;
            // Used now: the sweep keeps an index by its last use.
            pnp_keygen::index_sweep::touch(&head_path);
            Ok(Some((bytes, Box::new(blob))))
        }

        fn index_create(
            &self,
            key: &ProverKey,
            digest: &[u8; 32],
        ) -> Result<Box<dyn Blob>, TxError> {
            let (index_path, _) = self.index_paths(key, digest)?;
            let io_at =
                |e: io::Error| TxError::new(Kind::Io, format!("{}: {e}", index_path.display()));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&index_path)
                .map_err(io_at)?;
            Ok(Box::new(FileBlob::from_file(file).map_err(io_at)?))
        }

        fn index_commit(
            &self,
            key: &ProverKey,
            digest: &[u8; 32],
            head: &[u8],
        ) -> Result<(), TxError> {
            let (_, head_path) = self.index_paths(key, digest)?;
            let tmp = head_path.with_extension("head.tmp");
            let io_at = |p: &Path| {
                let p = p.display().to_string();
                move |e: io::Error| TxError::new(Kind::Io, format!("{p}: {e}"))
            };
            {
                let mut f = File::create(&tmp).map_err(io_at(&tmp))?;
                f.write_all(head).map_err(io_at(&tmp))?;
                f.sync_all().map_err(io_at(&tmp))?;
            }
            std::fs::rename(&tmp, &head_path).map_err(io_at(&head_path))
        }

        fn index_discard(&self, key: &ProverKey, digest: &[u8; 32]) {
            if let Ok((index_path, head_path)) = self.index_paths(key, digest) {
                let _ = std::fs::remove_file(&head_path);
                let _ = std::fs::remove_file(&index_path);
            }
        }

        fn index_lock(
            &self,
            key: &ProverKey,
            digest: &[u8; 32],
        ) -> Result<Box<dyn std::any::Any>, TxError> {
            let dir = self.index_dir(key)?;
            let lock = pnp_keygen::index_sweep::lock(&dir, digest)
                .map_err(|e| Self::io(&dir.display().to_string(), e))?;
            Ok(Box::new(lock))
        }

        /// `pnp-key-index/` under the scratch directory: where an
        /// unwritable artefact's index already falls back to, so a record
        /// sits beside the index it names.
        fn key_records_dir(&self) -> Option<PathBuf> {
            self.unusable
                .is_none()
                .then(|| self.scratch_dir.join("pnp-key-index"))
        }

        /// At most once a day (`resume::sweep_scratch_due`): from
        /// `pnp-key-index/`, an index no unchanged key file vouches for,
        /// unused for a week; from the scratch directory, the temp scratch
        /// files of processes that are gone.
        fn sweep_scratch(&self, opening: &[u8; 32]) {
            if self.unusable.is_none() {
                let _ = crate::resume::sweep_scratch_due(&self.scratch_dir, &[*opening]);
            }
        }

        fn index_touch(&self, key: &ProverKey, digest: &[u8; 32]) {
            if let Ok((_, head)) = self.index_paths(key, digest) {
                pnp_keygen::index_sweep::touch(&head);
            }
        }

        fn set_open(
            &self,
            set: &str,
            part: SetPart,
            truncate: bool,
        ) -> Result<Box<dyn Blob>, TxError> {
            let path = self.set_path(set, part);
            let io = |what: &str, e: io::Error| {
                TxError::new(Kind::Io, format!("resumable set {set}: {what}: {e}"))
            };
            self.ready()?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| io("dir", e))?;
            }
            let file = Self::open_rw(&path, truncate).map_err(|e| io(part.ext(), e))?;
            Ok(Box::new(
                FileBlob::from_file(file).map_err(|e| io(part.ext(), e))?,
            ))
        }

        fn set_exists(&self, set: &str, part: SetPart) -> bool {
            self.set_path(set, part).is_file()
        }

        fn set_remove(&self, set: &str, part: SetPart) {
            let _ = std::fs::remove_file(self.set_path(set, part));
        }

        /// `flock`, exclusive and non-blocking: a second proof on the same
        /// set — which the naming rules out within a call, and a
        /// concurrent call of the same transaction would attempt — is
        /// refused.
        fn set_lock(&self, set: &str) -> Result<Lock, TxError> {
            let path = self.set_path(set, SetPart::Lock);
            self.ready()?;
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let lock = Self::open_rw(&path, false)
                .map_err(|e| TxError::new(Kind::Io, format!("{}: {e}", path.display())))?;
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                // SAFETY: a valid descriptor; flock has no memory effects.
                let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc != 0 {
                    return Err(TxError::new(
                        Kind::Io,
                        format!(
                            "{}: another call holds this proof's resumable set",
                            path.display()
                        ),
                    ));
                }
            }
            Ok(Lock::new(lock))
        }

        fn run_blocking(
            &self,
            threads: usize,
            mode: PowerMode,
            token: &CancelToken,
            job: &mut (dyn FnMut() + Send),
        ) -> Result<(), TxError> {
            let prep = Executor::new(threads, mode)
                .map_err(|e| TxError::new(Kind::Io, format!("thread pool: {e}")))?;
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prep.run(token, job)));
            drop(prep);
            outcome.map_err(crate::exec::unwound)
        }

        fn slots(
            &self,
            count: usize,
            threads_per_slot: usize,
            mode: PowerMode,
            token: CancelToken,
        ) -> Result<Arc<dyn ProofSlots>, TxError> {
            Ok(Arc::new(Slots::new(count, threads_per_slot, mode, token)?))
        }

        fn deadline(&self, token: &CancelToken, after: Duration) -> Option<Box<dyn Deadline>> {
            Some(Box::new(Watchdog::arm(token.clone(), after)))
        }

        fn entropy(&self, buf: &mut [u8]) -> io::Result<()> {
            use rand_core::RngCore;
            rand_core::OsRng
                .try_fill_bytes(buf)
                .map_err(|e| io::Error::other(format!("csprng: {e}")))
        }

        fn now_ms(&self) -> u64 {
            self.anchor.elapsed().as_millis() as u64
        }

        fn memory_budget(&self, caller: Option<u64>) -> (u64, BudgetSource, Option<u64>) {
            crate::plan::total_budget(caller)
        }

        fn max_slots(&self) -> usize {
            pnp_accel_core::pool::logical_cpus().max(1)
        }

        fn calibration(&self) -> Calibration {
            Calibration::native()
        }

        fn floor_overheads(&self) -> FloorOverheads {
            FloorOverheads::native()
        }
    }

    /// A thread that sets the token when the deadline passes, unless
    /// disarmed (`transaction.rs` at HEAD 28bda54, lines 755–804).
    struct Watchdog {
        fired: Arc<AtomicBool>,
        stop: Arc<(Mutex<bool>, Condvar)>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Watchdog {
        fn arm(token: CancelToken, after: Duration) -> Watchdog {
            let fired = Arc::new(AtomicBool::new(false));
            let stop = Arc::new((Mutex::new(false), Condvar::new()));
            let (f, s) = (fired.clone(), stop.clone());
            let handle = std::thread::Builder::new()
                .name("pnp-tx-deadline".into())
                .spawn(move || {
                    let deadline = Instant::now() + after;
                    let mut done = s.0.lock().unwrap_or_else(|p| p.into_inner());
                    while !*done {
                        let now = Instant::now();
                        if now >= deadline {
                            f.store(true, Ordering::Release);
                            token.cancel();
                            super::park::wake();
                            return;
                        }
                        let (g, _) =
                            s.1.wait_timeout(done, deadline - now)
                                .unwrap_or_else(|p| p.into_inner());
                        done = g;
                    }
                })
                .ok();
            Watchdog {
                fired,
                stop,
                handle,
            }
        }
    }

    impl Deadline for Watchdog {
        fn has_fired(&self) -> bool {
            self.fired.load(Ordering::Acquire)
        }

        fn disarm(mut self: Box<Self>) -> bool {
            {
                let mut done = self.stop.0.lock().unwrap_or_else(|p| p.into_inner());
                *done = true;
            }
            self.stop.1.notify_all();
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            self.fired.load(Ordering::Acquire)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::NativeHost;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    /// The head codec here is the artefacts crate's, byte for byte: the
    /// wasm host writes these bytes into its pool slot and the native one
    /// beside the artefact, and `pnp_context_prepare` reopens either. The
    /// head is a deployed key's (its first kilobytes, streamed); skipped by
    /// name without the artefact cache.
    #[test]
    fn head_codec_is_pnp_artefacts() {
        use crate::keys::{CacheKeys, KeySource};
        let keys = CacheKeys::default();
        let Ok(Some(m)) = keys.material("midnight/dust/spend") else {
            eprintln!(
                "SKIP head_codec_is_pnp_artefacts: no dust/spend in {}",
                keys.dir.display()
            );
            return;
        };
        let ir = midnight_zkir::IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source[..]))
            .unwrap();
        let (mut head, _) = crate::context::read_key_head(&m.prover_key, &ir).unwrap();
        let ids =
            |from: u32, n: u32| -> Vec<ColId> { (from..from + n).map(ColId::from_raw).collect() };
        // The middle fixed column without its Lagrange form, as an index
        // holds a column only gates read.
        let lagrange = vec![Some(ColId::from_raw(0)), None, Some(ColId::from_raw(2))];
        head.fixed_lagrange = lagrange.clone();
        head.fixed_coeff = ids(3, 3);
        head.perm_lagrange = ids(6, 1);
        head.perm_coeff = Vec::new();
        let layout: Vec<ColumnLayout> = (0..7u32)
            .map(|i| {
                ColumnLayout::from_raw(
                    i,
                    i as u64 * 262_144,
                    8192,
                    if i % 2 == 0 { 8192 } else { 100 },
                )
            })
            .collect();
        let digest = [0x5au8; 32];
        let ours = encode_head(&digest, 13, &layout, &head);
        let theirs = pnp_artefacts::index::encode_head(&digest, 13, &layout, &head);
        assert_eq!(
            ours, theirs,
            "encode_head drifted from pnp_artefacts::index::encode_head"
        );
        let back = decode_head(&ours, &digest, 13).unwrap();
        assert_eq!(back.layout.len(), 7);
        assert_eq!(
            back.fixed_lagrange, lagrange,
            "an absent Lagrange id round-trips as absent"
        );
        assert_eq!(back.fixed_coeff, ids(3, 3));
        assert_eq!(back.perm_lagrange, ids(6, 1));
        assert!(back.perm_coeff.is_empty());
        let theirs_back = pnp_artefacts::index::decode_head(&ours, &digest, 13).unwrap();
        assert_eq!(theirs_back.layout, back.layout);
        assert_eq!(theirs_back.fixed_lagrange, lagrange);
        // A head of the format before (every Lagrange column named) is not
        // read as this one: the caller reinstalls.
        assert_eq!(&ours[..7], b"PNPKIDX");
        let mut older = ours.clone();
        older[7] = 1;
        assert!(decode_head(&older, &digest, 13).is_err(), "a format-1 head");
        assert!(
            pnp_artefacts::index::decode_head(&older, &digest, 13).is_err(),
            "a format-1 head"
        );
        assert!(
            decode_head(&ours, &[0u8; 32], 13).is_err(),
            "another digest"
        );
        assert!(decode_head(&ours, &digest, 14).is_err(), "another k");
        assert!(
            decode_head(&ours[..ours.len() - 1], &digest, 13).is_err(),
            "truncated"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_default_scratch_is_the_user_s_own_and_another_s_is_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The default directory: named for this user, made mode 0700 by a host over it.
        let uid = unsafe { libc::getuid() };
        let d = default_scratch_dir("pnp-tx");
        assert_eq!(d, std::env::temp_dir().join(format!("pnp-tx-{uid}")));
        let host = NativeHost::new(d.clone());
        let md = std::fs::symlink_metadata(&d).unwrap();
        assert!(md.is_dir() && md.uid() == uid);
        assert_eq!(md.mode() & 0o777, 0o700);
        assert!(host.scratch().is_ok());
        assert_eq!(crate::Config::default().scratch_dir, d);
        // private_dir: a directory of ours left open to others is closed; a link under the name is refused.
        let root = std::env::temp_dir().join(format!("pnp-private-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let open = root.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        private_dir(&open).unwrap();
        assert_eq!(std::fs::metadata(&open).unwrap().mode() & 0o777, 0o700);
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert_eq!(
            private_dir(&link).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
