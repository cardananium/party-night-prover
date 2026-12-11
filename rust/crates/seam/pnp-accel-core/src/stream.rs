//! The streaming MSM: commitments without resident bases.
//!
//! A commitment is one inner product over `2^k` terms, and nothing about it
//! needs the terms resident together: Pippenger over a block of the scalars
//! against the same block of the bases gives one group element per block,
//! and the commitment is their sum. The group law is exact, so the sum is the
//! *same* element whatever the block size — the compressed affine bytes a
//! transcript hashes are canonical and cannot tell the partition.
//! `tests/stream.rs` asserts that against the
//! whole-slice path at every block size rather than relying on the argument.
//!
//! What this module adds to the seam is the block *step* and a pull-style
//! driver over it, in the raw representation both curve lines share:
//!
//! * [`msm_g1_block_into`] folds one `(scalars, bases)` block into an
//!   accumulator through the installed backend, with the periphery's guarded
//!   zero filter applied per block — a block that is all zeros costs one scan
//!   and no backend call.
//! * [`msm_g1_block_many_into`] is the same for K polynomials sharing one
//!   base block: the K jobs borrow the *same* base slice, which is what a
//!   batched backend keys its shared-base fusion on (`pnp-metal`'s
//!   `msm_g1_many` compares `bases.as_ptr()`), so committing nine advice
//!   columns reads each SRS block once and hands the GPU the shape it wants.
//! * [`msm_g1_blocks`] pulls blocks from an [`MsmBlocks`] source until it
//!   runs dry. A source *lends* each block until the next call, so it can
//!   refill one pair of buffers rather than allocate per block — the rule the
//!   browser's allocator needs (a block buffer is allocated once per phase
//!   and reused).
//!
//! The typed face in `pnp-accel` mirrors all three per line; `pnp-keygen`'s
//! `SrsSource` drives them from the published SRS file.
//!
//! # What a backend sees
//!
//! [`msm_g1_blocks`] hands the whole stream to the installed backend's
//! [`MsmBackend::msm_g1_blocks`]. Under that method's default each block is
//! one ordinary `msm_g1` call of block length: the CPU tiles it on the pool
//! as it tiles any MSM, and pays Pippenger's narrower window for a shorter
//! call (+43 % at 2^16-row blocks of a 2^20 commitment, +16 % at 2^18, noise
//! at 2^20, measured on a laptop, 3 runs); a GPU backend uploads the block's bases
//! and reduces its buckets per call — there is no registration of a base
//! array across calls to lean on, because the base slice is a different
//! buffer each time — which on a laptop's Metal backend is a floor of
//! 5–9 ms per call (+113 % at 2^14-row blocks of a 2^16 commitment, +3200 %
//! at 2^10). The hook exists so a backend can keep its buckets across blocks
//! and reduce once. `pnp-metal`'s sorted backend does:
//! two bucket arrays on the device, each block's sums folded into them, one
//! reduction at the end — the same element, at 2^18-row blocks of a 2^20
//! commitment within 20 % of the whole-slice call and at 2^20 equal to it,
//! where the per-block default paid +297 % and +104 %; the per-submission
//! floor left is ≈ 1.3 ms of dispatch plus the fold over `M` buckets (2 ms at
//! a 12-bit window). The browser bridge routes a stream once and sends each
//! block as one ring request (no buckets across a ring transfer; the ring is
//! sized for a whole block instead, `packages/core/src/pnp-loader.mjs`). The block
//! size stays the memory knob (`MSM block = min(B, 2^20)`).
//!
//! # Routing a stream
//!
//! A backend routes a *call* on its length against a point floor; a stream
//! must be routed once, at its start, on the length the source announces
//! ([`MsmBlocks::total_len`]) or else its first block — [`route_stream`] —
//! and stay on that route: under the per-block default every block was a
//! call of its own, so a commitment streamed in blocks below the floor never
//! reached the device, and a block the guarded zero filter compacted below
//! the floor hopped to the CPU mid-stream (`tests/stream_route.rs` shows
//! both). A backend that keeps buckets on the device cannot hop at all.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    backend, msm_g1_cached_affine_many_on, msm_g1_cached_affine_on, Filter, MsmBackend, MsmJob,
    Point, PointAffine, Scalar,
};

/// Blocks handed to the step functions, and how many of them were dropped
/// whole because every scalar was zero. Relaxed, once per block.
static STREAMED_BLOCKS: AtomicU64 = AtomicU64::new(0);
static STREAMED_ZERO_BLOCKS: AtomicU64 = AtomicU64::new(0);

/// `(blocks, all_zero_blocks)` since process start or the last
/// [`reset_stream_counters`]: blocks folded by the step functions, and of
/// those the ones the scan found all-zero (no backend call, no bucket).
pub fn stream_counters() -> (u64, u64) {
    (
        STREAMED_BLOCKS.load(Ordering::Relaxed),
        STREAMED_ZERO_BLOCKS.load(Ordering::Relaxed),
    )
}

/// Zero the stream counters.
pub fn reset_stream_counters() {
    STREAMED_BLOCKS.store(0, Ordering::Relaxed);
    STREAMED_ZERO_BLOCKS.store(0, Ordering::Relaxed);
}

/// Exact count of zero scalars, however the slice is chunked.
///
/// Public and unconditional — unlike the periphery's filter, which is a
/// feature and a policy — because a *streaming* caller uses it before the
/// seam is reached at all: an all-zero block of scalars need not have its
/// bases read from disk, and that decision changes no group element under
/// any filter policy. `pnp-keygen`'s `SrsSource` is that caller.
pub fn count_zero_scalars(scalars: &[Scalar]) -> usize {
    crate::count_zero_scalars_impl(scalars)
}

/// Add `p` into `acc`. `blst_p1_add_or_double` handles `acc == p` and the
/// identity on either side, so the fold needs no special first step.
#[inline]
fn add_into(acc: &mut Point, p: &Point) {
    unsafe { blst::blst_p1_add_or_double(acc, acc, p) };
}

/// Fold one block into `acc`: `acc += Σ scalars[i]·bases[i]`.
///
/// The block goes through the same entry as a cached-affine commitment —
/// guarded zero filter, then the installed backend — so a block is exactly
/// one MSM of its own length as far as any backend can tell. An empty block
/// is a no-op; an all-zero block is a scan and nothing else.
pub fn msm_g1_block_into(acc: &mut Point, scalars: &[Scalar], bases: &[PointAffine]) {
    msm_g1_block_into_on(backend(), acc, scalars, bases)
}

/// [`msm_g1_block_into`] on a named backend rather than the installed one:
/// what the trait's default [`MsmBackend::msm_g1_blocks`] runs per block on
/// itself, and what the typed adapters' defaults run on theirs.
pub fn msm_g1_block_into_on<B: MsmBackend + ?Sized>(
    backend: &B,
    acc: &mut Point,
    scalars: &[Scalar],
    bases: &[PointAffine],
) {
    assert_eq!(scalars.len(), bases.len(), "msm: block length mismatch");
    if scalars.is_empty() {
        return;
    }
    STREAMED_BLOCKS.fetch_add(1, Ordering::Relaxed);
    if count_zero_scalars(scalars) == scalars.len() {
        STREAMED_ZERO_BLOCKS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let part = msm_g1_cached_affine_on(backend, scalars, bases);
    add_into(acc, &part);
}

/// Fold one block of K polynomials into K accumulators: `acc[j] +=
/// Σ jobs[j].scalars[i]·jobs[j].bases[i]`.
///
/// Every job should borrow the *same* base slice (the caller read one SRS
/// block for all of them); that is what lets a batched backend fuse the K
/// MSMs over one upload. Nothing here checks it — jobs with distinct bases
/// are answered correctly, job by job, by the batch entry's own fallback.
/// Jobs that are empty or all-zero are dropped before the batch is formed,
/// so a sparse column costs its scan and nothing else per block.
pub fn msm_g1_block_many_into(acc: &mut [Point], jobs: &[MsmJob<'_>]) {
    msm_g1_block_many_into_on(backend(), acc, jobs)
}

/// [`msm_g1_block_many_into`] on a named backend rather than the installed
/// one: the step [`MsmBackend::msm_g1_many_blocks`]'s default runs per block
/// on itself, public so an override can run it on its CPU fallback.
pub fn msm_g1_block_many_into_on<B: MsmBackend + ?Sized>(
    backend: &B,
    acc: &mut [Point],
    jobs: &[MsmJob<'_>],
) {
    assert_eq!(acc.len(), jobs.len(), "msm: one accumulator per job");
    let mut live: Vec<MsmJob<'_>> = Vec::with_capacity(jobs.len());
    let mut which: Vec<usize> = Vec::with_capacity(jobs.len());
    for (j, job) in jobs.iter().enumerate() {
        assert_eq!(
            job.scalars.len(),
            job.bases.len(),
            "msm: block length mismatch"
        );
        if job.scalars.is_empty() {
            continue;
        }
        STREAMED_BLOCKS.fetch_add(1, Ordering::Relaxed);
        if count_zero_scalars(job.scalars) == job.scalars.len() {
            STREAMED_ZERO_BLOCKS.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        live.push(*job);
        which.push(j);
    }
    if live.is_empty() {
        return;
    }
    let parts = msm_g1_cached_affine_many_on(backend, &live);
    debug_assert_eq!(parts.len(), which.len());
    for (j, part) in which.into_iter().zip(&parts) {
        add_into(&mut acc[j], part);
    }
}

/// What [`msm_g1_block_many_into_on`] does with one job of a block on
/// `backend`, counted as it counts it: an empty or all-zero job is nothing
/// to compute ([`Filter::AllZero`]); any other gets the seam's zero filter's
/// decision for a job of a batch on that backend — whole, in a batch over
/// the block's bases ([`Filter::Keep`]), or its `m` non-zero terms copied
/// out ([`crate::compact_job`]) and answered on their own
/// ([`Filter::Compact`]). For a backend that sends the step's requests
/// itself (`pnp-wasm`'s K-column flight): the step's decision under the
/// installed policy and the backend's [`MsmBackend::fuses_batches`], with
/// one scan of the scalars.
pub fn block_many_job<B: MsmBackend + ?Sized>(backend: &B, scalars: &[Scalar]) -> Filter {
    if scalars.is_empty() {
        return Filter::AllZero;
    }
    STREAMED_BLOCKS.fetch_add(1, Ordering::Relaxed);
    let zeros = count_zero_scalars(scalars);
    if zeros == scalars.len() {
        STREAMED_ZERO_BLOCKS.fetch_add(1, Ordering::Relaxed);
        return Filter::AllZero;
    }
    crate::CACHED_CALLS.fetch_add(1, Ordering::Relaxed);
    crate::decide_counted(scalars.len(), zeros, !crate::fused_sparse(backend))
}

/// A source of MSM blocks, pulled one at a time.
///
/// Each block is a pair of equal-length slices — the scalars `[s, s+B)` of the
/// polynomial and the bases `[s, s+B)` of the table — and the pair is
/// *borrowed from the source* until the next call. That is the lending shape
/// a plain `FnMut() -> Option<(&[_], &[_])>` cannot express (a closure cannot
/// hand out a borrow of its own state across calls), and it is the shape that
/// lets a source refill one scalar buffer and one base buffer per block
/// instead of allocating `32·B + 96·B` bytes per block.
///
/// Blocks must arrive in order and partition a prefix of the table; the
/// driver does not check that, because it cannot — it never sees the table.
pub trait MsmBlocks {
    /// The next block, or `None` once the stream is exhausted.
    fn next_block(&mut self) -> Option<MsmJob<'_>>;

    /// How many rows the whole stream carries, when the source knows — the
    /// length of the column being committed, not the block. A backend
    /// that keeps state across blocks sizes and *routes* on this number
    /// ([`route_stream`]); a source that cannot say answers `None` and the
    /// first block's length stands in for it. Advisory: a wrong answer
    /// cannot change the element, only where it is computed.
    fn total_len(&self) -> Option<usize> {
        None
    }

    /// Where the stream stands: a token [`seek`](Self::seek) takes to bring
    /// `next_block` back to the block it would yield now. `None` — the
    /// default — when the source cannot go back.
    ///
    /// For a backend that leaves a block with its device and lets the
    /// source prepare the next one meanwhile. The source's buffers then
    /// hold the next block, and if the device refuses the one in flight
    /// its rows are nowhere but in the source's own storage: such a backend
    /// takes the position before every block and, on a refusal, seeks back
    /// to it and finishes the stream on the CPU. A source that answers
    /// `None` is never driven that way.
    fn position(&self) -> Option<u64> {
        None
    }

    /// Go back to a [`position`](Self::position) this source gave: the
    /// blocks from there on are yielded again — the same rows. `false` when
    /// it cannot, and then nothing has changed.
    fn seek(&mut self, _position: u64) -> bool {
        false
    }
}

/// A source of blocks of K polynomials over one shared base block, pulled
/// one at a time: the shape [`msm_g1_block_many_into`] folds, as a stream
/// a backend can drive ([`MsmBackend::msm_g1_many_blocks`]).
///
/// Each block is K jobs, one per polynomial and in the accumulators' order,
/// whose bases are prefixes of ONE base slice (the same pointer: a column
/// shorter than the block commits against its own prefix, a column already
/// past its end is an empty job). Lent until the next call, as an
/// [`MsmBlocks`] block is. [`total_len`](MsmBlocks::total_len),
/// [`position`](MsmBlocks::position) and [`seek`](MsmBlocks::seek) mean what
/// they mean there: `position` is where the next block is read from, and a
/// backend that leaves a block with its device while the source reads the
/// next one comes back to it through `seek` when the device refuses it.
pub trait MsmManyBlocks {
    /// The next block's K jobs, or `None` once the stream is exhausted.
    fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>>;

    /// The longest polynomial's rows, when the source knows them.
    fn total_len(&self) -> Option<usize> {
        None
    }

    /// Where the stream stands, for [`seek`](Self::seek); `None` — the
    /// default — when the source cannot go back.
    fn position(&self) -> Option<u64> {
        None
    }

    /// Back to a [`position`](Self::position) this source gave: the blocks
    /// from there on are yielded again — the same rows. `false` when it
    /// cannot, and then nothing has changed.
    fn seek(&mut self, _position: u64) -> bool {
        false
    }

    /// Whether the polynomials are commitments a caller would otherwise
    /// make one at a time, streamed together only to share the backend's
    /// requests (`SrsSource::commit_cols_whole`: a lookup's permuted pair,
    /// two products). A backend that sends a lone commitment's blocks whole
    /// may send these jobs whole and together, rather than through the
    /// seam's zero filter, which answers a compacted job on its own.
    /// Advisory: it cannot change an element. `false` — the default.
    fn whole_jobs(&self) -> bool {
        false
    }
}

/// The whole K-polynomial stream into `acc`, through the installed backend's
/// [`MsmBackend::msm_g1_many_blocks`]: `acc[j] += Σ_blocks Σ_i s_ji·b_i`.
pub fn msm_g1_many_blocks(acc: &mut [Point], blocks: &mut dyn MsmManyBlocks) {
    backend().msm_g1_many_blocks(acc, blocks)
}

/// Where a whole stream goes, decided once at its start — never per block.
///
/// The per-block default of [`MsmBackend::msm_g1_blocks`] lets every
/// backend apply its own point floor to each block, so a stream of
/// `2^14`-row blocks of a `2^22`-row commitment would be answered by the
/// CPU block after block on a device whose floor is `16 384`, and a
/// stream whose last block is short would hop to the CPU for its tail. A
/// backend that keeps buckets across blocks cannot hop at all: the buckets
/// are on the device, the element is not final until they are reduced, and
/// a block folded on the CPU meanwhile would need its own accumulator. So
/// the route is one decision at the start of the stream, on the length the
/// source announces ([`MsmBlocks::total_len`]) or, failing that, the first
/// block's — and the stream stays on that route to the end. A short tail
/// stays on the accelerator (one more submission, bounded); an oversize
/// block is split by the backend's own memory plan, never re-routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRoute {
    /// Every block to the accelerator, buckets kept, one reduction.
    Accelerator,
    /// Every block through the backend's CPU fallback.
    Cpu,
}

/// The one rule: the stream is at least `min_points` long, as far as anyone
/// can tell (`total_len` if the source knows it, else the first block, and
/// never less than the first block), so it goes to the accelerator. Neither
/// `total_len` nor `first_block` is checked against the other beyond that:
/// a source that under-reports its length gets the CPU for a stream the
/// device would have taken, which is slower and not wrong.
pub fn route_stream(
    total_len: Option<usize>,
    first_block: usize,
    min_points: usize,
) -> StreamRoute {
    let len = total_len.unwrap_or(first_block).max(first_block);
    if len >= min_points {
        StreamRoute::Accelerator
    } else {
        StreamRoute::Cpu
    }
}

/// A source with a length its own type cannot state — a caller that knows
/// the column length wraps its source in this so a bucket-keeping backend
/// can route and size on it. The blocks pass straight through.
pub struct WithTotal<'s> {
    inner: &'s mut dyn MsmBlocks,
    total: usize,
}

impl<'s> WithTotal<'s> {
    /// `inner`'s blocks, announced as `total` rows in all.
    pub fn new(inner: &'s mut dyn MsmBlocks, total: usize) -> Self {
        WithTotal { inner, total }
    }
}

impl MsmBlocks for WithTotal<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        self.inner.next_block()
    }

    fn total_len(&self) -> Option<usize> {
        Some(self.total)
    }

    fn position(&self) -> Option<u64> {
        self.inner.position()
    }

    fn seek(&mut self, position: u64) -> bool {
        self.inner.seek(position)
    }
}

/// The whole stream, through the installed backend's
/// [`MsmBackend::msm_g1_blocks`]: `Σ_blocks Σ_i s_i·b_i` by the default, or
/// however a backend that keeps its buckets across blocks arrives at the
/// same element.
///
/// `Point` is projective, so the result is one representative of the
/// commitment; compare it as a group element (`blst_p1_is_equal`) or as
/// affine bytes, never as raw limbs.
pub fn msm_g1_blocks(blocks: &mut dyn MsmBlocks) -> Point {
    backend().msm_g1_blocks(blocks)
}

/// Resident slices, streamed in blocks of `block` rows — for a caller that
/// has the whole polynomial and the whole table but wants the *streamed*
/// path (the resident `SrsSource` on the small-`k` road, and every test that
/// pins the streamed result against the whole-slice one).
#[derive(Debug, Clone, Copy)]
pub struct SliceBlocks<'a> {
    scalars: &'a [Scalar],
    bases: &'a [PointAffine],
    block: usize,
    pos: usize,
}

impl<'a> SliceBlocks<'a> {
    /// Stream `scalars` against `bases[..scalars.len()]` in blocks of
    /// `block` rows; the last block is short. `block == 0` is one block.
    pub fn new(scalars: &'a [Scalar], bases: &'a [PointAffine], block: usize) -> Self {
        assert!(
            scalars.len() <= bases.len(),
            "msm: polynomial longer than the table"
        );
        SliceBlocks {
            scalars,
            bases,
            block: block.max(1),
            pos: 0,
        }
    }
}

impl MsmBlocks for SliceBlocks<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        if self.pos >= self.scalars.len() {
            return None;
        }
        let end = (self.pos + self.block).min(self.scalars.len());
        let job = MsmJob {
            scalars: &self.scalars[self.pos..end],
            bases: &self.bases[self.pos..end],
        };
        self.pos = end;
        Some(job)
    }

    /// A resident slice knows its length.
    fn total_len(&self) -> Option<usize> {
        Some(self.scalars.len())
    }

    /// And where it stands: the row its next block starts at.
    fn position(&self) -> Option<u64> {
        Some(self.pos as u64)
    }

    fn seek(&mut self, position: u64) -> bool {
        if position > self.scalars.len() as u64 {
            return false;
        }
        self.pos = position as usize;
        true
    }
}
