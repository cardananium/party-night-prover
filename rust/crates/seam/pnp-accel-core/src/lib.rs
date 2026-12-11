// Copyright Supranational LLC
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Portions adapted from blst 0.3.17 (the pippenger module of its Rust bindings: the window-size
// heuristic, the grid sizing and the tile layout), Apache-2.0,
// https://github.com/supranational/blst. Modified: the tiles are driven by this
// crate's thread pool instead of blst's, over raw blst types shared by both prover
// lines. See NOTICE.

//! The seam between the prover and the hardware, in raw `blst` types: the
//! multi-scalar-multiplication backend trait and its registry, the CPU backend,
//! the thread pool with its quality-of-service policy, and the cancel, pause and
//! progress checkpoints. One copy serves every `midnight-curves` version.
//!
//! This is `pnp-accel`'s engine room, moved down one level and re-expressed in
//! raw `blst` types. The reason is structural rather than cosmetic.
//!
//! The dual-line prover links `midnight-curves` 0.2.0 (for `midnight-proofs`
//! 0.7.1) and 0.3.1 (for 0.8.2) in one process. To the type system those are
//! two unrelated crates: `midnight_curves::G1Affine` from one is not
//! `midnight_curves::G1Affine` from the other, and a function taking one
//! rejects the other with E0308. The naive conclusion is that the MSM seam has
//! to be duplicated, and with it every accelerator behind it.
//!
//! It does not, because of two facts that can be checked rather than assumed:
//!
//! 1. Both versions declare `blst = "0.3.15"`
//!    (both published manifests), so Cargo unifies them onto
//!    **one** `blst` crate. `blst::blst_p1_affine` is therefore a single type
//!    shared by both lines.
//! 2. In both versions the BLS12-381 types are `#[repr(transparent)]` newtypes
//!    over exactly those blst structs:
//!    `pub struct Fq(pub(crate) blst_fr)` (`src/bls12_381/fq.rs:28-29` in both,
//!    and the two `fq.rs` files are byte-identical),
//!    `pub struct G1Affine(pub(crate) blst_p1_affine)` and
//!    `pub struct G1Projective(pub(crate) blst_p1)` (`src/bls12_381/g1.rs:36`
//!    and `:468`/`:469`).
//!
//! So the *representations* are identical even though the *types* are not. This
//! crate speaks the representation; the thin `pnp-accel` adapter speaks the
//! types, once per line, in about thirty lines each. Every backend, the thread
//! policy and the observer stay single-sourced.
//!
//! The layout assumption is not left to a comment: [`assert_layout`] checks it
//! at runtime against a caller-supplied size/align triple, and `pnp-accel`
//! calls it from a `const` block per line so a layout change upstream is a
//! compile error rather than a wrong group element.

pub mod calibrate;
pub mod execution;
pub mod observer;
pub mod pool;
pub mod progress;
pub mod stream;

pub use stream::{
    block_many_job, count_zero_scalars, msm_g1_block_into, msm_g1_block_into_on,
    msm_g1_block_many_into, msm_g1_block_many_into_on, msm_g1_blocks, msm_g1_many_blocks,
    reset_stream_counters, route_stream, stream_counters, MsmBlocks, MsmManyBlocks, SliceBlocks,
    StreamRoute, WithTotal,
};

use std::{
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        OnceLock,
    },
};

#[cfg(feature = "zero-scalar-filter")]
use std::sync::atomic::AtomicU8;

use rayon::prelude::*;

/// A scalar, as the prover holds it: Montgomery form, `blst_fr`.
pub type Scalar = blst::blst_fr;
/// An affine G1 point, as the prover holds it.
pub type PointAffine = blst::blst_p1_affine;
/// A projective G1 point, as the prover holds it.
pub type Point = blst::blst_p1;

/// One MSM in a batch handed to [`MsmBackend::msm_g1_many`].
///
/// A borrowed pair rather than owned vectors, because the batched entry point
/// exists so a GPU backend can overlap B *independent* MSMs — the inputs
/// already live in the caller and copying them would charge the batch B copies
/// before it starts. Backends that care whether jobs share a base set (the
/// prover's calls in one phase all use the same SRS) detect sharing by pointer
/// identity on `bases`, which borrowing preserves and copying would destroy.
#[derive(Debug, Clone, Copy)]
pub struct MsmJob<'a> {
    pub scalars: &'a [Scalar],
    pub bases: &'a [PointAffine],
}

/// A hardware backend for the one primitive that matters.
///
/// Identical in contract to the old `pnp_accel::MsmBackend`, but stated in the
/// representation both curve versions share. Implementations must agree with
/// [`CpuBackend`] exactly, not approximately.
pub trait MsmBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Multi-scalar multiplication over BLS12-381 G1.
    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point;

    /// B independent MSMs, answered in job order.
    ///
    /// This default — `msm_g1` mapped over the jobs — is not a stopgap, it is
    /// the *definition*. An implementation may compute the batch any way it
    /// likes (the Metal backend interleaves all B pipelines on one concurrent
    /// encoder, because B serial pipelines cost exactly B times one), but the
    /// group element it returns for job i must be the one `msm_g1` returns for
    /// job i alone. `pnp-conformance` checks that element by element,
    /// including the case where only one job in the middle is wrong.
    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
        jobs.iter()
            .map(|j| self.msm_g1(j.scalars, j.bases))
            .collect()
    }

    /// Whether [`msm_g1_many`](Self::msm_g1_many) runs a batch over one base
    /// table *together* — one upload, concurrent lanes or one fused pass — so
    /// that a sparse job costs less whole inside the batch than compacted and
    /// answered on its own. [`msm_g1_cached_affine_many`] then keeps every job
    /// of a batch whole (an all-zero job is still dropped). `false` for the
    /// CPU, where a batch is the jobs one after another and compaction wins
    /// (k=15: 542 vs 617 ms of MSM per proof), and for the backends where it
    /// measured a wash or a loss.
    fn fuses_batches(&self) -> bool {
        false
    }

    /// Whether [`msm_g1_many`](Self::msm_g1_many) runs jobs over *different*
    /// base slices together — each on its own lane with its own upload — so
    /// the compacted jobs of a batch (each a copy of its surviving bases) can
    /// go as one submission instead of one call each. The CPU answers a batch
    /// job by job either way, so `false` there; `true` for a device backend that
    /// gives every job its own lane and upload; the fused backends (Vulkan,
    /// Metal, WebGPU) need one table and answer `false`.
    fn batches_distinct_bases(&self) -> bool {
        false
    }

    /// One MSM whose operands arrive a block at a time (a commitment without
    /// resident bases; [`stream`]).
    ///
    /// The default is the definition: each block through the seam's guarded
    /// zero filter and this backend's `msm_g1`, the block results summed —
    /// one group element whatever the block size, because the group law is
    /// exact. A backend may override it to keep its buckets resident across
    /// blocks and reduce once at the end (Pippenger's structure allows it).
    /// That is what a GPU wants: under the default it pays one upload *and
    /// one full bucket reduction per block* — measured on a laptop's
    /// Metal backend (windowed for 2^16, 3 runs) at +113 % for 2^14-row
    /// blocks of a 2^16 commitment and +3200 % for 2^10-row blocks, a floor
    /// of 5–9 ms per call; and the CPU's tiled Pippenger loses window width
    /// instead: +43 % for 2^16-row blocks of a 2^20 commitment, +16 % at
    /// 2^18, within noise at 2^20. The element an
    /// override returns must be the one the default returns; nothing else
    /// about it is constrained — except where the stream goes, which an
    /// override decides ONCE at the start ([`stream::route_stream`] on
    /// [`stream::MsmBlocks::total_len`], else the first block) and keeps:
    /// the default's per-block routing is the flip a bucket-keeping backend
    /// cannot afford (`tests/stream_route.rs`). `pnp-metal`'s sorted backend
    /// and `pnp-wasm`'s bridge override it.
    fn msm_g1_blocks(&self, blocks: &mut dyn stream::MsmBlocks) -> Point {
        let mut acc = identity();
        while let Some(j) = blocks.next_block() {
            stream::msm_g1_block_into_on(self, &mut acc, j.scalars, j.bases);
        }
        acc
    }

    /// K MSMs over one base table whose operands arrive a block at a time,
    /// K polynomials per block over one shared base block
    /// ([`stream::MsmManyBlocks`]), folded into `acc` (one accumulator per
    /// polynomial).
    ///
    /// The default is the definition and the step a caller used to drive
    /// itself: each block through [`stream::msm_g1_block_many_into_on`] on
    /// this backend — the zero filter, the batches of
    /// [`COMMIT_BATCH_SIZE`], `msm_g1_many`. An override returns the same
    /// elements; `pnp-wasm`'s bridge overrides it to leave a block's last
    /// request with its agent while the source reads the next block.
    fn msm_g1_many_blocks(&self, acc: &mut [Point], blocks: &mut dyn stream::MsmManyBlocks) {
        while let Some(jobs) = blocks.next_block() {
            stream::msm_g1_block_many_into_on(self, acc, &jobs);
        }
    }
}

impl<B: MsmBackend + ?Sized> MsmBackend for &'static B {
    fn name(&self) -> &'static str {
        (**self).name()
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        (**self).msm_g1(scalars, bases)
    }

    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
        (**self).msm_g1_many(jobs)
    }

    fn fuses_batches(&self) -> bool {
        (**self).fuses_batches()
    }

    fn batches_distinct_bases(&self) -> bool {
        (**self).batches_distinct_bases()
    }

    fn msm_g1_blocks(&self, blocks: &mut dyn stream::MsmBlocks) -> Point {
        (**self).msm_g1_blocks(blocks)
    }

    fn msm_g1_many_blocks(&self, acc: &mut [Point], blocks: &mut dyn stream::MsmManyBlocks) {
        (**self).msm_g1_many_blocks(acc, blocks)
    }
}

/// Scalars are 255-bit; blst is told so explicitly rather than padding to 256.
const NBITS: usize = 255;

/// Work per rayon task in the two parallel helpers below.
///
/// Fixed, and **not** derived from `rayon::current_num_threads()`. That call
/// initialises rayon's *global* pool with rayon's own defaults if none exists
/// yet — so a single MSM performed before a power policy was chosen made
/// `pool::configure_global` fail permanently, and the thread cap and QoS class
/// silently never applied. Key generation performs MSMs, so that was the normal
/// flow rather than an edge case. On a phone it is the expensive kind of
/// silence: the same MSM measured 38 ms at user-initiated QoS and 1 987 ms
/// under background QoS.
///
/// Chunk by size, not by thread count. Rayon schedules however many chunks it
/// is given across whatever pool exists, so a fixed chunk parallelises at least
/// as well and stops the work-splitting from depending on the machine. 512
/// matches the chunk a thread-count-derived `max(n / threads, 512)` gives at
/// the sizes the prover issues (512 for 8 192 points on 16 threads).
const CHUNK: usize = 512;

/// Below this many scalars, converting serially beats spawning tasks.
const PARALLEL_MIN: usize = 1024;

/// The group identity, in the exact representation `midnight-curves` uses.
///
/// `G1Projective::identity()` is `G1Projective(blst_p1::default())` in both
/// versions (`src/bls12_381/g1.rs:675-677`), so this is bit-equal to it and the
/// empty-input case does not depend on which line called.
pub fn identity() -> Point {
    blst::blst_p1::default()
}

/// The layout contract a caller's newtypes must satisfy to be transmuted here.
///
/// `pnp-accel` invokes this in a `const` block for each curve version, so a
/// `#[repr(transparent)]` that stops being transparent upstream fails the
/// build instead of silently producing a wrong MSM.
pub const fn assert_layout(
    affine_size: usize,
    affine_align: usize,
    proj_size: usize,
    proj_align: usize,
    scalar_size: usize,
) {
    use std::mem::{align_of, size_of};
    assert!(affine_size == size_of::<PointAffine>());
    assert!(affine_align == align_of::<PointAffine>());
    assert!(proj_size == size_of::<Point>());
    assert!(proj_align == align_of::<Point>());
    assert!(scalar_size == 32);
}

/// The reference implementation, in two modes.
///
/// With no thread cap it hands the whole MSM to blst, which tiles across both
/// points *and* bit-windows on its own pool. With a cap, it rebuilds blst's own
/// tile grid on our rayon pool instead — same window size, same breakdown, same
/// Horner combination.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuBackend {
    /// Bound each MSM to this many simultaneous CPU tasks, even when the
    /// existing rayon pool is larger. Independent MSMs can run concurrently;
    /// this does not resize the pool or bound other prover stages.
    /// `None` inherits the seam cap, or lets blst use every core if unset.
    pub thread_cap: Option<usize>,
}

impl CpuBackend {
    /// The cap this backend runs under: its own, else the process-wide one a
    /// power policy set. What `msm_g1` and `name` agree on.
    pub fn effective_cap(&self) -> Option<usize> {
        match (
            execution::thread_limit(),
            self.thread_cap.or_else(thread_cap),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

impl MsmBackend for CpuBackend {
    fn name(&self) -> &'static str {
        match self.effective_cap() {
            None => "cpu-blst-tiled",
            Some(_) => "cpu-blst-tiled-on-pool",
        }
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        execution::checkpoint();
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        let n = scalars.len();
        if n == 0 {
            return identity();
        }

        // A backend built with no cap of its own — every GPU backend's CPU
        // fallback, and the seam's default — takes the process-wide cap the
        // power policy set, so a fallback under an
        // Efficient mode runs on the policy's pool, not on every core.
        let Some(threads) = self.effective_cap() else {
            return unsafe { pippenger_tiled(scalars, bases) };
        };

        // Mirrors blst's own guards: no pool, or too few points to be worth a
        // grid, means run it straight through.
        if threads < 2 || n < 32 {
            return unsafe { pippenger_serial(scalars, bases) };
        }

        unsafe { pippenger_tiled_on_pool(scalars, bases, threads) }
    }
}

/// blst's own multi-exponentiation: tiled over points and windows, on its pool.
///
/// # Safety
/// `scalars` and `bases` must have equal length.
unsafe fn pippenger_tiled(scalars: &[Scalar], bases: &[PointAffine]) -> Point {
    use blst::MultiPoint;

    let npoints = scalars.len();
    let scalar_bytes = scalars_to_bytes(scalars, None);
    let points: &[blst::blst_p1_affine] = std::slice::from_raw_parts(bases.as_ptr(), npoints);
    let r = points.mult(scalar_bytes.as_slice(), NBITS);
    r
}

/// One scalar out of Montgomery form into canonical little-endian bytes.
///
/// This is exactly what `midnight_curves::Fq::to_bytes_le` does
/// (`src/bls12_381/fq.rs:762-766`): `blst_uint64_from_fr` into `[u64; 4]`, then
/// that array's bytes. Written with `to_le_bytes` rather than a memory
/// reinterpretation so it is also correct on a big-endian host; on the
/// little-endian hosts this project targets the two are byte-identical.
#[inline]
fn fr_to_bytes_le(fr: &Scalar, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32);
    let mut limbs = [0u64; 4];
    unsafe { blst::blst_uint64_from_fr(limbs.as_mut_ptr(), fr) };
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }
}

/// Scalars out of Montgomery form into the contiguous little-endian bytes blst
/// wants.
///
/// Parallel because it is not cheap: one Montgomery reduction per scalar, over
/// every point of every commitment. Upstream does this in a serial loop
/// (`G1Projective::multi_exp` in midnight-curves), which is pure latency added
/// in front of an otherwise parallel MSM.
// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn scalars_to_bytes(scalars: &[Scalar], cap: Option<usize>) -> Vec<u8> {
    let n = scalars.len();
    let mut bytes: Vec<u8> = Vec::with_capacity(n * 32);
    #[allow(clippy::uninit_vec)]
    unsafe {
        bytes.set_len(n * 32)
    };

    if n < PARALLEL_MIN || cap.is_some_and(|n| n <= 1) {
        for (dst, s) in bytes.chunks_exact_mut(32).zip(scalars) {
            fr_to_bytes_le(s, dst);
        }
        return bytes;
    }

    // At most `cap` conversion tasks. A larger global pool must not evade
    // the MSM's cap during its preparation either.
    let chunk = cap.map_or(CHUNK, |cap| CHUNK.max(n.div_ceil(cap.max(1))));
    bytes
        .par_chunks_mut(chunk * 32)
        .zip(scalars.par_chunks(chunk))
        .for_each(|(dst, src)| {
            for (d, s) in dst.chunks_exact_mut(32).zip(src) {
                fr_to_bytes_le(s, d);
            }
        });
    bytes
}

/// Projective to affine, in parallel.
///
/// blst's own `p1_affines::from` parallelises this across its private pool;
/// calling the raw `blst_p1s_to_affine` on the whole array does not, which
/// showed up as a ~13 % end-to-end regression when this path first replaced
/// `multi_exp`. Each chunk is an independent batch inversion, so per-point
/// results are identical however it is split.
///
/// # Safety
/// `bases` and `out` must have equal length.
pub unsafe fn to_affine_parallel(bases: &[Point], out: &mut [PointAffine]) {
    debug_assert_eq!(bases.len(), out.len());
    let n = bases.len();

    let convert = |inp: &[Point], dst: &mut [PointAffine]| {
        let p: [*const blst::blst_p1; 2] = [inp.as_ptr(), ptr::null()];
        blst::blst_p1s_to_affine(dst.as_mut_ptr(), p.as_ptr(), inp.len());
    };

    // blst uses the same shape: serial below a few hundred points.
    if n < 768 {
        convert(bases, out);
        return;
    }

    let chunk = CHUNK;
    out.par_chunks_mut(chunk)
        .zip(bases.par_chunks(chunk))
        .for_each(|(dst, inp)| convert(inp, dst));
}

/// blst's own tile grid, driven by our rayon pool instead of blst's.
///
/// # Safety
/// `scalars` and `bases` must have equal length.
unsafe fn pippenger_tiled_on_pool(
    scalars: &[Scalar],
    bases: &[PointAffine],
    threads: usize,
) -> Point {
    let npoints = scalars.len();
    let ncpus = threads.max(1).min(rayon::current_num_threads());
    let scalar_bytes = scalars_to_bytes(scalars, Some(ncpus));

    let (nx, ny, wnd) = breakdown(NBITS, pippenger_window_size(npoints), ncpus);

    // Tiles, laid out row-major from the TOP window row downwards, exactly as
    // blst builds its grid.
    let dx = npoints / nx;
    let x_ranges: Vec<(usize, usize)> = (0..nx)
        .map(|i| {
            let x = i * dx;
            let len = if i == nx - 1 { npoints - x } else { dx };
            (x, len)
        })
        .collect();

    let tiles: Vec<(usize, usize, usize)> = (0..ny)
        .flat_map(|r| {
            let y = wnd * (ny - 1 - r);
            x_ranges.iter().map(move |&(x, len)| (x, len, y))
        })
        .collect();

    let words = blst::blst_p1s_mult_pippenger_scratch_sizeof(0) / 8;
    let scratch_words = words << (wnd - 1);

    let mut results: Vec<blst::blst_p1> = vec![blst::blst_p1::default(); tiles.len()];
    // The tile grid usually has many more entries than the requested cap.
    // Group it into at most ncpus tasks; each task processes its tiles serially
    // and holds one scratch buffer. This also works on the browser's existing
    // worker pool, without spawning another pool or blocking on a semaphore.
    //
    // Exactly ncpus tasks, not more: the thread cap is a memory promise (at
    // most `cap` live scratch buffers, `tests/thread_cap.rs`), and a finer
    // split on a pool larger than the cap runs more tasks at once than the
    // cap allows — 8 live buffers at cap 2 when tried. Whether the critical
    // path on a part with performance and efficiency cores improves is
    // unmeasured; it needs a bounded worker count with dynamic tile hand-out,
    // not more tasks.
    //
    // Two ways to hand the tiles to those tasks. The static split gives each
    // task a contiguous `ceil(tiles / ncpus)` share, so the call lasts as
    // long as the slowest share — on a big.LITTLE part, an E core's. The
    // dynamic hand-out has every task pull the next tile off one counter
    // until none is left, so a slow core takes fewer tiles and the call
    // lasts as long as the work. Same tiles, same per-tile results, same
    // Horner: the same element. The dynamic hand-out runs.
    let tile =
        |out: &mut blst::blst_p1, scratch: &mut [u64], (x, len, y): (usize, usize, usize)| {
            execution::checkpoint();
            let p: [*const blst::blst_p1_affine; 2] = [bases[x..].as_ptr(), ptr::null()];
            let s: [*const u8; 2] = [scalar_bytes[x * 32..].as_ptr(), ptr::null()];
            // blst consumes the NULL terminators and clears the buckets while
            // integrating them, so scratch can serve the next tile.
            blst::blst_p1s_tile_pippenger(
                out,
                p.as_ptr(),
                len,
                s.as_ptr(),
                NBITS,
                scratch.as_mut_ptr(),
                y,
                wnd,
            );
        };
    // Each task writes its tiles' results straight into their slots:
    // a task owns no buffer but its scratch (the memory promise the
    // thread cap makes, `tests/thread_cap.rs`), and a tile's slot is
    // written by exactly the task that claimed its index.
    struct Slots(*mut blst::blst_p1);
    unsafe impl Send for Slots {}
    unsafe impl Sync for Slots {}
    impl Slots {
        /// SAFETY (caller's): `i` is in bounds and claimed by one task.
        unsafe fn set(&self, i: usize, v: blst::blst_p1) {
            *self.0.add(i) = v;
        }
    }
    let slots = Slots(results.as_mut_ptr());
    // The closure must capture `slots` whole (a `Sync` wrapper), not its
    // raw-pointer field, which Rust 2021's disjoint capture would take.
    let slots = &slots;
    let next = std::sync::atomic::AtomicUsize::new(0);
    (0..ncpus.min(tiles.len()).max(1))
        .into_par_iter()
        .for_each(|_| {
            // The scratch is allocated on the first tile, so a task
            // that finds none left holds no buffer.
            let mut scratch: Vec<u64> = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= tiles.len() {
                    break;
                }
                if scratch.is_empty() {
                    scratch = vec![0u64; scratch_words];
                }
                let mut out = blst::blst_p1::default();
                tile(&mut out, &mut scratch, tiles[i]);
                // SAFETY: `i` was claimed by this task alone (the
                // counter hands each index out once), `i < results.len()`,
                // and `results` outlives the join.
                unsafe { slots.set(i, out) };
            }
        });

    // Horner, top row first.
    let mut ret = blst::blst_p1::default();
    for r in 0..ny {
        for i in 0..nx {
            blst::blst_p1_add_or_double(&mut ret, &ret, &results[r * nx + i]);
        }
        if r + 1 < ny {
            for _ in 0..wnd {
                blst::blst_p1_double(&mut ret, &ret);
            }
        }
    }

    ret
}

/// blst's window heuristic, from `pippenger.rs`.
fn pippenger_window_size(npoints: usize) -> usize {
    let wbits = num_bits(npoints);
    if wbits > 13 {
        return wbits - 4;
    }
    if wbits > 5 {
        return wbits - 3;
    }
    2
}

/// blst's grid sizing, from `pippenger.rs`. Returns (point tiles, window rows,
/// window width). Transcribed line for line, integer division included.
#[allow(clippy::manual_div_ceil)]
fn breakdown(nbits: usize, window: usize, ncpus: usize) -> (usize, usize, usize) {
    let mut nx = 1usize;
    let mut wnd = window;

    if nbits > window * ncpus {
        nx = 1;
        wnd = num_bits(ncpus / 4);
        if (window + wnd) > 18 {
            wnd = window - wnd;
        } else {
            wnd = (nbits / window + ncpus - 1) / ncpus;
            if (nbits / (window + 1) + ncpus - 1) / ncpus < wnd {
                wnd = window + 1;
            } else {
                wnd = window;
            }
        }
    } else if window > 3 {
        nx = 2;
        wnd = window - 2;
        while wnd > 1 && (nbits / wnd + 1) * nx < ncpus {
            nx += 1;
            wnd = window - num_bits(3 * nx / 2);
        }
        nx -= 1;
        wnd = window - num_bits(3 * nx / 2);
    }
    let ny = nbits / wnd + 1;
    wnd = nbits / ny + 1;

    (nx, ny, wnd)
}

fn num_bits(l: usize) -> usize {
    8 * std::mem::size_of_val(&l) - l.leading_zeros() as usize
}

/// One single-threaded Pippenger over a contiguous slice.
///
/// # Safety
/// `scalars` and `bases` must have equal length.
// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
unsafe fn pippenger_serial(scalars: &[Scalar], bases: &[PointAffine]) -> Point {
    debug_assert_eq!(scalars.len(), bases.len());
    let npoints = scalars.len();

    // Serial here on purpose: this function already runs inside a rayon chunk,
    // so the conversion is parallel by construction.
    let mut scalar_bytes: Vec<u8> = vec![0u8; npoints * 32];
    for (dst, s) in scalar_bytes.chunks_exact_mut(32).zip(scalars) {
        fr_to_bytes_le(s, dst);
    }

    // blst takes NULL-terminated arrays of pointers.
    let points: [*const blst::blst_p1_affine; 2] = [bases.as_ptr(), ptr::null()];
    let scalars_ptr: [*const u8; 2] = [scalar_bytes.as_ptr(), ptr::null()];

    let mut scratch: Vec<u64> =
        Vec::with_capacity(blst::blst_p1s_mult_pippenger_scratch_sizeof(npoints) / 8);
    #[allow(clippy::uninit_vec)]
    scratch.set_len(scratch.capacity());

    let mut ret = blst::blst_p1::default();
    blst::blst_p1s_mult_pippenger(
        &mut ret,
        points.as_ptr(),
        npoints,
        scalars_ptr.as_ptr(),
        NBITS,
        scratch.as_mut_ptr(),
    );
    ret
}

static BACKEND: OnceLock<Box<dyn MsmBackend>> = OnceLock::new();

/// The fallback, held as a `static` rather than lazily written into `BACKEND`,
/// so that the first *MSM* does not claim the slot the first *install* wants.
static CPU_DEFAULT: CpuBackend = CpuBackend { thread_cap: None };

static DEFAULT_USED: AtomicBool = AtomicBool::new(false);

/// Set when someone has taken the single backend slot, whether or not the
/// backend itself has been stored in `BACKEND` yet.
///
/// The claim is separate from the install so that a *typed* adapter can find
/// out it has lost the race while it still owns the caller's `Box<dyn
/// MsmBackend>` — and hand it back, as the old single-line API did. Once the
/// box has been wrapped for the untyped slot there is no way to recover the
/// caller's concrete backend from it.
static CLAIMED: AtomicBool = AtomicBool::new(false);

/// The thread cap the power policy chose, for every CPU MSM that has no cap of
/// its own. 0 is "none".
static THREAD_CAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Set (or clear) the process-wide CPU thread cap. `pool::apply` calls this;
/// `CpuBackend { thread_cap: None }` reads it.
pub fn set_thread_cap(cap: Option<usize>) {
    THREAD_CAP.store(cap.unwrap_or(0), Ordering::Relaxed);
}

/// The process-wide CPU thread cap, if a power policy set one.
pub fn thread_cap() -> Option<usize> {
    match THREAD_CAP.load(Ordering::Relaxed) {
        0 => None,
        n => Some(n),
    }
}

/// The way back: with this set, `backend()` answers
/// with the CPU default whatever was installed, so an embedder un-routes a
/// GPU without a rebuild. `PNP_FORCE_CPU=1` in the environment does the same,
/// read once at the first `backend()` call; the call wins over the variable
/// in both directions.
static FORCE_CPU: AtomicBool = AtomicBool::new(false);
static FORCE_CPU_SET: AtomicBool = AtomicBool::new(false);
static FORCE_CPU_ENV: OnceLock<bool> = OnceLock::new();

pub fn force_cpu(on: bool) {
    FORCE_CPU.store(on, Ordering::SeqCst);
    FORCE_CPU_SET.store(true, Ordering::SeqCst);
}

/// Whether the CPU is forced, by the call or by `PNP_FORCE_CPU=1`.
pub fn cpu_forced() -> bool {
    if FORCE_CPU_SET.load(Ordering::SeqCst) {
        return FORCE_CPU.load(Ordering::SeqCst);
    }
    *FORCE_CPU_ENV.get_or_init(|| {
        std::env::var("PNP_FORCE_CPU")
            .map(|v| v == "1")
            .unwrap_or(false)
    })
}

/// Reserve the single backend slot. `false` means someone else already has it.
pub fn claim_slot() -> bool {
    !CLAIMED.swap(true, Ordering::SeqCst)
}

/// Fill a slot reserved by [`claim_slot`]. Panics if it was not reserved.
pub fn install(backend: Box<dyn MsmBackend>) {
    assert!(CLAIMED.load(Ordering::SeqCst), "install without claim_slot");
    if BACKEND.set(backend).is_err() {
        panic!("backend slot already filled");
    }
}

/// Install a backend. The first call wins.
///
/// Returns `Err` with the backend if one is already installed, rather than
/// silently ignoring it — two components each believing they chose the backend
/// is a bug worth hearing about.
pub fn set_backend(backend: Box<dyn MsmBackend>) -> Result<(), Box<dyn MsmBackend>> {
    if !claim_slot() {
        return Err(backend);
    }
    install(backend);
    Ok(())
}

/// The installed backend, or the CPU reference if none was installed.
pub fn backend() -> &'static dyn MsmBackend {
    if cpu_forced() {
        return &CPU_DEFAULT;
    }
    match BACKEND.get() {
        Some(b) => b.as_ref(),
        None => {
            DEFAULT_USED.store(true, Ordering::Relaxed);
            &CPU_DEFAULT
        }
    }
}

/// Whether any MSM has run on the CPU default for want of an installed backend.
pub fn default_was_used() -> bool {
    DEFAULT_USED.load(Ordering::Relaxed)
}

/// Whether a backend has been explicitly installed (or claimed).
pub fn backend_installed() -> bool {
    CLAIMED.load(Ordering::SeqCst)
}

/// Multi-scalar multiplication through the installed backend.
pub fn msm_g1(scalars: &[Scalar], bases: &[PointAffine]) -> Point {
    backend().msm_g1(scalars, bases)
}

/// B independent MSMs through the installed backend, in job order.
pub fn msm_g1_many(jobs: &[MsmJob<'_>]) -> Vec<Point> {
    backend().msm_g1_many(jobs)
}

/// Same, for projective bases — which is how the prover holds them.
///
/// This is where the deployed 0.7.1 line's zero scalars arrive: it has no
/// filter of its own, so 38.8-40.0 % of the terms in a real proof are zero when
/// they get here. Filtering happens *before* the batch normalisation, so a
/// dropped term costs neither an inversion nor a Montgomery conversion nor a
/// bucket.
pub fn msm_g1_projective(scalars: &[Scalar], bases: &[Point]) -> Point {
    assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
    let n = scalars.len();
    if n == 0 {
        return identity();
    }

    match decide(scalars) {
        Filter::AllZero => identity(),
        Filter::Keep => {
            let mut affine = vec![blst::blst_p1_affine::default(); n];
            // SAFETY: equal lengths, checked above.
            unsafe { to_affine_parallel(&bases[..n], &mut affine) };
            backend().msm_g1(&scalars[..n], &affine)
        }
        Filter::Compact(m) => {
            let mut s: Vec<Scalar> = Vec::with_capacity(m);
            let mut b: Vec<Point> = Vec::with_capacity(m);
            for (x, p) in scalars.iter().zip(bases) {
                if !scalar_is_zero(x) {
                    s.push(*x);
                    b.push(*p);
                }
            }
            debug_assert_eq!(s.len(), m);
            let mut affine = vec![blst::blst_p1_affine::default(); m];
            // SAFETY: equal lengths by construction.
            unsafe { to_affine_parallel(&b, &mut affine) };
            backend().msm_g1(&s, &affine)
        }
    }
}

// ---------------------------------------------------------------------------
// THE SEAM PERIPHERY
//
// Two things the seam was paying for on every call that are not per-call work:
//
//   1. The SRS is re-normalised on every MSM. All 31 prover MSMs of a proof hit
//      exactly two base arrays — `params.g_lagrange` (x24) and `params.g` (x7).
//      Those arrays are constant for the life of a proving key, and they enter
//      memory as z=1 projective, so the batch inversion in `to_affine_parallel`
//      is inverting ones. Measured at k=15: 25.7 ms per proof of once-per-key
//      work paid per call. [`to_affine_vec`] + [`msm_g1_cached_affine`] are the
//      pair `pnp-keygen`'s `Srs::commit`/`commit_lagrange` use to pay it once.
//
//   2. The deployed 0.7.1 line has no zero-scalar filter, so it hands the seam
//      38.8-40.0 % zero scalars. A zero-scalar term contributes the identity,
//      so dropping it is exact — and it saves the point's normalisation, its
//      Montgomery conversion and its Pippenger bucket walk.
//
// Neither changes the group element, so neither changes a proof byte. They are
// applied together because individually each is inside the +-10 % inter-process
// wall noise; the combination is what is resolvable.
// ---------------------------------------------------------------------------

/// Whether `pnp-keygen`'s `Srs` may cache an affine copy of the SRS.
///
/// Compiled out entirely without the `srs-affine-cache` feature — the entry
/// points still exist so every caller compiles either way, but the caller asks
/// this first and falls through to the projective path. With the feature it
/// is always on; only the conformance tests turn it off
/// (`set_srs_cache_for_test`), to hold the stock path's bytes against it.
pub fn srs_cache_enabled() -> bool {
    #[cfg(not(feature = "srs-affine-cache"))]
    {
        false
    }
    #[cfg(feature = "srs-affine-cache")]
    {
        !SRS_CACHE_OFF.load(Ordering::Relaxed)
    }
}

/// Set only by [`set_srs_cache_for_test`].
#[cfg(feature = "srs-affine-cache")]
static SRS_CACHE_OFF: AtomicBool = AtomicBool::new(false);

/// For the conformance tests' stock arm: the SRS cache off (`false`) or
/// back on, before the SRS is read. Not a setting: the proof's bytes are
/// the same either way. Only with the `test-support` feature, which
/// `pnp-conformance` turns on.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_srs_cache_for_test(on: bool) {
    #[cfg(feature = "srs-affine-cache")]
    SRS_CACHE_OFF.store(!on, Ordering::Relaxed);
    #[cfg(not(feature = "srs-affine-cache"))]
    let _ = on;
}

/// What the seam does with zero-scalar terms.
///
/// `Guarded` is the policy: it compacts only where the copy pays for itself.
/// The unguarded version (compact every call with a zero) shipped first and
/// measurably lost on dense calls; it is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroFilterPolicy {
    /// Forward the call exactly as it arrives.
    Off,
    /// Count the zeros; compact only when the copy pays for itself. Default.
    Guarded,
}

/// The live policy, `Guarded` until a test or a benchmark switches it. One
/// relaxed load per MSM call, against 31 calls per proof.
#[cfg(feature = "zero-scalar-filter")]
static ZERO_FILTER: AtomicU8 = AtomicU8::new(1);

/// The current zero-scalar policy: `Guarded` unless set otherwise. Without
/// the `zero-scalar-filter` feature this is a constant `Off` and the filter
/// is not compiled at all.
#[cfg(feature = "zero-scalar-filter")]
pub fn zero_filter_policy() -> ZeroFilterPolicy {
    match ZERO_FILTER.load(Ordering::Relaxed) {
        0 => ZeroFilterPolicy::Off,
        _ => ZeroFilterPolicy::Guarded,
    }
}

/// See the feature-on version. Compiled out: always `Off`.
#[cfg(not(feature = "zero-scalar-filter"))]
pub fn zero_filter_policy() -> ZeroFilterPolicy {
    ZeroFilterPolicy::Off
}

/// Set the policy for this process. For benchmarks and tests; the shipped
/// default comes from the feature.
#[cfg(feature = "zero-scalar-filter")]
pub fn set_zero_filter_policy(p: ZeroFilterPolicy) {
    ZERO_FILTER.store(
        match p {
            ZeroFilterPolicy::Off => 0,
            ZeroFilterPolicy::Guarded => 1,
        },
        Ordering::Relaxed,
    );
}

/// A no-op without the feature: there is no filter to configure.
#[cfg(not(feature = "zero-scalar-filter"))]
pub fn set_zero_filter_policy(_p: ZeroFilterPolicy) {}

/// Whether the seam drops zero-scalar terms at all.
pub fn zero_filter_enabled() -> bool {
    zero_filter_policy() != ZeroFilterPolicy::Off
}

/// Montgomery form maps 0 to 0 and is bijective on `[0, p)`, so the zero scalar
/// is exactly the all-zero limb pattern. No reduction needed to test it.
#[inline]
fn scalar_is_zero(s: &Scalar) -> bool {
    s.l.iter().all(|&w| w == 0)
}

/// THE GUARD.
///
/// The first version of this filter compacted unconditionally, and on a call
/// with no zeros that is two allocations and a full copy of the scalars and the
/// points, buying nothing.
///
/// A previous session measured that as 9.2 -> 10.7 ms on `dust/spend` and this
/// guard was written to remove it. **That regression did not reproduce.**
/// Re-measured through this function on the real captured calls, interleaved,
/// best of nine, at 91.7 % idle, the dense half of each proof is:
///
/// | circuit | no filter | unguarded | guarded |
/// |---|---|---|---|
/// | `dust/spend`, 12 calls | 61.8 ms | 62.0 ms | 61.0 ms |
/// | `zswap/output`, 15 calls | 164.1 ms | 162.7 ms | 163.7 ms |
/// | `zswap/spend`, 15 calls | 326.0 ms | 323.4 ms | 326.9 ms |
///
/// Every arm is within 1.3 % of every other, which on this instrument means
/// "not resolvable" and not "equal". So the guard is NOT justified by the wall
/// time it was written for, and saying so is the point.
///
/// It is kept for a cost that IS resolvable, because it is a count and not a
/// timing: the unguarded policy transiently allocates and copies **11.0 MiB
/// (`dust/spend`), 28.0 MiB (`zswap/output`), 56.0 MiB (`zswap/spend`)** on the
/// dense calls of a single proof, every byte of it to drop nothing. On the
/// mobile targets this library exists for, that is the number that matters, and
/// the guard costs five lines and a scan to avoid it.
///
/// Those calls are not rare, and the aggregate hides them. Measured per call on
/// the real circuits through the upstream 0.7.1 prover, the distribution was not
/// merely skewed, it was bimodal with an empty middle:
///
/// | circuit | dense calls | their zero fraction | sparse calls | theirs |
/// |---|---|---|---|---|
/// | `dust/spend` | 12 of 24 | 0.00 .. 0.01 % | 12 | 40.67 .. 100 % |
/// | `zswap/output` | 15 of 32 | 0.00 .. 0.01 % | 17 | 48.24 .. 100 % |
/// | `zswap/spend` | 15 of 32 | 0.00 .. 0.00 % | 17 | 47.49 .. 100 % |
///
/// The aggregates were 38.9 / 39.5 / 40.0 %, and **not one call was near them**.
/// Designing against the aggregate would have compacted all 24 and lost on half.
///
/// The census of record is the Observer's, through this prover, in the sizes
/// the backend sees after this filter: dust/spend 22 calls — 12 of 8 192 and
/// ten of 297–4 862; zswap/output 30 calls — 14 of 16 384, one of 8 479 and 15
/// of 284–7 939; zswap/spend 30 calls — 15 of 32 768, one of 17 206 and 14 of
/// 283–14 578. The shape is the same: the dense calls are the ones this guard
/// leaves alone, and the sparse ones compact to a fraction of their size.
///
/// So: count first, compact only if the copy pays for itself. The count is one
/// streaming pass of four `u64` compares per scalar with no allocation; the
/// compaction is two allocations plus 32 + 144 (or 32 + 96) bytes moved per
/// surviving term.
///
/// The threshold is a policy, never a correctness input: every policy computes
/// the same group element, which `the_filter_threshold_does_not_change_the_result`
/// and `every_filter_policy_computes_the_same_point` pin. 1/8 was chosen before
/// that table existed and lands inside a gap with nothing in it from 0.01 % to
/// 40.67 %, so anything from about 0.1 % to 40 % would classify every real call
/// identically. That is worth saying plainly: the exact value is not load
/// bearing, the existence of a threshold is.
#[cfg(feature = "zero-scalar-filter")]
const ZERO_FILTER_DENOM: usize = 8;

/// `zeros` out of `n` — is compacting worth the copy?
#[cfg(feature = "zero-scalar-filter")]
#[inline]
fn worth_compacting(n: usize, zeros: usize) -> bool {
    zeros * ZERO_FILTER_DENOM >= n
}

/// Work per rayon task in the zero scan.
///
/// Sixteen times [`CHUNK`], and for the same reason `CHUNK` is 512 rather than
/// 32: chunk by the size that makes a task worth scheduling. A scan task does
/// four `u64` compares per scalar against a batch inversion's field
/// multiplications, so the same per-task overhead has to be amortised over far
/// more elements before parallelism pays. At k=15 this is four tasks, not
/// sixty-four.
///
/// Not feature-gated (unlike the filter it was written for): the streaming
/// MSM's scan ([`stream::count_zero_scalars`]) runs in every build.
const SCAN_CHUNK: usize = 8192;

/// Exact zero count. Serial below [`SCAN_CHUNK`]: at that size the scan is a
/// streaming read that finishes before rayon has finished handing out work.
#[cfg(feature = "zero-scalar-filter")]
fn count_zeros(scalars: &[Scalar]) -> usize {
    count_zero_scalars_impl(scalars)
}

/// The scan itself, compiled whatever the feature: the streaming MSM
/// ([`stream::count_zero_scalars`]) skips an all-zero block's base read
/// before the seam's filter — a feature and a policy — is reached at all.
fn count_zero_scalars_impl(scalars: &[Scalar]) -> usize {
    if scalars.len() <= SCAN_CHUNK {
        return scalars.iter().filter(|s| scalar_is_zero(s)).count();
    }
    scalars
        .par_chunks(SCAN_CHUNK)
        .map(|c| c.iter().filter(|s| scalar_is_zero(s)).count())
        .sum()
}

/// How many SRS affine caches have been built, and how many terms the filter
/// dropped. Relaxed counters bumped once per MSM call, not per element, so they
/// are free at 31 calls per proof — and they are what the tests assert on
/// instead of asserting on a timing.
static SRS_CACHE_BUILDS: AtomicU64 = AtomicU64::new(0);
static SRS_CACHE_POINTS: AtomicU64 = AtomicU64::new(0);
static CACHED_CALLS: AtomicU64 = AtomicU64::new(0);
static FILTER_COMPACTED_CALLS: AtomicU64 = AtomicU64::new(0);
static FILTER_SKIPPED_CALLS: AtomicU64 = AtomicU64::new(0);
static FILTER_DROPPED_TERMS: AtomicU64 = AtomicU64::new(0);
static FILTER_SEEN_TERMS: AtomicU64 = AtomicU64::new(0);
/// Jobs a fusing backend took whole where the filter would have compacted.
static FILTER_FUSED_CALLS: AtomicU64 = AtomicU64::new(0);

/// Bytes of affine SRS the cache is holding, since the last reset.
///
/// EXACT, not an estimate: the count of points actually normalised into a
/// cache, times the size of the affine representation. This is the whole price
/// of the SRS cache — 2^k points per array, two arrays per proving key, 96 B a
/// point — and it is the figure to weigh against any change to how the SRS is cached.
pub fn srs_cache_bytes() -> u64 {
    SRS_CACHE_POINTS.load(Ordering::Relaxed) * std::mem::size_of::<PointAffine>() as u64
}

/// `(srs_cache_builds, cached_calls, compacted_calls, skipped_calls,
/// dropped_terms, seen_terms)` since process start or the last reset.
pub fn periphery_counters() -> (u64, u64, u64, u64, u64, u64) {
    (
        SRS_CACHE_BUILDS.load(Ordering::Relaxed),
        CACHED_CALLS.load(Ordering::Relaxed),
        FILTER_COMPACTED_CALLS.load(Ordering::Relaxed),
        FILTER_SKIPPED_CALLS.load(Ordering::Relaxed),
        FILTER_DROPPED_TERMS.load(Ordering::Relaxed),
        FILTER_SEEN_TERMS.load(Ordering::Relaxed),
    )
}

/// Jobs of a batch a fusing backend ([`MsmBackend::fuses_batches`]) took
/// whole where the filter would have compacted them, since process start or
/// the last reset.
pub fn filter_fused_calls() -> u64 {
    FILTER_FUSED_CALLS.load(Ordering::Relaxed)
}

/// Whether this batch keeps its sparse jobs whole: the backend's answer
/// ([`MsmBackend::fuses_batches`]).
fn fused_sparse<B: MsmBackend + ?Sized>(backend: &B) -> bool {
    backend.fuses_batches()
}

/// Zero the periphery counters.
pub fn reset_periphery_counters() {
    for c in [
        &SRS_CACHE_BUILDS,
        &SRS_CACHE_POINTS,
        &CACHED_CALLS,
        &FILTER_COMPACTED_CALLS,
        &FILTER_SKIPPED_CALLS,
        &FILTER_DROPPED_TERMS,
        &FILTER_SEEN_TERMS,
        &FILTER_FUSED_CALLS,
    ] {
        c.store(0, Ordering::Relaxed);
    }
}

/// The filter's decision for one call.
///
/// `AllZero` and `Compact` are only ever produced by the feature-on `decide`,
/// but the two MSM entry points match on all three unconditionally so that the
/// feature-off build is the *same* control flow with one arm unreachable rather
/// than a second copy of each function. Public as the answer of
/// [`stream::block_many_job`].
#[cfg_attr(not(feature = "zero-scalar-filter"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Every scalar was zero: the whole MSM is the identity.
    AllZero,
    /// Not worth the copy — use the caller's slices as they are.
    Keep,
    /// Compact: `m` terms survive.
    Compact(usize),
}

/// Without the feature there is no filter: the scan, the policy and the
/// compaction are not compiled, and every call is forwarded as it arrives.
#[cfg(not(feature = "zero-scalar-filter"))]
fn decide_with(_scalars: &[Scalar], _allow_compact: bool) -> Filter {
    FILTER_SKIPPED_CALLS.fetch_add(1, Ordering::Relaxed);
    Filter::Keep
}

/// See the feature-on version. Compiled out: every call is forwarded.
#[cfg(not(feature = "zero-scalar-filter"))]
fn decide_counted(_n: usize, _zeros: usize, _allow_compact: bool) -> Filter {
    FILTER_SKIPPED_CALLS.fetch_add(1, Ordering::Relaxed);
    Filter::Keep
}

/// The filter's decision for one call on its own: compaction allowed.
fn decide(scalars: &[Scalar]) -> Filter {
    decide_with(scalars, true)
}

#[cfg(feature = "zero-scalar-filter")]
fn decide_with(scalars: &[Scalar], allow_compact: bool) -> Filter {
    // No scan under `Off`: `decide_counted` keeps the call before it looks
    // at the count.
    let zeros = if zero_filter_policy() == ZeroFilterPolicy::Off {
        0
    } else {
        count_zeros(scalars)
    };
    decide_counted(scalars.len(), zeros, allow_compact)
}

/// [`decide_with`] on a count the caller has taken: `zeros` of the call's
/// `n` scalars are zero. The rule, in one place, for both.
#[cfg(feature = "zero-scalar-filter")]
fn decide_counted(n: usize, zeros: usize, allow_compact: bool) -> Filter {
    let policy = zero_filter_policy();
    if policy == ZeroFilterPolicy::Off {
        FILTER_SKIPPED_CALLS.fetch_add(1, Ordering::Relaxed);
        return Filter::Keep;
    }
    FILTER_SEEN_TERMS.fetch_add(n as u64, Ordering::Relaxed);
    if zeros == n {
        FILTER_DROPPED_TERMS.fetch_add(n as u64, Ordering::Relaxed);
        return Filter::AllZero;
    }
    // THE GUARD, and the one line that separates it from the version that
    // regressed, which copied regardless.
    if !worth_compacting(n, zeros) {
        FILTER_SKIPPED_CALLS.fetch_add(1, Ordering::Relaxed);
        return Filter::Keep;
    }
    if zeros == 0 {
        // Nothing to drop: the copy would be pure loss.
        FILTER_SKIPPED_CALLS.fetch_add(1, Ordering::Relaxed);
        return Filter::Keep;
    }
    if !allow_compact {
        // The filter would compact this one; a job of a batch for a backend
        // that fuses it goes whole instead, since whole in the batch costs
        // less than compacted on its own (`MsmBackend::fuses_batches`).
        FILTER_FUSED_CALLS.fetch_add(1, Ordering::Relaxed);
        return Filter::Keep;
    }
    FILTER_COMPACTED_CALLS.fetch_add(1, Ordering::Relaxed);
    FILTER_DROPPED_TERMS.fetch_add(zeros as u64, Ordering::Relaxed);
    Filter::Compact(n - zeros)
}

/// Batch-normalise a whole base array once, for a caller that will keep the
/// result — the SRS cache in `pnp-keygen`'s `Srs`.
///
/// Same converter, same chunking and the same per-point exact batch inversion
/// as the per-call path, so a cached commit and an uncached one see bit-equal
/// bases. `the_cached_path_matches_the_uncached_one` is the test.
pub fn to_affine_vec(bases: &[Point]) -> Vec<PointAffine> {
    SRS_CACHE_BUILDS.fetch_add(1, Ordering::Relaxed);
    SRS_CACHE_POINTS.fetch_add(bases.len() as u64, Ordering::Relaxed);
    let mut out = vec![blst::blst_p1_affine::default(); bases.len()];
    // SAFETY: equal lengths by construction.
    unsafe { to_affine_parallel(bases, &mut out) };
    out
}

/// MSM over bases that are already affine — no conversion, no scratch vector.
///
/// This is the SRS cache's entry point. It applies the same guarded zero
/// filter as [`msm_g1_projective`]; here a dropped term also skips being
/// copied out of the cache.
pub fn msm_g1_cached_affine(scalars: &[Scalar], bases: &[PointAffine]) -> Point {
    msm_g1_cached_affine_on(backend(), scalars, bases)
}

/// [`msm_g1_cached_affine`] against a named backend rather than the installed
/// one — the same filter, the same counters. What a backend's default
/// [`MsmBackend::msm_g1_blocks`] runs per block on *itself*, so a stream
/// handed to one backend never re-routes through the slot.
pub fn msm_g1_cached_affine_on<B: MsmBackend + ?Sized>(
    backend: &B,
    scalars: &[Scalar],
    bases: &[PointAffine],
) -> Point {
    assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
    let n = scalars.len();
    if n == 0 {
        return identity();
    }
    CACHED_CALLS.fetch_add(1, Ordering::Relaxed);

    match decide(scalars) {
        Filter::AllZero => identity(),
        Filter::Keep => backend.msm_g1(scalars, bases),
        Filter::Compact(m) => {
            let mut s: Vec<Scalar> = Vec::with_capacity(m);
            let mut b: Vec<PointAffine> = Vec::with_capacity(m);
            for (x, p) in scalars.iter().zip(bases) {
                if !scalar_is_zero(x) {
                    s.push(*x);
                    b.push(*p);
                }
            }
            debug_assert_eq!(s.len(), m);
            backend.msm_g1(&s, &b)
        }
    }
}

/// Maximum independent commitments submitted together. Backends still enforce
/// their own byte budget and can answer each job sequentially. In particular,
/// the CPU default retains one MSM's scratch and its existing worker cap.
pub const COMMIT_BATCH_SIZE: usize = 4;

/// Cached-affine MSMs in input order, retaining the single-call zero filter.
///
/// Dense jobs are handed to the backend in batches of up to
/// [`COMMIT_BATCH_SIZE`], gathered across the whole list and borrowing the
/// caller's slices, so one table stays one slice by address and the backend
/// fuses them. A sparse job is compacted and answered on its own — or, for a
/// backend that [`MsmBackend::batches_distinct_bases`], gathered with the
/// other compacted jobs into batches of up to [`COMMIT_BATCH_SIZE`] and
/// [`COMPACTED_BATCH_BYTES`] of copies; for one that
/// [`MsmBackend::fuses_batches`], kept whole among the dense ones. An
/// all-zero job is the identity and reaches no backend. Every path computes
/// the same point.
pub fn msm_g1_cached_affine_many(jobs: &[MsmJob<'_>]) -> Vec<Point> {
    msm_g1_cached_affine_many_on(backend(), jobs)
}

/// [`msm_g1_cached_affine_many`] on a named backend rather than the installed
/// one: what [`MsmBackend::msm_g1_many_blocks`]'s default runs per block on
/// itself.
pub(crate) fn msm_g1_cached_affine_many_on<B: MsmBackend + ?Sized>(
    backend: &B,
    jobs: &[MsmJob<'_>],
) -> Vec<Point> {
    many_on(backend, jobs, fused_sparse(backend))
}

/// [`msm_g1_cached_affine_many`] on a given backend; `fused` is its answer to
/// [`MsmBackend::fuses_batches`] (or the override). With `fused`, a sparse job
/// stays whole — the caller's slices, so the shared table is still one slice
/// by address and the backend fuses the batch; without, it is compacted and
/// answered on its own, as a single call would be. Either way the same point.
fn many_on<B: MsmBackend + ?Sized>(backend: &B, jobs: &[MsmJob<'_>], fused: bool) -> Vec<Point> {
    for job in jobs {
        assert_eq!(job.scalars.len(), job.bases.len(), "msm: length mismatch");
    }
    let distinct = backend.batches_distinct_bases();
    let mut out = vec![identity(); jobs.len()];
    // Dense jobs borrow the caller's slices: a batch of them costs no memory.
    let mut dense: Vec<(usize, MsmJob<'_>)> = Vec::with_capacity(COMMIT_BATCH_SIZE);
    // Compacted jobs own their copies: at most COMMIT_BATCH_SIZE of them, and
    // at most COMPACTED_BATCH_BYTES, are alive at once.
    let mut compacted: Vec<(usize, Vec<Scalar>, Vec<PointAffine>)> = Vec::new();
    let mut compacted_bytes = 0usize;
    for (i, job) in jobs.iter().enumerate() {
        if job.scalars.is_empty() {
            continue;
        }
        CACHED_CALLS.fetch_add(1, Ordering::Relaxed);
        match decide_with(job.scalars, !fused) {
            Filter::AllZero => {}
            Filter::Keep => {
                dense.push((i, *job));
                if dense.len() == COMMIT_BATCH_SIZE {
                    flush_dense(backend, &mut dense, &mut out);
                }
            }
            Filter::Compact(m) => {
                let (scalars, bases) = compact_job(job.scalars, job.bases, m);
                if !distinct {
                    out[i] = backend.msm_g1(&scalars, &bases);
                    continue;
                }
                let bytes =
                    m * (std::mem::size_of::<Scalar>() + std::mem::size_of::<PointAffine>());
                if !compacted.is_empty() && compacted_bytes + bytes > COMPACTED_BATCH_BYTES {
                    flush_compacted(backend, &mut compacted, &mut out);
                    compacted_bytes = 0;
                }
                compacted.push((i, scalars, bases));
                compacted_bytes += bytes;
                if compacted.len() == COMMIT_BATCH_SIZE {
                    flush_compacted(backend, &mut compacted, &mut out);
                    compacted_bytes = 0;
                }
            }
        }
    }
    flush_dense(backend, &mut dense, &mut out);
    flush_compacted(backend, &mut compacted, &mut out);
    out
}

/// A job's non-zero terms, copied out in order: what [`Filter::Compact`]`(m)`
/// sends in its place, `m` scalars and their bases. The copy the batch path
/// makes, and the one a backend driving the stream step's requests itself
/// ([`stream::block_many_job`]) makes.
pub fn compact_job(
    scalars: &[Scalar],
    bases: &[PointAffine],
    m: usize,
) -> (Vec<Scalar>, Vec<PointAffine>) {
    assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
    let mut s = Vec::with_capacity(m);
    let mut b = Vec::with_capacity(m);
    for (scalar, base) in scalars.iter().zip(bases) {
        if !scalar_is_zero(scalar) {
            s.push(*scalar);
            b.push(*base);
        }
    }
    debug_assert_eq!(s.len(), m);
    (s, b)
}

/// The compacted copies a batch may hold at once (`many_on`): four jobs of a
/// k=15 column are at most 16 MiB; a desktop's k=20 column is bounded here
/// rather than by the batch size.
pub const COMPACTED_BATCH_BYTES: usize = 64 << 20;

fn flush_dense<B: MsmBackend + ?Sized>(
    backend: &B,
    dense: &mut Vec<(usize, MsmJob<'_>)>,
    out: &mut [Point],
) {
    if dense.is_empty() {
        return;
    }
    // One job is a single, not a batch of one: the plain call, on every
    // backend, is what a lone commitment always was.
    if dense.len() == 1 {
        let (i, j) = dense.pop().unwrap();
        out[i] = backend.msm_g1(j.scalars, j.bases);
        return;
    }
    let jobs: Vec<MsmJob<'_>> = dense.iter().map(|(_, j)| *j).collect();
    let points = backend.msm_g1_many(&jobs);
    assert_eq!(points.len(), jobs.len(), "msm: batch result count mismatch");
    for ((i, _), p) in dense.drain(..).zip(points) {
        out[i] = p;
    }
}

fn flush_compacted<B: MsmBackend + ?Sized>(
    backend: &B,
    compacted: &mut Vec<(usize, Vec<Scalar>, Vec<PointAffine>)>,
    out: &mut [Point],
) {
    if compacted.is_empty() {
        return;
    }
    if compacted.len() == 1 {
        let (i, s, b) = compacted.pop().unwrap();
        out[i] = backend.msm_g1(&s, &b);
        return;
    }
    let points = {
        let jobs: Vec<MsmJob<'_>> = compacted
            .iter()
            .map(|(_, s, b)| MsmJob {
                scalars: s,
                bases: b,
            })
            .collect();
        let points = backend.msm_g1_many(&jobs);
        assert_eq!(points.len(), jobs.len(), "msm: batch result count mismatch");
        points
    };
    for ((i, _, _), p) in compacted.drain(..).zip(points) {
        out[i] = p;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scalar from a u64, via blst, so the tests need no curve crate.
    fn fr(v: u64) -> Scalar {
        let mut out = blst::blst_fr::default();
        let limbs = [v, 0, 0, 0];
        unsafe { blst::blst_fr_from_uint64(&mut out, limbs.as_ptr()) };
        out
    }

    fn random_fr(rng: &mut impl rand::RngCore) -> Scalar {
        // Reduce 64 random bytes into the field, as `Fq::random` does.
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let mut scalar = blst::blst_scalar::default();
        let mut out = blst::blst_fr::default();
        unsafe {
            blst::blst_scalar_from_be_bytes(&mut scalar, wide.as_ptr(), 64);
            blst::blst_fr_from_scalar(&mut out, &scalar);
        }
        out
    }

    fn random_point(rng: &mut impl rand::RngCore) -> Point {
        let mut msg = [0u8; 32];
        rng.fill_bytes(&mut msg);
        let mut p = blst::blst_p1::default();
        unsafe {
            blst::blst_hash_to_g1(
                &mut p,
                msg.as_ptr(),
                msg.len(),
                ptr::null(),
                0,
                ptr::null(),
                0,
            )
        };
        p
    }

    fn setup(n: usize) -> (Vec<Scalar>, Vec<PointAffine>) {
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
        let scalars: Vec<Scalar> = (0..n).map(|_| random_fr(&mut rng)).collect();
        let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
        let mut affine = vec![blst::blst_p1_affine::default(); n];
        unsafe { to_affine_parallel(&proj, &mut affine) };
        (scalars, affine)
    }

    /// Naive definition: one scalar multiplication per term, added up.
    fn naive(scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        let mut acc = blst::blst_p1::default();
        for (s, b) in scalars.iter().zip(bases) {
            let mut bp = blst::blst_p1::default();
            let mut term = blst::blst_p1::default();
            let mut bytes = [0u8; 32];
            fr_to_bytes_le(s, &mut bytes);
            unsafe {
                blst::blst_p1_from_affine(&mut bp, b);
                blst::blst_p1_mult(&mut term, &bp, bytes.as_ptr(), NBITS);
                blst::blst_p1_add_or_double(&mut acc, &acc, &term);
            }
        }
        acc
    }

    fn eq(a: &Point, b: &Point) -> bool {
        unsafe { blst::blst_p1_is_equal(a, b) }
    }

    #[test]
    fn chunked_msm_matches_the_definition() {
        for n in [1usize, 2, 17, 500, 4096, 9000] {
            let (scalars, bases) = setup(n);
            let expected = naive(&scalars, &bases);
            assert!(
                eq(&CpuBackend::default().msm_g1(&scalars, &bases), &expected),
                "auto chunking wrong at n={n}"
            );
        }
    }

    #[test]
    fn the_chunk_size_does_not_change_the_result() {
        let (scalars, bases) = setup(9000);
        let expected = naive(&scalars, &bases);
        for cap in [None, Some(1usize), Some(2), Some(4), Some(16), Some(1000)] {
            assert!(
                eq(
                    &CpuBackend { thread_cap: cap }.msm_g1(&scalars, &bases),
                    &expected
                ),
                "thread_cap={cap:?} changed the result"
            );
        }
    }

    #[test]
    fn empty_input_is_the_identity() {
        assert!(eq(&CpuBackend::default().msm_g1(&[], &[]), &identity()));
    }

    // ---------------------------------------------------------------------
    // THE SEAM PERIPHERY
    //
    // Every one of these asserts on a *group element* or on a counter, never on
    // a timing: the periphery is only allowed to be faster, never different.
    // ---------------------------------------------------------------------

    /// The zero-filter policy and the periphery counters are process-global,
    /// and cargo runs tests in one process on many threads. The two tests that
    /// write either of them take this first; everything else only reads
    /// results, which are policy-independent by construction.
    #[cfg(feature = "zero-scalar-filter")]
    static POLICY: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// `n` terms of which `zeros` are the zero scalar, spread evenly so the
    /// count is not clustered at one end of a rayon chunk.
    fn setup_with_zeros(n: usize, zeros: usize) -> (Vec<Scalar>, Vec<Point>, Vec<PointAffine>) {
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
        let mut scalars: Vec<Scalar> = (0..n).map(|_| random_fr(&mut rng)).collect();
        if zeros > 0 {
            let step = n as f64 / zeros as f64;
            for i in 0..zeros {
                scalars[((i as f64 * step) as usize).min(n - 1)] = blst::blst_fr::default();
            }
        }
        let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
        let affine = to_affine_vec(&proj);
        (scalars, proj, affine)
    }

    #[test]
    fn to_affine_vec_matches_the_per_call_conversion() {
        // The cache is only sound if a base normalised once, in bulk, is the
        // same bytes as one normalised per call. Batch inversion is per-point
        // exact, but "is" beats "should be".
        for n in [1usize, 700, 4096, 9000] {
            let mut rng = <rand_chacha::ChaCha8Rng as rand::SeedableRng>::seed_from_u64(3);
            let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
            let cached = to_affine_vec(&proj);
            let mut per_call = vec![blst::blst_p1_affine::default(); n];
            unsafe { to_affine_parallel(&proj, &mut per_call) };
            for (i, (a, b)) in cached.iter().zip(&per_call).enumerate() {
                assert_eq!(a.x.l, b.x.l, "x differs at {i} of {n}");
                assert_eq!(a.y.l, b.y.l, "y differs at {i} of {n}");
            }
        }
    }

    #[test]
    fn the_cached_affine_entry_agrees_with_the_projective_one() {
        // What `Srs::commit` swaps one for the other, at every zero density
        // either line can produce.
        for n in [1usize, 33, 1024, 9000] {
            for zeros in [0, n / 100, n * 2 / 5, n - 1] {
                let (scalars, proj, affine) = setup_with_zeros(n, zeros);
                let want = naive(&scalars, &affine);
                assert!(
                    eq(&msm_g1_projective(&scalars, &proj), &want),
                    "projective entry wrong at n={n} zeros={zeros}"
                );
                assert!(
                    eq(&msm_g1_cached_affine(&scalars, &affine), &want),
                    "cached entry wrong at n={n} zeros={zeros}"
                );
            }
        }
    }

    #[test]
    fn the_filter_threshold_does_not_change_the_result() {
        // The guard decides whether to compact. It is a cost decision, so it
        // must be invisible in the output: force both branches at the same
        // input and demand the same point. `worth_compacting` is exercised
        // directly because the threshold is what is under test.
        for n in [16usize, 1024, 9000] {
            for zeros in [0, 1, n / 16, n / 8, n / 2, n - 1] {
                let (scalars, _, affine) = setup_with_zeros(n, zeros);
                let want = naive(&scalars, &affine);

                let mut s: Vec<Scalar> = Vec::new();
                let mut b: Vec<PointAffine> = Vec::new();
                for (x, p) in scalars.iter().zip(&affine) {
                    if !scalar_is_zero(x) {
                        s.push(*x);
                        b.push(*p);
                    }
                }
                let compacted = CpuBackend::default().msm_g1(&s, &b);
                let kept = CpuBackend::default().msm_g1(&scalars, &affine);
                assert!(
                    eq(&compacted, &kept) && eq(&kept, &want),
                    "compaction changed the group element at n={n} zeros={zeros}"
                );
            }
        }
    }

    #[test]
    fn all_zero_scalars_are_the_identity() {
        let n = 2048;
        let (_, proj, affine) = setup_with_zeros(n, 0);
        let zeros = vec![blst::blst_fr::default(); n];
        assert!(eq(&msm_g1_projective(&zeros, &proj), &identity()));
        assert!(eq(&msm_g1_cached_affine(&zeros, &affine), &identity()));
    }

    /// A backend that fuses its batches gets a sparse job whole — the caller's
    /// slice, so the table stays one slice by address — and the same point;
    /// one that does not gets it compacted, as a single call would be.
    #[cfg(feature = "zero-scalar-filter")]
    #[test]
    fn a_fusing_backend_gets_sparse_jobs_whole_and_the_same_point() {
        use std::sync::Mutex;
        struct Spy {
            fuse: bool,
            distinct: bool,
            seen: Mutex<Vec<(usize, usize, bool)>>, // (len, bases ptr, in a batch)
        }
        impl MsmBackend for Spy {
            fn name(&self) -> &'static str {
                "spy"
            }
            fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
                self.seen
                    .lock()
                    .unwrap()
                    .push((scalars.len(), bases.as_ptr() as usize, false));
                CpuBackend::default().msm_g1(scalars, bases)
            }
            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
                for j in jobs {
                    self.seen.lock().unwrap().push((
                        j.scalars.len(),
                        j.bases.as_ptr() as usize,
                        true,
                    ));
                }
                CpuBackend::default().msm_g1_many(jobs)
            }
            fn fuses_batches(&self) -> bool {
                self.fuse
            }
            fn batches_distinct_bases(&self) -> bool {
                self.distinct
            }
        }
        let _lock = POLICY.lock().unwrap_or_else(|e| e.into_inner());
        let saved = zero_filter_policy();
        set_zero_filter_policy(ZeroFilterPolicy::Guarded);
        let n = 2048;
        let (dense, _, affine) = setup_with_zeros(n, 0);
        let (sparse, _, _) = setup_with_zeros(n, n * 2 / 5);
        let zeros = sparse.iter().filter(|s| scalar_is_zero(s)).count();
        let jobs = [
            MsmJob {
                scalars: &dense,
                bases: &affine,
            },
            MsmJob {
                scalars: &sparse,
                bases: &affine,
            },
        ];
        let want = CpuBackend::default().msm_g1_many(&jobs);
        let table = affine.as_ptr() as usize;
        for fuse in [false, true] {
            let spy = Spy {
                fuse,
                distinct: false,
                seen: Mutex::new(Vec::new()),
            };
            reset_periphery_counters();
            let got = many_on(&spy, &jobs, fused_sparse(&spy));
            assert!(
                eq(&got[0], &want[0]) && eq(&got[1], &want[1]),
                "fuse={fuse}: a different point"
            );
            let seen = spy.seen.into_inner().unwrap();
            let sparse_seen = seen
                .iter()
                .find(|(len, _, _)| *len != n || !seen.iter().any(|(l, _, _)| *l == n - zeros))
                .copied();
            if fuse {
                assert_eq!(
                    seen,
                    vec![(n, table, true), (n, table, true)],
                    "fused: both whole, one table, one batch"
                );
                assert_eq!(filter_fused_calls(), 1);
            } else {
                assert!(
                    seen.contains(&(
                        n - zeros,
                        seen.iter().find(|(l, _, _)| *l == n - zeros).unwrap().1,
                        false
                    )),
                    "compacted alone: {seen:?}"
                );
                // A lone dense job is a single, not a batch of one.
                assert!(
                    seen.iter().any(|(l, p, b)| *l == n && *p == table && !*b),
                    "the dense one alone: {seen:?}"
                );
                assert_ne!(
                    seen.iter().find(|(l, _, _)| *l == n - zeros).unwrap().1,
                    table,
                    "compacted bases are a copy"
                );
                assert_eq!(filter_fused_calls(), 0);
                let _ = sparse_seen;
            }
        }
        // A backend that batches distinct bases gets the compacted jobs of a
        // batch together: both copies in one `msm_g1_many`, the dense one in
        // its own, and the same points.
        {
            let (sparse2, _, _) = setup_with_zeros(n, n / 3);
            let zeros2 = sparse2.iter().filter(|s| scalar_is_zero(s)).count();
            let jobs = [
                MsmJob {
                    scalars: &sparse,
                    bases: &affine,
                },
                MsmJob {
                    scalars: &dense,
                    bases: &affine,
                },
                MsmJob {
                    scalars: &sparse2,
                    bases: &affine,
                },
            ];
            let want = CpuBackend::default().msm_g1_many(&jobs);
            let spy = Spy {
                fuse: false,
                distinct: true,
                seen: Mutex::new(Vec::new()),
            };
            let got = many_on(&spy, &jobs, false);
            assert!(
                (0..3).all(|k| eq(&got[k], &want[k])),
                "distinct: a different point"
            );
            let seen = spy.seen.into_inner().unwrap();
            assert_eq!(seen.len(), 3, "{seen:?}");
            // The lone dense job is a single; the two compacted ones are one batch.
            assert_eq!(
                seen[0],
                (n, table, false),
                "the dense job first, whole, over the table, alone"
            );
            assert!(
                seen[1].2 && seen[2].2,
                "the compacted pair in a batch: {seen:?}"
            );
            assert_eq!(
                (seen[1].0, seen[2].0),
                (n - zeros, n - zeros2),
                "the compacted pair, in order: {seen:?}"
            );
            assert!(
                seen[1].1 != table && seen[2].1 != table && seen[1].1 != seen[2].1,
                "two copies: {seen:?}"
            );
        }
        set_zero_filter_policy(saved);
    }

    #[test]
    #[cfg(feature = "zero-scalar-filter")]
    fn the_guard_compacts_a_sparse_call_and_leaves_a_dense_one_alone() {
        let _lock = POLICY.lock().unwrap_or_else(|e| e.into_inner());
        set_zero_filter_policy(ZeroFilterPolicy::Guarded);
        // THE DEFECT THIS FIXES. Unconditional compaction lost 9.2 -> 10.7 ms
        // on the dense `dust/spend` calls, because a call with no zeros pays
        // two allocations and a full copy for nothing. Counted rather than
        // timed: the timing is in the report, the behaviour belongs here.
        let n = 8192;

        let (dense, _, affine) = setup_with_zeros(n, 0);
        reset_periphery_counters();
        let _ = msm_g1_cached_affine(&dense, &affine);
        let (_, _, compacted, skipped, dropped, _) = periphery_counters();
        assert_eq!(
            (compacted, skipped, dropped),
            (0, 1, 0),
            "a dense call must not be compacted"
        );

        let (sparse, _, affine) = setup_with_zeros(n, n * 2 / 5);
        reset_periphery_counters();
        let _ = msm_g1_cached_affine(&sparse, &affine);
        let (_, _, compacted, skipped, dropped, seen) = periphery_counters();
        assert_eq!(compacted, 1, "a 40 % zero call must be compacted");
        assert_eq!(skipped, 0);
        assert_eq!(seen, n as u64);
        assert!(
            dropped >= (n as u64 * 39) / 100,
            "expected ~40 % dropped, got {dropped} of {n}"
        );

        // And exactly at the boundary the decision is defined, not accidental.
        assert!(worth_compacting(8, 1));
        assert!(!worth_compacting(8, 0));
        assert!(!worth_compacting(9, 1));
        assert!(worth_compacting(16, 2));
    }

    #[test]
    #[cfg(feature = "zero-scalar-filter")]
    fn every_filter_policy_computes_the_same_point() {
        let _lock = POLICY.lock().unwrap_or_else(|e| e.into_inner());
        // Off / Guarded are two cost policies over one function.
        // If either of them changed the group element it would change a proof
        // byte, so they are pinned against each other here rather than only at
        // the proof level.
        let saved = zero_filter_policy();
        for n in [16usize, 1024, 9000] {
            for zeros in [0, 1, n / 16, n * 2 / 5, n - 1] {
                let (scalars, proj, affine) = setup_with_zeros(n, zeros);
                let want = naive(&scalars, &affine);
                for p in [ZeroFilterPolicy::Off, ZeroFilterPolicy::Guarded] {
                    set_zero_filter_policy(p);
                    assert!(
                        eq(&msm_g1_cached_affine(&scalars, &affine), &want),
                        "{p:?} wrong on the cached entry at n={n} zeros={zeros}"
                    );
                    assert!(
                        eq(&msm_g1_projective(&scalars, &proj), &want),
                        "{p:?} wrong on the projective entry at n={n} zeros={zeros}"
                    );
                }
            }
        }
        set_zero_filter_policy(saved);
    }

    #[test]
    #[cfg(feature = "zero-scalar-filter")]
    fn counting_zeros_is_exact_however_it_is_chunked() {
        // The count crosses PARALLEL_MIN and is summed across rayon chunks;
        // an off-by-one there would silently mis-route the guard.
        for n in [0usize, 1, 999, 1024, 1025, 9000] {
            for zeros in [0, 1, n / 3, n] {
                if zeros > n {
                    continue;
                }
                let (scalars, _, _) = if n == 0 {
                    (Vec::new(), Vec::new(), Vec::new())
                } else {
                    setup_with_zeros(n, zeros)
                };
                let want = scalars.iter().filter(|s| scalar_is_zero(s)).count();
                assert_eq!(count_zeros(&scalars), want, "n={n} zeros={zeros}");
            }
        }
    }

    #[test]
    fn montgomery_conversion_matches_blst_scalar() {
        // The one piece of `Fq` this crate had to reimplement. Cross-check it
        // against blst's own fr -> scalar path, which is a different function.
        for v in [0u64, 1, 2, 12345, u64::MAX] {
            let f = fr(v);
            let mut ours = [0u8; 32];
            fr_to_bytes_le(&f, &mut ours);

            let mut theirs = blst::blst_scalar::default();
            unsafe { blst::blst_scalar_from_fr(&mut theirs, &f) };
            assert_eq!(ours, theirs.b, "value {v}");
        }
    }
}
