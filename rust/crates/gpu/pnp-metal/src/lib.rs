//! A Metal backend for BLS12-381 G1 on Apple GPUs: multi-scalar multiplication
//! on the sorted shared-bucket kernel in `sorted`, the device transform and
//! numerator window for the paged prover, and the scratch limits, shader cache
//! and submission budget a phone needs.
//!
//! # What this is
//!
//! A complete, verified bucket-method multi-scalar multiplication on the Apple
//! GPU: 384-bit Montgomery multiplication in MSL, G1 Jacobian arithmetic in
//! `blst_p1`'s exact layout, window decomposition, per-thread bucket
//! accumulation, running-sum reduction, and Horner recombination on the host.
//! It implements [`MsmBackend`] and passes the same differential suite the CPU
//! backend does.
//!
//! # What it measured
//!
//! It crosses over around 2^16 and is far behind below it, on a 40-core Apple
//! laptop GPU:
//!
//! | n | Metal | blst | |
//! |---|---|---|---|
//! | 2^12 | 10.8 ms | 4.0 ms | 2.68x slower |
//! | 2^13 | 11.3 ms | 5.3 ms | **2.14x slower** |
//! | 2^14 | 15.0 ms | 9.6 ms | 1.56x slower |
//! | 2^15 | 21.8 ms | 19.0 ms | 1.15x slower |
//! | 2^16 | 35.6 ms | 37.7 ms | 0.94x — *faster* |
//! | 2^17 | 63.8 ms | 75.0 ms | 0.85x — *faster* |
//!
//! The blst column reproduces an independent baseline, which is what says the
//! CPU side was not depressed by machine load.
//!
//! Past 2^17 the ratio stops being monotone — 2^18 1.11x slower, 2^19 0.81x
//! faster, 2^20 1.26x slower — because *blst* is lumpy there, not Metal. Metal
//! doubles smoothly (63.8 / 118.4 / 228.0 / 448.0) while blst's window
//! heuristic steps (75.0 / 107.1 / 281.5 / 356.2). Before the field-arithmetic
//! fix described below Metal measured slower at every size, never crossing
//! over.
//!
//! **None of which mattered for this kernel, because of where the prover
//! lives.** The k=13 circuit's largest MSM is 8 192 points, and
//! a census replay of all 27 calls of a k=13 proof — the proxy census of the
//! time — through both backends: blst 93.2 ms, Metal
//! 263.7 ms, **this kernel won 0 of 27**. Per-call best — an oracle picking
//! the faster device for free — was 93.2 ms, exactly 1.000x. No dispatch
//! threshold could help it at k=13, because there was nothing to dispatch.
//!
//! What changed since: the sorted kernel replaced this one; the deployed
//! circuits replaced the proxy — dust/spend 22 calls, zswap/output 30,
//! zswap/spend 30 with 15 calls of 32 768; and through the seam the
//! sorted backend measured 1.05x on the k=15 proof alone and 1.14x under four
//! at a floor of 16 384. The policy's default table enables no GPU class: the
//! sorted kernel is what a host installs on an Apple GPU, through its explicit
//! backend selection.
//!
//! # Why, precisely
//!
//! Two causes, and the first one was originally missed.
//!
//! **The field arithmetic was 1.49x off.** The claim used to be that it was
//! done: 1.93 G modular multiplications per second against 0.466 G/s for
//! sixteen CPU threads of blst's assembly, "4.1x, not worth revisiting".
//! Rewriting `mont_mul`'s inner loop with a 64-bit accumulator instead of
//! comparison-synthesised carries — same limbs, same algorithm, bit-identical
//! output, about 25 lines — gives **2.89 G/s**, and takes the whole MSM at 2^16
//! from 62.7 ms to 35.6. Widening the *limbs* is the opposite of the fix and
//! was measured at 0.84x: the AGX ALU has no 64-bit multiplier, so
//! `mulhi(ulong, ulong)` expands 13x in machine code.
//!
//! **The bucket reduction is a fixed cost, and it dominates at small n.** Each
//! thread owns a private bucket array, so `bucket_reduce` sweeps
//! `nthreads x nbuckets` slots — 16 384 x 15 — whatever `n` is, because
//! `groups_for` saturates at 256 groups for every n >= 2048.
//! Measured phase split at 2^13: zero 0.30 ms, accumulate 6.14 ms, **reduce
//! 6.77 ms**. The fixed reduction costs more than the entire accumulation, and
//! by itself exceeds blst's whole 5.3 ms MSM. It is 51 % of GPU time at 2^13,
//! 14 % at 2^16 and 5 % at 2^18 — which is exactly why the deficit shrinks with
//! size, and why a pure "work multiplier" story (which predicts a flat ratio)
//! did not fit the measurements.
//!
//! The private buckets are also what pins the window at 4 bits: widening it
//! multiplies bucket memory and reduction work by the thread count instead of
//! buying parallelism. At 2^16 that is 51 M field multiplications against
//! blst's 20 M, a 2.6x work multiplier — a figure that holds at 2^16 and was
//! previously quoted, wrongly, right beside the 2^13 row. At 2^13 blst picks a
//! 10-bit window rather than 13, and the multiplier is about 4.2x, most of it
//! the reduction sweep rather than window passes.
//!
//! Wider windows are worse, not better. Measured at 2^18 with `--windows`:
//! w=4 ~190 ms, w=5 ~210, w=6 ~200, w=8 ~250, w=10 ~515, with a few per cent of
//! run-to-run spread that flips the w=5/w=6 ordering — so w=4 is the optimum
//! and the middle of the sweep should not be read to one decimal place. The
//! cause is the reduction, not cache pressure: at 2^18 accumulation gets
//! monotonically *faster* as the window widens (315 ms at w=2 down to 150 ms at
//! w=8) while the reduction explodes from 2.1 ms to 82 ms, near-perfectly
//! linear in `nthreads x nbuckets`.
//!
//! Transfer is not the problem and never was — 29 µs at 2^20, 0.02 % of the
//! MSM. Anyone who assumes a GPU backend fails on PCIe-style transfer costs is
//! debugging the wrong machine; this is unified memory.
//!
//! # So why is it here
//!
//! Three reasons, none of them "it might be faster on a different day".
//!
//! * **It is the evidence.** GPU work is gated behind a device
//!   measurement. This is that measurement, and deleting it would return the
//!   question to the realm of citations.
//! * **The next kernel started here, and is [`sorted`].** The one
//!   thing to change was [`shaders::CURVE`]'s private-bucket-per-thread
//!   structure, which is what ties the window to occupancy and what makes the
//!   reduction a fixed cost. Sharing buckets across threads — by sorting
//!   `(window, digit, point)` triples so each bucket has a single owner — is
//!   what `sorted::SortedBackend` does. Every primitive it needed (device and
//!   threadgroup atomics, SIMD shuffles, prefix sums, ballot) was checked to
//!   compile in MSL first, so it was an algorithm gap, not an
//!   API one.
//!
//!   The ceiling estimated for it was roughly 2.8x on the MSM at 2^16, which
//!   the seam converts to about 1.36x end to end. What it measured, per size
//!   in one process: a first win over blst at 2^14 and
//!   1.67x at 2^15 (blst 19.43 ms, sorted 11.62), and 1.05x on the deployed
//!   k=15 proof through the seam. An earlier version of this list said it
//!   would be aimed at 2^16 "while the prover issues nothing above 2^13" —
//!   true of the k=13 proxy; the deployed k=15 circuit issues 15 calls of
//!   32 768. It also said the field and curve layers were "within 2x of their
//!   own ceiling and not worth revisiting"; the field layer was in fact 1.49x
//!   off, which is where this kernel's crossover at 2^16 came from.
//! * **It exercises the seam.** A second real backend is what proves
//!   [`MsmBackend`] is an abstraction rather than a shape traced around the CPU
//!   implementation.
//!
//! # It is off by default
//!
//! Nothing installs this kernel. [`MetalBackend::install`] exists and must be
//! called deliberately. The sorted kernel ([`sorted::SortedBackend`]) is the
//! one a host installs on an Apple GPU, at a floor of 16 384 or its own.

#![cfg(target_vendor = "apple")]

pub mod gpu;
pub mod hybrid;
mod ntt;
pub mod scratch;
pub mod shader_cache;
pub mod sorted;
pub mod temporal;
mod window;

/// The policy and flight the native backends share (`pnp-gpu-native`).
pub use pnp_gpu_native::ntt as ntt_common;
pub use pnp_gpu_native::window as window_common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use rayon::prelude::*;

use gpu::{Dispatch, Gpu, GpuError};

/// The MSL sources, concatenated at construction.
pub mod shaders {
    /// 384-bit Montgomery arithmetic over the BLS12-381 base field.
    pub const FP: &str = include_str!("shaders/fp.metal");
    /// G1 in Jacobian coordinates, plus the bucket kernels.
    pub const CURVE: &str = include_str!("shaders/curve.metal");
    /// The shared-sorted-bucket MSM, ported from the Vulkan sibling.
    pub const MSM: &str = include_str!("shaders/msm.metal");
}

/// Window width in bits.
///
/// Four is the measured optimum for this kernel, and it is an optimum forced by
/// the private bucket arrays rather than chosen: at 2^18, w=4 measures ~190 ms,
/// w=6 ~200, w=8 ~250 and w=10 ~515. Raising it requires a different bucket
/// structure, not a different constant.
pub const DEFAULT_WINDOW_BITS: u32 = 4;

/// Below this many points the CPU handles it — for the private-bucket kernel
/// this type drives, whose measured crossover is between 2^15 and 2^16 (at
/// 2^15 it is 1.15x slower than blst, at 2^16 0.94x). An earlier value of
/// 1 024 shipped for a while and routed nine 1 115–1 854-point calls to a
/// kernel that loses them 5x; the lesson is the crate's.
///
/// The sorted kernel (`sorted::SortedBackend`) is a different backend with a
/// different crossover: measured per size in one process, it first beats blst
/// at 2^14 and is the secondary on macOS desktops at a floor of 16 384 (1.05x
/// at k=15 through the seam, 1.14x under four concurrent proofs). That floor is
/// not a constant here on purpose: it is the policy table's per-class floor
/// (`pnp_policy::GpuRule::class_floors`), handed to `with_min_points` by
/// whatever installs the backend, so the routing number lives in one place.
pub const DEFAULT_MIN_POINTS: usize = 65536;

struct Inner {
    gpu: Gpu,
    accum: metal::ComputePipelineState,
    reduce: metal::ComputePipelineState,
    zero: metal::ComputePipelineState,
}

// The contained handles are Objective-C objects with thread-safe reference
// counting, and every use of them is serialised by the `Mutex` in
// `MetalBackend`. `Send` is therefore all that is needed, and `Sync` is not
// claimed.
unsafe impl Send for Inner {}

/// A Metal implementation of [`MsmBackend`].
pub struct MetalBackend {
    inner: Mutex<Inner>,
    window_bits: u32,
    nwindows: u32,
    min_points: usize,
    fallback: CpuBackend,
    gpu_calls: AtomicUsize,
    cpu_calls: AtomicUsize,
}

impl MetalBackend {
    /// Compile the kernels and build the pipelines.
    ///
    /// This is warm-up, not a cheap constructor: runtime MSL compilation was
    /// measured at 31.6–34.9 ms and the first dispatch costs about 4.5 ms
    /// regardless of size. A backend built lazily on first use donates a fifth
    /// of a proof to its own startup.
    pub fn new() -> Result<Self, GpuError> {
        Self::with_window(DEFAULT_WINDOW_BITS)
    }

    pub fn with_window(window_bits: u32) -> Result<Self, GpuError> {
        assert!(
            (1..=16).contains(&window_bits),
            "window width must be 1..=16 bits, got {window_bits}"
        );

        // The window is a `#define` in the source, so specialising it means
        // recompiling. That is the price of one library per width, which is why
        // a backend is built for a single width rather than choosing per call.
        let src = format!(
            "{}\n{}",
            shaders::FP,
            shaders::CURVE.replace("#define WBITS 5", &format!("#define WBITS {window_bits}"))
        );
        let gpu = Gpu::new(&src)?;
        let accum = gpu.pipeline("bucket_accum")?;
        let reduce = gpu.pipeline("bucket_reduce")?;
        let zero = gpu.pipeline("zero_buf")?;

        let backend = MetalBackend {
            inner: Mutex::new(Inner {
                gpu,
                accum,
                reduce,
                zero,
            }),
            window_bits,
            nwindows: 255u32.div_ceil(window_bits),
            min_points: DEFAULT_MIN_POINTS,
            fallback: CpuBackend::default(),
            gpu_calls: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
        };
        backend.warm_up();
        backend.reset_counts();
        Ok(backend)
    }

    /// MSMs that reached the GPU, and MSMs the threshold sent to the CPU.
    ///
    /// Worth having because a test that installs this backend and then compares
    /// proof bytes will pass whether or not the GPU ever ran — the threshold,
    /// or a device that failed to initialise, would make it a CPU-against-CPU
    /// comparison that proves nothing.
    pub fn call_counts(&self) -> (usize, usize) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
        )
    }

    pub fn reset_counts(&self) {
        self.gpu_calls.store(0, Ordering::Relaxed);
        self.cpu_calls.store(0, Ordering::Relaxed);
    }

    /// Change the point count below which the CPU takes over.
    pub fn with_min_points(mut self, n: usize) -> Self {
        self.min_points = n;
        self
    }

    /// Pay the first-dispatch cost now rather than inside the first proof.
    pub fn warm_up(&self) {
        let scalars = vec![Fq::ONE; 64];
        let bases = vec![G1Affine::from(G1Projective::generator()); 64];
        let _ = self.msm_on_gpu(&scalars, &bases);
    }

    /// Install this backend for the whole process.
    ///
    /// Explicit, and not what a host installs: the *sorted* Metal kernel is
    /// (`sorted::SortedBackend::install`); this private-bucket kernel lost
    /// every call of a k=13 proof (0 of 27, `census_replay`) and is kept for
    /// the record and the hybrid. `PNP_FORCE_CPU=1` or
    /// `pnp_accel::force_cpu(true)` overrides whatever is installed.
    pub fn install(self) -> Result<(), Box<dyn MsmBackend>> {
        pnp_accel::set_backend(Box::new(self))
    }

    pub fn window_bits(&self) -> u32 {
        self.window_bits
    }

    fn nbuckets(&self) -> u32 {
        (1u32 << self.window_bits) - 1
    }

    /// How many point-groups to split across, per window.
    ///
    /// This is the occupancy knob and the source of the whole problem: threads
    /// = windows x groups, and each thread owns a private bucket array, so
    /// groups buy parallelism and cost memory *and* reduction work. 256 was the
    /// measured optimum at 2^14 and above.
    ///
    /// The saturation at 256 is why `bucket_reduce` costs the same at n=2 048
    /// as at n=262 144 — 16 384 threads x 15 buckets either way — which is what
    /// makes the small-n deficit so much worse than the large-n one. And 16 384
    /// threads is not enough for this GPU: `examples/field_throughput --sweep`
    /// measures the field kernel at 1.81 G modmul/s there against 2.92 at
    /// saturation, so the MSM runs at about 62 % of the machine before it
    /// touches a bucket. The knee is near 131 072 threads, not the ~16 000 an
    /// earlier version of these docs claimed.
    fn groups_for(&self, n: usize) -> u32 {
        let want = (n / 8).max(1).next_power_of_two();
        want.min(256) as u32
    }

    /// The GPU path, with no threshold check. Used by [`Self::warm_up`] and by
    /// the benchmark, which wants it at sizes the threshold would divert.
    pub fn msm_on_gpu(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len());
        let n = scalars.len();
        if n == 0 {
            return G1Projective::identity();
        }

        let ngroups = self.groups_for(n);
        let nthreads = self.nwindows * ngroups;
        let bucket_words = nthreads as usize * self.nbuckets() as usize * 36;

        let sc = scalars_as_u32(scalars);
        let pts = bases_as_u32(bases);

        let partials = {
            let inner = self.inner.lock().expect("metal backend poisoned");

            let b_sc = inner.gpu.buf_from(&sc);
            let b_pt = inner.gpu.buf_from(pts);
            let b_bk = inner.gpu.buf_zeroed(bucket_words * 4);
            let b_out = inner.gpu.buf_zeroed(nthreads as usize * 144);

            // `buf_zeroed` gives zeroed pages from the kernel, but a reused
            // allocation would not, and the bucket array is the one buffer
            // whose initial contents are read. Zeroing explicitly costs 0.3 ms
            // at 2^16 and removes the assumption.
            Dispatch::new(&inner.gpu, &inner.zero, bucket_words as u64)
                .buf(0, &b_bk)
                .u32(1, bucket_words as u32)
                .run()
                .expect("metal command buffer");

            Dispatch::new(&inner.gpu, &inner.accum, nthreads as u64)
                .buf(0, &b_sc)
                .buf(1, &b_pt)
                .buf(2, &b_bk)
                .u32(3, n as u32)
                .u32(4, ngroups)
                .run()
                .expect("metal command buffer");

            Dispatch::new(&inner.gpu, &inner.reduce, nthreads as u64)
                .buf(0, &b_bk)
                .buf(1, &b_out)
                .u32(2, nthreads)
                .run()
                .expect("metal command buffer");

            // SAFETY: the dispatch above has completed (`run` waits), and the
            // buffer was sized for exactly this many projective points.
            unsafe { u32_to_proj(&inner.gpu.read::<u32>(&b_out, nthreads as usize * 36)) }
        };

        // Per-window sums, then Horner across windows. A few thousand additions
        // on the host, in midnight-curves, so the recombination — where a
        // reimplementation goes wrong — is exact by construction rather than by
        // a second GPU kernel that would have to be verified separately.
        let per_window: Vec<G1Projective> = (0..self.nwindows as usize)
            .into_par_iter()
            .map(|w| {
                partials[w * ngroups as usize..(w + 1) * ngroups as usize]
                    .iter()
                    .fold(G1Projective::identity(), |a, b| a + b)
            })
            .collect();

        let mut acc = G1Projective::identity();
        for w in (0..self.nwindows as usize).rev() {
            for _ in 0..self.window_bits {
                acc = acc.double();
            }
            acc += per_window[w];
        }
        acc
    }
}

impl MsmBackend for MetalBackend {
    fn name(&self) -> &'static str {
        "metal-bucket"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        if scalars.len() < self.min_points {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            return self.fallback.msm_g1(scalars, bases);
        }
        self.gpu_calls.fetch_add(1, Ordering::Relaxed);
        self.msm_on_gpu(scalars, bases)
    }
}

/// `G1Affine` as raw 32-bit limbs, with no copy.
///
/// `G1Affine` is `#[repr(transparent)]` over `blst_p1_affine`: two base-field
/// elements in Montgomery form, little-endian 64-bit limbs — which is the same
/// bytes as little-endian 32-bit limbs. `pnp-accel`'s const assertions pin the
/// sizes; this asserts the one it depends on locally.
pub(crate) fn bases_as_u32(bases: &[G1Affine]) -> &[u32] {
    const _: () = assert!(std::mem::size_of::<G1Affine>() == 96);
    // SAFETY: 96 bytes is 24 u32, and `u32` has weaker alignment than the
    // 8-byte-aligned blst type.
    unsafe { std::slice::from_raw_parts(bases.as_ptr() as *const u32, bases.len() * 24) }
}

/// The inverse, for the kernel's Jacobian output.
///
/// # Safety
/// `raw` must be a whole number of `blst_p1`-shaped points written by the
/// reduction kernel.
pub(crate) unsafe fn u32_to_proj(raw: &[u32]) -> Vec<G1Projective> {
    const _: () = assert!(std::mem::size_of::<G1Projective>() == 144);
    assert_eq!(raw.len() % 36, 0);
    std::slice::from_raw_parts(raw.as_ptr() as *const G1Projective, raw.len() / 36).to_vec()
}

/// Canonical little-endian scalar words.
///
/// The same Montgomery reduction the blst path performs before its own
/// Pippenger — 0.7 ms at 2^14 — so it is not overhead this backend adds.
pub(crate) fn scalars_as_u32(scalars: &[Fq]) -> Vec<u32> {
    scalars
        .par_iter()
        .flat_map_iter(|s| {
            let b = s.to_bytes_le();
            (0..8).map(move |i| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()))
        })
        .collect()
}

/// [`scalars_as_u32`] into a slice the caller owns — a mapped Metal buffer,
/// in practice (`Gpu::write_scalars`) — so the words land where the device
/// reads them without a `Vec` between. Same convention, same words at the
/// same positions: scalar `i` is `dst[8 * i..8 * i + 8]`, canonical, little
/// endian. `dst` must be exactly eight words per scalar.
pub(crate) fn scalars_into_u32(scalars: &[Fq], dst: &mut [u32]) {
    assert_eq!(dst.len(), scalars.len() * 8);
    dst.par_chunks_mut(8)
        .zip(scalars.par_iter())
        .for_each(|(d, s)| {
            let b = s.to_bytes_le();
            for (i, w) in d.iter_mut().enumerate() {
                *w = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
            }
        });
}

#[cfg(test)]
mod scalar_convention {
    //! This crate's scalar encoder is the shared one, spelled with rayon.
    //!
    //! Both exist on purpose: `pnp_accel::words::scalar_words` must compile for
    //! `wasm32-unknown-unknown`, where a rayon pool is a thread pool that does
    //! not exist, so it is serial. This crate is native and parallelises it.
    //!
    //! What must NOT differ is the convention. Canonical, out of Montgomery, is
    //! the integer the shader's window decomposition needs; the struct's own
    //! bytes are Montgomery form and decompose a different one. A crate that
    //! drifted to the other convention would keep agreeing with itself and stop
    //! agreeing with everything that crosses a boundary — which is what happened
    //! to the browser bridge, and cost a whole wrong proof to find.
    use super::*;
    use ff::Field;
    use rand::SeedableRng;

    #[test]
    fn it_agrees_with_the_shared_codec() {
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0x5CA1);
        for n in [0usize, 1, 7, 64, 1000] {
            let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
            assert_eq!(
                scalars_as_u32(&s),
                pnp_accel::words::scalar_words(&s),
                "n={n}"
            );
            let mut dst = vec![u32::MAX; n * 8];
            scalars_into_u32(&s, &mut dst);
            assert_eq!(dst, pnp_accel::words::scalar_words(&s), "in place, n={n}");
        }
    }
}
