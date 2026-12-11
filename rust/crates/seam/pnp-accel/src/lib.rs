//! The typed face of the MSM seam — one thin module per `midnight-curves`
//! version, over a single shared engine.
//!
//! # The problem this crate answers
//!
//! `midnight-proofs` 0.7.1 pulls `midnight-curves` 0.2.0 and 0.8.2 pulls 0.3.1.
//! Linking both prover lines in one process therefore links both curve crates,
//! and to the type system `midnight_curves::G1Affine` from 0.2.0 and from 0.3.1
//! are unrelated types. Passing one where the other is expected is E0308 —
//! reproduced deliberately by the `compile_fail` doctest on
//! [`cross_line_types_are_distinct`], which records the exact error rather than
//! describing it.
//!
//! The obvious response is to duplicate the whole seam: two `pnp-accel`s, two
//! `CpuBackend`s, two of every accelerator behind them. That would be a bad
//! trade, because the accelerator is the part with real content.
//!
//! # Why duplication is not necessary
//!
//! Both curve versions are `#[repr(transparent)]` newtypes over the *same*
//! `blst` structs, and both depend on `blst = "0.3.15"` so Cargo gives the
//! whole graph one `blst`. The representation is shared even though the types
//! are not. So [`pnp_accel_core`] holds every implementation, stated in
//! `blst_fr` / `blst_p1_affine` / `blst_p1`, and this crate contributes only
//! the newtype casts — about forty lines per version, generated from one macro
//! so the two cannot drift.
//!
//! The layout claim is checked, not asserted in prose: each module runs
//! [`pnp_accel_core::assert_layout`] in a `const` block, so a curve release
//! that stops being transparent fails the build instead of computing a wrong
//! group element.
//!
//! # Shape
//!
//! * [`v2`] — `midnight-curves` 0.3.1, for `midnight-proofs` 0.8.2.
//! * [`v1`] — `midnight-curves` 0.2.0, for `midnight-proofs` 0.7.1.
//! * The crate root re-exports [`v2`], so single-line code that says
//!   `pnp_accel::msm_g1_projective` keeps working unchanged.
//!
//! There is exactly one backend slot, in the core, shared by both. That is the
//! point: install a GPU backend once and both prover lines use it.

pub use pnp_accel_core::execution;
/// The census backend. Version-independent — it works in the raw
/// representation, so it observes calls from either line.
pub use pnp_accel_core::observer;
/// Thread policy: how many, and at what priority. Version-independent.
pub use pnp_accel_core::pool;
/// The running proof's progress and events. Version-independent.
pub use pnp_accel_core::progress;
pub use pnp_accel_core::{
    backend_installed, cpu_forced, default_was_used, force_cpu, set_thread_cap, thread_cap,
};

/// One MSM on the CPU and a device at once: what the typed [`v2::Split`]
/// (and its `v1` twin) share, apart from the curve's types — the estimate of
/// each side's speed, the share it gives the device, and the running of both
/// halves together.
///
/// # Why
///
/// Measured on two recent Android phones with different mobile GPUs, a device
/// multiplies in the field at about the rate of blst on the same phone's CPU,
/// so neither wins an MSM alone — and
/// together, a share of the points on each at the same moment, an MSM of
/// 2^16-2^18 points took 20-48 % less than the CPU's alone, every result the
/// CPU's. The group law is exact: the two partial sums
/// added are the MSM's element, and a proof's bytes do not change.
pub mod split {
    use std::sync::{Mutex, OnceLock};

    /// Below this many points an MSM is not split: the device's fixed cost
    /// would be most of its half. Such an MSM goes to the device backend
    /// whole, which routes it by its own floor.
    pub const MIN_POINTS: usize = 1 << 12;

    /// How far one observation moves an estimate.
    const WEIGHT: f64 = 0.3;

    /// The device's share is kept inside this range, so that the side the
    /// estimate starves is still timed.
    const SHARE: (f64, f64) = (0.05, 0.95);

    #[derive(Clone, Copy, Default)]
    struct Class {
        /// Points a millisecond, as each side did beside the other; 0 until
        /// observed.
        device: f64,
        cpu: f64,
    }

    /// Each side's points a millisecond, by the MSM's size class (its
    /// number of points' bit length): a device's fixed cost makes its rate
    /// a function of the size, and one estimate for all sizes would cut a
    /// small MSM by a large one's rate.
    pub struct Rates {
        classes: Mutex<[Class; 40]>,
        first: f64,
    }

    impl Rates {
        /// `first`: the device's share before anything was observed (the
        /// CPU's time over both sides' on a probe, say), clamped.
        pub fn new(first: f64) -> Self {
            Rates {
                classes: Mutex::new([Class::default(); 40]),
                first: first.clamp(SHARE.0, SHARE.1),
            }
        }

        fn class(n: usize) -> usize {
            ((usize::BITS - n.leading_zeros()) as usize).min(39)
        }

        /// The device's share of an MSM of `n` points: 1 below
        /// [`MIN_POINTS`] (not split), else what makes both sides finish
        /// together at the rates observed for its size class.
        pub fn share(&self, n: usize) -> f64 {
            if n < MIN_POINTS {
                return 1.0;
            }
            let c = self.classes.lock().unwrap_or_else(|e| e.into_inner())[Self::class(n)];
            if c.device > 0.0 && c.cpu > 0.0 {
                (c.device / (c.device + c.cpu)).clamp(SHARE.0, SHARE.1)
            } else {
                self.first
            }
        }

        /// How many of `n` points go to the device.
        pub fn cut(&self, n: usize) -> usize {
            let f = self.share(n);
            if f >= 1.0 {
                n
            } else {
                ((n as f64 * f).round() as usize).clamp(1, n - 1)
            }
        }

        /// What one split call of `n` points took on each side.
        pub fn observe(
            &self,
            n: usize,
            device_points: usize,
            device_ms: f64,
            cpu_points: usize,
            cpu_ms: f64,
        ) {
            if device_points == 0 || cpu_points == 0 || device_ms <= 0.0 || cpu_ms <= 0.0 {
                return;
            }
            let mut classes = self.classes.lock().unwrap_or_else(|e| e.into_inner());
            let c = &mut classes[Self::class(n)];
            let fold = |old: f64, new: f64| {
                if old > 0.0 {
                    old + WEIGHT * (new - old)
                } else {
                    new
                }
            };
            c.device = fold(c.device, device_points as f64 / device_ms);
            c.cpu = fold(c.cpu, cpu_points as f64 / cpu_ms);
        }
    }

    static CLOCK: OnceLock<fn() -> f64> = OnceLock::new();

    /// The clock the two halves are timed by, milliseconds from any origin
    /// — the host's on wasm32, where `std::time::Instant` panics (pnp-wasm
    /// passes the one it gives the prover, `pnp_prover::window::set_clock`).
    /// Natively `Instant` unless a host sets one. Once a process.
    pub fn set_clock(f: fn() -> f64) -> bool {
        CLOCK.set(f).is_ok()
    }

    /// Milliseconds from an arbitrary origin; 0 on wasm32 without a clock,
    /// where no half is then timed and the share stays the first.
    fn now_ms() -> f64 {
        if let Some(f) = CLOCK.get() {
            return f();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            static ANCHOR: OnceLock<std::time::Instant> = OnceLock::new();
            ANCHOR
                .get_or_init(std::time::Instant::now)
                .elapsed()
                .as_secs_f64()
                * 1e3
        }
        #[cfg(target_arch = "wasm32")]
        {
            0.0
        }
    }

    /// Whether the two halves can run at once: always natively (the
    /// device's half has a thread of its own); on wasm32 where the pool has
    /// a second thread to take one of them — in a module built without
    /// threads the pool runs the CPU's half after the device's, and the
    /// split would cost the two in a row.
    pub fn parallel() -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            true
        }
        #[cfg(target_arch = "wasm32")]
        {
            rayon::current_num_threads() > 1
        }
    }

    /// Runs `device` and `cpu` at once and returns both results with what
    /// each took, in milliseconds. Natively `device` runs on a thread of its
    /// own carrying the caller's execution context (a cancel reaches its
    /// checkpoints as the job's own workers'), `cpu` on the calling thread
    /// and the pool beneath it; an unwind on either side is carried out once
    /// both have stopped, so that a device's submission finishes before its
    /// buffers go. On wasm32, where a module cannot spawn a thread itself,
    /// `device` stays on the calling thread — a browser host's device
    /// requests (pnp-wasm's ring, a window left in flight) are the calling
    /// thread's, which need not be a pool worker — and `cpu` is spawned on
    /// the pool (`rayon::in_place_scope`), waited for before this returns.
    pub fn both<A: Send, B: Send>(
        device: impl FnOnce() -> A + Send,
        cpu: impl FnOnce() -> B + Send,
    ) -> (A, B, f64, f64) {
        let ms = |t: f64| (now_ms() - t).max(0.0);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let context = pnp_accel_core::execution::context();
            std::thread::scope(|s| {
                let on_device = s.spawn(move || {
                    let t = now_ms();
                    let r = context.enter(device);
                    (r, ms(t))
                });
                let t = now_ms();
                let b = cpu();
                let tb = ms(t);
                let (a, ta) = match on_device.join() {
                    Ok(v) => v,
                    Err(payload) => std::panic::resume_unwind(payload),
                };
                (a, b, ta, tb)
            })
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut on_cpu = None;
            let (a, ta) = rayon::in_place_scope(|scope| {
                let slot = &mut on_cpu;
                scope.spawn(move |_| {
                    let t = now_ms();
                    let r = cpu();
                    *slot = Some((r, ms(t)));
                });
                let t = now_ms();
                let r = device();
                (r, ms(t))
            });
            let (b, tb) = on_cpu.expect("the CPU's half ran: the scope waits for it");
            (a, b, ta, tb)
        }
    }
}

/// One typed adapter. The body is identical for every curve version; only the
/// crate it names changes.
macro_rules! curve_adapter {
    ($curves:ident) => {
        use $curves::{Fq, G1Affine, G1Projective};

        /// The reference CPU backend, shared with every other line.
        pub use pnp_accel_core::CpuBackend;

        /// The `#[repr(transparent)]` claim this module's casts rest on.
        ///
        /// A `const` block, so it is a compile error and not a runtime
        /// surprise. `size_of::<Fq>() == 32` is checked inside `assert_layout`.
        const _: () = pnp_accel_core::assert_layout(
            ::std::mem::size_of::<G1Affine>(),
            ::std::mem::align_of::<G1Affine>(),
            ::std::mem::size_of::<G1Projective>(),
            ::std::mem::align_of::<G1Projective>(),
            ::std::mem::size_of::<Fq>(),
        );
        /// `compact_job` rebuilds a `Vec<Fq>` from a `Vec<blst_fr>`'s parts,
        /// which also needs the same alignment.
        const _: () = assert!(
            ::std::mem::align_of::<Fq>() == ::std::mem::align_of::<pnp_accel_core::Scalar>()
        );

        /// One MSM in a batch handed to [`MsmBackend::msm_g1_many`].
        ///
        /// Borrowed for the same reason as [`pnp_accel_core::MsmJob`]: a
        /// backend detects a shared base set by pointer identity, which a copy
        /// would destroy.
        #[derive(Debug, Clone, Copy)]
        pub struct MsmJob<'a> {
            pub scalars: &'a [Fq],
            pub bases: &'a [G1Affine],
        }

        /// A hardware backend for the one primitive that matters.
        ///
        /// Identical to the single-line trait it replaces, so existing
        /// implementations (`pnp-metal`'s GPU backend, the fault injector in
        /// `pnp-conformance`) compile against it unchanged.
        pub trait MsmBackend: Send + Sync {
            fn name(&self) -> &'static str;

            /// Multi-scalar multiplication over BLS12-381 G1. Implementations
            /// must agree with [`CpuBackend`] exactly, not approximately.
            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective;

            /// B independent MSMs, answered in job order.
            ///
            /// The default — `msm_g1` mapped over the jobs — is the
            /// definition, exactly as on [`pnp_accel_core::MsmBackend`]. An
            /// implementation that computes the batch differently must return
            /// the same group element per job, and `pnp-conformance` checks
            /// every element rather than trusting the first.
            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
                jobs.iter()
                    .map(|j| self.msm_g1(j.scalars, j.bases))
                    .collect()
            }

            /// See [`pnp_accel_core::MsmBackend::fuses_batches`]: whether a
            /// batch over one table runs together, so sparse jobs stay whole.
            fn fuses_batches(&self) -> bool {
                false
            }

            /// See [`pnp_accel_core::MsmBackend::batches_distinct_bases`].
            fn batches_distinct_bases(&self) -> bool {
                false
            }

            /// One MSM whose operands arrive a block at a time; the typed
            /// [`pnp_accel_core::MsmBackend::msm_g1_blocks`]. The default is
            /// the definition — each block filtered and through `msm_g1`,
            /// summed — and a backend that keeps its buckets across blocks
            /// overrides it to return the same element for less.
            fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
                let mut acc = typed_proj(pnp_accel_core::identity());
                while let Some(j) = blocks.next_block() {
                    fold_block_on(self, &mut acc, j.scalars, j.bases);
                }
                acc
            }

            /// K MSMs over one base table, a shared base block at a time,
            /// into `acc`; the typed
            /// [`pnp_accel_core::MsmBackend::msm_g1_many_blocks`]. The
            /// default is the definition — each block through
            /// [`msm_g1_block_many_into_on`] on this backend — and a backend
            /// that leaves a block with its device while the next is read
            /// overrides it to return the same elements.
            fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
                while let Some(jobs) = blocks.next_block() {
                    msm_g1_block_many_into_on(self, acc, &jobs);
                }
            }
        }

        /// A typed backend seen from the core, borrowed for one step.
        struct Untyped<'b, B: ?Sized>(&'b B);

        impl<B: MsmBackend + ?Sized> pnp_accel_core::MsmBackend for Untyped<'_, B> {
            fn name(&self) -> &'static str {
                self.0.name()
            }
            fn fuses_batches(&self) -> bool {
                self.0.fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                self.0.batches_distinct_bases()
            }
            fn msm_g1(
                &self,
                scalars: &[pnp_accel_core::Scalar],
                bases: &[pnp_accel_core::PointAffine],
            ) -> pnp_accel_core::Point {
                // SAFETY: the same transparency `Typed` relies on.
                let s = unsafe {
                    ::std::slice::from_raw_parts(scalars.as_ptr() as *const Fq, scalars.len())
                };
                let b = unsafe {
                    ::std::slice::from_raw_parts(bases.as_ptr() as *const G1Affine, bases.len())
                };
                let out = self.0.msm_g1(s, b);
                unsafe { ::std::mem::transmute_copy(&out) }
            }

            /// As a batch, so a K-polynomial step reaches the backend's own
            /// `msm_g1_many` exactly as it does through the installed slot.
            fn msm_g1_many(
                &self,
                jobs: &[pnp_accel_core::MsmJob<'_>],
            ) -> Vec<pnp_accel_core::Point> {
                self.0
                    .msm_g1_many(&typed_jobs(jobs))
                    .into_iter()
                    // SAFETY: same size, same alignment, same representation.
                    .map(|p| unsafe { ::std::mem::transmute_copy(&p) })
                    .collect()
            }
        }

        /// One block into `acc` on a named typed backend: the core's
        /// per-block filter and counters, this backend's `msm_g1`.
        fn fold_block_on<B: MsmBackend + ?Sized>(
            backend: &B,
            acc: &mut G1Projective,
            scalars: &[Fq],
            bases: &[G1Affine],
        ) {
            // SAFETY: transparent newtypes; `acc` is one `blst_p1`.
            unsafe {
                let acc = &mut raw_proj_mut(::std::slice::from_mut(acc))[0];
                pnp_accel_core::msm_g1_block_into_on(
                    &Untyped(backend),
                    acc,
                    raw_scalars(scalars),
                    raw_affine(bases),
                )
            }
        }

        impl<B: MsmBackend + ?Sized> MsmBackend for &'static B {
            fn name(&self) -> &'static str {
                (**self).name()
            }

            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
                (**self).msm_g1(scalars, bases)
            }

            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
                (**self).msm_g1_many(jobs)
            }

            fn fuses_batches(&self) -> bool {
                (**self).fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                (**self).batches_distinct_bases()
            }

            fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
                (**self).msm_g1_blocks(blocks)
            }

            fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
                (**self).msm_g1_many_blocks(acc, blocks)
            }
        }

        /// # Safety
        /// `Fq` is `#[repr(transparent)]` over `blst_fr`; pinned by the `const`
        /// block above.
        #[inline]
        unsafe fn raw_scalars(s: &[Fq]) -> &[pnp_accel_core::Scalar] {
            ::std::slice::from_raw_parts(s.as_ptr() as *const pnp_accel_core::Scalar, s.len())
        }

        /// # Safety
        /// `G1Affine` is `#[repr(transparent)]` over `blst_p1_affine`.
        #[inline]
        unsafe fn raw_affine(b: &[G1Affine]) -> &[pnp_accel_core::PointAffine] {
            ::std::slice::from_raw_parts(b.as_ptr() as *const pnp_accel_core::PointAffine, b.len())
        }

        /// # Safety
        /// `G1Projective` is `#[repr(transparent)]` over `blst_p1`.
        #[inline]
        unsafe fn raw_proj(b: &[G1Projective]) -> &[pnp_accel_core::Point] {
            ::std::slice::from_raw_parts(b.as_ptr() as *const pnp_accel_core::Point, b.len())
        }

        #[inline]
        fn typed_proj(p: pnp_accel_core::Point) -> G1Projective {
            // SAFETY: same size, same alignment, same representation.
            unsafe { ::std::mem::transmute_copy(&p) }
        }

        /// The one encoding of a curve point or scalar as 32-bit words.
        ///
        /// Every place in this project that moves points or scalars across a
        /// byte boundary — a GPU upload, a `SharedArrayBuffer` bridge, a
        /// golden file — goes through here, and it is one module rather than
        /// four sites on purpose. The defect that motivated it was exactly
        /// four sites doing it three ways: see `point_words` below.
        pub mod words {
            use super::{Fq, G1Affine, G1Projective};

            /// Words per scalar, per affine point, per projective point.
            pub const SCALAR_WORDS: usize = 8;
            pub const BASE_WORDS: usize = 24;
            pub const POINT_WORDS: usize = 36;

            /// Canonical little-endian scalar words.
            ///
            /// Note "canonical": these are **out** of Montgomery form, which is
            /// the same reduction blst performs before its own Pippenger, so it
            /// is not overhead a GPU backend adds. A window decomposition of a
            /// Montgomery representative would decompose the wrong integer.
            ///
            /// Serial, not `rayon`: this compiles for
            /// `wasm32-unknown-unknown`, where a rayon pool is a thread pool
            /// that does not exist. A host that has one splits the slice and
            /// calls [`scalar_words_into`] per piece.
            pub fn scalar_words(scalars: &[Fq]) -> Vec<u32> {
                let mut out = vec![0u32; scalars.len() * SCALAR_WORDS];
                scalar_words_into(scalars, &mut out);
                out
            }

            /// [`scalar_words`] into the caller's `SCALAR_WORDS` words a
            /// scalar — the loop itself, so that a caller with a thread pool
            /// (the browser bridge, whose device waits behind this loop on
            /// every block) chooses the pieces and the encoding stays this
            /// one definition.
            pub fn scalar_words_into(scalars: &[Fq], out: &mut [u32]) {
                assert_eq!(
                    out.len(),
                    scalars.len() * SCALAR_WORDS,
                    "scalar words: eight a scalar"
                );
                for (s, w) in scalars.iter().zip(out.chunks_exact_mut(SCALAR_WORDS)) {
                    let b = s.to_bytes_le();
                    for (i, w) in w.iter_mut().enumerate() {
                        *w = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
                    }
                }
            }

            /// Affine bases as words, borrowed rather than copied.
            ///
            /// Zero-copy is safe here in a way it is not for scalars: a
            /// `blst_p1_affine` is already the byte layout every backend wants,
            /// so there is nothing to convert.
            pub fn base_words(bases: &[G1Affine]) -> &[u32] {
                const _: () = assert!(::std::mem::size_of::<G1Affine>() == 96);
                // SAFETY: 96 bytes is 24 u32, and `u32` has weaker alignment
                // than the 8-byte-aligned blst type.
                unsafe {
                    ::std::slice::from_raw_parts(
                        bases.as_ptr() as *const u32,
                        bases.len() * BASE_WORDS,
                    )
                }
            }

            /// The inverse of [`scalar_words`].
            ///
            /// **Not a transmute, and that is the whole content of it.**
            /// `scalar_words` leaves Montgomery form; `Fq` stores it. So the
            /// two directions are not the same bytes, and a reinterpreting cast
            /// back — which is what the browser bridge did — reads each
            /// canonical integer as though it were a Montgomery representative
            /// and silently proves with different scalars. That produced a
            /// whole proof with a wrong SHA-256 while every self-consistent
            /// test of the round trip passed, because both of its ends were
            /// wrong the same way.
            ///
            /// Returns `None` if any 32 bytes are not a canonical field
            /// element, which is the honest answer for words that did not come
            /// from `scalar_words`.
            pub fn scalars_from_words(w: &[u32]) -> Option<Vec<Fq>> {
                if w.len() % SCALAR_WORDS != 0 {
                    return None;
                }
                let mut out = Vec::with_capacity(w.len() / SCALAR_WORDS);
                for c in w.chunks_exact(SCALAR_WORDS) {
                    let mut b = [0u8; 32];
                    for (i, x) in c.iter().enumerate() {
                        b[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
                    }
                    out.push(Option::<Fq>::from(Fq::from_bytes_le(&b))?);
                }
                Some(out)
            }

            /// The inverse of [`base_words`].
            ///
            /// This one IS a reinterpretation, because `base_words` is: a
            /// `blst_p1_affine` is already the bytes. It copies rather than
            /// casts only because the words may sit at 4-byte alignment while
            /// `G1Affine` wants 8.
            pub fn bases_from_words(w: &[u32]) -> Option<Vec<G1Affine>> {
                if w.len() % BASE_WORDS != 0 {
                    return None;
                }
                let n = w.len() / BASE_WORDS;
                let mut out = Vec::<G1Affine>::with_capacity(n);
                // SAFETY: the destination is a `Vec<G1Affine>` allocation, so it
                // is 8-aligned and has room for `n` points; the source is
                // exactly `n * 96` bytes.
                unsafe {
                    ::std::ptr::copy_nonoverlapping(
                        w.as_ptr() as *const u8,
                        out.as_mut_ptr() as *mut u8,
                        n * BASE_WORDS * 4,
                    );
                    out.set_len(n);
                }
                Some(out)
            }

            /// A point's words, in the ONE representation that point has.
            ///
            /// **This normalises, and that is the entire reason it exists.** A
            /// projective triple is an equivalence class, not an encoding:
            /// (X:Y:Z) and (l^2 X : l^3 Y : l Z) are the same point. Backends
            /// leave Z wherever the accumulation order left it, and a GPU's
            /// order varies between runs, so the same point comes back as
            /// different word patterns. `G1Projective`'s `PartialEq`
            /// cross-multiplies and is indifferent; a byte comparison across a
            /// bridge is not, and one shipped as a "wrong GPU answer" for a
            /// day. Normalising through affine picks the Z=1 representative,
            /// which is unique, so these words are a function of the point.
            ///
            /// Costs one field inversion. Pay it at boundaries only — inside a
            /// computation, compare points with `==` and never touch this.
            pub fn point_words(p: G1Projective) -> [u32; POINT_WORDS] {
                const _: () = assert!(::std::mem::size_of::<G1Projective>() == 144);
                let p = G1Projective::from(G1Affine::from(p));
                // SAFETY: 144 bytes is 36 u32, checked above.
                unsafe { ::std::mem::transmute_copy(&p) }
            }

            /// The inverse of [`point_words`], for words that came from a
            /// trusted producer.
            ///
            /// Copies rather than casts: the words may sit at 4-byte alignment
            /// and `G1Projective` wants 8, so a reinterpreting cast would be
            /// undefined even though it happens to work on the hosts we run on.
            pub fn point_from_words(w: &[u32; POINT_WORDS]) -> G1Projective {
                let mut buf = [0u64; 18];
                // SAFETY: 18 u64 is 144 bytes is 36 u32, and the destination is
                // 8-aligned by construction.
                unsafe {
                    ::std::ptr::copy_nonoverlapping(
                        w.as_ptr() as *const u8,
                        buf.as_mut_ptr() as *mut u8,
                        POINT_WORDS * 4,
                    );
                    ::std::mem::transmute_copy(&buf)
                }
            }
        }

        /// Typed jobs as raw jobs. A fresh Vec of descriptors — `MsmJob` is a
        /// `repr(Rust)` struct, so the *slice of jobs* cannot be transmuted the
        /// way its contents can — but the slices inside are the caller's own
        /// memory reinterpreted, so a backend's shared-base-set detection by
        /// pointer identity survives the trip through the seam.
        fn raw_jobs<'j>(jobs: &[MsmJob<'j>]) -> Vec<pnp_accel_core::MsmJob<'j>> {
            jobs.iter()
                .map(|j| pnp_accel_core::MsmJob {
                    // SAFETY: transparent newtypes, pinned by the const block
                    // above.
                    scalars: unsafe { raw_scalars(j.scalars) },
                    bases: unsafe { raw_affine(j.bases) },
                })
                .collect()
        }

        /// Raw jobs as typed jobs — the other direction, for the wrappers that
        /// carry an installed typed backend behind the untyped slot.
        fn typed_jobs<'j>(jobs: &[pnp_accel_core::MsmJob<'j>]) -> Vec<MsmJob<'j>> {
            jobs.iter()
                .map(|j| MsmJob {
                    // SAFETY: the same transparency, read in the other
                    // direction.
                    scalars: unsafe {
                        ::std::slice::from_raw_parts(
                            j.scalars.as_ptr() as *const Fq,
                            j.scalars.len(),
                        )
                    },
                    bases: unsafe {
                        ::std::slice::from_raw_parts(
                            j.bases.as_ptr() as *const G1Affine,
                            j.bases.len(),
                        )
                    },
                })
                .collect()
        }

        impl MsmBackend for CpuBackend {
            fn name(&self) -> &'static str {
                pnp_accel_core::MsmBackend::name(self)
            }

            fn fuses_batches(&self) -> bool {
                pnp_accel_core::MsmBackend::fuses_batches(self)
            }

            fn batches_distinct_bases(&self) -> bool {
                pnp_accel_core::MsmBackend::batches_distinct_bases(self)
            }

            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
                // SAFETY: transparent newtypes, pinned above.
                let out = unsafe {
                    pnp_accel_core::MsmBackend::msm_g1(
                        self,
                        raw_scalars(scalars),
                        raw_affine(bases),
                    )
                };
                typed_proj(out)
            }

            fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
                typed_proj(pnp_accel_core::MsmBackend::msm_g1_blocks(
                    self,
                    &mut RawBlocks(blocks),
                ))
            }
        }

        /// The census backend, seen from this line.
        ///
        /// [`pnp_accel_core::observer::Observer`] is generic over the *core*
        /// trait, because it sits below both lines and has to be able to count
        /// calls from either. This impl is what keeps it usable through this
        /// module's [`set_backend`] as well — which is how a census is taken:
        ///
        /// ```text
        /// let obs: &'static Observer<CpuBackend> = Box::leak(...);
        /// pnp_accel::set_backend(Box::new(obs)).unwrap();
        /// ```
        ///
        /// The `&'static B` blanket impl above then covers the reference form.
        impl<B: pnp_accel_core::MsmBackend> MsmBackend for pnp_accel_core::observer::Observer<B> {
            fn name(&self) -> &'static str {
                pnp_accel_core::MsmBackend::name(self)
            }

            fn fuses_batches(&self) -> bool {
                pnp_accel_core::MsmBackend::fuses_batches(self)
            }

            fn batches_distinct_bases(&self) -> bool {
                pnp_accel_core::MsmBackend::batches_distinct_bases(self)
            }

            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
                // SAFETY: transparent newtypes, pinned by the const block above.
                let out = unsafe {
                    pnp_accel_core::MsmBackend::msm_g1(
                        self,
                        raw_scalars(scalars),
                        raw_affine(bases),
                    )
                };
                typed_proj(out)
            }

            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
                pnp_accel_core::MsmBackend::msm_g1_many(self, &raw_jobs(jobs))
                    .into_iter()
                    .map(typed_proj)
                    .collect()
            }
        }

        /// A typed backend, seen from the untyped slot.
        struct Typed(Box<dyn MsmBackend>);

        impl pnp_accel_core::MsmBackend for Typed {
            fn name(&self) -> &'static str {
                self.0.name()
            }

            fn fuses_batches(&self) -> bool {
                self.0.fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                self.0.batches_distinct_bases()
            }

            fn msm_g1(
                &self,
                scalars: &[pnp_accel_core::Scalar],
                bases: &[pnp_accel_core::PointAffine],
            ) -> pnp_accel_core::Point {
                // SAFETY: the same transparency, read in the other direction.
                let s = unsafe {
                    ::std::slice::from_raw_parts(scalars.as_ptr() as *const Fq, scalars.len())
                };
                let b = unsafe {
                    ::std::slice::from_raw_parts(bases.as_ptr() as *const G1Affine, bases.len())
                };
                let out = self.0.msm_g1(s, b);
                unsafe { ::std::mem::transmute_copy(&out) }
            }

            /// Forwarded as a batch, not job by job: the core's default would
            /// map `msm_g1`, which is correct but would strip the one thing an
            /// installed batched backend was installed *for* — seeing all B
            /// jobs at once so it can overlap them.
            fn msm_g1_many(
                &self,
                jobs: &[pnp_accel_core::MsmJob<'_>],
            ) -> Vec<pnp_accel_core::Point> {
                let typed = typed_jobs(jobs);
                self.0
                    .msm_g1_many(&typed)
                    .into_iter()
                    // SAFETY: same size, same alignment, same representation.
                    .map(|p| unsafe { ::std::mem::transmute_copy(&p) })
                    .collect()
            }

            /// Forwarded as a stream, so an installed backend's own
            /// `msm_g1_blocks` — buckets kept across blocks — is reached.
            fn msm_g1_blocks(
                &self,
                blocks: &mut dyn pnp_accel_core::MsmBlocks,
            ) -> pnp_accel_core::Point {
                let out = self.0.msm_g1_blocks(&mut TypedBlocks(blocks));
                // SAFETY: same size, same alignment, same representation.
                unsafe { ::std::mem::transmute_copy(&out) }
            }

            /// Forwarded as a stream, for the same reason.
            fn msm_g1_many_blocks(
                &self,
                acc: &mut [pnp_accel_core::Point],
                blocks: &mut dyn pnp_accel_core::MsmManyBlocks,
            ) {
                // SAFETY: `G1Projective` is transparent over `blst_p1`.
                let acc = unsafe { typed_proj_mut(acc) };
                self.0.msm_g1_many_blocks(acc, &mut TypedManyBlocks(blocks))
            }
        }

        /// A core source, seen as a typed one — the other direction of
        /// `RawBlocks`, for a typed backend behind the untyped slot.
        struct TypedBlocks<'s>(&'s mut dyn pnp_accel_core::MsmBlocks);

        impl MsmBlocks for TypedBlocks<'_> {
            fn next_block(&mut self) -> Option<MsmJob<'_>> {
                let j = self.0.next_block()?;
                // SAFETY: the same transparency, read in the other direction.
                Some(MsmJob {
                    scalars: unsafe {
                        ::std::slice::from_raw_parts(
                            j.scalars.as_ptr() as *const Fq,
                            j.scalars.len(),
                        )
                    },
                    bases: unsafe {
                        ::std::slice::from_raw_parts(
                            j.bases.as_ptr() as *const G1Affine,
                            j.bases.len(),
                        )
                    },
                })
            }

            fn total_len(&self) -> Option<usize> {
                self.0.total_len()
            }

            fn position(&self) -> Option<u64> {
                self.0.position()
            }

            fn seek(&mut self, position: u64) -> bool {
                self.0.seek(position)
            }
        }

        /// A core K-polynomial source, seen as a typed one.
        struct TypedManyBlocks<'s>(&'s mut dyn pnp_accel_core::MsmManyBlocks);

        impl MsmManyBlocks for TypedManyBlocks<'_> {
            fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>> {
                self.0.next_block().map(|jobs| typed_jobs(&jobs))
            }

            fn total_len(&self) -> Option<usize> {
                self.0.total_len()
            }

            fn position(&self) -> Option<u64> {
                self.0.position()
            }

            fn seek(&mut self, position: u64) -> bool {
                self.0.seek(position)
            }

            fn whole_jobs(&self) -> bool {
                self.0.whole_jobs()
            }
        }

        /// # Safety
        /// `G1Projective` is `#[repr(transparent)]` over `blst_p1`.
        #[inline]
        unsafe fn typed_proj_mut(p: &mut [pnp_accel_core::Point]) -> &mut [G1Projective] {
            ::std::slice::from_raw_parts_mut(p.as_mut_ptr() as *mut G1Projective, p.len())
        }

        /// A borrowed typed backend, seen from the untyped slot.
        ///
        /// [`Typed`] owns its box because the backend slot outlives every
        /// caller. The probe does not install anything, so it only needs to
        /// borrow — and making it borrow is what lets an embedder calibrate a
        /// backend and then still install that same backend afterwards.
        struct TypedRef<'a>(&'a dyn MsmBackend);

        impl pnp_accel_core::MsmBackend for TypedRef<'_> {
            fn name(&self) -> &'static str {
                self.0.name()
            }

            fn fuses_batches(&self) -> bool {
                self.0.fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                self.0.batches_distinct_bases()
            }

            fn msm_g1(
                &self,
                scalars: &[pnp_accel_core::Scalar],
                bases: &[pnp_accel_core::PointAffine],
            ) -> pnp_accel_core::Point {
                // SAFETY: the same transparency `Typed` relies on.
                let s = unsafe {
                    ::std::slice::from_raw_parts(scalars.as_ptr() as *const Fq, scalars.len())
                };
                let b = unsafe {
                    ::std::slice::from_raw_parts(bases.as_ptr() as *const G1Affine, bases.len())
                };
                let out = self.0.msm_g1(s, b);
                unsafe { ::std::mem::transmute_copy(&out) }
            }

            /// Forwarded as a batch, for the same reason as [`Typed`]'s.
            fn msm_g1_many(
                &self,
                jobs: &[pnp_accel_core::MsmJob<'_>],
            ) -> Vec<pnp_accel_core::Point> {
                let typed = typed_jobs(jobs);
                self.0
                    .msm_g1_many(&typed)
                    .into_iter()
                    // SAFETY: same size, same alignment, same representation.
                    .map(|p| unsafe { ::std::mem::transmute_copy(&p) })
                    .collect()
            }

            /// Forwarded as a stream, for the same reason as [`Typed`]'s.
            fn msm_g1_blocks(
                &self,
                blocks: &mut dyn pnp_accel_core::MsmBlocks,
            ) -> pnp_accel_core::Point {
                let out = self.0.msm_g1_blocks(&mut TypedBlocks(blocks));
                // SAFETY: same size, same alignment, same representation.
                unsafe { ::std::mem::transmute_copy(&out) }
            }

            fn msm_g1_many_blocks(
                &self,
                acc: &mut [pnp_accel_core::Point],
                blocks: &mut dyn pnp_accel_core::MsmManyBlocks,
            ) {
                // SAFETY: `G1Projective` is transparent over `blst_p1`.
                let acc = unsafe { typed_proj_mut(acc) };
                self.0.msm_g1_many_blocks(acc, &mut TypedManyBlocks(blocks))
            }
        }

        /// Measure this host, optionally against `gpu`.
        ///
        /// The typed face of [`pnp_accel_core::calibrate::Calibration::measure`].
        /// It exists because every real backend in this workspace implements
        /// the *typed* trait — the untyped one is an implementation detail of
        /// the seam — so without it an embedder would have to know about the
        /// raw blst types to calibrate the backend it is about to install.
        ///
        /// Borrows rather than consumes, so the sequence an embedder actually
        /// wants works: probe the backend, keep the calibration, install the
        /// backend.
        pub fn calibrate(
            gpu: Option<&dyn MsmBackend>,
            budget: pnp_accel_core::calibrate::Budget,
        ) -> Result<pnp_accel_core::calibrate::Calibration, pnp_accel_core::calibrate::ProbeError> {
            match gpu {
                Some(g) => {
                    let wrapped = TypedRef(g);
                    pnp_accel_core::calibrate::Calibration::measure(Some(&wrapped), budget)
                }
                None => pnp_accel_core::calibrate::Calibration::measure(None, budget),
            }
        }

        /// Install a backend. The first call wins, across **both** lines.
        ///
        /// Returns `Err` with the backend if the slot is already taken, rather
        /// than silently ignoring it.
        pub fn set_backend(backend: Box<dyn MsmBackend>) -> Result<(), Box<dyn MsmBackend>> {
            // Claim before wrapping: once the box is inside `Typed` the
            // caller's concrete backend can no longer be handed back.
            if !pnp_accel_core::claim_slot() {
                return Err(backend);
            }
            pnp_accel_core::install(Box::new(Typed(backend)));
            Ok(())
        }

        /// Multi-scalar multiplication through the installed backend.
        pub fn msm_g1(scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
            // SAFETY: transparent newtypes.
            let out = unsafe { pnp_accel_core::msm_g1(raw_scalars(scalars), raw_affine(bases)) };
            typed_proj(out)
        }

        /// B independent MSMs through the installed backend, in job order.
        ///
        /// A backend that can overlap them (the Metal one) sees the whole
        /// batch; every other backend answers through the mapped default,
        /// which is the definition of what this returns.
        pub fn msm_g1_many(jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
            let raw = raw_jobs(jobs);
            pnp_accel_core::msm_g1_many(&raw)
                .into_iter()
                .map(typed_proj)
                .collect()
        }

        /// Bounded cached-SRS batches, with the same zero filtering as the
        /// single-call entry point. Sparse jobs retain serial compaction.
        pub fn msm_g1_cached_affine_many(jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
            pnp_accel_core::msm_g1_cached_affine_many(&raw_jobs(jobs))
                .into_iter()
                .map(typed_proj)
                .collect()
        }

        /// Same, for projective bases — which is how the prover holds them.
        ///
        /// This is the function `pnp-keygen`'s `Srs::commit` reaches on both
        /// lines.
        pub fn msm_g1_projective(scalars: &[Fq], bases: &[G1Projective]) -> G1Projective {
            // Assert rather than truncate: a silently shortened MSM is a wrong
            // group element with no error.
            assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
            // SAFETY: transparent newtypes.
            let out =
                unsafe { pnp_accel_core::msm_g1_projective(raw_scalars(scalars), raw_proj(bases)) };
            typed_proj(out)
        }

        /// Batch-normalise a whole base array once, for a caller that will
        /// keep the affine copy — the SRS cache in `pnp-keygen`'s `Srs`.
        ///
        /// Returns a `Vec<G1Affine>` *of this line's* `G1Affine`, built without
        /// copying: the core hands back `Vec<blst_p1_affine>` and the two are
        /// the same bytes with the same layout, pinned by the `const` block
        /// above, so the allocation is reinterpreted rather than re-made.
        pub fn to_affine_vec(bases: &[G1Projective]) -> Vec<G1Affine> {
            // SAFETY: transparent newtypes.
            let raw = pnp_accel_core::to_affine_vec(unsafe { raw_proj(bases) });
            // SAFETY: same size, same alignment, same representation; the Vec
            // is rebuilt from its own parts with its own capacity, and the
            // original is not dropped.
            let mut raw = ::std::mem::ManuallyDrop::new(raw);
            unsafe {
                Vec::from_raw_parts(raw.as_mut_ptr() as *mut G1Affine, raw.len(), raw.capacity())
            }
        }

        /// MSM over bases that are already affine: no conversion, no scratch.
        ///
        /// The entry the SRS cache uses on every commit after the first.
        pub fn msm_g1_cached_affine(scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
            assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
            // SAFETY: transparent newtypes.
            let out = unsafe {
                pnp_accel_core::msm_g1_cached_affine(raw_scalars(scalars), raw_affine(bases))
            };
            typed_proj(out)
        }

        /// Whether `Srs` on this line may build and use an affine SRS cache.
        /// One knob, in `pnp-accel-core`.
        pub fn srs_cache_enabled() -> bool {
            pnp_accel_core::srs_cache_enabled()
        }

        // -------------------------------------------------------------
        // THE STREAMING MSM (commitments without resident bases)
        //
        // The typed face of `pnp_accel_core::stream`, per line: the block
        // step, the K-polynomial step over one shared base block, the
        // pull-style driver and the resident-slice source. Every one of them
        // is a cast and a call; the fold, the per-block zero filter and the
        // counters live in the core and are shared by both lines.
        // -------------------------------------------------------------

        /// A source of MSM blocks, pulled one at a time; the typed
        /// [`pnp_accel_core::MsmBlocks`].
        ///
        /// Each block is `(scalars[s..s+B], bases[s..s+B])`, equal length,
        /// *lent* until the next call — so a paged source refills one buffer
        /// pair per block rather than allocating one. Blocks arrive in order
        /// and partition a prefix of the table.
        pub trait MsmBlocks {
            /// The next block, or `None` once the stream is exhausted.
            fn next_block(&mut self) -> Option<MsmJob<'_>>;

            /// The whole stream's rows, when the source knows them; the
            /// typed [`pnp_accel_core::MsmBlocks::total_len`]. A
            /// bucket-keeping backend routes the stream on it once, at
            /// the start ([`route_stream`]).
            fn total_len(&self) -> Option<usize> {
                None
            }

            /// Where the stream stands, for [`seek`](Self::seek); the typed
            /// [`pnp_accel_core::MsmBlocks::position`]. `None` when the
            /// source cannot go back.
            fn position(&self) -> Option<u64> {
                None
            }

            /// Back to a [`position`](Self::position): its blocks are
            /// yielded again. `false` when the source cannot.
            fn seek(&mut self, _position: u64) -> bool {
                false
            }
        }

        /// The route a stream takes, decided once; the core's
        /// [`pnp_accel_core::StreamRoute`].
        pub use pnp_accel_core::{route_stream, StreamRoute};

        /// A typed source with a length its type cannot state — the typed
        /// [`pnp_accel_core::WithTotal`]: the blocks pass through, the
        /// length is what the caller says.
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

        /// One block into `acc` on a named typed backend — the step the
        /// trait's default runs per block, public so a backend that keeps
        /// its buckets on the device can run the same step on its CPU
        /// fallback for a stream it routed to the CPU: the core's per-block
        /// filter and counters, then `backend.msm_g1`.
        pub fn msm_g1_block_into_on<B: MsmBackend + ?Sized>(
            backend: &B,
            acc: &mut G1Projective,
            scalars: &[Fq],
            bases: &[G1Affine],
        ) {
            fold_block_on(backend, acc, scalars, bases)
        }

        /// A typed source, seen from the core: the two slices reinterpreted,
        /// the borrow passed straight through.
        struct RawBlocks<'s>(&'s mut dyn MsmBlocks);

        impl pnp_accel_core::MsmBlocks for RawBlocks<'_> {
            fn next_block(&mut self) -> Option<pnp_accel_core::MsmJob<'_>> {
                let j = self.0.next_block()?;
                // SAFETY: transparent newtypes, pinned by the const block above.
                Some(pnp_accel_core::MsmJob {
                    scalars: unsafe { raw_scalars(j.scalars) },
                    bases: unsafe { raw_affine(j.bases) },
                })
            }

            fn total_len(&self) -> Option<usize> {
                self.0.total_len()
            }

            fn position(&self) -> Option<u64> {
                self.0.position()
            }

            fn seek(&mut self, position: u64) -> bool {
                self.0.seek(position)
            }
        }

        /// # Safety
        /// `G1Projective` is `#[repr(transparent)]` over `blst_p1`.
        #[inline]
        unsafe fn raw_proj_mut(p: &mut [G1Projective]) -> &mut [pnp_accel_core::Point] {
            ::std::slice::from_raw_parts_mut(p.as_mut_ptr() as *mut pnp_accel_core::Point, p.len())
        }

        /// Fold one block into `acc`: `acc += Σ scalars[i]·bases[i]`, through
        /// the installed backend with the per-block zero filter. The step a
        /// caller drives from its own loop — `pnp-keygen`'s `SrsSource` reads
        /// a block of the published SRS and calls this.
        pub fn msm_g1_block_into(acc: &mut G1Projective, scalars: &[Fq], bases: &[G1Affine]) {
            // SAFETY: transparent newtypes; `acc` is one `blst_p1`.
            unsafe {
                let acc = &mut raw_proj_mut(::std::slice::from_mut(acc))[0];
                pnp_accel_core::msm_g1_block_into(acc, raw_scalars(scalars), raw_affine(bases))
            }
        }

        /// Fold one block of K polynomials into K accumulators. The jobs
        /// should share one base slice (by pointer), which is what a batched
        /// backend fuses on; see [`pnp_accel_core::msm_g1_block_many_into`].
        pub fn msm_g1_block_many_into(acc: &mut [G1Projective], jobs: &[MsmJob<'_>]) {
            // SAFETY: transparent newtypes.
            unsafe { pnp_accel_core::msm_g1_block_many_into(raw_proj_mut(acc), &raw_jobs(jobs)) }
        }

        /// The whole stream, folded: the commitment as one projective
        /// representative. Compare it with `==` or as affine bytes.
        pub fn msm_g1_blocks(blocks: &mut dyn MsmBlocks) -> G1Projective {
            typed_proj(pnp_accel_core::msm_g1_blocks(&mut RawBlocks(blocks)))
        }

        /// One block of K polynomials into `acc` on a named typed backend —
        /// the step [`MsmBackend::msm_g1_many_blocks`]'s default runs per
        /// block, public so an override can run it on its CPU fallback: the
        /// core's filter, batches and counters, then this backend's
        /// `msm_g1_many` / `msm_g1`.
        pub fn msm_g1_block_many_into_on<B: MsmBackend + ?Sized>(
            backend: &B,
            acc: &mut [G1Projective],
            jobs: &[MsmJob<'_>],
        ) {
            // SAFETY: transparent newtypes.
            unsafe {
                pnp_accel_core::msm_g1_block_many_into_on(
                    &Untyped(backend),
                    raw_proj_mut(acc),
                    &raw_jobs(jobs),
                )
            }
        }

        /// The seam's decision for one job of a K-polynomial block, as
        /// [`msm_g1_block_many_into_on`] on `backend` takes and counts it;
        /// the typed [`pnp_accel_core::block_many_job`].
        pub fn block_many_job<B: MsmBackend + ?Sized>(backend: &B, scalars: &[Fq]) -> Filter {
            // SAFETY: transparent newtype.
            pnp_accel_core::block_many_job(&Untyped(backend), unsafe { raw_scalars(scalars) })
        }

        /// The decision of [`block_many_job`].
        pub use pnp_accel_core::Filter;

        /// A job's `m` non-zero terms, copied out in order: what
        /// [`Filter::Compact`]`(m)` sends in its place; the typed
        /// [`pnp_accel_core::compact_job`].
        pub fn compact_job(
            scalars: &[Fq],
            bases: &[G1Affine],
            m: usize,
        ) -> (Vec<Fq>, Vec<G1Affine>) {
            // SAFETY: transparent newtypes.
            let (s, b) =
                unsafe { pnp_accel_core::compact_job(raw_scalars(scalars), raw_affine(bases), m) };
            // SAFETY: same size, same alignment, same representation; each
            // Vec is rebuilt from its own parts with its own capacity, and
            // the original is not dropped (as `to_affine_vec`).
            let (mut s, mut b) = (
                ::std::mem::ManuallyDrop::new(s),
                ::std::mem::ManuallyDrop::new(b),
            );
            unsafe {
                (
                    Vec::from_raw_parts(s.as_mut_ptr() as *mut Fq, s.len(), s.capacity()),
                    Vec::from_raw_parts(b.as_mut_ptr() as *mut G1Affine, b.len(), b.capacity()),
                )
            }
        }

        /// A source of K-polynomial blocks over one shared base block; the
        /// typed [`pnp_accel_core::MsmManyBlocks`].
        pub trait MsmManyBlocks {
            /// The next block's K jobs, or `None` once the stream is exhausted.
            fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>>;

            /// The longest polynomial's rows, when the source knows them.
            fn total_len(&self) -> Option<usize> {
                None
            }

            /// Where the stream stands, for [`seek`](Self::seek). `None`
            /// when the source cannot go back.
            fn position(&self) -> Option<u64> {
                None
            }

            /// Back to a [`position`](Self::position): its blocks are
            /// yielded again. `false` when the source cannot.
            fn seek(&mut self, _position: u64) -> bool {
                false
            }

            /// Commitments streamed together only to share the backend's
            /// requests: [`pnp_accel_core::MsmManyBlocks::whole_jobs`].
            fn whole_jobs(&self) -> bool {
                false
            }
        }

        /// A typed K-polynomial source, seen from the core.
        struct RawManyBlocks<'s>(&'s mut dyn MsmManyBlocks);

        impl pnp_accel_core::MsmManyBlocks for RawManyBlocks<'_> {
            fn next_block(&mut self) -> Option<Vec<pnp_accel_core::MsmJob<'_>>> {
                self.0.next_block().map(|jobs| raw_jobs(&jobs))
            }

            fn total_len(&self) -> Option<usize> {
                self.0.total_len()
            }

            fn position(&self) -> Option<u64> {
                self.0.position()
            }

            fn seek(&mut self, position: u64) -> bool {
                self.0.seek(position)
            }

            fn whole_jobs(&self) -> bool {
                self.0.whole_jobs()
            }
        }

        /// The whole K-polynomial stream into `acc` (one accumulator per
        /// polynomial), through the installed backend's
        /// [`MsmBackend::msm_g1_many_blocks`].
        pub fn msm_g1_many_blocks(acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
            // SAFETY: transparent newtypes.
            unsafe {
                pnp_accel_core::msm_g1_many_blocks(raw_proj_mut(acc), &mut RawManyBlocks(blocks))
            }
        }

        /// Exact zero count, so a streaming caller can skip an all-zero
        /// block's base read before the seam is reached.
        pub fn count_zero_scalars(scalars: &[Fq]) -> usize {
            // SAFETY: transparent newtype.
            pnp_accel_core::count_zero_scalars(unsafe { raw_scalars(scalars) })
        }

        /// `(blocks, all_zero_blocks)` folded by the step functions; see
        /// [`pnp_accel_core::stream_counters`].
        pub fn stream_counters() -> (u64, u64) {
            pnp_accel_core::stream_counters()
        }

        /// Resident slices streamed in blocks: the typed
        /// [`pnp_accel_core::SliceBlocks`].
        #[derive(Debug, Clone, Copy)]
        pub struct SliceBlocks<'a>(pnp_accel_core::SliceBlocks<'a>);

        impl<'a> SliceBlocks<'a> {
            /// Stream `scalars` against `bases[..scalars.len()]` in blocks of
            /// `block` rows; the last block is short.
            pub fn new(scalars: &'a [Fq], bases: &'a [G1Affine], block: usize) -> Self {
                // SAFETY: transparent newtypes.
                SliceBlocks(unsafe {
                    pnp_accel_core::SliceBlocks::new(raw_scalars(scalars), raw_affine(bases), block)
                })
            }
        }

        impl MsmBlocks for SliceBlocks<'_> {
            fn next_block(&mut self) -> Option<MsmJob<'_>> {
                let j = pnp_accel_core::MsmBlocks::next_block(&mut self.0)?;
                // SAFETY: the same transparency, read in the other direction.
                Some(MsmJob {
                    scalars: unsafe {
                        ::std::slice::from_raw_parts(
                            j.scalars.as_ptr() as *const Fq,
                            j.scalars.len(),
                        )
                    },
                    bases: unsafe {
                        ::std::slice::from_raw_parts(
                            j.bases.as_ptr() as *const G1Affine,
                            j.bases.len(),
                        )
                    },
                })
            }

            fn total_len(&self) -> Option<usize> {
                pnp_accel_core::MsmBlocks::total_len(&self.0)
            }

            fn position(&self) -> Option<u64> {
                pnp_accel_core::MsmBlocks::position(&self.0)
            }

            fn seek(&mut self, position: u64) -> bool {
                pnp_accel_core::MsmBlocks::seek(&mut self.0, position)
            }
        }

        /// A typed view of whatever is installed, whichever line installed it.
        ///
        /// Zero-sized: it forwards to the single core slot rather than holding
        /// anything, which is why the same value is a valid answer for both
        /// lines at once.
        #[derive(Debug, Clone, Copy)]
        pub struct Installed;

        impl MsmBackend for Installed {
            fn name(&self) -> &'static str {
                pnp_accel_core::backend().name()
            }

            fn fuses_batches(&self) -> bool {
                pnp_accel_core::backend().fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                pnp_accel_core::backend().batches_distinct_bases()
            }

            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
                msm_g1(scalars, bases)
            }

            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
                msm_g1_many(jobs)
            }

            fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
                msm_g1_blocks(blocks)
            }

            fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
                msm_g1_many_blocks(acc, blocks)
            }
        }

        /// One MSM split between `device` and the CPU at once
        /// ([`crate::split`]): the first [`crate::split::Rates::cut`] points
        /// on the device, the rest on the CPU, the two sums added — the
        /// MSM's element whatever the cut. Below the split's floor, or where
        /// the estimate gives the device every point, the device alone.
        pub fn split_msm_g1(
            device: &dyn MsmBackend,
            rates: &crate::split::Rates,
            scalars: &[Fq],
            bases: &[G1Affine],
        ) -> G1Projective {
            let n = scalars.len();
            let cut = rates.cut(n);
            if cut >= n || !crate::split::parallel() {
                return device.msm_g1(scalars, bases);
            }
            let cpu = CpuBackend::default();
            let (d, c, td, tc) = crate::split::both(
                || device.msm_g1(&scalars[..cut], &bases[..cut]),
                || MsmBackend::msm_g1(&cpu, &scalars[cut..], &bases[cut..]),
            );
            rates.observe(n, cut, td, n - cut, tc);
            d + c
        }

        /// A batch split as [`split_msm_g1`] splits one MSM: every job cut
        /// at the same share, the device's parts one batch for the device
        /// (jobs over one table stay over one table, so a fused batch stays
        /// fused), the CPU's parts the CPU's batch at the same moment, each
        /// job's two sums added. The size class is the batch's points.
        pub fn split_msm_g1_many(
            device: &dyn MsmBackend,
            rates: &crate::split::Rates,
            jobs: &[MsmJob<'_>],
        ) -> Vec<G1Projective> {
            let n: usize = jobs.iter().map(|j| j.scalars.len()).sum();
            let f = rates.share(n);
            if f >= 1.0 || jobs.is_empty() || !crate::split::parallel() {
                return device.msm_g1_many(jobs);
            }
            let cuts: Vec<usize> = jobs
                .iter()
                .map(|j| ((j.scalars.len() as f64 * f).round() as usize).min(j.scalars.len()))
                .collect();
            let on_device: Vec<MsmJob<'_>> = jobs
                .iter()
                .zip(&cuts)
                .map(|(j, &c)| MsmJob {
                    scalars: &j.scalars[..c],
                    bases: &j.bases[..c],
                })
                .collect();
            let on_cpu: Vec<MsmJob<'_>> = jobs
                .iter()
                .zip(&cuts)
                .map(|(j, &c)| MsmJob {
                    scalars: &j.scalars[c..],
                    bases: &j.bases[c..],
                })
                .collect();
            let cpu = CpuBackend::default();
            let (d, c, td, tc) = crate::split::both(
                || device.msm_g1_many(&on_device),
                || MsmBackend::msm_g1_many(&cpu, &on_cpu),
            );
            let device_points: usize = cuts.iter().sum();
            rates.observe(n, device_points, td, n - device_points, tc);
            d.into_iter().zip(c).map(|(a, b)| a + b).collect()
        }

        /// A stream split as [`split_msm_g1`] splits one MSM: every block
        /// cut at one share, the device the first points of each through
        /// its own stream (its resident buckets, its block in flight —
        /// whatever its `msm_g1_blocks` does), the CPU the rest of each
        /// block on the calling thread while the device has its part, the
        /// two sums added: the stream's element whatever the cut. A block is
        /// the source's only until the next is asked for, so the source
        /// stays on the calling thread, which computes the CPU's parts in
        /// the job's pool, and the device's thread is handed its part of each
        /// block and asks for the next when it is done with it: the share is
        /// what keeps the two sides level. The size class is the stream's
        /// announced length, the first block's where it names none. The
        /// device's half carries the caller's execution context, as
        /// [`crate::split::both`]'s does; an unwind on either side comes out
        /// once both have stopped, and a device that stops early leaves the
        /// rest to the CPU. Natively only: on wasm32 the device has the
        /// stream whole.
        pub fn split_msm_g1_blocks(
            device: &dyn MsmBackend,
            rates: &crate::split::Rates,
            blocks: &mut dyn MsmBlocks,
        ) -> G1Projective {
            #[cfg(target_arch = "wasm32")]
            {
                let _ = rates;
                device.msm_g1_blocks(blocks)
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                split_blocks::run(device, rates, blocks)
            }
        }

        /// K columns over one table streamed, split as
        /// [`split_msm_g1_blocks`] splits one: every block cut at one row
        /// for all its columns (so the device's parts of a block share its
        /// bases, and a fused batch stays fused), the device the rows before
        /// it through its own `msm_g1_many_blocks`, the CPU each column's
        /// rows after it on the calling thread, each column's sums added
        /// into `acc`. A column shorter than the cut is the device's whole.
        /// Natively only: on wasm32 the device has the stream whole.
        pub fn split_msm_g1_many_blocks(
            device: &dyn MsmBackend,
            rates: &crate::split::Rates,
            acc: &mut [G1Projective],
            blocks: &mut dyn MsmManyBlocks,
        ) {
            #[cfg(target_arch = "wasm32")]
            {
                let _ = rates;
                device.msm_g1_many_blocks(acc, blocks)
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                split_blocks::run_many(device, rates, acc, blocks)
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        mod split_blocks {
            use super::{
                CpuBackend, Fq, G1Affine, G1Projective, MsmBackend, MsmBlocks, MsmJob,
                MsmManyBlocks,
            };
            use std::sync::mpsc;
            use std::time::{Duration, Instant};

            /// The device's part of a block, handed across threads: the
            /// source's memory, valid until the calling thread asks the
            /// source for the next block, which it does only after the
            /// device asked for its next part (the contract of
            /// [`MsmBlocks::next_block`]: the block before is the device's no
            /// more) or stopped.
            struct Part {
                scalars: *const Fq,
                bases: *const G1Affine,
                len: usize,
            }
            // SAFETY: the slices are only read, and only while the source
            // is not advanced (above).
            unsafe impl Send for Part {}

            /// The device's stream: the parts the calling thread hands it,
            /// each asked for after the one before is done with.
            struct Parts {
                take: mpsc::Receiver<Part>,
                done: mpsc::SyncSender<()>,
                had: bool,
                waited: Duration,
            }

            impl MsmBlocks for Parts {
                fn next_block(&mut self) -> Option<MsmJob<'_>> {
                    if self.had {
                        let _ = self.done.send(());
                    }
                    let t = Instant::now();
                    let part = self.take.recv().ok();
                    self.waited += t.elapsed();
                    self.had = part.is_some();
                    let part = part?;
                    // SAFETY: `Part`'s contract.
                    Some(unsafe {
                        MsmJob {
                            scalars: std::slice::from_raw_parts(part.scalars, part.len),
                            bases: std::slice::from_raw_parts(part.bases, part.len),
                        }
                    })
                }
            }

            /// The device's part of a K-column block: one [`Part`] a column.
            struct ManyPart(Vec<Part>);

            /// [`Parts`] for K columns; `whole` the source's
            /// [`MsmManyBlocks::whole_jobs`].
            struct ManyParts {
                take: mpsc::Receiver<ManyPart>,
                done: mpsc::SyncSender<()>,
                had: bool,
                waited: Duration,
                whole: bool,
            }

            impl MsmManyBlocks for ManyParts {
                fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>> {
                    if self.had {
                        let _ = self.done.send(());
                    }
                    let t = Instant::now();
                    let part = self.take.recv().ok();
                    self.waited += t.elapsed();
                    self.had = part.is_some();
                    // SAFETY: `Part`'s contract, a column at a time.
                    Some(
                        part?
                            .0
                            .iter()
                            .map(|p| unsafe {
                                MsmJob {
                                    scalars: std::slice::from_raw_parts(p.scalars, p.len),
                                    bases: std::slice::from_raw_parts(p.bases, p.len),
                                }
                            })
                            .collect(),
                    )
                }

                fn whole_jobs(&self) -> bool {
                    self.whole
                }
            }

            pub(super) fn run_many(
                device: &dyn MsmBackend,
                rates: &crate::split::Rates,
                acc: &mut [G1Projective],
                blocks: &mut dyn MsmManyBlocks,
            ) {
                let total = blocks.total_len();
                if total.is_some_and(|t| rates.share(t) >= 1.0) {
                    return device.msm_g1_many_blocks(acc, blocks);
                }
                let k = acc.len();
                let whole = blocks.whole_jobs();
                let (give, take) = mpsc::sync_channel::<ManyPart>(0);
                let (done, said) = mpsc::sync_channel::<()>(1);
                let context = pnp_accel_core::execution::context();
                let cpu = CpuBackend::default();
                let zero = super::typed_proj(pnp_accel_core::identity());
                std::thread::scope(|scope| {
                    let on_device = scope.spawn(move || {
                        let t = Instant::now();
                        let mut parts = ManyParts {
                            take,
                            done,
                            had: false,
                            waited: Duration::ZERO,
                            whole,
                        };
                        let mut sums = vec![zero; k];
                        context.enter(|| device.msm_g1_many_blocks(&mut sums, &mut parts));
                        (sums, t.elapsed().saturating_sub(parts.waited))
                    });
                    let mut on_cpu = vec![zero; k];
                    let (mut device_points, mut cpu_points) = (0usize, 0usize);
                    let mut cpu_busy = Duration::ZERO;
                    let mut share = None;
                    let mut class = 0usize;
                    let mut device_gone = false;
                    while let Some(jobs) = blocks.next_block() {
                        let rows = jobs.iter().map(|j| j.scalars.len()).max().unwrap_or(0);
                        let f = *share.get_or_insert_with(|| {
                            class = total.unwrap_or(rows);
                            rates.share(class)
                        });
                        let cut = if device_gone {
                            0
                        } else if f >= 1.0 {
                            rows
                        } else {
                            ((rows as f64 * f).round() as usize).min(rows)
                        };
                        let cuts: Vec<usize> =
                            jobs.iter().map(|j| cut.min(j.scalars.len())).collect();
                        let handed = cut > 0
                            && give
                                .send(ManyPart(
                                    jobs.iter()
                                        .zip(&cuts)
                                        .map(|(j, &c)| Part {
                                            scalars: j.scalars.as_ptr(),
                                            bases: j.bases.as_ptr(),
                                            len: c,
                                        })
                                        .collect(),
                                ))
                                .is_ok();
                        device_gone |= cut > 0 && !handed;
                        let rest: Vec<MsmJob<'_>> = jobs
                            .iter()
                            .zip(&cuts)
                            .map(|(j, &c)| {
                                let from = if handed { c } else { 0 };
                                MsmJob {
                                    scalars: &j.scalars[from..],
                                    bases: &j.bases[from..j.scalars.len()],
                                }
                            })
                            .collect();
                        let t = Instant::now();
                        super::msm_g1_block_many_into_on(&cpu, &mut on_cpu, &rest);
                        cpu_busy += t.elapsed();
                        cpu_points += rest.iter().map(|j| j.scalars.len()).sum::<usize>();
                        if handed {
                            device_points += cuts.iter().sum::<usize>();
                            device_gone |= said.recv().is_err();
                        }
                    }
                    drop(give);
                    let (sums, device_busy) = match on_device.join() {
                        Ok(v) => v,
                        Err(payload) => std::panic::resume_unwind(payload),
                    };
                    if class > 0 {
                        rates.observe(
                            class,
                            device_points,
                            device_busy.as_secs_f64() * 1e3,
                            cpu_points,
                            cpu_busy.as_secs_f64() * 1e3,
                        );
                    }
                    for ((a, d), c) in acc.iter_mut().zip(sums).zip(on_cpu) {
                        *a += d + c;
                    }
                })
            }

            pub(super) fn run(
                device: &dyn MsmBackend,
                rates: &crate::split::Rates,
                blocks: &mut dyn MsmBlocks,
            ) -> G1Projective {
                let total = blocks.total_len();
                if total.is_some_and(|t| rates.share(t) >= 1.0) {
                    return device.msm_g1_blocks(blocks);
                }
                let (give, take) = mpsc::sync_channel::<Part>(0);
                let (done, said) = mpsc::sync_channel::<()>(1);
                let context = pnp_accel_core::execution::context();
                let cpu = CpuBackend::default();
                std::thread::scope(|scope| {
                    let on_device = scope.spawn(move || {
                        let t = Instant::now();
                        let mut parts = Parts {
                            take,
                            done,
                            had: false,
                            waited: Duration::ZERO,
                        };
                        let sum = context.enter(|| device.msm_g1_blocks(&mut parts));
                        (sum, t.elapsed().saturating_sub(parts.waited))
                    });
                    // The source and the CPU's parts on this thread, in the
                    // job's pool; the device's parts to its thread.
                    let mut acc = super::typed_proj(pnp_accel_core::identity());
                    let (mut device_points, mut cpu_points) = (0usize, 0usize);
                    let mut cpu_busy = Duration::ZERO;
                    let mut share = None;
                    let mut class = 0usize;
                    let mut device_gone = false;
                    while let Some(j) = blocks.next_block() {
                        let n = j.scalars.len();
                        let f = *share.get_or_insert_with(|| {
                            class = total.unwrap_or(n);
                            rates.share(class)
                        });
                        let cut = if device_gone {
                            0
                        } else if f >= 1.0 {
                            n
                        } else {
                            ((n as f64 * f).round() as usize).min(n)
                        };
                        let handed = cut > 0
                            && give
                                .send(Part {
                                    scalars: j.scalars.as_ptr(),
                                    bases: j.bases.as_ptr(),
                                    len: cut,
                                })
                                .is_ok();
                        // A device that stopped (it unwound, or returned
                        // early): the rest of this block and every one after
                        // it is the CPU's.
                        device_gone |= cut > 0 && !handed;
                        let from = if handed { cut } else { 0 };
                        let t = Instant::now();
                        super::msm_g1_block_into_on(
                            &cpu,
                            &mut acc,
                            &j.scalars[from..],
                            &j.bases[from..],
                        );
                        cpu_busy += t.elapsed();
                        cpu_points += n - from;
                        if handed {
                            device_points += cut;
                            // The device asks for its next part only when it
                            // is done with this one; the source stays here
                            // until then.
                            device_gone |= said.recv().is_err();
                        }
                    }
                    drop(give);
                    let (sum, device_busy) = match on_device.join() {
                        Ok(v) => v,
                        Err(payload) => std::panic::resume_unwind(payload),
                    };
                    if class > 0 {
                        rates.observe(
                            class,
                            device_points,
                            device_busy.as_secs_f64() * 1e3,
                            cpu_points,
                            cpu_busy.as_secs_f64() * 1e3,
                        );
                    }
                    sum + acc
                })
            }
        }

        /// A device and the CPU on every MSM at once ([`split_msm_g1`],
        /// [`split_msm_g1_many`], [`split_msm_g1_blocks`]).
        pub struct Split<G: MsmBackend> {
            device: G,
            rates: crate::split::Rates,
        }

        impl<G: MsmBackend> Split<G> {
            /// `first`: the device's share before anything is observed.
            pub fn new(device: G, first: f64) -> Self {
                Split {
                    device,
                    rates: crate::split::Rates::new(first),
                }
            }

            pub fn device(&self) -> &G {
                &self.device
            }

            pub fn rates(&self) -> &crate::split::Rates {
                &self.rates
            }
        }

        impl<G: MsmBackend> MsmBackend for Split<G> {
            fn name(&self) -> &'static str {
                "split"
            }

            fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
                split_msm_g1(&self.device, &self.rates, scalars, bases)
            }

            fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
                split_msm_g1_many(&self.device, &self.rates, jobs)
            }

            fn fuses_batches(&self) -> bool {
                self.device.fuses_batches()
            }

            fn batches_distinct_bases(&self) -> bool {
                self.device.batches_distinct_bases()
            }

            fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
                split_msm_g1_blocks(&self.device, &self.rates, blocks)
            }

            fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
                split_msm_g1_many_blocks(&self.device, &self.rates, acc, blocks)
            }
        }

        /// The installed backend, or the CPU reference if none was installed.
        pub fn backend() -> &'static dyn MsmBackend {
            &Installed
        }

        /// The installed backend's name, for the record.
        pub fn backend_name() -> &'static str {
            pnp_accel_core::backend().name()
        }
    };
}

/// The type error that makes a shared seam look impossible, kept executable.
///
/// Handing 0.2.0 points to the 0.3.1 adapter is E0308, and the diagnostic does
/// not even name the versions — it says `&[G1Affine; 0]` against
/// `&[midnight_curves::bls12_381::g1::G1Affine]`, two spellings of what looks
/// like one type. Reproduced from `cargo build --tests` (the path shortened):
///
/// ```text
/// error[E0308]: arguments to this function are incorrect
///   --> probe.rs:4:13
///    |
///  4 |     let _ = pnp_accel::v2::msm_g1(&s, &b);
///    |             ^^^^^^^^^^^^^^^^^^^^^
///    = note: expected reference `&[midnight_curves::bls12_381::g1::G1Affine]`
///               found reference `&[G1Affine; 0]`
/// ```
///
/// That error can be misread as "pnp-accel must be duplicated". It is only
/// an argument for duplicating the *typed surface*, which is the forty lines in
/// `curve_adapter!` — not the engine.
///
/// The doctest below keeps the claim honest: if a future change ever made the
/// two lines' types interchangeable, this stops failing to compile and the test
/// suite says so.
///
/// ```compile_fail,E0308
/// let s: [midnight_curves_v1::Fq; 0] = [];
/// let b: [midnight_curves_v1::G1Affine; 0] = [];
/// let _ = pnp_accel::v2::msm_g1(&s, &b);
/// ```
#[cfg(all(feature = "curves-v1", feature = "curves-v2"))]
pub mod cross_line_types_are_distinct {}

/// `midnight-curves` 0.3.1 — the 0.8 prover line.
#[cfg(feature = "curves-v2")]
pub mod v2 {
    curve_adapter!(midnight_curves);
}

/// `midnight-curves` 0.2.0 — the 0.7 prover line.
#[cfg(feature = "curves-v1")]
pub mod v1 {
    curve_adapter!(midnight_curves_v1);
}

// Source compatibility for single-line callers: `pnp_accel::msm_g1_projective`,
// `pnp_accel::MsmBackend`, `pnp_accel::CpuBackend` all still resolve.
#[cfg(feature = "curves-v2")]
pub use v2::*;

#[cfg(all(test, feature = "curves-v2", feature = "curves-v1"))]
mod tests {
    use ff::Field;
    use group::{prime::PrimeCurveAffine, Curve, Group};
    use rand::SeedableRng;

    /// The whole claim of this crate in one test: the same MSM, issued through
    /// two different curve crates, lands on the same engine and returns the
    /// same group element.
    #[test]
    fn both_lines_agree_on_the_same_msm() {
        let n = 300;

        // 0.3.1 side.
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
        let s2: Vec<midnight_curves::Fq> = (0..n)
            .map(|_| midnight_curves::Fq::random(&mut rng))
            .collect();
        let p2: Vec<midnight_curves::G1Projective> = (0..n)
            .map(|_| midnight_curves::G1Projective::random(&mut rng))
            .collect();
        let mut a2 = vec![midnight_curves::G1Affine::identity(); n];
        midnight_curves::G1Projective::batch_normalize(&p2, &mut a2);

        // 0.2.0 side, byte-copied from the 0.3.1 values so the *inputs* are
        // identical and only the type differs.
        let s1: Vec<midnight_curves_v1::Fq> = s2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();
        let a1: Vec<midnight_curves_v1::G1Affine> = a2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();

        let r2 = crate::v2::msm_g1(&s2, &a2);
        let r1 = crate::v1::msm_g1(&s1, &a1);

        let r1_as_v2: midnight_curves::G1Projective = unsafe { std::mem::transmute_copy(&r1) };
        assert_eq!(r1_as_v2, r2, "the two lines disagreed on the same MSM");

        // And it is not vacuously the identity.
        assert_ne!(r2, midnight_curves::G1Projective::identity());
    }

    #[test]
    fn the_projective_entry_point_agrees_too() {
        let n = 64;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(12);
        let s2: Vec<midnight_curves::Fq> = (0..n)
            .map(|_| midnight_curves::Fq::random(&mut rng))
            .collect();
        let p2: Vec<midnight_curves::G1Projective> = (0..n)
            .map(|_| midnight_curves::G1Projective::random(&mut rng))
            .collect();

        let s1: Vec<midnight_curves_v1::Fq> = s2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();
        let p1: Vec<midnight_curves_v1::G1Projective> = p2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();

        let r2 = crate::v2::msm_g1_projective(&s2, &p2);
        let r1 = crate::v1::msm_g1_projective(&s1, &p1);
        let r1_as_v2: midnight_curves::G1Projective = unsafe { std::mem::transmute_copy(&r1) };
        assert_eq!(r1_as_v2, r2);
    }

    /// The SRS cache's two entry points, on both lines, against the path they
    /// replace.
    ///
    /// `to_affine_vec` reinterprets the core's `Vec<blst_p1_affine>` as a
    /// `Vec<G1Affine>` of *this line's* `G1Affine` without copying. That is a
    /// `from_raw_parts` on a foreign allocation, so it is checked against the
    /// curve crate's own `batch_normalize` rather than against itself — and
    /// then the whole vector is dropped, which is where a wrong capacity would
    /// show up.
    #[test]
    fn the_srs_cache_entry_points_agree_with_the_path_they_replace() {
        let n = 700;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(13);
        let s2: Vec<midnight_curves::Fq> = (0..n)
            .map(|i| {
                // A third of them zero, so the guarded filter is exercised on
                // both sides of its threshold within one test.
                if i % 3 == 0 {
                    midnight_curves::Fq::ZERO
                } else {
                    midnight_curves::Fq::random(&mut rng)
                }
            })
            .collect();
        let p2: Vec<midnight_curves::G1Projective> = (0..n)
            .map(|_| midnight_curves::G1Projective::random(&mut rng))
            .collect();

        let mut want = vec![midnight_curves::G1Affine::identity(); n];
        midnight_curves::G1Projective::batch_normalize(&p2, &mut want);

        let a2 = crate::v2::to_affine_vec(&p2);
        assert_eq!(a2, want, "v2::to_affine_vec disagreed with batch_normalize");

        let s1: Vec<midnight_curves_v1::Fq> = s2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();
        let p1: Vec<midnight_curves_v1::G1Projective> = p2
            .iter()
            .map(|x| unsafe { std::mem::transmute_copy(x) })
            .collect();
        let a1 = crate::v1::to_affine_vec(&p1);

        let r2 = crate::v2::msm_g1_cached_affine(&s2, &a2);
        let r1 = crate::v1::msm_g1_cached_affine(&s1, &a1);
        let r1_as_v2: midnight_curves::G1Projective = unsafe { std::mem::transmute_copy(&r1) };

        // The three ways to compute this must be one group element.
        assert_eq!(r2, crate::v2::msm_g1_projective(&s2, &p2));
        assert_eq!(r2, crate::v2::msm_g1(&s2, &want));
        assert_eq!(r1_as_v2, r2, "the two lines disagreed through the cache");
        assert_ne!(r2, midnight_curves::G1Projective::identity());
    }
}
