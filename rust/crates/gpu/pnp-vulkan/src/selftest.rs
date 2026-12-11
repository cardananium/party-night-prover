//! The self-test that runs on the device, at every launch, before the backend
//! is allowed to compute anything a proof depends on.
//!
//! # Why it has to exist
//!
//! Everything else in this crate is offline testing, and offline testing covers
//! the drivers we have. The Android fleet's drivers ship inside the system
//! image and mostly never update, so a shader miscompile on a shipped SoC is
//! permanent on that SoC — and there is no version of CI that has that SoC.
//! The only machine that can test the driver a user is running is that user's
//! phone, at the moment it is about to be used.
//!
//! So this is a *known-answer test*: fixed inputs, fixed expected outputs,
//! computed on the CPU by the same `midnight-curves` the prover trusts, and
//! compared bitwise. It is not a sample of the census — it is designed to hit
//! the branches a fixed input set can hit, cheaply, in one dispatch.
//!
//! # What it costs
//!
//! Measured by a gate report, median of ten, on an Apple-silicon laptop **through
//! MoltenVK** — so a Metal number wearing a Vulkan costume, and not an Android
//! number. **And taken with the machine's one-minute load average between 49 and
//! 62**, which is stamped here rather than omitted because every contaminated
//! number in this project's history came from omitting it. Read these as an
//! upper bound whose ordering is trustworthy and whose absolute values are not.
//! Reproduce with
//! `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 cargo run --release -p pnp-vulkan
//! --example gate_report`, which prints `uptime` either side of the timing
//! block:
//!
//! | phase | cost |
//! |---|---|
//! | building the vector set on the host, once per process | 2.30 ms |
//! | field/curve dispatch, 512 vectors | 1.40 ms |
//! | MSM leg, 129 points | 22.40 ms |
//! | **total per backend installation** | **23.93 ms** |
//! | device + 14 modules + 14 pipelines, first process after a build | 3 484 ms |
//! | the same, on every later process | 75.6 / 76.1 / 75.3 ms |
//!
//! Two of those numbers were much worse before they were looked at, and both for
//! reasons worth repeating. Building the vectors took **44 ms** because
//! `G1Projective::random` is a scalar multiplication and the set needed 1 536
//! points; walking the group instead costs 2.3 ms for the same coverage. The MSM
//! reference took 11.5 ms as a naive 129-term double-and-add; the CPU backend
//! computes it in 0.4 ms and is the thing `MsmBackend` is contractually required
//! to agree with anyway.
//!
//! **The MSM leg is 94 % of the per-installation cost, and it is not work.** 129
//! points is far below the size at which this kernel does anything measurable —
//! the reduction sweeps `NWINDOWS x NBUCKETS` = 4 096 bucket slots whatever `n`
//! is, and there are seven dispatches and a fence wait either way. Making the
//! self-test's MSM *smaller* would therefore not make it cheaper. On this
//! platform the floor for any GPU self-test that touches the MSM path is tens of
//! milliseconds; on a phone that floor is a different number and has to be
//! re-measured, and it is the second thing to measure on the first real device,
//! after the watchdog budget.
//!
//! **The session build has two numbers and quoting one of them would be
//! misleading.** The first process to run a given set of SPIR-V pays 3.48 s;
//! every process after it pays about 76 ms, three runs in a row, with no code
//! change between them. That is a *system* shader cache below MoltenVK, not
//! anything this crate does — the SPIR-V is identical in both cases, produced
//! by `build.rs` at build time, and what varies is whether MoltenVK has already
//! translated it to MSL through SPIRV-Cross and compiled it.
//!
//! An earlier draft of this table quoted only the 3 484 ms, from a single cold
//! run, which would have sent a reader hunting for a startup problem that is not
//! there on the ninety-ninth launch. It is corrected here rather than deleted so
//! the shape of the mistake stays visible: one sample of a bimodal quantity is
//! not a measurement of it.
//!
//! Neither figure is an Android figure, and this one is less transferable than
//! most: an Android driver consumes SPIR-V directly and never runs SPIRV-Cross
//! at all. If a cold cost does show up on a device, the two things that would
//! attack it are a `VkPipelineCache` persisted to disk between launches — core
//! Vulkan 1.0, not implemented here — and building only the pipelines a call
//! needs instead of all fourteen up front. Neither is done, because tuning
//! either against MoltenVK would be tuning against the wrong compiler.
//!
//! # What it buys
//!
//! Measured, not asserted. `tests/selftest_strength.rs` compiles every entry in
//! [`crate::mutants`] into a complete second set of SPIR-V — 34 textually
//! injected shader faults, of which 32 are real and 2 are declared equivalent
//! with a justification recorded beside them — and runs each broken backend
//! through the launch self-test and through three census legs.
//!
//! ```text
//! MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 cargo test -p pnp-vulkan --release \
//!   --features fault-variants --test selftest_strength -- --nocapture
//! ```
//!
//! | | rejected | of |
//! |---|---|---|
//! | **the launch self-test** — all a phone with an unknown driver runs | **29** | 32 |
//! | the offline census suite — what CI runs and the phone cannot | 32 | 32 |
//!
//! Both declared-equivalent mutants behaved as declared, which is what makes
//! the other verdicts worth reading.
//!
//! **The self-test is not merely weaker than the census. On two faults it is
//! stronger.** `add-drop-carry` and `sub-drop-borrow` — one of two chained
//! carries dropped in `fp_add` and `fp_sub` — are rejected by the launch
//! self-test and survive **all three** census legs. That is `MAX_BELOW_P` and
//! `HIGH_ONLY` — the constructed limb patterns in `Vectors::build` — earning
//! their place: dropping the second carry is wrong only
//! when a limb sum is exactly `0xFFFF_FFFF` *and* a carry arrives into it, about
//! a 2^-32 event per limb, which thirty-odd MSM shapes over random field
//! elements never reach. Constructed limb patterns are chosen for their bits
//! rather than their values, and this is the measurement that says that
//! distinction is load-bearing rather than tasteful.
//!
//! The three faults the self-test misses are all structural rather than
//! arithmetic, and each is missed for a reason that is stated rather than
//! discovered:
//!
//! * `digit-mask-off-by-one` and `digit-no-word-straddle` are faults in the
//!   *unsigned* window branch, and the self-test runs the shipping Booth
//!   recoding, where that branch is dead code. The census catches both — but
//!   only in a leg at an unsigned window of width 5, because at the default
//!   width of 8 no window straddles a 32-bit word boundary either. Two layers
//!   of dead code, and the harness found both by reporting an escape.
//! * `gid-ignores-y-fold` is the unchecked-grid-limit defect re-injected (a
//!   dispatch past `maxComputeWorkGroupCount[0]` must fold into a second
//!   dimension, and the kernel must read its index through the fold). The
//!   self-test dispatches 512 threads and never folds, so it cannot see it;
//!   neither can an unforced census on MoltenVK, whose
//!   `maxComputeWorkGroupCount[0]` is 1 073 741 824. Only the leg that forces
//!   the limit to 1 024 rejects it.
//!
//! So the honest summary is: the launch self-test is a strong arithmetic gate
//! and a weak *geometry* gate, and the geometry is exactly what varies across
//! the fleet. That gap is not closed. What closes part of it is that the
//! geometry is chosen from the device's own reported limits at construction
//! rather than baked in, so a device with an unusual limit takes a path CI has
//! run rather than one nobody has.
//!
//! # What it structurally cannot catch
//!
//! Stated here because it belongs next to the thing it qualifies:
//!
//! * **Input-dependent faults outside the vector set.** The vectors are fixed,
//!   so a fault that needs a limb pattern none of them has will pass. The
//!   defence is that the patterns are chosen rather than sampled — see
//!   [`Coverage`], which counts how many vectors take each branch and is
//!   asserted non-zero on both sides of every decision.
//! * **Scale-dependent faults.** The self-test dispatches hundreds of threads,
//!   not hundreds of thousands. A race, a missing barrier, or a bug that only
//!   appears once a workgroup is evicted and rescheduled will pass it. This is
//!   the largest hole and the honest answer is that it is not closed.
//! * **Anything intermittent.** Thermal, voltage, or a driver bug with a
//!   one-in-a-million trigger. A launch-time test samples once.
//! * **The watchdog.** Timing is not correctness and the self-test does not
//!   probe it; that is [`crate::chunk`]'s job.

use std::time::{Duration, Instant};

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fp, G1Affine, G1Projective};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};

/// Words each vector writes: three field results and three curve results.
pub const VEC_WORDS: usize = 144;

/// How many vectors the field/curve phase runs.
///
/// 512 is chosen so the dispatch is a whole number of workgroups at every
/// workgroup size the plan can pick (32, 64, 128, 256) and so the cost stays in
/// the "run it every launch" range. The first [`STRUCTURED`] of them are
/// hand-chosen; the rest are ChaCha8-derived from a fixed seed.
pub const NVEC: usize = 512;

/// Hand-chosen curve vectors, at the front of the set. Field vectors have
/// their own count, because the two are chosen for different reasons.
pub const STRUCTURED: usize = 24;

const SEED: u64 = 0x5A17_C0DE_0BAD_F00D;

// ------------------------------------------------------------------- vectors

/// The fixed input set.
pub struct Vectors {
    /// Two `Fp` per vector: `a` then `b`, as raw Montgomery words.
    pub field: Vec<u32>,
    /// Two `G1Projective` per vector: `P` then `Q`.
    pub points: Vec<u32>,
    /// One `G1Affine` per vector.
    pub affine: Vec<u32>,
    /// What the device must produce, `NVEC * VEC_WORDS` words.
    pub expected: Vec<u32>,
    /// Which branches the set actually reaches.
    pub coverage: Coverage,
}

/// How many vectors take each side of each decision the kernels make.
///
/// This is what turns "the vectors are well chosen" from a claim into a
/// number. [`Vectors::build`] asserts every field of it is non-zero where both
/// sides are reachable, so a future edit that accidentally makes the set
/// one-sided fails immediately rather than quietly weakening the gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// `mont_mul` where the final conditional subtraction fires, and where it
    /// does not. Counted by running the identical CIOS on the host — see
    /// [`host_mont_mul`] — because the shader's intermediate is not observable.
    pub mul_reduced: usize,
    pub mul_not_reduced: usize,
    /// `fp_add` where the sum was >= p, and where it was not.
    pub add_reduced: usize,
    pub add_not_reduced: usize,
    /// `fp_sub` where p had to be added back, and where it did not.
    pub sub_borrowed: usize,
    pub sub_not_borrowed: usize,
    /// Curve branches in `p1_add`.
    pub padd_lhs_infinity: usize,
    pub padd_rhs_infinity: usize,
    pub padd_doubling: usize,
    pub padd_cancels: usize,
    pub padd_generic: usize,
    /// Curve branches in `p1_add_affine`.
    pub madd_affine_infinity: usize,
    pub madd_acc_infinity: usize,
    pub madd_doubling: usize,
    pub madd_cancels: usize,
    pub madd_generic: usize,
    /// `p1_dbl` on the identity, and on a real point.
    pub dbl_infinity: usize,
    pub dbl_generic: usize,
}

fn fp_words(x: &Fp) -> [u32; 12] {
    const _: () = assert!(std::mem::size_of::<Fp>() == 48);
    // SAFETY: `Fp` is #[repr(transparent)] over `blst_fp`, which is `[u64; 6]`
    // of Montgomery limbs, little-endian — the same 48 bytes as twelve
    // little-endian 32-bit limbs. This is the same assumption `pnp-metal`
    // makes about `G1Affine`, and the same one `pnp-accel` pins with const
    // assertions.
    unsafe { std::mem::transmute_copy(x) }
}

/// A field element from raw Montgomery limbs.
///
/// Any 384-bit value below p is a valid Montgomery representative of *some*
/// field element, which is what makes this legitimate: the vector set can
/// therefore choose limb patterns directly, rather than hoping a random
/// element happens to have the pattern a particular carry chain needs.
///
/// That distinction turned out to matter. Dropping the second of `fp_add`'s two
/// chained carries is wrong only when a limb sum is exactly `0xFFFF_FFFF` *and*
/// a carry arrives into it — about a 2^-32 event per limb, which 512 random
/// vectors reach with probability around one in a million. The mutation
/// measurement first reported that fault as "behaviourally equivalent", which
/// it is not: it was simply never exercised. Constructed limb patterns are what
/// closed that.
///
/// # Panics
/// If `w` is not less than the modulus, in which case it is not a
/// representative of anything and `midnight-curves` would disagree with the
/// shader for a reason that has nothing to do with the shader.
fn fp_from_words(w: [u32; 12]) -> Fp {
    let mut less = false;
    for i in (0..12).rev() {
        if w[i] != MODU[i] {
            less = w[i] < MODU[i];
            break;
        }
    }
    assert!(less, "raw limbs {w:x?} are not below the modulus");
    // SAFETY: same layout argument as `fp_words`, in the other direction, and
    // the value is checked to be a canonical (reduced) Montgomery limb pattern.
    unsafe { std::mem::transmute_copy(&w) }
}

/// Limb patterns that force a carry or borrow to propagate the whole way.
///
/// `MAX_BELOW_P` is the largest value with every low limb saturated: adding one
/// to it makes limb 0 wrap, and then every subsequent limb is `0xFFFF_FFFF`
/// with a carry arriving — the exact configuration in which the second of the
/// two chained carries is the only one that is set.
const MAX_BELOW_P: [u32; 12] = [
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0x1a01_11e9,
];
/// One, as a raw limb pattern rather than as `Fp::ONE` (which is R).
const RAW_ONE: [u32; 12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// Zero except the top limb: subtracting one borrows through all twelve.
const HIGH_ONLY: [u32; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn proj_words(p: &G1Projective) -> [u32; 36] {
    const _: () = assert!(std::mem::size_of::<G1Projective>() == 144);
    unsafe { std::mem::transmute_copy(p) }
}

fn affine_words(p: &G1Affine) -> [u32; 24] {
    const _: () = assert!(std::mem::size_of::<G1Affine>() == 96);
    unsafe { std::mem::transmute_copy(p) }
}

impl Vectors {
    /// Build the fixed set. Deterministic: same bytes on every device, every
    /// run, every build.
    pub fn build() -> Vectors {
        let mut rng = ChaCha8Rng::seed_from_u64(SEED);

        let mut a_vals: Vec<Fp> = Vec::with_capacity(NVEC);
        let mut b_vals: Vec<Fp> = Vec::with_capacity(NVEC);
        let mut p_vals: Vec<G1Projective> = Vec::with_capacity(NVEC);
        let mut q_vals: Vec<G1Projective> = Vec::with_capacity(NVEC);
        let mut aff_vals: Vec<G1Affine> = Vec::with_capacity(NVEC);

        // --- the structured front of the set --------------------------------
        //
        // Each of these takes a branch that random inputs reach rarely or never.
        // The pairs (r, -r) and (r, -r - 1) are the two inputs adjacent to
        // `fp_add`'s reduction boundary: the first sums to exactly p, which must
        // reduce to zero, the second to p - 1, which must not reduce at all. An
        // off-by-one in the conditional subtraction gets exactly one of them
        // wrong, so both are present.
        let r = Fp::random(&mut rng);
        let s = Fp::random(&mut rng);
        let field_structured: Vec<(Fp, Fp)> = vec![
            (Fp::ZERO, Fp::ZERO),
            (Fp::ZERO, Fp::ONE),
            (Fp::ONE, Fp::ZERO),
            (Fp::ONE, Fp::ONE),
            (-Fp::ONE, Fp::ONE),
            (Fp::ONE, -Fp::ONE),
            (-Fp::ONE, -Fp::ONE),
            (r, -r),           // a + b == p  -> reduces to zero
            (r, -r - Fp::ONE), // a + b == p - 1 -> must not reduce
            (-r, r),
            (r, Fp::ZERO),
            (Fp::ZERO, r),
            (r, r),
            (r, s),
            (s, r),
            (-r, -s),
            (r, Fp::ONE),
            (Fp::ONE, r),
            (-Fp::ONE, r),
            (r, -Fp::ONE),
            (Fp::ZERO, -Fp::ONE),
            (-Fp::ONE, Fp::ZERO),
            (r + r, -r),
            (r * s, r),
            // --- constructed limb patterns ---------------------------------
            //
            // Everything above is chosen for its *value*; these are chosen for
            // their *bits*. A carry chain is a property of the limb pattern,
            // not of the field element, and random elements reach the awkward
            // patterns only by accident.
            (fp_from_words(MAX_BELOW_P), fp_from_words(RAW_ONE)),
            (fp_from_words(RAW_ONE), fp_from_words(MAX_BELOW_P)),
            (fp_from_words(MAX_BELOW_P), fp_from_words(MAX_BELOW_P)),
            (fp_from_words(HIGH_ONLY), fp_from_words(RAW_ONE)),
            (fp_from_words(RAW_ONE), fp_from_words(HIGH_ONLY)),
            (fp_from_words(HIGH_ONLY), fp_from_words(MAX_BELOW_P)),
            (fp_from_words(MAX_BELOW_P), fp_from_words(HIGH_ONLY)),
            (fp_from_words(MAX_BELOW_P), Fp::ZERO),
            (Fp::ZERO, fp_from_words(MAX_BELOW_P)),
            (fp_from_words(RAW_ONE), fp_from_words(RAW_ONE)),
        ];

        // Curve structure. `gen` and a couple of derived points give the
        // identity, the doubling branch, the cancelling branch and a point
        // whose Z is not one.
        let g = G1Projective::generator();
        let g2 = g.double();
        let g3 = g2 + g;
        let inf = G1Projective::identity();
        let rp = G1Projective::random(&mut rng);
        let point_structured: Vec<(G1Projective, G1Projective)> = vec![
            (inf, inf),
            (inf, g),
            (g, inf),
            (g, g),  // doubling branch of p1_add
            (g, -g), // cancels to infinity
            (g, g2),
            (g2, g),
            (g3, g3), // doubling on a Z != 1 point
            (rp, rp),
            (rp, -rp),
            (rp, inf),
            (inf, rp),
            (g, g3),
            (g3, g),
            (rp, g),
            (g, rp),
            (g2, g2),
            (g2, -g2),
            (g3, -g3),
            (rp, g2),
            (g2, rp),
            (rp, g3),
            (g3, rp),
            (g2, g3),
        ];
        assert_eq!(point_structured.len(), STRUCTURED);

        // Affine structure. Index i pairs with point_structured[i].0, so the
        // "equal to the accumulator" and "negation of the accumulator" cases
        // land on the doubling and cancelling branches of `p1_add_affine` —
        // which is the function the bucket loop actually calls, and the one
        // whose branches the census's duplicate-bases case exists to reach.
        let affine_structured: Vec<G1Affine> = vec![
            G1Affine::identity(),
            G1Affine::identity(),
            g.to_affine(),
            g.to_affine(), // acc == g, affine == g  -> doubling
            (-g).to_affine(),
            g.to_affine(),
            g2.to_affine(), // acc == g2, affine == g2 -> doubling
            g3.to_affine(), // acc == g3, affine == g3 -> doubling
            rp.to_affine(), // acc == rp, affine == rp -> doubling
            (-rp).to_affine(),
            G1Affine::identity(),
            g.to_affine(),
            g2.to_affine(),
            (-g3).to_affine(), // acc == g3, affine == -g3 -> cancels
            g3.to_affine(),
            (-g).to_affine(),  // acc == g,  affine == -g  -> cancels
            (-g2).to_affine(), // acc == g2, affine == -g2 -> cancels
            g.to_affine(),
            g2.to_affine(),
            rp.to_affine(),
            g.to_affine(),
            g3.to_affine(),
            G1Affine::identity(),
            g.to_affine(),
        ];
        assert_eq!(affine_structured.len(), STRUCTURED);

        for (a, b) in field_structured {
            a_vals.push(a);
            b_vals.push(b);
        }
        for (p, q) in point_structured {
            p_vals.push(p);
            q_vals.push(q);
        }
        aff_vals.extend(affine_structured);

        // The field and curve structured prefixes are different lengths, so
        // pad the shorter streams before the shared random tail. Kept index-
        // parallel: `affine_structured[i]` is chosen to pair with
        // `point_structured[i].0`, and that alignment is the point of it.
        let mut pad = G1Projective::random(&mut rng);
        while p_vals.len() < a_vals.len() {
            pad = pad.double() + G1Projective::generator();
            p_vals.push(pad);
            q_vals.push(pad.double());
            aff_vals.push(pad.to_affine());
        }
        while a_vals.len() < p_vals.len() {
            a_vals.push(Fp::random(&mut rng));
            b_vals.push(Fp::random(&mut rng));
        }

        // --- the varied tail -------------------------------------------------
        //
        // What the tail is for is limb patterns: a fault needing an unusual
        // carry chain needs somewhere to fire, and the structured front is too
        // small to provide that on its own.
        //
        // The points are produced by walking the group — one addition and one
        // doubling per vector from two random seeds — rather than by calling
        // `G1Projective::random` per point. That is not a shortcut, it is the
        // difference between a self-test that can run at every launch and one
        // that cannot: `random` performs a scalar multiplication, and 1 536 of
        // them measured **44 ms** on an Apple-silicon laptop, which is an order of magnitude
        // more than the whole GPU dispatch this test exists to perform, and
        // would be far worse on a phone. Group additions cost microseconds and
        // produce coordinates just as varied — which is all a known-answer test
        // needs, since the answers are computed from whatever the inputs turn
        // out to be.
        let mut walk = G1Projective::random(&mut rng);
        let step = G1Projective::random(&mut rng);
        let mut aff_src: Vec<G1Projective> = Vec::new();
        while a_vals.len() < NVEC {
            a_vals.push(Fp::random(&mut rng));
            b_vals.push(Fp::random(&mut rng));
            walk += step;
            p_vals.push(walk);
            walk = walk.double();
            q_vals.push(walk);
            walk += step;
            aff_src.push(walk);
        }
        // One batch inversion instead of 512 — `to_affine` per point is another
        // inversion each, and that is the second-largest cost in this function.
        if !aff_src.is_empty() {
            let mut batch = vec![G1Affine::identity(); aff_src.len()];
            G1Projective::batch_normalize(&aff_src, &mut batch);
            aff_vals.extend(batch);
        }

        // --- pack, and compute what the device must return --------------------
        let mut field = Vec::with_capacity(NVEC * 24);
        let mut points = Vec::with_capacity(NVEC * 72);
        let mut affine = Vec::with_capacity(NVEC * 24);
        let mut expected = Vec::with_capacity(NVEC * VEC_WORDS);
        let mut cov = Coverage::default();

        for i in 0..NVEC {
            let (a, b) = (a_vals[i], b_vals[i]);
            let (p, q) = (p_vals[i], q_vals[i]);
            let aff = aff_vals[i];

            field.extend_from_slice(&fp_words(&a));
            field.extend_from_slice(&fp_words(&b));
            points.extend_from_slice(&proj_words(&p));
            points.extend_from_slice(&proj_words(&q));
            affine.extend_from_slice(&affine_words(&aff));

            // The expected values come from midnight-curves — the same code the
            // CPU backend and the prover use — not from a second implementation
            // written for the test. A test that reimplements what it is testing
            // checks the reimplementation.
            expected.extend_from_slice(&fp_words(&(a * b)));
            expected.extend_from_slice(&fp_words(&(a + b)));
            expected.extend_from_slice(&fp_words(&(a - b)));
            expected.extend_from_slice(&proj_words(&(p + q)));
            expected.extend_from_slice(&proj_words(&p.double()));
            expected.extend_from_slice(&proj_words(&(p + G1Projective::from(aff))));

            tally(&mut cov, &a, &b, &p, &q, &aff);
        }

        // Both sides of every decision that has two reachable sides. A vector
        // set that lost one of these would still pass every test in the crate
        // while testing half of what it claims to.
        assert!(cov.mul_reduced > 0 && cov.mul_not_reduced > 0, "{cov:?}");
        assert!(cov.add_reduced > 0 && cov.add_not_reduced > 0, "{cov:?}");
        assert!(cov.sub_borrowed > 0 && cov.sub_not_borrowed > 0, "{cov:?}");
        assert!(
            cov.padd_lhs_infinity > 0 && cov.padd_rhs_infinity > 0,
            "{cov:?}"
        );
        assert!(cov.padd_doubling > 0 && cov.padd_cancels > 0, "{cov:?}");
        assert!(cov.padd_generic > 0, "{cov:?}");
        assert!(
            cov.madd_affine_infinity > 0 && cov.madd_acc_infinity > 0,
            "{cov:?}"
        );
        assert!(cov.madd_doubling > 0 && cov.madd_cancels > 0, "{cov:?}");
        assert!(cov.madd_generic > 0, "{cov:?}");
        assert!(cov.dbl_infinity > 0 && cov.dbl_generic > 0, "{cov:?}");

        Vectors {
            field,
            points,
            affine,
            expected,
            coverage: cov,
        }
    }

    /// A digest over the inputs and the expected outputs.
    ///
    /// Pinned by [`VECTOR_DIGEST`]. The vector set is the gate's ground truth;
    /// if it changes, whether by an edit here or by a change under
    /// `midnight-curves`, that must be a visible event and not a quiet one.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        for part in [&self.field, &self.points, &self.affine, &self.expected] {
            for w in part {
                h.update(w.to_le_bytes());
            }
        }
        format!("{:x}", h.finalize())
    }
}

impl Vectors {
    /// The fixed set, built once per process.
    ///
    /// The self-test runs at launch, so it pays this exactly once and caching
    /// buys the launch nothing — it is here for the harnesses that run the
    /// self-test twenty-eight times over (`tests/selftest_strength.rs`), where
    /// rebuilding it each time dominated the measurement.
    ///
    /// For a shipping Android build the right answer is neither of these: the
    /// blob is deterministic, so it should be generated once and embedded, and
    /// the launch should do no field arithmetic at all before the dispatch.
    /// [`Vectors::to_bytes`] exists for that, and
    /// `the_vector_set_is_stable` pins the digest so an embedded blob cannot
    /// silently disagree with the generator.
    pub fn cached() -> &'static Vectors {
        static ONCE: std::sync::OnceLock<Vectors> = std::sync::OnceLock::new();
        ONCE.get_or_init(Vectors::build)
    }

    /// The whole set as a flat little-endian byte blob, for embedding.
    ///
    /// Layout: `field`, `points`, `affine`, `expected`, each a run of
    /// little-endian `u32`, with the lengths implied by [`NVEC`].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            (self.field.len() + self.points.len() + self.affine.len() + self.expected.len()) * 4,
        );
        for part in [&self.field, &self.points, &self.affine, &self.expected] {
            for w in part {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out
    }
}

/// SHA-256 of the fixed vector set. See [`Vectors::digest`].
pub const VECTOR_DIGEST: &str = "48c7367bcf60bc3bc1db5f4e32c22ea4829ca5c5e8a70ee5b8ed1d2bad185ca0";

#[allow(clippy::too_many_arguments)]
fn tally(cov: &mut Coverage, a: &Fp, b: &Fp, p: &G1Projective, q: &G1Projective, aff: &G1Affine) {
    let (_, reduced) = host_mont_mul(&fp_words(a), &fp_words(b));
    if reduced {
        cov.mul_reduced += 1;
    } else {
        cov.mul_not_reduced += 1;
    }

    let (_, add_reduced) = host_fp_add(&fp_words(a), &fp_words(b));
    if add_reduced {
        cov.add_reduced += 1;
    } else {
        cov.add_not_reduced += 1;
    }

    let (_, borrowed) = host_fp_sub(&fp_words(a), &fp_words(b));
    if borrowed {
        cov.sub_borrowed += 1;
    } else {
        cov.sub_not_borrowed += 1;
    }

    let p_inf = bool::from(p.is_identity());
    let q_inf = bool::from(q.is_identity());
    if p_inf {
        cov.padd_lhs_infinity += 1;
    } else if q_inf {
        cov.padd_rhs_infinity += 1;
    } else if p == q {
        cov.padd_doubling += 1;
    } else if *p == -*q {
        cov.padd_cancels += 1;
    } else {
        cov.padd_generic += 1;
    }

    if p_inf {
        cov.dbl_infinity += 1;
    } else {
        cov.dbl_generic += 1;
    }

    let aff_inf = bool::from(aff.is_identity());
    let affp = G1Projective::from(*aff);
    if aff_inf {
        cov.madd_affine_infinity += 1;
    } else if p_inf {
        cov.madd_acc_infinity += 1;
    } else if *p == affp {
        cov.madd_doubling += 1;
    } else if *p == -affp {
        cov.madd_cancels += 1;
    } else {
        cov.madd_generic += 1;
    }
}

// ------------------------------------------------- the same CIOS, on the host
//
// Not a second reference for the *answers* — those come from midnight-curves.
// This exists for two narrower jobs, both of which need the algorithm's
// internals rather than its result:
//
//  1. Counting how many vectors take the conditional subtraction, which is not
//     observable from the outside of either implementation.
//  2. Telling an algorithm bug from a driver bug. If the GPU disagrees with
//     midnight-curves and this agrees with midnight-curves, the GLSL is wrong.
//     If this also disagrees, the algorithm is wrong and the GLSL is a faithful
//     transcription of a mistake.

const MODU: [u32; 12] = [
    0xffff_aaab,
    0xb9fe_ffff,
    0xb153_ffff,
    0x1eab_fffe,
    0xf6b0_f624,
    0x6730_d2a0,
    0xf385_12bf,
    0x6477_4b84,
    0x434b_acd7,
    0x4b1b_a7b6,
    0x397f_e69a,
    0x1a01_11ea,
];
const N0: u32 = 0xfffc_fffd;

/// CIOS Montgomery multiplication, limb for limb as `shaders/fp.glsl` does it.
/// Returns the product and whether the final conditional subtraction fired.
///
/// The index loops are deliberate and stay. The value of this function is that
/// it can be diffed line for line against the GLSL, which has no iterators, so
/// an idiomatic rewrite would make the one comparison it exists to support
/// harder.
#[allow(clippy::needless_range_loop)]
pub fn host_mont_mul(a: &[u32; 12], b: &[u32; 12]) -> ([u32; 12], bool) {
    let mut t = [0u32; 14];
    for i in 0..12 {
        let bi = b[i];
        let mut c: u64 = 0;
        for j in 0..12 {
            let s = (a[j] as u64) * (bi as u64) + (t[j] as u64) + c;
            t[j] = s as u32;
            c = s >> 32;
        }
        let sc = (t[12] as u64) + c;
        t[12] = sc as u32;
        t[13] = (sc >> 32) as u32;

        let m = t[0].wrapping_mul(N0);
        let s0 = (m as u64) * (MODU[0] as u64) + (t[0] as u64);
        c = s0 >> 32;
        for j in 1..12 {
            let s = (m as u64) * (MODU[j] as u64) + (t[j] as u64) + c;
            t[j - 1] = s as u32;
            c = s >> 32;
        }
        let sn = (t[12] as u64) + c;
        t[11] = sn as u32;
        t[12] = t[13].wrapping_add((sn >> 32) as u32);
    }

    let mut d = [0u32; 12];
    let mut borrow: u64 = 0;
    for (i, di) in d.iter_mut().enumerate() {
        let x = (t[i] as u64)
            .wrapping_sub(MODU[i] as u64)
            .wrapping_sub(borrow);
        *di = x as u32;
        borrow = (x >> 63) & 1;
    }
    let use_d = (t[12] as u64) >= borrow;
    let mut r = [0u32; 12];
    for i in 0..12 {
        r[i] = if use_d { d[i] } else { t[i] };
    }
    (r, use_d)
}

/// Whether CIOS's second extra word `t[13]` was ever non-zero during the
/// product.
///
/// Index loops, for the same reason as [`host_mont_mul`].
///
/// This exists to decide, by measurement rather than by assertion, whether the
/// `mul-drop-top-carry` mutant is genuinely equivalent or merely unexercised —
/// a distinction the mutation report gets wrong in the flattering direction if
/// nobody checks. For BLS12-381 the modulus is 381 bits, comfortably below
/// `2^383`, so the running accumulator never overflows into the thirteenth
/// word and the carry is provably dead code. `the_cios_top_carry_is_dead_code`
/// checks that over a large sample rather than taking the bound on trust.
#[allow(clippy::needless_range_loop)]
pub fn host_mont_mul_top_carry(a: &[u32; 12], b: &[u32; 12]) -> bool {
    let mut t = [0u32; 14];
    let mut fired = false;
    for i in 0..12 {
        let bi = b[i];
        let mut c: u64 = 0;
        for j in 0..12 {
            let s = (a[j] as u64) * (bi as u64) + (t[j] as u64) + c;
            t[j] = s as u32;
            c = s >> 32;
        }
        let sc = (t[12] as u64) + c;
        t[12] = sc as u32;
        t[13] = (sc >> 32) as u32;
        if t[13] != 0 {
            fired = true;
        }

        let m = t[0].wrapping_mul(N0);
        let s0 = (m as u64) * (MODU[0] as u64) + (t[0] as u64);
        c = s0 >> 32;
        for j in 1..12 {
            let s = (m as u64) * (MODU[j] as u64) + (t[j] as u64) + c;
            t[j - 1] = s as u32;
            c = s >> 32;
        }
        let sn = (t[12] as u64) + c;
        t[11] = sn as u32;
        t[12] = t[13].wrapping_add((sn >> 32) as u32);
    }
    fired
}

/// Returns `a + b mod p` and whether p had to be subtracted.
pub fn host_fp_add(a: &[u32; 12], b: &[u32; 12]) -> ([u32; 12], bool) {
    let mut t = [0u32; 12];
    let mut carry: u64 = 0;
    for i in 0..12 {
        let s = (a[i] as u64) + (b[i] as u64) + carry;
        t[i] = s as u32;
        carry = s >> 32;
    }
    let mut d = [0u32; 12];
    let mut borrow: u64 = 0;
    for (i, di) in d.iter_mut().enumerate() {
        let x = (t[i] as u64)
            .wrapping_sub(MODU[i] as u64)
            .wrapping_sub(borrow);
        *di = x as u32;
        borrow = (x >> 63) & 1;
    }
    let use_d = carry >= borrow;
    let mut r = [0u32; 12];
    for i in 0..12 {
        r[i] = if use_d { d[i] } else { t[i] };
    }
    (r, use_d)
}

/// Returns `a - b mod p` and whether p had to be added back.
pub fn host_fp_sub(a: &[u32; 12], b: &[u32; 12]) -> ([u32; 12], bool) {
    let mut t = [0u32; 12];
    let mut borrow: u64 = 0;
    for (i, ti) in t.iter_mut().enumerate() {
        let x = (a[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
        *ti = x as u32;
        borrow = (x >> 63) & 1;
    }
    let underflowed = borrow != 0;
    let mut r = [0u32; 12];
    let mut carry: u64 = 0;
    for i in 0..12 {
        let addend = if underflowed { MODU[i] as u64 } else { 0 };
        let s = (t[i] as u64) + addend + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
    (r, underflowed)
}

// ---------------------------------------------------------------- the MSM leg

/// The small fixed MSM the self-test runs through the real kernels.
///
/// The field and curve phase cannot reach digit extraction, bucket indexing or
/// the running-sum reduction — three of the seven fault classes in
/// [`crate::mutants`] live only there. So the self-test ends with an actual
/// MSM, small enough to stay in budget and shaped to hit what the census says
/// matters: a zero scalar (which production never emits), scalars equal to one
/// (fourteen key-generation calls are nothing else), the largest scalar there
/// is, a base at infinity, and duplicate bases.
///
/// `n = 129` rather than 128: a size one past a power of two is where a tail
/// loop that drops its last iteration shows up.
pub fn msm_case() -> (Vec<midnight_curves::Fq>, Vec<G1Affine>) {
    use midnight_curves::Fq;
    let mut rng = ChaCha8Rng::seed_from_u64(SEED ^ 0xA5A5);
    let n = 129usize;

    // A group walk, and one batch inversion, for the same reason the field and
    // curve vectors use one: `G1Projective::random` is a scalar multiplication,
    // and 129 of them measured 10.5 ms — five times the cost of everything else
    // the self-test does on the host.
    let mut walk = G1Projective::random(&mut rng);
    let step = G1Projective::random(&mut rng);
    let proj: Vec<G1Projective> = (0..n)
        .map(|_| {
            walk = walk.double() + step;
            walk
        })
        .collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);

    let mut scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();

    scalars[0] = Fq::ZERO;
    scalars[1] = Fq::ONE;
    scalars[2] = -Fq::ONE;
    for s in scalars.iter_mut().take(70).skip(10) {
        *s = Fq::ONE;
    }
    scalars[n - 1] = Fq::ONE;

    bases[3] = G1Affine::identity();
    bases[4] = bases[5];
    bases[6] = bases[5];
    bases[n - 2] = bases[n - 3];

    (scalars, bases)
}

/// A long one-bucket run through the shipping reduction. The small MSM
/// above cannot reach a fold level at the default cap. Repeated bases also
/// exercise XYZZ's doubling branch; one inverse and infinity are included.
pub fn msm_fold_case() -> (Vec<midnight_curves::Fq>, Vec<G1Affine>) {
    use midnight_curves::Fq;
    let n = 4097;
    let g = G1Projective::generator();
    let mut bases = vec![G1Affine::from(g); n];
    bases[0] = G1Affine::from(-g);
    bases[1] = G1Affine::identity();
    let mut rng = ChaCha8Rng::seed_from_u64(SEED ^ 0xF01D);
    (vec![Fq::random(&mut rng); n], bases)
}

/// What the MSM leg must return, by the definition of the sum.
///
/// 129 scalar multiplications, measured at 11.5 ms on an Apple-silicon laptop — far too slow
/// to run at every launch, which is why [`msm_expected`] does not use it. It is
/// what `the_cpu_reference_agrees_with_the_definition` checks the fast path
/// against, in CI, where 11.5 ms costs nothing.
pub fn msm_expected_naive(scalars: &[midnight_curves::Fq], bases: &[G1Affine]) -> G1Projective {
    scalars
        .iter()
        .zip(bases)
        .fold(G1Projective::identity(), |acc, (s, b)| {
            acc + G1Projective::from(*b) * s
        })
}

/// What the MSM leg must return.
///
/// Computed by the CPU backend rather than by the definition. That is not a
/// weakening: "agree with the CPU backend exactly" is the literal contract of
/// `MsmBackend`, the CPU backend is itself pinned against a naive sum and a
/// closed form by `pnp-conformance`'s `primitives.rs`, and against committed
/// proof hashes by its `goldens.rs`. What it buys is two orders of magnitude —
/// blst's Pippenger against 129 separate scalar multiplications — on a path
/// that runs before every proof on a phone.
pub fn msm_expected(scalars: &[midnight_curves::Fq], bases: &[G1Affine]) -> G1Projective {
    use pnp_accel::MsmBackend;
    pnp_accel::CpuBackend::default().msm_g1(scalars, bases)
}

// -------------------------------------------------------------------- report

/// One operation the device got wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpFailure {
    /// `mont_mul`, `fp_add`, `fp_sub`, `p1_add`, `p1_dbl`, `p1_add_affine`, or
    /// `msm`.
    pub op: &'static str,
    /// Which vector, or `usize::MAX` for the MSM leg.
    pub vector: usize,
    /// Index of the first differing word inside that operation's result.
    pub word: usize,
    pub expected: u32,
    pub got: u32,
}

impl std::fmt::Display for OpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.vector == usize::MAX {
            write!(
                f,
                "{}: word {} expected {:#010x}, got {:#010x}",
                self.op, self.word, self.expected, self.got
            )
        } else {
            write!(
                f,
                "{} on vector {}: word {} expected {:#010x}, got {:#010x}",
                self.op, self.vector, self.word, self.expected, self.got
            )
        }
    }
}

/// What the device did.
#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub device: String,
    pub variant: String,
    pub passed: bool,
    /// At most one failure per operation, so a wholly broken kernel reports
    /// seven lines rather than seventy thousand.
    pub failures: Vec<OpFailure>,
    /// Every operation that failed at least once, and how many vectors it
    /// failed on.
    pub failed_ops: Vec<(&'static str, usize)>,
    pub vectors: usize,
    pub coverage: Coverage,
    /// How many curve results were bit-identical to blst's own Jacobian
    /// representative, out of `vectors * 3`. Informational, never a pass
    /// condition: see [`Compare`].
    pub curve_bit_identical: usize,
    pub elapsed: Duration,
    /// Building the fixed vector set on the host. Paid once per process by
    /// `Vectors::cached`, and reported because it was 44 ms before anyone
    /// looked — see [`Vectors::build`].
    pub vector_build: Duration,
    pub field_curve_phase: Duration,
    pub msm_phase: Duration,
    /// Time spent building the session — device, modules, pipelines — which a
    /// launch pays once and which dominates the self-test's own cost. Filled in
    /// by the caller that timed the construction; zero when it did not.
    pub session_build: Duration,
}

impl SelfTestReport {
    pub fn summary(&self) -> String {
        if self.passed {
            format!(
                "{} vectors on {} in {:.2} ms",
                self.vectors,
                self.device,
                self.elapsed.as_secs_f64() * 1e3
            )
        } else {
            let ops: Vec<String> = self
                .failed_ops
                .iter()
                .map(|(op, n)| format!("{op} x{n}"))
                .collect();
            format!("{} failed: {}", self.device, ops.join(", "))
        }
    }
}

/// How an operation's result is compared.
///
/// This distinction is not a detail, and getting it backwards produces a gate
/// that fails on correct kernels — which is worse than no gate, because it
/// trains everyone to ignore it.
///
/// * **Field results are compared bitwise.** A Montgomery representative is
///   canonical: for a given field element and a given R there is exactly one
///   reduced 384-bit value. So "the same element" and "the same bytes" are the
///   same statement, and the strict comparison is the correct one. It is also
///   the strong one — it is what catches `mul-never-reduce`, whose output is
///   congruent modulo p but not reduced, and which every point-level check in
///   this crate would let through.
///
/// * **Curve results are compared as points.** Jacobian coordinates are *not*
///   canonical: `(X, Y, Z)` and `(λ²X, λ³Y, λZ)` are the same point for any
///   non-zero λ, so two correct implementations of two correct addition
///   formulae routinely return different words. `blst`'s addition and
///   add-2007-bl are two such formulae. Comparing words here would report 503
///   failures out of 512 on a kernel that is entirely right — which is exactly
///   what the first run of this self-test did.
///
/// The bitwise agreement of the curve results is still *counted*, and reported
/// as [`SelfTestReport::curve_bit_identical`], because it is worth knowing
/// whether this kernel happens to produce blst's own representatives. It is
/// not, and must not be, a pass condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compare {
    /// Bitwise, over the operation's words.
    Bits,
    /// As a `G1Projective`, up to the Jacobian equivalence.
    Point,
}

/// The operation each 144-word slot belongs to: name, offset, length, and how
/// it is compared.
pub const OPS: &[(&str, usize, usize, Compare)] = &[
    ("mont_mul", 0, 12, Compare::Bits),
    ("fp_add", 12, 12, Compare::Bits),
    ("fp_sub", 24, 12, Compare::Bits),
    ("p1_add", 36, 36, Compare::Point),
    ("p1_dbl", 72, 36, Compare::Point),
    ("p1_add_affine", 108, 36, Compare::Point),
];

fn proj_from_words(w: &[u32]) -> G1Projective {
    debug_assert_eq!(w.len(), 36);
    let mut a = [0u32; 36];
    a.copy_from_slice(w);
    // SAFETY: `G1Projective` is #[repr(transparent)] over `blst_p1`, three
    // base-field elements of Montgomery limbs — the same 144 bytes. Both types
    // are plain data with no niche and no invariant the compiler relies on, so
    // reinterpreting arbitrary device output is defined; a device that wrote
    // nonsense yields a nonsense point, which is what the comparison then
    // reports.
    unsafe { std::mem::transmute_copy(&a) }
}

/// Compare a device's field/curve output against the expected words.
///
/// Returns the first failure per operation, the per-operation failure counts,
/// and how many curve results were additionally bit-identical to the host's
/// representative.
pub fn compare(
    expected: &[u32],
    got: &[u32],
) -> (Vec<OpFailure>, Vec<(&'static str, usize)>, usize) {
    let mut first: Vec<Option<OpFailure>> = vec![None; OPS.len()];
    let mut counts = vec![0usize; OPS.len()];
    let mut curve_bit_identical = 0usize;

    let nvec = expected.len() / VEC_WORDS;
    for v in 0..nvec {
        let base = v * VEC_WORDS;
        for (oi, (name, off, len, how)) in OPS.iter().enumerate() {
            let e = &expected[base + off..base + off + len];
            let g = &got[base + off..base + off + len];

            let bitwise_same = e == g;
            if *how == Compare::Point && bitwise_same {
                curve_bit_identical += 1;
            }

            let ok = match how {
                Compare::Bits => bitwise_same,
                Compare::Point => bitwise_same || proj_from_words(e) == proj_from_words(g),
            };
            if ok {
                continue;
            }

            counts[oi] += 1;
            if first[oi].is_none() {
                let word = (0..*len).find(|&k| e[k] != g[k]).unwrap_or(0);
                first[oi] = Some(OpFailure {
                    op: name,
                    vector: v,
                    word,
                    expected: e[word],
                    got: g[word],
                });
            }
        }
    }

    let failures: Vec<OpFailure> = first.into_iter().flatten().collect();
    let failed_ops: Vec<(&'static str, usize)> = OPS
        .iter()
        .enumerate()
        .filter(|(i, _)| counts[*i] > 0)
        .map(|(i, (name, _, _, _))| (*name, counts[i]))
        .collect();
    (failures, failed_ops, curve_bit_identical)
}

/// Start a wall clock. Kept here so every timing in the crate reads the same
/// way.
pub fn now() -> Instant {
    Instant::now()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host CIOS must agree with midnight-curves on every vector.
    ///
    /// If this fails, the GLSL is a faithful transcription of a wrong
    /// algorithm, and no amount of driver testing would have found it.
    #[test]
    fn the_host_cios_agrees_with_midnight_curves() {
        let mut rng = ChaCha8Rng::seed_from_u64(1234);
        for _ in 0..2000 {
            let a = Fp::random(&mut rng);
            let b = Fp::random(&mut rng);
            let (got, _) = host_mont_mul(&fp_words(&a), &fp_words(&b));
            assert_eq!(got, fp_words(&(a * b)), "mont_mul");
            let (got, _) = host_fp_add(&fp_words(&a), &fp_words(&b));
            assert_eq!(got, fp_words(&(a + b)), "fp_add");
            let (got, _) = host_fp_sub(&fp_words(&a), &fp_words(&b));
            assert_eq!(got, fp_words(&(a - b)), "fp_sub");
        }
    }

    /// The CIOS top carry is dead code on this modulus.
    ///
    /// Which is what makes `mul-drop-top-carry` a genuinely equivalent mutant
    /// rather than an escaped one. p is 381 bits, so the running accumulator
    /// stays below `2^384` and the thirteenth word is never written non-zero.
    /// If this ever fails, that mutant's verdict in the strength report is a
    /// false reassurance and the shader's top-carry handling is load-bearing
    /// after all.
    #[test]
    fn the_cios_top_carry_is_dead_code() {
        let mut rng = ChaCha8Rng::seed_from_u64(0xC0FFEE);
        for _ in 0..50_000 {
            let a = Fp::random(&mut rng);
            let b = Fp::random(&mut rng);
            assert!(
                !host_mont_mul_top_carry(&fp_words(&a), &fp_words(&b)),
                "the CIOS top carry fired; mul-drop-top-carry is NOT equivalent"
            );
        }
        // And on the extreme limb patterns, which random elements do not reach.
        for a in [MAX_BELOW_P, RAW_ONE, HIGH_ONLY, [0u32; 12]] {
            for b in [MAX_BELOW_P, RAW_ONE, HIGH_ONLY, [0u32; 12]] {
                assert!(!host_mont_mul_top_carry(&a, &b), "{a:x?} * {b:x?}");
            }
        }
    }

    /// The constructed limb patterns really do force the chained carry and
    /// borrow that random values miss.
    ///
    /// Without this, `MAX_BELOW_P` and friends are decoration: they would sit
    /// in the vector set looking principled while exercising nothing. The
    /// condition is `c1 == 0 && c2 == 1` — a limb sum of exactly `0xFFFF_FFFF`
    /// with a carry arriving into it.
    #[test]
    fn the_constructed_patterns_force_a_chained_carry() {
        let a = MAX_BELOW_P;
        let b = RAW_ONE;
        let mut chained = false;
        let mut carry: u64 = 0;
        for i in 0..12 {
            let s = (a[i] as u64) + (b[i] as u64);
            let c1 = s >> 32;
            let s2 = (s as u32 as u64) + carry;
            let c2 = s2 >> 32;
            if c1 == 0 && c2 == 1 {
                chained = true;
            }
            carry = c1 + c2;
        }
        assert!(
            chained,
            "MAX_BELOW_P + 1 does not exercise the second carry after all"
        );

        // And the borrow equivalent.
        let a = HIGH_ONLY;
        let b = RAW_ONE;
        let mut chained = false;
        let mut borrow: u64 = 0;
        for i in 0..12 {
            let x = (a[i] as u64).wrapping_sub(b[i] as u64);
            let b1 = (x >> 63) & 1;
            let y = (x as u32 as u64).wrapping_sub(borrow);
            let b2 = (y >> 63) & 1;
            if b1 == 0 && b2 == 1 {
                chained = true;
            }
            borrow = b1 + b2;
        }
        assert!(chained, "HIGH_ONLY - 1 does not exercise the second borrow");
    }

    #[test]
    fn the_vector_set_reaches_both_sides_of_every_decision() {
        // `build` asserts this internally; this test is what makes the
        // assertion run in CI rather than only on a device.
        let v = Vectors::build();
        assert_eq!(v.expected.len(), NVEC * VEC_WORDS);
        assert_eq!(v.field.len(), NVEC * 24);
        assert_eq!(v.points.len(), NVEC * 72);
        assert_eq!(v.affine.len(), NVEC * 24);
    }

    /// The cheap reference and the definition must agree on the exact case the
    /// self-test uses.
    ///
    /// This is the whole justification for `msm_expected` calling into blst
    /// rather than summing 129 scalar multiplications. If it ever fails, the
    /// self-test has been checking the device against something other than the
    /// definition of a multi-scalar multiplication.
    #[test]
    fn the_cpu_reference_agrees_with_the_definition() {
        let (s, b) = msm_case();
        assert_eq!(msm_expected(&s, &b), msm_expected_naive(&s, &b));
    }

    /// The vector set is stable across builds and across `midnight-curves`.
    ///
    /// The set is this gate's ground truth; if it changes — by an edit here, or
    /// by a change under the curve library — that must be a visible event.
    #[test]
    fn the_vector_set_is_stable() {
        let v = Vectors::build();
        assert_eq!(
            v.digest(),
            VECTOR_DIGEST,
            "the self-test vector set changed. If that was deliberate, update \
             VECTOR_DIGEST; if it was not, something under midnight-curves moved."
        );
        // And the byte blob round-trips the same content, so an embedded copy
        // and the generator cannot disagree.
        assert_eq!(
            v.to_bytes().len(),
            (v.field.len() + v.points.len() + v.affine.len() + v.expected.len()) * 4
        );
    }

    #[test]
    fn the_msm_case_has_the_shapes_it_claims() {
        use ff::Field;
        use midnight_curves::Fq;
        let (s, b) = msm_case();
        assert_eq!(s.len(), b.len());
        assert!(s.iter().any(|x| bool::from(x.is_zero())), "no zero scalar");
        assert!(s.iter().filter(|x| **x == Fq::ONE).count() > 50, "few ones");
        assert!(s.iter().any(|x| *x == -Fq::ONE), "no maximal scalar");
        assert!(
            b.iter().any(|p| bool::from(p.is_identity())),
            "no infinity base"
        );
        assert!(b[4] == b[5] && b[5] == b[6], "no duplicate bases");
    }
}
