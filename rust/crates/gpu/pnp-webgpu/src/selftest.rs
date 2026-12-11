//! The self-test that runs on the device, at every launch, before the backend
//! is allowed to compute anything a proof depends on.
//!
//! # Why it has to exist, and why it matters more here than on Vulkan
//!
//! Everything else in this crate is offline testing, and offline testing covers
//! the implementations we have. `pnp-vulkan` justifies its self-test by the
//! Android fleet: drivers ship in the system image and never update, so a
//! miscompile on a shipped SoC is permanent there and no CI has that SoC.
//!
//! WebGPU's version of that argument is different and, for this project, worse.
//! The thing that compiles these kernels is **not** the driver — it is the
//! browser's own shader translator, Tint in Chrome or the WebKit one in Safari,
//! sitting on top of whatever the driver is. So the set of compilers this crate
//! must be correct on is (browsers) x (browser versions) x (drivers), it changes
//! under the user on a six-week release train, and a browser extension cannot
//! pin any of it. There is no version of CI that covers that product. The only
//! machine that can test the compiler a user is running is that user's browser,
//! at the moment it is about to be used.
//!
//! So this is a *known-answer test*: fixed inputs, fixed expected outputs,
//! computed on the CPU by the same `midnight-curves` the prover trusts, and
//! compared bitwise. It is not a sample of the census — it is designed to hit
//! the branches a fixed input set can hit, cheaply, in one dispatch.
//!
//! # What it costs
//!
//! Measured by a gate report, median of five, on an Apple-silicon laptop through
//! **wgpu over Metal** — a Metal number, not a browser one — with the machine at
//! 93.8 % idle:
//!
//! | phase | cost |
//! |---|---|
//! | building the vector set on the host, once per process | 0.0 ms (cached) |
//! | field/curve dispatch, 512 vectors x 7 operations | 22.6 ms |
//! | MSM leg, 129 points | 49.3 ms |
//! | **total per backend installation** | **72.0 ms** |
//!
//! **The MSM leg is 68 % of it and it is not work.** 129 points is far below the
//! size at which this kernel does anything measurable — the reduction sweeps
//! `nwindows x nbuckets` = 4 096 bucket slots whatever `n` is, there are ten
//! dispatches either way, and `examples/submit_floor.rs` measures a fixed 8 ms
//! per submission before any of it. Making the self-test's MSM *smaller* would
//! not make it cheaper.
//!
//! The whole thing was **779 ms** before `src/unroll.rs`, on the same vectors and
//! the same device. That is the clearest single statement of what a WGSL local
//! array indexed by a runtime value costs.
//!
//! **The session build has two numbers and quoting one would mislead.** Device
//! creation plus two shader modules plus thirteen pipelines plus a warm-up MSM
//! measured **11 371 ms** the first time a given WGSL was seen and **73 ms**
//! afterwards, with no code change between. That is a shader cache below wgpu —
//! the WGSL is identical in both cases and what varies is whether Metal has
//! already compiled naga's MSL. Neither figure transfers to a browser, which
//! runs a different translator and has its own cache; measuring Dawn's cold
//! compile of this module is worth doing before shipping, because the unrolled
//! field module is ~1 100 lines and a browser compiles it on the user's machine.
//!
//! # What it covers
//!
//! Four field operations and three curve operations per vector, over
//! [`NVEC`] vectors of which the first [`STRUCTURED`] are hand-chosen, then an
//! actual MSM through the real kernels. The last part is not optional: the
//! field/curve dispatch cannot reach digit extraction, bucket indexing or the
//! running-sum reduction, so a fault in any of those would pass a field-only
//! self-test.
//!
//! # What it structurally cannot cover
//!
//! Anything whose failure needs a *particular input distribution* rather than a
//! particular value — a race in the scatter that only shows up with thousands of
//! colliding digits, a workgroup-size-dependent miscompile, a bucket overflow at
//! a size the fixed set does not reach. Those belong to `tests/differential.rs`,
//! which runs the census and cannot run on a user's phone.
//!
//! # The constructed limb patterns are the part that earns its place
//!
//! `MAX_BELOW_P` and `HIGH_ONLY` are chosen for their *bits*, not their values.
//! In `pnp-vulkan`'s measurement against 34 injected shader faults, they were
//! the reason two faults — one of two chained carries dropped in `fp_add` and
//! `fp_sub` — were caught by the launch self-test and survived **all three**
//! census legs: dropping the second carry is wrong only when a limb sum is
//! exactly saturated *and* a carry arrives into it, which random field elements
//! never reach.
//!
//! That argument transfers to 16-bit limbs and gets **stronger**, because the
//! CIOS accumulator here peaks at exactly `u32::MAX` with zero margin. On Vulkan
//! the saturated-limb case is a 2^-32 event per limb; here the top of the range
//! is not a rare coincidence, it is the boundary the representation is sitting
//! on. `MAX_BELOW_P` is the vector that puts it there.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fp, Fq, G1Affine, G1Projective};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};

/// Words each vector writes: four field results and three curve results.
pub const VEC_WORDS: usize = 156;

/// How many vectors the field/curve phase runs.
///
/// 512 is a whole number of 64-wide workgroups and keeps the cost in the "run it
/// every launch" range.
pub const NVEC: usize = 512;

/// Hand-chosen vectors at the front of the set.
pub const STRUCTURED: usize = 24;

const SEED: u64 = 0x5A17_C0DE_0BAD_F00D;

// ------------------------------------------------------------------ raw limbs

fn fp_words(x: &Fp) -> [u32; 12] {
    const _: () = assert!(std::mem::size_of::<Fp>() == 48);
    // SAFETY: `Fp` is #[repr(transparent)] over `blst_fp`, six little-endian
    // 64-bit Montgomery limbs — the same 48 bytes as twelve little-endian 32-bit
    // limbs, which is exactly what the shader reads.
    unsafe { std::mem::transmute_copy(x) }
}

/// A field element from raw Montgomery limbs.
///
/// Any 384-bit value below p is a valid Montgomery representative of *some*
/// field element, which is what makes this legitimate: the vector set can choose
/// limb patterns directly rather than hoping a random element happens to have
/// the pattern a particular carry chain needs.
///
/// # Panics
/// If `w` is not below the modulus, in which case it represents nothing and
/// `midnight-curves` would disagree with the shader for a reason that has
/// nothing to do with the shader.
fn fp_from_words(w: [u32; 12]) -> Fp {
    let mut less = false;
    for i in (0..12).rev() {
        if w[i] != MODU32[i] {
            less = w[i] < MODU32[i];
            break;
        }
    }
    assert!(less, "raw limbs {w:x?} are not below the modulus");
    // SAFETY: same layout argument as `fp_words`, in the other direction, and
    // the value is checked to be a canonical Montgomery limb pattern.
    unsafe { std::mem::transmute_copy(&w) }
}

const MODU32: [u32; 12] = [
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

/// The largest value with every low limb saturated: adding one to it makes
/// limb 0 wrap, and then every subsequent limb is all-ones with a carry arriving.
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

// -------------------------------------------------------- the host's own CIOS
//
// A second implementation of the shader's multiply, at the shader's radix, in
// Rust. It is NOT the expected value — `midnight-curves` is — and it exists for
// one reason: the shader's intermediate `t` is not observable, so the only way
// to *count* how many vectors take the final conditional subtraction is to run
// the identical algorithm somewhere it can be watched.
//
// It pays a second dividend for free. `the_host_cios_agrees_with_midnight_curves`
// runs it against `midnight-curves` on the whole vector set, so the 16-bit CIOS
// recurrence is checked on a machine with no GPU at all. If that test fails, the
// algorithm is wrong and no device is to blame.

/// Returns `(result_words, took_the_conditional_subtraction, peak_accumulator)`.
pub fn host_mont_mul16(aw: [u32; 12], bw: [u32; 12]) -> ([u32; 12], bool, u64) {
    const NL: usize = 24;
    const N0: u32 = 0xfffd;
    let modu = split16(&MODU32);
    let a = split16(&aw);
    let b = split16(&bw);
    let mut t = [0u32; NL + 2];
    let mut peak = 0u64;
    #[allow(clippy::needless_range_loop)]
    for i in 0..NL {
        let bi = b[i];
        let mut c = 0u32;
        for j in 0..NL {
            let s = a[j].wrapping_mul(bi).wrapping_add(t[j]).wrapping_add(c);
            peak = peak.max(a[j] as u64 * bi as u64 + t[j] as u64 + c as u64);
            t[j] = s & 0xffff;
            c = s >> 16;
        }
        let sc = t[NL] + c;
        t[NL] = sc & 0xffff;
        t[NL + 1] = sc >> 16;

        let m = t[0].wrapping_mul(N0) & 0xffff;
        c = (m.wrapping_mul(modu[0]).wrapping_add(t[0])) >> 16;
        for j in 1..NL {
            let s = m.wrapping_mul(modu[j]).wrapping_add(t[j]).wrapping_add(c);
            peak = peak.max(m as u64 * modu[j] as u64 + t[j] as u64 + c as u64);
            t[j - 1] = s & 0xffff;
            c = s >> 16;
        }
        let sn = t[NL] + c;
        t[NL - 1] = sn & 0xffff;
        t[NL] = t[NL + 1] + (sn >> 16);
    }

    let mut d = [0u32; NL];
    let mut borrow = 0u32;
    for i in 0..NL {
        let x = t[i].wrapping_sub(modu[i]).wrapping_sub(borrow);
        d[i] = x & 0xffff;
        borrow = (x >> 16) & 1;
    }
    let use_d = t[NL] >= borrow;
    let mut out = [0u32; NL];
    for i in 0..NL {
        out[i] = if use_d { d[i] } else { t[i] };
    }
    (join16(&out), use_d, peak)
}

fn split16(w: &[u32; 12]) -> [u32; 24] {
    let mut o = [0u32; 24];
    for k in 0..12 {
        o[2 * k] = w[k] & 0xffff;
        o[2 * k + 1] = w[k] >> 16;
    }
    o
}

fn join16(l: &[u32; 24]) -> [u32; 12] {
    let mut o = [0u32; 12];
    for k in 0..12 {
        o[k] = l[2 * k] | (l[2 * k + 1] << 16);
    }
    o
}

/// Did a 384-bit add of these two limb patterns carry out or reach >= p?
fn add_would_reduce(a: [u32; 12], b: [u32; 12]) -> bool {
    let mut t = [0u32; 12];
    let mut carry = 0u64;
    for i in 0..12 {
        let s = a[i] as u64 + b[i] as u64 + carry;
        t[i] = s as u32;
        carry = s >> 32;
    }
    let mut borrow = 0i64;
    for i in 0..12 {
        let x = t[i] as i64 - MODU32[i] as i64 - borrow;
        borrow = if x < 0 { 1 } else { 0 };
    }
    carry as i64 >= borrow
}

fn sub_would_borrow(a: [u32; 12], b: [u32; 12]) -> bool {
    let mut borrow = 0i64;
    for i in 0..12 {
        let x = a[i] as i64 - b[i] as i64 - borrow;
        borrow = if x < 0 { 1 } else { 0 };
    }
    borrow != 0
}

// ------------------------------------------------------------------- coverage

/// How many vectors take each side of each decision the kernels make.
///
/// This turns "the vectors are well chosen" from a claim into a number.
/// [`Vectors::build`] asserts every field is non-zero, so a future edit that
/// accidentally makes the set one-sided fails immediately rather than quietly
/// weakening the gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    pub mul_reduced: usize,
    pub mul_not_reduced: usize,
    /// Vectors whose CIOS accumulator reached exactly `u32::MAX`. Zero margin is
    /// the whole 16-bit argument, so it is counted rather than assumed.
    pub mul_at_the_ceiling: usize,
    pub add_reduced: usize,
    pub add_not_reduced: usize,
    pub sub_borrowed: usize,
    pub sub_not_borrowed: usize,
    pub padd_lhs_infinity: usize,
    pub padd_rhs_infinity: usize,
    pub padd_doubling: usize,
    pub padd_cancels: usize,
    pub padd_generic: usize,
    pub madd_affine_infinity: usize,
    pub madd_acc_infinity: usize,
    pub madd_doubling: usize,
    pub madd_cancels: usize,
    pub madd_generic: usize,
    pub dbl_infinity: usize,
    pub dbl_generic: usize,
}

impl Coverage {
    fn each(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("mul_reduced", self.mul_reduced),
            ("mul_not_reduced", self.mul_not_reduced),
            ("mul_at_the_ceiling", self.mul_at_the_ceiling),
            ("add_reduced", self.add_reduced),
            ("add_not_reduced", self.add_not_reduced),
            ("sub_borrowed", self.sub_borrowed),
            ("sub_not_borrowed", self.sub_not_borrowed),
            ("padd_lhs_infinity", self.padd_lhs_infinity),
            ("padd_rhs_infinity", self.padd_rhs_infinity),
            ("padd_doubling", self.padd_doubling),
            ("padd_cancels", self.padd_cancels),
            ("padd_generic", self.padd_generic),
            ("madd_affine_infinity", self.madd_affine_infinity),
            ("madd_acc_infinity", self.madd_acc_infinity),
            ("madd_doubling", self.madd_doubling),
            ("madd_cancels", self.madd_cancels),
            ("madd_generic", self.madd_generic),
            ("dbl_infinity", self.dbl_infinity),
            ("dbl_generic", self.dbl_generic),
        ]
    }

    pub fn summary(&self) -> String {
        self.each()
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

// -------------------------------------------------------------------- vectors

pub struct Vectors {
    /// Two `Fp` per vector, `a` then `b`, as raw Montgomery words.
    pub field: Vec<u32>,
    /// Two `G1Projective` per vector, `P` then `Q`.
    pub points: Vec<u32>,
    /// One `G1Affine` per vector.
    pub affine: Vec<u32>,
    /// What the device must produce: `NVEC * VEC_WORDS` words.
    pub expected: Vec<u32>,
    pub coverage: Coverage,
    /// SHA-256 over every input and every expected word.
    ///
    /// The set is generated on the host at launch rather than embedded, so this
    /// is what makes "the same vectors" checkable across builds and platforms:
    /// a change to the generator changes the digest, and a report that quotes a
    /// digest is a report a reader can compare.
    pub digest: String,
}

impl Vectors {
    /// Build the fixed set. Deterministic: same bytes on every device, every
    /// run, every build.
    pub fn build() -> Vectors {
        let mut rng = ChaCha8Rng::seed_from_u64(SEED);

        let r = Fp::random(&mut rng);
        let s = Fp::random(&mut rng);
        // Chosen for their VALUES: each takes a branch random inputs reach
        // rarely. The pairs (r, -r) and (r, -r-1) are the two inputs adjacent to
        // `fp_add`'s reduction boundary — the first sums to exactly p, which must
        // reduce to zero, the second to p-1, which must not reduce at all. An
        // off-by-one in the conditional subtraction gets exactly one of them
        // wrong, so both are present.
        let mut field: Vec<(Fp, Fp)> = vec![
            (Fp::ZERO, Fp::ZERO),
            (Fp::ZERO, Fp::ONE),
            (Fp::ONE, Fp::ZERO),
            (Fp::ONE, Fp::ONE),
            (-Fp::ONE, Fp::ONE),
            (Fp::ONE, -Fp::ONE),
            (-Fp::ONE, -Fp::ONE),
            (r, -r),
            (r, -r - Fp::ONE),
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
            // Chosen for their BITS. A carry chain is a property of the limb
            // pattern, not of the field element.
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
        while field.len() < NVEC {
            field.push((Fp::random(&mut rng), Fp::random(&mut rng)));
        }
        field.truncate(NVEC);

        let g = G1Projective::generator();
        let g2 = g.double();
        let g3 = g2 + g;
        let inf = G1Projective::identity();
        // `G1Projective::random` is a scalar multiplication; walking the group
        // instead is what took `pnp-vulkan`'s vector build from 44 ms to 2.3 ms
        // for the same coverage. Same trick here.
        let rp = g3.double() + g;
        let mut points: Vec<(G1Projective, G1Projective)> = vec![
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
        assert_eq!(points.len(), STRUCTURED);

        // Index i pairs with points[i].0, so "equal to the accumulator" and
        // "negation of the accumulator" land on the doubling and cancelling
        // branches of `p1x_add_affine` — the function the bucket loop actually
        // calls (the kernel enters and leaves it through its conversions).
        let mut affine: Vec<G1Affine> = vec![
            G1Affine::identity(),
            G1Affine::identity(),
            g.to_affine(),
            g.to_affine(), // acc == g, affine == g -> doubling
            (-g).to_affine(),
            g.to_affine(),
            g2.to_affine(), // acc == g2 -> doubling
            g3.to_affine(), // acc == g3 -> doubling
            rp.to_affine(), // acc == rp -> doubling
            (-rp).to_affine(),
            G1Affine::identity(),
            g.to_affine(),
            g2.to_affine(),
            (-g3).to_affine(), // acc == g3, affine == -g3 -> cancels
            g3.to_affine(),
            (-g).to_affine(),
            g3.to_affine(),
            g2.to_affine(),
            g3.to_affine(),
            G1Affine::identity(),
            g.to_affine(),
            g2.to_affine(),
            g3.to_affine(),
            rp.to_affine(),
        ];
        assert_eq!(affine.len(), STRUCTURED);

        // The rest: a walk of the group, so no scalar multiplication is needed.
        let mut a = rp;
        let mut b = g3;
        while points.len() < NVEC {
            a = a.double() + g;
            b += g2;
            points.push((a, b));
            affine.push(b.to_affine());
        }
        points.truncate(NVEC);
        affine.truncate(NVEC);

        let mut cov = Coverage::default();
        let mut fw: Vec<u32> = Vec::with_capacity(NVEC * 24);
        let mut pw: Vec<u32> = Vec::with_capacity(NVEC * 72);
        let mut aw: Vec<u32> = Vec::with_capacity(NVEC * 24);
        let mut exp: Vec<u32> = Vec::with_capacity(NVEC * VEC_WORDS);

        for i in 0..NVEC {
            let (x, y) = field[i];
            let xw = fp_words(&x);
            let yw = fp_words(&y);
            fw.extend_from_slice(&xw);
            fw.extend_from_slice(&yw);

            let (_, reduced, peak) = host_mont_mul16(xw, yw);
            if reduced {
                cov.mul_reduced += 1;
            } else {
                cov.mul_not_reduced += 1;
            }
            if peak == u32::MAX as u64 {
                cov.mul_at_the_ceiling += 1;
            }
            if add_would_reduce(xw, yw) {
                cov.add_reduced += 1;
            } else {
                cov.add_not_reduced += 1;
            }
            if sub_would_borrow(xw, yw) {
                cov.sub_borrowed += 1;
            } else {
                cov.sub_not_borrowed += 1;
            }

            exp.extend_from_slice(&fp_words(&(x * y)));
            exp.extend_from_slice(&fp_words(&(x + y)));
            exp.extend_from_slice(&fp_words(&(x - y)));
            exp.extend_from_slice(&fp_words(&(-x)));

            let (p, q) = points[i];
            pw.extend_from_slice(&proj_words(&p));
            pw.extend_from_slice(&proj_words(&q));
            let af = affine[i];
            aw.extend_from_slice(&affine_words(&af));

            // Which branch of p1_add this vector takes.
            if bool::from(p.is_identity()) {
                cov.padd_lhs_infinity += 1;
            } else if bool::from(q.is_identity()) {
                cov.padd_rhs_infinity += 1;
            } else if p == q {
                cov.padd_doubling += 1;
            } else if p == -q {
                cov.padd_cancels += 1;
            } else {
                cov.padd_generic += 1;
            }
            if bool::from(p.is_identity()) {
                cov.dbl_infinity += 1;
            } else {
                cov.dbl_generic += 1;
            }
            let qa = G1Projective::from(af);
            if bool::from(af.is_identity()) {
                cov.madd_affine_infinity += 1;
            } else if bool::from(p.is_identity()) {
                cov.madd_acc_infinity += 1;
            } else if p == qa {
                cov.madd_doubling += 1;
            } else if p == -qa {
                cov.madd_cancels += 1;
            } else {
                cov.madd_generic += 1;
            }

            exp.extend_from_slice(&proj_words(&(p + q)));
            exp.extend_from_slice(&proj_words(&p.double()));
            exp.extend_from_slice(&proj_words(&(p + qa)));
        }
        assert_eq!(exp.len(), NVEC * VEC_WORDS);

        // Every side of every decision must be taken by something.
        for (name, count) in cov.each() {
            assert!(count > 0, "the vector set never exercises {name}");
        }

        let mut h = Sha256::new();
        for v in [&fw, &pw, &aw, &exp] {
            for w in v {
                h.update(w.to_le_bytes());
            }
        }
        let digest = format!("{:x}", h.finalize());

        Vectors {
            field: fw,
            points: pw,
            affine: aw,
            expected: exp,
            coverage: cov,
            digest,
        }
    }

    /// The set, built once per process.
    pub fn cached() -> &'static Vectors {
        use std::sync::OnceLock;
        static V: OnceLock<Vectors> = OnceLock::new();
        V.get_or_init(Vectors::build)
    }
}

// ------------------------------------------------------------------- the p1 expectations
//
// `p1_dbl` on the identity is the one place the shader and `midnight-curves`
// legitimately differ in *representation*: the formula returns (0,0,0) and
// `G1Projective::identity()` is (0, 1, 0) in Montgomery form. Both are the point
// at infinity and both compare equal under the group's own equality; only a
// bitwise comparison can tell them apart.
//
// So the comparison is bitwise where it can be and structural where it cannot,
// and which one applied is *reported* rather than hidden. See [`compare`].

/// One disagreement.
#[derive(Debug, Clone)]
pub struct OpFailure {
    pub op: &'static str,
    pub vector: usize,
    pub word: usize,
    pub expected: u32,
    pub got: u32,
}

impl std::fmt::Display for OpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.vector == usize::MAX {
            return write!(f, "{}", self.op);
        }
        write!(
            f,
            "{} vector {} word {}: expected {:#010x}, got {:#010x}",
            self.op, self.vector, self.word, self.expected, self.got
        )
    }
}

/// The op layout inside a vector's 156 words.
const OPS: [(&str, usize, usize); 7] = [
    ("mont_mul", 0, 12),
    ("fp_add", 12, 12),
    ("fp_sub", 24, 12),
    ("fp_neg", 36, 12),
    ("p1_add", 48, 36),
    ("p1_dbl", 84, 36),
    ("p1x_add_affine", 120, 36),
];

/// Compare a device's output against the expected words.
///
/// Returns `(failures, per-op failure counts, curve_bit_identical)`. The last
/// says whether every curve result matched *bit for bit* rather than merely as a
/// group element — a weaker match is legitimate (see above) but is a fact a
/// reader should be told, not one the report should paper over.
pub fn compare(
    expected: &[u32],
    got: &[u32],
) -> (Vec<OpFailure>, Vec<(&'static str, usize)>, bool) {
    assert_eq!(expected.len(), got.len(), "self-test output length");
    let mut failures = Vec::new();
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    let mut bit_identical = true;

    for (op, off, len) in OPS {
        let mut n = 0usize;
        for v in 0..NVEC {
            let b = v * VEC_WORDS + off;
            let e = &expected[b..b + len];
            let g = &got[b..b + len];
            if e == g {
                continue;
            }
            // A curve result may be a different Jacobian representative of the
            // same point. Accept that, and record that it happened.
            if len == 36 {
                bit_identical = false;
                if same_point(e, g) {
                    continue;
                }
            }
            n += 1;
            if failures.len() < 32 {
                let word = e.iter().zip(g).position(|(a, b)| a != b).unwrap_or(0);
                failures.push(OpFailure {
                    op,
                    vector: v,
                    word,
                    expected: e[word],
                    got: g[word],
                });
            }
        }
        if n > 0 {
            counts.push((op, n));
        }
    }
    (failures, counts, bit_identical)
}

fn same_point(a: &[u32], b: &[u32]) -> bool {
    let to_p = |w: &[u32]| -> G1Projective {
        let mut arr = [0u32; 36];
        arr.copy_from_slice(w);
        // SAFETY: `G1Projective` is #[repr(transparent)] over `blst_p1`, 144
        // bytes of little-endian 32-bit Montgomery limbs.
        unsafe { std::mem::transmute_copy(&arr) }
    };
    to_p(a) == to_p(b)
}

// ------------------------------------------------------------------- msm leg

/// The self-test's MSM: small, and chosen so the sort has something to sort.
///
/// 129 points, not a power of two, with duplicate scalars so several points land
/// in one bucket and the sub-task split is exercised, plus a zero scalar and the
/// largest scalar there is. The launch self-test runs it twice: at the cap the
/// device would use, and at [`FOLD_LEG_CAP`], where the 38 points of its
/// one-heavy bucket are 38 partial sums — a run long enough for `k_fold` to
/// fold and for `k_combine` to walk by levels. It stays below the chunker's
/// `MIN_CHUNK` on purpose (a launch-sized sample must not set the rate). The zero matters more than it looks: on
/// midnight-proofs 0.7.1 — the line the deployed proof server runs — 40 % of the
/// scalars a `zswap/spend` proof hands the seam are zero.
pub fn msm_case() -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = ChaCha8Rng::seed_from_u64(SEED ^ 0xF00D);
    let n = 129;
    let mut scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    scalars[0] = Fq::ZERO;
    scalars[1] = Fq::ONE;
    scalars[2] = -Fq::ONE;
    for s in scalars.iter_mut().take(40).skip(3) {
        *s = Fq::ONE;
    }
    let g = G1Projective::generator();
    let mut cur = g;
    let mut bases = Vec::with_capacity(n);
    for _ in 0..n {
        bases.push(cur.to_affine());
        cur = cur.double() + g;
    }
    (scalars, bases)
}

/// The sub-task cap of the self-test's second MSM leg; see [`msm_case`].
pub const FOLD_LEG_CAP: u32 = 1;

/// What the MSM leg must produce.
///
/// The CPU backend, not a naive double-and-add: it computes the same answer in
/// 0.4 ms rather than 11.5 ms, and agreeing with it is the trait's contract
/// anyway. `tests/differential.rs` is where the CPU backend itself is held
/// against a naive sum.
pub fn msm_expected(scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
    use pnp_accel::MsmBackend;
    pnp_accel::CpuBackend::default().msm_g1(scalars, bases)
}

// ------------------------------------------------------------------- report

#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub device: String,
    pub backend: String,
    pub passed: bool,
    pub failures: Vec<OpFailure>,
    pub failed_ops: Vec<(&'static str, usize)>,
    pub vectors: usize,
    pub coverage: Coverage,
    pub digest: String,
    /// Whether every curve result matched bit for bit rather than only as a
    /// group element.
    pub curve_bit_identical: bool,
    pub elapsed_ms: f64,
    pub vector_build_ms: f64,
    pub field_curve_ms: f64,
    pub msm_ms: f64,
}

impl SelfTestReport {
    pub fn summary(&self) -> String {
        if self.passed {
            return format!(
                "passed: {} vectors, {} field/curve ops each, on {}",
                self.vectors,
                OPS.len(),
                self.device
            );
        }
        let ops = self
            .failed_ops
            .iter()
            .map(|(o, n)| format!("{o} x{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let first = self
            .failures
            .first()
            .map(|f| format!("; first: {f}"))
            .unwrap_or_default();
        format!("FAILED on {}: {ops}{first}", self.device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host's 16-bit CIOS is the field's multiply.
    ///
    /// This is the shader's algorithm, at the shader's radix, checked against
    /// `midnight-curves` on a machine with no GPU. If it fails, the recurrence
    /// is wrong and no device is to blame — which is worth being able to
    /// establish separately, because "the GPU disagrees" is a terrible
    /// diagnostic.
    #[test]
    fn the_host_cios_agrees_with_midnight_curves() {
        let v = Vectors::cached();
        for i in 0..NVEC {
            let mut a = [0u32; 12];
            let mut b = [0u32; 12];
            a.copy_from_slice(&v.field[i * 24..i * 24 + 12]);
            b.copy_from_slice(&v.field[i * 24 + 12..i * 24 + 24]);
            let (got, _, _) = host_mont_mul16(a, b);
            let want = &v.expected[i * VEC_WORDS..i * VEC_WORDS + 12];
            assert_eq!(&got[..], want, "16-bit CIOS disagrees at vector {i}");
        }
    }

    /// The accumulator really does reach the ceiling on this vector set.
    ///
    /// Not a claim about integers — `shaders.rs` has that — but about *these
    /// vectors*: if no vector puts the accumulator at `u32::MAX`, the set does
    /// not test the boundary the whole 16-bit choice rests on.
    #[test]
    fn some_vector_pushes_the_accumulator_to_the_ceiling() {
        let v = Vectors::cached();
        assert!(
            v.coverage.mul_at_the_ceiling > 0,
            "no vector reaches the exact-fit boundary; coverage: {}",
            v.coverage.summary()
        );
    }

    /// The constructed limb patterns exercise a chained carry, and are not
    /// decoration.
    #[test]
    fn max_below_p_plus_one_chains_the_carry() {
        let a = MAX_BELOW_P;
        let b = RAW_ONE;
        // limb 0 wraps, so a carry arrives into limb 1, which is all-ones.
        assert_eq!(a[0].wrapping_add(b[0]), 0);
        assert_eq!(a[1], u32::MAX);
        // and the borrow chain, in the other direction.
        assert_eq!(HIGH_ONLY[0].wrapping_sub(1), u32::MAX);
    }

    #[test]
    fn the_vector_set_is_deterministic() {
        let a = Vectors::build();
        let b = Vectors::build();
        assert_eq!(a.digest, b.digest);
        assert_eq!(a.expected, b.expected);
    }
}
