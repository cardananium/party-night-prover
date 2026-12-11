//! The gate every MSM backend must pass before it may be installed.
//!
//! A wrong MSM is not a slow proof, it is a broken one, and the failure is
//! silent: the prover emits a transcript, the bytes differ from the network's,
//! and nothing anywhere says so. So a backend earns installation by agreeing
//! with the CPU reference on inputs the prover actually produces — not on
//! inputs that are convenient to generate.
//!
//! # Why these cases
//!
//! The shapes come from a census of a real proof, taken with
//! [`pnp_accel::observer`]. At k=13 the production circuit issues
//! **27 MSM calls per proof**
//! totalling 137 021 points, at sizes 62, 89, 262, 1115, 1184, 1380, 1666,
//! 1705, 1743, 1786, 1806, 1854, 7938 (×2), 8191 (×3) and 8192 (×10). Twelve of
//! the twenty-seven are under 2 048 points. One call carries 7 694 scalars
//! equal to one out of 8 192, and key generation issues fourteen calls in which
//! *every* scalar is one.
//!
//! Three consequences for a test suite:
//!
//! * **Sizes are not powers of two.** 8191 is 2^13 − 1 and 62 is not near
//!   anything. A window decomposition or tail loop that assumes a round size
//!   passes a benchmark and fails here.
//! * **Repeated scalars are the common case, not an edge case.** A bucket
//!   method sends every scalar equal to one into the same bucket; that bucket
//!   receives thousands of points while its neighbours receive none.
//! * **Zero scalars: it depends on the prover version, and this note used to
//!   say the wrong thing for the line the network runs.** On midnight-proofs
//!   0.8.2, which this repo vendors, `msm_specific` filters zeros out before
//!   the seam sees them, so the prover really does emit none. On **0.7.1, which
//!   the deployed proof server runs**, there is no such filter: a `zswap/spend`
//!   proof hands the seam 405 929 zeros out of 1 015 807 points — 40 %. The
//!   suite must cover them either way; what changed is that on the deployed
//!   line they are the *common* case rather than the unreachable one.
//!
//! The last point is demonstrated rather than argued, in
//! `tests/silent_fault.rs`: a backend that corrupts the result whenever a
//! scalar is zero produces a proof the **unmodified verifier accepts**, while
//! the same harness confirms that a backend which is always wrong is rejected.
//! So there exists a class of broken backend that could ship, prove correctly
//! forever, and never be caught by proving. Only a suite that supplies inputs
//! production does not can find it.
//!
//! That demonstration is sound and its *example* is version-specific: the
//! zero-scalar fault is unreachable on 0.8.2 and fires on 40 % of scalars on
//! 0.7.1. The general claim survives intact — the shapes production happens not
//! to produce differ between the two lines, so neither line's traffic can be
//! trusted to exercise a backend, and the census must come from both.
//!
//! # The deployed line issues a completely different call profile
//!
//! Because 0.7.1 does not filter zeros, it also does not shrink the calls. It
//! issues **only** 2^k and 2^k−1 sizes — 31 calls for `zswap/spend`, 31 for
//! `zswap/output`, 23 for `dust/spend` — and **no small calls at all**. The
//! 62-, 89- and 262-point calls that motivated a dispatch threshold are an
//! artefact of 0.8.2's filter, not a property of the prover.
//!
//! # What the answer is checked against
//!
//! [`Reference::Naive`] is a plain double-and-add sum, independent of every
//! backend including the CPU one. [`Reference::ClosedForm`] uses bases that are
//! all the same generator, so the answer is `(Σ scalars)·G` — which checks the
//! window decomposition at full size without a reference implementation.
//! [`Reference::Cpu`] is used only where neither is affordable, and is honest
//! about being backend-against-backend: the CPU path is itself pinned by
//! `primitives.rs` against a naive sum and a closed form, and by `goldens.rs`
//! against committed proof hashes.
//!
//! [`split_invariance`] needs no reference at all — an MSM over a concatenation
//! must equal the sum of the MSMs over the parts — and so applies at any size
//! to any backend.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::CpuBackend;
use pnp_accel::{MsmBackend, MsmJob};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// How a case's expected answer is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reference {
    /// Double-and-add over every term. Independent of all backends.
    Naive,
    /// All bases are the generator, so the sum is `(Σ scalars)·G`.
    ClosedForm,
    /// The CPU backend. Backend-against-backend; see the module docs.
    Cpu,
}

/// One MSM the suite will ask a backend to compute.
pub struct Case {
    pub name: String,
    pub scalars: Vec<Fq>,
    pub bases: Vec<G1Affine>,
    pub reference: Reference,
}

impl Case {
    /// What the backend is supposed to return.
    pub fn expected(&self) -> G1Projective {
        match self.reference {
            Reference::Naive => naive(&self.scalars, &self.bases),
            Reference::ClosedForm => {
                let g = G1Affine::generator();
                assert!(
                    self.bases.iter().all(|b| *b == g),
                    "{}: ClosedForm requires every base to be the generator",
                    self.name
                );
                let sum: Fq = self.scalars.iter().fold(Fq::ZERO, |a, s| a + s);
                G1Projective::generator() * sum
            }
            Reference::Cpu => pnp_accel::CpuBackend::default().msm_g1(&self.scalars, &self.bases),
        }
    }
}

/// The definition, term by term. Slow and obviously correct.
pub fn naive(scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
    scalars
        .iter()
        .zip(bases)
        .fold(G1Projective::identity(), |acc, (s, b)| {
            acc + G1Projective::from(*b) * s
        })
}

fn rng(seed: u64) -> ChaCha8Rng {
    ChaCha8Rng::seed_from_u64(seed)
}

fn random_bases(n: usize, seed: u64) -> Vec<G1Affine> {
    let mut r = rng(seed);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut affine = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut affine);
    affine
}

fn random_scalars(n: usize, seed: u64) -> Vec<Fq> {
    let mut r = rng(seed);
    (0..n).map(|_| Fq::random(&mut r)).collect()
}

/// The sizes one proof of the production circuit issues, at k=13.
///
/// Measured, not chosen. See the module docs. Deduplicated — for the multiset,
/// which is what a throughput question needs, use [`PRODUCTION_CALLS_K13`].
pub const PRODUCTION_SIZES_K13: &[usize] = &[
    62, 89, 262, 1115, 1184, 1380, 1666, 1705, 1743, 1786, 1806, 1854, 7938, 8191, 8192,
];

/// All 27 calls of one k=13 proof, in issue order, with multiplicity.
///
/// This is the list a backend is actually judged on: "is the GPU faster" is not
/// a question about 2^k, it is a question about *these twenty-seven calls*.
/// Reproduce by recording [`pnp_accel::observer`] over one proof at k=13.
pub const PRODUCTION_CALLS_K13: &[usize] = &[
    1705, 1806, 1115, 1380, 1184, 89, 1666, 1743, 62, 262, 1786, 7938, 1854, 7938, 8192, 8192,
    8192, 8192, 8192, 8192, 8192, 8192, 8192, 8192, 8191, 8191, 8191,
];

/// The same at k=15, where the largest call is a full 2^15.
pub const PRODUCTION_SIZES_K15: &[usize] = &[
    262, 550, 829, 7938, 10295, 12850, 16026, 16710, 32767, 32768,
];

/// Every case in the suite.
///
/// `heavy` includes the large random cases, which need the CPU backend as
/// reference and dominate the runtime. Leave it off for a quick check.
pub fn cases(heavy: bool) -> Vec<Case> {
    let mut out = Vec::new();
    let g = G1Affine::generator();

    // ---- structural edge cases -------------------------------------------
    // Each of these takes a branch in the addition formulae that random inputs
    // reach only by accident, if at all.

    out.push(Case {
        name: "empty".into(),
        scalars: vec![],
        bases: vec![],
        reference: Reference::Naive,
    });

    for n in [1usize, 2, 3, 31, 32, 33] {
        // 32 is blst's own serial/parallel boundary, so 31/32/33 straddle it.
        out.push(Case {
            name: format!("random-n{n}"),
            scalars: random_scalars(n, 100 + n as u64),
            bases: random_bases(n, 200 + n as u64),
            reference: Reference::Naive,
        });
    }

    out.push(Case {
        name: "all-scalars-zero".into(),
        scalars: vec![Fq::ZERO; 64],
        bases: random_bases(64, 11),
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "one-scalar-zero-in-the-middle".into(),
        scalars: {
            let mut s = random_scalars(65, 12);
            s[32] = Fq::ZERO;
            s
        },
        bases: random_bases(65, 13),
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "all-scalars-one".into(),
        // Fourteen key-generation calls look exactly like this.
        scalars: vec![Fq::ONE; 200],
        bases: random_bases(200, 14),
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "scalar-is-minus-one".into(),
        // The largest scalar there is: every window digit is at its maximum, so
        // this is where an off-by-one in the top window shows up.
        scalars: vec![-Fq::ONE; 40],
        bases: random_bases(40, 15),
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "all-bases-infinity".into(),
        scalars: random_scalars(64, 16),
        bases: vec![G1Affine::identity(); 64],
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "some-bases-infinity".into(),
        scalars: random_scalars(70, 17),
        bases: {
            let mut b = random_bases(70, 18);
            for i in [0usize, 1, 33, 68, 69] {
                b[i] = G1Affine::identity();
            }
            b
        },
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "duplicate-bases".into(),
        // Bucket methods add these to the same accumulator, which takes the
        // doubling branch rather than the generic one.
        scalars: random_scalars(64, 19),
        bases: {
            let base = random_bases(8, 20);
            (0..64).map(|i| base[i % 8]).collect()
        },
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "base-and-its-negation".into(),
        // P + (−P) is the one addition that produces infinity from two finite
        // points; a formula that forgets it returns garbage rather than the
        // identity.
        scalars: vec![Fq::ONE; 64],
        bases: {
            let half = random_bases(32, 21);
            let mut b = half.clone();
            b.extend(half.iter().map(|p| -*p));
            b
        },
        reference: Reference::Naive,
    });

    out.push(Case {
        name: "everything-cancels".into(),
        scalars: {
            let mut s = random_scalars(32, 22);
            let neg: Vec<Fq> = s.iter().map(|x| -*x).collect();
            s.extend(neg);
            s
        },
        bases: {
            let half = random_bases(32, 23);
            let mut b = half.clone();
            b.extend(half);
            b
        },
        reference: Reference::Naive,
    });

    // ---- production shapes ------------------------------------------------

    for (i, &n) in PRODUCTION_SIZES_K13.iter().enumerate() {
        // Small enough to check against the definition directly.
        let reference = if n <= 512 {
            Reference::Naive
        } else if heavy {
            Reference::Cpu
        } else {
            continue;
        };
        out.push(Case {
            name: format!("k13-call-n{n}"),
            scalars: random_scalars(n, 300 + i as u64),
            bases: random_bases(n, 400 + i as u64),
            reference,
        });
    }

    // The scalar distribution the census found, at full size: overwhelmingly
    // ones, with a handful of genuine values. Checked in closed form, so this
    // one costs nothing and runs even in the light configuration.
    for &(n, ones) in &[(8192usize, 7694usize), (8192, 1), (8191, 0), (32768, 16875)] {
        let mut s = random_scalars(n, 500 + n as u64);
        for x in s.iter_mut().take(ones) {
            *x = Fq::ONE;
        }
        out.push(Case {
            name: format!("census-n{n}-ones{ones}"),
            scalars: s,
            bases: vec![g; n],
            reference: Reference::ClosedForm,
        });
    }

    // Full-size random cases. These are the ones that exercise per-point
    // addressing, which the closed-form cases cannot: with identical bases a
    // backend that mixed up two points would still be right.
    if heavy {
        for &n in PRODUCTION_SIZES_K15 {
            out.push(Case {
                name: format!("k15-call-n{n}"),
                scalars: random_scalars(n, 600 + n as u64),
                bases: random_bases(n, 700 + n as u64),
                reference: Reference::Cpu,
            });
        }
    }

    out
}

/// A case a backend got wrong.
#[derive(Debug, Clone)]
pub struct Failure {
    pub case: String,
    pub n: usize,
    pub reference: Reference,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (n={}, checked against {:?})",
            self.case, self.n, self.reference
        )
    }
}

/// Run every case against `b`, returning the ones it got wrong.
pub fn check(b: &dyn MsmBackend, heavy: bool) -> Vec<Failure> {
    cases(heavy)
        .into_iter()
        .filter_map(|c| {
            let got = b.msm_g1(&c.scalars, &c.bases);
            (got != c.expected()).then_some(Failure {
                case: c.name,
                n: c.scalars.len(),
                reference: c.reference,
            })
        })
        .collect()
}

/// `msm_g1_many` against per-job `msm_g1`, every element, every shape.
///
/// The batched entry point's contract is the mapped default: element i must be
/// the group element `msm_g1` returns for job i alone. `msm_g1` itself is
/// pinned by [`check`], so this needs no reference of its own — what it must
/// not do is trust the first element. A batched implementation that scatters
/// with a wrong slot index corrupts a *neighbour*: job 0 comes out right and
/// job 2 comes out wrong, and a gate that checks element 0 ships it. Every
/// element of every batch is compared, and the fault-injection test in
/// `tests/backend.rs` proves a single corrupted element at each position is
/// caught.
///
/// The shapes are the ones a real batched backend special-cases:
///
/// * **B=1** — must take the existing single-MSM path, so agreement here is
///   agreement with the code that is already gated, not with a second path.
/// * **A mid-batch all-zero job** — the fused pipeline runs B jobs' dispatches
///   interleaved; a job whose every bucket is empty must come out as the
///   identity without disturbing its neighbours.
/// * **The census skew** — thousands of scalars equal to one, per job, over
///   *shared* bases. Sharing is what the prover's phases do (one SRS), and it
///   is the condition under which a fused implementation actually fuses, so
///   the skew has to be tested in the shape that takes the fused path.
/// * **Ragged jobs and unshared bases** — the shapes a fused implementation
///   must refuse; agreement here gates its fallback.
pub fn batch_agreement(b: &dyn MsmBackend) -> Vec<String> {
    let mut failures = Vec::new();

    let mut run = |name: &str, jobs: &[MsmJob<'_>]| {
        let got = b.msm_g1_many(jobs);
        if got.len() != jobs.len() {
            failures.push(format!(
                "{name}: returned {} results for {} jobs",
                got.len(),
                jobs.len()
            ));
            return;
        }
        // Against blst, not the backend's own `msm_g1`: a backend whose
        // single-call path and batched path share a defect would agree with
        // itself.
        let reference = CpuBackend::default();
        for (i, (g, j)) in got.iter().zip(jobs).enumerate() {
            if *g != reference.msm_g1(j.scalars, j.bases) {
                failures.push(format!(
                    "{name}: element {i} of {} (n={}) disagrees with blst",
                    jobs.len(),
                    j.scalars.len()
                ));
            }
        }
    };

    // One shared allocation, sliced — a fused backend detects sharing by
    // pointer identity, so the jobs must literally point at the same memory.
    let bases = random_bases(8192, 900);
    let shared = &bases[..1115];

    let s1 = random_scalars(1115, 901);
    run(
        "b1",
        &[MsmJob {
            scalars: &s1,
            bases: shared,
        }],
    );

    // Mid-batch all-zero job, plus edge scalars in its neighbours.
    let s2 = random_scalars(1115, 902);
    let zeros = vec![Fq::ZERO; 1115];
    let s3: Vec<Fq> = (0..1115)
        .map(|i| if i % 2 == 0 { Fq::ONE } else { -Fq::ONE })
        .collect();
    run(
        "mid-batch-zero-job",
        &[
            MsmJob {
                scalars: &s1,
                bases: shared,
            },
            MsmJob {
                scalars: &s2,
                bases: shared,
            },
            MsmJob {
                scalars: &zeros,
                bases: shared,
            },
            MsmJob {
                scalars: &s3,
                bases: shared,
            },
        ],
    );

    // The census skew at full size: 7 694 of 8 192 scalars equal to one, a
    // different remainder per job, over the whole shared base set.
    let skewed: Vec<Vec<Fq>> = (0..3)
        .map(|j| {
            let mut s = random_scalars(8192, 910 + j);
            for x in s.iter_mut().take(7694) {
                *x = Fq::ONE;
            }
            s
        })
        .collect();
    let skew_jobs: Vec<MsmJob<'_>> = skewed
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &bases,
        })
        .collect();
    run("census-skew", &skew_jobs);

    // Ragged: prefixes of one base set, so only the lengths differ.
    let r1 = random_scalars(1115, 920);
    let r2 = random_scalars(700, 921);
    let r3 = random_scalars(8192, 922);
    run(
        "ragged",
        &[
            MsmJob {
                scalars: &r1,
                bases: &bases[..1115],
            },
            MsmJob {
                scalars: &r2,
                bases: &bases[..700],
            },
            MsmJob {
                scalars: &r3,
                bases: &bases,
            },
        ],
    );

    // Same length, different allocations: must not be treated as shared.
    let other = random_bases(1115, 923);
    run(
        "unshared-bases",
        &[
            MsmJob {
                scalars: &s1,
                bases: shared,
            },
            MsmJob {
                scalars: &s2,
                bases: &other,
            },
        ],
    );

    failures
}

/// An MSM over a concatenation equals the sum of the MSMs over the parts.
///
/// True by the definition of the sum, and it needs no reference implementation
/// — which makes it the one check that scales to any size and any backend. It
/// catches bucket and window errors that a same-size comparison cannot, because
/// the two sides decompose the same points into different windows.
///
/// Split points are chosen to be awkward on purpose: 1, an odd prime, and a
/// power of two.
pub fn split_invariance(b: &dyn MsmBackend, n: usize, seed: u64) -> Result<(), String> {
    let scalars = random_scalars(n, seed);
    let bases = random_bases(n, seed ^ 0x5DEE);
    let whole = b.msm_g1(&scalars, &bases);

    for &cut in &[1usize, 31, n / 2, n - 1] {
        if cut == 0 || cut >= n {
            continue;
        }
        let left = b.msm_g1(&scalars[..cut], &bases[..cut]);
        let right = b.msm_g1(&scalars[cut..], &bases[cut..]);
        if left + right != whole {
            return Err(format!("split at {cut} of {n} disagrees with the whole"));
        }
    }
    Ok(())
}
