//! `block_many_job` is the step's decision, not a copy of it.
//!
//! A backend that sends the K-column step's requests itself (`pnp-wasm`'s
//! flight) asks the seam what the step would do with each job of a block.
//! The answer must be what `msm_g1_block_many_into_on` then does on the same
//! backend — the same jobs kept whole, the same jobs compacted to the same
//! copies, the same jobs dropped — under every policy and whether the
//! backend fuses batches or not, and it must leave the counters where the
//! step leaves them.
//!
//! Its own test binary, one test: the policy and the counters are the
//! process's.

use std::{ptr, sync::Mutex};

use pnp_accel_core::{
    block_many_job, compact_job, msm_g1_block_many_into_on, periphery_counters,
    reset_periphery_counters, reset_stream_counters, set_zero_filter_policy, stream_counters,
    to_affine_vec, CpuBackend, Filter, MsmBackend, MsmJob, Point, PointAffine, Scalar,
    ZeroFilterPolicy,
};
use rand::{RngCore, SeedableRng};

fn random_fr(rng: &mut impl RngCore) -> Scalar {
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

fn random_point(rng: &mut impl RngCore) -> Point {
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

fn is_zero(s: &Scalar) -> bool {
    s.l.iter().all(|&w| w == 0)
}

/// What a backend was asked: every job's scalars and bases, and whether it
/// came in a batch.
struct Spy {
    fuse: bool,
    seen: Mutex<Vec<(Vec<u64>, usize, bool)>>,
}

fn key(s: &[Scalar]) -> Vec<u64> {
    s.iter().flat_map(|x| x.l).collect()
}

impl MsmBackend for Spy {
    fn name(&self) -> &'static str {
        "spy"
    }
    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.seen
            .lock()
            .unwrap()
            .push((key(scalars), bases.as_ptr() as usize, false));
        CpuBackend::default().msm_g1(scalars, bases)
    }
    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
        for j in jobs {
            self.seen
                .lock()
                .unwrap()
                .push((key(j.scalars), j.bases.as_ptr() as usize, true));
        }
        CpuBackend::default().msm_g1_many(jobs)
    }
    fn fuses_batches(&self) -> bool {
        self.fuse
    }
}

#[test]
fn the_decision_is_what_the_step_does_and_counts() {
    let n = 1024;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xB10C);
    let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
    let bases = to_affine_vec(&proj);
    let table = bases.as_ptr() as usize;
    let dense: Vec<Scalar> = (0..n).map(|_| random_fr(&mut rng)).collect();
    // Zeros every `step`-th row from `from`.
    let holes = |step: usize, from: usize| -> Vec<Scalar> {
        let mut s = dense.clone();
        for x in s.iter_mut().skip(from).step_by(step) {
            *x = Scalar::default();
        }
        s
    };
    let one = {
        let mut s = vec![Scalar::default(); n];
        s[n / 2] = dense[n / 2];
        s
    };
    // Dense; at the guard's 1/8 exactly and one zero under it; one zero;
    // half zeros; one term; all zeros; empty.
    let cols: Vec<Vec<Scalar>> = vec![
        dense.clone(),
        holes(8, 3),
        {
            let mut s = holes(8, 3);
            s[3] = dense[3];
            s
        },
        holes(n, 7),
        holes(2, 1),
        one,
        vec![Scalar::default(); n],
        Vec::new(),
    ];
    let jobs: Vec<MsmJob<'_>> = cols
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &bases[..s.len()],
        })
        .collect();
    let want: Vec<Point> = jobs
        .iter()
        .map(|j| CpuBackend::default().msm_g1(j.scalars, j.bases))
        .collect();

    let mut compacted_somewhere = false;
    for policy in [ZeroFilterPolicy::Off, ZeroFilterPolicy::Guarded] {
        set_zero_filter_policy(policy);
        for fuse in [false, true] {
            let what = format!("{policy:?}, fuse {fuse}");
            // The step.
            let spy = Spy {
                fuse,
                seen: Mutex::new(Vec::new()),
            };
            reset_periphery_counters();
            reset_stream_counters();
            let mut acc = vec![Point::default(); jobs.len()];
            msm_g1_block_many_into_on(&spy, &mut acc, &jobs);
            for (k, (a, w)) in acc.iter().zip(&want).enumerate() {
                assert!(unsafe { blst::blst_p1_is_equal(a, w) }, "{what}: job {k}");
            }
            let counted = (periphery_counters(), stream_counters());
            let seen = spy.seen.into_inner().unwrap();

            // The decisions, on a backend that answers `fuses_batches` the same.
            let spy = Spy {
                fuse,
                seen: Mutex::new(Vec::new()),
            };
            reset_periphery_counters();
            reset_stream_counters();
            let decided: Vec<Filter> = jobs
                .iter()
                .map(|j| block_many_job(&spy, j.scalars))
                .collect();
            assert_eq!(
                (periphery_counters(), stream_counters()),
                counted,
                "{what}: the counters"
            );

            // What each decision sends, against what the step sent: a kept
            // job whole over the table, in batches of COMMIT_BATCH_SIZE (a
            // last one left alone is a single); a compacted job its copy, on
            // its own; nothing else.
            let kept = decided.iter().filter(|d| **d == Filter::Keep).count();
            let batch = pnp_accel_core::COMMIT_BATCH_SIZE;
            let mut nth = 0;
            let mut expect: Vec<(Vec<u64>, bool, bool)> = Vec::new();
            for (j, d) in jobs.iter().zip(&decided) {
                match *d {
                    Filter::AllZero => assert!(
                        j.scalars.iter().all(is_zero),
                        "{what}: a job with terms dropped"
                    ),
                    Filter::Keep => {
                        expect.push((
                            key(j.scalars),
                            true,
                            !(nth + 1 == kept && kept % batch == 1),
                        ));
                        nth += 1;
                    }
                    Filter::Compact(m) => {
                        let (s, b) = compact_job(j.scalars, j.bases, m);
                        assert_eq!((s.len(), b.len()), (m, m), "{what}");
                        assert!(s.iter().all(|x| !is_zero(x)));
                        assert_eq!(s.len(), j.scalars.iter().filter(|x| !is_zero(x)).count());
                        expect.push((key(&s), false, false));
                        compacted_somewhere = true;
                    }
                }
            }
            let mut got: Vec<(Vec<u64>, bool, bool)> = seen
                .into_iter()
                .map(|(k, p, b)| (k, p == table, b))
                .collect();
            got.sort();
            expect.sort();
            assert_eq!(got, expect, "{what}: what the step sent");

            // The guard's line, where it applies; without the filter, none.
            let compacts = |k: usize| matches!(decided[k], Filter::Compact(_));
            let policy = if cfg!(feature = "zero-scalar-filter") {
                policy
            } else {
                ZeroFilterPolicy::Off
            };
            match (policy, fuse) {
                (ZeroFilterPolicy::Off, _) | (_, true) => assert!(
                    (0..6).all(|k| decided[k] == Filter::Keep),
                    "{what}: {decided:?}"
                ),
                (ZeroFilterPolicy::Guarded, false) => {
                    assert_eq!(
                        (0..6).map(compacts).collect::<Vec<_>>(),
                        [false, true, false, false, true, true],
                        "{what}"
                    );
                }
            }
            assert_eq!(&decided[6..], [Filter::AllZero, Filter::AllZero], "{what}");
        }
    }
    assert_eq!(compacted_somewhere, cfg!(feature = "zero-scalar-filter"));
    set_zero_filter_policy(ZeroFilterPolicy::Guarded);
}
