//! The fused multi-MSM path must agree with the serial one, element by element.
//!
//! Element by element is the point: the fusion gives each job a stride into a
//! shared bucket array, so the failure mode is a job writing into its
//! neighbour's buckets. A test that checks only the first result would pass
//! while every other job was corrupt.

#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_vulkan::{Config, VulkanBackend};
use rand::SeedableRng;

fn setup() {
    for (key, val, _why) in pnp_vulkan::recommended_env() {
        if std::env::var(key).is_err() {
            std::env::set_var(key, val);
        }
    }
}

fn backend() -> Option<VulkanBackend> {
    setup();
    match VulkanBackend::with_config(Config::default()) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

fn bases(n: usize, seed: u64) -> Vec<G1Affine> {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut out = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut out);
    out
}

#[test]
fn every_element_of_a_fused_batch_matches_blst() {
    let Some(b) = backend() else { return };
    let cpu = CpuBackend::default();

    for (n, batch) in [(4096usize, 2usize), (8192, 4), (8192, 8), (16384, 3)] {
        let base = bases(n, 0x9E + n as u64);
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0x51 + batch as u64);
        let sets: Vec<Vec<Fq>> = (0..batch)
            .map(|_| (0..n).map(|_| Fq::random(&mut r)).collect())
            .collect();

        let jobs: Vec<MsmJob<'_>> = sets
            .iter()
            .map(|s| MsmJob {
                scalars: s,
                bases: &base,
            })
            .collect();
        let got = b.msm_g1_many(&jobs);
        assert_eq!(got.len(), batch);
        for (i, s) in sets.iter().enumerate() {
            assert_eq!(
                got[i],
                cpu.msm_g1(s, &base),
                "n={n} batch={batch}: element {i} disagrees with blst"
            );
        }
    }
}

/// A batch of one must be bit-identical to the single-job path, or the fused
/// path is a second implementation rather than a generalisation of the first.
#[test]
fn a_batch_of_one_is_the_single_job_path() {
    let Some(b) = backend() else { return };
    let n = 8192;
    let base = bases(n, 7);
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(11);
    let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();

    let one = b.msm_g1_many(&[MsmJob {
        scalars: &s,
        bases: &base,
    }]);
    assert_eq!(one.len(), 1);
    assert_eq!(one[0], b.msm_g1(&s, &base));
}

/// The inputs the census says the prover really produces, one per element, so a
/// job whose scalars are degenerate cannot corrupt a neighbour whose are not.
#[test]
fn a_degenerate_job_beside_a_dense_one() {
    let Some(b) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 8192;
    let base = bases(n, 3);
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(29);

    let all_zero = vec![Fq::ZERO; n];
    let all_one = vec![Fq::ONE; n];
    // The census shape: 7 694 of 8 192 scalars equal to one.
    let mut skewed = vec![Fq::ONE; n];
    for x in skewed.iter_mut().take(498) {
        *x = Fq::random(&mut r);
    }
    let dense: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();

    let sets = [all_zero, all_one, skewed, dense];
    let jobs: Vec<MsmJob<'_>> = sets
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &base,
        })
        .collect();
    let got = b.msm_g1_many(&jobs);
    for (i, s) in sets.iter().enumerate() {
        assert_eq!(got[i], cpu.msm_g1(s, &base), "element {i} disagrees");
    }
}

/// Jobs that do not share a base set must fall back rather than fuse, and the
/// fallback must still be right.
#[test]
fn unfusable_shapes_fall_back_and_stay_correct() {
    let Some(b) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 4096;
    let (b1, b2) = (bases(n, 1), bases(n, 2));
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(5);
    let s1: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let s2: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();

    let got = b.msm_g1_many(&[
        MsmJob {
            scalars: &s1,
            bases: &b1,
        },
        MsmJob {
            scalars: &s2,
            bases: &b2,
        },
    ]);
    assert_eq!(got[0], cpu.msm_g1(&s1, &b1));
    assert_eq!(got[1], cpu.msm_g1(&s2, &b2));
}

/// The fused path goes through the chunker: under a budget of a
/// millisecond a submission — which no device's launch estimate fills with
/// 8 192 points (its self-test's MSM of 4 097 would have to take under half
/// a millisecond) — eight 1 024-point jobs over one base set are several
/// submissions, fused a few at a time or each alone: one answer per job,
/// every answer blst's. Mutation check: with the grouping removed (one
/// fused submission of 8 192 points) this reads `submissions == 1` and
/// fails. (A budget of 15 ms would be filled with all eight by a device that
/// does 700 points a millisecond at launch.)
#[test]
fn a_fused_batch_stays_inside_the_dispatch_budget() {
    setup();
    // A millisecond on purpose: the CPU fallback for a budget out of reach
    // is off (`a_budget_out_of_reach_goes_to_the_cpu` has it on).
    let b = match VulkanBackend::with_config(Config {
        budget_ms: 1,
        ..Config::default()
    }) {
        Ok(b) => b.with_budget_fallback(false),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let n = 1024;
    let shared = bases(n, 91);
    let scalars: Vec<Vec<Fq>> = (0..8u64)
        .map(|j| {
            let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(100 + j);
            (0..n).map(|_| Fq::random(&mut r)).collect()
        })
        .collect();
    let jobs: Vec<MsmJob<'_>> = scalars
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &shared,
        })
        .collect();
    let got = b.msm_g1_many(&jobs);
    let subs = b.last_phases().submissions;
    assert!(subs > 1, "eight fused jobs under a budget of a millisecond should take several submissions, took {subs}");
    for (g, j) in got.iter().zip(&jobs) {
        assert_eq!(
            *g,
            CpuBackend::default().msm_g1(j.scalars, j.bases),
            "a fused group disagrees with blst"
        );
    }
    assert_eq!(b.call_counts().2, 0, "nothing should have been recovered");
}

/// A budget no device keeps (a millisecond: the launch's estimate already
/// puts a piece of the floor's work over it) sends every MSM, batch and
/// stream to the CPU with the same answer, counted as the CPU's; after the
/// first delay one piece asks the device again, and the CPU has the rest.
#[test]
fn a_budget_out_of_reach_goes_to_the_cpu() {
    setup();
    let b = match VulkanBackend::with_config(Config {
        budget_ms: 1,
        ..Config::default()
    }) {
        Ok(b) => b.with_min_points(1024),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let n = 8192;
    let shared = bases(n, 93);
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(200);
    let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let t: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let cpu = CpuBackend::default();
    let (want_s, want_t) = (cpu.msm_g1(&s, &shared), cpu.msm_g1(&t, &shared));
    let before = b.call_counts();
    assert_eq!(b.msm_g1(&s, &shared), want_s);
    let jobs = [
        pnp_accel::MsmJob {
            scalars: &s,
            bases: &shared,
        },
        pnp_accel::MsmJob {
            scalars: &t,
            bases: &shared,
        },
    ];
    assert_eq!(b.msm_g1_many(&jobs), vec![want_s, want_t]);
    assert_eq!(
        b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&s, &shared, 2048)),
        want_s
    );
    let after = b.call_counts();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2),
        (0, 4, 0),
        "one MSM, a batch of two, a stream: all the CPU's"
    );
    let stats = b.timing_stats();
    assert!(stats.declined >= 3 && stats.probes == 0, "{stats:?}");
    assert_eq!(stats.samples, 0, "no submission was made");
    // After the first delay (250 ms) one piece goes to the device and the
    // rest of the MSM to the CPU: the same element.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(b.msm_g1(&s, &shared), want_s);
    let stats = b.timing_stats();
    assert_eq!(stats.probes, 1, "{stats:?}");
    assert!(
        stats.samples >= 1,
        "the probe's piece was submitted: {stats:?}"
    );
    assert_eq!(b.call_counts().2, 0, "nothing recovered");
}
