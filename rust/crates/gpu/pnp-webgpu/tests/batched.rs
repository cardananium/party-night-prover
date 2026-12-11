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
use pnp_webgpu::{Config, WebgpuBackend};
use rand::SeedableRng;

fn backend() -> Option<WebgpuBackend> {
    match WebgpuBackend::with_config(Config::default()) {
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

/// The fused path goes through the chunker and reads the cancel token
/// between groups. Under a 45 ms budget (9 000 points at the
/// chunker's first estimate) eight 4 096-point jobs fuse two at a time:
/// several submissions, every answer blst's. Mutation check: with the
/// grouping removed this reads `submissions == 1`.
#[test]
fn a_fused_batch_stays_inside_the_dispatch_budget() {
    let b = match WebgpuBackend::with_config(Config {
        budget_ms: 45,
        ..Config::default()
    }) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let n = 4096;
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
    assert!(
        subs > 1,
        "eight fused jobs under a 45 ms budget should take several submissions, took {subs}: phases {:?}, counts (gpu, cpu, recovered, cancelled) {:?}",
        b.last_phases(),
        b.call_counts()
    );
    for (g, j) in got.iter().zip(&jobs) {
        assert_eq!(
            *g,
            CpuBackend::default().msm_g1(j.scalars, j.bases),
            "a fused group disagrees with blst"
        );
    }
    assert_eq!(b.call_counts().2, 0, "nothing should have been recovered");
}

/// A cancel before a fused batch is honoured on the fused path too: every
/// job is answered by the CPU, counted as cancelled, nothing recovered, and
/// the call returns without waiting on the device.
#[test]
fn a_cancelled_fused_batch_is_answered_by_the_cpu() {
    let b = match WebgpuBackend::with_config(Config::default()) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let n = 4096;
    let shared = bases(n, 92);
    let scalars: Vec<Vec<Fq>> = (0..4u64)
        .map(|j| {
            let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(200 + j);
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
    let tok = pnp_webgpu::CancelToken::new();
    b.set_cancel(tok.clone());
    tok.cancel();
    b.reset_counts();
    let t = std::time::Instant::now();
    let got = b.msm_g1_many(&jobs);
    let took = t.elapsed();
    let (gpu, _cpu, recovered, cancelled) = b.call_counts();
    assert_eq!(
        (gpu, recovered, cancelled),
        (0, 0, 4),
        "a cancelled batch: no GPU calls, nothing recovered, every job cancelled"
    );
    for (g, j) in got.iter().zip(&jobs) {
        assert_eq!(*g, CpuBackend::default().msm_g1(j.scalars, j.bases));
    }
    assert!(took.as_secs() < 5, "a cancelled batch waited {took:?}");
}
