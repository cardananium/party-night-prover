//! The batched entry point of the sorted backend against the gate.
//!
//! `batch_agreement` compares `msm_g1_many` against per-job `msm_g1` on the
//! same backend, and `msm_g1` is pinned by the census (`sorted_census`,
//! `tests/differential.rs`). What this file adds on top of running the shared
//! gate is the check the gate cannot make from outside: that the fused
//! concurrent-encoder path actually *ran*. A fused implementation whose
//! sharing test never fires would pass every agreement check while testing
//! only its fallback — the worst failure mode a gate can have.

#![cfg(target_vendor = "apple")]

use ff::Field;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_conformance::backend::batch_agreement;
use pnp_metal::sorted::SortedBackend;
use rand::SeedableRng;

/// Build a backend, or fail — not a silent skip, for the same reason as
/// `tests/differential.rs`: a GPU-less machine must say so with
/// `PNP_ALLOW_NO_GPU=1` rather than pass while checking nothing.
fn backend(window_bits: u32) -> Option<SortedBackend> {
    match SortedBackend::with_config(window_bits, true) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

fn random_inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::from(G1Projective::identity()); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    (scalars, bases)
}

#[test]
fn the_sorted_backend_passes_the_batch_gate() {
    // The two widths production sizes actually select at the batchable end:
    // w=4 below 2^14 and w=6 at 2^15. Wider widths change nothing about the
    // batching itself — the stage structure is width-independent.
    for w in [4u32, 6] {
        let Some(b) = backend(w) else { return };
        let failures = batch_agreement(&b);
        assert!(
            failures.is_empty(),
            "w={w}: batched sorted backend failed {} case(s):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

#[test]
fn a_shared_uniform_batch_takes_the_fused_path_and_a_ragged_one_does_not() {
    let Some(b) = backend(4) else { return };
    let n = 8192;
    let (s0, bases) = random_inputs(n, 31);
    let (s1, _) = random_inputs(n, 32);

    b.reset_counts();
    let jobs = [
        MsmJob {
            scalars: &s0,
            bases: &bases,
        },
        MsmJob {
            scalars: &s1,
            bases: &bases,
        },
    ];
    let got = b.msm_g1_many(&jobs);
    let (gpu, cpu, _) = b.call_counts();
    assert_eq!(
        (gpu, cpu),
        (2, 0),
        "a shared uniform batch was expected on the fused GPU path"
    );
    // The check the counts above cannot make: that the FUSED code ran, not
    // two serial calls that also count as two GPU calls. Mutation check:
    // `PNP_METAL_DISABLE_FUSED=1 cargo test -p pnp-metal --features
    // fault-injection --test batched` must fail here.
    assert_eq!(b.fused_calls(), 1, "the batch did not take the fused path");

    // Independent reference, not the backend's own msm_g1: the fused result
    // must be the group element blst computes.
    let want: Vec<G1Projective> = jobs
        .iter()
        .map(|j| CpuBackend::default().msm_g1(j.scalars, j.bases))
        .collect();
    assert_eq!(got, want, "fused batch disagrees with the CPU reference");

    // Prefixes of the same allocation: shared pointer, different lengths.
    // Must fall back, and still agree.
    b.reset_counts();
    let ragged = [
        MsmJob {
            scalars: &s0,
            bases: &bases,
        },
        MsmJob {
            scalars: &s1[..1115],
            bases: &bases[..1115],
        },
    ];
    let got = b.msm_g1_many(&ragged);
    let (gpu_r, _, _) = b.call_counts();
    assert_eq!(b.fused_calls(), 0, "a ragged batch must not fuse");
    // Each job re-decides GPU vs CPU on its own; what must NOT have happened
    // is a fused run, which would have counted both jobs at once before any
    // per-job decision. With min_points=0 both land on the GPU serially.
    assert_eq!(gpu_r, 2, "ragged jobs should run as two serial calls");
    for (g, j) in got.iter().zip(&ragged) {
        assert_eq!(*g, CpuBackend::default().msm_g1(j.scalars, j.bases));
    }
}

/// Eight jobs — the deepest interleave `batch_overlap` measured — with the
/// shapes that take special branches in the kernels: an all-zero job, an
/// all-ones job, and a job of maximal scalars, in the middle of random ones.
#[test]
fn a_deep_mixed_batch_agrees_element_by_element() {
    let Some(b) = backend(4) else { return };
    let n = 4096;
    let (_, bases) = random_inputs(n, 40);
    let mut jobs_data: Vec<Vec<Fq>> = (0..5).map(|i| random_inputs(n, 41 + i as u64).0).collect();
    jobs_data.insert(1, vec![Fq::ZERO; n]);
    jobs_data.insert(3, vec![Fq::ONE; n]);
    jobs_data.insert(5, vec![-Fq::ONE; n]);

    let jobs: Vec<MsmJob<'_>> = jobs_data
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &bases,
        })
        .collect();
    b.reset_counts();
    let got = b.msm_g1_many(&jobs);
    assert_eq!(b.call_counts().0, 8, "expected the fused path at B=8");
    assert_eq!(b.fused_calls(), 1, "B=8 did not take the fused path");
    for (i, (g, s)) in got.iter().zip(&jobs_data).enumerate() {
        assert_eq!(
            *g,
            CpuBackend::default().msm_g1(s, &bases),
            "element {i} of the deep batch disagrees with the CPU reference"
        );
    }
}
