//! On unified memory the sorted backend's budget
//! is the host's headroom, and a call that does not fit is handed to the CPU
//! and equals blst. `PNP_HOST_BUDGET_MIB` pins the headroom so the test does
//! not depend on what else the host is doing.
#![cfg(target_vendor = "apple")]
use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_metal::sorted::SortedBackend;
use rand::SeedableRng;

#[test]
fn a_pinned_host_budget_hands_a_large_call_to_the_cpu() {
    let b = match SortedBackend::new() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPING: {e}");
            return;
        }
    };
    // Unpinned first: the probe runs, the headroom is read, and the budget on
    // this unified-memory Mac is bounded by four fifths of it.
    let headroom = pnp_metal::sorted::host_headroom().expect("macOS reports a memory headroom");
    let unpinned = b.memory_budget();
    assert!(
        unpinned <= headroom / 5 * 4 + b.scratch_stats().retained_bytes,
        "budget {unpinned} exceeds remaining headroom plus reusable scratch"
    );
    assert!(
        b.fits(1 << 15),
        "a 2^15 call fits an unpinned budget of {unpinned} bytes"
    );
    std::env::set_var("PNP_HOST_BUDGET_MIB", "1");
    let n = 1 << 15;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    assert!(
        b.memory_budget() <= (1 << 20) / 5 * 4 + b.scratch_stats().retained_bytes,
        "remaining host headroom plus reuse bounds the device budget: {}",
        b.memory_budget()
    );
    assert!(!b.fits(n), "a 2^15 call does not fit a 1 MiB budget");
    let got = b.msm_g1(&scalars, &bases);
    assert_eq!(got, CpuBackend::default().msm_g1(&scalars, &bases));
    let (gpu, cpu, recovered) = b.call_counts();
    assert_eq!((gpu, recovered), (0, 0));
    assert_eq!(cpu, 1, "the call was handed to the CPU and counted");
}
