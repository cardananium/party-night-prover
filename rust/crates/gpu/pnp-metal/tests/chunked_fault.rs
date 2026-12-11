//! Failure after a completed first chunk must discard that partial sum too.
#![cfg(all(target_vendor = "apple", feature = "fault-injection"))]
use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_metal::sorted::SortedBackend;
#[test]
fn later_chunk_fault_discards_all_partials_and_retires_after_two_calls() {
    let b = SortedBackend::with_config(4, true).expect("real Metal required");
    let budget = b.total_bytes(1024);
    let b = b.with_memory_budget(budget);
    let bases = vec![G1Affine::from(G1Projective::generator()); 3072];
    let mut scalars = vec![Fq::ONE; bases.len()];
    scalars[2048..].fill(Fq::from(7));
    let want = CpuBackend::default().msm_g1(&scalars, &bases);
    std::env::set_var("PNP_METAL_FAULT_AFTER_CHUNK", "1");
    for faults in 1..=2 {
        assert_eq!(b.msm_g1(&scalars, &bases), want);
        assert_eq!(b.call_counts(), (0, 0, faults));
        assert_eq!(b.memory_counts().gpu_submissions, faults);
        assert_eq!(b.is_dead(), faults == 2);
        assert_eq!(
            b.scratch_stats().retained_bytes,
            0,
            "fault releases cached scratch"
        );
    }
    std::env::remove_var("PNP_METAL_FAULT_AFTER_CHUNK");
    assert_eq!(b.msm_g1(&scalars, &bases), want);
    assert_eq!(b.call_counts(), (0, 1, 2));
    assert_eq!(b.memory_counts().gpu_submissions, 2);
}
