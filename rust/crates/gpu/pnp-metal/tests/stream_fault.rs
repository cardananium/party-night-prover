//! A fault in the middle of a streamed commitment finishes EXACTLY from the
//! last completed submission's buckets (the fault path of a streamed MSM):
//! the faulted submission wrote only the bucket array it was handed, the
//! other array holds the state after block `i − 1`, it is read back and
//! reduced on the host, the faulted block and the rest are folded by blst,
//! and the element is the whole-slice one. The device is retired after the
//! second fault, as `msm_g1` retires it, and a retired device routes the
//! next stream to the CPU at its start.
#![cfg(all(target_vendor = "apple", feature = "fault-injection"))]
use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, SliceBlocks};
use pnp_metal::sorted::SortedBackend;
use rand::SeedableRng;

#[test]
fn a_fault_after_a_completed_block_finishes_from_those_buckets() {
    let b = SortedBackend::with_config(8, true).expect("real Metal required");
    let n = 1 << 15;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(5);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    let want = CpuBackend::default().msm_g1(&scalars, &bases);
    let block = 1 << 13;

    // Fault on the third submission: two blocks are in the buckets, the
    // third and fourth go to blst.
    std::env::set_var("PNP_METAL_FAULT_AFTER_STREAM_BLOCK", "2");
    assert_eq!(
        b.msm_g1_blocks(&mut SliceBlocks::new(&scalars, &bases, block)),
        want
    );
    assert_eq!(
        b.call_counts(),
        (1, 0, 1),
        "one stream on the device, one fault recovered"
    );
    assert_eq!(
        b.stream_counts(),
        (1, 2, 0),
        "two blocks reached the buckets; the faulted one and the tail did not"
    );
    assert_eq!(
        b.memory_counts().gpu_submissions,
        2,
        "two completed submissions before the fault, no finish"
    );
    assert!(!b.is_dead());
    assert_eq!(
        b.scratch_stats().retained_bytes,
        0,
        "a fault releases the scratch"
    );

    // Fault on the very first submission: nothing completed, everything on
    // blst — and the second fault retires the device.
    std::env::set_var("PNP_METAL_FAULT_AFTER_STREAM_BLOCK", "0");
    assert_eq!(
        b.msm_g1_blocks(&mut SliceBlocks::new(&scalars, &bases, block)),
        want
    );
    assert_eq!(b.call_counts(), (2, 0, 2));
    assert!(b.is_dead());
    std::env::remove_var("PNP_METAL_FAULT_AFTER_STREAM_BLOCK");

    // Retired: the next stream is the CPU's from its start, no submission.
    let before = b.submitted_count();
    assert_eq!(
        b.msm_g1_blocks(&mut SliceBlocks::new(&scalars, &bases, block)),
        want
    );
    assert_eq!(b.stream_counts(), (2, 2, 1));
    assert_eq!(b.call_counts(), (2, 1, 2));
    assert_eq!(b.submitted_count(), before);
}
