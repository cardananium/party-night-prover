//! A faulted command buffer is answered on the CPU, counted, and retires the
//! device on the second fault. Deterministic arm: with the
//! `fault-injection` feature and `PNP_METAL_FAULT=report`, every command
//! buffer completes and then reports a fault, so the backend must discard a
//! real output and still return blst's element.
//!
//! Mutation check: with the status read in `gpu.rs` reverted to returning
//! the time unconditionally, the injected fault is never raised and the
//! `recovered` assertions below fail.
//!
//!   cargo test --release -p pnp-metal --features fault-injection --test fault
#![cfg(all(target_vendor = "apple", feature = "fault-injection"))]

use ff::Field;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_metal::sorted::SortedBackend;
use rand::SeedableRng;

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let p: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut a = vec![G1Affine::from(G1Projective::identity()); n];
    G1Projective::batch_normalize(&p, &mut a);
    (s, a)
}

#[test]
fn a_faulted_buffer_is_answered_on_the_cpu_counted_and_retires_the_device_on_the_second() {
    std::env::set_var("PNP_METAL_FAULT", "report");
    let b = match SortedBackend::new() {
        Ok(b) => b.with_min_points(0),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING: {e}");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    b.reset_counts();
    let (s, a) = inputs(8192, 1);
    let want = CpuBackend::default().msm_g1(&s, &a);
    assert_eq!(
        b.msm_g1(&s, &a),
        want,
        "the faulted call did not return blst's element"
    );
    assert_eq!(
        b.call_counts(),
        (0, 0, 1),
        "one fault, answered on the CPU, counted"
    );
    assert!(!b.is_dead(), "one fault must not retire the device");
    // A fused batch faults once for the whole batch.
    let (s2, _) = inputs(8192, 2);
    let jobs = [
        MsmJob {
            scalars: &s[..],
            bases: &a[..],
        },
        MsmJob {
            scalars: &s2[..],
            bases: &a[..],
        },
    ];
    let got = b.msm_g1_many(&jobs);
    assert_eq!(got[0], want);
    assert_eq!(got[1], CpuBackend::default().msm_g1(&s2, &a));
    assert_eq!(
        b.call_counts(),
        (0, 0, 2),
        "the batch's fault is the second"
    );
    assert_eq!(b.fused_calls(), 0);
    assert!(b.is_dead(), "the second fault retires the device");
    // Retired: the CPU answers without touching the device, counted as CPU.
    assert_eq!(b.msm_g1(&s, &a), want);
    assert_eq!(b.call_counts(), (0, 1, 2));
    std::env::remove_var("PNP_METAL_FAULT");
}
