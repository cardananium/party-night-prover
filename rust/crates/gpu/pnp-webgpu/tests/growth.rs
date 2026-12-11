//! One backend, many sizes, in whatever order they arrive.
//!
//! A prover does not do one MSM at one size. It commits polynomials of several
//! degrees against one SRS, so the backend it installs is handed a different
//! `n` on nearly every call, up and down. The bridge's GPU agent carried a
//! comment saying a backend built at k=10 and handed a k=13 MSM returned a
//! WRONG answer, and pinned the size up front to work around it. That comment
//! was written when the check compared 36-word patterns, which is the
//! comparison that turned out to be broken rather than the buffers.
//!
//! So this asks the question again with the group's equality: does a single
//! long-lived backend answer correctly at every size, in an order chosen to
//! defeat a grow-only allocator — up, then DOWN, then up past the high-water
//! mark, and a repeat of the smallest at the end.

#![cfg(not(target_arch = "wasm32"))]

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use rand::SeedableRng;

fn inputs(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0x6607 + n as u64);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    (scalars, bases)
}

#[test]
fn one_backend_answers_every_size_in_any_order() {
    let Ok(gpu) = pnp_webgpu::WebgpuBackend::new() else {
        eprintln!("no WebGPU adapter; skipping");
        return;
    };
    let cpu = CpuBackend::default();

    // Deliberately not monotonic. A buffer that only ever grows passes an
    // ascending sweep and fails this one.
    let order = [
        1 << 10,
        1 << 13,
        1 << 11,
        1 << 14,
        1 << 12,
        1 << 15,
        1 << 10,
    ];
    for n in order {
        let (sc, bs) = inputs(n);
        let want = cpu.msm_g1(&sc, &bs);
        let got = gpu.msm_g1(&sc, &bs);
        assert_eq!(
            got, want,
            "one backend, size {n}, arriving after larger and smaller ones"
        );
    }
}
