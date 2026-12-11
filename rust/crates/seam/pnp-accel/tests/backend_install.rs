//! Installing a backend must survive key generation.
//!
//! This is a regression test for a bug that made every accelerated backend
//! unreachable in practice. `backend()` used to call `OnceLock::get_or_init`,
//! so the first MSM — not the first install — claimed the slot permanently.
//! Key generation performs MSMs, so any program that built its own parameters
//! before choosing a policy found `set_backend` returning `Err` forever after.
//!
//! It lives in `tests/` and holds exactly one test on purpose: the backend slot
//! is process-global, so a second test in this file would race it.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{backend, backend_installed, default_was_used, msm_g1, set_backend, CpuBackend};
use rand::SeedableRng;

fn inputs(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut affine = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut affine);
    (scalars, affine)
}

#[test]
fn a_backend_can_still_be_installed_after_the_default_has_been_used() {
    let (scalars, bases) = inputs(64);

    // Stand in for key generation: real work through the seam, before anyone
    // has installed anything.
    assert!(!backend_installed());
    let expected = msm_g1(&scalars, &bases);
    assert!(
        default_was_used(),
        "an MSM ran with no backend installed, so this must be observable"
    );
    assert!(
        !backend_installed(),
        "using the default must not claim the install slot"
    );

    // Now choose a policy, exactly as a wallet would after building its keys.
    set_backend(Box::new(CpuBackend {
        thread_cap: Some(2),
    }))
    .unwrap_or_else(|_| panic!("install refused after the default was used"));
    assert_eq!(backend().name(), "cpu-blst-tiled-on-pool");

    // And the choice must not have changed the answer — the property that makes
    // late installation safe rather than merely permitted.
    assert_eq!(msm_g1(&scalars, &bases), expected);

    // A second install is still refused: two components each believing they
    // chose the backend is the bug this guard exists for.
    assert!(set_backend(Box::new(CpuBackend::default())).is_err());
}
