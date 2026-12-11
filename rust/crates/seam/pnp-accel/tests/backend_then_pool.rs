//! A backend installed first does not make the power
//! policy fail — `apply` used to return BackendAlreadyInstalled and the FFI
//! reported a QoS that had applied as a failure.
//!
//! Its own file, holding one test, because the rayon pool is process-global.
use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{
    backend, msm_g1,
    pool::{apply, PowerMode},
    set_backend, thread_cap, CpuBackend,
};
use rand::SeedableRng;

#[test]
fn the_power_policy_applies_with_a_backend_already_installed() {
    let n = 2048;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(4);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);

    set_backend(Box::new(CpuBackend {
        thread_cap: Some(3),
    }))
    .unwrap_or_else(|_| panic!("slot free"));
    let expected = msm_g1(&scalars, &bases);
    assert_eq!(backend().name(), "cpu-blst-tiled-on-pool");

    let applied = apply(PowerMode::Balanced)
        .expect("a backend in the slot is not a reason to refuse a power mode");
    assert_eq!(thread_cap(), Some(applied.threads));
    #[cfg(target_vendor = "apple")]
    assert!(
        applied.qos_applied,
        "QoS was not applied; thread_cap_applied={}",
        applied.thread_cap_applied
    );
    assert_eq!(msm_g1(&scalars, &bases), expected);
}
