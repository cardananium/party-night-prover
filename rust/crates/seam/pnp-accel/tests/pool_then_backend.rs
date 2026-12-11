//! A power policy applied first does not block a backend
//! from being installed after it — the policy's thread cap is process state,
//! not an occupant of the single backend slot.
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
fn a_backend_installs_after_the_power_policy_and_the_fallback_is_capped() {
    let n = 2048;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(3);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    let expected = msm_g1(&scalars, &bases);

    let applied = apply(PowerMode::Efficient).expect("the policy applies with the slot free");
    assert_eq!(
        thread_cap(),
        Some(applied.threads),
        "the cap is process state now"
    );
    // The witness for every GPU backend's fallback: a capless CpuBackend now
    // runs under the policy's cap and says so.
    use pnp_accel::MsmBackend;
    assert_eq!(CpuBackend::default().effective_cap(), Some(applied.threads));
    assert_eq!(CpuBackend::default().name(), "cpu-blst-tiled-on-pool");

    // This must be Ok: were `apply` to take the slot with a CpuBackend it
    // would be Err.
    set_backend(Box::new(CpuBackend {
        thread_cap: Some(2),
    }))
    .unwrap_or_else(|_| panic!("slot taken by the policy"));
    assert_eq!(backend().name(), "cpu-blst-tiled-on-pool");
    assert_eq!(msm_g1(&scalars, &bases), expected);

    // And a capless CpuBackend — the shape of every GPU backend's fallback —
    // answers on the policy's pool, with the same result.
    let fallback = CpuBackend::default();
    assert_eq!(fallback.msm_g1(&scalars, &bases), expected);
}
