//! A thread policy must survive key generation.
//!
//! Regression test for a bug that made the whole of `pool` unreachable in
//! practice. `scalars_to_bytes` and `to_affine_parallel` sized their chunks from
//! `rayon::current_num_threads()`, which **initialises rayon's global pool**
//! when none exists. Key generation performs MSMs, so by the time a wallet
//! chose a power mode the pool was already built with rayon's defaults and
//! `configure_global` failed permanently — the thread cap and the QoS class
//! silently never applied.
//!
//! Silently is the operative word, and on a phone it is expensive: the same
//! MSM measured 38 ms at user-initiated QoS against 1 987 ms under background
//! QoS, a factor of 52. A policy that reports failure into a discarded `Result`
//! is indistinguishable from one that worked.
//!
//! Its own file, holding one test, because the rayon pool is process-global and
//! a second test here would race it.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{
    msm_g1,
    pool::{apply, PowerMode},
};
use rand::SeedableRng;

#[test]
fn a_power_policy_can_still_be_applied_after_an_msm() {
    let n = 4096; // Past both parallel thresholds, so both helpers run.
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);

    // Stand in for key generation: real work through the seam, before anyone
    // has chosen a policy.
    let expected = msm_g1(&scalars, &bases);

    let applied =
        apply(PowerMode::Balanced).unwrap_or_else(|e| panic!("policy refused after an MSM: {e}"));

    // The thread cap may or may not have been available — rayon permits one
    // global pool and the MSM above may already have built it. That is exactly
    // the case this test exists to cover, so it is not asserted either way.
    assert!(applied.threads >= 1);
    assert_eq!(applied.threads, rayon::current_num_threads());

    // The QoS class is the half that must always apply, because it is the half
    // worth 52x.
    #[cfg(target_vendor = "apple")]
    assert!(
        applied.qos_applied,
        "QoS was not applied; thread_cap_applied={}",
        applied.thread_cap_applied
    );

    // And the policy must not have changed the answer.
    assert_eq!(msm_g1(&scalars, &bases), expected);
}
