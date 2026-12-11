//! The way back. With the CPU forced, `backend()`
//! answers with the CPU default whatever is installed, and un-forcing restores
//! the installed backend. The environment form (`PNP_FORCE_CPU=1`) is the
//! same switch read once; the call wins over it.
//!
//! Its own file: the backend slot is process-global.
use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{backend, cpu_forced, force_cpu, msm_g1, set_backend, CpuBackend};
use rand::SeedableRng;

#[test]
fn forcing_the_cpu_overrides_the_installed_backend_and_can_be_undone() {
    let n = 1024;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(5);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);

    // Stands in for a GPU backend: distinguishable by name, same answers.
    set_backend(Box::new(CpuBackend {
        thread_cap: Some(2),
    }))
    .unwrap_or_else(|_| panic!("slot free"));
    assert_eq!(backend().name(), "cpu-blst-tiled-on-pool");
    let expected = msm_g1(&scalars, &bases);

    force_cpu(true);
    assert!(cpu_forced());
    assert_eq!(
        backend().name(),
        "cpu-blst-tiled",
        "forced: the default answers, not the installed one"
    );
    assert_eq!(msm_g1(&scalars, &bases), expected);

    force_cpu(false);
    assert!(!cpu_forced());
    assert_eq!(
        backend().name(),
        "cpu-blst-tiled-on-pool",
        "un-forced: the installed backend is back"
    );
}
