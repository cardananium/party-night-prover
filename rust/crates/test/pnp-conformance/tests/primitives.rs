//! Differential tests of the two primitives an accelerator would replace.
//!
//! Both are checked against a naive reference that is obviously correct and
//! obviously slow. This is the shape every future `ComputeBackend` gets tested
//! in: a GPU kernel that computes a slightly different MSM does not produce a
//! slower proof, it produces a wrong one.
//!
//! Today it also checks something real: `msm_specific` dispatches between two
//! independent implementations depending on input size, and nothing else in the
//! tree asserts that they agree.

use ff::{Field, PrimeField};
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{fft::best_fft, msm::msm_best, Fq as Scalar, G1Affine, G1Projective};
use midnight_proofs::poly::kzg::msm::msm_specific;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

fn points(n: usize, rng: &mut ChaCha8Rng) -> (Vec<G1Projective>, Vec<G1Affine>) {
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut *rng)).collect();
    let mut affine = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut affine);
    (proj, affine)
}

/// The definition, term by term.
fn naive_msm(scalars: &[Scalar], bases: &[G1Projective]) -> G1Projective {
    scalars
        .iter()
        .zip(bases)
        .fold(G1Projective::identity(), |acc, (s, p)| acc + *p * s)
}

#[test]
fn every_msm_path_agrees_with_the_definition() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);

    for n in [1usize, 2, 3, 7, 64, 257, 1024] {
        let (proj, affine) = points(n, &mut rng);
        let scalars: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let expected = naive_msm(&scalars, &proj);

        assert_eq!(
            msm_specific::<G1Affine>(&scalars, &proj),
            expected,
            "msm_specific disagrees at n={n}"
        );
        assert_eq!(
            G1Projective::multi_exp(&proj, &scalars),
            expected,
            "blst multi_exp disagrees at n={n}"
        );
        assert_eq!(
            msm_best(&scalars, &affine),
            expected,
            "msm_best disagrees at n={n}"
        );
    }
}

#[test]
fn msm_paths_agree_on_degenerate_inputs() {
    let mut rng = ChaCha8Rng::seed_from_u64(2);
    let n = 128;
    let (proj, affine) = points(n, &mut rng);

    // Cases that exercise the branches an optimised Pippenger has to special
    // case: empty buckets, a single term, and repeated bases.
    let all_zero = vec![Scalar::ZERO; n];
    let mut sparse: Vec<Scalar> = vec![Scalar::ZERO; n];
    sparse[0] = Scalar::ONE;
    sparse[n - 1] = Scalar::random(&mut rng);
    let all_one = vec![Scalar::ONE; n];

    for (name, scalars) in [
        ("all zero", all_zero),
        ("two nonzero", sparse),
        ("all one", all_one),
    ] {
        let expected = naive_msm(&scalars, &proj);
        assert_eq!(
            msm_specific::<G1Affine>(&scalars, &proj),
            expected,
            "msm_specific disagrees on '{name}'"
        );
        assert_eq!(
            msm_best(&scalars, &affine),
            expected,
            "msm_best disagrees on '{name}'"
        );
    }
}

#[test]
fn dispatcher_is_correct_past_the_old_threshold() {
    // Upstream sent n > 2^19 to a different, 8.3x slower implementation; we
    // removed that fallback for G1. This checks the fast path is still right at
    // a size the old code never used it for.
    //
    // Every base is the generator, so the answer has a closed form:
    // sum(s_i) * G. That keeps the test cheap — a naive 2^20-term MSM would
    // take minutes — while still being an independent reference.
    let mut rng = ChaCha8Rng::seed_from_u64(5);
    let n = 1usize << 20;

    let g = G1Projective::generator();
    let bases = vec![g; n];
    let scalars: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();

    let sum: Scalar = scalars.iter().fold(Scalar::ZERO, |acc, s| acc + s);
    let expected = g * sum;

    assert_eq!(
        msm_specific::<G1Affine>(&scalars, &bases),
        expected,
        "the MSM dispatcher is wrong at n=2^20"
    );
}

/// A primitive 2^log_n-th root of unity.
fn root_of_unity(log_n: u32) -> Scalar {
    let mut w = Scalar::ROOT_OF_UNITY;
    for _ in log_n..Scalar::S {
        w = w.square();
    }
    w
}

/// Evaluate the polynomial at every power of omega, by definition.
fn naive_dft(a: &[Scalar], omega: Scalar) -> Vec<Scalar> {
    (0..a.len())
        .map(|i| {
            let step = omega.pow_vartime([i as u64]);
            let mut acc = Scalar::ZERO;
            let mut w = Scalar::ONE;
            for coeff in a {
                acc += *coeff * w;
                w *= step;
            }
            acc
        })
        .collect()
}

#[test]
fn fft_agrees_with_the_definition() {
    let mut rng = ChaCha8Rng::seed_from_u64(3);

    for log_n in [1u32, 2, 3, 5, 6] {
        let n = 1usize << log_n;
        let omega = root_of_unity(log_n);
        assert_eq!(
            omega.pow_vartime([n as u64]),
            Scalar::ONE,
            "omega is not a {n}-th root of unity"
        );

        let coeffs: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let expected = naive_dft(&coeffs, omega);

        let mut got = coeffs.clone();
        best_fft(&mut got, omega, log_n);

        assert_eq!(got, expected, "best_fft disagrees with the DFT at n={n}");
    }
}

#[test]
fn inverse_fft_round_trips() {
    let mut rng = ChaCha8Rng::seed_from_u64(4);
    let log_n = 6u32;
    let n = 1usize << log_n;

    let omega = root_of_unity(log_n);
    let omega_inv = omega.invert().unwrap();
    let n_inv = Scalar::from(n as u64).invert().unwrap();

    let coeffs: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
    let mut buf = coeffs.clone();

    best_fft(&mut buf, omega, log_n);
    best_fft(&mut buf, omega_inv, log_n);
    for x in buf.iter_mut() {
        *x *= n_inv;
    }

    assert_eq!(buf, coeffs, "forward then inverse FFT did not round-trip");
}
