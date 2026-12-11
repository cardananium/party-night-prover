//! Reference identities for both pass fusions. These tests can also be run
//! under each PNP_FFT_NO_FUSED_* native ablation in a fresh process.

use ff::WithSmallOrderMulGroup;
use pnp_domain::{fft, Domain};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn check<F: WithSmallOrderMulGroup<3>>() {
    let mut rng = ChaCha20Rng::from_seed([83; 32]);
    for (degree, k) in [(2, 0), (3, 3), (5, 12), (9, 13)] {
        let domain = Domain::<F>::new(degree, k);
        let input: Vec<F> = (0..domain.n()).map(|_| F::random(&mut rng)).collect();
        let extended = domain.coeff_to_extended(input.clone());
        let classes = domain.extended_classes();
        for s in 0..classes {
            // Nonzero output exposes a missing write in the fused copy.
            let mut actual = vec![F::ONE; domain.n()];
            domain.coeff_to_class_into(&input, s, &mut actual);
            let expected: Vec<F> = extended.iter().skip(s).step_by(classes).copied().collect();
            assert_eq!(
                actual, expected,
                "class transform, degree={degree}, k={k}, class={s}"
            );
        }

        // Arbitrary extended evaluations exercise every output coefficient,
        // including those outside the original degree-n polynomial.
        let evaluations: Vec<F> = (0..domain.extended_len())
            .map(|_| F::random(&mut rng))
            .collect();
        let mut expected = evaluations.clone();
        fft(
            &mut expected,
            domain.extended_omega().invert().unwrap(),
            domain.extended_k(),
        );
        let divisor = F::from(domain.extended_len() as u64).invert().unwrap();
        for value in &mut expected {
            *value *= divisor;
        }
        let inverse_shift = domain.g_coset().invert().unwrap();
        let mut power = F::ONE;
        for value in &mut expected {
            *value *= power;
            power *= inverse_shift;
        }
        assert_eq!(
            domain.extended_to_coeff(evaluations),
            expected,
            "inverse transform, degree={degree}, k={k}"
        );
    }
}

#[test]
fn transform_fusions_preserve_0_8_field_values() {
    check::<midnight_curves::Fq>();
}

#[test]
fn transform_fusions_preserve_0_7_field_values() {
    check::<midnight_curves_v1::Fq>();
}
