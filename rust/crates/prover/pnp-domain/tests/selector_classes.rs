//! Class-local selectors equal the corresponding strided FFT evaluations.
//! Cover both fields, one/eight classes, and zero/near-full blinding tails.

use ff::WithSmallOrderMulGroup;
use pnp_domain::{lagrange_selectors, lagrange_selectors_class, lagrange_selectors_fft, Domain};

fn check<F: WithSmallOrderMulGroup<3>>() {
    for (degree, k, bf) in [(2, 4, 0), (3, 4, 15), (5, 10, 5), (9, 13, 8)] {
        let domain = Domain::<F>::new(degree, k);
        let reference = lagrange_selectors_fft(&domain, bf);
        assert_eq!(lagrange_selectors(&domain, bf), reference);
        let classes = domain.extended_classes();
        for s in 0..classes {
            let actual = lagrange_selectors_class(&domain, bf, s);
            for (which, (values, expected)) in actual.iter().zip(&reference).enumerate() {
                assert_eq!(values.len(), domain.n(), "only one class may be held");
                for (t, (value, expected)) in values
                    .iter()
                    .zip(expected.iter().skip(s).step_by(classes))
                    .enumerate()
                {
                    assert_eq!(
                        value, expected,
                        "degree={degree}, k={k}, bf={bf}, selector={which}, class={s}, row={t}"
                    );
                }
            }
        }
    }
}

#[test]
fn selector_classes_match_the_fft_on_0_8() {
    check::<midnight_curves::Fq>();
}

#[test]
fn selector_classes_match_the_fft_on_0_7() {
    check::<midnight_curves_v1::Fq>();
}

#[test]
#[should_panic(expected = "selector class is outside the domain")]
fn a_missing_class_is_rejected() {
    let domain = Domain::<midnight_curves::Fq>::new(5, 4);
    lagrange_selectors_class(&domain, 5, domain.extended_classes());
}
