//! Independent serial definitions, zero denominators, block boundaries and RNG
//! continuation. These assert field values before quotient identities can hide
//! a wrong product (a valid circuit's numerator is usually zero).

use ff::{Field, WithSmallOrderMulGroup};
use pnp_ir::{Column, Kind};
use pnp_prover::core::{lookup_product, permutation_product, prefix_product_in_place};
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};

fn prefix<F: Field>(factors: &[F], initial: F) -> Vec<F> {
    let mut state = initial;
    factors
        .iter()
        .map(|factor| {
            let out = state;
            state *= factor;
            out
        })
        .collect()
}

fn check<F: WithSmallOrderMulGroup<3>>() {
    for threads in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            let mut rng = ChaCha20Rng::from_seed([93; 32]);
            for n in [0usize, 1, 2047, 2048, 2049, 8191, 8192, 8193, 32769] {
                let factors: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
                for initial in [F::ZERO, F::ONE, F::from(17)] {
                    for zero in [
                        None,
                        Some(0),
                        Some(2047),
                        Some(2048),
                        Some(8191),
                        n.checked_sub(1),
                    ] {
                        let mut input = factors.clone();
                        if let Some(i) = zero.filter(|i| *i < n) {
                            input[i] = F::ZERO;
                        }
                        let expected = prefix(&input, initial);
                        prefix_product_in_place(&mut input, initial);
                        assert_eq!(input, expected, "n={n} threads={threads} zero={zero:?}");
                    }
                }
            }
            for (n, bf) in [(1, 0), (17, 0), (8192, 0), (16384, 6)] {
                let beta = F::from(7);
                let gamma = F::from(13);
                let mut a: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
                let mut s = a.clone();
                let mut pa = a.clone();
                let ps = s.clone();
                if n > 2049 {
                    // Zero numerator and zero denominator on distinct rows.
                    a[2047] = -beta;
                    s[2048] = -gamma;
                    pa[2049] = -beta;
                }
                let factors: Vec<_> = (0..n)
                    .map(|i| {
                        let denominator = (beta + pa[i]) * (gamma + ps[i]);
                        denominator.invert().unwrap_or(F::ZERO) * (a[i] + beta) * (s[i] + gamma)
                    })
                    .collect();
                let mut expected = prefix(&factors, F::ONE);
                let mut reference_rng = ChaCha20Rng::from_seed([94; 32]);
                for value in &mut expected[n - bf..] {
                    *value = F::random(&mut reference_rng);
                }
                let mut actual_rng = ChaCha20Rng::from_seed([94; 32]);
                let actual = lookup_product(&a, &s, &pa, &ps, beta, gamma, n, bf, &mut actual_rng);
                assert_eq!(actual, expected);
                assert_eq!(actual_rng.next_u64(), reference_rng.next_u64());

                let columns = [
                    Column {
                        kind: Kind::Advice { phase: 0 },
                        index: 0,
                    },
                    Column {
                        kind: Kind::Fixed,
                        index: 0,
                    },
                    Column {
                        kind: Kind::Instance,
                        index: 0,
                    },
                ];
                let values = [&a, &s, &ps];
                let mut permutations = vec![pa.clone(), pa.clone(), pa.clone()];
                if n > 2049 {
                    permutations[0][2048] = (-gamma - a[2048]) * beta.invert().unwrap();
                }
                let omega = F::from(19);
                for initial in [F::ZERO, F::from(23)] {
                    let initial_delta = F::from(29);
                    let factors: Vec<_> = (0..n)
                        .map(|i| {
                            let denominator =
                                columns.iter().enumerate().fold(F::ONE, |p, (j, _)| {
                                    p * (beta * permutations[j][i] + gamma + values[j][i])
                                });
                            let mut delta = initial_delta * omega.pow_vartime([i as u64]);
                            values.iter().fold(
                                denominator.invert().unwrap_or(F::ZERO),
                                |p, column| {
                                    let result = p * (delta * beta + gamma + column[i]);
                                    delta *= F::DELTA;
                                    result
                                },
                            )
                        })
                        .collect();
                    let mut expected = prefix(&factors, initial);
                    let mut reference_rng = ChaCha20Rng::from_seed([95; 32]);
                    for value in &mut expected[n - bf..] {
                        *value = F::random(&mut reference_rng);
                    }
                    let mut actual_rng = ChaCha20Rng::from_seed([95; 32]);
                    let mut delta = initial_delta;
                    let actual = permutation_product(
                        &columns,
                        &permutations,
                        &[s.clone()],
                        &[a.clone()],
                        std::slice::from_ref(&ps),
                        beta,
                        gamma,
                        omega,
                        &mut delta,
                        initial,
                        n,
                        bf,
                        &mut actual_rng,
                    );
                    assert_eq!(actual, expected);
                    assert_eq!(delta, initial_delta * F::DELTA.pow_vartime([3]));
                    assert_eq!(actual_rng.next_u64(), reference_rng.next_u64());
                }
            }
        });
    }
}

#[test]
fn products_v1() {
    check::<midnight_curves_v1::Fq>();
}

#[test]
fn products_v2() {
    check::<midnight_curves::Fq>();
}
