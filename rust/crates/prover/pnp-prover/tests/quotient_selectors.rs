//! The class-local selector lifetime/indexing must preserve every numerator
//! row, including permutation set boundaries and lookup rotations. Random
//! polynomials keep those terms nonzero; a valid proof's zero numerator alone
//! would be a weaker differential test.

use ff::WithSmallOrderMulGroup;
use pnp_domain::{lagrange_selectors_class, lagrange_selectors_fft, Domain};
use pnp_ir::{Circuit, Column, Expr, Gate, Kind, Lookup, Rotation, Trash};
use pnp_prover::core::{
    numerator, numerator_class_major, ClassSelectors, LookupCosets, Numerator, NumeratorCoeff,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn check<F: WithSmallOrderMulGroup<3>>() {
    let mut rng = ChaCha20Rng::from_seed([91; 32]);
    for (degree, k, bf) in [(3, 4, 0), (5, 5, 5), (5, 11, 6)] {
        let domain = Domain::<F>::new(degree, k);
        let n = domain.n();
        let classes = domain.extended_classes();
        let advice = |column, rotation| Expr::Advice {
            query: 0,
            column,
            rotation: Rotation(rotation),
            phase: 0,
        };
        let fixed = |column| Expr::Fixed {
            query: 0,
            column,
            rotation: Rotation(0),
        };
        let cs = Circuit {
            num_fixed: 2,
            num_advice: 2,
            num_instance: 1,
            num_selectors: 0,
            num_challenges: 1,
            advice_phase: vec![0, 0],
            challenge_phase: vec![0],
            gates: vec![Gate {
                name: "rotations".into(),
                constraint_names: vec!["gate".into()],
                polys: vec![Expr::Product(
                    Box::new(advice(0, -1)),
                    Box::new(advice(1, 1)),
                )],
            }],
            advice_queries: vec![(0, Rotation(-1)), (1, Rotation(1))],
            instance_queries: vec![],
            fixed_queries: vec![(0, Rotation(0)), (1, Rotation(0))],
            // More than degree-2 columns: exercise the linkage between z sets.
            permutation_columns: vec![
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
                Column {
                    kind: Kind::Advice { phase: 0 },
                    index: 1,
                },
            ],
            lookups: vec![Lookup {
                name: "lookup".into(),
                inputs: vec![advice(0, 0), advice(1, -1)],
                tables: vec![fixed(0), fixed(1)],
            }],
            trashcans: vec![Trash {
                name: "trash".into(),
                selector: fixed(0),
                constraints: vec![advice(1, 1), Expr::Challenge { index: 0, phase: 0 }],
            }],
            constants: vec![],
            unblinded_advice: vec![],
            degree: degree as usize,
            blinding_factors: bf,
            minimum_rows: bf + 2,
        };
        let mut polys = |count| -> Vec<Vec<F>> {
            (0..count)
                .map(|_| (0..n).map(|_| F::random(&mut rng)).collect())
                .collect()
        };
        let fixed = polys(2);
        let advice = polys(2);
        let instance = polys(1);
        let permutations = polys(4);
        let products = polys(cs.permutation_columns.len().div_ceil(cs.degree - 2));
        let lookup = polys(3);
        let trash = polys(1);
        let challenges = [F::from(17)];
        let ext = |polys: &[Vec<F>]| -> Vec<Vec<F>> {
            polys
                .iter()
                .map(|p| domain.coeff_to_extended(p.clone()))
                .collect()
        };
        let fixed_ext = ext(&fixed);
        let advice_ext = ext(&advice);
        let instance_ext = ext(&instance);
        let permutations_ext = ext(&permutations);
        let products_ext = ext(&products);
        let lookup_ext = ext(&lookup);
        let trash_ext = ext(&trash);
        let selectors = lagrange_selectors_fft(&domain, bf);
        let lookup_cosets = [LookupCosets {
            product: &lookup_ext[0],
            permuted_input: &lookup_ext[1],
            permuted_table: &lookup_ext[2],
        }];
        let expected = numerator(&Numerator {
            circuit: &cs,
            fixed: &fixed_ext,
            advice: &advice_ext,
            instance: &instance_ext,
            challenges: &challenges,
            y: F::from(2),
            beta: F::from(3),
            gamma: F::from(5),
            theta: F::from(7),
            trash_challenge: F::from(11),
            permutation_products: &products_ext,
            permutation_cosets: &permutations_ext,
            lookups: &lookup_cosets,
            trashcans: &trash_ext,
            l0: &selectors[0],
            l_last: &selectors[1],
            l_active_row: &selectors[2],
            omega: domain.extended_omega(),
            g_coset: domain.g_coset(),
            rot_scale: classes as i32,
        });
        let lookup_refs = [(
            lookup[0].as_slice(),
            lookup[1].as_slice(),
            lookup[2].as_slice(),
        )];
        let inputs = NumeratorCoeff {
            circuit: &cs,
            fixed: &fixed,
            advice: &advice,
            instance: &instance,
            challenges: &challenges,
            y: F::from(2),
            beta: F::from(3),
            gamma: F::from(5),
            theta: F::from(7),
            trash_challenge: F::from(11),
            permutation_products: &products,
            permutation_polys: &permutations,
            lookups: &lookup_refs,
            trashcans: &trash,
            omega: domain.omega(),
            extended_omega: domain.extended_omega(),
            g_coset: domain.g_coset(),
            n,
            classes,
        };
        let transform = |coeffs: &[F], s, out: &mut [F]| domain.coeff_to_class_into(coeffs, s, out);
        let full = numerator_class_major(&inputs, transform, |_| {
            ClassSelectors::Extended([&selectors[0], &selectors[1], &selectors[2]])
        });
        assert_eq!(full, expected, "full selectors, degree={degree}, k={k}");
        let visited = std::cell::RefCell::new(Vec::new());
        let local = numerator_class_major(&inputs, transform, |s| {
            visited.borrow_mut().push(s);
            ClassSelectors::Local(lagrange_selectors_class(&domain, bf, s))
        });
        assert_eq!(visited.into_inner(), (0..classes).collect::<Vec<_>>());
        assert_eq!(local, expected, "local selectors, degree={degree}, k={k}");
    }
}

#[test]
fn every_numerator_term_matches_with_local_selectors_on_0_8() {
    check::<midnight_curves::Fq>();
}

#[test]
fn every_numerator_term_matches_with_local_selectors_on_0_7() {
    check::<midnight_curves_v1::Fq>();
}
