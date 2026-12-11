//! The algebraic identity the class-major quotient evaluation rests on.
//!
//! The class-major quotient evaluates one residue class of the extended
//! domain at a time, holding `n` values per column instead of `c*n`. That is
//! only sound if a class really can be built on its own and agrees exactly with
//! the corresponding slice of the full extended domain.
//!
//! This test pins that identity without touching the prover: if it
//! fails, the memory plan is wrong and should be abandoned rather than debugged
//! downstream, and finding that out costs twenty lines instead of a week.

use ff::Field;
use midnight_curves::Fq;
use pnp_domain::Domain;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

#[test]
fn a_class_matches_its_slice_of_the_extended_domain() {
    let mut rng = ChaCha8Rng::seed_from_u64(11);

    for k in [3u32, 5, 8] {
        for j in [2u32, 3, 4, 6] {
            let domain = Domain::<Fq>::new(j, k);
            let n = 1usize << k;
            let c = domain.extended_classes();
            assert_eq!(c * n, domain.extended_len(), "k={k} j={j}: class count");

            let coeffs: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
            let extended = domain.coeff_to_extended(coeffs.clone());

            let mut class = vec![Fq::ZERO; n];
            for s in 0..c {
                domain.coeff_to_class_into(&coeffs, s, &mut class);
                for t in 0..n {
                    assert_eq!(
                        class[t],
                        extended[s + c * t],
                        "k={k} j={j}: class {s} row {t} disagrees with the extended domain"
                    );
                }
            }
        }
    }
}

#[test]
fn class_zero_is_the_plain_coset() {
    let mut rng = ChaCha8Rng::seed_from_u64(12);
    let domain = Domain::<Fq>::new(4, 6);
    let n = 1usize << 6;

    let coeffs: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let mut class = vec![Fq::ZERO; n];
    domain.coeff_to_class_into(&coeffs, 0, &mut class);

    let extended = domain.coeff_to_extended(coeffs);
    let c = domain.extended_classes();
    for t in 0..n {
        assert_eq!(class[t], extended[c * t]);
    }
}

#[test]
fn rotations_stay_inside_their_residue_class() {
    use pnp_prover::core::rotation_idx;

    for k in [3u32, 6] {
        for log_c in [1u32, 2, 3] {
            let n = 1usize << k;
            let c = 1usize << log_c;
            let big = (c * n) as i32;
            let rot_scale = c as i32;

            for s in 0..c {
                for t in 0..n {
                    let idx = s + c * t;
                    for rot in [-9i32, -2, -1, 0, 1, 2, 7, 13] {
                        let moved = rotation_idx(idx, rot, rot_scale, big);
                        assert_eq!(
                            moved % c,
                            s,
                            "k={k} c={c}: rotation {rot} moved index {idx} out of class {s}"
                        );
                        let expect_t = (t as i64 + rot as i64).rem_euclid(n as i64) as usize;
                        assert_eq!(moved, s + c * expect_t, "row mapping wrong");
                    }
                }
            }
        }
    }
}
