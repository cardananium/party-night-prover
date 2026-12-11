//! C9: our domain equals upstream's, on both lines, on random inputs.

use ff::Field;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

macro_rules! line {
    ($name:ident, $proofs:ident, $curves:ident, $ks:expr) => {
        #[test]
        fn $name() {
            use $proofs::poly::{EvaluationDomain, Rotation as UpRotation};
            type F = $curves::Fq;
            let mut rng = ChaCha20Rng::from_seed([3; 32]);
            for (j, k) in $ks {
                let up = EvaluationDomain::<F>::new(j, k);
                let ours = pnp_domain::Domain::<F>::new(j, k);
                assert_eq!(ours.k(), up.k());
                assert_eq!(ours.extended_k(), up.extended_k());
                assert_eq!(ours.extended_len(), up.extended_len());
                assert_eq!(ours.omega(), up.get_omega());
                assert_eq!(ours.omega_inv(), up.get_omega_inv());
                assert_eq!(ours.extended_omega(), up.get_extended_omega());
                assert_eq!(ours.quotient_poly_degree(), up.get_quotient_poly_degree());
                assert_eq!(
                    ours.pinned_debug(),
                    format!("{:?}", up.pinned()),
                    "pinned Debug form, k={k}"
                );
                for r in [-7, -1, 0, 1, 5] {
                    let x = F::random(&mut rng);
                    assert_eq!(
                        ours.rotate_omega(x, pnp_domain::Rotation(r)),
                        up.rotate_omega(x, UpRotation(r))
                    );
                }
                let x = F::random(&mut rng);
                let xn = x.pow_vartime([1u64 << k]);
                assert_eq!(ours.l_i_range(x, xn, -3..=3), up.l_i_range(x, xn, -3..=3));

                let n = 1usize << k;
                let v: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
                let c_up = up.lagrange_to_coeff(up.lagrange_from_vec(v.clone()))[..].to_vec();
                let c_ours = ours.lagrange_to_coeff(v.clone());
                assert!(c_up == c_ours, "lagrange_to_coeff k={k}");
                assert!(
                    up.coeff_to_lagrange(up.coeff_from_vec(c_up.clone()))[..].to_vec()
                        == ours.coeff_to_lagrange(c_ours.clone()),
                    "coeff_to_lagrange k={k}"
                );
                let e_up = up.coeff_to_extended(up.coeff_from_vec(c_up.clone()))[..].to_vec();
                let e_ours = ours.coeff_to_extended(c_ours.clone());
                assert!(e_up == e_ours, "coeff_to_extended k={k}");
                let mut d_up = up.empty_extended();
                d_up[..].copy_from_slice(&e_up);
                let d_up = up.divide_by_vanishing_poly(d_up);
                let mut d_ours = e_ours.clone();
                ours.divide_by_vanishing_poly(&mut d_ours);
                assert!(
                    d_up[..].to_vec() == d_ours,
                    "divide_by_vanishing_poly k={k}"
                );
                assert!(
                    up.extended_to_coeff(d_up) == ours.extended_to_coeff(d_ours),
                    "extended_to_coeff k={k}"
                );
                // The class transform has no upstream counterpart on the published
                // crate; it is pinned by the residue-class identity tests in
                // pnp-conformance and by the prover's byte-identity under ClassMajor.
            }
        }
    };
}

const KS: [(u32, u32); 9] = [
    (5, 13),
    (5, 14),
    (5, 15),
    (5, 16),
    (3, 17),
    (5, 18),
    (2, 19),
    (5, 20),
    (9, 13),
];
line!(
    agrees_with_upstream_0_8,
    midnight_proofs,
    midnight_curves,
    KS
);
line!(
    agrees_with_upstream_0_7,
    midnight_proofs_v1,
    midnight_curves_v1,
    KS
);

/// k in 21..=25 needs up to 4 GB per vector; run by hand:
/// `PNP_DOMAIN_MAX_K=25 cargo test --release -p pnp-domain -- --ignored`
/// (default 23).
#[test]
#[ignore]
fn agrees_with_upstream_large_k() {
    use midnight_proofs::poly::EvaluationDomain;
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([4; 32]);
    let max_k: u32 = std::env::var("PNP_DOMAIN_MAX_K")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(23);
    for k in 21..=max_k {
        let up = EvaluationDomain::<F>::new(5, k);
        let ours = pnp_domain::Domain::<F>::new(5, k);
        assert_eq!(ours.pinned_debug(), format!("{:?}", up.pinned()));
        let n = 1usize << k;
        let v: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
        let c_up = up.lagrange_to_coeff(up.lagrange_from_vec(v.clone()))[..].to_vec();
        let c_ours = ours.lagrange_to_coeff(v);
        assert!(c_up == c_ours, "k={k}");
        let e_up = up.coeff_to_extended(up.coeff_from_vec(c_up))[..].to_vec();
        let e_ours = ours.coeff_to_extended(c_ours);
        assert!(e_up == e_ours, "extended k={k}");
        eprintln!("k={k} ok");
    }
}
