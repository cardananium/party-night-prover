//! Both typed SRS entry points, ragged and empty inputs, and the uncached
//! projective fallback agree with independent single commitments.

macro_rules! check_line {
    ($name:ident, $keygen:path, $curves:ident) => {
        #[test]
        fn $name() {
            use ff::Field;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $curves::Fq;
            use $keygen as keygen;
            let mut rng = ChaCha20Rng::from_seed([74; 32]);
            let mut srs = keygen::Srs::unsafe_setup(8, &mut rng);
            let mut polys: Vec<Vec<_>> = [256, 256, 0, 17, 256, 256, 255, 256, 256]
                .into_iter()
                .map(|n| (0..n).map(|_| Fq::random(&mut rng)).collect())
                .collect();
            for (i, x) in polys[1].iter_mut().enumerate() {
                if i % 4 != 0 {
                    *x = Fq::ZERO;
                }
            }
            polys[5].fill(Fq::ZERO);
            let refs: Vec<_> = polys.iter().map(Vec::as_slice).collect();
            let coeff: Vec<_> = refs.iter().map(|p| srs.commit_coeff(p)).collect();
            let lagrange: Vec<_> = refs.iter().map(|p| srs.commit_lagrange(p)).collect();
            for cached in [true, false] {
                if !cached {
                    srs.g_affine.clear();
                    srs.g_lagrange_affine.clear();
                }
                assert_eq!(srs.commit_coeff_many(&refs), coeff);
                assert_eq!(srs.commit_lagrange_many(&refs), lagrange);
                assert!(srs.commit_coeff_many(&[]).is_empty());
                assert!(srs.commit_lagrange_many(&[]).is_empty());
            }
        }
    };
}

check_line!(batches_v1, pnp_keygen::v1, midnight_curves_v1);
check_line!(batches_v2, pnp_keygen::v2, midnight_curves);
