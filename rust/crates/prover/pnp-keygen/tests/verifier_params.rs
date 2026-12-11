//! The constant-size conversion preserves both verifier G2 points, including
//! SRS files whose generator is not the canonical group generator.

macro_rules! check_line {
    ($name:ident, $keygen:path, $curves:ident, $proofs:ident) => {
        mod $name {
            use group::Group;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $keygen as keygen;
            use $proofs::utils::SerdeFormat;

            #[test]
            fn same_verifier_with_no_g1_round_trip() {
                let mut srs = keygen::Srs::unsafe_setup(3, ChaCha20Rng::from_seed([31; 32]));
                for generator in [srs.g2, srs.g2.double(), $curves::G2Projective::identity()] {
                    srs.g2 = generator;
                    let expected = srs.to_params().verifier_params();
                    let actual = srs.verifier_params();
                    // Serialization alone would only compare s_g2. Debug also
                    // exposes the prepared negative generator, which must not
                    // silently revert to the canonical generator.
                    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
                    let mut a = Vec::new();
                    let mut b = Vec::new();
                    actual
                        .write(&mut a, SerdeFormat::RawBytesUnchecked)
                        .unwrap();
                    expected
                        .write(&mut b, SerdeFormat::RawBytesUnchecked)
                        .unwrap();
                    assert_eq!(a, b);
                }
                let before = format!("{:?}", srs.verifier_params());
                srs.g.clear();
                srs.g_affine.clear();
                srs.g_lagrange.clear();
                srs.g_lagrange_affine.clear();
                srs.k = 32;
                assert_eq!(before, format!("{:?}", srs.verifier_params()));
            }
        }
    };
}

check_line!(v1, pnp_keygen::v1, midnight_curves_v1, midnight_proofs_v1);
check_line!(v2, pnp_keygen::v2, midnight_curves, midnight_proofs);
