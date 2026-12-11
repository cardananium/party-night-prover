//! The typed streaming MSM, on both lines: the same element as the resident
//! entry points at every block size, through the typed casts and not only
//! the core's.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use rand::SeedableRng;

macro_rules! line_tests {
    ($name:ident, $accel:path, $curves:ident) => {
        mod $name {
            use super::*;
            use $accel as accel;
            use $curves::{Fq, G1Affine, G1Projective};

            fn setup(n: usize, zero_every: usize) -> (Vec<Fq>, Vec<G1Affine>) {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(31 + n as u64);
                let scalars: Vec<Fq> = (0..n)
                    .map(|i| {
                        if zero_every > 0 && i % zero_every == 0 {
                            Fq::ZERO
                        } else {
                            Fq::random(&mut rng)
                        }
                    })
                    .collect();
                let proj: Vec<G1Projective> =
                    (0..n).map(|_| G1Projective::random(&mut rng)).collect();
                let mut affine = vec![G1Affine::identity(); n];
                G1Projective::batch_normalize(&proj, &mut affine);
                (scalars, affine)
            }

            #[test]
            fn streamed_equals_resident_at_every_block_size() {
                for (n, zero_every) in [(1usize, 0usize), (700, 0), (4097, 3), (9000, 2)] {
                    let (scalars, bases) = setup(n, zero_every);
                    let whole = accel::msm_g1_cached_affine(&scalars, &bases);
                    let mut sizes: Vec<usize> =
                        (0..).map(|i| 1usize << i).take_while(|&b| b <= n).collect();
                    sizes.extend([n, 3, 1000]);
                    for block in sizes {
                        let mut src = accel::SliceBlocks::new(&scalars, &bases, block);
                        let streamed = accel::msm_g1_blocks(&mut src);
                        assert_eq!(streamed, whole, "n={n} block={block}");
                        assert_eq!(streamed.to_affine(), whole.to_affine());

                        let mut acc = G1Projective::identity();
                        let mut pos = 0;
                        while pos < n {
                            let end = (pos + block).min(n);
                            accel::msm_g1_block_into(
                                &mut acc,
                                &scalars[pos..end],
                                &bases[pos..end],
                            );
                            pos = end;
                        }
                        assert_eq!(acc, whole, "step: n={n} block={block}");
                    }
                    assert_eq!(
                        accel::count_zero_scalars(&scalars),
                        scalars.iter().filter(|s| s.is_zero_vartime()).count()
                    );
                }
            }

            #[test]
            fn many_over_one_base_block_equals_single_commitments() {
                let n = 3000;
                let (_, bases) = setup(n, 0);
                let polys: Vec<Vec<Fq>> = (0..4).map(|j| setup(n, j).0).collect();
                let wholes: Vec<G1Projective> = polys
                    .iter()
                    .map(|p| accel::msm_g1_cached_affine(p, &bases))
                    .collect();
                for block in [1usize, 256, 1024, n] {
                    let mut acc = vec![G1Projective::identity(); polys.len()];
                    let mut pos = 0;
                    while pos < n {
                        let end = (pos + block).min(n);
                        let jobs: Vec<accel::MsmJob<'_>> = polys
                            .iter()
                            .map(|p| accel::MsmJob {
                                scalars: &p[pos..end],
                                bases: &bases[pos..end],
                            })
                            .collect();
                        accel::msm_g1_block_many_into(&mut acc, &jobs);
                        pos = end;
                    }
                    assert_eq!(acc, wholes, "block={block}");
                }
            }
        }
    };
}

line_tests!(line_0_8, pnp_accel::v2, midnight_curves);
line_tests!(line_0_7, pnp_accel::v1, midnight_curves_v1);
