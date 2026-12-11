//! Exact native reduction on skewed scalars, fused jobs and resident streams.
//! The cases assert the fold depth and device counters, so CPU recovery or a
//! reduction that never ran cannot make this gate pass.
use ff::Field;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob, SliceBlocks};
use pnp_vulkan::{Config, VulkanBackend};
use rand::{Rng, SeedableRng};

fn backend(w: u32) -> VulkanBackend {
    for (key, value, _) in pnp_vulkan::recommended_env() {
        std::env::set_var(key, value);
    }
    VulkanBackend::with_config(Config {
        window_bits: w,
        // Chunker clamps zero to one millisecond. Keep the test's planned
        // three-level inputs in one submission, under the hard memory cap.
        budget_ms: 60_000,
        ..Config::default()
    })
    .expect("this gate requires a Vulkan device")
}

fn bases(n: usize) -> Vec<G1Affine> {
    let g = G1Projective::generator();
    let mut p = g;
    let mut ps: Vec<_> = (0..n)
        .map(|_| {
            p += g;
            p
        })
        .collect();
    if n > 3 {
        ps[1] = ps[0];
        ps[2] = -ps[0];
        ps[3] = G1Projective::identity();
    }
    let mut out = vec![G1Affine::from(G1Projective::identity()); n];
    G1Projective::batch_normalize(&ps, &mut out);
    out
}

#[test]
fn xyzz_and_fold_cover_exceptional_points_depths_alignments_and_thresholds() {
    let cpu = CpuBackend::default();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x58595a5a);
    for w in [4, 8] {
        let b = backend(w);
        // Two rows share a sub-task: force each exceptional XYZZ branch.
        let g = G1Projective::generator().to_affine();
        let ng = (-G1Projective::generator()).to_affine();
        let inf = G1Projective::identity().to_affine();
        for bs in [[g, g], [g, ng], [g, inf], [inf, g], [inf, inf]] {
            let s = [Fq::ONE; 2];
            b.reset_counts();
            assert_eq!(b.msm_g1(&s, &bs), cpu.msm_g1(&s, &bs));
            assert_eq!(b.call_counts(), (1, 0, 0));
        }

        // cap=1 places every alignment of a bucket's start in the global
        // partial array. Different lengths hit all three reduction levels.
        pnp_vulkan::fold::set_for_test(Some(1), Some(0));
        for (n, block, levels) in [(200usize, 150usize, 1), (1000, 700, 2), (5000, 4500, 3)] {
            assert_eq!(b.fold_plan(n).0, levels);
            let bs = bases(n);
            let c = Fq::random(&mut rng);
            let patterns = [
                vec![Fq::ONE; n],
                vec![c; n],
                (0..n).map(|_| Fq::random(&mut rng)).collect(),
                (0..n).map(|_| Fq::from(rng.gen::<u8>() as u64)).collect(),
            ];
            let expected: Vec<_> = patterns.iter().map(|s| cpu.msm_g1(s, &bs)).collect();
            for (s, want) in patterns.iter().zip(&expected) {
                b.reset_counts();
                assert_eq!(b.msm_g1(s, &bs), *want, "w={w}, n={n}: whole");
                assert_eq!(b.call_counts(), (1, 0, 0));
                b.reset_counts();
                assert_eq!(
                    b.msm_g1_blocks(&mut SliceBlocks::new(s, &bs, block)),
                    *want,
                    "w={w}, n={n}: stream"
                );
                assert_eq!(b.call_counts(), (1, 0, 0));
            }
            let jobs: Vec<_> = patterns
                .iter()
                .map(|s| MsmJob {
                    scalars: s,
                    bases: &bs,
                })
                .collect();
            b.reset_counts();
            let refusals = b.memory_stats().budget_refusals;
            assert_eq!(b.msm_g1_many(&jobs), expected, "w={w}, n={n}: fused");
            assert_eq!(b.call_counts().1, 0);
            assert_eq!(b.call_counts().2, 0);
            // One submission for the four — unless the host had no room for
            // the fused set at that moment (a quarter of a gigabyte of
            // partials at the 4-bit window with a sub-task a pair: under a
            // loaded machine's headroom it is refused, and each job goes
            // alone, which is four). A refused batch must not read as one here:
            // the count is the last job's own.
            if b.memory_stats().budget_refusals == refusals {
                assert_eq!(
                    b.last_phases().submissions,
                    1,
                    "fused GPU reduction ran in one submission"
                );
            } else {
                assert!(b.last_phases().submissions as usize >= jobs.len(), "refused for room: each job its own submission, or more where a job alone was refused too");
            }
        }
        // Fold and combine must agree about equality at the threshold.
        for threshold in [17usize, 64, 257] {
            pnp_vulkan::fold::set_for_test(Some(1), Some(threshold as u32));
            let n = 2 * threshold + 17;
            let bs = bases(n);
            assert!(b.fold_plan(n).0 > 0);
            for length in [threshold - 1, threshold, threshold + 1] {
                let s: Vec<_> = (0..n)
                    .map(|i| if i < length { Fq::ONE } else { Fq::ZERO })
                    .collect();
                b.reset_counts();
                assert_eq!(
                    b.msm_g1(&s, &bs),
                    cpu.msm_g1(&s, &bs),
                    "w={w}, threshold={threshold}, length={length}"
                );
                assert_eq!(b.call_counts(), (1, 0, 0));
            }
        }
        pnp_vulkan::fold::set_for_test(None, None);
    }
}
