//! A commitment streamed in blocks (`msm_g1_blocks`) on the Vulkan
//! device: buckets kept on the device across blocks, one reduction at the
//! end, the same element as the whole slice at every block size; a zero
//! block and a one-point tail change nothing; the route is decided once,
//! on the announced length; the host reduction of the resident buckets is
//! the MSM. Mutation check (with `fault-injection`), last in the same test
//! because the variable is process-wide: `PNP_VULKAN_NO_STREAM=1` answers by
//! the per-block definition and counts one GPU call per block instead of one
//! per stream.

use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmBlocks, MsmJob, SliceBlocks};
use pnp_vulkan::VulkanBackend;
use rand::SeedableRng;

fn setup() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
}

fn backend() -> Option<VulkanBackend> {
    setup();
    match VulkanBackend::new() {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    }
}

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut aff = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut aff);
    ((0..n).map(|_| Fq::random(&mut r)).collect(), aff)
}

/// A source that will not say how long it is.
struct NoTotal<'a>(SliceBlocks<'a>);
impl MsmBlocks for NoTotal<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        self.0.next_block()
    }
}

#[test]
fn a_stream_is_the_whole_slice_at_every_block_size() {
    let Some(b) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 100_000; // a tail that is no block's multiple
    let (s, bs) = inputs(n, 1);
    let want = cpu.msm_g1(&s, &bs);
    for block in [4096usize, 16_384, 65_536, n] {
        b.reset_counts();
        let got = b.msm_g1_blocks(&mut SliceBlocks::new(&s, &bs, block));
        assert_eq!(got, want, "blocks of {block} disagree with blst");
        let (on_gpu, on_cpu, recovered) = b.call_counts();
        assert_eq!(
            (on_gpu, on_cpu, recovered),
            (1, 0, 0),
            "blocks of {block}: a device stream is one GPU call"
        );
    }
    // A zero block in the middle and a one-point tail.
    let (mut s2, bs2) = inputs(3 * 8192 + 1, 2);
    for x in &mut s2[8192..2 * 8192] {
        *x = Fq::ZERO;
    }
    let want2 = cpu.msm_g1(&s2, &bs2);
    assert_eq!(
        b.msm_g1_blocks(&mut SliceBlocks::new(&s2, &bs2, 8192)),
        want2
    );
    // Mutation check, last (under `fault-injection`, where the switch is
    // compiled in): the per-block definition answers the same element with
    // one GPU call per block.
    #[cfg(feature = "fault-injection")]
    {
        std::env::set_var("PNP_VULKAN_NO_STREAM", "1");
        b.reset_counts();
        let got = b.msm_g1_blocks(&mut SliceBlocks::new(&s, &bs, 16_384));
        assert_eq!(got, want);
        assert!(
            b.call_counts().0 > 1,
            "the definition is one call per block"
        );
        std::env::remove_var("PNP_VULKAN_NO_STREAM");
    }
}

#[test]
fn the_route_is_decided_once_on_the_announced_length() {
    let Some(b) = backend() else { return };
    let b = b.with_min_points(50_000);
    let cpu = CpuBackend::default();
    let (s, bs) = inputs(100_000, 3);
    let want = cpu.msm_g1(&s, &bs);
    // Blocks under the floor, the column announced as 100 000 rows: the
    // device, one call.
    b.reset_counts();
    assert_eq!(b.msm_g1_blocks(&mut SliceBlocks::new(&s, &bs, 4096)), want);
    assert_eq!(b.call_counts(), (1, 0, 0));
    // The same blocks from a source that will not say: the first block
    // stands in for the length and is under the floor — the CPU, once.
    b.reset_counts();
    assert_eq!(
        b.msm_g1_blocks(&mut NoTotal(SliceBlocks::new(&s, &bs, 4096))),
        want
    );
    assert_eq!(b.call_counts(), (0, 1, 0));
}
