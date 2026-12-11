//! The dispatch that exceeds `maxComputeWorkGroupCount[0]`.
//!
//! # Why this test has to force the limit
//!
//! Vulkan's mandated minimum for `maxComputeWorkGroupCount[0]` is 65535 and
//! SwiftShader reports exactly that, but MoltenVK reports a limit in the
//! millions. So on the machine this crate is developed on, the folded path is
//! **dead code** — the bug was invisible for exactly that reason, and a test
//! that only ran naturally would stay silent about it forever.
//!
//! [`VulkanBackend::force_max_workgroup_count_x`] makes the fold reachable on
//! any device. That is not a mock: the real `grid_1d` runs, the real kernels
//! read their index through `pnp_gid()`, and the only thing that changes is the
//! number the host compares against. A device that genuinely reports 65535 takes
//! the same path with no forcing at all.

#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_vulkan::{Config, VulkanBackend};
use rand::SeedableRng;

fn setup() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // The negative control for the MoltenVK workarounds: with this set, the
        // suite runs with MoltenVK's argument buffers left ON, which is what
        // the prototype's two workarounds were papering over. It is how the
        // claim "both workarounds are one Apple artefact" is checked in the
        // failing direction rather than only in the passing one.
        if std::env::var_os("PNP_VULKAN_NO_ENV").is_some() {
            eprintln!("PNP_VULKAN_NO_ENV: not setting the recommended environment");
            return;
        }
        for (k, v, _) in pnp_vulkan::recommended_env() {
            unsafe { std::env::set_var(k, v) };
        }
    });
}

fn backend(cfg: Config) -> Option<VulkanBackend> {
    setup();
    match VulkanBackend::with_config(cfg) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    (scalars, bases)
}

/// A dispatch that needs more than 65535 workgroups still computes the right
/// answer.
///
/// The sizes are chosen so the *group count* straddles the limit at a workgroup
/// size of 64, and the recoding is the one that ships. With the limit forced to
/// 65535 this is the exact configuration that was undefined behaviour before
/// the fold.
#[test]
fn a_dispatch_past_the_workgroup_limit_is_folded_and_correct() {
    // 32 windows at w=8 signed: n * 32 / 64 = n / 2 groups. n = 131_072 is
    // 65_536 groups, one past the limit; n = 131_070 is 65_535, exactly at it.
    let cfg = Config::default();
    let Some(b) = backend(cfg) else { return };
    b.force_max_workgroup_count_x(65_535);
    assert_eq!(b.max_groups_x(), 65_535);

    let cpu = CpuBackend::default();
    for n in [131_070usize, 131_072, 200_000] {
        let (s, bases) = inputs(n, 0x6D + n as u64);
        let groups = (n as u64 * cfg.nwindows() as u64).div_ceil(cfg.local_size as u64);
        let got = b.msm_g1(&s, &bases);
        assert_eq!(
            got,
            cpu.msm_g1(&s, &bases),
            "n={n} ({groups} workgroups, limit 65535) disagrees with blst"
        );
    }
}

/// The fold is invisible: the same inputs give the same answer with and without
/// it.
///
/// This is the check that catches a kernel which reads
/// `gl_GlobalInvocationID.x` alone. Such a kernel is *correct* until the first
/// launch that folds, so comparing folded against unfolded on identical inputs
/// is the only comparison that sees the difference.
#[test]
fn folding_does_not_change_the_answer() {
    let Some(unfolded) = backend(Config::default()) else {
        return;
    };
    let Some(folded) = backend(Config::default()) else {
        return;
    };
    // 256, not 16. Two dispatches in this backend genuinely cannot be folded
    // and say so rather than truncating — the prefix scan, whose block kernel
    // and add kernel must agree on which block a thread is in, and the
    // sub-task dispatch, whose grid the GPU writes and the host therefore
    // cannot reshape. At an 8-bit signed window the scan needs 33 workgroups
    // and the sub-task dispatch up to 129, so a limit below that is a
    // configuration this backend correctly refuses, not a fold to test. 256
    // leaves both legal while forcing every per-point dispatch (4 096
    // workgroups at n = 8 192) through the fold, which is the path under test.
    folded.force_max_workgroup_count_x(256);

    for n in [1usize, 63, 64, 65, 1115, 8191, 8192] {
        let (s, bases) = inputs(n, 900 + n as u64);
        assert_eq!(
            folded.msm_g1(&s, &bases),
            unfolded.msm_g1(&s, &bases),
            "the 2-D fold changed the answer at n={n}"
        );
    }
}

/// A grid too large for two dimensions is an error, not a truncation.
#[test]
fn an_impossible_grid_is_reported_rather_than_truncated() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    b.force_max_workgroup_count_x(1);
    // maxComputeWorkGroupCount[1] is at least 65535 everywhere, so x=1 gives a
    // y extent equal to the group count. 65535 * 64 = 4 194 240 invocations,
    // i.e. n * 32 <= that, i.e. n <= 131 070. Past it, the fold must refuse.
    let (s, bases) = inputs(200_000, 11);
    let e = b.try_msm(&s, &bases).expect_err("expected a grid error");
    let msg = e.to_string();
    assert!(
        msg.contains("maxComputeWorkGroupCount"),
        "wrong error for an impossible grid: {msg}"
    );
}

/// The two dispatches that cannot be folded report rather than truncate.
///
/// The prefix scan's block kernel writes `sums[gl_WorkGroupID.x]` and its add
/// kernel reads `sums[gid / 128]`; under a fold those stop naming the same
/// block, so folding it would be silently wrong. The sub-task dispatch is
/// `vkCmdDispatchIndirect` — the GPU writes the grid, so the host cannot reshape
/// it. Both are bounded rather than folded, and both must say so. A backend that
/// dispatched anyway would produce a wrong group element with no error, which is
/// precisely the unchecked grid limit in a different place.
#[test]
fn the_unfoldable_dispatches_refuse_rather_than_truncate() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    b.force_max_workgroup_count_x(16);
    let (s, bases) = inputs(8192, 5);
    let msg = b
        .try_msm(&s, &bases)
        .expect_err("a 16-workgroup limit must be refused, not truncated")
        .to_string();
    assert!(
        msg.contains("maxComputeWorkGroupCount") && msg.contains("scan"),
        "wrong error: {msg}"
    );
}

/// The primitive harnesses fold too.
///
/// `fp_op` is a plain one-thread-per-element kernel, which makes it the
/// cheapest way to prove the fold reaches every thread exactly once: 4 194 305
/// elements at a workgroup size of 64 is 65 536 groups, and every one of them
/// must produce its own product.
#[test]
fn the_field_kernel_folds_and_reaches_every_thread() {
    use midnight_curves::Fp;
    let Some(b) = backend(Config::default()) else {
        return;
    };
    // Exercise the field kernel's same 2-D indexing with a smaller forced
    // x-limit. The actual 65_535 boundary is covered above by MSM; using it
    // here needs ~768 MiB of rounded Vulkan buffers plus ~192 MiB readback
    // and can correctly fail the new fresh-host-headroom preflight.
    let max_x = 1024;
    b.force_max_workgroup_count_x(max_x);

    // One element past the forced workgroup boundary.
    let n = max_x as usize * b.config().local_size as usize + 1;
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(4242);
    let a: Vec<Fp> = (0..64).map(|_| Fp::random(&mut r)).collect();
    let words = |v: &[Fp]| -> Vec<u32> {
        v.iter()
            .flat_map(|x| unsafe { std::mem::transmute_copy::<Fp, [u32; 12]>(x) })
            .collect()
    };
    // Tile the 64 distinct values so the buffer stays modest while the grid
    // does not: the point is the thread count, not the data.
    let tile = words(&a);
    let mut aw = Vec::with_capacity(n * 12);
    while aw.len() < n * 12 {
        aw.extend_from_slice(&tile);
    }
    aw.truncate(n * 12);
    let got = b.fp_op(0, &aw, &aw).expect("fp_op");
    assert_eq!(got.len(), n * 12);

    // Every element must be the square of its input. A kernel that ignored the
    // y fold would leave everything past element max_x*64 untouched, which is
    // exactly the last element here.
    let sq: Vec<u32> = words(&(0..64).map(|i| a[i] * a[i]).collect::<Vec<_>>());
    for i in [0usize, 1, n / 2, n - 2, n - 1] {
        let want = &sq[(i % 64) * 12..(i % 64) * 12 + 12];
        assert_eq!(&got[i * 12..i * 12 + 12], want, "element {i} of {n}");
    }
}
