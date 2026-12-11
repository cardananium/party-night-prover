//! The 2-D workgroup fold, forced.
//!
//! WebGPU's default `maxComputeWorkgroupsPerDimension` is **65535** — the same
//! number Vulkan mandates as a floor — and this crate exceeds it at sizes its own
//! suite runs. `lib.rs`'s
//! `the_suites_own_sizes_exceed_the_default_workgroup_limit` is the arithmetic
//! and needs no device; this is the fold actually running.
//!
//! The device this file happens to run on almost certainly reports a limit large
//! enough that the fold never triggers, which would make the folded path dead
//! code on every machine in CI — and dead code is where defects live. So the
//! limit is forced down, on whatever device is present, and the *same* MSM is
//! computed at a limit that forces folding and at one that does not. If those
//! two disagree, `pnp_gid` is wrong.
//!
//! This is `pnp-vulkan`'s unchecked-grid-limit defect as a test, inherited
//! rather than rediscovered: that crate shipped a prototype that computed
//! `threads.div_ceil(local_size)` and dispatched it with no clamp, which is
//! undefined behaviour past the limit and in practice a hang or silently
//! missing output.

#![cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
))]

use pnp_accel::MsmBackend;
use pnp_webgpu::{Config, WebgpuBackend};

fn backend() -> Option<WebgpuBackend> {
    match WebgpuBackend::with_config(Config::default()) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

fn setup(n: usize) -> (Vec<midnight_curves::Fq>, Vec<midnight_curves::G1Affine>) {
    use ff::Field;
    use group::{Curve, Group};
    use midnight_curves::{Fq, G1Affine, G1Projective};
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(4242);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let mut cur = G1Projective::generator();
    let mut bases: Vec<G1Affine> = Vec::with_capacity(n);
    for _ in 0..n {
        bases.push(cur.to_affine());
        cur = cur.double() + G1Projective::generator();
    }
    (scalars, bases)
}

/// How low the forced limit may go, and why it is not zero.
///
/// The sub-task dispatch is **indirect** — its grid is written by the GPU — so
/// the host cannot fold it and must instead bound it: at `n` points and the
/// default window there are at most `smax` sub-tasks, which is
/// `ceil(smax / 64)` workgroups. Forcing the limit below that is not a fold
/// test, it is a request the backend must refuse, and
/// `an_impossible_grid_is_an_error_and_not_a_hang` is where that refusal is
/// pinned. So the limits swept here are chosen to be **above** the indirect
/// floor and **below** the direct dispatches' need, which is the only band in
/// which the fold is what is being exercised.
///
/// Getting this wrong is how this test first failed: forcing 64 at n = 4 096
/// needs 97 workgroups for the sub-tasks, and the backend said so.
fn indirect_floor(n: usize) -> u32 {
    let cfg = Config::default();
    let pairs = n as u64 * cfg.nwindows() as u64;
    let smax = (cfg.m() as u64).min(pairs) + pairs / 64 + 1;
    smax.div_ceil(64) as u32
}

#[test]
fn folding_the_grid_does_not_change_the_answer() {
    let Some(b) = backend() else { return };

    // 4096 points at the default 8-bit signed window is 32 windows, so 131 072
    // (point, window) pairs and 2 048 workgroups. Forcing the limit to 1 024
    // makes that a 1 024 x 2 grid, which is the fold; 128 makes it 128 x 16.
    let (scalars, bases) = setup(4096);
    let unfolded = b.msm_g1(&scalars, &bases);
    let floor = indirect_floor(4096);
    assert!(
        floor < 1024,
        "the indirect floor {floor} leaves no band to sweep"
    );

    for limit in [1024u32, 512, 256, 128] {
        assert!(
            limit >= floor,
            "a forced limit of {limit} is below the indirect sub-task floor \
             {floor}; that is a refusal test, not a fold test"
        );
        b.force_max_groups(limit);
        assert_eq!(
            b.max_groups(),
            limit,
            "the forced limit did not take effect"
        );
        let folded = b.msm_g1(&scalars, &bases);
        assert_eq!(
            folded, unfolded,
            "folding the grid at maxComputeWorkgroupsPerDimension={limit} changed the answer"
        );
    }
    b.force_max_groups(0);
}

/// The fold has to survive a size that is not a multiple of anything.
///
/// The y extent overshoots the thread count whenever `groups` is not a multiple
/// of the forced limit, so every kernel's `if (gid >= total) return` is load
/// bearing rather than defensive. 8191 is 2^13 - 1 and is one of the census's
/// real sizes.
#[test]
fn an_awkward_size_folds_correctly() {
    let Some(b) = backend() else { return };
    let (scalars, bases) = setup(8191);
    let unfolded = b.msm_g1(&scalars, &bases);
    let floor = indirect_floor(8191);
    for limit in [2048u32, 1000, 333, 129] {
        assert!(
            limit >= floor,
            "forced limit {limit} is below the indirect floor {floor}"
        );
        b.force_max_groups(limit);
        assert_eq!(
            b.msm_g1(&scalars, &bases),
            unfolded,
            "8191 points at a forced limit of {limit} disagreed"
        );
    }
    b.force_max_groups(0);
}

/// Past the point where even a 2-D fold cannot help, the backend must refuse
/// rather than dispatch something undefined.
#[test]
fn an_impossible_grid_is_an_error_and_not_a_hang() {
    let Some(b) = backend() else { return };
    let (scalars, bases) = setup(4096);
    // 2 048 workgroups cannot be folded into a 2 x 2 grid.
    b.force_max_groups(2);
    let e = b
        .try_msm(&scalars, &bases)
        .expect_err("should have refused");
    let msg = e.to_string();
    assert!(
        msg.contains("maxComputeWorkgroupsPerDimension"),
        "the refusal should name the limit; it said: {msg}"
    );
    b.force_max_groups(0);
    // And the backend is still usable afterwards: a refusal is not a death.
    assert!(!b.is_dead());
    let _ = b.msm_g1(&scalars, &bases);
}
