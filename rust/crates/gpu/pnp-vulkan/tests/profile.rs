//! The blob set a device runs (`profile_for`): `fast` where the build has
//! it, the device reports `shaderInt64` and is not Apple's; the shipped set
//! otherwise, or on `PNP_VULKAN_PROFILE=default`; and whichever runs, the
//! element is blst's. Run with `--features fast-spirv` to see the choice.

use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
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

#[test]
fn the_profile_follows_the_device_and_the_environment() {
    let Some(b) = backend() else { return };
    let info = b.device_info();
    let have_fast = pnp_vulkan::variants().contains(&"fast");
    let expect = if have_fast && info.shader_int64 && info.vendor != "apple" {
        "fast"
    } else {
        "pristine"
    };
    assert_eq!(b.variant(), expect, "{info}");
    eprintln!(
        "device {}: profile {} (fast in build: {have_fast}, int64 {})",
        info.name,
        b.variant(),
        info.shader_int64
    );
    // The same element from both sets, against blst.
    let cpu = CpuBackend::default();
    let n = 20_000;
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(5);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let want = cpu.msm_g1(&scalars, &bases);
    assert_eq!(b.msm_g1(&scalars, &bases), want, "profile {}", b.variant());
    drop(b);
    // The environment can hold the shipped set, and asks for the fast one
    // only where the device can run it (process-wide: last in the test).
    std::env::set_var("PNP_VULKAN_PROFILE", "default");
    let d = VulkanBackend::new().expect("backend");
    assert_eq!(d.variant(), "pristine");
    assert_eq!(d.msm_g1(&scalars, &bases), want);
    drop(d);
    std::env::set_var("PNP_VULKAN_PROFILE", "fast");
    let f = VulkanBackend::new().expect("backend");
    assert_eq!(
        f.variant(),
        if have_fast && info.shader_int64 {
            "fast"
        } else {
            "pristine"
        }
    );
    assert_eq!(f.msm_g1(&scalars, &bases), want);
    std::env::remove_var("PNP_VULKAN_PROFILE");
}
