//! The only test that answers the question the project exists to answer.
//!
//! Agreeing with the CPU backend on a census of MSM shapes is necessary. It is
//! not sufficient: what has to be true is that a proof generated with this
//! backend installed is **byte-identical** to one generated without it. Anything
//! less and the network rejects it, or — worse — accepts a proof of something
//! else.
//!
//! One test in its own file, because the backend slot is process-global.
//!
//! This is the same test `pnp-metal` runs, deliberately: a second real backend
//! is what proves `MsmBackend` is an abstraction rather than a shape traced
//! around the CPU implementation, and the two crates therefore have to be held
//! to the identical statement.

#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

use pnp_vulkan::{Config, VulkanBackend};

#[test]
fn a_proof_computed_on_the_gpu_is_byte_identical() {
    const WITNESS: u32 = 24;
    const SEED: u64 = 20260816;

    for (k, v, _) in pnp_vulkan::recommended_env() {
        // SAFETY: single-threaded, before any device is created.
        unsafe { std::env::set_var(k, v) };
    }

    // First on the CPU default, with nothing installed.
    let cpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");

    let gpu_backend = match VulkanBackend::with_config(Config::default()) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };

    // Every MSM on the GPU, including the small ones a threshold would divert —
    // otherwise this would mostly re-test blst. `min_points` is already zero by
    // default here, unlike `pnp-metal`, because this crate quotes no crossover.
    //
    // Leaked and installed by reference so the call counts stay readable after
    // the seam has taken ownership.
    let gpu_backend: &'static VulkanBackend = Box::leak(Box::new(gpu_backend));
    pnp_accel::set_backend(Box::new(gpu_backend))
        .unwrap_or_else(|_| panic!("a backend was already installed"));
    assert_eq!(pnp_accel::backend().name(), "vulkan-sorted-bucket");

    // Installing *after* a proof has already run is the point of the test and
    // used to be impossible: the seam latched the CPU default on first use, so
    // no accelerator could ever be installed by a process that had proved or
    // generated keys. See `pnp-accel/tests/backend_install.rs`.
    let gpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");

    // Without these the test would pass on a machine where the GPU never ran,
    // or where it ran, lost the device and quietly finished on the CPU — which
    // is exactly what `MsmBackend::msm_g1` is built to do, and exactly what
    // would make this comparison CPU-against-CPU.
    let (on_gpu, on_cpu, recovered) = gpu_backend.call_counts();
    // Printed, not just asserted: "the GPU did the work" is the claim this test
    // rests on, and a reader should be able to see the number rather than infer
    // it from the absence of a panic.
    println!(
        "proof of a {WITNESS}-byte witness: {on_gpu} MSMs on the GPU, {on_cpu} on \
         the CPU, {recovered} recovered; hash {gpu}"
    );
    assert!(
        on_gpu >= 60,
        "expected the GPU to have done the work; it saw {on_gpu} calls \
         ({on_cpu} on the CPU, {recovered} recovered from a device loss)"
    );
    assert!(
        !gpu_backend.is_dead(),
        "the device was lost during the proof and {recovered} call(s) finished \
         on the CPU; this comparison proves nothing"
    );

    assert_eq!(
        cpu, gpu,
        "the Vulkan backend changed the proof bytes: cpu={cpu} gpu={gpu}"
    );
}
