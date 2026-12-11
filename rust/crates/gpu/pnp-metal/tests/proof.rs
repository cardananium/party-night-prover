//! The only test that answers the question the project exists to answer.
//!
//! Agreeing with the CPU backend on a census of MSM shapes is necessary. It is
//! not sufficient: what has to be true is that a proof generated with the GPU
//! backend installed is **byte-identical** to one generated without it. Anything
//! less and the network rejects it, or — worse — accepts a proof of something
//! else.
//!
//! One test in its own file, because the backend slot is process-global.

#![cfg(target_vendor = "apple")]

use pnp_metal::MetalBackend;

#[test]
fn a_proof_computed_on_the_gpu_is_byte_identical() {
    const WITNESS: u32 = 24;
    const SEED: u64 = 20260816;

    // First on the CPU default, with nothing installed.
    let cpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");

    let gpu_backend = match MetalBackend::new() {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };

    // Every MSM on the GPU, including the small ones the threshold would
    // normally divert — otherwise this would mostly re-test blst.
    //
    // Leaked and installed by reference so the call counts stay readable after
    // the seam has taken ownership.
    let gpu_backend: &'static MetalBackend = Box::leak(Box::new(gpu_backend.with_min_points(0)));
    pnp_accel::set_backend(Box::new(gpu_backend))
        .unwrap_or_else(|_| panic!("a backend was already installed"));
    assert_eq!(pnp_accel::backend().name(), "metal-bucket");

    // Installing *after* a proof has already run is the point of the test and
    // used to be impossible: the seam latched the CPU default on first use, so
    // no accelerator could ever be installed by a process that had proved or
    // generated keys. See `pnp-accel/tests/backend_install.rs`.
    let gpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");

    // Without this the test would pass on a machine where the GPU never ran.
    let (on_gpu, on_cpu) = gpu_backend.call_counts();
    assert!(
        on_gpu >= 60,
        "expected the GPU to have done the work; it saw {on_gpu} calls ({on_cpu} on the CPU)"
    );

    assert_eq!(
        cpu, gpu,
        "the GPU backend changed the proof bytes: cpu={cpu} gpu={gpu}"
    );
}
