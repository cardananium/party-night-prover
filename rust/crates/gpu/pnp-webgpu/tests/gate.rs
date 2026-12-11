//! This backend against the census gate, and against a whole proof.
//!
//! `pnp_conformance::backend::check` supplies the shapes a real proof issues —
//! non-power-of-two sizes, thousands of scalars equal to one, zero scalars —
//! rather than the shapes that are convenient to generate. A backend that
//! agrees with blst on random inputs and disagrees here produces a proof the
//! network rejects, silently.
//!
//! The proof test is the one that matters and the one that is missing
//! elsewhere: agreeing on every MSM in a census is necessary and not
//! sufficient, because the census is a sample.

#![cfg(not(target_arch = "wasm32"))]

#[test]
fn the_census_gate() {
    let gpu = match pnp_webgpu::WebgpuBackend::new() {
        Ok(g) => g,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!(
            "{e}
set PNP_ALLOW_NO_GPU=1 to skip this test deliberately"
        ),
    };
    let failures = pnp_conformance::backend::check(&gpu, false);
    for f in &failures {
        eprintln!("{f:?}");
    }
    assert!(
        failures.is_empty(),
        "{} census cases disagree with blst",
        failures.len()
    );
}

#[test]
fn a_whole_proof_is_byte_identical() {
    let gpu = match pnp_webgpu::WebgpuBackend::new() {
        Ok(g) => g,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!(
            "{e}
set PNP_ALLOW_NO_GPU=1 to skip this test deliberately"
        ),
    };
    let want = pnp_conformance::proof_bytes(24, 7).expect("witness size 24");
    // A `&'static` so the counters are still readable after the registry owns
    // the backend — without them this test can pass by never touching the GPU,
    // which is the failure mode it exists to rule out.
    let gpu: &'static pnp_webgpu::WebgpuBackend = Box::leak(Box::new(gpu));
    assert!(
        pnp_accel::set_backend(Box::new(gpu)).is_ok(),
        "the accel slot was already claimed; run this test alone"
    );
    gpu.reset_counts();
    let got = pnp_conformance::proof_bytes(24, 7).expect("witness size 24");
    let (on_gpu, on_cpu, recovered, cancelled) = gpu.call_counts();
    eprintln!("MSMs: {on_gpu} on the GPU, {on_cpu} on the CPU fallback, {recovered} recovered, {cancelled} cancelled");
    assert!(
        on_gpu > 0,
        "every MSM in the proof went to the CPU fallback, so this test compared \
         blst with blst and would pass against a backend that is entirely wrong"
    );
    assert_eq!(
        pnp_conformance::hex(&sha2::Sha256::digest(&got)),
        pnp_conformance::hex(&sha2::Sha256::digest(&want)),
        "the proof through this backend is not the proof blst produces"
    );
}

use sha2::Digest;
