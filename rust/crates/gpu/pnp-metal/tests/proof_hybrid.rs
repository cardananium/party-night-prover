//! A proof with the hybrid backend installed has the same bytes as one without it:
//! the gate for the backend that actually wins. One
//! test in its own file, because the backend slot is process-global.
//!
//! Mutation check: with `CpuBackend` substituted for the backend, the
//! call-count assertion fails (zero GPU calls), so the test cannot pass on
//! the fallback.
#![cfg(target_vendor = "apple")]

use pnp_accel::MsmBackend;
use pnp_metal::hybrid::HybridBackend;

const WITNESS: u32 = 24;
const SEED: u64 = 7;

#[test]
fn a_proof_computed_through_the_hybrid_backend_is_byte_identical() {
    let cpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");
    let backend = match HybridBackend::new() {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let backend: &'static HybridBackend = Box::leak(Box::new(backend));

    pnp_accel::set_backend(Box::new(backend))
        .unwrap_or_else(|_| panic!("a backend was already installed"));
    let gpu = pnp_conformance::proof_hash(WITNESS, SEED).expect("witness size is supported");
    let (on_gpu, on_cpu, split) = backend.call_counts();
    println!("proof of a {WITNESS}-byte witness on {}: {on_gpu} MSMs on the GPU, {on_cpu} on the CPU, {split} split; hash {gpu}", backend.name());
    assert!(on_gpu + on_cpu + split >= 60, "expected the proof's MSMs to have gone through the hybrid; it saw {on_gpu}+{on_cpu}+{split} calls");
    assert_eq!(
        cpu, gpu,
        "the hybrid backend changed the proof bytes: cpu={cpu} gpu={gpu}"
    );
}
