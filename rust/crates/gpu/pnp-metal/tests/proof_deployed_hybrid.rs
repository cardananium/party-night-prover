//! The three deployed circuits through the hybrid backend: bytes == the
//! dated goldens, the shipped verifier accepts, and every MSM
//! went through the hybrid's decision. What the decision was
//! is printed, not asserted: on this host the profile keeps k=13..15 calls
//! on the CPU, and the test's job is the bytes whichever way it decides.
//! Mutation check: with `CpuBackend` substituted the call-count assertion
//! fails (the hybrid saw no calls).
#![cfg(target_vendor = "apple")]

use pnp_conformance::deployed::{deployed_proof, goldens, sha256_hex, CIRCUITS};
use pnp_metal::hybrid::HybridBackend;

const SEED: u8 = 42;

#[test]
fn the_deployed_circuits_prove_through_the_hybrid_backend_byte_identically() {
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
    let golden = goldens();
    for (loc, _) in CIRCUITS {
        backend.reset_counts();
        let Some(p) = deployed_proof(loc, SEED, None) else {
            continue;
        };
        let bytes = p
            .bytes
            .as_ref()
            .unwrap_or_else(|e| panic!("{loc}: prover error: {e}"));
        let want = golden
            .iter()
            .find(|(l, s, _)| l == loc && *s == SEED)
            .map(|(_, _, h)| h.as_str())
            .unwrap_or_else(|| panic!("{loc}: no golden line"));
        assert_eq!(
            sha256_hex(bytes),
            want,
            "{loc}: proof bytes differ from goldens/deployed.txt through the hybrid backend"
        );
        assert!(p.accepted, "{loc}: the shipped verifier rejected the proof");
        let (gpu, cpu, split) = backend.call_counts();
        let (_, _, recovered) = backend.gpu().call_counts();
        eprintln!("{loc}: k={} {} bytes == golden, accepted; hybrid decided gpu={gpu} cpu={cpu} split={split}, plan at 32768: {:?}", p.k, bytes.len(), backend.plan_for(32768));
        assert!(
            gpu + cpu + split >= 20,
            "{loc}: expected the hybrid to have seen the proof's MSMs; {gpu}+{cpu}+{split}"
        );
        assert_eq!(
            recovered, 0,
            "{loc}: the GPU half recovered {recovered} call(s)"
        );
    }
}
