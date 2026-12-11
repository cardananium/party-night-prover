//! The three deployed circuits through the sorted Metal backend: bytes == the dated
//! goldens of pnp-conformance, the shipped verifier key accepts,
//! and the kernels did the work.
//!
//! Skips by name without the zk-params artefacts under PNP_ALLOW_NO_ARTEFACTS;
//! without a device it skips under PNP_ALLOW_NO_GPU and fails otherwise.
//! Mutation check: with `CpuBackend` substituted the `call_counts` assertion
//! fails (zero calls through the kernels), so the test cannot pass on the
//! fallback. One test in its own file: the backend slot is process-global.
#![cfg(target_vendor = "apple")]
use pnp_conformance::deployed::{deployed_proof, goldens, sha256_hex, CIRCUITS};
use pnp_metal::sorted::SortedBackend;

const SEED: u8 = 42;

#[test]
fn the_deployed_circuits_prove_through_the_sorted_backend_byte_identically() {
    let backend = match SortedBackend::new().map(|b| b.with_min_points(0)) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let backend: &'static SortedBackend = Box::leak(Box::new(backend));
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
            "{loc}: proof bytes differ from goldens/deployed.txt through the sorted Metal backend"
        );
        assert!(p.accepted, "{loc}: the shipped verifier rejected the proof");
        let (on_gpu, on_cpu, recovered) = backend.call_counts();
        eprintln!("{loc}: k={} {} bytes == golden, accepted; {on_gpu} MSMs on the GPU, {on_cpu} on the CPU, {recovered} recovered", p.k, bytes.len());
        assert!(
            on_gpu >= 20,
            "{loc}: expected the GPU to have done the work; {on_gpu} GPU calls"
        );
        assert_eq!(
            recovered, 0,
            "{loc}: {recovered} GPU call(s) were answered on the CPU"
        );
    }
}
