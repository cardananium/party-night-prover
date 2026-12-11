//! Whole deployed proofs through the same canonical-word API the browser
//! agent uses. Every MSM result crosses the shared word encoding first.
#![cfg(not(target_arch = "wasm32"))]

use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{words, MsmBackend};
use pnp_conformance::deployed::{deployed_proof, goldens, sha256_hex, CIRCUITS};
use pnp_webgpu::{CanonicalMsm, WebgpuBackend};

struct RawBackend(WebgpuBackend);

impl MsmBackend for RawBackend {
    fn name(&self) -> &'static str {
        "webgpu-canonical-words"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        let sc = words::scalar_words(scalars);
        let input = CanonicalMsm::new(&sc, words::base_words(bases)).unwrap();
        pollster::block_on(self.0.msm_g1_words_async(input))
    }
}

#[test]
fn deployed_proof_bytes_match_through_raw_gpu_inputs() {
    let gpu = match WebgpuBackend::new() {
        Ok(gpu) => gpu,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("a real GPU is required: {e}"),
    };
    let backend: &'static RawBackend = Box::leak(Box::new(RawBackend(gpu)));
    pnp_accel::set_backend(Box::new(backend))
        .unwrap_or_else(|_| panic!("backend already installed"));
    let golden = goldens();
    for (loc, _) in CIRCUITS {
        backend.0.reset_counts();
        let Some(proof) = deployed_proof(loc, 42, None) else {
            continue;
        };
        let bytes = proof
            .bytes
            .as_ref()
            .unwrap_or_else(|e| panic!("{loc}: {e}"));
        let want = golden
            .iter()
            .find(|(l, seed, _)| l == loc && *seed == 42)
            .unwrap();
        assert_eq!(
            sha256_hex(bytes),
            want.2,
            "{loc}: raw path changed proof bytes"
        );
        assert!(proof.accepted, "{loc}: verifier rejected proof");
        let counts = backend.0.call_counts();
        assert!(counts.0 >= 20, "{loc}: not exercised on GPU: {counts:?}");
        assert_eq!((counts.2, counts.3), (0, 0), "{loc}: fallback hid an error");
        eprintln!(
            "{loc}: raw words, {} proof bytes == golden; counts {counts:?}",
            bytes.len()
        );
    }
}
