//! Shared harness: the SRS from the proof server's cache, downsized on demand
//! — or, under `PNP_ALLOW_NO_ARTEFACTS`, an SRS the harness invents.

use std::{fs::File, io::BufReader, sync::Arc};

use midnight_transient_crypto::proofs::{
    ParamsProver, ParamsProverProvider, ParamsVerifier, PARAMS_VERIFIER,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// Serves `bls_midnight_2p<k>` from `~/.cache/midnight/zk-params` (or
/// `MIDNIGHT_PP`). The cache holds k=13..16; a smaller k is served by reading
/// 2^13 and downsizing, which is what the proof server would do too.
///
/// Without the file, and with `PNP_ALLOW_NO_ARTEFACTS` set, it serves an
/// invented SRS instead (`Srs::unsafe_setup`, fixed seed) and says so once:
/// the micro gates then check our witness, keygen, prover and verifier
/// against each other on parameters that are not the network's — still a
/// gate on the code, no longer on agreement with the network. Without the
/// variable the absence is the hard failure it always was.
pub struct CacheParams;

fn cache_file(k: u8) -> std::path::PathBuf {
    pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))
}

fn allow_invented() -> bool {
    std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some()
}

/// The invented SRS at `k`, the same one every call, in the published file
/// format — which is how both the prover and the verifier parameters are
/// read from it, the way the proof server reads the network's.
fn invented_bytes(k: u32) -> Vec<u8> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        eprintln!(
            "SKIPPING agreement with the network's parameters: {} is absent and PNP_ALLOW_NO_ARTEFACTS is set; \
             an invented SRS serves the micro gates",
            cache_file(13).display()
        );
    });
    let srs = pnp_keygen::v1::Srs::unsafe_setup(k, ChaCha20Rng::from_seed([42; 32]));
    let mut bytes = Vec::new();
    srs.write(
        &mut bytes,
        midnight_proofs_v1::utils::SerdeFormat::RawBytesUnchecked,
    )
    .expect("in-memory write");
    bytes
}

fn invented(k: u32) -> ParamsProver {
    ParamsProver::read(&invented_bytes(k)[..]).expect("our own SRS format")
}

/// The verifier parameters that match what [`CacheParams`] serves.
#[allow(dead_code)] // each test binary includes this module; not all of them verify
pub fn verifier() -> ParamsVerifier {
    if cache_file(13).exists() || !allow_invented() {
        PARAMS_VERIFIER.clone()
    } else {
        ParamsVerifier::read(&invented_bytes(13)[..]).expect("our own SRS format")
    }
}

impl ParamsProverProvider for CacheParams {
    async fn get_params(&self, k: u8) -> std::io::Result<ParamsProver> {
        let have = k.max(13);
        let path = cache_file(have);
        let p = match File::open(&path) {
            Ok(f) => ParamsProver::read(BufReader::new(f))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_invented() => {
                invented(have as u32)
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{}: {e}", path.display()),
                ))
            }
        };
        if have == k {
            return Ok(p);
        }
        let mut inner = Arc::try_unwrap(p.0).expect("fresh Arc");
        inner.downsize(k as u32);
        Ok(ParamsProver(Arc::new(inner)))
    }
}

pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    pollster::block_on(f)
}

/// Prove directly from our witness on the retained 0.7 line. ZKIR 2.2's
/// inherent `prove_unchecked` uses the new 0.8 line, so the legacy regression
/// gates call the same public stdlib entry point explicitly.
#[allow(dead_code)]
pub async fn prove_unchecked(
    ir: &midnight_zkir::IrSource,
    rng: impl rand::Rng + rand::CryptoRng,
    params: &impl ParamsProverProvider,
    pk: midnight_transient_crypto::proofs::ProverKey<midnight_zkir::IrSource>,
    preprocessed: pnp_zkir_vm::Preprocessed,
) -> anyhow::Result<midnight_transient_crypto::proofs::Proof> {
    use midnight_transient_crypto::proofs::{Proof, TranscriptHash};
    let key = pk
        .init()
        .map_err(|_| anyhow::anyhow!("could not initialize prover key"))?;
    let params = params.get_params(key.k()).await?;
    let pis = preprocessed.pis.clone();
    let proof = midnight_zk_stdlib_v1::prove::<_, TranscriptHash>(
        params.as_ref(),
        &key,
        ir,
        &pis,
        preprocessed,
        rng,
    )?;
    Ok(Proof(proof))
}
