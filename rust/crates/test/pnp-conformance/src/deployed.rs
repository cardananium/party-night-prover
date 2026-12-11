//! The deployed circuits as a fixture.
//!
//! Three circuits the network runs — zswap/spend k=15, zswap/output k=14,
//! dust/spend k=13 — proved on the 0.7.1 line through our prover, from
//! preimages pinned by `fixtures/deployed/manifest.txt` and keys from the
//! proof server's cache, against pinned hashes in `goldens/deployed.txt`.
//! Every later gate that runs a deployed circuit through a GPU backend or the
//! FFI compares with these, not with "the CPU run of the same helper".
//!
//! The preimages are Midnight-derived and not in the repository: the ledger's
//! own recipes (`pnp_workload::tx::deployed_preimages`) make them in the
//! fixture cache (`ci/fetch-fixtures.sh`), and `pnp_workload::deployed` reads
//! them from there (or from a build that embedded them). This module does not
//! depend on the ledger.

use std::path::PathBuf;

/// `(key location, fixture name)` for the three circuits.
pub const CIRCUITS: [(&str, &str); 3] = pnp_workload::deployed::CIRCUITS;

/// `goldens/deployed.txt`.
pub fn goldens_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("goldens")
        .join("deployed.txt")
}

/// One deployed proof.
#[derive(Debug)]
pub struct DeployedProof {
    /// The key location.
    pub loc: &'static str,
    /// log2 rows.
    pub k: u32,
    /// The proof bytes, or the prover's error for a broken witness.
    pub bytes: Result<Vec<u8>, String>,
    /// Whether the shipped verifier key accepts them.
    pub accepted: bool,
}

/// Prove `loc` from its fixture with the 32-byte seed `[seed; 32]`, through
/// our prover on the 0.7.1 line (class-major quotient), and verify with the
/// shipped key. `flip = Some(i)` corrupts memory cell `i` of the witness first
/// (the negative control). `None` when the key material is absent and
/// `PNP_ALLOW_NO_ARTEFACTS` is set — the skip is printed by name; a panic
/// without the variable — and when the preimage is not in the fixture cache
/// (the fixture rule: a skip, or a panic under `PNP_REQUIRE_FIXTURES`).
pub fn deployed_proof(loc: &'static str, seed: u8, flip: Option<usize>) -> Option<DeployedProof> {
    // One path for the gate and the FFI: pnp-workload's `Deployed`, which
    // reads the preimage from the fixture cache (or a build that embedded it).
    use pnp_workload::deployed::{Deployed, PrepareError};
    let mut d = match Deployed::prepare(loc) {
        Ok(d) => d,
        Err(PrepareError::MissingArtefacts(_))
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
        {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            return None;
        }
        Err(PrepareError::MissingFixture(_)) => return None,
        Err(e) => panic!("{e}"),
    };
    if let Some(i) = flip {
        d.flip_memory(i);
    }
    let k = d.k;
    let bytes = d.prove(seed);
    let accepted = match &bytes {
        Ok(b) => d.verify(b),
        Err(_) => false,
    };
    Some(DeployedProof {
        loc,
        k,
        bytes,
        accepted,
    })
}

/// Hex SHA-256 of proof bytes, the form `goldens/deployed.txt` records.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    crate::hex(&Sha256::digest(bytes))
}

/// The golden hashes: `(loc, seed, sha256 hex)` per line, `#` comments.
/// Empty when the file does not exist yet (`PNP_UPDATE_GOLDEN=1` records it).
pub fn goldens() -> Vec<(String, u8, String)> {
    let Ok(text) = std::fs::read_to_string(goldens_path()) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut it = l.split_whitespace();
            (
                it.next().unwrap().to_string(),
                it.next().unwrap().parse().unwrap(),
                it.next().unwrap().to_string(),
            )
        })
        .collect()
}
