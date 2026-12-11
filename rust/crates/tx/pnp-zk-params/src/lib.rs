//! Where the zero-knowledge parameter cache lives, and a resolver over it.
//!
//! Midnight's proof server keeps the network's published artefacts in one
//! directory:
//!
//! * the structured reference string, `bls_midnight_2p<k>`;
//! * for every circuit, `<family>/<generation>/<circuit>.{prover,verifier,bzkir}`
//!   - the proving key, the verifying key and the circuit's IR, e.g.
//!     `zswap/9/spend.prover`.
//!
//! This crate is the one definition of that directory ([`cache_dir`]) and a
//! [`Resolver`] that reads circuit key material out of it ([`CacheResolver`]).
//! The directory rule follows the proof server's own and is kept in one place,
//! so that the fetcher, the transaction provider, the host bindings and the
//! tests all agree on where the artefacts are.
//!
//! The crate is a leaf on purpose: it depends only on Midnight's published
//! crates, so the prover's own test suites can use it without a dependency
//! cycle through the crates that fetch or install artefacts.

use std::{io, path::PathBuf};

use midnight_transient_crypto::proofs::{KeyLocation, ProvingKeyMaterial, Resolver};

/// The directory the proof server caches to.
///
/// `MIDNIGHT_PP`, then `XDG_CACHE_HOME/midnight/zk-params`, then
/// `$HOME/.cache/midnight/zk-params` — the same order `MidnightDataProvider`
/// uses, because pointing the two halves at different directories is a class of
/// bug that costs an afternoon.
pub fn cache_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("MIDNIGHT_PP") {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(p).join("midnight").join("zk-params");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".cache")
        .join("midnight")
        .join("zk-params")
}

/// Resolves `midnight/<family>/<circuit>` against the downloaded artefacts.
///
/// The published layout is `<family>/<generation>/<circuit>.<ext>`, e.g.
/// `zswap/9/spend.prover`. The generation is not in the key location — the
/// ledger knows which one it wants — so it is a field here rather than guessed.
pub struct CacheResolver {
    pub dir: PathBuf,
    /// Artefact generation: `9` is what a current proof server's cache holds,
    /// `4` is an older one the same bucket still serves.
    pub generation: u32,
}

impl Default for CacheResolver {
    fn default() -> Self {
        CacheResolver {
            dir: cache_dir(),
            generation: 9,
        }
    }
}

impl CacheResolver {
    /// `midnight/zswap/spend` -> `<dir>/zswap/9/spend`.
    ///
    /// Returns `None` for a location outside the `midnight/` namespace rather
    /// than mapping it somewhere surprising.
    pub fn base_for(&self, loc: &str) -> Option<PathBuf> {
        let rest = loc.strip_prefix("midnight/")?;
        let (family, circuit) = rest.split_once('/')?;
        Some(
            self.dir
                .join(family)
                .join(self.generation.to_string())
                .join(circuit),
        )
    }
}

impl Resolver for CacheResolver {
    async fn resolve_key(&self, key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        let Some(base) = self.base_for(&key.0) else {
            return Ok(None);
        };
        let read = |ext: &str| -> io::Result<Option<Vec<u8>>> {
            match std::fs::read(base.with_extension(ext)) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        // All three or none. A prover key without its IR is not usable and the
        // failure would surface much later, as a deserialisation error with no
        // hint that a file is simply missing.
        let (Some(prover_key), Some(verifier_key), Some(ir_source)) =
            (read("prover")?, read("verifier")?, read("bzkir")?)
        else {
            return Ok(None);
        };
        Ok(Some(ProvingKeyMaterial {
            prover_key,
            verifier_key,
            ir_source,
        }))
    }
}
