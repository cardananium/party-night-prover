//! Resolves key material by location: the built-in circuits from the verified
//! cache, everything else from what the application supplied.
//!
//! [`Artefacts`] implements `transient_crypto::proofs::Resolver`, the trait
//! that upstream's `Transaction::prove` resolves through.
//! [`external_resolver`] produces the boxed `Fn` that
//! `midnight_ledger::prove::Resolver` takes as its `external_resolver`. It
//! serves the keys of a dApp's contract circuits (the connector's zkConfig),
//! which do not go through the cache.

use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
};

use midnight_transient_crypto::proofs::{KeyLocation, ProvingKeyMaterial, Resolver};

use crate::{
    cache::{hex, sha256_file, Cache},
    manifest::{KeyEntry, Manifest},
    Error,
};

/// Key material that the application supplies, by location: the keys of a
/// dApp's contract circuits.
///
/// [`external_resolver`] and [`Artefacts::with_supplied`] read it.
#[derive(Clone, Default)]
pub struct Supplied {
    keys: Arc<Mutex<HashMap<String, Arc<ProvingKeyMaterial>>>>,
}

impl Supplied {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or replace) the material of `location`.
    pub fn insert(&self, location: impl Into<String>, material: ProvingKeyMaterial) {
        self.keys
            .lock()
            .unwrap()
            .insert(location.into(), Arc::new(material));
    }

    /// The material of `location`, if supplied.
    pub fn get(&self, location: &str) -> Option<Arc<ProvingKeyMaterial>> {
        self.keys.lock().unwrap().get(location).cloned()
    }

    /// The locations supplied, sorted.
    pub fn locations(&self) -> Vec<String> {
        let mut v: Vec<String> = self.keys.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    pub fn is_empty(&self) -> bool {
        self.keys.lock().unwrap().is_empty()
    }
}

/// From `(location, material)` pairs.
impl<L: Into<String>> FromIterator<(L, ProvingKeyMaterial)> for Supplied {
    fn from_iter<I: IntoIterator<Item = (L, ProvingKeyMaterial)>>(pairs: I) -> Self {
        let s = Self::new();
        for (l, m) in pairs {
            s.insert(l, m);
        }
        s
    }
}

/// The type `midnight_ledger::prove::Resolver::external_resolver` has
/// (`midnight-ledger 8.1.0` `src/prove.rs:41`), spelled here so this crate
/// does not link the ledger; the two are the same type and the test in
/// `tests/fetch.rs` assigns one to the other.
pub type ExternalResolver = Box<
    dyn Fn(
            KeyLocation,
        )
            -> Pin<Box<dyn Future<Output = io::Result<Option<ProvingKeyMaterial>>> + Send + Sync>>
        + Send
        + Sync,
>;

/// The ledger's `external_resolver` over `supplied`: `Some(material)` for a
/// supplied location, `None` otherwise (the ledger's built-in resolvers
/// have already been asked by then). Never an error: an unknown location
/// is the ledger's to report.
pub fn external_resolver(supplied: Supplied) -> ExternalResolver {
    Box::new(move |key: KeyLocation| {
        let got = supplied.get(&key.0).map(|m| (*m).clone());
        Box::pin(async move { Ok(got) })
    })
}

/// Resolves key material by location, from the cache and from supplied
/// material.
///
/// It holds the network's manifest, the cache the artefacts were fetched
/// into, and the material the application supplied.
///
/// A built-in location (`midnight/zswap/{spend,output,sign}`,
/// `midnight/dust/spend`) resolves to its three files under the cache.
/// **Each file is hashed against its pin as it is read.** A wrong file is
/// [`Error::Mismatch`], which names the file. As an `io::Error` it has the
/// kind `InvalidData`. Any other location resolves to the supplied material,
/// or to `None`.
///
/// Nothing here fetches. A missing built-in file is a `NotFound` error that
/// names the file. The fetch is an explicit call on [`crate::Fetcher`], so a
/// proof never waits on the network unexpectedly.
#[derive(Clone)]
pub struct Artefacts {
    pub manifest: &'static Manifest,
    pub cache: Cache,
    pub supplied: Supplied,
}

impl Artefacts {
    /// The resolver for `network` over the default cache, with nothing
    /// supplied.
    ///
    /// The default cache is the directory `pnp_zk_params::cache_dir()`. A
    /// network with no manifest is [`Error::UnknownNetwork`].
    pub fn new(network: &str) -> Result<Self, Error> {
        Ok(Artefacts {
            manifest: Manifest::for_network(network)?,
            cache: Cache::default(),
            supplied: Supplied::new(),
        })
    }

    /// Over a given cache directory.
    pub fn in_cache(network: &str, cache: Cache) -> Result<Self, Error> {
        Ok(Artefacts {
            manifest: Manifest::for_network(network)?,
            cache,
            supplied: Supplied::new(),
        })
    }

    /// Adds the application's material, for the locations it supplies.
    pub fn with_supplied(mut self, supplied: Supplied) -> Self {
        self.supplied = supplied;
        self
    }

    /// The manifest's key entry for a built-in `location`.
    pub fn builtin(&self, location: &str) -> Option<&'static KeyEntry> {
        self.manifest.key(location)
    }

    /// Whether `location` resolves here at all (built-in or supplied).
    pub fn knows(&self, location: &str) -> bool {
        self.builtin(location).is_some() || self.supplied.get(location).is_some()
    }

    /// The path of a built-in location's `.prover` in the cache.
    pub fn prover_path(&self, location: &str) -> Option<std::path::PathBuf> {
        self.builtin(location).map(|k| self.cache.path(k.prover()))
    }

    /// The path of the SRS for `k` in the cache, or `None` when the
    /// manifest does not list it.
    pub fn srs_path(&self, k: u32) -> Option<std::path::PathBuf> {
        self.manifest.srs(k).map(|s| self.cache.path(&s.file))
    }

    /// A built-in location's three files read from the cache, each
    /// verified against its pin.
    pub fn read_builtin(&self, location: &str) -> Result<Option<ProvingKeyMaterial>, Error> {
        let Some(key) = self.builtin(location) else {
            return Ok(None);
        };
        let read = |e: &crate::manifest::Entry| -> Result<Vec<u8>, Error> {
            let path = self.cache.path(e);
            let expected = e.digest().ok_or_else(|| Error::Unpinned(e.path.clone()))?;
            let bytes = std::fs::read(&path).map_err(|src| Error::Io {
                path: path.display().to_string(),
                source: src,
            })?;
            let actual: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
            if actual != expected {
                return Err(Error::Mismatch {
                    path: e.path.clone(),
                    file: path.display().to_string(),
                    expected: hex(&expected),
                    actual: hex(&actual),
                    bytes: bytes.len() as u64,
                });
            }
            Ok(bytes)
        };
        Ok(Some(ProvingKeyMaterial {
            prover_key: read(key.prover())?,
            verifier_key: read(key.verifier())?,
            ir_source: read(key.ir())?,
        }))
    }

    /// Verify a built-in location's `.prover` on disk against its pin
    /// without reading it into memory (streamed); the path on success.
    pub fn verified_prover_path(&self, location: &str) -> Result<std::path::PathBuf, Error> {
        let key = self
            .builtin(location)
            .ok_or_else(|| Error::UnknownLocation(location.to_string()))?;
        let e = key.prover();
        let path = self.cache.path(e);
        let expected = e.digest().ok_or_else(|| Error::Unpinned(e.path.clone()))?;
        let actual = sha256_file(&path).map_err(|src| Error::Io {
            path: path.display().to_string(),
            source: src,
        })?;
        if actual != expected {
            return Err(Error::Mismatch {
                path: e.path.clone(),
                file: path.display().to_string(),
                expected: hex(&expected),
                actual: hex(&actual),
                bytes: std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
            });
        }
        Ok(path)
    }

    /// The `external_resolver` for the ledger's `Resolver`, over this
    /// instance's supplied material.
    pub fn external_resolver(&self) -> ExternalResolver {
        external_resolver(self.supplied.clone())
    }

    /// The synchronous form of [`Resolver::resolve_key`].
    pub fn resolve(&self, location: &str) -> Result<Option<ProvingKeyMaterial>, Error> {
        if let Some(m) = self.read_builtin(location)? {
            return Ok(Some(m));
        }
        Ok(self.supplied.get(location).map(|m| (*m).clone()))
    }
}

impl Resolver for Artefacts {
    async fn resolve_key(&self, key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        self.resolve(&key.0).map_err(io::Error::from)
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match &e {
            Error::Io { source, .. } => source.kind(),
            Error::Mismatch { .. } => io::ErrorKind::InvalidData,
            Error::NotAtSource { .. } | Error::UnknownNetwork(_) | Error::UnknownLocation(_) => {
                io::ErrorKind::NotFound
            }
            Error::Unpinned(_) => io::ErrorKind::Unsupported,
            Error::Cancelled { .. } => io::ErrorKind::Interrupted,
            Error::Transport { .. } => io::ErrorKind::Other,
            Error::Index(_) => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e.to_string())
    }
}
