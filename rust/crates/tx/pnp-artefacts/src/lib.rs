//! Fetches, verifies and resolves the artefacts of Midnight's built-in
//! circuits, and installs their key indexes.
//!
//! The crate has four parts:
//!
//! 1. **A manifest** ([`Manifest`]). It lists the artefacts of a network as
//!    bucket paths, each with its exact length and a **pinned SHA-256**. The
//!    artefacts are the `.prover`, `.verifier` and `.bzkir` of the three
//!    proving locations, and the SRS files `bls_midnight_2p<k>` for `k` = 10
//!    to 25. `zswap/sign` is listed too: it is published but not proved
//!    with. The digests were computed from the files in
//!    `~/.cache/midnight/zk-params`, and every one equals the pin upstream
//!    carries (`manifests/testnet-02.json` records where). `network` selects
//!    the manifest. An unknown network is an error, and no other manifest is
//!    used in its place.
//! 2. **A fetcher** ([`Fetcher`]). It fetches from a [`Source`] into a
//!    [`Cache`]. A source is the bucket ([`HttpSource::bucket`]), an
//!    application's HTTP base ([`HttpSource::new`]), a directory or bundle
//!    ([`DirSource`]), or the application's `impl Source`. A transfer is a
//!    `GET` into `<path>.part`, resumed with `Range`. The digest is checked
//!    over the whole file before the file is renamed onto its name. A
//!    mismatch is refused with an error that names the file, and the file is
//!    never refetched silently.
//! 3. **A resolver** ([`Artefacts`]). It implements
//!    `transient_crypto::proofs::Resolver`. The built-in locations resolve
//!    from the cache, and each file is hashed against its pin as it is read.
//!    The contract circuits of a dApp resolve from the material the
//!    application supplied ([`Supplied`]). [`external_resolver`] has the
//!    `external_resolver` shape that `midnight_ledger::prove::Resolver`
//!    takes.
//! 4. **The key index** ([`Artefacts::install_key`], [`index`]). The paged
//!    install runs right after the fetch and puts the key index beside the
//!    artefact, in the layout `pnp_context_prepare` reopens.
//!
//! Nothing in this crate proves, and nothing seeds an RNG. Seeded proving is
//! for tests only: a seeded proof is a conformance fixture
//! (`pnp::context_prove_seeded`, Rust-only, with the `seeded-for-tests`
//! feature of `pnp-ffi`). Every production proving entry
//! (`pnp_context_prove`, `pnpw_prove_paged_input`, `PnpProvider` in
//! `pnp-tx`) draws from OS entropy. The cache holds public parameters and
//! keys only: no witness, no proof, nothing private.
//!
//! # The browser counterpart
//!
//! `fetchArtefacts` and `resolveKeys` in `packages/core/src/pnp-loader.mjs`
//! do the same work in a browser. They fetch with `fetchToBlob` into OPFS
//! and check the digest on the streamed bytes. They read the same manifest.
//! `manifests/to-mjs.mjs` generates it into
//! `packages/core/src/manifests.mjs`, and
//! `e2e/node/tests/artefacts.test.mjs` pins it to the JSON.
//!
//! # Why a library
//!
//! Fetching the keys with `curl` into the proof server's cache directory
//! (`ci/fetch-artefacts.sh`) checks no digest, only the length of three SRS
//! files. Resolving them with `pnp_zk_params::CacheResolver` reads whatever
//! is under the name. That is not enough: a wallet on a phone or in a
//! browser needs the four parts above as library calls.

#![cfg(not(target_arch = "wasm32"))]

pub mod cache;
pub mod index;
pub mod manifest;
pub mod resolve;
pub mod source;

pub use cache::{Cache, Fetched, Fetcher, Progress, Status};
pub use index::KeyIndex;
pub use manifest::{Entry, KeyEntry, Manifest, SrsEntry, BUCKET, NETWORKS};
pub use resolve::{external_resolver, Artefacts, ExternalResolver, Supplied};
pub use source::{default_source, default_source_for, DirSource, HttpSource, Opened, Source};

/// Everything that can go wrong, each naming the file.
#[derive(Debug)]
pub enum Error {
    /// No manifest for this network ([`NETWORKS`] lists the ones there are).
    UnknownNetwork(String),
    /// Not a built-in location and not supplied.
    UnknownLocation(String),
    /// The manifest lists the file without a digest: it cannot be fetched
    /// or trusted.
    Unpinned(String),
    /// The source has no such file.
    NotAtSource { path: String, source: String },
    /// The bytes are not the manifest's — under the final name (refused
    /// and left in place) or at the end of a transfer (the part removed).
    /// `expected` / `actual` are digests, or lengths when the length was
    /// already wrong.
    Mismatch {
        path: String,
        file: String,
        expected: String,
        actual: String,
        bytes: u64,
    },
    /// The connection failed or ended early; the `.part` keeps what
    /// arrived and the next fetch resumes it.
    Transport { url: String, what: String },
    /// [`Fetcher::cancel`] was set; `bytes` are on disk in the `.part`.
    Cancelled { path: String, bytes: u64 },
    /// A filesystem error at `path`.
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The key index could not be installed or reopened.
    Index(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownNetwork(n) => write!(
                f,
                "no artefact manifest for network {n:?} (known: {})",
                NETWORKS.join(", ")
            ),
            Error::UnknownLocation(l) => write!(f, "{l}: not a built-in location and not supplied"),
            Error::Unpinned(p) => write!(
                f,
                "{p}: no pinned digest in the manifest; refusing to fetch or trust it"
            ),
            Error::NotAtSource { path, source } => write!(f, "{path}: not at {source}"),
            Error::Mismatch {
                path,
                file,
                expected,
                actual,
                bytes,
            } => {
                write!(f, "{path}: {file} ({bytes} bytes) is not the pinned artefact: expected {expected}, found {actual}; refused")
            }
            Error::Transport { url, what } => write!(f, "{url}: {what}"),
            Error::Cancelled { path, bytes } => {
                write!(f, "{path}: cancelled after {bytes} bytes (resumable)")
            }
            Error::Io { path, source } => write!(f, "{path}: {source}"),
            Error::Index(what) => write!(f, "key index: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
