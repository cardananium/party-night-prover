//! The sources of the key material and of the SRS, in the forms the paged
//! prover reads.
//!
//! A [`KeySource`] gives the material of a location in these forms:
//!
//! * the `.prover` artefact as a **stream**: a file in the cache, or the
//!   bytes a dApp handed over;
//! * the `.bzkir` and the `.verifier` as bytes;
//! * the SRS as a **file path**. The paged prover reads `bls_midnight_2p<k>`
//!   directly (`PagedSrs::open_file`) and does not decode a `ParamsKZG`.
//!
//! Upstream's `Resolver` returns `ProvingKeyMaterial` (three `Vec<u8>`), and
//! its `ParamsProverProvider` returns a decoded SRS. Both are the forms the
//! resident prover takes. A [`KeySource`] has the same three parts, but the
//! proving key stays where it is and the SRS is a path. A proving key given
//! as a path keeps the key index beside the artefact, where
//! `pnp_context_prepare` shares it.
//!
//! # Who resolves what (upstream's order)
//!
//! `Resolver::resolve_key` of `midnight-ledger` (8.1.0 `src/prove.rs:77`)
//! asks the zswap resolver, then the dust resolver, then the external one.
//! The first two claim the four [`BUILTIN_LOCATIONS`]. A missing file for one
//! of those is an error, and the external resolver is not tried. Every other
//! location goes to the external resolver alone.
//!
//! [`Layered`] follows that order. A built-in location resolves from the base
//! source only. Any other location resolves from the supplied material first.
//!
//! A supplied key **for** a built-in location is refused at the call, and the
//! error names the location ([`Supplied::builtin`]). A wallet does not send
//! one (`wire::BUILTIN_KEYS`). Without the refusal, the wallet's own spend
//! could be proved with a dApp's key pair unnoticed: the proof would
//! self-verify and then be rejected on chain.
//!
//! The files do not come through upstream's `MidnightDataProvider` (the
//! `data_provider` of `midnight-base-crypto`, which is the proof server's
//! fetcher), although the ledger crates link it. On Android its reqwest 0.13
//! verifies HTTPS through rustls-platform-verifier. That verifier panics at
//! the first handshake without a JNI initialisation, which this library does
//! not perform. Files arrive through `pnp-artefacts`, whose client reads
//! Android's CA directories itself.
//!
//! # Identity
//!
//! Every [`Material`] carries an [`Identity`], computed once when the
//! material is made. It holds:
//!
//! * the digests of the IR and of the verifier key;
//! * for a proving key given as bytes or as a blob, its digest;
//! * for a proving key given as a file, its path with its length and mtime.
//!
//! The context cache compares identities. It therefore does not digest a
//! dApp's key (tens of MiB) again on each call. A changed verifier key, IR or
//! artefact under an old location reopens the context.
//!
//! # The browser
//!
//! A key that the loader fetched into an OPFS blob is a [`ProverKey::Blob`].
//! It is read in place and is not copied into linear memory. The SRS comes as
//! a blob too ([`KeySource::srs_blob`]). Natively that blob is the published
//! file opened read-only, which is what `PagedSrs::open_file` opens. The key
//! source of `pnp-wasm` implements both over the attached blob ids.

use std::{
    collections::HashMap,
    io::{self, BufReader, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use midnight_transient_crypto::proofs::ProvingKeyMaterial;
use pnp_store::Blob;
use sha2::Digest as _;

/// The four locations upstream's built-in resolvers claim (zswap 8.1.0
/// `src/prove.rs:36`, ledger `src/dust.rs:94`); equal to `wire::BUILTIN_KEYS`.
pub const BUILTIN_LOCATIONS: [&str; 4] = [
    "midnight/zswap/spend",
    "midnight/zswap/output",
    "midnight/zswap/sign",
    "midnight/dust/spend",
];

/// Whether `location` is one of the [`BUILTIN_LOCATIONS`].
pub fn is_builtin(location: &str) -> bool {
    BUILTIN_LOCATIONS.contains(&location)
}

/// What identifies one proving-key artefact in the identity the cache
/// compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverId {
    /// A file: its path, length and modification time (a republished
    /// artefact under the same path is another key).
    File {
        path: PathBuf,
        len: u64,
        mtime: Option<SystemTime>,
    },
    /// Bytes: their `pnp_keygen::index_digest` (the key index's name).
    Digest([u8; 32]),
}

/// The identity of one location's material: what the context cache keys
/// on beside the location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// SHA-256 of the `.bzkir` bytes.
    pub ir: [u8; 32],
    /// SHA-256 of the `.verifier` bytes.
    pub vk: [u8; 32],
    pub prover: ProverId,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

/// The `.prover` artefact of a location.
#[derive(Clone)]
pub enum ProverKey {
    /// A file: the key index goes in `pnp-key-index/` beside it, where
    /// `pnp_context_prepare` and `pnp-artefacts` keep theirs.
    File(PathBuf),
    /// A file the application supplied: a dApp's `.prover` in the
    /// application's directory.
    ///
    /// It is read in place and is not copied whole, and nothing is written
    /// beside it. Its key index goes under the host's scratch directory,
    /// keyed by its digest. The record of that digest goes under the host's
    /// key records directory
    /// ([`Host::key_records_dir`](crate::Host::key_records_dir)), keyed by
    /// the canonical path, the length and the modification time of the file.
    Supplied(PathBuf),
    /// Bytes a dApp supplied (`ProvingKeyMaterial::prover_key`): the index
    /// goes under the scratch directory, keyed by the same digest.
    Bytes(Arc<Vec<u8>>),
    /// A blob the host holds the artefact in (an OPFS file the loader
    /// fetched): read in place, never copied whole; the index goes where
    /// the host keeps one for its digest (`host.rs`).
    Blob(Arc<dyn Blob>),
}

impl std::fmt::Debug for ProverKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProverKey::File(p) => f.debug_tuple("File").field(p).finish(),
            ProverKey::Supplied(p) => f.debug_tuple("Supplied").field(p).finish(),
            ProverKey::Bytes(b) => f
                .debug_tuple("Bytes")
                .field(&format_args!("{} bytes", b.len()))
                .finish(),
            ProverKey::Blob(b) => f
                .debug_tuple("Blob")
                .field(&format_args!("{} bytes", b.len()))
                .finish(),
        }
    }
}

/// `std::io::Read` over a blob from its first byte: the framing readers
/// (`open_prover_stream`, `index_digest`) want a stream, and the position
/// lives here, in the one place that needs one.
pub struct BlobReader {
    blob: Arc<dyn Blob>,
    at: u64,
    end: u64,
}

impl BlobReader {
    pub fn new(blob: Arc<dyn Blob>) -> BlobReader {
        let end = blob.len();
        BlobReader { blob, at: 0, end }
    }
}

impl Read for BlobReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Clamped in u64 before narrowing: `usize` is 32 bits on wasm32.
        let n = self.end.saturating_sub(self.at).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.blob.read_at(self.at, &mut buf[..n])?;
        self.at += n as u64;
        Ok(n)
    }
}

impl ProverKey {
    /// A reader over the artefact, from its first byte.
    pub fn open(&self) -> io::Result<Box<dyn Read + Send + '_>> {
        Ok(match self {
            ProverKey::File(p) | ProverKey::Supplied(p) => {
                Box::new(BufReader::with_capacity(1 << 20, std::fs::File::open(p)?))
            }
            ProverKey::Bytes(b) => Box::new(&b[..]),
            ProverKey::Blob(b) => Box::new(BufReader::with_capacity(
                1 << 20,
                BlobReader::new(b.clone()),
            )),
        })
    }

    /// The path, for a file-backed key: an artefact, or a file the
    /// application supplied.
    pub fn path(&self) -> Option<&Path> {
        match self {
            ProverKey::File(p) | ProverKey::Supplied(p) => Some(p),
            ProverKey::Bytes(_) | ProverKey::Blob(_) => None,
        }
    }

    /// The `index_digest` of the key, which names its key index.
    ///
    /// For a file, the digest is read from the sidecar that `pnp_keygen`
    /// keeps beside it against the length and the mtime of the file
    /// (`pnp_keygen::digest_cache`). The file is streamed only when there is
    /// no sidecar. Without the sidecar, every open would hash the whole key:
    /// 19 MB at `k ≤ 15`, and a pass that takes long at `k = 25`. Bytes and
    /// blobs are streamed.
    pub fn digest(&self) -> io::Result<[u8; 32]> {
        self.digest_in(None)
    }

    /// [`digest`](Self::digest) with the host's key records directory
    /// (`Host::key_records_dir`).
    ///
    /// The record of an artefact's digest stays beside the artefact. It goes
    /// under `records` when the artefact's directory cannot be written, as in
    /// an application bundle. The record of a file the application supplied
    /// goes under `records` only, and not beside the file. With no `records`
    /// directory it goes beside the file, as an artefact's does.
    pub fn digest_in(&self, records: Option<&Path>) -> io::Result<[u8; 32]> {
        match self {
            ProverKey::File(p) => pnp_keygen::v1::index_digest_of_file(p, records),
            ProverKey::Supplied(p) => match records {
                Some(dir) => pnp_keygen::v1::index_digest_of_file_in(p, dir),
                None => pnp_keygen::v1::index_digest_of_file(p, None),
            },
            ProverKey::Bytes(b) => pnp_keygen::v1::index_digest(&mut &b[..]),
            ProverKey::Blob(b) => pnp_keygen::v1::index_digest(&mut BufReader::with_capacity(
                1 << 20,
                BlobReader::new(b.clone()),
            )),
        }
    }

    /// The [`ProverId`] of the key.
    ///
    /// For a file it is the path, the length and the mtime, from one
    /// `metadata` call. For bytes or a blob it is the `index_digest`, from
    /// one pass over them.
    pub fn id(&self) -> io::Result<ProverId> {
        Ok(match self {
            ProverKey::File(p) | ProverKey::Supplied(p) => {
                let md = std::fs::metadata(p)?;
                ProverId::File {
                    path: p.clone(),
                    len: md.len(),
                    mtime: md.modified().ok(),
                }
            }
            ProverKey::Bytes(b) => ProverId::Digest(pnp_keygen::v1::index_digest(&mut &b[..])?),
            ProverKey::Blob(b) => ProverId::Digest(pnp_keygen::v1::index_digest(
                &mut BufReader::with_capacity(1 << 20, BlobReader::new(b.clone())),
            )?),
        })
    }
}

/// One location's material.
#[derive(Clone, Debug)]
pub struct Material {
    /// The `.bzkir`: `tagged_serialize` of the `IrSource`.
    pub ir_source: Arc<Vec<u8>>,
    /// The `.verifier`: `tagged_serialize` of the `VerifierKey`.
    pub verifier_key: Arc<Vec<u8>>,
    /// The `.prover`.
    pub prover_key: ProverKey,
    /// Whether the application supplied the material (the key of a dApp's
    /// contract circuit), as opposed to the cache of the built-in circuits.
    pub external: bool,
    /// Computed once, here (module doc).
    pub identity: Identity,
}

impl Material {
    /// Builds the material and computes its identity.
    ///
    /// A proving key given as bytes is digested once, here. For a file, its
    /// metadata is read.
    pub fn new(
        ir_source: Arc<Vec<u8>>,
        verifier_key: Arc<Vec<u8>>,
        prover_key: ProverKey,
        external: bool,
    ) -> io::Result<Material> {
        let identity = Identity {
            ir: sha256(&ir_source),
            vk: sha256(&verifier_key),
            prover: prover_key.id()?,
        };
        Ok(Material {
            ir_source,
            verifier_key,
            prover_key,
            external,
            identity,
        })
    }

    /// [`new`](Self::new) with the identity of the proving key given, not
    /// computed.
    ///
    /// A host that already has the `index_digest` of the key passes it in,
    /// and the blob is not streamed. The browser loader does so after a first
    /// open: it records the digest against the verified SHA-256 of the
    /// artefact.
    ///
    /// The host vouches that `prover` is the digest of these bytes. A wrong
    /// digest names an index that is not there, and costs an install under
    /// the wrong name. It cannot produce a wrong proof, because the index is
    /// built from the bytes themselves.
    pub fn with_prover_id(
        ir_source: Arc<Vec<u8>>,
        verifier_key: Arc<Vec<u8>>,
        prover_key: ProverKey,
        external: bool,
        prover: ProverId,
    ) -> Material {
        let identity = Identity {
            ir: sha256(&ir_source),
            vk: sha256(&verifier_key),
            prover,
        };
        Material {
            ir_source,
            verifier_key,
            prover_key,
            external,
            identity,
        }
    }

    /// Builds the material from upstream's triple, as a dApp supplies it,
    /// **by value**.
    ///
    /// The bytes passed in become the bytes of this material, so the process
    /// holds one copy.
    pub fn supplied_owned(m: ProvingKeyMaterial) -> io::Result<Material> {
        let ProvingKeyMaterial {
            prover_key,
            verifier_key,
            ir_source,
        } = m;
        Material::new(
            Arc::new(ir_source),
            Arc::new(verifier_key),
            ProverKey::Bytes(Arc::new(prover_key)),
            true,
        )
    }

    /// [`supplied_owned`](Self::supplied_owned) over a borrow.
    ///
    /// The proving key is copied, so there is a second copy in memory for as
    /// long as the owner keeps the first. A host that has the map by value
    /// passes it by value.
    pub fn supplied(m: &ProvingKeyMaterial) -> io::Result<Material> {
        Material::supplied_owned(m.clone())
    }

    /// Upstream's triple, with the proving key read into memory.
    ///
    /// This is what a `Resolver` gives the ledger's own prover.
    pub fn to_upstream(&self) -> io::Result<ProvingKeyMaterial> {
        let prover_key = match &self.prover_key {
            ProverKey::File(p) | ProverKey::Supplied(p) => std::fs::read(p)?,
            ProverKey::Bytes(b) => (**b).clone(),
            ProverKey::Blob(b) => {
                let mut out = Vec::new();
                BlobReader::new(b.clone()).read_to_end(&mut out)?;
                out
            }
        };
        Ok(ProvingKeyMaterial {
            prover_key,
            verifier_key: (*self.verifier_key).clone(),
            ir_source: (*self.ir_source).clone(),
        })
    }
}

/// Where key material and the SRS come from.
pub trait KeySource: Send + Sync {
    /// The material for `location`, or `None` when nothing here resolves it.
    fn material(&self, location: &str) -> io::Result<Option<Material>>;
    /// The published SRS file for `k` (`bls_midnight_2p<k>`), or an error
    /// when there is none.
    ///
    /// A source that holds the SRS as a blob, not as a file, implements
    /// [`srs_blob`](Self::srs_blob) and returns an error here.
    fn srs_path(&self, k: u32) -> io::Result<PathBuf>;
    /// The published SRS for `k` as a blob, read where it lies: the file at
    /// [`srs_path`](Self::srs_path) opened read-only (what
    /// `PagedSrs::open_file` opens), or the host's blob.
    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(Box::new(pnp_store::FileBlob::open_read_only(
                self.srs_path(k)?,
            )?))
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = k;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no SRS file on this host: the key source must answer srs_blob",
            ))
        }
    }
}

/// The proof server's cache layout: `midnight/<family>/<circuit>` →
/// `<dir>/<family>/<generation>/<circuit>.{prover,verifier,bzkir}`, the SRS
/// at `<dir>/bls_midnight_2p<k>` (`~/.cache/midnight/zk-params`, or
/// `MIDNIGHT_PP`: `pnp_zk_params::cache_dir`).
#[derive(Clone, Debug)]
pub struct CacheKeys {
    pub dir: PathBuf,
    /// `9` is what a current proof server's cache holds.
    pub generation: u32,
}

impl Default for CacheKeys {
    fn default() -> Self {
        CacheKeys {
            dir: pnp_zk_params::cache_dir(),
            generation: 9,
        }
    }
}

impl CacheKeys {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        CacheKeys {
            dir: dir.into(),
            generation: 9,
        }
    }

    /// `midnight/zswap/spend` → `<dir>/zswap/9/spend`; `None` outside the
    /// `midnight/` namespace.
    pub fn base_for(&self, loc: &str) -> Option<PathBuf> {
        let rest = loc.strip_prefix("midnight/")?;
        let (family, circuit) = rest.split_once('/')?;
        if family.is_empty() || circuit.is_empty() || circuit.contains('/') {
            return None;
        }
        Some(
            self.dir
                .join(family)
                .join(self.generation.to_string())
                .join(circuit),
        )
    }
}

impl KeySource for CacheKeys {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        let Some(base) = self.base_for(location) else {
            return Ok(None);
        };
        let read = |ext: &str| -> io::Result<Option<Vec<u8>>> {
            match std::fs::read(base.with_extension(ext)) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let prover = base.with_extension("prover");
        // All three or none: a prover key without its IR is not usable, and
        // the failure would surface later as a decode error with no hint
        // that a file is missing.
        Ok(
            match (prover.is_file(), read("verifier")?, read("bzkir")?) {
                (true, Some(vk), Some(ir)) => Some(Material::new(
                    Arc::new(ir),
                    Arc::new(vk),
                    ProverKey::File(prover),
                    false,
                )?),
                _ => None,
            },
        )
    }

    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        let p = self.dir.join(format!("bls_midnight_2p{k}"));
        if p.is_file() {
            Ok(p)
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no SRS for k={k} at {}", p.display()),
            ))
        }
    }
}

/// The key material the application supplies, by location: the keys of a
/// dApp's contract circuits.
///
/// It takes the place of upstream's `Resolver.external_resolver`.
#[derive(Clone, Debug, Default)]
pub struct Supplied {
    keys: HashMap<String, Material>,
}

impl Supplied {
    /// An empty set, for a transaction that uses only the built-in
    /// circuits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds the set from upstream's `ProvingKeyMaterial` values, taken by
    /// value.
    ///
    /// Each proving key is digested once and not copied. `Err` is returned
    /// only when a digest pass fails. The pass reads memory, so it does not
    /// fail.
    pub fn from_upstream<L: Into<String>>(
        pairs: impl IntoIterator<Item = (L, ProvingKeyMaterial)>,
    ) -> io::Result<Self> {
        let mut s = Supplied::new();
        for (loc, m) in pairs {
            s.insert(loc, Material::supplied_owned(m)?);
        }
        Ok(s)
    }

    pub fn insert(&mut self, location: impl Into<String>, material: Material) {
        self.keys.insert(location.into(), material);
    }

    pub fn get(&self, location: &str) -> Option<&Material> {
        self.keys.get(location)
    }

    /// The first supplied location that is a built-in one, if any.
    ///
    /// A call refuses such a key, and the error names this location (see
    /// the module documentation).
    pub fn builtin(&self) -> Option<&str> {
        let mut found: Vec<&str> = self
            .keys
            .keys()
            .map(String::as_str)
            .filter(|l| is_builtin(l))
            .collect();
        found.sort_unstable();
        found.first().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn locations(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }
}

impl From<HashMap<String, ProvingKeyMaterial>> for Supplied {
    /// By value: no copy of any key.
    fn from(keys: HashMap<String, ProvingKeyMaterial>) -> Self {
        Supplied::from_upstream(keys).expect("digesting in-memory bytes cannot fail")
    }
}

impl From<&HashMap<String, ProvingKeyMaterial>> for Supplied {
    /// By reference: every key copied once (see [`Material::supplied`]).
    fn from(keys: &HashMap<String, ProvingKeyMaterial>) -> Self {
        Supplied::from_upstream(keys.iter().map(|(l, m)| (l.clone(), m.clone())))
            .expect("digesting in-memory bytes cannot fail")
    }
}

/// Supplied material layered over a base source, in upstream's order (see
/// the module documentation).
///
/// A built-in location resolves from the base alone, and the supplied
/// material is not consulted for it. Any other location resolves from the
/// supplied material first, then from the base. The SRS comes from the base.
pub struct Layered<'a> {
    pub supplied: &'a Supplied,
    pub base: &'a dyn KeySource,
}

/// [`Layered`]'s rule, for any pair of sources.
pub fn resolve(
    location: &str,
    supplied: &Supplied,
    base: &dyn KeySource,
) -> io::Result<Option<Material>> {
    if is_builtin(location) {
        return base.material(location);
    }
    if let Some(m) = supplied.get(location) {
        return Ok(Some(m.clone()));
    }
    base.material(location)
}

impl KeySource for Layered<'_> {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        resolve(location, self.supplied, self.base)
    }

    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        self.base.srs_path(k)
    }

    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        self.base.srs_blob(k)
    }
}

/// [`Layered`] that owns its two sources.
///
/// It is the key source of a call, shared with the session of the proofs.
pub struct OwnedLayered {
    pub supplied: Supplied,
    pub base: Arc<dyn KeySource>,
}

impl KeySource for OwnedLayered {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        resolve(location, &self.supplied, &*self.base)
    }

    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        self.base.srs_path(k)
    }

    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        self.base.srs_blob(k)
    }
}

impl<T: KeySource + ?Sized> KeySource for &T {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        (**self).material(location)
    }
    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        (**self).srs_path(k)
    }
    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        (**self).srs_blob(k)
    }
}

impl<T: KeySource + ?Sized> KeySource for Arc<T> {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        (**self).material(location)
    }
    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        (**self).srs_path(k)
    }
    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        (**self).srs_blob(k)
    }
}

impl<T: KeySource + ?Sized> KeySource for Box<T> {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        (**self).material(location)
    }
    fn srs_path(&self, k: u32) -> io::Result<PathBuf> {
        (**self).srs_path(k)
    }
    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        (**self).srs_blob(k)
    }
}
