use midnight_serialize::{peek_tag, tagged_deserialize, tagged_serialize};
use midnight_transient_crypto_v3::proofs::ProofPreimage;
use pnp_tx::{
    context::{Assigned, ProofStats, Shape},
    keys::{Identity, KeySource, Material, ProverKey},
    Config, Host, Kind, TxError,
};
use rand::rngs::StdRng;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};

/// The key material of one circuit: proving key, verifier key and IR.
///
/// The material is public and has no ledger-specific wrapper. Clones share
/// the bytes of the SDK's blob, including a proving key that may be large.
///
/// The proving key may be a file instead (`prover_key_file`). The prover
/// reads the file in place: it streams the key into its key index and never
/// holds it whole in memory. It writes nothing beside the file. The key
/// index goes under the host's scratch directory, keyed by the key's digest.
/// The record of that digest goes under the host's key records directory
/// (`ProverKey::Supplied`).
///
/// With `prover_key_beside`, the index and the digest record go beside the
/// file instead, as they do for an artefact. This is for a host that has no
/// scratch directory from the application to keep them in.
///
/// When the proving key is a file, `prover_key` is empty and not read. The
/// IR and the verifier key are small and are always bytes.
#[derive(Clone, Debug, Default)]
pub struct RawKeyMaterial {
    /// The proving key (`.prover`) as bytes.
    ///
    /// Empty when `prover_key_file` is set.
    pub prover_key: Arc<Vec<u8>>,
    /// The verifier key (`.verifier`) as bytes.
    pub verifier_key: Arc<Vec<u8>>,
    /// The circuit's IR (`.bzkir`) as bytes.
    pub ir_source: Arc<Vec<u8>>,
    /// The proving key as a `.prover` file, read in place.
    ///
    /// `None` means the key is the bytes in `prover_key`.
    pub prover_key_file: Option<std::path::PathBuf>,
    /// Keeps the file's key index and digest record beside the file, not
    /// under the host's scratch directory.
    ///
    /// See the struct's documentation.
    pub prover_key_beside: bool,
}

impl RawKeyMaterial {
    /// Material whose proving key is the file at `prover_key_file`, read in
    /// place.
    ///
    /// The IR and the verifier key are given as bytes.
    pub fn with_prover_file(
        ir_source: Vec<u8>,
        verifier_key: Vec<u8>,
        prover_key_file: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            prover_key: Arc::new(Vec::new()),
            verifier_key: Arc::new(verifier_key),
            ir_source: Arc::new(ir_source),
            prover_key_file: Some(prover_key_file.into()),
            prover_key_beside: false,
        }
    }

    /// The prover key as the engine reads it: the file, or the bytes.
    fn prover(&self) -> ProverKey {
        match &self.prover_key_file {
            Some(path) if self.prover_key_beside => ProverKey::File(path.clone()),
            Some(path) => ProverKey::Supplied(path.clone()),
            None => ProverKey::Bytes(self.prover_key.clone()),
        }
    }

    /// Whether `material` (the engine's cached form) was made from this
    /// material: the same IR and verifier key allocations, and the same
    /// prover key bytes or file.
    fn made(&self, material: &Material) -> bool {
        Arc::ptr_eq(&material.ir_source, &self.ir_source)
            && Arc::ptr_eq(&material.verifier_key, &self.verifier_key)
            && match (&material.prover_key, &self.prover_key_file) {
                (ProverKey::Bytes(pk), None) => Arc::ptr_eq(pk, &self.prover_key),
                (ProverKey::File(path), Some(file)) => self.prover_key_beside && path == file,
                (ProverKey::Supplied(path), Some(file)) => !self.prover_key_beside && path == file,
                _ => false,
            }
    }
}

/// The key material of the contract circuits, by circuit location.
///
/// An empty map is right for a transaction that uses only the built-in
/// circuits. A key for a built-in location is refused with `Kind::Format`:
/// the keys of the built-in circuits always come from the prover's key
/// source.
pub type SuppliedKeys = HashMap<String, RawKeyMaterial>;

impl From<midnight_transient_crypto_v2::proofs::ProvingKeyMaterial> for RawKeyMaterial {
    fn from(m: midnight_transient_crypto_v2::proofs::ProvingKeyMaterial) -> Self {
        Self {
            prover_key: Arc::new(m.prover_key),
            verifier_key: Arc::new(m.verifier_key),
            ir_source: Arc::new(m.ir_source),
            prover_key_file: None,
            prover_key_beside: false,
        }
    }
}
impl From<midnight_transient_crypto_v3::proofs::ProvingKeyMaterial> for RawKeyMaterial {
    fn from(m: midnight_transient_crypto_v3::proofs::ProvingKeyMaterial) -> Self {
        Self {
            prover_key: Arc::new(m.prover_key),
            verifier_key: Arc::new(m.verifier_key),
            ir_source: Arc::new(m.ir_source),
            prover_key_file: None,
            prover_key_beside: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitInfo {
    pub location: String,
    pub k: u32,
    pub external: bool,
    /// The ledger proof version: 2 for retained circuits, 3 for current
    /// ZKIR2 minorV2 and ZKIR3 circuits.
    pub version: u8,
}

pub struct CircuitCheck {
    pub info: CircuitInfo,
    pub skips: Vec<Option<usize>>,
}

pub struct CircuitEstimate {
    pub info: CircuitInfo,
    pub assigned: Assigned,
    pub estimate: pnp_admit::PagedEstimate,
    pub shape: Shape,
}

pub struct ProofOutput {
    pub bytes: Vec<u8>,
    pub stats: ProofStats,
    pub info: CircuitInfo,
}

/// The prover of single circuits behind the ledger's walk.
///
/// A host supplies its blobs, entropy, clock, and cancel and deadline
/// handling through the existing `Host` interface.
pub trait CircuitProver: Send + Sync {
    fn host(&self) -> &Arc<dyn Host>;
    fn config(&self) -> &Config;
    /// Cumulative reads of this material's shared key index. The transaction
    /// takes deltas once per location when simultaneous proofs share it.
    fn index_read(&self, location: &str, supplied: &SuppliedKeys) -> Result<u64, TxError>;
    fn material(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
    ) -> Result<Option<Material>, TxError>;
    fn check(
        &self,
        preimage: &ProofPreimage,
        supplied: &SuppliedKeys,
    ) -> Result<CircuitCheck, TxError>;
    fn estimate(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
        total_bytes: u64,
    ) -> Result<CircuitEstimate, TxError>;
    fn estimate_with_threads(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
        total_bytes: u64,
        threads: usize,
    ) -> Result<CircuitEstimate, TxError> {
        if threads != self.config().threads() {
            return Err(TxError::new(
                Kind::Budget,
                "this engine cannot partition its proof threads",
            ));
        }
        self.estimate(location, supplied, total_bytes)
    }
    fn prove(
        &self,
        preimage: &ProofPreimage,
        supplied: &SuppliedKeys,
        assigned: &Assigned,
        rng: &mut StdRng,
    ) -> Result<ProofOutput, TxError>;
}

enum CachedContext {
    V2(Arc<pnp_tx::Context>),
    CurrentV2(Arc<crate::context_v3::Context<midnight_zkir_v2::IrSource>>),
    V3(Arc<crate::context_v3::Context>),
}
impl CachedContext {
    /// The key's digest: its index's name.
    fn digest(&self) -> [u8; 32] {
        match self {
            Self::V2(c) => c.digest,
            Self::CurrentV2(c) => c.digest,
            Self::V3(c) => c.digest,
        }
    }

    fn info(&self) -> CircuitInfo {
        match self {
            Self::V2(c) => CircuitInfo {
                location: c.location.clone(),
                k: c.k,
                external: c.external,
                version: 2,
            },
            Self::V3(c) => CircuitInfo {
                location: c.location.clone(),
                k: c.k,
                external: c.external,
                version: 3,
            },
            Self::CurrentV2(c) => CircuitInfo {
                location: c.location.clone(),
                k: c.k,
                external: c.external,
                version: 3,
            },
        }
    }
    fn shape(&self) -> &Shape {
        match self {
            Self::V2(c) => c.shape(),
            Self::CurrentV2(c) => c.shape(),
            Self::V3(c) => c.shape(),
        }
    }
    fn index_read(&self) -> u64 {
        match self {
            Self::V2(c) => c.index_read(),
            Self::CurrentV2(c) => c.index_read(),
            Self::V3(c) => c.index_read(),
        }
    }
}

/// The prover of both proof lines over one platform host.
///
/// It has no fallback to upstream's resident proving.
pub struct HostedEngine {
    host: Arc<dyn Host>,
    keys: Arc<dyn KeySource>,
    cfg: Config,
    cache: Mutex<HashMap<String, (Identity, Arc<CachedContext>)>>,
    supplied: Mutex<HashMap<String, Material>>,
    opening: Mutex<()>,
}

struct Source<'a> {
    engine: &'a HostedEngine,
    supplied: &'a SuppliedKeys,
}
impl KeySource for Source<'_> {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        self.engine
            .material(location, self.supplied)
            .map_err(io::Error::other)
    }
    fn srs_path(&self, k: u32) -> io::Result<std::path::PathBuf> {
        self.engine.keys.srs_path(k)
    }
    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn pnp_store::Blob>> {
        self.engine.keys.srs_blob(k)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Frontend {
    Legacy,
    CurrentV2,
    CurrentV3,
}

fn frontend(ir: &[u8]) -> Result<Frontend, TxError> {
    let tag = peek_tag(&mut io::Cursor::new(ir))
        .map_err(|e| TxError::new(Kind::Format, format!("IR tag: {e}")))?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let source = midnight_zkir_v2::IrSource::load_from_tagged(io::Cursor::new(ir))
                .map_err(|e| TxError::new(Kind::Format, format!("IR: {e}")))?;
            match source.version {
                midnight_zkir_v2::IrMinorVersion::V0 | midnight_zkir_v2::IrMinorVersion::V1 => {
                    Ok(Frontend::Legacy)
                }
                midnight_zkir_v2::IrMinorVersion::V2 => Ok(Frontend::CurrentV2),
                _ => Err(TxError::new(Kind::Format, "unsupported ZKIR minor version")),
            }
        }
        "ir-source[v3-generic]" => Ok(Frontend::CurrentV3),
        _ => Err(TxError::new(
            Kind::Format,
            format!("unsupported IR tag: {tag}"),
        )),
    }
}

/// Whether `ir` (a tagged IR) is a circuit of the current proof line: ZKIR 2
/// of minor version 2, or ZKIR 3.
///
/// The key index of such a circuit is the one [`crate::context_v3`] makes,
/// named by the digest of [`crate::context_v3::index_digest`]. The result is
/// `false` for the retained proof line (ZKIR 2 minor versions 0 and 1), whose
/// key index is the one `pnp_tx` makes.
pub fn is_current_line(ir: &[u8]) -> Result<bool, TxError> {
    frontend(ir).map(|line| line != Frontend::Legacy)
}

/// [`is_current_line`] with the IR decoded whole.
///
/// An IR whose tag reads but whose content does not decode is refused here
/// with `Kind::Format`, and the error gives the decoder's reason. Without
/// this call it would fail only when a key is first installed or proved with
/// it.
pub fn decode_ir(ir: &[u8]) -> Result<bool, TxError> {
    match frontend(ir)? {
        // The ZKIR 2 frontends decoded the whole IR to read its minor version.
        Frontend::Legacy => Ok(false),
        Frontend::CurrentV2 => Ok(true),
        Frontend::CurrentV3 => {
            let _: midnight_zkir_v3::IrSource = tagged_deserialize(&mut &ir[..])
                .map_err(|e| TxError::new(Kind::Format, format!("IR: {e}")))?;
            Ok(true)
        }
    }
}

/// What [`prepare_index`] left in the host's index slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedIndex {
    pub k: u32,
    /// The index's columns.
    pub columns: usize,
    /// The bytes the index's store reserves.
    pub index_bytes: u64,
    /// Reopened from the slot rather than installed into it.
    pub reopened: bool,
}

/// Prepares the key index of a circuit of the current proof line ahead of its
/// first proof, without an SRS.
///
/// `ir` is the tagged IR of the circuit, and `key` is its `.prover`.
///
/// * With `install` false, the index is reopened from what the host keeps
///   under `digest`. The result is `Ok(None)` when the host keeps nothing
///   that these bytes can use.
/// * With `install` true, the index is installed there, `block` rows at a
///   time. A `block` of 0 takes the budget rule of `cfg`.
///
/// These are the functions the context of a proof opens its index with
/// ([`crate::context_v3::open_index`]), so the context reopens what this call
/// leaves.
///
/// A circuit of the retained proof line is refused with `Kind::Format`, and
/// the error names the location. Its key index is the one
/// `pnp_tx::install_index` makes.
#[allow(clippy::too_many_arguments)]
pub fn prepare_index(
    host: &dyn Host,
    location: &str,
    ir: &[u8],
    key: &ProverKey,
    digest: &[u8; 32],
    cfg: &Config,
    install: bool,
    block: usize,
) -> Result<Option<PreparedIndex>, TxError> {
    fn with<T: crate::context_v3::CurrentRelation>(
        host: &dyn Host,
        location: &str,
        ir: &[u8],
        key: &ProverKey,
        digest: &[u8; 32],
        cfg: &Config,
        install: bool,
        block: usize,
    ) -> Result<Option<PreparedIndex>, TxError> {
        let ir =
            T::load(ir).map_err(|e| TxError::new(Kind::Format, format!("{location}: IR: {e}")))?;
        let opened = if install {
            let pair =
                crate::context_v3::install_index(host, location, key, &ir, digest, cfg, block)?;
            Some((pair, false))
        } else {
            // A slot these bytes cannot use is none for them: the caller's
            // move is the install, which truncates it.
            crate::context_v3::reopen_index(host, location, key, &ir, digest)
                .ok()
                .flatten()
                .map(|pair| (pair, true))
        };
        Ok(opened.map(|((head, store), reopened)| PreparedIndex {
            k: head.k,
            columns: head.columns().len(),
            index_bytes: store.reserved(),
            reopened,
        }))
    }
    match frontend(ir)? {
        Frontend::Legacy => Err(TxError::new(
            Kind::Format,
            format!("{location}: a retained-line (ZKIR 2 minor version 0 or 1) circuit: its key index is pnp_tx's"),
        )),
        Frontend::CurrentV2 => with::<midnight_zkir_v2::IrSource>(
            host, location, ir, key, digest, cfg, install, block,
        ),
        Frontend::CurrentV3 => with::<midnight_zkir_v3::IrSource>(
            host, location, ir, key, digest, cfg, install, block,
        ),
    }
}

/// The bytes the install of [`prepare_index`] would write for `key` under
/// `ir` (`context_v3::index_bytes`).
///
/// The size is read from the head of the key, and nothing is installed. A
/// circuit of the retained proof line is refused as in [`prepare_index`]: its
/// key index is the one `pnp_tx` makes.
pub fn index_bytes(
    location: &str,
    ir: &[u8],
    key: &ProverKey,
    cfg: &Config,
) -> Result<u64, TxError> {
    fn with<T: crate::context_v3::CurrentRelation>(
        location: &str,
        ir: &[u8],
        key: &ProverKey,
        cfg: &Config,
    ) -> Result<u64, TxError> {
        let ir =
            T::load(ir).map_err(|e| TxError::new(Kind::Format, format!("{location}: IR: {e}")))?;
        crate::context_v3::index_bytes(location, key, &ir, cfg)
    }
    match frontend(ir)? {
        Frontend::Legacy => Err(TxError::new(
            Kind::Format,
            format!("{location}: a retained-line (ZKIR 2 minor version 0 or 1) circuit: its key index is pnp_tx's"),
        )),
        Frontend::CurrentV2 => with::<midnight_zkir_v2::IrSource>(location, ir, key, cfg),
        Frontend::CurrentV3 => with::<midnight_zkir_v3::IrSource>(location, ir, key, cfg),
    }
}

pub(crate) fn proof_version(ir: &[u8]) -> Result<u8, TxError> {
    frontend(ir).map(|line| if line == Frontend::Legacy { 2 } else { 3 })
}

/// The v9 preimage carries the retained wire shape. Decode it through the
/// retained implementation rather than transmuting fields across curve crates.
pub(crate) fn legacy_preimage(
    p: &ProofPreimage,
) -> Result<midnight_transient_crypto_v2::proofs::ProofPreimage, TxError> {
    let mut bytes = Vec::new();
    tagged_serialize(p, &mut bytes).map_err(|e| TxError::new(Kind::Format, e.to_string()))?;
    tagged_deserialize(&mut &bytes[..])
        .map_err(|e| TxError::new(Kind::Format, format!("retained preimage: {e}")))
}

/// Why a preimage could not be checked against a circuit's IR alone.
///
/// The texts are the proof server's: `Tag` and `Ir` are the serializer's, as
/// `/check` and `/k` of proof-server 9.0.x print them, `UnsupportedTag` is
/// `Unsupported ZKIR tag: '<tag>'`, and `Witness` is this repository's
/// witness-free text of a rejected run (never a value of the transcript).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrCheckError {
    /// The IR's header tag cannot be read.
    Tag(String),
    /// The tag names no ZKIR this prover speaks.
    UnsupportedTag(String),
    /// The IR does not decode.
    Ir(String),
    /// The circuit rejects the preimage.
    Witness(String),
}

impl std::fmt::Display for IrCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tag(e) | Self::Ir(e) | Self::Witness(e) => f.write_str(e),
            Self::UnsupportedTag(tag) => write!(f, "Unsupported ZKIR tag: '{tag}'"),
        }
    }
}

impl std::error::Error for IrCheckError {}

/// The skip sequence of `preimage` against the circuit `ir` alone, with no
/// prover or verifier key: what the proof server's `/check` computes for a
/// request that carries its IR. The IR's tag picks the frontend as the
/// server's does (`ir-source[v2]` and `ir-source[v2-generic]` by the IR's
/// minor version, `ir-source[v3-generic]`).
pub fn check_ir(ir: &[u8], preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, IrCheckError> {
    let tag = peek_tag(&mut io::Cursor::new(ir)).map_err(|e| IrCheckError::Tag(e.to_string()))?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let source = midnight_zkir_v2::IrSource::load_from_tagged(io::Cursor::new(ir))
                .map_err(|e| IrCheckError::Ir(e.to_string()))?;
            match source.version {
                midnight_zkir_v2::IrMinorVersion::V0 | midnight_zkir_v2::IrMinorVersion::V1 => {
                    let pre = legacy_preimage(preimage).map_err(|e| IrCheckError::Ir(e.what))?;
                    pnp_zkir_vm::preprocess(&source, &pre)
                        .map(|p| p.pi_skips)
                        .map_err(|e| IrCheckError::Witness(e.to_string()))
                }
                _ => pnp_zkir_v3_vm::v2::preprocess(&source, preimage)
                    .map(|p| p.pi_skips)
                    .map_err(|e| IrCheckError::Witness(e.to_string())),
            }
        }
        "ir-source[v3-generic]" => {
            let source: midnight_zkir_v3::IrSource =
                tagged_deserialize(&mut &ir[..]).map_err(|e| IrCheckError::Ir(e.to_string()))?;
            pnp_zkir_v3_vm::preprocess(&source, preimage)
                .map(|p| p.pi_skips)
                .map_err(|e| IrCheckError::Witness(e.to_string()))
        }
        _ => Err(IrCheckError::UnsupportedTag(tag)),
    }
}

/// The `k` the proof server's `/k` answers for the circuit in `ir` (a
/// tagged `IrSource`): the minor versions 0 and 1 of ZKIR 2 on the 0.7
/// line's cost model, minor version 2 and ZKIR 3 on the 0.8 line's.
pub fn ir_k(ir: &[u8]) -> Result<u8, IrCheckError> {
    use midnight_transient_crypto_v3::proofs::Zkir;
    let tag = peek_tag(&mut io::Cursor::new(ir)).map_err(|e| IrCheckError::Tag(e.to_string()))?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let source = midnight_zkir_v2::IrSource::load_from_tagged(io::Cursor::new(ir))
                .map_err(|e| IrCheckError::Ir(e.to_string()))?;
            Ok(Zkir::k(&source))
        }
        "ir-source[v3-generic]" => {
            let source: midnight_zkir_v3::IrSource =
                tagged_deserialize(&mut &ir[..]).map_err(|e| IrCheckError::Ir(e.to_string()))?;
            Ok(Zkir::k(&source))
        }
        _ => Err(IrCheckError::UnsupportedTag(tag)),
    }
}

impl HostedEngine {
    pub fn new(host: Arc<dyn Host>, keys: Arc<dyn KeySource>, cfg: Config) -> Self {
        Self {
            host,
            keys,
            cfg,
            cache: Mutex::new(HashMap::new()),
            supplied: Mutex::new(HashMap::new()),
            opening: Mutex::new(()),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn native(cache_dir: impl Into<std::path::PathBuf>, cfg: Config) -> Self {
        let keys = pnp_tx::CacheKeys {
            dir: cache_dir.into(),
            generation: 10,
        };
        let host = Arc::new(pnp_tx::NativeHost::new(cfg.scratch_dir.clone()));
        Self::new(host, Arc::new(keys), cfg)
    }

    fn context(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
    ) -> Result<Arc<CachedContext>, TxError> {
        let material = self
            .material(location, supplied)?
            .ok_or_else(|| TxError::new(Kind::Artefacts, format!("{location}: no key material")))?;
        if let Some((identity, ctx)) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(location)
        {
            if identity == &material.identity {
                // Used without a reopen: its index's last use is now, as an open would mark it.
                self.host.index_touch(&material.prover_key, &ctx.digest());
                return Ok(ctx.clone());
            }
        }
        let _opening = self.opening.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((identity, ctx)) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(location)
        {
            if identity == &material.identity {
                return Ok(ctx.clone());
            }
        }
        let source = Source {
            engine: self,
            supplied,
        };
        let ctx = Arc::new(match frontend(&material.ir_source)? {
            Frontend::Legacy => CachedContext::V2(Arc::new(pnp_tx::Context::open(
                &self.host, location, &material, &source, &self.cfg,
            )?)),
            Frontend::CurrentV2 => {
                CachedContext::CurrentV2(Arc::new(crate::context_v3::Context::open(
                    self.host.clone(),
                    location,
                    &material,
                    &source,
                    &self.cfg,
                )?))
            }
            Frontend::CurrentV3 => CachedContext::V3(Arc::new(crate::context_v3::Context::open(
                self.host.clone(),
                location,
                &material,
                &source,
                &self.cfg,
            )?)),
        });
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(location.into(), (material.identity, ctx.clone()));
        Ok(ctx)
    }
}

impl CircuitProver for HostedEngine {
    fn host(&self) -> &Arc<dyn Host> {
        &self.host
    }
    fn config(&self) -> &Config {
        &self.cfg
    }
    fn index_read(&self, location: &str, supplied: &SuppliedKeys) -> Result<u64, TxError> {
        Ok(self.context(location, supplied)?.index_read())
    }
    fn material(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
    ) -> Result<Option<Material>, TxError> {
        if pnp_tx::is_builtin(location) {
            if supplied.contains_key(location) {
                return Err(TxError::new(
                    Kind::Format,
                    format!("{location}: supplied built-in key is refused"),
                ));
            }
            return self
                .keys
                .material(location)
                .map_err(|e| TxError::new(Kind::Io, e.to_string()));
        }
        if let Some(m) = supplied.get(location) {
            let mut cache = self.supplied.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(old) = cache.get(location) {
                if m.made(old) {
                    return Ok(Some(old.clone()));
                }
            }
            // A file's identity is its path, length and modification time
            // (one `metadata` call): a key replaced under the same path
            // between calls reopens its context. A file that is not there
            // is the caller's key not where it said.
            let material = Material::new(
                m.ir_source.clone(),
                m.verifier_key.clone(),
                m.prover(),
                true,
            )
            .map_err(|e| match &m.prover_key_file {
                Some(path) if e.kind() == io::ErrorKind::NotFound => TxError::new(
                    Kind::Artefacts,
                    format!("{location}: prover key {}: {e}", path.display()),
                ),
                Some(path) => TxError::new(
                    Kind::Io,
                    format!("{location}: prover key {}: {e}", path.display()),
                ),
                None => TxError::new(Kind::Format, e.to_string()),
            })?;
            cache.insert(location.into(), material.clone());
            return Ok(Some(material));
        }
        self.keys
            .material(location)
            .map_err(|e| TxError::new(Kind::Io, e.to_string()))
    }
    fn check(
        &self,
        preimage: &ProofPreimage,
        supplied: &SuppliedKeys,
    ) -> Result<CircuitCheck, TxError> {
        let location = preimage.key_location.0.to_string();
        let material = self
            .material(&location, supplied)?
            .ok_or_else(|| TxError::new(Kind::Artefacts, format!("{location}: no key material")))?;
        let version = frontend(&material.ir_source)?;
        let (k, skips) = if version == Frontend::Legacy {
            let ir = midnight_zkir_v2::IrSource::load_from_tagged(io::Cursor::new(
                material.ir_source.as_slice(),
            ))
            .map_err(|e| TxError::new(Kind::Format, format!("{location}: IR: {e}")))?;
            let mut key = material
                .prover_key
                .open()
                .map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
            let (_, k) = pnp_tx::context::key_header(&mut key)
                .map_err(|e| TxError::new(Kind::Format, e.to_string()))?;
            let pre = legacy_preimage(preimage)?;
            let skips = pnp_zkir_vm::preprocess(&ir, &pre)
                .map_err(|e| TxError::new(Kind::Witness, format!("{location}: {e}")))?
                .pi_skips;
            (k, skips)
        } else if version == Frontend::CurrentV2 {
            let ir = midnight_zkir_v2::IrSource::load_from_tagged(io::Cursor::new(
                material.ir_source.as_slice(),
            ))
            .map_err(|e| TxError::new(Kind::Format, format!("{location}: IR: {e}")))?;
            let k = crate::context_v3::key_k(&material.prover_key, &ir)?;
            let skips = pnp_zkir_v3_vm::v2::preprocess(&ir, preimage)
                .map_err(|e| TxError::new(Kind::Witness, format!("{location}: {e}")))?
                .pi_skips;
            (k, skips)
        } else {
            let ir: midnight_zkir_v3::IrSource =
                tagged_deserialize(&mut &material.ir_source[..])
                    .map_err(|e| TxError::new(Kind::Format, format!("{location}: IR: {e}")))?;
            let k = crate::context_v3::key_k(&material.prover_key, &ir)?;
            let skips = pnp_zkir_v3_vm::preprocess(&ir, preimage)
                .map_err(|e| TxError::new(Kind::Witness, format!("{location}: {e}")))?
                .pi_skips;
            (k, skips)
        };
        Ok(CircuitCheck {
            info: CircuitInfo {
                location,
                k,
                external: material.external,
                version: if version == Frontend::Legacy { 2 } else { 3 },
            },
            skips,
        })
    }
    fn estimate(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
        total_bytes: u64,
    ) -> Result<CircuitEstimate, TxError> {
        self.estimate_with_threads(location, supplied, total_bytes, self.cfg.threads())
    }
    fn estimate_with_threads(
        &self,
        location: &str,
        supplied: &SuppliedKeys,
        total_bytes: u64,
        threads: usize,
    ) -> Result<CircuitEstimate, TxError> {
        let ctx = self.context(location, supplied)?;
        let shape = ctx.shape();
        let threads = threads.max(1);
        let split = Budget::split_with(
            total_bytes,
            shape.n(),
            &shape.phase_shape(),
            threads,
            &self.host.floor_overheads(),
        );
        let e = pnp_admit::PagedEstimate::pinned(
            &shape.admit_shape(),
            ctx.info().k,
            split.budget.resident_bytes,
            split.ram_tier,
            threads as u32,
            pnp_admit::Backend::Cpu,
            true,
            &self.host.calibration(),
        );
        let assigned = Assigned {
            share_bytes: total_bytes,
            budget: split.budget,
            ram_tier: split.ram_tier,
            floor: split.floor,
            fits: split.fits(),
            planned_io: e.io_bytes,
            route: if split.ram_tier >= split.scratch_estimate {
                "in-core (tiered)"
            } else {
                "paged"
            },
            wall_ms: e.wall_ms.max(0.).round() as u64,
            prover_kind: pnp_tx::ProverKind::Paged,
            prover_kind_reason: "ledger9 paged prover",
            resident_forecast_bytes: 0,
            scratch_device_bytes: pnp_tx::limit::device_bytes(
                split.scratch_estimate,
                split.ram_tier,
                &self.cfg.sealing,
            ),
            scratch_limit_bytes: 0,
        };
        Ok(CircuitEstimate {
            info: ctx.info(),
            assigned,
            estimate: e,
            shape: *shape,
        })
    }
    fn prove(
        &self,
        preimage: &ProofPreimage,
        supplied: &SuppliedKeys,
        assigned: &Assigned,
        rng: &mut StdRng,
    ) -> Result<ProofOutput, TxError> {
        let ctx = self.context(&preimage.key_location.0, supplied)?;
        if !assigned.fits {
            return Err(TxError::new(
                Kind::Budget,
                format!(
                    "{}: proof floor exceeds memory budget",
                    preimage.key_location.0
                ),
            ));
        }
        let (bytes, stats) = match &*ctx {
            CachedContext::V2(c) => {
                let p = c.prove(&legacy_preimage(preimage)?, assigned, rng)?;
                (p.bytes, p.stats)
            }
            CachedContext::V3(c) => c.prove(preimage, assigned, rng)?,
            CachedContext::CurrentV2(c) => c.prove(preimage, assigned, rng)?,
        };
        Ok(ProofOutput {
            bytes,
            stats,
            info: ctx.info(),
        })
    }
}

use pnp_store::Budget;
