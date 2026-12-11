//! The paged context of circuits on the current proof line.
//!
//! It covers the current ZKIR 2 and ZKIR 3 relations, over the raw blobs of
//! the host and the paged prover of `midnight-proofs` 0.8.

use midnight_proofs::{
    circuit::Value,
    plonk::Circuit as _,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, Deserializable, Tagged};
use midnight_transient_crypto_v3::{
    curve::Fr,
    proofs::{
        Proof, ProofPreimage, ProverKey as UpstreamProverKey, VerifierKey, Zkir, PARAMS_VERIFIER,
    },
};
use midnight_zk_stdlib::{MidnightCircuit, Relation};
use midnight_zkir_v3::IrSource;
use pnp_keygen::v2::{install_pk_with, read_head, Forms, KeyHead, PagedSrs, SrsSource};
use pnp_store::{Budget, Scratch, Store, TieredBlob};
use pnp_tx::{
    context::{Assigned, ProofStats, Shape},
    keys::{KeySource, Material, ProverKey},
    Config, Host, Kind, TxError,
};
use rand::{CryptoRng, RngCore};
use std::{
    io::{self, Read},
    sync::Arc,
};

type F = midnight_curves::Fq;
const MAX_PROOF: usize = 1 << 20;

/// The small difference between the public IR frontends using proof0.8.
pub trait CurrentRelation:
    Relation<Instance = Vec<F>> + Zkir + Tagged + Send + Sync + 'static
{
    const COMPRESSED_KEY: bool;
    fn load(bytes: &[u8]) -> io::Result<Self>;
    fn preprocess(&self, preimage: &ProofPreimage) -> anyhow::Result<Self::Witness>;
    fn pis(witness: &Self::Witness) -> Vec<F>;
    fn skips(witness: &Self::Witness) -> Vec<Option<usize>>;
}

impl CurrentRelation for IrSource {
    const COMPRESSED_KEY: bool = false;
    fn load(bytes: &[u8]) -> io::Result<Self> {
        tagged_deserialize(&mut &bytes[..])
    }
    fn preprocess(&self, preimage: &ProofPreimage) -> anyhow::Result<Self::Witness> {
        pnp_zkir_v3_vm::preprocess(self, preimage)
    }
    fn pis(witness: &Self::Witness) -> Vec<F> {
        witness.pis.clone()
    }
    fn skips(witness: &Self::Witness) -> Vec<Option<usize>> {
        witness.pi_skips.clone()
    }
}

impl CurrentRelation for midnight_zkir_v2::IrSource {
    const COMPRESSED_KEY: bool = true;
    fn load(bytes: &[u8]) -> io::Result<Self> {
        Self::load_from_tagged(io::Cursor::new(bytes))
    }
    fn preprocess(&self, preimage: &ProofPreimage) -> anyhow::Result<Self::Witness> {
        pnp_zkir_v3_vm::v2::preprocess(self, preimage)
    }
    fn pis(witness: &Self::Witness) -> Vec<F> {
        witness.pis.clone()
    }
    fn skips(witness: &Self::Witness) -> Vec<Option<usize>> {
        witness.pi_skips.clone()
    }
}

pub struct Context<T: CurrentRelation = IrSource> {
    host: Arc<dyn Host>,
    pub location: String,
    pub k: u32,
    pub external: bool,
    pub digest: [u8; 32],
    ir: T,
    vk: VerifierKey,
    head: KeyHead,
    index: Store<F>,
    srs: SrsSource,
    shape: Shape,
    cfg: Config,
    pub index_reused: bool,
}

fn format_error(location: &str, what: &str, e: impl std::fmt::Display) -> TxError {
    TxError::new(Kind::Format, format!("{location}: {what}: {e}"))
}

fn stream<'a, T: CurrentRelation, R: Read>(r: &'a mut R) -> io::Result<Box<dyn Read + 'a>> {
    let tag = format!(
        "{}{}:",
        midnight_serialize::GLOBAL_TAG,
        <UpstreamProverKey<T> as Tagged>::tag()
    );
    let mut got = vec![0; tag.len()];
    r.read_exact(&mut got)?;
    if got != tag.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "prover key tag does not match the IR",
        ));
    }
    let n = u64::deserialize(r, 0)?;
    // Current ZKIR2 wraps the 0.8 MidnightPK in gzip; ZKIR3 stores it raw.
    let body = r.take(n);
    Ok(if T::COMPRESSED_KEY {
        Box::new(flate2::read::GzDecoder::new(body))
    } else {
        Box::new(body)
    })
}

fn prefix<T: CurrentRelation, R: Read>(r: &mut R, ir: &T) -> io::Result<u32> {
    let mut k = [0; 1];
    r.read_exact(&mut k)?;
    if !(3..=25).contains(&k[0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported key k",
        ));
    }
    let mut canonical = Vec::new();
    <T as Relation>::write_relation(ir, &mut canonical)?;
    let mut chunk = vec![0; 65536];
    for expected in canonical.chunks(65536) {
        r.read_exact(&mut chunk[..expected.len()])?;
        if &chunk[..expected.len()] != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "key relation does not match the IR",
            ));
        }
    }
    Ok(k[0] as u32)
}

pub fn key_k<T: CurrentRelation>(key: &ProverKey, ir: &T) -> Result<u32, TxError> {
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, format!("open key: {e}")))?;
    let mut body = stream::<T, _>(&mut r).map_err(|e| format_error("key", "framing", e))?;
    prefix(&mut body, ir).map_err(|e| format_error("key", "relation", e))
}

/// A file's digest from its record (beside an artefact, else under
/// `records`; a caller's file only under `records`, never beside it),
/// streamed only when there is none; bytes and blobs streamed.
fn digest(key: &ProverKey, records: Option<&std::path::Path>) -> io::Result<[u8; 32]> {
    match key {
        ProverKey::File(path) => pnp_keygen::v2::index_digest_of_file(path, records),
        ProverKey::Supplied(path) => match records {
            Some(dir) => pnp_keygen::v2::index_digest_of_file_in(path, dir),
            None => pnp_keygen::v2::index_digest_of_file(path, None),
        },
        _ => pnp_keygen::v2::index_digest(&mut key.open()?),
    }
}

/// The digest a current-line key's index is named by
/// (`pnp_keygen::v2::index_digest` of the `.prover`): what a host binds the
/// key's index slot to before [`reopen_index`] or [`install_index`].
pub fn index_digest(key: &ProverKey) -> io::Result<[u8; 32]> {
    digest(key, None)
}

/// Reopens the key index that the host keeps under `digest` for `key`.
///
/// The layout and the column ids come from the stored head. The head of the
/// key is read from its first kilobytes and checked against them.
///
/// The result is `Ok(None)` when the host has no index. It is an error when
/// the index it has does not belong to these bytes: another format, a torn
/// head, or a key whose relation is not `ir`. The calling code then discards
/// the index and installs it again, as [`open_index`] does.
pub fn reopen_index<T: CurrentRelation>(
    host: &dyn Host,
    location: &str,
    key: &ProverKey,
    ir: &T,
    digest: &[u8; 32],
) -> Result<Option<(KeyHead, Store<F>)>, TxError> {
    let Some((bytes, blob)) = host.index_open(key, digest)? else {
        return Ok(None);
    };
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
    let mut body = stream::<T, _>(&mut r).map_err(|e| format_error(location, "framing", e))?;
    let k = prefix(&mut body, ir).map_err(|e| format_error(location, "relation", e))?;
    let kept = pnp_tx::host::decode_head(&bytes, digest, k)
        .map_err(|e| format_error(location, "index head", e))?;
    let store =
        Store::<F>::open(blob, &kept.layout).map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
    let params = MidnightCircuit::from_relation(ir, Some(k)).params();
    let mut head =
        read_head::<_, MidnightCircuit<'static, T>>(&mut body, SerdeFormat::RawBytes, params)
            .map_err(|e| format_error(location, "key head", e))?;
    if head.k != k {
        return Err(TxError::new(
            Kind::Format,
            "proving key header and body k differ",
        ));
    }
    head.fixed_lagrange = kept.fixed_lagrange;
    head.fixed_coeff = kept.fixed_coeff;
    head.perm_lagrange = kept.perm_lagrange;
    head.perm_coeff = kept.perm_coeff;
    if !kept.class_ids.is_empty() {
        let n = head.domain.extended_classes();
        if kept.class_ids.len() != 2 * n {
            return Err(TxError::new(Kind::Format, "class index count differs"));
        }
        head.fixed_class = kept.class_ids[..n].to_vec();
        head.perm_class = kept.class_ids[n..].to_vec();
    }
    head.check(&store)
        .map_err(|e| format_error(location, "key index", e))?;
    Ok(Some((head, store)))
}

/// The bytes [`install_index`] may reserve for this key, worked out from the
/// head of the key alone. Nothing is written.
///
/// The count is `index_bytes_with` of `pnp_keygen`, for the forms the install
/// would choose. It covers the columns the install writes and, where the
/// install transforms, the working column that its blocked transform leaves
/// reserved. A host makes this much room before the install.
pub fn index_bytes<T: CurrentRelation>(
    location: &str,
    key: &ProverKey,
    ir: &T,
    cfg: &Config,
) -> Result<u64, TxError> {
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
    let mut body = stream::<T, _>(&mut r).map_err(|e| format_error(location, "framing", e))?;
    let k = prefix(&mut body, ir).map_err(|e| format_error(location, "relation", e))?;
    let params = MidnightCircuit::from_relation(ir, Some(k)).params();
    let forms = cfg.index_forms.map(|f| match f {
        pnp_keygen::v1::Forms::Both => Forms::Both,
        pnp_keygen::v1::Forms::LagrangeOnly => Forms::LagrangeOnly,
        pnp_keygen::v1::Forms::WithClasses => Forms::WithClasses,
    });
    pnp_keygen::v2::index_bytes_with::<_, MidnightCircuit<'static, T>>(
        &mut body,
        SerdeFormat::RawBytes,
        params,
        |k| forms.unwrap_or_else(|| Forms::for_install(k)),
    )
    .map_err(|e| format_error(location, "key head", e))
}

/// Installs the key index of `key` into the store that the host creates
/// under `digest`, and commits its head last.
///
/// The install goes `block` rows at a time. A `block` of 0 takes the rule of
/// `cfg.install_budget_bytes`. The forms are `cfg.index_forms`, or
/// `Forms::for_install(k)` when that is `None`. This is the index that the
/// context of a proof installs and that [`reopen_index`] reopens.
pub fn install_index<T: CurrentRelation>(
    host: &dyn Host,
    location: &str,
    key: &ProverKey,
    ir: &T,
    digest: &[u8; 32],
    cfg: &Config,
    block: usize,
) -> Result<(KeyHead, Store<F>), TxError> {
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
    let mut body = stream::<T, _>(&mut r).map_err(|e| format_error(location, "framing", e))?;
    let k = prefix(&mut body, ir).map_err(|e| format_error(location, "relation", e))?;
    let params = MidnightCircuit::from_relation(ir, Some(k)).params();
    let block = if block == 0 {
        Budget {
            resident_bytes: cfg.install_budget_bytes,
            threads: 1,
        }
        .block_rows(1 << k)
    } else {
        block
    };
    let index = Store::<F>::new(host.index_create(key, digest)?);
    let forms = cfg.index_forms.map(|f| match f {
        pnp_keygen::v1::Forms::Both => Forms::Both,
        pnp_keygen::v1::Forms::LagrangeOnly => Forms::LagrangeOnly,
        pnp_keygen::v1::Forms::WithClasses => Forms::WithClasses,
    });
    let head = install_pk_with::<_, MidnightCircuit<'static, T>>(
        &mut body,
        SerdeFormat::RawBytes,
        params,
        &index,
        block,
        |k| forms.unwrap_or_else(|| Forms::for_install(k)),
    )
    .map_err(|e| format_error(location, "install key", e))?;
    if head.k != k {
        return Err(TxError::new(
            Kind::Format,
            "proving key header and body k differ",
        ));
    }
    let mut rest = [0; 1];
    if body
        .read(&mut rest)
        .map_err(|e| format_error(location, "key tail", e))?
        != 0
    {
        return Err(TxError::new(Kind::Format, "bytes after proving key"));
    }
    index
        .flush()
        .map_err(|e| TxError::new(Kind::Io, e.to_string()))?;
    host.index_commit(key, digest, &encode_head(digest, &head, &index))?;
    Ok((head, index))
}

/// Opens the key index that a context proves with.
///
/// It tries [`reopen_index`] first. When the host holds no index, or one that
/// these bytes cannot use, it runs [`install_index`] at the block of the
/// budget. An unusable index is discarded first. The flag is `true` when the
/// index was reopened.
pub fn open_index<T: CurrentRelation>(
    host: &dyn Host,
    location: &str,
    key: &ProverKey,
    ir: &T,
    digest: &[u8; 32],
    cfg: &Config,
) -> Result<(KeyHead, Store<F>, bool), TxError> {
    // Held to the end: the index is reopened or installed by one prover at a time.
    let _index_lock = host.index_lock(key, digest)?;
    match reopen_index(host, location, key, ir, digest) {
        Ok(Some((head, store))) => return Ok((head, store, true)),
        Ok(None) => {}
        Err(_) => host.index_discard(key, digest),
    }
    let (head, store) = install_index(host, location, key, ir, digest, cfg, 0)?;
    Ok((head, store, false))
}

fn encode_head(digest: &[u8; 32], head: &KeyHead, store: &Store<F>) -> Vec<u8> {
    fn u32_to(out: &mut Vec<u8>, n: u32) {
        out.extend_from_slice(&n.to_le_bytes());
    }
    fn ids(out: &mut Vec<u8>, values: impl Iterator<Item = u32>) {
        let values: Vec<_> = values.collect();
        u32_to(out, values.len() as u32);
        for n in values {
            u32_to(out, n);
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(pnp_tx::host::HEAD_MAGIC);
    out.extend_from_slice(digest);
    u32_to(&mut out, head.k);
    let layout = store.layout();
    u32_to(&mut out, layout.len() as u32);
    for l in layout {
        let (id, off, len, extent) = l.to_raw();
        u32_to(&mut out, id);
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(len as u64).to_le_bytes());
        out.extend_from_slice(&(extent as u64).to_le_bytes());
    }
    ids(
        &mut out,
        pnp_keygen::index::raw_lagrange_ids(&head.fixed_lagrange).into_iter(),
    );
    for columns in [&head.fixed_coeff, &head.perm_lagrange, &head.perm_coeff] {
        ids(&mut out, columns.iter().map(|id| id.raw()));
    }
    if !head.fixed_class.is_empty() || !head.perm_class.is_empty() {
        u32_to(
            &mut out,
            (head.fixed_class.len() + head.perm_class.len()) as u32,
        );
        for columns in head.fixed_class.iter().chain(&head.perm_class) {
            ids(&mut out, columns.iter().map(|id| id.raw()));
        }
    }
    out
}

fn shape(c: &pnp_ir::Circuit<F>, k: u32) -> Shape {
    let degree = c.degree.max(2);
    let chunk = (degree - 2).max(1);
    let rotations = c
        .advice_queries
        .iter()
        .chain(c.instance_queries.iter())
        .chain(c.fixed_queries.iter())
        .map(|(_, r)| r.0);
    let reach = rotations
        .clone()
        .map(|r| r.unsigned_abs() as usize)
        .max()
        .unwrap_or(0)
        .max(c.blinding_factors + 1);
    let mut points: Vec<_> = rotations.collect();
    points.extend([0, 1, -1, -(c.blinding_factors as i32 + 1)]);
    points.sort_unstable();
    points.dedup();
    Shape {
        k,
        fixed: c.num_fixed,
        advice: c.num_advice,
        instance: c.num_instance,
        perm_cols: c.permutation_columns.len(),
        fixed_gates_only: pnp_keygen::lagrange_readers(c)
            .iter()
            .filter(|&&r| !r)
            .count(),
        perm_sets: c.permutation_columns.len().div_ceil(chunk),
        lookups: c.lookups.len(),
        trash: c.trashcans.len(),
        degree,
        blinding_factors: c.blinding_factors,
        reach,
        points: points.len(),
    }
}

impl<T: CurrentRelation> Context<T> {
    pub fn open(
        host: Arc<dyn Host>,
        location: &str,
        material: &Material,
        source: &dyn KeySource,
        cfg: &Config,
    ) -> Result<Self, TxError> {
        if material.ir_source.len() > pnp_tx::context::MAX_IR
            || material.verifier_key.len() > pnp_tx::context::MAX_VK
        {
            return Err(TxError::new(
                Kind::Format,
                "IR or verifier key exceeds the cap",
            ));
        }
        let ir = T::load(&material.ir_source).map_err(|e| format_error(location, "IR", e))?;
        let vk: VerifierKey = tagged_deserialize(&mut &material.verifier_key[..])
            .map_err(|e| format_error(location, "VK", e))?;
        let digest = digest(&material.prover_key, host.key_records_dir().as_deref())
            .map_err(|e| TxError::new(Kind::Io, format!("{location}: digest: {e}")))?;
        // What keys no longer there and processes that are gone left in the
        // scratch directory goes (at most once a day; never this key's index).
        host.sweep_scratch(&digest);
        let (head, index, reopened) =
            open_index(&*host, location, &material.prover_key, &ir, &digest, cfg)?;
        let k = head.k;
        let blob = source
            .srs_blob(k)
            .map_err(|e| TxError::new(Kind::Artefacts, format!("{location}: SRS k={k}: {e}")))?;
        let srs = PagedSrs::open(blob).map_err(|e| format_error(location, "SRS", e))?;
        if srs.k() != k {
            return Err(TxError::new(Kind::Format, "SRS and key k differ"));
        }
        let shape = shape(&head.circuit, k);
        Ok(Self {
            host,
            location: location.into(),
            k,
            external: material.external,
            digest,
            ir,
            vk,
            head,
            index,
            srs: SrsSource::Paged(srs),
            shape,
            cfg: cfg.clone(),
            index_reused: reopened,
        })
    }

    pub fn shape(&self) -> &Shape {
        &self.shape
    }

    pub fn index_read(&self) -> u64 {
        self.index.io_bytes().0
    }

    pub fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, TxError> {
        self.ir
            .preprocess(preimage)
            .map(|p| T::skips(&p))
            .map_err(|e| TxError::new(Kind::Witness, format!("{}: {e}", self.location)))
    }

    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        preimage: &ProofPreimage,
        assigned: &Assigned,
        rng: &mut R,
    ) -> Result<(Vec<u8>, ProofStats), TxError> {
        if preimage.key_location.0.as_ref() != self.location {
            return Err(TxError::new(Kind::Witness, "preimage key location differs"));
        }
        let pre = self
            .ir
            .preprocess(preimage)
            .map_err(|e| TxError::new(Kind::Witness, format!("{}: {e}", self.location)))?;
        let pis = T::pis(&pre);
        let pi = <T as Relation>::format_instance(&pis)
            .map_err(|e| format_error(&self.location, "instances", format!("{e:?}")))?;
        let committed = <T as Relation>::format_committed_instances(&pre);
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(pis.clone()),
            Value::known(pre.clone()),
            Some(self.k),
        );
        let host = self.host.clone();
        // The call's scratch ceiling, when it has one: this proof's share
        // of it under the blob the store writes to (`pnp_tx::limit`).
        let blob: Box<dyn pnp_store::Blob> = if assigned.scratch_limit_bytes != 0 {
            Box::new(pnp_tx::limit::LimitedBlob::new(
                host.scratch()?,
                assigned.scratch_limit_bytes,
            ))
        } else {
            host.scratch()?
        };
        let scratch =
            Scratch::open(blob, &self.cfg.sealing, move |b| host.entropy(b)).map_err(|e| {
                if pnp_tx::limit::is_exceeded(&e) {
                    TxError::new(
                        Kind::ScratchLimit,
                        format!("{}: scratch: {e}", self.location),
                    )
                } else {
                    TxError::new(Kind::Random, e.to_string())
                }
            })?;
        let tier = Arc::new(
            TieredBlob::new(scratch, assigned.ram_tier)
                .map_err(|e| TxError::new(Kind::Io, e.to_string()))?,
        );
        let store = Store::<F>::new(Box::new(tier.clone()));
        let start = self.host.now_ms();
        let paused = pnp_tx::host::park::paused_ms();
        let index_before = self.index.io_bytes().0;
        let srs_before = self.srs.paged().map_or(0, |s| s.bytes_read());
        let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v2::prove_paged(
            &self.srs,
            &self.head,
            &self.index,
            &store,
            &assigned.budget,
            &circuit,
            1,
            &[&committed, &pi],
            &mut transcript,
            rng,
        )
        .map_err(|e| match e {
            pnp_prover::Error::Store(e) if pnp_tx::limit::is_exceeded(&e) => {
                TxError::new(Kind::ScratchLimit, format!("{}: store: {e}", self.location))
            }
            pnp_prover::Error::Store(e) => TxError::new(Kind::Io, e.to_string()),
            e => TxError::new(Kind::Witness, e.to_string()),
        })?;
        let bytes = transcript.finalize();
        if bytes.len() > MAX_PROOF {
            return Err(TxError::new(Kind::Format, "proof exceeds cap"));
        }
        let pis: Vec<_> = pis.into_iter().map(Fr).collect();
        self.vk
            .verify(&PARAMS_VERIFIER, &Proof(bytes.clone()), pis.into_iter())
            .map_err(|_| {
                TxError::new(
                    Kind::Verify,
                    format!("{}: proof failed self-verification", self.location),
                )
            })?;
        let (read, written) = store.io_bytes();
        let split = store.io_split().unwrap_or_default();
        let ms_paused = pnp_tx::host::park::paused_ms().saturating_sub(paused);
        let stats = ProofStats {
            prove_ms: self
                .host
                .now_ms()
                .saturating_sub(start)
                .saturating_sub(ms_paused),
            ms_paused,
            scratch_high_water: store.high_water(),
            scratch_reserved: store.reserved(),
            scratch_read: read,
            scratch_written: written,
            scratch_disk_read: split.disk_read,
            scratch_disk_written: split.disk_written,
            ram_tier_used: tier.ram_bytes(),
            key_index_read: self.index.io_bytes().0.saturating_sub(index_before),
            srs_read: self
                .srs
                .paged()
                .map_or(0, |s| s.bytes_read())
                .saturating_sub(srs_before),
            ..Default::default()
        };
        Ok((bytes, stats))
    }
}
