//! The deployed circuits as a workload: the three circuits the
//! network runs — zswap/spend k=15, zswap/output k=14, dust/spend k=13 — on
//! the 0.7.1 line, through pnp-zkir-vm and the shipped proving key, from the
//! preimages pnp-conformance pins in `fixtures/deployed/manifest.txt`. The
//! preimages are Midnight-derived, so the repository does not carry them:
//! `ci/fetch-fixtures.sh` makes them in the fixture cache
//! (`pnp_fixtures::CONFORMANCE_DEPLOYED`). A build made while the cache has
//! them embeds them (`build.rs`), so a device build carries them without a
//! filesystem; otherwise [`preimage_bytes`] reads the cache at run time and a
//! missing one is the fixture rule (skip, or fail under
//! `PNP_REQUIRE_FIXTURES`). The keys and the SRS come from the zk-params cache
//! (`MIDNIGHT_PP`, else the XDG cache), which an embedder points at the
//! artefacts it shipped. The ledger crates are never linked: the fixture is
//! what the proof server would receive, already serialised.
//!
//! `pnp-conformance`'s `deployed_proof` is a thin wrapper over this, so the
//! FFI and the byte gate prove through one path.

use std::{
    borrow::Cow,
    io::{self, BufReader, Cursor, Read},
    path::PathBuf,
    sync::OnceLock,
};

use midnight_proofs_v1::{
    circuit::Value,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, Deserializable, Serializable};
use midnight_transient_crypto::{
    curve::Fr,
    proofs::{
        KeyLocation, Proof, ProofPreimage, ProverKey, Resolver, VerifierKey, Zkir, PARAMS_VERIFIER,
    },
};
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use pnp_keygen::v1::{index_digest, install_pk, read_pk, Key, KeyHead, Srs, SrsSource};
use pnp_store::{Budget, Store};
use pnp_zkir_vm::Preprocessed;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// What `build.rs` embedded from the fixture cache: one constant per file,
/// empty when the cache did not have the set at build time.
mod embedded {
    pub mod deployed {
        include!(concat!(env!("OUT_DIR"), "/deployed_fixtures.rs"));
    }
    pub mod tx {
        include!(concat!(env!("OUT_DIR"), "/tx_fixtures.rs"));
    }
}

/// `(key location, fixture name)`; the preimage is `<name>.preimage` of the
/// fixture cache's `conformance/deployed` ([`preimage_bytes`]).
pub const CIRCUITS: [(&str, &str); 3] = [
    ("midnight/dust/spend", "dust-spend"),
    ("midnight/zswap/output", "zswap-output"),
    ("midnight/zswap/spend", "zswap-spend"),
];

/// The preimages this build carries, in [`CIRCUITS`] order (empty slices when
/// it carries none).
const EMBEDDED_PREIMAGES: [&[u8]; 3] = [
    embedded::deployed::DUST_SPEND,
    embedded::deployed::ZSWAP_OUTPUT,
    embedded::deployed::ZSWAP_SPEND,
];

/// The pinned preimage bytes for a location: the copy this build embedded,
/// else the fixture cache's file (read once per process). `None` for a
/// location that is not a deployed circuit, and for a fixture that is neither
/// embedded nor cached, after the fixture rule (`pnp_fixtures::absent`: a
/// `skipped:` line the first time, or a panic under `PNP_REQUIRE_FIXTURES`).
pub fn preimage_bytes(loc: &str) -> Option<&'static [u8]> {
    static CACHED: [OnceLock<Option<Vec<u8>>>; 3] = [const { OnceLock::new() }; 3];
    let i = CIRCUITS.iter().position(|(l, _)| *l == loc)?;
    if !EMBEDDED_PREIMAGES[i].is_empty() {
        return Some(EMBEDDED_PREIMAGES[i]);
    }
    CACHED[i]
        .get_or_init(|| {
            pnp_fixtures::read(
                pnp_fixtures::CONFORMANCE_DEPLOYED,
                &format!("{}.preimage", CIRCUITS[i].1),
            )
        })
        .as_deref()
}

/// Whether all three preimages can be had (embedded or cached): the guard a
/// test puts first; `false` after the fixture rule printed its `skipped:` line
/// (or panicked under `PNP_REQUIRE_FIXTURES`).
pub fn fixtures_present() -> bool {
    CIRCUITS.iter().all(|(l, _)| preimage_bytes(l).is_some())
}

/// Whether this build carries the deployed preimages itself.
pub fn preimages_embedded() -> bool {
    EMBEDDED_PREIMAGES.iter().all(|b| !b.is_empty())
}

/// The five ledger 8 transaction fixtures whose keys are the built-in ones
/// (`contract-call` needs a dApp key keygen'd at test time), by name: the
/// ones the C ABI's `pnp_fixture_prove_tx` proves.
pub const TX_FIXTURES: [&str; 5] = [
    "shielded-transfer",
    "fallible-transfer",
    "claim-rewards",
    "empty-offer",
    "guaranteed-only",
];

const EMBEDDED_TX: [&[u8]; 5] = [
    embedded::tx::SHIELDED_TRANSFER,
    embedded::tx::FALLIBLE_TRANSFER,
    embedded::tx::CLAIM_REWARDS,
    embedded::tx::EMPTY_OFFER,
    embedded::tx::GUARANTEED_ONLY,
];

/// The unproven bytes of one of [`TX_FIXTURES`]: the embedded copy, else the
/// fixture cache's `conformance/tx/<name>.unproven` (read once per process);
/// `None` for another name (silently) and for a fixture that is neither
/// (after the fixture rule).
pub fn tx_fixture(name: &str) -> Option<&'static [u8]> {
    static CACHED: [OnceLock<Option<Vec<u8>>>; 5] = [const { OnceLock::new() }; 5];
    let i = TX_FIXTURES.iter().position(|n| *n == name)?;
    if !EMBEDDED_TX[i].is_empty() {
        return Some(EMBEDDED_TX[i]);
    }
    CACHED[i]
        .get_or_init(|| {
            pnp_fixtures::read(pnp_fixtures::CONFORMANCE_TX, &format!("{name}.unproven"))
        })
        .as_deref()
}

/// Whether this build carries the transaction fixtures itself.
pub fn tx_fixtures_embedded() -> bool {
    EMBEDDED_TX.iter().all(|b| !b.is_empty())
}

/// `goldens/deployed.txt`, embedded: `location seed sha256` per line.
pub const GOLDENS: &str = include_str!("../../pnp-conformance/goldens/deployed.txt");

/// The golden transcript hash for a location and prover seed, if recorded.
pub fn golden(loc: &str, seed: u8) -> Option<String> {
    GOLDENS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?, it.next()?.parse::<u8>().ok()?, it.next()?))
        })
        .find(|(l, s, _)| *l == loc && *s == seed)
        .map(|(_, _, h)| h.to_string())
}

/// The pinned preimage for a location, as the proof server would receive it
/// (`None` as [`preimage_bytes`]).
pub fn preimage(loc: &str) -> Option<ProofPreimage> {
    let bytes = preimage_bytes(loc)?;
    Some(tagged_deserialize(&mut &bytes[..]).expect("a pinned ProofPreimage"))
}

/// Why a deployed circuit could not be prepared.
#[derive(Debug)]
pub enum PrepareError {
    /// Not one of the three deployed circuits.
    UnknownLocation(String),
    /// The key is not in the zk-params cache (`ci/fetch-artefacts.sh`).
    MissingArtefacts(String),
    /// The preimage is neither embedded nor in the fixture cache
    /// (`ci/fetch-fixtures.sh`); the fixture rule has already run.
    MissingFixture(String),
    /// Anything else: a corrupt key, a preprocess failure, an unreadable SRS.
    Other(String),
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrepareError::UnknownLocation(l) => write!(f, "{l}: not a deployed circuit"),
            PrepareError::MissingArtefacts(l) => {
                write!(
                    f,
                    "{l}: not in {} (ci/fetch-artefacts.sh)",
                    pnp_zk_params::cache_dir().display()
                )
            }
            PrepareError::MissingFixture(l) => write!(
                f,
                "{l}: the preimage is not in {} (ci/fetch-fixtures.sh)",
                pnp_fixtures::dir(pnp_fixtures::CONFORMANCE_DEPLOYED).display()
            ),
            PrepareError::Other(e) => write!(f, "{e}"),
        }
    }
}

/// A deployed circuit with everything a proof needs resident: the IR, the
/// preprocessed run, the key, the SRS and the shipped verifying key.
pub struct Deployed {
    pub loc: &'static str,
    pub k: u32,
    /// Size of the pinned preimage, the FFI's `witness_bytes`.
    pub preimage_bytes: u32,
    ir: IrSource,
    pre: Preprocessed,
    max_bit_len: u8,
    key: Key,
    srs: Srs,
    vk: VerifierKey,
    pis: Vec<Fr>,
}

impl Deployed {
    /// Load the key, the SRS and the fixture for `loc` from the cache.
    pub fn prepare(loc: &str) -> Result<Deployed, PrepareError> {
        pnp_accel::execution::checkpoint();
        let (loc, _) = CIRCUITS
            .iter()
            .find(|(l, _)| *l == loc)
            .ok_or_else(|| PrepareError::UnknownLocation(loc.to_string()))?;
        let r = pnp_zk_params::CacheResolver::default();
        let m = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc))))
            .map_err(|e| PrepareError::Other(format!("{loc}: resolve: {e}")))?
            .ok_or_else(|| PrepareError::MissingArtefacts(loc.to_string()))?;
        pnp_accel::execution::checkpoint();
        let ir: IrSource = IrSource::load_from_tagged(Cursor::new(&m.ir_source))
            .map_err(|e| PrepareError::Other(format!("{loc}: ir: {e}")))?;
        let pk_wrapper: ProverKey<IrSource> =
            IrSource::load_prover_key_from_tagged(Cursor::new(&m.prover_key))
                .map_err(|e| PrepareError::Other(format!("{loc}: pk: {e}")))?;
        let vk: VerifierKey = tagged_deserialize(&mut &m.verifier_key[..])
            .map_err(|e| PrepareError::Other(format!("{loc}: vk: {e}")))?;
        // After the key: a box without the artefacts skips on those first.
        let bytes =
            preimage_bytes(loc).ok_or_else(|| PrepareError::MissingFixture(loc.to_string()))?;
        let preimage: ProofPreimage =
            tagged_deserialize(&mut &bytes[..]).expect("a pinned ProofPreimage");
        let pre = pnp_zkir_vm::preprocess(&ir, &preimage)
            .map_err(|e| PrepareError::Other(format!("{loc}: preprocess: {e}")))?;
        pnp_accel::execution::checkpoint();

        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed)
            .map_err(|e| PrepareError::Other(format!("{loc}: frame: {e}")))?;
        let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0)
            .map_err(|e| PrepareError::Other(format!("{loc}: unframe: {e}")))?;
        let mut payload = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut payload)
            .map_err(|e| PrepareError::Other(format!("{loc}: gunzip: {e}")))?;
        pnp_accel::execution::checkpoint();
        let (max_bit_len, k) = (payload[0], payload[1] as u32);
        let mut cursor = &payload[2..];
        let _rel = <IrSource as Relation>::read_relation(&mut cursor)
            .map_err(|e| PrepareError::Other(format!("{loc}: relation: {e}")))?;
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut cursor,
            SerdeFormat::RawBytesUnchecked,
            ir.used_chips(),
        )
        .map_err(|e| PrepareError::Other(format!("{loc}: read_pk: {e}")))?;
        pnp_accel::execution::checkpoint();
        let mut srs =
            Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")))
                .map_err(|e| PrepareError::Other(format!("{loc}: srs: {e}")))?;
        srs.compact();
        pnp_accel::execution::checkpoint();
        let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
        Ok(Deployed {
            loc,
            k,
            preimage_bytes: bytes.len() as u32,
            ir,
            pre,
            max_bit_len,
            key,
            srs,
            vk,
            pis,
        })
    }

    /// Corrupt one memory cell of the preprocessed run (a test's wrong witness).
    pub fn flip_memory(&mut self, i: usize) {
        let i = i % self.pre.memory.len();
        self.pre.memory[i] += midnight_curves_v1::Fq::from(1u64);
    }

    /// One proof, class-major, prover RNG seeded with `[seed; 32]`: the bytes
    /// the goldens hash.
    pub fn prove(&self, seed: u8) -> Result<Vec<u8>, String> {
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(self.pre.pis.clone()),
            Value::known(self.pre.clone()),
            Some(self.max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&self.pre);
        let pi =
            <IrSource as Relation>::format_instance(&self.pre.pis).map_err(|e| e.to_string())?;
        let mut t = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v1::prove(
            &self.srs,
            &self.key,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            pnp_prover::Quotient::ClassMajor,
            &mut t,
            &mut ChaCha20Rng::from_seed([seed; 32]),
        )
        .map(|_| t.finalize())
        .map_err(|e| e.to_string())
    }

    /// [`prove`](Self::prove) through the paged prover: the key as a
    /// [`KeyHead`] over `key_store` — [`KeyHead::from_key`] on
    /// [`key`](Self::key), or [`install`](Self::install) streamed from the
    /// artefact — the SRS through `srs` (resident, or
    /// [`SrsSource::Paged`] over [`srs_path`](Self::srs_path)), scratch on
    /// `scratch`, every block and window size from `budget`. The same bytes
    /// as [`prove`](Self::prove) for the same seed: `goldens/deployed.txt`.
    pub fn prove_paged(
        &self,
        seed: u8,
        srs: &SrsSource,
        head: &KeyHead,
        key_store: &Store<midnight_curves_v1::Fq>,
        scratch: &Store<midnight_curves_v1::Fq>,
        budget: &Budget,
    ) -> Result<Vec<u8>, String> {
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(self.pre.pis.clone()),
            Value::known(self.pre.clone()),
            Some(self.max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&self.pre);
        let pi =
            <IrSource as Relation>::format_instance(&self.pre.pis).map_err(|e| e.to_string())?;
        let mut t = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v1::prove_paged(
            srs,
            head,
            key_store,
            scratch,
            budget,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            &mut t,
            &mut ChaCha20Rng::from_seed([seed; 32]),
        )
        .map(|_| t.finalize())
        .map_err(|e| e.to_string())
    }

    /// The resident SRS `prepare` read (compacted: affine tables only).
    pub fn srs(&self) -> &Srs {
        &self.srs
    }

    /// The published `bls_midnight_2p<k>` file this circuit's SRS was read
    /// from — what [`SrsSource::Paged`] opens.
    pub fn srs_path(&self) -> PathBuf {
        pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{}", self.k))
    }

    /// Whether the shipped verifying key accepts `proof`.
    pub fn verify(&self, proof: &[u8]) -> bool {
        self.vk
            .verify(
                &PARAMS_VERIFIER,
                &Proof(proof.to_vec()),
                self.pis.iter().copied(),
            )
            .is_ok()
    }

    /// The resident key `prepare` read — what [`Deployed::install`] is held
    /// against.
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// The `.prover` artefact this circuit's key was read from.
    pub fn prover_path(&self) -> PathBuf {
        prover_key_path(self.loc).expect("a deployed location resolves")
    }

    /// The shipped key into `store` as a key index, streamed:
    /// the `.prover` file is walked through a `BufReader`
    /// — tag, SCALE length, gzip — straight into `install_pk`, so nothing the
    /// size of the payload is ever resident, where `prepare` inflates it whole.
    ///
    /// The relation inside the key must be the shipped IR byte for byte, as
    /// `prepare` requires by deserialising it; here the canonical IR is
    /// serialised once (kilobytes) and compared against the stream as it
    /// passes, which never decodes a second relation from the key.
    pub fn install(
        &self,
        store: &Store<midnight_curves_v1::Fq>,
        block: usize,
    ) -> Result<KeyHead, PrepareError> {
        let loc = self.loc;
        let other = |what: &'static str| {
            move |e: io::Error| PrepareError::Other(format!("{loc}: {what}: {e}"))
        };
        let path = self.prover_path();
        let file = std::fs::File::open(&path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => PrepareError::MissingArtefacts(loc.to_string()),
            _ => other("open")(e),
        })?;
        let mut r = BufReader::new(file);
        let mut gz = open_prover_stream(&mut r).map_err(other("frame"))?;
        let mut hdr = [0u8; 2];
        gz.read_exact(&mut hdr).map_err(other("gunzip"))?;
        if hdr != [self.max_bit_len, self.k as u8] {
            return Err(PrepareError::Other(format!(
                "{loc}: key header is not the shipped max_bit_len/k"
            )));
        }
        let mut canonical = Vec::new();
        <IrSource as Relation>::write_relation(&self.ir, &mut canonical)
            .map_err(other("serialise ir"))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut at = 0;
        while at < canonical.len() {
            let take = buf.len().min(canonical.len() - at);
            gz.read_exact(&mut buf[..take]).map_err(other("gunzip"))?;
            if buf[..take] != canonical[at..at + take] {
                return Err(PrepareError::Other(format!(
                    "{loc}: the relation inside the key is not the shipped IR"
                )));
            }
            at += take;
        }
        drop(buf);
        let head = install_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut gz,
            SerdeFormat::RawBytesUnchecked,
            self.ir.used_chips(),
            store,
            block,
        )
        .map_err(|e| PrepareError::Other(format!("{loc}: install_pk: {e}")))?;
        // As the FFI requires: nothing after the last column.
        let mut rest = [0u8; 1];
        if gz.read(&mut rest).map_err(other("gunzip"))? != 0 {
            return Err(PrepareError::Other(format!("{loc}: bytes after the key")));
        }
        Ok(head)
    }

    /// The digest a key index of this circuit is keyed by:
    /// [`pnp_keygen::v1::index_digest`] over the `.prover` artefact.
    pub fn index_digest(&self) -> Result<[u8; 32], PrepareError> {
        let loc = self.loc;
        let mut r =
            BufReader::new(std::fs::File::open(self.prover_path()).map_err(
                |e| match e.kind() {
                    io::ErrorKind::NotFound => PrepareError::MissingArtefacts(loc.to_string()),
                    _ => PrepareError::Other(format!("{loc}: open: {e}")),
                },
            )?);
        index_digest(&mut r).map_err(|e| PrepareError::Other(format!("{loc}: digest: {e}")))
    }
}

/// For the circuit `ZkStdLib` configures on the deployed line for an
/// architecture a zkir program can select (`used_chips`: the three flags,
/// one range-check column): its fixed columns after selector conversion,
/// and how many of them nothing reads in Lagrange form
/// (`pnp_keygen::lagrange_readers`) — the Lagrange columns a key index of
/// it leaves out. From the configuration alone; no key, no artefact.
/// `pnp-admit` holds its architecture table to this.
pub fn arch_fixed_columns(jubjub: bool, poseidon: bool, sha2_256: bool) -> (usize, usize) {
    let arch = midnight_zk_stdlib_v1::ZkStdLibArch {
        jubjub,
        poseidon,
        sha2_256,
        ..Default::default()
    };
    let cs = pnp_keygen::v1::key_circuit::<MidnightCircuit<'static, IrSource>>(arch)
        .expect("the architecture lowers");
    let readers = pnp_keygen::lagrange_readers(&cs);
    (readers.len(), readers.iter().filter(|&&r| !r).count())
}

/// Where the `.prover` artefact of a deployed location sits in the cache
/// (`MIDNIGHT_PP`, else the XDG cache), or `None` outside the `midnight/`
/// namespace.
pub fn prover_key_path(loc: &str) -> Option<PathBuf> {
    pnp_zk_params::CacheResolver::default()
        .base_for(loc)
        .map(|b| b.with_extension("prover"))
}

/// Past the framing of a `.prover` file to the key's bytes: the tag
/// `midnight:prover-key[v7](ir-source[v2]):`, the SCALE compact length of
/// the gzip blob, then the blob itself, inflated as it is read. The reader
/// returned yields the `MidnightPK` payload — `[max_bit_len][k][IrSource]`
/// then the proving key — without holding any of it.
fn open_prover_stream<R: Read>(r: &mut R) -> io::Result<flate2::read::GzDecoder<io::Take<&mut R>>> {
    let tag = format!(
        "{}prover-key[v7](ir-source[v2]):",
        midnight_serialize::GLOBAL_TAG
    );
    let mut got = vec![0u8; tag.len()];
    r.read_exact(&mut got)?;
    if got != tag.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a midnight prover key (tag mismatch)",
        ));
    }
    // Written as a `u64` (`ProverKey::serialize`), read by upstream as a
    // `Vec<u8>`'s `u32`: the wider one here, so a blob past 4 GiB frames.
    let len = <u64 as Deserializable>::deserialize(r, 0)?;
    Ok(flate2::read::GzDecoder::new(r.take(len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_goldens_are_embedded_and_the_fixtures_parse() {
        for (loc, _) in CIRCUITS {
            assert!(golden(loc, 42).is_some(), "{loc}: no golden for seed 42");
        }
        assert!(golden("midnight/zswap/spend", 7).is_none());
        assert!(preimage("midnight/nothing").is_none());
        assert!(
            tx_fixture("contract-call").is_none(),
            "not one the C ABI proves"
        );
        for (loc, _) in CIRCUITS {
            let Some(bytes) = preimage_bytes(loc) else {
                return; // the fixture rule ran: skipped, or failed under PNP_REQUIRE_FIXTURES
            };
            assert!(!bytes.is_empty(), "{loc}: no fixture bytes");
            assert!(preimage(loc).is_some(), "{loc}: fixture does not parse");
        }
        for name in TX_FIXTURES {
            let Some(bytes) = tx_fixture(name) else {
                return;
            };
            let file = format!("{name}.unproven");
            assert_eq!(
                pnp_fixtures::mismatch(pnp_fixtures::CONFORMANCE_TX, &file, bytes),
                None,
                "{name}: the embedded or cached fixture is not the pinned one"
            );
        }
    }
}
