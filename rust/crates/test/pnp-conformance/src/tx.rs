//! The transaction gate: the fixtures
//! of `pnp_workload::tx` proved through **upstream's walk** —
//! `midnight-ledger 8.1.0`'s `Transaction::prove`, verbatim, driven by
//! `pollster` — by three providers that share one split discipline and
//! differ only in what `prove` does:
//!
//! * [`UpstreamProvider`] — upstream's `ProofPreimage::prove` (the proof
//!   server's in-process path, `zkir_v2::LocalProvingProvider` restated with
//!   the walk recorded). It is what the fixtures are *accepted* against and
//!   where the walk is *read* from; it is **not** where the byte goldens come
//!   from, because unpatched upstream is nondeterministic (a
//!   `std::HashMap` walk in the lookup permutation, thread-count-dependent
//!   blinding) — `tests/tx_goldens.rs` runs it twice and shows the bytes
//!   move.
//! * [`GoldenProvider`] — our own prover (`pnp_prover::v1::prove`, the same
//!   prover the per-proof goldens hold) with the child `StdRng` as the
//!   proof's RNG, self-verified against the location's verifier key. Its
//!   `tagged_serialize(proven)` is deterministic across runs and thread
//!   counts and is what `goldens/tx.txt` records; `pnp-tx`'s `PnpProvider`
//!   with the same seed must reproduce every line.
//! * [`TraceProvider`] — no proving at all: [`describe`] walks a fixture in
//!   milliseconds and returns the split tree, which `fixtures/tx/<name>.walk`
//!   pins.
//!
//! # The split, exactly
//!
//! The root is `StdRng::seed_from_u64(seed)`. `split()` is upstream's:
//! `<StdRng as base_crypto::rng::SplittableRng>::split`, i.e.
//! `StdRng::from_rng(&mut parent)`, which advances the parent. A child's
//! path is the sequence of split indices from the root (`"2.0"`: the
//! root's third child's first child); the leaf that reaches `prove` owns its
//! `StdRng` outright and hands it to the prover. [`Visit::probe`] is the
//! first `u64` the leaf's stream yields — a fingerprint of the RNG tree
//! that a provider can check without proving.
//!
//! # Seeds
//!
//! Every entry point here takes a seed and is a conformance fixture: none of
//! it sees a real witness. The production provider (`pnp-tx`) seeds its root
//! from OS entropy once per transaction.

use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, Cursor, Read},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use midnight_base_crypto::rng::SplittableRng;
use midnight_proofs_v1::{
    circuit::Value,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, Deserializable, Serializable};
use midnight_transient_crypto::{
    curve::Fr,
    proofs::{
        KeyLocation, ParamsProver, ParamsProverProvider, Proof, ProofPreimage, ProvingError,
        ProvingKeyMaterial, ProvingProvider, Resolver, VerifierKey, Zkir, PARAMS_VERIFIER,
    },
};
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use pnp_keygen::v1::{read_pk, Key, Srs};
use pnp_workload::tx::{CacheParams, Fixture, Proven, INITIAL_COST_MODEL};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha2::{Digest, Sha256};

pub use pnp_workload::tx::{
    build, deserialize, deserialize_proven, serialize, serialize_proven, Unproven,
    EXTERNAL_LOCATION, NAMES,
};

// ---- paths -------------------------------------------------------------------------

/// `fixtures/tx`: the pins this repository keeps for the transaction
/// fixtures (`manifest.txt`, the walks, `keys.txt`). The fixtures themselves
/// are Midnight-derived and live in the fixture cache ([`fixture_path`]).
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("tx")
}

/// `<fixture cache>/conformance/tx/<name>.unproven`: `tagged_serialize` of the
/// unproven transaction, made by `ci/fetch-fixtures.sh` and pinned by
/// `fixtures/tx/manifest.txt`.
pub fn fixture_path(name: &str) -> PathBuf {
    pnp_fixtures::dir(pnp_fixtures::CONFORMANCE_TX).join(format!("{name}.unproven"))
}

/// `fixtures/tx/<name>.walk`: the split tree, one line per visit ([`Walk::render`]).
pub fn walk_path(name: &str) -> PathBuf {
    fixtures_dir().join(format!("{name}.walk"))
}

/// `fixtures/tx/keys.txt`: the external key material's `k` and SHA-256s.
pub fn keys_path() -> PathBuf {
    fixtures_dir().join("keys.txt")
}

/// `goldens/tx.txt`.
pub fn goldens_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("goldens")
        .join("tx.txt")
}

/// The pinned unproven transaction, read from the fixture cache and checked
/// against its pin; `None` after the fixture rule (`pnp_fixtures::absent`)
/// when it is not there.
pub fn fixture(name: &str) -> Option<Unproven> {
    let bytes = pnp_fixtures::read(pnp_fixtures::CONFORMANCE_TX, &format!("{name}.unproven"))?;
    Some(deserialize(&bytes).unwrap_or_else(|e| {
        panic!(
            "{}: not an unproven transaction: {e}",
            fixture_path(name).display()
        )
    }))
}

/// Hex SHA-256, the form the goldens record.
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::hex(&Sha256::digest(bytes))
}

// ---- the walk --------------------------------------------------------------------

/// What a visit was: the ledger asks `check` for a contract call (the pi
/// skips that place the noops) and `prove` for every proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Check,
    Prove,
}

/// One call on a provider, as the ledger's walk made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Visit {
    pub kind: Kind,
    /// The order of `prove` calls (checks are numbered apart).
    pub index: usize,
    pub location: String,
    /// Split indices from the root; the leaf's RNG is the root split along it.
    pub path: Vec<u32>,
    /// Whether the ledger overwrote the preimage's binding input (contract
    /// calls and dust spends do; zswap coins do not).
    pub binding_overwritten: bool,
    /// The circuit's `k`, from the prover key's header.
    pub k: u8,
    /// The first `u64` of the leaf's RNG stream (`prove` only).
    pub probe: Option<u64>,
}

impl Visit {
    fn render(&self) -> String {
        let path = if self.path.is_empty() {
            "root".to_string()
        } else {
            self.path
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(".")
        };
        match self.kind {
            Kind::Check => format!(
                "check {} {} {} - k={} -",
                self.index, self.location, path, self.k
            ),
            Kind::Prove => format!(
                "prove {} {} {} {} k={} {:016x}",
                self.index,
                self.location,
                path,
                if self.binding_overwritten {
                    "overwrite"
                } else {
                    "keep"
                },
                self.k,
                self.probe.unwrap_or(0)
            ),
        }
    }

    fn parse(line: &str) -> Option<Visit> {
        let mut it = line.split_whitespace();
        let kind = match it.next()? {
            "check" => Kind::Check,
            "prove" => Kind::Prove,
            _ => return None,
        };
        let index = it.next()?.parse().ok()?;
        let location = it.next()?.to_string();
        let path = match it.next()? {
            "root" => Vec::new(),
            p => p
                .split('.')
                .map(|x| x.parse().ok())
                .collect::<Option<Vec<u32>>>()?,
        };
        let binding_overwritten = it.next()? == "overwrite";
        let k = it.next()?.strip_prefix("k=")?.parse().ok()?;
        let probe = match it.next()? {
            "-" => None,
            h => Some(u64::from_str_radix(h, 16).ok()?),
        };
        Some(Visit {
            kind,
            index,
            location,
            path,
            binding_overwritten,
            k,
            probe,
        })
    }
}

/// The visits of one transaction, in the order the ledger made them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walk(pub Vec<Visit>);

impl Walk {
    /// The `prove` visits in call order.
    pub fn proofs(&self) -> Vec<&Visit> {
        self.0.iter().filter(|v| v.kind == Kind::Prove).collect()
    }

    /// The text `fixtures/tx/<name>.walk` holds.
    pub fn render(&self, name: &str, seed: u64) -> String {
        let mut out = format!(
            "# {name}: midnight-ledger 8.1.0's Transaction::prove walk over fixtures/tx/{name}.unproven, root StdRng::seed_from_u64({seed}).\n\
             # kind index location split_path binding k probe\n\
             #   split_path: split indices from the root (child i of child j = \"j.i\"); the leaf's StdRng is StdRng::from_rng along it\n\
             #   binding: overwrite = the ledger passed Some(binding_input) to prove; keep = None\n\
             #   probe: the first u64 the leaf's stream yields, before the prover draws (prove lines only)\n"
        );
        for v in &self.0 {
            out.push_str(&v.render());
            out.push('\n');
        }
        out
    }

    /// The inverse of [`render`](Self::render); comment lines are skipped.
    pub fn parse(text: &str) -> Walk {
        Walk(
            text.lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                .map(|l| Visit::parse(l).unwrap_or_else(|| panic!("walk: bad line {l:?}")))
                .collect(),
        )
    }

    /// The pinned walk of a fixture.
    pub fn pinned(name: &str) -> Walk {
        let path = walk_path(name);
        Walk::parse(
            &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        )
    }
}

// ---- keys and the SRS ----------------------------------------------------------------

/// `[max_bit_len, k]` from a `.prover` artefact's framing: the tag, the
/// `u64` length, then the gzip stream's first two bytes — nothing else is
/// inflated.
pub fn key_header(prover_key: &[u8]) -> io::Result<(u8, u8)> {
    let tag = format!(
        "{}prover-key[v7](ir-source[v2]):",
        midnight_serialize::GLOBAL_TAG
    );
    let mut r = prover_key;
    if r.len() < tag.len() || &r[..tag.len()] != tag.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a midnight prover key (tag mismatch)",
        ));
    }
    r = &r[tag.len()..];
    let len = <u64 as Deserializable>::deserialize(&mut r, 0)?;
    let mut gz = flate2::read::GzDecoder::new(r.take(len));
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)?;
    Ok((hdr[0], hdr[1]))
}

/// Key material for every location a fixture can name: the three built-in
/// locations from the zk-params cache (`pnp_zk_params::CacheResolver`), the
/// dApp's from what the fixture supplies (`Fixture::external`), the SRS
/// from [`CacheParams`]. Both halves of upstream's `Resolver` contract, no
/// network, no `MidnightDataProvider`.
pub struct TxResolver {
    cache: pnp_zk_params::CacheResolver,
    external: HashMap<String, ProvingKeyMaterial>,
    params: CacheParams,
    resolved: Mutex<HashMap<String, Option<Arc<ProvingKeyMaterial>>>>,
}

impl TxResolver {
    pub fn new(external: impl IntoIterator<Item = (String, ProvingKeyMaterial)>) -> Self {
        TxResolver {
            cache: pnp_zk_params::CacheResolver::default(),
            external: external.into_iter().collect(),
            params: CacheParams::default(),
            resolved: Mutex::new(HashMap::new()),
        }
    }

    /// For a fixture: its external keys.
    pub fn for_fixture(f: &Fixture) -> Self {
        Self::new(f.external.iter().cloned())
    }

    /// The material for `loc`, once.
    pub fn material(&self, loc: &str) -> io::Result<Option<Arc<ProvingKeyMaterial>>> {
        if let Some(m) = self.resolved.lock().unwrap().get(loc) {
            return Ok(m.clone());
        }
        let m = if let Some(m) = self.external.get(loc) {
            Some(Arc::new(m.clone()))
        } else {
            pollster::block_on(
                self.cache
                    .resolve_key(KeyLocation(Cow::Owned(loc.to_string()))),
            )?
            .map(Arc::new)
        };
        self.resolved
            .lock()
            .unwrap()
            .insert(loc.to_string(), m.clone());
        Ok(m)
    }

    /// The SRS for `k`.
    pub fn params(&self, k: u8) -> io::Result<ParamsProver> {
        self.params.get(k)
    }
}

impl Resolver for TxResolver {
    async fn resolve_key(&self, key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        Ok(self.material(&key.0)?.map(|m| (*m).clone()))
    }
}

impl ParamsProverProvider for TxResolver {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        self.params(k)
    }
}

/// A circuit on **our** prover from upstream's key material: the IR, the
/// key read from the `.prover` payload (`read_pk`), the SRS from the cache
/// (compacted), the shipped verifier key. The resident counterpart of the
/// paged context `pnp-tx` builds per location.
pub struct Circuit {
    pub loc: String,
    pub k: u8,
    pub max_bit_len: u8,
    ir: IrSource,
    key: Key,
    srs: Arc<Srs>,
    vk: VerifierKey,
}

impl Circuit {
    /// Load `loc` from `m`; `srs` is shared across circuits of one `k`.
    pub fn from_material(
        loc: &str,
        m: &ProvingKeyMaterial,
        srs_cache: &Mutex<HashMap<u8, Arc<Srs>>>,
    ) -> Result<Circuit, String> {
        let err = |what: &str, e: &dyn std::fmt::Display| format!("{loc}: {what}: {e}");
        let ir =
            IrSource::load_from_tagged(Cursor::new(&m.ir_source)).map_err(|e| err("ir", &e))?;
        let vk: VerifierKey =
            tagged_deserialize(&mut &m.verifier_key[..]).map_err(|e| err("vk", &e))?;
        let pk_wrapper = IrSource::load_prover_key_from_tagged(Cursor::new(&m.prover_key))
            .map_err(|e| err("pk", &e))?;
        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).map_err(|e| err("frame", &e))?;
        let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0)
            .map_err(|e| err("unframe", &e))?;
        let mut payload = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut payload)
            .map_err(|e| err("gunzip", &e))?;
        let (max_bit_len, k) = (payload[0], payload[1]);
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as Relation>::read_relation(&mut cursor).map_err(|e| err("relation", &e))?;
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut cursor,
            SerdeFormat::RawBytesUnchecked,
            ir.used_chips(),
        )
        .map_err(|e| err("read_pk", &e))?;
        let srs = {
            let mut cache = srs_cache.lock().unwrap();
            match cache.get(&k) {
                Some(s) => s.clone(),
                None => {
                    let mut s =
                        Srs::read_file(&CacheParams::path(k)).map_err(|e| err("srs", &e))?;
                    s.compact();
                    let s = Arc::new(s);
                    cache.insert(k, s.clone());
                    s
                }
            }
        };
        Ok(Circuit {
            loc: loc.to_string(),
            k,
            max_bit_len,
            ir,
            key,
            srs,
            vk,
        })
    }

    /// The out-of-circuit run: the pi skips the ledger's `check` wants.
    pub fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, String> {
        pnp_zkir_vm::preprocess(&self.ir, preimage)
            .map(|p| p.pi_skips)
            .map_err(|e| format!("{}: preprocess: {e}", self.loc))
    }

    /// One proof, class-major, drawing from `rng`: `(proof bytes, public inputs)`.
    pub fn prove<R: RngCore + rand::CryptoRng>(
        &self,
        preimage: &ProofPreimage,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Vec<Fr>), String> {
        let pre = pnp_zkir_vm::preprocess(&self.ir, preimage)
            .map_err(|e| format!("{}: preprocess: {e}", self.loc))?;
        let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(pre.pis.clone()),
            Value::known(pre.clone()),
            Some(self.max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
        let pi = <IrSource as Relation>::format_instance(&pre.pis)
            .map_err(|e| format!("{}: {e}", self.loc))?;
        let mut t = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v1::prove(
            &self.srs,
            &self.key,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            pnp_prover::Quotient::ClassMajor,
            &mut t,
            rng,
        )
        .map_err(|e| format!("{}: {e}", self.loc))?;
        Ok((t.finalize(), pis))
    }

    /// Whether the location's verifier key accepts `proof` for `pis`.
    pub fn verify(&self, proof: &[u8], pis: &[Fr]) -> bool {
        self.vk
            .verify(
                &PARAMS_VERIFIER,
                &Proof(proof.to_vec()),
                pis.iter().copied(),
            )
            .is_ok()
    }
}

// ---- the providers ----------------------------------------------------------------

/// The key material and circuits of one resolver, loaded once and shared
/// by every walk over it — what `pnp-tx` warms at plan time. Reusing one
/// across [`prove_golden_in`] calls is the warm case; a fresh one per call
/// ([`prove_golden`]) reads and inflates every `.prover` again.
pub struct Circuits {
    pub resolver: TxResolver,
    circuits: Mutex<HashMap<String, Arc<Circuit>>>,
    srs: Mutex<HashMap<u8, Arc<Srs>>>,
}

impl Circuits {
    pub fn new(resolver: TxResolver) -> Arc<Circuits> {
        Arc::new(Circuits {
            resolver,
            circuits: Mutex::new(HashMap::new()),
            srs: Mutex::new(HashMap::new()),
        })
    }

    /// For a fixture: its external keys over the cache.
    pub fn for_fixture(f: &Fixture) -> Arc<Circuits> {
        Self::new(TxResolver::for_fixture(f))
    }

    fn material(&self, loc: &str) -> Result<Arc<ProvingKeyMaterial>, ProvingError> {
        self.resolver
            .material(loc)?
            .ok_or_else(|| ProvingError::msg(format!("no key material for '{loc}'")))
    }

    /// The circuit for `loc` on our prover, loaded once.
    pub fn circuit(&self, loc: &str) -> Result<Arc<Circuit>, ProvingError> {
        if let Some(c) = self.circuits.lock().unwrap().get(loc) {
            return Ok(c.clone());
        }
        let m = self.material(loc)?;
        let c = Arc::new(Circuit::from_material(loc, &m, &self.srs).map_err(ProvingError::msg)?);
        self.circuits
            .lock()
            .unwrap()
            .insert(loc.to_string(), c.clone());
        Ok(c)
    }

    /// Load every location of a fixture now (the plan-time warm-up).
    pub fn warm(&self, f: &Fixture) -> Result<(), ProvingError> {
        for (loc, _) in pnp_workload::tx::preimages(&f.tx) {
            self.circuit(&loc)?;
        }
        Ok(())
    }

    fn k_of(&self, loc: &str) -> Result<u8, ProvingError> {
        if let Some(c) = self.circuits.lock().unwrap().get(loc) {
            return Ok(c.k);
        }
        Ok(key_header(&self.material(loc)?.prover_key)?.1)
    }
}

/// What every provider of one walk shares: the circuits, the walk being
/// recorded, the call counters.
pub struct Shared {
    pub circuits: Arc<Circuits>,
    walk: Mutex<Walk>,
    proves: AtomicUsize,
    checks: AtomicUsize,
}

impl Shared {
    pub fn new(circuits: Arc<Circuits>) -> Arc<Shared> {
        Arc::new(Shared {
            circuits,
            walk: Mutex::new(Walk::default()),
            proves: AtomicUsize::new(0),
            checks: AtomicUsize::new(0),
        })
    }

    fn material(&self, loc: &str) -> Result<Arc<ProvingKeyMaterial>, ProvingError> {
        self.circuits.material(loc)
    }

    fn circuit(&self, loc: &str) -> Result<Arc<Circuit>, ProvingError> {
        self.circuits.circuit(loc)
    }

    fn k_of(&self, loc: &str) -> Result<u8, ProvingError> {
        self.circuits.k_of(loc)
    }

    fn record(&self, v: Visit) {
        self.walk.lock().unwrap().0.push(v);
    }

    /// The walk recorded so far.
    pub fn walk(&self) -> Walk {
        self.walk.lock().unwrap().clone()
    }
}

/// The split discipline every provider here shares.
#[derive(Clone)]
struct Node {
    rng: StdRng,
    path: Vec<u32>,
    children: u32,
    shared: Arc<Shared>,
}

impl Node {
    fn root(seed: u64, shared: Arc<Shared>) -> Node {
        Node {
            rng: StdRng::seed_from_u64(seed),
            path: Vec::new(),
            children: 0,
            shared,
        }
    }

    fn split(&mut self) -> Node {
        // Upstream's: `StdRng::from_rng(&mut self.rng)` (midnight-base-crypto 1.0.0, src/rng.rs:42).
        let rng = SplittableRng::split(&mut self.rng);
        let mut path = self.path.clone();
        path.push(self.children);
        self.children += 1;
        Node {
            rng,
            path,
            children: 0,
            shared: self.shared.clone(),
        }
    }

    fn visit_check(&self, loc: &str) -> Result<(), ProvingError> {
        let index = self.shared.checks.fetch_add(1, Ordering::SeqCst);
        let k = self.shared.k_of(loc)?;
        self.shared.record(Visit {
            kind: Kind::Check,
            index,
            location: loc.to_string(),
            path: self.path.clone(),
            binding_overwritten: false,
            k,
            probe: None,
        });
        Ok(())
    }

    fn visit_prove(&self, loc: &str, overwritten: bool) -> Result<(), ProvingError> {
        let index = self.shared.proves.fetch_add(1, Ordering::SeqCst);
        let k = self.shared.k_of(loc)?;
        let probe = self.rng.clone().next_u64();
        self.shared.record(Visit {
            kind: Kind::Prove,
            index,
            location: loc.to_string(),
            path: self.path.clone(),
            binding_overwritten: overwritten,
            k,
            probe: Some(probe),
        });
        Ok(())
    }
}

/// Upstream's in-process prover behind upstream's walk: `check` and `prove`
/// are `ProofPreimage::check` / `ProofPreimage::prove::<IrSource>` (which
/// self-verifies), the RNG the child `StdRng`. Nondeterministic bytes
/// (unpatched upstream is nondeterministic); deterministic structure and walk.
pub struct UpstreamProvider(Node);

impl UpstreamProvider {
    pub fn new(seed: u64, shared: Arc<Shared>) -> Self {
        UpstreamProvider(Node::root(seed, shared))
    }
}

impl ProvingProvider for UpstreamProvider {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
        let loc = preimage.key_location.0.as_ref();
        self.0.visit_check(loc)?;
        let m = self.0.shared.material(loc)?;
        let ir = IrSource::load_from_tagged(Cursor::new(&m.ir_source))?;
        preimage.check(&ir)
    }
    async fn prove(
        self,
        preimage: &ProofPreimage,
        overwrite_binding_input: Option<Fr>,
    ) -> Result<Proof, ProvingError> {
        let loc = preimage.key_location.0.as_ref();
        self.0.visit_prove(loc, overwrite_binding_input.is_some())?;
        let mut preimage = preimage.clone();
        if let Some(b) = overwrite_binding_input {
            preimage.binding_input = b;
        }
        let circuits = self.0.shared.circuits.clone();
        Ok(preimage
            .prove::<IrSource>(self.0.rng, &circuits.resolver, &circuits.resolver)
            .await?
            .0)
    }
    fn split(&mut self) -> Self {
        UpstreamProvider(self.0.split())
    }
}

/// Our prover behind upstream's walk: `check` through `pnp-zkir-vm`, `prove`
/// through `pnp_prover::v1::prove` on a [`Circuit`] per location with the
/// child `StdRng` as the proof's RNG, self-verified. Deterministic: the
/// goldens.
pub struct GoldenProvider(Node);

impl GoldenProvider {
    pub fn new(seed: u64, shared: Arc<Shared>) -> Self {
        GoldenProvider(Node::root(seed, shared))
    }
}

impl ProvingProvider for GoldenProvider {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
        let loc = preimage.key_location.0.as_ref();
        self.0.visit_check(loc)?;
        self.0
            .shared
            .circuit(loc)?
            .check(preimage)
            .map_err(ProvingError::msg)
    }
    async fn prove(
        mut self,
        preimage: &ProofPreimage,
        overwrite_binding_input: Option<Fr>,
    ) -> Result<Proof, ProvingError> {
        let loc = preimage.key_location.0.as_ref();
        let circuit = self.0.shared.circuit(loc)?;
        self.0.visit_prove(loc, overwrite_binding_input.is_some())?;
        let mut preimage = preimage.clone();
        if let Some(b) = overwrite_binding_input {
            preimage.binding_input = b;
        }
        let (bytes, pis) = circuit
            .prove(&preimage, &mut self.0.rng)
            .map_err(ProvingError::msg)?;
        if !circuit.verify(&bytes, &pis) {
            return Err(ProvingError::msg(format!(
                "{loc}: self-verification failed (prover and verifier keys do not match?)"
            )));
        }
        Ok(Proof(bytes))
    }
    fn split(&mut self) -> Self {
        GoldenProvider(self.0.split())
    }
}

/// The walk without the proofs: `check` is the real out-of-circuit run (the
/// ledger needs the pi skips to place its noops), `prove` records the visit
/// and returns an empty proof.
pub struct TraceProvider(Node);

impl TraceProvider {
    pub fn new(seed: u64, shared: Arc<Shared>) -> Self {
        TraceProvider(Node::root(seed, shared))
    }
}

impl ProvingProvider for TraceProvider {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
        let loc = preimage.key_location.0.as_ref();
        self.0.visit_check(loc)?;
        let m = self.0.shared.material(loc)?;
        let ir = IrSource::load_from_tagged(Cursor::new(&m.ir_source))?;
        pnp_zkir_vm::preprocess(&ir, preimage)
            .map(|p| p.pi_skips)
            .map_err(|e| ProvingError::msg(format!("{loc}: preprocess: {e}")))
    }
    async fn prove(
        self,
        preimage: &ProofPreimage,
        overwrite_binding_input: Option<Fr>,
    ) -> Result<Proof, ProvingError> {
        self.0.visit_prove(
            preimage.key_location.0.as_ref(),
            overwrite_binding_input.is_some(),
        )?;
        Ok(Proof(Vec::new()))
    }
    fn split(&mut self) -> Self {
        TraceProvider(self.0.split())
    }
}

// ---- driving the walk -------------------------------------------------------------

/// A proven fixture and how it was made.
pub struct Outcome {
    pub proven: Proven,
    pub walk: Walk,
    /// Wall time of `Transaction::prove`, milliseconds.
    pub ms: f64,
}

impl Outcome {
    /// `tagged_serialize(proven)`.
    pub fn bytes(&self) -> Vec<u8> {
        serialize_proven(&self.proven)
    }
    /// SHA-256 of [`bytes`](Self::bytes): the golden.
    pub fn sha256(&self) -> String {
        sha256_hex(&self.bytes())
    }
    /// SHA-256 of `tagged_serialize(proven.erase_proofs())`: the structure
    /// without the proof bytes, which every provider reproduces.
    pub fn erased_sha256(&self) -> String {
        let mut out = Vec::new();
        midnight_serialize::tagged_serialize(&self.proven.erase_proofs(), &mut out)
            .expect("in-memory serialisation");
        sha256_hex(&out)
    }
}

fn drive<P: ProvingProvider>(
    fixture: &Fixture,
    provider: P,
    shared: &Shared,
) -> Result<Outcome, String> {
    let t = Instant::now();
    let proven = pollster::block_on(fixture.tx.prove(provider, &INITIAL_COST_MODEL))
        .map_err(|e| format!("{}: Transaction::prove: {e:?}", fixture.name))?;
    let ms = t.elapsed().as_secs_f64() * 1e3;
    Ok(Outcome {
        proven,
        walk: shared.walk(),
        ms,
    })
}

/// Upstream's walk with upstream's prover, root `StdRng::seed_from_u64(seed)`,
/// over `circuits`. Needs no runtime: `Transaction::prove` is a plain `async
/// fn` and every provider here completes synchronously inside it, so
/// `pollster::block_on` drives it (the `tokio::runtime::Handle` in
/// `prove.rs` is `mock_prove`'s, and `Handle::try_current` there tolerates
/// no runtime).
pub fn prove_with_upstream_in(
    circuits: &Arc<Circuits>,
    fixture: &Fixture,
    seed: u64,
) -> Result<Outcome, String> {
    let shared = Shared::new(circuits.clone());
    drive(
        fixture,
        UpstreamProvider::new(seed, shared.clone()),
        &shared,
    )
}

/// [`prove_with_upstream_in`] over fresh [`Circuits`].
pub fn prove_with_upstream(fixture: &Fixture, seed: u64) -> Result<Outcome, String> {
    prove_with_upstream_in(&Circuits::for_fixture(fixture), fixture, seed)
}

/// Upstream's walk with our prover over `circuits`: the golden.
pub fn prove_golden_in(
    circuits: &Arc<Circuits>,
    fixture: &Fixture,
    seed: u64,
) -> Result<Outcome, String> {
    let shared = Shared::new(circuits.clone());
    drive(fixture, GoldenProvider::new(seed, shared.clone()), &shared)
}

/// [`prove_golden_in`] over fresh [`Circuits`]: every key read and inflated
/// again (the cold case).
pub fn prove_golden(fixture: &Fixture, seed: u64) -> Result<Outcome, String> {
    prove_golden_in(&Circuits::for_fixture(fixture), fixture, seed)
}

/// The walk order of a fixture — every `check` and `prove` the ledger makes,
/// with its location, split path and RNG probe — without proving anything.
pub fn describe(fixture: &Fixture, seed: u64) -> Result<Walk, String> {
    let shared = Shared::new(Circuits::for_fixture(fixture));
    drive(fixture, TraceProvider::new(seed, shared.clone()), &shared).map(|o| o.walk)
}

// ---- the goldens file --------------------------------------------------------------

/// One line of `goldens/tx.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Golden {
    pub fixture: String,
    /// The root seed (`StdRng::seed_from_u64`).
    pub seed: u64,
    /// The number of proofs in the transaction.
    pub proofs: usize,
    /// SHA-256 of `tagged_serialize(proven)`.
    pub sha256: String,
    /// SHA-256 of `tagged_serialize(proven.erase_proofs())`.
    pub erased_sha256: String,
}

/// The recorded goldens; empty when the file does not exist yet.
pub fn goldens() -> Vec<Golden> {
    let Ok(text) = std::fs::read_to_string(goldens_path()) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 5 {
                panic!("goldens/tx.txt: bad line {l:?}");
            }
            fn bad<T>(what: &str, l: &str) -> T {
                panic!("goldens/tx.txt: bad {what} in {l:?}")
            }
            Golden {
                fixture: f[0].to_string(),
                seed: f[1].parse::<u64>().unwrap_or_else(|_| bad("seed", l)),
                proofs: f[2]
                    .parse::<usize>()
                    .unwrap_or_else(|_| bad("proof count", l)),
                sha256: f[3].to_string(),
                erased_sha256: f[4].to_string(),
            }
        })
        .collect()
}

/// The golden for a fixture and seed, if recorded.
pub fn golden(fixture: &str, seed: u64) -> Option<Golden> {
    goldens()
        .into_iter()
        .find(|g| g.fixture == fixture && g.seed == seed)
}

/// The text of `goldens/tx.txt` for these lines.
pub fn render_goldens(lines: &[Golden]) -> String {
    let mut out = String::from(
        "# The transaction fixtures (fixtures/tx/*.unproven) proved through midnight-ledger\n\
         # 8.1.0's own Transaction::prove with pnp-conformance's GoldenProvider: our prover on the\n\
         # 0.7.1 line (class-major quotient), the RNG tree the ledger splits from a root\n\
         # StdRng::seed_from_u64(seed) (base-crypto's split = StdRng::from_rng), each leaf's\n\
         # StdRng as that proof's RNG. sha256 = hex SHA-256 of tagged_serialize(proven);\n\
         # erased = the same of tagged_serialize(proven.erase_proofs()), the structure without\n\
         # the proof bytes, which upstream's in-process prover also reproduces (its proof bytes\n\
         # it does not: unpatched upstream is nondeterministic). Regenerate with PNP_UPDATE_GOLDEN=1\n\
         # and explain the change in the commit — see tests/tx_goldens.rs.\n#\n\
         # fixture  seed  proofs  sha256  erased\n",
    );
    for g in lines {
        out.push_str(&format!(
            "{} {} {} {} {}\n",
            g.fixture, g.seed, g.proofs, g.sha256, g.erased_sha256
        ));
    }
    out
}

/// `fixtures/tx/keys.txt`: the external key material, pinned by digest.
pub fn render_keys(entries: &[(String, u8, ProvingKeyMaterial)]) -> String {
    let mut out = String::from(
        "# The dApp-supplied key material of the contract fixture: upstream's keygen (Zkir::keygen)\n\
         # of pnp_workload::tx::count_ir over bls_midnight_2p<k>, serialised as the .prover/.verifier/.bzkir\n\
         # triple. Rebuilt at test time (deterministic); these digests pin it.\n#\n\
         # location  k  sha256(prover)  sha256(verifier)  sha256(bzkir)  bytes(prover)\n",
    );
    for (loc, k, m) in entries {
        out.push_str(&format!(
            "{loc} {k} {} {} {} {}\n",
            sha256_hex(&m.prover_key),
            sha256_hex(&m.verifier_key),
            sha256_hex(&m.ir_source),
            m.prover_key.len()
        ));
    }
    out
}
