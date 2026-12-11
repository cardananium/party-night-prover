//! The ledger 9 line of the shim: what `midnightntwrk/proof-server:9.0.x`
//! answers, over `pnp-tx-v9`.
//!
//! How 9.0.2 tells the proof versions apart (`proof-server/src/{endpoints,
//! versioned_ir}.rs` at the tag `proof-server-9.0.2`):
//!
//! * `/k`, `/check` and `/prove` read the **tag of the circuit's IR**
//!   (`peek_tag`): `ir-source[v2]` and `ir-source[v2-generic]` are ZKIR 2 (the
//!   IR's minor version 0 and 1 on the 0.7 proof line, 2 on the 0.8 line),
//!   `ir-source[v3-generic]` is ZKIR 3 (the 0.8 line), anything else is
//!   `Unsupported ZKIR tag: '<tag>'`. The preimage is one wire type for both
//!   (`ProofPreimageVersioned::V2`), and `/prove` answers
//!   `ProofVersioned::V2(proof)` whichever line proved it: the ledger's walk
//!   re-wraps the proof by the verifier key's tag (`verifier-key[v6]` →
//!   `V2`, `[v7]` → `V3`).
//! * `/prove-tx` decodes `(transaction[v12], map(string, proving-data))`, the
//!   ledger 9 transaction, and walks it with ZKIR 2's `LocalProvingProvider`
//!   only; the ledger 8 transaction (`transaction[v9]`) is refused with the
//!   decoder's `expected header tag` text, and a contract call whose circuit
//!   is ZKIR 3 with `expected one of 'ir-source[v2-generic]' or
//!   'ir-source[v2]', got 'ir-source[v3-generic]'.` (the route is deprecated;
//!   the wallet's path, `/check` and `/prove` per circuit, proves ZKIR 3). The
//!   shim refuses the same by default, so that a client that works against it
//!   works against the container; [`Ledger9Backend::zkir3_in_prove_tx`] lets
//!   it prove what the container refuses.
//!
//! [`Ledger9Backend`] decodes with the ledger 9 types, hands the circuits to
//! `pnp-tx-v9` (which picks the 0.7 or the 0.8 line by the resolved IR, as the
//! walk does), and answers in the container's bytes. Where 9.0.2 and the
//! shim differ is listed in the crate's README.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use midnight_base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use midnight_ledger_v9::dust::DustResolver;
use midnight_ledger_v9::prove::Resolver;
use midnight_ledger_v9::structure::{
    ProofMarker, ProofPreimageMarker, ProofPreimageVersioned, ProofVersioned, Signature,
    Transaction,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize, Tagged};
use midnight_storage_v3::db::InMemoryDB;
use midnight_transient_crypto_v3::commitment::PedersenRandomness;
use midnight_transient_crypto_v3::curve::Fr;
use midnight_transient_crypto_v3::proofs::{
    KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, WrappedIr,
};
use midnight_zswap_v9::prove::ZswapResolver;
use pnp_tx_v9::{CircuitProver, Kind, RawKeyMaterial, SuppliedKeys, TxError};
use rand::SeedableRng;

use crate::cache_dir;
use crate::engine::{Engine, Refusal};
use pnp_tx::wire::Route;

/// The transaction a ledger 9 wallet hands over: unproven, signed, over the
/// in-memory storage backend.
pub type UnprovenTx = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
/// What `/prove-tx` hands back.
pub type ProvenTx = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// The wire formats of proof-server 9.0.x, with the ledger 9 types. The
/// request builders are what `midnight-ledger-v9`'s `ProofServerProvider`
/// and the `/prove-tx` serializer produce; the decoders are the server's.
pub mod wire {
    use super::*;

    /// The directory of the table of the exchanges pinned from proof-server
    /// 9.0.2 (`manifest.txt`). The exchanges themselves are recorded into the
    /// fixture cache (`ci/fetch-fixtures.sh`, the set `conformance/wire-9.0.2`).
    pub fn pins_dir() -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test/pnp-conformance/fixtures/wire-9.0.2");
        dir.canonicalize().unwrap_or(dir)
    }

    /// Where the recorded 9.0.2 exchanges are: the fixture cache's
    /// `conformance/wire-9.0.2`.
    pub fn fixtures_dir() -> PathBuf {
        pnp_fixtures::dir(pnp_fixtures::WIRE_9)
    }

    fn bad(e: impl std::fmt::Display) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e.to_string())
    }

    /// The one preimage version the ledger has (`ProofPreimageVersioned` is
    /// `#[non_exhaustive]`: a later variant is an error here, not a silent
    /// match).
    fn latest(versioned: ProofPreimageVersioned) -> io::Result<ProofPreimage> {
        #[allow(unreachable_patterns)]
        match versioned {
            ProofPreimageVersioned::V2(p) => Ok((*p).clone()),
            _ => Err(bad("unsupported proof preimage version")),
        }
    }

    /// `/check` body: `tagged_serialize((ProofPreimageVersioned::V2(preimage), ir))`.
    pub fn encode_check_request(preimage: &ProofPreimage, ir: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        let versioned = ProofPreimageVersioned::V2(Arc::new(preimage.clone()));
        tagged_serialize(&(versioned, ir.map(|b| WrappedIr(b.to_vec()))), &mut out)
            .expect("in-memory serialization");
        out
    }

    /// `/prove` body: `tagged_serialize((ProofPreimageVersioned::V2(preimage), material, overwrite))`.
    pub fn encode_prove_request(
        preimage: &ProofPreimage,
        material: Option<&ProvingKeyMaterial>,
        overwrite_binding_input: Option<Fr>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let versioned = ProofPreimageVersioned::V2(Arc::new(preimage.clone()));
        tagged_serialize(
            &(versioned, material.cloned(), overwrite_binding_input),
            &mut out,
        )
        .expect("in-memory serialization");
        out
    }

    /// `/prove-tx` body: `tagged_serialize((tx, keys))`.
    pub fn encode_prove_tx_request(
        tx: &UnprovenTx,
        keys: &HashMap<KeyLocation, ProvingKeyMaterial>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        tagged_serialize(&(tx, keys), &mut out).expect("in-memory serialization");
        out
    }

    /// `tagged_serialize(tx)` alone, the bytes `pnp_tx_v9::Prover` takes.
    pub fn encode_tx(tx: &UnprovenTx) -> Vec<u8> {
        let mut out = Vec::new();
        tagged_serialize(tx, &mut out).expect("in-memory serialization");
        out
    }

    /// A decoded `/check` body.
    pub struct CheckRequest {
        pub preimage: ProofPreimage,
        pub ir: Option<Vec<u8>>,
    }

    /// A decoded `/prove` body.
    pub struct ProveRequest {
        pub preimage: ProofPreimage,
        pub material: Option<ProvingKeyMaterial>,
        pub overwrite_binding_input: Option<Fr>,
    }

    /// A decoded `/prove-tx` body.
    pub struct ProveTxRequest {
        pub tx: UnprovenTx,
        pub keys: HashMap<KeyLocation, ProvingKeyMaterial>,
    }

    pub fn decode_check_request(bytes: &[u8]) -> io::Result<CheckRequest> {
        let (versioned, ir): (ProofPreimageVersioned, Option<WrappedIr>) =
            tagged_deserialize(&mut &bytes[..])?;
        Ok(CheckRequest {
            preimage: latest(versioned)?,
            ir: ir.map(|w| w.0),
        })
    }

    pub fn decode_prove_request(bytes: &[u8]) -> io::Result<ProveRequest> {
        let (versioned, material, overwrite_binding_input): (
            ProofPreimageVersioned,
            Option<ProvingKeyMaterial>,
            Option<Fr>,
        ) = tagged_deserialize(&mut &bytes[..])?;
        Ok(ProveRequest {
            preimage: latest(versioned)?,
            material,
            overwrite_binding_input,
        })
    }

    pub fn decode_prove_tx_request(bytes: &[u8]) -> io::Result<ProveTxRequest> {
        let (tx, keys): (UnprovenTx, HashMap<KeyLocation, ProvingKeyMaterial>) =
            tagged_deserialize(&mut &bytes[..])?;
        Ok(ProveTxRequest { tx, keys })
    }

    /// `/check` 200 body: `tagged_serialize(Vec<Option<u64>>)`.
    pub fn encode_check_response(skips: &[Option<usize>]) -> Vec<u8> {
        let widened: Vec<Option<u64>> = skips.iter().map(|s| s.map(|n| n as u64)).collect();
        let mut out = Vec::new();
        tagged_serialize(&widened, &mut out).expect("in-memory serialization");
        out
    }

    pub fn decode_check_response(bytes: &[u8]) -> io::Result<Vec<Option<usize>>> {
        let v: Vec<Option<u64>> = tagged_deserialize(&mut &bytes[..])?;
        Ok(v.into_iter().map(|s| s.map(|n| n as usize)).collect())
    }

    /// `/prove` 200 body: `tagged_serialize(ProofVersioned::V2(proof))`,
    /// whichever proof line made the proof (see the module documentation).
    pub fn encode_prove_response(proof: Proof) -> Vec<u8> {
        let mut out = Vec::new();
        tagged_serialize(&ProofVersioned::V2(proof), &mut out).expect("in-memory serialization");
        out
    }

    /// The client side of `/prove`: the proof, from either discriminant.
    pub fn decode_prove_response(bytes: &[u8]) -> io::Result<ProofVersioned> {
        tagged_deserialize(&mut &bytes[..])
    }

    pub fn decode_prove_tx_response(bytes: &[u8]) -> io::Result<ProvenTx> {
        tagged_deserialize(&mut &bytes[..])
    }

    /// Every line of the 9.0.2 manifest, in file order.
    pub fn manifest() -> io::Result<Vec<pnp_tx::wire::ManifestLine>> {
        let text = std::fs::read_to_string(pins_dir().join("manifest.txt"))?;
        Ok(text
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .filter_map(pnp_tx::wire::ManifestLine::parse)
            .collect())
    }

    /// The header tag a route's request carries, as the container spells it
    /// in its 400: `midnight:<tag>:`.
    pub fn request_tag(route: Route) -> Option<String> {
        let tag = match route {
            Route::Check => <(ProofPreimageVersioned, Option<WrappedIr>) as Tagged>::tag(),
            Route::Prove => <(
                ProofPreimageVersioned,
                Option<ProvingKeyMaterial>,
                Option<Fr>,
            ) as Tagged>::tag(),
            Route::ProveTx => {
                <(UnprovenTx, HashMap<KeyLocation, ProvingKeyMaterial>) as Tagged>::tag()
            }
            _ => return None,
        };
        Some(format!("{}{tag}:", midnight_serialize::GLOBAL_TAG))
    }
}

/// The ledger's resolver over the key cache, plus the material a request
/// supplied: what `midnight-ledger-v9`'s `ProofServerProvider` needs to build
/// its request bodies, and what the in-process walk of a test resolves with.
pub struct Keys {
    pub resolver: Arc<Resolver>,
    supplied: Arc<Mutex<HashMap<KeyLocation, ProvingKeyMaterial>>>,
}

impl Keys {
    pub fn new() -> Self {
        let supplied: Arc<Mutex<HashMap<KeyLocation, ProvingKeyMaterial>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let for_resolver = supplied.clone();
        let zswap = MidnightDataProvider::new(
            FetchMode::OnDemand,
            OutputMode::Log,
            midnight_zswap_v9::ZSWAP_EXPECTED_FILES.to_owned(),
        )
        .expect("data provider (needs $HOME, $XDG_CACHE_HOME or $MIDNIGHT_PP)");
        let dust = MidnightDataProvider::new(
            FetchMode::OnDemand,
            OutputMode::Log,
            midnight_ledger_v9::dust::DUST_EXPECTED_FILES.to_owned(),
        )
        .expect("data provider");
        let resolver = Resolver::new(
            ZswapResolver(zswap),
            DustResolver(dust),
            Box::new(move |loc: KeyLocation| {
                let m = for_resolver.lock().unwrap().get(&loc).cloned();
                Box::pin(std::future::ready(Ok(m)))
            }),
        );
        Keys {
            resolver: Arc::new(resolver),
            supplied,
        }
    }

    /// Make a request's material resolvable for its key location.
    pub fn supply(&self, loc: KeyLocation, material: ProvingKeyMaterial) {
        self.supplied.lock().unwrap().insert(loc, material);
    }
}

impl Default for Keys {
    fn default() -> Self {
        Self::new()
    }
}

/// What a failed circuit looks like to the client: a request the server
/// decoded and refused (400, with the reason in this profile), or a failure
/// of the server's own.
fn refusal(e: TxError) -> Refusal {
    match e.kind {
        Kind::Io | Kind::Random => Refusal::Internal(e.to_string()),
        _ => Refusal::BadInput(e.what),
    }
}

/// Proof-server 9.0.x's answers over `pnp-tx-v9`: upstream's walk over our
/// paged contexts for `/prove-tx`, the same engine one circuit at a time for
/// `/check` and `/prove` (the wallet's own path: the ledger's `Transaction::
/// prove` runs in the wallet and posts one `/check` and one `/prove` per
/// circuit), a fresh `StdRng` from the OS CSPRNG for every proof.
///
/// Concurrency: `/prove-tx` requests take turns on the one `Prover` (its plan
/// is the whole memory budget) and `/prove` requests on `per_proof`; the container
/// proves up to `--num-workers` at once, the shim one transaction or one
/// circuit at a time.
pub struct Ledger9Backend {
    pub cache: PathBuf,
    prover: pnp_tx_v9::Prover,
    per_proof: Mutex<()>,
    zkir3_in_prove_tx: bool,
}

impl Ledger9Backend {
    pub fn new() -> Self {
        Self::with_config(pnp_tx_v9::Config::default())
    }

    /// Over the cache with `cfg` (threads, power mode, scratch dir, the
    /// concurrency cap).
    pub fn with_config(cfg: pnp_tx_v9::Config) -> Self {
        let cache = cache_dir();
        Ledger9Backend {
            prover: pnp_tx_v9::Prover::native(cache.clone(), cfg),
            cache,
            per_proof: Mutex::new(()),
            zkir3_in_prove_tx: false,
        }
    }

    /// Prove a ZKIR 3 contract call on `/prove-tx` (`true`) instead of
    /// refusing it as the container does (`false`, the default).
    pub fn zkir3_in_prove_tx(mut self, allow: bool) -> Self {
        self.zkir3_in_prove_tx = allow;
        self
    }

    fn engine(&self) -> &Arc<dyn CircuitProver> {
        self.prover.engine()
    }

    /// The IR of a built-in circuit from the cache.
    fn builtin_ir(&self, location: &str) -> Result<Arc<Vec<u8>>, Refusal> {
        if !pnp_tx::is_builtin(location) {
            return Err(Refusal::BadInput(format!(
                "couldn't find built-in key {location}"
            )));
        }
        match self.engine().material(location, &SuppliedKeys::new()) {
            Ok(Some(m)) => Ok(m.ir_source.clone()),
            Ok(None) => Err(Refusal::BadInput(format!(
                "couldn't find built-in key {location}"
            ))),
            Err(e) => Err(refusal(e)),
        }
    }
}

impl Default for Ledger9Backend {
    fn default() -> Self {
        Self::new()
    }
}

/// Upstream's `versioned_ir::check`/`prove` read the tag of the IR before
/// anything else: an unreadable tag and a tag no frontend takes are their own
/// errors, ahead of any key or proof work.
fn ir_tag_refusal(ir: &[u8]) -> Option<Refusal> {
    match midnight_serialize::peek_tag(&mut io::Cursor::new(ir)) {
        Err(e) => Some(Refusal::BadInput(e.to_string())),
        Ok(tag) => match tag.as_str() {
            "ir-source[v2]" | "ir-source[v2-generic]" | "ir-source[v3-generic]" => None,
            _ => Some(Refusal::BadInput(format!("Unsupported ZKIR tag: '{tag}'"))),
        },
    }
}

/// What the container's `/prove-tx` says to a contract call it cannot walk.
/// Its walk resolves each call's key (the built-in circuits from its cache, a
/// dApp's from the request) and reads the IR as a ZKIR 2 source
/// (`IrSource::load_from_tagged`), before any proof is made.
fn zkir2_walk_refusal(
    tx: &UnprovenTx,
    keys: &HashMap<KeyLocation, ProvingKeyMaterial>,
) -> Option<Refusal> {
    for (_, call) in tx.calls() {
        let location = call.proof.key_location();
        if pnp_tx::is_builtin(&location.0) {
            continue;
        }
        let Some(material) = keys.get(location) else {
            return Some(Refusal::BadInput(format!(
                "attempted to check proof for '{}' without circuit data!",
                location.0
            )));
        };
        match midnight_serialize::peek_tag(&mut io::Cursor::new(&material.ir_source)) {
            Err(e) => return Some(Refusal::BadInput(e.to_string())),
            Ok(tag) if tag == "ir-source[v2]" || tag == "ir-source[v2-generic]" => {}
            Ok(tag) => {
                return Some(Refusal::BadInput(format!(
                    "expected one of 'ir-source[v2-generic]' or 'ir-source[v2]', got '{tag}'."
                )))
            }
        }
    }
    None
}

impl Engine for Ledger9Backend {
    fn name(&self) -> String {
        format!(
            "pnp-tx-v9 (ledger 9: the 0.7 and the 0.8 proof line by the circuit's IR; OsRng per proof) for /prove-tx, /check and /prove over {}; {} threads",
            self.cache.display(),
            self.prover.engine().config().threads()
        )
    }

    fn k(&self, body: &[u8]) -> Result<u8, Refusal> {
        pnp_tx_v9::ir_k(body).map_err(|e| Refusal::Undecodable(e.to_string()))
    }

    fn check(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let req =
            wire::decode_check_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        // The container checks a supplied IR without key material (the check
        // needs only the circuit), and resolves a built-in circuit's IR from
        // its cache when none is supplied.
        let ir = match req.ir {
            Some(ir) => Arc::new(ir),
            None => self.builtin_ir(&req.preimage.key_location.0)?,
        };
        let skips = pnp_tx_v9::check_ir(&ir, &req.preimage)
            .map_err(|e| Refusal::BadInput(e.to_string()))?;
        Ok(wire::encode_check_response(&skips))
    }

    fn prove(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let req =
            wire::decode_prove_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        let mut preimage = req.preimage;
        if let Some(b) = req.overwrite_binding_input {
            preimage.binding_input = b;
        }
        let location = preimage.key_location.0.to_string();
        let engine = self.engine();
        // The container reads the tag of the IR before anything else: the
        // request's own when it brings key material, else the resolved
        // circuit's (`couldn't find key <loc>` when nothing resolves).
        let ir: Arc<Vec<u8>> = match &req.material {
            Some(m) => Arc::new(m.ir_source.clone()),
            None => match engine.material(&location, &SuppliedKeys::new()) {
                Ok(Some(m)) => m.ir_source.clone(),
                Ok(None) => return Err(Refusal::BadInput(format!("couldn't find key {location}"))),
                Err(e) => return Err(refusal(e)),
            },
        };
        if let Some(r) = ir_tag_refusal(&ir) {
            return Err(r);
        }
        // A key a request supplies for a built-in location is not used: the
        // ledger's resolver answers the `midnight/*` locations from the cache
        // before it asks the request's.
        let mut supplied = SuppliedKeys::new();
        if !pnp_tx::is_builtin(&location) {
            if let Some(m) = req.material {
                supplied.insert(location.clone(), RawKeyMaterial::from(m));
            }
        }
        let material = match engine.material(&location, &supplied) {
            Ok(Some(m)) => m,
            Ok(None) => return Err(Refusal::BadInput(format!("couldn't find key {location}"))),
            Err(e) => return Err(refusal(e)),
        };
        let total = engine.host().memory_budget(None).0;
        let estimate = engine
            .estimate(&location, &supplied, total)
            .map_err(refusal)?;
        let mut rng = rand::rngs::StdRng::from_seed(pnp_tx::os_seed().map_err(refusal)?);
        let proved = {
            let _turn = self.per_proof.lock().unwrap_or_else(|p| p.into_inner());
            engine.prove(&preimage, &supplied, &estimate.assigned, &mut rng)
        };
        match proved {
            Ok(out) => Ok(wire::encode_prove_response(Proof(out.bytes))),
            Err(e) if e.kind == Kind::Witness => {
                // The proof's own text names the stage and the location; the
                // container's is the circuit's, which the check reproduces.
                match pnp_tx_v9::check_ir(&material.ir_source, &preimage) {
                    Err(c) => Err(Refusal::BadInput(c.to_string())),
                    Ok(_) => Err(refusal(e)),
                }
            }
            Err(e) => Err(refusal(e)),
        }
    }

    fn prove_tx(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let req =
            wire::decode_prove_tx_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        if !self.zkir3_in_prove_tx {
            if let Some(refusal) = zkir2_walk_refusal(&req.tx, &req.keys) {
                return Err(refusal);
            }
        }
        // As in `/prove`: material for a built-in location is not used.
        let keys: SuppliedKeys = req
            .keys
            .into_iter()
            .filter(|(loc, _)| !pnp_tx::is_builtin(&loc.0))
            .map(|(loc, m)| (loc.0.into_owned(), RawKeyMaterial::from(m)))
            .collect();
        let bytes = wire::encode_tx(&req.tx);
        let proved = self
            .prover
            .prove_transaction(&bytes, &keys, &pnp_tx_v9::Options::default())
            .map_err(refusal)?;
        Ok(proved.bytes)
    }

    fn fetch_params(&self, k: u8) -> anyhow::Result<()> {
        let name = MidnightDataProvider::name_k(k);
        anyhow::ensure!(
            self.cache.join(&name).is_file(),
            "no {name} in {}",
            self.cache.display()
        );
        Ok(())
    }
}

/// Gate 3 for ledger 9: the container's proven transaction against
/// ours on the same unproven bytes — every field but the proof bytes equal,
/// every proof the same length, every proof accepted by the ledger under the
/// shipped verifier keys.
pub mod gate {
    use midnight_ledger_v9::structure::{
        ContractAction, ProofMarker, ProofVersioned, SignatureKind, Transaction,
    };
    use midnight_serialize::Serializable;
    use midnight_storage_v3::db::InMemoryDB;
    use midnight_storage_v3::Storable;

    use super::ProvenTx;

    /// Every proof in a proven transaction, in structure order, with where
    /// it sits: `intent[<seg>].call[<i>]`, `intent[<seg>].dust[<i>]`,
    /// `guaranteed.input[<i>]`, `guaranteed.output[<i>]`,
    /// `guaranteed.transient[<i>].{input,output}`, `fallible[<seg>].…`.
    pub fn proof_lengths<S, B>(
        tx: &Transaction<S, ProofMarker, B, InMemoryDB>,
    ) -> Vec<(String, usize)>
    where
        S: SignatureKind<InMemoryDB>,
        B: Storable<InMemoryDB>,
    {
        let mut out = Vec::new();
        let Transaction::Standard(stx) = tx else {
            return out;
        };
        let mut intents: Vec<_> = stx
            .intents
            .iter()
            .map(|kv| (*kv.0, (*kv.1).clone()))
            .collect();
        intents.sort_by_key(|(seg, _)| *seg);
        for (seg, intent) in intents {
            for (i, action) in intent.actions.iter_deref().enumerate() {
                if let ContractAction::Call(call) = action {
                    #[allow(unreachable_patterns)]
                    let len = match &call.proof {
                        ProofVersioned::V2(p) | ProofVersioned::V3(p) => p.0.len(),
                        _ => 0,
                    };
                    out.push((format!("intent[{seg}].call[{i}]"), len));
                }
            }
            if let Some(da) = intent.dust_actions.as_ref() {
                for (i, spend) in da.spends.iter_deref().enumerate() {
                    out.push((format!("intent[{seg}].dust[{i}]"), spend.proof.0.len()));
                }
            }
        }
        let offer = |name: &str,
                     o: &midnight_zswap_v9::Offer<
            midnight_transient_crypto_v3::proofs::Proof,
            midnight_storage_v3::db::InMemoryDB,
        >,
                     out: &mut Vec<(String, usize)>| {
            for (i, inp) in o.inputs.iter_deref().enumerate() {
                out.push((format!("{name}.input[{i}]"), inp.proof.0.len()));
            }
            for (i, o) in o.outputs.iter_deref().enumerate() {
                out.push((format!("{name}.output[{i}]"), o.proof.0.len()));
            }
            for (i, t) in o.transient.iter_deref().enumerate() {
                out.push((
                    format!("{name}.transient[{i}].input"),
                    t.proof_input.0.len(),
                ));
                out.push((
                    format!("{name}.transient[{i}].output"),
                    t.proof_output.0.len(),
                ));
            }
        };
        if let Some(g) = stx.guaranteed_coins.as_ref() {
            offer("guaranteed", g, &mut out);
        }
        let mut fallible: Vec<_> = stx
            .fallible_coins
            .iter()
            .map(|kv| (*kv.0, (*kv.1).clone()))
            .collect();
        fallible.sort_by_key(|(seg, _)| *seg);
        for (seg, o) in fallible {
            offer(&format!("fallible[{seg}]"), &o, &mut out);
        }
        out
    }

    /// `tagged`-less serialisation of everything but the proofs.
    pub fn erased_bytes(tx: &ProvenTx) -> Vec<u8> {
        let mut out = Vec::new();
        Serializable::serialize(&tx.erase_proofs(), &mut out).expect("in-memory serialization");
        out
    }

    /// The structural comparison. `Ok(lengths)` with the proofs' positions
    /// and lengths when equal; `Err` names the first difference.
    pub fn compare(theirs: &ProvenTx, ours: &ProvenTx) -> Result<Vec<(String, usize)>, String> {
        if erased_bytes(theirs) != erased_bytes(ours) {
            return Err(
                "erase_proofs() differs: a field other than a proof is not the container's".into(),
            );
        }
        let a = proof_lengths(theirs);
        let b = proof_lengths(ours);
        if a.len() != b.len() {
            return Err(format!(
                "{} proofs in the container's, {} in ours",
                a.len(),
                b.len()
            ));
        }
        for ((pa, la), (pb, lb)) in a.iter().zip(&b) {
            if pa != pb {
                return Err(format!("proof order differs: {pa} vs {pb}"));
            }
            if la != lb {
                return Err(format!(
                    "{pa}: proof length {la} (container) vs {lb} (ours)"
                ));
            }
        }
        Ok(b)
    }
}
