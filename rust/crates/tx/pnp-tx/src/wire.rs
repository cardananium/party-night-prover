//! The proof server's wire format, pinned from the running
//! `midnightntwrk/proof-server:8.1.0` container.
//!
//! Every shape here was taken from the server, not designed. There are three
//! sources:
//!
//! * the container names the tag it expects in its 400 body
//!   (`expected header tag 'midnight:(…)':`);
//! * the ledger's own client builds the same bytes (`midnight-ledger 8.1.0`
//!   `test_utilities::ProofServerProvider::{check,proving}_request_body`,
//!   `serialize_request_body`);
//! * `pnp-conformance/fixtures/wire/*.{req,resp}` hold one exchange per route
//!   per fixture, recorded against the container by the `pin-wire` binary of
//!   `pnp-proof-server`.
//!
//! The tests at the bottom decode every pinned request and re-encode every
//! pinned response.
//!
//! The routes of 8.1.0, as the binary registers them (`strings` on
//! `midnight-proof-server`, `endpoints::{check,prove,prove_transaction,
//! get_k,fetch_k,health,ready}`) and as the container answered:
//!
//! | route | method | request body | 200 body |
//! | --- | --- | --- | --- |
//! | `/check` | POST | `midnight:(proof-preimage-versioned,option(wrapped-ir)):…` | `midnight:vec(option(u64)):…` |
//! | `/prove` | POST | `midnight:(proof-preimage-versioned,option(proving-data),option(fr-bls)):…` | `midnight:proof-versioned:…` |
//! | `/prove-tx` | POST | `midnight:(transaction[v9](signature[v1],proof-preimage,embedded-fr[v1]),map(string,proving-data)):…` | `midnight:transaction[v9](signature[v1],proof,embedded-fr[v1]):…` |
//! | `/k` | POST | a raw `IrSource` (`midnight:ir-source[v2]:…`) | the circuit's `k`, decimal text |
//! | `/version` | GET | — | `8.1.0`, `text/plain` |
//! | `/health` | GET | — | `{"status":"ok","timestamp":"…"}` |
//! | `/ready` | GET | — | `{"status":"ok","jobsProcessing":0,"jobsPending":0,"jobCapacity":0,"timestamp":"…"}` |
//! | `/proof-versions` | GET | — | `["V2"]`, `text/plain` |
//! | `/fetch-params/{k}` | GET | — | `success`, after the SRS for `k` is in the cache |
//!
//! There is no `/check-tx` in 8.1.0 (404, GET and POST).
//!
//! `/prove-tx` is the route the ledger marks `#[deprecated]`, and the
//! `httpClientProofProvider` of `midnight-js` stopped using it at 3.0.0. From
//! that version on, the wallet runs `Transaction::prove` in its own ledger
//! wasm and POSTs one `/check` and one `/prove` per circuit
//! (`createCheckPayload`, `createProvingPayload` in
//! `@midnight-ntwrk/ledger-v8`). Those two routes carry the requests of a
//! wallet, and `/prove-tx` is the transaction-level route.
//!
//! A decode failure is a `400 Bad Request` with the text of the `io::Error`
//! as a `text/plain` body, exactly as the container returns it.
//! `pnp-proof-server` returns the same.

use std::collections::HashMap;
use std::io;

use midnight_base_crypto::signatures::Signature;
use midnight_ledger::structure::{
    ProofMarker, ProofPreimageMarker, ProofPreimageVersioned, ProofVersioned, Transaction,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize, Tagged};
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::commitment::PedersenRandomness;
use midnight_transient_crypto::curve::Fr;
use midnight_transient_crypto::proofs::{
    KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, WrappedIr,
};

/// The transaction a wallet hands over: unproven, signed with the network's
/// signature scheme, over the in-memory storage backend.
pub type UnprovenTx = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
/// What the server hands back from `/prove-tx`.
pub type ProvenTx = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// The three key locations the server resolves itself; a client sends no
/// material for these (`ProofServerProvider::is_builtin_key`).
pub const BUILTIN_KEYS: [&str; 4] = [
    "midnight/zswap/spend",
    "midnight/zswap/output",
    "midnight/zswap/sign",
    "midnight/dust/spend",
];

/// The version string the container returns on `/version`: the ledger's.
/// This crate proves with the same ledger, so `pnp-proof-server` returns the
/// same string.
pub const LEDGER_VERSION: &str = "8.1.0";
/// `/proof-versions`, verbatim.
pub const PROOF_VERSIONS: &str = "[\"V2\"]";

/// A route of the 8.1.0 proof server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    Check,
    Prove,
    ProveTx,
    K,
    Version,
    Health,
    Ready,
    ProofVersions,
    /// `/fetch-params/{k}`; the `k` is the path segment.
    FetchParams(u8),
}

impl Route {
    /// The route for a request path, or `None` for the container's 404.
    pub fn from_path(path: &str) -> Option<Route> {
        let path = path.split('?').next().unwrap_or(path);
        Some(match path {
            "/check" => Route::Check,
            "/prove" => Route::Prove,
            "/prove-tx" => Route::ProveTx,
            "/k" => Route::K,
            "/version" => Route::Version,
            "/health" => Route::Health,
            "/ready" => Route::Ready,
            "/proof-versions" => Route::ProofVersions,
            _ => {
                let k = path.strip_prefix("/fetch-params/")?;
                if k.contains('/') {
                    return None;
                }
                Route::FetchParams(k.parse().ok()?)
            }
        })
    }

    /// The path, as the container registers it.
    pub fn path(self) -> String {
        match self {
            Route::Check => "/check".into(),
            Route::Prove => "/prove".into(),
            Route::ProveTx => "/prove-tx".into(),
            Route::K => "/k".into(),
            Route::Version => "/version".into(),
            Route::Health => "/health".into(),
            Route::Ready => "/ready".into(),
            Route::ProofVersions => "/proof-versions".into(),
            Route::FetchParams(k) => format!("/fetch-params/{k}"),
        }
    }

    /// `POST` for the four routes with a body, `GET` otherwise.
    pub fn method(self) -> &'static str {
        match self {
            Route::Check | Route::Prove | Route::ProveTx | Route::K => "POST",
            _ => "GET",
        }
    }

    /// The fixture stem (`check`, `prove`, `prove-tx`, `k`, …).
    pub fn stem(self) -> String {
        match self {
            Route::FetchParams(k) => format!("fetch-params-{k}"),
            r => r.path()[1..].to_string(),
        }
    }
}

/// `POST /check`: the preimage and, for a key the server does not have, the
/// circuit's IR. `(ProofPreimageVersioned, Option<WrappedIr>)`.
///
/// `Debug` prints the key location and sizes only: a preimage carries the
/// private transcript, and a request must never reach a log.
#[derive(Clone)]
pub struct CheckRequest {
    pub preimage: ProofPreimage,
    pub ir: Option<Vec<u8>>,
}

impl std::fmt::Debug for CheckRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckRequest")
            .field("key_location", &self.preimage.key_location.0)
            .field("ir", &self.ir.as_ref().map(|i| i.len()))
            .finish()
    }
}

/// `POST /prove`: the preimage, the key material for a non-builtin location,
/// and the binding input the ledger overwrites for a contract call.
/// `(ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>)`.
#[derive(Clone)]
pub struct ProveRequest {
    pub preimage: ProofPreimage,
    pub material: Option<ProvingKeyMaterial>,
    pub overwrite_binding_input: Option<Fr>,
}

impl std::fmt::Debug for ProveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveRequest")
            .field("key_location", &self.preimage.key_location.0)
            .field(
                "material",
                &self
                    .material
                    .as_ref()
                    .map(|m| (m.prover_key.len(), m.verifier_key.len(), m.ir_source.len())),
            )
            .field(
                "overwrite_binding_input",
                &self.overwrite_binding_input.is_some(),
            )
            .finish()
    }
}

/// `POST /prove-tx`: the unproven transaction and the material for every
/// contract call's key location. `(Transaction, HashMap<KeyLocation, ProvingKeyMaterial>)`.
#[derive(Clone)]
pub struct ProveTxRequest {
    pub tx: UnprovenTx,
    pub keys: HashMap<KeyLocation, ProvingKeyMaterial>,
}

/// A decoded request body for one of the three proving routes.
#[derive(Clone)]
pub enum Request {
    Check(CheckRequest),
    Prove(ProveRequest),
    ProveTx(ProveTxRequest),
}

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// The one preimage version 8.1.0 speaks (`/proof-versions` = `["V2"]`);
/// the enum is `#[non_exhaustive]` upstream, so a later variant is an error
/// here rather than a silent match.
fn latest(versioned: ProofPreimageVersioned) -> io::Result<ProofPreimage> {
    #[allow(unreachable_patterns)]
    match versioned {
        ProofPreimageVersioned::V2(p) => Ok((*p).clone()),
        _ => Err(bad("unsupported proof preimage version")),
    }
}

/// Whether a key location is one the server resolves itself.
pub fn is_builtin_key(loc: &KeyLocation) -> bool {
    BUILTIN_KEYS.contains(&loc.0.as_ref())
}

// ---- requests: the client side (what the ledger's ProofServerProvider and
// midnight-js's createCheckPayload / createProvingPayload send) -------------

/// The `/check` body: `tagged_serialize((ProofPreimageVersioned::V2(preimage), ir.map(WrappedIr)))`.
pub fn encode_check_request(preimage: &ProofPreimage, ir: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    let versioned = ProofPreimageVersioned::V2(std::sync::Arc::new(preimage.clone()));
    tagged_serialize(&(versioned, ir.map(|b| WrappedIr(b.to_vec()))), &mut out)
        .expect("in-memory serialization");
    out
}

/// The `/prove` body: `tagged_serialize((ProofPreimageVersioned::V2(preimage), material, overwrite))`.
pub fn encode_prove_request(
    preimage: &ProofPreimage,
    material: Option<&ProvingKeyMaterial>,
    overwrite_binding_input: Option<Fr>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let versioned = ProofPreimageVersioned::V2(std::sync::Arc::new(preimage.clone()));
    tagged_serialize(
        &(versioned, material.cloned(), overwrite_binding_input),
        &mut out,
    )
    .expect("in-memory serialization");
    out
}

/// The `/prove-tx` body: `tagged_serialize((tx, keys))`, the deprecated
/// `serialize_request_body` / `createProvingTransactionPayload`.
pub fn encode_prove_tx_request(
    tx: &UnprovenTx,
    keys: &HashMap<KeyLocation, ProvingKeyMaterial>,
) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(&(tx, keys), &mut out).expect("in-memory serialization");
    out
}

/// `tagged_serialize(tx)` alone — the bytes the hosts' `prove_transaction`
/// takes (`pnp_prove_tx`, `pnpw_prove_tx`): the `/prove-tx` body without its
/// key map, which the hosts pass beside it.
pub fn encode_prove_tx_request_tx_only(tx: &UnprovenTx) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(tx, &mut out).expect("in-memory serialization");
    out
}

// ---- requests: the server side -------------------------------------------

/// Decode a `/check` body. The error text is what the container puts in its
/// 400 body (`expected header tag '…', got '…'`, or the serializer's).
pub fn decode_check_request(bytes: &[u8]) -> io::Result<CheckRequest> {
    let (versioned, ir): (ProofPreimageVersioned, Option<WrappedIr>) =
        tagged_deserialize(&mut &bytes[..])?;
    Ok(CheckRequest {
        preimage: latest(versioned)?,
        ir: ir.map(|w| w.0),
    })
}

/// Decode a `/prove` body.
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

/// Decode a `/prove-tx` body.
pub fn decode_prove_tx_request(bytes: &[u8]) -> io::Result<ProveTxRequest> {
    let (tx, keys): (UnprovenTx, HashMap<KeyLocation, ProvingKeyMaterial>) =
        tagged_deserialize(&mut &bytes[..])?;
    Ok(ProveTxRequest { tx, keys })
}

/// Decode the body of a POST to one of the three proving routes.
pub fn decode_request(route: Route, bytes: &[u8]) -> io::Result<Request> {
    Ok(match route {
        Route::Check => Request::Check(decode_check_request(bytes)?),
        Route::Prove => Request::Prove(decode_prove_request(bytes)?),
        Route::ProveTx => Request::ProveTx(decode_prove_tx_request(bytes)?),
        r => return Err(bad(format!("{} takes no request body to decode", r.path()))),
    })
}

/// The header tag a route's request carries, as the container spells it in
/// its 400: `midnight:<tag>:`.
pub fn request_tag(route: Route) -> Option<String> {
    let tag = match route {
        Route::Check => <(ProofPreimageVersioned, Option<WrappedIr>) as Tagged>::tag(),
        Route::Prove => <(
            ProofPreimageVersioned,
            Option<ProvingKeyMaterial>,
            Option<Fr>,
        ) as Tagged>::tag(),
        Route::ProveTx => <(UnprovenTx, HashMap<KeyLocation, ProvingKeyMaterial>) as Tagged>::tag(),
        _ => return None,
    };
    Some(format!("{}{tag}:", midnight_serialize::GLOBAL_TAG))
}

// ---- responses ------------------------------------------------------------

/// `/check` 200 body: `tagged_serialize(Vec<Option<u64>>)` — the skip
/// sequence, `usize` widened to `u64` as the server does.
pub fn encode_check_response(skips: &[Option<usize>]) -> Vec<u8> {
    let widened: Vec<Option<u64>> = skips.iter().map(|s| s.map(|n| n as u64)).collect();
    let mut out = Vec::new();
    tagged_serialize(&widened, &mut out).expect("in-memory serialization");
    out
}

/// The client side of `/check`.
pub fn decode_check_response(bytes: &[u8]) -> io::Result<Vec<Option<usize>>> {
    let v: Vec<Option<u64>> = tagged_deserialize(&mut &bytes[..])?;
    Ok(v.into_iter().map(|s| s.map(|n| n as usize)).collect())
}

/// `/prove` 200 body: `tagged_serialize(ProofVersioned::V2(proof))`.
pub fn encode_prove_response(proof: &Proof) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(&ProofVersioned::V2(proof.clone()), &mut out)
        .expect("in-memory serialization");
    out
}

/// The client side of `/prove`.
pub fn decode_prove_response(bytes: &[u8]) -> io::Result<Proof> {
    #[allow(unreachable_patterns)]
    match tagged_deserialize(&mut &bytes[..])? {
        ProofVersioned::V2(proof) => Ok(proof),
        _ => Err(bad("unsupported proof version")),
    }
}

/// `/prove-tx` 200 body: `tagged_serialize(proven)`.
pub fn encode_prove_tx_response(tx: &ProvenTx) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(tx, &mut out).expect("in-memory serialization");
    out
}

/// The client side of `/prove-tx`.
pub fn decode_prove_tx_response(bytes: &[u8]) -> io::Result<ProvenTx> {
    tagged_deserialize(&mut &bytes[..])
}

/// The header tag a route's 200 response carries.
pub fn response_tag(route: Route) -> Option<String> {
    let tag = match route {
        Route::Check => <Vec<Option<u64>> as Tagged>::tag(),
        Route::Prove => <ProofVersioned as Tagged>::tag(),
        Route::ProveTx => <ProvenTx as Tagged>::tag(),
        _ => return None,
    };
    Some(format!("{}{tag}:", midnight_serialize::GLOBAL_TAG))
}

/// The JSON of `/health`, with the container's timestamp format:
/// `YYYY-MM-DD HH:MM:SS.fffffffff +00:00:00`.
///
/// That is the default `Display` of an `OffsetDateTime` in `time`, which
/// `pnp-proof-server` reproduces field for field.
pub fn health_json(timestamp: &str) -> String {
    format!("{{\"status\":\"ok\",\"timestamp\":\"{timestamp}\"}}")
}

/// `/ready`'s JSON.
pub fn ready_json(
    jobs_processing: u64,
    jobs_pending: u64,
    job_capacity: u64,
    timestamp: &str,
) -> String {
    format!(
        "{{\"status\":\"ok\",\"jobsProcessing\":{jobs_processing},\"jobsPending\":{jobs_pending},\"jobCapacity\":{job_capacity},\"timestamp\":\"{timestamp}\"}}"
    )
}

/// The container's timestamp: `YYYY-MM-DD HH:MM:SS.nnnnnnnnn +00:00:00`.
pub fn timestamp_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let nanos = now.subsec_nanos();
    // Civil-from-days (Howard Hinnant), enough for a health line.
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{nanos:09} +00:00:00",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// The directory of the pinned exchanges' table (`manifest.txt`), from any
/// crate in the workspace. The exchanges themselves are recorded from the
/// container into the fixture cache (`ci/fetch-fixtures.sh`, the set
/// `conformance/wire`), never into the repository.
pub fn pins_dir() -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/fixtures/wire");
    dir.canonicalize().unwrap_or(dir)
}

/// One line of `fixtures/wire/manifest.txt`:
/// `stem route method status content-type req-bytes resp-bytes sha256(req) sha256(resp)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestLine {
    pub stem: String,
    pub route: String,
    pub method: String,
    pub status: u16,
    pub content_type: String,
    pub req_len: u64,
    pub resp_len: u64,
    pub req_sha256: String,
    pub resp_sha256: String,
}

impl ManifestLine {
    pub fn parse(line: &str) -> Option<ManifestLine> {
        let mut f = line.split_whitespace();
        Some(ManifestLine {
            stem: f.next()?.into(),
            route: f.next()?.into(),
            method: f.next()?.into(),
            status: f.next()?.parse().ok()?,
            content_type: f.next()?.into(),
            req_len: f.next()?.parse().ok()?,
            resp_len: f.next()?.parse().ok()?,
            req_sha256: f.next()?.into(),
            resp_sha256: f.next()?.into(),
        })
    }
    pub fn render(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {} {}",
            self.stem,
            self.route,
            self.method,
            self.status,
            self.content_type,
            self.req_len,
            self.resp_len,
            self.req_sha256,
            self.resp_sha256
        )
    }
}

/// Every line of the manifest, in file order.
pub fn manifest() -> io::Result<Vec<ManifestLine>> {
    let text = std::fs::read_to_string(pins_dir().join("manifest.txt"))?;
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(ManifestLine::parse)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use midnight_serialize::Serializable;

    fn read(name: &str) -> Option<Vec<u8>> {
        std::fs::read(pnp_fixtures::dir(pnp_fixtures::WIRE_8).join(name)).ok()
    }

    #[test]
    fn routes_round_trip() {
        for r in [
            Route::Check,
            Route::Prove,
            Route::ProveTx,
            Route::K,
            Route::Version,
            Route::Health,
            Route::Ready,
            Route::ProofVersions,
            Route::FetchParams(13),
        ] {
            assert_eq!(Route::from_path(&r.path()), Some(r));
        }
        assert_eq!(
            Route::from_path("/check-tx"),
            None,
            "8.1.0 has no /check-tx"
        );
        assert_eq!(Route::from_path("/fetch-params/x"), None);
        assert_eq!(Route::from_path("/fetch-params/13/y"), None);
    }

    /// The tags the container names in its 400 bodies, verbatim.
    #[test]
    fn request_tags_are_the_containers() {
        assert_eq!(
            request_tag(Route::Check).unwrap(),
            "midnight:(proof-preimage-versioned,option(wrapped-ir)):"
        );
        assert_eq!(
            request_tag(Route::Prove).unwrap(),
            "midnight:(proof-preimage-versioned,option(proving-data),option(fr-bls)):"
        );
        assert_eq!(
            request_tag(Route::ProveTx).unwrap(),
            "midnight:(transaction[v9](signature[v1],proof-preimage,embedded-fr[v1]),map(string,proving-data)):"
        );
    }

    /// Every pinned request decodes on its route, re-encodes to the same
    /// bytes, and every pinned 200 response decodes and re-encodes to the
    /// same bytes; the recorded files are what the manifest pins (a server's
    /// sample — a proof, a timestamp — by length or presence).
    #[test]
    fn pinned_exchanges_decode_and_reencode() {
        let lines = manifest().unwrap_or_else(|e| panic!("the wire pins: {e}"));
        assert!(!lines.is_empty());
        if pnp_fixtures::require_set(pnp_fixtures::WIRE_8).is_none() {
            return;
        }
        let mut seen = std::collections::HashSet::new();
        for l in &lines {
            let route = Route::from_path(&l.route)
                .unwrap_or_else(|| panic!("{}: unknown route {}", l.stem, l.route));
            let req = read(&format!("{}.req", l.stem));
            let resp = read(&format!("{}.resp", l.stem));
            let pinned = |file: String, bytes: &[u8]| {
                let why = pnp_fixtures::mismatch(pnp_fixtures::WIRE_8, &file, bytes);
                assert_eq!(why, None, "{file}: not the pinned exchange");
            };
            if l.req_len > 0 {
                let req = req
                    .as_deref()
                    .unwrap_or_else(|| panic!("{}.req missing", l.stem));
                pinned(format!("{}.req", l.stem), req);
            }
            let resp = resp
                .as_deref()
                .unwrap_or_else(|| panic!("{}.resp missing", l.stem));
            pinned(format!("{}.resp", l.stem), resp);
            seen.insert(route);

            // A 400 is one of two things: a body the server could not decode
            // (its text is the decoder's, and ours must read the same) or a
            // request it decoded and refused (`bad input`), which must decode
            // here too.
            if l.status == 400 {
                let text = std::str::from_utf8(resp).unwrap();
                let req = req.as_deref().unwrap_or(&[]);
                let ours: Result<(), io::Error> = match route {
                    Route::Check => decode_check_request(req).map(drop),
                    Route::Prove => decode_prove_request(req).map(drop),
                    Route::ProveTx => decode_prove_tx_request(req).map(drop),
                    Route::K => {
                        assert_eq!(text, "Unsupported ZKIR version", "{}", l.stem);
                        continue;
                    }
                    r => panic!("{}: a 400 on {}", l.stem, r.path()),
                };
                match ours {
                    Err(e) => assert_eq!(
                        e.to_string(),
                        text,
                        "{}: the decode error is not the server's",
                        l.stem
                    ),
                    Ok(()) => assert_eq!(
                        text, "bad input",
                        "{}: decoded here, refused there with {text:?}",
                        l.stem
                    ),
                }
                continue;
            }
            assert_eq!(l.status, 200, "{}: unexpected status", l.stem);

            match route {
                Route::Check => {
                    let req = req.as_deref().unwrap();
                    let d = decode_check_request(req).unwrap();
                    assert_eq!(
                        encode_check_request(&d.preimage, d.ir.as_deref()),
                        req,
                        "{}: check request re-encodes",
                        l.stem
                    );
                    if l.status == 200 {
                        let skips = decode_check_response(resp).unwrap();
                        assert_eq!(
                            encode_check_response(&skips),
                            resp,
                            "{}: check response re-encodes",
                            l.stem
                        );
                    }
                }
                Route::Prove => {
                    let req = req.as_deref().unwrap();
                    let d = decode_prove_request(req).unwrap();
                    assert_eq!(
                        encode_prove_request(
                            &d.preimage,
                            d.material.as_ref(),
                            d.overwrite_binding_input
                        ),
                        req,
                        "{}: prove request re-encodes",
                        l.stem
                    );
                    if l.status == 200 {
                        let proof = decode_prove_response(resp).unwrap();
                        assert_eq!(
                            encode_prove_response(&proof),
                            resp,
                            "{}: prove response re-encodes",
                            l.stem
                        );
                        assert!(!proof.0.is_empty());
                    }
                }
                Route::ProveTx => {
                    let req = req.as_deref().unwrap();
                    let d = decode_prove_tx_request(req).unwrap();
                    assert_eq!(
                        encode_prove_tx_request(&d.tx, &d.keys),
                        req,
                        "{}: prove-tx request re-encodes",
                        l.stem
                    );
                    if l.status == 200 {
                        let proven = decode_prove_tx_response(resp).unwrap();
                        assert_eq!(
                            encode_prove_tx_response(&proven),
                            resp,
                            "{}: prove-tx response re-encodes",
                            l.stem
                        );
                        // The proven transaction is the unproven one with proofs in
                        // place of preimages — and its offers normalized: `Offer::prove`
                        // ends in `normalize()` (inputs, outputs and transients sorted,
                        // deltas merged), so a wallet must not assume the order it built.
                        assert_eq!(
                            normalized_erased(&d.tx),
                            normalized_erased(&proven),
                            "{}: erase_proofs of request and response differ beyond the offers' order",
                            l.stem
                        );
                    }
                }
                Route::K => {
                    assert!(
                        l.status != 200
                            || std::str::from_utf8(resp)
                                .unwrap()
                                .trim()
                                .parse::<u8>()
                                .is_ok()
                    );
                }
                Route::Version => assert_eq!(std::str::from_utf8(resp).unwrap(), LEDGER_VERSION),
                Route::ProofVersions => {
                    assert_eq!(std::str::from_utf8(resp).unwrap(), PROOF_VERSIONS)
                }
                Route::Health => {
                    let s = std::str::from_utf8(resp).unwrap();
                    assert!(s.starts_with("{\"status\":\"ok\",\"timestamp\":\""), "{s}");
                    let ts = s
                        .trim_start_matches("{\"status\":\"ok\",\"timestamp\":\"")
                        .trim_end_matches("\"}");
                    assert_eq!(health_json(ts), s);
                    // The nanoseconds come without trailing zeros: one sample
                    // of the server's clock, so their width is not compared.
                    let shape = |t: &str| {
                        let (whole, zone) = t.split_once(" +").unwrap_or((t, ""));
                        let (secs, frac) = whole.split_once('.').unwrap_or((whole, ""));
                        assert!(
                            (1..=9).contains(&frac.len())
                                && frac.bytes().all(|b| b.is_ascii_digit()),
                            "{t}: fractional seconds"
                        );
                        (secs.len(), zone.to_string())
                    };
                    assert_eq!(
                        shape(ts),
                        shape(&timestamp_now()),
                        "timestamp shape: {ts} vs {}",
                        timestamp_now()
                    );
                }
                Route::Ready => {
                    let s = std::str::from_utf8(resp).unwrap();
                    assert!(
                        s.starts_with("{\"status\":\"ok\",\"jobsProcessing\":"),
                        "{s}"
                    );
                    let ts = s
                        .rsplit("\"timestamp\":\"")
                        .next()
                        .unwrap()
                        .trim_end_matches("\"}");
                    assert_eq!(ready_json(0, 0, 0, ts), s);
                }
                Route::FetchParams(_) => assert_eq!(std::str::from_utf8(resp).unwrap(), "success"),
            }
        }
        for r in [Route::Check, Route::Prove, Route::Version, Route::Health] {
            assert!(seen.contains(&r), "no pinned exchange for {}", r.path());
        }
    }

    /// A decode error's text is the container's 400 body.
    #[test]
    fn decode_errors_read_like_the_containers() {
        let e = decode_check_request(b"midnight:garbage:xx").unwrap_err();
        assert_eq!(
            e.to_string(),
            "expected header tag 'midnight:(proof-preimage-versioned,option(wrapped-ir)):', got 'midnight:garbage:xx'"
        );
        let e = decode_prove_tx_request(b"")
            .err()
            .expect("an empty body is an error");
        assert_eq!(
            e.to_string(),
            "expected header tag 'midnight:(transaction[v9](signature[v1],proof-preimage,embedded-fr[v1]),map(string,proving-data)):', got ''"
        );
    }

    /// `erase_proofs()` with every offer normalized, serialized.
    fn normalized_erased<P: midnight_ledger::structure::ProofKind<InMemoryDB>>(
        tx: &Transaction<Signature, P, PedersenRandomness, InMemoryDB>,
    ) -> Vec<u8> {
        use midnight_storage::arena::Sp;
        let mut erased = tx.erase_proofs();
        if let Transaction::Standard(stx) = &mut erased {
            stx.guaranteed_coins = stx.guaranteed_coins.take().map(|sp| {
                let mut o = (*sp).clone();
                o.normalize();
                Sp::new(o)
            });
            let mut fallible = midnight_storage::storage::HashMap::new();
            for kv in stx.fallible_coins.iter() {
                let mut o = (*kv.1).clone();
                o.normalize();
                fallible = fallible.insert(*kv.0, o);
            }
            stx.fallible_coins = fallible;
        }
        let mut out = Vec::new();
        Serializable::serialize(&erased, &mut out).unwrap();
        out
    }
}
