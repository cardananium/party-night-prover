//! What the HTTP layer asks of a ledger line, and how a line answers over HTTP.
//!
//! The shim serves one ledger line per process: ledger 8, which answers like
//! `midnightntwrk/proof-server:8.1.x` (ZKIR V2, `["V2"]`), or ledger 9, which
//! answers like `proof-server:9.0.x` (ZKIR V2 and V3, `["V2", "V3"]`). The two
//! lines speak different transaction formats and resolve the built-in circuits
//! from different key generations, so a process cannot honestly be both; the
//! container is one or the other as well.
//!
//! An [`Engine`] is the bytes-in, bytes-out side of a line: each route's
//! request body decoded with that line's types, proved, and encoded again.
//! A [`Profile`] is the rest of what makes the line recognisable on the wire:
//! the text of `/version` and `/proof-versions`, whether a refused request
//! carries its reason, what a wrong method on a known route answers, the
//! capacity `/ready` reports.

use std::sync::Arc;

use crate::Backend;

/// A ledger line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ledger {
    /// Ledger 8, proof-server 8.1.x: the 0.7 proof line only.
    V8,
    /// Ledger 9, proof-server 9.0.x: ZKIR V2 on the 0.7 line, current ZKIR V2
    /// and ZKIR V3 on the 0.8 line.
    V9,
}

/// What a wrong method on a known route answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrongMethod {
    /// 404 with no body: proof-server 8.1.x registers each route under its
    /// method and answers a request for another method as an unknown path.
    NotFound,
    /// 405 with an `allow` header naming the route's method: proof-server
    /// 9.0.x.
    MethodNotAllowed,
}

/// How a line answers over HTTP, apart from the proving.
#[derive(Clone, Debug)]
pub struct Profile {
    pub ledger: Ledger,
    /// The body of `GET /version`.
    pub version: String,
    /// The body of `GET /proof-versions`, verbatim.
    pub proof_versions: &'static str,
    /// Whether a request that decoded and was refused (a witness the circuit
    /// rejects, a key nobody has) answers `bad input: `<reason>`` (9.0.x) or
    /// the bare `bad input` (8.1.x). The reason is the circuit's or the
    /// resolver's text and never a witness value.
    pub bad_input_detail: bool,
    pub wrong_method: WrongMethod,
    /// `jobCapacity` on `/ready`. The shim has no queue, so this is only what
    /// it reports; the container refuses new jobs when that many are pending.
    pub job_capacity: u64,
    /// Whether to answer as the container does to a browser: its permissive
    /// CORS headers and preflights, so browser wallets and dApps can call a
    /// local server. On by default, as in the container; `--no-cors` turns it
    /// off for a server no browser should reach.
    pub cors: bool,
}

impl Profile {
    /// proof-server 8.1.x, as `pnp-conformance/fixtures/wire` pins it.
    pub fn ledger8() -> Profile {
        Profile {
            ledger: Ledger::V8,
            version: pnp_tx::wire::LEDGER_VERSION.to_string(),
            proof_versions: pnp_tx::wire::PROOF_VERSIONS,
            bad_input_detail: false,
            wrong_method: WrongMethod::NotFound,
            job_capacity: 0,
            cors: true,
        }
    }

    /// proof-server 9.0.x, as `pnp-conformance/fixtures/wire-9.0.2` pins it.
    ///
    /// `/version` reports this crate's own version: the container reports the
    /// version of its own crate (`env!("CARGO_PKG_VERSION")`, `9.0.2`), which
    /// is a statement about that binary, not about the wire format. A client
    /// that gates on the number can be given the container's with
    /// `--report-version`.
    pub fn ledger9() -> Profile {
        Profile {
            ledger: Ledger::V9,
            version: env!("CARGO_PKG_VERSION").to_string(),
            proof_versions: PROOF_VERSIONS_9,
            bad_input_detail: true,
            wrong_method: WrongMethod::MethodNotAllowed,
            // The container's default (`--job-capacity`).
            job_capacity: 10,
            cors: true,
        }
    }

    pub fn for_ledger(ledger: Ledger) -> Profile {
        match ledger {
            Ledger::V8 => Profile::ledger8(),
            Ledger::V9 => Profile::ledger9(),
        }
    }

    /// The 400 body of a refused request.
    pub fn bad_input(&self, reason: &str) -> String {
        if self.bad_input_detail {
            format!("bad input: `{reason}`")
        } else {
            "bad input".to_string()
        }
    }
}

/// `/proof-versions` of proof-server 9.0.x: `format!("{:?}", fields)` of
/// `ProofVersioned`'s variants without `Dummy`.
pub const PROOF_VERSIONS_9: &str = "[\"V2\", \"V3\"]";

/// Why a route did not answer 200.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A body the decoder rejected, or an `/k` IR the server cannot read: 400
    /// with the decoder's text as it is.
    Undecodable(String),
    /// A request that decoded and was refused: 400, `bad input` (with the
    /// reason, in a profile that gives it).
    BadInput(String),
    /// A failure of the server's own (a file, the OS entropy): 500
    /// `internal error`, the reason only on stderr in verbose mode.
    Internal(String),
}

/// A ledger line behind the routes. Every method is synchronous and may block
/// for the length of a proof; the server calls them on `spawn_blocking`
/// threads.
pub trait Engine: Send + Sync + 'static {
    /// A name for the log line.
    fn name(&self) -> String;
    /// `POST /k`: the `k` of the circuit in the request body (an `IrSource`).
    fn k(&self, body: &[u8]) -> Result<u8, Refusal>;
    /// `POST /check`: the 200 body.
    fn check(&self, body: &[u8]) -> Result<Vec<u8>, Refusal>;
    /// `POST /prove`: the 200 body.
    fn prove(&self, body: &[u8]) -> Result<Vec<u8>, Refusal>;
    /// `POST /prove-tx`: the 200 body.
    fn prove_tx(&self, body: &[u8]) -> Result<Vec<u8>, Refusal>;
    /// `GET /fetch-params/{k}`: make sure the SRS for `k` is available.
    fn fetch_params(&self, k: u8) -> anyhow::Result<()>;
}

/// The ledger 8 line over a typed [`Backend`]: decode with `pnp_tx::wire`,
/// call the backend, encode.
pub struct Ledger8<B: ?Sized = dyn Backend> {
    pub backend: Arc<B>,
}

impl<B: ?Sized + Backend> Ledger8<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Ledger8 { backend }
    }
}

impl<B: ?Sized + Backend> Engine for Ledger8<B> {
    fn name(&self) -> String {
        self.backend.name()
    }
    fn k(&self, body: &[u8]) -> Result<u8, Refusal> {
        self.backend
            .k(body)
            .map_err(|e| Refusal::Undecodable(e.to_string()))
    }
    fn check(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        use pnp_tx::wire;
        let req =
            wire::decode_check_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        let skips = self
            .backend
            .check(req)
            .map_err(|e| Refusal::BadInput(format!("{e:#}")))?;
        Ok(wire::encode_check_response(&skips))
    }
    fn prove(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        use pnp_tx::wire;
        let req =
            wire::decode_prove_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        let proof = self
            .backend
            .prove(req)
            .map_err(|e| Refusal::BadInput(format!("{e:#}")))?;
        Ok(wire::encode_prove_response(&proof))
    }
    fn prove_tx(&self, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        use pnp_tx::wire;
        let req =
            wire::decode_prove_tx_request(body).map_err(|e| Refusal::Undecodable(e.to_string()))?;
        let proven = self
            .backend
            .prove_tx(req)
            .map_err(|e| Refusal::BadInput(format!("{e:#}")))?;
        Ok(wire::encode_prove_tx_response(&proven))
    }
    fn fetch_params(&self, k: u8) -> anyhow::Result<()> {
        self.backend.fetch_params(k)
    }
}
