//! `pnp-proof-server`: an HTTP server that answers like
//! `midnightntwrk/proof-server` (the same routes, status codes and bodies)
//! over the in-process prover, for one ledger line per process: ledger 9
//! (proof-server 9.0.x: ZKIR V2 and V3, [`ledger9::Ledger9Backend`] over
//! `pnp-tx-v9`) or ledger 8 (proof-server 8.1.x: ZKIR V2, the [`Backend`]s
//! below over `pnp-tx`). A [`Profile`] holds what makes the line
//! recognisable on the wire apart from the proving; an [`Engine`] is the
//! line's bytes-in, bytes-out side.
//!
//! The HTTP layer is thin on purpose: every route, status code, content type
//! and body shape is the container's, taken from `pnp_tx::wire`,
//! [`ledger9::wire`] and the pinned fixtures (`wire` for 8.1.0, `wire-9.0.2`
//! for 9.0.2); the proving behind it is a [`Backend`] (ledger 8) or the
//! ledger 9 engine. The ledger 8 backends:
//! * [`HostBackend`] (the default) — `pnp_tx::Prover`: upstream's walk over
//!   our paged contexts for `/prove-tx`, the same contexts one circuit at a
//!   time for `/check` and `/prove`, the root `StdRng` from OS entropy per
//!   request.
//! * [`LedgerBackend`] — the ledger's own in-process `LocalProvingProvider`
//!   (`midnight-zkir` 2.2.0, which proves the deployed circuits on
//!   `midnight-proofs` 0.7.2), seeded from OS entropy per request. It is the
//!   container's prover minus the worker pool, at the versions this workspace
//!   resolves rather than the container's own set (`midnight-zkir` 2.1.0 over
//!   `midnight-proofs` 0.7.1), so it is the reference the shim is held to in
//!   gate 3.
//!
//! What the container does that this shim does not: a bounded worker pool
//! with `--job-capacity` / `--num-workers` / `--job-timeout` (the shim
//! proves on `spawn_blocking` threads, one per request, and `/ready` counts
//! them), fetching the SRS from S3 on `/fetch-params/{k}` (the shim answers
//! `success` only when the file is already in the cache, else 500), and the
//! verbose mode's request-body hex dump (never: a request carries the
//! private transcript).

pub mod engine;
pub mod ledger9;

pub use engine::{Engine, Ledger, Ledger8, Profile, Refusal, WrongMethod, PROOF_VERSIONS_9};
pub use ledger9::Ledger9Backend;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::sync::oneshot;

use midnight_base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use midnight_ledger::dust::DustResolver;
use midnight_ledger::prove::Resolver;
use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
use midnight_transient_crypto::proofs::{KeyLocation, Proof, ProvingKeyMaterial};
use midnight_zkir::{IrSource, LocalProvingProvider};
use midnight_zswap::prove::ZswapResolver;
use pnp_tx::wire::{self, CheckRequest, ProveRequest, ProveTxRequest, ProvenTx, Route};

/// A prover behind the routes. Every method is synchronous and may block for
/// the length of a proof; the server calls them on `spawn_blocking` threads.
pub trait Backend: Send + Sync + 'static {
    /// A name for the log line and `--version`-style reporting.
    fn name(&self) -> String;
    /// `POST /check`: the skip sequence, or an error the server turns into a 500.
    fn check(&self, req: CheckRequest) -> anyhow::Result<Vec<Option<usize>>>;
    /// `POST /prove`: one proof, self-verified.
    fn prove(&self, req: ProveRequest) -> anyhow::Result<Proof>;
    /// `POST /prove-tx`: the transaction walk.
    fn prove_tx(&self, req: ProveTxRequest) -> anyhow::Result<ProvenTx>;
    /// `POST /k`: the circuit's `k` from its IR. The default parses the IR and
    /// asks upstream's `Zkir::k`, which is the `k` of the circuit's key.
    ///
    /// Not `IrSource::model().k()`: since midnight-zkir 2.2.0 `model()` is the
    /// 0.8 line's cost model whatever the IR's minor version, while `Zkir::k`
    /// follows the version. A circuit of the deployed ledger (minor version 0)
    /// is proved and verified on the 0.7 line, whose circuit is larger: for the
    /// `count` circuit 2139 rows, so `k` = 12, against 1946 rows and `k` = 11
    /// on the 0.8 line. 12 is what proof-server 8.1.0 answers (its zkir 2.1.0
    /// has only the 0.7 line's `model()`), and 11 would send a client for an
    /// SRS one size too small for the circuit's key.
    fn k(&self, ir: &[u8]) -> anyhow::Result<u8> {
        use midnight_transient_crypto::proofs::Zkir;
        let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(ir))
            .map_err(|_| anyhow::anyhow!("Unsupported ZKIR version"))?;
        Ok(Zkir::k(&ir))
    }
    /// `GET /fetch-params/{k}`: make sure the SRS for `k` is available.
    /// The default checks the cache and never fetches.
    fn fetch_params(&self, k: u8) -> anyhow::Result<()> {
        let path = cache_dir().join(MidnightDataProvider::name_k(k));
        anyhow::ensure!(
            path.is_file(),
            "no {} in {}",
            MidnightDataProvider::name_k(k),
            cache_dir().display()
        );
        Ok(())
    }
}

/// The key cache the ledger's data provider reads: `$MIDNIGHT_PP`, else
/// `$XDG_CACHE_HOME/midnight/zk-params`, else `$HOME/.cache/midnight/zk-params`.
pub fn cache_dir() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("MIDNIGHT_PP") {
        return p.into();
    }
    if let Some(p) = std::env::var_os("XDG_CACHE_HOME") {
        return std::path::PathBuf::from(p).join("midnight/zk-params");
    }
    std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".cache/midnight/zk-params")
}

/// The ledger's resolver over the cache, plus material a request supplied.
pub struct Keys {
    pub resolver: Arc<Resolver>,
    supplied: Arc<Mutex<HashMap<KeyLocation, ProvingKeyMaterial>>>,
}

impl Keys {
    pub fn new() -> Self {
        let supplied: Arc<Mutex<HashMap<KeyLocation, ProvingKeyMaterial>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let for_resolver = supplied.clone();
        let provider = || {
            MidnightDataProvider::new(
                FetchMode::OnDemand,
                OutputMode::Log,
                midnight_zswap::ZSWAP_EXPECTED_FILES.to_owned(),
            )
            .expect("data provider (needs $HOME, $XDG_CACHE_HOME or $MIDNIGHT_PP)")
        };
        let dust_provider = MidnightDataProvider::new(
            FetchMode::OnDemand,
            OutputMode::Log,
            midnight_ledger::dust::DUST_EXPECTED_FILES.to_owned(),
        )
        .expect("data provider");
        let resolver = Resolver::new(
            ZswapResolver(provider()),
            DustResolver(dust_provider),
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

/// The ledger's in-process prover, seeded from OS entropy once per request
/// (`StdRng::from_entropy`), split per proof by upstream's walk.
pub struct LedgerBackend {
    pub keys: Keys,
}

impl LedgerBackend {
    pub fn new() -> Self {
        LedgerBackend { keys: Keys::new() }
    }

    fn provider(&self) -> LocalProvingProvider<'_, rand::rngs::StdRng, Resolver, Resolver> {
        use rand::SeedableRng;
        LocalProvingProvider {
            rng: rand::rngs::StdRng::from_entropy(),
            resolver: &self.keys.resolver,
            params: &self.keys.resolver,
        }
    }
}

impl Default for LedgerBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Run an async ledger call to completion on the calling (blocking) thread,
/// inside the tokio context when there is one — exactly what upstream's
/// `mock_prove` does.
pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let handle = tokio::runtime::Handle::try_current();
    let _guard = handle.as_ref().map(|h| h.enter());
    futures::executor::block_on(f)
}

impl Backend for LedgerBackend {
    fn name(&self) -> String {
        "ledger 8.1.0 in-process (midnight-zkir 2.2.0 / midnight-proofs 0.7.2), OsRng".into()
    }
    fn check(&self, req: CheckRequest) -> anyhow::Result<Vec<Option<usize>>> {
        use midnight_transient_crypto::proofs::ProvingProvider;
        if let Some(ir) = req.ir {
            // The container checks a supplied IR without key material: the
            // check needs only the circuit.
            let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&ir[..]))?;
            return req.preimage.check(&ir);
        }
        block_on(self.provider().check(&req.preimage))
    }
    fn prove(&self, req: ProveRequest) -> anyhow::Result<Proof> {
        use midnight_transient_crypto::proofs::ProvingProvider;
        if let Some(m) = req.material {
            self.keys.supply(req.preimage.key_location.clone(), m);
        }
        block_on(
            self.provider()
                .prove(&req.preimage, req.overwrite_binding_input),
        )
    }
    fn prove_tx(&self, req: ProveTxRequest) -> anyhow::Result<ProvenTx> {
        for (loc, m) in req.keys {
            self.keys.supply(loc, m);
        }
        Ok(block_on(
            req.tx.prove(self.provider(), &INITIAL_COST_MODEL),
        )?)
    }
}

/// `pnp_tx::Prover` behind every proving route: `/prove-tx` is
/// `Prover::prove_transaction` — upstream's
/// walk over our paged contexts, the admission, `PnpProvider`, the root
/// `StdRng` from the OS CSPRNG per request — and `/check` / `/prove` (the
/// wallet's own path: midnight-js runs `Transaction::prove` in its ledger
/// wasm and POSTs one circuit at a time) are the same contexts:
/// `Context::check` and `Context::prove` at a one-proof plan under the
/// device's memory budget, a fresh `StdRng` from the OS CSPRNG per proof. A
/// request's material is layered under the cache for that request in
/// upstream's resolver order (`pnp_tx::keys`): the built-in `midnight/*`
/// locations always resolve from the cache, so material a request supplies
/// for one is not used. A `/check` that carries the IR is checked on that
/// IR alone (upstream's `ProofPreimage::check`), as the container does.
///
/// Concurrency: `/prove-tx` requests take turns on the one `Prover` (its
/// plan is the whole memory budget); `/prove` requests take turns on
/// `per_proof` for the same reason — the container proves concurrently up
/// to `--num-workers`, the shim one transaction or one circuit at a time.
pub struct HostBackend {
    pub cache: std::path::PathBuf,
    prover: pnp_tx::Prover,
    /// One circuit at a time on the wallet's path.
    per_proof: Mutex<()>,
}

impl HostBackend {
    pub fn new() -> Self {
        Self::with_config(pnp_tx::Config::default())
    }

    /// Over the cache with `cfg` (threads, power mode, scratch dir, the
    /// concurrency cap).
    pub fn with_config(cfg: pnp_tx::Config) -> Self {
        let cache = cache_dir();
        HostBackend {
            prover: pnp_tx::Prover::new(pnp_tx::CacheKeys::new(cache.clone()), cfg),
            cache,
            per_proof: Mutex::new(()),
        }
    }

    /// The context of `loc` under a request's material.
    fn context(
        &self,
        loc: &str,
        material: Option<ProvingKeyMaterial>,
    ) -> anyhow::Result<(std::sync::Arc<pnp_tx::Context>, pnp_tx::Supplied)> {
        let supplied = match material {
            Some(m) => pnp_tx::Supplied::from_upstream([(loc.to_string(), m)])?,
            None => pnp_tx::Supplied::new(),
        };
        let layered = pnp_tx::Layered {
            supplied: &supplied,
            base: self.prover.contexts().keys(),
        };
        let ctx = self.prover.contexts().get(loc, &layered)?;
        Ok((ctx, supplied))
    }
}

impl Default for HostBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for HostBackend {
    fn name(&self) -> String {
        format!(
            "pnp-tx (upstream's walk over our paged contexts; OsRng per request) for /prove-tx, /check and /prove over {}; {} threads",
            self.cache.display(),
            self.prover.config().threads()
        )
    }
    fn check(&self, req: CheckRequest) -> anyhow::Result<Vec<Option<usize>>> {
        if let Some(ir) = req.ir {
            let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&ir[..]))?;
            return req.preimage.check(&ir);
        }
        let (ctx, _) = self.context(req.preimage.key_location.0.as_ref(), None)?;
        Ok(ctx.check(&req.preimage)?)
    }
    fn prove(&self, req: ProveRequest) -> anyhow::Result<Proof> {
        use rand::SeedableRng;
        let loc = req.preimage.key_location.0.to_string();
        let external = req.material.is_some() && !pnp_tx::is_builtin(&loc);
        let (ctx, _supplied) = self.context(&loc, req.material)?;
        let plan = pnp_tx::plan::plan(
            self.prover.contexts(),
            std::slice::from_ref(&ctx),
            vec![pnp_tx::plan::Proof {
                location: loc.clone(),
                k: ctx.k,
                external,
                binding_overwritten: req.overwrite_binding_input.is_some(),
            }],
            None,
        )?;
        let assigned = plan
            .assigned
            .get(&loc)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("{loc}: no assignment"))?;
        let mut preimage = req.preimage;
        if let Some(b) = req.overwrite_binding_input {
            preimage.binding_input = b;
        }
        let mut rng = rand::rngs::StdRng::from_seed(pnp_tx::os_seed()?);
        let _turn = self.per_proof.lock().unwrap_or_else(|p| p.into_inner());
        let proved = ctx.prove(&preimage, &assigned, &mut rng)?;
        Ok(Proof(proved.bytes))
    }
    fn prove_tx(&self, req: ProveTxRequest) -> anyhow::Result<ProvenTx> {
        let keys: HashMap<String, ProvingKeyMaterial> = req
            .keys
            .into_iter()
            .map(|(loc, m)| (loc.0.into_owned(), m))
            .collect();
        let bytes = wire::encode_prove_tx_request_tx_only(&req.tx);
        let proved = self
            .prover
            .prove_transaction(&bytes, keys, &pnp_tx::Options::default())?;
        Ok(wire::decode_prove_tx_response(&proved.bytes)?)
    }
}

/// What the server reports on `/ready`.
#[derive(Default)]
pub struct Stats {
    pub processing: AtomicU64,
    pub served: AtomicU64,
}

/// A running server; dropping it stops the accept loop and its runtime.
pub struct Server {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub stats: Arc<Stats>,
}

impl Server {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    pub fn shutdown(mut self) {
        self.stop();
    }
    fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Bind `addr` (port 0 for an ephemeral one) and serve `backend` as proof-server
/// 8.1.x (ledger 8) on a multi-thread tokio runtime in a background thread.
/// Returns once the socket is bound, so the port is known.
pub fn serve(addr: SocketAddr, backend: Arc<dyn Backend>) -> std::io::Result<Server> {
    serve_with(addr, backend, false)
}

/// [`serve`], with one stderr line per request when `verbose` (path,
/// status, seconds; never a body).
pub fn serve_with(
    addr: SocketAddr,
    backend: Arc<dyn Backend>,
    verbose: bool,
) -> std::io::Result<Server> {
    serve_engine(
        addr,
        Arc::new(Ledger8::new(backend)),
        Profile::ledger8(),
        verbose,
    )
}

/// Serve any ledger line: its [`Engine`] and the [`Profile`] it answers
/// with ([`Profile::ledger9`] for [`Ledger9Backend`]).
pub fn serve_engine(
    addr: SocketAddr,
    engine: Arc<dyn Engine>,
    profile: Profile,
    verbose: bool,
) -> std::io::Result<Server> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let profile = Arc::new(profile);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let stats_for_thread = stats.clone();
    let thread = std::thread::Builder::new()
        .name("pnp-proof-server".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("pnp-proof-server-rt")
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
                let mut shutdown_rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _peer)) = accepted else { continue };
                            let engine = engine.clone();
                            let profile = profile.clone();
                            let stats = stats_for_thread.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let service = hyper::service::service_fn(move |req| {
                                    handle(req, engine.clone(), profile.clone(), stats.clone(), verbose)
                                });
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(io, service)
                                    .await;
                            });
                        }
                    }
                }
            });
            // Proofs in flight finish on their blocking threads; the runtime
            // waits for them briefly and then lets go.
            rt.shutdown_timeout(std::time::Duration::from_millis(200));
        })?;
    Ok(Server {
        addr,
        shutdown: Some(shutdown_tx),
        thread: Some(thread),
        stats,
    })
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(body.into()))
        .unwrap()
}

fn json(body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn octets(body: Vec<u8>) -> Response<Full<Bytes>> {
    // The container sets no content-type on a POST route's 200 (`/check`,
    // `/prove`, `/prove-tx`, `/k`: `-` in manifest.txt); a client reads the
    // body whatever the header.
    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// What a request path names.
enum Target {
    /// `/`: the health route of the container, as `/health`.
    Root,
    Route(Route),
    /// `/fetch-params/<segment>`: the segment is parsed once the method is
    /// known to be the route's (a wrong method never reaches the parser).
    FetchParams(String),
}

impl Target {
    fn of(path: &str) -> Option<Target> {
        if path == "/" {
            return Some(Target::Root);
        }
        if let Some(seg) = path.strip_prefix("/fetch-params/") {
            return (!seg.is_empty() && !seg.contains('/'))
                .then(|| Target::FetchParams(seg.into()));
        }
        Route::from_path(path).map(Target::Route)
    }

    fn method(&self) -> &'static str {
        match self {
            Target::Root | Target::FetchParams(_) => "GET",
            Target::Route(r) => r.method(),
        }
    }
}

/// The answer to a request for a known route by another method.
fn wrong_method(profile: &Profile, allowed: &'static str) -> Response<Full<Bytes>> {
    match profile.wrong_method {
        WrongMethod::NotFound => empty(StatusCode::NOT_FOUND),
        WrongMethod::MethodNotAllowed => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", allowed)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    }
}

/// `handle`, plus the container's permissive CORS answers when the profile
/// asks for them: a preflight is answered 200 with the request's origin,
/// method and headers allowed, and every other answer to a request that names
/// an origin carries that origin back with credentials allowed.
async fn handle(
    req: Request<Incoming>,
    engine: Arc<dyn Engine>,
    profile: Arc<Profile>,
    stats: Arc<Stats>,
    verbose: bool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if !profile.cors {
        return route_request(req, engine, profile, stats, verbose).await;
    }
    let origin = req.headers().get("origin").cloned();
    let preflight = origin.is_some()
        && req.method() == hyper::Method::OPTIONS
        && req.headers().contains_key("access-control-request-method");
    let asked_headers = req.headers().get("access-control-request-headers").cloned();
    let mut resp = if preflight {
        let mut r = Response::new(Full::new(Bytes::new()));
        let h = r.headers_mut();
        h.insert(
            "access-control-allow-methods",
            "DELETE, HEAD, OPTIONS, PATCH, POST, GET, PUT, CONNECT, TRACE"
                .parse()
                .unwrap(),
        );
        if let Some(asked) = asked_headers {
            h.insert("access-control-allow-headers", asked);
        }
        h.insert("access-control-max-age", "3600".parse().unwrap());
        r
    } else {
        route_request(req, engine, profile, stats, verbose).await?
    };
    let h = resp.headers_mut();
    if let Some(origin) = origin {
        h.insert("access-control-allow-origin", origin);
        h.insert(
            "access-control-expose-headers",
            "content-type, access-control-allow-origin".parse().unwrap(),
        );
    } else {
        h.insert(
            "access-control-expose-headers",
            "content-type".parse().unwrap(),
        );
    }
    h.insert("access-control-allow-credentials", "true".parse().unwrap());
    h.insert(
        "vary",
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
            .parse()
            .unwrap(),
    );
    Ok(resp)
}

async fn route_request(
    req: Request<Incoming>,
    engine: Arc<dyn Engine>,
    profile: Arc<Profile>,
    stats: Arc<Stats>,
    verbose: bool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let Some(target) = Target::of(&path) else {
        return Ok(empty(StatusCode::NOT_FOUND));
    };
    if req.method().as_str() != target.method() {
        return Ok(wrong_method(&profile, target.method()));
    }
    let route = match target {
        Target::Root => return Ok(json(wire::health_json(&wire::timestamp_now()))),
        Target::FetchParams(seg) => {
            // actix's path extractor: a segment that is not a `u8` is a 404
            // with its own text; the container then refuses a `k` past 25.
            let Ok(k) = seg.parse::<u8>() else {
                return Ok(text(
                    StatusCode::NOT_FOUND,
                    format!("can not parse \"{seg}\" to a u8"),
                ));
            };
            if k > 25 {
                return Ok(text(StatusCode::BAD_REQUEST, format!("k={k} out of range")));
            }
            let r = tokio::task::spawn_blocking(move || engine.fetch_params(k)).await;
            return Ok(match r {
                Ok(Ok(())) => text(StatusCode::OK, "success"),
                Ok(Err(e)) => text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            });
        }
        Target::Route(route) => route,
    };
    match route {
        Route::Version => return Ok(text(StatusCode::OK, profile.version.clone())),
        Route::ProofVersions => return Ok(text(StatusCode::OK, profile.proof_versions)),
        Route::Health => return Ok(json(wire::health_json(&wire::timestamp_now()))),
        Route::Ready => {
            let processing = stats.processing.load(Ordering::Relaxed);
            return Ok(json(wire::ready_json(
                processing,
                0,
                profile.job_capacity,
                &wire::timestamp_now(),
            )));
        }
        Route::FetchParams(_) => unreachable!("parsed by Target::FetchParams"),
        Route::Check | Route::Prove | Route::ProveTx | Route::K => {}
    }
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return Ok(text(StatusCode::BAD_REQUEST, e.to_string())),
    };
    stats.processing.fetch_add(1, Ordering::Relaxed);
    let stats_done = stats.clone();
    let started = std::time::Instant::now();
    let r = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, Refusal> {
        // The container's failure classes, pinned: a body it cannot decode is
        // a 400 with the decoder's text; a request it decoded and refused (an
        // unsatisfied witness, a key it cannot find) is a 400 `bad input`
        // (8.1.x: the bare words, the reason only in its log, `Error in
        // response: BadInput("Failed direct assertion")`; 9.0.x: the reason
        // after them). The shim logs the reason to stderr when verbose —
        // never a body.
        match route {
            Route::K => engine.k(&body).map(|k| k.to_string().into_bytes()),
            Route::Check => engine.check(&body),
            Route::Prove => engine.prove(&body),
            Route::ProveTx => engine.prove_tx(&body),
            _ => unreachable!(),
        }
    })
    .await;
    stats_done.processing.fetch_sub(1, Ordering::Relaxed);
    stats_done.served.fetch_add(1, Ordering::Relaxed);
    let resp = match r {
        Ok(Ok(bytes)) => octets(bytes),
        Ok(Err(Refusal::Undecodable(msg))) => text(StatusCode::BAD_REQUEST, msg),
        Ok(Err(Refusal::BadInput(reason))) => {
            if verbose {
                eprintln!("Error in response: BadInput({reason:?})");
            }
            text(StatusCode::BAD_REQUEST, profile.bad_input(&reason))
        }
        Ok(Err(Refusal::Internal(reason))) => {
            if verbose {
                eprintln!("Error in response: InternalError({reason:?})");
            }
            text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        Err(e) => text(
            StatusCode::INTERNAL_SERVER_ERROR,
            match profile.ledger {
                Ledger::V8 => format!("proving task failed: {e}"),
                Ledger::V9 => "task join error".to_string(),
            },
        ),
    };
    if verbose {
        eprintln!(
            "POST {} {} took {:.3}s",
            path,
            resp.status().as_u16(),
            started.elapsed().as_secs_f64()
        );
    }
    Ok(resp)
}

/// A blocking HTTP client for the container and the shim: `pin-wire` and the
/// gates. Returns `(status, content-type, body)`.
pub struct Client {
    inner: reqwest::blocking::Client,
    pub base: String,
}

impl Client {
    pub fn new(base: &str) -> Self {
        let inner = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(900))
            .build()
            .expect("reqwest client");
        Client {
            inner,
            base: base.trim_end_matches('/').to_string(),
        }
    }
    pub fn get(&self, path: &str) -> anyhow::Result<(u16, String, Vec<u8>)> {
        let resp = self.inner.get(format!("{}{path}", self.base)).send()?;
        Self::split(resp)
    }
    /// Any method on any path, for the exchanges a [`Route`] does not name (a
    /// known route by another method, `/`, a `/fetch-params/` segment that is
    /// no number).
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<(u16, String, Vec<u8>)> {
        let method = reqwest::Method::from_bytes(method.as_bytes())?;
        let resp = self
            .inner
            .request(method, format!("{}{path}", self.base))
            .body(body)
            .send()?;
        Self::split(resp)
    }
    pub fn post(&self, path: &str, body: Vec<u8>) -> anyhow::Result<(u16, String, Vec<u8>)> {
        let resp = self
            .inner
            .post(format!("{}{path}", self.base))
            .body(body)
            .send()?;
        Self::split(resp)
    }
    pub fn exchange(
        &self,
        route: Route,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<(u16, String, Vec<u8>)> {
        match (route.method(), body) {
            ("GET", _) => self.get(&route.path()),
            (_, body) => self.post(&route.path(), body.unwrap_or_default()),
        }
    }
    fn split(resp: reqwest::blocking::Response) -> anyhow::Result<(u16, String, Vec<u8>)> {
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.replace(' ', ""))
            .unwrap_or_else(|| "-".into());
        let body = resp.bytes()?.to_vec();
        Ok((status, ct, body))
    }
}

/// `sha256` as lowercase hex, for the manifest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Gate 3: the container's proven transaction against ours on the
/// same unproven bytes — every field but the proof bytes equal, every proof
/// the same length, every proof accepted by the ledger under the shipped
/// verifier keys.
pub mod gate {
    use midnight_ledger::structure::{ContractAction, ProofVersioned, Transaction};
    use midnight_serialize::Serializable;
    use pnp_tx::wire::ProvenTx;

    /// Every proof in a proven transaction, in structure order, with where
    /// it sits: `intent[<seg>].call[<i>]`, `intent[<seg>].dust[<i>]`,
    /// `guaranteed.input[<i>]`, `guaranteed.output[<i>]`,
    /// `guaranteed.transient[<i>].{input,output}`, `fallible[<seg>].…`.
    pub fn proof_lengths<S, B>(
        tx: &Transaction<
            S,
            midnight_ledger::structure::ProofMarker,
            B,
            midnight_storage::db::InMemoryDB,
        >,
    ) -> Vec<(String, usize)>
    where
        S: midnight_ledger::structure::SignatureKind<midnight_storage::db::InMemoryDB>,
        B: midnight_storage::Storable<midnight_storage::db::InMemoryDB>,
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
                        ProofVersioned::V2(p) => p.0.len(),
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
                     o: &midnight_zswap::Offer<
            midnight_transient_crypto::proofs::Proof,
            midnight_storage::db::InMemoryDB,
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
