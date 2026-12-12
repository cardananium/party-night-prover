use crate::{CircuitProver, Kind, RawKeyMaterial, SuppliedKeys, TxError};
#[cfg(not(target_arch = "wasm32"))]
use crate::{Config, HostedEngine};
use midnight_ledger_v9::structure::{ProofMarker, ProofPreimageMarker, Signature, Transaction};
use midnight_onchain_runtime_v4::cost_model::INITIAL_COST_MODEL;
use midnight_serialize::{peek_tag, tagged_deserialize, tagged_serialize};
use midnight_storage_v3::db::InMemoryDB;
use midnight_transient_crypto_v3::{
    commitment::PedersenRandomness,
    curve::Fr,
    proofs::{KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider, Resolver},
};
use pnp_accel_core::execution::CancelToken;
use pnp_tx::{
    context::Assigned,
    host::ProofSlots,
    plan::{Admission, Proof as PlannedProof, TxEstimate},
    Phase, ProofDone,
};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use std::{
    collections::HashMap,
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

pub use pnp_tx::{Check, PlanSummary, Progress, Proved, Report};
pub type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
pub type Proven = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;
pub const MAX_TX: usize = 64 << 20;

/// The options of one call.
///
/// Every option is `None` by default. Each builder method sets one option
/// and returns the `Options`, so the calls can be chained.
#[derive(Clone, Default)]
pub struct Options {
    /// The memory budget of the whole transaction, in bytes.
    ///
    /// `None` uses what the device reports, less a reserve
    /// (`pnp_tx::plan::total_budget`).
    pub total_bytes: Option<u64>,
    /// The token the call runs under.
    ///
    /// `None` uses a fresh token, which [`Prover::cancel_token`] returns
    /// while the call runs.
    pub cancel: Option<CancelToken>,
    /// How long the call may take before it is stopped with
    /// [`Kind::Deadline`].
    pub deadline: Option<Duration>,
    /// Called with a [`Progress`] when the check starts, at the plan, after
    /// every proof and at the end.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub on_progress: Option<Arc<dyn Fn(&Progress) + Send + Sync>>,
    /// The host's model of the memory its GPU backend holds beside the
    /// proofs.
    ///
    /// The function returns bytes for `n` rows, `advice` columns and
    /// `threads`. The largest result over the transaction's circuits is
    /// taken off the memory budget once, before the budget is shared between
    /// the proofs. `None` reserves nothing.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub gpu_reserve: Option<Arc<dyn Fn(usize, usize, usize) -> u64 + Send + Sync>>,
    /// The scratch ceiling: the most scratch the call's proofs may hold on
    /// the device at once, in bytes.
    ///
    /// `None` or 0 means no scratch ceiling. The rules are those of
    /// `pnp_tx::Options::scratch_limit_bytes`. When no concurrency fits the
    /// scratch ceiling, the plan refuses the call with [`Kind::ScratchLimit`]. A
    /// proof that outgrows its share of the scratch ceiling fails with the same kind.
    pub scratch_limit_bytes: Option<u64>,
    /// A test's: the scratch ceiling the proofs' blobs enforce instead of the
    /// plan's shares (`pnp_tx::Options::scratch_run_limit_bytes`).
    #[doc(hidden)]
    pub scratch_run_limit_bytes: Option<u64>,
}
impl Options {
    /// Sets the memory budget of the whole transaction, in bytes.
    pub fn total_bytes(mut self, bytes: u64) -> Self {
        self.total_bytes = Some(bytes);
        self
    }
    /// Sets the token the call runs under.
    pub fn cancel(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }
    /// Sets how long the call may take before it is stopped with
    /// [`Kind::Deadline`].
    pub fn deadline(mut self, after: Duration) -> Self {
        self.deadline = Some(after);
        self
    }
    /// Sets the progress callback.
    pub fn on_progress(mut self, f: impl Fn(&Progress) + Send + Sync + 'static) -> Self {
        self.on_progress = Some(Arc::new(f));
        self
    }
    /// Sets the model of the memory the GPU backend holds beside the proofs.
    pub fn gpu_reserve(
        mut self,
        f: impl Fn(usize, usize, usize) -> u64 + Send + Sync + 'static,
    ) -> Self {
        self.gpu_reserve = Some(Arc::new(f));
        self
    }
    /// Sets the scratch ceiling of the call, in bytes.
    pub fn scratch_limit_bytes(mut self, bytes: u64) -> Self {
        self.scratch_limit_bytes = Some(bytes);
        self
    }
    fn scratch_limit(&self) -> Option<u64> {
        self.scratch_limit_bytes.filter(|&l| l != 0)
    }
}

pub fn decode(bytes: &[u8]) -> Result<Unproven, TxError> {
    if bytes.is_empty() || bytes.len() > MAX_TX {
        return Err(TxError::new(
            Kind::Format,
            "transaction is empty or exceeds cap",
        ));
    }
    let mut reader = bytes;
    let tx = tagged_deserialize(&mut reader)
        .map_err(|e| TxError::new(Kind::Format, format!("transaction: {e}")))?;
    if !reader.is_empty() {
        return Err(TxError::new(Kind::Format, "bytes after transaction"));
    }
    Ok(tx)
}
pub fn encode(tx: &Proven) -> Result<Vec<u8>, TxError> {
    let mut bytes = Vec::new();
    tagged_serialize(tx, &mut bytes).map_err(|e| TxError::new(Kind::Format, e.to_string()))?;
    Ok(bytes)
}

/// The existing SDK keys framing: LE u32 count, then location/IR/PK/VK
/// as LE u32 length + bytes. Complete consumption is required.
pub fn decode_keys(bytes: &[u8]) -> Result<SuppliedKeys, TxError> {
    if bytes.is_empty() {
        return Ok(HashMap::new());
    }
    fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], TxError> {
        if n > r.len() {
            return Err(TxError::new(Kind::Format, "truncated keys blob"));
        }
        let (out, rest) = r.split_at(n);
        *r = rest;
        Ok(out)
    }
    fn number(r: &mut &[u8]) -> Result<usize, TxError> {
        Ok(u32::from_le_bytes(take(r, 4)?.try_into().unwrap()) as usize)
    }
    fn part(r: &mut &[u8]) -> Result<Vec<u8>, TxError> {
        let n = number(r)?;
        Ok(take(r, n)?.to_vec())
    }
    let mut r = bytes;
    let count = number(&mut r)?;
    if count > 4096 {
        return Err(TxError::new(Kind::Format, "too many supplied keys"));
    }
    let mut keys = HashMap::new();
    for _ in 0..count {
        let location = String::from_utf8(part(&mut r)?)
            .map_err(|_| TxError::new(Kind::Format, "key location is not UTF-8"))?;
        if location.is_empty() || location.contains('\0') || pnp_tx::is_builtin(&location) {
            return Err(TxError::new(
                Kind::Format,
                "invalid or built-in supplied key location",
            ));
        }
        let ir_source = part(&mut r)?;
        let prover_key = part(&mut r)?;
        let verifier_key = part(&mut r)?;
        if ir_source.is_empty()
            || prover_key.is_empty()
            || verifier_key.is_empty()
            || ir_source.len() > pnp_tx::context::MAX_IR
            || verifier_key.len() > pnp_tx::context::MAX_VK
        {
            return Err(TxError::new(
                Kind::Format,
                "empty or oversized supplied key material",
            ));
        }
        if keys
            .insert(
                location,
                RawKeyMaterial {
                    ir_source: Arc::new(ir_source),
                    prover_key: Arc::new(prover_key),
                    verifier_key: Arc::new(verifier_key),
                    prover_key_file: None,
                    prover_key_beside: false,
                },
            )
            .is_some()
        {
            return Err(TxError::new(
                Kind::Format,
                "duplicate supplied key location",
            ));
        }
    }
    if !r.is_empty() {
        return Err(TxError::new(Kind::Format, "bytes after supplied keys"));
    }
    Ok(keys)
}

struct Request {
    engine: Arc<dyn CircuitProver>,
    keys: Arc<SuppliedKeys>,
    trace: bool,
    records: Mutex<Vec<PlannedProof>>,
    checks: Mutex<Vec<String>>,
    completed: Mutex<Vec<ProofDone>>,
    assigned: HashMap<String, Assigned>,
    slots: Option<Arc<dyn ProofSlots>>,
    token: CancelToken,
    started: u64,
    total: u64,
    planned_bytes: u64,
    done: AtomicU64,
    bytes: AtomicU64,
    index_read: Mutex<HashMap<String, u64>>,
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    callback: Option<Arc<dyn Fn(&Progress) + Send + Sync>>,
    first_error: Mutex<Option<TxError>>,
}
impl Request {
    fn failed(&self, error: TxError) -> anyhow::Error {
        let mut first = self.first_error.lock().unwrap_or_else(|p| p.into_inner());
        if first.is_none() {
            *first = Some(error.clone());
        }
        if !self.trace {
            self.token.cancel();
            pnp_tx::host::park::wake();
        }
        error.into()
    }
    fn progress(&self, phase: Phase, last: Option<ProofDone>) {
        if let Some(f) = &self.callback {
            f(&Progress {
                phase,
                proofs_done: self.done.load(Ordering::Acquire),
                proofs_total: self.total,
                bytes_done: self.bytes.load(Ordering::Acquire),
                bytes_planned: self.planned_bytes,
                concurrency: self.slots.as_ref().map_or(1, |s| s.count()) as u64,
                ms_elapsed: self.engine.host().now_ms().saturating_sub(self.started),
                last,
            });
        }
    }
}
impl Resolver for Request {
    async fn resolve_key(
        &self,
        location: KeyLocation,
    ) -> std::io::Result<Option<ProvingKeyMaterial>> {
        // The ledger resolves the VK to select the proof tag. The engine
        // reads the actual PK from its raw key source, so this internal
        // resolver never materializes a potentially huge file-backed PK.
        let material = self
            .engine
            .material(&location.0, &self.keys)
            .and_then(|m| {
                m.ok_or_else(|| {
                    TxError::new(Kind::Artefacts, format!("{}: no key material", location.0))
                })
            })
            .and_then(|material| {
                if material.ir_source.len() > pnp_tx::context::MAX_IR
                    || material.verifier_key.len() > pnp_tx::context::MAX_VK
                {
                    return Err(TxError::new(Kind::Format, "IR or verifier key exceeds cap"));
                }
                let expected = if crate::engine::proof_version(&material.ir_source)? == 2 {
                    "verifier-key[v6]"
                } else {
                    "verifier-key[v7]"
                };
                let tag = peek_tag(&mut std::io::Cursor::new(material.verifier_key.as_slice()))
                    .map_err(|e| {
                        TxError::new(Kind::Format, format!("{}: verifier key: {e}", location.0))
                    })?;
                if tag != expected {
                    return Err(TxError::new(
                        Kind::Format,
                        format!(
                            "{}: verifier key version does not match circuit",
                            location.0
                        ),
                    ));
                }
                Ok(material)
            })
            .map_err(|e| std::io::Error::other(self.failed(e)))?;
        Ok(Some(ProvingKeyMaterial {
            prover_key: Vec::new(),
            ir_source: (*material.ir_source).clone(),
            verifier_key: (*material.verifier_key).clone(),
        }))
    }
}

struct Provider {
    request: Arc<Request>,
    rng: StdRng,
}
impl ProvingProvider for Provider {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, anyhow::Error> {
        pnp_accel_core::execution::checkpoint();
        self.request
            .checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(preimage.key_location.0.to_string());
        self.request
            .engine
            .check(preimage, &self.request.keys)
            .map(|c| c.skips)
            .map_err(|e| self.request.failed(e))
    }
    async fn prove(
        self,
        preimage: &ProofPreimage,
        binding: Option<Fr>,
    ) -> Result<Proof, anyhow::Error> {
        pnp_accel_core::execution::checkpoint();
        let mut preimage = preimage.clone();
        let overwritten = binding.is_some();
        if let Some(binding) = binding {
            preimage.binding_input = binding;
        }
        let checked = self
            .request
            .engine
            .check(&preimage, &self.request.keys)
            .map_err(|e| self.request.failed(e))?;
        let record = PlannedProof {
            location: checked.info.location.clone(),
            k: checked.info.k,
            external: checked.info.external,
            binding_overwritten: overwritten,
        };
        self.request
            .records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(record.clone());
        if self.request.trace {
            return Ok(Proof(Vec::new()));
        }
        let assigned = self
            .request
            .assigned
            .get(&record.location)
            .copied()
            .ok_or_else(|| {
                self.request
                    .failed(TxError::new(Kind::Budget, "proof was not planned"))
            })?;
        let engine = self.request.engine.clone();
        let keys = self.request.keys.clone();
        let mut rng = self.rng;
        let slots = self
            .request
            .slots
            .as_ref()
            .expect("proving request owns slots");
        let result = slots
            .submit_at(
                Box::new(move || {
                    let output = engine.prove(&preimage, &keys, &assigned, &mut rng)?;
                    // The shared executor transports bytes/statistics only here;
                    // each line self-verifies its own public inputs beforehand.
                    Ok(pnp_tx::context::Proved {
                        bytes: output.bytes,
                        pis: Vec::new(),
                        stats: output.stats,
                    })
                }),
                assigned.wall_ms,
            )
            .await
            .map_err(|e| self.request.failed(e))?;
        let done = self.request.done.fetch_add(1, Ordering::AcqRel) + 1;
        let index_delta = {
            let mut seen = self
                .request
                .index_read
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let now = self
                .request
                .engine
                .index_read(&record.location, &self.request.keys)
                .map_err(|e| self.request.failed(e))?;
            let previous = seen.insert(record.location.clone(), now).unwrap_or(now);
            now.saturating_sub(previous)
        };
        let moved = result.stats.scratch_bytes().saturating_add(index_delta);
        let bytes = self
            .request
            .bytes
            .fetch_add(moved, Ordering::AcqRel)
            .saturating_add(moved);
        let event = ProofDone {
            location: record.location,
            k: record.k,
            index: done,
            total: self.request.total,
            stats: result.stats,
            bytes_done: bytes,
            bytes_planned: self.request.planned_bytes,
        };
        self.request
            .completed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(event.clone());
        // The call's own callback first, then the process-wide event: a host
        // whose progress snapshot is filled from that callback (the FFI's and
        // the wasm module's `proofs_done`) reads the new count at the event,
        // as with ledger 8 (pnp-tx's `Session::record`).
        self.request.progress(Phase::Prove, Some(event));
        pnp_accel_core::progress::event(
            pnp_accel_core::progress::EventKind::TxProof,
            done,
            self.request.total,
        );
        Ok(Proof(result.bytes))
    }
    fn split(&mut self) -> Self {
        let mut seed = [0; 32];
        self.rng.fill_bytes(&mut seed);
        Self {
            request: self.request.clone(),
            rng: StdRng::from_seed(seed),
        }
    }
    fn resolver(&self) -> &impl Resolver {
        self.request.as_ref()
    }
}

/// Proves ledger 9 transactions.
///
/// One `Prover` proves one transaction at a time. A second
/// [`Prover::prove_transaction`] on the same `Prover` waits for the first.
/// On wasm32 it does not wait and fails with [`Kind::Budget`]. To prove two
/// transactions at once, use two `Prover`s, each with its own memory budget.
///
/// [`Prover::check_transaction`] and [`Prover::estimate_transaction`] do not
/// wait.
pub struct Prover {
    engine: Arc<dyn CircuitProver>,
    turn: Mutex<()>,
    active: Mutex<Option<CancelToken>>,
}
impl Prover {
    pub fn with_engine(engine: Arc<dyn CircuitProver>) -> Self {
        Self {
            engine,
            turn: Mutex::new(()),
            active: Mutex::new(None),
        }
    }
    /// A prover on the native host.
    ///
    /// `cache` is the directory the built-in circuits' keys and the SRS are
    /// read from. The keys are under `zswap/10` and `dust/10` in it. The
    /// scratch goes to `cfg.scratch_dir`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native(cache: impl Into<std::path::PathBuf>, cfg: Config) -> Self {
        Self::with_engine(Arc::new(HostedEngine::native(cache, cfg)))
    }
    pub fn engine(&self) -> &Arc<dyn CircuitProver> {
        &self.engine
    }
    /// The token of the running call, if there is one.
    pub fn cancel_token(&self) -> Option<CancelToken> {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub fn is_busy(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        keys: Arc<SuppliedKeys>,
        token: CancelToken,
        trace: bool,
        plan: Option<&PlanSummary>,
        slots: Option<Arc<dyn ProofSlots>>,
        opts: &Options,
        started: u64,
    ) -> Result<Arc<Request>, TxError> {
        let mut index_read = HashMap::new();
        if let Some(plan) = plan {
            for (location, _, _) in &plan.per_location {
                index_read.insert(location.clone(), self.engine.index_read(location, &keys)?);
            }
        }
        Ok(Arc::new(Request {
            engine: self.engine.clone(),
            keys,
            trace,
            records: Mutex::new(Vec::new()),
            checks: Mutex::new(Vec::new()),
            completed: Mutex::new(Vec::new()),
            assigned: plan.map_or_else(HashMap::new, |p| {
                p.per_location
                    .iter()
                    .map(|(location, _, a)| {
                        let mut a = *a;
                        if let Some(run) = opts.scratch_run_limit_bytes.filter(|&l| l != 0) {
                            a.scratch_limit_bytes = run;
                        }
                        (location.clone(), a)
                    })
                    .collect()
            }),
            slots,
            token,
            started,
            total: plan.map_or(0, |p| p.proofs as u64),
            planned_bytes: plan.map_or(0, |p| p.estimate.io_bytes),
            done: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            index_read: Mutex::new(index_read),
            callback: opts.on_progress.clone(),
            first_error: Mutex::new(None),
        }))
    }
    fn trace(
        &self,
        tx: &Unproven,
        keys: Arc<SuppliedKeys>,
        token: CancelToken,
        opts: &Options,
        root: StdRng,
        started: u64,
    ) -> Result<Check, TxError> {
        let t0 = self.engine.host().now_ms();
        if let Some(location) = keys.keys().find(|location| pnp_tx::is_builtin(location)) {
            return Err(TxError::new(
                Kind::Format,
                format!("{location}: supplied built-in key is refused"),
            ));
        }
        let request = self.request(keys, token, true, None, None, opts, started)?;
        request.progress(Phase::Check, None);
        let result = pnp_tx::host::block_on(tx.prove(
            Provider {
                request: request.clone(),
                rng: root,
            },
            &INITIAL_COST_MODEL,
        ))?;
        if let Some(e) = request
            .first_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Err(e);
        }
        result.map_err(|e| TxError::new(Kind::Witness, format!("transaction walk: {e}")))?;
        let proofs = request
            .records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let checks = request
            .checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        Ok(Check {
            proofs,
            checks,
            ms: self.engine.host().now_ms().saturating_sub(t0),
        })
    }
    fn plan(
        &self,
        check: &Check,
        keys: &SuppliedKeys,
        opts: &Options,
    ) -> Result<PlanSummary, TxError> {
        let host = self.engine.host();
        let cfg = self.engine.config();
        let (total, source, _) = host.memory_budget(opts.total_bytes);
        let mut locations: Vec<String> = Vec::new();
        for proof in &check.proofs {
            if !locations.contains(&proof.location) {
                locations.push(proof.location.clone());
            }
        }
        let mut gpu = 0;
        if let Some(reserve) = &opts.gpu_reserve {
            for location in &locations {
                let c = self.engine.estimate(location, keys, total)?;
                gpu = gpu.max(reserve(1 << c.info.k, c.shape.advice, cfg.threads()));
            }
        }
        let usable = total.saturating_sub(gpu);
        let slots = cfg.max_concurrency.max(1).min(host.max_slots().max(1));
        let max = if cfg.max_concurrency == 0 {
            host.max_slots().max(1)
        } else {
            slots
        };
        let max = if cfg.thread_split == pnp_tx::ThreadSplit::Partitioned {
            max.min(cfg.threads())
        } else {
            max
        };
        let cap = check.proofs.len().max(1).min(max);
        let scratch_limit = opts.scratch_limit();
        let mut chosen = None;
        let mut first_fit = None;
        let mut concurrency_fitting = None;
        let mut memory_fits = false;
        for concurrency in (1..=cap).rev() {
            let threads = if cfg.thread_split == pnp_tx::ThreadSplit::Partitioned {
                (cfg.threads() / concurrency).max(1)
            } else {
                cfg.threads()
            };
            let mut contexts = Vec::new();
            for location in &locations {
                contexts.push(self.engine.estimate_with_threads(
                    location,
                    keys,
                    usable / concurrency as u64,
                    threads,
                )?);
            }
            if contexts.iter().all(|c| c.assigned.fits) {
                memory_fits = true;
                // Under a scratch ceiling every proof's prediction must fit
                // its share of it (`pnp_tx::plan::plan_limited`).
                if let Some(limit) = scratch_limit {
                    if !contexts
                        .iter()
                        .all(|c| c.assigned.scratch_device_bytes <= limit / concurrency as u64)
                    {
                        continue;
                    }
                }
                concurrency_fitting.get_or_insert(concurrency);
                let in_core = contexts
                    .iter()
                    .all(|c| c.assigned.route == "in-core (tiered)");
                if in_core {
                    chosen = Some((concurrency, contexts));
                    break;
                }
                if first_fit.is_none() {
                    first_fit = Some((concurrency, contexts));
                }
            }
        }
        let Some((concurrency, contexts)) = chosen.or(first_fit) else {
            if let (Some(limit), true) = (scratch_limit, memory_fits) {
                // The memory has a count the scratch ceiling does not: name the
                // proof that needs most at one at a time, the best case.
                let threads = if cfg.thread_split == pnp_tx::ThreadSplit::Partitioned {
                    cfg.threads().max(1)
                } else {
                    cfg.threads()
                };
                let mut worst: Option<(String, u32, u64)> = None;
                for location in &locations {
                    let c = self
                        .engine
                        .estimate_with_threads(location, keys, usable, threads)?;
                    if worst
                        .as_ref()
                        .is_none_or(|(_, _, b)| c.assigned.scratch_device_bytes > *b)
                    {
                        worst = Some((
                            c.info.location.clone(),
                            c.info.k,
                            c.assigned.scratch_device_bytes,
                        ));
                    }
                }
                let (location, k, need) = worst.expect("a plan with proofs has a location");
                return Err(TxError::new(
                    Kind::ScratchLimit,
                    format!(
                        "{location}: k={k} needs {} MiB of scratch on the device at one proof at a time and the transaction's scratch ceiling is {} MiB",
                        need.div_ceil(1 << 20),
                        limit >> 20
                    ),
                ));
            }
            return Err(TxError::new(
                Kind::Budget,
                "transaction proof floor exceeds memory budget",
            ));
        };
        let share_of_limit = scratch_limit.map_or(0, |l| (l / concurrency as u64).max(1));
        let per_location: Vec<_> = contexts
            .iter()
            .map(|c| {
                let mut a = c.assigned;
                a.scratch_limit_bytes = share_of_limit;
                (c.info.location.clone(), c.info.k, a)
            })
            .collect();
        let mut estimate = TxEstimate {
            proofs: check.proofs.len() as u64,
            k_max: check.k_max() as u64,
            k_min: check.k_min() as u64,
            threads: cfg.threads() as u64,
            total_bytes: total,
            concurrency: concurrency as u64,
            scratch_limit_bytes: scratch_limit.unwrap_or(0),
            fits: true,
            band_lo: 1.,
            band_hi: 1.,
            ..Default::default()
        };
        let mut floors = Vec::new();
        let mut on_disk = Vec::new();
        for proof in &check.proofs {
            let c = contexts
                .iter()
                .find(|c| c.info.location == proof.location)
                .expect("all locations planned");
            let e = &c.estimate;
            estimate.io_bytes += e.io_bytes;
            estimate.disk_io_bytes += e.disk_io_bytes;
            estimate.wall_ms += e.wall_ms.max(0.).round() as u64;
            estimate.wall_ms_lo += e.wall_ms_lo.max(0.).round() as u64;
            estimate.wall_ms_hi += e.wall_ms_hi.max(0.).round() as u64;
            estimate.band_lo = estimate.band_lo.min(e.band_lo);
            estimate.band_hi = estimate.band_hi.max(e.band_hi);
            estimate.band_assumed |= e.band_assumed;
            floors.push(c.assigned.floor + c.assigned.ram_tier);
            on_disk.push(c.assigned.scratch_device_bytes);
        }
        floors.sort_unstable_by(|a, b| b.cmp(a));
        estimate.peak_bytes = floors.into_iter().take(concurrency).sum::<u64>() + gpu;
        on_disk.sort_unstable_by(|a, b| b.cmp(a));
        estimate.scratch_bytes = on_disk.into_iter().take(concurrency).sum();
        let admission = if check.proofs.is_empty() {
            Admission::None
        } else if contexts
            .iter()
            .all(|c| c.assigned.route == "in-core (tiered)")
        {
            Admission::InCore
        } else {
            Admission::Paged
        };
        Ok(PlanSummary {
            total_bytes: total,
            gpu_reserved_bytes: gpu,
            resident_retained_bytes: 0,
            source,
            threads: cfg.threads(),
            concurrency,
            concurrency_fitting: concurrency_fitting.unwrap_or(concurrency),
            admission,
            threads_per_slot: if cfg.thread_split == pnp_tx::ThreadSplit::Partitioned {
                (cfg.threads() / concurrency).max(1)
            } else {
                cfg.threads()
            },
            proofs: check.proofs.len(),
            per_location,
            estimate,
        })
    }

    /// Walks the transaction as the ledger does, without proving.
    ///
    /// Every witness is run through its circuit's check. The result lists the
    /// proofs the transaction needs. `keys` holds the key material of the
    /// contract circuits.
    pub fn check_transaction(&self, bytes: &[u8], keys: &SuppliedKeys) -> Result<Check, TxError> {
        let tx = decode(bytes)?;
        self.trace(
            &tx,
            Arc::new(keys.clone()),
            CancelToken::default(),
            &Options::default(),
            StdRng::seed_from_u64(0),
            self.engine.host().now_ms(),
        )
    }
    /// Checks the transaction and plans it under `opts`, without proving.
    ///
    /// The result is the [`Check`] and the plan. The plan's `estimate` field
    /// holds the predicted time, peak memory and scratch.
    ///
    /// The call fails with [`Kind::Budget`] when the transaction does not fit
    /// the memory budget, even at one proof at a time. It fails with
    /// [`Kind::ScratchLimit`] when the transaction does not fit the scratch
    /// scratch ceiling.
    pub fn estimate_transaction(
        &self,
        bytes: &[u8],
        keys: &SuppliedKeys,
        opts: &Options,
    ) -> Result<(Check, PlanSummary), TxError> {
        let check = self.check_transaction(bytes, keys)?;
        let plan = self.plan(&check, keys, opts)?;
        Ok((check, plan))
    }
    /// Proves the transaction in `bytes` and returns the proven bytes with a
    /// [`Report`].
    ///
    /// The call blocks until the transaction is proven. It runs as many of
    /// the transaction's proofs at once as the memory budget and the scratch
    /// scratch ceiling allow. `keys` holds the key material of the contract
    /// circuits.
    ///
    /// The root seed comes from the platform's CSPRNG. If the CSPRNG
    /// refuses, the call fails with [`Kind::Random`].
    pub fn prove_transaction(
        &self,
        bytes: &[u8],
        keys: &SuppliedKeys,
        opts: &Options,
    ) -> Result<Proved, TxError> {
        let mut seed = [0; 32];
        self.engine
            .host()
            .entropy(&mut seed)
            .map_err(|_| TxError::new(Kind::Random, "platform CSPRNG refused"))?;
        self.prove_with_root(bytes, keys, opts, StdRng::from_seed(seed))
    }
    /// The acceptance tests' entry: the walk over
    /// `StdRng::seed_from_u64(seed)`. Seeded proving is for tests only, and
    /// this exists only with the `seeded-for-tests` feature: a seeded
    /// proof's blinding is predictable, so a real witness never goes
    /// through it.
    #[cfg(feature = "seeded-for-tests")]
    #[doc(hidden)]
    pub fn prove_transaction_seeded(
        &self,
        bytes: &[u8],
        keys: &SuppliedKeys,
        opts: &Options,
        seed: u64,
    ) -> Result<Proved, TxError> {
        self.prove_with_root(bytes, keys, opts, StdRng::seed_from_u64(seed))
    }

    fn prove_with_root(
        &self,
        bytes: &[u8],
        keys: &SuppliedKeys,
        opts: &Options,
        root: StdRng,
    ) -> Result<Proved, TxError> {
        let host = self.engine.host();
        let started = host.now_ms();
        let token = opts.cancel.clone().unwrap_or_default();
        if token.is_cancelled() {
            return Err(TxError::new(
                Kind::Cancelled,
                "cancelled before transaction",
            ));
        }
        let deadline = opts.deadline.and_then(|after| host.deadline(&token, after));
        // On wasm32 a busy turn is refused instead of retried, so the loop
        // prover never repeats there.
        #[allow(clippy::never_loop)]
        let turn = loop {
            if token.is_cancelled() {
                if let Some(d) = deadline {
                    let fired = d.disarm();
                    return Err(TxError::new(
                        if fired {
                            Kind::Deadline
                        } else {
                            Kind::Cancelled
                        },
                        "transaction cancelled waiting for turn",
                    ));
                }
                return Err(TxError::new(Kind::Cancelled, "cancelled waiting for turn"));
            }
            match self.turn.try_lock() {
                Ok(t) => break t,
                Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    std::thread::sleep(Duration::from_millis(10));
                    #[cfg(target_arch = "wasm32")]
                    return Err(TxError::new(Kind::Budget, "another transaction is running"));
                }
            }
        };
        *self.active.lock().unwrap_or_else(|p| p.into_inner()) = Some(token.clone());
        pnp_tx::host::park::reset();
        let mut result = None;
        let mut job = || {
            result = Some((|| {
                let tx = decode(bytes)?;
                let keys = Arc::new(keys.clone());
                for location in keys.keys() {
                    if pnp_tx::is_builtin(location) {
                        return Err(TxError::new(
                            Kind::Format,
                            "supplied built-in key is refused",
                        ));
                    }
                }
                let check = self.trace(
                    &tx,
                    keys.clone(),
                    token.clone(),
                    opts,
                    root.clone(),
                    started,
                )?;
                let t_plan = host.now_ms();
                let plan = self.plan(&check, &keys, opts)?;
                let plan_ms = host.now_ms().saturating_sub(t_plan);
                let slots = host.slots(
                    plan.concurrency,
                    plan.threads_per_slot,
                    self.engine.config().power_mode,
                    token.clone(),
                )?;
                let request = self.request(
                    keys,
                    token.clone(),
                    false,
                    Some(&plan),
                    Some(slots.clone()),
                    opts,
                    started,
                )?;
                request.progress(Phase::Plan, None);
                pnp_accel_core::progress::event(
                    pnp_accel_core::progress::EventKind::TxProof,
                    0,
                    plan.proofs as u64,
                );
                let t_prove = host.now_ms();
                let mut walk = Box::pin(tx.prove(
                    Provider {
                        request: request.clone(),
                        rng: root.clone(),
                    },
                    &INITIAL_COST_MODEL,
                ));
                let proven = pnp_tx::host::block_on(std::future::poll_fn(move |cx| {
                    let result = walk.as_mut().poll(cx);
                    if result.is_pending() {
                        slots.release();
                    }
                    result
                }))?;
                if let Some(e) = request
                    .first_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                {
                    return Err(e);
                }
                let proven = proven
                    .map_err(|e| TxError::new(Kind::Witness, format!("transaction walk: {e}")))?;
                let prove_wall_ms = host.now_ms().saturating_sub(t_prove);
                let bytes = encode(&proven)?;
                let proofs = request
                    .completed
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let busy_ms = proofs.iter().map(|p| p.stats.prove_ms).sum();
                request.progress(Phase::Done, None);
                Ok(Proved {
                    bytes,
                    report: Report {
                        plan_summary: plan,
                        proofs,
                        wall_ms: host.now_ms().saturating_sub(started),
                        prove_wall_ms,
                        busy_ms,
                        check_ms: check.ms,
                        plan_ms,
                        session: None,
                    },
                })
            })());
        };
        let executed = host.run_blocking(
            self.engine.config().threads(),
            self.engine.config().power_mode,
            &token,
            &mut job,
        );
        *self.active.lock().unwrap_or_else(|p| p.into_inner()) = None;
        pnp_tx::host::park::reset();
        drop(turn);
        let fired = deadline.is_some_and(|d| d.disarm());
        if fired {
            return Err(TxError::new(Kind::Deadline, "transaction deadline elapsed"));
        }
        // A job that failed for a reason of its own — a proof the verifier
        // key rejects, one that outgrew its scratch ceiling — set the token
        // to stop what was still in flight (`Request::failed`), and the
        // executor's checkpoint after the job reports that token as a
        // cancel. Nobody cancelled: the job's own failure is the answer.
        if let (Err(over), Some(Err(own))) = (&executed, &result) {
            if over.kind == Kind::Cancelled && own.kind != Kind::Cancelled {
                return Err(own.clone());
            }
        }
        executed?;
        result.unwrap_or_else(|| Err(TxError::new(Kind::Io, "transaction job returned no result")))
    }
}
