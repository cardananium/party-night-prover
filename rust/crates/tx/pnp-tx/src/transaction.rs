//! The transaction API: bytes in, bytes out, the same on every host.
//!
//! [`Prover::prove_transaction`] runs these steps in order:
//!
//! 1. **Decode.** `tagged_deserialize` of the unproven transaction
//!    (`Kind::Format`).
//! 2. **The walk without proving** ([`Prover::check_transaction`]).
//!    Upstream's `Transaction::prove` runs over a tracing provider. It makes
//!    every `check` and every `prove` the ledger makes, and each preimage
//!    goes through its circuit's out-of-circuit run. A bad transaction is
//!    therefore refused before a context is built or a proof made, and the
//!    error names the location. The kinds are `Kind::Artefacts` for a
//!    location nothing resolves, `Kind::Format` for a supplied key for a
//!    built-in location, and `Kind::Witness` for a witness its circuit
//!    rejects. The proof count is known from the start. The step takes
//!    milliseconds.
//! 3. **Warm and plan** (`context.rs`, `plan.rs`). Each location the walk
//!    found gets a paged context: its key index is reopened or installed,
//!    and its SRS is opened. The plan then fixes how many proofs run at
//!    once and splits the memory budget between the contexts. Steps 2 and 3
//!    run on a pool of the call's threads under the call's token, so the
//!    controls below reach them too.
//! 4. **The walk with proving.** `Transaction::prove` runs again, over
//!    [`PnpProvider`]. The root `StdRng` is seeded from the OS CSPRNG. The
//!    proofs are submitted to `concurrency` slots and awaited, and
//!    `join_all` overlaps them. `pollster` drives the walk on the calling
//!    thread. The first proof that fails stops the rest (`provider.rs`).
//! 5. **Encode.** `tagged_serialize` of the proven transaction. The
//!    transaction is unsealed: sealing the binding is the wallet's job, as
//!    it is after the proof server.
//!
//! A [`Prover`] runs **one transaction at a time**. A second call waits for
//! its turn, because the plan takes the whole memory budget and the pause
//! state is process-wide.
//!
//! # Controlling a call
//!
//! * **Cancel.** `Options::cancel` is the one `CancelToken` the whole call
//!   runs under: the check, the warm-up and a first-ever key index install
//!   as well as the proofs. Setting it stops every proof in flight at its
//!   next checkpoint (one block) and refuses the queued proofs. The call
//!   returns `Kind::Cancelled`. [`Prover::cancel_token`] returns the token
//!   of the running call.
//! * **Deadline.** `Options::deadline` arms a watchdog thread when the call
//!   starts. The watchdog sets the token, and the call returns
//!   `Kind::Deadline`. A proof that failed before the deadline keeps its
//!   kind.
//! * **Progress.** `Options::on_progress` is called with a [`Progress`] at
//!   the plan, after every proof and at the end. A `Progress` carries the
//!   proofs done and in total, the bytes done and planned across every
//!   context, and the wall-clock time so far. The process-wide ring also
//!   gets a `tx_proof` event for each proof, which is the channel the hosts
//!   read. [`Prover::progress`] reads a snapshot of the running call.
//! * **Pause and resume.** [`pause`] and [`resume`] park and release the
//!   whole process (`pnp_accel_core::execution`). Every proof in flight
//!   parks at its next checkpoint. The thread of the walk is parked on its
//!   oneshots already and needs nothing.
//! * **Resume after a kill.** `Options::resumable` takes a [`SessionStore`]
//!   (the host's keystore). The call then walks under a session secret
//!   stored under the transaction's name: the sealing key and the root
//!   seed. Every proof runs on a separate sealed, journalled set
//!   (`Context::prove_resumable`, `resume.rs`). A call after a kill finds
//!   the secret and walks the same tree, and each proof resumes from its
//!   record. The proven transaction is byte for byte the one an
//!   uninterrupted call returns. The secret and the sets are removed when
//!   the transaction is out.
//!
//! # The host interface
//!
//! The [`Host`] (`host.rs`) provides the preparation pool, the slots, the
//! watchdog, the clock, the entropy of the root seed and the pause.
//! [`Prover::new`] makes a `Prover` on the native host, and
//! [`Prover::with_host`] makes one on any other host. The walk, the plan and
//! the provider are the same code on every host.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use midnight_base_crypto::signatures::Signature;
use midnight_ledger::structure::{ProofMarker, ProofPreimageMarker, Transaction};
use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
use midnight_serialize::{tagged_deserialize, tagged_serialize};
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::{
    commitment::PedersenRandomness,
    curve::Fr,
    proofs::{Proof, ProofPreimage, ProvingProvider},
};
use midnight_zkir::IrSource;
use pnp_accel_core::execution::CancelToken;
use rand::{rngs::StdRng, SeedableRng};

use crate::{
    context::{key_header, Config, Contexts, ProofStats},
    host::{self, Deadline, Host},
    keys::{KeySource, Layered, OwnedLayered, Supplied},
    plan::{self, Plan, TxEstimate},
    provider::{PnpProvider, ProofDone, Session},
    resume::{SessionStore, TxSession},
    Kind, TxError,
};

#[cfg(not(target_arch = "wasm32"))]
use crate::keys::CacheKeys;

/// The unproven transaction, as a wallet serialises it.
pub type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
/// The proven, unsealed transaction `Transaction::prove` yields.
pub type Proven = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// The largest unproven transaction accepted.
pub const MAX_TX: usize = 64 << 20;

/// The options of one call.
///
/// Every option is `None` by default. Each builder method sets one option
/// and returns the `Options`, so the calls can be chained.
#[derive(Clone, Default)]
pub struct Options {
    /// The memory budget of the whole transaction, in bytes.
    ///
    /// `None` uses the device's reading (`plan::total_budget`).
    pub total_bytes: Option<u64>,
    /// The token the call runs under.
    ///
    /// `None` uses a fresh token, which [`Prover::cancel_token`] returns
    /// while the call runs.
    pub cancel: Option<CancelToken>,
    /// How long the call may take before it is stopped (`Kind::Deadline`).
    pub deadline: Option<Duration>,
    /// Called on the calling thread at the plan, after every proof and at
    /// the end.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub on_progress: Option<Arc<dyn Fn(&Progress) + Send + Sync>>,
    /// Called once with the result of the walk without proving.
    ///
    /// The call comes when that walk has passed and before anything is
    /// warmed, planned or proved. It is made on the thread the host plans
    /// on: the calling thread on wasm32, a pool thread natively. It is not
    /// made for a transaction the walk refuses.
    ///
    /// The option is for a host that must act on the walk before the work
    /// begins, without walking a second time. The browser's journal, for
    /// example, records the attempt with the `k` of the largest circuit. A
    /// walk runs the witness of every proof, so a call of
    /// [`Prover::check_transaction`] beside each prove costs one more walk
    /// per transaction.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub on_checked: Option<Arc<dyn Fn(&Check) + Send + Sync>>,
    /// The store that keeps the session secret, so that the call can resume
    /// after its process is killed (`resume.rs`).
    ///
    /// `None` runs every proof on a fresh temporary scratch and keeps
    /// nothing.
    pub resumable: Option<Arc<dyn SessionStore>>,
    /// The host's model of the memory its GPU backend holds beside the
    /// proofs (`plan::GpuReserve`).
    ///
    /// The function returns bytes for `n` rows, `advice` columns and
    /// `threads`. The result is taken off the memory budget once, before
    /// the split (`plan.rs`). `None` means the CPU does the work and nothing
    /// is reserved.
    pub gpu_reserve: Option<Arc<plan::GpuReserve>>,
    /// The scratch ceiling: the most scratch the call's proofs may hold on
    /// the device at once, in bytes.
    ///
    /// `None` or 0 means no scratch ceiling, and the call is exactly what it was
    /// before the option existed.
    ///
    /// Before anything is proved, the plan predicts the scratch each proof
    /// puts on the device and compares it with the scratch ceiling. When no
    /// concurrency the memory budget admits fits the scratch ceiling, the call is
    /// refused with `Kind::ScratchLimit`. The estimate is refused in the
    /// same way. While a proof runs, its scratch blob is held to its share
    /// of the scratch ceiling. A proof that outgrows its share fails with the same
    /// kind, and its scratch is released.
    ///
    /// RAM tiers, the key index and the SRS are not scratch and are not
    /// counted (`limit.rs`). A resumable call cannot have a scratch ceiling, because
    /// its sets are named files: it is refused with `Kind::Format`.
    pub scratch_limit_bytes: Option<u64>,
    /// A test's: the scratch ceiling the proofs' blobs enforce **instead of** the
    /// plan's shares of `scratch_limit_bytes` — what a run that outgrew its
    /// estimate looks like, which an honest plan never admits.
    #[doc(hidden)]
    pub scratch_run_limit_bytes: Option<u64>,
    /// A test's: end the `interrupt_at`-th proof (0-based, in submission
    /// order) at this checkpoint as a kill would (requires `resumable`).
    #[doc(hidden)]
    pub interrupt: Option<pnp_prover::v1::resume::Interrupt>,
    #[doc(hidden)]
    pub interrupt_at: usize,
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
    /// Sets how long the call may take before it is stopped
    /// (`Kind::Deadline`).
    pub fn deadline(mut self, d: Duration) -> Self {
        self.deadline = Some(d);
        self
    }
    /// Sets the progress callback.
    pub fn on_progress(mut self, f: impl Fn(&Progress) + Send + Sync + 'static) -> Self {
        self.on_progress = Some(Arc::new(f));
        self
    }
    /// Sets the callback that receives the result of the walk without
    /// proving.
    pub fn on_checked(mut self, f: impl Fn(&Check) + Send + Sync + 'static) -> Self {
        self.on_checked = Some(Arc::new(f));
        self
    }
    /// Makes the call resumable after a kill.
    ///
    /// `store` keeps the session secret.
    pub fn resumable(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.resumable = Some(store);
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
    /// Sets the scratch ceiling of the call, in bytes
    /// (`Options::scratch_limit_bytes`).
    pub fn scratch_limit_bytes(mut self, bytes: u64) -> Self {
        self.scratch_limit_bytes = Some(bytes);
        self
    }
    /// The scratch ceiling `bytes` as the plan takes it: `None` for 0 or none.
    fn scratch_limit(&self) -> Option<u64> {
        self.scratch_limit_bytes.filter(|&l| l != 0)
    }
}

/// The phase a call is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Decoding and the walk without proving.
    ///
    /// This is the first progress a call emits, before the proof count is
    /// known.
    Check,
    /// Warming the contexts and planning.
    Plan,
    /// Proofs in flight.
    Prove,
    /// The proven transaction is serialised, or the call failed.
    Done,
}

/// The transaction's progress at one instant.
#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: Phase,
    pub proofs_done: u64,
    pub proofs_total: u64,
    /// The bytes the stores moved for the proofs that completed: scratch
    /// reads and writes, and reads of the key index.
    pub bytes_done: u64,
    /// The bytes the model expects the stores to move for the whole
    /// transaction.
    pub bytes_planned: u64,
    /// Proofs in flight at once, from the plan.
    pub concurrency: u64,
    pub ms_elapsed: u64,
    /// The proof that just completed, when one did.
    pub last: Option<ProofDone>,
}

/// The result of [`Prover::check_transaction`].
///
/// It lists the proofs the walk yields, in walk order. Every preimage has
/// been checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// The proofs the transaction needs, in walk order.
    pub proofs: Vec<plan::Proof>,
    /// The `check` calls the ledger made (contract calls), by location.
    pub checks: Vec<String>,
    pub ms: u64,
}

impl Check {
    /// The largest `k` among the proofs, or 0 when there are none.
    pub fn k_max(&self) -> u32 {
        self.proofs.iter().map(|p| p.k).max().unwrap_or(0)
    }
    /// The smallest `k` among the proofs, or 0 when there are none.
    pub fn k_min(&self) -> u32 {
        self.proofs.iter().map(|p| p.k).min().unwrap_or(0)
    }
    pub fn external(&self) -> usize {
        self.proofs.iter().filter(|p| p.external).count()
    }
}

/// What a proved transaction reports besides its bytes: the plan, every
/// proof and the timings.
#[derive(Clone, Debug)]
pub struct Report {
    /// The plan the call ran under.
    pub plan_summary: PlanSummary,
    /// Every proof, in completion order.
    pub proofs: Vec<ProofDone>,
    /// Wall-clock time of the whole call, in ms.
    pub wall_ms: u64,
    /// Wall-clock time of the proving walk alone, in ms.
    pub prove_wall_ms: u64,
    /// The busy time: the sum of the proofs' `prove_ms`.
    pub busy_ms: u64,
    pub check_ms: u64,
    pub plan_ms: u64,
    /// For a resumable call, the session's name and whether its secret was
    /// found in the store.
    ///
    /// `true` means the call continued a killed one.
    pub session: Option<(String, bool)>,
}

/// A summary of the plan of one call.
#[derive(Clone, Debug)]
pub struct PlanSummary {
    /// The memory budget, before the GPU backend's share is taken off.
    pub total_bytes: u64,
    /// The GPU backend's share, taken off the memory budget.
    ///
    /// 0 when the CPU does the work.
    pub gpu_reserved_bytes: u64,
    /// The resident keys held for locations outside this transaction.
    ///
    /// They are taken off the memory budget too (`plan.rs`).
    pub resident_retained_bytes: u64,
    pub source: plan::BudgetSource,
    pub threads: usize,
    /// The number of proofs that run at once.
    pub concurrency: usize,
    /// The number of proofs at once that the memory floors alone admit.
    ///
    /// `concurrency` is at most this, because the plan prefers a count that
    /// keeps every proof's scratch in memory (`plan.rs`).
    pub concurrency_fitting: usize,
    /// The rule that chose `concurrency`.
    pub admission: plan::Admission,
    pub threads_per_slot: usize,
    pub proofs: usize,
    pub per_location: Vec<(String, u32, crate::context::Assigned)>,
    /// The estimate of the transaction under this plan.
    pub estimate: TxEstimate,
}

impl PlanSummary {
    fn of(p: &Plan) -> PlanSummary {
        let mut per_location: Vec<(String, u32, crate::context::Assigned)> = Vec::new();
        for pr in &p.proofs {
            if !per_location.iter().any(|(l, _, _)| *l == pr.location) {
                per_location.push((pr.location.clone(), pr.k, p.assigned[&pr.location]));
            }
        }
        PlanSummary {
            total_bytes: p.total_bytes,
            gpu_reserved_bytes: p.gpu_reserved_bytes,
            resident_retained_bytes: p.resident_retained_bytes,
            source: p.source,
            threads: p.threads,
            concurrency: p.concurrency,
            concurrency_fitting: p.concurrency_fitting,
            admission: p.admission,
            threads_per_slot: p.threads_per_slot,
            proofs: p.proofs.len(),
            per_location,
            estimate: p.estimate.clone(),
        }
    }
}

/// A proved transaction: its bytes and the report.
pub struct Proved {
    pub bytes: Vec<u8>,
    pub report: Report,
}

impl std::fmt::Debug for Proved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proved")
            .field("bytes", &format_args!("{} bytes", self.bytes.len()))
            .field("report", &self.report)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// The walk without proving.

/// The provider that walks without proving: every `check` and `prove` the
/// ledger makes, each preimage through its circuit's out-of-circuit run,
/// recorded in walk order. The proof it returns is empty and never leaves
/// this module.
struct Trace<'a> {
    keys: &'a dyn KeySource,
    contexts: &'a Contexts,
    out: &'a Mutex<Traced>,
}

/// A location's IR as the trace has it: a warmed context's, or decoded
/// from the material.
#[derive(Clone)]
enum Ir {
    Ctx(Arc<crate::context::Context>),
    Own(Arc<IrSource>),
}

impl Ir {
    fn ir(&self) -> &IrSource {
        match self {
            Ir::Ctx(c) => c.ir(),
            Ir::Own(i) => i,
        }
    }
}

#[derive(Default)]
struct Traced {
    proofs: Vec<Result<plan::Proof, TxError>>,
    checks: Vec<String>,
    /// The IR per location, decoded once.
    irs: HashMap<String, (Ir, u32, bool)>,
    /// The first failure a `check` or a `prove` saw, structured: what the
    /// call reports (the ledger's own error text loses the kind).
    first_error: Option<TxError>,
    /// The witness of every proof the walk ran, by its preimage
    /// ([`crate::provider::witness_key`]): what the walk with proving then
    /// takes instead of running the circuit's program again.
    witnesses: crate::provider::Witnesses,
}

impl Traced {
    fn fail(&mut self, e: &TxError) {
        if self.first_error.is_none() {
            self.first_error = Some(e.clone());
        }
    }
}

impl Trace<'_> {
    fn ir_of(&self, loc: &str) -> Result<(Ir, u32, bool), TxError> {
        if let Some(x) = self
            .out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .irs
            .get(loc)
        {
            return Ok(x.clone());
        }
        // A warmed context answers from memory; else the material's IR and
        // the key's header, nothing more.
        let x = if let Some(c) = self.contexts.cached(loc) {
            let (k, external) = (c.k, c.external);
            (Ir::Ctx(c), k, external)
        } else {
            let m = self
                .keys
                .material(loc)
                .map_err(|e| TxError::new(Kind::Io, format!("{loc}: {e}")))?
                .ok_or_else(|| {
                    TxError::new(
                        Kind::Artefacts,
                        format!("{loc}: no key material in the cache or the supplied keys"),
                    )
                })?;
            let ir: IrSource =
                IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source[..]))
                    .map_err(|e| TxError::new(Kind::Format, format!("{loc}: ir_source: {e}")))?;
            let mut r = m
                .prover_key
                .open()
                .map_err(|e| TxError::new(Kind::Io, format!("{loc}: open prover key: {e}")))?;
            let (_, k) = key_header(&mut r)
                .map_err(|e| TxError::new(Kind::Format, format!("{loc}: prover_key: {e}")))?;
            (Ir::Own(Arc::new(ir)), k, m.external)
        };
        self.out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .irs
            .insert(loc.to_string(), x.clone());
        Ok(x)
    }

    /// The preimage through its circuit's program: the witness.
    fn witness(&self, preimage: &ProofPreimage) -> Result<pnp_zkir_vm::Preprocessed, TxError> {
        let loc = preimage.key_location.0.as_ref();
        let (ir, _, _) = self.ir_of(loc)?;
        pnp_zkir_vm::preprocess(ir.ir(), preimage)
            .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: check: {e}")))
    }
}

impl ProvingProvider for Trace<'_> {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, anyhow::Error> {
        self.out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .checks
            .push(preimage.key_location.0.to_string());
        match self.witness(preimage) {
            Ok(witness) => {
                let skips = witness.pi_skips.clone();
                // Kept for the same call of the walk with proving.
                if let Some(key) = crate::provider::witness_key(preimage) {
                    self.out
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .witnesses
                        .insert(key, witness);
                }
                Ok(skips)
            }
            Err(e) => {
                self.out.lock().unwrap_or_else(|p| p.into_inner()).fail(&e);
                Err(anyhow::Error::from(e))
            }
        }
    }
    async fn prove(
        self,
        preimage: &ProofPreimage,
        binding: Option<Fr>,
    ) -> Result<Proof, anyhow::Error> {
        let loc = preimage.key_location.0.to_string();
        let mut made = None;
        let r = self.ir_of(&loc).and_then(|(_, k, external)| {
            let mut p = preimage.clone();
            if let Some(b) = binding {
                p.binding_input = b;
            }
            // The witness is kept for the proof of this same preimage (the
            // binding substituted, as the proving walk substitutes it).
            let witness = self.witness(&p)?;
            made = crate::provider::witness_key(&p).map(|key| (key, witness));
            Ok(plan::Proof {
                location: loc.clone(),
                k,
                external,
                binding_overwritten: binding.is_some(),
            })
        });
        let failed = r.as_ref().err().cloned();
        let mut out = self.out.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = &failed {
            out.fail(e);
        }
        if let Some((key, witness)) = made {
            out.witnesses.insert(key, witness);
        }
        out.proofs.push(r);
        drop(out);
        if let Some(e) = failed {
            return Err(anyhow::Error::from(e));
        }
        Ok(Proof(Vec::new()))
    }
    fn split(&mut self) -> Self {
        Trace {
            keys: self.keys,
            contexts: self.contexts,
            out: self.out,
        }
    }
}

/// Decode an unproven transaction.
pub fn decode(bytes: &[u8]) -> Result<Unproven, TxError> {
    if bytes.is_empty() || bytes.len() > MAX_TX {
        return Err(TxError::new(
            Kind::Format,
            "transaction bytes: empty or over the cap",
        ));
    }
    tagged_deserialize::<Unproven>(&mut &bytes[..])
        .map_err(|e| TxError::new(Kind::Format, format!("transaction bytes: {e}")))
}

/// `tagged_serialize` of a proven transaction.
pub fn encode(tx: &Proven) -> Result<Vec<u8>, TxError> {
    let mut out = Vec::new();
    tagged_serialize(tx, &mut out)
        .map_err(|e| TxError::new(Kind::Format, format!("serialize: {e}")))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// The prover.

/// The state a running call exposes.
struct Running {
    token: CancelToken,
    session: Arc<Session>,
    /// The host's clock at the call.
    started_ms: u64,
    concurrency: u64,
}

/// Proves ledger 8 transactions.
///
/// A `Prover` is a context cache over a key source. It is reused across
/// transactions: a second transaction reopens nothing, because its contexts
/// are warm.
///
/// **One transaction at a time.** A second `prove_transaction` on the same
/// `Prover` waits for the first. Its token is honoured while it waits, and
/// its deadline counts from its call. The reasons are that the plan takes
/// the whole memory budget, the pause state is process-wide, and a `Prover`
/// holds one token and one progress for the running call. To prove two
/// transactions at once, use two `Prover`s with two memory budgets.
///
/// `check_transaction` and `estimate_transaction` only read and do not wait.
pub struct Prover {
    contexts: Arc<Contexts>,
    keys: Arc<dyn KeySource>,
    running: Mutex<Option<Arc<Running>>>,
    /// The turn: `true` while a proving call runs.
    busy: Mutex<bool>,
    turn: Condvar,
}

/// The turn taken; released on drop.
struct Turn<'a>(&'a Prover);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(|p| p.into_inner()) = false;
        self.0.turn.notify_all();
    }
}

impl Prover {
    /// A prover on the native host, with `cfg`.
    ///
    /// `keys` is the source of the built-in locations' keys. The host is
    /// `host::NativeHost` over `cfg.scratch_dir`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(keys: impl KeySource + 'static, cfg: Config) -> Prover {
        let host: Arc<dyn Host> = Arc::new(host::NativeHost::new(cfg.scratch_dir.clone()));
        Prover::with_host(host, keys, cfg)
    }

    /// A prover over `keys` on `host`: the browser module's `OpfsHost`, or
    /// any other implementation of [`Host`].
    pub fn with_host(host: Arc<dyn Host>, keys: impl KeySource + 'static, cfg: Config) -> Prover {
        let keys: Arc<dyn KeySource> = Arc::new(keys);
        Prover {
            contexts: Arc::new(Contexts::with_host(host, keys.clone(), cfg)),
            keys,
            running: Mutex::new(None),
            busy: Mutex::new(false),
            turn: Condvar::new(),
        }
    }

    /// A prover on the native host over the proof server's cache directory.
    ///
    /// The directory is `MIDNIGHT_PP` when set, else
    /// `$XDG_CACHE_HOME/midnight/zk-params`, else
    /// `~/.cache/midnight/zk-params` (`pnp_zk_params::cache_dir`). The keys
    /// of the built-in circuits are read under `zswap/9` and `dust/9` in it.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn over_cache(cfg: Config) -> Prover {
        Prover::new(CacheKeys::default(), cfg)
    }

    pub fn contexts(&self) -> &Arc<Contexts> {
        &self.contexts
    }

    pub fn config(&self) -> &Config {
        self.contexts.config()
    }

    /// The host this prover runs on.
    pub fn host(&self) -> &Arc<dyn Host> {
        self.contexts.host()
    }

    /// The token of the running call, if one is.
    pub fn cancel_token(&self) -> Option<CancelToken> {
        self.running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|r| r.token.clone())
    }

    /// The running call's progress, if one is.
    pub fn progress(&self) -> Option<Progress> {
        let r = self
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()?;
        let (proofs_done, proofs_total) = r.session.proofs();
        let (bytes_done, bytes_planned) = r.session.bytes();
        Some(Progress {
            phase: Phase::Prove,
            proofs_done,
            proofs_total,
            bytes_done,
            bytes_planned,
            concurrency: r.concurrency,
            ms_elapsed: self.host().now_ms().saturating_sub(r.started_ms),
            last: None,
        })
    }

    /// Whether a proving call is running (or has the turn).
    pub fn is_busy(&self) -> bool {
        *self.busy.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wait for the turn; `Kind::Cancelled` when `token` is set meanwhile
    /// (the caller mapped it to `Deadline` when its watchdog set it).
    fn take_turn(&self, token: &CancelToken) -> Result<Turn<'_>, TxError> {
        let mut busy = self.busy.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if !*busy {
                *busy = true;
                return Ok(Turn(self));
            }
            if token.is_cancelled() {
                return Err(TxError::new(
                    Kind::Cancelled,
                    "cancelled while waiting for the prover's turn",
                ));
            }
            let (g, _) = self
                .turn
                .wait_timeout(busy, Duration::from_millis(50))
                .unwrap_or_else(|p| p.into_inner());
            busy = g;
        }
    }

    fn source<'a>(&'a self, supplied: &'a Supplied) -> Layered<'a> {
        Layered {
            supplied,
            base: &*self.keys,
        }
    }

    /// The walk without proving over the decoded transaction. The first
    /// failure the trace saw, structured (`Kind::Artefacts` for a location
    /// nothing resolves, `Kind::Witness` for a preimage its circuit
    /// rejects, `Kind::Format` for material that does not decode), else the
    /// ledger's own error as `Kind::Witness`.
    fn check_tx(&self, tx: &Unproven, supplied: &Supplied) -> Result<Check, TxError> {
        self.walk_tx(tx, supplied).map(|(check, _)| check)
    }

    /// [`Self::check_tx`], and the witnesses the walk made on the way: a
    /// prove hands them to its proofs, a check alone drops them.
    fn walk_tx(
        &self,
        tx: &Unproven,
        supplied: &Supplied,
    ) -> Result<(Check, crate::provider::Witnesses), TxError> {
        let t0 = self.host().now_ms();
        if let Some(b) = supplied.builtin() {
            return Err(TxError::new(Kind::Format, format!("{b}: a supplied key for a built-in location; the built-in locations resolve from the prover's own source (a wallet sends none)")));
        }
        let source = self.source(supplied);
        let out = Mutex::new(Traced::default());
        let result = host::block_on(tx.prove(
            Trace {
                keys: &source,
                contexts: &self.contexts,
                out: &out,
            },
            &INITIAL_COST_MODEL,
        ))?;
        let traced = out.into_inner().unwrap_or_else(|p| p.into_inner());
        if let Some(first) = traced.first_error {
            return Err(TxError::new(first.kind, format!("check: {}", first.what)));
        }
        let mut proofs = Vec::with_capacity(traced.proofs.len());
        for p in traced.proofs {
            proofs.push(p?);
        }
        if let Err(e) = result {
            let text = format!("{e:?}");
            return Err(TxError::new(
                crate::provider::kind_of(&text),
                format!("walk: {text}"),
            ));
        }
        Ok((
            Check {
                proofs,
                checks: traced.checks,
                ms: self.host().now_ms().saturating_sub(t0),
            },
            traced.witnesses,
        ))
    }

    /// Walks the transaction as the ledger does, without proving.
    ///
    /// The result lists the proofs the transaction needs. Every preimage is
    /// run through its circuit.
    ///
    /// The call fails with:
    ///
    /// * `Kind::Format` for bytes that are not a transaction, or for a
    ///   supplied key for a built-in location.
    /// * `Kind::Artefacts` for a location nothing resolves.
    /// * `Kind::Witness` for a preimage its circuit rejects.
    ///
    /// `keys` is the key material of the contract circuits, by location. It
    /// is a `HashMap<String, ProvingKeyMaterial>` by value (no copy) or by
    /// reference (one copy), or a [`Supplied`].
    pub fn check_transaction(
        &self,
        bytes: &[u8],
        keys: impl Into<Supplied>,
    ) -> Result<Check, TxError> {
        let tx = decode(bytes)?;
        let supplied: Supplied = keys.into();
        self.check_tx(&tx, &supplied)
    }

    /// Estimates the transaction under `opts`, without proving.
    ///
    /// The memory budget is `opts.total_bytes`, or the device's reading when
    /// that is `None`. The call runs the walk without proving, warms the
    /// contexts and plans. The plan gives how many proofs run at once and
    /// the sum of the proofs' estimates, with the band.
    pub fn estimate_transaction(
        &self,
        bytes: &[u8],
        keys: impl Into<Supplied>,
        opts: &Options,
    ) -> Result<(Check, PlanSummary), TxError> {
        let tx = decode(bytes)?;
        let supplied: Supplied = keys.into();
        let check = self.check_tx(&tx, &supplied)?;
        let source = self.source(&supplied);
        let warmed = self
            .contexts
            .warm(check.proofs.iter().map(|p| p.location.as_str()), &source)?;
        let plan = plan::plan_limited(
            &self.contexts,
            &warmed,
            check.proofs.clone(),
            opts.total_bytes,
            opts.gpu_reserve.as_deref(),
            opts.resumable.is_some(),
            opts.scratch_limit(),
        )?;
        Ok((check, PlanSummary::of(&plan)))
    }

    /// Proves the transaction in `bytes` and returns the proven bytes with a
    /// [`Report`].
    ///
    /// The module documentation lists the steps of the call. `keys` is the
    /// key material of the contract circuits, by location. For this call it
    /// is layered under the prover's source (`keys.rs`). The built-in
    /// locations resolve from the prover's source, and a supplied key for
    /// one is refused.
    pub fn prove_transaction(
        &self,
        bytes: &[u8],
        keys: impl Into<Supplied>,
        opts: &Options,
    ) -> Result<Proved, TxError> {
        let seed = seed_from(&**self.host())?;
        self.prove_with_root(bytes, keys.into(), opts, seed)
    }

    /// The conformance gate's entry: the walk over
    /// `StdRng::seed_from_u64(seed)` — the root `goldens/tx.txt` was
    /// recorded from. Seeded proving is for tests only, and this entry
    /// exists only with the `seeded-for-tests` feature: a seeded proof's
    /// blinding is predictable, so it never sees a real witness, and no
    /// host lets a seed cross its ABI.
    #[cfg(feature = "seeded-for-tests")]
    #[doc(hidden)]
    pub fn prove_transaction_seeded(
        &self,
        bytes: &[u8],
        keys: impl Into<Supplied>,
        opts: &Options,
        seed: u64,
    ) -> Result<Proved, TxError> {
        self.prove_with_root(bytes, keys.into(), opts, seed32_from_u64(seed))
    }

    /// The call's frame: the token, the deadline's watchdog (armed here, so
    /// the check, the warm-up and a first-ever key install are under it as
    /// the proofs are), the turn, the pause state's reset at both ends,
    /// and the kind a cancel takes when it was the deadline's.
    fn prove_with_root(
        &self,
        bytes: &[u8],
        supplied: Supplied,
        opts: &Options,
        root_seed: [u8; 32],
    ) -> Result<Proved, TxError> {
        let t_call = self.host().now_ms();
        let token = opts.cancel.clone().unwrap_or_default();
        if token.is_cancelled() {
            return Err(TxError::new(Kind::Cancelled, "cancelled before the call"));
        }
        if let Some(b) = supplied.builtin() {
            return Err(TxError::new(Kind::Format, format!("{b}: a supplied key for a built-in location; the built-in locations resolve from the prover's own source (a wallet sends none)")));
        }
        if opts.resumable.is_some() && opts.scratch_limit().is_some() {
            return Err(TxError::new(
                Kind::Format,
                "scratch_limit_bytes: not for a resumable call (its scratch is a named set the scratch ceiling does not hold)",
            ));
        }
        let watchdog = opts.deadline.and_then(|d| self.host().deadline(&token, d));
        let result = match self.take_turn(&token) {
            Ok(turn) => {
                host::park::reset();
                let r = self.prove_under(
                    bytes,
                    supplied,
                    opts,
                    root_seed,
                    &token,
                    watchdog.as_deref(),
                    t_call,
                );
                host::park::reset();
                drop(turn);
                r
            }
            Err(e) => Err(e),
        };
        let fired = watchdog.map(|w| w.disarm()).unwrap_or(false);
        match result {
            Err(e) if e.kind == Kind::Cancelled && fired => Err(TxError::new(
                Kind::Deadline,
                format!("past the deadline: {}", e.what),
            )),
            r => r,
        }
    }

    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    fn prove_under(
        &self,
        bytes: &[u8],
        supplied: Supplied,
        opts: &Options,
        root_seed: [u8; 32],
        token: &CancelToken,
        watchdog: Option<&dyn Deadline>,
        t_call: u64,
    ) -> Result<Proved, TxError> {
        let host = self.host().clone();
        let elapsed = |t0: u64| host.now_ms().saturating_sub(t0);
        let tx = decode(bytes)?;
        // A resumable call: the secret the store holds for this transaction
        // (a killed call's), or a fresh one over this root.
        let resume = match &opts.resumable {
            Some(store) => Some(Arc::new(TxSession::open(
                store.clone(),
                bytes,
                host.clone(),
                root_seed,
                &self.contexts.config().sealing,
            )?)),
            None => None,
        };
        let root = StdRng::from_seed(resume.as_ref().map_or(root_seed, |s| s.root_seed()));
        if let (Some(rs), Some(at)) = (&resume, opts.interrupt) {
            rs.interrupt_nth(opts.interrupt_at, at);
        }
        let emit = |p: Progress| {
            if let Some(f) = &opts.on_progress {
                f(&p);
            }
        };
        emit(Progress {
            phase: Phase::Check,
            proofs_done: 0,
            proofs_total: 0,
            bytes_done: 0,
            bytes_planned: 0,
            concurrency: 0,
            ms_elapsed: elapsed(t_call),
            last: None,
        });
        // 2. The walk without proving; 3. warm and plan — on a pool of the
        // call's threads under the call's token (`Host::run_blocking`:
        // `Executor::run` installs it natively), so a cancel, the deadline
        // and a pause reach a key index install as they reach a proof.
        let t_plan = host.now_ms();
        let source = self.source(&supplied);
        // Spelled out where it is used; an alias would only rename it.
        #[allow(clippy::type_complexity)]
        let mut prepared: Option<
            Result<
                (
                    Check,
                    crate::provider::Witnesses,
                    Vec<Arc<crate::context::Context>>,
                    Plan,
                ),
                TxError,
            >,
        > = None;
        {
            let mut job = || {
                prepared = Some((|| -> Result<_, TxError> {
                    let (check, witnesses) = self.walk_tx(&tx, &supplied)?;
                    if let Some(f) = &opts.on_checked {
                        f(&check);
                    }
                    pnp_accel_core::progress::event(
                        pnp_accel_core::progress::EventKind::TxProof,
                        0,
                        check.proofs.len() as u64,
                    );
                    let warmed = self
                        .contexts
                        .warm(check.proofs.iter().map(|p| p.location.as_str()), &source)?;
                    let plan = plan::plan_limited(
                        &self.contexts,
                        &warmed,
                        check.proofs.clone(),
                        opts.total_bytes,
                        opts.gpu_reserve.as_deref(),
                        opts.resumable.is_some(),
                        opts.scratch_limit(),
                    )?;
                    Ok((check, witnesses, warmed, plan))
                })());
            };
            host.run_blocking(
                self.config().threads(),
                self.config().power_mode,
                token,
                &mut job,
            )?;
        }
        let (check, witnesses, warmed, mut plan) = match prepared {
            Some(r) => r?,
            None => return Err(TxError::new(Kind::Cancelled, "cancelled before the check")),
        };
        if let Some(run) = opts.scratch_run_limit_bytes.filter(|&l| l != 0) {
            for a in plan.assigned.values_mut() {
                a.scratch_limit_bytes = run;
            }
        }
        let plan_ms = elapsed(t_plan);
        let bytes_planned = plan.planned_io();
        pnp_accel_core::progress::set_planned(bytes_planned);
        emit(Progress {
            phase: Phase::Plan,
            proofs_done: 0,
            proofs_total: plan.proofs.len() as u64,
            bytes_done: 0,
            bytes_planned,
            concurrency: plan.concurrency as u64,
            ms_elapsed: elapsed(t_call),
            last: None,
        });
        if check.proofs.is_empty() {
            // Nothing to prove (a `ClaimRewards`): the walk's own result.
            let proven = host::block_on(tx.prove(
                Trace {
                    keys: &source,
                    contexts: &self.contexts,
                    out: &Mutex::new(Traced::default()),
                },
                &INITIAL_COST_MODEL,
            ))?
            .map_err(|e| TxError::new(Kind::Witness, format!("walk: {e:?}")))?;
            let out = encode(&proven)?;
            if let Some(rs) = &resume {
                rs.finish(&[]);
            }
            let report = Report {
                plan_summary: PlanSummary::of(&plan),
                proofs: Vec::new(),
                wall_ms: elapsed(t_call),
                prove_wall_ms: 0,
                busy_ms: 0,
                check_ms: check.ms,
                plan_ms,
                session: resume.as_ref().map(|s| (s.name.clone(), s.found)),
            };
            emit(Progress {
                phase: Phase::Done,
                proofs_done: 0,
                proofs_total: 0,
                bytes_done: 0,
                bytes_planned,
                concurrency: 0,
                ms_elapsed: report.wall_ms,
                last: None,
            });
            return Ok(Proved { bytes: out, report });
        }
        if token.is_cancelled() {
            return Err(TxError::new(Kind::Cancelled, "cancelled after the plan"));
        }
        // 4. The walk with proving.
        let slots = host.slots(
            plan.concurrency,
            plan.threads_per_slot,
            self.config().power_mode,
            token.clone(),
        )?;
        let call_keys: Arc<dyn KeySource> = Arc::new(OwnedLayered {
            supplied,
            base: self.keys.clone(),
        });
        let done_list: Arc<Mutex<Vec<ProofDone>>> = Arc::new(Mutex::new(Vec::new()));
        // Spelled out where it is used; an alias would only rename it.
        #[allow(clippy::type_complexity)]
        let on_proof: Option<Arc<dyn Fn(&ProofDone) + Send + Sync>> = {
            let list = done_list.clone();
            let sink = opts.on_progress.clone();
            let concurrency = plan.concurrency as u64;
            let clock = host.clone();
            Some(Arc::new(move |d: &ProofDone| {
                list.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(d.clone());
                if let Some(f) = &sink {
                    f(&Progress {
                        phase: Phase::Prove,
                        proofs_done: d.index,
                        proofs_total: d.total,
                        bytes_done: d.bytes_done,
                        bytes_planned: d.bytes_planned,
                        concurrency,
                        ms_elapsed: clock.now_ms().saturating_sub(t_call),
                        last: Some(d.clone()),
                    });
                }
            }))
        };
        let session = Session::new(
            self.contexts.clone(),
            slots.clone(),
            call_keys,
            &plan,
            &warmed,
            on_proof,
            resume.clone(),
            witnesses,
        );
        let running = Arc::new(Running {
            token: token.clone(),
            session: session.clone(),
            started_ms: t_call,
            concurrency: plan.concurrency as u64,
        });
        *self.running.lock().unwrap_or_else(|p| p.into_inner()) = Some(running);
        let t_prove = host.now_ms();
        // The walk's first `Pending` means every proof of its burst is
        // queued (each provider's `prove` submits before it awaits): open the
        // slots' gate, so they take the costliest first (`exec.rs`). On a
        // host whose slots run the job inside `submit` (wasm32) the release
        // is a no-op and the walk settles in one poll as before.
        let result = {
            let gate = slots.clone();
            let mut walk =
                Box::pin(tx.prove(PnpProvider::new(session.clone(), root), &INITIAL_COST_MODEL));
            host::block_on(std::future::poll_fn(move |cx| {
                let r = walk.as_mut().poll(cx);
                if r.is_pending() {
                    gate.release();
                }
                r
            }))
        };
        let prove_wall_ms = elapsed(t_prove);
        *self.running.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let result = match result {
            Ok(r) => r,
            Err(e) => {
                token.cancel();
                drop(slots);
                drop(session);
                return Err(e);
            }
        };
        // Who set the token, if it is set: the caller (or the deadline's
        // watchdog), or the session itself on a proof's failure
        // (`Session::fail`, which the recorded first error names).
        let fired = watchdog.is_some_and(|w| w.has_fired());
        let caller_cancelled = token.is_cancelled() && !session.stopped();
        if result.is_err() {
            token.cancel();
            host::park::wake();
        }
        // The slots are joined when their last holder goes: every provider
        // (each held the session) is gone with its awaited future, `running`
        // was cleared above, so `session` is that holder — dropped below,
        // before this function returns on either path (`Slots::drop`
        // refuses the queue and joins the workers).
        drop(slots);
        let proven = match result {
            Ok(p) => p,
            Err(e) => {
                let text = format!("{e:?}");
                let first = session.first_error();
                let (kind, what) = match &first {
                    // A proof failed before anything set the token: its kind.
                    Some(f) if f.kind != Kind::Cancelled => (f.kind, format!("prove: {}", f.what)),
                    _ if fired => (Kind::Deadline, format!("prove: {text}")),
                    Some(f) => (
                        if caller_cancelled {
                            Kind::Cancelled
                        } else {
                            f.kind
                        },
                        format!("prove: {}", f.what),
                    ),
                    None if caller_cancelled => (Kind::Cancelled, format!("prove: {text}")),
                    None => (crate::provider::kind_of(&text), format!("prove: {text}")),
                };
                // A resumable call's sets stay only for a test's interrupt
                // (a real kill never returns); a cancel, a deadline or a
                // refused proof discards them, as the FFI does.
                if let Some(rs) = &resume {
                    if !what.contains("interrupted at a checkpoint") {
                        rs.finish(&session.leaves());
                    }
                }
                drop(session);
                return Err(TxError::new(kind, what));
            }
        };
        if let Some(rs) = &resume {
            rs.finish(&session.leaves());
        }
        // 5. Serialise.
        let out = encode(&proven)?;
        let proofs = done_list.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let (bytes_done, _) = session.bytes();
        let report = Report {
            plan_summary: PlanSummary::of(&plan),
            proofs,
            wall_ms: elapsed(t_call),
            prove_wall_ms,
            busy_ms: session.ms_proving(),
            check_ms: check.ms,
            plan_ms,
            session: resume.as_ref().map(|s| (s.name.clone(), s.found)),
        };
        drop(session);
        emit(Progress {
            phase: Phase::Done,
            proofs_done: plan.proofs.len() as u64,
            proofs_total: plan.proofs.len() as u64,
            bytes_done,
            bytes_planned,
            concurrency: plan.concurrency as u64,
            ms_elapsed: report.wall_ms,
            last: None,
        });
        Ok(Proved { bytes: out, report })
    }
}

// ---------------------------------------------------------------------------
// The channels.

/// Parks every proof in flight at its next checkpoint.
///
/// The pause is process-wide: it is the pause `pnp_pause` sets. The call is
/// idempotent and returns `true` when no pause was on. On wasm32 it does
/// nothing (`host::park`).
pub fn pause() -> bool {
    host::park::pause()
}

/// Releases the parked proofs.
///
/// Returns `true` when a pause was on.
pub fn resume() -> bool {
    host::park::resume()
}

/// Whether a pause is requested.
pub fn is_paused() -> bool {
    host::park::is_paused()
}

/// The 32-byte seed `StdRng::seed_from_u64(state)` builds its stream from
/// (`rand_core`'s `SeedableRng::seed_from_u64`: PCG32 over the `u64`,
/// four bytes of output per step) — `tests/tx_goldens.rs` pins
/// `StdRng::from_seed(seed32_from_u64(s)) == StdRng::seed_from_u64(s)`. The
/// conformance gate's root, as bytes, so a resumable session can hold it.
/// Only with the `seeded-for-tests` feature: seeded proving is for tests
/// only.
#[cfg(feature = "seeded-for-tests")]
#[doc(hidden)]
pub fn seed32_from_u64(mut state: u64) -> [u8; 32] {
    const MUL: u64 = 6364136223846793005;
    const INC: u64 = 11634580027462260723;
    let mut seed = [0u8; 32];
    for chunk in seed.chunks_mut(4) {
        state = state.wrapping_mul(MUL).wrapping_add(INC);
        let xorshifted = (((state >> 18) ^ state) >> 27) as u32;
        let rot = (state >> 59) as u32;
        let x = xorshifted.rotate_right(rot);
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    seed
}

/// 32 bytes from the OS CSPRNG, or `Kind::Random` (the native host's
/// entropy; `pnp-proof-server`'s per-request seed).
#[cfg(not(target_arch = "wasm32"))]
pub fn os_seed() -> Result<[u8; 32], TxError> {
    use rand_core::RngCore;
    let mut seed = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| TxError::new(Kind::Random, "the OS CSPRNG refused"))?;
    Ok(seed)
}

/// 32 bytes from `host`'s CSPRNG, or `Kind::Random`: the production root
/// of every walk.
pub fn seed_from(host: &dyn Host) -> Result<[u8; 32], TxError> {
    let mut seed = [0u8; 32];
    host.entropy(&mut seed)
        .map_err(|e| TxError::new(Kind::Random, format!("the host's CSPRNG refused: {e}")))?;
    Ok(seed)
}

// ---------------------------------------------------------------------------
// The one-shot functions over the cache (native: the cache is a directory).

/// Proves one transaction with a fresh [`Prover`] over the proof server's
/// cache.
///
/// This is [`Prover::prove_transaction`] with the default config, whose
/// scratch goes under the temporary directory. The contexts are warmed for
/// this call alone. An application that proves more than once should keep a
/// [`Prover`].
#[cfg(not(target_arch = "wasm32"))]
pub fn prove_transaction(
    bytes: &[u8],
    keys: impl Into<Supplied>,
    opts: &Options,
) -> Result<Vec<u8>, TxError> {
    Prover::over_cache(Config::default())
        .prove_transaction(bytes, keys, opts)
        .map(|p| p.bytes)
}

/// [`Prover::check_transaction`] over the cache.
#[cfg(not(target_arch = "wasm32"))]
pub fn check_transaction(bytes: &[u8], keys: impl Into<Supplied>) -> Result<Check, TxError> {
    Prover::over_cache(Config::default()).check_transaction(bytes, keys)
}

/// [`Prover::estimate_transaction`] over the cache.
#[cfg(not(target_arch = "wasm32"))]
pub fn estimate_transaction(
    bytes: &[u8],
    keys: impl Into<Supplied>,
    opts: &Options,
) -> Result<(Check, PlanSummary), TxError> {
    Prover::over_cache(Config::default()).estimate_transaction(bytes, keys, opts)
}

/// [`resume::sweep`](crate::resume::sweep) under the prover's scratch
/// directory: what abandoned transactions left, older than `max_age`.
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep(
    cfg: &Config,
    store: Option<&dyn SessionStore>,
    max_age: Duration,
) -> std::io::Result<crate::resume::Swept> {
    crate::resume::sweep(&cfg.scratch_dir, store, max_age)
}

/// The stats of one proof: an alias of `ProofStats`.
pub type ProofReport = ProofStats;
