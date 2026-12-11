//! `PnpProvider`, the implementation of upstream's `ProvingProvider`.
//!
//! The provider implements upstream's trait, and upstream's walk runs over it
//! unchanged. Its methods:
//!
//! * `split()` is upstream's `StdRng::from_rng(&mut self.rng)`. That is the
//!   proof server's `SplittableRng` for `StdRng` (midnight-base-crypto 1.0.0
//!   `src/rng.rs:42`), and it draws 32 bytes from the parent.
//!   `Transaction::prove` splits the tree eagerly, in construction order,
//!   before any future is polled, so the n-th proof gets the n-th stream.
//!   Each child owns its RNG, and the order of the polls cannot move a draw
//!   (`tests/tx_goldens.rs`: N=1 and N=4 give the same bytes).
//! * `check()` is the out-of-circuit run of `pnp-zkir-vm` on the context of
//!   the location.
//! * `prove(self, preimage, overwrite_binding_input)` overwrites the binding
//!   input exactly where upstream does: `ContractCall::prove` and
//!   `DustSpend::prove` pass `Some`, and zswap coins pass `None`. It then
//!   submits `Context::prove` to the slots (`exec.rs`), with **the `StdRng`
//!   of this provider** as the RNG of the proof, and awaits the oneshot. The
//!   job is submitted at the plan's modelled cost for the location
//!   (`Assigned::wall_ms`), and the slots run the costliest queued proof
//!   first. The proof is self-verified inside the job, and the `join_all` of
//!   the walk overlaps the futures.
//!
//! # The first failure stops the rest
//!
//! Upstream's `join_all` awaits every future and does not stop at the first
//! error. Without a stop, a `Verify` on the dApp's proof would return only
//! after the wallet's spend finished.
//!
//! The session therefore records the first error and cancels the token of
//! the transaction. Every sibling in flight unwinds at its next checkpoint,
//! and the queued ones are refused. The call reports the kind of the recorded
//! error, not the `Cancelled` of a sibling (`Session::first_error`).
//!
//! # Seeds
//!
//! [`PnpProvider::new`] takes the root `StdRng` as it is given.
//! `transaction.rs` seeds it from the OS CSPRNG once per transaction. The
//! seeded constructor exists only with the `seeded-for-tests` feature.
//! Seeded proving is for tests only: a real witness must never go through
//! it.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use midnight_transient_crypto::{
    curve::Fr,
    proofs::{Proof, ProofPreimage, ProvingProvider},
};
use rand::{rngs::StdRng, RngCore, SeedableRng};

use crate::{
    context::{Assigned, Context, Contexts, ProofStats},
    host::{park, ProofSlots},
    keys::KeySource,
    plan::Plan,
    Kind, TxError,
};

/// What every provider of one transaction shares: the contexts, the slots,
/// the call's plan (its context and assignment per location), the counters
/// the progress channel reads, the call's key source, and the first error.
pub struct Session {
    pub contexts: Arc<Contexts>,
    /// The host's slots (`host.rs`): the executors natively, the poll
    /// itself on wasm32.
    pub slots: Arc<dyn ProofSlots>,
    /// The call's material (the supplied keys over the cache), for a
    /// location the plan did not warm (it warms every one; this is the
    /// fallback, not the path).
    keys: Arc<dyn KeySource>,
    /// The warmed context per location, and the plan's assignment.
    warmed: HashMap<String, Arc<Context>>,
    assigned: HashMap<String, Assigned>,
    /// The first proof's failure, and whether this session cancelled the
    /// token because of it.
    first_error: Mutex<Option<TxError>>,
    stopped: AtomicBool,
    proofs_done: AtomicU64,
    proofs_total: AtomicU64,
    bytes_done: AtomicU64,
    bytes_planned: AtomicU64,
    ms_proving: AtomicU64,
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    on_proof: Option<Arc<dyn Fn(&ProofDone) + Send + Sync>>,
    /// The resumable session, when the call is (`resume.rs`), and the
    /// leaves that proved under it.
    resume: Option<Arc<crate::resume::TxSession>>,
    leaves: std::sync::Mutex<Vec<[u8; 32]>>,
    /// Each warmed context and its key index reads when the call began:
    /// the index is one store per location, read by every proof of it.
    index_start: Vec<(Arc<crate::context::Context>, u64)>,
    /// The witnesses the walk without proving made, by preimage: a proof
    /// takes its own instead of running its circuit's program again.
    witnesses: Mutex<Witnesses>,
}

/// The witnesses of a walk, by [`witness_key`].
pub(crate) type Witnesses = HashMap<[u8; 32], pnp_zkir_vm::Preprocessed>;

/// What identifies a witness: every byte the circuit's program reads of the
/// preimage — its location, inputs, transcripts, binding input and
/// commitment — as the preimage serialises, hashed. Two preimages with one
/// key are one preimage, so the witness of one is the other's exactly.
/// `None` when the preimage does not serialise: no witness is shared then.
pub(crate) fn witness_key(preimage: &ProofPreimage) -> Option<[u8; 32]> {
    let mut bytes = Vec::new();
    midnight_serialize::tagged_serialize(preimage, &mut bytes).ok()?;
    let mut key = [0u8; 32];
    key.copy_from_slice(
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"pnp-tx witness")
            .hash(&bytes)
            .as_bytes(),
    );
    Some(key)
}

/// One proof's completion, as the session reports it.
#[derive(Clone, Debug)]
pub struct ProofDone {
    pub location: String,
    pub k: u32,
    pub index: u64,
    pub total: u64,
    pub stats: ProofStats,
    pub bytes_done: u64,
    pub bytes_planned: u64,
}

impl Session {
    /// Over the call's `plan` and the contexts it `warmed`.
    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub fn new(
        contexts: Arc<Contexts>,
        slots: Arc<dyn ProofSlots>,
        keys: Arc<dyn KeySource>,
        plan: &Plan,
        warmed: &[Arc<Context>],
        on_proof: Option<Arc<dyn Fn(&ProofDone) + Send + Sync>>,
        resume: Option<Arc<crate::resume::TxSession>>,
        witnesses: Witnesses,
    ) -> Arc<Session> {
        let index_start = warmed.iter().map(|c| (c.clone(), c.index_read())).collect();
        Arc::new(Session {
            contexts,
            slots,
            keys,
            warmed: warmed
                .iter()
                .map(|c| (c.location.clone(), c.clone()))
                .collect(),
            assigned: plan.assigned.clone(),
            first_error: Mutex::new(None),
            stopped: AtomicBool::new(false),
            proofs_done: AtomicU64::new(0),
            proofs_total: AtomicU64::new(plan.proofs.len() as u64),
            bytes_done: AtomicU64::new(0),
            bytes_planned: AtomicU64::new(plan.planned_io()),
            ms_proving: AtomicU64::new(0),
            on_proof,
            resume,
            leaves: std::sync::Mutex::new(Vec::new()),
            index_start,
            witnesses: Mutex::new(witnesses),
        })
    }

    /// The witness the walk made for this preimage, once: the proof's own.
    /// `None` for a preimage the walk did not run in this form (then the
    /// prover runs the program, as it always did).
    fn take_witness(&self, preimage: &ProofPreimage) -> Option<pnp_zkir_vm::Preprocessed> {
        let key = witness_key(preimage)?;
        self.witnesses
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key)
    }

    /// What the walk's `check` of this preimage answered, when it ran one:
    /// the ledger's `check` call of the proving walk answers the same.
    fn checked(&self, preimage: &ProofPreimage) -> Option<Vec<Option<usize>>> {
        let key = witness_key(preimage)?;
        self.witnesses
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .map(|w| w.pi_skips.clone())
    }

    /// The context for `location`: the one the plan warmed, else opened
    /// now over the call's source (the fallback; the plan warms every
    /// location the walk named).
    pub fn context(&self, location: &str) -> Result<Arc<Context>, TxError> {
        if let Some(c) = self.warmed.get(location) {
            return Ok(c.clone());
        }
        self.contexts.get(location, &*self.keys)
    }

    /// The plan's assignment for `location`; `Kind::Budget` when the plan
    /// has none (a location the walk without proving did not name).
    pub fn assignment(&self, location: &str) -> Result<Assigned, TxError> {
        self.assigned.get(location).copied().ok_or_else(|| {
            TxError::new(
                Kind::Budget,
                format!("{location}: the plan has no budget for this location"),
            )
        })
    }

    /// Records that a proof failed.
    ///
    /// The first such error is recorded. Unless it is a `Cancelled`, the
    /// token of the transaction is then set, so every sibling in flight
    /// unwinds at its next checkpoint and the queued ones are refused. With a
    /// `Cancelled` the token is set already: by the application's cancel, by
    /// the deadline, or by an earlier stop of this session. Later errors (the
    /// `Cancelled` of the siblings) change nothing.
    pub fn fail(&self, e: &TxError) {
        let mut first = self.first_error.lock().unwrap_or_else(|p| p.into_inner());
        if first.is_none() {
            *first = Some(e.clone());
        }
        drop(first);
        if e.kind == Kind::Cancelled {
            return;
        }
        self.stopped.store(true, Ordering::Release);
        self.slots.token().cancel();
        park::wake();
    }

    /// The first proof's failure, if one failed.
    pub fn first_error(&self) -> Option<TxError> {
        self.first_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Whether this session set the token because a proof failed, and not
    /// the application or the deadline.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// The resumable session, when the call is one.
    pub fn resume(&self) -> Option<&Arc<crate::resume::TxSession>> {
        self.resume.as_ref()
    }

    /// The leaf seeds that proved (or tried to) under the resumable session.
    pub fn leaves(&self) -> Vec<[u8; 32]> {
        self.leaves
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// `(proofs_done, proofs_total)`.
    pub fn proofs(&self) -> (u64, u64) {
        (
            self.proofs_done.load(Ordering::Acquire),
            self.proofs_total.load(Ordering::Acquire),
        )
    }

    /// `(bytes_done, bytes_planned)`: the scratch bytes of the proofs that
    /// completed plus every context's key index reads since the call
    /// began (each context's delta once, however many proofs of it
    /// overlapped), and what the model expects for the whole transaction.
    pub fn bytes(&self) -> (u64, u64) {
        let index: u64 = self
            .index_start
            .iter()
            .map(|(c, at)| c.index_read().saturating_sub(*at))
            .sum();
        (
            self.bytes_done.load(Ordering::Acquire) + index,
            self.bytes_planned.load(Ordering::Acquire),
        )
    }

    /// The proofs' `prove_ms` summed: the busy time, against which the wall
    /// shows the overlap.
    pub fn ms_proving(&self) -> u64 {
        self.ms_proving.load(Ordering::Acquire)
    }

    fn record(&self, location: &str, k: u32, stats: ProofStats) {
        let done = self.proofs_done.fetch_add(1, Ordering::AcqRel) + 1;
        // A resident-prover proof moved no scratch bytes; it is credited with
        // what the model planned for its slot, so the transaction's bytes
        // reach `bytes_planned` as the proofs complete either way.
        let credited = if stats.resident {
            self.assigned
                .get(location)
                .map(|a| a.planned_io)
                .unwrap_or(0)
        } else {
            stats.scratch_bytes()
        };
        self.bytes_done.fetch_add(credited, Ordering::AcqRel);
        let (bytes, _) = self.bytes();
        self.ms_proving.fetch_add(stats.prove_ms, Ordering::AcqRel);
        let total = self.proofs_total.load(Ordering::Acquire);
        if let Some(f) = &self.on_proof {
            f(&ProofDone {
                location: location.to_string(),
                k,
                index: done,
                total,
                stats,
                bytes_done: bytes,
                bytes_planned: self.bytes_planned.load(Ordering::Acquire),
            });
        }
        // The process-wide channel too (the progress ring; the hosts' `tx_proof`
        // event), recorded as the proof's future resolves, on the walk's
        // thread — after the session's own callback, so a host whose
        // progress snapshot is filled from that callback (the FFI's
        // `proofs_done`) reads the new count at the event.
        pnp_accel_core::progress::event(pnp_accel_core::progress::EventKind::TxProof, done, total);
    }
}

/// The provider: one node of the RNG tree over a shared session.
pub struct PnpProvider {
    rng: StdRng,
    /// The 32 bytes this node's `StdRng` was seeded from — what its parent
    /// drew at the split; `None` at the root. A resumable proof's record
    /// keys its RNG position on it (`resume.rs`).
    seed: Option<[u8; 32]>,
    session: Arc<Session>,
    /// Split indices from the root, for diagnostics (the walk fixtures'
    /// `split_path`).
    path: Vec<u32>,
    children: u32,
}

impl PnpProvider {
    /// The root provider over `session`, with `root` as its RNG.
    ///
    /// `root` is a `StdRng` seeded from the OS CSPRNG (`transaction.rs`).
    pub fn new(session: Arc<Session>, root: StdRng) -> PnpProvider {
        PnpProvider {
            rng: root,
            seed: None,
            session,
            path: Vec::new(),
            children: 0,
        }
    }

    /// The seed this node's `StdRng` was built from (`None` at the root).
    pub fn seed(&self) -> Option<[u8; 32]> {
        self.seed
    }

    /// The conformance gate's root: `StdRng::seed_from_u64(seed)`, the root
    /// `goldens/tx.txt` was recorded from. Seeded proving is for tests only:
    /// this exists only with the `seeded-for-tests` feature, and a real
    /// witness never goes through it.
    #[cfg(feature = "seeded-for-tests")]
    #[doc(hidden)]
    pub fn seeded(session: Arc<Session>, seed: u64) -> PnpProvider {
        PnpProvider::new(session, StdRng::seed_from_u64(seed))
    }

    /// The node's path from the root (`"1.0"` = the root's second child's
    /// first child), as the walk fixtures print it.
    pub fn path(&self) -> String {
        if self.path.is_empty() {
            "root".into()
        } else {
            self.path
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(".")
        }
    }

    /// The first `u64` this node's stream would yield — the walk fixtures'
    /// `probe` — without advancing it.
    pub fn probe(&self) -> u64 {
        self.rng.clone().next_u64()
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

impl ProvingProvider for PnpProvider {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, anyhow::Error> {
        if let Some(skips) = self.session.checked(preimage) {
            return Ok(skips);
        }
        let loc = preimage.key_location.0.as_ref();
        let ctx = self.session.context(loc).map_err(anyhow::Error::from)?;
        ctx.check(preimage).map_err(anyhow::Error::from)
    }

    async fn prove(
        self,
        preimage: &ProofPreimage,
        overwrite_binding_input: Option<Fr>,
    ) -> Result<Proof, anyhow::Error> {
        let loc = preimage.key_location.0.to_string();
        let session = self.session.clone();
        let fail = |e: TxError| {
            session.fail(&e);
            anyhow::Error::from(e)
        };
        let ctx = session.context(&loc).map_err(fail)?;
        let assigned = session.assignment(&loc).map_err(fail)?;
        // Upstream's overwrite, where upstream makes it (`prove.rs:360`,
        // `dust.rs`): the preimage the prover proves carries the ledger's
        // binding input.
        let mut preimage = preimage.clone();
        if let Some(b) = overwrite_binding_input {
            preimage.binding_input = b;
        }
        let job_ctx = ctx.clone();
        // The witness the walk without proving made for this very preimage
        // (the binding substituted there as here): the prover takes it and
        // does not run the circuit's program a second time.
        let witness = session.take_witness(&preimage);
        let submitted = match (session.resume.clone(), self.seed) {
            (Some(rs), Some(seed)) => {
                session
                    .leaves
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(seed);
                let set = rs.set_for(&seed);
                let interrupt = rs.take_interrupt();
                session.slots.submit_at(
                    Box::new(move || {
                        job_ctx.prove_resumable_witnessed(
                            &preimage, witness, &assigned, seed, &set, interrupt,
                        )
                    }),
                    assigned.wall_ms,
                )
            }
            _ => {
                let mut rng = self.rng;
                session.slots.submit_at(
                    Box::new(move || {
                        job_ctx.prove_witnessed(&preimage, witness, &assigned, &mut rng)
                    }),
                    assigned.wall_ms,
                )
            }
        };
        let proved = submitted.await.map_err(fail)?;
        session.record(&loc, ctx.k, proved.stats);
        Ok(Proof(proved.bytes))
    }

    fn split(&mut self) -> Self {
        // Upstream's: `StdRng::from_rng(&mut self.rng)` (base-crypto 1.0.0,
        // `src/rng.rs:42`) — 32 bytes drawn from the parent, the child
        // seeded from them.
        // `from_rng` is `from_seed` over 32 bytes `fill_bytes` drew
        // (`tests/tx_goldens.rs` pins it); the bytes are kept for the record.
        let mut seed = [0u8; 32];
        self.rng.fill_bytes(&mut seed);
        let rng = StdRng::from_seed(seed);
        let mut path = self.path.clone();
        path.push(self.children);
        self.children += 1;
        PnpProvider {
            rng,
            seed: Some(seed),
            session: self.session.clone(),
            path,
            children: 0,
        }
    }
}

/// The kind an upstream walk error's text carries when it is one of ours
/// (the walk wraps the provider's `anyhow::Error` in its own `Debug`): the
/// **fallback** for a walk that failed without any proof of this session
/// failing — a ledger-level error — where the session's recorded first
/// error (`Session::first_error`, structured) is the path.
pub(crate) fn kind_of(text: &str) -> Kind {
    for k in [
        Kind::Cancelled,
        Kind::Deadline,
        Kind::Budget,
        Kind::ScratchLimit,
        Kind::Artefacts,
        Kind::Verify,
        Kind::Witness,
        Kind::Format,
        Kind::Random,
        Kind::Io,
    ] {
        if text.contains(&format!("{k:?}:")) {
            return k;
        }
    }
    Kind::Witness
}
