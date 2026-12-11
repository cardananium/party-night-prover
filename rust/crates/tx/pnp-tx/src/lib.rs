//! Proves Midnight ledger 8 transactions: an unproven transaction in, a
//! proven transaction out.
//!
//! Ledger 8 is legacy, for local networks. `pnp-tx-v9` proves ledger 9
//! transactions with an API of the same shape.
//!
//! [`Prover`] is the entry point. [`Prover::prove_transaction`] proves a
//! serialised transaction inside the memory budget set in its [`Options`].
//! [`Prover::check_transaction`] and [`Prover::estimate_transaction`] report
//! what a transaction needs before it is proved. A failed call returns a
//! [`TxError`] with a [`Kind`].
//!
//! # Modules
//!
//! * [`transaction`]: `prove_transaction(bytes, keys, opts) -> bytes`,
//!   `check_transaction`, `estimate_transaction`, and the controls of a
//!   call: cancel, deadline, progress, pause and resume.
//! * [`wire`]: the proof server's request and response formats. They are
//!   pinned from the running `midnightntwrk/proof-server:8.1.0` container
//!   (fixtures in `pnp-conformance/fixtures/wire`).
//! * [`provider`]: `PnpProvider`, an implementation of `ProvingProvider`.
//!   The walk is upstream's and the proofs are this crate's. `split` is
//!   upstream's `StdRng::from_rng`, and `check` runs `pnp-zkir-vm`. `prove`
//!   overwrites the binding input where upstream does. It then submits
//!   `prove_paged` with the provider's `StdRng` child to the slots and
//!   awaits a oneshot, so the ledger's `join_all` overlaps the proofs.
//!   Every proof is verified against the verifier key of its location.
//! * [`context`]: the paged context of each key location, and its
//!   persistent key index, which has the same format as the FFI's and
//!   `pnp-artefacts`'. The context cache is warmed at plan time.
//! * [`plan`]: the memory budget of the transaction, how many proofs run at
//!   once, and `Budget::split` for each context.
//! * [`exec`]: the slots. Each proof in flight has one `Executor`, and all
//!   of them run under the transaction's single cancel token.
//! * [`keys`]: the sources of the key material and the SRS.
//! * [`limit`]: the optional scratch ceiling of a call. The plan predicts
//!   the scratch, and a blob under each proof's scratch store enforces the
//!   scratch ceiling.
//! * [`host`]: the platform interface. Everything above reaches the
//!   platform through one [`Host`]: blobs, the lock, threads, the clock,
//!   entropy and what the device reports. The same crate therefore runs
//!   natively and in the browser module. [`NativeHost`] uses files, `flock`
//!   and one executor per slot. `pnp-wasm`'s `OpfsHost` uses the loader's
//!   OPFS blobs and one slot, and the proofs are computed inside the poll.
//!   `Prover::new` uses the native host, and `Prover::with_host` takes any
//!   other.
//!
//! # Randomness
//!
//! In production, [`Prover::prove_transaction`] seeds the root `StdRng` of
//! the walk from the OS CSPRNG, once per transaction
//! (`transaction::os_seed`). Each split derives a child with
//! `StdRng::from_rng`, as the proof server does.
//!
//! Seeded proving is for tests only. The seeded entry points,
//! `Prover::prove_transaction_seeded` and `PnpProvider::seeded`, exist only
//! with the `seeded-for-tests` feature, and they are `#[doc(hidden)]`. They
//! serve the conformance fixture (`tests/tx_goldens.rs` against
//! `goldens/tx.txt`) and the measurement rigs. A seeded proof's blinding is
//! predictable, so a real witness must never go through them. No host passes
//! a seed across its ABI.
//!
//! # Resume after a kill
//!
//! The [`resume`] module lets a call continue after its process is killed.
//! `Options::resumable` takes the host's [`SessionStore`]. The call then
//! walks under a session secret stored under the transaction's name: the
//! sealing key and the root seed. Every proof runs on a separate set, which
//! is sealed (encrypted and authenticated) and journalled. The leaf `StdRng`
//! of a proof is a `ChaCha12Rng`, which the record can restore.
//!
//! A call after a kill walks the same tree. It reuses the proofs the killed
//! call finished, which were kept in their sets and are verified first. It
//! resumes the proof that was in flight from its record. The proven bytes
//! are those of an uninterrupted call. [`sweep`] removes, by age, what
//! abandoned transactions leave behind.
//!
//! # Invariants of the context cache and the plan
//!
//! * The context cache is keyed by the location **and** by the identity of
//!   the material (`keys::Identity`: IR, verifier key, artefact). A changed
//!   verifier key therefore reopens the context, and a proof is always
//!   verified against the key of its call.
//! * The built-in locations resolve from the prover's source, in upstream's
//!   resolver order. A supplied key for a built-in location is refused, and
//!   the error names the location.
//! * The plan belongs to the call and is not stored on the shared contexts.
//!   A [`Prover`] proves one transaction at a time.
//! * The walk without proving reports its first failure with its kind
//!   (`Kind::Artefacts` for a contract circuit with no key).
//! * The first proof that fails stops the rest, and the error has that
//!   proof's kind.
//! * `ms_paused` of a proof is the change of the pause accumulator over the
//!   proof's span.
//! * The cancel and the deadline cover the check and the warm-up.

pub mod context;
pub mod exec;
pub mod host;
pub mod keys;
pub mod limit;
pub mod plan;
/// Which prover a proof runs on: the paged prover or, when it is asked for,
/// the resident prover.
///
/// The rule is shared with `pnp-ffi`'s context path.
pub mod prover_kind;
pub mod provider;
pub mod resume;
pub mod transaction;
pub mod wire;

pub use context::{
    install_index, reopen_index, Assigned, Config, Context, Contexts, ProofStats, ThreadSplit,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host::NativeHost;
pub use host::{Deadline, Host, Lock, ProofSlots, SetPart};
pub use keys::{
    is_builtin, BlobReader, CacheKeys, Identity, KeySource, Layered, Material, OwnedLayered,
    ProverId, ProverKey, Supplied, BUILTIN_LOCATIONS,
};
pub use plan::{BudgetSource, Plan, TxEstimate};
pub use prover_kind::{ProverChoice, ProverKind, PNP_RESIDENT_PROVER_ENV};
pub use provider::{PnpProvider, ProofDone, Session};
#[cfg(not(target_arch = "wasm32"))]
pub use resume::FileSessionStore;
pub use resume::{SessionStore, Swept, TxSession};
#[cfg(not(target_arch = "wasm32"))]
pub use transaction::{check_transaction, estimate_transaction, os_seed, prove_transaction, sweep};
pub use transaction::{
    decode, encode, is_paused, pause, resume, seed_from, Check, Options, Phase, PlanSummary,
    Progress, Proved, Proven, Prover, Report, Unproven, MAX_TX,
};

/// How many times a circuit's program has run in this process (one run is
/// one proof's whole witness: `pnp_zkir_vm::runs`). A transaction runs it
/// once a proof and once a ledger `check` call; a host's test holds its own
/// entry to that.
pub fn witness_runs() -> u64 {
    pnp_zkir_vm::runs()
}

/// Why a call failed. The hosts map each kind to their own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Bytes that are not a transaction, key material that does not decode,
    /// an artefact that is not what its name claims, or a supplied key for a
    /// built-in location.
    Format,
    /// A location that no key resolves, or no SRS for the circuit's `k`.
    Artefacts,
    /// A preimage that its circuit rejects, or a proof the prover refused.
    Witness,
    /// A proof that the location's verifier key rejects: the proving key and
    /// the verifier key do not match.
    Verify,
    /// A store, a file or a thread failed.
    Io,
    /// The OS CSPRNG refused.
    Random,
    /// The transaction does not fit the memory budget, or a context has no
    /// plan.
    Budget,
    /// The scratch the transaction's proofs would put on the device does not
    /// fit the scratch ceiling of the call
    /// ([`Options::scratch_limit_bytes`]).
    ///
    /// Either the plan refused the transaction before anything was proved,
    /// or the scratch of a proof reached its share of the scratch ceiling while the
    /// proof ran ([`limit`]).
    ScratchLimit,
    /// The cancel token was set.
    Cancelled,
    /// The deadline passed.
    Deadline,
}

/// A failed call: what failed, and a text.
///
/// The text gives locations and upstream's error text. It never contains a
/// witness.
#[derive(Debug, Clone)]
pub struct TxError {
    /// What failed.
    pub kind: Kind,
    /// The location and the reason, as text.
    pub what: String,
}

impl TxError {
    pub fn new(kind: Kind, what: impl Into<String>) -> Self {
        TxError {
            kind,
            what: what.into(),
        }
    }
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.what)
    }
}

impl std::error::Error for TxError {}
