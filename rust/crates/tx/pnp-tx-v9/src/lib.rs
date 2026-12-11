//! Proves Midnight ledger 9 transactions with the paged prover.
//!
//! Ledger 9 is the ledger of every public Midnight network. [`Prover`] is
//! the entry point. The ledger's own code walks the transaction, and the
//! paged prover makes each proof.
//!
//! The proof line of a circuit (`midnight-proofs` 0.7 or 0.8) is selected by
//! its resolved IR, not by the era of the transaction. The built-in circuits
//! of ledger 9 still use ZKIR 2 minor versions 0 and 1 with proof version 2.
//! Current contract circuits (ZKIR 2 minor version 2 and ZKIR 3) use proof
//! version 3.
//!
//! The native and browser hosts share the raw-blob [`Host`] interface of
//! `pnp-tx`. Every production call draws a fresh root seed from the
//! platform's CSPRNG.
//!
//! Seeded proving is for tests only. `Prover::prove_transaction_seeded`
//! exists only with the `seeded-for-tests` feature, and a real witness must
//! never go through it, because a seeded proof's blinding is predictable.

pub mod context_v3;
mod engine;
mod transaction;

pub use engine::IrCheckError;
pub use engine::{
    check_ir, decode_ir, index_bytes, ir_k, is_current_line, prepare_index, CircuitCheck,
    CircuitEstimate, CircuitInfo, CircuitProver, HostedEngine, PreparedIndex, ProofOutput,
    RawKeyMaterial, SuppliedKeys,
};
#[cfg(not(target_arch = "wasm32"))]
pub use pnp_tx::NativeHost;
pub use pnp_tx::{Config, Host, Kind, TxError};
pub use transaction::{
    decode, decode_keys, encode, Check, Options, PlanSummary, Progress, Proved, Proven, Prover,
    Report, Unproven,
};
