//! `ConstraintSystem` → `pnp_ir::Circuit`, through public getters only.
//!
//! `src/lower.rs` is one file, `include!`d twice: into [`v1`], where
//! `dep::proofs` is midnight-proofs 0.7.1, and into [`v2`], where it is 0.8.2.
//! The lowering-relevant API of the two is identical (checked getter by getter:
//! the same 22 `ConstraintSystem` accessors, the same query getters, the same
//! `Expression::evaluate` signature), so the adapter is one source and the only
//! per-line text is the two `dep` blocks below. That is the shape `pnp-accel`
//! and `pnp-relation` already use, and it is where the dual-line cost of an own
//! prover collapses to.
//!
//! Each line's module also carries [`v1::agrees_with_upstream`] /
//! [`v2::agrees_with_upstream`]: the agreement check. It holds a lowered
//! circuit and the upstream constraint system to the same random assignment and
//! demands every expression evaluate identically, plus every count, query
//! list, permutation column and degree.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Why a constraint system could not be lowered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A query in an expression carries no index — it was never registered
    /// with the constraint system, which `create_gate`/`lookup` always do.
    UnindexedQuery(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnindexedQuery(k) => write!(f, "{k} query without an index"),
        }
    }
}
impl std::error::Error for Error {}

/// The 0.7 line — what the deployed ledger proves on.
pub mod v1 {
    pub(crate) mod dep {
        pub use midnight_proofs_v1 as proofs;
    }
    include!("lower.rs");
}

/// The 0.8 line.
pub mod v2 {
    pub(crate) mod dep {
        pub use midnight_proofs as proofs;
    }
    include!("lower.rs");
}
