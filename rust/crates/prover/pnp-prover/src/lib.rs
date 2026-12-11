// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): plonk/prover.rs, the lookup, permutation, vanishing and
// trash provers, plonk/evaluation.rs and the KZG multi-open. Modified: re-expressed
// over this repository's circuit representation (pnp-ir) with the same transcript
// order and random draws, and extended with a parallel schedule and a paged prover.
// See NOTICE.

//! The prover's `create_proof`, in two provers: a resident one that holds every
//! polynomial in memory and a paged one that streams each phase through
//! `pnp_store` under a memory budget. Both keep the transcript order and the
//! random draws of `midnight-proofs`.
//!
//! A transcription of `midnight-proofs`' prover — `plonk/prover.rs`, the
//! lookup, permutation, vanishing and trash provers, the quotient numerator,
//! and KZG `multi_open` — written against `pnp_ir` and our own key, using
//! nothing of upstream but its public frontend: the domain's FFTs, the
//! transcript, and the curve. Index-major, single-threaded where upstream is
//! parallel, no SRS cache, no class-major path: **unoptimised on purpose**.
//! The resident prover's job is byte-identity, and every optimisation withheld
//! there is one fewer suspect when the bytes disagree.
//!
//! What must match, and does: the transcript absorb order (C1), the RNG draw
//! order and count (C2) — advice blinding per phase, lookup permutation
//! padding, product blinding, permutation-product blinding, the ChaCha-seeded
//! vanishing polynomial in 4096-element chunks, the quotient-limb blinding —
//! the lookup permutation with its `BTreeMap` order (C6), and the per-line
//! opening order (C7). Those last two are the only places the lines differ in
//! the prover: 0.7 opens instance queries before advice, 0.8 after; 0.8 sorts
//! the multi-open point sets by size, 0.7 does not. Each is one constant in
//! the `dep` block of its line.
//!
//! `src/core.rs` holds everything generic over the field: no upstream types.
//! `src/line.rs` is the per-line glue, `include!`d twice: the **resident**
//! prover, `prove`. `src/paged.rs`, `include!`d beside it, is `prove_paged`: the
//! same proof over a `pnp_store::Store`, with a resident set that does not
//! depend on `k`; `src/stream/` holds its per-phase streams. The goldens hold
//! the two provers to the same bytes.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod core;
pub mod native_plan;
pub mod prime;
pub mod stream;
pub mod window;

/// Optional bounded stage-boundary memory observations for native and wasm hosts.
pub mod diagnostics;

/// How the quotient numerator is evaluated. Both give the same bytes; they
/// differ in what is held in memory while doing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quotient {
    /// Every column over the whole extended domain at once — the reference
    /// path, `c * n` values per column.
    IndexMajor,
    /// One residue class of the extended domain at a time — `n` values per
    /// column, no column cosets at all. What a phone runs.
    ClassMajor,
}

/// Why a proof could not be made.
#[derive(Debug)]
pub enum Error {
    /// Synthesis failed.
    Synthesis(String),
    /// Wrong number of instance columns or instances too long.
    Instances(&'static str),
    /// A lookup input value is absent from its table.
    LookupFailure,
    /// The transcript could not be written.
    Transcript(std::io::Error),
    /// Two queries of one polynomial at one point.
    DuplicatedQuery,
    /// The paged prover's store — the key index, the scratch or the SRS file —
    /// failed. `Transcript` stays what it says; a store error is mapped here
    /// explicitly, never through `From<io::Error>`.
    Store(std::io::Error),
    /// A resumable session's record could not be resumed from: the line's
    /// `resume::ResumeError`, named. The host starts fresh; it never gets
    /// different bytes.
    Resume(Box<dyn std::error::Error + Send + Sync>),
    /// A test's `resume::Interrupt` ended the proof at a checkpoint, as a
    /// kill would.
    Interrupted,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Synthesis(s) => write!(f, "synthesis: {s}"),
            Error::Instances(s) => write!(f, "instances: {s}"),
            Error::LookupFailure => f.write_str("lookup input not in table"),
            Error::Transcript(e) => write!(f, "transcript: {e}"),
            Error::DuplicatedQuery => f.write_str("duplicated opening query"),
            Error::Store(e) => write!(f, "store: {e}"),
            Error::Resume(e) => write!(f, "{e}"),
            Error::Interrupted => f.write_str("interrupted at a checkpoint"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Transcript(e)
    }
}

/// The 0.7 line — what the deployed ledger proves on.
pub mod v1 {
    pub(crate) mod dep {
        pub use midnight_curves_v1 as curves;
        pub use midnight_proofs_v1 as proofs;
        pub use pnp_keygen::v1 as keygen;
        pub use pnp_lower::v1 as lower;
        /// 0.7.1 opens instance queries before advice queries.
        pub const ADVICE_QUERIES_FIRST: bool = false;
        /// 0.7.1 leaves the multi-open point sets in construction order.
        pub const SORT_POINT_SETS: bool = false;
    }
    include!("line.rs");
    include!("paged.rs");
    /// Resuming a paged proof after the process dies: the checkpoint record,
    /// the transcript replay log, the RNG position.
    pub mod resume {
        include!("resume.rs");
    }
}

/// The 0.8 line.
pub mod v2 {
    pub(crate) mod dep {
        pub use midnight_curves as curves;
        pub use midnight_proofs as proofs;
        pub use pnp_keygen::v2 as keygen;
        pub use pnp_lower::v2 as lower;
        /// 0.8.2 opens advice queries before instance queries.
        pub const ADVICE_QUERIES_FIRST: bool = true;
        /// 0.8.2 sorts the multi-open point sets by (size, index).
        pub const SORT_POINT_SETS: bool = true;
    }
    include!("line.rs");
    include!("paged.rs");
    /// Resuming a paged proof after the process dies: the checkpoint record,
    /// the transcript replay log, the RNG position.
    pub mod resume {
        include!("resume.rs");
    }
}
