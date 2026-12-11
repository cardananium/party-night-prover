// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): keygen_vk and keygen_pk in plonk/keygen.rs and the
// permutation keygen in plonk/permutation/keygen.rs. Modified: key generation
// re-expressed over this repository's key type and MSM seam, with a paged variant.
// See NOTICE.

//! Key generation for the prover: the proving and verifying keys, synthesised
//! through the crate's own `Assignment`, committed through the MSM seam and
//! serialised in `midnight-proofs`' format, and the persistent key index the
//! paged prover reads.
//!
//! `keygen_vk` / `keygen_pk` in `midnight-proofs` do four things: run the
//! circuit's floor planner against an `Assignment` that records fixed cells,
//! selectors and copy constraints; convert selectors to fixed columns; turn the
//! copy constraints into permutation polynomials; commit to everything. Every
//! one of those steps is reachable from outside the crate — `Assignment` and
//! `FloorPlanner::synthesize` are public, `directly_convert_selectors_to_fixed`
//! is public, the domain is public, the MSM is our own seam — so this crate
//! does them itself and keeps the result in a type it can read.
//!
//! `src/core.rs` is the arithmetic (cycle merging, permutation polynomials,
//! batch inversion): generic over the field, compiled once. `src/line.rs` is
//! the glue that touches upstream types — the `Assignment` impl, the SRS
//! reader, the serialisation — and is `include!`d once per prover line, as in
//! `pnp-lower`.
//!
//! The contract is byte-identity with upstream keygen on the same SRS and the
//! same circuit: the verifying-key bytes (C4), the transcript representative
//! (C3), and the `.prover` file round trip (C5). `tests/keys.rs` holds all
//! three on both lines and on the three deployed keys.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod core;
pub mod digest_cache;
pub mod index;
pub mod index_sweep;

pub use index::lagrange_readers;

/// Why a key could not be built or read.
#[derive(Debug)]
pub enum Error {
    /// The floor planner or a chip failed during synthesis.
    Synthesis(String),
    /// The domain has fewer rows than the circuit needs.
    NotEnoughRows {
        /// The k that was requested.
        k: u32,
        /// The rows the circuit needs.
        needed: usize,
    },
    /// The SRS is smaller than the domain.
    SrsTooSmall {
        /// SRS size, as k.
        have: u32,
        /// Domain size, as k.
        need: u32,
    },
    /// Lowering the converted constraint system failed.
    Lower(pnp_lower::Error),
    /// A read or write failed.
    Io(std::io::Error),
    /// The bytes are not a key in the expected format.
    Format(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Synthesis(s) => write!(f, "synthesis: {s}"),
            Error::NotEnoughRows { k, needed } => {
                write!(f, "k={k} has too few rows: {needed} needed")
            }
            Error::SrsTooSmall { have, need } => write!(f, "SRS is 2^{have}, domain is 2^{need}"),
            Error::Lower(e) => write!(f, "lowering: {e}"),
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Format(s) => write!(f, "format: {s}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<pnp_lower::Error> for Error {
    fn from(e: pnp_lower::Error) -> Self {
        Error::Lower(e)
    }
}

/// The 0.7 line — what the deployed ledger proves on.
pub mod v1 {
    pub(crate) mod dep {
        pub use midnight_curves_v1 as curves;
        pub use midnight_proofs_v1 as proofs;
        pub use pnp_accel::v1 as accel;
        pub use pnp_lower::v1 as lower;
        pub const SRS_CACHE_LINE: &[u8] = b"bls12-381/midnight-curves-0.2/midnight-proofs-0.7";
    }
    include!("line.rs");
    include!("install.rs");
    include!("keygen_paged.rs");
    include!("digest_file.rs");
}

/// The 0.8 line.
pub mod v2 {
    pub(crate) mod dep {
        pub use midnight_curves as curves;
        pub use midnight_proofs as proofs;
        pub use pnp_accel::v2 as accel;
        pub use pnp_lower::v2 as lower;
        pub const SRS_CACHE_LINE: &[u8] = b"bls12-381/midnight-curves-0.3/midnight-proofs-0.8";
    }
    include!("line.rs");
    include!("install.rs");
    include!("keygen_paged.rs");
    include!("digest_file.rs");
}
