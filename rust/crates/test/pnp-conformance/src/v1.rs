//! The 0.7.1 line — the prover a ledger-8 verifier checks.
//!
//! `ledger-8.1.0`, the ledger-8 line behind `proof-server-8.1.0`, resolves
//! `midnight-proofs` 0.7.1 / `midnight-curves` 0.2.0 / `midnight-circuits`
//! 6.1.0 / `midnight-zk-stdlib` 1.1.0. The 0.8.2 line the rest of this crate
//! gates cannot stand in for it: 0.8.2 sorts the query order by point-set
//! length in both `multi_open` (prover, `poly/kzg/mod.rs:139`) and
//! `multi_prepare` (verifier, `:266`), 0.7.1 does neither, and each verifier
//! rejects the other's bytes.
//!
//! The circuit is not a second copy. `pnp-relation` compiles ONE relation
//! source against both lines, so a difference in output bytes is attributable
//! to the prover rather than to a drifting benchmark. That the two sources
//! really are one is checked in `tests/goldens.rs`: the shared source compiled
//! on the 0.8 line has to reproduce `goldens/proofs.txt`, which `pnp-workload`
//! produced.

/// Witness sizes with a committed 0.7 golden. The same two the 0.8 line uses,
/// so the two files line up row for row.
pub const GOLDEN_SIZES: &[u32] = &[24, 128];

/// Hex SHA-256 of a 0.7 proof produced from `seed`, or `None` for a size this
/// crate was not compiled to instantiate.
///
/// The seed mixing is identical to [`crate::proof_hash`]'s
/// (`seed ^ 0x9E37_79B9_7F4A_7C15` for the prover RNG), so the only difference
/// between the two lines' hashes is the prover.
pub fn proof_hash(witness_bytes: u32, seed: u64) -> Option<String> {
    match witness_bytes {
        24 => Some(pnp_relation::v1::proof_hash::<24>(seed)),
        128 => Some(pnp_relation::v1::proof_hash::<128>(seed)),
        _ => None,
    }
}

/// As [`proof_hash`], through the paged prover at `budget` —
/// `pnp_relation::v1::proof_hash_paged`, the same seeding.
pub fn proof_hash_paged(
    witness_bytes: u32,
    seed: u64,
    budget: &pnp_store::Budget,
) -> Option<String> {
    match witness_bytes {
        24 => Some(pnp_relation::v1::proof_hash_paged::<24>(seed, budget)),
        128 => Some(pnp_relation::v1::proof_hash_paged::<128>(seed, budget)),
        _ => None,
    }
}

/// The full 0.7 transcript, for byte-wise comparison when something diverges.
pub fn proof_bytes(witness_bytes: u32, seed: u64) -> Option<Vec<u8>> {
    match witness_bytes {
        24 => Some(pnp_relation::v1::proof_bytes::<24>(seed)),
        128 => Some(pnp_relation::v1::proof_bytes::<128>(seed)),
        _ => None,
    }
}

/// Prove and check with the 0.7 line's own unmodified verifier.
///
/// This is the half of the invariant a golden cannot express: byte stability
/// says our prover repeats itself, acceptance says what it repeats is a proof.
pub fn proves_and_verifies(witness_bytes: u32, seed: u64) -> Option<bool> {
    match witness_bytes {
        24 => Some(pnp_relation::v1::run::<24>(seed, None).self_verifies),
        128 => Some(pnp_relation::v1::run::<128>(seed, None).self_verifies),
        _ => None,
    }
}

/// Hand this line's verifier a proof from the *other* line.
///
/// Expected to be `false`. It is the executable form of "the two lines are not
/// interchangeable", which is the entire reason both are linked.
pub fn accepts_foreign(witness_bytes: u32, seed: u64, foreign: &[u8]) -> Option<bool> {
    match witness_bytes {
        24 => pnp_relation::v1::run::<24>(seed, Some(foreign)).foreign_accepted,
        128 => pnp_relation::v1::run::<128>(seed, Some(foreign)).foreign_accepted,
        _ => None,
    }
}
