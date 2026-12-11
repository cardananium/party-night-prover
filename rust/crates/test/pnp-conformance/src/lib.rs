//! Byte-level conformance for the prover: the committed goldens, which are the
//! specification, and the checks that hold every accelerator to the CPU
//! reference.
//!
//! The invariant this crate defends:
//!
//! > Given the same circuit, the same witness and the same seeded RNG, the
//! > prover emits the **same proof bytes** — across repetitions, across
//! > processes, across thread-pool sizes, and across our changes to it.
//!
//! "The proof verifies" is a far weaker claim. A verifier accepts a large set
//! of proofs; passing it says nothing about whether we computed the one the
//! network expects. Byte equality says exactly that, and it fails loudly the
//! moment a refactor changes the maths instead of only the schedule.
//!
//! Everything is reduced to a hex SHA-256 of the proof transcript, so a golden
//! value is 64 characters and a mismatch is unambiguous.
//!
//! # Two prover lines, two goldens, and what each one means
//!
//! This crate now gates both lines the library links:
//!
//! * **0.8.2** (`midnight-proofs` 0.8.2 / curves 0.3.1 / zk-stdlib 2.3.5) —
//!   `goldens/proofs.txt`, reached through [`proof_hash`] and `pnp-workload`.
//! * **0.7.1** (`midnight-proofs` 0.7.1 / curves 0.2.0 / zk-stdlib 1.1.0) —
//!   `goldens/proofs-v1.txt`, reached through [`v1`] and `pnp-relation`. This
//!   is the line `ledger-8.1.0` resolves, i.e. the one a ledger-8 verifier
//!   checks.
//!
//! **A golden is not a claim of agreement with the network.** Unpatched
//! upstream is nondeterministic run to run on *both* lines — a `std::HashMap`
//! in `permute_expression_pair`, and blinding chunked by thread count — so
//! there is no canonical proof for a given witness to agree with. What a golden
//! here asserts is the property that is actually achievable and actually
//! useful:
//!
//! > our prover is byte-stable run to run, across processes and thread counts,
//! > and the proof it emits is accepted by that line's own unmodified verifier.
//!
//! Both halves are tested: `tests/goldens.rs` for stability, `tests/validity.rs`
//! for acceptance, `tests/determinism.rs` for the thread-count and cross-process
//! dimensions. A proof that the *deployed* verifier accepts our bytes needs the
//! deployed verifier, and is a differential test against the reference proof
//! server — not a golden file.

pub mod backend;
#[cfg(feature = "deployed")]
pub mod deployed;
pub mod prepared;
#[cfg(feature = "tx")]
pub mod tx;
pub mod v1;

use midnight_proofs::utils::SerdeFormat;
use pnp_keygen::v2::Srs;
use rand::SeedableRng;
use sha2::{Digest, Sha256};

pub use pnp_workload::Prepared;

/// Witness sizes with a committed golden. Small on purpose: the invariant does
/// not get more true with bigger circuits, and CI time is a real cost.
pub const GOLDEN_SIZES: &[u32] = &[24, 128];

/// Hex SHA-256 of a proof produced from `seed`, or `None` for a size this crate
/// was not compiled to instantiate.
pub fn proof_hash(witness_bytes: u32, seed: u64) -> Option<String> {
    proof_hash_mode(witness_bytes, seed, pnp_prover::Quotient::ClassMajor)
}

/// As [`proof_hash`], choosing the quotient path. Both give the same hash.
pub fn proof_hash_mode(
    witness_bytes: u32,
    seed: u64,
    quotient: pnp_prover::Quotient,
) -> Option<String> {
    proof_bytes_mode(witness_bytes, seed, quotient).map(|b| hex(&Sha256::digest(b)))
}

/// Hash of a proof of the *synthetic* circuit, which has no lookups.
///
/// Comparing this against [`proof_hash`] separates "lookups are the problem"
/// from "something more basic is".
pub fn synthetic_proof_hash(k: u32, seed: u64) -> String {
    use midnight_curves::Fq as Scalar;
    use midnight_proofs::circuit::Value;
    use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};

    let (srs, pk) = keygen_seeded(k, seed);
    let circuit: MyCircuit<Scalar> = MyCircuit {
        a: Value::known(Scalar::from(12345u64)),
        k,
    };
    let bytes = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0xABCD),
    );
    hex(&Sha256::digest(bytes))
}

pub fn proof_bytes(witness_bytes: u32, seed: u64) -> Option<Vec<u8>> {
    proof_bytes_mode(witness_bytes, seed, pnp_prover::Quotient::ClassMajor)
}

/// As [`proof_bytes`], through the paged prover at `budget`: the
/// same seeding, the key and the scratch on `MemBlob` stores, every block
/// and window size from the budget. The same bytes as the resident path —
/// what `tests/goldens.rs` and `pnp-prover/tests/paged_goldens.rs` hold to
/// `goldens/proofs.txt` at several block sizes.
pub fn proof_bytes_paged(
    witness_bytes: u32,
    seed: u64,
    budget: &pnp_store::Budget,
) -> Option<Vec<u8>> {
    fn paged<const N: usize>(seed: u64, budget: &pnp_store::Budget) -> Vec<u8> {
        let prepared = Prepared::<N>::seeded(seed);
        let rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
        prepared.prove_paged_with_rng(budget, rng)
    }
    match witness_bytes {
        24 => Some(paged::<24>(seed, budget)),
        128 => Some(paged::<128>(seed, budget)),
        512 => Some(paged::<512>(seed, budget)),
        _ => None,
    }
}

/// Hex SHA-256 of [`proof_bytes_paged`].
pub fn proof_hash_paged(
    witness_bytes: u32,
    seed: u64,
    budget: &pnp_store::Budget,
) -> Option<String> {
    proof_bytes_paged(witness_bytes, seed, budget).map(|b| hex(&Sha256::digest(b)))
}

/// A budget whose transform block is exactly `block` rows: `80·B ≤ 0.5·budget`
/// with equality at `B = block` (`pnp_store::Budget::block_rows`), the
/// window and the sort runs following from the same number. What the paged
/// golden tests use to force chosen block sizes.
pub fn budget_for_block(block: usize) -> pnp_store::Budget {
    pnp_store::Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

/// As [`proof_bytes`], choosing the quotient path. Both give the same bytes.
pub fn proof_bytes_mode(
    witness_bytes: u32,
    seed: u64,
    quotient: pnp_prover::Quotient,
) -> Option<Vec<u8>> {
    match witness_bytes {
        24 => Some(bytes_of::<24>(seed, quotient)),
        128 => Some(bytes_of::<128>(seed, quotient)),
        512 => Some(bytes_of::<512>(seed, quotient)),
        _ => None,
    }
}

/// The same proof, against an SRS the network published rather than one this
/// harness invented.
///
/// `srs` is the raw contents of a `bls_filecoin_2p<k>` file — a Filecoin
/// Powers-of-Tau transcript over BLS12-381, in `SerdeFormat::RawBytes`, which is
/// the format those files are actually written in (verified against the
/// published sizes: 4 + 2*2^k*96 + 384 bytes, exact for every k from 10 to 24).
///
/// Bytes and not a path on purpose: this has to work on `wasm32`, where there is
/// no filesystem and the host hands the module a buffer.
///
/// **These proofs are NOT the committed goldens and must not be compared with
/// them.** `goldens/proofs.txt` was recorded through `unsafe_setup`; a different
/// SRS means different commitments and therefore different bytes, correctly.
/// What this entry point makes checkable is the other invariant: every host we
/// support produces the SAME bytes from the same real parameters.
pub fn proof_bytes_with_srs(witness_bytes: u32, seed: u64, srs: &[u8]) -> Option<Vec<u8>> {
    proof_bytes_with_srs_mode(witness_bytes, seed, srs, pnp_prover::Quotient::ClassMajor)
}

/// As [`proof_bytes_with_srs`], choosing the quotient path.
pub fn proof_bytes_with_srs_mode(
    witness_bytes: u32,
    seed: u64,
    srs: &[u8],
    quotient: pnp_prover::Quotient,
) -> Option<Vec<u8>> {
    let params = read_srs(srs)?;
    match witness_bytes {
        24 => Some(bytes_of_with_srs::<24>(seed, params, quotient)),
        128 => Some(bytes_of_with_srs::<128>(seed, params, quotient)),
        512 => Some(bytes_of_with_srs::<512>(seed, params, quotient)),
        _ => None,
    }
}

/// Parse a published parameter file. `None` if it is not one.
pub fn read_srs(bytes: &[u8]) -> Option<Srs> {
    // Reject truncated/oversized headers before the reader reserves affine
    // tables. These are exactly the published RawBytes parameter files.
    let k = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let n = 1usize.checked_shl(k)?;
    let expected = n.checked_mul(192)?.checked_add(388)?;
    if bytes.len() != expected {
        return None;
    }
    let mut r = std::io::Cursor::new(bytes);
    Srs::read(&mut r, SerdeFormat::RawBytes).ok()
}

/// Prove AND verify against a published SRS, in one keygen.
///
/// The verification is not ceremony: reading a file with `SerdeFormat::RawBytes`
/// does no on-curve checking, so a buffer of the right LENGTH parses happily and
/// proves happily, and its proof verifies against a vk derived from the same
/// garbage. What a KZG opening cannot survive is `g` and `s_g2` being unrelated
/// — the pairing check fails. So a proof that verifies is evidence the file is a
/// real Powers-of-Tau transcript and not merely the right size.
pub fn prove_and_verify_with_srs(
    witness_bytes: u32,
    seed: u64,
    srs: &[u8],
) -> Option<(Vec<u8>, bool)> {
    prove_and_verify_with_srs_mode(witness_bytes, seed, srs, pnp_prover::Quotient::ClassMajor)
}

/// As [`prove_and_verify_with_srs`], choosing the quotient path. Both paths
/// give the same bytes.
pub fn prove_and_verify_with_srs_mode(
    witness_bytes: u32,
    seed: u64,
    srs: &[u8],
    quotient: pnp_prover::Quotient,
) -> Option<(Vec<u8>, bool)> {
    let params = read_srs(srs)?;
    match witness_bytes {
        24 => Some(pv::<24>(seed, params, quotient)),
        128 => Some(pv::<128>(seed, params, quotient)),
        512 => Some(pv::<512>(seed, params, quotient)),
        _ => None,
    }
}

fn pv<const N: usize>(seed: u64, srs: Srs, quotient: pnp_prover::Quotient) -> (Vec<u8>, bool) {
    let prepared = Prepared::<N>::with_srs(srs, seed).with_quotient(quotient);
    let rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    let bytes = prepared.prove_with_rng(rng);
    let ok = prepared.verify(&bytes);
    (bytes, ok)
}

fn bytes_of_with_srs<const N: usize>(
    seed: u64,
    srs: Srs,
    quotient: pnp_prover::Quotient,
) -> Vec<u8> {
    let prepared = Prepared::<N>::with_srs(srs, seed).with_quotient(quotient);
    let rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    prepared.prove_with_rng(rng)
}

/// Generate the keys for a circuit and drop them, touching nothing else.
///
/// Exists so a host can price setup and proving separately. On a grow-only host
/// the two are not interchangeable: whichever sets the high-water mark is the
/// one worth attacking, and a combined figure cannot say which.
pub fn setup_only(witness_bytes: u32, seed: u64) -> bool {
    match witness_bytes {
        24 => {
            let _ = Prepared::<24>::seeded(seed);
            true
        }
        128 => {
            let _ = Prepared::<128>::seeded(seed);
            true
        }
        512 => {
            let _ = Prepared::<512>::seeded(seed);
            true
        }
        _ => false,
    }
}

fn bytes_of<const N: usize>(seed: u64, quotient: pnp_prover::Quotient) -> Vec<u8> {
    let prepared = Prepared::<N>::seeded(seed).with_quotient(quotient);
    // The prover RNG is seeded separately from the setup so that a change in
    // one is visible on its own.
    let rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    prepared.prove_with_rng(rng)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}
