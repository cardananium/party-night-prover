//! The patch must not change *which* proofs are valid.
//!
//! Making the prover deterministic is only worth anything if the proofs it
//! emits are still accepted. The verifier is untouched by our patch, so this is
//! the check that the changed prover output still lands inside the language the
//! verifier accepts.

use pnp_workload::Prepared;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

#[test]
fn deterministic_proofs_verify() {
    let prepared = Prepared::<24>::seeded(7);
    let proof = prepared.prove_with_rng(ChaCha8Rng::seed_from_u64(99));
    assert!(
        prepared.verify(&proof),
        "the determinism patch produced a proof the unmodified verifier rejects"
    );
}

#[test]
fn a_tampered_proof_is_rejected() {
    // Negative control: without this, `deterministic_proofs_verify` would pass
    // just as happily against a verifier that accepts anything.
    let prepared = Prepared::<24>::seeded(7);
    let mut proof = prepared.prove_with_rng(ChaCha8Rng::seed_from_u64(99));
    let last = proof.len() - 1;
    proof[last] ^= 0x01;
    assert!(
        !prepared.verify(&proof),
        "verifier accepted a tampered proof"
    );
}

/// The 0.7 line's proofs verify under the 0.7 line's own verifier.
///
/// The half of the invariant a golden file cannot express. A golden says the
/// prover repeats itself; this says what it repeats is a proof. Both are needed,
/// and neither is a claim about the deployed verifier — that needs the deployed
/// verifier and is a differential test, not a golden.
#[test]
fn the_0_7_line_proves_something_its_own_verifier_accepts() {
    assert_eq!(
        pnp_conformance::v1::proves_and_verifies(24, 7),
        Some(true),
        "the 0.7 prover emitted a proof its own unmodified verifier rejected"
    );
}

/// Negative control for the test above, and the reason both lines exist.
///
/// 0.8.2 sorts the query order by point-set length in `multi_open`
/// (`poly/kzg/mod.rs:139`) and in `multi_prepare` (`:266`); 0.7.1 does neither.
/// So a 0.8 proof is not a 0.7 proof, and if this ever passed a foreign proof
/// the whole reason for linking two prover lines would be gone.
#[test]
fn the_0_7_verifier_rejects_a_0_8_proof() {
    let foreign = pnp_conformance::proof_bytes(24, 7).expect("0.8 proof");
    assert_eq!(
        pnp_conformance::v1::accepts_foreign(24, 7, &foreign),
        Some(false),
        "the 0.7 verifier accepted a proof produced by the 0.8 line"
    );
}
