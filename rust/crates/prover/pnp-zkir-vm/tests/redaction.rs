//! A rejected run never writes a witness or field value into its error text.
//!
//! Upstream's interpreter prints the offending field elements (`Expected
//! boolean, found: Fr(..)`); those texts travel into transaction errors and
//! across the C ABI into a host's error log, and a witness is private input.
//! This crate prints `<redacted>` where upstream prints a value. Each case
//! below fails one check on values that are easy to recognise in any rendering
//! (decimal, `Debug`, hex in either byte order), and asserts that the check is
//! named and that none of the values appears.

use std::{borrow::Cow, sync::Arc};

use midnight_base_crypto::fab::{Alignment, AlignmentAtom, AlignmentSegment};
use midnight_transient_crypto::{
    curve::Fr,
    proofs::{KeyLocation, ProofPreimage},
};
use midnight_zkir::{Instruction as I, IrSource};

fn ir(num_inputs: u32, instructions: Vec<I>) -> IrSource {
    IrSource {
        version: midnight_zkir::IrMinorVersion::V0,
        num_inputs,
        do_communications_commitment: false,
        instructions: Arc::new(instructions),
    }
}

fn preimage(inputs: &[u64]) -> ProofPreimage {
    ProofPreimage {
        inputs: inputs.iter().map(|x| Fr::from(*x)).collect(),
        private_transcript: vec![],
        public_transcript_inputs: vec![],
        public_transcript_outputs: vec![],
        binding_input: Fr::from(42u64),
        communications_commitment: None,
        key_location: KeyLocation(Cow::Borrowed("builtin")),
    }
}

/// Every way a value can be written down: decimal, `Debug`, and hex of the
/// bytes in both orders (and of the machine integer), lower-cased.
fn renderings(x: u64) -> Vec<String> {
    let f = Fr::from(x);
    let le = f.0.to_bytes_le();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut be = le.to_vec();
    be.reverse();
    vec![
        x.to_string(),
        format!("{x:x}"),
        format!("{f:?}").to_lowercase(),
        hex(&le),
        hex(&be),
        hex(&x.to_le_bytes()),
    ]
}

// Values no program constant or counter can collide with.
const A: u64 = 0xDEAD_BEEF_0BAD_F00D;
const B: u64 = 0xFEED_FACE_CAFE_D00D;

/// Run `prog` on `pre`, expect a rejection naming `check`, with the text free
/// of every one of `secrets`. `redacted` says whether a value would have been
/// printed here (so the marker must stand in its place).
fn rejected(prog: &IrSource, pre: &ProofPreimage, check: &str, secrets: &[u64], redacted: bool) {
    let message = pnp_zkir_vm::preprocess(prog, pre)
        .expect_err(check)
        .to_string();
    assert!(
        message.contains(check),
        "`{message}` does not name `{check}`"
    );
    assert_eq!(
        message.contains("<redacted>"),
        redacted,
        "`{message}`: marker where a value was printed"
    );
    let lower = message.to_lowercase();
    for secret in secrets {
        for r in renderings(*secret) {
            assert!(
                !lower.contains(&r),
                "`{message}` carries {secret:#x} as `{r}`"
            );
        }
    }
    // Whatever else, no field-element debug form at all.
    assert!(!message.contains("Fr("), "`{message}`");
}

#[test]
fn a_non_boolean_is_named_without_its_value() {
    let prog = ir(1, vec![I::ConstrainToBoolean { var: 0 }]);
    rejected(&prog, &preimage(&[A]), "Expected boolean", &[A], true);
}

#[test]
fn a_failed_bit_bound_is_named_without_its_value() {
    let prog = ir(1, vec![I::ConstrainBits { var: 0, bits: 16 }]);
    rejected(&prog, &preimage(&[A]), "is not 16-bit", &[A], true);
}

#[test]
fn a_failed_equality_is_named_without_either_value() {
    let prog = ir(2, vec![I::ConstrainEq { a: 0, b: 1 }]);
    rejected(
        &prog,
        &preimage(&[A, B]),
        "Failed equality constraint",
        &[A, B],
        true,
    );
}

// The "Elliptic curve point not on curve" text is redacted the same way (both
// coordinates print as `<redacted>`), but no program reaches it: the upstream
// helper that builds the point panics, without printing the values, on the
// coordinates that would.

#[test]
fn a_hash_input_mismatch_is_named_without_the_inputs() {
    let field = AlignmentSegment::Atom(AlignmentAtom::Field);
    let prog = ir(
        1,
        vec![I::PersistentHash {
            alignment: Alignment(vec![field.clone(), field]),
            inputs: vec![0],
        }],
    );
    rejected(
        &prog,
        &preimage(&[A]),
        "Inputs did not match alignment",
        &[A],
        true,
    );
}

#[test]
fn a_public_transcript_mismatch_is_named_without_either_value() {
    let prog = ir(
        1,
        vec![
            I::DeclarePubInput { var: 0 },
            I::PiSkip {
                guard: None,
                count: 1,
            },
        ],
    );
    let mut pre = preimage(&[A]);
    pre.public_transcript_inputs = vec![Fr::from(B)];
    rejected(
        &prog,
        &pre,
        "Public transcript input mismatch for input 0",
        &[A, B],
        true,
    );
}

/// The checks that never printed a value still read as they did.
#[test]
fn a_check_that_prints_nothing_is_unchanged() {
    let prog = ir(1, vec![I::Assert { cond: 0 }]);
    rejected(
        &prog,
        &preimage(&[0]),
        "Failed direct assertion",
        &[A],
        false,
    );
}
