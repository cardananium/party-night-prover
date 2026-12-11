//! `ir_k` and `check_ir`: the proof server's `/k` and `/check` on an IR alone,
//! with no keys and no artefact cache. The texts are 9.0.2's (pinned in
//! `pnp-conformance/fixtures/wire-9.0.2`, where `pnp-proof-server` holds them
//! to the container's bytes).

use midnight_transient_crypto_v3::curve::Fr;
use midnight_transient_crypto_v3::proofs::{KeyLocation, ProofPreimage};
use pnp_tx_v9::{check_ir, ir_k, IrCheckError};

/// The `count` contract's ZKIR 3, as its `.bzkir` holds it (no keygen, no SRS).
fn count_ir() -> Vec<u8> {
    pnp_ledger9_fixtures::count_ir_bytes()
}

fn empty_preimage() -> ProofPreimage {
    ProofPreimage {
        inputs: Vec::new(),
        private_transcript: Vec::new(),
        public_transcript_inputs: Vec::new(),
        public_transcript_outputs: Vec::new(),
        binding_input: Fr::from(0u64),
        communications_commitment: None,
        key_location: KeyLocation(std::borrow::Cow::Borrowed("count")),
    }
}

#[test]
fn k_of_a_zkir3_circuit_is_the_0_8_lines() {
    assert_eq!(ir_k(&count_ir()).unwrap(), 11);
}

#[test]
fn an_ir_the_server_cannot_read_is_refused_with_its_text() {
    for (ir, text) in [
        (&b""[..], "tagged data does not begin with 'midnight:'"),
        (b"garbage", "tagged data does not begin with 'midnight:'"),
        (b"midnight:garbage:xx", "Unsupported ZKIR tag: 'garbage'"),
        (
            b"midnight:ir-source[v3-generic]:xx",
            "unrecognised discriminant",
        ),
        (
            b"midnight:ir-source[v2]:xx",
            "cannot deserialize 120 as bool",
        ),
    ] {
        assert_eq!(ir_k(ir).unwrap_err().to_string(), text, "k of {ir:?}");
        assert_eq!(
            check_ir(ir, &empty_preimage()).unwrap_err().to_string(),
            text,
            "check against {ir:?}"
        );
    }
    assert!(matches!(
        ir_k(b"midnight:garbage:xx"),
        Err(IrCheckError::UnsupportedTag(t)) if t == "garbage"
    ));
}

#[test]
fn a_preimage_the_circuit_rejects_is_refused_without_its_values() {
    // The count circuit takes inputs; an empty preimage has none.
    let e = check_ir(&count_ir(), &empty_preimage()).unwrap_err();
    assert!(matches!(e, IrCheckError::Witness(_)), "{e:?}");
    assert_eq!(e.to_string(), "ZKIR v3 witness rejected");
}
