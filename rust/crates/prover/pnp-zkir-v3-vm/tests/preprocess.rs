//! Differential acceptance checks against the published typed ZKIR3 interpreter.
//! All values are synthetic tests; public errors must never contain them.
use std::{borrow::Cow, sync::Arc};

use midnight_transient_crypto_v3::{
    curve::Fr,
    hash::transient_commit,
    proofs::{KeyLocation, ProofPreimage, Zkir},
};
use midnight_zkir_v3::{
    ir::{IrMinorVersion, Operand},
    ir_instructions::encode::encode_offcircuit,
    ir_types::{IrType, IrValue},
    Identifier, Instruction as I, IrSource,
};
use pnp_zkir_v3_vm::preprocess;

fn name(s: &str) -> Identifier {
    Identifier(s.to_owned())
}
fn var(s: &str) -> Operand {
    Operand::Variable(name(s))
}
fn imm(n: u64) -> Operand {
    Operand::Immediate(n.into())
}
fn encoded(value: &IrValue) -> Vec<Fr> {
    encode_offcircuit(value)
        .into_iter()
        .map(|v| v.try_into().unwrap())
        .collect()
}
fn program(types: &[IrType], outputs: Vec<IrType>, comm: bool, instructions: Vec<I>) -> IrSource {
    // Upstream keeps TypedIdentifier's fields private but publishes serde.
    let inputs = types
        .iter()
        .enumerate()
        .map(|(i, t)| serde_json::json!({ "name": format!("%i{i}"), "type": t }))
        .collect::<Vec<_>>();
    IrSource {
        version: IrMinorVersion::V2,
        inputs: serde_json::from_value(serde_json::Value::Array(inputs)).unwrap(),
        outputs,
        do_communications_commitment: comm,
        instructions: Arc::new(instructions),
    }
}
fn image(inputs: Vec<Fr>) -> ProofPreimage {
    ProofPreimage {
        inputs,
        private_transcript: vec![],
        public_transcript_inputs: vec![],
        public_transcript_outputs: vec![],
        binding_input: 42.into(),
        communications_commitment: None,
        key_location: KeyLocation(Cow::Borrowed("test/typed-v3")),
    }
}
fn commit(pre: &mut ProofPreimage, outputs: &[IrValue]) {
    let mut values = pre.inputs.clone();
    for value in outputs {
        values.extend(encoded(value));
    }
    let random: Fr = 73.into();
    pre.communications_commitment = Some((transient_commit(&values, random), random));
}
fn compare(ir: &IrSource, pre: &ProofPreimage) {
    let ours = preprocess(ir, pre);
    let upstream = ir.check(pre);
    assert_eq!(
        ours.is_ok(),
        upstream.is_ok(),
        "preprocessor verdict differs"
    );
    if let (Ok(ours), Ok(upstream)) = (ours, upstream) {
        assert_eq!(ours.pi_skips, upstream);
    }
}

fn arithmetic() -> (IrSource, ProofPreimage) {
    let ir = program(
        &[IrType::Native, IrType::Native],
        vec![IrType::Native],
        true,
        vec![
            I::Add {
                a: var("%i0"),
                b: var("%i1"),
                output: name("%sum"),
            },
            I::Mul {
                a: var("%i0"),
                b: var("%i1"),
                output: name("%product"),
            },
            I::Neg {
                a: var("%sum"),
                output: name("%negative"),
            },
            I::Inv {
                a: var("%i0"),
                output: name("%inverse"),
            },
            I::Mul {
                a: var("%i0"),
                b: var("%inverse"),
                output: name("%one"),
            },
            I::ConstrainEq {
                a: var("%one"),
                b: imm(1),
            },
            I::TestEq {
                a: var("%sum"),
                b: imm(40),
                output: name("%equal"),
            },
            I::Assert {
                cond: var("%equal"),
            },
            I::Not {
                a: var("%equal"),
                output: name("%false"),
            },
            I::ConstrainToBoolean { val: var("%false") },
            I::CondSelect {
                bit: var("%equal"),
                a: var("%sum"),
                b: var("%product"),
                output: name("%selected"),
            },
            I::ConstrainBits {
                val: var("%selected"),
                bits: 6,
            },
            I::Copy {
                val: var("%selected"),
                output: name("%copy"),
            },
            I::Impact {
                guard: imm(1),
                inputs: vec![var("%copy")],
            },
            I::Output {
                vals: vec![var("%copy")],
            },
        ],
    );
    let mut pre = image(vec![17.into(), 23.into()]);
    pre.public_transcript_inputs = vec![40.into()];
    commit(&mut pre, &[IrValue::Native(40.into())]);
    (ir, pre)
}

#[test]
fn typed_arithmetic_and_commitment_agree_with_upstream() {
    let (ir, pre) = arithmetic();
    compare(&ir, &pre);
    let ours = preprocess(&ir, &pre).unwrap();
    assert_eq!(ours.memory[&name("%copy")], IrValue::Native(40.into()));
    assert_eq!(ours.pis.len(), 3);
    assert_eq!(ours.pi_skips, vec![None]);
}

#[test]
fn corrupted_inputs_statements_and_commitments_are_rejected_without_values_in_errors() {
    let (ir, pre) = arithmetic();
    for kind in 0..5 {
        let mut bad = pre.clone();
        match kind {
            0 => bad.inputs[0] = 123456789.into(),
            1 => bad.public_transcript_inputs[0] = 999.into(),
            2 => bad.private_transcript.push(987654321.into()),
            3 => bad.communications_commitment.as_mut().unwrap().0 = 555.into(),
            _ => bad.inputs.push(1.into()),
        }
        compare(&ir, &bad);
        let error = preprocess(&ir, &bad).unwrap_err().to_string();
        assert_eq!(error, "ZKIR v3 witness rejected");
    }
}

#[test]
fn typed_boolean_gate_folds_and_outputs_agree_with_upstream() {
    for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
        let ir = program(
            &[IrType::Bool, IrType::Bool],
            vec![IrType::Bool, IrType::Bool, IrType::Bool],
            true,
            vec![
                I::And {
                    inputs: vec![var("%i0"), var("%i1")],
                    output: name("%and"),
                },
                I::Or {
                    inputs: vec![var("%i0"), var("%i1")],
                    output: name("%or"),
                },
                I::Xor {
                    inputs: vec![var("%i0"), var("%i1")],
                    output: name("%xor"),
                },
                I::Output {
                    vals: vec![var("%and"), var("%or"), var("%xor")],
                },
            ],
        );
        let values = [
            IrValue::Bool(a && b),
            IrValue::Bool(a || b),
            IrValue::Bool(a ^ b),
        ];
        let mut pre = image(vec![(a as u64).into(), (b as u64).into()]);
        commit(&mut pre, &values);
        compare(&ir, &pre);
        let ours = preprocess(&ir, &pre).unwrap();
        assert_eq!(ours.memory[&name("%xor")], values[2]);
    }
}

#[test]
fn impact_skip_and_guarded_typed_transcripts_agree_with_upstream() {
    let ir = program(
        &[],
        vec![IrType::Native],
        true,
        vec![
            I::PublicInput {
                guard: None,
                val_t: IrType::Native,
                output: name("%public"),
            },
            I::PrivateInput {
                guard: None,
                val_t: IrType::Native,
                output: name("%private"),
            },
            I::ConstrainToBoolean {
                val: var("%private"),
            },
            I::Assert {
                cond: var("%private"),
            },
            I::Impact {
                guard: imm(1),
                inputs: vec![var("%public")],
            },
            I::Impact {
                guard: imm(0),
                inputs: vec![imm(999)],
            },
            I::PublicInput {
                guard: Some(imm(0)),
                val_t: IrType::Byte,
                output: name("%skipped_public"),
            },
            I::PrivateInput {
                guard: Some(imm(0)),
                val_t: IrType::Bool,
                output: name("%skipped_private"),
            },
            I::Output {
                vals: vec![var("%public")],
            },
        ],
    );
    let mut pre = image(vec![]);
    pre.public_transcript_outputs = vec![9.into()];
    pre.private_transcript = vec![1.into()];
    pre.public_transcript_inputs = vec![9.into()];
    commit(&mut pre, &[IrValue::Native(9.into())]);
    ir.check(&pre)
        .expect("the positive transcript fixture must satisfy upstream");
    compare(&ir, &pre);
    let ours = preprocess(&ir, &pre).unwrap();
    assert_eq!(ours.pi_skips, vec![None, Some(1)]);
    assert_eq!(ours.memory[&name("%skipped_public")], IrValue::Byte(0));
    assert_eq!(ours.memory[&name("%skipped_private")], IrValue::Bool(false));
    for private in [false, true] {
        let mut bad = pre.clone();
        if private {
            bad.private_transcript.clear();
        } else {
            bad.public_transcript_outputs.clear();
        }
        assert!(
            preprocess(&ir, &bad).is_err(),
            "a truncated transcript must return an error instead of panicking"
        );
    }
}

#[test]
fn byte_strings_pack_across_limbs_and_support_slice_concat_reverse() {
    let bytes = (0..33).collect::<Vec<u8>>();
    let ir = program(
        &[IrType::Bytes(33)],
        vec![IrType::Bytes(5)],
        true,
        vec![
            I::BytesIntoNatives {
                bytes: var("%i0"),
                outputs: vec![name("%lo"), name("%hi")],
            },
            I::BytesFromNatives {
                inputs: vec![var("%lo"), var("%hi")],
                len: 33,
                output: name("%back"),
            },
            I::ConstrainEq {
                a: var("%i0"),
                b: var("%back"),
            },
            I::Slice {
                bytes: var("%back"),
                start: 1,
                len: 4,
                output: name("%slice"),
            },
            I::Nth {
                bytes: var("%back"),
                index: 32,
                output: name("%last"),
            },
            I::Concat {
                inputs: vec![var("%slice"), var("%last")],
                output: name("%concat"),
            },
            I::Reverse {
                bytes: var("%concat"),
                output: name("%reverse"),
            },
            I::Output {
                vals: vec![var("%reverse")],
            },
        ],
    );
    let expected = IrValue::Bytes(vec![32, 4, 3, 2, 1]);
    let mut pre = image(encoded(&IrValue::Bytes(bytes)));
    commit(&mut pre, std::slice::from_ref(&expected));
    compare(&ir, &pre);
    assert_eq!(
        preprocess(&ir, &pre).unwrap().memory[&name("%reverse")],
        expected
    );
}

#[test]
fn output_arity_and_type_are_part_of_the_statement() {
    let (mut ir, pre) = arithmetic();
    ir.outputs = vec![IrType::Bool];
    compare(&ir, &pre);
    assert!(preprocess(&ir, &pre).is_err());
    ir.outputs.clear();
    compare(&ir, &pre);
    assert!(preprocess(&ir, &pre).is_err());
}

#[test]
fn native_bit_decomposition_roundtrips_and_invalid_bounds_return_errors() {
    let ir = program(
        &[IrType::Native],
        vec![],
        false,
        vec![
            I::DivModPowerOfTwo {
                val: var("%i0"),
                bits: 4,
                outputs: vec![name("%divisor"), name("%modulus")],
            },
            I::ReconstituteField {
                divisor: var("%divisor"),
                modulus: var("%modulus"),
                bits: 4,
                output: name("%back"),
            },
            I::ConstrainEq {
                a: var("%i0"),
                b: var("%back"),
            },
            I::LessThan {
                a: var("%modulus"),
                b: var("%divisor"),
                bits: 4,
                output: name("%less"),
            },
            I::Assert { cond: var("%less") },
        ],
    );
    let pre = image(vec![182.into()]);
    compare(&ir, &pre);
    assert_eq!(
        preprocess(&ir, &pre).unwrap().memory[&name("%back")],
        IrValue::Native(182.into())
    );

    // An uploaded program must not underflow FR_BITS - bits or crash its host.
    for bits in [255, 256, u32::MAX] {
        let ir = program(
            &[],
            vec![],
            false,
            vec![I::ReconstituteField {
                divisor: imm(0),
                modulus: imm(0),
                bits,
                output: name("%bad"),
            }],
        );
        assert_eq!(
            preprocess(&ir, &image(vec![])).unwrap_err().to_string(),
            "ZKIR v3 witness rejected"
        );
    }
}

#[test]
fn guarded_off_byte_values_are_bounded_before_allocating_the_witness() {
    for private in [false, true] {
        let instructions = (0..8)
            .map(|i| {
                let (guard, val_t, output) = (
                    Some(imm(0)),
                    IrType::Bytes(1 << 24),
                    name(&format!("%large{i}")),
                );
                if private {
                    I::PrivateInput {
                        guard,
                        val_t,
                        output,
                    }
                } else {
                    I::PublicInput {
                        guard,
                        val_t,
                        output,
                    }
                }
            })
            .collect();
        let ir = program(&[], vec![], false, instructions);
        assert_eq!(
            preprocess(&ir, &image(vec![])).unwrap_err().to_string(),
            "ZKIR v3 witness rejected"
        );
    }

    let ir = program(
        &[],
        vec![],
        false,
        vec![I::PrivateInput {
            guard: Some(imm(0)),
            val_t: IrType::Bytes(1024),
            output: name("%normal"),
        }],
    );
    compare(&ir, &image(vec![]));
    assert_eq!(
        preprocess(&ir, &image(vec![])).unwrap().memory[&name("%normal")],
        IrValue::Bytes(vec![0; 1024])
    );
}

#[test]
fn byte_clone_concat_conversion_and_encoding_expansion_are_bounded() {
    let first = I::PrivateInput {
        guard: Some(imm(0)),
        val_t: IrType::Bytes(1 << 24),
        output: name("%large"),
    };
    for extra in [
        I::Copy {
            val: var("%large"),
            output: name("%copy"),
        },
        I::Reverse {
            bytes: var("%large"),
            output: name("%reverse"),
        },
        I::Concat {
            inputs: vec![var("%large"), var("%large")],
            output: name("%concat"),
        },
        I::FromBytes {
            val_t: IrType::Native,
            bytes: var("%large"),
            output: name("%native"),
        },
        I::Encode {
            input: var("%large"),
            outputs: vec![],
        },
    ] {
        let ir = program(&[], vec![], false, vec![first.clone(), extra]);
        assert_eq!(
            preprocess(&ir, &image(vec![])).unwrap_err().to_string(),
            "ZKIR v3 witness rejected"
        );
    }
}

#[test]
fn our_resident_and_paged_proofs_verify_with_the_unmodified_upstream_verifier() {
    use midnight_curves::Bls12;
    use midnight_proofs::{
        circuit::Value,
        poly::kzg::params::ParamsKZG,
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    use midnight_transient_crypto_v3::proofs::TranscriptHash;
    use midnight_zk_stdlib::{MidnightCircuit, Relation};
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let (ir, preimage) = arithmetic();
    let witness = preprocess(&ir, &preimage).unwrap();
    let k = midnight_zk_stdlib::optimal_k(&ir);
    // Synthetic setup is a unit-test parameter source, not a network claim.
    let params = ParamsKZG::<Bls12>::unsafe_setup(k, ChaCha20Rng::from_seed([5; 32]));
    let srs = pnp_keygen::v2::Srs::from_params(&params);
    let vk = midnight_zk_stdlib::setup_vk(&params, &ir);
    let empty = MidnightCircuit::new(&ir, Value::unknown(), Value::unknown(), Some(k));
    let key = pnp_keygen::v2::keygen(&srs, k, &empty).unwrap();
    let mut our_vk = vec![];
    pnp_keygen::v2::write_vk(&key, &mut our_vk, SerdeFormat::RawBytesUnchecked).unwrap();
    let mut upstream_vk = vec![];
    vk.vk()
        .write(&mut upstream_vk, SerdeFormat::RawBytesUnchecked)
        .unwrap();
    assert_eq!(
        our_vk, upstream_vk,
        "the typed ZKIR3 relation produces the same verifier key"
    );

    let public = <IrSource as Relation>::format_instance(&witness.pis).unwrap();
    let committed = <IrSource as Relation>::format_committed_instances(&witness);
    let circuit = MidnightCircuit::new(
        &ir,
        Value::known(witness.pis.clone()),
        Value::known(witness.clone()),
        Some(k),
    );
    let mut resident = CircuitTranscript::<TranscriptHash>::init();
    pnp_prover::v2::prove(
        &srs,
        &key,
        &circuit,
        1,
        &[&committed, &public],
        pnp_prover::Quotient::ClassMajor,
        &mut resident,
        &mut ChaCha20Rng::from_seed([9; 32]),
    )
    .unwrap();
    let resident = resident.finalize();
    let mut paged = CircuitTranscript::<TranscriptHash>::init();
    pnp_prover::v2::prove_paged_in_memory(
        &srs,
        &key,
        &pnp_store::Budget {
            resident_bytes: 128 << 20,
            threads: 1,
        },
        &circuit,
        1,
        &[&committed, &public],
        &mut paged,
        &mut ChaCha20Rng::from_seed([9; 32]),
    )
    .unwrap();
    let paged = paged.finalize();
    assert_eq!(
        resident, paged,
        "paged proving preserves the resident transcript"
    );
    midnight_zk_stdlib::verify::<IrSource, TranscriptHash>(
        &params.verifier_params(),
        &vk,
        &witness.pis,
        None,
        &resident,
    )
    .unwrap();

    let mut wrong_statement = witness.pis.clone();
    wrong_statement[0] += midnight_curves::Fq::from(1);
    assert!(midnight_zk_stdlib::verify::<IrSource, TranscriptHash>(
        &params.verifier_params(),
        &vk,
        &wrong_statement,
        None,
        &resident
    )
    .is_err());
    let mut damaged = resident;
    damaged[0] ^= 1;
    assert!(midnight_zk_stdlib::verify::<IrSource, TranscriptHash>(
        &params.verifier_params(),
        &vk,
        &witness.pis,
        None,
        &damaged
    )
    .is_err());
}
