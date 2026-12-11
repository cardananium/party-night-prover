//! ZKIR 2.2 minor V2 uses the current 0.8 relation and scalar family.
//! Differential coverage of all 26 instructions plus independent proof verification.
use pnp_zkir_v3_vm::v2::preprocess;
use std::{borrow::Cow, sync::Arc};

use midnight_base_crypto_v3::fab::{Alignment, AlignmentAtom, AlignmentSegment};
use midnight_transient_crypto_v3::{
    curve::Fr,
    hash::transient_commit,
    proofs::{KeyLocation, ProofPreimage, Zkir},
};
use midnight_zkir_v2::{Instruction as I, IrSource};

fn fr(x: u64) -> Fr {
    Fr::from(x)
}

fn ir(num_inputs: u32, comm: bool, instructions: Vec<I>) -> IrSource {
    IrSource {
        version: midnight_zkir_v2::IrMinorVersion::V2,
        num_inputs,
        do_communications_commitment: comm,
        instructions: Arc::new(instructions),
    }
}

fn preimage(inputs: Vec<Fr>) -> ProofPreimage {
    ProofPreimage {
        inputs,
        private_transcript: vec![],
        public_transcript_inputs: vec![],
        public_transcript_outputs: vec![],
        binding_input: fr(42),
        communications_commitment: None,
        key_location: KeyLocation(Cow::Borrowed("builtin")),
    }
}

/// Arithmetic and control flow: Add Mul Neg Copy LoadImm TestEq Not CondSelect
/// ConstrainEq ConstrainToBoolean Assert.
fn arith() -> (IrSource, ProofPreimage) {
    let (a, b) = (fr(17), fr(23));
    let prog = ir(
        2,
        false,
        vec![
            I::Add { a: 0, b: 1 },                // 2 = a+b
            I::Mul { a: 0, b: 1 },                // 3 = a*b
            I::Neg { a: 2 },                      // 4 = -(a+b)
            I::Copy { var: 3 },                   // 5 = a*b
            I::LoadImm { imm: 40u64.into() },     // 6 = a+b
            I::TestEq { a: 2, b: 6 },             // 7 = 1
            I::Not { a: 7 },                      // 8 = 0
            I::CondSelect { bit: 7, a: 2, b: 3 }, // 9 = a+b
            I::ConstrainEq { a: 9, b: 6 },
            I::ConstrainToBoolean { var: 8 },
            I::Assert { cond: 7 },
            I::Add { a: 4, b: 2 }, // 10 = 0
            I::ConstrainEq { a: 10, b: 8 },
        ],
    );
    (prog, preimage(vec![a, b]))
}

/// Bit decomposition: ConstrainBits DivModPowerOfTwo ReconstituteField LessThan.
fn bits() -> (IrSource, ProofPreimage) {
    let x = fr(0b1011_0110); // 182 = 11 << 4 | 6
    let prog = ir(
        1,
        false,
        vec![
            I::ConstrainBits { var: 0, bits: 8 },
            I::DivModPowerOfTwo { var: 0, bits: 4 }, // 1 = 11, 2 = 6
            I::ReconstituteField {
                divisor: 1,
                modulus: 2,
                bits: 4,
            }, // 3 = 182
            I::ConstrainEq { a: 3, b: 0 },
            I::LessThan {
                a: 2,
                b: 1,
                bits: 4,
            }, // 4 = 1
            I::Assert { cond: 4 },
            I::LessThan {
                a: 1,
                b: 2,
                bits: 4,
            }, // 5 = 0
            I::Not { a: 5 }, // 6 = 1
            I::Assert { cond: 6 },
        ],
    );
    (prog, preimage(vec![x]))
}

/// Transcripts: DeclarePubInput PiSkip (both branches) PublicInput PrivateInput
/// (both branches) Output, with a communications commitment.
fn transcripts() -> (IrSource, ProofPreimage) {
    let (a, p, q) = (fr(5), fr(700), fr(9_000));
    let prog = ir(
        1,
        true,
        vec![
            I::DeclarePubInput { var: 0 },
            I::PiSkip {
                guard: None,
                count: 1,
            },
            I::PublicInput { guard: None },  // 1 = p
            I::PrivateInput { guard: None }, // 2 = q
            I::Add { a: 1, b: 2 },           // 3 = p+q
            I::DeclarePubInput { var: 3 },
            I::PiSkip {
                guard: None,
                count: 1,
            },
            I::LoadImm { imm: 0u64.into() }, // 4 = 0  (a false guard)
            I::DeclarePubInput { var: 0 },
            I::PiSkip {
                guard: Some(4),
                count: 1,
            }, // skipped
            I::PublicInput { guard: Some(4) }, // 5 = 0, transcript untouched
            I::PrivateInput { guard: Some(4) }, // 6 = 0, transcript untouched
            I::Output { var: 3 },
        ],
    );
    let rand = fr(31337);
    let comm = transient_commit(&[a, p + q][..], rand);
    let mut pre = preimage(vec![a]);
    pre.public_transcript_outputs = vec![p];
    pre.private_transcript = vec![q];
    pre.public_transcript_inputs = vec![a, p + q];
    pre.communications_commitment = Some((comm, rand));
    (prog, pre)
}

/// Curve and hash ops: EcMulGenerator EcMul EcAdd HashToCurve TransientHash
/// PersistentHash.
fn crypto() -> (IrSource, ProofPreimage) {
    let (s, f) = (fr(5), fr(123_456_789));
    let prog = ir(
        2,
        false,
        vec![
            I::EcMulGenerator { scalar: 0 }, // 2,3 = s*G
            I::EcMul {
                a_x: 2,
                a_y: 3,
                scalar: 0,
            }, // 4,5 = s*(s*G)
            I::EcAdd {
                a_x: 2,
                a_y: 3,
                b_x: 4,
                b_y: 5,
            }, // 6,7
            I::HashToCurve { inputs: vec![1] }, // 8,9
            I::EcAdd {
                a_x: 6,
                a_y: 7,
                b_x: 8,
                b_y: 9,
            }, // 10,11
            I::TransientHash {
                inputs: vec![0, 1, 10],
            }, // 12
            I::PersistentHash {
                alignment: Alignment(vec![AlignmentSegment::Atom(AlignmentAtom::Field)]),
                inputs: vec![1],
            }, // 13..
        ],
    );
    (prog, preimage(vec![s, f]))
}

fn programs() -> Vec<(&'static str, IrSource, ProofPreimage)> {
    let (a, ap) = arith();
    let (b, bp) = bits();
    let (t, tp) = transcripts();
    let (c, cp) = crypto();
    vec![
        ("arith", a, ap),
        ("bits", b, bp),
        ("transcripts", t, tp),
        ("crypto", c, cp),
    ]
}

#[test]
fn every_opcode_is_covered() {
    let mut seen = std::collections::BTreeSet::new();
    for (_, p, _) in programs() {
        for i in p.instructions.iter() {
            seen.insert(
                format!("{i:?}")
                    .split(|c: char| !c.is_alphanumeric())
                    .next()
                    .unwrap()
                    .to_string(),
            );
        }
    }
    let all = [
        "Assert",
        "CondSelect",
        "ConstrainBits",
        "ConstrainEq",
        "ConstrainToBoolean",
        "Copy",
        "DeclarePubInput",
        "PiSkip",
        "EcAdd",
        "EcMul",
        "EcMulGenerator",
        "HashToCurve",
        "LoadImm",
        "DivModPowerOfTwo",
        "ReconstituteField",
        "Output",
        "TransientHash",
        "PersistentHash",
        "TestEq",
        "Add",
        "Mul",
        "Neg",
        "Not",
        "LessThan",
        "PublicInput",
        "PrivateInput",
    ];
    let missing: Vec<_> = all.iter().filter(|op| !seen.contains(**op)).collect();
    assert!(missing.is_empty(), "opcodes with no program: {missing:?}");
    assert_eq!(all.len(), 26);
}

/// C11 on good preimages.
#[test]
fn our_run_agrees_with_upstream_on_accepting_preimages() {
    for (name, prog, pre) in programs() {
        let ours = preprocess(&prog, &pre).unwrap_or_else(|e| panic!("{name}: ours: {e}"));
        let theirs = prog
            .check(&pre)
            .unwrap_or_else(|e| panic!("{name}: upstream: {e}"));
        assert_eq!(ours.pi_skips, theirs, "{name}: pi_skips");
    }
}

/// C11 on rejected preimages; our public errors intentionally hide all values.
#[test]
fn our_run_agrees_with_upstream_on_rejecting_preimages() {
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    let corruptions: Vec<(&str, Box<dyn Fn(&mut ProofPreimage)>)> = vec![
        ("wrong input count", Box::new(|p| p.inputs.push(fr(1)))),
        (
            "missing public output",
            Box::new(|p| p.public_transcript_outputs.clear()),
        ),
        (
            "wrong public input",
            Box::new(|p| {
                if let Some(x) = p.public_transcript_inputs.first_mut() {
                    *x = *x + fr(1)
                }
            }),
        ),
        (
            "extra private input",
            Box::new(|p| p.private_transcript.push(fr(1))),
        ),
        (
            "commitment does not open",
            Box::new(|p| {
                if let Some((c, _)) = p.communications_commitment.as_mut() {
                    *c = *c + fr(1)
                }
            }),
        ),
        (
            "non-boolean where a bit is due",
            Box::new(|p| p.inputs[0] = fr(2)),
        ),
    ];
    let mut compared = 0;
    for (name, prog, pre) in programs() {
        for (what, corrupt) in &corruptions {
            let mut bad = pre.clone();
            corrupt(&mut bad);
            let ours = preprocess(&prog, &bad);
            let theirs = prog.check(&bad);
            match (&ours, &theirs) {
                (Ok(o), Ok(t)) => assert_eq!(&o.pi_skips, t, "{name}/{what}: pi_skips"),
                (Err(o), Err(t)) => {
                    assert_eq!(o.to_string(), "ZKIR v2 witness rejected");
                    assert!(!format!("{t:?}").is_empty());
                    compared += 1;
                }
                _ => panic!("{name}/{what}: verdicts differ: ours {ours:?}, upstream {theirs:?}"),
            }
        }
    }
    assert!(compared >= 6, "only {compared} rejection texts compared");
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

    let (ir, preimage) = arith();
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
