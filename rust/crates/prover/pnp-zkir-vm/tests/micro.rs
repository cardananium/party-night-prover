//! Every opcode, differentially against upstream, then proved.
//!
//! Four hand-built programs cover all 26 `Instruction` variants. For each:
//!
//! * **C11** — our run and upstream's (`Zkir::check`, which calls the private
//!   `preprocess`) return the same verdict and the same `pi_skips`, on a good
//!   preimage AND on a corrupted one, where the failure text must match too
//!   (ours is upstream's with each printed field element replaced by
//!   `<redacted>`).
//! * **C10** — `keygen` at the program's own k, prove from OUR `Preprocessed`
//!   with the legacy stdlib prover, verify. A wrong cell anywhere fails synthesis.
//!
//! `IrSource`'s fields are public, so the programs are built as values rather
//! than parsed from JSON — there is no format to get wrong.

mod common;

use std::{borrow::Cow, sync::Arc};

use common::{block_on, prove_unchecked, CacheParams};
use midnight_base_crypto::fab::{Alignment, AlignmentAtom, AlignmentSegment};
use midnight_transient_crypto::{
    curve::Fr,
    hash::transient_commit,
    proofs::{KeyLocation, ProofPreimage, Zkir},
};
use midnight_zkir::{Instruction as I, IrSource};
use pnp_zkir_vm::Preprocessed;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn fr(x: u64) -> Fr {
    Fr::from(x)
}

fn ir(num_inputs: u32, comm: bool, instructions: Vec<I>) -> IrSource {
    IrSource {
        version: midnight_zkir::IrMinorVersion::V0,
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
        let ours =
            pnp_zkir_vm::preprocess(&prog, &pre).unwrap_or_else(|e| panic!("{name}: ours: {e}"));
        let theirs = prog
            .check(&pre)
            .unwrap_or_else(|e| panic!("{name}: upstream: {e}"));
        assert_eq!(ours.pi_skips, theirs, "{name}: pi_skips");
    }
}

/// Whether `theirs` says what `ours` says: the pieces of our text between the
/// `<redacted>` markers appear in upstream's text, in order. Upstream prints
/// the values there; we do not.
fn same_reason(ours: &str, theirs: &str) -> bool {
    let mut from = 0;
    for piece in ours.split("<redacted>").filter(|p| !p.is_empty()) {
        match theirs[from..].find(piece) {
            Some(at) => from += at + piece.len(),
            None => return false,
        }
    }
    true
}

/// C11 on rejecting preimages: same verdict, and upstream's error text says
/// what ours says (modulo the redacted values), so a divergence in WHICH check
/// fires first is visible.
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
            let ours = pnp_zkir_vm::preprocess(&prog, &bad);
            let theirs = prog.check(&bad);
            match (&ours, &theirs) {
                (Ok(o), Ok(t)) => assert_eq!(&o.pi_skips, t, "{name}/{what}: pi_skips"),
                (Err(o), Err(t)) => {
                    let t = format!("{t:?}");
                    assert!(
                        same_reason(&o.0, &t),
                        "{name}/{what}: ours `{}` vs upstream `{t}`",
                        o.0
                    );
                    compared += 1;
                }
                _ => panic!("{name}/{what}: verdicts differ: ours {ours:?}, upstream {theirs:?}"),
            }
        }
    }
    assert!(compared >= 6, "only {compared} rejection texts compared");
}

/// C10: keygen, prove from our witness, verify. Then one wrong cell, rejected.
#[test]
fn proofs_from_our_witness_verify_and_a_wrong_cell_does_not() {
    let verifier = common::verifier();
    for (name, prog, pre) in programs() {
        let (pk, vk) =
            block_on(prog.keygen(&CacheParams)).unwrap_or_else(|e| panic!("{name}: keygen: {e}"));
        let ours = pnp_zkir_vm::preprocess(&prog, &pre).unwrap();
        let pis: Vec<Fr> = ours.pis.iter().copied().map(Fr).collect();

        let proof = block_on(prove_unchecked(
            &prog,
            ChaCha20Rng::from_seed([1; 32]),
            &CacheParams,
            pk.clone(),
            ours.clone(),
        ))
        .unwrap_or_else(|e| panic!("{name}: prove: {e}"));
        vk.verify(&verifier, &proof, pis.iter().copied())
            .unwrap_or_else(|e| panic!("{name}: verify: {e:?}"));

        let mut bad = Preprocessed {
            memory: ours.memory.clone(),
            pis: ours.pis.clone(),
            pi_skips: ours.pi_skips.clone(),
            binding_input: ours.binding_input,
            comm_comm: ours.comm_comm,
        };
        let last = bad.memory.len() - 1;
        bad.memory[last] += fr(1).0;
        let rejected = block_on(prove_unchecked(
            &prog,
            ChaCha20Rng::from_seed([1; 32]),
            &CacheParams,
            pk,
            bad,
        ))
        .map_err(|e| format!("{e}"))
        .and_then(|p| {
            vk.verify(&verifier, &p, pis.iter().copied())
                .map_err(|e| format!("{e:?}"))
        });
        assert!(
            rejected.is_err(),
            "{name}: a corrupted witness was accepted"
        );
    }
}
