// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapted from midnight-zkir 2.2.0 (src/ir_vm.rs; first transcribed from 2.1.0),
// Apache-2.0, https://github.com/midnightntwrk/midnight-ledger. Modified: the
// out-of-circuit interpreter, crate-private upstream, is re-expressed as a public
// function that returns the witness for this repository's prover, with the same
// error messages except that no witness or field value is ever written into one.
// The cryptographic operations remain calls to the published upstream helpers.
// See NOTICE.

//! Witness preprocessing for the 0.7 proof line: the out-of-circuit run of a
//! ZKIR 2 program, from `IrSource` and `ProofPreimage` to `Preprocessed`,
//! without going through `midnight-zkir`'s prover.
//!
//! `midnight-zkir` has two interpreters over one instruction list. The
//! **in-circuit** one is `impl Relation for IrSource` — public, and the thing
//! the verifying key is derived from, so we must not touch it. The
//! **out-of-circuit** one is `IrSource::preprocess`: it runs the same program
//! on concrete values to produce the witness (`Preprocessed`), the public
//! inputs and the skip map. It is `pub(crate)`, and the only public function
//! that calls it is `IrSource::prove`, which hard-codes
//! `midnight_proofs::create_proof`.
//!
//! That one `pub(crate)` is the whole reason reaching the deployed circuits
//! would otherwise mean letting Cargo rewrite a third party's dependency (a
//! `[patch.crates-io]` section over a vendored copy). This crate is the three
//! hundred lines that make that unnecessary: it produces the same
//! `Preprocessed`, and hands it to whatever prover we choose.
//!
//! # Contract
//!
//! Semantic agreement with upstream's `preprocess`, not byte-identity — a
//! witness is either satisfying or it is not, and the in-circuit builder
//! decides. Two detectors, both in `tests/`:
//!
//! * **C11** — for any `(IrSource, ProofPreimage)`, our `pi_skips` and our
//!   accept/reject verdict equal upstream's, observed through the public
//!   `Zkir::check`, which runs upstream's `preprocess` internally.
//! * **C10** — a proof made from *our* witness through the existing prover
//!   verifies. If `memory` disagreed with the in-circuit builder anywhere,
//!   synthesis would fail a constraint before a proof was ever emitted.
//!
//! The body below is a transcription of `ir_vm.rs:213-509` (midnight-zkir
//! 2.1.0) with upstream's error messages, so that a divergence in a failing
//! case is diffable as text, except that a message never carries a witness or
//! field value (see [`Error`]). Every cryptographic operation is a call into
//! `midnight-transient-crypto` / `midnight-base-crypto` — the same published
//! functions upstream calls. Nothing here reimplements Poseidon.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::cmp::Ordering;

use midnight_base_crypto::{fab::Alignment, hash::persistent_hash, repr::BinaryHashRepr};
use midnight_transient_crypto::{
    curve::{EmbeddedGroupAffine, Fr, FR_BITS, FR_BYTES_STORED},
    fab::{AlignmentExt, ValueReprAlignedValue},
    hash::{hash_to_curve, transient_commit, transient_hash},
    proofs::ProofPreimage,
    repr::FieldRepr,
};
/// Legacy 0.7-line witness retained by ZKIR 2.2.
pub use midnight_zkir::ir_v1::V1Preprocessed as Preprocessed;
pub use midnight_zkir::{Instruction, IrSource};

/// Why a run was rejected.
///
/// The message text is upstream's, so that a case where we reject and upstream
/// does not — or the reverse — reads as a diff of two strings, with one
/// difference: upstream prints the offending field elements, and a witness
/// must not reach a host's error log, so every such value is replaced by
/// `<redacted>`. What remains is the name of the failed check and numbers that
/// come from the program itself (an instruction operand, a bit width, a
/// transcript position), never anything derived from the private input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

macro_rules! bail {
    ($($arg:tt)*) => { return Err(Error(format!($($arg)*))) };
}
macro_rules! err {
    ($($arg:tt)*) => { Error(format!($($arg)*)) };
}

type Result<T> = std::result::Result<T, Error>;

/// What stands where upstream's message prints a field element.
const REDACTED: &str = "<redacted>";

static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many times [`preprocess`] has been entered in this process. A
/// program's run is the whole witness of a proof — hashes, curve
/// multiplications — and a transaction used to make three of each; the
/// count is what a test holds "one a proof" against.
pub fn runs() -> u64 {
    RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Run `ir` on `preimage` and produce the witness.
///
/// Equivalent to upstream's `IrSource::preprocess`. Fails exactly where it
/// would: an unsatisfied constraint, a transcript consumed at the wrong rate,
/// a public input that does not match the statement, a communications
/// commitment that does not open.
pub fn preprocess(ir: &IrSource, preimage: &ProofPreimage) -> Result<Preprocessed> {
    RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if preimage.inputs.len() != ir.num_inputs as usize {
        bail!(
            "Expected {} inputs, received {}",
            ir.num_inputs,
            preimage.inputs.len()
        );
    }
    let mut memory: Vec<Fr> = preimage.inputs.clone();
    let mut pis = vec![preimage.binding_input];
    if ir.do_communications_commitment {
        pis.push(
            preimage
                .communications_commitment
                .ok_or(err!("Expected communications commitment"))?
                .0,
        );
    }
    let mut pi_skips = Vec::new();
    let mut public_transcript_inputs_idx: usize = 0;
    let mut public_transcript_outputs_idx: usize = 0;
    let mut private_transcript_outputs_idx: usize = 0;
    let mut outputs = Vec::new();

    let idx = |memory: &[Fr], i: u32| -> Result<Fr> {
        memory
            .get(i as usize)
            .copied()
            .ok_or(err!("index out of bounds: {i}"))
    };
    let idx_bool = |memory: &[Fr], i: u32| -> Result<bool> {
        idx(memory, i).and_then(|val| {
            if val == Fr::from(0u64) {
                Ok(false)
            } else if val == Fr::from(1u64) {
                Ok(true)
            } else {
                bail!("Expected boolean, found: {REDACTED}");
            }
        })
    };
    let idx_point = |memory: &[Fr], x: u32, y: u32| -> Result<EmbeddedGroupAffine> {
        let x = idx(memory, x)?;
        let y = idx(memory, y)?;
        EmbeddedGroupAffine::new(x, y).ok_or(err!(
            "Elliptic curve point not on curve: ({REDACTED}, {REDACTED})"
        ))
    };
    let idx_bits = |memory: &[Fr], i: u32, constrain: Option<u32>| -> Result<Vec<bool>> {
        idx(memory, i).and_then(|val| {
            let mut bits = val
                .0
                .to_bytes_le()
                .into_iter()
                .flat_map(|byte| {
                    [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]
                        .into_iter()
                        .map(move |mask| byte & mask != 0)
                })
                .collect::<Vec<_>>();
            if let Some(n) = constrain {
                if n as usize >= FR_BITS {
                    bail!("Excessive bit bound");
                }
                if bits[n as usize..].iter().any(|b| *b) {
                    bail!("Bit bound failed: {REDACTED} is not {n}-bit");
                }
                bits.truncate(n as usize);
            }
            Ok(bits)
        })
    };
    let from_point = |p: EmbeddedGroupAffine| -> [Fr; 2] {
        [
            p.x().unwrap_or(Fr::from(0u64)),
            p.y().unwrap_or(Fr::from(0u64)),
        ]
    };
    fn from_bits<I: DoubleEndedIterator<Item = bool>>(bits: I) -> Fr {
        bits.rev().fold(Fr::from(0u64), |acc, bit| {
            acc * Fr::from(2u64) + Fr::from(bit)
        })
    }

    for (step, ins) in ir.instructions.iter().enumerate() {
        if step % 256 == 0 {
            pnp_accel_core::execution::checkpoint();
        }
        match ins {
            Instruction::Add { a, b } => memory.push(idx(&memory, *a)? + idx(&memory, *b)?),
            Instruction::Mul { a, b } => memory.push(idx(&memory, *a)? * idx(&memory, *b)?),
            Instruction::Neg { a } => memory.push(-idx(&memory, *a)?),
            Instruction::Not { a } => memory.push(Fr::from(!idx_bool(&memory, *a)?)),
            Instruction::ConstrainEq { a, b } => {
                if idx(&memory, *a)? != idx(&memory, *b)? {
                    bail!("Failed equality constraint: {REDACTED} != {REDACTED}");
                }
            }
            Instruction::CondSelect { bit, a, b } => {
                let (bit, a, b) = (
                    idx_bool(&memory, *bit)?,
                    idx(&memory, *a)?,
                    idx(&memory, *b)?,
                );
                memory.push(if bit { a } else { b })
            }
            Instruction::Assert { cond } => {
                if !idx_bool(&memory, *cond)? {
                    bail!("Failed direct assertion");
                }
            }
            Instruction::TestEq { a, b } => {
                memory.push(Fr::from(idx(&memory, *a)? == idx(&memory, *b)?))
            }
            Instruction::PublicInput { guard } => {
                let val = match guard {
                    Some(guard) if !idx_bool(&memory, *guard)? => Fr::from(0u64),
                    _ => {
                        public_transcript_outputs_idx += 1;
                        preimage
                            .public_transcript_outputs
                            .get(public_transcript_outputs_idx - 1)
                            .copied()
                            .ok_or(err!("Ran out of public transcript outputs"))?
                    }
                };
                memory.push(val);
            }
            Instruction::DeclarePubInput { var } => {
                pis.push(idx(&memory, *var)?);
                public_transcript_inputs_idx += 1;
            }
            Instruction::PrivateInput { guard } => match guard {
                Some(guard) if !idx_bool(&memory, *guard)? => memory.push(Fr::from(0u64)),
                _ => {
                    memory.push(
                        preimage
                            .private_transcript
                            .get(private_transcript_outputs_idx)
                            .copied()
                            .ok_or(err!("Ran out of private transcript outputs"))?,
                    );
                    private_transcript_outputs_idx += 1;
                }
            },
            Instruction::Copy { var } => memory.push(idx(&memory, *var)?),
            Instruction::ConstrainToBoolean { var } => drop(idx_bool(&memory, *var)?),
            Instruction::ConstrainBits { var, bits } => drop(idx_bits(&memory, *var, Some(*bits))?),
            Instruction::DivModPowerOfTwo { var, bits } => {
                if *bits as usize > FR_BYTES_STORED * 8 {
                    bail!("Excessive bit count");
                }
                let var_bits = idx_bits(&memory, *var, None)?;
                memory.push(from_bits(var_bits[*bits as usize..].iter().copied()));
                memory.push(from_bits(var_bits[..*bits as usize].iter().copied()));
            }
            Instruction::ReconstituteField {
                divisor,
                modulus,
                bits,
            } => {
                if *bits as usize > FR_BYTES_STORED * 8 {
                    bail!("Excessive bit count");
                }
                let fr_max = -Fr::from(1u64);
                let max_bits = idx_bits(&[fr_max], 0, None)?;
                let modulus_bits = idx_bits(&memory, *modulus, Some(*bits))?;
                let divisor_bits = idx_bits(&memory, *divisor, Some(FR_BITS as u32 - *bits))?;
                let cmp = modulus_bits
                    .iter()
                    .chain(divisor_bits.iter())
                    .rev()
                    .zip(max_bits[..FR_BITS].iter().rev())
                    .map(|(ab, max)| ab.cmp(max))
                    .fold(
                        Ordering::Equal,
                        |prefix, local| {
                            if prefix.is_eq() {
                                local
                            } else {
                                prefix
                            }
                        },
                    );
                if cmp.is_gt() {
                    bail!("Reconstituted element overflows field");
                }
                let power = (0..*bits).fold(Fr::from(1u64), |acc, _| Fr::from(2u64) * acc);
                memory.push(power * idx(&memory, *divisor)? + idx(&memory, *modulus)?);
            }
            Instruction::LessThan { a, b, bits } => memory.push(Fr::from(
                from_bits(idx_bits(&memory, *a, Some(*bits))?.into_iter())
                    < from_bits(idx_bits(&memory, *b, Some(*bits))?.into_iter()),
            )),
            Instruction::TransientHash { inputs } => memory.push(transient_hash(
                &inputs
                    .iter()
                    .map(|i| idx(&memory, *i))
                    .collect::<Result<Vec<_>>>()?,
            )),
            Instruction::PersistentHash { alignment, inputs } => {
                let inputs = inputs
                    .iter()
                    .map(|i| idx(&memory, *i))
                    .collect::<Result<Vec<_>>>()?;
                let value = Alignment::parse_field_repr(alignment, &inputs).ok_or_else(|| {
                    err!("Inputs did not match alignment (inputs: {REDACTED}, alignment: {alignment:?})")
                })?;
                let mut repr = Vec::new();
                ValueReprAlignedValue(value).binary_repr(&mut repr);
                let hash = persistent_hash(&repr);
                memory.extend(hash.field_vec());
            }
            Instruction::PiSkip { guard, count } => match guard {
                Some(guard) if !idx_bool(&memory, *guard)? => {
                    pi_skips.push(Some(*count as usize));
                    public_transcript_inputs_idx -= *count as usize;
                }
                _ => {
                    pi_skips.push(None);
                    for i in 0..(*count as usize) {
                        let idx = public_transcript_inputs_idx - *count as usize + i;
                        let expected = preimage.public_transcript_inputs.get(idx).copied();
                        let computed = Some(pis[pis.len() - *count as usize + i]);
                        if expected != computed {
                            bail!(
                                "Public transcript input mismatch for input {idx}; expected: {REDACTED}, computed: {REDACTED}"
                            );
                        }
                    }
                }
            },
            Instruction::LoadImm { imm } => memory.push(
                Fr::from_le_bytes(&imm.as_le_bytes())
                    .expect("the two BLS scalar representations agree"),
            ),
            Instruction::Output { var } => outputs.push(idx(&memory, *var)?),
            Instruction::EcAdd { a_x, a_y, b_x, b_y } => memory.extend(from_point(
                idx_point(&memory, *a_x, *a_y)? + idx_point(&memory, *b_x, *b_y)?,
            )),
            Instruction::HashToCurve { inputs } => {
                let inputs = inputs
                    .iter()
                    .map(|var| idx(&memory, *var))
                    .collect::<Result<Vec<_>>>()?;
                memory.extend(from_point(hash_to_curve(&inputs)))
            }
            Instruction::EcMul { a_x, a_y, scalar } => memory.extend(from_point(
                idx_point(&memory, *a_x, *a_y)? * idx(&memory, *scalar)?,
            )),
            Instruction::EcMulGenerator { scalar } => memory.extend(from_point(
                EmbeddedGroupAffine::generator() * idx(&memory, *scalar)?,
            )),
        }
    }

    if preimage.public_transcript_inputs.len() != public_transcript_inputs_idx
        || preimage.public_transcript_outputs.len() != public_transcript_outputs_idx
        || preimage.private_transcript.len() != private_transcript_outputs_idx
    {
        bail!("Transcripts not fully consumed");
    }
    if ir.do_communications_commitment {
        let comm_comm = preimage
            .communications_commitment
            .ok_or(err!("Expected communications randomness"))?;
        let mut comm_comm_inputs: Vec<Fr> = Vec::new();
        comm_comm_inputs.extend(preimage.inputs.iter());
        comm_comm_inputs.extend(outputs.iter());
        if comm_comm.0 != transient_commit(&comm_comm_inputs[..], comm_comm.1) {
            bail!("Communications commitment mismatch");
        }
    }
    Ok(Preprocessed {
        memory: memory.into_iter().map(|x| x.0).collect(),
        pis: pis.into_iter().map(|x| x.0).collect(),
        pi_skips,
        binding_input: preimage.binding_input.0,
        comm_comm: preimage
            .communications_commitment
            .map(|(comm, rand)| (comm.0, rand.0)),
    })
}
