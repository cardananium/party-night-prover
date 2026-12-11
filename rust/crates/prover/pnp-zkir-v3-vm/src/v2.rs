// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapted from midnight-zkir 2.2.0 (src/ir_vm.rs), Apache-2.0,
// https://github.com/midnightntwrk/midnight-ledger. Modified: retargeted to the
// transient-crypto 3 helpers and the 0.8 proving line, with the witness handed to
// this repository's prover. The cryptographic operations remain calls to the
// published upstream helpers. See NOTICE.

//! ZKIR 2 on the current 0.8 proving line.
//!
//! ZKIR 2.2 minor version V2 selects this scalar/witness/relation family;
//! older minor versions retain their separate 0.7 path. Crypto operations
//! call the same published transient-crypto 3 helpers as upstream.
//! Public errors never include witness values or transcript contents.

use std::cmp::Ordering;

use midnight_base_crypto_v3::{fab::Alignment, hash::persistent_hash, repr::BinaryHashRepr};
use midnight_transient_crypto_v3::{
    curve::{EmbeddedGroupAffine, Fr, FR_BITS, FR_BYTES_STORED},
    fab::{AlignmentExt, ValueReprAlignedValue},
    hash::{hash_to_curve, transient_commit, transient_hash},
    proofs::ProofPreimage,
    repr::FieldRepr,
};
pub use midnight_zkir_v2::{Instruction, IrSource, Preprocessed};

/// Why a run was rejected.
///
/// The message text is upstream's, verbatim, so that a case where we reject
/// and upstream does not — or the reverse — reads as a diff of two strings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Error(String);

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

/// Run `ir` on `preimage` and produce the witness.
///
/// Equivalent to upstream's `IrSource::preprocess`. Fails exactly where it
/// would: an unsatisfied constraint, a transcript consumed at the wrong rate,
/// a public input that does not match the statement, a communications
/// commitment that does not open.
pub fn preprocess(ir: &IrSource, preimage: &ProofPreimage) -> anyhow::Result<Preprocessed> {
    run(ir, preimage).map_err(|_| anyhow::anyhow!("ZKIR v2 witness rejected"))
}

fn run(ir: &IrSource, preimage: &ProofPreimage) -> Result<Preprocessed> {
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
                bail!("Expected boolean, found: {val:?}");
            }
        })
    };
    let idx_point = |memory: &[Fr], x: u32, y: u32| -> Result<EmbeddedGroupAffine> {
        let x = idx(memory, x)?;
        let y = idx(memory, y)?;
        EmbeddedGroupAffine::new(x, y)
            .ok_or(err!("Elliptic curve point not on curve: ({x:?}, {y:?})"))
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
                    bail!("Bit bound failed: {val:?} is not {n}-bit");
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
                    bail!(
                        "Failed equality constraint: {:?} != {:?}",
                        idx(&memory, *a)?,
                        idx(&memory, *b)?
                    );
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
                if *bits as usize >= FR_BITS {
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
                    err!("Inputs did not match alignment (inputs: {inputs:?}, alignment: {alignment:?})")
                })?;
                let mut repr = Vec::new();
                ValueReprAlignedValue(value).binary_repr(&mut repr);
                let hash = persistent_hash(&repr);
                memory.extend(hash.field_vec());
            }
            Instruction::PiSkip { guard, count } => match guard {
                Some(guard) if !idx_bool(&memory, *guard)? => {
                    pi_skips.push(Some(*count as usize));
                    public_transcript_inputs_idx = public_transcript_inputs_idx
                        .checked_sub(*count as usize)
                        .ok_or(err!("PiSkip exceeds declared inputs"))?;
                }
                _ => {
                    pi_skips.push(None);
                    for i in 0..(*count as usize) {
                        let idx = public_transcript_inputs_idx
                            .checked_sub(*count as usize)
                            .ok_or(err!("PiSkip exceeds declared inputs"))?
                            + i;
                        let pi = pis
                            .len()
                            .checked_sub(*count as usize)
                            .ok_or(err!("PiSkip exceeds public inputs"))?
                            + i;
                        let expected = preimage.public_transcript_inputs.get(idx).copied();
                        let computed = Some(pis[pi]);
                        if expected != computed {
                            bail!(
                                "Public transcript input mismatch for input {idx}; expected: {expected:?}, computed: {computed:?}"
                            );
                        }
                    }
                }
            },
            Instruction::LoadImm { imm } => memory.push(*imm),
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
