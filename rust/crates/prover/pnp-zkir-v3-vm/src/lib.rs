// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapted from midnight-zkir 3.2.0 (src/ir_vm.rs), Apache-2.0,
// https://github.com/midnightntwrk/midnight-zkir. Modified: the out-of-circuit
// interpreter is re-expressed as a public adapter that hands the witness to this
// repository's prover; witness-bearing tracing is dropped, public errors carry no
// field values, and a preflight bounds witness allocations (allocation.rs, our
// own code). The arithmetic and cryptography remain calls to the published
// upstream helpers. See NOTICE.

//! Witness preprocessing for the 0.8 proof line: the out-of-circuit run of a
//! ZKIR 3 program, and of ZKIR 2 at its newest minor version in `v2`.
//!
//! Upstream's out-of-circuit interpreter is crate-private, whereas its typed
//! values, instruction helpers, in-circuit relation and `Preprocessed` witness
//! are public. This adapter mirrors the published interpreter and passes the
//! witness to `pnp_prover::v2`, without patching or replacing Midnight crates.
//! No witness-bearing tracing from upstream is retained, and public errors
//! contain no field values. Differential tests compare verdicts and skips;
//! independent proof verification checks the witness against the relation.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod allocation;
/// ZKIR 2.2 witness preprocessing on the current 0.8 proving line.
pub mod v2;

use anyhow::{anyhow, bail, Result};
use group::Group;
use midnight_base_crypto_v3::repr::BinaryHashRepr;
use midnight_curves::{curve25519, k256, p256, Fr as JubjubFr, JubjubSubgroup};
use midnight_transient_crypto_v3::{
    curve::{Fr, FR_BITS, FR_BYTES_STORED},
    fab::{AlignmentExt, ValueReprAlignedValue},
    hash::{hash_to_curve, transient_commit, transient_hash},
    proofs::ProofPreimage,
};
use midnight_zkir_v3::{
    ir::Operand,
    ir_instructions::{
        add::add_offcircuit,
        constrain_eq::constrain_eq_offcircuit,
        ec_mul::ec_mul_offcircuit,
        encode::{decode_offcircuit, encode_offcircuit, native_to_jubjub_scalar},
        eq::test_eq_offcircuit,
        from_bytes::from_bytes_offcircuit,
        from_coordinates::from_coordinates_offcircuit,
        into_coordinates::into_coordinates_offcircuit,
        inv::inv_offcircuit,
        mul::mul_offcircuit,
        neg::neg_offcircuit,
        select::select_offcircuit,
        to_bytes::to_bytes_offcircuit,
    },
    ir_types::{IrType, IrValue, MAX_BYTES_LEN},
};
pub use midnight_zkir_v3::{Identifier, Instruction, IrSource, Preprocessed};
use sha2_v3::{Sha256, Sha512};
use sha3::{Digest, Keccak256};
use std::{cmp::Ordering, collections::HashMap};
use Instruction as I;

// ZKIR v3's canonical Bytes encoding packs at most 31 bytes per BLS scalar.
const BYTES_PER_FIELD_ELEMENT: usize = 31;

#[derive(serde::Deserialize)]
struct Input {
    name: Identifier,
    #[serde(rename = "type")]
    val_t: IrType,
}

/// Decode the witness and check the statement. Errors are deliberately opaque:
/// an unsatisfied witness must not leak its values through a host's exception log.
pub fn preprocess(ir: &IrSource, preimage: &ProofPreimage) -> Result<Preprocessed> {
    run(ir, preimage).map_err(|_| anyhow!("ZKIR v3 witness rejected"))
}

fn run(ir: &IrSource, preimage: &ProofPreimage) -> Result<Preprocessed> {
    // `TypedIdentifier` exposes serde but keeps its fields private. Project
    // only the circuit's PUBLIC input names/types, never the private witness.
    let typed_inputs: Vec<Input> = serde_json::from_value(serde_json::to_value(&ir.inputs)?)?;
    allocation::preflight(ir, &typed_inputs, preimage)?;
    let mut memory: HashMap<Identifier, IrValue> = HashMap::new();

    let mut idx = 0;
    for input_id in typed_inputs.iter() {
        let w = input_id.val_t.encoded_len();
        if idx + w > preimage.inputs.len() {
            bail!(
                "Not enough raw inputs: ran out at index {} while decoding {:?}",
                idx,
                input_id.name
            );
        }
        let value = decode_offcircuit(&preimage.inputs[idx..idx + w], &input_id.val_t)?;
        memory.insert(input_id.name.clone(), value);
        idx += w;
    }
    if idx != preimage.inputs.len() {
        bail!(
            "Expected {} raw inputs, received {}",
            idx,
            preimage.inputs.len()
        );
    }

    let mut pis = vec![preimage.binding_input];
    if ir.do_communications_commitment {
        pis.push(
            preimage
                .communications_commitment
                .ok_or_else(|| anyhow!("Expected communications commitment"))?
                .0,
        );
    }
    let mut pi_skips = Vec::new();
    let mut public_transcript_inputs_idx: usize = 0;
    let mut public_transcript_outputs_idx: usize = 0;
    let mut private_transcript_outputs_idx: usize = 0;
    let mut outputs = Vec::new();
    let idx = |memory: &HashMap<Identifier, IrValue>, id: &Identifier| {
        memory
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow!("variable not found: {:?}", id))
    };
    let resolve_operand = |memory: &HashMap<Identifier, IrValue>, operand: &Operand| match operand {
        Operand::Variable(id) => idx(memory, id),
        Operand::Immediate(imm) => Ok(IrValue::Native(*imm)),
    };
    let resolve_operand_bool = |memory: &HashMap<Identifier, IrValue>, operand: &Operand| {
        resolve_operand(memory, operand).and_then(|val| {
            let val: Fr = val.try_into()?;
            if val == 0.into() {
                Ok(false)
            } else if val == 1.into() {
                Ok(true)
            } else {
                bail!("Expected boolean, found: {val:?}");
            }
        })
    };

    let resolve_bool_list = |memory: &HashMap<Identifier, IrValue>,
                             operands: &[Operand]|
     -> Result<Vec<bool>, anyhow::Error> {
        if operands.is_empty() {
            bail!("Boolean gate requires at least one input");
        }
        operands
            .iter()
            .map(|op| {
                let val = resolve_operand(memory, op)?;
                let t = val.value_type();
                bool::try_from(val)
                    .map_err(|_| anyhow!("Boolean gate expects Bool inputs, found {t:?}"))
            })
            .collect()
    };

    let resolve_operand_bits =
        |memory: &HashMap<Identifier, IrValue>, operand: &Operand, constrain: Option<u32>| {
            resolve_operand(memory, operand).and_then(|val| {
                let val: Fr = val.try_into()?;
                let mut bits = val
                    .0
                    .to_bytes_le()
                    .into_iter()
                    .flat_map(|byte| {
                        [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]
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

    fn from_bits<I: DoubleEndedIterator<Item = bool>>(bits: I) -> Fr {
        bits.rev()
            .fold(0.into(), |acc, bit| acc * 2.into() + bit.into())
    }
    for (step, ins) in ir.instructions.iter().enumerate() {
        if step % 256 == 0 {
            pnp_accel_core::execution::checkpoint();
        }

        match ins {
            I::Encode { input, outputs } => {
                let val = resolve_operand(&memory, input)?;
                let encoded = encode_offcircuit(&val);
                if encoded.len() != outputs.len() {
                    return Err(anyhow::Error::msg(format!(
                        "Unexpected output length of encode instruction: {:?}",
                        val.value_type()
                    )));
                }
                for (out_id, enc_val) in outputs.iter().zip(encoded) {
                    memory.insert(out_id.clone(), enc_val);
                }
            }
            I::Add { a, b, output } => {
                let a = resolve_operand(&memory, a)?;
                let b = resolve_operand(&memory, b)?;
                let result = add_offcircuit(&a, &b)?;
                memory.insert(output.clone(), result);
            }
            I::Mul { a, b, output } => {
                let a = resolve_operand(&memory, a)?;
                let b = resolve_operand(&memory, b)?;
                let result = mul_offcircuit(&a, &b)?;
                memory.insert(output.clone(), result);
            }
            I::Neg { a, output } => {
                let a = resolve_operand(&memory, a)?;
                let result = neg_offcircuit(&a)?;
                memory.insert(output.clone(), result);
            }
            I::Inv { a, output } => {
                let a = resolve_operand(&memory, a)?;
                let result = inv_offcircuit(&a)?;
                memory.insert(output.clone(), result);
            }
            I::Not { a, output } => {
                let result = IrValue::Native((!resolve_operand_bool(&memory, a)?).into());
                memory.insert(output.clone(), result);
            }
            I::And { inputs, output } => {
                let result = resolve_bool_list(&memory, inputs)?.into_iter().all(|b| b);
                memory.insert(output.clone(), IrValue::Bool(result));
            }
            I::Or { inputs, output } => {
                let result = resolve_bool_list(&memory, inputs)?.into_iter().any(|b| b);
                memory.insert(output.clone(), IrValue::Bool(result));
            }
            I::Xor { inputs, output } => {
                let result = resolve_bool_list(&memory, inputs)?
                    .into_iter()
                    .fold(false, |acc, b| acc ^ b);
                memory.insert(output.clone(), IrValue::Bool(result));
            }
            I::ConstrainEq { a, b } => {
                let a = resolve_operand(&memory, a)?;
                let b = resolve_operand(&memory, b)?;
                constrain_eq_offcircuit(&a, &b)?;
            }
            I::CondSelect { bit, a, b, output } => {
                let bit_val = resolve_operand_bool(&memory, bit)?;
                let a_val = resolve_operand(&memory, a)?;
                let b_val = resolve_operand(&memory, b)?;
                memory.insert(output.clone(), select_offcircuit(bit_val, &a_val, &b_val)?);
            }
            I::Assert { cond } => {
                if !resolve_operand_bool(&memory, cond)? {
                    bail!("Failed direct assertion");
                }
            }
            I::TestEq { a, b, output } => {
                let a = resolve_operand(&memory, a)?;
                let b = resolve_operand(&memory, b)?;
                let result = test_eq_offcircuit(&a, &b)?;
                memory.insert(output.clone(), IrValue::Native(result.into()));
            }
            I::PublicInput {
                guard,
                val_t,
                output,
            } => {
                let val = match guard {
                    Some(guard) if !resolve_operand_bool(&memory, guard)? => default_value(val_t),
                    _ => {
                        let w = val_t.encoded_len();
                        let raw_outputs = preimage
                            .public_transcript_outputs
                            .get(public_transcript_outputs_idx..public_transcript_outputs_idx + w)
                            .ok_or_else(|| anyhow!("Ran out of public transcript outputs"))?;
                        public_transcript_outputs_idx += w;
                        decode_offcircuit(raw_outputs, val_t)?
                    }
                };
                memory.insert(output.clone(), val);
            }
            I::PrivateInput {
                guard,
                val_t,
                output,
            } => {
                let val = match guard {
                    Some(guard) if !resolve_operand_bool(&memory, guard)? => default_value(val_t),
                    _ => {
                        let w = val_t.encoded_len();
                        let raw_outputs = preimage
                            .private_transcript
                            .get(private_transcript_outputs_idx..private_transcript_outputs_idx + w)
                            .ok_or_else(|| anyhow!("Ran out of private transcript outputs"))?;
                        private_transcript_outputs_idx += w;
                        decode_offcircuit(raw_outputs, val_t)?
                    }
                };
                memory.insert(output.clone(), val);
            }
            I::Copy { val, output } => {
                let val = resolve_operand(&memory, val)?;
                memory.insert(output.clone(), val);
            }
            I::ConstrainToBoolean { val } => drop(resolve_operand_bool(&memory, val)?),
            I::ConstrainBits { val, bits } => {
                drop(resolve_operand_bits(&memory, val, Some(*bits))?)
            }
            I::DivModPowerOfTwo { val, bits, outputs } => {
                if outputs.len() != 2 {
                    bail!("DivModPowerOfTwo requires exactly 2 outputs");
                }
                if *bits as usize > FR_BYTES_STORED * 8 {
                    bail!("Excessive bit count");
                }
                let val_bits = resolve_operand_bits(&memory, val, None)?;
                memory.insert(
                    outputs[0].clone(),
                    IrValue::Native(from_bits(val_bits[*bits as usize..].iter().copied())),
                );
                memory.insert(
                    outputs[1].clone(),
                    IrValue::Native(from_bits(val_bits[..*bits as usize].iter().copied())),
                );
            }
            I::ReconstituteField {
                divisor,
                modulus,
                bits,
                output,
            } => {
                // The modulus and divisor bounds below must both fit inside
                // the native scalar. Reject invalid IR before subtracting.
                if *bits as usize >= FR_BITS {
                    bail!("Excessive bit count");
                }
                let fr_max = Fr::from(-1);
                let max_bits: Vec<bool> = fr_max
                    .0
                    .to_bytes_le()
                    .into_iter()
                    .flat_map(|byte| {
                        [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]
                            .into_iter()
                            .map(move |mask| byte & mask != 0)
                    })
                    .collect();
                let modulus_bits = resolve_operand_bits(&memory, modulus, Some(*bits))?;
                let divisor_bits =
                    resolve_operand_bits(&memory, divisor, Some(FR_BITS as u32 - *bits))?;
                let cmp = modulus_bits
                    .iter()
                    .chain(divisor_bits.iter())
                    .rev()
                    .zip(max_bits[..FR_BITS].iter().rev())
                    .map(|(ab, max)| ab.cmp(max))
                    .fold(
                        Ordering::Equal,
                        |prefix, local| if prefix.is_eq() { local } else { prefix },
                    );
                if cmp.is_gt() {
                    bail!("Reconstituted element overflows field");
                }
                let power = (0..*bits).fold(Fr::from(1), |acc, _| Fr::from(2) * acc);
                let modulus: Fr = resolve_operand(&memory, modulus)?.try_into()?;
                let divisor: Fr = resolve_operand(&memory, divisor)?.try_into()?;
                let result = IrValue::Native(power * divisor + modulus);
                memory.insert(output.clone(), result);
            }
            I::LessThan { a, b, bits, output } => {
                let result =
                    (from_bits(resolve_operand_bits(&memory, a, Some(*bits))?.into_iter())
                        < from_bits(resolve_operand_bits(&memory, b, Some(*bits))?.into_iter()))
                    .into();
                memory.insert(output.clone(), IrValue::Native(result));
            }
            I::JubjubScalarFromNative { native, output } => {
                let x: Fr = resolve_operand(&memory, native)?.try_into()?;
                let s = native_to_jubjub_scalar(&x);
                memory.insert(output.clone(), IrValue::JubjubScalar(s));
            }
            I::TransientHash { inputs, output } => {
                let result = transient_hash(
                    &inputs
                        .iter()
                        .map(|i| resolve_operand(&memory, i))
                        .map(|r| r.and_then(|v| v.try_into()))
                        .collect::<Result<Vec<Fr>, _>>()?,
                );
                memory.insert(output.clone(), IrValue::Native(result));
            }
            I::PersistentHash {
                alignment,
                inputs,
                output,
            }
            | I::Keccak256 {
                alignment,
                inputs,
                output,
            }
            | I::Sha512 {
                alignment,
                inputs,
                output,
            } => {
                let inputs = inputs
                    .iter()
                    .map(|i| resolve_operand(&memory, i))
                    .map(|r| r.and_then(|v| v.try_into()))
                    .collect::<Result<Vec<_>, _>>()?;
                let value = alignment.parse_field_repr(&inputs).ok_or_else(|| {
                    anyhow!("Inputs did not match alignment (inputs: {inputs:?}, alignment: {alignment:?})")
                })?;
                let mut repr = Vec::new();
                ValueReprAlignedValue(value).binary_repr(&mut repr);

                let hash_output: Vec<u8> = match ins {
                    I::PersistentHash { .. } => Sha256::digest(&repr).to_vec(),
                    I::Keccak256 { .. } => Keccak256::digest(&repr).to_vec(),
                    I::Sha512 { .. } => Sha512::digest(&repr).to_vec(),
                    _ => unreachable!(),
                };
                memory.insert(output.clone(), IrValue::Bytes(hash_output));
            }
            I::Impact { guard, inputs } => {
                let count = inputs.len();
                if !resolve_operand_bool(&memory, guard)? {
                    // A guarded-off impact contributes zeroed public inputs,
                    // matching the in-circuit `select(guard, x, 0)` of the
                    // `synthesize` run, and is recorded as skipped.
                    for _ in inputs {
                        pis.push(0.into());
                    }
                    pi_skips.push(Some(count));
                } else {
                    for input in inputs {
                        let x: Fr = resolve_operand(&memory, input)?.try_into()?;
                        pis.push(x);
                        public_transcript_inputs_idx += 1;
                    }
                    pi_skips.push(None);
                    for i in 0..count {
                        let idx = public_transcript_inputs_idx - count + i;
                        let expected = preimage.public_transcript_inputs.get(idx).copied();
                        let computed = Some(pis[pis.len() - count + i]);
                        if expected != computed {
                            bail!(
                                "Public transcript input mismatch for input {idx}; expected: {expected:?}, computed: {computed:?}"
                            );
                        }
                    }
                }
            }
            I::HashToCurve { inputs, output } => {
                let inputs = inputs
                    .iter()
                    .map(|var| resolve_operand(&memory, var))
                    .map(|r| r.and_then(|v| v.try_into()))
                    .collect::<Result<Vec<Fr>, _>>()?;
                let point = hash_to_curve(&inputs);
                memory.insert(output.clone(), IrValue::JubjubPoint(point.0));
            }
            I::EcMul { a, scalar, output } => {
                let p = resolve_operand(&memory, a)?;
                let s = resolve_operand(&memory, scalar)?;
                let r = ec_mul_offcircuit(&p, &s)?;
                memory.insert(output.clone(), r);
            }
            I::EcMulGenerator { scalar, output } => {
                let s = resolve_operand(&memory, scalar)?;
                let p = match s.value_type() {
                    IrType::JubjubScalar => IrValue::JubjubPoint(JubjubSubgroup::generator()),
                    IrType::Secp256k1Scalar => IrValue::Secp256k1Point(k256::K256::generator()),
                    IrType::Secp256r1Scalar => IrValue::Secp256r1Point(p256::P256::generator()),
                    IrType::Curve25519Scalar => {
                        IrValue::Curve25519Point(curve25519::Curve25519Subgroup::generator())
                    }
                    t => bail!("Unsupported EcMulGenerator for scalar of type {t:?}"),
                };
                let r = ec_mul_offcircuit(&p, &s)?;
                memory.insert(output.clone(), r);
            }
            I::IntoCoordinates { point, outputs } => {
                let p = resolve_operand(&memory, point)?;
                let coordinates = into_coordinates_offcircuit(&p)?;
                memory.insert(outputs.0.clone(), coordinates.0);
                memory.insert(outputs.1.clone(), coordinates.1);
            }
            I::FromCoordinates { inputs, output } => {
                let x = resolve_operand(&memory, &inputs.0)?;
                let y = resolve_operand(&memory, &inputs.1)?;
                let p = from_coordinates_offcircuit(&x, &y)?;
                memory.insert(output.clone(), p);
            }
            I::ToBytes { input, output } => {
                let x = resolve_operand(&memory, input)?;
                let bytes = to_bytes_offcircuit(&x)?;
                memory.insert(output.clone(), bytes);
            }
            I::IntoBytes32 { input, output } => {
                // The deprecated `IntoBytes32` instruction is fixed-size:
                // its output is a `Bytes(32)`.
                let x = resolve_operand(&memory, input)?;
                let bytes = ir_value_to_bytes32(to_bytes_offcircuit(&x)?)?;
                memory.insert(output.clone(), IrValue::Bytes(bytes.to_vec()));
            }
            I::FromBytes {
                val_t,
                bytes,
                output,
            } => {
                let bytes: Vec<u8> = resolve_operand(&memory, bytes)?.try_into()?;
                let x = from_bytes_offcircuit(val_t, &bytes)?;
                memory.insert(output.clone(), x);
            }
            I::FromBytes32 {
                val_t,
                bytes,
                output,
            } => {
                // The deprecated `FromBytes32` instruction is fixed-size:
                // it only accepts a `Bytes(32)` input.
                let bytes = ir_value_to_bytes32(resolve_operand(&memory, bytes)?)?;
                let x = from_bytes_offcircuit(val_t, &bytes)?;
                memory.insert(output.clone(), x);
            }
            I::Reverse { bytes, output } | I::ReverseBytes { bytes, output } => {
                // The deprecated `ReverseBytes` instruction is the ZKIR 3.0
                // name of `Reverse` and behaves identically.
                let bytes = resolve_operand(&memory, bytes)?;
                let mut bytes: Vec<u8> = bytes.try_into()?;
                bytes.reverse();
                memory.insert(output.clone(), IrValue::Bytes(bytes));
            }
            I::Slice {
                bytes,
                start,
                len,
                output,
            } => {
                let bs: Vec<u8> = resolve_operand(&memory, bytes)?.try_into()?;
                let (s, l) = (*start as usize, *len as usize);
                if l == 0 {
                    bail!("slice length must be at least 1");
                }
                let end = s
                    .checked_add(l)
                    .filter(|end| *end <= bs.len())
                    .ok_or_else(|| {
                        anyhow!("slice out of bounds: {s}..{s}+{l} into Bytes<{}>", bs.len())
                    })?;
                memory.insert(output.clone(), IrValue::Bytes(bs[s..end].to_vec()));
            }
            I::BytesIntoNatives { bytes, outputs } => {
                let value = resolve_operand(&memory, bytes)?;
                if !matches!(value, IrValue::Bytes(_)) {
                    bail!(
                        "BytesIntoNatives expects a Bytes input, found {:?}",
                        value.value_type()
                    );
                }
                let encoded = encode_offcircuit(&value);
                if encoded.len() != outputs.len() {
                    bail!(
                        "BytesIntoNatives: {:?} packs into {} field elements but the instruction has {} outputs",
                        value.value_type(),
                        encoded.len(),
                        outputs.len()
                    );
                }
                for (out_id, enc_val) in outputs.iter().zip(encoded) {
                    memory.insert(out_id.clone(), enc_val);
                }
            }
            I::BytesFromNatives {
                inputs,
                len,
                output,
            } => {
                let nb_limbs =
                    bytes_from_natives_nb_limbs(*len, inputs.len()).map_err(anyhow::Error::msg)?;
                let encoded = inputs
                    .iter()
                    .map(|op| Fr::try_from(resolve_operand(&memory, op)?))
                    .collect::<Result<Vec<_>, _>>()?;
                let value = decode_offcircuit(&encoded, &IrType::Bytes(*len)).map_err(|_| {
                    anyhow!(
                        "BytesFromNatives: every input must fit in the number of bytes it \
                             contributes to the output ({BYTES_PER_FIELD_ELEMENT} bytes, \
                             except the last one, which contributes {})",
                        *len as usize - BYTES_PER_FIELD_ELEMENT * (nb_limbs - 1)
                    )
                })?;
                memory.insert(output.clone(), value);
            }
            I::Bytes32IntoLowHigh { bytes, outputs } => {
                let bytes = resolve_operand(&memory, bytes)?;
                let mut bytes = ir_value_to_bytes32(bytes)?;
                let high = IrValue::Native(Fr::from(bytes[31]));
                bytes[31] = 0;
                let low = from_bytes_offcircuit(&IrType::Native, &bytes)?;
                memory.insert(outputs.0.clone(), low);
                memory.insert(outputs.1.clone(), high);
            }
            I::Bytes32FromLowHigh { inputs, output } => {
                let low = resolve_operand(&memory, &inputs.0)?;
                let high = resolve_operand(&memory, &inputs.1)?;
                let bytes_low = ir_value_to_bytes32(to_bytes_offcircuit(&low)?)?;
                let bytes_high = ir_value_to_bytes32(to_bytes_offcircuit(&high)?)?;
                if bytes_low[31] != 0 || bytes_high[1..].iter().any(|b| *b != 0) {
                    bail!(
                        "Bytes32FromLowHigh: low operand must fit in 31 bytes (be less than 2^248) and high operand must fit in a single byte (be less than 256)"
                    );
                }
                let mut out_bytes = bytes_low;
                out_bytes[31] = bytes_high[0];
                memory.insert(output.clone(), IrValue::Bytes(out_bytes.to_vec()));
            }
            I::Nth {
                bytes,
                index,
                output,
            } => {
                let bs: Vec<u8> = resolve_operand(&memory, bytes)?.try_into()?;
                let k = *index as usize;
                if k >= bs.len() {
                    bail!("nth out of bounds: index {k} into Bytes<{}>", bs.len());
                }
                memory.insert(output.clone(), IrValue::Byte(bs[k]));
            }
            I::Concat { inputs, output } => {
                let mut bytes = vec![];
                for op in inputs {
                    match resolve_operand(&memory, op)? {
                        IrValue::Byte(b) => bytes.push(b),
                        IrValue::Bytes(bs) => bytes.extend(bs),
                        other => bail!(
                            "Concat expects Byte or Bytes inputs, found {:?}",
                            other.value_type()
                        ),
                    }
                }
                if bytes.is_empty() {
                    bail!("Concat requires at least one byte of input");
                }
                if bytes.len() > MAX_BYTES_LEN as usize {
                    bail!(
                        "Concat result length {} exceeds MAX_BYTES_LEN ({MAX_BYTES_LEN})",
                        bytes.len()
                    );
                }
                memory.insert(output.clone(), IrValue::Bytes(bytes));
            }
            I::LoadConstant {
                val_t,
                encoding,
                output,
            } => {
                let value = decode_offcircuit(encoding, val_t)?;
                memory.insert(output.clone(), value);
            }
            I::Output { vals } => {
                if vals.len() != ir.outputs.len() {
                    bail!(
                        "Output: signature declares {} return values but instruction has {}",
                        ir.outputs.len(),
                        vals.len()
                    );
                }
                for (i, (val, expected_t)) in vals.iter().zip(ir.outputs.iter()).enumerate() {
                    let value = resolve_operand(&memory, val)?;
                    if value.value_type() != *expected_t {
                        bail!(
                            "Output position {i}: signature declares {:?} but operand has runtime type {:?}",
                            expected_t,
                            value.value_type()
                        );
                    }
                    outputs.push(value);
                }
            }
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
            .ok_or_else(|| anyhow!("Expected communications randomness"))?;
        let mut comm_comm_inputs: Vec<Fr> = Vec::new();
        comm_comm_inputs.extend(preimage.inputs.iter());
        for value in outputs.iter() {
            for ir_val in encode_offcircuit(value) {
                comm_comm_inputs.push(ir_val.try_into()?);
            }
        }
        if comm_comm.0 != transient_commit(&comm_comm_inputs[..], comm_comm.1) {
            bail!("Communications commitment mismatch");
        }
    }
    Ok(Preprocessed {
        memory,
        pis: pis.into_iter().map(|x| x.0).collect(),
        pi_skips,
        binding_input: preimage.binding_input.0,
        comm_comm: preimage
            .communications_commitment
            .map(|(comm, rand)| (comm.0, rand.0)),
    })
}

trait ValueType {
    fn value_type(&self) -> IrType;
}
impl ValueType for IrValue {
    fn value_type(&self) -> IrType {
        match self {
            IrValue::Native(_) => IrType::Native,
            IrValue::Bool(_) => IrType::Bool,
            IrValue::Byte(_) => IrType::Byte,
            IrValue::Bytes(bs) => IrType::Bytes(bs.len() as u32),
            IrValue::JubjubPoint(_) => IrType::JubjubPoint,
            IrValue::JubjubScalar(_) => IrType::JubjubScalar,

            IrValue::Secp256k1Point(_) => IrType::Secp256k1Point,
            IrValue::Secp256k1Base(_) => IrType::Secp256k1Base,
            IrValue::Secp256k1Scalar(_) => IrType::Secp256k1Scalar,

            IrValue::Secp256r1Point(_) => IrType::Secp256r1Point,
            IrValue::Secp256r1Base(_) => IrType::Secp256r1Base,
            IrValue::Secp256r1Scalar(_) => IrType::Secp256r1Scalar,

            IrValue::Curve25519Point(_) => IrType::Curve25519Point,
            IrValue::Curve25519Base(_) => IrType::Curve25519Base,
            IrValue::Curve25519Scalar(_) => IrType::Curve25519Scalar,
        }
    }
}

fn default_value(val_t: &IrType) -> IrValue {
    match val_t {
        IrType::Native => IrValue::Native(Fr::default()),
        IrType::Bool => IrValue::Bool(bool::default()),
        IrType::Byte => IrValue::Byte(u8::default()),
        IrType::Bytes(n) => IrValue::Bytes(vec![u8::default(); *n as usize]),
        IrType::JubjubPoint => IrValue::JubjubPoint(JubjubSubgroup::default()),
        IrType::JubjubScalar => IrValue::JubjubScalar(JubjubFr::default()),

        IrType::Secp256k1Point => IrValue::Secp256k1Point(k256::K256::default()),
        IrType::Secp256k1Base => IrValue::Secp256k1Base(k256::Fp::default()),
        IrType::Secp256k1Scalar => IrValue::Secp256k1Scalar(k256::Fq::default()),

        IrType::Secp256r1Point => IrValue::Secp256r1Point(p256::P256::default()),
        IrType::Secp256r1Base => IrValue::Secp256r1Base(p256::Fp::default()),
        IrType::Secp256r1Scalar => IrValue::Secp256r1Scalar(p256::Fq::default()),

        IrType::Curve25519Point => {
            IrValue::Curve25519Point(curve25519::Curve25519Subgroup::default())
        }
        IrType::Curve25519Base => IrValue::Curve25519Base(curve25519::Fp::default()),
        IrType::Curve25519Scalar => IrValue::Curve25519Scalar(curve25519::Scalar::default()),
    }
}

fn ir_value_to_bytes32(value: IrValue) -> Result<[u8; 32]> {
    let bytes: Vec<u8> = value.try_into()?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected a Bytes<32> value, got Bytes<{len}>"))
}

fn bytes_from_natives_nb_limbs(len: u32, inputs: usize) -> Result<usize, String> {
    if len == 0 || len > MAX_BYTES_LEN {
        return Err("BytesFromNatives: invalid output length".into());
    }
    let limbs = (len as usize).div_ceil(BYTES_PER_FIELD_ELEMENT);
    if inputs != limbs {
        return Err("BytesFromNatives: wrong input count".into());
    }
    Ok(limbs)
}
