//! Bound witness allocations before decoding or cloning any byte strings.
//!
//! This deliberately counts cumulative allocations rather than live bytes.
//! SSA values remain in the witness map, and a conservative bound also covers
//! temporary operand clones, vector growth and upstream encoding buffers.

use super::{Input, IrSource, Operand, I};
use anyhow::{anyhow, bail, Result};
use midnight_transient_crypto_v3::{curve::Fr, proofs::ProofPreimage};
use midnight_zkir_v3::{
    ir_types::{IrType, IrValue, MAX_BYTES_LEN},
    Identifier,
};
use std::{collections::HashMap, mem::size_of};

/// The allowance grows with the program: every instruction may account for
/// up to this much (the accounting charges about 1 KiB per SSA write: a
/// k = 20 contract circuit of 78 429 instructions needs about 76 MiB), with a
/// floor for small programs and a ceiling that keeps the count meaningful. A
/// k = 25 circuit (some 32 times the instructions) stays well inside it, and
/// a program cannot claim more than its own length justifies.
const PER_INSTRUCTION: u64 = 8 << 10;
const FLOOR: u64 = 64 << 20;
const CEILING: u64 = 64 << 30;

#[derive(Clone, Copy)]
enum Shape {
    Plain(usize),
    Byte,
    Bytes(usize),
}
impl Shape {
    fn typed(t: &IrType) -> Result<Self> {
        Ok(match t {
            IrType::Byte => Self::Byte,
            IrType::Bytes(n) if (1..=MAX_BYTES_LEN).contains(n) => Self::Bytes(*n as usize),
            IrType::Bytes(_) => bail!("invalid byte length"),
            _ => Self::Plain(t.encoded_len()),
        })
    }
    fn bytes(self) -> usize {
        match self {
            Self::Bytes(n) => n,
            _ => 0,
        }
    }
    fn encoded(self) -> usize {
        match self {
            Self::Bytes(n) => n.div_ceil(super::BYTES_PER_FIELD_ELEMENT),
            Self::Byte => 1,
            Self::Plain(n) => n,
        }
    }
}

/// Cumulative bytes accounted so far, and the program's allowance. Counted
/// in u64 so wasm32's 32-bit usize cannot wrap below the allowance.
struct Allocations {
    used: u64,
    limit: u64,
}
impl Allocations {
    fn for_program(instructions: usize) -> Self {
        let limit = (instructions as u64)
            .saturating_mul(PER_INSTRUCTION)
            .clamp(FLOOR, CEILING);
        Self { used: 0, limit }
    }
    fn take(&mut self, n: usize, each: usize) -> Result<()> {
        self.used = (n as u64)
            .checked_mul(each as u64)
            .and_then(|n| self.used.checked_add(n))
            .filter(|n| *n <= self.limit)
            .ok_or_else(|| anyhow!("witness allocation limit"))?;
        Ok(())
    }
    fn encoded(&mut self, shape: Shape) -> Result<()> {
        // Encoding temporarily holds native scalars and IrValue wrappers;
        // reserve another copy for collection/vector capacity growth.
        self.take(
            shape.encoded(),
            2 * (size_of::<Fr>() + size_of::<IrValue>()),
        )
    }
}

struct Memory {
    values: HashMap<Identifier, Shape>,
    allocations: Allocations,
}
impl Memory {
    fn get(&self, op: &Operand) -> Result<Shape> {
        match op {
            Operand::Immediate(_) => Ok(Shape::Plain(1)),
            Operand::Variable(id) => self
                .values
                .get(id)
                .copied()
                .ok_or_else(|| anyhow!("unknown variable")),
        }
    }
    fn read(&mut self, op: &Operand) -> Result<Shape> {
        let shape = self.get(op)?;
        self.allocations.take(shape.bytes(), 1)?;
        Ok(shape)
    }
    fn read_all(&mut self, ops: &[Operand]) -> Result<()> {
        for op in ops {
            self.read(op)?;
        }
        Ok(())
    }
    fn write(&mut self, id: &Identifier, shape: Shape) -> Result<()> {
        self.allocations
            .take(4, size_of::<IrValue>() + size_of::<Identifier>() + 64)?;
        self.allocations.take(id.0.len(), 1)?;
        // Vec growth can briefly retain both the old and new buffers.
        self.allocations.take(shape.bytes(), 2)?;
        self.values.insert(id.clone(), shape);
        Ok(())
    }
}

pub(super) fn preflight(ir: &IrSource, inputs: &[Input], preimage: &ProofPreimage) -> Result<()> {
    let mut m = Memory {
        values: HashMap::new(),
        allocations: Allocations::for_program(ir.instructions.len()),
    };
    for input in inputs {
        m.write(&input.name, Shape::typed(&input.val_t)?)?;
    }
    for (step, ins) in ir.instructions.iter().enumerate() {
        if step % 256 == 0 {
            pnp_accel_core::execution::checkpoint();
        }
        match ins {
            I::Add { a, b, output } | I::Mul { a, b, output } => {
                let shape = m.read(a)?;
                m.read(b)?;
                m.write(output, shape)?;
            }
            I::Neg { a, output } | I::Inv { a, output } => {
                let shape = m.read(a)?;
                m.write(output, shape)?;
            }
            I::Copy { val, output }
            | I::Reverse { bytes: val, output }
            | I::ReverseBytes { bytes: val, output } => {
                let shape = m.read(val)?;
                m.write(output, shape)?;
            }
            I::Not { a, output } => {
                m.read(a)?;
                m.write(output, Shape::Plain(1))?;
            }
            I::And { inputs, output } | I::Or { inputs, output } | I::Xor { inputs, output } => {
                m.read_all(inputs)?;
                m.allocations.take(inputs.len(), 2)?;
                m.write(output, Shape::Plain(1))?;
            }
            I::ConstrainEq { a, b } => {
                m.read(a)?;
                m.read(b)?;
            }
            I::TestEq { a, b, output } | I::LessThan { a, b, output, .. } => {
                m.read(a)?;
                m.read(b)?;
                m.write(output, Shape::Plain(1))?;
            }
            I::CondSelect { bit, a, b, output } => {
                m.read(bit)?;
                let a = m.read(a)?;
                let b = m.read(b)?;
                // Branch selection also clones the selected upstream value.
                let shape = if b.bytes() > a.bytes() { b } else { a };
                m.allocations.take(shape.bytes(), 1)?;
                m.write(output, shape)?;
            }
            I::Assert { cond }
            | I::ConstrainToBoolean { val: cond }
            | I::ConstrainBits { val: cond, .. } => {
                m.read(cond)?;
            }
            I::PublicInput {
                guard,
                val_t,
                output,
            }
            | I::PrivateInput {
                guard,
                val_t,
                output,
            } => {
                if let Some(guard) = guard {
                    m.read(guard)?;
                }
                m.write(output, Shape::typed(val_t)?)?;
            }
            I::LoadConstant { val_t, output, .. } => {
                m.write(output, Shape::typed(val_t)?)?;
            }
            I::DivModPowerOfTwo { val, outputs, .. } => {
                m.read(val)?;
                for output in outputs {
                    m.write(output, Shape::Plain(1))?;
                }
            }
            I::ReconstituteField {
                divisor,
                modulus,
                output,
                ..
            } => {
                m.read(divisor)?;
                m.read(modulus)?;
                m.write(output, Shape::Plain(1))?;
            }
            I::JubjubScalarFromNative { native, output } => {
                m.read(native)?;
                m.write(output, Shape::Plain(1))?;
            }
            I::TransientHash { inputs, output } | I::HashToCurve { inputs, output } => {
                m.read_all(inputs)?;
                m.allocations.take(inputs.len(), 4 * size_of::<Fr>())?;
                m.write(output, Shape::Plain(2))?;
            }
            I::PersistentHash { inputs, output, .. }
            | I::Keccak256 { inputs, output, .. }
            | I::Sha512 { inputs, output, .. } => {
                m.read_all(inputs)?;
                m.allocations.take(inputs.len(), 8 * size_of::<Fr>())?;
                m.write(
                    output,
                    Shape::Bytes(if matches!(ins, I::Sha512 { .. }) {
                        64
                    } else {
                        32
                    }),
                )?;
            }
            I::Impact { guard, inputs } => {
                m.read(guard)?;
                m.read_all(inputs)?;
                m.allocations.take(inputs.len(), 3 * size_of::<Fr>())?;
            }
            I::EcMul { a, scalar, output } => {
                m.read(a)?;
                m.read(scalar)?;
                m.write(output, Shape::Plain(5))?;
            }
            I::EcMulGenerator { scalar, output } => {
                m.read(scalar)?;
                m.write(output, Shape::Plain(5))?;
            }
            I::IntoCoordinates { point, outputs } => {
                m.read(point)?;
                m.write(&outputs.0, Shape::Plain(2))?;
                m.write(&outputs.1, Shape::Plain(2))?;
            }
            I::FromCoordinates { inputs, output } => {
                m.read(&inputs.0)?;
                m.read(&inputs.1)?;
                m.write(output, Shape::Plain(5))?;
            }
            I::ToBytes { input, output } | I::IntoBytes32 { input, output } => {
                m.read(input)?;
                m.write(output, Shape::Bytes(33))?;
            }
            I::FromBytes {
                val_t,
                bytes,
                output,
            }
            | I::FromBytes32 {
                val_t,
                bytes,
                output,
            } => {
                let shape = m.read(bytes)?;
                // BigUint reduction may retain its input, quotient and scratch.
                m.allocations.take(shape.bytes(), 8)?;
                m.write(output, Shape::typed(val_t)?)?;
            }
            I::Slice {
                bytes, len, output, ..
            } => {
                m.read(bytes)?;
                m.write(output, Shape::Bytes(*len as usize))?;
            }
            I::Encode { input, outputs }
            | I::BytesIntoNatives {
                bytes: input,
                outputs,
            } => {
                let shape = m.read(input)?;
                m.allocations.encoded(shape)?;
                for output in outputs {
                    m.write(output, Shape::Plain(1))?;
                }
            }
            I::BytesFromNatives {
                inputs,
                len,
                output,
            } => {
                m.read_all(inputs)?;
                m.allocations.take(inputs.len(), 2 * size_of::<Fr>())?;
                m.write(output, Shape::Bytes(*len as usize))?;
            }
            I::Bytes32IntoLowHigh { bytes, outputs } => {
                m.read(bytes)?;
                m.write(&outputs.0, Shape::Plain(1))?;
                m.write(&outputs.1, Shape::Plain(1))?;
            }
            I::Bytes32FromLowHigh { inputs, output } => {
                m.read(&inputs.0)?;
                m.read(&inputs.1)?;
                m.write(output, Shape::Bytes(32))?;
            }
            I::Nth { bytes, output, .. } => {
                m.read(bytes)?;
                m.write(output, Shape::Byte)?;
            }
            I::Concat { inputs, output } => {
                let mut len = 0usize;
                for input in inputs {
                    let n = match m.read(input)? {
                        Shape::Byte => 1,
                        shape => shape.bytes(),
                    };
                    len = len
                        .checked_add(n)
                        .ok_or_else(|| anyhow!("byte length overflow"))?;
                }
                m.write(output, Shape::Bytes(len))?;
            }
            I::Output { vals } => {
                for val in vals {
                    let shape = m.read(val)?;
                    m.allocations.take(3, size_of::<IrValue>())?;
                    if ir.do_communications_commitment {
                        m.allocations.encoded(shape)?;
                    }
                }
            }
        }
    }
    if ir.do_communications_commitment {
        m.allocations
            .take(preimage.inputs.len(), 2 * size_of::<Fr>())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowance_grows_with_the_program_between_its_floor_and_ceiling() {
        assert_eq!(Allocations::for_program(0).limit, FLOOR);
        assert_eq!(Allocations::for_program(100).limit, FLOOR);
        // The k = 20 circuit that the fixed 64 MiB refused: 78 429 instructions.
        let k20 = Allocations::for_program(78_429);
        assert!(k20.limit >= 512 << 20, "{}", k20.limit);
        // Some 32 times that at k = 25.
        assert!(Allocations::for_program(78_429 * 32).limit >= 16 << 30);
        assert_eq!(Allocations::for_program(usize::MAX).limit, CEILING);
        let mut a = Allocations::for_program(10);
        assert!(a.take(1, (FLOOR as usize) / 2).is_ok());
        assert!(a.take(1, (FLOOR as usize) / 2).is_ok());
        assert!(a.take(1, 1).is_err());
    }
}
