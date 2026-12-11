// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapted from midnight-zkir 2.1.0 (src/ir.rs: the Instruction enum's variants and
// their declaration order) and from midnight-serialize 1.1.0 with
// midnight-serialize-macros 1.0.0 (the wire framing), all Apache-2.0,
// https://github.com/midnightntwrk/midnight-ledger. Modified: reduced to a
// hand-written walker over the encoded bytes with no dependency on the upstream
// crates. See NOTICE.

//! The circuit's *architecture*, read out of the IR that sits at the front of
//! every deployed proving key.
//!
//! # Why the IR, and what in it
//!
//! A `.prover` payload is `[max_bit_len][k][IrSource][pk]` and the IR is the
//! only part of the key that says which chips the circuit was built with —
//! the proving key proper carries columns and commitments, not the
//! constraint system. `midnight-zkir 2.1.0` derives the constraint system from
//! the IR through exactly one function, `IrSource::used_chips`
//! (`ir_vm.rs:793-829`):
//!
//! ```text
//! jubjub    = any EcAdd | EcMul | EcMulGenerator | HashToCurve
//! poseidon  = do_communications_commitment || any TransientHash   (|| HashToCurve)
//! sha2_256  = any PersistentHash
//! ```
//!
//! and everything else in `ZkStdLibArch` false, `nr_pow2range_cols = 1`. The
//! constraint system depends on the relation through nothing else — the
//! instruction stream shapes synthesis, not the columns — so three flags are
//! the whole architecture, and [`shape`](crate::shape) maps them to the
//! column counts the paged model needs.
//!
//! # Why a hand decoder
//!
//! The real decoder is `midnight-serialize`'s derive on `IrSource`, and using
//! it means linking `midnight-zkir`, `midnight-transient-crypto`,
//! `midnight-base-crypto` and their curve, hash and `reqwest` stack into a
//! crate whose reason to exist is answering "can I prove this?" from 8 KiB
//! before any of that is downloaded — on wasm32 and in a mobile staticlib. So
//! this is a transcription of the *framing*, which is small and regular
//! (`midnight-serialize 1.1.0` + `midnight-serialize-macros 1.0.0`):
//!
//! ```text
//! IrSource        num_inputs: u32 (SCALE compact)
//!                 do_communications_commitment: bool (one byte, 0 or 1)
//!                 instructions: Vec<Instruction> = u32 count (SCALE), then each
//! Instruction     u8 discriminant = declaration index, then its fields in order
//!   u32           SCALE compact
//!   Option<u32>   one byte 0/1, then the value if 1
//!   Vec<u32>      u32 count (SCALE), then the values
//!   Fr            SCALE compact of the 32-byte little-endian repr (the n-byte form)
//!   Alignment     midnight-base-crypto's flagged-int tree (below)
//! ```
//!
//! [`OPCODES`] is the `Instruction` enum of `midnight-zkir 2.1.0` (`ir.rs:
//! 114-329`), variant by variant, in declaration order, because the
//! discriminant *is* the declaration index. The walk is held to the real
//! artefacts by `tests/deployed_keys.rs`: the byte count it walks must equal
//! the body of the separately published `.bzkir`, exactly, for every deployed
//! key — which is also what turns a transcription drifting from upstream into a
//! failing test rather than a wrong verdict.

use serde::{Deserialize, Serialize};

use crate::scale;
use crate::shape::Arch;

/// Why the IR could not be walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes end inside the IR. The expected case for a head that was cut
    /// short: the caller degrades the answer rather than failing it.
    Truncated,
    /// A discriminant no `Instruction` variant has, or a boolean that is not
    /// 0 or 1: these bytes were not written by the encoder this transcribes.
    Malformed(&'static str),
    /// A compact integer that the encoder would not have produced.
    Scale(scale::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => write!(f, "the IR runs past the end of the head"),
            Error::Malformed(what) => write!(f, "not an IrSource: {what}"),
            Error::Scale(e) => write!(f, "inside the IR: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<scale::Error> for Error {
    fn from(e: scale::Error) -> Self {
        match e {
            scale::Error::Truncated => Error::Truncated,
            other => Error::Scale(other),
        }
    }
}

/// One field of an instruction, by encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// `Index = u32`, or a `u32` count: a compact integer.
    U32,
    /// `Option<Index>`.
    OptU32,
    /// `Vec<Index>`.
    VecU32,
    /// `Fr`: a compact integer of up to 32 bytes, skipped unread.
    Fr,
    /// `base_crypto::fab::Alignment`.
    Alignment,
}

/// `midnight_zkir::Instruction`, in declaration order: `(name, fields)`.
pub const OPCODES: &[(&str, &[Field])] = {
    use Field::*;
    &[
        ("Assert", &[U32]),
        ("CondSelect", &[U32, U32, U32]),
        ("ConstrainBits", &[U32, U32]),
        ("ConstrainEq", &[U32, U32]),
        ("ConstrainToBoolean", &[U32]),
        ("Copy", &[U32]),
        ("DeclarePubInput", &[U32]),
        ("PiSkip", &[OptU32, U32]),
        ("EcAdd", &[U32, U32, U32, U32]),
        ("EcMul", &[U32, U32, U32]),
        ("EcMulGenerator", &[U32]),
        ("HashToCurve", &[VecU32]),
        ("LoadImm", &[Fr]),
        ("DivModPowerOfTwo", &[U32, U32]),
        ("ReconstituteField", &[U32, U32, U32]),
        ("Output", &[U32]),
        ("TransientHash", &[VecU32]),
        ("PersistentHash", &[Alignment, VecU32]),
        ("TestEq", &[U32, U32]),
        ("Add", &[U32, U32]),
        ("Mul", &[U32, U32]),
        ("Neg", &[U32]),
        ("Not", &[U32]),
        ("LessThan", &[U32, U32, U32]),
        ("PublicInput", &[OptU32]),
        ("PrivateInput", &[OptU32]),
    ]
};

const EC_ADD: u8 = 8;
const EC_MUL: u8 = 9;
const EC_MUL_GENERATOR: u8 = 10;
const HASH_TO_CURVE: u8 = 11;
const TRANSIENT_HASH: u8 = 16;
const PERSISTENT_HASH: u8 = 17;

/// What the IR at the front of a key says, without running it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrHead {
    /// `IrSource::num_inputs`: private inputs the circuit takes.
    pub num_inputs: u32,
    /// `IrSource::do_communications_commitment`.
    pub communications_commitment: bool,
    /// Instructions in the program.
    pub instructions: u32,
    /// Serialised size of the `IrSource`, walked — not derived from a length
    /// field anywhere. This is what `[2 .. 2+bytes)` of the inflated payload
    /// occupies, and the key's own header follows it.
    pub bytes: u64,
    /// The architecture the instruction stream selects, as `used_chips` does.
    pub arch: Arch,
    /// How many instructions of each opcode, in [`OPCODES`] order. Reported
    /// because it is free and because a circuit is recognisable by it.
    pub opcodes: Vec<u32>,
}

/// Walk the `IrSource` that starts at `payload[at]`.
///
/// Reads only framing: counts, discriminants and the widths of the values,
/// never a value's meaning. On success the returned head's `bytes` is the
/// serialised length and the pk header must begin at `at + bytes`, which is
/// what the caller checks.
pub fn walk(payload: &[u8], at: usize) -> Result<IrHead, Error> {
    let mut c = Cursor { b: payload, at };
    let num_inputs = c.u32()?;
    let communications_commitment = c.bool()?;
    let instructions = c.u32()?;
    let mut opcodes = vec![0u32; OPCODES.len()];
    let (mut jubjub, mut poseidon, mut sha2_256) = (false, communications_commitment, false);
    for _ in 0..instructions {
        let d = c.byte()?;
        let Some((_, fields)) = OPCODES.get(d as usize) else {
            return Err(Error::Malformed("unknown instruction discriminant"));
        };
        opcodes[d as usize] += 1;
        match d {
            EC_ADD | EC_MUL | EC_MUL_GENERATOR => jubjub = true,
            HASH_TO_CURVE => {
                jubjub = true;
                poseidon = true;
            }
            TRANSIENT_HASH => poseidon = true,
            PERSISTENT_HASH => sha2_256 = true,
            _ => {}
        }
        for f in *fields {
            match f {
                Field::U32 => {
                    c.u32()?;
                }
                Field::OptU32 => {
                    if c.bool()? {
                        c.u32()?;
                    }
                }
                Field::VecU32 => {
                    let n = c.u32()?;
                    for _ in 0..n {
                        c.u32()?;
                    }
                }
                Field::Fr => c.skip_scale()?,
                Field::Alignment => c.alignment(0)?,
            }
        }
    }
    Ok(IrHead {
        num_inputs,
        communications_commitment,
        instructions,
        bytes: (c.at - at) as u64,
        arch: Arch::from_ir(jubjub, poseidon, sha2_256),
        opcodes,
    })
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let v = *self.b.get(self.at).ok_or(Error::Truncated)?;
        self.at += 1;
        Ok(v)
    }

    fn bool(&mut self) -> Result<bool, Error> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed("a boolean that is not 0 or 1")),
        }
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let (v, end) = scale::compact(self.b, self.at)?;
        let v = u32::try_from(v).map_err(|_| Error::Malformed("a u32 wider than 32 bits"))?;
        self.at = end;
        Ok(v)
    }

    fn skip_scale(&mut self) -> Result<(), Error> {
        self.at = scale::skip(self.b, self.at)?;
        Ok(())
    }

    /// `midnight-base-crypto 1.0.0`, `fab/serialize.rs:26-98, 167-260,
    /// 340-372`: a flagged int is one to three bytes carrying two flag bits
    /// `x`, `y` and a value. An `Alignment` of one segment is written as that
    /// segment; of `n ≠ 1` segments as `(x=1, y=1, n)` then the segments. A
    /// segment is an atom — `Compress (0,1,0)`, `Field (0,1,1)`,
    /// `Bytes{len} (0,0,len)`, nothing follows — or an option
    /// `(1,0,branches)` followed by that many alignments.
    fn alignment(&mut self, depth: u32) -> Result<(), Error> {
        if depth > 64 {
            return Err(Error::Malformed("alignment nested past any real one"));
        }
        let (x, y, n) = self.flagged_int()?;
        match (x, y) {
            (true, true) => {
                if n == 1 {
                    return Err(Error::Malformed("singleton alignment in multi-entry form"));
                }
                for _ in 0..n {
                    self.alignment(depth + 1)?;
                }
            }
            (true, false) => {
                for _ in 0..n {
                    self.alignment(depth + 1)?;
                }
            }
            (false, _) => {}
        }
        Ok(())
    }

    fn flagged_int(&mut self) -> Result<(bool, bool, u32), Error> {
        let b0 = self.byte()?;
        let x = b0 & 0x80 != 0;
        let y = b0 & 0x40 != 0;
        let a = (b0 % 0x20) as u32;
        if b0 & 0x20 == 0 {
            return Ok((x, y, a));
        }
        let b1 = self.byte()?;
        let b = (b1 % 0x80) as u32;
        if b1 & 0x80 == 0 {
            return if b == 0 {
                Err(Error::Malformed("flagged int longer than necessary"))
            } else {
                Ok((x, y, a | (b << 5)))
            };
        }
        let b2 = self.byte()?;
        let c = (b2 % 0x80) as u32;
        if b2 & 0x80 != 0 || c == 0 {
            return Err(Error::Malformed(
                "flagged int with a reserved or wasted third byte",
            ));
        }
        Ok((x, y, a | (b << 5) | (c << 12)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hand-assembled IR: 2 inputs, no commitment, five instructions.
    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        v.push(2 << 2); // num_inputs = 2
        v.push(0); // no communications commitment
        v.push(5 << 2); // 5 instructions
                        // Add { a: 0, b: 1 }
        v.extend([19, 0, 1 << 2]);
        // LoadImm { imm: 32-byte field element }
        v.push(12);
        v.push((28 << 2) | 0b11);
        v.extend(std::iter::repeat_n(0x5a, 32));
        // PersistentHash { alignment: [Bytes(32), Field], inputs: [2, 3] }
        v.push(17);
        v.push(0xC0 | 2); // (x=1,y=1,n=2)
        v.push(0x20); // Bytes{32}: two-byte form, a = 0, then b = 1
        v.push(1);
        v.push(0x40 | 1); // Field
        v.push(2 << 2); // inputs: 2 of them
        v.extend([2 << 2, 3 << 2]);
        // PiSkip { guard: Some(4), count: 1 }
        v.extend([7, 1, 4 << 2, 1 << 2]);
        // PrivateInput { guard: None }
        v.extend([25, 0]);
        v
    }

    #[test]
    fn walks_a_hand_assembled_program_to_its_exact_end() {
        let ir = sample();
        let mut padded = ir.clone();
        padded.extend([0xEE; 16]); // whatever follows must not be read
        let head = walk(&padded, 0).unwrap();
        assert_eq!(head.bytes as usize, ir.len());
        assert_eq!(head.num_inputs, 2);
        assert!(!head.communications_commitment);
        assert_eq!(head.instructions, 5);
        assert_eq!(
            head.arch,
            Arch::from_ir(false, false, true),
            "PersistentHash selects sha2_256"
        );
        assert_eq!(head.opcodes[19], 1);
        assert_eq!(head.opcodes[12], 1);
        assert_eq!(head.opcodes[17], 1);
        assert_eq!(head.opcodes.iter().sum::<u32>(), 5);
    }

    #[test]
    fn every_truncation_is_reported_as_such() {
        let ir = sample();
        for cut in 0..ir.len() {
            assert_eq!(walk(&ir[..cut], 0), Err(Error::Truncated), "cut at {cut}");
        }
    }

    #[test]
    fn a_bad_discriminant_or_boolean_is_malformed_not_truncated() {
        let mut ir = sample();
        ir[3] = 200;
        assert!(matches!(walk(&ir, 0), Err(Error::Malformed(_))));
        let mut ir = sample();
        ir[1] = 7;
        assert!(matches!(walk(&ir, 0), Err(Error::Malformed(_))));
    }

    #[test]
    fn the_communications_commitment_alone_selects_poseidon() {
        let mut v = vec![0u8, 1, 0];
        let head = walk(&v, 0).unwrap();
        assert_eq!(head.arch, Arch::from_ir(false, true, false));
        v[1] = 0;
        assert_eq!(
            walk(&v, 0).unwrap().arch,
            Arch::from_ir(false, false, false)
        );
    }

    #[test]
    fn hash_to_curve_selects_both_jubjub_and_poseidon() {
        // 0 inputs, no commitment, one HashToCurve { inputs: [] }.
        let v = [0u8, 0, 1 << 2, 11, 0];
        assert_eq!(walk(&v, 0).unwrap().arch, Arch::from_ir(true, true, false));
    }

    #[test]
    fn opcode_table_is_the_enum_in_declaration_order() {
        assert_eq!(OPCODES.len(), 26);
        assert_eq!(OPCODES[EC_ADD as usize].0, "EcAdd");
        assert_eq!(OPCODES[EC_MUL as usize].0, "EcMul");
        assert_eq!(OPCODES[EC_MUL_GENERATOR as usize].0, "EcMulGenerator");
        assert_eq!(OPCODES[HASH_TO_CURVE as usize].0, "HashToCurve");
        assert_eq!(OPCODES[TRANSIENT_HASH as usize].0, "TransientHash");
        assert_eq!(OPCODES[PERSISTENT_HASH as usize].0, "PersistentHash");
        assert_eq!(OPCODES[25].0, "PrivateInput");
    }
}
