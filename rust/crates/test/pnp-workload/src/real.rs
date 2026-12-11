//! A production-shaped Midnight relation: SHA-256 preimage on `ZkStdLib`.
//!
//! The witness length is a const parameter so the same relation can be swept
//! across circuit sizes: 24 bytes lands at k=13, 512 bytes at k=15.

use midnight_circuits::{
    instructions::{AssignmentInstructions, PublicInputInstructions},
    types::{AssignedByte, Instantiable},
};
use midnight_proofs::{
    circuit::{Layouter, Value},
    plonk::Error,
};
use midnight_zk_stdlib::{Relation, ZkStdLib, ZkStdLibArch};

pub type F = midnight_curves::Fq;

#[derive(Clone, Default)]
pub struct ShaPreImage<const N: usize>;

impl<const N: usize> Relation for ShaPreImage<N> {
    type Instance = [u8; 32];
    type Witness = [u8; N];
    type Error = Error;

    fn format_instance(instance: &Self::Instance) -> Result<Vec<F>, Error> {
        Ok(instance
            .iter()
            .flat_map(AssignedByte::<F>::as_public_input)
            .collect())
    }

    fn circuit(
        &self,
        std_lib: &ZkStdLib,
        layouter: &mut impl Layouter<F>,
        _instance: Value<Self::Instance>,
        witness: Value<Self::Witness>,
    ) -> Result<(), Error> {
        let witness_bytes = witness.transpose_array();
        let assigned_input = std_lib.assign_many(layouter, &witness_bytes)?;
        let output = std_lib.sha2_256(layouter, &assigned_input)?;
        output
            .iter()
            .try_for_each(|b| std_lib.constrain_as_public_input(layouter, b))
    }

    fn used_chips(&self) -> ZkStdLibArch {
        ZkStdLibArch {
            sha2_256: true,
            ..ZkStdLibArch::default()
        }
    }

    fn write_relation<W: std::io::Write>(&self, _writer: &mut W) -> std::io::Result<()> {
        Ok(())
    }

    fn read_relation<R: std::io::Read>(_reader: &mut R) -> std::io::Result<Self> {
        Ok(ShaPreImage)
    }
}

/// The same relation with the witness length as a **runtime** field.
///
/// `ShaPreImage<N>` fixes the witness length at compile time, so sweeping a
/// range of circuit sizes means one monomorphisation of a ZkStdLib SHA-256
/// circuit per size — and the sweep this exists for spans k=13 to k=20, which
/// is eight of them. `Relation` only asks that `Witness: Clone`, never that it
/// be an array, so the length can simply be a field; the gates below are the
/// same gates, assigned from a `Vec` instead of an array.
///
/// It is not a replacement for `ShaPreImage<N>`: the const-generic form is what
/// the goldens and the browser handle ABI are recorded against, and those must
/// not move. This one is for measurement, where the question is what a circuit
/// of a given shape and size costs.
#[derive(Clone, Default)]
pub struct ShaPreImageDyn {
    /// Witness length in bytes. `k` follows from it through
    /// `midnight_zk_stdlib::optimal_k`.
    pub bytes: usize,
}

impl Relation for ShaPreImageDyn {
    type Instance = [u8; 32];
    type Witness = Vec<u8>;
    type Error = Error;

    fn format_instance(instance: &Self::Instance) -> Result<Vec<F>, Error> {
        Ok(instance
            .iter()
            .flat_map(AssignedByte::<F>::as_public_input)
            .collect())
    }

    fn circuit(
        &self,
        std_lib: &ZkStdLib,
        layouter: &mut impl Layouter<F>,
        _instance: Value<Self::Instance>,
        witness: Value<Self::Witness>,
    ) -> Result<(), Error> {
        // `transpose_vec` rather than `transpose_array`: the only line that was
        // ever tied to the const generic.
        let witness_bytes = witness.transpose_vec(self.bytes);
        let assigned_input = std_lib.assign_many(layouter, &witness_bytes)?;
        let output = std_lib.sha2_256(layouter, &assigned_input)?;
        output
            .iter()
            .try_for_each(|b| std_lib.constrain_as_public_input(layouter, b))
    }

    fn used_chips(&self) -> ZkStdLibArch {
        ZkStdLibArch {
            sha2_256: true,
            ..ZkStdLibArch::default()
        }
    }

    fn write_relation<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&(self.bytes as u64).to_le_bytes())
    }

    fn read_relation<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut b = [0u8; 8];
        reader.read_exact(&mut b)?;
        Ok(ShaPreImageDyn {
            bytes: u64::from_le_bytes(b) as usize,
        })
    }
}

/// `k` for a witness of `bytes`, as the cost model computes it.
pub fn dyn_k(bytes: usize) -> u32 {
    midnight_zk_stdlib::optimal_k(&ShaPreImageDyn { bytes })
}
