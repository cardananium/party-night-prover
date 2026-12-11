//! From the architecture to the counts the paged model runs on.
//!
//! # What a shape is
//!
//! The paged prover's resident set, its scratch and its I/O are all sums over
//! *column-sized things*, and how many of each there are is fixed by the
//! constraint system: advice and instance columns, lookups (three polynomials
//! each), permutation product sets, trashcans, the extension degree. None of
//! that is in a proving key — the key stores the fixed and permutation
//! columns and nothing about the rest — so it has to come from the
//! architecture, which is in the key ([`crate::ir`]) and in the `.verifier`
//! sidecar, and from a table that says what each architecture configures.
//!
//! # Where the table came from
//!
//! [`ARCH_SHAPES`] was **generated, not written**: for each of the eight
//! architectures a zkir program can select (`used_chips` sets `jubjub`,
//! `poseidon`, `sha2_256`; the other eight chips are never enabled from an IR
//! and `nr_pow2range_cols` is the constant 1), `ZkStdLib::configure` of
//! **midnight-zk-stdlib 1.1.0 on midnight-proofs 0.7.1** — the deployed line,
//! the one every published `.prover` was made on — was run through
//! `pnp_lower::v1` and the lowered circuit's counts printed. The four
//! deployed keys were run through `IrSource::used_chips` in the same program
//! and land on rows 2, 7, 7 and 4; `tests/deployed_keys.rs` asserts the descriptor reproduces those
//! counts from the `.prover` head alone.
//!
//! The column `N_G` (fixed columns nothing reads in Lagrange form, which a
//! key index leaves out) was added the same way: each
//! architecture configured, lowered and walked by
//! `pnp_keygen::lagrange_readers`; `tests/deployed_keys.rs` holds every row
//! to that walk.
//!
//! Two facts the generation settled:
//!
//! * **The largest query rotation is 1 on every architecture.** The rotation
//!   reach of the numerator is therefore `bf + 1` — 7 on the deployed circuits
//!   (`bf = 6`), 6 on the SHA-only proxy (`bf = 5`) — from the numerator's own
//!   `last_rotation`, not from any gate. A reach of 7 on the deployed circuits
//!   is that term, and a rotation list such as `[-6, -1, 0, 1]` for the proxy
//!   is the query rotations plus it.
//! * **The multi-open has 4 or 5 point sets, not 4..8.** Every column is
//!   queried at a subset of `{-1, 0, 1}`; the sets are `{0}`, `{0, 1}`,
//!   `{-1, 0}`, `{-(bf+1), 0, 1}` (permutation products before the last), and
//!   `{-1, 0, 1}` only when the SHA-256 chip is configured.
//!
//! The 0.8 line (midnight-zk-stdlib 2.3.5) configures the same architectures
//! differently in places (the ShaPreImage proxy has `bf = 5` there too, but
//! this table is not evidence about that line); the deployed keys are all 0.7.

use serde::{Deserialize, Serialize};

/// `ZkStdLibArch`, as this crate can see it.
///
/// From an IR only the first three flags can be set; the `.verifier` sidecar
/// carries all twelve fields verbatim, which is how a key built by something
/// other than a zkir program would show up as an architecture this table
/// does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Arch {
    /// The Jubjub (embedded curve) chip: any `EcAdd`, `EcMul`,
    /// `EcMulGenerator` or `HashToCurve`.
    pub jubjub: bool,
    /// The Poseidon chip: a communications commitment, any `TransientHash`
    /// or `HashToCurve`.
    pub poseidon: bool,
    /// The SHA-256 chip: any `PersistentHash`.
    pub sha2_256: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub sha2_512: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub keccak_256: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub sha3_256: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub blake2b: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub secp256k1: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub bls12_381: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub base64: bool,
    /// Never set from an IR; carried from a `.verifier`.
    #[serde(default)]
    pub automaton: bool,
    /// `nr_pow2range_cols`; 1 from every IR.
    #[serde(default = "one")]
    pub pow2range_cols: u8,
}

fn one() -> u8 {
    1
}

impl Arch {
    /// The architecture `IrSource::used_chips` selects from three findings.
    pub fn from_ir(jubjub: bool, poseidon: bool, sha2_256: bool) -> Self {
        Arch {
            jubjub,
            poseidon,
            sha2_256,
            pow2range_cols: 1,
            ..Default::default()
        }
    }

    /// The twelve bytes `ZkStdLibArch::write` produces after its `u32`
    /// version: bincode 2's `standard()` encoding of eleven `bool`s and one
    /// `u8`, in field order (midnight-zk-stdlib 1.1.0 `lib.rs:117-158`).
    pub fn from_bincode(b: &[u8; 12]) -> Option<Self> {
        let flag = |i: usize| match b[i] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        Some(Arch {
            jubjub: flag(0)?,
            poseidon: flag(1)?,
            sha2_256: flag(2)?,
            sha2_512: flag(3)?,
            keccak_256: flag(4)?,
            sha3_256: flag(5)?,
            blake2b: flag(6)?,
            secp256k1: flag(7)?,
            bls12_381: flag(8)?,
            base64: flag(9)?,
            automaton: flag(10)?,
            pow2range_cols: b[11],
        })
    }

    /// Whether this is one of the architectures an IR can select — the ones
    /// [`ARCH_SHAPES`] covers.
    pub fn is_ir_selectable(&self) -> bool {
        *self == Arch::from_ir(self.jubjub, self.poseidon, self.sha2_256)
    }

    /// Row index into [`ARCH_SHAPES`]: `jubjub | poseidon << 1 | sha2_256 << 2`.
    fn row(&self) -> Option<usize> {
        self.is_ir_selectable().then_some(
            (self.jubjub as usize) | (self.poseidon as usize) << 1 | (self.sha2_256 as usize) << 2,
        )
    }

    /// The shape this architecture configures, if it is a tabulated one.
    pub fn shape(&self) -> Option<Shape> {
        let row = self.row()?;
        let (arch, mut shape) = ARCH_SHAPES[row];
        debug_assert_eq!(arch, *self);
        shape.source = ShapeSource::Arch;
        Some(shape)
    }
}

/// Where a shape's counts came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShapeSource {
    /// The architecture (from the IR in the head, or the `.verifier`) looked
    /// up in [`ARCH_SHAPES`].
    Arch,
    /// The `(k, max_bit_len, fixed, permutation)` fingerprint of a deployed
    /// circuit, with the shape that circuit is known to have. The fallback
    /// for a head too short to reach the IR's end.
    Fingerprint,
}

/// The counts that size a proof, independent of `k`.
///
/// Everything the paged model needs and nothing it does not; every derived
/// quantity is a method so the formula lives in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shape {
    /// Advice (witness) columns, `C_a`.
    pub advice: u32,
    /// Instance columns, `C_i`.
    pub instance: u32,
    /// Fixed columns before selector conversion.
    pub fixed: u32,
    /// Virtual selectors; each becomes a fixed column in the key.
    pub selectors: u32,
    /// Columns in the permutation argument, `C_p`.
    pub permutation: u32,
    /// Fixed columns (selectors converted) nothing reads in Lagrange form,
    /// `N_G` — no lookup, trash argument or the permutation names them
    /// (`pnp_keygen::lagrange_readers`) — so a key index with the
    /// coefficient forms holds no Lagrange column of them. 0 where it is not
    /// known, which sizes the index as if every Lagrange column were there.
    #[serde(default)]
    pub fixed_gates_only: u32,
    /// Lookup arguments, `L`: three polynomials each.
    pub lookups: u32,
    /// Trash arguments, `T`.
    pub trashcans: u32,
    /// Maximum constraint degree.
    pub degree: u32,
    /// Blinding factors per column, `bf`.
    pub blinding_factors: u32,
    /// Largest `|rotation|` over every column query. 1 on every tabulated
    /// architecture.
    pub max_query_rotation: u32,
    /// Distinct point sets in the multi-open, `Q`.
    pub point_sets: u32,
    /// Where these counts came from.
    #[serde(default = "arch_source")]
    pub source: ShapeSource,
}

fn arch_source() -> ShapeSource {
    ShapeSource::Arch
}

impl Shape {
    /// Fixed columns as the key counts them: fixed plus selectors, `C_f`.
    pub fn key_fixed(&self) -> u32 {
        self.fixed + self.selectors
    }

    /// Columns stored in the key: `C_f + C_p`.
    pub fn key_columns(&self) -> u32 {
        self.key_fixed() + self.permutation
    }

    /// Permutation product sets, `Z = ceil(C_p / (degree − 2))`.
    pub fn permutation_sets(&self) -> u32 {
        let chunk = self.degree.saturating_sub(2).max(1);
        self.permutation.div_ceil(chunk)
    }

    /// Numerator sets — the classified columns one class of the numerator
    /// holds at once: `S = C_f + C_a + C_i + C_p + Z + 3L + T`.
    pub fn numerator_sets(&self) -> u32 {
        self.key_fixed()
            + self.advice
            + self.instance
            + self.permutation
            + self.permutation_sets()
            + 3 * self.lookups
            + self.trashcans
    }

    /// Extended-domain classes, `c = next_pow2(degree − 1)`.
    pub fn classes(&self) -> u32 {
        self.degree.saturating_sub(1).max(1).next_power_of_two()
    }

    /// Quotient limbs, `qd = degree − 1`.
    pub fn limbs(&self) -> u32 {
        self.degree.saturating_sub(1).max(1)
    }

    /// Rotation reach of the row-local passes: `max(|rotation|, bf + 1)`, the
    /// second term being the numerator's `last_rotation`.
    pub fn reach(&self) -> u32 {
        self.max_query_rotation.max(self.blinding_factors + 1)
    }

    /// Commitments per proof, each a streamed MSM over `2^k` bases:
    /// advice, three per lookup, the permutation products, the trashcans, the
    /// random polynomial, the quotient limbs, and the multi-open's `π`.
    /// Committed instance columns would add to this; the deployed circuits
    /// commit none.
    pub fn commitments(&self) -> u32 {
        self.advice
            + 3 * self.lookups
            + self.permutation_sets()
            + self.trashcans
            + 1
            + self.limbs()
            + 1
    }

    /// Witness-side transforms per proof (IFFT of a column just written):
    /// instances, advice, three per lookup, the products, the trashcans.
    pub fn witness_transforms(&self) -> u32 {
        self.instance + self.advice + 3 * self.lookups + self.permutation_sets() + self.trashcans
    }

    /// Class transforms per proof: every numerator set into every class.
    pub fn class_transforms(&self) -> u32 {
        self.classes() * self.numerator_sets()
    }
}

/// The eight architectures a zkir program can select, and what each
/// configures on the deployed line. See the module doc for provenance.
///
/// Row index is `jubjub | poseidon << 1 | sha2_256 << 2`.
pub const ARCH_SHAPES: [(Arch, Shape); 8] = {
    const fn arch(jubjub: bool, poseidon: bool, sha2_256: bool) -> Arch {
        Arch {
            jubjub,
            poseidon,
            sha2_256,
            sha2_512: false,
            keccak_256: false,
            sha3_256: false,
            blake2b: false,
            secp256k1: false,
            bls12_381: false,
            base64: false,
            automaton: false,
            pow2range_cols: 1,
        }
    }
    #[allow(clippy::too_many_arguments)]
    const fn shape(
        advice: u32,
        instance: u32,
        fixed: u32,
        selectors: u32,
        permutation: u32,
        fixed_gates_only: u32,
        lookups: u32,
        trashcans: u32,
        blinding_factors: u32,
        point_sets: u32,
    ) -> Shape {
        Shape {
            advice,
            instance,
            fixed,
            selectors,
            permutation,
            fixed_gates_only,
            lookups,
            trashcans,
            degree: 5,
            blinding_factors,
            max_query_rotation: 1,
            point_sets,
            source: ShapeSource::Arch,
        }
    }
    [
        // jubjub poseidon sha   advice inst fixed sel perm N_G L T bf Q
        (
            arch(false, false, false),
            shape(5, 2, 13, 4, 8, 12, 1, 0, 5, 4),
        ),
        (
            arch(true, false, false),
            shape(9, 2, 13, 7, 10, 15, 1, 0, 5, 4),
        ),
        (
            arch(false, true, false),
            shape(8, 2, 13, 6, 8, 5, 1, 1, 6, 4),
        ), // dust/spend
        (
            arch(true, true, false),
            shape(9, 2, 13, 9, 10, 8, 1, 1, 6, 4),
        ),
        (
            arch(false, false, true),
            shape(8, 2, 16, 16, 9, 21, 3, 0, 5, 5),
        ), // zswap/sign, the SHA proxy
        (
            arch(true, false, true),
            shape(9, 2, 16, 19, 10, 24, 3, 0, 5, 5),
        ),
        (
            arch(false, true, true),
            shape(8, 2, 16, 18, 9, 16, 3, 1, 6, 5),
        ),
        (
            arch(true, true, true),
            shape(9, 2, 16, 21, 10, 19, 3, 1, 6, 5),
        ), // zswap/spend, zswap/output
    ]
};

/// The deployed circuits, fingerprinted by what the *legacy* head parse can
/// see — `(k, max_bit_len, fixed, permutation)` — with the shape each is
/// known to have (rows of [`ARCH_SHAPES`], by generation).
///
/// This is the fallback for a head that reaches the key's header but not the
/// IR's end. `zswap/sign` is here because it costs a line, not because this
/// project proves it.
pub const FINGERPRINTS: &[(u32, u8, u32, u32, &str, usize)] = &[
    // k, max_bit_len, fixed, permutation, name, ARCH_SHAPES row
    (13, 8, 19, 8, "midnight/dust/spend", 2),
    (14, 8, 37, 10, "midnight/zswap/output", 7),
    (15, 8, 37, 10, "midnight/zswap/spend", 7),
    (13, 8, 32, 9, "midnight/zswap/sign", 4),
];

/// Look a deployed circuit up by fingerprint.
pub fn fingerprint(
    k: u32,
    max_bit_len: u8,
    fixed: u32,
    permutation: u32,
) -> Option<(&'static str, Shape)> {
    FINGERPRINTS
        .iter()
        .find(|(fk, mbl, f, p, _, _)| {
            *fk == k && *mbl == max_bit_len && *f == fixed && *p == permutation
        })
        .map(|(_, _, _, _, name, row)| {
            let mut shape = ARCH_SHAPES[*row].1;
            shape.source = ShapeSource::Fingerprint;
            (*name, shape)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_rows_are_indexed_by_their_flags() {
        for (i, (arch, shape)) in ARCH_SHAPES.iter().enumerate() {
            assert_eq!(arch.row(), Some(i));
            assert_eq!(
                arch.shape().map(|s| (s.advice, s.permutation)),
                Some((shape.advice, shape.permutation))
            );
            assert!(arch.is_ir_selectable());
        }
        let alien = Arch {
            secp256k1: true,
            ..Arch::from_ir(true, true, true)
        };
        assert!(!alien.is_ir_selectable());
        assert_eq!(alien.shape(), None);
    }

    #[test]
    fn the_derived_counts_match_the_plans_worked_shapes() {
        // zswap/spend: the production shape — 47 key columns, 9 advice,
        // 2 instance, 3 lookups, 1 trashcan, 4 permutation sets, c = 4,
        // bf = 6, reach 7, 72 numerator sets.
        let z = Arch::from_ir(true, true, true).shape().unwrap();
        assert_eq!(z.key_fixed(), 37);
        assert_eq!(z.key_columns(), 47);
        assert_eq!(z.permutation_sets(), 4);
        assert_eq!(z.classes(), 4);
        assert_eq!(z.limbs(), 4);
        assert_eq!(z.reach(), 7);
        assert_eq!(z.numerator_sets(), 72);
        assert_eq!(z.point_sets, 5);
        assert_eq!(z.commitments(), 9 + 9 + 4 + 1 + 1 + 4 + 1);
        // dust/spend: 27 key columns, 44 sets, Z = ceil(8/3) = 3.
        let d = Arch::from_ir(false, true, false).shape().unwrap();
        assert_eq!(d.key_columns(), 27);
        assert_eq!(d.permutation_sets(), 3);
        assert_eq!(d.numerator_sets(), 44);
        assert_eq!(d.reach(), 7);
        // The SHA proxy: 41 key columns, 63 sets, reach 6.
        let s = Arch::from_ir(false, false, true).shape().unwrap();
        assert_eq!(s.key_columns(), 41);
        assert_eq!(s.numerator_sets(), 63);
        assert_eq!(s.reach(), 6);
        assert_eq!(s.blinding_factors, 5);
    }

    #[test]
    fn bincode_round_trips_the_verifier_bytes_of_the_deployed_keys() {
        // zswap/spend's `.verifier`, bytes 30..42.
        let z = Arch::from_bincode(&[1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!(z, Arch::from_ir(true, true, true));
        let d = Arch::from_bincode(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!(d, Arch::from_ir(false, true, false));
        assert_eq!(
            Arch::from_bincode(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            None
        );
    }

    #[test]
    fn fingerprints_point_at_the_rows_their_column_counts_come_from() {
        for (k, mbl, f, p, name, row) in FINGERPRINTS {
            let (got, shape) = fingerprint(*k, *mbl, *f, *p).unwrap();
            assert_eq!(got, *name);
            assert_eq!(shape.key_fixed(), *f, "{name}");
            assert_eq!(shape.permutation, *p, "{name}");
            assert_eq!(shape.source, ShapeSource::Fingerprint);
            assert_eq!(ARCH_SHAPES[*row].1.key_fixed(), *f);
        }
        assert_eq!(fingerprint(13, 8, 19, 9), None);
    }
}
