//! Borrowed inputs in the bridge's existing GPU representation.
//!
//! Scalars are canonical integers, bases are the existing Montgomery affine
//! words. Validation does not convert either array back to curve types. In
//! particular, an all-zero affine encoding remains the point at infinity.

use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{words, CpuBackend, MsmBackend};
use std::{borrow::Cow, ops::Range};

// BLS12-381 scalar modulus, little-endian u32 limbs. The test below pins this
// against the curve library, as well as checking the exact acceptance boundary.
const SCALAR_MODULUS: [u32; 8] = [
    0x00000001, 0xffffffff, 0xfffe5bfe, 0x53bda402, 0x09a1d805, 0x3339d808, 0x299d7d48, 0x73eda753,
];

fn scalar_is_canonical(scalar: &[u32]) -> bool {
    // Fixed eight-limb subtraction; valid scalars do not take a branch based
    // on how many leading words they share with the modulus.
    let mut borrow = 0u64;
    for (&word, &modulus) in scalar.iter().zip(&SCALAR_MODULUS) {
        borrow = (word as u64).wrapping_sub(modulus as u64 + borrow) >> 63;
    }
    borrow != 0
}

/// Validated, borrowed inputs to [`crate::WebgpuBackend::msm_g1_words_async`].
///
/// This is the same transport as `pnp_accel::words`: eight canonical words per
/// scalar and 24 words per affine base. Bases retain that API's contract: they
/// must encode valid subgroup points in blst's affine layout, including its
/// all-zero infinity. This constructor checks lengths and scalar canonicality;
/// like `words::bases_from_words`, it does not perform a subgroup check.
#[derive(Clone, Copy, Debug)]
pub struct CanonicalMsm<'a> {
    scalars: &'a [u32],
    bases: &'a [u32],
}

impl<'a> CanonicalMsm<'a> {
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub fn new(scalars: &'a [u32], bases: &'a [u32]) -> Option<Self> {
        if !scalars.len().is_multiple_of(words::SCALAR_WORDS)
            || !bases.len().is_multiple_of(words::BASE_WORDS)
            || scalars.len() / words::SCALAR_WORDS != bases.len() / words::BASE_WORDS
            || scalars
                .chunks_exact(words::SCALAR_WORDS)
                .any(|s| !scalar_is_canonical(s))
        {
            return None;
        }
        Some(Self { scalars, bases })
    }

    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub(crate) fn new_batch(scalars: &'a [u32], bases: &'a [u32], jobs: usize) -> Option<Self> {
        if jobs == 0
            || jobs > 4
            || !bases.len().is_multiple_of(words::BASE_WORDS)
            || scalars.len()
                != (bases.len() / words::BASE_WORDS)
                    .checked_mul(jobs)?
                    .checked_mul(words::SCALAR_WORDS)?
            || scalars
                .chunks_exact(words::SCALAR_WORDS)
                .any(|s| !scalar_is_canonical(s))
        {
            return None;
        }
        Some(Self { scalars, bases })
    }

    pub fn len(&self) -> usize {
        self.bases.len() / words::BASE_WORDS
    }

    pub fn is_empty(&self) -> bool {
        self.scalars.is_empty()
    }

    fn slice(self, range: Range<usize>) -> Self {
        Self {
            scalars: &self.scalars
                [range.start * words::SCALAR_WORDS..range.end * words::SCALAR_WORDS],
            bases: &self.bases[range.start * words::BASE_WORDS..range.end * words::BASE_WORDS],
        }
    }

    /// Decode only for a CPU answer or an explicit typed-path comparison.
    pub fn decode(self) -> (Vec<Fq>, Vec<G1Affine>) {
        (
            words::scalars_from_words(self.scalars).expect("validated canonical scalars"),
            words::bases_from_words(self.bases).expect("validated affine word length"),
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum MsmInput<'a> {
    Typed(&'a [Fq], &'a [G1Affine]),
    Canonical(CanonicalMsm<'a>),
}

impl<'a> MsmInput<'a> {
    pub fn len(self) -> usize {
        match self {
            Self::Typed(_, bases) => bases.len(),
            Self::Canonical(input) => input.len(),
        }
    }

    pub fn slice(self, range: Range<usize>) -> Self {
        match self {
            Self::Typed(scalars, bases) => Self::Typed(&scalars[range.clone()], &bases[range]),
            Self::Canonical(input) => Self::Canonical(input.slice(range)),
        }
    }

    pub fn words(self) -> (Cow<'a, [u32]>, &'a [u32]) {
        match self {
            Self::Typed(scalars, bases) => (
                Cow::Owned(words::scalar_words(scalars)),
                words::base_words(bases),
            ),
            Self::Canonical(input) => (Cow::Borrowed(input.scalars), input.bases),
        }
    }

    pub fn on_cpu(self, cpu: &CpuBackend) -> G1Projective {
        match self {
            Self::Typed(scalars, bases) => cpu.msm_g1(scalars, bases),
            Self::Canonical(input) => {
                let (scalars, bases) = input.decode();
                cpu.msm_g1(&scalars, &bases)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::{Field, PrimeField};
    use group::prime::PrimeCurveAffine;
    use rand::{RngCore, SeedableRng};

    #[test]
    fn canonicality_matches_the_curve_at_boundaries_and_random_words() {
        assert_eq!(
            Fq::MODULUS.trim_start_matches("0x"),
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
        );
        let base = [0; words::BASE_WORDS];
        let mut below = SCALAR_MODULUS;
        below[0] -= 1;
        let mut above = SCALAR_MODULUS;
        above[0] += 1;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xcab01ca1);
        for s in [[0; 8], below, SCALAR_MODULUS, above, [u32::MAX; 8]]
            .into_iter()
            .chain((0..1024).map(|_| std::array::from_fn(|_| rng.next_u32())))
        {
            assert_eq!(
                CanonicalMsm::new(&s, &base).is_some(),
                words::scalars_from_words(&s).is_some()
            );
        }
    }

    #[test]
    fn lengths_are_exact_and_empty_inputs_are_valid() {
        assert!(CanonicalMsm::new(&[], &[]).unwrap().is_empty());
        for (sc, bs) in [
            (7, 24),
            (9, 24),
            (8, 23),
            (8, 25),
            (0, 24),
            (8, 0),
            (16, 24),
        ] {
            assert!(CanonicalMsm::new(&vec![0; sc], &vec![0; bs]).is_none());
        }
    }

    #[test]
    fn words_borrow_the_original_buffers_and_preserve_infinity() {
        let scalars = [Fq::ZERO, Fq::ONE, -Fq::ONE];
        let bases = [
            G1Affine::generator(),
            G1Affine::identity(),
            G1Affine::generator(),
        ];
        let sc = words::scalar_words(&scalars);
        let bs = words::base_words(&bases);
        let input = CanonicalMsm::new(&sc, bs).unwrap();
        let (out_sc, out_bs) = MsmInput::Canonical(input).words();
        assert!(matches!(out_sc, Cow::Borrowed(_)));
        assert_eq!(out_sc.as_ptr(), sc.as_ptr());
        assert_eq!(out_bs.as_ptr(), bs.as_ptr());
        assert_eq!(input.decode(), (scalars.to_vec(), bases.to_vec()));
        let (part_sc, part_bs) = input.slice(1..3).decode();
        assert_eq!(part_sc, scalars[1..]);
        assert_eq!(part_bs, bases[1..]);
    }
}
