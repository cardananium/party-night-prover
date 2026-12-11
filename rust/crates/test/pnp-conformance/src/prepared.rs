//! Reusable keys for the browser workloads. A handle owns one exact relation,
//! SRS and quotient choice; proving never rebuilds or substitutes that key.
use crate::{read_srs, Prepared};
use pnp_prover::Quotient;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// The circuit sizes this module was compiled to instantiate.
pub fn circuit_k(witness_bytes: u32) -> Option<u32> {
    pnp_workload::sha_circuit_k(witness_bytes as usize)
}

/// An explicitly owned key. The saved witness is only for the deterministic
/// conformance entry point; `prove` always consumes the caller's witness.
pub enum PreparedProof {
    Small(Box<Prepared<24>>),
    Medium(Box<Prepared<128>>),
    Large(Box<Prepared<512>>),
}

impl PreparedProof {
    /// Test parameters, preserving the committed setup/witness RNG ordering.
    /// Never use this constructor for parameters that need a trusted ceremony.
    pub fn golden(witness_bytes: u32, seed: u64, quotient: Quotient) -> Option<Self> {
        Some(match witness_bytes {
            24 => Self::Small(Box::new(Prepared::seeded(seed).with_quotient(quotient))),
            128 => Self::Medium(Box::new(Prepared::seeded(seed).with_quotient(quotient))),
            512 => Self::Large(Box::new(Prepared::seeded(seed).with_quotient(quotient))),
            _ => return None,
        })
    }

    /// Decode a published SRS and prepare the circuit exactly once. The bytes
    /// are borrowed, never cloned; the returned key owns its decoded tables.
    pub fn with_srs(
        witness_bytes: u32,
        seed: u64,
        bytes: &[u8],
        quotient: Quotient,
    ) -> Option<Self> {
        let k = circuit_k(witness_bytes)?;
        let srs = read_srs(bytes)?;
        if srs.k < k {
            return None;
        }
        Some(match witness_bytes {
            24 => Self::Small(Box::new(
                Prepared::with_srs(srs, seed).with_quotient(quotient),
            )),
            128 => Self::Medium(Box::new(
                Prepared::with_srs(srs, seed).with_quotient(quotient),
            )),
            512 => Self::Large(Box::new(
                Prepared::with_srs(srs, seed).with_quotient(quotient),
            )),
            _ => unreachable!(),
        })
    }

    /// Prepare using the host's explicitly bounded SRS cache. The cache key
    /// includes every source byte, encoding, prover line and target k. Returned
    /// prepared keys share the immutable decoded tables until released.
    pub fn with_srs_cached(
        witness_bytes: u32,
        seed: u64,
        bytes: &[u8],
        quotient: Quotient,
        cache: &mut pnp_keygen::v2::SrsCache,
    ) -> std::io::Result<Self> {
        let k = circuit_k(witness_bytes).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "unsupported SHA circuit")
        })?;
        let srs = cache.prepare(bytes, midnight_proofs::utils::SerdeFormat::RawBytes, k)?;
        Ok(match witness_bytes {
            24 => Self::Small(Box::new(
                Prepared::with_shared_srs(srs, seed)?.with_quotient(quotient),
            )),
            128 => Self::Medium(Box::new(
                Prepared::with_shared_srs(srs, seed)?.with_quotient(quotient),
            )),
            512 => Self::Large(Box::new(
                Prepared::with_shared_srs(srs, seed)?.with_quotient(quotient),
            )),
            _ => unreachable!(),
        })
    }

    pub fn k(&self) -> u32 {
        match self {
            Self::Small(p) => p.k,
            Self::Medium(p) => p.k,
            Self::Large(p) => p.k,
        }
    }

    pub fn witness_bytes(&self) -> usize {
        match self {
            Self::Small(_) => 24,
            Self::Medium(_) => 128,
            Self::Large(_) => 512,
        }
    }

    /// The original deterministic witness, with an independently seeded proof.
    pub fn prove_golden(&self, seed: u64) -> Vec<u8> {
        let rng = ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
        match self {
            Self::Small(p) => p.prove_with_rng(rng),
            Self::Medium(p) => p.prove_with_rng(rng),
            Self::Large(p) => p.prove_with_rng(rng),
        }
    }

    /// A new witness and 256 bits of caller-supplied proof randomness. Callers
    /// must supply fresh cryptographic randomness for every non-test proof.
    pub fn prove(&self, witness: &[u8], randomness: [u8; 32]) -> Option<Vec<u8>> {
        let rng = ChaCha8Rng::from_seed(randomness);
        Some(match self {
            Self::Small(p) => p.prove_witness_with_rng(witness.try_into().ok()?, rng),
            Self::Medium(p) => p.prove_witness_with_rng(witness.try_into().ok()?, rng),
            Self::Large(p) => p.prove_witness_with_rng(witness.try_into().ok()?, rng),
        })
    }

    pub fn verify(&self, witness: &[u8], proof: &[u8]) -> bool {
        match self {
            Self::Small(p) => witness.try_into().is_ok_and(|w| p.verify_witness(w, proof)),
            Self::Medium(p) => witness.try_into().is_ok_and(|w| p.verify_witness(w, proof)),
            Self::Large(p) => witness.try_into().is_ok_and(|w| p.verify_witness(w, proof)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reused_key_proves_new_witnesses_and_randomness() {
        let p = PreparedProof::golden(24, 7, Quotient::ClassMajor).unwrap();
        assert_eq!(p.k(), 13);
        let expected = crate::proof_bytes_mode(24, 7, Quotient::ClassMajor).unwrap();
        assert_eq!(p.prove_golden(7), expected);
        let first = [9; 24];
        let second = [10; 24];
        let a = p.prove(&first, [1; 32]).unwrap();
        let b = p.prove(&second, [2; 32]).unwrap();
        let c = p.prove(&first, [3; 32]).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(p.verify(&first, &a));
        assert!(p.verify(&second, &b));
        assert!(p.verify(&first, &c));
        assert!(!p.verify(&second, &a));
        assert!(p.prove(&[1; 23], [1; 32]).is_none());
    }
}

#[cfg(test)]
mod srs_tests {
    use super::*;
    use midnight_proofs::utils::SerdeFormat;

    #[test]
    fn cached_downsize_shares_tables_and_keeps_exact_proof_bytes() {
        let source = pnp_keygen::v2::Srs::unsafe_setup(14, ChaCha8Rng::seed_from_u64(67));
        let mut bytes = Vec::new();
        source.write(&mut bytes, SerdeFormat::RawBytes).unwrap();
        let reference = Prepared::<24>::with_srs(source, 9);
        let mut cache = pnp_keygen::v2::SrsCache::new(16 << 20);
        let a = PreparedProof::with_srs_cached(24, 9, &bytes, Quotient::ClassMajor, &mut cache)
            .unwrap();
        let b = PreparedProof::with_srs_cached(24, 9, &bytes, Quotient::IndexMajor, &mut cache)
            .unwrap();
        assert_eq!(cache.counts(), (1, 1));
        match (&a, &b) {
            (PreparedProof::Small(a), PreparedProof::Small(b)) => assert_eq!(
                a.srs().g_lagrange_affine.as_ptr(),
                b.srs().g_lagrange_affine.as_ptr()
            ),
            _ => panic!("wrong relation"),
        }
        let proof = a.prove_golden(9);
        assert_eq!(proof, b.prove_golden(9));
        assert_eq!(
            proof,
            reference.prove_with_rng(ChaCha8Rng::seed_from_u64(9 ^ 0x9E37_79B9_7F4A_7C15))
        );
        assert!(reference.verify(&proof));
        cache.trim();
        assert_eq!(cache.retained_bytes(), 0);
        assert!(cache.live_bytes() > 0);
        drop(a);
        drop(b);
        assert_eq!(cache.live_bytes(), 0);
    }

    #[test]
    fn published_parameter_handle_matches_one_shot_and_rejects_bad_files() {
        let original = Prepared::<24>::seeded(7);
        let mut bytes = Vec::new();
        original
            .srs()
            .write(&mut bytes, SerdeFormat::RawBytes)
            .unwrap();
        drop(original);
        let p = PreparedProof::with_srs(24, 9, &bytes, Quotient::ClassMajor).unwrap();
        let proof = p.prove_golden(9);
        assert_eq!(
            proof,
            crate::proof_bytes_with_srs_mode(24, 9, &bytes, Quotient::IndexMajor).unwrap()
        );
        let (reference, valid) = crate::prove_and_verify_with_srs(24, 9, &bytes).unwrap();
        assert!(valid);
        assert_eq!(reference, proof);
        assert!(PreparedProof::with_srs(25, 9, &bytes, Quotient::ClassMajor).is_none());
        assert!(PreparedProof::with_srs(512, 9, &bytes, Quotient::ClassMajor).is_none());
        bytes.pop();
        assert!(PreparedProof::with_srs(24, 9, &bytes, Quotient::ClassMajor).is_none());
        assert!(crate::read_srs(&64u32.to_le_bytes()).is_none());
    }
}
