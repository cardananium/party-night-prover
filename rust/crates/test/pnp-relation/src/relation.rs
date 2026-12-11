// ONE SOURCE FILE, INCLUDED TWICE.
//
// `include!`d into `crate::v1` (midnight-proofs 0.7.1 + curves 0.2.0 +
// circuits 6.1.0 + zk-stdlib 1.1.0) and into `crate::v2` (0.8.2 + 0.3.1 +
// 7.2.4 + 2.3.5). Nothing here names a version. Every crate is reached through
// `self::dep::*`, which the enclosing module binds to that line's crates, and
// the three places where the two zk-stdlib APIs genuinely differ are reached
// through `line_error_assoc!`, `line_optimal_k` and `line_cost_model`, which
// the enclosing module also supplies.
//
// This is what "the same relation on both lines" has to mean if the comparison
// is to be worth anything: not two files that look alike, one file that is
// compiled twice.

use self::dep::circuits::{
    instructions::{AssignmentInstructions, PublicInputInstructions},
    types::{AssignedByte, Instantiable},
};
use self::dep::proofs::{
    circuit::{Layouter, Value},
    plonk::Error,
    poly::kzg::params::ParamsVerifierKZG,
    transcript::{CircuitTranscript, Transcript},
};
use self::dep::stdlib::{Relation, ZkStdLib, ZkStdLibArch};
use blake2b_simd::State as Blake2bState;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::Digest;

/// The scalar field. Same field on both lines, two different Rust types.
pub type F = <self::dep::curves::Bls12 as self::dep::curves::pairing::Engine>::Fr;

/// A production-shaped Midnight relation: SHA-256 preimage on `ZkStdLib`.
///
/// The witness length is a const parameter so the same relation can be swept
/// across circuit sizes: 24 bytes lands at k=13, 128 bytes at k=14.
///
/// At N=24 its cost model is identical field-for-field to `zswap/sign.zkir`
/// (k=13, table_rows 7933, degree 5, 8 advice / 41 fixed / 3 lookups / 9
/// permutations, size 4304), which is why it is the benchmark shape — though
/// under the feature-parity goal it is a benchmark and not a substitute for
/// real ZKIR.
#[derive(Clone, Default)]
pub struct ShaPreImage<const N: usize>;

impl<const N: usize> Relation for ShaPreImage<N> {
    type Instance = [u8; 32];
    type Witness = [u8; N];
    // zk-stdlib 2.3.5 added an associated error type to `Relation`; 1.1.0 has
    // none and hard-codes `plonk::Error`. Binding it to `plonk::Error` makes
    // every method signature below identical on both lines, so this one line is
    // the entire difference.
    line_error_assoc!();

    fn format_instance(instance: &Self::Instance) -> Result<Vec<F>, Error> {
        Ok(instance.iter().flat_map(AssignedByte::<F>::as_public_input).collect())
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
        output.iter().try_for_each(|b| std_lib.constrain_as_public_input(layouter, b))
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

/// Everything a prover run needs, set up once and reused across repetitions.
pub struct Prepared<const N: usize> {
    pub k: u32,
    relation: ShaPreImage<N>,
    srs: self::dep::keygen::Srs,
    key: self::dep::keygen::Key,
    vk: self::dep::stdlib::MidnightVK,
    verifier: ParamsVerifierKZG<self::dep::curves::Bls12>,
    max_bit_len: u8,
    instance: [u8; 32],
    witness: [u8; N],
}

impl<const N: usize> Prepared<N> {
    pub fn seeded(seed: u64) -> Self {
        Self::build(&mut ChaCha8Rng::seed_from_u64(seed))
    }

    fn build(rng: &mut ChaCha8Rng) -> Self {
        let relation: ShaPreImage<N> = ShaPreImage;
        let k = line_optimal_k(&relation);
        // Same draws in the same order as before: the SRS trapdoor, then the witness.
        let srs = self::dep::keygen::Srs::unsafe_setup(k, &mut *rng);
        let witness: [u8; N] = core::array::from_fn(|_| rng.gen());
        let instance: [u8; 32] = sha2::Sha256::digest(witness).into();

        // Verification stays upstream's: its verifying key from its keygen on
        // the same points. The `max_bit_len` that keygen chose is read back
        // from the key's bytes, which is the one public place it lives.
        let params = srs.to_params();
        let vk = self::dep::stdlib::setup_vk(&params, &relation);
        let verifier = params.verifier_params();
        drop(params);
        let max_bit_len = {
            let fmt = self::dep::proofs::utils::SerdeFormat::RawBytesUnchecked;
            let mut bytes = Vec::new();
            vk.write(&mut bytes, fmt).expect("in-memory write");
            // The inner key's actual written length, not `bytes_length()`,
            // which over-counts its header.
            let mut inner = Vec::new();
            vk.vk().write(&mut inner, fmt).expect("in-memory write");
            bytes[bytes.len() - inner.len() - 4 - 1]
        };
        let circuit = line_circuit(&relation, k, max_bit_len, Value::unknown(), Value::unknown());
        let key = self::dep::keygen::keygen(&srs, k, &circuit).expect("keygen");

        Prepared {
            k,
            relation,
            srs,
            key,
            vk,
            verifier,
            max_bit_len,
            instance,
            witness,
        }
    }

    pub fn prove_with_rng(&self, mut rng: impl rand::RngCore + rand::CryptoRng) -> Vec<u8> {
        let circuit = line_circuit(&self.relation, self.k, self.max_bit_len, Value::known(self.instance), Value::known(self.witness));
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        self::dep::prover::prove(&self.srs, &self.key, &circuit, 1, &[&com_inst[..], &pi[..]], pnp_prover::Quotient::ClassMajor, &mut t, &mut rng)
            .expect("proof generation should not fail");
        t.finalize()
    }

    /// [`prove_with_rng`](Self::prove_with_rng) through the paged prover:
    /// the key copied into a `MemBlob` index, scratch on a
    /// `MemBlob`, every block and window size from `budget`. The same bytes
    /// on this line as on the other — what holds the paged 0.7 prover to
    /// `goldens/proofs-v1.txt`.
    pub fn prove_paged_with_rng(&self, budget: &pnp_store::Budget, mut rng: impl rand::RngCore + rand::CryptoRng) -> Vec<u8> {
        let circuit = line_circuit(&self.relation, self.k, self.max_bit_len, Value::known(self.instance), Value::known(self.witness));
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        self::dep::prover::prove_paged_in_memory(&self.srs, &self.key, budget, &circuit, 1, &[&com_inst[..], &pi[..]], &mut t, &mut rng)
            .expect("paged proof generation should not fail");
        t.finalize()
    }

    /// [`prove_paged_with_rng`](Self::prove_paged_with_rng) with the scratch
    /// store of the caller's choosing (a `TieredBlob` over a file, say), the
    /// key and SRS resident as there — the same bytes whatever the blob.
    pub fn prove_paged_with_scratch_and_rng(
        &self,
        scratch: &pnp_store::Store<self::dep::curves::Fq>,
        budget: &pnp_store::Budget,
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let circuit = line_circuit(&self.relation, self.k, self.max_bit_len, Value::known(self.instance), Value::known(self.witness));
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        self::dep::prover::prove_paged_with_scratch(&self.srs, &self.key, scratch, budget, &circuit, 1, &[&com_inst[..], &pi[..]], &mut t, &mut rng)
            .expect("paged proof generation should not fail");
        t.finalize()
    }

    /// [`prove_paged_with_scratch_and_rng`](Self::prove_paged_with_scratch_and_rng)
    /// under a resumable session, as the 0.8 line's
    /// `pnp_workload::Prepared::prove_paged_resumable`.
    pub fn prove_paged_resumable<R: self::dep::prover::resume::ResumableRng>(
        &self,
        scratch: &pnp_store::Store<self::dep::curves::Fq>,
        budget: &pnp_store::Budget,
        rng: &mut R,
        session: &mut self::dep::prover::resume::Session<'_>,
    ) -> Result<Vec<u8>, pnp_prover::Error> {
        let circuit = line_circuit(&self.relation, self.k, self.max_bit_len, Value::known(self.instance), Value::known(self.witness));
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        self::dep::prover::prove_paged_with_scratch_resumable(&self.srs, &self.key, scratch, budget, &circuit, 1, &[&com_inst[..], &pi[..]], &mut t, rng, session)?;
        Ok(t.finalize())
    }

    pub fn verify(&self, proof: &[u8]) -> bool {
        self::dep::stdlib::verify::<ShaPreImage<N>, Blake2bState>(
            &self.verifier,
            &self.vk,
            &self.instance,
            None,
            proof,
        )
        .is_ok()
    }

    pub fn cost_model(&self) -> String {
        line_cost_model(&self.relation)
    }

    /// Hex SHA-256 of the serialised SRS.
    ///
    /// `src/poly/kzg/params.rs` is byte-identical between 0.7.1 and 0.8.2
    /// (`diff -u` over the two published crates returns nothing), so a seeded
    /// `unsafe_setup` must produce the same parameters on both lines. Checking
    /// it rather than assuming it is what makes a difference in proof bytes
    /// attributable to the prover: same relation, same witness, same SRS, same
    /// prover seed, different output.
    pub fn srs_digest(&self) -> String {
        let mut buf = Vec::new();
        self.srs
            .write(&mut buf, self::dep::proofs::utils::SerdeFormat::RawBytes)
            .expect("srs serialisation");
        hex(&sha2::Sha256::digest(&buf))
    }
}

/// The conformance entry point: hex SHA-256 of a proof produced from `seed`.
///
/// The prover RNG is seeded separately from the setup, with the same
/// `seed ^ 0x9E37_79B9_7F4A_7C15` mix `pnp-conformance` uses, so the hashes
/// this returns on the 0.8 line are directly comparable with the repo's
/// committed goldens.
pub fn proof_hash<const N: usize>(seed: u64) -> String {
    hex(&sha2::Sha256::digest(proof_bytes::<N>(seed)))
}

/// The full transcript, for byte-wise comparison when something diverges.
pub fn proof_bytes<const N: usize>(seed: u64) -> Vec<u8> {
    let prepared = Prepared::<N>::seeded(seed);
    let rng = ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    prepared.prove_with_rng(rng)
}

/// [`proof_bytes`] through the paged prover at `budget` — the same seeding,
/// so the hash is directly comparable with the committed goldens.
pub fn proof_bytes_paged<const N: usize>(seed: u64, budget: &pnp_store::Budget) -> Vec<u8> {
    let prepared = Prepared::<N>::seeded(seed);
    let rng = ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    prepared.prove_paged_with_rng(budget, rng)
}

/// Hex SHA-256 of [`proof_bytes_paged`].
pub fn proof_hash_paged<const N: usize>(seed: u64, budget: &pnp_store::Budget) -> String {
    hex(&sha2::Sha256::digest(proof_bytes_paged::<N>(seed, budget)))
}

/// One line's complete result for a seed: what it proved and what it accepts.
pub struct Run {
    /// The proof transcript.
    pub bytes: Vec<u8>,
    /// Hex SHA-256 of `bytes`.
    pub hash: String,
    /// Did this line's own verifier accept its own proof?
    pub self_verifies: bool,
    /// Did this line's verifier accept a proof handed to it from elsewhere?
    /// `None` when none was offered.
    pub foreign_accepted: Option<bool>,
    /// Circuit size this line chose for the relation.
    pub k: u32,
    /// Hex SHA-256 of the serialised SRS.
    pub srs: String,
    /// Circuit shape, as this line's cost model reports it.
    pub cost_model: String,
    /// SRS generation plus key generation. Reported separately because it is
    /// an order of magnitude larger than proving at these sizes and would
    /// otherwise swamp the number people actually compare.
    pub setup_ms: f64,
    /// Proving alone.
    pub prove_ms: f64,
    /// Verifying its own proof.
    pub verify_ms: f64,
}

/// Prove, self-verify, and report everything needed to compare two lines.
///
/// `foreign` is a proof from the *other* line, checked against this line's
/// verifier. That is the executable form of the claim that the two proof
/// formats are not interchangeable.
pub fn run<const N: usize>(seed: u64, foreign: Option<&[u8]>) -> Run {
    let t = std::time::Instant::now();
    let prepared = Prepared::<N>::seeded(seed);
    let setup_ms = t.elapsed().as_secs_f64() * 1e3;

    let rng = ChaCha8Rng::seed_from_u64(seed ^ 0x9E37_79B9_7F4A_7C15);
    let t = std::time::Instant::now();
    let bytes = prepared.prove_with_rng(rng);
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;

    let hash = hex(&sha2::Sha256::digest(&bytes));

    let t = std::time::Instant::now();
    let self_verifies = prepared.verify(&bytes);
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;

    let foreign_accepted = foreign.map(|p| prepared.verify(p));

    Run {
        bytes,
        hash,
        self_verifies,
        foreign_accepted,
        k: prepared.k,
        srs: prepared.srs_digest(),
        cost_model: prepared.cost_model(),
        setup_ms,
        prove_ms,
        verify_ms,
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}
