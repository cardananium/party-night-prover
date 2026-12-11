//! Two workloads, deliberately different in shape.
//!
//! * [`synthetic`] — the 3-advice/4-fixed circuit from midnight-proofs' own
//!   `benches/plonk.rs`. Narrow, no lookups. A control: it isolates commitment
//!   cost because almost nothing else happens in it.
//! * [`real`] — a SHA-256 preimage built on `ZkStdLib`, the same chip machinery
//!   Compact contracts compile onto. 8 advice / 41 fixed / 3 lookups / 9
//!   permutation columns at degree 5. This is the shape that matters.
//!
//! The gap between the two is the point: on the synthetic circuit commitment
//! MSMs are ~85 % of prover time, on the real one they are ~50 % and quotient
//! evaluation takes another ~30 %. Optimising against the wrong shape sends you
//! at the wrong bottleneck.
//!
//! [`prove_real`] is the single entry point shared by the desktop harness and
//! the mobile static library, so both measure exactly the same work.

#[cfg(feature = "deployed")]
pub mod deployed;
pub mod real;
pub mod synthetic;
#[cfg(feature = "tx")]
pub mod tx;

use blake2b_simd::State as Blake2bState;
use midnight_curves::Bls12;
use midnight_proofs::{
    circuit::Value,
    poly::kzg::params::ParamsVerifierKZG,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_zk_stdlib::{MidnightCircuit, Relation};
use pnp_keygen::v2::{keygen, write_pk, write_vk, Key, Srs};
use pnp_prover::Quotient;
use rand::{rngs::OsRng, Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use real::ShaPreImage;
use sha2::Digest;
use std::sync::Arc;

/// Verified sizes for the fixed SHA relations instantiated by native/wasm
/// hosts. Unknown relations retain the general upstream cost-model path.
pub fn sha_circuit_k(witness_bytes: usize) -> Option<u32> {
    match witness_bytes {
        24 | 128 => Some(13),
        512 => Some(15),
        _ => None,
    }
}

fn sha_k<const N: usize>(relation: &ShaPreImage<N>) -> u32 {
    // Larger native probe fixtures are not part of the browser handle ABI.
    match N {
        2048 => 16,
        8192 => 18,
        _ => sha_circuit_k(N).unwrap_or_else(|| midnight_zk_stdlib::optimal_k(relation)),
    }
}

/// A relation, sized, keyed and witnessed — everything a proof needs, on our
/// prover. The verifying key is read by upstream from our key's encoding;
/// verification uses upstream's verifier. Independent keygen compatibility
/// remains covered by the keygen and workload tests.
pub struct Prepared<const N: usize> {
    pub k: u32,
    relation: ShaPreImage<N>,
    srs: Arc<Srs>,
    key: Key,
    vk: midnight_zk_stdlib::MidnightVK,
    verifier: ParamsVerifierKZG<Bls12>,
    instance: [u8; 32],
    witness: [u8; N],
    quotient: Quotient,
}

impl<const N: usize> Prepared<N> {
    // Building a `Prepared` runs keygen, which a `Default` impl would hide.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::build(&mut ChaCha8Rng::from_entropy())
    }

    /// Every random choice — the SRS trapdoor and the witness — derived from
    /// `seed`, in this order, so proof bytes compare across runs, machines and
    /// prover versions. The committed goldens are functions of this.
    pub fn seeded(seed: u64) -> Self {
        Self::build(&mut ChaCha8Rng::seed_from_u64(seed))
    }

    /// From a published SRS, downsized to the circuit's k.
    pub fn with_srs(mut srs: Srs, witness_seed: u64) -> Self {
        let relation: ShaPreImage<N> = ShaPreImage;
        let k = sha_k(&relation);
        assert!(
            srs.k >= k,
            "this circuit needs k={k} and the SRS carries k={}; \
             bls_filecoin_2p{k} or larger is the file to use",
            srs.k
        );
        if srs.k > k {
            srs.downsize(k);
        }
        let mut rng = ChaCha8Rng::seed_from_u64(witness_seed);
        let witness: [u8; N] = core::array::from_fn(|_| rng.gen());
        Self::finish(relation, k, srs, witness)
    }

    /// Prepare a key against an immutable, already correctly downsized SRS.
    /// The exact-k requirement prevents silently truncating a Lagrange table;
    /// [`pnp_keygen::v2::SrsCache`] constructs reusable inputs for this method.
    pub fn with_shared_srs(srs: Arc<Srs>, witness_seed: u64) -> std::io::Result<Self> {
        let relation: ShaPreImage<N> = ShaPreImage;
        let k = sha_k(&relation);
        if srs.k != k {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "shared SRS must have exactly the circuit k",
            ));
        }
        let mut rng = ChaCha8Rng::seed_from_u64(witness_seed);
        let witness = core::array::from_fn(|_| rng.gen());
        Ok(Self::finish_shared_mode(
            relation,
            k,
            srs,
            witness,
            reference_preparation(),
        ))
    }

    fn build(rng: &mut ChaCha8Rng) -> Self {
        pnp_accel::execution::checkpoint();
        let relation: ShaPreImage<N> = ShaPreImage;
        let k = sha_k(&relation);
        let srs = Srs::unsafe_setup(k, &mut *rng);
        pnp_accel::execution::checkpoint();
        let witness: [u8; N] = core::array::from_fn(|_| rng.gen());
        Self::finish(relation, k, srs, witness)
    }

    fn finish(relation: ShaPreImage<N>, k: u32, srs: Srs, witness: [u8; N]) -> Self {
        Self::finish_mode(relation, k, srs, witness, reference_preparation())
    }

    fn finish_mode(
        relation: ShaPreImage<N>,
        k: u32,
        mut srs: Srs,
        witness: [u8; N],
        reference: bool,
    ) -> Self {
        srs.compact();
        Self::finish_shared_mode(relation, k, Arc::new(srs), witness, reference)
    }

    fn finish_shared_mode(
        relation: ShaPreImage<N>,
        k: u32,
        srs: Arc<Srs>,
        witness: [u8; N],
        reference: bool,
    ) -> Self {
        pnp_accel::execution::checkpoint();
        // The reference retains both the full SRS round trip and independent
        // upstream synthesis, so native A/B can isolate preparation work.
        let started = prepare_start();
        let upstream = reference.then(|| {
            let params = srs.to_params();
            prepare_stage("upstream_params", started);
            let vk_started = prepare_start();
            let vk = midnight_zk_stdlib::setup_vk(&params, &relation);
            prepare_stage("upstream_vk", vk_started);
            (vk, params.verifier_params())
        });
        let key_started = prepare_start();
        let circuit = MidnightCircuit::new(&relation, Value::unknown(), Value::unknown(), Some(k));
        let key = keygen(&srs, k, &circuit).expect("keygen");
        pnp_accel::execution::checkpoint();
        prepare_stage("keygen", key_started);
        let verifier_started = prepare_start();
        let (vk, verifier) = upstream.unwrap_or_else(|| {
            // MidnightVK's wrapper carries architecture, k, and public-input
            // count. This workload always exposes the 32-byte SHA digest;
            // derive its field count through the relation's own formatter.
            let mut bytes = Vec::new();
            relation
                .used_chips()
                .write(&mut bytes)
                .expect("architecture");
            bytes.push(u8::try_from(k).expect("MidnightVK k"));
            let public_inputs = <ShaPreImage<N> as Relation>::format_instance(&[0; 32])
                .expect("SHA public-input format")
                .len();
            bytes.extend_from_slice(
                &u32::try_from(public_inputs)
                    .expect("public-input count")
                    .to_le_bytes(),
            );
            write_vk(&key, &mut bytes, SerdeFormat::RawBytesUnchecked).expect("in-memory VK write");
            let vk = midnight_zk_stdlib::MidnightVK::read(
                &mut &bytes[..],
                SerdeFormat::RawBytesUnchecked,
            )
            .expect("reading our compatible VK");
            (vk, srs.verifier_params())
        });
        prepare_stage("verifier", verifier_started);
        let instance: [u8; 32] = sha2::Sha256::digest(witness).into();
        Prepared {
            k,
            relation,
            srs,
            key,
            vk,
            verifier,
            instance,
            witness,
            quotient: Quotient::ClassMajor,
        }
    }

    /// Choose the quotient path. Both give the same bytes; class-major holds
    /// `n` values per column instead of `c * n`.
    pub fn with_quotient(mut self, quotient: Quotient) -> Self {
        self.quotient = quotient;
        self
    }

    pub fn prove(&self) -> usize {
        self.prove_with_rng(OsRng).len()
    }

    pub fn prove_with_rng(&self, rng: impl rand::RngCore + rand::CryptoRng) -> Vec<u8> {
        self.prove_witness_with_rng(self.witness, rng)
    }

    /// Reuse this relation's key and SRS with a new witness and fresh randomness.
    /// Neither is part of the prepared key's identity.
    pub fn prove_witness_with_rng(
        &self,
        witness: [u8; N],
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let instance: [u8; 32] = sha2::Sha256::digest(witness).into();
        let circuit = MidnightCircuit::new(
            &self.relation,
            Value::known(instance),
            Value::known(witness),
            Some(self.k),
        );
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove(
            &self.srs,
            &self.key,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            self.quotient,
            &mut t,
            &mut rng,
        )
        .expect("proof generation should not fail");
        t.finalize()
    }

    /// [`prove_with_rng`](Self::prove_with_rng) through the paged prover:
    /// the key's columns copied into a `MemBlob` index, scratch on
    /// a `MemBlob`, every block and window size derived from `budget`. The
    /// same bytes — `pnp-prover/tests/paged_goldens.rs` holds it to the
    /// committed goldens at every block size.
    pub fn prove_paged_with_rng(
        &self,
        budget: &pnp_store::Budget,
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let circuit = MidnightCircuit::new(
            &self.relation,
            Value::known(self.instance),
            Value::known(self.witness),
            Some(self.k),
        );
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_in_memory(
            &self.srs,
            &self.key,
            budget,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            &mut t,
            &mut rng,
        )
        .expect("paged proof generation should not fail");
        t.finalize()
    }

    /// [`prove_paged_with_rng`](Self::prove_paged_with_rng) with the scratch
    /// store of the caller's choosing — a `TieredBlob` over a file, say — the
    /// key and SRS resident as there. The same bytes whatever the blob:
    /// `pnp-prover/tests/tiered_goldens.rs`.
    pub fn prove_paged_with_scratch_and_rng(
        &self,
        scratch: &pnp_store::Store<midnight_curves::Fq>,
        budget: &pnp_store::Budget,
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let circuit = MidnightCircuit::new(
            &self.relation,
            Value::known(self.instance),
            Value::known(self.witness),
            Some(self.k),
        );
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_with_scratch(
            &self.srs,
            &self.key,
            scratch,
            budget,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            &mut t,
            &mut rng,
        )
        .expect("paged proof generation should not fail");
        t.finalize()
    }

    /// [`prove_paged_with_scratch_and_rng`](Self::prove_paged_with_scratch_and_rng)
    /// under a resumable session: the caller's scratch
    /// (reopened with the record's layout on a resume), the caller's RNG and
    /// session. Returns the proof bytes, or the prover's error (an
    /// `Interrupted` for the tests' interrupt, a `Resume` refusal).
    pub fn prove_paged_resumable<R: pnp_prover::v2::resume::ResumableRng>(
        &self,
        scratch: &pnp_store::Store<midnight_curves::Fq>,
        budget: &pnp_store::Budget,
        rng: &mut R,
        session: &mut pnp_prover::v2::resume::Session<'_>,
    ) -> Result<Vec<u8>, pnp_prover::Error> {
        let circuit = MidnightCircuit::new(
            &self.relation,
            Value::known(self.instance),
            Value::known(self.witness),
            Some(self.k),
        );
        let com_inst = <ShaPreImage<N> as Relation>::format_committed_instances(&self.witness);
        let pi = <ShaPreImage<N> as Relation>::format_instance(&self.instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_with_scratch_resumable(
            &self.srs,
            &self.key,
            scratch,
            budget,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            &mut t,
            rng,
            session,
        )?;
        Ok(t.finalize())
    }

    pub fn cost_model(&self) -> String {
        format!("{:?}", midnight_zk_stdlib::cost_model(&self.relation, None))
    }

    /// The key in `MidnightPK::write`'s layout: `[k][relation][ProvingKey]`
    /// on this line (the relation writes nothing).
    pub fn write_pk<W: std::io::Write>(
        &self,
        writer: &mut W,
        format: midnight_proofs::utils::SerdeFormat,
    ) -> std::io::Result<()> {
        writer.write_all(&[self.k as u8])?;
        self.relation.write_relation(writer)?;
        write_pk(&self.key, writer, format)
    }

    pub fn relation(&self) -> &ShaPreImage<N> {
        &self.relation
    }

    pub fn srs(&self) -> &Srs {
        &self.srs
    }

    pub fn pk(&self) -> &Key {
        &self.key
    }

    pub fn instance(&self) -> &[u8; 32] {
        &self.instance
    }

    pub fn witness(&self) -> [u8; N] {
        self.witness
    }

    pub fn verify(&self, proof: &[u8]) -> bool {
        self.verify_witness(self.witness, proof)
    }

    /// Verify a proof for a witness supplied to `prove_witness_with_rng`.
    pub fn verify_witness(&self, witness: [u8; N], proof: &[u8]) -> bool {
        let instance: [u8; 32] = sha2::Sha256::digest(witness).into();
        midnight_zk_stdlib::verify::<ShaPreImage<N>, Blake2bState>(
            &self.verifier,
            &self.vk,
            &instance,
            None,
            proof,
        )
        .is_ok()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn reference_preparation() -> bool {
    std::env::var_os("PNP_PREPARE_REFERENCE").is_some()
}
#[cfg(target_arch = "wasm32")]
fn reference_preparation() -> bool {
    false
}

#[cfg(not(target_arch = "wasm32"))]
fn prepare_start() -> Option<std::time::Instant> {
    std::env::var_os("PNP_TRACE_PREPARE").map(|_| std::time::Instant::now())
}
#[cfg(not(target_arch = "wasm32"))]
fn prepare_stage(name: &str, started: Option<std::time::Instant>) {
    if let Some(t) = started {
        eprintln!(
            "PNP_PREPARE {name} {:.3} ms",
            t.elapsed().as_secs_f64() * 1000.0
        );
    }
}
// No clock off the host (`Instant::now` panics on wasm32-unknown-unknown), so
// the stage marks never fire there.
#[cfg(target_arch = "wasm32")]
fn prepare_start() -> Option<()> {
    None
}
#[cfg(target_arch = "wasm32")]
fn prepare_stage(_: &str, _: Option<()>) {}

#[cfg(test)]
mod preparation_tests {
    use super::*;

    fn compare<const N: usize>() {
        let relation = ShaPreImage::<N>;
        let k = midnight_zk_stdlib::optimal_k(&relation);
        let srs = Srs::unsafe_setup(k, ChaCha8Rng::seed_from_u64(47));
        let witness = [23; N];
        let reference = Prepared::finish_mode(relation.clone(), k, srs.clone(), witness, true);
        let optimized = Prepared::finish_mode(relation, k, srs, witness, false);
        let mut a = Vec::new();
        let mut b = Vec::new();
        reference
            .vk
            .write(&mut a, SerdeFormat::RawBytesUnchecked)
            .unwrap();
        optimized
            .vk
            .write(&mut b, SerdeFormat::RawBytesUnchecked)
            .unwrap();
        assert_eq!(
            a, b,
            "full MidnightVK wrapper and key must match upstream setup_vk"
        );
        let proof = optimized.prove_with_rng(ChaCha8Rng::seed_from_u64(19));
        assert_eq!(
            proof,
            reference.prove_with_rng(ChaCha8Rng::seed_from_u64(19))
        );
        assert!(
            reference.verify(&proof),
            "independently generated upstream VK must accept"
        );
        assert!(optimized.verify(&proof));
        assert!(!optimized.verify_witness([24; N], &proof));
        let mut corrupt = proof;
        corrupt[0] ^= 1;
        assert!(!optimized.verify(&corrupt));
    }

    #[test]
    fn prepared_vk_matches_independent_upstream_k13() {
        compare::<24>();
    }

    #[test]
    fn prepared_vk_matches_independent_upstream_k15() {
        compare::<512>();
    }

    #[test]
    fn fixed_sha_k_matches_independent_upstream_search() {
        assert_eq!(
            sha_circuit_k(24),
            Some(midnight_zk_stdlib::optimal_k(&ShaPreImage::<24>))
        );
        assert_eq!(
            sha_circuit_k(128),
            Some(midnight_zk_stdlib::optimal_k(&ShaPreImage::<128>))
        );
        assert_eq!(
            sha_circuit_k(512),
            Some(midnight_zk_stdlib::optimal_k(&ShaPreImage::<512>))
        );
        let native_2048 = midnight_zk_stdlib::optimal_k(&ShaPreImage::<2048>);
        let native_8192 = midnight_zk_stdlib::optimal_k(&ShaPreImage::<8192>);
        eprintln!("independent native SHA k: 2048={native_2048}, 8192={native_8192}");
        assert_eq!(sha_k(&ShaPreImage::<2048>), native_2048);
        assert_eq!(sha_k(&ShaPreImage::<8192>), native_8192);
        assert_eq!(sha_circuit_k(25), None);
    }
}

/// The production-shaped relation with the witness length chosen at run time.
///
/// `Prepared<N>` is the const-generic form and stays as it is — the goldens and
/// the browser handle ABI are recorded against it. This pair exists so a
/// measurement can sweep circuit sizes without one monomorphisation of a
/// ZkStdLib SHA-256 circuit per size, and so that the key can be produced on a
/// machine with more than 4 GiB of address space and read on one without.
pub mod dynamic {
    use super::*;
    pub use crate::real::{dyn_k, ShaPreImageDyn};

    /// SRS and key for a witness of `bytes`, with a seeded trapdoor SRS.
    pub fn keygen_seeded(bytes: usize, seed: u64) -> (u32, Srs, Key) {
        let relation = ShaPreImageDyn { bytes };
        let k = dyn_k(bytes);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut srs = Srs::unsafe_setup(k, &mut rng);
        let circuit = MidnightCircuit::new(&relation, Value::unknown(), Value::unknown(), Some(k));
        let key = keygen(&srs, k, &circuit).expect("keygen");
        // What the module does after keygen: the projective bases are dead
        // weight once the key exists, and the file should reflect that.
        srs.compact();
        (k, srs, key)
    }

    /// One proof, from a key that may have been read rather than generated.
    pub fn prove(
        bytes: usize,
        k: u32,
        srs: &Srs,
        key: &Key,
        witness_seed: u64,
        quotient: Quotient,
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let relation = ShaPreImageDyn { bytes };
        let mut wr = ChaCha8Rng::seed_from_u64(witness_seed);
        let witness: Vec<u8> = (0..bytes).map(|_| wr.gen()).collect();
        let instance: [u8; 32] = sha2::Sha256::digest(&witness).into();
        let circuit = MidnightCircuit::new(
            &relation,
            Value::known(instance),
            Value::known(witness.clone()),
            Some(k),
        );
        let com_inst = <ShaPreImageDyn as Relation>::format_committed_instances(&witness);
        let pi = <ShaPreImageDyn as Relation>::format_instance(&instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove(
            srs,
            key,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            quotient,
            &mut t,
            &mut rng,
        )
        .expect("proof generation should not fail");
        t.finalize()
    }

    /// [`prove`], through the paged prover: the key as a
    /// [`pnp_keygen::v2::KeyHead`] over `key_store`, the SRS through `srs`,
    /// scratch on `scratch`, every block and window size from `budget`. The
    /// caller chooses the blobs — `MemBlob` for a test, `FileBlob` for a peak
    /// measurement — and the same bytes come out.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_paged(
        bytes: usize,
        k: u32,
        srs: &pnp_keygen::v2::SrsSource,
        key: &pnp_keygen::v2::KeyHead,
        key_store: &pnp_store::Store<midnight_curves::Fq>,
        scratch: &pnp_store::Store<midnight_curves::Fq>,
        budget: &pnp_store::Budget,
        witness_seed: u64,
        mut rng: impl rand::RngCore + rand::CryptoRng,
    ) -> Vec<u8> {
        let relation = ShaPreImageDyn { bytes };
        let mut wr = ChaCha8Rng::seed_from_u64(witness_seed);
        let witness: Vec<u8> = (0..bytes).map(|_| wr.gen()).collect();
        let instance: [u8; 32] = sha2::Sha256::digest(&witness).into();
        let circuit = MidnightCircuit::new(
            &relation,
            Value::known(instance),
            Value::known(witness.clone()),
            Some(k),
        );
        let com_inst = <ShaPreImageDyn as Relation>::format_committed_instances(&witness);
        let pi = <ShaPreImageDyn as Relation>::format_instance(&instance).expect("instance");
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged(
            srs,
            key,
            key_store,
            scratch,
            budget,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            &mut t,
            &mut rng,
        )
        .expect("paged proof generation should not fail");
        t.finalize()
    }

    /// The circuit params `read_pk` needs: the architecture and `k`.
    ///
    /// `MidnightCircuit::Params` is a pair on this line, and the second half is
    /// the same `k` the circuit is built with — `MidnightCircuit::new(.., Some(k))`.
    /// Passing the architecture alone compiles nowhere and would be wrong here.
    pub fn params(bytes: usize, k: u32) -> (midnight_zk_stdlib::ZkStdLibArch, u8) {
        (
            <ShaPreImageDyn as Relation>::used_chips(&ShaPreImageDyn { bytes }),
            u8::try_from(k).expect("k fits a byte"),
        )
    }
}
