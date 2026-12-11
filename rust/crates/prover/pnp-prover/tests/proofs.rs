//! The own prover against upstream's, on every circuit of both lines.
//!
//! The published crates this workspace depends on are the *unpatched* ones, and
//! unpatched midnight-proofs is nondeterministic — a `HashMap` walk in the
//! lookup permutation and thread-count-dependent blinding — so "equal to
//! upstream's bytes" is not a question that has an answer. What holds instead,
//! and is asserted here:
//!
//! * ours is deterministic: same seed, same bytes, across runs and across the
//!   two quotient paths;
//! * upstream's verifier accepts ours — on the SHA-256 proxy through
//!   zk-stdlib's `verify`, on the deployed circuits through the shipped
//!   verifier key;
//! * upstream itself is not deterministic, demonstrated rather than cited.
//!
//! The byte-level spec — the behaviour of the patched prover — lives in the
//! committed goldens, which `pnp-conformance` holds our prover to on both
//! lines.

use std::io::Read;

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .expect("gzip");
    out
}

/// The 0.8 line, bare `create_proof` on the synthetic control circuit.
#[test]
fn synthetic_0_8_is_deterministic() {
    use blake2b_simd::State as Blake2bState;
    use midnight_proofs::{
        plonk::{keygen_pk, keygen_vk_with_k},
        poly::kzg::{params::ParamsKZG, KZGCommitmentScheme},
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    use pnp_keygen::v2::{keygen, Srs};
    use pnp_workload::synthetic::witness_circuit;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    type F = pnp_relation::v2::F;

    let k = 12;
    let params =
        ParamsKZG::<midnight_curves::Bls12>::unsafe_setup(k, ChaCha20Rng::from_seed([6; 32]));
    let mut bytes = Vec::new();
    params
        .write_custom(&mut bytes, SerdeFormat::RawBytesUnchecked)
        .unwrap();
    let srs = Srs::read(&mut &bytes[..], SerdeFormat::RawBytesUnchecked).unwrap();
    let circuit = witness_circuit(k);
    let vk = keygen_vk_with_k::<F, KZGCommitmentScheme<_>, _>(&params, &circuit, k).unwrap();
    let pk = keygen_pk(vk, &circuit).unwrap();

    // Upstream's keys are built above only to show the same points keygen from.
    let _ = (&params, &pk);

    let key = keygen(&srs, k, &circuit).unwrap();
    let ours = |mode| {
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove(
            &srs,
            &key,
            &circuit,
            0,
            &[],
            mode,
            &mut t,
            &mut ChaCha20Rng::from_seed([9; 32]),
        )
        .unwrap();
        t.finalize()
    };
    let a = ours(pnp_prover::Quotient::IndexMajor);
    let b = ours(pnp_prover::Quotient::IndexMajor);
    let c = ours(pnp_prover::Quotient::ClassMajor);
    assert!(a == b, "same seed, different bytes");
    assert!(a == c, "the quotient path changed the bytes");
    assert_eq!(a.len(), 1008);
}

macro_rules! sha_line {
    ($name:ident, $prover:path, $keygen:path, $proofs:ident, $curves:ident, $stdlib:ident, $rel:path, $R:ty, $k_of:expr, $mk:expr) => {
        #[test]
        fn $name() {
            use blake2b_simd::State as Blake2bState;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use sha2::Digest;
            use $keygen::{keygen, Srs};
            use $proofs::{
                circuit::Value,
                poly::kzg::params::ParamsKZG,
                transcript::{CircuitTranscript, Transcript},
                utils::SerdeFormat,
            };
            use $stdlib::{prove, setup_pk, setup_vk, verify, Relation};

            let rel = $rel;
            let k: u32 = ($k_of)(&rel);
            let params =
                ParamsKZG::<$curves::Bls12>::unsafe_setup(k, ChaCha20Rng::from_seed([5; 32]));
            let mut bytes = Vec::new();
            params
                .write_custom(&mut bytes, SerdeFormat::RawBytesUnchecked)
                .unwrap();
            let srs = Srs::read(&mut &bytes[..], SerdeFormat::RawBytesUnchecked).unwrap();
            let vk = setup_vk(&params, &rel);
            let pk = setup_pk(&rel, &vk);
            let mut mpk = Vec::new();
            pk.write(&mut mpk, SerdeFormat::RawBytesUnchecked).unwrap();

            let witness: [u8; 24] = core::array::from_fn(|i| (i * 7 + 3) as u8);
            let instance: [u8; 32] = sha2::Sha256::digest(witness).into();
            // Unpatched upstream, twice with the same seed: not the same bytes.
            let theirs = prove::<_, Blake2bState>(
                &params,
                &pk,
                &rel,
                &instance,
                witness,
                ChaCha20Rng::from_seed([9; 32]),
            )
            .unwrap();
            let theirs_again = prove::<_, Blake2bState>(
                &params,
                &pk,
                &rel,
                &instance,
                witness,
                ChaCha20Rng::from_seed([9; 32]),
            )
            .unwrap();
            assert!(
                theirs != theirs_again,
                "unpatched upstream was deterministic here; it is expected not to be (nondeterministic even from a seeded RNG)"
            );
            verify::<$R, Blake2bState>(&params.verifier_params(), &vk, &instance, None, &theirs)
                .expect("upstream verifies its own proof");

            let circuit = ($mk)(
                &rel,
                k,
                &mpk[..],
                Value::known(instance),
                Value::known(witness),
            );
            let key = keygen(&srs, k, &circuit).unwrap();
            let com_inst = <$R as Relation>::format_committed_instances(&witness);
            let pi = <$R as Relation>::format_instance(&instance).unwrap();
            let prove_ours = |mode| {
                let mut t = CircuitTranscript::<Blake2bState>::init();
                $prover(
                    &srs,
                    &key,
                    &circuit,
                    1,
                    &[&com_inst[..], &pi[..]],
                    mode,
                    &mut t,
                    &mut ChaCha20Rng::from_seed([9; 32]),
                )
                .unwrap();
                t.finalize()
            };
            let ours = prove_ours(pnp_prover::Quotient::ClassMajor);
            assert!(
                ours == prove_ours(pnp_prover::Quotient::ClassMajor),
                "same seed, different bytes"
            );
            assert!(
                ours == prove_ours(pnp_prover::Quotient::IndexMajor),
                "the quotient path changed the bytes"
            );
            assert_eq!(ours.len(), theirs.len());
            verify::<$R, Blake2bState>(&params.verifier_params(), &vk, &instance, None, &ours)
                .expect("upstream verifies our proof");
        }
    };
}

sha_line!(
    sha_preimage_0_8_is_deterministic_and_accepted,
    pnp_prover::v2::prove,
    pnp_keygen::v2,
    midnight_proofs,
    midnight_curves,
    midnight_zk_stdlib,
    pnp_relation::v2::ShaPreImage::<24>,
    pnp_relation::v2::ShaPreImage<24>,
    |r| midnight_zk_stdlib::optimal_k(r) as u32,
    |r, k, _mpk: &[u8], i, w| midnight_zk_stdlib::MidnightCircuit::new(r, i, w, Some(k))
);
sha_line!(
    sha_preimage_0_7_is_deterministic_and_accepted,
    pnp_prover::v1::prove,
    pnp_keygen::v1,
    midnight_proofs_v1,
    midnight_curves_v1,
    midnight_zk_stdlib_v1,
    pnp_relation::v1::ShaPreImage::<24>,
    pnp_relation::v1::ShaPreImage<24>,
    |r| midnight_zk_stdlib_v1::MidnightCircuit::from_relation(r).min_k(),
    |r, _k, mpk: &[u8], i, w| midnight_zk_stdlib_v1::MidnightCircuit::new(r, i, w, Some(mpk[0]))
);

/// The deployed circuits: real preimage, our witness, our key (read from the
/// shipped `.prover`), our prover — against `prove_unchecked` with the same
/// seed, and against the shipped verifier key.
#[test]
fn deployed_circuits_are_deterministic_and_accepted() {
    use blake2b_simd::State as Blake2bState;
    use midnight_coin_structure::{
        coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo},
        transfer::Recipient,
    };
    use midnight_proofs_v1::{
        circuit::Value,
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    use midnight_serialize::{tagged_deserialize, Deserializable, Serializable};
    use midnight_storage::db::InMemoryDB;
    use midnight_transient_crypto::{
        curve::Fr,
        merkle_tree::MerkleTree,
        proofs::{
            KeyLocation, ParamsProver, ParamsProverProvider, ProofPreimage, ProverKey, Resolver,
            VerifierKey, PARAMS_VERIFIER,
        },
    };
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use midnight_zswap::{Input, Output};
    use pnp_keygen::v1::{read_pk, Srs};
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use std::borrow::Cow;

    struct CacheParams;
    impl ParamsProverProvider for CacheParams {
        async fn get_params(&self, k: u8) -> std::io::Result<ParamsProver> {
            ParamsProver::read(std::io::BufReader::new(std::fs::File::open(
                pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")),
            )?))
        }
    }

    // Real preimages, the zswap recipe of `pnp-zkir-vm`'s tests.
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let qcoin = QualifiedCoinInfo {
        value: 1_000,
        type_: Default::default(),
        nonce: rng.r#gen(),
        mt_index: 0,
    };
    let coin = CoinInfo::from(&qcoin);
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(
            0,
            coin.commitment(&Recipient::Contract(Default::default())).0,
            (),
        )
        .unwrap()
        .rehash();
    let spend = (*Input::new_contract_owned(&mut rng, &qcoin, None, Default::default(), &tree)
        .unwrap()
        .proof)
        .clone();
    let output =
        (*Output::<_, InMemoryDB>::new_contract_owned(&mut rng, &coin, None, Default::default())
            .unwrap()
            .proof)
            .clone();
    let dust = {
        use midnight_ledger::test_utilities::TestState;
        use rand::rngs::StdRng;
        if std::env::var_os("MIDNIGHT_LEDGER_TEST_STATIC_DIR").is_none() {
            let dir = std::env::temp_dir().join("pnp-prover-empty-static");
            std::fs::create_dir_all(&dir).unwrap();
            std::env::set_var("MIDNIGHT_LEDGER_TEST_STATIC_DIR", &dir);
        }
        let mut rng = StdRng::seed_from_u64(0x42);
        let mut state = TestState::<InMemoryDB>::new(&mut rng);
        pollster::block_on(state.give_fee_token(&mut rng, 1));
        let utxo = state.dust.utxos().next().unwrap();
        state
            .dust
            .spend(&state.dust_key, &utxo, 42, state.time)
            .unwrap()
            .1
            .proof
    };
    let cases: [(&str, ProofPreimage); 3] = [
        ("midnight/zswap/spend", spend),
        ("midnight/zswap/output", output),
        ("midnight/dust/spend", dust),
    ];

    let r = pnp_zk_params::CacheResolver::default();
    for (loc, preimage) in cases {
        let Some(m) =
            pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
        else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                continue;
            }
            panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
        };
        let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
        let pk_wrapper: ProverKey<IrSource> =
            <IrSource as midnight_transient_crypto::proofs::Zkir>::load_prover_key_from_tagged(
                std::io::Cursor::new(&m.prover_key),
            )
            .unwrap();
        let vk: VerifierKey = tagged_deserialize(&mut &m.verifier_key[..]).unwrap();

        // Our witness.
        let ours_pre = pnp_zkir_vm::preprocess(&ir, &preimage).unwrap();

        // Unpatched upstream from the same witness and seed, twice: not the
        // same bytes, and the shipped verifier accepts both.
        let theirs = pollster::block_on(legacy_prove_unchecked(
            &ir,
            ChaCha20Rng::from_seed([42; 32]),
            &CacheParams,
            pk_wrapper.clone(),
            ours_pre.clone(),
        ))
        .unwrap();
        let theirs_again = pollster::block_on(legacy_prove_unchecked(
            &ir,
            ChaCha20Rng::from_seed([42; 32]),
            &CacheParams,
            pk_wrapper.clone(),
            ours_pre.clone(),
        ))
        .unwrap();
        assert!(
            theirs.0 != theirs_again.0,
            "{loc}: unpatched upstream was deterministic here; it is expected not to be (nondeterministic even from a seeded RNG)"
        );

        // Our key, from the shipped file.
        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
        let payload =
            gunzip(&<Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap());
        let (max_bit_len, k) = (payload[0], payload[1] as u32);
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut cursor,
            SerdeFormat::RawBytesUnchecked,
            ir.used_chips(),
        )
        .unwrap();
        let srs = Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")))
            .unwrap();

        // Our proof.
        let pis: Vec<Fr> = ours_pre.pis.iter().copied().map(Fr).collect();
        let circuit = MidnightCircuit::new(
            &ir,
            Value::known(ours_pre.pis.clone()),
            Value::known(ours_pre.clone()),
            Some(max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&ours_pre);
        let pi = <IrSource as Relation>::format_instance(&ours_pre.pis).unwrap();
        let prove_ours = |mode| {
            let mut t = CircuitTranscript::<Blake2bState>::init();
            pnp_prover::v1::prove(
                &srs,
                &key,
                &circuit,
                1,
                &[&com_inst[..], &pi[..]],
                mode,
                &mut t,
                &mut ChaCha20Rng::from_seed([42; 32]),
            )
            .unwrap_or_else(|e| panic!("{loc}: {e}"));
            t.finalize()
        };
        let ours = prove_ours(pnp_prover::Quotient::ClassMajor);
        assert!(
            ours == prove_ours(pnp_prover::Quotient::ClassMajor),
            "{loc}: same seed, different bytes"
        );
        assert!(
            ours == prove_ours(pnp_prover::Quotient::IndexMajor),
            "{loc}: the quotient path changed the bytes"
        );
        assert_eq!(ours.len(), theirs.0.len());
        vk.verify(
            &PARAMS_VERIFIER,
            &midnight_transient_crypto::proofs::Proof(ours.clone()),
            pis.iter().copied(),
        )
        .expect("the shipped verifier key accepts our proof");
        eprintln!(
            "{loc}: k={k} {} bytes — deterministic, accepted by the shipped verifier",
            ours.len()
        );
    }
}

// ZKIR 2.2's inherent prove_unchecked uses the 0.8 line; these retained
// deployed-circuit gates deliberately exercise the published 0.7 line.
async fn legacy_prove_unchecked(
    ir: &midnight_zkir::IrSource,
    rng: impl rand::Rng + rand::CryptoRng,
    params: &impl midnight_transient_crypto::proofs::ParamsProverProvider,
    pk: midnight_transient_crypto::proofs::ProverKey<midnight_zkir::IrSource>,
    preprocessed: pnp_zkir_vm::Preprocessed,
) -> anyhow::Result<midnight_transient_crypto::proofs::Proof> {
    use midnight_transient_crypto::proofs::{Proof, TranscriptHash};
    let key = pk
        .init()
        .map_err(|_| anyhow::anyhow!("could not initialize prover key"))?;
    let params = params.get_params(key.k()).await?;
    let pis = preprocessed.pis.clone();
    let proof = midnight_zk_stdlib_v1::prove::<_, TranscriptHash>(
        params.as_ref(),
        &key,
        ir,
        &pis,
        preprocessed,
        rng,
    )?;
    Ok(Proof(proof))
}
