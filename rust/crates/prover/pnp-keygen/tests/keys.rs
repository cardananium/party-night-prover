//! Our keygen is byte-identical to upstream's, on both lines and on the three
//! deployed keys.
//!
//! * **C4** — the verifying-key bytes (`VerifyingKey::write`) and the
//!   proving-key bytes (`ProvingKey::write`) from our keygen equal upstream's
//!   for the same SRS, circuit and k.
//! * **C3** — the transcript representative equals upstream's, observed by
//!   hashing both into a transcript (`hash_into` is the only public path to
//!   it) and comparing what comes out.
//! * **C5** — a shipped `.prover` file, parsed by our reader and written by
//!   our writer, reproduces its payload byte for byte; and our keygen on the
//!   shipped IR, at the shipped k and max_bit_len, reproduces the shipped key.
//!
//! The SRS reaches both sides the same way: upstream's `ParamsKZG` is written
//! with `write_custom` and read back by our `Srs`, so the bases are the same
//! points and not merely the same seed.

use std::io::Read;

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .expect("gzip");
    out
}

macro_rules! line_tests {
    ($line:ident, $keygen:path, $proofs:ident, $curves:ident, $stdlib:ident, $rel:path, $R:ty, $F:ty, $k_of:expr, $mk:expr) => {
        mod $line {
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $keygen::{keygen, read_pk, write_pk, write_vk, Srs};
            use $proofs::{
                plonk::Circuit,
                poly::kzg::params::ParamsKZG,
                transcript::{CircuitTranscript, Transcript},
                utils::SerdeFormat,
            };
            use $stdlib::{setup_pk, setup_vk, MidnightCircuit};

            type Blake = blake2b_simd::State;

            fn srs_pair(k: u32) -> (ParamsKZG<$curves::Bls12>, Srs) {
                let params =
                    ParamsKZG::<$curves::Bls12>::unsafe_setup(k, ChaCha20Rng::from_seed([5; 32]));
                let mut bytes = Vec::new();
                params
                    .write_custom(&mut bytes, SerdeFormat::RawBytesUnchecked)
                    .unwrap();
                let ours = Srs::read(&mut &bytes[..], SerdeFormat::RawBytesUnchecked).unwrap();
                assert_eq!(ours.k, k);
                (params, ours)
            }

            fn repr_via_transcript(
                hash_into: impl FnOnce(&mut CircuitTranscript<Blake>),
            ) -> Vec<u8> {
                let mut t = CircuitTranscript::<Blake>::init();
                hash_into(&mut t);
                t.finalize()
            }

            /// The SHA-256 proxy: upstream `setup_vk`/`setup_pk` against ours.
            #[test]
            fn sha_preimage_key_is_byte_identical() {
                let rel = $rel;
                // `setup_vk` sizes the domain itself; take its k the same way.
                let k: u32 = ($k_of)(&rel);
                let (upstream_srs, ours_srs) = srs_pair(k);

                let vk = setup_vk(&upstream_srs, &rel);
                let pk = setup_pk(&rel, &vk);
                let format = SerdeFormat::RawBytesUnchecked;
                let mut up_vk = Vec::new();
                vk.vk().write(&mut up_vk, format).unwrap();
                let mut up_pk = Vec::new();
                pk.pk().write(&mut up_pk, format).unwrap();

                // The circuit upstream synthesised: on 0.7 it is fixed by the
                // max_bit_len `setup_vk` chose (first byte of `MidnightPK::write`),
                // on 0.8 by k. `$mk` spells the line's constructor.
                let mut mpk = Vec::new();
                pk.write(&mut mpk, format).unwrap();
                let circuit: MidnightCircuit<'_, _> = ($mk)(&rel, k, &mpk[..]);
                let params = circuit.params();
                let key = keygen(&ours_srs, k, &circuit).expect("keygen");

                let mut our_vk = Vec::new();
                write_vk(&key, &mut our_vk, format).unwrap();
                assert!(
                    our_vk == up_vk,
                    "C4: verifying-key bytes differ ({} vs {} bytes)",
                    our_vk.len(),
                    up_vk.len()
                );
                let mut our_pk = Vec::new();
                write_pk(&key, &mut our_pk, format).unwrap();
                assert!(
                    our_pk == up_pk,
                    "C4: proving-key bytes differ ({} vs {} bytes)",
                    our_pk.len(),
                    up_pk.len()
                );

                let theirs = repr_via_transcript(|t| vk.vk().hash_into(t).unwrap());
                let ours = repr_via_transcript(|t| t.common(&key.transcript_repr).unwrap());
                assert_eq!(ours, theirs, "C3: transcript representative differs");

                // C5 shape: our reader on upstream's bytes reproduces them.
                let back =
                    read_pk::<_, MidnightCircuit<'static, $R>>(&mut &up_pk[..], format, params)
                        .expect("read");
                let mut again = Vec::new();
                write_pk(&back, &mut again, format).unwrap();
                assert!(
                    again == up_pk,
                    "C5: read/write round trip of upstream bytes differs"
                );
                assert_eq!(back.transcript_repr, key.transcript_repr);
                // Reject attacker-controlled dimensions before domain/table
                // allocation. Both supported prover lines share this reader.
                let reject = |bytes: &[u8]| {
                    assert!(read_pk::<_, MidnightCircuit<'static, $R>>(
                        &mut &bytes[..],
                        SerdeFormat::RawBytes,
                        circuit.params()
                    )
                    .is_err());
                };
                let mut malformed = up_pk.clone();
                malformed[1] = 64;
                reject(&malformed);
                malformed = up_pk.clone();
                malformed[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
                reject(&malformed);
                malformed = up_pk.clone();
                malformed[up_vk.len()..up_vk.len() + 4].copy_from_slice(&u32::MAX.to_be_bytes());
                reject(&malformed);
                malformed = up_pk.clone();
                malformed[up_vk.len() + 4..up_vk.len() + 8]
                    .copy_from_slice(&u32::MAX.to_be_bytes());
                reject(&malformed);
            }
        }
    };
}

line_tests!(
    line_0_8,
    pnp_keygen::v2,
    midnight_proofs,
    midnight_curves,
    midnight_zk_stdlib,
    pnp_relation::v2::ShaPreImage::<24>,
    pnp_relation::v2::ShaPreImage<24>,
    pnp_relation::v2::F,
    |r| midnight_zk_stdlib::optimal_k(r) as u32,
    |r, k, _mpk: &[u8]| midnight_zk_stdlib::MidnightCircuit::new(
        r,
        midnight_proofs::circuit::Value::unknown(),
        midnight_proofs::circuit::Value::unknown(),
        Some(k)
    )
);
line_tests!(
    line_0_7,
    pnp_keygen::v1,
    midnight_proofs_v1,
    midnight_curves_v1,
    midnight_zk_stdlib_v1,
    pnp_relation::v1::ShaPreImage::<24>,
    pnp_relation::v1::ShaPreImage<24>,
    pnp_relation::v1::F,
    |r| midnight_zk_stdlib_v1::MidnightCircuit::from_relation(r).min_k(),
    |r, _k, mpk: &[u8]| midnight_zk_stdlib_v1::MidnightCircuit::new(
        r,
        midnight_proofs_v1::circuit::Value::unknown(),
        midnight_proofs_v1::circuit::Value::unknown(),
        Some(mpk[0])
    )
);

/// The synthetic control circuit on the 0.8 line, through bare
/// `keygen_vk_with_k` / `keygen_pk` rather than zk-stdlib's wrappers.
#[test]
fn synthetic_key_is_byte_identical() {
    use blake2b_simd::State as Blake2bState;
    use midnight_proofs::{
        plonk::{keygen_pk, keygen_vk_with_k},
        poly::kzg::{params::ParamsKZG, KZGCommitmentScheme},
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    use pnp_keygen::v2::{keygen, write_pk, write_vk, Srs};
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
    let format = SerdeFormat::RawBytesUnchecked;
    let mut up_vk = Vec::new();
    pk.get_vk().write(&mut up_vk, format).unwrap();
    let mut up_pk = Vec::new();
    pk.write(&mut up_pk, format).unwrap();

    let key = keygen(&srs, k, &circuit).unwrap();
    let mut our_vk = Vec::new();
    write_vk(&key, &mut our_vk, format).unwrap();
    assert!(our_vk == up_vk, "C4: vk bytes");
    let mut our_pk = Vec::new();
    write_pk(&key, &mut our_pk, format).unwrap();
    assert!(our_pk == up_pk, "C4: pk bytes");

    let mut t = CircuitTranscript::<Blake2bState>::init();
    pk.get_vk().hash_into(&mut t).unwrap();
    let mut u = CircuitTranscript::<Blake2bState>::init();
    u.common(&key.transcript_repr).unwrap();
    assert_eq!(t.finalize(), u.finalize(), "C3");
}

/// The three deployed keys. Their `.prover` payload, through our reader and
/// writer, byte for byte; and our keygen on the shipped IR, at the shipped k
/// and max_bit_len, against the shipped key.
#[test]
fn deployed_keys_are_reproduced() {
    use midnight_proofs_v1::circuit::Value;
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use pnp_keygen::v1::{keygen, read_pk, write_pk, Srs};
    use std::borrow::Cow;

    let r = pnp_zk_params::CacheResolver::default();
    let mut seen = 0;
    for loc in [
        "midnight/zswap/spend",
        "midnight/zswap/output",
        "midnight/dust/spend",
    ] {
        let Some(m) =
            pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
        else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                continue;
            }
            panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
        };
        let ir: IrSource =
            IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).expect("IR");

        // The `.prover` file: tag + (u64 length + gzip(MidnightPK bytes)).
        let pk_wrapper: ProverKey<IrSource> =
            IrSource::load_prover_key_from_tagged(std::io::Cursor::new(&m.prover_key))
                .expect("prover key");
        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
        let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap();
        let payload = gunzip(&gz);

        // MidnightPK: [max_bit_len][k][relation][ProvingKey]
        let (max_bit_len, k) = (payload[0], payload[1] as u32);
        let mut cursor = &payload[2..];
        let rel_in_key =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        assert_eq!(
            rel_in_key, ir,
            "{loc}: the IR inside the key is the shipped IR"
        );
        let pk_bytes = cursor;

        let format = SerdeFormat::RawBytesUnchecked;
        let shipped = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut &pk_bytes[..],
            format,
            ir.used_chips(),
        )
        .unwrap_or_else(|e| panic!("{loc}: read: {e}"));
        assert_eq!(shipped.k, k);
        let mut back = vec![max_bit_len, k as u8];
        <IrSource as midnight_zk_stdlib_v1::Relation>::write_relation(&rel_in_key, &mut back)
            .unwrap();
        write_pk(&shipped, &mut back, format).unwrap();
        assert!(
            back == payload,
            "{loc}: C5: our writer does not reproduce the shipped payload ({} vs {} bytes)",
            back.len(),
            payload.len()
        );

        // Our keygen from the shipped IR against the shipped key.
        let srs = Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")))
            .expect("SRS");
        let circuit =
            MidnightCircuit::new(&ir, Value::unknown(), Value::unknown(), Some(max_bit_len));
        let ours = keygen(&srs, k, &circuit).unwrap_or_else(|e| panic!("{loc}: keygen: {e}"));
        let mut ours_bytes = Vec::new();
        write_pk(&ours, &mut ours_bytes, format).unwrap();
        assert!(
            ours_bytes == pk_bytes,
            "{loc}: C4: our keygen does not reproduce the shipped key ({} vs {} bytes)",
            ours_bytes.len(),
            pk_bytes.len()
        );
        assert_eq!(ours.transcript_repr, shipped.transcript_repr, "{loc}: C3");
        eprintln!(
            "{loc}: k={k} max_bit_len={max_bit_len} fixed={} perm={} — reproduced",
            ours.fixed_values.len(),
            ours.permutations.len()
        );
        seen += 1;
    }
    assert!(seen == 3 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
}
