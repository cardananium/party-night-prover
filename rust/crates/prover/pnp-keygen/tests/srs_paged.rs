//! A commitment through `SrsSource::Paged` over the published file is the
//! commitment `Srs::commit_coeff` / `commit_lagrange` gives, at every block
//! size, on both lines — and the deployed keys' commitments are reproduced
//! from the zk-params cache's own `bls_midnight_2p<k>` files, bit for bit.
//!
//! Every assertion is on a group element or its affine bytes, or on a byte
//! count the sparse path must not exceed. The timing table is a separate,
//! ignored test: `cargo test --release -p pnp-keygen --test srs_paged --
//! --ignored --nocapture`.

use std::io::Read;

use pnp_store::{FileBlob, MemBlob, Store};

/// The zk-params cache, as `pnp-zk-params` finds it.
fn zk_params() -> std::path::PathBuf {
    pnp_zk_params::cache_dir()
}

/// A published SRS file at `k`, if the cache has one.
fn published(k: u32) -> Option<std::path::PathBuf> {
    let p = zk_params().join(format!("bls_midnight_2p{k}"));
    p.exists().then_some(p)
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .expect("gzip");
    out
}

macro_rules! line_tests {
    ($line:ident, $keygen:path, $proofs:ident, $curves:ident) => {
        mod $line {
            use super::*;
            use ff::Field;
            use group::{Curve, Group};
            use rand_chacha::{
                rand_core::{RngCore, SeedableRng},
                ChaCha20Rng,
            };
            use $curves::{Fq as F, G1Projective};
            use $keygen::{Basis, PagedSrs, Srs, SrsSource};
            use $proofs::utils::SerdeFormat;

            /// The resident SRS and a paged one over the *same bytes*: the
            /// published file where the cache has it, else a trapdoor SRS
            /// written in the published layout into a memory blob.
            fn pair(k: u32) -> (Srs, SrsSource, &'static str) {
                if let Some(path) = published(k) {
                    let srs = Srs::read_file(&path).expect("read the published SRS");
                    let paged = PagedSrs::open_file(&path).expect("open the published SRS");
                    assert_eq!(paged.k(), k);
                    return (srs, SrsSource::Paged(paged), "published file");
                }
                let srs = Srs::unsafe_setup(k, ChaCha20Rng::from_seed([k as u8; 32]));
                let mut bytes = Vec::new();
                srs.write(&mut bytes, SerdeFormat::RawBytesUnchecked)
                    .unwrap();
                let blob = MemBlob::new();
                pnp_store::Blob::write_at(&blob, 0, &bytes).unwrap();
                let paged = PagedSrs::open(Box::new(blob)).expect("open the in-memory SRS");
                (srs, SrsSource::Paged(paged), "trapdoor in memory")
            }

            fn random_poly(seed: u64, n: usize) -> Vec<F> {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                (0..n).map(|_| F::random(&mut rng)).collect()
            }

            fn affine_bytes(p: &G1Projective) -> Vec<u8> {
                use $curves::serde::SerdeObject;
                p.to_affine().to_raw_bytes()
            }

            /// The same element, two ways of saying so.
            fn same(got: &G1Projective, want: &G1Projective, what: &str) {
                assert_eq!(got, want, "{what}: group element differs");
                assert_eq!(
                    affine_bytes(got),
                    affine_bytes(want),
                    "{what}: affine bytes differ"
                );
            }

            #[test]
            fn native_product_tiles_keep_rng_order_and_short_final_tile() {
                let (srs, paged, _) = pair(9);
                let store = Store::<F>::new(Box::new(MemBlob::new()));
                let poly = random_poly(49, 499);
                let col = store.create(poly.len()).unwrap();
                let mut seen = 0;
                let got = paged
                    .commit_product_tiles(Basis::Lagrange, &store, col, 71, |at, out| {
                        assert_eq!(at, seen);
                        seen += out.len();
                        out.copy_from_slice(&poly[at..seen]);
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(seen, poly.len());
                same(&got, &srs.commit_lagrange(&poly), "product tiles");
                let mut rows = vec![F::ZERO; poly.len()];
                store.read(col, 0, &mut rows).unwrap();
                assert_eq!(rows, poly);
                let e = paged
                    .commit_product_tiles(Basis::Coeff, &store, col, 71, |at, _| {
                        if at == 142 {
                            return Err(std::io::Error::other("injected scan failure"));
                        }
                        Ok(())
                    })
                    .unwrap_err();
                assert_eq!(e.to_string(), "injected scan failure");
            }

            fn block_sizes(n: usize) -> Vec<usize> {
                let mut sizes: Vec<usize> =
                    (8..).map(|i| 1usize << i).take_while(|&b| b <= n).collect();
                sizes.push(n / 3 + 1);
                sizes.push(n);
                sizes.sort_unstable();
                sizes.dedup();
                sizes
            }

            #[test]
            fn commitments_equal_at_every_block_size_k10_to_16() {
                for k in 10..=16u32 {
                    let n = 1usize << k;
                    let (srs, paged, from) = pair(k);
                    let resident = SrsSource::Resident(srs.clone());
                    let poly = random_poly(k as u64, n);
                    let store = Store::<F>::new(Box::new(MemBlob::new()));
                    let col = store.create_from(&poly).unwrap();
                    for basis in [Basis::Coeff, Basis::Lagrange] {
                        let whole = match basis {
                            Basis::Coeff => srs.commit_coeff(&poly),
                            Basis::Lagrange => srs.commit_lagrange(&poly),
                        };
                        assert_ne!(whole, G1Projective::identity());
                        for block in block_sizes(n) {
                            let what = format!("k={k} ({from}) {basis:?} block={block}");
                            same(
                                &paged.commit_slice(basis, &poly, block),
                                &whole,
                                &format!("{what} paged slice"),
                            );
                            same(
                                &resident.commit_slice(basis, &poly, block),
                                &whole,
                                &format!("{what} resident slice"),
                            );
                            if block >= n / 4 || block == 256 {
                                let got = match basis {
                                    Basis::Coeff => paged.commit_coeff_col(&store, col, block),
                                    Basis::Lagrange => {
                                        paged.commit_lagrange_col(&store, col, block)
                                    }
                                }
                                .unwrap();
                                same(&got, &whole, &format!("{what} paged column"));
                                let got = resident.commit_col(basis, &store, col, block).unwrap();
                                same(&got, &whole, &format!("{what} resident column"));
                            }
                        }
                        // The resident-slice entry points take the whole-slice
                        // path.
                        let via_source = match basis {
                            Basis::Coeff => {
                                (paged.commit_coeff(&poly), resident.commit_coeff(&poly))
                            }
                            Basis::Lagrange => (
                                paged.commit_lagrange(&poly),
                                resident.commit_lagrange(&poly),
                            ),
                        };
                        same(
                            &via_source.0,
                            &whole,
                            &format!("k={k} {basis:?} paged commit_*"),
                        );
                        same(
                            &via_source.1,
                            &whole,
                            &format!("k={k} {basis:?} resident commit_*"),
                        );
                    }
                    eprintln!(
                        "{}: k={k} from {from}: {} bytes of SRS read",
                        stringify!($line),
                        paged.paged().unwrap().bytes_read()
                    );
                }
            }

            #[test]
            fn a_sparse_column_reads_only_the_bases_it_uses() {
                let k = 14;
                let n = 1usize << k;
                let (srs, paged, _) = pair(k);
                let mut poly = vec![F::ZERO; n];
                let rows = [0usize, 1000, 8191, 8192, 16383];
                let mut rng = ChaCha20Rng::seed_from_u64(5);
                for &r in &rows {
                    poly[r] = F::random(&mut rng);
                }
                let whole = srs.commit_lagrange(&poly);
                let store = Store::<F>::new(Box::new(MemBlob::new()));
                let col = store.create_from(&poly).unwrap();
                let before = paged.paged().unwrap().bytes_read();
                let got = paged.commit_lagrange_col(&store, col, 1024).unwrap();
                same(&got, &whole, "five nonzero rows");
                let read = paged.paged().unwrap().bytes_read() - before;
                assert_eq!(
                    read,
                    5 * 96,
                    "a gather reads exactly the five bases, not the column's blocks"
                );

                // Two adjacent nonzero rows are one run and one read.
                let mut poly = vec![F::ZERO; n];
                poly[100] = F::ONE;
                poly[101] = F::from(7u64);
                let whole = srs.commit_coeff(&poly);
                let before = paged.paged().unwrap().bytes_read();
                same(
                    &paged.commit_slice(Basis::Coeff, &poly, 4096),
                    &whole,
                    "one run of two",
                );
                assert_eq!(paged.paged().unwrap().bytes_read() - before, 2 * 96);

                // All zero: the identity, and no bases read at all.
                let zeros = store.create(n).unwrap();
                let before = paged.paged().unwrap().bytes_read();
                let got = paged.commit_lagrange_col(&store, zeros, 1 << 10).unwrap();
                assert_eq!(got, G1Projective::identity());
                assert_eq!(
                    paged.paged().unwrap().bytes_read(),
                    before,
                    "an all-zero column reads nothing"
                );
                assert_eq!(
                    srs.commit_lagrange(&vec![F::ZERO; n]),
                    G1Projective::identity()
                );

                // Dense enough to be read whole: the block, not a gather.
                let mut poly = vec![F::ZERO; n];
                for i in (0..n).step_by(16) {
                    poly[i] = F::random(&mut rng);
                }
                let whole = srs.commit_lagrange(&poly);
                let before = paged.paged().unwrap().bytes_read();
                same(
                    &paged.commit_slice(Basis::Lagrange, &poly, 2048),
                    &whole,
                    "1/16 nonzero",
                );
                assert_eq!(
                    paged.paged().unwrap().bytes_read() - before,
                    (n * 96) as u64,
                    "1/16 is above the gather threshold"
                );
            }

            #[test]
            fn a_prefix_commits_against_the_prefix_of_the_table() {
                let k = 12;
                let n = 1usize << k;
                let (srs, paged, _) = pair(k);
                let resident = SrsSource::Resident(srs.clone());
                for len in [1usize, 255, 1000, n - 1] {
                    let poly = random_poly(1000 + len as u64, len);
                    let whole_l = srs.commit_lagrange(&poly);
                    let whole_c = srs.commit_coeff(&poly);
                    same(
                        &paged.commit_lagrange(&poly),
                        &whole_l,
                        "paged prefix, lagrange",
                    );
                    same(&paged.commit_coeff(&poly), &whole_c, "paged prefix, coeff");
                    let store = Store::<F>::new(Box::new(MemBlob::new()));
                    let col = store.create_from(&poly).unwrap();
                    for block in [1usize, 300, 1024, n] {
                        same(
                            &paged.commit_lagrange_col(&store, col, block).unwrap(),
                            &whole_l,
                            "paged prefix column",
                        );
                        same(
                            &resident.commit_coeff_col(&store, col, block).unwrap(),
                            &whole_c,
                            "resident prefix column",
                        );
                    }
                    // Uneven chunks through `commit_blocks`, produced on the fly.
                    for src in [&paged, &resident] {
                        let mut pos = 0;
                        let sizes = [300usize, 1, 700, 2, 4096];
                        let mut i = 0;
                        let got = src
                            .commit_blocks(Basis::Lagrange, |start, buf| {
                                assert_eq!(start, pos);
                                if pos >= len {
                                    return Ok(false);
                                }
                                let l = sizes[i % sizes.len()].min(len - pos);
                                i += 1;
                                buf.extend_from_slice(&poly[pos..pos + l]);
                                pos += l;
                                Ok(true)
                            })
                            .unwrap();
                        same(&got, &whole_l, "uneven blocks");
                    }
                }
            }

            #[test]
            fn a_regenerated_random_polynomial_commits_without_a_column() {
                // The prover's random polynomial: `n/4096` seeds drawn in
                // order, each chunk regenerated from its seed. Committed
                // chunk by chunk through `commit_blocks`, against the
                // resident commitment of the assembled vector.
                let k = 14;
                let n = 1usize << k;
                let (srs, paged, _) = pair(k);
                let mut rng = ChaCha20Rng::seed_from_u64(77);
                let seeds: Vec<[u8; 32]> = (0..n.div_ceil(4096))
                    .map(|_| {
                        let mut s = [0u8; 32];
                        rng.fill_bytes(&mut s);
                        s
                    })
                    .collect();
                let chunk = |seed: &[u8; 32]| -> Vec<F> {
                    let mut r = ChaCha20Rng::from_seed(*seed);
                    (0..4096).map(|_| F::random(&mut r)).collect()
                };
                let assembled: Vec<F> = seeds.iter().flat_map(|s| chunk(s)).take(n).collect();
                let whole = srs.commit_coeff(&assembled);
                for src in [&paged, &SrsSource::Resident(srs.clone())] {
                    let mut next_seed = seeds.iter();
                    let got = src
                        .commit_blocks(Basis::Coeff, |_, buf| match next_seed.next() {
                            Some(s) => {
                                buf.extend(chunk(s));
                                Ok(true)
                            }
                            None => Ok(false),
                        })
                        .unwrap();
                    same(&got, &whole, "regenerated chunks");
                }
            }

            #[test]
            fn many_columns_over_one_base_stream_equal_one_at_a_time() {
                let k = 13;
                let n = 1usize << k;
                let (srs, paged, _) = pair(k);
                let resident = SrsSource::Resident(srs.clone());
                let store = Store::<F>::new(Box::new(MemBlob::new()));
                let mut polys: Vec<Vec<F>> = vec![
                    random_poly(1, n),
                    random_poly(2, n - 5),
                    vec![F::ZERO; n],
                    random_poly(3, 100),
                    random_poly(4, n),
                ];
                for (i, x) in polys[4].iter_mut().enumerate() {
                    if i % 3 != 0 {
                        *x = F::ZERO;
                    }
                }
                let cols: Vec<_> = polys
                    .iter()
                    .map(|p| store.create_from(p).unwrap())
                    .collect();
                for basis in [Basis::Coeff, Basis::Lagrange] {
                    let wholes: Vec<G1Projective> = polys
                        .iter()
                        .map(|p| match basis {
                            Basis::Coeff => srs.commit_coeff(p),
                            Basis::Lagrange => srs.commit_lagrange(p),
                        })
                        .collect();
                    for block in [256usize, 1000, 4096, n] {
                        for (src, name) in [(&paged, "paged"), (&resident, "resident")] {
                            let got = src.commit_cols(basis, &store, &cols, block).unwrap();
                            assert_eq!(got.len(), wholes.len());
                            for (j, (g, w)) in got.iter().zip(&wholes).enumerate() {
                                same(g, w, &format!("{name} {basis:?} block={block} column {j}"));
                            }
                        }
                    }
                }
                assert!(paged
                    .commit_cols(Basis::Coeff, &store, &[], 64)
                    .unwrap()
                    .is_empty());
            }

            #[test]
            fn the_file_is_validated_at_open_and_decodes_to_the_resident_srs() {
                let k = 9;
                let srs = Srs::unsafe_setup(k, ChaCha20Rng::from_seed([9; 32]));
                let mut bytes = Vec::new();
                srs.write(&mut bytes, SerdeFormat::RawBytesUnchecked)
                    .unwrap();

                // Whole file: the same points, the same G2s, the same verifier
                // parameters.
                let blob = MemBlob::new();
                pnp_store::Blob::write_at(&blob, 0, &bytes).unwrap();
                let paged = PagedSrs::open(Box::new(blob)).unwrap();
                assert_eq!(paged.k(), k);
                assert_eq!(paged.n(), 1 << k);
                assert_eq!(paged.g2(), srs.g2);
                assert_eq!(paged.s_g2(), srs.s_g2);
                let back = paged.read_resident().unwrap();
                let mut again = Vec::new();
                back.write(&mut again, SerdeFormat::RawBytesUnchecked)
                    .unwrap();
                assert!(again == bytes, "read_resident does not reproduce the file");
                let src = SrsSource::Paged(paged);
                assert_eq!(src.k(), k);
                assert_eq!(src.g2(), srs.g2);
                let _ = src.verifier_params();

                // One byte short of the trailer: refused at open.
                let short = MemBlob::new();
                pnp_store::Blob::write_at(&short, 0, &bytes[..bytes.len() - 1]).unwrap();
                assert!(
                    PagedSrs::open(Box::new(short)).is_err(),
                    "a truncated file must not open"
                );

                // A k the field cannot hold: refused before any table maths.
                let bad = MemBlob::new();
                pnp_store::Blob::write_at(&bad, 0, &u32::MAX.to_le_bytes()).unwrap();
                assert!(PagedSrs::open(Box::new(bad)).is_err());

                // Reads past the table are errors, not wraps.
                let blob = MemBlob::new();
                pnp_store::Blob::write_at(&blob, 0, &bytes).unwrap();
                let paged = PagedSrs::open(Box::new(blob)).unwrap();
                let mut one = vec![Default::default(); 2];
                assert!(paged
                    .read_bases(Basis::Lagrange, (1 << k) - 1, &mut one)
                    .is_err());
                assert!(
                    paged
                        .read_bases_at(Basis::Coeff, &[3, 2], &mut one)
                        .is_err(),
                    "rows must ascend"
                );
                assert!(paged
                    .read_bases_at(Basis::Coeff, &[5, 1 << k], &mut one)
                    .is_err());
            }
        }
    };
}

line_tests!(line_0_8, pnp_keygen::v2, midnight_proofs, midnight_curves);
line_tests!(
    line_0_7,
    pnp_keygen::v1,
    midnight_proofs_v1,
    midnight_curves_v1
);

/// THE test: the three deployed keys' `fixed_commitments` and
/// `permutation_commitments`, reproduced by committing each Lagrange column
/// through `SrsSource::Paged` over a `FileBlob` on the cache's own
/// `bls_midnight_2p{13,14,15}` — bit-equal affine bytes, at four block sizes,
/// one column at a time and all columns over one base stream.
#[test]
fn deployed_commitments_are_reproduced_from_the_paged_srs() {
    use group::Curve;
    use midnight_curves_v1::{serde::SerdeObject, Fq as F};
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use pnp_keygen::v1::{read_pk, Basis, PagedSrs, SrsSource};
    use std::borrow::Cow;

    let r = pnp_zk_params::CacheResolver::default();
    let mut seen = 0;
    for loc in [
        "midnight/dust/spend",
        "midnight/zswap/output",
        "midnight/zswap/spend",
    ] {
        let Some(m) =
            pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
        else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                continue;
            }
            panic!("{loc}: not in {}", zk_params().display());
        };
        let ir: IrSource =
            IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).expect("IR");
        // The `.prover` file: tag + (u64 length + gzip(MidnightPK bytes));
        // MidnightPK: [max_bit_len][k][relation][ProvingKey].
        let pk_wrapper: ProverKey<IrSource> =
            IrSource::load_prover_key_from_tagged(std::io::Cursor::new(&m.prover_key))
                .expect("prover key");
        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
        let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap();
        let payload = gunzip(&gz);
        let k = payload[1] as u32;
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut cursor,
            SerdeFormat::RawBytesUnchecked,
            ir.used_chips(),
        )
        .unwrap_or_else(|e| panic!("{loc}: read_pk: {e}"));
        assert_eq!(key.k, k);
        let n = 1usize << k;

        let path = published(k)
            .unwrap_or_else(|| panic!("{loc}: no bls_midnight_2p{k} in {}", zk_params().display()));
        let paged =
            PagedSrs::open_file(&path).unwrap_or_else(|e| panic!("{loc}: {}: {e}", path.display()));
        assert_eq!(paged.k(), k, "{loc}: SRS k");
        let srs = SrsSource::Paged(paged);

        // The key's Lagrange columns as store columns on a file, as the paged
        // prover will hold them (the key index); the scratch is unlinked on
        // drop.
        let store = Store::<F>::new(Box::new(
            FileBlob::temp_in(std::env::temp_dir()).expect("scratch file"),
        ));
        let columns: Vec<(&str, usize, &Vec<F>, &midnight_curves_v1::G1Projective)> = key
            .fixed_values
            .iter()
            .zip(&key.fixed_commitments)
            .enumerate()
            .map(|(i, (v, c))| ("fixed", i, v, c))
            .chain(
                key.permutations
                    .iter()
                    .zip(&key.permutation_commitments)
                    .enumerate()
                    .map(|(i, (v, c))| ("permutation", i, v, c)),
            )
            .collect();
        let cols: Vec<_> = columns
            .iter()
            .map(|(_, _, v, _)| store.create_from(v).unwrap())
            .collect();
        let t = std::time::Instant::now();
        let before = srs.paged().unwrap().bytes_read();
        let mut nonzero_cols = 0;
        for block in [n, n / 4, 1 << 12, 1 << 10] {
            for ((what, i, values, want), &col) in columns.iter().zip(&cols) {
                assert_eq!(values.len(), n, "{loc}: {what} {i} is a full column");
                let got = srs.commit_lagrange_col(&store, col, block).unwrap();
                let (got, want) = (got.to_affine(), want.to_affine());
                assert_eq!(got, want, "{loc}: {what} column {i} at block {block}");
                assert!(
                    got.to_raw_bytes() == want.to_raw_bytes(),
                    "{loc}: {what} column {i} at block {block}: affine bytes"
                );
                if block == n && !bool::from(group::prime::PrimeCurveAffine::is_identity(&got)) {
                    nonzero_cols += 1;
                }
            }
        }
        let per_column = t.elapsed();
        // All columns over one base stream.
        let t = std::time::Instant::now();
        let many = srs
            .commit_cols(Basis::Lagrange, &store, &cols, 1 << 12)
            .unwrap();
        let together = t.elapsed();
        for ((what, i, _, want), got) in columns.iter().zip(&many) {
            assert!(
                got.to_affine().to_raw_bytes() == want.to_affine().to_raw_bytes(),
                "{loc}: {what} column {i} via commit_cols"
            );
        }
        let read = srs.paged().unwrap().bytes_read() - before;
        eprintln!(
            "{loc}: k={k} {} fixed + {} permutation columns ({nonzero_cols} non-identity) reproduced from {}: \
             {:.1} MiB of SRS read for {} column commitments ({:.2} table volumes; 4 block sizes) in {:.2} s, \
             plus commit_cols at 2^12 in {:.2} s",
            key.fixed_values.len(),
            key.permutations.len(),
            path.display(),
            read as f64 / (1024.0 * 1024.0),
            columns.len() * 5,
            read as f64 / (n as f64 * 96.0),
            per_column.as_secs_f64(),
            together.as_secs_f64(),
        );
        seen += 1;
    }
    assert!(seen == 3 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
}

/// Decode ns/point and the per-block MSM overhead against the whole-slice
/// path at k=16 — what reading the SRS in blocks costs. Ignored: it is a
/// measurement, and it means nothing in a debug build or on a loaded box.
///
/// `cargo test --release -p pnp-keygen --test srs_paged -- --ignored --nocapture`
#[test]
#[ignore]
fn timing_report() {
    use ff::Field;
    use midnight_curves_v1::{serde::SerdeObject, Fq as F, G1Affine};
    use pnp_keygen::v1::{Basis, PagedSrs, Srs, SrsSource, SRS_POINT_BYTES};
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let k = 16;
    let n = 1usize << k;
    let path = published(k).expect("bls_midnight_2p16 in the cache");
    let runs = 3;
    let stats = |xs: &mut Vec<f64>| {
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mean = xs.iter().sum::<f64>() / xs.len() as f64;
        let median = xs[xs.len() / 2];
        (mean, median, xs[0], xs[xs.len() - 1])
    };
    let load = std::fs::read_to_string("/proc/loadavg").ok().or_else(|| {
        std::process::Command::new("uptime")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    eprintln!(
        "timing at k={k} ({}), {runs} runs each, threads={}; load: {}",
        path.display(),
        rayon::current_num_threads(),
        load.unwrap_or_default()
    );

    // Decode: the raw bytes of one table in memory, decoded serially and in
    // parallel through the same call, then the whole file path (FileBlob,
    // page cache warm after the first run).
    let file = std::fs::read(&path).unwrap();
    let table = &file[4 + n * SRS_POINT_BYTES..4 + 2 * n * SRS_POINT_BYTES];
    let mut serial = Vec::new();
    for _ in 0..runs {
        let t = std::time::Instant::now();
        let mut acc = 0u64;
        for c in table.chunks(SRS_POINT_BYTES) {
            let p = <G1Affine as SerdeObject>::from_raw_bytes_unchecked(c);
            acc = acc.wrapping_add(p.to_raw_bytes()[0] as u64);
        }
        std::hint::black_box(acc);
        serial.push(t.elapsed().as_nanos() as f64 / n as f64);
    }
    let mem = MemBlob::new();
    pnp_store::Blob::write_at(&mem, 0, &file).unwrap();
    let paged_mem = PagedSrs::open(Box::new(mem)).unwrap();
    let paged_file = PagedSrs::open_file(&path).unwrap();
    let mut out = vec![G1Affine::default(); n];
    let mut par_mem = Vec::new();
    let mut par_file = Vec::new();
    for _ in 0..runs {
        let t = std::time::Instant::now();
        paged_mem.read_bases(Basis::Lagrange, 0, &mut out).unwrap();
        par_mem.push(t.elapsed().as_nanos() as f64 / n as f64);
        let t = std::time::Instant::now();
        paged_file.read_bases(Basis::Lagrange, 0, &mut out).unwrap();
        par_file.push(t.elapsed().as_nanos() as f64 / n as f64);
    }
    let mut whole_read = Vec::new();
    for _ in 0..runs {
        let t = std::time::Instant::now();
        let s = Srs::read_file(&path).unwrap();
        whole_read.push(t.elapsed().as_nanos() as f64 / (2 * s.n()) as f64);
    }
    eprintln!("decode ns/point (mean / median / min / max):");
    for (name, xs) in [
        (
            "from_raw_bytes_unchecked, serial, bytes in memory",
            &mut serial,
        ),
        (
            "PagedSrs::read_bases, MemBlob (parallel decode)",
            &mut par_mem,
        ),
        (
            "PagedSrs::read_bases, FileBlob (read + parallel decode)",
            &mut par_file,
        ),
        (
            "Srs::read_file, both tables (the whole-file reader, per point)",
            &mut whole_read,
        ),
    ] {
        let (mean, median, lo, hi) = stats(xs);
        eprintln!("  {name:<60} {mean:7.1} / {median:7.1} / {lo:7.1} / {hi:7.1}");
    }

    // The MSM: whole slice vs streamed, resident (no I/O: the partition
    // alone) and paged (read + decode + partition).
    let srs = Srs::read_file(&path).unwrap();
    let resident = SrsSource::Resident(srs.clone());
    let paged = SrsSource::Paged(paged_file);
    let mut rng = ChaCha20Rng::seed_from_u64(16);
    let poly: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
    let time = |f: &mut dyn FnMut()| -> Vec<f64> {
        (0..runs)
            .map(|_| {
                let t = std::time::Instant::now();
                f();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect()
    };
    let mut rows: Vec<(String, Vec<f64>)> = Vec::new();
    rows.push((
        "Srs::commit_lagrange (whole slice)".into(),
        time(&mut || {
            std::hint::black_box(srs.commit_lagrange(&poly));
        }),
    ));
    for block in [1usize << 10, 1 << 12, 1 << 14, 1 << 16] {
        rows.push((
            format!("resident commit_slice, block 2^{}", block.trailing_zeros()),
            time(&mut || {
                std::hint::black_box(resident.commit_slice(Basis::Lagrange, &poly, block));
            }),
        ));
        rows.push((
            format!(
                "paged (FileBlob) commit_slice, block 2^{}",
                block.trailing_zeros()
            ),
            time(&mut || {
                std::hint::black_box(paged.commit_slice(Basis::Lagrange, &poly, block));
            }),
        ));
    }
    let whole_mean = rows[0].1.iter().sum::<f64>() / runs as f64;
    eprintln!("MSM at k={k}, dense random polynomial, backend {} (ms; mean / median / min / max; overhead vs whole-slice mean):", pnp_accel::v1::backend_name());
    for (name, xs) in rows.iter_mut() {
        let (mean, median, lo, hi) = stats(xs);
        eprintln!(
            "  {name:<48} {mean:8.2} / {median:8.2} / {lo:8.2} / {hi:8.2}   {:+6.1} %",
            (mean / whole_mean - 1.0) * 100.0
        );
    }
}
