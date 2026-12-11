//! `permutation_product_streamed` and `lookup_product_streamed` equal their
//! resident twins — the column, `last_z`, `deltaomega`, and the RNG state
//! after — at every block from 2^6 to n, with zero factors on distinct rows
//! so the per-block batch inversion is exercised on zeros; and so do their
//! scans (`PermutationScan`, `LookupScan`) pulled three steps a run, as the
//! paged prover pulls them for a commitment streamed from the scan.

mod stream_common;

use ff::WithSmallOrderMulGroup;
use pnp_ir::{Column, Kind};
use pnp_prover::core::{lookup_product, permutation_product};
use pnp_prover::stream::{
    lookup_product_streamed, permutation_product_streamed, LookupScan, PermutationScan,
};
use pnp_store::Element;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use stream_common::{blocks, mem_store, random_vec, KS};

/// A column's rows from a scan, `run` rows a call (the last shorter),
/// written to `dst` as they come.
fn pull<F: Element>(
    n: usize,
    run: usize,
    store: &pnp_store::Store<F>,
    dst: pnp_store::ColId,
    mut rows: impl FnMut(usize, &mut [F]) -> std::io::Result<()>,
) {
    let mut out: Vec<F> = Vec::new();
    for start in (0..n).step_by(run) {
        out.resize(run.min(n - start), F::zero());
        rows(start, &mut out).unwrap();
        store.write(dst, start, &out).unwrap();
    }
}

fn check<F: WithSmallOrderMulGroup<3> + Element + Send + Sync>() {
    let mut rng = ChaCha20Rng::from_seed([21; 32]);
    let key = mem_store::<F>();
    let scratch = mem_store::<F>();
    for k in KS {
        let n = 1usize << k;
        let bf = 6;
        let beta = F::random(&mut rng);
        let gamma = F::random(&mut rng);
        let omega = F::random(&mut rng);

        // -- lookup product: two compressed and two permuted columns, with a
        // zero numerator and a zero denominator on distinct rows.
        let mut a: Vec<F> = random_vec(&mut rng, n);
        let mut s: Vec<F> = random_vec(&mut rng, n);
        let mut pa: Vec<F> = random_vec(&mut rng, n);
        let ps: Vec<F> = random_vec(&mut rng, n);
        a[100] = -beta;
        s[200] = -gamma;
        pa[300] = -beta;
        let mut rng_a = ChaCha20Rng::from_seed([22; 32]);
        let expected = lookup_product(&a, &s, &pa, &ps, beta, gamma, n, bf, &mut rng_a);
        let after = rng_a.next_u64();
        let cols: Vec<_> = [&a, &s, &pa, &ps]
            .iter()
            .map(|c| (&scratch, scratch.create_from(c).unwrap()))
            .collect();
        for &block in &blocks(n) {
            let dst = scratch.create(n).unwrap();
            let mut rng_b = ChaCha20Rng::from_seed([22; 32]);
            lookup_product_streamed(
                cols[0],
                cols[1],
                cols[2],
                cols[3],
                beta,
                gamma,
                n,
                bf,
                &mut rng_b,
                block,
                (&scratch, dst),
            )
            .unwrap();
            assert_eq!(
                scratch.to_vec(dst).unwrap(),
                expected,
                "lookup k={k} block={block}"
            );
            assert_eq!(rng_b.next_u64(), after, "lookup rng k={k} block={block}");
            scratch.release(dst);

            let dst = scratch.create(n).unwrap();
            let mut rng_b = ChaCha20Rng::from_seed([22; 32]);
            let mut scan = LookupScan::new(
                cols[0],
                cols[1],
                cols[2],
                cols[3],
                beta,
                gamma,
                n,
                bf,
                block,
                (&scratch, dst),
            )
            .unwrap();
            pull(n, 3 * block, &scratch, dst, |start, out| {
                scan.rows(start, out, &mut rng_b)
            });
            assert_eq!(
                scratch.to_vec(dst).unwrap(),
                expected,
                "lookup scan k={k} block={block}"
            );
            assert_eq!(
                rng_b.next_u64(),
                after,
                "lookup scan rng k={k} block={block}"
            );
            scratch.release(dst);
        }
        for (_, c) in cols {
            scratch.release(c);
        }

        // -- permutation product: a set of three columns of the three kinds,
        // the key's permutation columns in the other store, two sets in a
        // row so `deltaomega` and `last_z` carry.
        let columns = [
            Column {
                kind: Kind::Advice { phase: 0 },
                index: 1,
            },
            Column {
                kind: Kind::Fixed,
                index: 0,
            },
            Column {
                kind: Kind::Instance,
                index: 0,
            },
            Column {
                kind: Kind::Advice { phase: 0 },
                index: 0,
            },
        ];
        let fixed_v: Vec<Vec<F>> = (0..2).map(|_| random_vec(&mut rng, n)).collect();
        let mut advice_v: Vec<Vec<F>> = (0..2).map(|_| random_vec(&mut rng, n)).collect();
        let instance_v: Vec<Vec<F>> = (0..1).map(|_| random_vec(&mut rng, n)).collect();
        let mut perms: Vec<Vec<F>> = (0..8).map(|_| random_vec(&mut rng, n)).collect();
        // A zero factor: `beta·perm + gamma + value = 0` on one row of set 0.
        perms[0][2048 % n] = (-gamma - advice_v[1][2048 % n]) * beta.invert().unwrap();
        // ... and a zero in the second product term of set 1.
        advice_v[0][77] = F::ZERO;
        // Fixed column 1 is in no set: as in a key index, its Lagrange
        // form is not there, and nothing asks for it.
        let mut fixed_c: Vec<_> = fixed_v
            .iter()
            .map(|c| Some((&key, key.create_from(c).unwrap())))
            .collect();
        key.release(fixed_c[1].take().unwrap().1);
        let advice_c: Vec<_> = advice_v
            .iter()
            .map(|c| (&scratch, scratch.create_from(c).unwrap()))
            .collect();
        let instance_c: Vec<_> = instance_v
            .iter()
            .map(|c| (&scratch, scratch.create_from(c).unwrap()))
            .collect();
        let perm_c: Vec<_> = perms
            .iter()
            .map(|c| (&key, key.create_from(c).unwrap()))
            .collect();

        let mut rng_a = ChaCha20Rng::from_seed([23; 32]);
        let mut delta_a = F::from(29);
        let mut last_a = F::ONE;
        let mut expected: Vec<Vec<F>> = Vec::new();
        for set in 0..2 {
            let z = permutation_product(
                &columns,
                &perms[set * 4..set * 4 + 4],
                &fixed_v,
                &advice_v,
                &instance_v,
                beta,
                gamma,
                omega,
                &mut delta_a,
                last_a,
                n,
                bf,
                &mut rng_a,
            );
            last_a = z[n - (bf + 1)];
            expected.push(z);
        }
        let after = rng_a.next_u64();
        for &block in &blocks(n) {
            let mut rng_b = ChaCha20Rng::from_seed([23; 32]);
            let mut delta_b = F::from(29);
            let mut last_b = F::ONE;
            for set in 0..2 {
                let dst = scratch.create(n).unwrap();
                last_b = permutation_product_streamed(
                    &columns,
                    &perm_c[set * 4..set * 4 + 4],
                    &fixed_c,
                    &advice_c,
                    &instance_c,
                    beta,
                    gamma,
                    omega,
                    &mut delta_b,
                    last_b,
                    n,
                    bf,
                    &mut rng_b,
                    block,
                    (&scratch, dst),
                )
                .unwrap();
                assert_eq!(
                    scratch.to_vec(dst).unwrap(),
                    expected[set],
                    "permutation k={k} set={set} block={block}"
                );
                assert_eq!(
                    last_b,
                    expected[set][n - (bf + 1)],
                    "last_z k={k} set={set} block={block}"
                );
                scratch.release(dst);
            }
            assert_eq!(delta_b, delta_a, "deltaomega k={k} block={block}");
            assert_eq!(
                rng_b.next_u64(),
                after,
                "permutation rng k={k} block={block}"
            );

            let mut rng_b = ChaCha20Rng::from_seed([23; 32]);
            let mut delta_b = F::from(29);
            let mut last_b = F::ONE;
            for set in 0..2 {
                let dst = scratch.create(n).unwrap();
                let mut scan = PermutationScan::new(
                    &columns,
                    &perm_c[set * 4..set * 4 + 4],
                    &fixed_c,
                    &advice_c,
                    &instance_c,
                    beta,
                    gamma,
                    omega,
                    &mut delta_b,
                    last_b,
                    n,
                    bf,
                    block,
                    (&scratch, dst),
                )
                .unwrap();
                pull(n, 3 * block, &scratch, dst, |start, out| {
                    scan.rows(start, out, &mut rng_b)
                });
                last_b = scan.last_z().unwrap();
                assert_eq!(
                    scratch.to_vec(dst).unwrap(),
                    expected[set],
                    "permutation scan k={k} set={set} block={block}"
                );
                assert_eq!(
                    last_b,
                    expected[set][n - (bf + 1)],
                    "scan last_z k={k} set={set} block={block}"
                );
                scratch.release(dst);
            }
            assert_eq!(delta_b, delta_a, "scan deltaomega k={k} block={block}");
            assert_eq!(
                rng_b.next_u64(),
                after,
                "permutation scan rng k={k} block={block}"
            );
        }
        // A set that names a fixed column with no Lagrange form is refused
        // by name before a row is read, never read from another column.
        let dst = scratch.create(n).unwrap();
        let absent = [None, fixed_c[0]];
        let mut delta = F::from(29);
        let e = PermutationScan::new(
            &columns,
            &perm_c[..4],
            &absent,
            &advice_c,
            &instance_c,
            beta,
            gamma,
            omega,
            &mut delta,
            F::ONE,
            n,
            bf,
            64,
            (&scratch, dst),
        )
        .err()
        .expect("a scan over an absent Lagrange column");
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("fixed column 0"), "{e}");
        let e = permutation_product_streamed(
            &columns,
            &perm_c[..4],
            &absent,
            &advice_c,
            &instance_c,
            beta,
            gamma,
            omega,
            &mut delta,
            F::ONE,
            n,
            bf,
            &mut ChaCha20Rng::from_seed([24; 32]),
            64,
            (&scratch, dst),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        scratch.release(dst);
        for (_, c) in fixed_c.iter().flatten().chain(&perm_c) {
            key.release(*c);
        }
        for (_, c) in advice_c.iter().chain(&instance_c) {
            scratch.release(*c);
        }
    }
    assert_eq!(scratch.bytes() + key.bytes(), 0);
}

#[test]
fn products_streamed_v1() {
    check::<midnight_curves_v1::Fq>();
}

#[test]
fn products_streamed_v2() {
    check::<midnight_curves::Fq>();
}
