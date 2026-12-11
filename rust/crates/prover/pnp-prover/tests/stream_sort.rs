//! The sort key is `Fq::Ord`; `sort_external` sorts; `permute_pair_streamed`
//! equals `permute_pair` — bytes and RNG state — at every run and block size,
//! on random data and on the adversarial shapes: duplicate runs straddling
//! sort-run boundaries, a value missing from the table (both `Err`, no
//! draws, nothing left in the store), one table value repeated `n` times,
//! all distinct, and the same through a `FileBlob`.

mod stream_common;

use ff::PrimeField;
use pnp_prover::core::permute_pair;
use pnp_prover::stream::{permute_pair_streamed, sort_external, sort_key, PermuteError};
use pnp_store::{Element, FileBlob, Store};
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use stream_common::{blocks, mem_store, random_vec, KS};

/// `sort_key` orders exactly as `F::cmp` — on the specials that separate the
/// canonical big-endian order from the little-endian and Montgomery ones
/// (`1` against `p − 1`), and on random pairs.
fn key_is_ord<F: PrimeField + Ord>() {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut specials: Vec<F> = vec![
        F::ZERO,
        F::ONE,
        -F::ONE,
        -F::from(2),
        F::from(u64::MAX),
        F::from(u64::MAX) + F::ONE,
    ];
    specials.push(F::from(2).pow_vartime([128u64]));
    specials.push(F::from(2).pow_vartime([192u64]));
    specials.push(F::MULTIPLICATIVE_GENERATOR);
    specials.push(F::ROOT_OF_UNITY);
    specials.extend(random_vec::<F>(&mut rng, 200));
    let mut pairs = 0;
    for a in &specials {
        for b in &specials {
            assert_eq!(sort_key(a).cmp(&sort_key(b)), a.cmp(b), "{a:?} vs {b:?}");
            assert_eq!(sort_key(a) == sort_key(b), a == b);
            pairs += 1;
        }
    }
    assert!(pairs > 40_000);
    // The one pair the wrong keys get backwards.
    assert!(sort_key(&F::ONE) < sort_key(&-F::ONE));
}

#[test]
fn sort_key_is_ord_v1() {
    key_is_ord::<midnight_curves_v1::Fq>();
}

#[test]
fn sort_key_is_ord_v2() {
    key_is_ord::<midnight_curves::Fq>();
}

fn sort_matches<F: PrimeField + Ord + Element + Send + Sync>() {
    let mut rng = ChaCha20Rng::from_seed([8; 32]);
    let store = mem_store::<F>();
    for &n in &[1usize, 2, 63, 64, 65, 1000, 4096] {
        // Heavy duplication, so runs and the merge see equal keys.
        let data: Vec<F> = (0..n).map(|_| F::from(rng.next_u64() % 50)).collect();
        let mut expected = data[..n * 3 / 4].to_vec();
        expected.sort();
        let col = store.create_from(&data).unwrap();
        for &run_rows in &[1usize, 2, 7, 64, 100, n * 3 / 4 + 1, n] {
            for &block in &[1usize, 3, 64, 4096] {
                let before = store.bytes();
                let sorted = sort_external(&store, col, n * 3 / 4, run_rows, block).unwrap();
                assert_eq!(
                    store.to_vec(sorted).unwrap(),
                    expected,
                    "n={n} run={run_rows} block={block}"
                );
                store.release(sorted);
                assert_eq!(store.bytes(), before, "runs released");
            }
        }
        store.release(col);
    }
}

#[test]
fn sort_external_v1() {
    sort_matches::<midnight_curves_v1::Fq>();
}

#[test]
fn sort_external_v2() {
    sort_matches::<midnight_curves::Fq>();
}

/// One case: both twins on the same columns, same seed; equal outputs and
/// equal RNG state after, or both `Err` with the RNG untouched and the
/// store as it was.
#[allow(clippy::too_many_arguments)]
fn one_case<F: PrimeField + Ord + Element + Send + Sync>(
    store: &Store<F>,
    input: &[F],
    table: &[F],
    n: usize,
    bf: usize,
    run_rows: usize,
    block: usize,
    seed: u8,
) -> bool {
    let mut rng_a = ChaCha20Rng::from_seed([seed; 32]);
    let mut rng_b = ChaCha20Rng::from_seed([seed; 32]);
    let pristine = ChaCha20Rng::from_seed([seed; 32]);
    let expected = permute_pair(input, table, n, bf, &mut rng_a);
    let base = store.bytes();
    let in_c = store.create_from(input).unwrap();
    let tab_c = store.create_from(table).unwrap();
    let before = store.bytes();
    let actual = permute_pair_streamed(store, in_c, tab_c, n, bf, &mut rng_b, run_rows, block);
    let tag = format!("n={n} bf={bf} run={run_rows} block={block}");
    let ok = match (expected, actual) {
        (Ok((ei, et)), Ok((ai, at))) => {
            assert_eq!(store.to_vec(ai).unwrap(), ei, "permuted input {tag}");
            assert_eq!(store.to_vec(at).unwrap(), et, "permuted table {tag}");
            assert_eq!(rng_a.next_u64(), rng_b.next_u64(), "rng after {tag}");
            store.release(ai);
            store.release(at);
            true
        }
        (Err(()), Err(PermuteError::Missing)) => {
            let mut p = pristine;
            let (a, b, c) = (rng_a.next_u64(), rng_b.next_u64(), p.next_u64());
            assert_eq!(a, c, "resident drew on Err {tag}");
            assert_eq!(b, c, "streamed drew on Err {tag}");
            assert_eq!(store.bytes(), before, "columns left behind on Err {tag}");
            false
        }
        (e, a) => panic!(
            "disagree {tag}: resident {:?}, streamed {:?}",
            e.is_ok(),
            a.is_ok()
        ),
    };
    store.release(in_c);
    store.release(tab_c);
    assert_eq!(
        store.bytes(),
        base,
        "everything of this case released {tag}"
    );
    ok
}

fn sweep<F: PrimeField + Ord + Element + Send + Sync>() {
    let store = mem_store::<F>();
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let bf = 6;
    for k in KS {
        let n = 1usize << k;
        let usable = n - (bf + 1);
        // Random: a small alphabet with heavy duplication, table = every input
        // value plus fill; pad rows junk on both sides.
        let alphabet: Vec<F> = random_vec(&mut rng, 40);
        let input: Vec<F> = (0..n)
            .map(|_| alphabet[rng.next_u64() as usize % 40])
            .collect();
        let mut table: Vec<F> = (0..n)
            .map(|_| alphabet[rng.next_u64() as usize % 40])
            .collect();
        // Every distinct input value somewhere in the table's usable rows.
        for (i, v) in alphabet.iter().enumerate() {
            table[i * 3] = *v;
        }
        let mut oks = 0;
        for &block in &blocks(n) {
            for &run_rows in &[block, 1000, usable, n] {
                oks += one_case(&store, &input, &table, n, bf, run_rows, block, k as u8) as usize;
            }
        }
        assert_eq!(oks, blocks(n).len() * 4, "k={k}: every random case Ok");

        // Missing: erase one value from the table's usable rows, plant it in a
        // pad row (ignored by both).
        let mut missing = table.clone();
        let gone = alphabet[3];
        for v in &mut missing[..usable] {
            if *v == gone {
                *v = alphabet[4];
            }
        }
        missing[usable] = gone;
        assert!(!one_case(&store, &input, &missing, n, bf, 64, 64, 1));
        assert!(!one_case(&store, &input, &missing, n, bf, n, n, 2));

        // One table value repeated n times: the input must be constant too.
        let one = alphabet[0];
        let const_in = vec![one; n];
        let const_tab = vec![one; n];
        for &block in &[64usize, 1000, n] {
            assert!(one_case(
                &store, &const_in, &const_tab, n, bf, 512, block, 3
            ));
        }
        // ... and a non-constant input against it is Missing.
        assert!(!one_case(&store, &input, &const_tab, n, bf, 512, 64, 4));

        // All distinct: every input row its own value, the table a permutation
        // of them plus fill.
        let distinct: Vec<F> = random_vec(&mut rng, n);
        let mut tab_d = distinct.clone();
        tab_d[..usable].reverse();
        for &block in &[64usize, 4096, n] {
            assert!(one_case(&store, &distinct, &tab_d, n, bf, 700, block, 5));
        }

        // Duplicates straddling every run boundary: sorted input has runs of
        // equal values; with run_rows = 100 and block = 64, runs of 150 equal
        // elements cross both.
        let mut straddle: Vec<F> = Vec::with_capacity(n);
        let mut v = 0u64;
        while straddle.len() < n {
            for _ in 0..150 {
                if straddle.len() < n {
                    straddle.push(F::from(v));
                }
            }
            v += 1;
        }
        let mut tab_s: Vec<F> = (0..n).map(|i| F::from((i as u64 * 7) % (v + 3))).collect();
        for w in 0..v {
            tab_s[w as usize] = F::from(w);
        }
        for &(run_rows, block) in &[(100usize, 64usize), (150, 150), (7, 3), (n, 64), (64, n)] {
            assert!(one_case(
                &store, &straddle, &tab_s, n, bf, run_rows, block, 6
            ));
        }
    }
    assert_eq!(store.bytes(), 0, "everything released");
}

#[test]
fn permute_pair_streamed_v1() {
    sweep::<midnight_curves_v1::Fq>();
}

#[test]
fn permute_pair_streamed_v2() {
    sweep::<midnight_curves::Fq>();
}

/// The same through a file: the runs and the merge on disk.
#[test]
fn permute_pair_streamed_file() {
    type F = midnight_curves::Fq;
    let dir = std::env::temp_dir();
    let store: Store<F> = Store::new(Box::new(FileBlob::temp_in(&dir).unwrap()));
    let mut rng = ChaCha20Rng::from_seed([10; 32]);
    let n = 1 << 12;
    let bf = 6;
    let alphabet: Vec<F> = random_vec(&mut rng, 100);
    let input: Vec<F> = (0..n)
        .map(|_| alphabet[rng.next_u64() as usize % 100])
        .collect();
    let mut table: Vec<F> = (0..n)
        .map(|_| alphabet[rng.next_u64() as usize % 100])
        .collect();
    for (i, v) in alphabet.iter().enumerate() {
        table[i * 2] = *v;
    }
    for &(run_rows, block) in &[(500usize, 64usize), (64, 500), (n, n)] {
        assert!(one_case(&store, &input, &table, n, bf, run_rows, block, 11));
    }
}
