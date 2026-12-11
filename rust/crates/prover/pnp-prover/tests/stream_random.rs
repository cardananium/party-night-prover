//! `RandomPoly` regenerates exactly the vector `line.rs:581-601` builds: the
//! seeds leave the proof's RNG in the same state, `for_blocks` at every block
//! from 2^6 to n (and blocks that do not divide a chunk) yields the same
//! rows, and the evaluation and the `axpy` term match the resident ones.

mod stream_common;

use ff::Field;
use pnp_prover::core::eval_at;
use pnp_prover::stream::{RandomPoly, SEED_CHUNK};
use pnp_store::Element;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use rayon::prelude::*;
use stream_common::{blocks, mem_store, random_vec};

/// The resident construction, transcribed from `line.rs`.
fn resident<F: Field + Send + Sync>(n: usize, rng: &mut impl RngCore) -> Vec<F> {
    let mut random_poly = vec![F::ZERO; n];
    let nchunks = n.div_ceil(SEED_CHUNK);
    let seeds: Vec<[u8; 32]> = (0..nchunks)
        .map(|_| {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            seed
        })
        .collect();
    random_poly
        .par_chunks_mut(SEED_CHUNK)
        .zip(seeds.par_iter())
        .for_each(|(chunk, seed)| {
            let mut chunk_rng = ChaCha20Rng::from_seed(*seed);
            for v in chunk.iter_mut() {
                *v = F::random(&mut chunk_rng);
            }
        });
    random_poly
}

fn check<F: Field + Element + Send + Sync>() {
    let store = mem_store::<F>();
    for &n in &[1usize << 10, 1 << 12, 1 << 14, 4096 * 3 + 17, 100] {
        let mut rng_a = ChaCha20Rng::from_seed([41; 32]);
        let mut rng_b = ChaCha20Rng::from_seed([41; 32]);
        let expected = resident::<F>(n, &mut rng_a);
        let rp = RandomPoly::draw_seeds(n, &mut rng_b);
        assert_eq!(rng_a.next_u64(), rng_b.next_u64(), "rng after seeds n={n}");
        assert_eq!(rp.chunks(), n.div_ceil(SEED_CHUNK));
        assert_eq!(rp.to_vec::<F>(), expected, "to_vec n={n}");

        let mut sizes = blocks(n);
        sizes.extend([1, 7, 100, 4095, 4097, 5000]);
        for &block in &sizes {
            let mut got = vec![F::ZERO; n];
            let mut seen = Vec::new();
            rp.for_blocks::<F>(block, |start, rows| {
                seen.push(start);
                got[start..start + rows.len()].copy_from_slice(rows);
            })
            .unwrap();
            assert_eq!(got, expected, "for_blocks n={n} block={block}");
            assert_eq!(
                seen,
                (0..n).step_by(block).collect::<Vec<_>>(),
                "block starts n={n} block={block}"
            );
        }

        let mut rng = ChaCha20Rng::from_seed([42; 32]);
        let points: Vec<F> = random_vec(&mut rng, 2);
        let expected_eval: Vec<F> = points.iter().map(|x| eval_at(&expected, *x)).collect();
        let base: Vec<F> = random_vec(&mut rng, n);
        let scalar = F::random(&mut rng);
        let expected_axpy: Vec<F> = base
            .iter()
            .zip(&expected)
            .map(|(b, r)| *b + *r * scalar)
            .collect();
        for &block in &[64usize, 1000, 4096, n] {
            assert_eq!(
                rp.eval(&points, block).unwrap(),
                expected_eval,
                "eval n={n} block={block}"
            );
            let dst = store.create_from(&base).unwrap();
            rp.axpy_into((&store, dst), scalar, block).unwrap();
            assert_eq!(
                store.to_vec(dst).unwrap(),
                expected_axpy,
                "axpy n={n} block={block}"
            );
            store.release(dst);
        }
    }
}

#[test]
fn random_poly_v1() {
    check::<midnight_curves_v1::Fq>();
}

#[test]
fn random_poly_v2() {
    check::<midnight_curves::Fq>();
}
