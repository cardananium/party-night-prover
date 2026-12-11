//! `eval_forward` equals `eval_at` and upstream's `eval_polynomial`;
//! `kate_division_col` equals upstream's `kate_division` (including the
//! multi-open's fold over several points and its `resize`); `axpy_col` and
//! `scale_col` equal `inner_product_refs` — at k=10..14, every block from
//! 2^6 to n. `fold_quotients` and `kate_division_fold` equal the column
//! passes they replaced in the multi-open, and upstream.

mod stream_common;

use ff::Field;
use pnp_prover::core::{eval_at, inner_product_refs, powers};
use pnp_prover::stream::{
    axpy_col, eval_forward, fold_cols, fold_quotients, kate_division_col, kate_division_fold,
    scale_col,
};
use pnp_store::Element;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use stream_common::{blocks, mem_store, random_vec};

fn check<F: Field + Element + Send + Sync>(
    eval_polynomial: fn(&[F], F) -> F,
    kate_division: fn(&[F], F) -> Vec<F>,
) {
    let mut rng = ChaCha20Rng::from_seed([31; 32]);
    let store = mem_store::<F>();
    for k in 10..=14u32 {
        let n = 1usize << k;
        let poly: Vec<F> = random_vec(&mut rng, n);
        let points: Vec<F> = random_vec(&mut rng, 3);
        let col = store.create_from(&poly).unwrap();

        // -- evaluation
        let expected: Vec<F> = points.iter().map(|x| eval_at(&poly, *x)).collect();
        for (x, e) in points.iter().zip(&expected) {
            assert_eq!(eval_polynomial(&poly, *x), *e, "upstream and eval_at agree");
        }
        for &block in &blocks(n) {
            assert_eq!(
                eval_forward(&store, col, &points, block).unwrap(),
                expected,
                "eval k={k} block={block}"
            );
        }
        // An odd length too: the last chunk short.
        let odd = store.create_from(&poly[..n - 13]).unwrap();
        let expected_odd: Vec<F> = points
            .iter()
            .map(|x| eval_at(&poly[..n - 13], *x))
            .collect();
        for &block in &[64usize, 1000, n] {
            assert_eq!(
                eval_forward(&store, odd, &points, block).unwrap(),
                expected_odd,
                "odd eval k={k} block={block}"
            );
        }
        store.release(odd);

        // -- kate division: one point into an exact-length quotient, and the
        // multi-open's fold over three points into `n`-row columns (the
        // `resize(1 << k)` after the fold).
        let q1 = kate_division(&poly, points[0]);
        assert_eq!(q1.len(), n - 1);
        let mut folded = poly.clone();
        for x in &points {
            folded = kate_division(&folded, *x);
        }
        folded.resize(n, F::ZERO);
        for &block in &blocks(n) {
            let dst = store.create(n - 1).unwrap();
            kate_division_col(&store, col, points[0], dst, block).unwrap();
            assert_eq!(store.to_vec(dst).unwrap(), q1, "kate k={k} block={block}");
            store.release(dst);

            let mut cur = col;
            let mut owned: Vec<pnp_store::ColId> = Vec::new();
            for x in &points {
                let dst = store.create(n).unwrap();
                kate_division_col(&store, cur, *x, dst, block).unwrap();
                owned.push(dst);
                cur = dst;
            }
            assert_eq!(
                store.to_vec(cur).unwrap(),
                folded,
                "kate fold k={k} block={block}"
            );
            for c in owned {
                store.release(c);
            }
        }

        // -- linear combination: `Σ x^i · poly_i` over four polynomials, as
        // `q_polys` accumulates it, then a scale.
        let polys: Vec<Vec<F>> = (0..4).map(|_| random_vec(&mut rng, n)).collect();
        let x = F::random(&mut rng);
        let refs: Vec<&[F]> = polys.iter().map(|p| p.as_slice()).collect();
        let mut expected = inner_product_refs(&refs, powers(x));
        let s = F::random(&mut rng);
        let scaled: Vec<F> = expected.iter().map(|v| *v * s).collect();
        // The first polynomial in another store: a key column's term.
        let other = mem_store::<F>();
        let cols: Vec<_> = polys
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if i == 0 {
                    (&other, other.create_from(p).unwrap())
                } else {
                    (&store, store.create_from(p).unwrap())
                }
            })
            .collect();
        for &block in &blocks(n) {
            let acc = store.create(n).unwrap();
            for (p, scalar) in cols.iter().zip(powers(x)) {
                axpy_col((&store, acc), *p, scalar, block).unwrap();
            }
            assert_eq!(
                store.to_vec(acc).unwrap(),
                expected,
                "axpy k={k} block={block}"
            );
            // The same sum in one pass, into a fresh column.
            let folded = store.create(n).unwrap();
            let terms: Vec<_> = cols.iter().copied().zip(powers(x)).collect();
            fold_cols((&store, folded), &terms, block).unwrap();
            assert_eq!(
                store.to_vec(folded).unwrap(),
                expected,
                "fold k={k} block={block}"
            );
            store.release(folded);
            scale_col((&store, acc), s, block).unwrap();
            assert_eq!(
                store.to_vec(acc).unwrap(),
                scaled,
                "scale k={k} block={block}"
            );
            store.release(acc);
        }
        expected.clear();
        for (s, c) in cols {
            s.release(c);
        }
        store.release(col);
    }
    assert_eq!(store.bytes(), 0);
}

/// The multi-open's `f_poly` as the paged prover made it before the one-pass
/// form: each source divided point by point through `n`-row columns, then
/// one `axpy_col` a set into a zero column.
fn f_poly_by_columns<F: Field + Element + Send + Sync>(
    store: &pnp_store::Store<F>,
    sets: &[(pnp_store::ColId, Vec<F>, F)],
    block: usize,
) -> Vec<F> {
    let n = store.len(sets[0].0);
    let f = store.create(n).unwrap();
    let ping = store.create(n).unwrap();
    let pong = store.create(n).unwrap();
    for (q, points, scalar) in sets {
        let mut src = *q;
        let mut dst = ping;
        for point in points {
            kate_division_col(store, src, *point, dst, block).unwrap();
            src = dst;
            dst = if dst == ping { pong } else { ping };
        }
        axpy_col((store, f), (store, src), *scalar, block).unwrap();
    }
    let out = store.to_vec(f).unwrap();
    for c in [f, ping, pong] {
        store.release(c);
    }
    out
}

/// `π`'s quotient as the paged prover made it before: `fold_cols` into an
/// `n`-row column, `kate_division_col` into another.
fn pi_by_columns<F: Field + Element + Send + Sync>(
    store: &pnp_store::Store<F>,
    terms: &[(pnp_store::ColId, F)],
    point: F,
    block: usize,
) -> Vec<F> {
    let n = store.len(terms[0].0);
    let folded = store.create(n).unwrap();
    let quotient = store.create(n).unwrap();
    let refs: Vec<_> = terms.iter().map(|(c, s)| ((store, *c), *s)).collect();
    fold_cols((store, folded), &refs, block).unwrap();
    kate_division_col(store, folded, point, quotient, block).unwrap();
    let out = store.to_vec(quotient).unwrap();
    store.release(folded);
    store.release(quotient);
    out
}

/// `fold_quotients` and `kate_division_fold` against the column-by-column
/// passes they replace and against upstream's `kate_division` in memory,
/// row for row: lengths a power of two and not, blocks that divide `n` and
/// blocks that do not (one row, past `n`, past the parallel threshold), one
/// to five sets of one to four points — a source in two sets, a point in
/// two sets, a point repeated in a set, the point zero, a source whose top
/// rows are zero — on the pool and on one thread.
fn check_one_pass<F: Field + Element + Send + Sync>(kate_division: fn(&[F], F) -> Vec<F>) {
    let mut rng = ChaCha20Rng::from_seed([47; 32]);
    let store = mem_store::<F>();
    let one = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    for (n, blocks) in [
        (1usize, vec![1usize, 2]),
        (7, vec![1, 2, 3, 7, 8]),
        (64, vec![1, 5, 16, 63, 64, 100]),
        (1000, vec![3, 64, 128, 999, 1000, 4096]),
        (1 << 12, vec![64, 1000, 1 << 12]),
        (1 << 15, vec![1 << 13, 10_000, 20_000, 1 << 15]),
    ] {
        let mut polys: Vec<Vec<F>> = (0..4).map(|_| random_vec(&mut rng, n)).collect();
        // A source of lower degree: its top rows zero, as the `resize` leaves them.
        let mut low = random_vec(&mut rng, n);
        for v in low.iter_mut().skip(n / 2 + 1) {
            *v = F::ZERO;
        }
        polys.push(low);
        let cols: Vec<_> = polys
            .iter()
            .map(|p| store.create_from(p).unwrap())
            .collect();
        let shared = F::random(&mut rng);
        let point = |rng: &mut ChaCha20Rng| F::random(rng);
        // (source, points) per set, the multi-open's shapes and the edges.
        let shapes: Vec<Vec<(usize, Vec<F>)>> = vec![
            vec![(0, vec![shared])],
            vec![(0, vec![shared]), (1, vec![shared, point(&mut rng)])],
            vec![
                (0, vec![point(&mut rng)]),
                (1, vec![shared, point(&mut rng)]),
                (2, vec![shared, point(&mut rng), point(&mut rng)]),
                (4, vec![point(&mut rng), shared, point(&mut rng)]),
                (3, vec![point(&mut rng), point(&mut rng)]),
            ],
            vec![
                (2, vec![F::ZERO, shared, shared, point(&mut rng)]),
                (2, vec![point(&mut rng)]),
                (4, vec![shared; 4]),
            ],
            vec![
                (3, vec![point(&mut rng); 4]),
                (
                    0,
                    vec![
                        point(&mut rng),
                        point(&mut rng),
                        point(&mut rng),
                        point(&mut rng),
                    ],
                ),
                (1, vec![shared]),
                (4, vec![shared, F::ZERO]),
            ],
        ];
        for shape in &shapes {
            let x2 = F::random(&mut rng);
            let sets: Vec<(pnp_store::ColId, Vec<F>, F)> = shape
                .iter()
                .zip(powers(x2))
                .map(|((s, points), sc)| (cols[*s], points.clone(), sc))
                .collect();
            // Upstream: the divisions in memory, the `resize`, the sum.
            let fs: Vec<Vec<F>> = shape
                .iter()
                .map(|(s, points)| {
                    let mut f = polys[*s].clone();
                    for p in points {
                        // The zero polynomial past its last row: upstream cannot
                        // divide an empty vector (more points than rows).
                        if !f.is_empty() {
                            f = kate_division(&f, *p);
                        }
                    }
                    f.resize(n, F::ZERO);
                    f
                })
                .collect();
            let refs: Vec<&[F]> = fs.iter().map(|f| f.as_slice()).collect();
            let upstream_f = inner_product_refs(&refs, powers(x2));
            // π over the sources and that `f`, at a point of its own.
            let (x3, x4) = (F::random(&mut rng), F::random(&mut rng));
            let final_refs: Vec<&[F]> = polys
                .iter()
                .map(|p| p.as_slice())
                .chain([upstream_f.as_slice()])
                .collect();
            let mut upstream_final = inner_product_refs(&final_refs, powers(x4));
            // The value upstream subtracts first changes only row 0, which the
            // division never reads.
            upstream_final[0] = F::random(&mut rng);
            let mut upstream_pi = kate_division(&upstream_final, x3);
            upstream_pi.resize(n, F::ZERO);
            let f_col = store.create_from(&upstream_f).unwrap();
            let terms: Vec<(pnp_store::ColId, F)> = cols
                .iter()
                .copied()
                .chain([f_col])
                .zip(powers(x4))
                .collect();
            for &block in &blocks {
                let by_columns = f_poly_by_columns(&store, &sets, block);
                assert_eq!(
                    by_columns,
                    upstream_f,
                    "columns n={n} block={block} sets={}",
                    sets.len()
                );
                let pi_columns = pi_by_columns(&store, &terms, x3, block);
                assert_eq!(pi_columns, upstream_pi, "pi columns n={n} block={block}");
                for pool in [None, Some(&one)] {
                    let run = |f: &(dyn Fn() -> Vec<F> + Sync)| match pool {
                        None => f(),
                        Some(p) => p.install(f),
                    };
                    let one_pass = run(&|| {
                        let dst = store.create(n).unwrap();
                        let refs: Vec<_> = sets
                            .iter()
                            .map(|(c, p, s)| ((&store, *c), p.as_slice(), *s))
                            .collect();
                        fold_quotients((&store, dst), &refs, block).unwrap();
                        let v = store.to_vec(dst).unwrap();
                        store.release(dst);
                        v
                    });
                    assert_eq!(
                        one_pass,
                        by_columns,
                        "f n={n} block={block} sets={} one thread {}",
                        sets.len(),
                        pool.is_some()
                    );
                    let fused = run(&|| {
                        let dst = store.create(n).unwrap();
                        let refs: Vec<_> = terms.iter().map(|(c, s)| ((&store, *c), *s)).collect();
                        kate_division_fold((&store, dst), &refs, x3, block).unwrap();
                        let v = store.to_vec(dst).unwrap();
                        store.release(dst);
                        v
                    });
                    assert_eq!(
                        fused,
                        pi_columns,
                        "pi n={n} block={block} one thread {}",
                        pool.is_some()
                    );
                }
            }
            store.release(f_col);
        }
        for c in cols {
            store.release(c);
        }
    }
    assert_eq!(store.bytes(), 0);
}

#[test]
fn one_pass_f_poly_and_pi_equal_the_columns_v1() {
    use midnight_proofs_v1::utils::arithmetic::kate_division;
    check_one_pass::<midnight_curves_v1::Fq>(|a, b| kate_division(a.iter(), b));
}

#[test]
fn one_pass_f_poly_and_pi_equal_the_columns_v2() {
    use midnight_proofs::utils::arithmetic::kate_division;
    check_one_pass::<midnight_curves::Fq>(|a, b| kate_division(a.iter(), b));
}

#[test]
fn eval_kate_lincomb_v1() {
    use midnight_proofs_v1::utils::arithmetic::{eval_polynomial, kate_division};
    check::<midnight_curves_v1::Fq>(eval_polynomial, |a, b| kate_division(a.iter(), b));
}

#[test]
fn eval_kate_lincomb_v2() {
    use midnight_proofs::utils::arithmetic::{eval_polynomial, kate_division};
    check::<midnight_curves::Fq>(eval_polynomial, |a, b| kate_division(a.iter(), b));
}
