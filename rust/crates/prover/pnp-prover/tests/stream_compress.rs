//! `compress_windowed` equals `compress` at every window from 2^6 to n, on
//! expressions with the production shape's rotations, and on a domain
//! smaller than the reach.

mod stream_common;

use ff::PrimeField;
use pnp_ir::{Expr, Rotation};
use pnp_prover::core::compress;
use pnp_prover::stream::compress_windowed;
use pnp_store::Element;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use stream_common::{blocks, mem_store, random_vec, KS};

fn fixed<F>(column: usize, r: i32) -> Expr<F> {
    Expr::Fixed {
        query: 0,
        column,
        rotation: Rotation(r),
    }
}
fn advice<F>(column: usize, r: i32) -> Expr<F> {
    Expr::Advice {
        query: 0,
        column,
        rotation: Rotation(r),
        phase: 0,
    }
}
fn instance<F>(column: usize, r: i32) -> Expr<F> {
    Expr::Instance {
        query: 0,
        column,
        rotation: Rotation(r),
    }
}

/// Lookup-shaped expressions: a few inputs mixing the three column kinds,
/// rotations `[-7, -6, -1, 0, 1]`, a challenge, constants, every operator.
fn exprs<F: PrimeField>() -> Vec<Expr<F>> {
    let mul = |a: Expr<F>, b: Expr<F>| Expr::Product(Box::new(a), Box::new(b));
    let add = |a: Expr<F>, b: Expr<F>| Expr::Sum(Box::new(a), Box::new(b));
    vec![
        add(
            mul(fixed(0, 0), advice(1, 1)),
            Expr::Scaled(Box::new(instance(0, -1)), F::from(5)),
        ),
        mul(
            add(advice(0, -7), advice(2, -6)),
            add(
                Expr::Challenge { index: 0, phase: 0 },
                Expr::Constant(F::from(9)),
            ),
        ),
        Expr::Negated(Box::new(mul(fixed(2, 1), instance(1, 0)))),
        // A repeated subexpression, so the plan's CSE is exercised.
        add(
            mul(fixed(0, 0), advice(1, 1)),
            mul(fixed(0, 0), advice(1, 1)),
        ),
        fixed(1, -1),
    ]
}

fn check<F: PrimeField + Element + Send + Sync>(k: u32, reach: usize, windows: &[usize]) {
    let n = 1usize << k;
    let mut rng = ChaCha20Rng::from_seed([k as u8; 32]);
    let fixed_v: Vec<Vec<F>> = (0..3).map(|_| random_vec(&mut rng, n)).collect();
    let advice_v: Vec<Vec<F>> = (0..3).map(|_| random_vec(&mut rng, n)).collect();
    let instance_v: Vec<Vec<F>> = (0..2).map(|_| random_vec(&mut rng, n)).collect();
    let challenges = vec![F::random(&mut rng)];
    let theta = F::random(&mut rng);
    let exprs = exprs::<F>();
    let expected = compress(
        &exprs,
        theta,
        n,
        &fixed_v,
        &advice_v,
        &instance_v,
        &challenges,
    );

    // The key's columns in one store, the witness's in another: the shape
    // the paged prover has.
    let key = mem_store::<F>();
    let scratch = mem_store::<F>();
    // A fourth fixed column no expression names, whose Lagrange form the
    // key index does not hold: it changes nothing.
    let fixed_c: Vec<_> = fixed_v
        .iter()
        .map(|c| Some((&key, key.create_from(c).unwrap())))
        .chain([None])
        .collect();
    let advice_c: Vec<_> = advice_v
        .iter()
        .map(|c| (&scratch, scratch.create_from(c).unwrap()))
        .collect();
    let instance_c: Vec<_> = instance_v
        .iter()
        .map(|c| (&scratch, scratch.create_from(c).unwrap()))
        .collect();
    for &window in windows {
        let dst = scratch.create(n).unwrap();
        compress_windowed(
            &exprs,
            theta,
            n,
            &fixed_c,
            &advice_c,
            &instance_c,
            &challenges,
            reach,
            window,
            (&scratch, dst),
        )
        .unwrap();
        assert_eq!(
            scratch.to_vec(dst).unwrap(),
            expected,
            "k={k} reach={reach} window={window}"
        );
        scratch.release(dst);
    }

    // Constant expressions read no column at all.
    let consts: Vec<Expr<F>> = vec![
        Expr::Constant(F::from(3)),
        Expr::Challenge { index: 0, phase: 0 },
    ];
    let expected = compress(
        &consts,
        theta,
        n,
        &fixed_v,
        &advice_v,
        &instance_v,
        &challenges,
    );
    for &window in windows {
        let dst = scratch.create(n).unwrap();
        compress_windowed(
            &consts,
            theta,
            n,
            &fixed_c,
            &advice_c,
            &instance_c,
            &challenges,
            reach,
            window,
            (&scratch, dst),
        )
        .unwrap();
        assert_eq!(
            scratch.to_vec(dst).unwrap(),
            expected,
            "constants k={k} window={window}"
        );
        scratch.release(dst);
    }

    // An expression naming a fixed column with no Lagrange form is refused
    // by name before anything is written, never read from another column.
    let mut absent = fixed_c.clone();
    absent[1] = None;
    let dst = scratch.create(n).unwrap();
    let e = compress_windowed(
        &exprs,
        theta,
        n,
        &absent,
        &advice_c,
        &instance_c,
        &challenges,
        reach,
        windows[0],
        (&scratch, dst),
    )
    .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("fixed column 1"), "{e}");
    assert!(
        scratch.to_vec(dst).unwrap().iter().all(|x| *x == F::ZERO),
        "rows written before the refusal"
    );
    scratch.release(dst);
}

fn sweep<F: PrimeField + Element + Send + Sync>() {
    for k in KS {
        check::<F>(k, 7, &blocks(1 << k));
        // A reach wider than the rotations: the band is wider, the rows the same.
        check::<F>(k, 64, &[64, 1 << k]);
    }
    // A domain smaller than the reach: the bands tile the column.
    check::<F>(3, 9, &[1, 2, 3, 8]);
    check::<F>(4, 16, &[4, 16]);
}

#[test]
fn compress_windowed_v1() {
    sweep::<midnight_curves_v1::Fq>();
}

#[test]
fn compress_windowed_v2() {
    sweep::<midnight_curves::Fq>();
}
