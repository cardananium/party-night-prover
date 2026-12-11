//! `compress` over windows: the lookup and trash compressions as a row map
//! with reach.

use std::io;

use ff::PrimeField;
use pnp_ir::Expr;
use pnp_store::{for_each_window_across, Element};
use rayon::prelude::*;

use super::{check_block, common_len, fixed_lagrange, starts, ColRef};
use crate::core::{Band, Op, Plan};

/// `theta^{m-1} e_0 + … + e_{m-1}` over rows, as [`compress`](crate::core::compress),
/// reading the columns a window at a time and writing `dst` a window at a time.
///
/// `fixed`, `advice`, `instance` are the Lagrange forms as store columns, in
/// column-index order, each of `n` rows; `dst` has `n` rows. A fixed entry
/// is `None` where the key index holds no Lagrange form of that column (only
/// gates read it); an expression that names one is refused with
/// `InvalidData`, before a row is read. Only the columns
/// the expressions mention are read — the plan knows which — and each is
/// handed to the row loop as a [`Band`] of `window + 2·reach` rows wrapping
/// at `n`, so every rotation of a row inside the window lands inside the
/// band. `reach` must cover the largest rotation in `exprs` (the circuit's
/// `rotation_span`, six rows on the production shape); it is asserted.
///
/// The same plan (with the same common-subexpression schedule), the same
/// `rotation_idx` per query, and the same Horner fold in `theta` per row as
/// the resident twin: the rows are the same elements, and `window` only
/// decides how many are computed between two writes. Rayon runs over chunks
/// of the window; the I/O stays on the calling thread.
#[allow(clippy::too_many_arguments)]
pub fn compress_windowed<F: PrimeField + Element + Send + Sync>(
    exprs: &[Expr<F>],
    theta: F,
    n: usize,
    fixed: &[Option<ColRef<'_, F>>],
    advice: &[ColRef<'_, F>],
    instance: &[ColRef<'_, F>],
    challenges: &[F],
    reach: usize,
    window: usize,
    dst: ColRef<'_, F>,
) -> io::Result<()> {
    check_block(window)?;
    assert!(
        n.is_power_of_two(),
        "compress_windowed: domain is not radix-two"
    );
    let present: Vec<ColRef<'_, F>> = fixed.iter().flatten().copied().collect();
    let len = common_len(&present, Some(n))?;
    let len = common_len(advice, len)?;
    let len = common_len(instance, len)?;
    common_len(&[dst], len)?;

    let refs: Vec<&Expr<F>> = exprs.iter().collect();
    let plan = Plan::compile(&refs);
    let span = plan
        .rotations
        .iter()
        .map(|r| r.unsigned_abs() as usize)
        .max()
        .unwrap_or(0);
    assert!(
        span <= reach,
        "compress_windowed: reach {reach} does not cover rotation span {span}"
    );

    // Which columns the plan reads: `(set, index)` in first-use order, each
    // once. Everything else is never touched and is not read.
    let mut used: Vec<(usize, usize)> = Vec::new();
    for op in &plan.ops {
        let key = match op {
            Op::Fixed(c, _) => (0, *c),
            Op::Advice(c, _) => (1, *c),
            Op::Instance(c, _) => (2, *c),
            _ => continue,
        };
        if !used.contains(&key) {
            used.push(key);
        }
    }
    let cols: Vec<ColRef<'_, F>> = used
        .iter()
        .map(|&(set, i)| match set {
            0 => fixed_lagrange(fixed, i),
            1 => Ok(advice[i]),
            _ => Ok(instance[i]),
        })
        .collect::<io::Result<_>>()?;

    let mut out: Vec<F> = vec![F::ZERO; window.min(n)];
    let mut failed: Option<io::Error> = None;
    let mut run = |start: usize, bands: &[Vec<F>]| {
        if failed.is_some() {
            return;
        }
        let len = window.min(n - start);
        // The band's index `i` is global row `(start + i − reach) mod n`,
        // which is `Band::window` at that base. A band wider than `n` (a
        // small domain, `reach ≥ n`) tiles the column; its first `n` rows
        // already hold every row, and `Band::at` masks into them.
        let base = (start + n - reach % n) % n;
        let empty: &[F] = &[];
        let mut fixed_b: Vec<Band<'_, F>> =
            fixed.iter().map(|_| Band::window(empty, base, n)).collect();
        let mut advice_b: Vec<Band<'_, F>> = advice
            .iter()
            .map(|_| Band::window(empty, base, n))
            .collect();
        let mut instance_b: Vec<Band<'_, F>> = instance
            .iter()
            .map(|_| Band::window(empty, base, n))
            .collect();
        for (&(set, i), band) in used.iter().zip(bands) {
            let rows = &band[..band.len().min(n)];
            let b = Band::window(rows, base, n);
            match set {
                0 => fixed_b[i] = b,
                1 => advice_b[i] = b,
                _ => instance_b[i] = b,
            }
        }
        out[..len]
            .par_chunks_mut(4096)
            .enumerate()
            .for_each(|(chunk_i, chunk)| {
                let mut sc = plan.scratch();
                let mut vals = vec![F::ZERO; plan.roots.len()];
                for (i, o) in chunk.iter_mut().enumerate() {
                    let idx = start + chunk_i * 4096 + i;
                    plan.eval_row(
                        &mut sc,
                        &fixed_b,
                        &advice_b,
                        &instance_b,
                        challenges,
                        idx,
                        1,
                        n as i32,
                        &mut vals,
                    );
                    let mut acc = F::ZERO;
                    for v in &vals {
                        acc = acc * theta + v;
                    }
                    *o = acc;
                }
            });
        if let Err(e) = dst.0.write(dst.1, start, &out[..len]) {
            failed = Some(e);
        }
    };
    if cols.is_empty() {
        // Constant expressions: no column to window, the rows still exist.
        for start in starts(n, window) {
            run(start, &[]);
        }
    } else {
        for_each_window_across(&cols, window, reach, |start, bands| run(start, bands))?;
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
