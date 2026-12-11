//! Evaluation and Kate division over blocks.

use std::io;

use ff::Field;
use pnp_store::{rev_blocks, ColId, Element, Store};
use rayon::prelude::*;

use super::{check_block, starts, ColRef};

/// Rows per rayon task inside a block.
const CHUNK: usize = 4096;

/// `Σ aᵢ·xⁱ` for each `x` in `points`, in one bottom-up pass over `col` —
/// the element [`eval_at`](crate::core::eval_at) (Horner) computes, reached
/// forward with running powers so that a column is read once for every point
/// it is queried at (`evaluations` queries most polynomials at two or three).
///
/// Inside a block the rows are split into chunks; chunk `c` is its own
/// Horner walk (one multiply a row) shifted once by `x^{start + c·CHUNK}`,
/// which is `Σ aᵢ·xⁱ` over its rows, and the chunk sums are added into the
/// running total. Exact arithmetic: one element, whatever the association.
pub fn eval_forward<F: Field + Element + Send + Sync>(
    store: &Store<F>,
    col: ColId,
    points: &[F],
    block: usize,
) -> io::Result<Vec<F>> {
    check_block(block)?;
    let n = store.len(col);
    let mut acc = vec![F::ZERO; points.len()];
    let mut rows: Vec<F> = store.take_buf(block.min(n));
    let mut parts: Vec<F> = Vec::new();
    let r = (|| {
        for start in starts(n, block) {
            let len = block.min(n - start);
            let rows = &mut rows[..len];
            store.read(col, start, rows)?;
            let chunks = len.div_ceil(CHUNK);
            // One task per (point, chunk); the chunk sums land in `parts`.
            parts.clear();
            parts.resize(points.len() * chunks, F::ZERO);
            parts.par_iter_mut().enumerate().for_each(|(t, part)| {
                let (j, c) = (t / chunks, t % chunks);
                let x = points[j];
                let off = c * CHUNK;
                *part = horner_shifted(&rows[off..(off + CHUNK).min(len)], x, (start + off) as u64);
            });
            for (j, a) in acc.iter_mut().enumerate() {
                for part in &parts[j * chunks..(j + 1) * chunks] {
                    *a += part;
                }
            }
        }
        Ok(())
    })();
    store.give_buf(rows);
    r.map(|()| acc)
}

/// `x^shift · Σ rows[i]·xⁱ`: the rows' Horner walk from the top, then the
/// one shift — a chunk's share of a forward evaluation at one multiply a row.
#[inline]
pub(crate) fn horner_shifted<F: Field>(rows: &[F], x: F, shift: u64) -> F {
    let mut s = F::ZERO;
    for a in rows.iter().rev() {
        s = s * x + *a;
    }
    s * x.pow_vartime([shift])
}

/// Rows per rayon task of a Kate division's block, and the pool size from
/// which the two-pass form pays (two multiplies a row against one).
const KATE_CHUNK: usize = 4096;
const KATE_MIN_THREADS: usize = 3;

/// The division's loop over `rows` from the top with `tmp` carried in:
/// `q[j] = rows[j] − tmp; tmp = q[j]·b`. Returns the carry out.
#[inline]
fn kate_walk<F: Field>(rows: &[F], q: &mut [F], b: F, mut tmp: F) -> F {
    for (a, o) in rows.iter().zip(q.iter_mut()).rev() {
        let lead_coeff = *a - tmp;
        *o = lead_coeff;
        tmp = lead_coeff * b;
    }
    tmp
}

/// [`kate_walk`] over a block, on the pool when it pays: the two passes
/// [`kate_division_col`]'s doc describes. `q` has `rows`'s length.
fn kate_block<F: Field + Send + Sync>(rows: &[F], q: &mut [F], b: F, mut tmp: F) -> F {
    let count = rows.len();
    if count >= 2 * KATE_CHUNK && rayon::current_num_threads() >= KATE_MIN_THREADS {
        // Each chunk's carry out of a zero start, without the writes.
        let locals: Vec<F> = rows
            .par_chunks(KATE_CHUNK)
            .map(|r| {
                let mut t = F::ZERO;
                for a in r.iter().rev() {
                    t = (*a - t) * b;
                }
                t
            })
            .collect();
        // The carries in, chained from the top chunk down.
        let full = (-b).pow_vartime([KATE_CHUNK as u64]);
        let last = (-b).pow_vartime([(count - (locals.len() - 1) * KATE_CHUNK) as u64]);
        let mut carries = vec![F::ZERO; locals.len()];
        for c in (0..locals.len()).rev() {
            carries[c] = tmp;
            let ratio = if c + 1 == locals.len() { last } else { full };
            tmp = locals[c] + ratio * tmp;
        }
        q.par_chunks_mut(KATE_CHUNK)
            .zip(rows.par_chunks(KATE_CHUNK))
            .zip(carries.par_iter())
            .for_each(|((o, r), t)| {
                kate_walk(r, o, b, *t);
            });
        tmp
    } else {
        kate_walk(rows, q, b, tmp)
    }
}

/// Upstream's `kate_division(a, point)` — the quotient `(a(X) − a(point)) /
/// (X − point)` — as a top-down pass over `src` writing `dst`.
///
/// `src` has `L` rows; the quotient has `L − 1` and is written to rows
/// `[0, L − 1)` of `dst`, whose remaining rows are written zero (the
/// `resize` the multi-open does after its divisions; a `dst` of exactly
/// `L − 1` rows gets no padding). Upstream's loop, literally: from the top
/// coefficient down, `q[i−1] = a[i] − tmp; tmp = q[i−1]·(−point)`, the
/// carried `tmp` being the only state, so [`rev_blocks`] over `src` is the
/// whole pass and the block size is invisible in the bytes.
///
/// Inside a block the carry is affine in the carry coming in — over `m`
/// rows `tmp_out = L + (−b)^m · tmp_in`, `L` the carry out of a walk started
/// at zero — so on a pool of [`KATE_MIN_THREADS`] or more the block is two
/// parallel passes over chunks: every chunk's `L` (a walk that writes
/// nothing), the carries chained down the chunks, then upstream's loop
/// itself in every chunk from its true carry. The same elements (exact
/// arithmetic; the second pass is the literal loop).
pub fn kate_division_col<F: Field + Element + Send + Sync>(
    store: &Store<F>,
    src: ColId,
    point: F,
    dst: ColId,
    block: usize,
) -> io::Result<()> {
    check_block(block)?;
    let len = store.len(src);
    let dst_len = store.len(dst);
    assert!(len >= 1, "kate_division_col: empty dividend");
    assert!(
        dst_len >= len - 1,
        "kate_division_col: quotient does not fit"
    );
    let b = -point;
    let mut tmp = F::ZERO;
    let mut q: Vec<F> = store.take_buf(block.min(len));
    let mut failed: Option<io::Error> = None;
    let r = rev_blocks(store, src, block, |start, rows| {
        if failed.is_some() {
            return false;
        }
        // Row `i` of `src` yields `q[i − 1]`; row 0 is the remainder and
        // yields nothing. The block's quotient rows are `[max(start,1)−1,
        // start + len − 1)`, filled from the top.
        let lo = start.max(1);
        let count = start + rows.len() - lo;
        q.clear();
        q.resize(count, F::ZERO);
        tmp = kate_block(&rows[lo - start..], &mut q, b, tmp);
        if let Err(e) = store.write(dst, lo - 1, &q) {
            failed = Some(e);
        }
        false
    });
    // The padding, through the same buffer, zeroed.
    let r = r.and_then(|()| match failed {
        Some(e) => Err(e),
        None => {
            let pad = block.min(dst_len.saturating_sub(len - 1));
            q.clear();
            q.resize(pad, F::ZERO);
            let mut at = len - 1;
            while at < dst_len {
                let take = block.min(dst_len - at);
                store.write(dst, at, &q[..take])?;
                at += take;
            }
            Ok(())
        }
    });
    store.give_buf(q);
    r
}

/// One division by `(X − point)` of a chain, between the blocks of a
/// top-down pass over `n`-row columns: [`kate_division_col`]'s carry, and
/// the dividend's row just above the block, which the block's top quotient
/// row reads (quotient row `j` is `a[j + 1] − tmp`). Above the column that
/// row is zero, so quotient row `n − 1` is `0 − 0` with the carry left at
/// zero — the zero `kate_division_col` writes there as padding — and a
/// dividend whose top `m` rows are zero has a quotient whose top `m + 1`
/// are, as the chain of `n`-row columns has them.
struct Divisor<F> {
    b: F,
    tmp: F,
    above: F,
}

impl<F: Field + Send + Sync> Divisor<F> {
    fn new(point: F) -> Self {
        Divisor {
            b: -point,
            tmp: F::ZERO,
            above: F::ZERO,
        }
    }

    /// The quotient's rows of a block into `q` from the dividend's same
    /// rows in `a`, the blocks above already divided: the top row is one
    /// step of upstream's loop on the row kept from above, the others the
    /// loop over `a[1..]`. `a[0]` is kept for the block below; in the
    /// bottom block it is the remainder's row and is never read.
    fn block(&mut self, a: &[F], q: &mut [F]) {
        let len = a.len();
        let lead_coeff = self.above - self.tmp;
        q[len - 1] = lead_coeff;
        self.tmp = kate_block(&a[1..], &mut q[..len - 1], self.b, lead_coeff * self.b);
        self.above = a[0];
    }
}

/// The multi-open's `f_poly` in one top-down pass: `dst = Σ scalarₛ · fₛ`,
/// `fₛ` set `s`'s column divided by `(X − p)` for each of its points in
/// order — the chain of [`kate_division_col`]s into `n`-row columns (the
/// surplus rows zero, the `resize(2^k)`) and one [`axpy_col`] a set, in
/// set order, into a zero column.
///
/// A division carries two elements from block to block ([`Divisor`]), so a
/// block of each source is read once, divided down its set's chain in
/// memory and added into the block's sum, and the sum is written once —
/// where the chain of columns reads and writes `n` rows a point and the
/// sum `n` more a set. Three blocks are held, whatever the sets and their
/// points: the sum, and a source's block with its quotient, the two
/// swapped at every point. The same elements as the columns: every
/// quotient row is upstream's loop from its true carry, every row of the
/// sum the same products added in the same order. All columns have
/// `dst`'s length.
///
/// [`axpy_col`]: super::axpy_col
pub fn fold_quotients<F: Field + Element + Send + Sync>(
    dst: ColRef<'_, F>,
    sets: &[(ColRef<'_, F>, &[F], F)],
    block: usize,
) -> io::Result<()> {
    check_block(block)?;
    let n = dst.0.len(dst.1);
    for ((s, c), _, _) in sets {
        if s.len(*c) != n {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-prover: fold over columns of unequal length",
            ));
        }
    }
    let mut chains: Vec<Vec<Divisor<F>>> = sets
        .iter()
        .map(|(_, points, _)| points.iter().map(|p| Divisor::new(*p)).collect())
        .collect();
    let width = block.min(n);
    let mut acc: Vec<F> = dst.0.take_buf(width);
    let mut a: Vec<F> = dst.0.take_buf(width);
    let mut q: Vec<F> = dst.0.take_buf(width);
    let r = (|| {
        for start in starts(n, block).rev() {
            let len = block.min(n - start);
            let acc = &mut acc[..len];
            acc.par_iter_mut().for_each(|x| *x = F::ZERO);
            for ((src, _, scalar), chain) in sets.iter().zip(chains.iter_mut()) {
                src.0.read(src.1, start, &mut a[..len])?;
                for d in chain.iter_mut() {
                    d.block(&a[..len], &mut q[..len]);
                    std::mem::swap(&mut a, &mut q);
                }
                acc.par_iter_mut()
                    .zip(a[..len].par_iter())
                    .for_each(|(x, r)| *x += *r * *scalar);
            }
            dst.0.write(dst.1, start, acc)?;
            pnp_accel::execution::checkpoint();
            pnp_accel::progress::tick();
        }
        Ok(())
    })();
    dst.0.give_buf(q);
    dst.0.give_buf(a);
    dst.0.give_buf(acc);
    r
}

/// The quotient of `Σ scalarᵢ · srcᵢ` by `(X − point)` — [`fold_cols`]
/// into an `n`-row column, then [`kate_division_col`] into `dst` of the
/// same `n` rows, its top row zero — in one top-down pass: a block's sum
/// folded in memory, divided, and the quotient's block written, the sum
/// never written or read back. Three blocks: the sum, a source's rows, the
/// quotient. The same elements as the two passes: the sum is exact
/// products, the division upstream's loop from its true carry. All columns
/// have `dst`'s length.
///
/// [`fold_cols`]: super::fold_cols
pub fn kate_division_fold<F: Field + Element + Send + Sync>(
    dst: ColRef<'_, F>,
    terms: &[(ColRef<'_, F>, F)],
    point: F,
    block: usize,
) -> io::Result<()> {
    check_block(block)?;
    let n = dst.0.len(dst.1);
    for (src, _) in terms {
        if src.0.len(src.1) != n {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-prover: fold over columns of unequal length",
            ));
        }
    }
    let mut divisor = Divisor::new(point);
    let width = block.min(n);
    let mut acc: Vec<F> = dst.0.take_buf(width);
    let mut rows: Vec<F> = dst.0.take_buf(width);
    let mut q: Vec<F> = dst.0.take_buf(width);
    let r = (|| {
        for start in starts(n, block).rev() {
            let len = block.min(n - start);
            let acc = &mut acc[..len];
            acc.par_iter_mut().for_each(|x| *x = F::ZERO);
            for ((s, c), scalar) in terms {
                let rows = &mut rows[..len];
                s.read(*c, start, rows)?;
                acc.par_iter_mut()
                    .zip(rows.par_iter())
                    .for_each(|(x, r)| *x += *r * *scalar);
            }
            let q = &mut q[..len];
            divisor.block(acc, q);
            dst.0.write(dst.1, start, q)?;
            pnp_accel::execution::checkpoint();
            pnp_accel::progress::tick();
        }
        Ok(())
    })();
    dst.0.give_buf(q);
    dst.0.give_buf(rows);
    dst.0.give_buf(acc);
    r
}
