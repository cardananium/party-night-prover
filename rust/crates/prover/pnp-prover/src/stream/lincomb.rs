//! Linear combinations over blocks, for the multi-open: `q_polys`, `f_poly`,
//! `final_poly` are `Σ scalarᵢ·polyᵢ` accumulated one polynomial at a time.

use std::io;

use ff::Field;
use pnp_store::{map_into_across, Element};
use rayon::prelude::*;

use super::{check_block, common_len, ColRef};

/// `dst += scalar · src`, row by row: one term of
/// [`inner_product_refs`](crate::core::inner_product_refs), which does
/// exactly this per polynomial (`*o += p[j] * s`) into an accumulator that
/// starts at zero — so a fresh (all-zero) `dst` and one `axpy_col` per
/// polynomial in index order is the same sum in the same order. `src` may
/// live in another store (a key column); `dst` may not be `src`.
pub fn axpy_col<F: Field + Element + Send + Sync>(
    dst: ColRef<'_, F>,
    src: ColRef<'_, F>,
    scalar: F,
    block: usize,
) -> io::Result<()> {
    check_block(block)?;
    common_len(&[dst, src], None)?;
    map_into_across(&[dst, src], dst, block, |_, ins, out| {
        let (d, s) = (ins[0], ins[1]);
        out.par_iter_mut().enumerate().for_each(|(j, o)| {
            *o = d[j] + s[j] * scalar;
        });
    })
}

/// `dst = Σ scalarᵢ · srcᵢ` in one pass: a block's sum is accumulated in
/// memory, every source read once, and the block written once — where one
/// [`axpy_col`] a polynomial reads and writes `dst` for each. `dst` is
/// overwritten (the caller's fresh zero column, whose zeros are the sum's
/// start) and is none of the sources. The same element as the `axpy_col`s
/// in any order: a sum of exact products.
pub fn fold_cols<F: Field + Element + Send + Sync>(
    dst: ColRef<'_, F>,
    terms: &[(ColRef<'_, F>, F)],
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
    let width = block.min(n);
    let mut acc: Vec<F> = dst.0.take_buf(width);
    let mut rows: Vec<F> = dst.0.take_buf(width);
    let r = (|| {
        let mut start = 0;
        while start < n {
            let len = block.min(n - start);
            let acc = &mut acc[..len];
            acc.par_iter_mut().for_each(|a| *a = F::ZERO);
            for ((s, c), scalar) in terms {
                let rows = &mut rows[..len];
                s.read(*c, start, rows)?;
                acc.par_iter_mut()
                    .zip(rows.par_iter())
                    .for_each(|(a, r)| *a += *r * *scalar);
            }
            dst.0.write(dst.1, start, acc)?;
            pnp_accel::execution::checkpoint();
            pnp_accel::progress::tick();
            start += len;
        }
        Ok(())
    })();
    dst.0.give_buf(rows);
    dst.0.give_buf(acc);
    r
}

/// `col *= scalar`, row by row, in place.
pub fn scale_col<F: Field + Element + Send + Sync>(
    col: ColRef<'_, F>,
    scalar: F,
    block: usize,
) -> io::Result<()> {
    check_block(block)?;
    map_into_across(&[col], col, block, |_, ins, out| {
        let s = ins[0];
        out.par_iter_mut().enumerate().for_each(|(j, o)| {
            *o = s[j] * scalar;
        });
    })
}
