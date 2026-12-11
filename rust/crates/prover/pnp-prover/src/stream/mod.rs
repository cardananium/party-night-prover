//! The core's streams: every phase of [`core`](crate::core) as a pass over
//! store columns.
//!
//! Each function here is the twin of one in `core.rs` and produces the same
//! bytes: the same field elements in the same rows, and where the twin draws
//! from the RNG, the same draws in the same order and count, so the RNG is
//! left in the same state. That is not argued; `tests/stream_*.rs` compare
//! every twin at every block size from `2^6` to `n` and read `next_u64()`
//! after both.
//!
//! What makes this byte-safe is that field arithmetic is exact, so a product,
//! an inverse, a Horner evaluation, a prefix product denote one element however
//! they are associated or blocked. What is *not* free is the order of side
//! effects — the RNG draws and the `permute_pair` fill rule — and every stream
//! here keeps those exactly where its twin has them: the lookup permutation
//! fails before any draw, tails are drawn after every row is computed, input
//! before table.
//!
//! The I/O rule of the store's passes holds throughout: a block is read on the
//! calling thread, rayon runs *inside* it, the block is written on the calling
//! thread. Nothing here holds a `Vec<F>` of length `n`.
//!
//! | twin in `core.rs` | stream | module |
//! | --- | --- | --- |
//! | `compress` | [`compress_windowed`] | [`compress`] |
//! | `permute_pair` (sort) | [`sort_external`] | [`sort`] |
//! | `permute_pair` | [`permute_pair_streamed`] | [`sort`] |
//! | `permutation_product` | [`permutation_product_streamed`] | [`products`] |
//! | `lookup_product` | [`lookup_product_streamed`] | [`products`] |
//! | `eval_at` | [`eval_forward`] | [`eval`] |
//! | upstream `kate_division` | [`kate_division_col`] | [`eval`] |
//! | the multi-open's divisions and their sums | [`fold_quotients`], [`kate_division_fold`] | [`eval`] |
//! | `inner_product_refs` | [`axpy_col`], [`scale_col`] | [`lincomb`] |
//! | the random polynomial (`line.rs`) | [`RandomPoly`] | [`random`] |
//! | `Witness::advice` (`line.rs`) | [`PagedAdvice`] | [`paged_advice`] |

use std::io;

use pnp_store::{ColId, Element, Store};

pub mod compress;
pub mod eval;
pub mod lincomb;
pub mod paged_advice;
pub mod products;
pub mod random;
pub mod sort;

pub use compress::compress_windowed;
pub use eval::{eval_forward, fold_quotients, kate_division_col, kate_division_fold};
pub use lincomb::{axpy_col, fold_cols, scale_col};
pub use paged_advice::PagedAdvice;
#[cfg(feature = "test-support")]
pub use products::set_product_streams_for_test;
pub use products::{
    blocks_in_flight, lookup_product_streamed, note_product_streamed, permutation_product_streamed,
    product_streams, products_streamed, set_blocks_in_flight, set_product_streams, LookupScan,
    PermutationScan, ProductStreamsForTest,
};
pub use random::{RandomPoly, SEED_CHUNK};
pub use sort::{permute_pair_streamed, sort_external, sort_key, SortKey};

/// A column in a store. The row-local phases read the key index's columns
/// beside the scratch's — two stores on two blobs — so every source here names
/// its store.
pub type ColRef<'a, F> = (&'a Store<F>, ColId);

/// Why a streamed lookup permutation could not be made.
#[derive(Debug)]
pub enum PermuteError {
    /// The store failed.
    Io(io::Error),
    /// A lookup input value is absent from its table: `permute_pair`'s
    /// `Err(())`, raised — as there — before any RNG draw.
    Missing,
}

impl From<io::Error> for PermuteError {
    fn from(e: io::Error) -> Self {
        PermuteError::Io(e)
    }
}

impl std::fmt::Display for PermuteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PermuteError::Io(e) => write!(f, "store: {e}"),
            PermuteError::Missing => f.write_str("lookup input not in table"),
        }
    }
}
impl std::error::Error for PermuteError {}

/// Block starts of an `n`-row column at `block` rows each, bottom up: the
/// store's partition, `[0, B), [B, 2B), …`, last one short.
fn starts(n: usize, block: usize) -> impl DoubleEndedIterator<Item = usize> {
    (0..n).step_by(block)
}

fn check_block(block: usize) -> io::Result<()> {
    if block == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stream: block of zero rows",
        ));
    }
    Ok(())
}

/// Fixed column `i`'s Lagrange form, or `InvalidData` naming the column when
/// the key index holds none (a column only gates read): never another column.
fn fixed_lagrange<'a, F: Element>(
    fixed: &[Option<ColRef<'a, F>>],
    i: usize,
) -> io::Result<ColRef<'a, F>> {
    fixed
        .get(i)
        .copied()
        .flatten()
        .ok_or_else(|| pnp_keygen::index::absent_lagrange(i))
}

/// Rows in every column of `cols`, which must agree.
fn common_len<F: Element>(
    cols: &[ColRef<'_, F>],
    expect: Option<usize>,
) -> io::Result<Option<usize>> {
    let mut len = expect;
    for &(s, c) in cols {
        let l = s.len(c);
        match len {
            None => len = Some(l),
            Some(x) if x == l => {}
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "stream: columns of unequal length",
                ));
            }
        }
    }
    Ok(len)
}
