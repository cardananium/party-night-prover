//! The grand products, blocked: the permutation products and the lookup
//! products.
//!
//! Each is a row map (no rotations: the factors of row `i` read row `i` of
//! every column), a batch inversion, a prefix product and a blinded tail.
//! Blocking changes none of the bytes: an inverse is the unique inverse
//! whatever batch it was computed in (`ff`'s `batch_invert` leaves zeros as
//! zeros, in any batch), a prefix product carried across blocks is the same
//! product, and the tail is drawn after the last row as the resident prover does.
//!
//! The scans are [`PermutationScan`] and [`LookupScan`]: a run of rows at a
//! time, in order, into the caller's buffer. The `*_streamed` functions
//! write their runs to the column block by block; the paged prover hands the
//! same runs to the column's commitment as its block source where the
//! commitment streams from the scan (`pnp_store::Budget::product_streams`).

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::OnceLock;

use ff::{BatchInvert, Field, WithSmallOrderMulGroup};
use pnp_ir::Kind;
use pnp_store::{Element, PRODUCT_CHUNK_ROWS};
use rand_core::RngCore;
use rayon::prelude::*;

use super::{check_block, common_len, fixed_lagrange, starts, ColRef};
use crate::core::prefix_product_in_place;

/// The host's answer to whether the installed MSM backend leaves a
/// stream's block with its device while the stream's source prepares the
/// next ([`set_blocks_in_flight`]).
static BLOCKS_IN_FLIGHT: OnceLock<fn() -> bool> = OnceLock::new();

/// Install the question the paged prover asks at every proof before it
/// streams a product's commitment from its scan: whether the installed MSM
/// backend leaves a block with its device while the scan computes the next
/// (`pnp-wasm`'s bridge to a live agent). Only such a backend overlaps the
/// two; on one that answers each block before it asks for the next (blst,
/// the native GPU backends) the stream is the same work in another order
/// at a shorter scan step, so the prover commits after the scan there. Once
/// per process; `false` when one is installed. Without one the answer is
/// no.
pub fn set_blocks_in_flight(f: fn() -> bool) -> bool {
    BLOCKS_IN_FLIGHT.set(f).is_ok()
}

/// The installed backend's answer ([`set_blocks_in_flight`]); `false`
/// where no host installed the question.
pub fn blocks_in_flight() -> bool {
    BLOCKS_IN_FLIGHT.get().is_some_and(|f| f())
}

/// A host's switch over the product streams ([`set_product_streams`]).
static PRODUCT_STREAMS: AtomicBool = AtomicBool::new(true);

/// Products the paged prover committed from their scans, over the process's
/// life ([`products_streamed`]).
static PRODUCTS_STREAMED: AtomicU32 = AtomicU32::new(0);

/// Let the paged prover stream a product's commitment from its scan where
/// its rule says so (`true`, the default), or commit every product after
/// its scan (`false`): the same bytes either way, for a host's A/B on one
/// build — the browser's, where no environment reaches the prover. For every
/// proof from here on.
pub fn set_product_streams(on: bool) {
    PRODUCT_STREAMS.store(on, Ordering::Relaxed);
}

/// Whether the host's switch leaves the product streams to the rule.
pub fn product_streams() -> bool {
    PRODUCT_STREAMS.load(Ordering::Relaxed)
}

/// A test's word on the product streams, where the budget's rule would
/// decide otherwise (`set_product_streams_for_test`).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductStreamsForTest {
    /// The streams at sizes where the rule's memory term need not fit:
    /// what holds the streamed proof's bytes at small `k`.
    Forced,
    /// The budget's rule on a backend that leaves no block in flight.
    Rule,
}

static FOR_TEST: AtomicU8 = AtomicU8::new(0);

/// For the tests that hold the streamed bytes where the rule would not
/// stream; `None` is the prover's own rule. Not a setting: the bytes are the
/// same either way. For every proof from here on. Only with the
/// `test-support` feature, which the crate's own tests turn on.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_product_streams_for_test(mode: Option<ProductStreamsForTest>) {
    let v = match mode {
        None => 0,
        Some(ProductStreamsForTest::Forced) => 1,
        Some(ProductStreamsForTest::Rule) => 2,
    };
    FOR_TEST.store(v, Ordering::Relaxed);
}

/// The test's word (`set_product_streams_for_test`).
pub(crate) fn product_streams_for_test() -> Option<ProductStreamsForTest> {
    match FOR_TEST.load(Ordering::Relaxed) {
        1 => Some(ProductStreamsForTest::Forced),
        2 => Some(ProductStreamsForTest::Rule),
        _ => None,
    }
}

/// The paged prover's note that it committed one product from its scan.
pub fn note_product_streamed() {
    PRODUCTS_STREAMED.fetch_add(1, Ordering::Relaxed);
}

/// Products committed from their scans since the process began: a host's
/// evidence of which way a proof went, read before and after it.
pub fn products_streamed() -> u32 {
    PRODUCTS_STREAMED.load(Ordering::Relaxed)
}

/// Batch-invert `rows` in chunks of `PRODUCT_CHUNK_ROWS` as the resident
/// twins do. The grouping is unobservable (each element's inverse is
/// unique), so a block that is not a multiple of the chunk is fine.
fn batch_invert_rows<F: Field + Send + Sync>(rows: &mut [F]) {
    rows.par_chunks_mut(PRODUCT_CHUNK_ROWS).for_each(|c| {
        c.iter_mut().batch_invert();
    });
}

/// The exclusive prefix product over `factors`, starting at `*state`, and
/// `*state` advanced past them: the block-carried form of
/// `prefix_product_in_place`. The product is one element however it is
/// associated.
fn prefix_carry<F: Field + Send + Sync>(factors: &mut [F], state: &mut F) {
    if factors.is_empty() {
        return;
    }
    let last = factors[factors.len() - 1];
    prefix_product_in_place(factors, *state);
    *state = factors[factors.len() - 1] * last;
}

/// Read one block of each column of `cols` into `bufs`.
fn read_block<F: Element>(
    cols: &[ColRef<'_, F>],
    start: usize,
    len: usize,
    bufs: &mut [Vec<F>],
) -> io::Result<()> {
    for (buf, &(s, c)) in bufs.iter_mut().zip(cols) {
        buf.resize(len, F::zero());
        s.read(c, start, &mut buf[..len])?;
        // The next block of this column is read next: a sealed blob opens
        // it on a task meanwhile (`Blob::advise`); the store ignores rows
        // past the extent, any other blob ignores the hint.
        s.advise(c, start + len, len);
    }
    Ok(())
}

/// The tail of a product: the rows of `out` (which holds rows from
/// `start`) at or past `scan_rows`, drawn in order. Called on runs in order
/// after their scan rows, it draws what one draw of the whole tail after
/// the scan does.
fn draw_tail<F: Field>(start: usize, out: &mut [F], scan_rows: usize, rng: &mut impl RngCore) {
    let end = start + out.len();
    for row in start.max(scan_rows)..end {
        out[row - start] = F::random(&mut *rng);
    }
}

/// One column set's permutation product `z`, a run of rows at a time
/// ([`rows`](Self::rows)): what [`permutation_product_streamed`] writes.
pub struct PermutationScan<'a, F: Element> {
    cols: Vec<ColRef<'a, F>>,
    permutations: Vec<ColRef<'a, F>>,
    vals: Vec<Vec<F>>,
    perms: Vec<Vec<F>>,
    beta: F,
    gamma: F,
    omega: F,
    deltaomega: F,
    state: F,
    n: usize,
    blinding_factors: usize,
    block: usize,
    dst: ColRef<'a, F>,
}

impl<'a, F: WithSmallOrderMulGroup<3> + Element + Send + Sync> PermutationScan<'a, F> {
    /// The scan of one set, `block` rows a read, over the arguments of
    /// [`permutation_product_streamed`]; `deltaomega` is advanced past the
    /// set's columns here. `dst` is the column the caller writes `z` to,
    /// which [`last_z`](Self::last_z) reads back.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        columns: &[pnp_ir::Column],
        permutations: &[ColRef<'a, F>],
        fixed: &[Option<ColRef<'a, F>>],
        advice: &[ColRef<'a, F>],
        instance: &[ColRef<'a, F>],
        beta: F,
        gamma: F,
        omega: F,
        deltaomega: &mut F,
        last_z: F,
        n: usize,
        blinding_factors: usize,
        block: usize,
        dst: ColRef<'a, F>,
    ) -> io::Result<Self> {
        check_block(block)?;
        assert_eq!(
            columns.len(),
            permutations.len(),
            "permutation_product_streamed: one permutation per column"
        );
        let cols: Vec<ColRef<'a, F>> = columns
            .iter()
            .map(|c| match c.kind {
                Kind::Advice { .. } => Ok(advice[c.index]),
                Kind::Fixed => fixed_lagrange(fixed, c.index),
                Kind::Instance => Ok(instance[c.index]),
            })
            .collect::<io::Result<_>>()?;
        let len = common_len(&cols, Some(n))?;
        let len = common_len(permutations, len)?;
        common_len(&[dst], len)?;
        let first = *deltaomega;
        for _ in columns {
            *deltaomega *= F::DELTA;
        }
        Ok(PermutationScan {
            vals: cols.iter().map(|_| Vec::new()).collect(),
            perms: permutations.iter().map(|_| Vec::new()).collect(),
            cols,
            permutations: permutations.to_vec(),
            beta,
            gamma,
            omega,
            deltaomega: first,
            state: last_z,
            n,
            blinding_factors,
            block,
            dst,
        })
    }

    /// Rows `[start, start + out.len())` of `z` into `out`, a block at a
    /// time; the runs follow one another from row 0. The rows from
    /// `n − blinding_factors` on are the tail, drawn from `rng` in order
    /// after every row of the scan.
    pub fn rows(&mut self, start: usize, out: &mut [F], rng: &mut impl RngCore) -> io::Result<()> {
        let (beta, gamma, omega) = (self.beta, self.gamma, self.omega);
        let scan_rows = self.n - self.blinding_factors;
        let end = start + out.len();
        for sub in (start..end).step_by(self.block) {
            let len = self.block.min(end - sub);
            read_block(&self.cols, sub, len, &mut self.vals)?;
            read_block(&self.permutations, sub, len, &mut self.perms)?;
            let modified = &mut out[sub - start..sub - start + len];
            modified.fill(F::ONE);
            for (values, perm) in self.vals.iter().zip(&self.perms) {
                modified.par_iter_mut().enumerate().for_each(|(i, m)| {
                    *m *= beta * perm[i] + gamma + values[i];
                });
            }
            batch_invert_rows(modified);
            // `deltaomega`, `omega^sub`: the same walk the resident makes per
            // column, restarted here from this block's first row. The walk
            // starts at `beta` times the resident's, which is the resident's
            // `d * beta` at every row with one product a row fewer.
            let mut base = self.deltaomega;
            for values in &self.vals {
                let block_base = base * beta;
                modified
                    .par_chunks_mut(PRODUCT_CHUNK_ROWS)
                    .enumerate()
                    .for_each(|(ci, chunk)| {
                        let off = ci * PRODUCT_CHUNK_ROWS;
                        let mut d = block_base * omega.pow_vartime([(sub + off) as u64]);
                        for (i, m) in chunk.iter_mut().enumerate() {
                            *m *= d + gamma + values[off + i];
                            d *= omega;
                        }
                    });
                base *= F::DELTA;
            }
            // The scan covers rows below `n − bf`; the rows above are the tail.
            let scan_len = scan_rows.saturating_sub(sub).min(len);
            prefix_carry(&mut modified[..scan_len], &mut self.state);
        }
        draw_tail(start, out, scan_rows, rng);
        Ok(())
    }

    /// The new `last_z`: row `n − blinding_factors − 1` of `dst`, read back
    /// from the store as the resident caller reads `z[n − (bf + 1)]`, once
    /// the caller has written `z`.
    pub fn last_z(&self) -> io::Result<F> {
        let mut z_last = [F::ZERO];
        self.dst.0.read(
            self.dst.1,
            self.n - (self.blinding_factors + 1),
            &mut z_last,
        )?;
        Ok(z_last[0])
    }
}

/// [`permutation_product`](crate::core::permutation_product) over store
/// columns: one column set's `z`, blinded, written to `dst` (`n` rows);
/// returns the new `last_z` — row `n − blinding_factors − 1` of `dst`, read
/// back from the store as the resident caller reads `z[n − (bf + 1)]`.
///
/// `permutations` are the key's Lagrange permutation columns for this set,
/// `fixed`/`advice`/`instance` the Lagrange forms `columns` index into (a
/// fixed entry `None` where the index holds no Lagrange form; a permuted
/// column always has one, and naming an absent one is `InvalidData`).
/// `deltaomega` advances by `F::DELTA` per column as in the resident prover, and
/// `omega^i` is restarted per block from `omega^start` (geometric, as the
/// resident prover's 4096-row chunks restart it). The prefix product runs over
/// rows `[0, n − blinding_factors)` from `last_z`, carried across blocks; the
/// tail rows are then drawn in order.
#[allow(clippy::too_many_arguments)]
pub fn permutation_product_streamed<F: WithSmallOrderMulGroup<3> + Element + Send + Sync>(
    columns: &[pnp_ir::Column],
    permutations: &[ColRef<'_, F>],
    fixed: &[Option<ColRef<'_, F>>],
    advice: &[ColRef<'_, F>],
    instance: &[ColRef<'_, F>],
    beta: F,
    gamma: F,
    omega: F,
    deltaomega: &mut F,
    last_z: F,
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
    block: usize,
    dst: ColRef<'_, F>,
) -> io::Result<F> {
    let mut scan = PermutationScan::new(
        columns,
        permutations,
        fixed,
        advice,
        instance,
        beta,
        gamma,
        omega,
        deltaomega,
        last_z,
        n,
        blinding_factors,
        block,
        dst,
    )?;
    let mut out: Vec<F> = Vec::new();
    for start in starts(n, block) {
        let len = block.min(n - start);
        out.resize(len, F::ZERO);
        scan.rows(start, &mut out, rng)?;
        dst.0.write(dst.1, start, &out)?;
    }
    scan.last_z()
}

/// One lookup's grand product `z`, a run of rows at a time: what
/// [`lookup_product_streamed`] writes.
pub struct LookupScan<'a, F: Element> {
    cols: [ColRef<'a, F>; 4],
    bufs: Vec<Vec<F>>,
    beta: F,
    gamma: F,
    state: F,
    scan_rows: usize,
    block: usize,
}

impl<'a, F: Field + Element + Send + Sync> LookupScan<'a, F> {
    /// The scan of one lookup, `block` rows a read, over the arguments of
    /// [`lookup_product_streamed`]; `dst` is checked for its length only.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        compressed_input: ColRef<'a, F>,
        compressed_table: ColRef<'a, F>,
        permuted_input: ColRef<'a, F>,
        permuted_table: ColRef<'a, F>,
        beta: F,
        gamma: F,
        n: usize,
        blinding_factors: usize,
        block: usize,
        dst: ColRef<'a, F>,
    ) -> io::Result<Self> {
        check_block(block)?;
        let cols = [
            compressed_input,
            compressed_table,
            permuted_input,
            permuted_table,
        ];
        common_len(
            &[
                compressed_input,
                compressed_table,
                permuted_input,
                permuted_table,
                dst,
            ],
            Some(n),
        )?;
        Ok(LookupScan {
            cols,
            bufs: (0..4).map(|_| Vec::new()).collect(),
            beta,
            gamma,
            state: F::ONE,
            scan_rows: n - blinding_factors,
            block,
        })
    }

    /// Rows `[start, start + out.len())` of `z` into `out`, as
    /// [`PermutationScan::rows`].
    pub fn rows(&mut self, start: usize, out: &mut [F], rng: &mut impl RngCore) -> io::Result<()> {
        let (beta, gamma) = (self.beta, self.gamma);
        let end = start + out.len();
        for sub in (start..end).step_by(self.block) {
            let len = self.block.min(end - sub);
            read_block(&self.cols, sub, len, &mut self.bufs)?;
            let (a, s, pa, ps) = (&self.bufs[0], &self.bufs[1], &self.bufs[2], &self.bufs[3]);
            let product = &mut out[sub - start..sub - start + len];
            product.par_iter_mut().enumerate().for_each(|(i, p)| {
                *p = (beta + pa[i]) * (gamma + ps[i]);
            });
            batch_invert_rows(product);
            product.par_iter_mut().enumerate().for_each(|(i, p)| {
                *p *= a[i] + beta;
                *p *= s[i] + gamma;
            });
            let scan_len = self.scan_rows.saturating_sub(sub).min(len);
            prefix_carry(&mut product[..scan_len], &mut self.state);
        }
        draw_tail(start, out, self.scan_rows, rng);
        Ok(())
    }
}

/// [`lookup_product`](crate::core::lookup_product) over store columns: the
/// lookup's grand product `z`, blinded, written to `dst` (`n` rows). The
/// four inputs are the compressed and permuted Lagrange columns of
/// `compress_windowed` and `permute_pair_streamed`.
#[allow(clippy::too_many_arguments)]
pub fn lookup_product_streamed<F: Field + Element + Send + Sync>(
    compressed_input: ColRef<'_, F>,
    compressed_table: ColRef<'_, F>,
    permuted_input: ColRef<'_, F>,
    permuted_table: ColRef<'_, F>,
    beta: F,
    gamma: F,
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
    block: usize,
    dst: ColRef<'_, F>,
) -> io::Result<()> {
    let mut scan = LookupScan::new(
        compressed_input,
        compressed_table,
        permuted_input,
        permuted_table,
        beta,
        gamma,
        n,
        blinding_factors,
        block,
        dst,
    )?;
    let mut out: Vec<F> = Vec::new();
    for start in starts(n, block) {
        let len = block.min(n - start);
        out.resize(len, F::ZERO);
        scan.rows(start, &mut out, rng)?;
        dst.0.write(dst.1, start, &out)?;
    }
    Ok(())
}
