//! The domain's transforms over a store column, without the resident FFT
//! caches.
//!
//! [`Domain`]'s resident transforms build their `FftCache` on first
//! use: `n/2` twiddles per root and `n/2` bit-reversal pairs per size,
//! `(1 + c)·n` elements with the extension — 3.6 GiB at k=25. Nothing here
//! touches it at two blocks or more; a one-block column up to
//! [`FFT_CACHE_MAX_LOG_N`] shares the `omega` / `omega_inv` tables and the
//! swaps with the resident path — `40·n` bytes at most, 3 MiB at k=17, nothing
//! at k=25. Each transform is [`fft_four_step`](crate::fft_four_step) over a
//! [`ColBlocks`] with its scaling folded into the transform's own passes — six
//! column volumes of I/O whatever the block count — or, below
//! [`FOUR_STEP_MIN_LOG_BLOCKS`](crate::blocked::FOUR_STEP_MIN_LOG_BLOCKS)
//! blocks or a block under `√n`, [`fft_blocked`] plus per-block scalings whose
//! twiddles are geometric sequences restarted at each block. Two blocks of
//! `scratch` resident either way, whatever `k` is, and the bytes are the
//! resident transform's — `tests/blocked.rs` holds every function here to its
//! twin at every block size from 2 to `n`.
//!
//! Every function does its I/O on the calling thread and its arithmetic
//! under rayon *inside* the block. That is the rule the wasm threads build
//! needs: a `Store` is `Sync`, but the host blob behind it is reachable only
//! from the entering instance, so a pass that read from a rayon worker would
//! compile natively and hang in the browser.
//!
//! # The quotient without `c·n` resident
//!
//! [`Domain::classes_to_limbs`] is the one function here that is not a
//! transform plus a scaling. The resident prover holds the numerator as one
//! `c·n` vector in the interleaved layout `values[s + c·t]` (class `s`, row
//! `t`), divides by the vanishing polynomial, runs the extended IFFT, and
//! cuts the coefficients into `qd` limbs of `n − 1` (`line.rs`, "h(X):
//! divide, split, blind, commit"). Written out, the extended IFFT of that
//! layout is `c` size-`n` IFFTs — one per class column, blocked — and a
//! **row-local** size-`c` inverse DFT across the classes:
//!
//! ```text
//! m = i1 + n·i2,  idx = s + c·t,  ω = ω_e^c,  ω_c = ω_e^n,  N = c·n
//! A[m] = Σ_idx t_s·nu_s[t]·ω_e^{−m·idx}
//!      = Σ_s ω_c^{−i2·s} · ω_e^{−i1·s} · t_s · Σ_t nu_s[t]·ω^{−i1·t}
//!      = Σ_s ω_c^{−i2·s} · V_s[i1],   V_s = t_s · ω_e^{−s·i1} · U_s
//! h[m] = A[m] · [1/N, ζ²/N, ζ/N][m mod 3]
//! ```
//!
//! `U_s` is the unnormalised IFFT of class `s`; `t_s` is the vanishing
//! divisor of class `s` (`t_evaluations[idx mod c]`, and `idx mod c = s`);
//! the three factors are exactly `extended_to_coeff`'s. Because every step
//! is exact field arithmetic, applying `t_s` after the IFFT instead of before
//! it, or the `1/N` at the end instead of per transform, reaches the same
//! element with the same bytes. The row pass then places `h[m]` where the
//! resident split does — limb `t` row `j` is coefficient `t(n−1) + j` — and
//! drops the `m ≥ qd·(n−1)` the truncation drops. Three things the row
//! formula must get right, each caught by the test and not by a degree-5
//! circuit alone: the size-`c` DFT is the **inverse** one (`ω_c^{−i2·s}`;
//! `c = 2` cannot tell, `ω_2 = −1`), the limb count is `qd`, not `c` (they
//! differ at degree 4 and 6), and the coset factor is indexed by the global
//! `m mod 3`, not by `i1` (`n mod 3` is 1 at even `k` and 2 at odd `k`).

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use ff::WithSmallOrderMulGroup;
use pnp_store::{ColId, ColLayout, Element, Store};
use rayon::prelude::*;

use crate::{
    fft_blocked, fft_four_step_cached, fft_four_step_from_cached, fft_four_step_strips_from,
    fft_four_step_tiles_from, four_step_fits, Blocks, CachedTables, Domain, Rows, Scalings,
    FFT_CACHE_MAX_LOG_N,
};

/// A store column as the [`Blocks`] that [`fft_blocked`] reads and writes:
/// block `i` is rows `[i·2^log_block, (i + 1)·2^log_block)` of the column.
/// The store's I/O is on whichever thread calls `load`/`store`, which
/// `fft_blocked` keeps on its own — its rayon is inside the block.
pub struct ColBlocks<'a, F: Element> {
    store: &'a Store<F>,
    col: ColId,
    log_block: u32,
}

impl<'a, F: Element> ColBlocks<'a, F> {
    /// Column `col` of `store` in blocks of `2^log_block` rows.
    pub fn new(store: &'a Store<F>, col: ColId, log_block: u32) -> Self {
        ColBlocks {
            store,
            col,
            log_block,
        }
    }

    /// Rows per block.
    pub fn block(&self) -> usize {
        1 << self.log_block
    }
}

impl<F: Element> Blocks<F> for ColBlocks<'_, F> {
    type Error = io::Error;

    fn load(&mut self, index: usize, into: &mut [F]) -> io::Result<()> {
        debug_assert_eq!(
            into.len(),
            self.block(),
            "ColBlocks: a block of another size"
        );
        self.store.read(self.col, index << self.log_block, into)
    }

    fn store(&mut self, index: usize, from: &[F]) -> io::Result<()> {
        debug_assert_eq!(
            from.len(),
            self.block(),
            "ColBlocks: a block of another size"
        );
        self.store.write(self.col, index << self.log_block, from)
    }
}

/// The same column as rows by position, for [`fft_four_step`](crate::fft_four_step): a strip is
/// `Store::read`/`Store::write` at the row, on the calling thread — and a
/// gather's runs ([`Rows::read_runs`]) side by side on the pool where the
/// store's device takes reads from any thread ([`gathers_side_by_side`]).
impl<F: Element> Rows<F> for ColBlocks<'_, F> {
    type Error = io::Error;

    fn read(&mut self, start: usize, into: &mut [F]) -> io::Result<()> {
        self.store.read(self.col, start, into)
    }

    fn write(&mut self, start: usize, from: &[F]) -> io::Result<()> {
        self.store.write(self.col, start, from)
    }
    fn whole_rows(&self) -> usize {
        self.store.whole_rows()
    }
    fn cover(&mut self) -> io::Result<()> {
        self.store.cover(self.col)
    }

    fn read_runs(
        &mut self,
        first: usize,
        stride: usize,
        run: usize,
        into: &mut [F],
    ) -> io::Result<()> {
        debug_assert!(
            run > 0 && into.len().is_multiple_of(run),
            "read_runs: a whole number of runs"
        );
        let (store, col) = (self.store, self.col);
        if gathers_side_by_side(store, into.len() / run.max(1)) {
            // A run is its own range of the column and its own piece of
            // `into`: the same rows into the same places as the runs in
            // turn, and a refused read fails the gather from whichever run
            // it was in.
            SIDE_RUNS.fetch_add((into.len() / run) as u64, Ordering::Relaxed);
            into.par_chunks_mut(run)
                .enumerate()
                .try_for_each(|(i, piece)| store.read(col, first + i * stride, piece))
        } else {
            into.chunks_mut(run)
                .enumerate()
                .try_for_each(|(i, piece)| store.read(col, first + i * stride, piece))
        }
    }

    fn write_pieces(
        &mut self,
        first: usize,
        stride: usize,
        piece: usize,
        parts: &[&[F]],
    ) -> io::Result<()> {
        let len = parts.first().map_or(0, |p| p.len());
        debug_assert!(
            piece > 0 && len.is_multiple_of(piece) && parts.iter().all(|p| p.len() == len),
            "write_pieces: parts of one length, a whole number of pieces"
        );
        let (store, col) = (self.store, self.col);
        let count = len / piece.max(1);
        // Piece `q` of every part, put together where there are several,
        // as one write: one whole unit of the store where the caller cut
        // the pieces for it.
        let one = |stage: &mut Vec<F>, q: usize| -> io::Result<()> {
            if let [only] = parts {
                return store.write(col, first + q * stride, &only[q * piece..(q + 1) * piece]);
            }
            stage.clear();
            for part in parts {
                stage.extend_from_slice(&part[q * piece..(q + 1) * piece]);
            }
            store.write(col, first + q * stride, stage)
        };
        if pieces_side_by_side(store, count) {
            // A piece is its own rows of the column: the same rows from
            // the same places as the pieces in turn, and a refused write
            // fails the call from whichever piece it was in.
            SIDE_PIECES.fetch_add(count as u64, Ordering::Relaxed);
            (0..count)
                .into_par_iter()
                .try_for_each_init(Vec::new, |stage, q| one(stage, q))
        } else {
            let mut stage = Vec::new();
            (0..count).try_for_each(|q| one(&mut stage, q))
        }
    }
}

/// Pieces of [`Rows::write_pieces`] written beside others so far in this
/// process ([`side_pieces`]).
static SIDE_PIECES: AtomicU64 = AtomicU64::new(0);

/// How many pieces of the four-step's tile writes went out side by side so
/// far in this process: for the stage trace and for tests (0 where every
/// write took its pieces in turn).
pub fn side_pieces() -> u64 {
    SIDE_PIECES.load(Ordering::Relaxed)
}

/// Whether the `pieces` pieces of a tile write of a column of `store` go out
/// side by side on the pool. The block pass that writes tiles
/// ([`fft_four_step_tiles_from`]) hands a block's — or two blocks' — rows of
/// every tile at once: at 32 blocks a column and a window of 32 768 rows,
/// 1 024 writes of one sealed chunk each, a megabyte apart. In turn, each is
/// a store call on the thread that runs the transform — the copy into the
/// blob's stage, and the seal itself whenever the write-behind is full.
/// Side by side wherever the device takes calls from any thread
/// ([`Store::reads_anywhere`]: never on wasm32, never a blob bound to its
/// calling thread), on a pool of two threads or more: a piece is its own
/// rows of the column, and a store's writes take no lock but the layout's.
///
/// What that buys is memory, not time (measured on a sealed scratch under a 1
/// GiB total). In turn a proof is about a percent shorter — 166.6 against 169.2
/// s at k=23, 348.1 against 352.1 s at k=24, 762.9 and 765.8 s against a median
/// of 767.6 at k=25 — and its process holds more from the plan's first trial in
/// tiles to its end: 42 MiB at k=24, 27–32 MiB at k=25, so that its peak is
/// 904–908 MiB against 891–899 at k=24 and 896–904 against 868–877 at k=25. (In
/// turn every chunk's stage is allocated on the transform's thread and freed on
/// a worker's; that this is where the memory stays is read off the code, not
/// measured.)
fn pieces_side_by_side<F: Element>(store: &Store<F>, pieces: usize) -> bool {
    cfg!(not(target_arch = "wasm32"))
        && pieces >= 2
        && rayon::current_num_threads() >= 2
        && store.reads_anywhere()
}

/// Runs of gathers read beside others so far in this process
/// ([`side_runs`]).
static SIDE_RUNS: AtomicU64 = AtomicU64::new(0);

/// How many runs of the four-step's gathers were read side by side so far in
/// this process: for the stage trace and for tests (0 where every gather
/// took its runs in turn).
pub fn side_runs() -> u64 {
    SIDE_RUNS.load(Ordering::Relaxed)
}

/// Whether a gather of `runs` runs of a column of `store` reads them side by
/// side on the pool. The four-step's gathers are many short runs — at 32
/// blocks a column a strip is 32 runs of 2 MiB, a block 16, an output block
/// 32 of 1 MiB — and read in turn each was a store call of its own on the
/// thread that runs the transform: one device read at a time, the open of a
/// megabyte at a time (measured: 272 s of the 462 s the class forms take at
/// k=25 under 1 GiB were these reads, at a third of the rate k=22's 16 MiB runs
/// get). Side by side wherever the device takes reads from any thread
/// ([`Store::reads_anywhere`]: never on wasm32, never a blob bound to its
/// calling thread), on a pool of two threads or more.
fn gathers_side_by_side<F: Element>(store: &Store<F>, runs: usize) -> bool {
    cfg!(not(target_arch = "wasm32"))
        && runs >= 2
        && rayon::current_num_threads() >= 2
        && store.reads_anywhere()
}

/// From this many log2 blocks per column (`N_b ≥ 2`) the transforms take
/// the four-step wherever the block is at least `√n` ([`four_step_fits`]);
/// a column of one block is the in-memory transform either way (the
/// four-step degenerates to it), and below `√n` (`k=25` at a block under
/// `2^13` rows, no production budget) the blocked path — [`fft_blocked`] plus
/// its scaling passes — stays. The four-step's six volumes replace `N_b +
/// 2·log2(N_b) + 3` (+2 for a scaling): 7 (9 scaled) → 6 at two blocks, 11 → 6
/// at 4, 17 → 6 at 8, 79 → 6 at 64.
///
/// It was 2 (`N_b ≥ 4`) once, which kept the blocked path at exactly the block
/// a budget one doubling short of `n` buys — k=23 on 1 GiB (390 GiB read
/// against 287 at a quarter of the budget), k=22 in a 512 MiB cgroup (195
/// against 73), k=25 on a 4 GiB total (1 554 GiB against 1 149 at 1 GiB). The
/// four-step at `N_b = 2` measures 7 / 9 → 6 volumes as well, and
/// `tests/blocked.rs` holds every `*_col` transform to its resident twin at two
/// blocks on every `k` it runs, so the constant is 1: the split
/// (`pnp_store::Budget::split`) restates it as
/// `pnp_store::FOUR_STEP_MIN_LOG_BLOCKS` to model the I/O of a block, and
/// the test below keeps the two equal.
pub const FOUR_STEP_MIN_LOG_BLOCKS: u32 = 1;

/// Rows per rayon task in a per-block scaling or twist — the largest leaf
/// of the in-memory transform (`SERIAL_CUTOFF`), for the same reason.
const ROW_CHUNK: usize = 4096;

/// A transform's source and destination, each a column of a store: an
/// entry of a list ([`Domain::coeff_to_class_cols_across`]).
pub type ColPair<'a, F> = ((&'a Store<F>, ColId), (&'a Store<F>, ColId));

/// A column created for one transform and released when it is dropped,
/// whichever way the transform left.
struct Spare<'a, F: Element> {
    store: &'a Store<F>,
    col: ColId,
}

impl<'a, F: Element> Spare<'a, F> {
    fn create(store: &'a Store<F>, len: usize) -> io::Result<Self> {
        Ok(Spare {
            store,
            col: store.create(len)?,
        })
    }
}

impl<F: Element> Drop for Spare<'_, F> {
    fn drop(&mut self) {
        self.store.release(self.col);
    }
}

impl<F: WithSmallOrderMulGroup<3> + Element> Domain<F> {
    /// The shape every transform below requires: an `n`-row column, a block
    /// no larger than it, and two blocks of scratch — `fft_blocked`'s own
    /// precondition, checked before any I/O.
    fn check_col(&self, store: &Store<F>, col: ColId, log_block: u32, scratch: &[F]) {
        assert_eq!(
            store.len(col),
            self.n(),
            "blocked transform: column is not 2^k rows"
        );
        assert!(
            log_block <= self.k,
            "blocked transform: block larger than the column"
        );
        assert_eq!(
            scratch.len(),
            2 << log_block,
            "blocked transform: scratch must be two blocks"
        );
    }

    /// One column through the transform that fits: [`fft_four_step`](crate::fft_four_step) from
    /// [`FOUR_STEP_MIN_LOG_BLOCKS`] blocks up wherever [`four_step_fits`]
    /// (six column volumes, the scalings folded into its first and last
    /// pass), the in-memory transform with the scalings fused when the
    /// column is one block, and otherwise the blocked path — a twist or copy
    /// pass when `src` is not `dst` or `pre` is set, [`fft_blocked`], a scale
    /// pass when `post` is set. Every path reaches the same elements: the
    /// transform is a DFT and the scalings are products, and `tests/blocked.rs`
    /// holds each `*_col` to its resident twin at every block size.
    fn transform_col(
        &self,
        src: (&Store<F>, ColId),
        dst: (&Store<F>, ColId),
        omega: F,
        log_block: u32,
        scratch: &mut [F],
        scalings: Scalings<F>,
    ) -> io::Result<()> {
        self.transform_col_laid(src, dst, omega, log_block, scratch, scalings, false)
            .map(|_| ())
    }

    /// [`transform_col`](Self::transform_col), and with `strips` the
    /// four-step from two blocks up leaves out its transpose: `dst` is
    /// then the spare passes 1 and 2 write ([`fft_four_step_strips_from`]),
    /// no other column is created, and the layout returned says where each
    /// row is. Only out of place — pass 1 writes `dst` while later strips
    /// still read `src` — which the caller asserts.
    #[allow(clippy::too_many_arguments)]
    fn transform_col_laid(
        &self,
        src: (&Store<F>, ColId),
        dst: (&Store<F>, ColId),
        omega: F,
        log_block: u32,
        scratch: &mut [F],
        scalings: Scalings<F>,
        strips: bool,
    ) -> io::Result<ColLayout> {
        self.check_col(src.0, src.1, log_block, scratch);
        self.check_col(dst.0, dst.1, log_block, scratch);
        let in_place = std::ptr::eq(src.0, dst.0) && src.1 == dst.1;
        let log_nb = self.k - log_block;
        let four_step = log_nb == 0
            || (log_nb >= FOUR_STEP_MIN_LOG_BLOCKS && four_step_fits(self.k, log_block));
        if four_step && strips && log_nb > 0 && !in_place {
            let mut from = ColBlocks::new(src.0, src.1, log_block);
            let mut laid = ColBlocks::new(dst.0, dst.1, log_block);
            fft_four_step_strips_from(
                &mut from, &mut laid, self.k, omega, log_block, scratch, scalings,
            )?;
            return Ok(ColLayout::Strips { log_block });
        }
        let mut into = ColBlocks::new(dst.0, dst.1, log_block);
        if four_step {
            // The spare column lives in the destination's store for the
            // transform's duration (one column of scratch disk, released on
            // every exit); at one block it is not touched, and not created.
            let spare = if log_nb == 0 {
                None
            } else {
                Some(Spare::create(dst.0, self.n())?)
            };
            let mut spare_rows =
                ColBlocks::new(dst.0, spare.as_ref().map_or(dst.1, |s| s.col), log_block);
            let tables: CachedTables<'_, F> = if log_nb == 0 {
                self.one_block_tables(omega)
            } else {
                None
            };
            return if in_place {
                fft_four_step_cached(
                    &mut into,
                    &mut spare_rows,
                    self.k,
                    omega,
                    log_block,
                    scratch,
                    scalings,
                    tables,
                )
            } else {
                let mut from = ColBlocks::new(src.0, src.1, log_block);
                fft_four_step_from_cached(
                    &mut from,
                    &mut into,
                    &mut spare_rows,
                    self.k,
                    omega,
                    log_block,
                    scratch,
                    scalings,
                    tables,
                )
            }
            .map(|()| ColLayout::Natural);
        }
        let block = 1usize << log_block;
        if !in_place || scalings.pre.is_some() {
            let mut from = ColBlocks::new(src.0, src.1, log_block);
            let (buf, _) = scratch.split_at_mut(block);
            for i in 0..self.n() / block {
                from.load(i, buf)?;
                if let Some(shift) = scalings.pre {
                    let base = i * block;
                    buf.par_chunks_mut(ROW_CHUNK)
                        .enumerate()
                        .for_each(|(ci, chunk)| {
                            let mut g = shift.pow_vartime([(base + ci * ROW_CHUNK) as u64]);
                            for v in chunk.iter_mut() {
                                *v *= g;
                                g *= shift;
                            }
                        });
                }
                into.store(i, buf)?;
            }
        }
        fft_blocked(&mut into, self.k, omega, log_block, scratch)?;
        if let Some(by) = scalings.post {
            let (buf, _) = scratch.split_at_mut(block);
            for i in 0..self.n() / block {
                into.load(i, buf)?;
                Self::scale(buf, by);
                into.store(i, buf)?;
            }
        }
        Ok(ColLayout::Natural)
    }

    /// At one block, up to `FFT_CACHE_MAX_LOG_N`, the in-memory transform
    /// runs on the domain's tables — the same `twiddles(omega, n)` the per-call
    /// path builds, kept — instead of rebuilding `n/2` twiddles and the swaps
    /// on every column. Every `*_col` transform is on `omega` or `omega_inv` at
    /// size `k`; anything else keeps the per-call table.
    fn one_block_tables(&self, omega: F) -> CachedTables<'_, F> {
        if self.k > FFT_CACHE_MAX_LOG_N {
            return None;
        }
        let which = if omega == self.omega {
            Some(0)
        } else if omega == self.omega_inv {
            Some(1)
        } else {
            None
        };
        which.map(|w| (self.tw(w), self.rev(false)))
    }

    /// Transforms of one block each, `cols[j] = (src, dst)`, the device's
    /// transform of one in flight while the one before it is written and
    /// the one after it read (`crate::in_flight`) — or, where the device's
    /// request carries several, a batch of them a request
    /// (`crate::in_flight_batched`): what a phase hands over when it
    /// transforms several columns the same way. Where a column is
    /// more than one block, the four-step is off, there is one entry, or
    /// the device takes no flight, each entry is
    /// [`transform_col`](Self::transform_col), in order, as one call each
    /// would be. Otherwise no entry's destination may be another entry's
    /// source or destination (`src == dst` within one is legal), and the
    /// same elements land where one call each would put them. Below the
    /// device's own floor a list still goes to it where the host set a
    /// lists' floor (`device::set_list_floor`) and the device's request
    /// carries two or more of the list: in batches only, anything a batch
    /// leaves made on the CPU.
    fn transform_cols(
        &self,
        cols: &[ColPair<'_, F>],
        omega: F,
        log_block: u32,
        scratch: &mut [F],
        scalings: Scalings<F>,
    ) -> io::Result<()> {
        // One contract on both routes: a list that aliases is refused
        // wherever it runs, not only where the device takes it.
        let same =
            |a: (&Store<F>, ColId), b: (&Store<F>, ColId)| std::ptr::eq(a.0, b.0) && a.1 == b.1;
        for (i, &(_, dst)) in cols.iter().enumerate() {
            for (j, &(other_src, other_dst)) in cols.iter().enumerate() {
                assert!(
                    i == j || !(same(dst, other_src) || same(dst, other_dst)),
                    "transform list: entry {i} writes a column entry {j} reads or writes"
                );
            }
        }
        let twist = crate::twist_of(scalings.post, scalings.pre);
        // One transform of this size is the device's (`can_fly`), or only a
        // list of them in batches is (the host's lists' floor,
        // `device::set_list_floor`, below its transforms'): then the list
        // goes there where a request carries two or more of it, and is the
        // pool's — one call each — where it does not.
        let singles = crate::device::can_fly::<F, F>(self.k);
        let listed = cols.len() >= 2 && log_block == self.k;
        let batches_only = listed
            && !singles
            && crate::device::can_batch_below::<F, F>(self.k)
            && crate::device::batch_capacity::<F, F>(self.n(), twist.as_ref()) >= 2;
        if !listed || !(singles || batches_only) {
            for &(src, dst) in cols {
                self.transform_col(src, dst, omega, log_block, scratch, scalings)?;
            }
            return Ok(());
        }
        for &(src, dst) in cols {
            self.check_col(src.0, src.1, log_block, scratch);
            self.check_col(dst.0, dst.1, log_block, scratch);
        }
        let mut lazy = crate::LazyTwiddles::new(omega, self.n());
        crate::in_flight_batched(
            &mut (),
            |_, j, buf| cols[j].0 .0.read(cols[j].0 .1, 0, buf),
            |_, j, buf| cols[j].1 .0.write(cols[j].1 .1, 0, buf),
            cols.len(),
            self.k,
            omega,
            scratch,
            self.one_block_tables(omega),
            &mut lazy,
            twist,
            true,
            singles,
        )
    }

    /// Lagrange form → coefficient form, in place on `col`, building no
    /// table of size `n` at two blocks or more (one block up to
    /// [`FFT_CACHE_MAX_LOG_N`] shares the domain's): the transform on
    /// `omega_inv` with the `1/n` folded into its last pass. Same bytes as
    /// [`lagrange_to_coeff`](Self::lagrange_to_coeff); `scratch` is two
    /// blocks, `2 << log_block` elements. Six column volumes of I/O at any
    /// block from [`FOUR_STEP_MIN_LOG_BLOCKS`] blocks up; the blocked path
    /// below it pays the `1/n` as a pass of its own.
    pub fn lagrange_to_coeff_col(
        &self,
        store: &Store<F>,
        col: ColId,
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.transform_col(
            (store, col),
            (store, col),
            self.omega_inv,
            log_block,
            scratch,
            Scalings::scale(self.ifft_divisor),
        )
    }

    /// [`lagrange_to_coeff_col`](Self::lagrange_to_coeff_col) out of
    /// place: `src` is read, never written, and `dst` (any store, `n` rows)
    /// receives the coefficient form. Same bytes. What a resumable proof runs:
    /// a column live across a checkpoint is never transformed in place, so a
    /// kill mid-transform leaves the source as the record vouched for it.
    pub fn lagrange_to_coeff_col_across(
        &self,
        src: (&Store<F>, ColId),
        dst: (&Store<F>, ColId),
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.transform_col(
            src,
            dst,
            self.omega_inv,
            log_block,
            scratch,
            Scalings::scale(self.ifft_divisor),
        )
    }

    /// [`class_ifft_col`](Self::class_ifft_col) out of place, for the same
    /// reason as [`lagrange_to_coeff_col_across`](Self::lagrange_to_coeff_col_across).
    pub fn class_ifft_col_across(
        &self,
        src: (&Store<F>, ColId),
        dst: (&Store<F>, ColId),
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.transform_col(src, dst, self.omega_inv, log_block, scratch, Scalings::NONE)
    }

    /// Coefficient form → Lagrange form, in place on `col`: the transform
    /// on `omega`. Same bytes as [`coeff_to_lagrange`](Self::coeff_to_lagrange).
    pub fn coeff_to_lagrange_col(
        &self,
        store: &Store<F>,
        col: ColId,
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.transform_col(
            (store, col),
            (store, col),
            self.omega,
            log_block,
            scratch,
            Scalings::NONE,
        )
    }

    /// Class `s` of the extended domain from the coefficients in `src`, into
    /// `dst`: the transform on `omega` with the twist by `class_shift(s)^i`
    /// folded into its first pass — a geometric sequence restarted at each
    /// row of a strip (four-step) or each block and `ROW_CHUNK` within it
    /// (blocked path). Same bytes as
    /// [`coeff_to_class_into`](Self::coeff_to_class_into). `src == dst` is
    /// legal: each strip or block is read before it is written.
    pub fn coeff_to_class_col(
        &self,
        store: &Store<F>,
        src: ColId,
        s: usize,
        dst: ColId,
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.coeff_to_class_col_across((store, src), s, (store, dst), log_block, scratch)
    }

    /// [`coeff_to_class_col`](Self::coeff_to_class_col) with the source and
    /// the destination in any two stores: a key coefficient column (the
    /// persistent key index) twisted into a scratch class column, which is
    /// what the paged numerator does for every fixed and permutation column
    /// of every class. Same bytes; the first pass reads `src`'s store and
    /// writes `dst`'s, and the rest of the transform runs on `dst` alone — the
    /// copy costs no pass of its own.
    pub fn coeff_to_class_col_across(
        &self,
        src: (&Store<F>, ColId),
        s: usize,
        dst: (&Store<F>, ColId),
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        assert!(
            s < self.extended_classes(),
            "class transform: class is outside the domain"
        );
        self.transform_col(
            src,
            dst,
            self.omega,
            log_block,
            scratch,
            Scalings::twist(self.class_shift(s)),
        )
    }

    /// [`coeff_to_class_col_across`](Self::coeff_to_class_col_across) for
    /// every `(src, dst)` of `cols`, all into class `s`: where the columns
    /// are one block and the device takes a flight (`device::Flight`), the
    /// device transforms one while the one before it is written and the
    /// one after it read; anywhere else one call each, in order. Same
    /// bytes. No entry's destination may be another entry's source or
    /// destination.
    pub fn coeff_to_class_cols_across(
        &self,
        cols: &[ColPair<'_, F>],
        s: usize,
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        assert!(
            s < self.extended_classes(),
            "class transform: class is outside the domain"
        );
        self.transform_cols(
            cols,
            self.omega,
            log_block,
            scratch,
            Scalings::twist(self.class_shift(s)),
        )
    }

    /// [`coeff_to_class_col_across`](Self::coeff_to_class_col_across)
    /// leaving the column in the layout a window pass can read without the
    /// transpose (`pnp_store::ColLayout`): from two blocks up on the four-step,
    /// `dst` holds what its passes 1 and 2 leave — the same elements, row `t`
    /// at `ColLayout::pos(t)` — at four column volumes of I/O instead of six,
    /// and no spare column is created; anywhere else the transform is the one
    /// above and the column is natural. The layout returned is the one `dst`
    /// has. `src` must not be `dst`.
    pub fn coeff_to_class_col_strips(
        &self,
        src: (&Store<F>, ColId),
        s: usize,
        dst: (&Store<F>, ColId),
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<ColLayout> {
        assert!(
            s < self.extended_classes(),
            "class transform: class is outside the domain"
        );
        assert!(
            !(std::ptr::eq(src.0, dst.0) && src.1 == dst.1),
            "class strips: the transform must be out of place"
        );
        self.transform_col_laid(
            src,
            dst,
            self.omega,
            log_block,
            scratch,
            Scalings::twist(self.class_shift(s)),
            true,
        )
    }

    /// [`coeff_to_class_col_strips`](Self::coeff_to_class_col_strips) with
    /// the column left in **tiles** of `2^log_tile` rows
    /// (`ColLayout::Tiles`): from two blocks up on the four-step, pass 1
    /// writes `spare` — a column of `dst`'s store, `n` rows, the caller's —
    /// and the block pass writes `dst` a tile's rows of `group` blocks at a
    /// time ([`fft_four_step_tiles_from`]); the same elements, row `t` at
    /// `ColLayout::pos(t)`, at the strips' four column volumes. A window
    /// pass at a window of one tile reads such a column a run of
    /// consecutive rows a window (`pnp_store::class_tiles`: the rule, and
    /// the `group` that makes the block pass's writes whole units). Anywhere
    /// else — one block, the four-step off or not fitting — the transform is
    /// [`coeff_to_class_col_across`](Self::coeff_to_class_col_across), the
    /// column is natural and `spare` is not touched. The layout returned is
    /// the one `dst` has. `scratch` is `group + 1` blocks.
    ///
    /// `spare` is written whole and in order, and is dead when this
    /// returns: every row of it is on the store. `dst` is written a piece
    /// here, a piece there — every row of it, each once — so a `dst` no row
    /// of which was ever written has its gaps filled with zeros on the way
    /// (the store's extent), a column volume of writes the transform does
    /// not need; a `dst` that was written whole before — the `spare` of the
    /// transform before this one — takes none. `src`, `spare` and `dst` are
    /// three different columns.
    #[allow(clippy::too_many_arguments)]
    pub fn coeff_to_class_col_tiles(
        &self,
        src: (&Store<F>, ColId),
        s: usize,
        spare: ColId,
        dst: (&Store<F>, ColId),
        log_block: u32,
        log_tile: u32,
        group: usize,
        scratch: &mut [F],
    ) -> io::Result<ColLayout> {
        assert!(
            s < self.extended_classes(),
            "class transform: class is outside the domain"
        );
        let same =
            |a: (&Store<F>, ColId), b: (&Store<F>, ColId)| std::ptr::eq(a.0, b.0) && a.1 == b.1;
        assert!(
            !same(src, dst) && !same(src, (dst.0, spare)) && spare != dst.1,
            "class tiles: the source, the spare and the destination are three columns"
        );
        assert_eq!(
            scratch.len(),
            (group + 1) << log_block,
            "class tiles: scratch must be a block more than the group"
        );
        assert_eq!(
            dst.0.len(spare),
            self.n(),
            "class tiles: the spare is not 2^k rows"
        );
        let two = 2usize << log_block;
        self.check_col(src.0, src.1, log_block, &scratch[..two]);
        self.check_col(dst.0, dst.1, log_block, &scratch[..two]);
        let log_nb = self.k - log_block;
        if !(log_nb >= FOUR_STEP_MIN_LOG_BLOCKS.max(1) && four_step_fits(self.k, log_block)) {
            self.transform_col(
                src,
                dst,
                self.omega,
                log_block,
                &mut scratch[..two],
                Scalings::twist(self.class_shift(s)),
            )?;
            return Ok(ColLayout::Natural);
        }
        let mut from = ColBlocks::new(src.0, src.1, log_block);
        let mut strips = ColBlocks::new(dst.0, spare, log_block);
        let mut laid = ColBlocks::new(dst.0, dst.1, log_block);
        fft_four_step_tiles_from(
            &mut from,
            &mut strips,
            &mut laid,
            self.k,
            self.omega,
            log_block,
            log_tile,
            group,
            scratch,
            Scalings::twist(self.class_shift(s)),
        )?;
        Ok(ColLayout::Tiles {
            log_block,
            log_tile,
        })
    }

    /// The **unnormalised** size-`n` inverse transform of one class column,
    /// in place: the transform on `omega_inv` and nothing else. The `1/n`
    /// is left out on purpose — [`classes_to_limbs`](Self::classes_to_limbs)
    /// applies `extended_to_coeff`'s `1/(c·n)` once per coefficient instead,
    /// and [`lagrange_to_coeff_col`](Self::lagrange_to_coeff_col) is this
    /// with the `1/n` folded in. Equal to `fft(a, omega_inv, k)`.
    pub fn class_ifft_col(
        &self,
        store: &Store<F>,
        col: ColId,
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        self.transform_col(
            (store, col),
            (store, col),
            self.omega_inv,
            log_block,
            scratch,
            Scalings::NONE,
        )
    }

    /// The quotient's limbs from its class-major numerator, without the `c·n`
    /// vector: `divide_by_vanishing_poly` + `extended_to_coeff` +
    /// `truncate((n − 1)·qd)` + the split into `qd` limbs of `n − 1`, on
    /// `c` class columns of `n` rows (`classes[s][t]` is extended value
    /// `s + c·t`, as `numerator_class_major` lays them out) into `qd` limb
    /// columns of **`n` rows**. Rows `0..n−1` of limb `t` are the resident
    /// limb; row `n − 1` is written as zero — what `blind_quotient_limbs`
    /// appends to the last limb, and what it overwrites with its draw in
    /// every other one — so a limb column is the resident limb after
    /// blinding with no resize. The module doc derives the arithmetic.
    ///
    /// Each class column is transformed **in place** (unnormalised, by
    /// [`class_ifft_col`](Self::class_ifft_col)); then one pass over the
    /// rows `i1` of all `c` at once computes the `qd` outputs and scatters
    /// them, two contiguous ranges per (limb, output) per block. Resident:
    /// `scratch` (two blocks) for the transforms, and the same buffer split
    /// `c + qd` ways for the row pass — the row pass is row-local, so its
    /// block is whatever fits, and it never asks for more than the transforms
    /// did (except at blocks too small to hold one row of every column, where
    /// it allocates `c + qd` elements). I/O on the calling thread; the rows
    /// of a block are computed under rayon.
    pub fn classes_to_limbs(
        &self,
        store: &Store<F>,
        classes: &[ColId],
        limbs: &[ColId],
        log_block: u32,
        scratch: &mut [F],
    ) -> io::Result<()> {
        assert_eq!(
            classes.len(),
            self.extended_classes(),
            "classes_to_limbs: one column per class"
        );
        for &cls in classes {
            self.class_ifft_col(store, cls, log_block, scratch)?;
        }
        self.limbs_from_ifft_classes(store, classes, limbs, scratch)
    }

    /// The second half of [`classes_to_limbs`](Self::classes_to_limbs): the
    /// row pass over class columns **already** transformed by
    /// [`class_ifft_col`](Self::class_ifft_col) (unnormalised), writing the
    /// `qd` limbs. Same bytes as `classes_to_limbs` after its transforms; a
    /// caller that must checkpoint between the transforms and the row pass
    /// (a resumable proof: the transforms move each class column out of place
    /// with a record between, so a kill never leaves a class half-transformed
    /// in place) runs the two halves itself. `scratch` is the row pass's
    /// buffer, split `c + qd` ways as described there.
    pub fn limbs_from_ifft_classes(
        &self,
        store: &Store<F>,
        classes: &[ColId],
        limbs: &[ColId],
        scratch: &mut [F],
    ) -> io::Result<()> {
        let n = self.n();
        let c = self.extended_classes();
        let qd = self.quotient_poly_degree();
        assert_eq!(classes.len(), c, "classes_to_limbs: one column per class");
        assert_eq!(
            limbs.len(),
            qd,
            "classes_to_limbs: one column per limb, quotient_poly_degree of them"
        );
        assert!(qd >= 1 && qd < n, "classes_to_limbs: no limb to split into");
        for &l in limbs {
            assert_eq!(
                store.len(l),
                n,
                "classes_to_limbs: a limb column is n rows, the last one for the blinding"
            );
        }

        // The row pass's block: `rb` rows of every class in, `rb` rows of
        // every output out, from the scratch the transforms just used.
        let per = c + qd;
        let rb = (scratch.len() / per).max(1);
        let mut small: Vec<F>;
        let buf: &mut [F] = if rb * per <= scratch.len() {
            &mut scratch[..rb * per]
        } else {
            small = vec![F::ZERO; rb * per];
            &mut small
        };
        let (ins, outs) = buf.split_at_mut(c * rb);

        // The constants of the row formula, all of them `c`- or `qd`-sized.
        let we_inv = self.extended_omega_inv;
        let wc_inv = we_inv.pow_vartime([n as u64]);
        // ω_e^{−s}: the per-row step of the twist of class `s`.
        let step: Vec<F> = (0..c).map(|s| we_inv.pow_vartime([s as u64])).collect();
        // The inverse size-`c` DFT, `ω_c^{−i2·s}`, as butterflies.
        let dft = ClassDft::new(c, wc_inv);
        // `t_s` and the `1/N` of every factor ride in the twist's start: the
        // same product regrouped, so `[1/N, ζ²/N, ζ/N]` leaves `[1, ζ², ζ]`
        // and a third of the outputs need no multiplication.
        let divisor = self.extended_ifft_divisor;
        let scale: Vec<F> = self.t_evaluations.iter().map(|&t| t * divisor).collect();
        let factors = [F::ONE, self.g_coset_inv, self.g_coset];
        let n_mod_3 = n % 3;

        for i0 in (0..n).step_by(rb) {
            let len = rb.min(n - i0);
            for (s, &cls) in classes.iter().enumerate() {
                store.read(cls, i0, &mut ins[s * rb..s * rb + len])?;
            }
            let ins: &[F] = ins;
            let outs_by_i2: Vec<&mut [F]> = outs.chunks_mut(rb).map(|o| &mut o[..len]).collect();
            par_rows(
                outs_by_i2,
                0,
                ROW_CHUNK,
                &|r0: usize, outs_by_i2: &mut [&mut [F]]| {
                    let rows = outs_by_i2[0].len();
                    // The twist restarts at the chunk's first row and is carried
                    // by one multiply per row per class from there; class 0's
                    // step is 1.
                    let mut w: Vec<F> = (0..c)
                        .map(|s| scale[s] * we_inv.pow_vartime([(s * (i0 + r0)) as u64]))
                        .collect();
                    let mut v = vec![F::ZERO; c];
                    for r in 0..rows {
                        let i1 = i0 + r0 + r;
                        v[0] = w[0] * ins[r0 + r];
                        for s in 1..c {
                            v[dft.rev[s]] = w[s] * ins[s * rb + r0 + r];
                            w[s] *= step[s];
                        }
                        dft.apply_bit_reversed(&mut v);
                        for (i2, out) in outs_by_i2.iter_mut().enumerate() {
                            out[r] = match (i1 + n_mod_3 * i2) % 3 {
                                0 => v[i2],
                                f => v[i2] * factors[f],
                            };
                        }
                    }
                },
            );
            // Output `i2`, rows `i1 ∈ [i0, i0 + len)`, is coefficient
            // `m = i1 + n·i2`, which the resident split puts at limb `i2`
            // row `i1 + i2` while that is below `n − 1`, and at limb `i2 + 1`
            // row `i1 + i2 − (n − 1)` from there on; a limb index of `qd` is
            // the truncation.
            for (i2, out) in outs.chunks(rb).enumerate() {
                let first = i0 + i2;
                let p = (n - 1).saturating_sub(first).min(len);
                if p > 0 {
                    store.write(limbs[i2], first, &out[..p])?;
                }
                if p < len && i2 + 1 < qd {
                    store.write(limbs[i2 + 1], first + p - (n - 1), &out[p..len])?;
                }
            }
        }
        for &l in limbs {
            store.write(l, n - 1, &[F::ZERO])?;
        }
        Ok(())
    }
}

/// `f` over chunks of at most `chunk` rows of every slice in `slices` at
/// once — the same row range of each — with the chunk's first row as the
/// first argument. `rayon::join` on halves, so no slice is aliased and no
/// `unsafe` is needed to hand one row range of several buffers to one task.
fn par_rows<F: Send>(
    slices: Vec<&mut [F]>,
    base: usize,
    chunk: usize,
    f: &(dyn Fn(usize, &mut [&mut [F]]) + Sync),
) {
    let len = slices.first().map_or(0, |s| s.len());
    if len <= chunk {
        let mut slices = slices;
        f(base, &mut slices);
        return;
    }
    let mid = len / 2;
    let (left, right): (Vec<_>, Vec<_>) = slices.into_iter().map(|s| s.split_at_mut(mid)).unzip();
    rayon::join(
        || par_rows(left, base, chunk, f),
        || par_rows(right, base + mid, chunk, f),
    );
}

/// The row pass's size-`c` DFT on `root` (`c` a power of two): radix-2
/// decimation in time over input in bit-reversed order, output in natural
/// order, `v[i] = Σ_s root^{i·s}·x[s]`. Each stage's first twiddle is 1 and
/// is not multiplied by, which leaves `c/2·log2(c) − (c − 1)` products where
/// the dense sum takes `c` an output. The same sum regrouped, so the same
/// elements; `class_dft` below holds it to the dense sum.
struct ClassDft<F> {
    /// `rev[s]`: where input `s` goes, `s` with its `log2(c)` bits reversed.
    rev: Vec<usize>,
    /// The twiddles of the stage of half-size `h` at `[h + j]`, `j < h`:
    /// `root^{(c / 2h)·j}`.
    twiddles: Vec<F>,
}

impl<F: WithSmallOrderMulGroup<3>> ClassDft<F> {
    fn new(c: usize, root: F) -> Self {
        assert!(c.is_power_of_two(), "ClassDft: c is a power of two");
        let bits = c.trailing_zeros();
        let rev = (0..c)
            .map(|s| {
                if bits == 0 {
                    0
                } else {
                    s.reverse_bits() >> (usize::BITS - bits)
                }
            })
            .collect();
        let mut twiddles = vec![F::ONE; c];
        let mut h = 1;
        while h < c {
            let w = root.pow_vartime([(c / (2 * h)) as u64]);
            for j in 1..h {
                twiddles[h + j] = twiddles[h + j - 1] * w;
            }
            h *= 2;
        }
        ClassDft { rev, twiddles }
    }

    fn apply_bit_reversed(&self, v: &mut [F]) {
        let c = v.len();
        debug_assert_eq!(c, self.rev.len());
        let mut h = 1;
        while h < c {
            for k in (0..c).step_by(2 * h) {
                let (lo, hi) = v[k..k + 2 * h].split_at_mut(h);
                let (a, b) = (lo[0], hi[0]);
                lo[0] = a + b;
                hi[0] = a - b;
                for j in 1..h {
                    let (a, b) = (lo[j], hi[j] * self.twiddles[h + j]);
                    lo[j] = a + b;
                    hi[j] = a - b;
                }
            }
            h *= 2;
        }
    }
}

#[cfg(test)]
mod four_step_dispatch {
    //! The store's split models a block's transform I/O from a restatement
    //! of this module's dispatch (`budget.rs` is compiled into `pnp-admit`
    //! without this crate); the two must not drift.

    use super::FOUR_STEP_MIN_LOG_BLOCKS;
    use crate::four_step_fits;

    #[test]
    fn the_splits_restatement_of_the_dispatch_is_this_modules() {
        assert_eq!(
            pnp_store::FOUR_STEP_MIN_LOG_BLOCKS,
            FOUR_STEP_MIN_LOG_BLOCKS
        );
        for k in 0..=25u32 {
            for log_block in 0..=k {
                assert_eq!(
                    pnp_store::four_step_fits(k, log_block),
                    four_step_fits(k, log_block),
                    "k={k}, block=2^{log_block}"
                );
                // The path `transform_col` takes (its `four_step` predicate,
                // with the ablation switch off), as the split models it.
                let log_nb = k - log_block;
                let four_step = log_nb == 0
                    || (log_nb >= FOUR_STEP_MIN_LOG_BLOCKS && four_step_fits(k, log_block));
                let modelled = pnp_store::transform_volumes(1usize << k, 1usize << log_block);
                let expected = if log_nb == 0 {
                    pnp_store::TransformPath::InMemory
                } else if four_step {
                    pnp_store::TransformPath::FourStep
                } else {
                    pnp_store::TransformPath::Blocked
                };
                assert_eq!(modelled.path, expected, "k={k}, block=2^{log_block}");
            }
        }
        // Two blocks is the four-step now, at every k it is legal at.
        assert_eq!(FOUR_STEP_MIN_LOG_BLOCKS, 1);
        assert_eq!(
            pnp_store::transform_volumes(1 << 25, 1 << 24).path,
            pnp_store::TransformPath::FourStep
        );
        assert_eq!(pnp_store::transform_volumes(1 << 25, 1 << 24).scaled, 6);
    }
}

#[cfg(test)]
mod class_dft {
    //! The row pass's butterflies against the dense sum they replace, on the
    //! domain's own `ω_c^{−1}` and on `ω_c`, for every `c` from 1 to 16.

    use ff::Field;
    use midnight_curves::Fq;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    use super::ClassDft;
    use crate::Domain;

    #[test]
    fn butterflies_equal_the_dense_dft() {
        let mut rng = ChaCha20Rng::from_seed([23; 32]);
        // Degrees 2, 3, 5, 9, 17: `c` = 1, 2, 4, 8, 16.
        for (degree, c) in [(2, 1), (3, 2), (5, 4), (9, 8), (17, 16)] {
            for k in [4, 5] {
                let domain = Domain::<Fq>::new(degree, k);
                assert_eq!(domain.extended_classes(), c);
                let wc_inv = domain.extended_omega_inv.pow_vartime([domain.n() as u64]);
                for root in [wc_inv, wc_inv.invert().unwrap()] {
                    let dft = ClassDft::new(c, root);
                    for _ in 0..64 {
                        let x: Vec<Fq> = (0..c).map(|_| Fq::random(&mut rng)).collect();
                        let want: Vec<Fq> = (0..c)
                            .map(|i| {
                                (0..c).fold(Fq::ZERO, |a, s| {
                                    a + root.pow_vartime([(i * s) as u64]) * x[s]
                                })
                            })
                            .collect();
                        let mut v = vec![Fq::ZERO; c];
                        for s in 0..c {
                            v[dft.rev[s]] = x[s];
                        }
                        dft.apply_bit_reversed(&mut v);
                        assert_eq!(v, want, "c={c}, k={k}");
                    }
                }
            }
        }
    }
}
