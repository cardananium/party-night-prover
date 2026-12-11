//! The external sort and the streamed lookup permutation: `permute_pair`
//! without a resident `Vec`.
//!
//! # The key
//!
//! `permute_pair` sorts by `F: Ord`, and `Fq::Ord` on both lines is the
//! lexicographic order of `to_bytes_be()` — the canonical value, big-endian
//! (midnight-curves `bls12_381/fq.rs:152-164`, 0.2.0 and 0.3.1 alike). That
//! is `to_repr()` reversed, which is what [`sort_key`] computes, generically.
//! It is **not** the store's encoding (Montgomery limbs, little-endian) and
//! not `to_repr()` itself: under either, `1` sorts above `p − 1`, and the
//! permuted columns come out in another order — different bytes, a different
//! proof (a comparison of the two orders found ~45 % of random pairs
//! disagreeing). `tests/stream_sort.rs` holds the key's order to `Fq::cmp` on
//! both lines.
//!
//! The key is computed once per element when a block is loaded, so the
//! sort's and the merge's comparisons are a `memcmp` of 32 bytes. The
//! resident prover's `permute_pair` (`core.rs`) sorts on the same key, so its
//! comparisons do not convert both operands either.
//!
//! # The permutation, in two passes
//!
//! The resident prover (`permute_pair` in `core.rs`): sort the input's usable
//! rows; run-length encode the sorted table; walk the sorted input, placing
//! each **first occurrence** against itself and taking one copy of it from the
//! table's counts (failing if there is none — before any RNG draw); then fill
//! the **repeated rows, last first**, with the leftover table entries
//! **ascending**; then draw the two tails, input first.
//!
//! Here: Pass A is the forward merge-join of the sorted input against the
//! sorted table — first occurrences placed, every distinct input value looked
//! up in the table by a cursor that only moves forward (the next distinct
//! value is strictly greater), `Missing` where the binary search failed. Pass
//! B walks the sorted input's blocks from the end, rows descending, and fills
//! each repeated row from the leftover sequence: the sorted table ascending,
//! one copy of each value fewer when that value occurs in the input — the
//! same sequence the resident `leftover` list yields after Pass A's
//! decrements, without a resident list. The tails are drawn last, in the
//! resident order. This pass structure was fuzzed against `permute_pair` (28
//! 000 cases per line, 0 mismatches, 0 RNG divergences); `tests/stream_sort.rs`
//! repeats the adversarial cases here.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::io;

use ff::PrimeField;
use pnp_store::{ColId, Element, Store};
use rand_core::RngCore;
use rayon::prelude::*;

use super::{check_block, starts, PermuteError};

/// The canonical big-endian bytes of an element — the total order `Fq::Ord`
/// defines, as a `memcmp`. See the module doc for why it is this and not
/// the store's bytes.
pub struct SortKey<F: PrimeField>(F::Repr);

impl<F: PrimeField> Clone for SortKey<F> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<F: PrimeField> Copy for SortKey<F> {}

impl<F: PrimeField> PartialEq for SortKey<F> {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}
impl<F: PrimeField> Eq for SortKey<F> {}
impl<F: PrimeField> PartialOrd for SortKey<F> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<F: PrimeField> Ord for SortKey<F> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.as_ref().cmp(other.0.as_ref())
    }
}
impl<F: PrimeField> std::fmt::Debug for SortKey<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SortKey({:02x?})", self.0.as_ref())
    }
}

/// The sort key of `x`: `to_repr()` (canonical, little-endian) reversed —
/// `Fq::to_bytes_be()`, whose lexicographic order is `Fq::Ord`.
pub fn sort_key<F: PrimeField>(x: &F) -> SortKey<F> {
    let mut r = x.to_repr();
    r.as_mut().reverse();
    SortKey(r)
}

/// A block of one column with its keys, loaded on demand: what a merge or a
/// merge-join walks. `ensure(row)` loads the store's block containing `row`
/// when it is not the loaded one, so a cursor that moves forward loads each
/// block once.
struct Cursor<'a, F: PrimeField + Element> {
    store: &'a Store<F>,
    col: ColId,
    /// Rows `[0, len)` are the column as far as this cursor is concerned.
    len: usize,
    block: usize,
    /// Start row of the loaded block; `usize::MAX` before the first load.
    start: usize,
    vals: Vec<F>,
    keys: Vec<SortKey<F>>,
}

impl<'a, F: PrimeField + Element + Send + Sync> Cursor<'a, F> {
    fn new(store: &'a Store<F>, col: ColId, len: usize, block: usize) -> Self {
        Cursor {
            store,
            col,
            len,
            block,
            start: usize::MAX,
            vals: Vec::new(),
            keys: Vec::new(),
        }
    }

    fn load(&mut self, start: usize) -> io::Result<()> {
        let l = self.block.min(self.len - start);
        self.vals.resize(l, F::ZERO);
        self.store.read(self.col, start, &mut self.vals[..l])?;
        self.store.advise(self.col, start + l, self.block);
        self.keys.clear();
        self.vals[..l]
            .par_iter()
            .map(sort_key)
            .collect_into_vec(&mut self.keys);
        self.start = start;
        Ok(())
    }

    fn ensure(&mut self, row: usize) -> io::Result<()> {
        debug_assert!(row < self.len, "cursor past its rows");
        if self.start == usize::MAX || row < self.start || row >= self.start + self.vals.len() {
            self.load(row / self.block * self.block)?;
        }
        Ok(())
    }

    fn key(&mut self, row: usize) -> io::Result<SortKey<F>> {
        self.ensure(row)?;
        Ok(self.keys[row - self.start])
    }

    fn val(&mut self, row: usize) -> io::Result<F> {
        self.ensure(row)?;
        Ok(self.vals[row - self.start])
    }
}

/// Sort rows `[0, len)` of `src` into rows `[0, len)` of `out` (which has at
/// least `len` rows), by [`sort_key`]: the prover of [`sort_external`], whose
/// doc says how. `permute_pair_streamed` sorts straight into its `n`-row
/// output columns through this.
fn sort_into<F: PrimeField + Element + Send + Sync>(
    store: &Store<F>,
    src: ColId,
    len: usize,
    run_rows: usize,
    block: usize,
    out: ColId,
) -> io::Result<()> {
    check_block(run_rows)?;
    check_block(block)?;
    if len == 0 {
        return Ok(());
    }
    // Runs: read a block at a time into the `(key, value)` pairs — 64 bytes
    // a row, the budget's `sort_run_rows` figure, plus one I/O block —
    // sort, write back a block at a time.
    let mut runs: Vec<(ColId, usize)> = Vec::new();
    let single = len <= run_rows;
    let piece = block.min(run_rows);
    let mut buf: Vec<F> = store.take_buf(piece);
    let mut pairs: Vec<(SortKey<F>, F)> = Vec::with_capacity(run_rows.min(len));
    let r = (|| -> io::Result<bool> {
        for start in starts(len, run_rows) {
            let l = run_rows.min(len - start);
            pairs.clear();
            for at in starts(l, piece) {
                let w = piece.min(l - at);
                store.read(src, start + at, &mut buf[..w])?;
                store.advise(src, start + at + w, piece);
                pairs.par_extend(buf[..w].par_iter().map(|v| (sort_key(v), *v)));
            }
            pairs.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
            let dst = if single { out } else { store.create(l)? };
            if !single {
                runs.push((dst, l));
            }
            for at in starts(l, piece) {
                let w = piece.min(l - at);
                for (b, p) in buf[..w].iter_mut().zip(&pairs[at..at + w]) {
                    *b = p.1;
                }
                store.write(dst, at, &buf[..w])?;
            }
            if single {
                return Ok(true);
            }
        }
        Ok(false)
    })();
    store.give_buf(buf);
    drop(pairs);
    match r {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => {
            for (c, _) in runs {
                store.release(c);
            }
            return Err(e);
        }
    }

    // The merge: a heap of `(key, run)` heads over one cursor per run. The
    // cursors share the I/O block between them — `runs` grows with `n`
    // (usable / run_rows), the block does not — so the merge holds `64·block`
    // bytes of cursors and `32·block` of output whatever `n` is.
    let cursor_block = (block / runs.len()).max(1);
    let mut cursors: Vec<Cursor<'_, F>> = runs
        .iter()
        .map(|&(c, l)| Cursor::new(store, c, l, cursor_block))
        .collect();
    let mut pos: Vec<usize> = vec![0; runs.len()];
    let mut heap: BinaryHeap<Reverse<(SortKey<F>, usize)>> = BinaryHeap::new();
    let mut out_buf: Vec<F> = store.take_buf(block);
    let r = (|| -> io::Result<()> {
        for (r, cur) in cursors.iter_mut().enumerate() {
            heap.push(Reverse((cur.key(0)?, r)));
        }
        let mut filled = 0usize;
        let mut written = 0usize;
        while let Some(Reverse((_, r))) = heap.pop() {
            out_buf[filled] = cursors[r].val(pos[r])?;
            filled += 1;
            pos[r] += 1;
            if pos[r] < runs[r].1 {
                heap.push(Reverse((cursors[r].key(pos[r])?, r)));
            }
            if filled == block {
                store.write(out, written, &out_buf[..filled])?;
                written += filled;
                filled = 0;
            }
        }
        if filled > 0 {
            store.write(out, written, &out_buf[..filled])?;
            written += filled;
        }
        debug_assert_eq!(written, len);
        Ok(())
    })();
    drop(cursors);
    store.give_buf(out_buf);
    for (c, _) in runs {
        store.release(c);
    }
    r
}

/// Rows `[0, usable_rows)` of `col`, sorted by [`sort_key`] — the order
/// `permute_pair`'s `par_sort_unstable` produces — as a new column of
/// `usable_rows` rows.
///
/// Runs of `run_rows` are read, keyed, sorted in memory (`(key, value)`
/// pairs — 64 bytes a row, which is what the budget's `sort_run_rows`
/// counts, read and written through one `block`-row buffer) and written to
/// their own columns, released after; then a `k`-way merge over cursors
/// that share one `block` of rows between them — `block / runs` each, so
/// the merge does not grow with the number of runs, which is `n /
/// run_rows` — writes the result a block at a time. One run is written
/// straight to the result. Equal keys are equal elements, so the merge's
/// tie order is unobservable — the same reason `permute_pair` may sort
/// unstably.
pub fn sort_external<F: PrimeField + Element + Send + Sync>(
    store: &Store<F>,
    col: ColId,
    usable_rows: usize,
    run_rows: usize,
    block: usize,
) -> io::Result<ColId> {
    let out = store.create(usable_rows)?;
    match sort_into(store, col, usable_rows, run_rows, block, out) {
        Ok(()) => Ok(out),
        Err(e) => {
            store.release(out);
            Err(e)
        }
    }
}

/// The leftover table entries, ascending: the sorted table with one copy of
/// each value that occurs in the input removed — what `permute_pair`'s
/// `leftover` list holds after its forward pass, produced lazily by two
/// forward cursors.
struct Leftovers<'a, F: PrimeField + Element> {
    tab: Cursor<'a, F>,
    inp: Cursor<'a, F>,
    usable: usize,
    /// Next table row to open a run at.
    tr: usize,
    /// Input cursor row, for the membership test.
    ir: usize,
    /// The open run's value and how many copies of it are still to come.
    value: F,
    remaining: usize,
}

impl<F: PrimeField + Element + Send + Sync> Leftovers<'_, F> {
    /// Open runs until one has a copy left, or the table is exhausted.
    fn settle(&mut self) -> io::Result<()> {
        while self.remaining == 0 && self.tr < self.usable {
            let k = self.tab.key(self.tr)?;
            let v = self.tab.val(self.tr)?;
            let mut count = 1;
            while self.tr + count < self.usable && self.tab.key(self.tr + count)? == k {
                count += 1;
            }
            while self.ir < self.usable && self.inp.key(self.ir)? < k {
                self.ir += 1;
            }
            let member = self.ir < self.usable && self.inp.key(self.ir)? == k;
            self.value = v;
            self.remaining = count - usize::from(member);
            self.tr += count;
        }
        Ok(())
    }

    fn next(&mut self) -> io::Result<F> {
        self.settle()?;
        // `repeated_rows.pop().unwrap()` in the resident: more leftovers than
        // repeated rows cannot happen once Pass A has matched every value.
        assert!(
            self.remaining > 0,
            "permute_pair_streamed: leftovers exceed repeated rows"
        );
        self.remaining -= 1;
        Ok(self.value)
    }

    fn exhausted(&mut self) -> io::Result<bool> {
        self.settle()?;
        Ok(self.remaining == 0)
    }
}

/// [`permute_pair`](crate::core::permute_pair) over store columns.
///
/// `input` and `table` have `n` rows; only `[0, n − blinding_factors − 1)`
/// of either is read. Returns `(permuted_input, permuted_table)`, two new
/// columns of `n` rows, or [`PermuteError::Missing`] — before any RNG draw,
/// with nothing left behind in the store — where the resident twin returns
/// `Err(())`. The tails are then drawn exactly as there: `blinding_factors +
/// 1` elements for the input's rows `[usable, n)`, then as many for the
/// table's.
///
/// `run_rows` is the in-memory sort run (`Budget::sort_run_rows`), `block`
/// the I/O block; neither changes a byte of the result.
#[allow(clippy::too_many_arguments)]
pub fn permute_pair_streamed<F: PrimeField + Element + Send + Sync>(
    store: &Store<F>,
    input: ColId,
    table: ColId,
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
    run_rows: usize,
    block: usize,
) -> Result<(ColId, ColId), PermuteError> {
    check_block(block)?;
    let usable = n - (blinding_factors + 1);
    assert!(
        store.len(input) >= usable && store.len(table) >= usable,
        "permute_pair_streamed: short columns"
    );

    // The sorted input is the permuted input's first `usable` rows: sort
    // straight into the output column.
    let permuted_input = store.create(n)?;
    let sorted_tab = store.create(usable)?;
    let permuted_table = store.create(n)?;
    let undo = |e: PermuteError| {
        store.release(permuted_input);
        store.release(sorted_tab);
        store.release(permuted_table);
        e
    };
    let mut body = || -> Result<(), PermuteError> {
        sort_into(store, input, usable, run_rows, block, permuted_input)?;
        sort_into(store, table, usable, run_rows, block, sorted_tab)?;
        // The sub-stage mark for the hosts (`EventKind::Mark`): the two
        // sorts are done, the passes begin. The lookup is not known here,
        // so the ordinal is 0; `paired` and `committed` follow in the prover.
        pnp_accel::progress::mark("lookups.permute.sorted", 0);

        // Pass A: first occurrences against themselves; every distinct input
        // value found in the table by a forward cursor, or `Missing`.
        let mut tab = Cursor::new(store, sorted_tab, usable, block);
        let mut cur = 0usize;
        let mut prev: Option<SortKey<F>> = None;
        let mut sorted_in = Cursor::new(store, permuted_input, usable, block);
        let mut pt: Vec<F> = Vec::new();
        for start in starts(usable, block) {
            let len = block.min(usable - start);
            sorted_in.load(start)?;
            pt.clear();
            pt.resize(len, F::ZERO);
            for (i, slot) in pt.iter_mut().enumerate() {
                let key = sorted_in.keys[i];
                if prev == Some(key) {
                    continue;
                }
                *slot = sorted_in.vals[i];
                while cur < usable && tab.key(cur)? < key {
                    cur += 1;
                }
                if cur == usable || tab.key(cur)? != key {
                    return Err(PermuteError::Missing);
                }
                prev = Some(key);
            }
            store.write(permuted_table, start, &pt)?;
        }

        // Pass B: repeated rows from the end, leftovers ascending.
        let mut left = Leftovers {
            tab: Cursor::new(store, sorted_tab, usable, block),
            inp: Cursor::new(store, permuted_input, usable, block),
            usable,
            tr: 0,
            ir: 0,
            value: F::ZERO,
            remaining: 0,
        };
        let mut rows: Vec<F> = Vec::new();
        let mut keys: Vec<SortKey<F>> = Vec::new();
        for start in starts(usable, block).rev() {
            let len = block.min(usable - start);
            // One row of overlap below the block classifies its first row.
            let from = start.saturating_sub(1);
            let width = start + len - from;
            rows.resize(width, F::ZERO);
            store.read(permuted_input, from, &mut rows[..width])?;
            store.advise(permuted_input, from + width, width);
            keys.clear();
            rows[..width]
                .par_iter()
                .map(sort_key)
                .collect_into_vec(&mut keys);
            pt.resize(len, F::ZERO);
            store.read(permuted_table, start, &mut pt[..len])?;
            store.advise(permuted_table, start + len, len);
            for row in (start..start + len).rev() {
                if row == 0 || keys[row - 1 - from] != keys[row - from] {
                    continue;
                }
                pt[row - start] = left.next()?;
            }
            store.write(permuted_table, start, &pt[..len])?;
        }
        // `assert!(repeated_rows.is_empty())` in the resident.
        assert!(
            left.exhausted()?,
            "permute_pair_streamed: leftover table entries remain"
        );

        // The tails, in the resident order: input, then table.
        let tail: Vec<F> = (0..(blinding_factors + 1))
            .map(|_| F::random(&mut *rng))
            .collect();
        store.write(permuted_input, usable, &tail)?;
        let tail: Vec<F> = (0..(blinding_factors + 1))
            .map(|_| F::random(&mut *rng))
            .collect();
        store.write(permuted_table, usable, &tail)?;
        Ok(())
    };
    match body() {
        Ok(()) => {
            store.release(sorted_tab);
            Ok((permuted_input, permuted_table))
        }
        Err(e) => Err(undo(e)),
    }
}
