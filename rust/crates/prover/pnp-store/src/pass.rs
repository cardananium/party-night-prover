//! The passes: how the prover touches a column.
//!
//! Each reads a block on the calling thread, hands it to the callback, and
//! writes it back if the callback says so. Parallelism goes **inside** the
//! callback — rayon over the rows of the block — never around the I/O. That is
//! not a preference: on the wasm threads build only the entering instance may
//! reach the host blob, and a pass shaped this way respects it by construction
//! rather than by discipline.
//!
//! Blocks are `[0, B)`, `[B, 2B)`, …, the last one short when `B` does not
//! divide the length. Every pass here uses the same partition, so a
//! top-down pass visits exactly the blocks a bottom-up one did, in reverse.
//! Callbacks receive the **start row** of the block, which is what a
//! geometric twiddle restarts from and what the `n−1` limb boundaries are
//! counted against; the block index is `start / block`.
//!
//! Every buffer a pass holds is lent by the store ([`Store::take_buf`]) and
//! given back when the pass returns, so a phase's passes share one set of
//! blocks rather than allocating and freeing a block each (`store.rs`
//! §"Row buffers are lent").
//!
//! The row-local phases read the key's columns and the witness's together —
//! the permutation products window the set's advice beside the key's
//! permutation columns — and the key index is a persistent store on its own
//! blob while scratch is a sealed one. So the multi-column passes exist in two
//! spellings: over one store, and `_across` stores, taking `(store, column)`
//! pairs. The former is the latter with one store repeated.
//!
//! Every loop below calls `pnp_accel_core::execution::checkpoint()` once per
//! block, after the block has been fully read (a window) or written back (a
//! block or a map). That is where a cancel from the application lands: one
//! `Acquire` load per ≥ 64 KiB of rows, on the issuing thread, never inside the
//! callback's rayon work and never with a GPU submission in flight (the
//! callback has returned). An unwind here drops the lent buffers instead of
//! giving them back, which costs the pool one allocation on the next pass and
//! nothing else.

use std::io;

use pnp_accel_core::execution::checkpoint;

use crate::{class_strips, class_tiles, ColId, ColLayout, Element, Store, COLUMN_ALIGN};

fn check_block(block: usize) -> io::Result<()> {
    if block == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pnp-store: block of zero rows",
        ));
    }
    Ok(())
}

/// Block starts of an `n`-row column at `block` rows each, bottom up.
fn starts(n: usize, block: usize) -> impl DoubleEndedIterator<Item = usize> {
    (0..n).step_by(block)
}

/// Bottom-up over one column. `f(start, rows)` returns whether the block was
/// changed and must be written back; a pass that only reads returns `false`
/// and costs no writes.
pub fn for_each_block<T: Element>(
    store: &Store<T>,
    c: ColId,
    block: usize,
    mut f: impl FnMut(usize, &mut [T]) -> bool,
) -> io::Result<()> {
    check_block(block)?;
    let n = store.len(c);
    let mut buf = store.take_buf(block.min(n));
    let r = (|| {
        for start in starts(n, block) {
            let rows = &mut buf[..block.min(n - start)];
            store.read(c, start, rows)?;
            if f(start, rows) {
                store.write(c, start, rows)?;
            }
            checkpoint();
            pnp_accel_core::progress::tick();
        }
        Ok(())
    })();
    store.give_buf(buf);
    r
}

/// Top-down over one column: the same blocks as [`for_each_block`], last
/// first. What a Horner evaluation or a Kate division walks, carrying its
/// running value across blocks in the callback's own state.
pub fn rev_blocks<T: Element>(
    store: &Store<T>,
    c: ColId,
    block: usize,
    mut f: impl FnMut(usize, &mut [T]) -> bool,
) -> io::Result<()> {
    check_block(block)?;
    let n = store.len(c);
    let mut buf = store.take_buf(block.min(n));
    let r = (|| {
        for start in starts(n, block).rev() {
            let rows = &mut buf[..block.min(n - start)];
            store.read(c, start, rows)?;
            if f(start, rows) {
                store.write(c, start, rows)?;
            }
            checkpoint();
            pnp_accel_core::progress::tick();
        }
        Ok(())
    })();
    store.give_buf(buf);
    r
}

/// Wrapped bands over several columns of one length, for the row-local
/// phases: lookup compression, the permutation and lookup products, the
/// quotient's row loop.
///
/// For each window of `block` rows starting at `start`, every column is
/// handed as a band of `block + 2·reach` rows in which index `i` is global
/// row `(start + i − reach) mod n` — the window's own rows sit at
/// `reach..reach + block`, with `reach` rows of context on either side,
/// wrapping at the domain because rotations are `rem_euclid` (a chunk at the
/// start of a column reads rows at the end of it). The last window is short
/// when `block` does not divide `n`; its bands are `rem + 2·reach` rows and the
/// same rule applies.
///
/// The bands are `Vec`s lent by the first column's store, reused across
/// windows and given back at the end: `cols.len()` bands of one window
/// each, whatever `n` is, and none allocated when a previous pass of the
/// phase left them in the pool.
///
/// Before the callback runs on a window the pass **announces the next
/// window's bands** to every column's store ([`Store::advise_wrapped`]):
/// a sealed scratch opens exactly those spans on tasks while the callback
/// computes, instead of guessing the next block of each column and being
/// wrong for a wrapped band (`sealed.rs` §"read-ahead" has the counts). A
/// hint, not a read: the bytes a window gets are the same with or without
/// it.
pub fn for_each_window<T: Element>(
    store: &Store<T>,
    cols: &[ColId],
    block: usize,
    reach: usize,
    f: impl FnMut(usize, &[Vec<T>]),
) -> io::Result<()> {
    let cols: Vec<(&Store<T>, ColId)> = cols.iter().map(|&c| (store, c)).collect();
    for_each_window_across(&cols, block, reach, f)
}

/// [`for_each_window`] over columns of several stores — the key index's
/// beside the scratch's. Same bands, same order.
pub fn for_each_window_across<T: Element>(
    cols: &[(&Store<T>, ColId)],
    block: usize,
    reach: usize,
    f: impl FnMut(usize, &[Vec<T>]),
) -> io::Result<()> {
    for_each_window_carried(cols, block, reach, &mut [], f)
}

/// [`for_each_window_across`] with `work` to carry the reach in: the same
/// bands, byte for byte, in the same order, read another way.
///
/// A band is its window and `reach` rows on either side, so on a blob that
/// reads in whole units ([`Store::whole_rows`]; a sealed chunk) it starts
/// and ends inside one: every band of every window read a part of a chunk
/// at both ends, through the sealed blob's open table on the calling
/// thread, and the head part's chunk — the previous window's last — was
/// opened a second time. A column of such a store carries what its next
/// window needs instead. Its low reach is this window's last `reach` rows;
/// its high reach is the start of a lookahead of `h` rows (`reach` rounded
/// up to the unit) read whole after the window, which the next window
/// takes as its first rows; and the first window keeps the column's first
/// `reach` rows (the last window's high reach) and its last `h` rows (the
/// first window's low reach, and the last window's last rows). Every read
/// is then whole units, a contiguous range of the column in at most three
/// reads per band (the first window's), and each unit is read once a pass.
///
/// A column is carried when its store has such a unit, `reach` is not a
/// multiple of it, the pass has two windows or more and every window is
/// whole (`block` divides `n`), `block` is a multiple of the unit and at
/// least `2·h` (so the last window's lookahead and the tail do not
/// overlap), and `work` has `2·(reach + h)` rows left for it — taken in
/// column order. Any other column is read as [`for_each_window_across`]
/// reads it. The device's bytes and the bands are the same either way;
/// `work`'s are scratch, and the caller's again when the pass returns.
pub fn for_each_window_carried<T: Element>(
    cols: &[(&Store<T>, ColId)],
    block: usize,
    reach: usize,
    work: &mut [T],
    f: impl FnMut(usize, &[Vec<T>]),
) -> io::Result<()> {
    let laid: Vec<(&Store<T>, ColId, ColLayout)> = cols
        .iter()
        .map(|&(s, c)| (s, c, ColLayout::Natural))
        .collect();
    for_each_window_layout(&laid, block, reach, work, f)
}

/// [`for_each_window_carried`] over columns each in its [`ColLayout`]: the
/// bands are the natural rows whatever the layout, byte for byte the bands
/// [`for_each_window_across`] gives of the same columns in order.
///
/// A [`ColLayout::Strips`] column at `N_b` runs is read as `N_b` runs a
/// window ([`ClassStrips`]: `L = block / N_b` rows each, the column's rows
/// `N_b·j1 + j2` for `j1` in the window's `L` and one `j2` a run), and the
/// runs are interleaved into the band — the transpose the transform left
/// out, a window at a time. The reach is carried as for a natural column,
/// a run at a time: the lookahead is `H` rows of each run (the high reach
/// takes `⌈reach / N_b⌉` of them), the column's last `H` rows of each run
/// are kept from the first window, its first `reach` rows and each
/// window's last `reach` rows as for a natural column, so every read is
/// whole units and each is read once a pass; the runs of a band are one
/// [`Store::read_runs`]. Such a column needs the shape [`class_strips`]
/// allows at `unit_rows = COLUMN_ALIGN / T::BYTES` and its carry in `work`
/// (taken first, after the gather of `block` rows the strip columns share):
/// otherwise the pass is an error before any read — the column's rows are
/// not in order and there is no other way to read them. The natural
/// columns are carried with what `work` has left.
///
/// A [`ColLayout::Tiles`] column whose tile is the pass's window is read a
/// tile a window ([`ClassTiles`](crate::ClassTiles)): **one read of
/// consecutive rows** — the tile past the head the window before it kept,
/// and the head of the next — and the tile's `N_b` runs interleaved into
/// the band. The head is the rows from a tile's start, in whole units, that
/// hold the first `reach` rows of the tile (the first row or rows of its
/// first runs): the high reach of the window before. The low reach is the
/// last rows of the band before, the first window's the column's last rows
/// from the last tile's tail (read twice a pass), the last window's high
/// reach the column's first rows, kept from the first window. Such a column
/// needs the shape [`class_tiles`] allows at the same unit and, in `work`,
/// its carry (`2·reach` and the head) and a gather of a tile and a head —
/// the strips and the tiles of a pass share the gathers, each as large as
/// the larger needs; a pass at any other window is an error before any
/// read.
pub fn for_each_window_layout<T: Element>(
    cols: &[(&Store<T>, ColId, ColLayout)],
    block: usize,
    reach: usize,
    work: &mut [T],
    f: impl FnMut(usize, &[Vec<T>]),
) -> io::Result<()> {
    window_layout_pipeline(cols, block, reach, work, false, f)
}

/// Read the next tile into a second set of bands while the consumer processes
/// the current tile. Both sets must be included in the caller's row budget.
/// The consumer stays on its calling thread (including GPU and executor TLS).
///
/// **Where every store of the pass takes reads from any thread
/// ([`Store::reads_anywhere`]: a native file or memory, sealed with its
/// tasks or plain) the bands of a window are read side by side on the
/// pool**: a band's read is its own — its reader's carry, its buffer — and at
/// large k most of a read is the sealed scratch's cipher, which a read of a
/// strips column runs over runs too short to spread (a run of a window is four
/// 64 KiB chunks). Read one after another, the 63 bands of a k=22 window pass
/// spent 15 s of a 91 s proof opening 32 GiB on what came to a thread and a
/// half (the numerator's windows took 20 s sealed against 5 s plain). The bands
/// are cut into as many groups as there are gathers — a strips column's runs
/// are gathered before they are interleaved, and each group needs a gather of
/// its own: the first is required as before, the others are taken from what the
/// work area has left after every carry, so nothing is allocated and where
/// there is no room the bands are read as they were. The same rows into the
/// same bands; the order of the reads is all that changes. A wasm32 host reads
/// on the entering thread only (the store's device is that thread's), as
/// does a blob bound to its calling thread or one that does not say
/// ([`Blob::any_thread`](crate::Blob::any_thread)).
pub fn window_layout_pipeline<T: Element>(
    cols: &[(&Store<T>, ColId, ColLayout)],
    block: usize,
    reach: usize,
    work: &mut [T],
    overlap: bool,
    mut f: impl FnMut(usize, &[Vec<T>]),
) -> io::Result<()> {
    check_block(block)?;
    let Some(&(store, first, _)) = cols.first() else {
        return Ok(());
    };
    let n = store.len(first);
    for &(s, c, _) in cols {
        if s.len(c) != n {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: window over columns of unequal length",
            ));
        }
    }
    let unit = (COLUMN_ALIGN as usize / T::BYTES).max(1);
    let mut shapes: Vec<Option<Laid>> = Vec::with_capacity(cols.len());
    for &(_, _, layout) in cols {
        shapes.push(match layout {
            ColLayout::Natural => None,
            ColLayout::Strips { log_block } => {
                let b = 1usize << log_block;
                let k = class_strips(n, b, block, reach, 1, usize::MAX, unit).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "pnp-store: a window pass over strips at a shape that has none",
                    )
                })?;
                Some(Laid::Strips(StripShape {
                    b,
                    w: 2 * b / k.runs,
                    nb: k.runs,
                    l: k.run_rows,
                    h: k.lookahead,
                }))
            }
            ColLayout::Tiles {
                log_block,
                log_tile,
            } => {
                // A tile is read as a window: the pass's window must be it.
                let k = (1usize.checked_shl(log_tile) == Some(block))
                    .then(|| class_tiles(n, 1usize << log_block, block, reach, 1, usize::MAX, unit))
                    .flatten()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "pnp-store: a window pass over tiles at a shape that has none",
                        )
                    })?;
                Some(Laid::Tiles(TileShape {
                    nb: k.runs,
                    v: k.piece_rows,
                    h: k.head_rows,
                    r: reach,
                    unit,
                }))
            }
        });
    }
    // The strip and tile columns' gather and carries first, required; then
    // the natural columns' carries while the rest lasts; then, where the
    // bands are read side by side, the other groups' gathers from what is
    // left.
    let mut rest = work;
    let laid = shapes.iter().any(Option::is_some);
    // A gather holds one band's runs before they are interleaved: a window
    // of a strips column, a tile and the head after it of a tiles column.
    let gather_rows = shapes
        .iter()
        .flatten()
        .map(|k| k.gather_rows(block))
        .max()
        .unwrap_or(0);
    let mut gathers: Vec<&mut [T]> = Vec::new();
    if laid {
        let need = gather_rows
            + shapes
                .iter()
                .flatten()
                .map(|k| k.carry_rows(reach))
                .sum::<usize>();
        if rest.len() < need {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: a window pass over strips or tiles with too little work area",
            ));
        }
        let (g, r) = std::mem::take(&mut rest).split_at_mut(gather_rows);
        gathers.push(g);
        rest = r;
    }
    let mut readers: Vec<Reader<'_, T>> = Vec::with_capacity(cols.len());
    for shape in &shapes {
        readers.push(match shape {
            Some(Laid::Strips(k)) => Reader::Strips(StripCarry::carve(&mut rest, reach, *k)),
            Some(Laid::Tiles(k)) => Reader::Tiles(TileCarry::carve(&mut rest, *k)),
            None => Reader::Natural(None),
        });
    }
    for ((&(s, _, _), shape), reader) in cols.iter().zip(&shapes).zip(readers.iter_mut()) {
        if shape.is_none() {
            *reader = Reader::Natural(
                carry_rows(s.whole_rows(), n, block, reach)
                    .and_then(|h| Carry::carve(&mut rest, reach, h)),
            );
        }
    }
    let hs: Vec<Option<usize>> = readers
        .iter()
        .map(|k| {
            if let Reader::Natural(Some(k)) = k {
                Some(k.h)
            } else {
                None
            }
        })
        .collect();
    // The groups a window's bands are read in: one where the host reads on
    // one thread; natively as many as the pool has workers — and, where a
    // column is in strips or in tiles, as the work area has gathers for.
    let side_by_side = cfg!(not(target_arch = "wasm32"))
        && cols.len() >= 2
        && rayon::current_num_threads() >= 2
        && cols.iter().all(|&(s, _, _)| s.reads_anywhere());
    let lanes = if !side_by_side {
        1
    } else if laid {
        while gathers.len() < rayon::current_num_threads().min(cols.len())
            && rest.len() >= gather_rows
        {
            let (g, r) = std::mem::take(&mut rest).split_at_mut(gather_rows);
            gathers.push(g);
            rest = r;
        }
        gathers.len()
    } else {
        rayon::current_num_threads().min(cols.len())
    };
    // A pass without a strips or a tiles column gathers nothing.
    let mut no_gather: Vec<[T; 0]> = (0..lanes).map(|_| []).collect();
    let full = block.min(n) + 2 * reach;
    let mut bands: Vec<Vec<T>> = cols.iter().map(|_| store.take_buf(full)).collect();
    // The window at `start`: its bands' width and the row its bands begin
    // at — `start − reach` modulo `n`, without going negative; `reach` may
    // exceed `n` on a tiny domain and the band then tiles the column.
    let shape = |start: usize| {
        (
            block.min(n - start) + 2 * reach,
            (start + n - reach % n) % n,
        )
    };
    let announce = |start: usize| {
        let (width, base) = shape(start);
        for ((&(s, c, _), h), k) in cols.iter().zip(&hs).zip(&shapes) {
            match (*h, k) {
                (_, Some(Laid::Strips(k))) => s.advise_runs(c, &k.reads(start, n, block)),
                (_, Some(Laid::Tiles(k))) => s.advise_runs(c, &k.reads(start, n, block)),
                (Some(h), None) => s.advise_runs(c, &carry_reads(start, n, block, h)),
                (None, None) => s.advise_wrapped(c, base, width),
            }
        }
    };
    let mut read = |start: usize, bands: &mut [Vec<T>]| -> io::Result<()> {
        let (width, base) = shape(start);
        let one = |band: &mut Vec<T>,
                   &(s, c, _): &(&Store<T>, ColId, ColLayout),
                   reader: &mut Reader<'_, T>,
                   gather: &mut [T]|
         -> io::Result<()> {
            band.resize(width, T::zero());
            match reader {
                Reader::Strips(k) => k.read(s, c, start, n, block, band, gather),
                Reader::Tiles(k) => k.read(s, c, start, n, block, band, gather),
                Reader::Natural(Some(k)) => k.read(s, c, start, n, block, band),
                Reader::Natural(None) => s.read_wrapped(c, base, band),
            }
        };
        if lanes >= 2 {
            use rayon::prelude::*;
            let per = bands.len().div_ceil(lanes);
            // Spelled out where it is used; an alias would only rename it.
            #[allow(clippy::type_complexity)]
            let group = |(((bands, cols), readers), gather): (
                (
                    (&mut [Vec<T>], &[(&Store<T>, ColId, ColLayout)]),
                    &mut [Reader<'_, T>],
                ),
                &mut [T],
            )|
             -> io::Result<()> {
                for ((band, col), reader) in bands.iter_mut().zip(cols).zip(readers.iter_mut()) {
                    one(band, col, reader, &mut *gather)?;
                }
                Ok(())
            };
            let grouped = bands
                .par_chunks_mut(per)
                .zip(cols.par_chunks(per))
                .zip(readers.par_chunks_mut(per));
            if laid {
                grouped
                    .zip(gathers.par_iter_mut().map(|g| &mut **g))
                    .try_for_each(group)?;
            } else {
                grouped
                    .zip(no_gather.par_iter_mut().map(|g| &mut g[..]))
                    .try_for_each(group)?;
            }
            for &(s, _, _) in cols {
                s.note_side();
            }
        } else {
            let gather: &mut [T] = match gathers.first_mut() {
                Some(g) => g,
                None => &mut [],
            };
            for ((band, col), reader) in bands.iter_mut().zip(cols).zip(readers.iter_mut()) {
                one(band, col, reader, &mut *gather)?;
            }
        }
        if n - start > block {
            announce(start + block);
        }
        Ok(())
    };
    let mut visit = |start, bands: &[Vec<T>]| {
        f(start, bands);
        checkpoint();
        pnp_accel_core::progress::tick();
    };
    let r = (|| {
        if n == 0 {
            return Ok(());
        }
        announce(0);
        if !overlap || block >= n || rayon::current_num_threads() < 2 {
            for start in starts(n, block) {
                read(start, &mut bands)?;
                visit(start, &bands);
            }
            return Ok(());
        }
        let mut ahead: Vec<_> = cols.iter().map(|_| vec![T::zero(); full]).collect();
        read(0, &mut bands)?;
        let mut at = 0;
        for next in starts(n, block).skip(1) {
            let mut loaded = Ok(());
            rayon::in_place_scope(|scope| {
                scope.spawn(|_| loaded = read(next, &mut ahead));
                visit(at, &bands);
            });
            loaded?;
            std::mem::swap(&mut ahead, &mut bands);
            at = next;
        }
        visit(at, &bands);
        Ok(())
    })();
    for band in bands {
        store.give_buf(band);
    }
    r
}

/// How a column of a window pass is read.
enum Reader<'w, T> {
    /// In order: carried when it can be, else the band read whole.
    Natural(Option<Carry<'w, T>>),
    /// As the four-step left it.
    Strips(StripCarry<'w, T>),
    /// As the four-step's block pass wrote it, a tile a window.
    Tiles(TileCarry<'w, T>),
}

/// The geometry of a column that is not in order, under the reader a window
/// pass takes for it.
#[derive(Copy, Clone, Debug)]
enum Laid {
    Strips(StripShape),
    Tiles(TileShape),
}

impl Laid {
    /// Work rows the column keeps between windows.
    fn carry_rows(&self, reach: usize) -> usize {
        match self {
            Laid::Strips(k) => k.carry_rows(reach),
            Laid::Tiles(k) => k.carry_rows(),
        }
    }

    /// Work rows one band of the column is gathered into, at a window of
    /// `block` rows.
    fn gather_rows(&self, block: usize) -> usize {
        match self {
            Laid::Strips(_) => block,
            Laid::Tiles(k) => k.gather_rows(),
        }
    }
}

/// The geometry of a strips column in a window pass (`ColLayout::Strips`,
/// [`ClassStrips`]).
#[derive(Copy, Clone, Debug)]
struct StripShape {
    /// `B`, the transform's block: rows of a run over the whole column.
    b: usize,
    /// The strip width `2B / N_b`: a run's rows are consecutive on the
    /// store within a strip.
    w: usize,
    /// `N_b`, runs.
    nb: usize,
    /// `L`, rows of a run per window.
    l: usize,
    /// `H`, the lookahead per run.
    h: usize,
}

impl StripShape {
    /// The store row of `j1` of run `j2` (`ColLayout::pos` of row `N_b·j1 + j2`).
    fn pos(&self, j1: usize, j2: usize) -> usize {
        (j1 / self.w) * 2 * self.b + j2 * self.w + j1 % self.w
    }

    /// Work rows the column keeps: low reach and head (`reach` each), the
    /// lookahead twice (this window's and the next's) and the tail.
    fn carry_rows(&self, reach: usize) -> usize {
        2 * reach + 3 * self.nb * self.h
    }

    /// The `j1` rows of each run the window at `start` reads, `(first,
    /// rows)` — the column's last `H` (first window only), the window's
    /// own past the carried lookahead and short of the tail (the last
    /// window's last `H` are the tail), the next lookahead (all but the
    /// last window) — run by run.
    fn spans(
        &self,
        start: usize,
        n: usize,
        block: usize,
    ) -> impl Iterator<Item = (usize, [(usize, usize); 3])> + '_ {
        let a = start / self.nb;
        let (first, last) = (start == 0, start + block == n);
        let (lo, hi) = (
            if first { 0 } else { self.h },
            if last { self.l - self.h } else { self.l },
        );
        (0..self.nb).map(move |j2| {
            let tail = if first {
                (self.b - self.h, self.h)
            } else {
                (0, 0)
            };
            let own = (a + lo, hi - lo);
            let ahead = if last { (0, 0) } else { (a + self.l, self.h) };
            (j2, [tail, own, ahead])
        })
    }

    /// The store rows [`spans`](Self::spans) are, in order, for the hint.
    fn reads(&self, start: usize, n: usize, block: usize) -> Vec<(usize, usize)> {
        self.spans(start, n, block)
            .flat_map(|(j2, sp)| {
                sp.into_iter()
                    .filter(|s| s.1 > 0)
                    .map(move |(j1, rows)| (self.pos(j1, j2), rows))
            })
            .collect()
    }
}

/// What a strips column keeps between windows, in the caller's work area:
/// the natural carry's slots, the lookahead and the tail a run at a time.
struct StripCarry<'w, T> {
    k: StripShape,
    /// The next window's low reach, natural rows.
    low: &'w mut [T],
    /// The column's first `reach` rows, natural: the last window's high reach.
    head: &'w mut [T],
    /// Two lookaheads of `N_b·H` (`H` a run): the one this window carried
    /// in, and the one it reads for the next — window `t` reads into slot
    /// `(t + 1) mod 2`.
    ahead: [&'w mut [T]; 2],
    /// `j1 ∈ [B − H, B)` of every run: the first window's low reach and the
    /// last window's last rows.
    tail: &'w mut [T],
}

impl<'w, T: Element> StripCarry<'w, T> {
    fn carve(rest: &mut &'w mut [T], reach: usize, k: StripShape) -> Self {
        let per = k.nb * k.h;
        let (mine, after) = std::mem::take(rest).split_at_mut(k.carry_rows(reach));
        *rest = after;
        let (low, mine) = mine.split_at_mut(reach);
        let (head, mine) = mine.split_at_mut(reach);
        let (a0, mine) = mine.split_at_mut(per);
        let (a1, tail) = mine.split_at_mut(per);
        StripCarry {
            k,
            low,
            head,
            ahead: [a0, a1],
            tail,
        }
    }

    /// The band of the window at `start` from the runs: one `read_runs` of
    /// [`StripShape::spans`] into `gather` (a run's own rows), the
    /// lookahead slot and the tail, then the interleave.
    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        s: &Store<T>,
        c: ColId,
        start: usize,
        n: usize,
        block: usize,
        band: &mut [T],
        gather: &mut [T],
    ) -> io::Result<()> {
        let k = self.k;
        let r = self.low.len();
        let (first, last) = (start == 0, start + block == n);
        let t = start / block;
        let (carried, next) = {
            let [a0, a1] = &mut self.ahead;
            if t.is_multiple_of(2) {
                (&mut **a0, &mut **a1)
            } else {
                (&mut **a1, &mut **a0)
            }
        };
        {
            let mut runs: Vec<(usize, &mut [T])> = Vec::with_capacity(3 * k.nb);
            let (mut g, mut nx, mut tl) = (&mut gather[..k.nb * k.l], &mut *next, &mut *self.tail);
            for (j2, [tail, own, ahead]) in k.spans(start, n, block) {
                let (gj, gr) = std::mem::take(&mut g).split_at_mut(k.l);
                let (nj, nr) = std::mem::take(&mut nx).split_at_mut(k.h);
                let (tj, tr) = std::mem::take(&mut tl).split_at_mut(k.h);
                (g, nx, tl) = (gr, nr, tr);
                if tail.1 > 0 {
                    runs.push((k.pos(tail.0, j2), tj));
                }
                if own.1 > 0 {
                    let lo = own.0 - start / k.nb;
                    runs.push((k.pos(own.0, j2), &mut gj[lo..lo + own.1]));
                }
                if ahead.1 > 0 {
                    runs.push((k.pos(ahead.0, j2), nj));
                }
            }
            s.read_runs(c, &mut runs)?;
        }
        // The window's own rows: run `j2`'s `q`-th row is band row
        // `reach + q·N_b + j2` — from the carried lookahead below `H`
        // (every window but the first), the gather, and the tail in the
        // last window's last `H`.
        let own = &mut band[r..r + block];
        let (lo, hi) = (
            if first { 0 } else { k.h },
            if last { k.l - k.h } else { k.l },
        );
        if lo > 0 {
            interleave_runs(own, k.nb, 0, &carried.chunks(k.h).collect::<Vec<_>>());
        }
        interleave_runs(
            own,
            k.nb,
            lo,
            &gather
                .chunks(k.l)
                .take(k.nb)
                .map(|g| &g[lo..hi])
                .collect::<Vec<_>>(),
        );
        if hi < k.l {
            interleave_runs(own, k.nb, hi, &self.tail.chunks(k.h).collect::<Vec<_>>());
        }
        // The reach: row `N_b·j1 + j2` past the window is `j1 − a − L` of
        // run `j2`'s next lookahead, before it the previous window's (or,
        // at the first, the tail's); the last window's high reach is the
        // column's first rows.
        if first {
            let b = k.b;
            for (i, x) in band[..r].iter_mut().enumerate() {
                let row = n - r + i;
                *x = self.tail[(row % k.nb) * k.h + row / k.nb - (b - k.h)];
            }
            self.head.copy_from_slice(&band[r..2 * r]);
        } else {
            band[..r].copy_from_slice(self.low);
        }
        if last {
            band[r + block..].copy_from_slice(self.head);
        } else {
            for (i, x) in band[r + block..].iter_mut().enumerate() {
                *x = next[(i % k.nb) * k.h + i / k.nb];
            }
            self.low.copy_from_slice(&band[block..block + r]);
        }
        s.note_strips();
        Ok(())
    }
}

/// The geometry of a tiles column in a window pass (`ColLayout::Tiles`,
/// [`ClassTiles`](crate::ClassTiles)): the pass's window is the tile.
#[derive(Copy, Clone, Debug)]
struct TileShape {
    /// `N_b`, the runs of a tile.
    nb: usize,
    /// `v`, rows of a run a tile: the tile is `N_b·v` rows.
    v: usize,
    /// The head: rows from a tile's start, whole units, that hold the
    /// reach of the window before it.
    h: usize,
    /// The reach.
    r: usize,
    /// The store's unit, rows.
    unit: usize,
}

impl TileShape {
    fn carry_rows(&self) -> usize {
        2 * self.r + self.h
    }

    fn gather_rows(&self) -> usize {
        self.nb * self.v + self.h
    }

    /// Where row `i` of a tile is within it: row `i div N_b` of run
    /// `i mod N_b`.
    fn at(&self, i: usize) -> usize {
        (i % self.nb) * self.v + i / self.nb
    }

    /// The first row of the last tile the first window reads for its low
    /// reach: the unit that holds the earliest of the column's last `reach`
    /// rows there.
    fn tail(&self) -> usize {
        let tile = self.nb * self.v;
        let first = (tile - self.r..tile)
            .map(|i| self.at(i))
            .min()
            .unwrap_or(tile);
        first / self.unit * self.unit
    }

    /// The store rows the window at `start` reads, `(row, rows)` in the
    /// order [`TileCarry::read`] makes them: the last tile's tail (first
    /// window only), then the tile past the head the window before it kept
    /// — from its start at the first — and the head of the next (all but
    /// the last).
    fn reads(&self, start: usize, n: usize, block: usize) -> Vec<(usize, usize)> {
        let (first, last) = (start == 0, start + block == n);
        let mut v = Vec::with_capacity(2);
        if first && self.r > 0 {
            v.push((n - block + self.tail(), block - self.tail()));
        }
        let (from, to) = (
            if first { 0 } else { self.h },
            if last { block } else { block + self.h },
        );
        v.push((start + from, to - from));
        v
    }
}

/// What a tiles column keeps between windows, in the caller's work area.
struct TileCarry<'w, T> {
    k: TileShape,
    /// The next window's low reach, natural rows.
    low: &'w mut [T],
    /// The column's first `reach` rows, natural: the last window's high reach.
    head: &'w mut [T],
    /// The first `h` rows of the next tile, as the store has them: this
    /// window's high reach is among them, and the next window's read
    /// begins after them.
    next: &'w mut [T],
}

impl<'w, T: Element> TileCarry<'w, T> {
    fn carve(rest: &mut &'w mut [T], k: TileShape) -> Self {
        let (mine, after) = std::mem::take(rest).split_at_mut(k.carry_rows());
        *rest = after;
        let (low, mine) = mine.split_at_mut(k.r);
        let (head, next) = mine.split_at_mut(k.r);
        TileCarry { k, low, head, next }
    }

    /// The band of the window at `start` from its tile: one read of
    /// consecutive rows into `gather` — the tile past the head already
    /// held, and the head of the next — then the interleave of the tile's
    /// runs. The first window reads the last tile's tail before it, for the
    /// column's last rows.
    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        s: &Store<T>,
        c: ColId,
        start: usize,
        n: usize,
        block: usize,
        band: &mut [T],
        gather: &mut [T],
    ) -> io::Result<()> {
        let k = self.k;
        let r = k.r;
        let (first, last) = (start == 0, start + block == n);
        if first && r > 0 {
            // Row `n − r + i` of the column is row `block − r + i` of the
            // last tile.
            let t = k.tail();
            s.read(c, n - block + t, &mut gather[..block - t])?;
            for (i, x) in band[..r].iter_mut().enumerate() {
                *x = gather[k.at(block - r + i) - t];
            }
        } else {
            band[..r].copy_from_slice(self.low);
        }
        let (from, to) = (
            if first { 0 } else { k.h },
            if last { block } else { block + k.h },
        );
        gather[..from].copy_from_slice(&self.next[..from]);
        s.read(c, start + from, &mut gather[from..to])?;
        // The window's own rows: run `j2`'s `q`-th row is band row
        // `reach + q·N_b + j2`.
        interleave_runs(
            &mut band[r..r + block],
            k.nb,
            0,
            &gather[..block].chunks(k.v).collect::<Vec<_>>(),
        );
        if first {
            self.head.copy_from_slice(&band[r..2 * r]);
        }
        // The reach past the window: the next tile's first rows, among its
        // head; the last window's is the column's first rows.
        if last {
            band[r + block..].copy_from_slice(self.head);
        } else {
            for (i, x) in band[r + block..].iter_mut().enumerate() {
                *x = gather[block + k.at(i)];
            }
            self.next.copy_from_slice(&gather[block..block + k.h]);
            self.low.copy_from_slice(&band[block..block + r]);
        }
        s.note_tiles();
        Ok(())
    }
}

/// Output rows a rayon task of [`interleave_runs`] fills.
const INTERLEAVE_TILE: usize = 64;

/// `out[(q0 + q)·nb + j2] = runs[j2][q]`: rows `q0..q0 + len` of `nb` runs
/// of one length `len` into the natural order — the four-step's
/// transpose, over part of a window. Rayon over tiles of output rows.
fn interleave_runs<T: Element>(out: &mut [T], nb: usize, q0: usize, runs: &[&[T]]) {
    use rayon::prelude::*;
    let len = runs.first().map_or(0, |r| r.len());
    debug_assert!(runs.len() == nb && runs.iter().all(|r| r.len() == len));
    out[q0 * nb..(q0 + len) * nb]
        .par_chunks_mut(nb * INTERLEAVE_TILE)
        .enumerate()
        .for_each(|(ti, tile)| {
            let q = ti * INTERLEAVE_TILE;
            let rows = tile.len() / nb;
            for (j2, run) in runs.iter().enumerate() {
                for (i, v) in run[q..q + rows].iter().enumerate() {
                    tile[i * nb + j2] = *v;
                }
            }
        });
}

/// The lookahead of a carried column ([`for_each_window_carried`]): `reach`
/// rounded up to the store's unit, when the column is carried at all.
fn carry_rows(unit: usize, n: usize, block: usize, reach: usize) -> Option<usize> {
    let h = reach.div_ceil(unit) * unit;
    (unit > 1
        && h != reach
        && block < n
        && n.is_multiple_of(block)
        && block.is_multiple_of(unit)
        && 2 * h <= block)
        .then_some(h)
}

/// The reads of a carried column for the window at `start`, `(row, rows)`
/// in the order [`Carry::read`] makes them: what the pass announces.
fn carry_reads(start: usize, n: usize, block: usize, h: usize) -> Vec<(usize, usize)> {
    if start == 0 {
        vec![(n - h, h), (0, block), (block, h)]
    } else if start + block == n {
        vec![(start + h, block - 2 * h)]
    } else {
        vec![(start + h, block - h), (start + block, h)]
    }
}

/// What a carried column keeps between windows, in the caller's work area.
struct Carry<'w, T> {
    /// Rows of the lookahead; more than `reach`, at most half a window.
    h: usize,
    /// The next window's low reach: the last `reach` rows of this one.
    low: &'w mut [T],
    /// The `h` rows after the window: its high reach, and the next
    /// window's first rows.
    ahead: &'w mut [T],
    /// The column's first `reach` rows: the last window's high reach.
    head: &'w mut [T],
    /// The column's last `h` rows: the first window's low reach, and the
    /// last window's last rows.
    tail: &'w mut [T],
}

impl<'w, T: Element> Carry<'w, T> {
    /// The column's slots, `2·(reach + h)` rows from the front of `rest`;
    /// `None` when it is shorter.
    fn carve(rest: &mut &'w mut [T], reach: usize, h: usize) -> Option<Self> {
        if rest.len() < 2 * (reach + h) {
            return None;
        }
        let (mine, after) = std::mem::take(rest).split_at_mut(2 * (reach + h));
        *rest = after;
        let (low, mine) = mine.split_at_mut(reach);
        let (head, mine) = mine.split_at_mut(reach);
        let (ahead, tail) = mine.split_at_mut(h);
        Some(Carry {
            h,
            low,
            ahead,
            head,
            tail,
        })
    }

    /// The band of the window at `start` (`block + 2·reach` rows, index `i`
    /// being row `start + i − reach` mod `n`) from the carried rows and the
    /// reads of [`carry_reads`]; the slots then hold what the next window
    /// needs.
    fn read(
        &mut self,
        s: &Store<T>,
        c: ColId,
        start: usize,
        n: usize,
        block: usize,
        band: &mut [T],
    ) -> io::Result<()> {
        let (r, h) = (self.low.len(), self.h);
        let last = start + block == n;
        if start == 0 {
            s.read(c, n - h, self.tail)?;
            band[..r].copy_from_slice(&self.tail[h - r..]);
            s.read(c, 0, &mut band[r..r + block])?;
            self.head.copy_from_slice(&band[r..2 * r]);
        } else {
            band[..r].copy_from_slice(self.low);
            band[r..r + h].copy_from_slice(self.ahead);
            // The last window's rows past the lookahead and short of the
            // tail; every other window's to its end.
            let end = if last { block - h } else { block };
            s.read(c, start + h, &mut band[r + h..r + end])?;
            if last {
                band[r + end..r + block].copy_from_slice(self.tail);
            }
        }
        if last {
            band[r + block..].copy_from_slice(self.head);
        } else {
            s.read(c, start + block, self.ahead)?;
            band[r + block..].copy_from_slice(&self.ahead[..r]);
            self.low.copy_from_slice(&band[block..block + r]);
        }
        s.note_carried();
        Ok(())
    }
}

/// A row map from `srcs` into `dst`, block by block: `f(start, ins, out)`
/// sees the same block of every source and fills the same block of the
/// destination. All columns have one length. `dst` may be one of `srcs` —
/// the block is read before it is written — which is how a column is mapped
/// in place. With no sources at all it generates `dst` from row numbers.
pub fn map_into<T: Element>(
    store: &Store<T>,
    srcs: &[ColId],
    dst: ColId,
    block: usize,
    f: impl FnMut(usize, &[&[T]], &mut [T]),
) -> io::Result<()> {
    let srcs: Vec<(&Store<T>, ColId)> = srcs.iter().map(|&c| (store, c)).collect();
    map_into_across(&srcs, (store, dst), block, f)
}

/// [`map_into`] with sources and destination in any stores — a key
/// coefficient column twisted into a scratch class column, say.
pub fn map_into_across<T: Element>(
    srcs: &[(&Store<T>, ColId)],
    dst: (&Store<T>, ColId),
    block: usize,
    mut f: impl FnMut(usize, &[&[T]], &mut [T]),
) -> io::Result<()> {
    check_block(block)?;
    let n = dst.0.len(dst.1);
    for &(s, c) in srcs {
        if s.len(c) != n {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: map over columns of unequal length",
            ));
        }
    }
    let width = block.min(n);
    let mut ins: Vec<Vec<T>> = srcs.iter().map(|_| dst.0.take_buf(width)).collect();
    let mut out = dst.0.take_buf(width);
    let r = (|| {
        for start in starts(n, block) {
            let len = block.min(n - start);
            for (buf, &(s, c)) in ins.iter_mut().zip(srcs) {
                s.read(c, start, &mut buf[..len])?;
            }
            let views: Vec<&[T]> = ins.iter().map(|b| &b[..len]).collect();
            f(start, &views, &mut out[..len]);
            dst.0.write(dst.1, start, &out[..len])?;
            checkpoint();
            pnp_accel_core::progress::tick();
        }
        Ok(())
    })();
    dst.0.give_buf(out);
    for buf in ins {
        dst.0.give_buf(buf);
    }
    r
}
