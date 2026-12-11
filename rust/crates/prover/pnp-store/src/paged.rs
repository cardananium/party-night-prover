//! A page cache over store columns: what a synthesis pass writes cells into
//! instead of `Vec<Vec<T>>`.
//!
//! The prover's `Witness::assign_advice` and the keygen's
//! `Assembly::assign_fixed` have the same access pattern: the floor planner
//! (`SingleChipLayouter`) starts each region at the high-water of its
//! columns and advances them, so per column the region starts are monotone
//! and every backward move stays inside one region (a locality measurement
//! found the largest region at 255 rows on the deployed circuits, 6 on the
//! proxy, and 0 refetches with two pages per column on every circuit at page
//! sizes down to 2^10). A working set is one region straddling at most two
//! pages — hence pages of [`PAGE_ROWS`] rows, [`PAGES_PER_COLUMN`] resident per
//! column, written back when evicted and at `flush_all`.
//!
//! The victim is the **lowest** resident page, not the least recently used:
//! region starts are monotone per column, so once a region needs a page
//! above both resident ones, the lower of them is finished with, whichever
//! was written last. An LRU choice gets that wrong when the region's last
//! write happened to land in its lower page (measured: one refetch in 1 149
//! page loads at 2^10-row pages under a floor-planner-shaped pattern with
//! shuffled rows inside regions; `pnp-prover/tests/stream_paged_advice.rs`);
//! the lowest page never does. The fractions pass after synthesis walks rows
//! ascending per column and is monotone too.
//!
//! Nothing reads a cell during synthesis (the `Assignment` trait has no
//! advice or fixed read), so a page is loaded from the store only when it
//! was written before and evicted since; a page never written reads as zero
//! without I/O, from the **touched** bitmap. A column never assigned has no
//! store column until it is asked for, exactly as the resident `Vec` stays
//! empty until the first assignment — unless the cache was opened
//! [`over`](PagedColumns::over) columns the caller created first, in which
//! case every column has its id from the start and the ids come out in the
//! caller's order (the keygen wants the key's column order on the store).
//!
//! The page size is `min(PAGE_ROWS, n)`: at k ≤ 15 one page is the whole
//! column and nothing ever switches.
//!
//! Generic over the [`Element`]: `Fq` for advice and fixed cells, `u64` for
//! bit-packed selector words, anything the store holds.

use std::io;

use crate::{ColId, Element, Store, PAGES_PER_COLUMN, PAGE_ROWS};

/// One resident page of one column.
struct Slot<T> {
    /// Page index, or `usize::MAX` when empty.
    page: usize,
    dirty: bool,
    rows: Vec<T>,
}

struct ColState<T> {
    /// The store column, once something had to be written back (or from
    /// the start, for a cache opened over existing columns).
    id: Option<ColId>,
    /// Bit per page: written at least once (by a `set`, an `update` or a
    /// tail write). Clear means the page reads as zero.
    touched: Vec<u64>,
    slots: Vec<Slot<T>>,
}

/// A page cache over one store, one store column per cached column.
pub struct PagedColumns<'a, T: Element> {
    store: &'a Store<T>,
    n: usize,
    page_rows: usize,
    cols: Vec<ColState<T>>,
    switches: u64,
}

impl<'a, T: Element> PagedColumns<'a, T> {
    /// A cache for `columns` columns of `n` rows over `store`, with the
    /// standard page (`min(PAGE_ROWS, n)` rows, `PAGES_PER_COLUMN` per
    /// column). Store columns are created on the first write-back.
    pub fn new(store: &'a Store<T>, n: usize, columns: usize) -> Self {
        Self::with_pages(store, n, columns, PAGE_ROWS.min(n).max(1), PAGES_PER_COLUMN)
    }

    /// A cache with `page_rows`-row pages, `pages` resident per column — for
    /// measuring the locality at other shapes.
    pub fn with_pages(
        store: &'a Store<T>,
        n: usize,
        columns: usize,
        page_rows: usize,
        pages: usize,
    ) -> Self {
        assert!(
            page_rows >= 1 && pages >= 1,
            "PagedColumns: a page and a slot at least"
        );
        let n_pages = n.div_ceil(page_rows);
        let cols = (0..columns)
            .map(|_| ColState {
                id: None,
                touched: vec![0u64; n_pages.div_ceil(64)],
                slots: (0..pages)
                    .map(|_| Slot {
                        page: usize::MAX,
                        dirty: false,
                        rows: Vec::new(),
                    })
                    .collect(),
            })
            .collect();
        PagedColumns {
            store,
            n,
            page_rows,
            cols,
            switches: 0,
        }
    }

    /// A cache over columns the caller already created in `store`, one per
    /// id, all of one length (which is `n`): every column has its id from
    /// the start, and `flush_all` hands back exactly `ids`. The columns are
    /// taken as unwritten — every page reads as zero until the cache writes
    /// it — which is what a fresh `Store::create` is.
    ///
    /// Panics if the ids are not all one length.
    pub fn over(store: &'a Store<T>, ids: &[ColId]) -> Self {
        let n = ids.first().map(|&c| store.len(c)).unwrap_or(0);
        Self::over_with_pages(store, ids, PAGE_ROWS.min(n).max(1), PAGES_PER_COLUMN)
    }

    /// [`over`](Self::over) with the page shape chosen.
    pub fn over_with_pages(
        store: &'a Store<T>,
        ids: &[ColId],
        page_rows: usize,
        pages: usize,
    ) -> Self {
        let n = ids.first().map(|&c| store.len(c)).unwrap_or(0);
        for &c in ids {
            assert_eq!(
                store.len(c),
                n,
                "PagedColumns::over: columns of unequal length"
            );
        }
        let mut cache = Self::with_pages(store, n, ids.len(), page_rows, pages);
        for (col, &id) in cache.cols.iter_mut().zip(ids) {
            col.id = Some(id);
        }
        cache
    }

    /// How many columns.
    pub fn columns(&self) -> usize {
        self.cols.len()
    }

    /// Rows per column.
    pub fn len(&self) -> usize {
        self.n
    }

    /// Whether the columns have no rows.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Rows per page.
    pub fn page_rows(&self) -> usize {
        self.page_rows
    }

    /// How many times a page was brought into a slot — the locality figure the
    /// cache is sized by. Minus the distinct pages touched, it is the number of
    /// refetches.
    pub fn page_switches(&self) -> u64 {
        self.switches
    }

    /// Bytes the resident pages hold right now: what the cache costs, which
    /// is a function of the page shape and the column count, not of `n`.
    pub fn resident_bytes(&self) -> u64 {
        self.cols
            .iter()
            .flat_map(|c| c.slots.iter())
            .map(|s| (s.rows.capacity() * T::BYTES) as u64)
            .sum()
    }

    fn rows_of(&self, page: usize) -> usize {
        self.page_rows.min(self.n - page * self.page_rows)
    }

    fn touched(col: &ColState<T>, page: usize) -> bool {
        col.touched[page / 64] >> (page % 64) & 1 == 1
    }

    /// Write slot `s` of column `c` back if it is dirty, creating the store
    /// column on the first write-back.
    fn write_back(&mut self, c: usize, s: usize) -> io::Result<()> {
        let store = self.store;
        let n = self.n;
        let page_rows = self.page_rows;
        let col = &mut self.cols[c];
        let slot = &mut col.slots[s];
        if !slot.dirty {
            return Ok(());
        }
        let id = match col.id {
            Some(id) => id,
            None => {
                let id = store.create(n)?;
                col.id = Some(id);
                id
            }
        };
        store.write(id, slot.page * page_rows, &slot.rows)?;
        slot.dirty = false;
        // Cancellation: the one place a cancel can take effect during witness
        // synthesis, which is not a pass — a page written back is a block fully
        // written, on the issuing thread, with nothing in flight. Without it
        // the synthesis of a k=22 witness was a 4–11 s stretch no cancel could
        // enter (measured).
        pnp_accel_core::execution::checkpoint();
        Ok(())
    }

    /// The slot holding `page` of column `c`, loading it if it must.
    fn slot(&mut self, c: usize, page: usize) -> io::Result<usize> {
        assert!(c < self.cols.len(), "PagedColumns: column {c} out of range");
        if let Some(s) = self.cols[c].slots.iter().position(|s| s.page == page) {
            return Ok(s);
        }
        // An empty slot first, else the lowest resident page (module doc).
        let s = match self.cols[c].slots.iter().position(|s| s.page == usize::MAX) {
            Some(s) => s,
            None => {
                let (s, _) = self.cols[c]
                    .slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.page)
                    .expect("a slot");
                self.write_back(c, s)?;
                s
            }
        };
        let rows = self.rows_of(page);
        let col = &mut self.cols[c];
        let touched = Self::touched(col, page);
        let id = col.id;
        let slot = &mut col.slots[s];
        slot.rows.clear();
        slot.rows.resize(rows, T::zero());
        if touched {
            let id = id.expect("a touched page that is not resident was written back");
            self.store.read(id, page * self.page_rows, &mut slot.rows)?;
        }
        slot.page = page;
        slot.dirty = false;
        self.switches += 1;
        Ok(s)
    }

    /// The cell `(col, row)`; zero if never written.
    pub fn get(&mut self, col: usize, row: usize) -> io::Result<T> {
        assert!(row < self.n, "PagedColumns: row {row} out of range");
        let page = row / self.page_rows;
        let s = self.slot(col, page)?;
        Ok(self.cols[col].slots[s].rows[row % self.page_rows])
    }

    /// Write the cell `(col, row)`.
    pub fn set(&mut self, col: usize, row: usize, value: T) -> io::Result<()> {
        self.update(col, row, |cell| *cell = value)
    }

    /// Read–modify–write the cell `(col, row)`: what resolving a fractional
    /// cell does (`SparseFractions::resolve` multiplies by the inverse).
    pub fn update(&mut self, col: usize, row: usize, f: impl FnOnce(&mut T)) -> io::Result<()> {
        assert!(row < self.n, "PagedColumns: row {row} out of range");
        let page = row / self.page_rows;
        let s = self.slot(col, page)?;
        let c = &mut self.cols[col];
        f(&mut c.slots[s].rows[row % self.page_rows]);
        c.slots[s].dirty = true;
        c.touched[page / 64] |= 1 << (page % 64);
        Ok(())
    }

    /// Write `values` as rows `start..start + values.len()` of `col` — the
    /// `bf + 1` blinding rows drawn after synthesis, or a `fill_from_row`.
    /// A column never assigned gets its store column here, as the resident
    /// one is allocated only now.
    pub fn write_tail(&mut self, col: usize, start: usize, values: &[T]) -> io::Result<()> {
        for (i, v) in values.iter().enumerate() {
            self.set(col, start + i, *v)?;
        }
        Ok(())
    }

    /// Write every dirty page back and hand out the store columns, by
    /// column index: `None` for a column nothing was ever written to (the
    /// resident path allocates that one only now, as zeros — `store.create(n)`
    /// is the same thing). After this the store columns are the columns; the
    /// cache may still be used, and flushed again.
    pub fn flush_all(&mut self) -> io::Result<Vec<Option<ColId>>> {
        for c in 0..self.cols.len() {
            for s in 0..self.cols[c].slots.len() {
                self.write_back(c, s)?;
            }
        }
        Ok(self.cols.iter().map(|c| c.id).collect())
    }

    /// Give up: release every store column the cache holds, writing nothing
    /// back. What a failed synthesis does with the columns its evicted
    /// pages had already reached — so a failed proof leaves the scratch as
    /// it found it. A cache opened [`over`](Self::over) existing columns
    /// releases those too; a caller that wants to keep them should just
    /// drop the cache instead.
    pub fn abandon(self) {
        for c in &self.cols {
            if let Some(id) = c.id {
                self.store.release(id);
            }
        }
    }

    /// The store column of `col`, its dirty pages written back; created
    /// (all zero) if nothing was ever written to it.
    pub fn column(&mut self, col: usize) -> io::Result<ColId> {
        for s in 0..self.cols[col].slots.len() {
            self.write_back(col, s)?;
        }
        match self.cols[col].id {
            Some(id) => Ok(id),
            None => {
                let id = self.store.create(self.n)?;
                self.cols[col].id = Some(id);
                Ok(id)
            }
        }
    }
}
