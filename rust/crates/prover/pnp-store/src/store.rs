//! Typed columns over one blob.
//!
//! Metadata behind a mutex, I/O positional and outside it: a read takes the
//! lock for the three words that locate the column and then reads the device
//! on its own, so rayon's threads read concurrently and the only lock is the
//! one over the layout — the same rule `pnp-workload`'s `FileSpill` kept for
//! the same reason.
//!
//! # Unwritten rows read as zero — the extent, and why not a memset
//!
//! `create` reserves bytes and writes none. Each column carries a **written
//! extent**: every row below it has been written by this column (data, or the
//! zeros a gap fill put there), every row at or above it is answered from
//! memory as `T::zero()` without touching the device. A write past the extent
//! first fills the gap with zeros, under the lock, and then publishes the new
//! extent — so a concurrent reader sees either the old extent (zeros from
//! memory) or the new one (zeros on the device), never the bytes a previous
//! owner of the region left.
//!
//! The alternative is a memset at `create`: `32·n` bytes written per column
//! whether or not it is ever read. A micro-benchmark measured both (a temp file
//! on an NVMe SSD, five runs each, create + write + read back + release per
//! column):
//!
//! | pattern | k | extent | memset | written, extent / memset |
//! | --- | ---: | ---: | ---: | ---: |
//! | sequential | 18 × 8 cols | 13.6 ms (13.1–14.2) | 17.0 ms (16.4–18.2) | 64 / 128 MiB |
//! | sequential | 21 × 4 cols | 62.9 ms (60.9–65.6) | 83.3 ms (82.1–86.5) | 256 / 512 MiB |
//! | paged, shuffled | 18 × 8 cols | 15.1 ms (14.5–16.0) | 17.3 ms (16.9–17.8) | 108 / 128 MiB |
//! | paged, shuffled | 21 × 4 cols | 76.3 ms (74.2–79.8) | 80.8 ms (79.3–81.9) | 494 / 512 MiB |
//!
//! The sequential pattern is every pass: each row written once either way,
//! so the memset is pure overhead — one column volume per column, ~100
//! columns per proof, 100 GiB of writes at k=25 — and the extent costs
//! nothing. The shuffled pattern is the advice page cache alone, where the gap
//! fills approach one column volume as soon as a high page lands, and the two
//! are at parity. So the extent it is.
//!
//! # Reuse: first fit, lowest first, neighbours merged
//!
//! `release` parks `(offset, bytes)` on a free list kept sorted by offset
//! with touching regions merged; `create` takes the **lowest** region that
//! holds the request and leaves the rest of it parked, grows the top region
//! when it reaches the end of the reserved space, and reserves new space
//! only when nothing else fits. An exact-size match with no splitting and no
//! merging serves nearly every column of a proof — nearly every column is `n`
//! rows — but not the lookup sort's runs (5 120 and 3 066 rows at k=13): the
//! two regions they park, adjacent and of the wrong class, are skipped by every
//! `n`-row column after them, the reserved space walks 0.4 MiB past the 22.2
//! MiB live peak at k=13, and a RAM tier the size of that peak
//! ([`TieredBlob`](crate::TieredBlob)) sees 1.4 / 1.2 MiB of the proof reach
//! the disk. With the merge those two regions are one of 327 680 bytes, the
//! next column takes its low 262 144, and the reserved space stays at the peak:
//! 0 bytes of disk I/O at a tier the size of the high-water, on every golden
//! and every deployed key (`tests/tiered.rs`,
//! `pnp-prover/tests/tiered_goldens.rs`). Nothing about a column's bytes
//! depends on where it sits, so this moves no proof byte. Allocations are
//! rounded up to [`COLUMN_ALIGN`], which makes `n−1` and `n` rows the same size
//! class and keeps every column on its own sealed chunks
//! ([`SealedBlob`](crate::SealedBlob) rewrites a chunk to write into it, and
//! two columns sharing one would serialise on it).
//!
//! Column ids are never reused: a released slot stays empty. That is what
//! lets the multi-open compare polynomials by `ColId` without a stale handle
//! ever aliasing a new column.
//!
//! # Row buffers are lent, not allocated per call
//!
//! A pass holds one block or one window, and a proof runs thousands of
//! passes. Allocating the block afresh in each — the obvious `vec![zero;
//! block]` at the top of every pass — is a pattern measured to fail under
//! dlmalloc: a freed 128 MiB chunk gets a few bytes carved off it by the next
//! small allocation, the next 128 MiB request no longer fits and the heap grows
//! instead, and under a hard memory limit (`maxPages`, a cgroup) that is the proof's
//! death by fragmentation rather than by size. Natively it is an
//! `mmap`/`munmap` and a full page-fault of the block per call. So the store
//! keeps a small pool of row buffers ([`take_buf`](Store::take_buf),
//! [`give_buf`](Store::give_buf)) and of the byte stages its own reads and
//! writes go through: a pass takes what it needs and gives it back, and the
//! second pass of a phase pays nothing. The prover empties the pool at each
//! phase boundary ([`drain_buffers`](Store::drain_buffers)) — a phase's buffers
//! are allocated once per phase, which is what a host with a fixed memory
//! ceiling needs — and when the proof ends, so a host's persistent scratch
//! holds nothing between proofs.

use std::io;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::blob::IoSplit;
use crate::{Blob, Element};

/// Column allocations are rounded up to this many bytes — one sealed chunk.
pub const COLUMN_ALIGN: u64 = crate::sealed::CHUNK as u64;

/// Staging for encode/decode, so a block read does not need a second copy of
/// the block in bytes: rows move through the device in slices of this many
/// bytes, whatever the block size.
const STAGE_BYTES: usize = 1 << 20;

/// Row buffers the pool keeps at most; past it a returned buffer is dropped.
/// The numerator's window lends one band per classified column — 72 on the
/// production shape — and they all come back at once.
const POOL_BUFFERS: usize = 512;

/// Byte stages the pool keeps at most: one per thread that reads
/// concurrently, and a proof's passes read on one.
const POOL_STAGES: usize = 16;

/// A column handle. Compared by id; never reused by the store that issued it.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct ColId(u32);

impl ColId {
    /// The id as a number, for a host that carries it across a boundary.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The handle with raw value `raw` — the inverse of [`raw`](Self::raw),
    /// for a host that kept a store's ids across a process boundary (the key
    /// index head) and reopens the store with [`Store::open`]. A number, not a
    /// proof of anything: an id the layout does not list is a released slot,
    /// and [`Store::len`] panics on it as on any released id.
    pub const fn from_raw(raw: u32) -> Self {
        ColId(raw)
    }
}

struct Col {
    /// Byte offset on the blob.
    off: u64,
    /// Rows.
    len: usize,
    /// Rows `< extent` are on the device; rows `>= extent` read as zero.
    extent: usize,
    /// Bytes reserved, aligned.
    bytes: u64,
}

struct Meta {
    /// Indexed by `ColId`; `None` once released.
    cols: Vec<Option<Col>>,
    /// Parked `(offset, bytes)` regions, sorted by offset, none adjacent.
    free: Vec<(u64, u64)>,
    /// Bytes ever reserved on the blob — the device's footprint.
    end: u64,
    /// Bytes held by live columns, and the most that has been.
    live: u64,
    high: u64,
}

/// Where one column sits on the blob: what [`Store::layout`] hands out and
/// [`Store::open`] takes back, so a store over a **persistent** blob — the
/// key index, reused across proofs — can be reopened with the same ids by the
/// next process. Kept beside the blob by whoever owns it; the store does not
/// write it anywhere.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ColumnLayout {
    /// The id the column had, and has again after `open`.
    pub id: ColId,
    /// Byte offset on the blob.
    pub off: u64,
    /// Rows.
    pub len: usize,
    /// Rows written; the rest read as zero.
    pub extent: usize,
}

impl ColumnLayout {
    /// A layout row from the four numbers a host persisted — the shape of
    /// every key-index head so far (`(id, off, len, extent)` per column).
    pub const fn from_raw(id: u32, off: u64, len: usize, extent: usize) -> Self {
        ColumnLayout {
            id: ColId::from_raw(id),
            off,
            len,
            extent,
        }
    }

    /// The four numbers to persist: `(id, off, len, extent)`.
    pub const fn to_raw(self) -> (u32, u64, usize, usize) {
        (self.id.0, self.off, self.len, self.extent)
    }
}

/// The lent buffers: rows for the passes, bytes for the store's own staging.
struct Pool<T> {
    bufs: Vec<Vec<T>>,
    stages: Vec<Vec<u8>>,
}

/// Typed columns over one blob.
pub struct Store<T: Element> {
    blob: Box<dyn Blob>,
    meta: Mutex<Meta>,
    pool: Mutex<Pool<T>>,
    read: AtomicU64,
    written: AtomicU64,
    /// Bands a window pass read with the reach carried
    /// ([`for_each_window_carried`](crate::for_each_window_carried)).
    carried: AtomicU64,
    /// Bands a window pass read from a column in strips
    /// ([`for_each_window_layout`](crate::for_each_window_layout)).
    strips: AtomicU64,
    /// Bands a window pass read from a column in tiles of the window
    /// ([`Store::tile_bands`]).
    tiles: AtomicU64,
    /// Bands read beside others of their window ([`Store::side_bands`]).
    side: AtomicU64,
    /// Whether this store's I/O feeds the proof's progress counter
    /// (`pnp_accel_core::progress::add_bytes`): the prover turns it on for
    /// its scratch store and off again when it returns, so `bytes_done` is the
    /// scratch's traffic and nothing else's.
    progress: AtomicBool,
    /// Whether the primer is on ([`set_prime`](Self::set_prime)), and
    /// whether this store primes the blob itself (the blob has no primer
    /// of its own).
    prime: AtomicBool,
    prime_here: AtomicBool,
    /// Where this store's last read of the blob ended while it primes it
    /// (`u64::MAX`: none since the primer went on).
    read_end: AtomicU64,
    _marker: PhantomData<T>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("pnp-store: {what}"))
}

impl<T: Element> Store<T> {
    /// A store over `blob`, which it owns from here on. The blob's existing
    /// bytes are neither read nor kept: the store lays out from zero.
    pub fn new(blob: Box<dyn Blob>) -> Self {
        Store {
            blob,
            meta: Mutex::new(Meta {
                cols: Vec::new(),
                free: Vec::new(),
                end: 0,
                live: 0,
                high: 0,
            }),
            pool: Mutex::new(Pool {
                bufs: Vec::new(),
                stages: Vec::new(),
            }),
            read: AtomicU64::new(0),
            written: AtomicU64::new(0),
            carried: AtomicU64::new(0),
            strips: AtomicU64::new(0),
            tiles: AtomicU64::new(0),
            side: AtomicU64::new(0),
            progress: AtomicBool::new(false),
            prime: AtomicBool::new(false),
            prime_here: AtomicBool::new(false),
            read_end: AtomicU64::new(u64::MAX),
            _marker: PhantomData,
        }
    }

    /// Prime the device's read-ahead before this store's reads that do
    /// not continue the previous one ([`Blob::prime`]): the window pass's
    /// switch, on around its loop and off again, and off by default. A
    /// blob with a primer of its own ([`Blob::set_priming`], a sealed blob:
    /// on the calling thread only) primes its device at the device's offsets;
    /// for any other this store primes the blob before each such read —
    /// a read of a column ([`read`](Self::read), and so
    /// [`read_wrapped`](Self::read_wrapped)'s parts) or each run of a
    /// [`read_runs`](Self::read_runs), which then reads its runs one by
    /// one. Never at offset 0, which nothing precedes. What a primer reads
    /// is the blob's and is thrown away: no byte this store returns
    /// changes, and none is counted in [`io_bytes`](Self::io_bytes).
    pub fn set_prime(&self, on: bool) {
        let by_blob = self.blob.set_priming(on);
        self.read_end.store(u64::MAX, Ordering::Relaxed);
        self.prime.store(on, Ordering::Relaxed);
        self.prime_here.store(on && !by_blob, Ordering::Relaxed);
    }

    /// Whether [`set_prime`](Self::set_prime) is on.
    pub fn primes(&self) -> bool {
        self.prime.load(Ordering::Relaxed)
    }

    /// Whether a prime of this store can reach a device ([`Blob::has_primer`]):
    /// where it cannot, [`set_prime`](Self::set_prime) changes no read.
    pub fn has_primer(&self) -> bool {
        self.blob.has_primer()
    }

    /// Before a read of `bytes` at `off` of the blob: prime it there when
    /// this store primes it and the read does not continue the last one.
    #[inline]
    fn before_read(&self, off: u64, bytes: usize) {
        if self.prime_here.load(Ordering::Relaxed) {
            let last = self.read_end.swap(off + bytes as u64, Ordering::Relaxed);
            if last != off && off != 0 {
                self.blob.prime(off);
            }
        }
    }

    /// Whether the bytes this store moves are reported as the running
    /// proof's progress. Off by default; `prove_paged` turns it on for the
    /// scratch store it is given, for the duration of the proof. One relaxed
    /// add per staged chunk when on, one relaxed load when off.
    pub fn report_progress(&self, on: bool) {
        self.progress.store(on, Ordering::Relaxed);
    }

    /// Whether [`report_progress`](Self::report_progress) is on.
    pub fn reports_progress(&self) -> bool {
        self.progress.load(Ordering::Relaxed)
    }

    #[inline]
    fn progress_bytes(&self, n: usize) {
        if self.progress.load(Ordering::Relaxed) {
            pnp_accel_core::progress::add_bytes(n as u64);
        }
    }

    /// A store over `blob` laid out as `layout` says: the columns it lists
    /// are live under their old ids, nothing is parked, and new columns go
    /// after the last one. Slots below the highest id that the layout does
    /// not mention are released ids and stay so.
    pub fn open(blob: Box<dyn Blob>, layout: &[ColumnLayout]) -> io::Result<Self> {
        let store = Self::new(blob);
        {
            let mut m = store.lock();
            for l in layout {
                let bytes = Self::bytes_for(l.len)?;
                if l.extent > l.len || l.off % COLUMN_ALIGN != 0 {
                    return Err(invalid("layout: column out of shape"));
                }
                let slot = l.id.0 as usize;
                if m.cols.len() <= slot {
                    m.cols.resize_with(slot + 1, || None);
                }
                if m.cols[slot].is_some() {
                    return Err(invalid("layout: duplicate column id"));
                }
                let end = l
                    .off
                    .checked_add(bytes)
                    .ok_or_else(|| invalid("layout: offset overflow"))?;
                m.cols[slot] = Some(Col {
                    off: l.off,
                    len: l.len,
                    extent: l.extent,
                    bytes,
                });
                m.end = m.end.max(end);
                m.live += bytes;
            }
            m.high = m.live;
        }
        Ok(store)
    }

    /// The live columns, in id order — enough to [`open`](Self::open) the
    /// same blob again.
    pub fn layout(&self) -> Vec<ColumnLayout> {
        let m = self.lock();
        m.cols
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                c.as_ref().map(|c| ColumnLayout {
                    id: ColId(i as u32),
                    off: c.off,
                    len: c.len,
                    extent: c.extent,
                })
            })
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Meta> {
        self.meta.lock().expect("pnp-store: layout lock")
    }

    fn bytes_for(len: usize) -> io::Result<u64> {
        let raw = (len as u64)
            .checked_mul(T::BYTES as u64)
            .ok_or_else(|| invalid("column too long"))?;
        raw.checked_add(COLUMN_ALIGN - 1)
            .map(|b| b / COLUMN_ALIGN * COLUMN_ALIGN)
            .ok_or_else(|| invalid("column too long"))
    }

    /// A column of `len` rows, every one of which reads as `T::zero()` until
    /// it is written. Costs nothing on the blob.
    pub fn create(&self, len: usize) -> io::Result<ColId> {
        let bytes = Self::bytes_for(len)?;
        let mut m = self.lock();
        let off = Self::reserve(&mut m, bytes)?;
        let id = u32::try_from(m.cols.len()).map_err(|_| invalid("too many columns"))?;
        m.cols.push(Some(Col {
            off,
            len,
            extent: 0,
            bytes,
        }));
        m.live += bytes;
        m.high = m.high.max(m.live);
        Ok(ColId(id))
    }

    /// A column holding `rows`.
    pub fn create_from(&self, rows: &[T]) -> io::Result<ColId> {
        let c = self.create(rows.len())?;
        self.write(c, 0, rows)?;
        Ok(c)
    }

    /// Rows in column `c`. Panics on a released column: that is a bug in the
    /// caller, not a condition to report.
    pub fn len(&self, c: ColId) -> usize {
        self.lock().cols[c.0 as usize]
            .as_ref()
            .unwrap_or_else(|| panic!("pnp-store: len of released column {}", c.0))
            .len
    }

    /// `(offset, len, extent)` of a live column.
    fn locate(m: &Meta, c: ColId) -> io::Result<(u64, usize, usize)> {
        m.cols
            .get(c.0 as usize)
            .and_then(|s| s.as_ref())
            .map(|col| (col.off, col.len, col.extent))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("pnp-store: column {} released", c.0),
                )
            })
    }

    /// Fill `into` with rows `row..row + into.len()` of `c`.
    pub fn read(&self, c: ColId, row: usize, into: &mut [T]) -> io::Result<()> {
        let (off, len, extent) = Self::locate(&self.lock(), c)?;
        row.checked_add(into.len())
            .filter(|e| *e <= len)
            .ok_or_else(|| invalid("read past the column"))?;
        let on_device = extent.saturating_sub(row).min(into.len());
        self.read_rows(off + row as u64 * T::BYTES as u64, &mut into[..on_device])?;
        for x in &mut into[on_device..] {
            *x = T::zero();
        }
        Ok(())
    }

    /// Fill each `(row, into)` of `runs` with rows `row..row + into.len()`
    /// of `c`, as [`read`](Self::read) of each would, in one call of the
    /// blob ([`Blob::read_segments`]): a sealed blob pipelines the runs as
    /// it pipelines the spans of one read. A type that is not its own
    /// encoding reads them one by one.
    pub fn read_runs(&self, c: ColId, runs: &mut [(usize, &mut [T])]) -> io::Result<()> {
        let (off, len, extent) = Self::locate(&self.lock(), c)?;
        for (row, into) in runs.iter() {
            row.checked_add(into.len())
                .filter(|e| *e <= len)
                .ok_or_else(|| invalid("read past the column"))?;
        }
        if T::as_raw_bytes_mut(&mut []).is_none() {
            for (row, into) in runs.iter_mut() {
                self.read(c, *row, into)?;
            }
            return Ok(());
        }
        let mut segs: Vec<(u64, &mut [u8])> = Vec::with_capacity(runs.len());
        let mut bytes = 0usize;
        for (row, into) in runs.iter_mut() {
            let on_device = extent.saturating_sub(*row).min(into.len());
            let (dev, zero) = into.split_at_mut(on_device);
            for x in zero {
                *x = T::zero();
            }
            if let Some(b) = T::as_raw_bytes_mut(dev).filter(|b| !b.is_empty()) {
                bytes += b.len();
                segs.push((off + *row as u64 * T::BYTES as u64, b));
            }
        }
        if segs.is_empty() {
            return Ok(());
        }
        if self.prime_here.load(Ordering::Relaxed) {
            // A prime belongs just before its read: the runs one by one.
            for (off, into) in segs.iter_mut() {
                self.before_read(*off, into.len());
                self.blob.read_at(*off, into)?;
            }
        } else {
            self.blob.read_segments(&mut segs)?;
        }
        self.read.fetch_add(bytes as u64, Ordering::Relaxed);
        self.progress_bytes(bytes);
        Ok(())
    }

    /// Fill `into` with rows `start, start + 1, …` of `c` **modulo its
    /// length**: past the end it continues from row 0, and if `into` is longer
    /// than the column it goes round again. What a wrapped band needs, and
    /// what a rotation of `−(bf + 1)` at row 0 reads.
    pub fn read_wrapped(&self, c: ColId, start: usize, into: &mut [T]) -> io::Result<()> {
        let n = self.len(c);
        if into.is_empty() {
            return Ok(());
        }
        if n == 0 {
            return Err(invalid("wrapped read of an empty column"));
        }
        let mut pos = 0;
        while pos < into.len() {
            let r = (start + pos) % n;
            let take = (n - r).min(into.len() - pos);
            self.read(c, r, &mut into[pos..pos + take])?;
            pos += take;
        }
        Ok(())
    }

    /// Say that rows `row..row + rows` of `c` are read next
    /// ([`Blob::advise`]): a blob that reads ahead opens them, any other
    /// ignores it. Rows at or past the written extent are not on the device
    /// and not announced; a released column announces nothing. Never an
    /// error.
    pub fn advise(&self, c: ColId, row: usize, rows: usize) {
        let mut ranges = Vec::with_capacity(1);
        self.advise_into(c, row, rows, &mut ranges);
        if !ranges.is_empty() {
            self.blob.advise(&ranges);
        }
    }

    /// [`advise`](Self::advise) for a wrapped read
    /// ([`read_wrapped`](Self::read_wrapped)): the same segments, in the
    /// order that read takes them, in one hint.
    pub fn advise_wrapped(&self, c: ColId, start: usize, rows: usize) {
        let Ok((_, n, _)) = Self::locate(&self.lock(), c) else {
            return;
        };
        if n == 0 || rows == 0 {
            return;
        }
        let mut ranges = Vec::with_capacity(2);
        let mut pos = 0;
        while pos < rows {
            let r = (start + pos) % n;
            let take = (n - r).min(rows - pos);
            self.advise_into(c, r, take, &mut ranges);
            pos += take;
        }
        if !ranges.is_empty() {
            self.blob.advise(&ranges);
        }
    }

    /// [`advise`](Self::advise) for several reads of `c`, `(row, rows)`
    /// each, in the order they are made, in one hint.
    pub fn advise_runs(&self, c: ColId, runs: &[(usize, usize)]) {
        let mut ranges = Vec::with_capacity(runs.len());
        for &(row, rows) in runs {
            self.advise_into(c, row, rows, &mut ranges);
        }
        if !ranges.is_empty() {
            self.blob.advise(&ranges);
        }
    }

    /// Rows per unit the blob reads whole ([`Blob::whole_bytes`]): a read
    /// of a column whose first and last rows are multiples of this is whole
    /// units on the device, because every column starts on [`COLUMN_ALIGN`].
    /// 1 when the blob has no unit, or one that does not divide the
    /// alignment.
    pub fn whole_rows(&self) -> usize {
        let unit = self.blob.whole_bytes().max(1);
        if !(COLUMN_ALIGN as usize).is_multiple_of(unit) {
            return 1;
        }
        let (mut a, mut b) = (unit, T::BYTES);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        unit / a
    }

    /// The device bytes of rows `row..row + rows` of `c` that a read would
    /// touch, appended to `ranges`: what is under the extent, as `read`
    /// reads it.
    fn advise_into(&self, c: ColId, row: usize, rows: usize, ranges: &mut Vec<(u64, u64)>) {
        let Ok((off, len, extent)) = Self::locate(&self.lock(), c) else {
            return;
        };
        if row >= len {
            return;
        }
        let on_device = extent.saturating_sub(row).min(rows.min(len - row));
        if on_device != 0 {
            ranges.push((
                off + row as u64 * T::BYTES as u64,
                on_device as u64 * T::BYTES as u64,
            ));
        }
    }

    /// Write `from` as rows `row..row + from.len()` of `c`.
    pub fn write(&self, c: ColId, row: usize, from: &[T]) -> io::Result<()> {
        let off = {
            let mut m = self.lock();
            let (off, len, extent) = Self::locate(&m, c)?;
            let end = row
                .checked_add(from.len())
                .filter(|e| *e <= len)
                .ok_or_else(|| invalid("write past the column"))?;
            if from.is_empty() {
                return Ok(());
            }
            if row > extent {
                // The gap, under the lock: see the module doc for the ordering.
                self.fill_zero(off + extent as u64 * T::BYTES as u64, row - extent)?;
            }
            let col = m.cols[c.0 as usize].as_mut().expect("located above");
            col.extent = col.extent.max(end);
            off
        };
        self.write_rows(off + row as u64 * T::BYTES as u64, from)
    }

    /// The caller will write every row of `c` before any of it is read: its
    /// written extent moves to its length now, with no gap fill, so that
    /// rows written out of order cost no zeros. What the four-step's first
    /// pass does with its spare in block order (`pnp-domain`'s four-step
    /// with tiles): every row of the spare is written by
    /// that pass, and the block pass reads it only after. A row read before
    /// it is written would be whatever the region held - the reason the
    /// extent exists - so nothing else may call this.
    pub fn cover(&self, c: ColId) -> io::Result<()> {
        let mut m = self.lock();
        let (_, len, _) = Self::locate(&m, c)?;
        let col = m.cols[c.0 as usize].as_mut().expect("located above");
        col.extent = len;
        Ok(())
    }

    /// Give the column's bytes back for reuse. Panics on a double release:
    /// two live columns over one region is the bug it would become.
    pub fn release(&self, c: ColId) {
        let mut m = self.lock();
        let col = m.cols[c.0 as usize]
            .take()
            .unwrap_or_else(|| panic!("pnp-store: column {} released twice", c.0));
        m.live -= col.bytes;
        Self::park(&mut m, col.off, col.bytes);
    }

    /// The lowest parked region that holds `bytes`, split if it is larger;
    /// else the top region if it touches the end of the reserved space,
    /// grown; else new space at the end. The module doc says why lowest.
    fn reserve(m: &mut Meta, bytes: u64) -> io::Result<u64> {
        if let Some(i) = m.free.iter().position(|&(_, b)| b >= bytes) {
            let (off, b) = m.free[i];
            if b == bytes {
                m.free.remove(i);
            } else {
                m.free[i] = (off + bytes, b - bytes);
            }
            return Ok(off);
        }
        let off = match m.free.last() {
            Some(&(off, b)) if off + b == m.end => {
                m.free.pop();
                off
            }
            _ => m.end,
        };
        m.end = off
            .checked_add(bytes)
            .ok_or_else(|| invalid("blob offset overflow"))?;
        Ok(off)
    }

    /// Park `(off, bytes)`, merged with the parked regions it touches; the
    /// list stays sorted by offset with no two regions adjacent.
    fn park(m: &mut Meta, off: u64, bytes: u64) {
        let i = m.free.partition_point(|&(o, _)| o < off);
        let mut off = off;
        let mut bytes = bytes;
        if i < m.free.len() && off + bytes == m.free[i].0 {
            bytes += m.free.remove(i).1;
        }
        if i > 0 && m.free[i - 1].0 + m.free[i - 1].1 == off {
            let (o, b) = m.free.remove(i - 1);
            off = o;
            bytes += b;
            m.free.insert(i - 1, (off, bytes));
        } else {
            m.free.insert(i, (off, bytes));
        }
    }

    /// The whole column. Tests and small-`k` paths only: this is the
    /// allocation the paged prover exists to avoid.
    pub fn to_vec(&self, c: ColId) -> io::Result<Vec<T>> {
        let mut v = vec![T::zero(); self.len(c)];
        self.read(c, 0, &mut v)?;
        Ok(v)
    }

    /// Bytes held by live columns now.
    pub fn bytes(&self) -> u64 {
        self.lock().live
    }

    /// The most [`bytes`](Self::bytes) has been: the scratch peak the
    /// admission model forecasts.
    pub fn high_water(&self) -> u64 {
        self.lock().high
    }

    /// Bytes ever reserved on the blob — what the device actually holds,
    /// parked regions included. At least `high_water`; more when exact-size
    /// reuse left a parked region no later column matched.
    pub fn reserved(&self) -> u64 {
        self.lock().end
    }

    /// Bytes moved through the blob so far: `(read, written)`, gap fills
    /// counted as written, zero rows answered from memory not counted at all.
    pub fn io_bytes(&self) -> (u64, u64) {
        (
            self.read.load(Ordering::Relaxed),
            self.written.load(Ordering::Relaxed),
        )
    }

    /// Bands of this store's columns that a window pass read with the
    /// reach carried from the window before
    /// ([`for_each_window_carried`](crate::for_each_window_carried)), so far:
    /// what a test reads to know the pass took that path.
    pub fn carried_bands(&self) -> u64 {
        self.carried.load(Ordering::Relaxed)
    }

    pub(crate) fn note_carried(&self) {
        self.carried.fetch_add(1, Ordering::Relaxed);
    }

    /// Bands of this store's columns that a window pass read from the
    /// four-step's strips ([`ColLayout::Strips`](crate::ColLayout)), so far:
    /// what a test reads to know a proof took that path.
    pub fn strip_bands(&self) -> u64 {
        self.strips.load(Ordering::Relaxed)
    }

    pub(crate) fn note_strips(&self) {
        self.strips.fetch_add(1, Ordering::Relaxed);
    }

    /// Bands of this store's columns that a window pass read from tiles of
    /// its window ([`ColLayout::Tiles`](crate::ColLayout)), so far: what a
    /// test and the stage trace read to know a proof took that path.
    pub fn tile_bands(&self) -> u64 {
        self.tiles.load(Ordering::Relaxed)
    }

    pub(crate) fn note_tiles(&self) {
        self.tiles.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether this store's blob takes reads from any thread
    /// ([`Blob::any_thread`]): what a window pass asks of every store it
    /// reads before it reads a window's bands side by side.
    pub fn reads_anywhere(&self) -> bool {
        self.blob.any_thread()
    }

    /// Bands of this store's columns that a window pass read beside other
    /// bands of the same window, on the pool
    /// ([`window_layout_pipeline`](crate::pass::window_layout_pipeline)), so
    /// far: what a test, or a rig's trace, reads to know a pass took that
    /// path.
    pub fn side_bands(&self) -> u64 {
        self.side.load(Ordering::Relaxed)
    }

    pub(crate) fn note_side(&self) {
        self.side.fetch_add(1, Ordering::Relaxed);
    }

    /// How [`io_bytes`](Self::io_bytes) split between RAM and the device,
    /// as the blob reports it ([`Blob::io_split`]): `None` when the blob
    /// does not say. Over a [`TieredBlob`](crate::TieredBlob) the disk
    /// half is what the tier could not hold.
    pub fn io_split(&self) -> Option<IoSplit> {
        self.blob.io_split()
    }

    /// `(read, written)` on the device under the store — the disk I/O of a
    /// proof, which a RAM tier the size of the scratch brings to `(0, 0)`.
    /// `None` when the blob does not report a split.
    pub fn io_bytes_disk(&self) -> Option<(u64, u64)> {
        self.blob.io_split().map(|s| s.disk())
    }

    /// Push written bytes to the device.
    pub fn flush(&self) -> io::Result<()> {
        self.blob.flush()
    }

    // ------------------------------------------------------------- the pool

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool<T>> {
        self.pool.lock().expect("pnp-store: buffer pool lock")
    }

    /// A row buffer of exactly `len` rows, every one `T::zero()`: the
    /// pooled buffer of the smallest capacity that holds it, or a fresh
    /// one. Give it back with [`give_buf`](Store::give_buf) when the pass is
    /// done (the module doc says why a pass does not simply allocate).
    pub fn take_buf(&self, len: usize) -> Vec<T> {
        let mut v = {
            let mut p = self.pool();
            let best = p
                .bufs
                .iter()
                .enumerate()
                .filter(|(_, b)| b.capacity() >= len)
                .min_by_key(|(_, b)| b.capacity())
                .map(|(i, _)| i);
            match best {
                Some(i) => p.bufs.swap_remove(i),
                None => Vec::with_capacity(len),
            }
        };
        v.clear();
        v.resize(len, T::zero());
        v
    }

    /// Return a buffer taken with [`take_buf`](Store::take_buf) — or any
    /// `Vec<T>` a pass no longer needs — for the next pass to reuse. Its
    /// contents are discarded; past the pool's size it is dropped.
    pub fn give_buf(&self, mut v: Vec<T>) {
        if v.capacity() == 0 {
            return;
        }
        v.clear();
        let mut p = self.pool();
        if p.bufs.len() < POOL_BUFFERS {
            p.bufs.push(v);
        }
    }

    /// Free every pooled buffer and stage. The prover calls this at each
    /// phase boundary — the next phase's blocks are another size — and when
    /// the proof is done.
    pub fn drain_buffers(&self) {
        let mut p = self.pool();
        p.bufs = Vec::new();
        p.stages = Vec::new();
    }

    /// Bytes the pool holds now, rows and stages together.
    pub fn pooled_bytes(&self) -> u64 {
        let p = self.pool();
        p.bufs
            .iter()
            .map(|b| b.capacity() as u64 * T::BYTES as u64)
            .sum::<u64>()
            + p.stages.iter().map(|s| s.capacity() as u64).sum::<u64>()
    }

    fn take_stage(&self, bytes: usize) -> Vec<u8> {
        let mut v = self.pool().stages.pop().unwrap_or_default();
        v.clear();
        v.resize(bytes, 0);
        v
    }

    fn give_stage(&self, v: Vec<u8>) {
        let mut p = self.pool();
        if p.stages.len() < POOL_STAGES {
            p.stages.push(v);
        }
    }

    // ------------------------------------------------------------- staging

    fn stage_rows() -> usize {
        (STAGE_BYTES / T::BYTES).max(1)
    }

    fn read_rows(&self, mut off: u64, into: &mut [T]) -> io::Result<()> {
        if into.is_empty() {
            return Ok(());
        }
        // The slice is its own encoding (`Element::as_raw_bytes_mut`, `Fq`):
        // one read of the blob straight into it, the same bytes the stage
        // would have decoded one element at a time.
        if let Some(bytes) = T::as_raw_bytes_mut(into) {
            self.before_read(off, bytes.len());
            self.blob.read_at(off, bytes)?;
            self.read.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            self.progress_bytes(bytes.len());
            return Ok(());
        }
        let mut stage = self.take_stage(Self::stage_rows().min(into.len()) * T::BYTES);
        let r = (|| {
            for rows in into.chunks_mut(Self::stage_rows()) {
                let bytes = &mut stage[..rows.len() * T::BYTES];
                self.before_read(off, bytes.len());
                self.blob.read_at(off, bytes)?;
                self.read.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                self.progress_bytes(bytes.len());
                for (i, x) in rows.iter_mut().enumerate() {
                    *x = T::decode(&bytes[i * T::BYTES..(i + 1) * T::BYTES]);
                }
                off += bytes.len() as u64;
            }
            Ok(())
        })();
        self.give_stage(stage);
        r
    }

    fn write_rows(&self, mut off: u64, from: &[T]) -> io::Result<()> {
        if from.is_empty() {
            return Ok(());
        }
        // The slice is its own encoding: one write of the blob from it.
        if let Some(bytes) = T::as_raw_bytes(from) {
            self.blob.write_at(off, bytes)?;
            self.written
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            self.progress_bytes(bytes.len());
            return Ok(());
        }
        let mut stage = self.take_stage(Self::stage_rows().min(from.len()) * T::BYTES);
        let r = (|| {
            for rows in from.chunks(Self::stage_rows()) {
                let bytes = &mut stage[..rows.len() * T::BYTES];
                for (i, x) in rows.iter().enumerate() {
                    x.encode(&mut bytes[i * T::BYTES..(i + 1) * T::BYTES]);
                }
                self.blob.write_at(off, bytes)?;
                self.written
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                self.progress_bytes(bytes.len());
                off += bytes.len() as u64;
            }
            Ok(())
        })();
        self.give_stage(stage);
        r
    }

    /// `rows` encoded zeros from `off`. `T::zero()` encoded, not zero bytes:
    /// the group's identity is not all zeros.
    fn fill_zero(&self, mut off: u64, rows: usize) -> io::Result<()> {
        let per = Self::stage_rows().min(rows);
        let mut stage = self.take_stage(per * T::BYTES);
        for i in 0..per {
            T::zero().encode(&mut stage[i * T::BYTES..(i + 1) * T::BYTES]);
        }
        let r = (|| {
            let mut left = rows;
            while left > 0 {
                let take = left.min(per);
                let bytes = &stage[..take * T::BYTES];
                self.blob.write_at(off, bytes)?;
                self.written
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                self.progress_bytes(bytes.len());
                off += bytes.len() as u64;
                left -= take;
            }
            Ok(())
        })();
        self.give_stage(stage);
        r
    }
}
