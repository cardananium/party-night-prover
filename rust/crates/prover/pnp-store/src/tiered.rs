//! RAM first, disk after — the tiered store.
//!
//! The paged prover streams every column through a blob, and the hosts hand it a
//! file (or OPFS) whatever the device has: at k=15 the whole 101 MiB of scratch
//! round-trips the disk on a phone with a gigabyte to spare. A [`TieredBlob`]
//! puts the first `ram_cap` bytes of the blob's address space in memory and the
//! rest on the blob beneath — so a store whose columns all fit under `ram_cap`
//! never touches the device, and one that does not spills only what is beyond
//! the cap. The prover is unchanged: it holds `ColId`s and reads blocks;
//! where the bytes live is the blob's business.
//!
//! # Why the *low* bytes, and why this works for the store
//!
//! `Store::create` takes the **lowest** parked region that holds the column
//! and merges neighbours on release (`store.rs` §"Reuse"), so the
//! short-lived columns a proof creates and releases keep landing in the
//! same low regions and the reserved space never walks past the live peak:
//! a RAM tier the size of the scratch high-water holds every column the
//! proof ever has live — measured as 0 bytes of disk I/O on every golden
//! and every deployed key (`tests/tiered.rs`,
//! `pnp-prover/tests/tiered_goldens.rs`, `pnp-conformance/tests/tiered.rs`).
//! A tier smaller than that holds the low part of the live set; whatever
//! lands above the cap goes to the device at `off − ram_cap`, exactly as the
//! blob beneath would have held it at `off`.
//!
//! # What is resident
//!
//! The RAM tier is a table of 1 MiB chunks ([`TIER_CHUNK`]), allocated on
//! first write and dropped when a `set_len` cuts below them: the resident
//! bytes are what has been written, rounded up to the chunk, and never more
//! than `ram_cap` — a cap, not an allocation, so a host may set it to the
//! scratch *estimate* (`Budget::split`: 112 MiB against a measured 101 on
//! zswap/spend at k=15) and pay only for what the proof uses. A chunk never
//! written reads as
//! zeros without being allocated, like the store's own never-written rows.
//! Each chunk has its own lock, so rayon's readers on distinct chunks do
//! not wait on one another and a reader never sees a chunk half-copied.
//!
//! # Counting
//!
//! Bytes are counted per tier ([`Blob::io_split`]): a proof whose split
//! reports `disk_read == disk_written == 0` did its scratch entirely in
//! memory, and that is a number a measurement can print rather than a
//! claim. The device's own counters (a [`FileBlob`](crate::FileBlob) counts
//! too) are the same bytes seen from below, tag bytes included when a
//! [`SealedBlob`](crate::SealedBlob) sits between.
//!
//! # Composition with the sealed blob
//!
//! `TieredBlob<SealedBlob<FileBlob>>`, in that order: the tier above holds
//! plaintext in memory — sealing protects what reaches the device, not process
//! memory — and everything the tier passes down is sealed before it reaches the
//! file. The other order would seal the RAM tier for nothing and leave the file
//! plaintext.
//!
//! # The resumable tier
//!
//! A RAM tier is what a process death loses: everything under the cap was
//! never on the device. A tier opened with [`TieredBlob::write_through`]
//! maps the **whole** address space onto the blob beneath at the same
//! offsets and keeps the first `ram_cap` bytes as a write-back cache of it
//! — a chunk is loaded from the device on its first read or partial write,
//! marked dirty by a write, and written to the device by
//! [`flush_tier`](TieredBlob::flush_tier) (what `flush` does first) or by
//! [`flush_tier_for`](TieredBlob::flush_tier_for), which the prover calls
//! at every checkpoint before the record is written. The dirty bits are
//! per [`DIRTY_UNIT`] — one sealed chunk, 64 KiB — not per tier chunk, and
//! the flush writes only the dirty units: a column the last record
//! vouched for (chunk-aligned, never written again under a session) must
//! not be re-sealed by the flush of a neighbour that shares its megabyte,
//! because a re-seal advances the chunk's generation past the one the
//! record holds, and a process death between that flush and the next
//! record's write would leave the record refusing its own column ("stale
//! or tampered"). Measured before this: 3 of 17 real kills of dust/spend
//! at k=13 (four 256 KiB columns to a tier chunk) could not resume.
//!
//! The record vouches for the columns the resumed proof will read and no
//! others (a column of the interrupted phase, a released region, reads as never
//! sealed after a resume), so those are the only dirty units a checkpoint has
//! to put on the device: `flush_tier_for` takes the record's live ranges and
//! writes the dirty units under them, and a unit of a column the record does
//! not name stays dirty in the tier — to go down with the first record that
//! names its column, or never, when the column is released first. Flushing the
//! whole tier at every record was the measured cost of being resumable when
//! nothing kills the proof: +14 % at k=18 (the 1 GiB tier written down over 31
//! records), +43 % at k=20; the live-only flush has not been measured. After a
//! reopen (`write_through` over a blob that already holds bytes: it is **not**
//! truncated) the tier is empty and fills from the device as the resumed proof
//! reads. The default tier is unchanged: it truncates, maps the remainder at
//! `off − ram_cap`, and never writes the tier down.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::blob::IoSplit;
use crate::Blob;

/// Bytes per RAM chunk. One store stage: the store's own reads and writes
/// are at most this long, so a stage touches at most two chunks.
pub const TIER_CHUNK: usize = 1 << 20;
/// The write-through tier's dirty-tracking unit: one sealed chunk (the
/// module doc says why), `DIRTY_PER_CHUNK` of them to a tier chunk.
pub const DIRTY_UNIT: usize = crate::sealed::CHUNK;
const DIRTY_PER_CHUNK: usize = TIER_CHUNK / DIRTY_UNIT;

/// The most chunks a tier may have (64 TiB): past it `new` refuses.
const MAX_CHUNKS: usize = 1 << 26;

/// A blob whose first `ram_cap` bytes live in memory and whose remainder
/// lives on the blob beneath.
pub struct TieredBlob<B: Blob> {
    inner: B,
    ram_cap: u64,
    /// One slot per chunk of the RAM tier; `None` until written (or, in
    /// write-through mode, until loaded).
    chunks: Vec<Mutex<Option<Box<[u8]>>>>,
    /// Write-through mode (the module doc): the device holds the whole
    /// space at the same offsets, the tier is a cache of its low part with
    /// a dirty bit per [`DIRTY_UNIT`] (`DIRTY_PER_CHUNK` per chunk).
    write_through: bool,
    dirty: Vec<AtomicBool>,
    /// Bytes `flush_tier` wrote to the device, kept apart from
    /// `disk_written` (which stays "what the tier could not hold").
    flushed: AtomicU64,
    /// Logical length.
    len: AtomicU64,
    /// Bytes the allocated chunks hold.
    resident: AtomicU64,
    ram_read: AtomicU64,
    ram_written: AtomicU64,
    disk_read: AtomicU64,
    disk_written: AtomicU64,
    /// Whether a byte has reached the device under the tier: the first one
    /// is the `tier_spilled` progress event (`pnp_accel_core::progress`),
    /// reported once per blob.
    spilled: AtomicBool,
}

fn overflow() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "pnp-store: offset overflow")
}

impl<B: Blob> TieredBlob<B> {
    /// A tiered blob over `inner`, which is truncated: the tier starts empty
    /// and so must the device, or a byte at `off ≥ ram_cap` would come back
    /// from the wrong place. `ram_cap` bytes of address space stay in
    /// memory, rounded down to a multiple of `inner`'s unit
    /// ([`Blob::whole_bytes`]: a sealed chunk under a sealed blob); `0`
    /// sends everything to `inner`.
    ///
    /// The rounding keeps the device's units whole: the device sees the
    /// space at `off − ram_cap`, and a cap off a sealed chunk would put
    /// every column's chunk boundaries inside the device's chunks, read in
    /// part through the open table. The store reserves its columns in
    /// sealed chunks, so a column that fitted under the cap still does.
    pub fn new(inner: B, ram_cap: u64) -> io::Result<Self> {
        inner.set_len(0)?;
        let unit = inner.whole_bytes().max(1) as u64;
        Self::build(inner, ram_cap / unit * unit, false)
    }

    /// A tiered blob in write-through mode (the module doc) over `inner`,
    /// which is **not** truncated: what it holds is the space's contents
    /// (a reopened resumable scratch), and an empty blob is a fresh one.
    /// The device is the whole space; the tier caches its first `ram_cap`
    /// bytes and [`flush_tier`](Self::flush_tier) writes the dirty chunks
    /// down.
    pub fn write_through(inner: B, ram_cap: u64) -> io::Result<Self> {
        Self::build(inner, ram_cap, true)
    }

    fn build(inner: B, ram_cap: u64, write_through: bool) -> io::Result<Self> {
        let len = if write_through { inner.len() } else { 0 };
        let slots = ram_cap.div_ceil(TIER_CHUNK as u64);
        // The slot table is 16 bytes a chunk; a cap of 64 TiB costs a
        // gigabyte of it, and a cap is RAM the host has, not a sentinel.
        let slots = usize::try_from(slots)
            .ok()
            .filter(|&s| s <= MAX_CHUNKS)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "pnp-store: RAM tier too large")
            })?;
        Ok(TieredBlob {
            inner,
            ram_cap,
            chunks: (0..slots).map(|_| Mutex::new(None)).collect(),
            write_through,
            dirty: (0..if write_through {
                slots * DIRTY_PER_CHUNK
            } else {
                0
            })
                .map(|_| AtomicBool::new(false))
                .collect(),
            flushed: AtomicU64::new(0),
            len: AtomicU64::new(len),
            resident: AtomicU64::new(0),
            ram_read: AtomicU64::new(0),
            ram_written: AtomicU64::new(0),
            disk_read: AtomicU64::new(0),
            disk_written: AtomicU64::new(0),
            spilled: AtomicBool::new(false),
        })
    }

    /// The cap: bytes of address space the tier keeps in memory.
    pub fn ram_cap(&self) -> u64 {
        self.ram_cap
    }

    /// Bytes the RAM tier holds right now — the allocated chunks, which is
    /// what has been written under the cap rounded up to [`TIER_CHUNK`].
    /// Never more than [`ram_cap`](Self::ram_cap).
    pub fn ram_bytes(&self) -> u64 {
        self.resident.load(Ordering::Relaxed)
    }

    /// The blob beneath, for a host that wants its counters or its path.
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// `(read, written)` on the device beneath the tier.
    pub fn disk_bytes(&self) -> (u64, u64) {
        (
            self.disk_read.load(Ordering::Relaxed),
            self.disk_written.load(Ordering::Relaxed),
        )
    }

    /// Whether this tier is in write-through mode.
    pub fn is_write_through(&self) -> bool {
        self.write_through
    }

    /// Bytes [`flush_tier`](Self::flush_tier) has written to the device.
    pub fn flushed_bytes(&self) -> u64 {
        self.flushed.load(Ordering::Relaxed)
    }

    /// Write every dirty unit of the tier to the device at its own offset
    /// (up to the logical length) and clear the dirty bits — consecutive
    /// dirty units of a chunk as one write, units nobody wrote since the
    /// last flush not at all (the module doc says why that matters).
    /// Nothing in the default mode. The device's own `flush` is the
    /// caller's ([`Blob::flush`] does both).
    pub fn flush_tier(&self) -> io::Result<()> {
        self.flush_units(|_| true)
    }

    /// [`flush_tier`](Self::flush_tier) for the dirty units that overlap
    /// `live` (each `(offset, bytes)`) and no other: what a checkpoint
    /// record vouches for goes to the device before the record, what it
    /// does not name stays dirty in the tier (the module doc). A unit a
    /// range touches at all goes whole. The device's own `flush` is the
    /// caller's, as for `flush_tier`.
    pub fn flush_tier_for(&self, live: &[(u64, u64)]) -> io::Result<()> {
        let unit = DIRTY_UNIT as u64;
        self.flush_units(|at| {
            live.iter().any(|&(off, bytes)| {
                bytes != 0 && at < off.saturating_add(bytes) && off < at + unit
            })
        })
    }

    /// The flush: every dirty unit whose device offset `wanted` accepts,
    /// per chunk as runs of consecutive wanted dirty units; a dirty unit
    /// not wanted keeps its bit.
    fn flush_units(&self, wanted: impl Fn(u64) -> bool) -> io::Result<()> {
        if !self.write_through {
            return Ok(());
        }
        let len = self.len();
        for i in 0..self.chunks.len() {
            let units = &self.dirty[i * DIRTY_PER_CHUNK..(i + 1) * DIRTY_PER_CHUNK];
            if !units.iter().any(|d| d.load(Ordering::Acquire)) {
                continue;
            }
            let start = i as u64 * TIER_CHUNK as u64;
            let wanted_at = |u: usize| {
                units[u].load(Ordering::Acquire) && wanted(start + (u * DIRTY_UNIT) as u64)
            };
            if !(0..DIRTY_PER_CHUNK).any(wanted_at) {
                continue;
            }
            let slot = self.chunk(i);
            let Some(bytes) = slot.as_deref() else {
                for d in units {
                    d.store(false, Ordering::Release);
                }
                continue;
            };
            let take = len.saturating_sub(start).min(bytes.len() as u64) as usize;
            let mut u = 0;
            while u < DIRTY_PER_CHUNK {
                if !wanted_at(u) {
                    u += 1;
                    continue;
                }
                let first = u;
                while u < DIRTY_PER_CHUNK && wanted_at(u) {
                    u += 1;
                }
                let lo = (first * DIRTY_UNIT).min(take);
                let hi = (u * DIRTY_UNIT).min(take);
                if hi > lo {
                    self.inner.write_at(start + lo as u64, &bytes[lo..hi])?;
                    self.flushed.fetch_add((hi - lo) as u64, Ordering::Relaxed);
                }
                for d in &units[first..u] {
                    d.store(false, Ordering::Release);
                }
            }
        }
        Ok(())
    }

    /// Write-through mode: chunk `i`'s slot, loaded from the device first
    /// when it is empty and the device holds any of the chunk (the rest
    /// zeros). The slot stays `None` when the device holds nothing there (a
    /// read then answers zeros without an allocation, as the default tier
    /// does).
    ///
    /// **The device is read with no lock of the tier held.** The blob
    /// beneath may open what it reads on the pool - a sealed blob opens a
    /// span's chunks in parallel - and a worker that took part of that and
    /// waits inside it takes up whatever else the pool has queued. That can be
    /// another reader of this tier (a window's bands are read side by side,
    /// `pass::window_layout_pipeline`, and columns under a megabyte share a
    /// chunk), or the next window's read-ahead beside a partial write: a lock
    /// held across the read is then one that reader waits on while the reader's
    /// own thread is what the load waits for. (The gates' transaction goldens
    /// hung so, resuming after a kill.) So: look, let go, read, look again. Two
    /// readers may both read the chunk; the second finds the slot filled and
    /// drops what it read. A writer that came between has filled the slot with
    /// newer bytes, which stay. A truncation that came between took the chunk
    /// off the device, and what was read of it is dropped.
    fn loaded(&self, i: usize) -> io::Result<std::sync::MutexGuard<'_, Option<Box<[u8]>>>> {
        let slot = self.chunk(i);
        if slot.is_some() {
            return Ok(slot);
        }
        drop(slot);
        let start = i as u64 * TIER_CHUNK as u64;
        let size = self.chunk_bytes(i);
        let have = self.inner.len().saturating_sub(start).min(size as u64) as usize;
        if have == 0 {
            return Ok(self.chunk(i));
        }
        let mut bytes = vec![0u8; size].into_boxed_slice();
        self.inner.read_at(start, &mut bytes[..have])?;
        self.disk_read.fetch_add(have as u64, Ordering::Relaxed);
        let mut slot = self.chunk(i);
        if slot.is_none() && self.inner.len() >= start + have as u64 {
            self.resident.fetch_add(size as u64, Ordering::Relaxed);
            *slot = Some(bytes);
        }
        Ok(slot)
    }

    fn chunk(&self, i: usize) -> std::sync::MutexGuard<'_, Option<Box<[u8]>>> {
        self.chunks[i].lock().expect("pnp-store: tier chunk lock")
    }

    /// Bytes chunk `i` covers: a full chunk, or the cap's remainder for the
    /// last one.
    fn chunk_bytes(&self, i: usize) -> usize {
        (self.ram_cap - i as u64 * TIER_CHUNK as u64).min(TIER_CHUNK as u64) as usize
    }

    /// Read `into` from the RAM tier at `off`; `off + into.len() ≤ ram_cap`.
    fn ram_read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        let mut pos = 0usize;
        while pos < into.len() {
            let at = off + pos as u64;
            let i = (at / TIER_CHUNK as u64) as usize;
            let within = (at % TIER_CHUNK as u64) as usize;
            let take = (self.chunk_bytes(i) - within).min(into.len() - pos);
            let slot = if self.write_through {
                self.loaded(i)?
            } else {
                self.chunk(i)
            };
            match slot.as_deref() {
                Some(bytes) => into[pos..pos + take].copy_from_slice(&bytes[within..within + take]),
                None => into[pos..pos + take].fill(0),
            }
            pos += take;
        }
        self.ram_read
            .fetch_add(into.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Write `from` into the RAM tier at `off`; `off + from.len() ≤ ram_cap`.
    fn ram_write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        let mut pos = 0usize;
        while pos < from.len() {
            let at = off + pos as u64;
            let i = (at / TIER_CHUNK as u64) as usize;
            let within = (at % TIER_CHUNK as u64) as usize;
            let size = self.chunk_bytes(i);
            let take = (size - within).min(from.len() - pos);
            // Write-through: a partial write of a chunk the device holds
            // must keep the device's other bytes.
            let mut slot = if self.write_through && take < size {
                self.loaded(i)?
            } else {
                self.chunk(i)
            };
            let bytes = slot.get_or_insert_with(|| {
                self.resident.fetch_add(size as u64, Ordering::Relaxed);
                vec![0u8; size].into_boxed_slice()
            });
            bytes[within..within + take].copy_from_slice(&from[pos..pos + take]);
            if self.write_through {
                for u in within / DIRTY_UNIT..=(within + take - 1) / DIRTY_UNIT {
                    self.dirty[i * DIRTY_PER_CHUNK + u].store(true, Ordering::Release);
                }
            }
            pos += take;
        }
        self.ram_written
            .fetch_add(from.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Where `off` of the space lies on the device: the same offset in
    /// write-through mode, `off − ram_cap` in the default.
    fn device_off(&self, off: u64) -> u64 {
        if self.write_through {
            off
        } else {
            off - self.ram_cap
        }
    }
}

impl<B: Blob> Blob for TieredBlob<B> {
    fn len(&self) -> u64 {
        self.len.load(Ordering::Acquire)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        let old = self.len();
        if len < old && len < self.ram_cap {
            // Chunks wholly past the new end go; the one it cuts through
            // has its tail zeroed, so a later extension reads zeros there.
            let first_gone = len.div_ceil(TIER_CHUNK as u64) as usize;
            for i in first_gone..self.chunks.len() {
                if let Some(bytes) = self.chunk(i).take() {
                    self.resident
                        .fetch_sub(bytes.len() as u64, Ordering::Relaxed);
                }
            }
            let cut = (len % TIER_CHUNK as u64) as usize;
            if cut != 0 {
                if let Some(bytes) = self
                    .chunk((len / TIER_CHUNK as u64) as usize)
                    .as_deref_mut()
                {
                    bytes[cut..].fill(0);
                }
            }
        }
        // The device holds everything past the cap; nothing when the blob
        // ends inside the tier. In write-through mode it holds the space.
        if self.write_through {
            self.inner.set_len(len)?;
        } else {
            self.inner.set_len(len.saturating_sub(self.ram_cap))?;
        }
        self.len.store(len, Ordering::Release);
        Ok(())
    }

    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        let end = off.checked_add(into.len() as u64).ok_or_else(overflow)?;
        if end > self.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "pnp-store: read past the end of the tiered blob",
            ));
        }
        let split = self.ram_cap.clamp(off, end);
        let (ram, disk) = into.split_at_mut((split - off) as usize);
        if !ram.is_empty() {
            self.ram_read_at(off, ram)?;
        }
        if !disk.is_empty() {
            self.inner.read_at(self.device_off(split), disk)?;
            self.disk_read
                .fetch_add(disk.len() as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Each segment split at the cap as `read_at` splits it: the tier's
    /// parts copied here, the device's parts down in one call, in order.
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        let len = self.len();
        let mut down: Vec<(u64, &mut [u8])> = Vec::with_capacity(segs.len());
        let mut disk = 0u64;
        for (off, into) in segs.iter_mut() {
            let end = off.checked_add(into.len() as u64).ok_or_else(overflow)?;
            if end > len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "pnp-store: read past the end of the tiered blob",
                ));
            }
            let split = self.ram_cap.clamp(*off, end);
            let (ram, dev) = into.split_at_mut((split - *off) as usize);
            if !ram.is_empty() {
                self.ram_read_at(*off, ram)?;
            }
            if !dev.is_empty() {
                disk += dev.len() as u64;
                down.push((self.device_off(split), dev));
            }
        }
        if !down.is_empty() {
            self.inner.read_segments(&mut down)?;
            self.disk_read.fetch_add(disk, Ordering::Relaxed);
        }
        Ok(())
    }

    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        if from.is_empty() {
            return Ok(());
        }
        let end = off.checked_add(from.len() as u64).ok_or_else(overflow)?;
        let split = self.ram_cap.clamp(off, end);
        let (ram, disk) = from.split_at((split - off) as usize);
        if !disk.is_empty() {
            // The device first: if it refuses, the tier is untouched and the
            // length unchanged, as a failed write leaves a file.
            self.inner.write_at(self.device_off(split), disk)?;
            self.disk_written
                .fetch_add(disk.len() as u64, Ordering::Relaxed);
            if !self.spilled.swap(true, Ordering::Relaxed) {
                pnp_accel_core::progress::tier_spilled(disk.len() as u64, split);
            }
        }
        if !ram.is_empty() {
            self.ram_write_at(off, ram)?;
        }
        self.len.fetch_max(end, Ordering::AcqRel);
        Ok(())
    }

    /// The dirty tier chunks down (write-through mode), then the device's
    /// own flush.
    fn flush(&self) -> io::Result<()> {
        self.flush_tier()?;
        self.inner.flush()
    }

    /// The hint goes down for what the device will answer: past the cap
    /// (at the device's offsets) in the default mode; in write-through
    /// mode the whole tier chunks the range touches that are not loaded
    /// yet — the tier loads a chunk whole, so that is the span the device
    /// will be asked for — and the part past the cap as it is.
    fn advise(&self, ranges: &[(u64, u64)]) {
        let mut down: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for &(off, bytes) in ranges {
            if bytes == 0 {
                continue;
            }
            let end = off.saturating_add(bytes);
            if self.write_through {
                let (lo, hi) = (off.min(self.ram_cap), end.min(self.ram_cap));
                if lo < hi {
                    for i in (lo / TIER_CHUNK as u64)..=((hi - 1) / TIER_CHUNK as u64) {
                        let i = i as usize;
                        if i < self.chunks.len() && self.chunk(i).is_none() {
                            down.push((i as u64 * TIER_CHUNK as u64, self.chunk_bytes(i) as u64));
                        }
                    }
                }
                if end > self.ram_cap {
                    let lo = off.max(self.ram_cap);
                    down.push((lo, end - lo));
                }
            } else if end > self.ram_cap {
                let lo = off.max(self.ram_cap);
                down.push((lo - self.ram_cap, end - lo));
            }
        }
        if !down.is_empty() {
            self.inner.advise(&down);
        }
    }

    /// Down at the device's offset for a read past the cap; a read under
    /// it is memory, nothing to prime.
    fn prime(&self, off: u64) {
        if off >= self.ram_cap {
            self.inner.prime(self.device_off(off));
        }
    }

    /// The device's own primer, if it has one.
    fn set_priming(&self, on: bool) -> bool {
        self.inner.set_priming(on)
    }

    /// The device's, once the space reaches past the cap: a prime past the
    /// cap goes down to it, one under it is memory and reaches nothing — a
    /// tier that holds the whole space has no primer.
    fn has_primer(&self) -> bool {
        self.len() > self.ram_cap && self.inner.has_primer()
    }

    /// The device's unit: the device sees the space's offsets as they are
    /// (write-through) or shifted by the cap, which `new` rounds to a
    /// multiple of it — the tier itself reads any range at no extra cost.
    fn whole_bytes(&self) -> usize {
        self.inner.whole_bytes().max(1)
    }

    /// The tier is memory; the device beneath answers for itself.
    fn any_thread(&self) -> bool {
        self.inner.any_thread()
    }

    fn io_split(&self) -> Option<IoSplit> {
        Some(IoSplit {
            ram_read: self.ram_read.load(Ordering::Relaxed),
            ram_written: self.ram_written.load(Ordering::Relaxed),
            disk_read: self.disk_read.load(Ordering::Relaxed),
            disk_written: self.disk_written.load(Ordering::Relaxed),
        })
    }
}
