//! The browser's spill layer.
//!
//! # Why this is not a port of the native one
//!
//! Natively, memory the program cannot keep resident can be a `MAP_SHARED`
//! window onto a scratch file: the kernel writes dirty pages back, reclaims
//! them under pressure and faults them in again when they are next touched.
//! The program never knows.
//!
//! Every mechanism that design rests on is absent on `wasm32-unknown-unknown`:
//! | native mechanism | wasm |
//! |---|---|
//! | `mmap(MAP_SHARED, fd)` | there is one linear memory and no file mappings |
//! | `mprotect(PROT_NONE)` | no page protection of any kind |
//! | `SIGSEGV` handler | no signals; a trap is fatal and unrecoverable |
//! | `munmap` / `madvise(MADV_FREE)` | **`memory.grow` is one-way** — there is no shrink |
//!
//! The last row is the one that inverts the design. On a phone the peak stops
//! being charged the moment pages are returned; here the high-water mark of the
//! linear memory is permanent for the life of the module, so *not allocating in
//! the first place* is the only mechanism there is. An arena that reuses a
//! fixed set of buffers stops being an optimisation and becomes the entire
//! strategy — and paging, which is transparent on a phone, must become explicit
//! here, because without a fault handler there is nothing to make it invisible.
//!
//! # What this is
//!
//! A fixed arena of `slots` buffers of `slot_bytes` each, allocated once, plus
//! an OPFS-backed [`Blob`] holding everything that does not fit. Regions are
//! reached through [`Pager::pin`], which is the explicit equivalent of taking a
//! page fault: if the region is not resident it is read back from the blob,
//! evicting the least-recently-used unpinned region to make room.
//!
//! **It never refuses.** A region bigger than one slot
//! is admitted anyway with a dedicated buffer, counted as an
//! `oversize_admission`, and permanently raises the high-water mark — which is
//! exactly the honest outcome to report, because on this host that cost cannot
//! be given back.

use crate::host::{Blob, Result};

pub type RegionId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Home {
    /// Lives in arena slot `n` right now.
    Slot(usize),
    /// Lives only in the blob.
    Spilled,
    /// Too big for a slot: has its own buffer and never leaves memory.
    Oversize(usize),
}

struct Region {
    len: usize,
    file_off: u64,
    home: Home,
    dirty: bool,
    pins: u32,
    /// Last use, for LRU. A counter rather than a clock: there is no cheap
    /// monotonic clock inside a wasm module, and ordering is all LRU needs.
    stamp: u64,
    live: bool,
}

/// Counters. Everything the native layer reports, plus the two that only make
/// sense here.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Times a resident region was written out and its slot taken.
    pub evictions: u64,
    /// Times a pin found its region spilled and had to read it back. The
    /// explicit equivalent of a page fault.
    pub faults: u64,
    pub bytes_written: u64,
    pub bytes_read: u64,
    /// Regions admitted that are larger than one slot. Each one permanently
    /// raises the linear memory high-water mark, because wasm cannot give it
    /// back.
    pub oversize_admissions: u64,
    /// Bytes of linear memory the arena and the oversize buffers hold. On this
    /// host that is a high-water mark by construction.
    pub arena_bytes: u64,
    /// Number of `Blob::flush` calls made by `checkpoint`.
    pub checkpoints: u64,
    pub live_regions: u64,
    pub resident_regions: u64,
}

pub struct Pager<B: Blob> {
    blob: B,
    slot_bytes: usize,
    slots: Vec<Vec<u8>>,
    slot_owner: Vec<Option<RegionId>>,
    free_slots: Vec<usize>,
    regions: Vec<Region>,
    oversize: Vec<Vec<u8>>,
    next_off: u64,
    clock: u64,
    stats: Stats,
}

impl<B: Blob> Pager<B> {
    /// `budget_bytes` is the residency budget: the arena holds
    /// `floor(budget_bytes / slot_bytes)` slots, and at least one, because a
    /// pager that cannot hold a single region cannot make progress.
    ///
    /// The arena is allocated **in full, once**, on purpose. Growing it later
    /// would raise the module's permanent high-water mark at an unpredictable
    /// moment; allocating it up front makes the ceiling a number the caller
    /// chose rather than one the run discovered.
    pub fn new(blob: B, slot_bytes: usize, budget_bytes: usize) -> Self {
        assert!(slot_bytes > 0);
        let n = core::cmp::max(1, budget_bytes / slot_bytes);
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(vec![0u8; slot_bytes]);
        }
        let free_slots = (0..n).rev().collect();
        Pager {
            blob,
            slot_bytes,
            slots,
            slot_owner: vec![None; n],
            free_slots,
            regions: Vec::new(),
            oversize: Vec::new(),
            next_off: 0,
            clock: 0,
            stats: Stats {
                arena_bytes: (n * slot_bytes) as u64,
                ..Default::default()
            },
        }
    }

    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats;
        s.live_regions = self.regions.iter().filter(|r| r.live).count() as u64;
        s.resident_regions = self
            .regions
            .iter()
            .filter(|r| r.live && !matches!(r.home, Home::Spilled))
            .count() as u64;
        s
    }

    /// Reserve a region of `len` bytes. Its contents start as zero and it
    /// starts resident if a slot is free, spilled otherwise — never refused.
    pub fn alloc(&mut self, len: usize) -> Result<RegionId> {
        let id = self.regions.len() as RegionId;
        if len > self.slot_bytes {
            // Oversize: admitted, counted, and charged to the high-water mark
            // forever. The native layer maps it anyway; we allocate it anyway.
            let buf = vec![0u8; len];
            self.stats.arena_bytes += len as u64;
            self.stats.oversize_admissions += 1;
            self.oversize.push(buf);
            let idx = self.oversize.len() - 1;
            let stamp = self.tick();
            self.regions.push(Region {
                len,
                file_off: u64::MAX,
                home: Home::Oversize(idx),
                dirty: false,
                pins: 0,
                stamp,
                live: true,
            });
            return Ok(id);
        }

        let file_off = self.next_off;
        self.next_off += self.slot_bytes as u64;

        let home = match self.take_slot(id)? {
            Some(s) => Home::Slot(s),
            None => Home::Spilled,
        };
        if let Home::Slot(s) = home {
            // A fresh region is zero, and the arena slot may hold another
            // region's bytes.
            self.slots[s][..len].fill(0);
        } else {
            // Spilled at birth: the blob must contain its zeroes, otherwise the
            // first pin reads past end-of-file.
            self.zero_backing(file_off, len)?;
        }
        let stamp = self.tick();
        self.regions.push(Region {
            len,
            file_off,
            home,
            dirty: false,
            pins: 0,
            stamp,
            live: true,
        });
        Ok(id)
    }

    /// Re-declare a region that a previous run left in the blob, at the offset
    /// that run gave it.
    ///
    /// This is the other half of [`Pager::checkpoint`]: after a kill, a fresh
    /// context reopens the same OPFS file, calls `attach` for each region in
    /// the same order, and the bytes are there. It exists because "the state is
    /// in a file" is only true if something can read it back, and a mechanism
    /// that is only half-present is the kind of thing this project has been
    /// burned by.
    ///
    /// What it does **not** do is make a proof resumable — see the resume notes
    /// in the report. `create_proof` has no re-entry point, so nothing upstream
    /// can consume this yet. It is tested, it works, and it is waiting.
    pub fn attach(&mut self, len: usize, file_off: u64) -> Result<RegionId> {
        assert!(
            len <= self.slot_bytes,
            "attach of an oversize region is not recoverable"
        );
        let id = self.regions.len() as RegionId;
        self.next_off = self.next_off.max(file_off + self.slot_bytes as u64);
        let stamp = self.tick();
        self.regions.push(Region {
            len,
            file_off,
            home: Home::Spilled, // faulted in on first pin, from the bytes already there
            dirty: false,
            pins: 0,
            stamp,
            live: true,
        });
        Ok(id)
    }

    /// Where a region's bytes live in the blob, so a caller can record it
    /// alongside its own journal and hand it back to [`Pager::attach`].
    pub fn region_offset(&self, id: RegionId) -> u64 {
        self.regions[id as usize].file_off
    }

    fn zero_backing(&mut self, off: u64, len: usize) -> Result<()> {
        // Written in one shot: OPFS charges per call far more than per byte.
        let zeros = vec![0u8; len];
        self.blob.write_at(off, &zeros)?;
        self.stats.bytes_written += len as u64;
        Ok(())
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Make `id` resident and hold it there until [`Pager::unpin`].
    ///
    /// This is the explicit page fault. Returns the slot index so the caller
    /// can reach the bytes with [`Pager::slot`] / [`Pager::slot_mut`], which is
    /// the shape the borrow checker allows — handing out a `&mut [u8]` from a
    /// `&mut self` method would lock the pager for the lifetime of the
    /// reference, and the quotient evaluator needs a *band* of regions pinned
    /// at once.
    pub fn pin(&mut self, id: RegionId) -> Result<usize> {
        let r = &self.regions[id as usize];
        assert!(r.live, "pin of a freed region");
        match r.home {
            Home::Oversize(i) => {
                let stamp = self.tick();
                let r = &mut self.regions[id as usize];
                r.pins += 1;
                r.stamp = stamp;
                // Oversize buffers are addressed by a separate index space;
                // `usize::MAX - i` keeps them out of the slot index space
                // without a second accessor.
                Ok(OVERSIZE_BASE + i)
            }
            Home::Slot(s) => {
                let stamp = self.tick();
                let r = &mut self.regions[id as usize];
                r.pins += 1;
                r.stamp = stamp;
                Ok(s)
            }
            Home::Spilled => {
                let slot = match self.take_slot(id)? {
                    Some(s) => s,
                    None => self.evict_one()?,
                };
                let (off, len) = {
                    let r = &self.regions[id as usize];
                    (r.file_off, r.len)
                };
                self.blob.read_at(off, &mut self.slots[slot][..len])?;
                self.stats.bytes_read += len as u64;
                self.stats.faults += 1;
                self.slot_owner[slot] = Some(id);
                let stamp = self.tick();
                let r = &mut self.regions[id as usize];
                r.home = Home::Slot(slot);
                r.pins += 1;
                r.stamp = stamp;
                Ok(slot)
            }
        }
    }

    pub fn unpin(&mut self, id: RegionId) {
        let r = &mut self.regions[id as usize];
        debug_assert!(r.pins > 0, "unpin without pin");
        r.pins = r.pins.saturating_sub(1);
    }

    /// Mark a pinned region as modified, so eviction writes it out. Reads-only
    /// regions evict for free — the native layer gets this from a read-only
    /// mapping and a write fault; here the caller says so.
    pub fn mark_dirty(&mut self, id: RegionId) {
        self.regions[id as usize].dirty = true;
    }

    pub fn slot(&self, slot: usize) -> &[u8] {
        if slot >= OVERSIZE_BASE {
            &self.oversize[slot - OVERSIZE_BASE]
        } else {
            &self.slots[slot]
        }
    }

    pub fn slot_mut(&mut self, slot: usize) -> &mut [u8] {
        if slot >= OVERSIZE_BASE {
            &mut self.oversize[slot - OVERSIZE_BASE]
        } else {
            &mut self.slots[slot]
        }
    }

    /// Convenience for the common case: pin, run `f`, unpin.
    pub fn with<T>(&mut self, id: RegionId, f: impl FnOnce(&mut [u8]) -> T) -> Result<T> {
        let slot = self.pin(id)?;
        let len = self.regions[id as usize].len;
        let out = f(&mut self.slot_mut(slot)[..len]);
        self.unpin(id);
        Ok(out)
    }

    pub fn region_len(&self, id: RegionId) -> usize {
        self.regions[id as usize].len
    }

    /// Release a region. The slot returns to the arena; the blob space is not
    /// reclaimed, which is deliberate — reusing a file offset would mean a
    /// resumed run could read a region that has been overwritten by a later
    /// one, and file space is the one resource this host has plenty of.
    pub fn free(&mut self, id: RegionId) {
        let r = &mut self.regions[id as usize];
        if !r.live {
            return;
        }
        r.live = false;
        r.dirty = false;
        r.pins = 0;
        match r.home {
            Home::Slot(s) => {
                r.home = Home::Spilled;
                self.slot_owner[s] = None;
                self.free_slots.push(s);
            }
            Home::Oversize(i) => {
                // Hand the buffer back to the wasm allocator, which can reuse it
                // for another allocation of the same size — measured to be the
                // only kind of reuse that happens on this host. `arena_bytes` is
                // deliberately *not* decremented: the linear memory it caused to
                // grow is still there and always will be.
                r.home = Home::Spilled;
                self.oversize[i] = Vec::new();
            }
            Home::Spilled => {}
        }
    }

    fn take_slot(&mut self, id: RegionId) -> Result<Option<usize>> {
        if let Some(s) = self.free_slots.pop() {
            self.slot_owner[s] = Some(id);
            return Ok(Some(s));
        }
        Ok(None)
    }

    /// Evict the least-recently-used unpinned resident region and return its
    /// slot. Panics only if every slot is pinned, which is a caller bug (it
    /// means the working set genuinely does not fit and the caller asked for
    /// more simultaneous regions than the budget can hold) — and it is reported
    /// as such rather than silently thrashing.
    fn evict_one(&mut self) -> Result<usize> {
        // Scan the *slots*, not the regions. The resident set is bounded by the
        // budget; the region list is not. Measured, at the k=18 shape: with the
        // region-list scan, a 1-slot budget ran 1.6x *faster* than a 31-slot
        // one because the victim search was the dominant cost — a curve that
        // said "spill more, go faster", which is not a property of paging and
        // would have been reported as one.
        let mut victim: Option<(u64, usize, RegionId)> = None;
        for (slot, owner) in self.slot_owner.iter().enumerate() {
            let Some(id) = *owner else { continue };
            let r = &self.regions[id as usize];
            if !r.live || r.pins > 0 {
                continue;
            }
            if victim.map(|(st, _, _)| r.stamp < st).unwrap_or(true) {
                victim = Some((r.stamp, slot, id));
            }
        }
        let Some((_, slot, id)) = victim else {
            panic!(
                "every one of the {} arena slots is pinned: the caller's simultaneous \
                 working set exceeds the residency budget",
                self.slots.len()
            );
        };
        let (off, len, dirty) = {
            let r = &self.regions[id as usize];
            (r.file_off, r.len, r.dirty)
        };
        if dirty {
            let buf: Vec<u8> = self.slots[slot][..len].to_vec();
            self.blob.write_at(off, &buf)?;
            self.stats.bytes_written += len as u64;
        }
        let r = &mut self.regions[id as usize];
        r.home = Home::Spilled;
        r.dirty = false;
        self.slot_owner[slot] = None;
        self.stats.evictions += 1;
        Ok(slot)
    }

    /// Force every dirty resident region to the blob and flush it.
    ///
    /// This is the piece a resumable prover would sit on: after `checkpoint`
    /// returns, the pager's entire state is in a file that survives the kill.
    /// It is not sufficient by itself — see the resume section of the report —
    /// but it is the half that exists.
    pub fn checkpoint(&mut self) -> Result<()> {
        for i in 0..self.regions.len() {
            let (live, dirty, home, off, len) = {
                let r = &self.regions[i];
                (r.live, r.dirty, r.home, r.file_off, r.len)
            };
            if !live || !dirty {
                continue;
            }
            if let Home::Slot(s) = home {
                let buf: Vec<u8> = self.slots[s][..len].to_vec();
                self.blob.write_at(off, &buf)?;
                self.stats.bytes_written += len as u64;
                self.regions[i].dirty = false;
            }
        }
        self.blob.flush()?;
        self.stats.checkpoints += 1;
        Ok(())
    }

    pub fn blob_mut(&mut self) -> &mut B {
        &mut self.blob
    }
}

/// Oversize buffers are indexed above every possible slot index.
const OVERSIZE_BASE: usize = 1 << 30;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::MemBlob;

    /// Fill region `id` with a byte pattern derived from `id`, so a mix-up
    /// between two regions is visible rather than plausible.
    fn paint<B: Blob>(p: &mut Pager<B>, id: RegionId) {
        let len = p.region_len(id);
        p.with(id, |b| {
            for (i, x) in b[..len].iter_mut().enumerate() {
                *x = (id as u8).wrapping_mul(31).wrapping_add(i as u8);
            }
        })
        .unwrap();
        p.mark_dirty(id);
    }

    fn check<B: Blob>(p: &mut Pager<B>, id: RegionId) {
        let len = p.region_len(id);
        let ok = p
            .with(id, |b| {
                b[..len]
                    .iter()
                    .enumerate()
                    .all(|(i, x)| *x == (id as u8).wrapping_mul(31).wrapping_add(i as u8))
            })
            .unwrap();
        assert!(ok, "region {id} came back wrong");
    }

    #[test]
    fn data_survives_eviction_and_fault_in() {
        // Four regions, room for two.
        let mut p = Pager::new(MemBlob::default(), 1024, 2048);
        assert_eq!(p.slot_count(), 2);
        let ids: Vec<_> = (0..4).map(|_| p.alloc(1024).unwrap()).collect();
        for &id in &ids {
            paint(&mut p, id);
        }
        for &id in &ids {
            check(&mut p, id);
        }
        let s = p.stats();
        assert!(
            s.evictions > 0,
            "a 4-region working set in 2 slots must evict"
        );
        assert!(s.faults > 0);
    }

    #[test]
    fn residency_never_exceeds_the_budget() {
        let mut p = Pager::new(MemBlob::default(), 4096, 4096 * 3);
        let ids: Vec<_> = (0..32).map(|_| p.alloc(4096).unwrap()).collect();
        for &id in &ids {
            paint(&mut p, id);
            assert!(
                p.stats().resident_regions <= 3,
                "resident set {} exceeded the 3-slot budget",
                p.stats().resident_regions
            );
        }
        // And the arena is the whole memory cost: 3 slots, never more.
        assert_eq!(p.stats().arena_bytes, 4096 * 3);
    }

    #[test]
    fn a_clean_region_evicts_without_a_write() {
        let mut p = Pager::new(MemBlob::default(), 1024, 1024);
        let a = p.alloc(1024).unwrap();
        let b = p.alloc(1024).unwrap();
        // `a` was allocated resident and never marked dirty; `b` was born
        // spilled, so allocating it wrote its zeroes once.
        let before = p.stats().bytes_written;
        p.with(a, |x| x[0]).unwrap();
        p.with(b, |x| x[0]).unwrap(); // forces `a` out, clean
        assert_eq!(
            p.stats().bytes_written,
            before,
            "a clean eviction must not write"
        );
        assert_eq!(p.stats().evictions, 1);
    }

    #[test]
    fn oversize_is_admitted_and_counted_rather_than_refused() {
        let mut p = Pager::new(MemBlob::default(), 1024, 1024);
        let big = p.alloc(1024 * 16).unwrap();
        assert_eq!(p.stats().oversize_admissions, 1);
        paint(&mut p, big);
        check(&mut p, big);
        // It never leaves memory, and it is charged to the permanent
        // high-water mark — the honest cost on a host that cannot shrink.
        assert_eq!(p.stats().arena_bytes, 1024 + 1024 * 16);

        // Freeing hands the buffer back to the wasm allocator, but the
        // high-water it caused stays charged, because linear memory cannot
        // shrink and pretending otherwise is the whole trap this crate exists
        // to avoid.
        p.free(big);
        assert_eq!(p.stats().arena_bytes, 1024 + 1024 * 16);
        assert_eq!(p.stats().live_regions, 0);
    }

    #[test]
    fn a_pinned_band_stays_resident_together() {
        let mut p = Pager::new(MemBlob::default(), 256, 256 * 4);
        let ids: Vec<_> = (0..8).map(|_| p.alloc(256).unwrap()).collect();
        for &id in &ids {
            paint(&mut p, id);
        }
        // Pin four at once, the way the quotient evaluator reads a band.
        let slots: Vec<_> = ids[..4].iter().map(|&id| p.pin(id).unwrap()).collect();
        assert_eq!(slots.len(), 4);
        let mut seen = slots.clone();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen.len(),
            4,
            "a pinned band must occupy four distinct slots"
        );
        for &id in &ids[..4] {
            let len = p.region_len(id);
            let slot = p.pin(id).unwrap();
            assert!(p.slot(slot)[..len]
                .iter()
                .enumerate()
                .all(|(i, x)| *x == (id as u8).wrapping_mul(31).wrapping_add(i as u8)));
            p.unpin(id);
            p.unpin(id);
        }
    }

    #[test]
    fn checkpoint_puts_every_dirty_region_in_the_blob() {
        let mut p = Pager::new(MemBlob::default(), 512, 512 * 4);
        let ids: Vec<_> = (0..4).map(|_| p.alloc(512).unwrap()).collect();
        for &id in &ids {
            paint(&mut p, id);
        }
        let offsets: Vec<u64> = ids.iter().map(|&id| p.region_offset(id)).collect();
        p.checkpoint().unwrap();
        assert_eq!(p.blob_mut().flushes, 1);

        // The kill lands here. A fresh pager over the same bytes, with a budget
        // of one slot, re-declares the regions and reads them all back.
        let bytes = std::mem::take(&mut p.blob_mut().bytes);
        let mut q = Pager::new(MemBlob { bytes, flushes: 0 }, 512, 512);
        assert_eq!(q.slot_count(), 1);
        let recovered: Vec<_> = offsets
            .iter()
            .map(|&off| q.attach(512, off).unwrap())
            .collect();
        for (&new_id, &old_id) in recovered.iter().zip(ids.iter()) {
            let len = q.region_len(new_id);
            let ok = q
                .with(new_id, |b| {
                    b[..len]
                        .iter()
                        .enumerate()
                        .all(|(i, x)| *x == (old_id as u8).wrapping_mul(31).wrapping_add(i as u8))
                })
                .unwrap();
            assert!(ok, "region {old_id} did not survive the checkpoint");
        }
        assert_eq!(
            q.stats().faults,
            4,
            "every recovered region came from the blob"
        );
    }

    #[test]
    fn attach_does_not_overwrite_a_later_alloc() {
        // A resumed pager that attaches regions and then allocates new ones
        // must not hand the new ones an offset an attached region already
        // owns, or a resumed run would read a region that has been clobbered.
        let mut p = Pager::new(MemBlob::default(), 256, 256 * 2);
        let a = p.attach(256, 0).unwrap();
        let b = p.attach(256, 256).unwrap();
        let c = p.alloc(256).unwrap();
        assert!(
            p.region_offset(c) >= 512,
            "a fresh region must not land on an attached one"
        );
        let _ = (a, b);
    }

    #[test]
    fn free_returns_the_slot_to_the_arena() {
        let mut p = Pager::new(MemBlob::default(), 128, 128 * 2);
        let a = p.alloc(128).unwrap();
        let b = p.alloc(128).unwrap();
        p.free(a);
        let c = p.alloc(128).unwrap();
        // `c` got `a`'s slot rather than evicting `b`.
        assert_eq!(p.stats().evictions, 0);
        assert_eq!(p.stats().live_regions, 2);
        let _ = (b, c);
    }
}
