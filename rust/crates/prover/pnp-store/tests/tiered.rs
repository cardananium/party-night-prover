//! `TieredBlob`: the boundary, the length, the resident bytes, the split of
//! the I/O, the composition with `SealedBlob`, and a store over it.

mod common;

use std::sync::Arc;

use pnp_store::{Blob, FileBlob, IoSplit, MemBlob, SealedBlob, Store, TieredBlob, TIER_CHUNK};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

const C: u64 = TIER_CHUNK as u64;

fn pattern(off: u64, len: usize, seed: u64) -> Vec<u8> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ off);
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

fn read(b: &impl Blob, off: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    b.read_at(off, &mut v).unwrap();
    v
}

/// Every `ram_cap` worth trying: zero, inside a chunk, on a chunk edge,
/// several chunks, and a fraction past one.
fn caps() -> [u64; 6] {
    [0, 12_345, C, 3 * C, 3 * C + 777, 5 * C]
}

#[test]
fn a_write_spanning_the_boundary_reads_back_whole_and_lands_on_both_tiers() {
    for cap in caps() {
        let inner = Arc::new(MemBlob::new());
        let t = TieredBlob::new(Arc::clone(&inner), cap).unwrap();
        // A write that starts under the cap and ends past it.
        let start = cap.saturating_sub(1000);
        let bytes = pattern(start, 5000, 1);
        t.write_at(start, &bytes).unwrap();
        assert_eq!(t.len(), start + 5000);
        assert_eq!(read(&t, start, 5000), bytes);
        // The device holds exactly the part past the cap, at `off − cap`.
        let past = (start + 5000).saturating_sub(cap) as usize;
        assert_eq!(inner.len(), past as u64, "cap {cap}: inner length");
        if past > 0 {
            assert_eq!(
                read(&*inner, 0, past),
                bytes[5000 - past..],
                "cap {cap}: the device's part"
            );
        }
        // And the RAM tier holds the rest: the chunks the write touched,
        // each of its own size (the last one the cap's remainder).
        let under = 5000 - past;
        let expected_ram: u64 = if under == 0 {
            0
        } else {
            ((start / C)..=((start + under as u64 - 1) / C))
                .map(|i| (cap - i * C).min(C))
                .sum()
        };
        assert_eq!(t.ram_bytes(), expected_ram, "cap {cap}: resident bytes");
        let split = t.io_split().unwrap();
        assert_eq!(split.ram_written, under as u64);
        assert_eq!(split.disk_written, past as u64);
        assert_eq!(split.ram_read, under as u64);
        assert_eq!(split.disk_read, past as u64);
        // Pieces straddling the boundary read the same as the whole.
        for (o, l) in [
            (start, 1000),
            (start + 999, 2),
            (start + 1000, 4000),
            (start + 2500, 1),
        ] {
            assert_eq!(
                read(&t, o, l),
                bytes[(o - start) as usize..(o - start) as usize + l],
                "cap {cap}: piece at {o}+{l}"
            );
        }
    }
}

#[test]
fn the_tier_matches_a_plain_blob_under_random_operations() {
    for cap in caps() {
        let reference = MemBlob::new();
        let t = TieredBlob::new(MemBlob::new(), cap).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(cap);
        let span = 6 * C + 4096;
        for step in 0..400 {
            match rng.gen_range(0..10) {
                0..=4 => {
                    let off = rng.gen_range(0..span);
                    let len = rng.gen_range(0..(3 * C as usize).min(200_000));
                    let bytes = pattern(off, len, step);
                    reference.write_at(off, &bytes).unwrap();
                    t.write_at(off, &bytes).unwrap();
                }
                5..=7 => {
                    let len = reference.len();
                    if len == 0 {
                        continue;
                    }
                    let off = rng.gen_range(0..len);
                    let l = rng.gen_range(0..=(len - off).min(200_000)) as usize;
                    assert_eq!(
                        read(&t, off, l),
                        read(&reference, off, l),
                        "cap {cap} step {step}: read at {off}+{l}"
                    );
                }
                8 => {
                    let len = rng.gen_range(0..span);
                    reference.set_len(len).unwrap();
                    t.set_len(len).unwrap();
                }
                _ => {
                    assert_eq!(t.len(), reference.len(), "cap {cap} step {step}: length");
                    // A read past the end is an error on both.
                    let len = reference.len();
                    let mut one = [0u8; 1];
                    assert!(t.read_at(len, &mut one).is_err());
                    assert_eq!(
                        t.read_at(len, &mut one).unwrap_err().kind(),
                        std::io::ErrorKind::UnexpectedEof
                    );
                }
            }
            assert!(
                t.ram_bytes() <= cap,
                "cap {cap} step {step}: {} resident bytes over the cap",
                t.ram_bytes()
            );
            assert_eq!(t.len(), reference.len());
        }
        // The whole thing, once more.
        let len = reference.len() as usize;
        assert_eq!(
            read(&t, 0, len),
            read(&reference, 0, len),
            "cap {cap}: final contents"
        );
    }
}

#[test]
fn set_len_cuts_and_extends_across_the_tier() {
    let cap = 3 * C + 777;
    let inner = Arc::new(MemBlob::new());
    let t = TieredBlob::new(Arc::clone(&inner), cap).unwrap();
    let bytes = pattern(0, (5 * C) as usize, 3);
    t.write_at(0, &bytes).unwrap();
    assert_eq!(t.len(), 5 * C);
    assert_eq!(inner.len(), 5 * C - cap);
    assert_eq!(
        t.ram_bytes(),
        cap,
        "every chunk under the cap allocated, the last one short"
    );

    // Cut inside the device: the RAM tier is untouched, the device shrinks.
    t.set_len(4 * C).unwrap();
    assert_eq!(inner.len(), 4 * C - cap);
    assert_eq!(t.ram_bytes(), cap);
    assert_eq!(read(&t, 0, (4 * C) as usize), bytes[..(4 * C) as usize]);

    // Cut to the cap exactly: the device is empty, RAM whole.
    t.set_len(cap).unwrap();
    assert_eq!(inner.len(), 0);
    assert_eq!(t.ram_bytes(), cap);

    // Cut inside the tier: chunks past the cut are freed, the cut chunk's
    // tail zeroed — an extension reads zeros there.
    let cut = C + 100;
    t.set_len(cut).unwrap();
    assert_eq!(t.len(), cut);
    assert_eq!(
        t.ram_bytes(),
        2 * C,
        "two chunks stay: the one below the cut and the one it cuts"
    );
    t.set_len(5 * C).unwrap();
    assert_eq!(inner.len(), 5 * C - cap);
    let back = read(&t, 0, (5 * C) as usize);
    assert_eq!(back[..cut as usize], bytes[..cut as usize]);
    assert!(
        back[cut as usize..].iter().all(|&b| b == 0),
        "extended bytes read as zero across both tiers"
    );
    assert_eq!(t.ram_bytes(), 2 * C, "an extension allocates nothing");

    // Cut to zero: nothing resident, nothing on the device.
    t.set_len(0).unwrap();
    assert_eq!(t.ram_bytes(), 0);
    assert_eq!(inner.len(), 0);
    assert_eq!(t.len(), 0);
}

#[test]
fn resident_bytes_are_what_was_written_rounded_to_the_chunk_and_never_over_the_cap() {
    let cap = 4 * C + 1;
    let t = TieredBlob::new(MemBlob::new(), cap).unwrap();
    assert_eq!(t.ram_bytes(), 0);
    t.write_at(0, &[1]).unwrap();
    assert_eq!(t.ram_bytes(), C, "one byte costs one chunk");
    t.write_at(C - 1, &[1, 2]).unwrap();
    assert_eq!(
        t.ram_bytes(),
        2 * C,
        "a write across a chunk edge allocates the second"
    );
    t.write_at(4 * C, &[9]).unwrap();
    assert_eq!(
        t.ram_bytes(),
        2 * C + 1,
        "the last chunk is the cap's remainder: one byte"
    );
    t.write_at(10 * C, &[9]).unwrap();
    assert_eq!(
        t.ram_bytes(),
        2 * C + 1,
        "a write past the cap allocates nothing in RAM"
    );
    // Fill the tier: exactly the cap, no more.
    t.write_at(0, &vec![7u8; cap as usize]).unwrap();
    assert_eq!(t.ram_bytes(), cap);
    assert_eq!(t.ram_cap(), cap);
    // A zero cap is a pass-through.
    let z = TieredBlob::new(MemBlob::new(), 0).unwrap();
    z.write_at(0, &[1, 2, 3]).unwrap();
    assert_eq!(z.ram_bytes(), 0);
    assert_eq!(z.io_split().unwrap().disk_written, 3);
    assert_eq!(read(&z, 1, 2), [2, 3]);
}

#[test]
fn a_never_written_chunk_reads_as_zeros_without_being_allocated() {
    let t = TieredBlob::new(MemBlob::new(), 4 * C).unwrap();
    t.write_at(3 * C, &[5]).unwrap();
    assert_eq!(t.ram_bytes(), C);
    let zeros = read(&t, 0, (3 * C) as usize);
    assert!(zeros.iter().all(|&b| b == 0));
    assert_eq!(t.ram_bytes(), C, "reading did not allocate");
    assert_eq!(t.io_split().unwrap().ram_read, 3 * C);
}

#[test]
fn the_io_split_counts_each_tier_and_the_store_reports_the_disk_half() {
    let cap = 2 * C;
    let t = TieredBlob::new(MemBlob::new(), cap).unwrap();
    t.write_at(0, &vec![1u8; C as usize]).unwrap();
    t.write_at(cap, &vec![2u8; 3000]).unwrap();
    t.write_at(cap - 10, &[3u8; 20]).unwrap();
    let _ = read(&t, 0, 100);
    let _ = read(&t, cap + 5, 50);
    let _ = read(&t, cap - 4, 8);
    assert_eq!(
        t.io_split().unwrap(),
        IoSplit {
            ram_read: 100 + 4,
            ram_written: C + 10,
            disk_read: 50 + 4,
            disk_written: 3000 + 10
        }
    );
    assert_eq!(t.disk_bytes(), (54, 3010));

    // A store over a tier the size of its columns does no disk I/O at all.
    let store: Store<common::Fq2> =
        Store::new(Box::new(TieredBlob::new(MemBlob::new(), 8 * C).unwrap()));
    let rows = common::rows_v2(4096, 1);
    let c = store.create_from(&rows).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), rows);
    assert_eq!(store.io_bytes_disk(), Some((0, 0)));
    assert_eq!(store.io_split().unwrap().ram_written, 4096 * 32);
    assert_eq!(store.io_bytes(), (4096 * 32, 4096 * 32));
    // One the size of half its columns spills the upper half.
    let store: Store<common::Fq2> = Store::new(Box::new(
        TieredBlob::new(MemBlob::new(), 4096 * 32 / 2).unwrap(),
    ));
    let c = store.create_from(&rows).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), rows);
    assert_eq!(store.io_bytes_disk(), Some((4096 * 16, 4096 * 16)));
    // The plain blobs answer too: memory is all RAM, a file all device.
    let mem: Store<common::Fq2> = Store::new(Box::new(MemBlob::new()));
    let c = mem.create_from(&rows).unwrap();
    let _ = mem.to_vec(c).unwrap();
    assert_eq!(mem.io_bytes_disk(), Some((0, 0)));
    assert_eq!(mem.io_split().unwrap().ram(), (4096 * 32, 4096 * 32));
    let file: Store<common::Fq2> =
        Store::new(Box::new(FileBlob::temp_in(common::temp_dir()).unwrap()));
    let c = file.create_from(&rows).unwrap();
    let _ = file.to_vec(c).unwrap();
    assert_eq!(file.io_bytes_disk(), Some((4096 * 32, 4096 * 32)));
    assert_eq!(file.io_split().unwrap().ram(), (0, 0));
}

#[test]
fn the_tier_over_a_sealed_file_keeps_ram_plaintext_and_the_file_sealed() {
    let file = FileBlob::temp_in(common::temp_dir()).unwrap();
    let path = file.path().unwrap().to_path_buf();
    let sealed = SealedBlob::new(file).unwrap();
    // A cap off a sealed chunk is rounded down to one, so the file's
    // chunks are the space's.
    let t = TieredBlob::new(sealed, 2 * C + 512).unwrap();
    let cap = t.ram_cap();
    assert_eq!(cap, 2 * C);
    // A recognisable row under the cap, one across it, one past it.
    let under = pattern(0, 4096, 11);
    let across = pattern(cap - 2048, 4096, 12);
    let past = pattern(cap + 65536, 4096, 13);
    t.write_at(0, &under).unwrap();
    t.write_at(cap - 2048, &across).unwrap();
    t.write_at(cap + 65536, &past).unwrap();
    assert_eq!(read(&t, 0, 4096), under);
    assert_eq!(read(&t, cap - 2048, 4096), across);
    assert_eq!(read(&t, cap + 65536, 4096), past);
    assert_eq!(t.ram_bytes(), cap, "the whole tier is touched");
    // The sealed blob seals a sub-chunk write when the chunk leaves its
    // open table or on flush: flush, then look at the file.
    t.flush().unwrap();
    // The file holds ciphertext: no 64-byte run of any row appears in it.
    let disk = std::fs::read(&path).unwrap();
    assert!(!disk.is_empty());
    for (name, row) in [("under", &under), ("across", &across), ("past", &past)] {
        for w in row.windows(64).step_by(64) {
            assert!(
                !disk.windows(64).any(|d| d == w),
                "{name}: a plaintext run reached the file"
            );
        }
    }
    // The device saw only the part past the cap, in sealed chunks; the
    // split's disk half is the plaintext bytes the tier sent down.
    let split = t.io_split().unwrap();
    assert_eq!(split.disk_written, 2048 + 4096);
    assert_eq!(split.ram_written, 4096 + 2048);
    assert_eq!(split.disk_read, 2048 + 4096);
    // The sealed blob's own count from below is larger by the tags and the
    // whole-chunk seals.
    let below = t.inner().io_split().unwrap();
    assert!(
        below.disk_written > split.disk_written,
        "{below:?} vs {split:?}"
    );
    assert_eq!(below.ram_written, 0);
    // The other order would seal the RAM tier for nothing: say so by
    // building it and seeing every byte go through the cipher.
    let wrong = SealedBlob::new(TieredBlob::new(MemBlob::new(), 2 * C + 512).unwrap()).unwrap();
    wrong.write_at(0, &under).unwrap();
    assert_eq!(read(&wrong, 0, 4096), under);
    wrong.flush().unwrap();
    let inner = wrong.io_split().unwrap();
    assert!(
        inner.ram_written >= 65536 + 16,
        "sealed above the tier: a whole sealed chunk of ciphertext in RAM"
    );
}

#[test]
fn a_store_over_the_tier_reads_zero_rows_and_reuses_the_low_regions() {
    use pnp_store::Element;
    // Columns of 2048 rows (64 KiB, one alignment unit): a tier of three
    // such columns holds a live set of three, whatever is created and
    // released, because `create` takes the lowest parked region.
    let col = 2048usize;
    let cap = 3 * col as u64 * 32;
    let store: Store<common::Fq2> =
        Store::new(Box::new(TieredBlob::new(MemBlob::new(), cap).unwrap()));
    let rows = common::rows_v2(col, 5);
    let mut live = Vec::new();
    for round in 0..20 {
        // Create three, release two (the first two), keep one — the
        // classic short-lived pattern; then next round the two released
        // regions (offsets 0 and 1) come back before anything new.
        let a = store.create_from(&rows).unwrap();
        let b = store.create_from(&rows).unwrap();
        let c = store.create(col).unwrap();
        store.write(c, col - 1, &[rows[0]]).unwrap();
        assert_eq!(store.to_vec(a).unwrap(), rows, "round {round}");
        let mut got = vec![common::Fq2::zero(); col];
        store.read(c, 0, &mut got).unwrap();
        assert!(got[..col - 1].iter().all(|x| *x == common::Fq2::zero()));
        assert_eq!(got[col - 1], rows[0]);
        store.release(a);
        store.release(b);
        store.release(c);
        live.push(round);
        assert_eq!(
            store.io_bytes_disk(),
            Some((0, 0)),
            "round {round}: three columns fit the three-column tier"
        );
        assert!(
            store.reserved() <= cap,
            "round {round}: reserved {} over the tier {cap}",
            store.reserved()
        );
    }
    assert_eq!(store.reserved(), cap);
}

#[test]
fn the_tier_is_read_from_many_threads_at_once() {
    let cap = 4 * C;
    let t = Arc::new(TieredBlob::new(MemBlob::new(), cap).unwrap());
    let bytes = pattern(0, (6 * C) as usize, 21);
    t.write_at(0, &bytes).unwrap();
    std::thread::scope(|s| {
        for i in 0..8u64 {
            let t = Arc::clone(&t);
            let bytes = &bytes;
            s.spawn(move || {
                let mut rng = ChaCha20Rng::seed_from_u64(i);
                for _ in 0..200 {
                    let off = rng.gen_range(0..6 * C);
                    let l = rng.gen_range(0..=(6 * C - off).min(100_000)) as usize;
                    assert_eq!(read(&*t, off, l), bytes[off as usize..off as usize + l]);
                }
            });
        }
    });
}

#[test]
fn a_tier_beyond_reason_is_refused_and_the_inner_blob_is_truncated_on_open() {
    assert_eq!(
        TieredBlob::new(MemBlob::new(), u64::MAX)
            .err()
            .map(|e| e.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );
    let inner = Arc::new(MemBlob::new());
    inner.write_at(0, &[1, 2, 3]).unwrap();
    let t = TieredBlob::new(Arc::clone(&inner), C).unwrap();
    assert_eq!(
        inner.len(),
        0,
        "a new tier starts the device empty, as a new sealed session does"
    );
    assert_eq!(t.len(), 0);
}

/// A blob that records every write it is given.
struct Recording {
    inner: MemBlob,
    writes: std::sync::Mutex<Vec<(u64, usize)>>,
}

impl Blob for Recording {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.writes.lock().unwrap().push((off, from.len()));
        self.inner.write_at(off, from)
    }
}

/// The write-through tier's flush writes only the 64 KiB units a write
/// touched since the last flush — never the whole megabyte a neighbour
/// shares (a re-seal of a column the last record vouched for would advance its
/// generation past the record's; the `tiered.rs` module doc has the kill that
/// found it). Every byte still reads back.
#[test]
fn the_write_through_flush_writes_only_the_dirty_units() {
    use pnp_store::DIRTY_UNIT;
    let unit = DIRTY_UNIT as u64;
    let t = TieredBlob::write_through(
        Recording {
            inner: MemBlob::new(),
            writes: Default::default(),
        },
        4 * TIER_CHUNK as u64,
    )
    .unwrap();
    // Four "columns" of 256 KiB in one tier chunk: write the first, flush;
    // write the third, flush; a byte in the last unit of the chunk, flush.
    let a = pattern(0, 4 * DIRTY_UNIT, 1);
    t.write_at(0, &a).unwrap();
    t.flush_tier().unwrap();
    let c = pattern(8 * unit, 4 * DIRTY_UNIT, 2);
    t.write_at(8 * unit, &c).unwrap();
    t.flush_tier().unwrap();
    t.write_at(16 * unit - 1, &[7]).unwrap();
    t.flush_tier().unwrap();
    // Nothing dirty: no write.
    t.flush_tier().unwrap();
    let writes = t.inner().writes.lock().unwrap().clone();
    assert_eq!(
        writes,
        vec![
            (0, 4 * DIRTY_UNIT),
            (8 * unit, 4 * DIRTY_UNIT),
            (15 * unit, DIRTY_UNIT)
        ],
        "one write per run of dirty units, nothing for the untouched neighbours"
    );
    assert_eq!(t.flushed_bytes(), 9 * unit);
    assert_eq!(read(&t, 0, 4 * DIRTY_UNIT), a);
    assert_eq!(read(&t, 8 * unit, 4 * DIRTY_UNIT), c);
    assert_eq!(read(t.inner(), 16 * unit - 1, 1), vec![7]);
    // A short write in the next chunk dirties one unit there and nothing in
    // the first chunk; the flush stops at the logical length (8 bytes of
    // the unit exist).
    t.write_at(TIER_CHUNK as u64 + 3 * unit + 5, &[1, 2, 3])
        .unwrap();
    t.flush_tier().unwrap();
    let last = t.inner().writes.lock().unwrap().last().copied().unwrap();
    assert_eq!(last, (TIER_CHUNK as u64 + 3 * unit, 8));
    assert_eq!(t.inner().writes.lock().unwrap().len(), 4);
}

/// A checkpoint flushes the dirty units under the record's columns and no
/// other (the record vouches for those alone); the rest stay dirty for the
/// record that names them, or for never.
#[test]
fn the_write_through_flush_for_the_live_ranges_leaves_the_rest_dirty() {
    use pnp_store::DIRTY_UNIT;
    let unit = DIRTY_UNIT as u64;
    let t = TieredBlob::write_through(
        Recording {
            inner: MemBlob::new(),
            writes: Default::default(),
        },
        4 * TIER_CHUNK as u64,
    )
    .unwrap();
    let a = pattern(0, 4 * DIRTY_UNIT, 1);
    let b = pattern(8 * unit, 4 * DIRTY_UNIT, 2);
    let c = pattern(TIER_CHUNK as u64 + 2 * unit, 2 * DIRTY_UNIT, 3);
    t.write_at(0, &a).unwrap();
    t.write_at(8 * unit, &b).unwrap();
    t.write_at(TIER_CHUNK as u64 + 2 * unit, &c).unwrap();
    // The record names `a`, and a few bytes inside `c`'s first unit.
    t.flush_tier_for(&[(0, 4 * unit), (TIER_CHUNK as u64 + 2 * unit + 100, 10)])
        .unwrap();
    let writes = t.inner().writes.lock().unwrap().clone();
    assert_eq!(
        writes,
        vec![
            (0, 4 * DIRTY_UNIT),
            (TIER_CHUNK as u64 + 2 * unit, DIRTY_UNIT)
        ],
        "the live units, a touched unit whole; `b` and the rest of `c` stay dirty"
    );
    assert_eq!(t.flushed_bytes(), 5 * unit);
    // The next full flush writes what was left: `b`, and `c`'s other unit.
    t.flush_tier().unwrap();
    let writes = t.inner().writes.lock().unwrap().clone();
    assert_eq!(
        &writes[2..],
        &[
            (8 * unit, 4 * DIRTY_UNIT),
            (TIER_CHUNK as u64 + 3 * unit, DIRTY_UNIT)
        ]
    );
    t.flush_tier().unwrap();
    assert_eq!(
        t.inner().writes.lock().unwrap().len(),
        4,
        "nothing dirty: no write"
    );
    // An empty live set flushes nothing and forgets nothing.
    t.write_at(0, &a).unwrap();
    t.flush_tier_for(&[]).unwrap();
    assert_eq!(t.inner().writes.lock().unwrap().len(), 4);
    t.flush_tier().unwrap();
    assert_eq!(t.inner().writes.lock().unwrap().len(), 5);
    assert_eq!(read(&t, 8 * unit, 4 * DIRTY_UNIT), b);
    assert_eq!(
        read(t.inner(), TIER_CHUNK as u64 + 2 * unit, 2 * DIRTY_UNIT),
        c
    );
}

// ---- a chunk is loaded with no lock held --------------------------------

/// A device that, once, does something to the tier above it from inside
/// one of its own reads - after the bytes of that read are taken, so the
/// load above goes on with what the device held BEFORE. What a second
/// thread does between a loader's look at an empty slot and its return,
/// made deterministic.
struct Meddling {
    inner: MemBlob,
    once: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Blob for Meddling {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_at(off, into)?;
        let meddle = self.once.lock().unwrap().take();
        if let Some(f) = meddle {
            f();
        }
        Ok(())
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
}

/// A write-through tier over a device that holds `on_device` at 0, nothing
/// of it in memory, and `meddle` armed to run inside the first device read.
fn meddled(
    on_device: &[u8],
    meddle: impl FnOnce(&TieredBlob<Arc<Meddling>>) + Send + 'static,
) -> Arc<TieredBlob<Arc<Meddling>>> {
    let device = Arc::new(Meddling {
        inner: MemBlob::new(),
        once: Default::default(),
    });
    device.inner.write_at(0, on_device).unwrap();
    let tier = Arc::new(TieredBlob::write_through(Arc::clone(&device), 4 * C).unwrap());
    let above = Arc::downgrade(&tier);
    *device.once.lock().unwrap() = Some(Box::new(move || {
        meddle(&above.upgrade().expect("the tier is alive"))
    }));
    tier
}

/// Under a clock: with a lock held across the device read each of these
/// would wait on itself for ever.
fn within_a_minute<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(f());
    });
    wait.recv_timeout(std::time::Duration::from_secs(60))
        .expect("the tier did not answer: a lock was held across the device read")
}

/// What reached the tier while a chunk was being loaded from the device
/// stays: the load looks at the slot again and keeps what it finds there.
#[test]
fn a_write_that_lands_while_a_chunk_is_loaded_is_what_the_tier_holds() {
    let old = pattern(0, C as usize, 71);
    // The whole chunk rewritten meanwhile.
    let (old_c, new) = (old.clone(), pattern(0, C as usize, 72));
    let new_c = new.clone();
    let (got, again, device) = within_a_minute(move || {
        let t = meddled(&old_c, move |t| t.write_at(0, &new_c).unwrap());
        let got = read(&*t, 0, C as usize);
        let again = read(&*t, 0, C as usize);
        t.flush().unwrap();
        let mut device = vec![0u8; C as usize];
        t.inner().inner.read_at(0, &mut device).unwrap();
        (got, again, device)
    });
    assert!(
        got == new && again == new,
        "the read that loaded the chunk, and the next, see the write"
    );
    assert!(device == new, "and the flush writes it down");
    assert_ne!(old, new);
    // A part of the chunk rewritten meanwhile: the device's other bytes
    // with the written part over them.
    let part = pattern(5000, 3000, 73);
    let (old_c, part_c) = (old.clone(), part.clone());
    let got = within_a_minute(move || {
        let t = meddled(&old_c, move |t| t.write_at(5000, &part_c).unwrap());
        read(&*t, 0, C as usize)
    });
    assert!(
        got[..5000] == old[..5000] && got[5000..8000] == part[..] && got[8000..] == old[8000..]
    );
    // A second reader meanwhile: both read the device, one chunk is kept,
    // and it is counted resident once.
    let (old_c, old_d) = (old.clone(), old.clone());
    let (got, resident, disk_read) = within_a_minute(move || {
        let t = meddled(&old_c, move |t| {
            assert!(read(t, 100, 50) == old_d[100..150])
        });
        let got = read(&*t, 0, C as usize);
        (got, t.ram_bytes(), t.io_split().unwrap().disk_read)
    });
    assert!(got == old);
    assert_eq!(resident, C, "one chunk resident, whoever loaded it");
    assert_eq!(disk_read, 2 * C, "the device was read by both");
}

/// A truncation that lands while a chunk is being loaded takes the chunk:
/// what was read of it is not kept, and the space reads zeros when the
/// blob is extended again.
#[test]
fn a_truncation_that_lands_while_a_chunk_is_loaded_leaves_nothing_of_it() {
    let old = pattern(0, C as usize, 74);
    let zeros = within_a_minute(move || {
        let t = meddled(&old, |t| t.set_len(0).unwrap());
        let mut during = vec![0u8; 4096];
        let _ = t.read_at(0, &mut during); // the caller's race: whatever it answers
        assert_eq!(t.len(), 0);
        assert_eq!(t.ram_bytes(), 0, "nothing of the truncated chunk is held");
        t.set_len(C).unwrap();
        read(&*t, 0, C as usize)
    });
    assert!(
        zeros.iter().all(|b| *b == 0),
        "the space past a truncation reads zeros, not what the device held before it"
    );
}
