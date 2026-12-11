//! The window pass with the reach carried (`for_each_window_carried`)
//! against the pass that reads every band whole (`for_each_window_across`):
//! the same bands, byte for byte, at every shape — the carried ones, the
//! ones that fall back (a window of the whole column, a reach past it,
//! windows that do not divide the column, a work area too small) — on a
//! blob that names a unit, on a sealed blob on and off the calling thread,
//! and on a RAM tier above one. Where a column is carried every read is
//! whole units, the pass announces exactly the reads it then makes, and on
//! a sealed blob each chunk is opened once and none in part.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pnp_store::{
    for_each_window_across, for_each_window_carried, Blob, ColId, MemBlob, SealedBlob, Store,
    TieredBlob, CHUNK,
};
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// What a blob was asked: a hint, or a read.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Advise(Vec<(u64, u64)>),
    Read(u64, u64),
}

/// Memory that reads in units of `unit` bytes, and logs what it is asked.
struct Unit {
    inner: MemBlob,
    unit: usize,
    log: Mutex<Vec<Event>>,
}

impl Unit {
    fn new(unit: usize) -> Arc<Self> {
        Arc::new(Unit {
            inner: MemBlob::new(),
            unit,
            log: Mutex::new(Vec::new()),
        })
    }
    fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Blob for Unit {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.log
            .lock()
            .unwrap()
            .push(Event::Read(off, into.len() as u64));
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        self.log
            .lock()
            .unwrap()
            .push(Event::Advise(ranges.to_vec()));
    }
    fn whole_bytes(&self) -> usize {
        self.unit
    }
}

type Bands = Vec<(usize, Vec<Vec<Fq2>>)>;

fn today(cols: &[(&Store<Fq2>, ColId)], block: usize, reach: usize) -> Bands {
    let mut seen = Vec::new();
    for_each_window_across(cols, block, reach, |s, b| seen.push((s, b.to_vec()))).unwrap();
    seen
}

fn carried(cols: &[(&Store<Fq2>, ColId)], block: usize, reach: usize, work: &mut [Fq2]) -> Bands {
    let mut seen = Vec::new();
    for_each_window_carried(cols, block, reach, work, |s, b| seen.push((s, b.to_vec()))).unwrap();
    seen
}

/// Band `i` of the window at `start` is row `(start + i − reach) mod n`.
fn naive(col: &[Fq2], start: usize, len: usize, reach: usize) -> Vec<Fq2> {
    let n = col.len();
    (0..len + 2 * reach)
        .map(|i| col[(start + i + n * (reach / n + 1) - reach) % n])
        .collect()
}

/// The pass's rule, restated: the lookahead of a column of `unit` rows, if
/// it is carried.
fn lookahead(unit: usize, n: usize, block: usize, reach: usize) -> Option<usize> {
    let h = reach.div_ceil(unit) * unit;
    (unit > 1
        && h != reach
        && block < n
        && n.is_multiple_of(block)
        && block.is_multiple_of(unit)
        && 2 * h <= block)
        .then_some(h)
}

/// The log as alternating rounds of hints and reads: each round of hints
/// must name, in order, exactly the reads of the round after it.
fn hints_are_the_reads(log: &[Event]) {
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    let mut rounds: Vec<(Vec<(u64, u64)>, Vec<(u64, u64)>)> = Vec::new();
    let mut hinting = false;
    for e in log {
        match e {
            Event::Advise(r) => {
                if !hinting {
                    rounds.push((Vec::new(), Vec::new()));
                    hinting = true;
                }
                rounds.last_mut().unwrap().0.extend_from_slice(r);
            }
            Event::Read(off, len) => {
                hinting = false;
                rounds
                    .last_mut()
                    .expect("a read before any hint")
                    .1
                    .push((*off, *len));
            }
        }
    }
    for (i, (hint, reads)) in rounds.iter().enumerate() {
        assert_eq!(hint, reads, "window {i}: announced and read");
    }
}

#[test]
fn carried_bands_are_todays_on_random_shapes() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xca77);
    let mut carried_shapes = 0;
    for round in 0..1500 {
        // Rows per unit: 1 is a blob with none (never carried).
        let u = [1usize, 2, 4, 8, 64][rng.gen_range(0..5)];
        let (n, block, reach) = if rng.gen_bool(0.6) {
            // A shape the carry may take: windows of whole units, at least
            // two lookaheads (or a little short of that), dividing the column.
            let reach = rng.gen_range(0..3 * u + 2);
            let h = (reach.div_ceil(u) * 2).max(1);
            let block = u * rng.gen_range(h.saturating_sub(1).max(1)..h + 3);
            (block * rng.gen_range(2..6), block, reach)
        } else {
            let n = rng.gen_range(1..200);
            (n, rng.gen_range(1..n + 8), rng.gen_range(0..20))
        };
        let unit = Unit::new(u * 32);
        let a = Store::<Fq2>::new(Box::new(unit.clone()));
        let b = Store::<Fq2>::new(Box::new(MemBlob::new()));
        assert_eq!(a.whole_rows(), u);
        let c0 = rows_v2(n, 2 * round);
        let c1 = rows_v2(n, 2 * round + 1);
        // A column written below a unit boundary only: the rows above its
        // extent read as zeros, on either path.
        let extent = (rng.gen_range(0..=n) / u * u).min(n);
        let mut c2 = c1.clone();
        c2[extent..].fill(Fq2::from(0u64));
        let ia0 = a.create_from(&c0).unwrap();
        let ia2 = a.create(n).unwrap();
        a.write(ia2, 0, &c2[..extent]).unwrap();
        let ib1 = b.create_from(&c1).unwrap();
        let cols = [(&a, ia0), (&b, ib1), (&a, ia2)];
        let h = lookahead(u, n, block, reach);
        // No room, room for the first carried column only, room for all.
        let per = h.map_or(0, |h| 2 * (reach + h));
        let mut work = vec![Fq2::from(0u64); [0, per, 3 * per + 5][rng.gen_range(0..3)]];
        unit.take();
        let want = today(&cols, block, reach);
        let todays_log = unit.take();
        let got = carried(&cols, block, reach, &mut work);
        let log = unit.take();
        assert_eq!(
            got,
            want,
            "n {n} block {block} reach {reach} unit {u} work {}",
            work.len()
        );
        for (start, bands) in &got {
            let len = block.min(n - start);
            for (band, col) in bands.iter().zip([&c0, &c1, &c2]) {
                assert_eq!(
                    band,
                    &naive(col, *start, len, reach),
                    "n {n} block {block} reach {reach} start {start}"
                );
            }
        }
        match h {
            Some(_) if work.len() >= 2 * per => {
                // Both of the unit store's columns carried: whole units only,
                // and the hints are the reads.
                carried_shapes += 1;
                let whole = (u * 32) as u64;
                for e in &log {
                    if let Event::Read(off, len) = e {
                        assert!(off % whole == 0 && len % whole == 0, "n {n} block {block} reach {reach} unit {u}: a part of a unit at {off} + {len}");
                    }
                }
                hints_are_the_reads(&log);
            }
            Some(_) => {}
            None => assert_eq!(
                log, todays_log,
                "n {n} block {block} reach {reach} unit {u}: not carried, read as today"
            ),
        }
    }
    assert!(carried_shapes > 80, "only {carried_shapes} shapes carried");
}

#[test]
fn the_edges_of_the_carry_are_todays_bands() {
    // A window of two lookaheads, one short of it (not carried), two
    // windows only, a reach past one unit and past two; a window of the
    // whole column (tiled bands, as the device bridge takes them) and one
    // longer than it; a reach longer than the column.
    let u = 8;
    for (n, block, reach) in [
        (64, 32, 9),
        (64, 24, 9),
        (96, 48, 17),
        (64, 32, 17),
        (128, 64, 17),
        (32, 16, 1),
        (16, 8, 3),
        (64, 64, 7),
        (64, 100, 7),
        (16, 8, 20),
        (64, 8, 7),
    ] {
        let unit = Unit::new(u * 32);
        let a = Store::<Fq2>::new(Box::new(unit.clone()));
        let col = rows_v2(n, n as u64 + reach as u64);
        let c = a.create_from(&col).unwrap();
        let mut work = vec![Fq2::from(0u64); 1 << 10];
        let want = today(&[(&a, c)], block, reach);
        let todays_log = unit.take();
        assert_eq!(
            carried(&[(&a, c)], block, reach, &mut work),
            want,
            "n {n} block {block} reach {reach}"
        );
        let log = unit.take();
        if lookahead(u, n, block, reach).is_some() {
            hints_are_the_reads(&log);
            assert!(
                log.iter().all(
                    |e| !matches!(e, Event::Read(off, len) if off % 256 != 0 || len % 256 != 0)
                ),
                "n {n} block {block} reach {reach}"
            );
        } else {
            assert_eq!(
                log, todays_log,
                "n {n} block {block} reach {reach}: as today"
            );
        }
    }
}

/// Run `f` on this thread as worker 0 of a pool of four — a wasm32 host's
/// shape, where the sealed blob's pipeline is real.
fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

#[test]
fn on_a_sealed_scratch_each_chunk_is_opened_once_and_none_in_part() {
    on_a_pool(|| {
        // 32 chunks a column, windows of four, the numerator's reach.
        let (n, block, reach) = (1usize << 16, 1usize << 13, 7);
        let rows = CHUNK / 32;
        let sealed = Arc::new(
            SealedBlob::new(MemBlob::new())
                .unwrap()
                .on_the_calling_thread(),
        );
        let store = Store::<Fq2>::new(Box::new(sealed.clone()));
        assert_eq!(store.whole_rows(), rows);
        let cols: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 70 + i)).collect();
        let ids: Vec<ColId> = cols.iter().map(|c| store.create_from(c).unwrap()).collect();
        store.flush().unwrap();
        let refs: Vec<(&Store<Fq2>, ColId)> = ids.iter().map(|&c| (&store, c)).collect();
        let chunks = (3 * n / rows) as u64;
        let s0 = sealed.stats();
        let want = today(&refs, block, reach);
        let s1 = sealed.stats();
        // Today: a part of a chunk at each end of every band of every window.
        assert_eq!(s1.part_reads - s0.part_reads, 2 * 3 * (n / block) as u64);
        assert!(
            s1.opened - s0.opened > chunks,
            "today opens some chunks twice"
        );
        // The open table that today's parts filled goes, so it serves
        // nothing below.
        store.flush().unwrap();
        let s1 = sealed.stats();
        let mut work = vec![Fq2::from(0u64); 3 * 2 * (reach + rows)];
        assert_eq!(store.carried_bands(), 0);
        assert_eq!(carried(&refs, block, reach, &mut work), want);
        assert_eq!(store.carried_bands(), 3 * (n / block) as u64);
        let s2 = sealed.stats();
        assert_eq!(s2.part_reads - s1.part_reads, 0, "no part of a chunk");
        assert_eq!(s2.table_hits - s1.table_hits, 0);
        assert_eq!(
            s2.whole_read - s1.whole_read,
            chunks,
            "every chunk read whole, once"
        );
        assert_eq!(s2.opened - s1.opened, chunks, "every chunk opened once");
        // A reach past a chunk: a lookahead of two, windows of four.
        let (block, reach) = (4 * rows, rows + 1);
        let want = today(&refs, block, reach);
        let mut work = vec![Fq2::from(0u64); 3 * 2 * (reach + 2 * rows)];
        store.flush().unwrap();
        let s3 = sealed.stats();
        assert_eq!(carried(&refs, block, reach, &mut work), want);
        let s4 = sealed.stats();
        assert_eq!(
            (s4.part_reads - s3.part_reads, s4.opened - s3.opened),
            (0, chunks)
        );
    });
}

#[test]
fn sealed_with_tasks_and_under_a_tier_the_bands_are_todays() {
    let (n, block, reach) = (1usize << 15, 1usize << 12, 7);
    let rows = CHUNK / 32;
    let cols: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 90 + i)).collect();
    let column = (n * 32) as u64;
    // Read-ahead and write-behind on tasks (natively), the tier's cap a
    // chunk multiple in the middle of the second column (so one column is
    // in RAM, one straddles, one is on the device) in both of the tier's
    // modes, and caps off a chunk, which the default tier rounds down to
    // one so that its device still reads whole chunks.
    for (tier, cap) in [
        (None, 0),
        (Some(false), column + 3 * CHUNK as u64),
        (Some(true), column + 3 * CHUNK as u64),
        (Some(false), column + 32),
        (Some(false), column + 3 * CHUNK as u64 + 33_280),
    ] {
        let sealed = Arc::new(SealedBlob::new(MemBlob::new()).unwrap());
        let blob: Box<dyn Blob> = match tier {
            None => Box::new(sealed.clone()),
            Some(false) => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
            Some(true) => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
        };
        let store = Store::<Fq2>::new(blob);
        assert_eq!(store.whole_rows(), rows, "tier {tier:?} cap {cap}");
        let ids: Vec<ColId> = cols.iter().map(|c| store.create_from(c).unwrap()).collect();
        store.flush().unwrap();
        let refs: Vec<(&Store<Fq2>, ColId)> = ids.iter().map(|&c| (&store, c)).collect();
        let want = today(&refs, block, reach);
        for (start, bands) in &want {
            for (band, col) in bands.iter().zip(&cols) {
                assert_eq!(band, &naive(col, *start, block, reach));
            }
        }
        let before = sealed.stats();
        let mut work = vec![Fq2::from(0u64); 3 * 2 * (reach + rows)];
        assert_eq!(
            carried(&refs, block, reach, &mut work),
            want,
            "tier {tier:?} cap {cap}"
        );
        assert_eq!(
            sealed.stats().part_reads - before.part_reads,
            0,
            "tier {tier:?} cap {cap}"
        );
    }
}

/// The default tier's cap is rounded down to its device's unit: a sealed
/// chunk under a sealed blob, nothing under a plain one; the write-through
/// tier keeps it (its device sees the space's own offsets).
#[test]
fn the_default_tier_rounds_its_cap_to_the_devices_unit() {
    let c = CHUNK as u64;
    for cap in [0, 32, c - 1, c, c + 33_280, 7 * c + 1, 7 * c] {
        let sealed = TieredBlob::new(SealedBlob::new(MemBlob::new()).unwrap(), cap).unwrap();
        assert_eq!(sealed.ram_cap(), cap / c * c, "sealed, cap {cap}");
        assert_eq!(
            Store::<Fq2>::new(Box::new(sealed)).whole_rows(),
            CHUNK / 32,
            "sealed, cap {cap}"
        );
        assert_eq!(
            TieredBlob::new(MemBlob::new(), cap).unwrap().ram_cap(),
            cap,
            "plain, cap {cap}"
        );
        assert_eq!(
            TieredBlob::write_through(SealedBlob::new(MemBlob::new()).unwrap(), cap)
                .unwrap()
                .ram_cap(),
            cap,
            "write-through, cap {cap}"
        );
    }
}

/// With the window pass's read-ahead primer on (`Store::set_prime`) the
/// carried bands, and the bands read whole, are today's — on memory, on a
/// sealed blob on the calling thread, and under a tier of either mode with
/// its cap inside the second column — and every sealed counter is what the
/// same passes leave with it off: each chunk opened once, none in part.
#[test]
fn with_the_primer_on_the_carried_bands_and_the_sealed_counters_are_todays() {
    on_a_pool(|| {
        let (n, block, reach) = (1usize << 15, 1usize << 12, 7);
        let rows = CHUNK / 32;
        let cols: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 110 + i)).collect();
        let cap = (n * 32) as u64 + 3 * CHUNK as u64;
        for blob_kind in 0..4 {
            let runs = [false, true].map(|prime| {
                let sealed = Arc::new(
                    SealedBlob::new(MemBlob::new())
                        .unwrap()
                        .on_the_calling_thread(),
                );
                let blob: Box<dyn Blob> = match blob_kind {
                    0 => Box::new(MemBlob::new()),
                    1 => Box::new(sealed.clone()),
                    2 => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                    _ => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
                };
                let store = Store::<Fq2>::new(blob);
                let ids: Vec<ColId> = cols.iter().map(|c| store.create_from(c).unwrap()).collect();
                store.flush().unwrap();
                let refs: Vec<(&Store<Fq2>, ColId)> = ids.iter().map(|&c| (&store, c)).collect();
                store.set_prime(prime);
                let whole = today(&refs, block, reach);
                let mut work = vec![Fq2::from(0u64); 3 * 2 * (reach + rows)];
                let got = carried(&refs, block, reach, &mut work);
                store.set_prime(false);
                assert_eq!(got, whole, "blob {blob_kind} primer {prime}");
                for (start, bands) in &got {
                    for (band, col) in bands.iter().zip(&cols) {
                        assert_eq!(
                            band,
                            &naive(col, *start, block, reach),
                            "blob {blob_kind} primer {prime}"
                        );
                    }
                }
                assert_eq!(
                    store.carried_bands() > 0,
                    blob_kind > 0,
                    "blob {blob_kind}: carried"
                );
                (got, sealed.stats())
            });
            assert_eq!(
                runs[0], runs[1],
                "blob {blob_kind}: the bands and the sealed counters with the primer off and on"
            );
        }
    });
}
