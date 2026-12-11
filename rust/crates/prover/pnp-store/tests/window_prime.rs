//! The window pass's read-ahead primer (`Store::set_prime`, `Blob::prime`):
//! with it on, a prime of a read's own offset comes just before each read
//! of the device that does not start where the previous one ended, and
//! nowhere else — on a sealed blob on the calling thread for its payload
//! reads at the device's offsets (the band read whole, the reach carried,
//! the strips), the tags' reads counting neither way; on a plain blob for
//! the store's reads (the band read whole through `read_wrapped`, the
//! strips' runs), never at offset 0. With it off there is none. Either way
//! the bands are the same and the device sees the same reads. A store says
//! it has a primer only where its primes reach a device.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pnp_store::{
    class_strips, for_each_window_layout, Blob, ColId, ColLayout, IoSplit, MemBlob, Scratch,
    SealedBlob, SealedStats, Store, TieredBlob, CHUNK, STRIP_UNIT_ROWS,
};

/// What the device was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(u64, usize),
    Prime(u64),
}

/// Memory that logs its reads and its primes.
#[derive(Default)]
struct Device {
    inner: MemBlob,
    log: Mutex<Vec<Op>>,
}

impl Device {
    fn take(&self) -> Vec<Op> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Blob for Device {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.log.lock().unwrap().push(Op::Read(off, into.len()));
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn prime(&self, off: u64) {
        self.log.lock().unwrap().push(Op::Prime(off));
    }
    fn has_primer(&self) -> bool {
        true
    }
}

/// A blob that logs the reads and the primes it is asked for at its own
/// offsets and passes everything down: what the store asks of a tier.
struct Above<B> {
    inner: B,
    log: Mutex<Vec<Op>>,
}

impl<B> Above<B> {
    fn take(&self) -> Vec<Op> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl<B: Blob> Blob for Above<B> {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.log.lock().unwrap().push(Op::Read(off, into.len()));
        self.inner.read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> std::io::Result<()> {
        self.log
            .lock()
            .unwrap()
            .extend(segs.iter().map(|(o, s)| Op::Read(*o, s.len())));
        self.inner.read_segments(segs)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn flush(&self) -> std::io::Result<()> {
        self.inner.flush()
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        self.inner.advise(ranges)
    }
    fn prime(&self, off: u64) {
        self.log.lock().unwrap().push(Op::Prime(off));
        self.inner.prime(off)
    }
    fn set_priming(&self, on: bool) -> bool {
        self.inner.set_priming(on)
    }
    fn io_split(&self) -> Option<IoSplit> {
        self.inner.io_split()
    }
    fn whole_bytes(&self) -> usize {
        self.inner.whole_bytes()
    }
}

/// Each prime of the log is followed by a read at its offset. Returns the
/// primes' offsets.
fn primes_before_their_reads(log: &[Op]) -> Vec<u64> {
    let mut primes = Vec::new();
    for (i, op) in log.iter().enumerate() {
        if let Op::Prime(p) = *op {
            assert!(
                matches!(log.get(i + 1), Some(&Op::Read(o, _)) if o == p),
                "op {i}: a prime at {p} not followed by its read: {:?}",
                log.get(i + 1)
            );
            primes.push(p);
        }
    }
    primes
}

/// The log's primes against its reads: a read that counts (`counts`) and
/// does not start where the previous counted read ended — `end` before the
/// log's first — has a prime of its own offset just before it, unless it
/// is at 0; a read that continues has none; every prime is followed by
/// the read it primes. Returns how many primes there were.
fn primes_where_reads_break(
    log: &[Op],
    mut end: Option<u64>,
    counts: impl Fn(usize) -> bool,
) -> usize {
    let mut primes = 0;
    for (i, op) in log.iter().enumerate() {
        match *op {
            Op::Prime(p) => {
                primes += 1;
                assert!(
                    matches!(log.get(i + 1), Some(&Op::Read(o, len)) if o == p && counts(len)),
                    "op {i}: a prime at {p} not followed by its read: {:?}",
                    log.get(i + 1)
                );
                assert_ne!(p, 0, "op {i}: a prime at 0");
            }
            Op::Read(o, len) if counts(len) => {
                let primed = i > 0 && log[i - 1] == Op::Prime(o);
                let breaks = end != Some(o) && o != 0;
                assert_eq!(
                    primed, breaks,
                    "op {i}: a read at {o} after one that ended at {end:?}"
                );
                end = Some(o + len as u64);
            }
            Op::Read(..) => assert!(
                i == 0 || !matches!(log[i - 1], Op::Prime(_)),
                "op {i}: a prime before a read that does not count"
            ),
        }
    }
    primes
}

/// The reads of a log, the primes left out.
fn reads(log: &[Op]) -> Vec<Op> {
    log.iter()
        .copied()
        .filter(|op| matches!(op, Op::Read(..)))
        .collect()
}

/// The three ways a column is read in a window pass.
#[derive(Clone, Copy, Debug)]
enum Reader {
    /// The band whole, through `read_wrapped` (no work area to carry in).
    Whole,
    /// The reach carried from window to window.
    Carried,
    /// The four-step's strips, beside a carried natural column.
    Strips,
}

// A column of 2^17 rows (64 sealed chunks), transform blocks of 2^15 (four
// runs), windows of 2^14 (two chunks a run), the numerator's reach.
const K: u32 = 17;
const LOG_BLOCK: u32 = 15;
const WINDOW: usize = 1 << 14;
const REACH: usize = 7;

type Bands = Vec<(usize, Vec<Vec<Fq2>>)>;

/// `col` laid out as the four-step's passes 1 and 2 leave it.
fn laid(col: &[Fq2]) -> Vec<Fq2> {
    let n = col.len();
    let layout = ColLayout::Strips {
        log_block: LOG_BLOCK,
    };
    let mut out = vec![Fq2::from(0u64); n];
    for (t, x) in col.iter().enumerate() {
        out[layout.pos(n, t)] = *x;
    }
    out
}

/// Two columns in `store`, written and flushed, as `reader` reads them.
fn columns(store: &Store<Fq2>, reader: Reader) -> Vec<(ColId, ColLayout)> {
    let n = 1usize << K;
    let a = rows_v2(n, 31);
    let b = rows_v2(n, 32);
    let cols = match reader {
        Reader::Strips => vec![
            (
                store.create_from(&laid(&a)).unwrap(),
                ColLayout::Strips {
                    log_block: LOG_BLOCK,
                },
            ),
            (store.create_from(&b).unwrap(), ColLayout::Natural),
        ],
        _ => vec![
            (store.create_from(&a).unwrap(), ColLayout::Natural),
            (store.create_from(&b).unwrap(), ColLayout::Natural),
        ],
    };
    store.flush().unwrap();
    cols
}

/// One window pass over `cols`, with the work area `reader` wants.
fn pass(store: &Store<Fq2>, cols: &[(ColId, ColLayout)], reader: Reader) -> Bands {
    let n = 1usize << K;
    let rule = class_strips(
        n,
        1 << LOG_BLOCK,
        WINDOW,
        REACH,
        1,
        usize::MAX,
        STRIP_UNIT_ROWS,
    )
    .expect("the shape these tests are for");
    let carry = 2 * (REACH + STRIP_UNIT_ROWS);
    let work = match reader {
        Reader::Whole => 0,
        Reader::Carried => 2 * carry,
        Reader::Strips => rule.gather_rows + rule.carry_rows + carry,
    };
    let mut work = vec![Fq2::from(0u64); work];
    let refs: Vec<(&Store<Fq2>, ColId, ColLayout)> =
        cols.iter().map(|&(c, l)| (store, c, l)).collect();
    let mut bands = Vec::new();
    for_each_window_layout(&refs, WINDOW, REACH, &mut work, |s, b| {
        bands.push((s, b.to_vec()))
    })
    .unwrap();
    bands
}

fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

/// A sealed blob on the calling thread over a logging device, and a store.
fn sealed() -> (Arc<Device>, Arc<SealedBlob<Arc<Device>>>, Store<Fq2>) {
    let device = Arc::new(Device::default());
    let sealed = Arc::new(
        SealedBlob::new(device.clone())
            .unwrap()
            .on_the_calling_thread(),
    );
    let store = Store::new(Box::new(sealed.clone()));
    (device, sealed, store)
}

/// The counters a primer must not move: the chunks read, opened, in part,
/// from the table, and the device calls.
fn counted(a: SealedStats, b: SealedStats) -> [u64; 5] {
    [
        b.whole_read - a.whole_read,
        b.opened - a.opened,
        b.part_reads - a.part_reads,
        b.table_hits - a.table_hits,
        b.device_reads - a.device_reads,
    ]
}

#[test]
fn on_a_sealed_blob_a_prime_comes_before_each_payload_read_that_does_not_continue() {
    on_a_pool(|| {
        for reader in [Reader::Whole, Reader::Carried, Reader::Strips] {
            // Off: today's pass, its bands, its reads and its counters.
            let (device, sealed_off, store) = sealed();
            let cols = columns(&store, reader);
            device.take();
            let s0 = sealed_off.stats();
            let want = pass(&store, &cols, reader);
            let off = device.take();
            let off_counts = counted(s0, sealed_off.stats());
            assert!(
                off.iter().all(|op| matches!(op, Op::Read(..))),
                "{reader:?}: a prime with the primer off"
            );
            match reader {
                Reader::Whole => assert!(store.carried_bands() == 0 && store.strip_bands() == 0),
                Reader::Carried => assert!(store.carried_bands() > 0),
                Reader::Strips => assert!(store.strip_bands() > 0),
            }
            // On: the same bands, the same reads, the same counters, and a
            // prime just before each payload read that breaks the stream.
            let (device, sealed_on, store) = sealed();
            let cols = columns(&store, reader);
            let before = device.take();
            let s0 = sealed_on.stats();
            store.set_prime(true);
            assert!(store.primes());
            let got = pass(&store, &cols, reader);
            store.set_prime(false);
            assert!(!store.primes());
            let on = device.take();
            assert_eq!(got, want, "{reader:?}: the bands");
            assert_eq!(reads(&on), off, "{reader:?}: the device's reads");
            assert_eq!(
                counted(s0, sealed_on.stats()),
                off_counts,
                "{reader:?}: the sealed counters"
            );
            // Where the payload reads before the pass ended: the blob keeps
            // the stream across the switch.
            let end = before.iter().rev().find_map(|op| match *op {
                Op::Read(o, len) if len % CHUNK == 0 => Some(o + len as u64),
                _ => None,
            });
            let primes = primes_where_reads_break(&on, end, |len| len % CHUNK == 0);
            assert!(primes > 0, "{reader:?}: no read broke the stream");
            // Every prime is a payload's offset (past the group's tag
            // chunk), never before the device.
            assert!(
                on.iter().all(
                    |op| !matches!(*op, Op::Prime(p) if p % CHUNK as u64 != 0 || p < CHUNK as u64)
                ),
                "{reader:?}"
            );
            eprintln!("{reader:?}: {} device reads, {primes} primes", off.len());
            // Off again: none.
            pass(&store, &cols, reader);
            assert!(
                device.take().iter().all(|op| matches!(op, Op::Read(..))),
                "{reader:?}: a prime after the primer went off"
            );
        }
    });
}

#[test]
fn on_a_plain_blob_the_store_primes_each_read_that_does_not_continue_never_at_0() {
    for reader in [Reader::Whole, Reader::Strips] {
        let off_store = Store::<Fq2>::new(Box::new(Arc::new(Device::default())));
        let cols = columns(&off_store, reader);
        let want = pass(&off_store, &cols, reader);
        let device = Arc::new(Device::default());
        let store = Store::<Fq2>::new(Box::new(device.clone()));
        let cols = columns(&store, reader);
        let off = {
            device.take();
            pass(&store, &cols, reader);
            device.take()
        };
        assert!(
            off.iter().all(|op| matches!(op, Op::Read(..))),
            "{reader:?}: a prime with the primer off"
        );
        store.set_prime(true);
        let got = pass(&store, &cols, reader);
        store.set_prime(false);
        let on = device.take();
        assert_eq!(got, want, "{reader:?}: the bands");
        assert_eq!(reads(&on), off, "{reader:?}: the device's reads");
        // The store forgets the stream when the primer goes on.
        let primes = primes_where_reads_break(&on, None, |_| true);
        assert!(primes > 0, "{reader:?}");
        // The first column's first band wraps to row 0: a read at 0, after
        // one that ended elsewhere, with no prime.
        let at_0 = on
            .iter()
            .position(|op| matches!(op, Op::Read(0, _)))
            .expect("a read at offset 0");
        assert!(
            at_0 > 0 && !matches!(on[at_0 - 1], Op::Prime(_)),
            "{reader:?}"
        );
        eprintln!("{reader:?}: {} device reads, {primes} primes", off.len());
        pass(&store, &cols, reader);
        assert!(
            device.take().iter().all(|op| matches!(op, Op::Read(..))),
            "{reader:?}: a prime after the primer went off"
        );
    }
}

/// The hosts' composition: the store over a tier of either mode, its cap
/// inside the first column, over the scratch — sealed on the calling thread
/// or plain — over the device. Sealed, the tier and the scratch hand the
/// switch down to the sealed blob, the store primes nothing itself, and
/// the device sees a prime just before each payload read that breaks its
/// stream; plain, the store primes at its own offsets where its reads
/// break, and the tier sends down each of those past its cap at the
/// device's offset, just before the read there, and none under it. Either
/// way the bands, the device's reads and the sealed counters are what the
/// same composition gives with the primer off.
#[test]
fn under_a_tier_the_primes_reach_the_device_at_its_offsets() {
    on_a_pool(|| {
        let cap = (1u64 << K) * 32 / 2 + 3 * CHUNK as u64;
        for sealed in [true, false] {
            for write_through in [false, true] {
                for reader in [Reader::Whole, Reader::Carried, Reader::Strips] {
                    if !sealed && matches!(reader, Reader::Carried) {
                        // A plain tier reads any range whole: nothing to carry.
                        continue;
                    }
                    let label =
                        format!("sealed {sealed}, write-through {write_through}, {reader:?}");
                    let runs = [false, true].map(|prime| {
                        let device = Arc::new(Device::default());
                        let below: Arc<dyn Blob> = device.clone();
                        let scratch = if sealed {
                            Scratch::Sealed(SealedBlob::new(below).unwrap().on_the_calling_thread())
                        } else {
                            Scratch::Plain(below)
                        };
                        let tier = if write_through {
                            TieredBlob::write_through(scratch, cap)
                        } else {
                            TieredBlob::new(scratch, cap)
                        }
                        .unwrap();
                        let above = Arc::new(Above {
                            inner: tier,
                            log: Mutex::default(),
                        });
                        let store = Store::<Fq2>::new(Box::new(above.clone()));
                        let cols = columns(&store, reader);
                        let before = device.take();
                        above.take();
                        let s0 = above.inner.inner().stats();
                        store.set_prime(prime);
                        let bands = pass(&store, &cols, reader);
                        store.set_prime(false);
                        if matches!(reader, Reader::Carried) {
                            assert!(store.carried_bands() > 0, "{label}");
                        }
                        let counts = counted(s0, above.inner.inner().stats());
                        (bands, above.take(), device.take(), before, counts)
                    });
                    let [(want, up_off, dev_off, _, counts_off), (got, up, dev, before, counts_on)] =
                        runs;
                    assert_eq!(got, want, "{label}: the bands");
                    assert_eq!(reads(&up), up_off, "{label}: the tier's reads");
                    assert_eq!(reads(&dev), dev_off, "{label}: the device's reads");
                    assert_eq!(counts_on, counts_off, "{label}: the sealed counters");
                    assert!(
                        up_off
                            .iter()
                            .chain(&dev_off)
                            .all(|op| matches!(op, Op::Read(..))),
                        "{label}: a prime with the primer off"
                    );
                    let down = primes_before_their_reads(&dev);
                    assert!(!down.is_empty(), "{label}: no prime reached the device");
                    if sealed {
                        assert!(
                            up.iter().all(|op| matches!(op, Op::Read(..))),
                            "{label}: the store primed a sealed blob"
                        );
                        let end = before.iter().rev().find_map(|op| match *op {
                            Op::Read(o, len) if len % CHUNK == 0 => Some(o + len as u64),
                            _ => None,
                        });
                        primes_where_reads_break(&dev, end, |len| len % CHUNK == 0);
                    } else {
                        primes_where_reads_break(&up, None, |_| true);
                        let asked = primes_before_their_reads(&up);
                        assert!(
                            asked.iter().any(|&p| p < cap),
                            "{label}: no prime under the cap to drop"
                        );
                        let want: Vec<u64> = asked
                            .iter()
                            .filter(|&&p| p >= cap)
                            .map(|&p| if write_through { p } else { p - cap })
                            .collect();
                        assert_eq!(
                            down, want,
                            "{label}: the primes past the cap at the device's offsets"
                        );
                    }
                    eprintln!(
                        "{label}: {} device reads, {} primes",
                        dev_off.len(),
                        down.len()
                    );
                }
            }
        }
    });
}

/// Whether a store's primes can reach a device (`Blob::has_primer`, which
/// the window loop's trial asks before it tries a store): memory says no, a
/// device that primes says yes, and every wrapper says what it wraps — the
/// sealed blob only where the calling thread makes its device calls (where
/// tasks read ahead it primes nothing), the scratch what is beneath it, the
/// tier what is beneath it once its space reaches past the cap.
#[test]
fn a_store_has_a_primer_only_where_its_primes_reach_a_device() {
    let device = || -> Arc<dyn Blob> { Arc::new(Device::default()) };
    let memory = || -> Arc<dyn Blob> { Arc::new(MemBlob::new()) };
    let has = |blob: Box<dyn Blob>| Store::<Fq2>::new(blob).has_primer();
    assert!(!has(Box::new(MemBlob::new())));
    assert!(has(Box::<Device>::default()));
    assert!(has(Box::new(device())));
    assert!(has(Box::new(Box::new(Device::default()) as Box<dyn Blob>)));
    assert!(has(Box::new(
        SealedBlob::new(device()).unwrap().on_the_calling_thread()
    )));
    assert!(!has(Box::new(
        SealedBlob::new(memory()).unwrap().on_the_calling_thread()
    )));
    assert!(
        !has(Box::new(SealedBlob::new(device()).unwrap())),
        "a sealed blob that reads ahead on tasks"
    );
    for (below, want) in [(device(), true), (memory(), false)] {
        let sealed = Scratch::Sealed(
            SealedBlob::new(below.clone())
                .unwrap()
                .on_the_calling_thread(),
        );
        let plain = Scratch::Plain(below.clone());
        assert_eq!(sealed.has_primer(), want);
        assert_eq!(plain.has_primer(), want);
        // A tier over it: nothing while the whole space is under the cap
        // (every prime would stop in memory), the device's answer once the
        // space reaches past it.
        for scratch in [sealed, plain] {
            let tier = TieredBlob::new(scratch, 1 << 20).unwrap();
            assert!(!tier.has_primer(), "a tier that holds the whole space");
            tier.set_len(1 << 20).unwrap();
            assert!(!tier.has_primer(), "a space that ends at the cap");
            tier.set_len((1 << 20) + (1 << 16)).unwrap();
            assert_eq!(tier.has_primer(), want);
            assert_eq!(has(Box::new(tier)), want);
        }
    }
}
