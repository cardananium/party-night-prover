//! A column left in the four-step's strips (`ColLayout::Strips`) read by
//! the window pass (`for_each_window_layout`): the same bands, byte for
//! byte, as today's pass over the column in order, at every shape the rule
//! (`class_strips`) allows — two runs and many, a reach under a run's
//! count and over it, a lookahead past one unit, windows across strips and
//! round the wrap — on memory, on a sealed blob on and off the calling
//! thread, and on a RAM tier above one; on the sealed blob no part of a
//! chunk is read and each chunk is opened once. And the vectored read the
//! runs go through (`Store::read_runs`, `Blob::read_segments`) against a
//! loop of `read`, on every blob that overrides it.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use pnp_store::{
    class_strips, for_each_window_across, for_each_window_layout, sealed_data_off, Blob, ColId,
    ColLayout, MemBlob, SealedBlob, Store, TieredBlob, CHUNK, STRIP_UNIT_ROWS,
};

type Bands = Vec<(usize, Vec<Vec<Fq2>>)>;

const UNIT: usize = STRIP_UNIT_ROWS;

/// `col` laid out as the four-step's passes 1 and 2 leave it.
fn laid(col: &[Fq2], log_block: u32) -> Vec<Fq2> {
    let n = col.len();
    let layout = ColLayout::Strips { log_block };
    let mut out = vec![Fq2::from(0u64); n];
    for (t, x) in col.iter().enumerate() {
        out[layout.pos(n, t)] = *x;
    }
    out
}

/// The shapes the rule allows on a column of `2^k` rows: `(log_block,
/// window, reach)`.
fn shapes(k: u32) -> Vec<(u32, usize, usize)> {
    let n = 1usize << k;
    let mut v = Vec::new();
    for log_block in k.div_ceil(2)..k {
        for log_w in 0..k {
            for reach in [0, 1, 6, 7, 9, 17, 2 * UNIT + 1, 4 * UNIT + 1] {
                if class_strips(n, 1 << log_block, 1 << log_w, reach, 1, usize::MAX, UNIT).is_some()
                {
                    v.push((log_block, 1 << log_w, reach));
                }
            }
        }
    }
    v
}

/// The strips column and a natural one beside it through the layout pass,
/// against today's pass over both in order.
fn check(store: &Store<Fq2>, k: u32, seed: u64) -> usize {
    let n = 1usize << k;
    let col = rows_v2(n, seed);
    let other = rows_v2(n, seed + 1);
    let nat = store.create_from(&col).unwrap();
    let side = store.create_from(&other).unwrap();
    let mut seen = 0;
    for (log_block, window, reach) in shapes(k) {
        let strips = store.create_from(&laid(&col, log_block)).unwrap();
        let mut want: Bands = Vec::new();
        for_each_window_across(&[(store, nat), (store, side)], window, reach, |s, b| {
            want.push((s, b.to_vec()))
        })
        .unwrap();
        let rule = class_strips(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
        let mut work =
            vec![Fq2::from(0u64); rule.gather_rows + rule.carry_rows + 2 * (reach + UNIT)];
        let mut got: Bands = Vec::new();
        let before = store.strip_bands();
        for_each_window_layout(
            &[
                (store, strips, ColLayout::Strips { log_block }),
                (store, side, ColLayout::Natural),
            ],
            window,
            reach,
            &mut work,
            |s, b| got.push((s, b.to_vec())),
        )
        .unwrap();
        assert_eq!(
            got, want,
            "k={k} block 2^{log_block} window {window} reach {reach}"
        );
        assert_eq!(store.strip_bands() - before, (n / window) as u64);
        store.release(strips);
        seen += 1;
    }
    store.release(nat);
    store.release(side);
    seen
}

fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

#[test]
fn strips_bands_are_todays_on_memory() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    let mut seen = 0;
    for k in [14u32, 15, 16, 17] {
        seen += check(&store, k, 100 + k as u64);
    }
    assert!(seen > 40, "{seen} shapes");
}

#[test]
fn strips_bands_are_todays_on_a_sealed_blob_and_under_a_tier() {
    on_a_pool(|| {
        for (i, tiered) in [None, Some(false), Some(true)].into_iter().enumerate() {
            let sealed = Arc::new(
                SealedBlob::new(MemBlob::new())
                    .unwrap()
                    .on_the_calling_thread(),
            );
            // The tier's cap a chunk multiple inside the strips columns the
            // check creates (after its two natural columns of 1 MiB), so
            // runs straddle it.
            let cap = 2 * (1u64 << 20) + 5 * CHUNK as u64;
            let blob: Box<dyn Blob> = match tiered {
                None => Box::new(sealed.clone()),
                Some(false) => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                Some(true) => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
            };
            let store = Store::<Fq2>::new(blob);
            assert!(check(&store, 15, 200 + i as u64) > 5);
            let st = sealed.stats();
            assert!(st.whole_read > 0);
        }
    });
}

/// Read-ahead on tasks — off the pool `on_a_pool` builds: its thread stays
/// that pool's worker after the pool is gone, and a task spawned from it
/// would never run.
#[test]
fn strips_bands_are_todays_on_a_sealed_blob_with_tasks() {
    let store = Store::<Fq2>::new(Box::new(SealedBlob::new(MemBlob::new()).unwrap()));
    assert!(check(&store, 15, 300) > 5);
}

#[test]
fn on_a_sealed_scratch_a_strips_column_is_opened_once_and_never_in_part() {
    on_a_pool(|| {
        // k=16, four runs, windows of four chunks a run, the numerator's
        // reach; then a reach past a run's chunk.
        let (k, log_block) = (16u32, 14u32);
        let n = 1usize << k;
        for (window, reach) in [(1usize << 15, 7usize), (1 << 15, 4 * UNIT + 1)] {
            let sealed = Arc::new(
                SealedBlob::new(MemBlob::new())
                    .unwrap()
                    .on_the_calling_thread(),
            );
            let store = Store::<Fq2>::new(Box::new(sealed.clone()));
            let col = rows_v2(n, 400);
            let strips = store.create_from(&laid(&col, log_block)).unwrap();
            store.flush().unwrap();
            let rule = class_strips(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
            let mut work = vec![Fq2::from(0u64); rule.gather_rows + rule.carry_rows];
            let s0 = sealed.stats();
            let mut got: Bands = Vec::new();
            for_each_window_layout(
                &[(&store, strips, ColLayout::Strips { log_block })],
                window,
                reach,
                &mut work,
                |s, b| got.push((s, b.to_vec())),
            )
            .unwrap();
            let s1 = sealed.stats();
            let chunks = (n / UNIT) as u64;
            assert_eq!(
                s1.part_reads - s0.part_reads,
                0,
                "reach {reach}: no part of a chunk"
            );
            assert_eq!(
                s1.whole_read - s0.whole_read,
                chunks,
                "reach {reach}: every chunk read whole, once"
            );
            assert_eq!(
                s1.opened - s0.opened,
                chunks,
                "reach {reach}: every chunk opened once"
            );
            let nat = store.create_from(&col).unwrap();
            let mut want: Bands = Vec::new();
            for_each_window_across(&[(&store, nat)], window, reach, |s, b| {
                want.push((s, b.to_vec()))
            })
            .unwrap();
            assert_eq!(got, want);
        }
    });
}

/// Under a RAM tier whose cap is off a sealed chunk — what a host's split
/// hands `TieredBlob::new` — the tier rounds the cap to a chunk, so the
/// device below still sees whole chunks: strips columns and natural ones
/// (the reach carried) in one pass, the columns straddling the tier, no
/// part of a chunk read and each device chunk opened once.
#[test]
fn under_a_tier_cap_off_a_chunk_no_part_of_a_chunk_is_read() {
    on_a_pool(|| {
        let (k, log_block, window) = (16u32, 14u32, 1usize << 15);
        let n = 1usize << k;
        let col_chunks = (n / UNIT) as u64;
        for reach in [7usize, 4 * UNIT + 1] {
            for cap in [33_280u64, 5 * CHUNK as u64 + 33_280, 40 * CHUNK as u64 + 32] {
                let sealed = Arc::new(
                    SealedBlob::new(MemBlob::new())
                        .unwrap()
                        .on_the_calling_thread(),
                );
                let tier = TieredBlob::new(sealed.clone(), cap).unwrap();
                assert_eq!(
                    tier.ram_cap(),
                    cap / CHUNK as u64 * CHUNK as u64,
                    "cap {cap}"
                );
                let store = Store::<Fq2>::new(Box::new(tier));
                let data: Vec<Vec<Fq2>> = (0..5).map(|i| rows_v2(n, 600 + i)).collect();
                // Three strips columns and two natural ones, the first five
                // regions of the store; then the strips columns in order.
                let mut cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = Vec::new();
                for (i, c) in data.iter().enumerate() {
                    let layout = if i < 3 {
                        ColLayout::Strips { log_block }
                    } else {
                        ColLayout::Natural
                    };
                    let rows = if i < 3 { laid(c, log_block) } else { c.clone() };
                    cols.push((&store, store.create_from(&rows).unwrap(), layout));
                }
                let mut nat: Vec<(&Store<Fq2>, ColId)> = data[..3]
                    .iter()
                    .map(|c| (&store, store.create_from(c).unwrap()))
                    .collect();
                nat.extend(cols[3..].iter().map(|&(s, c, _)| (s, c)));
                let mut want: Bands = Vec::new();
                for_each_window_across(&nat, window, reach, |s, b| want.push((s, b.to_vec())))
                    .unwrap();
                store.flush().unwrap();
                let rule =
                    class_strips(n, 1 << log_block, window, reach, 3, usize::MAX, UNIT).unwrap();
                let h = reach.div_ceil(UNIT) * UNIT;
                let mut work = vec![
                    Fq2::from(0u64);
                    rule.gather_rows + 3 * rule.carry_rows + 2 * 2 * (reach + h)
                ];
                let s0 = sealed.stats();
                let mut got: Bands = Vec::new();
                for_each_window_layout(&cols, window, reach, &mut work, |s, b| {
                    got.push((s, b.to_vec()))
                })
                .unwrap();
                let s1 = sealed.stats();
                assert_eq!(got, want, "reach {reach} cap {cap}");
                let on_device = (5 * col_chunks).saturating_sub(cap / CHUNK as u64);
                assert_eq!(
                    s1.part_reads - s0.part_reads,
                    0,
                    "reach {reach} cap {cap}: no part of a chunk"
                );
                assert_eq!(
                    s1.opened - s0.opened,
                    on_device,
                    "reach {reach} cap {cap}: every device chunk opened once"
                );
                assert!(
                    store.carried_bands() > 0,
                    "reach {reach} cap {cap}: the natural reach carried"
                );
                assert!(
                    store.strip_bands() > 0,
                    "reach {reach} cap {cap}: the strips read as strips"
                );
            }
        }
    });
}

#[test]
fn a_strips_column_the_rule_does_not_allow_or_too_little_work_is_an_error() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    let (k, log_block, window, reach) = (15u32, 13u32, 1usize << 14, 7usize);
    let n = 1usize << k;
    let c = store.create_from(&laid(&rows_v2(n, 9), log_block)).unwrap();
    let rule = class_strips(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
    let mut work = vec![Fq2::from(0u64); rule.gather_rows + rule.carry_rows - 1];
    let cols = [(&store, c, ColLayout::Strips { log_block })];
    assert!(
        for_each_window_layout(&cols, window, reach, &mut work, |_, _| panic!("no window"))
            .is_err()
    );
    let mut work = vec![Fq2::from(0u64); 1 << 20];
    // Runs of half a unit; the whole column as one window.
    assert!(
        for_each_window_layout(&cols, 1 << 12, reach, &mut work, |_, _| panic!("no window"))
            .is_err()
    );
    assert!(
        for_each_window_layout(&cols, n, reach, &mut work, |_, _| panic!("no window")).is_err()
    );
    assert_eq!(store.strip_bands(), 0);
}

#[test]
fn the_rule_is_the_four_step_from_two_blocks_whole_runs_and_room() {
    let n = 1usize << 20;
    // One block: no transpose to leave out. A block under the square root:
    // not the four-step.
    assert!(class_strips(n, n, 1 << 15, 7, 20, usize::MAX, UNIT).is_none());
    assert!(class_strips(n, 1 << 9, 1 << 15, 7, 20, usize::MAX, UNIT).is_none());
    let k = class_strips(n, 1 << 18, 1 << 15, 7, 20, usize::MAX, UNIT).unwrap();
    assert_eq!(
        (k.runs, k.run_rows, k.lookahead, k.gather_rows),
        (4, 1 << 13, UNIT, 1 << 15)
    );
    assert_eq!(k.carry_rows, 2 * 7 + 3 * 4 * UNIT);
    // The work: exactly enough, one row short.
    let need = k.gather_rows + 20 * k.carry_rows;
    assert!(class_strips(n, 1 << 18, 1 << 15, 7, 20, need, UNIT).is_some());
    assert!(class_strips(n, 1 << 18, 1 << 15, 7, 20, need - 1, UNIT).is_none());
    // Runs of half a unit; runs shorter than two lookaheads; a window past
    // two blocks, whose runs would cross a strip.
    assert!(class_strips(n, 1 << 18, 1 << 12, 7, 20, usize::MAX, UNIT).is_none());
    assert!(class_strips(n, 1 << 18, 1 << 14, 4 * UNIT + 1, 20, usize::MAX, UNIT).is_none());
    assert!(class_strips(n, 1 << 16, 1 << 17, 7, 20, usize::MAX, UNIT).is_some());
    assert!(class_strips(n, 1 << 16, 1 << 18, 7, 20, usize::MAX, UNIT).is_none());
}

// ---- the vectored read ------------------------------------------------------

/// A device that counts its reads and can refuse them from the n-th on.
struct Counting {
    inner: MemBlob,
    reads: AtomicUsize,
    refuse_from: AtomicUsize,
    log: Mutex<Vec<(u64, usize)>>,
}

impl Counting {
    fn new() -> Arc<Self> {
        Arc::new(Counting {
            inner: MemBlob::new(),
            reads: AtomicUsize::new(0),
            refuse_from: AtomicUsize::new(usize::MAX),
            log: Mutex::new(Vec::new()),
        })
    }
}

impl Blob for Counting {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        if self.reads.fetch_add(1, Ordering::Relaxed) >= self.refuse_from.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.log.lock().unwrap().push((off, into.len()));
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
}

/// Runs of `c` (whole chunks, parts of chunks, empty, past the extent)
/// read with `read_runs` and with a `read` each.
fn runs_equal_reads(store: &Store<Fq2>, c: ColId, runs: &[(usize, usize)]) {
    let mut want: Vec<Vec<Fq2>> = runs
        .iter()
        .map(|&(_, len)| vec![Fq2::from(0u64); len])
        .collect();
    for (&(row, _), w) in runs.iter().zip(want.iter_mut()) {
        store.read(c, row, w).unwrap();
    }
    let mut got: Vec<Vec<Fq2>> = runs
        .iter()
        .map(|&(_, len)| vec![Fq2::from(1u64); len])
        .collect();
    {
        let mut segs: Vec<(usize, &mut [Fq2])> = runs
            .iter()
            .zip(got.iter_mut())
            .map(|(&(row, _), g)| (row, &mut g[..]))
            .collect();
        store.read_runs(c, &mut segs).unwrap();
    }
    assert_eq!(got, want, "runs {runs:?}");
}

#[test]
fn read_runs_is_a_read_of_each_on_every_blob() {
    let n = 1usize << 15;
    let col = rows_v2(n, 500);
    let runs: Vec<(usize, usize)> = vec![
        (0, UNIT),
        (UNIT, 3 * UNIT),
        (7 * UNIT + 5, 100),
        (9 * UNIT, 0),
        (10 * UNIT - 3, UNIT + 6),
        (n - UNIT, UNIT),
        (2 * UNIT, 2 * UNIT),
    ];
    on_a_pool(|| {
        for which in 0..4 {
            let sealed = Arc::new(
                SealedBlob::new(MemBlob::new())
                    .unwrap()
                    .on_the_calling_thread(),
            );
            let blob: Box<dyn Blob> = match which {
                0 => Box::new(MemBlob::new()),
                1 => Box::new(sealed.clone()),
                2 => Box::new(TieredBlob::new(sealed.clone(), 5 * CHUNK as u64 + 96).unwrap()),
                _ => Box::new(SealedBlob::new(MemBlob::new()).unwrap()),
            };
            let store = Store::<Fq2>::new(blob);
            let c = store.create_from(&col).unwrap();
            runs_equal_reads(&store, c, &runs);
            // A column written only below a row: the rows above read as zero.
            let half = store.create(n).unwrap();
            store.write(half, 0, &col[..5 * UNIT + 17]).unwrap();
            runs_equal_reads(&store, half, &runs);
            let mut past = [Fq2::from(0u64); 2];
            assert!(
                store.read_runs(c, &mut [(n - 1, &mut past[..])]).is_err(),
                "a run past the column"
            );
        }
    });
}

#[test]
fn on_the_calling_thread_runs_that_follow_on_the_device_share_a_span_and_a_fault_fails_the_call() {
    on_a_pool(|| {
        let n = 1usize << 15;
        let device = Counting::new();
        let sealed = SealedBlob::new(device.clone())
            .unwrap()
            .on_the_calling_thread();
        let store = Store::<Fq2>::new(Box::new(sealed));
        let col = rows_v2(n, 600);
        let c = store.create_from(&col).unwrap();
        store.flush().unwrap();
        // Two runs back to back, two chunks each, bound for two buffers:
        // one span — payloads and tags, two device calls — not two.
        let (mut a, mut b) = (
            vec![Fq2::from(0u64); 2 * UNIT],
            vec![Fq2::from(0u64); 2 * UNIT],
        );
        device.log.lock().unwrap().clear();
        store
            .read_runs(c, &mut [(4 * UNIT, &mut a[..]), (6 * UNIT, &mut b[..])])
            .unwrap();
        assert_eq!(
            (&a[..], &b[..]),
            (&col[4 * UNIT..6 * UNIT], &col[6 * UNIT..8 * UNIT])
        );
        let log = device.log.lock().unwrap().clone();
        assert_eq!(log.len(), 2, "{log:?}");
        assert_eq!(log[0], (sealed_data_off(4), 4 * CHUNK));
        // Apart on the device: a span each.
        device.log.lock().unwrap().clear();
        store
            .read_runs(c, &mut [(4 * UNIT, &mut a[..]), (9 * UNIT, &mut b[..])])
            .unwrap();
        assert_eq!(device.log.lock().unwrap().len(), 4);
        // A device that refuses the third read: the call fails.
        device
            .refuse_from
            .store(device.reads.load(Ordering::Relaxed) + 2, Ordering::Relaxed);
        assert!(store
            .read_runs(c, &mut [(0, &mut a[..]), (9 * UNIT, &mut b[..])])
            .is_err());
        device.refuse_from.store(usize::MAX, Ordering::Relaxed);
        // A tampered payload byte of the second run's chunk: the call fails.
        let off = sealed_data_off(9) + 100;
        let mut byte = [0u8; 1];
        device.inner.read_at(off, &mut byte).unwrap();
        device.inner.write_at(off, &[byte[0] ^ 1]).unwrap();
        assert!(store
            .read_runs(c, &mut [(0, &mut a[..]), (9 * UNIT, &mut b[..])])
            .is_err());
    });
}

/// With the window pass's read-ahead primer on (`Store::set_prime`) the
/// strips bands are today's on memory, and on a sealed blob on the calling
/// thread — alone and under a tier of either mode — every sealed counter
/// is what the same passes leave with it off: no chunk opened again, no
/// part of one read, no device call more.
#[test]
fn with_the_primer_on_the_strips_bands_and_the_sealed_counters_are_todays() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    store.set_prime(true);
    assert!(check(&store, 15, 700) > 5);
    on_a_pool(|| {
        for tiered in [None, Some(false), Some(true)] {
            let stats = [false, true].map(|prime| {
                let sealed = Arc::new(
                    SealedBlob::new(MemBlob::new())
                        .unwrap()
                        .on_the_calling_thread(),
                );
                let cap = 2 * (1u64 << 20) + 5 * CHUNK as u64;
                let blob: Box<dyn Blob> = match tiered {
                    None => Box::new(sealed.clone()),
                    Some(false) => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                    Some(true) => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
                };
                let store = Store::<Fq2>::new(blob);
                store.set_prime(prime);
                assert!(check(&store, 15, 710) > 5);
                sealed.stats()
            });
            assert_eq!(
                stats[0], stats[1],
                "tier {tiered:?}: the sealed counters with the primer off and on"
            );
        }
    });
}

#[test]
fn pipelined_bands_match_wrapped_natural_and_strips() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(3)
        .build()
        .unwrap();
    pool.install(|| {
        let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
        let k = 16;
        let n = 1 << k;
        let col = rows_v2(n, 17);
        let nat = store.create_from(&col).unwrap();
        let (b, w, r) = shapes(k)
            .into_iter()
            .find(|&(_, w, r)| r == 6 && n / w >= 4)
            .unwrap();
        let strips = store.create_from(&laid(&col, b)).unwrap();
        let refs = [
            (&store, nat, ColLayout::Natural),
            (&store, strips, ColLayout::Strips { log_block: b }),
        ];
        let shape = class_strips(n, 1 << b, w, r, 1, usize::MAX, UNIT).unwrap();
        let mut work = vec![Fq2::from(0u64); shape.gather_rows + shape.carry_rows];
        let mut start = 0;
        pnp_store::pass::window_layout_pipeline(&refs, w, r, &mut work, true, |offset, bands| {
            assert_eq!(offset, start);
            assert_eq!(bands[0], bands[1]);
            for (i, row) in bands[0].iter().enumerate() {
                assert_eq!(*row, col[(n + start + i - r) % n]);
            }
            start += w;
        })
        .unwrap();
        assert_eq!(start, n);
    });
}

// ---- the bands side by side -------------------------------------------------

/// A device that takes reads from any thread and refuses them from the
/// n-th on.
struct Anywhere {
    inner: MemBlob,
    reads: AtomicUsize,
    refuse_from: AtomicUsize,
}

impl Blob for Anywhere {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        if self.reads.fetch_add(1, Ordering::Relaxed) >= self.refuse_from.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn any_thread(&self) -> bool {
        true
    }
}

/// Five columns of `2^16` rows — strips, natural, strips, natural, strips,
/// so that every group of a split has a strips column — through the layout
/// pass on `blob`, the work area holding the three strip carries, the two
/// natural ones and `gathers` gathers: the bands, today's bands of the same
/// columns in order, how many bands the store says were read beside others,
/// and the windows of the pass.
fn five(
    blob: Box<dyn Blob>,
    gathers: usize,
    strips: bool,
    seed: u64,
) -> (Bands, Bands, u64, usize) {
    let k = 16u32;
    let n = 1usize << k;
    let (log_block, window, reach) = shapes(k)
        .into_iter()
        .find(|&(_, w, r)| r == 7 && n / w >= 8)
        .expect("a shape of eight windows");
    let store = Store::<Fq2>::new(blob);
    let data: Vec<Vec<Fq2>> = (0..5).map(|i| rows_v2(n, seed + i)).collect();
    let mut cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = Vec::new();
    for (i, c) in data.iter().enumerate() {
        if strips && i % 2 == 0 {
            cols.push((
                &store,
                store.create_from(&laid(c, log_block)).unwrap(),
                ColLayout::Strips { log_block },
            ));
        } else {
            cols.push((&store, store.create_from(c).unwrap(), ColLayout::Natural));
        }
    }
    // What a band is, from the rows themselves and no pass at all: the
    // window's rows with `reach` either side, round the wrap.
    let want: Bands = (0..n / window)
        .map(|w| {
            (
                w * window,
                data.iter()
                    .map(|c| {
                        (0..window + 2 * reach)
                            .map(|j| c[(n + w * window + j - reach) % n])
                            .collect()
                    })
                    .collect(),
            )
        })
        .collect();
    store.flush().unwrap();
    let rule = class_strips(n, 1 << log_block, window, reach, 3, usize::MAX, UNIT).unwrap();
    assert_eq!(rule.gather_rows, window, "the gather is a window of rows");
    // The natural columns' carries, where this store's blob has a unit to
    // carry by (the pass's own rule): the work area is the carries and the
    // gathers to the row, so that the gathers are exactly `gathers`.
    let unit = store.whole_rows();
    let h = reach.div_ceil(unit) * unit;
    let carried = unit > 1
        && h != reach
        && window < n
        && n.is_multiple_of(window)
        && window % unit == 0
        && 2 * h <= window;
    let natural = if carried { 2 * (reach + h) } else { 0 };
    let mut work = vec![
        Fq2::from(0u64);
        if strips {
            gathers * window + 3 * rule.carry_rows + 2 * natural
        } else {
            0
        }
    ];
    let mut got: Bands = Vec::new();
    for_each_window_layout(&cols, window, reach, &mut work, |s, b| {
        got.push((s, b.to_vec()))
    })
    .unwrap();
    (got, want, store.side_bands(), n / window)
}

fn pool_of(threads: usize) -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("a pool")
}

/// Where every store of the pass takes reads from any thread, a window's
/// bands are read side by side — in as many groups as the pool has workers
/// and the work area has gathers — and are the bands read one after
/// another: on memory, on a sealed blob with its tasks, under a tier, with
/// strips columns and without.
#[test]
fn a_windows_bands_read_side_by_side_are_the_bands_read_in_turn() {
    pool_of(4).install(|| {
        // One gather: the strips columns share it, so the bands take turns.
        let (got, want, side, _) = five(Box::new(MemBlob::new()), 1, true, 900);
        assert_eq!(got, want, "one gather");
        assert_eq!(side, 0, "one gather: nothing beside anything");
        // Two gathers and more: groups of three and two bands, of two, two
        // and one, of two, one, one and one (four workers: a fifth and a
        // sixth gather change nothing).
        for gathers in [2usize, 3, 4, 6] {
            let (got, want, side, windows) = five(
                Box::new(MemBlob::new()),
                gathers,
                true,
                910 + gathers as u64,
            );
            assert_eq!(got, want, "{gathers} gathers");
            assert_eq!(
                side,
                5 * windows as u64,
                "{gathers} gathers: every band of every window"
            );
        }
        // No strips column: no gather is needed, and no work area.
        let (got, want, side, windows) = five(Box::new(MemBlob::new()), 0, false, 920);
        assert_eq!(got, want, "natural columns");
        assert_eq!(
            side,
            5 * windows as u64,
            "natural columns: every band of every window"
        );
        // Sealed, with its tasks; and a RAM tier above it, the columns
        // straddling the tier.
        let (got, want, side, windows) = five(
            Box::new(SealedBlob::new(MemBlob::new()).unwrap()),
            4,
            true,
            930,
        );
        assert_eq!(got, want, "sealed");
        assert_eq!(side, 5 * windows as u64, "sealed");
        let sealed = SealedBlob::new(MemBlob::new()).unwrap();
        let (got, want, side, windows) = five(
            Box::new(TieredBlob::new(sealed, 3 * (1u64 << 21) + 5 * CHUNK as u64).unwrap()),
            4,
            true,
            940,
        );
        assert_eq!(got, want, "under a tier");
        assert_eq!(side, 5 * windows as u64, "under a tier");
    });
}

/// The bands take turns, as they always did, wherever a store's device is
/// its calling thread's or does not say whose it is, and where the pool is
/// one thread.
#[test]
fn the_bands_take_turns_where_a_device_is_its_calling_threads_or_the_pool_is_one_thread() {
    pool_of(4).install(|| {
        let bound = || {
            SealedBlob::new(MemBlob::new())
                .unwrap()
                .on_the_calling_thread()
        };
        let (got, want, side, _) = five(Box::new(bound()), 4, true, 950);
        assert_eq!(got, want, "bound to its thread");
        assert_eq!(side, 0, "bound to its thread");
        let (got, want, side, _) = five(
            Box::new(TieredBlob::new(bound(), 3 * (1u64 << 21) + 5 * CHUNK as u64).unwrap()),
            4,
            true,
            960,
        );
        assert_eq!(got, want, "a tier over one bound to its thread");
        assert_eq!(side, 0, "a tier over one bound to its thread");
        // A device that does not say (`Blob::any_thread`'s default).
        let silent = Counting::new();
        let (got, want, side, _) = five(Box::new(silent.clone()), 4, true, 970);
        assert_eq!(got, want, "a device that does not say");
        assert_eq!(side, 0, "a device that does not say");
        // Sealed over it, tasks and all: the device beneath decides.
        let (got, want, side, _) = five(
            Box::new(SealedBlob::new(Counting::new()).unwrap()),
            4,
            true,
            975,
        );
        assert_eq!(got, want, "sealed over a device that does not say");
        assert_eq!(side, 0, "sealed over a device that does not say");
    });
    pool_of(1).install(|| {
        let (got, want, side, _) = five(Box::new(MemBlob::new()), 4, true, 980);
        assert_eq!(got, want, "one thread");
        assert_eq!(side, 0, "one thread");
    });
}

/// A read the device refuses fails the pass, whichever group it was in:
/// from the first read of the pass to its last.
#[test]
fn a_refused_read_fails_a_pass_whose_bands_are_side_by_side() {
    pool_of(4).install(|| {
        let n = 1usize << 16;
        let (log_block, window, reach) = shapes(16)
            .into_iter()
            .find(|&(_, w, r)| r == 7 && n / w >= 8)
            .unwrap();
        let device = Arc::new(Anywhere {
            inner: MemBlob::new(),
            reads: AtomicUsize::new(0),
            refuse_from: AtomicUsize::new(usize::MAX),
        });
        let store = Store::<Fq2>::new(Box::new(device.clone()));
        let mut cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = Vec::new();
        for i in 0..5u64 {
            let c = rows_v2(n, 990 + i);
            if i % 2 == 0 {
                cols.push((
                    &store,
                    store.create_from(&laid(&c, log_block)).unwrap(),
                    ColLayout::Strips { log_block },
                ));
            } else {
                cols.push((&store, store.create_from(&c).unwrap(), ColLayout::Natural));
            }
        }
        store.flush().unwrap();
        let rule = class_strips(n, 1 << log_block, window, reach, 3, usize::MAX, UNIT).unwrap();
        let mut work = vec![Fq2::from(0u64); 4 * window + 3 * rule.carry_rows];
        let mut pass = |refuse_from: usize| {
            device.reads.store(0, Ordering::Relaxed);
            device.refuse_from.store(refuse_from, Ordering::Relaxed);
            let mut windows = 0;
            let r = for_each_window_layout(&cols, window, reach, &mut work, |_, _| windows += 1);
            (r, windows, device.reads.load(Ordering::Relaxed))
        };
        let (r, windows, reads) = pass(usize::MAX);
        r.unwrap();
        assert_eq!(windows, n / window);
        assert!(store.side_bands() > 0, "the bands were side by side");
        assert!(reads > 5 * windows, "{reads} device reads");
        for refuse_from in [0, 1, reads / 2, reads - 1] {
            let (r, seen, _) = pass(refuse_from);
            assert!(r.is_err(), "refused from read {refuse_from} of {reads}");
            assert!(
                seen < windows,
                "refused from read {refuse_from}: the pass stopped ({seen} windows of {windows})"
            );
        }
        let (r, seen, _) = pass(usize::MAX);
        r.unwrap();
        assert_eq!(seen, windows, "and reads again when the device does");
    });
}

/// A write-through RAM tier (the resumable proof's) loads a chunk from the
/// device on its first read - after a reopen, every chunk - and the device
/// beneath, a sealed blob, opens a span's chunks on the pool. The load is made
/// with no lock of the tier held. A worker that took part of that open and
/// waits inside it takes up whatever the pool has, and once a window's bands
/// are read side by side that can be another reader of the same tier chunk
/// (columns of 256 KiB share one): it waited on the loader's lock while the
/// loader waited on it. The transaction goldens' resume after a kill hung so in
/// the gates. Here: three columns in one tier chunk, more workers than bands
/// (the idle ones are who takes the open's parts), a reopen a round so that
/// every round loads, and a clock - a pass that does not come back is the
/// failure.
#[test]
fn readers_side_by_side_load_a_reopened_write_through_tier_without_waiting_on_each_other() {
    use pnp_store::TIER_CHUNK;
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        pool_of(8).install(|| {
            let (k, window, reach) = (13u32, 1usize << 12, 6usize);
            let n = 1usize << k;
            let data: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 1000 + i)).collect();
            let mut side = 0;
            for round in 0..1500u32 {
                let sealed = Arc::new(SealedBlob::new(MemBlob::new()).unwrap());
                let cap = 2 * TIER_CHUNK as u64;
                let (layout, ids) = {
                    let store = Store::<Fq2>::new(Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()));
                    let ids: Vec<ColId> = data.iter().map(|c| store.create_from(c).unwrap()).collect();
                    store.flush().unwrap();
                    (store.layout(), ids)
                };
                // Reopened: nothing is in memory; the tier chunk the three
                // columns share is loaded from the sealed device by
                // whichever band's reader comes first.
                let store = Store::<Fq2>::open(Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()), &layout).unwrap();
                assert!(store.reads_anywhere(), "a write-through tier over a sealed blob with its tasks takes reads from any thread");
                let cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = ids.iter().map(|&c| (&store, c, ColLayout::Natural)).collect();
                let mut windows = 0;
                for_each_window_layout(&cols, window, reach, &mut [], |start, bands| {
                    for (band, col) in bands.iter().zip(&data) {
                        assert_eq!(band[reach], col[start], "round {round}, window at {start}");
                    }
                    windows += 1;
                })
                .unwrap();
                assert_eq!(windows, n / window);
                side += store.side_bands();
            }
            assert!(side > 0, "the bands were read side by side");
        });
        let _ = done.send(());
    });
    wait.recv_timeout(std::time::Duration::from_secs(120)).expect("a pass over a reopened write-through tier did not come back: readers side by side are waiting on each other");
}
