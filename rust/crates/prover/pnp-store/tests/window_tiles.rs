//! A column in tiles of a window (`ColLayout::Tiles`, `class_tiles`) read by
//! the window pass: a window is one read of consecutive rows — the tile past
//! the head the window before it kept, and the head of the next — and the
//! transpose is the interleave of that read's runs. The same bands, byte for
//! byte, as the rows themselves give: runs of several units a tile, of one
//! and of half of one; a reach under the runs' count, of it and over it; on
//! memory, on a sealed blob on and off the calling thread and under a RAM
//! tier; one band after another and side by side. On the sealed blob no part
//! of a chunk is read, each chunk is opened once but the tail's, and a
//! window costs the device what a window of a column in order costs it.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use pnp_store::{
    class_strips, class_tiles, for_each_window_layout, Blob, ColId, ColLayout, MemBlob, SealedBlob,
    Store, TieredBlob, CHUNK, STRIP_UNIT_ROWS,
};

type Bands = Vec<(usize, Vec<Vec<Fq2>>)>;

const UNIT: usize = STRIP_UNIT_ROWS;

/// `col` laid out in tiles of `window` rows.
fn laid(col: &[Fq2], log_block: u32, window: usize) -> Vec<Fq2> {
    let n = col.len();
    let layout = ColLayout::Tiles {
        log_block,
        log_tile: window.ilog2(),
    };
    let mut out = vec![Fq2::from(0u64); n];
    for (t, x) in col.iter().enumerate() {
        out[layout.pos(n, t)] = *x;
    }
    out
}

fn tiles(log_block: u32, window: usize) -> ColLayout {
    ColLayout::Tiles {
        log_block,
        log_tile: window.ilog2(),
    }
}

/// What a band is, from the rows themselves and no pass at all: the
/// window's rows with `reach` either side, round the wrap.
fn bands_of(cols: &[&[Fq2]], window: usize, reach: usize) -> Bands {
    let n = cols[0].len();
    (0..n / window)
        .map(|w| {
            (
                w * window,
                cols.iter()
                    .map(|c| {
                        (0..window + 2 * reach)
                            .map(|j| c[(n + w * window + j - reach) % n])
                            .collect()
                    })
                    .collect(),
            )
        })
        .collect()
}

/// The shapes the tiles' rule allows on a column of `2^k` rows:
/// `(log_block, window, reach)`.
fn shapes(k: u32) -> Vec<(u32, usize, usize)> {
    let n = 1usize << k;
    let mut v = Vec::new();
    for log_block in k.div_ceil(2)..k {
        let runs = n >> log_block;
        for log_w in 0..k {
            for reach in [
                0,
                1,
                6,
                7,
                runs - 1,
                runs,
                runs + 1,
                2 * runs + 3,
                40,
                3 * UNIT + 5,
            ] {
                let window = 1usize << log_w;
                if class_tiles(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).is_some()
                    && !v.contains(&(log_block, window, reach))
                {
                    v.push((log_block, window, reach));
                }
            }
        }
    }
    v
}

/// The rows a pass over one tiles column needs: its carry and a gather.
fn need(n: usize, log_block: u32, window: usize, reach: usize) -> usize {
    let t = class_tiles(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT)
        .expect("a shape with tiles");
    t.gather_rows + t.carry_rows
}

/// A tiles column and a natural one beside it through the layout pass on a
/// work area of the tiles' rows to the row, at every shape of `shapes(k)`,
/// against the rows themselves. Returns the shapes.
fn check(store: &Store<Fq2>, k: u32, seed: u64) -> usize {
    let n = 1usize << k;
    let col = rows_v2(n, seed);
    let other = rows_v2(n, seed + 1);
    let side = store.create_from(&other).unwrap();
    let all = shapes(k);
    for &(log_block, window, reach) in &all {
        let c = store.create_from(&laid(&col, log_block, window)).unwrap();
        let mut work = vec![Fq2::from(0u64); need(n, log_block, window, reach)];
        let mut got: Bands = Vec::new();
        let before = store.tile_bands();
        for_each_window_layout(
            &[
                (store, c, tiles(log_block, window)),
                (store, side, ColLayout::Natural),
            ],
            window,
            reach,
            &mut work,
            |s, b| got.push((s, b.to_vec())),
        )
        .unwrap();
        let tag = format!("k={k} block 2^{log_block} window {window} reach {reach}");
        assert_eq!(got, bands_of(&[&col, &other], window, reach), "{tag}");
        assert_eq!(
            store.tile_bands() - before,
            (n / window) as u64,
            "{tag}: read as tiles"
        );
        store.release(c);
    }
    store.release(side);
    all.len()
}

fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

fn pool_of(threads: usize) -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("a pool")
}

#[test]
fn the_tiles_rule_is_whole_units_a_window_and_a_piece_or_two_and_room() {
    // The shapes it is for: a native accelerator's block of 2^20 rows and
    // window of 2^15 under 1 GiB, the deployed reach, 63 bands.
    let (block, window, reach, bands) = (1usize << 20, 1usize << 15, 6usize, 63usize);
    // k=25: 32 runs of half a unit a tile, two blocks' written together;
    // the reach's six rows are the first row of six runs, in three units.
    let k25 = class_tiles(1 << 25, block, window, reach, bands, 2 * block, UNIT).unwrap();
    assert_eq!(
        (k25.runs, k25.piece_rows, k25.group, k25.head_rows),
        (32, 1024, 2, 3 * UNIT)
    );
    assert_eq!(
        (k25.carry_rows, k25.gather_rows),
        (2 * 6 + 3 * UNIT, window + 3 * UNIT)
    );
    assert!(
        class_strips(1 << 25, block, window, reach, 1, usize::MAX, UNIT).is_none(),
        "the strips' reader has no such shape"
    );
    // 63 of them and six gathers are a third of the transform's scratch.
    assert_eq!(bands * k25.carry_rows + 6 * k25.gather_rows, 621_300);
    // k=24: 16 runs of a unit; k=23: eight of two; k=22: four of four — the
    // reach's rows a unit, two and four apart, and with four runs the fifth
    // and sixth rows of the reach are the second row of the first two runs.
    for (k, runs, piece, head) in [
        (24u32, 16usize, UNIT, 6 * UNIT),
        (23, 8, 2 * UNIT, 11 * UNIT),
        (22, 4, 4 * UNIT, 13 * UNIT),
    ] {
        let t = class_tiles(1 << k, block, window, reach, bands, 2 * block, UNIT).unwrap();
        assert_eq!(
            (t.runs, t.piece_rows, t.group, t.head_rows),
            (runs, piece, 1, head),
            "k={k}"
        );
        assert_eq!(
            (t.carry_rows, t.gather_rows),
            (2 * 6 + head, window + head),
            "k={k}"
        );
    }
    // Room to the row.
    let need = bands * k25.carry_rows + k25.gather_rows;
    assert!(class_tiles(1 << 25, block, window, reach, bands, need, UNIT).is_some());
    assert!(class_tiles(1 << 25, block, window, reach, bands, need - 1, UNIT).is_none());
    let n = 1usize << 20;
    // One block; a block under the square root; the whole column a window;
    // a window that is not a power of two, not whole units, under the runs.
    assert!(class_tiles(n, n, 1 << 15, 7, 1, usize::MAX, UNIT).is_none());
    assert!(class_tiles(n, 1 << 9, 1 << 15, 7, 1, usize::MAX, UNIT).is_none());
    assert!(class_tiles(n, 1 << 18, n, 7, 1, usize::MAX, UNIT).is_none());
    assert!(class_tiles(n, 1 << 18, 3 << 13, 7, 1, usize::MAX, UNIT).is_none());
    assert!(class_tiles(n, 1 << 18, 1 << 10, 7, 1, usize::MAX, UNIT).is_none());
    assert!(class_tiles(n, 1 << 15, 16, 7, 1, usize::MAX, 4).is_none());
    // A piece of a unit, of half a unit, and of a quarter: one block at a
    // time, two, and no tiles.
    assert_eq!(
        class_tiles(n, 1 << 16, 1 << 15, 7, 1, usize::MAX, UNIT).map(|t| (t.piece_rows, t.group)),
        Some((UNIT, 1))
    );
    assert_eq!(
        class_tiles(n, 1 << 15, 1 << 15, 7, 1, usize::MAX, UNIT).map(|t| (t.piece_rows, t.group)),
        Some((UNIT / 2, 2))
    );
    assert!(class_tiles(n, 1 << 14, 1 << 15, 7, 1, usize::MAX, UNIT).is_none());
    // A window larger than two blocks is a tile like any other.
    assert!(class_tiles(n, 1 << 16, 1 << 18, 7, 1, usize::MAX, UNIT).is_some());
    // A reach of a window, and one past it.
    assert!(class_tiles(n, 1 << 18, 1 << 13, 1 << 13, 1, usize::MAX, UNIT).is_some());
    assert!(class_tiles(n, 1 << 18, 1 << 13, (1 << 13) + 1, 1, usize::MAX, UNIT).is_none());
    // No reach: nothing kept of the next tile.
    assert_eq!(
        class_tiles(n, 1 << 18, 1 << 13, 0, 1, usize::MAX, UNIT).map(|t| (
            t.head_rows,
            t.carry_rows,
            t.gather_rows
        )),
        Some((0, 0, 1 << 13))
    );
}

#[test]
fn tile_bands_are_the_rows_on_memory() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    let (small, large) = (check(&store, 16, 100), check(&store, 18, 120));
    assert!(small > 100 && large > 200, "{small} and {large} shapes");
    // Every kind of them was there: pieces of several units, of one and of
    // half of one; a reach under the runs and over them, and none; a head
    // of the whole tile.
    let seen = shapes(18);
    let n = 1usize << 18;
    let rule = |&(b, w, r): &(u32, usize, usize)| {
        class_tiles(n, 1 << b, w, r, 1, usize::MAX, UNIT).unwrap()
    };
    for (what, has) in [
        (
            "pieces of several units",
            seen.iter().any(|s| rule(s).piece_rows > UNIT),
        ),
        (
            "pieces of a unit",
            seen.iter().any(|s| rule(s).piece_rows == UNIT),
        ),
        (
            "pieces of half a unit, two blocks at a time",
            seen.iter()
                .any(|s| rule(s).piece_rows == UNIT / 2 && rule(s).group == 2),
        ),
        (
            "a reach under the runs",
            seen.iter().any(|s| s.2 > 0 && s.2 < rule(s).runs),
        ),
        (
            "a reach over the runs",
            seen.iter().any(|s| s.2 > rule(s).runs),
        ),
        ("no reach", seen.iter().any(|s| s.2 == 0)),
        (
            "a head of the whole tile",
            seen.iter().any(|s| rule(s).head_rows == s.1),
        ),
        (
            "a head of one unit",
            seen.iter().any(|s| rule(s).head_rows == UNIT),
        ),
        (
            "32 runs of half a unit: k=25's tile",
            seen.iter()
                .any(|s| rule(s).runs == 32 && rule(s).piece_rows == UNIT / 2 && s.2 == 6),
        ),
    ] {
        assert!(has, "{what}");
    }
}

#[test]
fn tile_bands_are_the_rows_on_a_sealed_blob_and_under_a_tier() {
    on_a_pool(|| {
        for (i, tiered) in [None, Some(false), Some(true)].into_iter().enumerate() {
            let sealed = Arc::new(
                SealedBlob::new(MemBlob::new())
                    .unwrap()
                    .on_the_calling_thread(),
            );
            // The tier's cap a chunk multiple inside the tiles columns the
            // check creates (after its natural column of 2 MiB), so reads
            // straddle it.
            let cap = (1u64 << 21) + 5 * CHUNK as u64;
            let blob: Box<dyn Blob> = match tiered {
                None => Box::new(sealed.clone()),
                Some(false) => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                Some(true) => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
            };
            let store = Store::<Fq2>::new(blob);
            assert!(check(&store, 16, 200 + i as u64) > 100);
            assert!(sealed.stats().whole_read > 0);
        }
    });
}

/// Read-ahead on tasks — off the pool `on_a_pool` builds: its thread stays
/// that pool's worker after the pool is gone, and a task spawned from it
/// would never run.
#[test]
fn tile_bands_are_the_rows_on_a_sealed_blob_with_tasks() {
    let store = Store::<Fq2>::new(Box::new(SealedBlob::new(MemBlob::new()).unwrap()));
    assert!(check(&store, 16, 300) > 100);
}

/// On a sealed scratch a tiles column is read in whole chunks, each opened
/// once — but the chunks of the last tile that hold the column's last
/// `reach` rows, which the first window reads for its low reach and the
/// last window reads again as its own — and a window is as many device
/// calls as a window of a column in order: its chunks are consecutive, so a
/// span of sixteen of them is one call for the payloads and one for the
/// tags. (The strips' reader makes two calls a run: 64 a window at 32 runs.)
#[test]
fn on_a_sealed_scratch_a_tile_is_read_whole_once_and_in_as_few_calls_as_a_window_in_order() {
    on_a_pool(|| {
        let k = 18u32;
        let n = 1usize << k;
        // 32 runs of half a unit — k=25's tile —, 16 of one, eight of two,
        // four of four, and 16 of two (a tile of two megabytes).
        for (log_block, window) in [
            (13u32, 16 * UNIT),
            (14, 16 * UNIT),
            (15, 16 * UNIT),
            (16, 16 * UNIT),
            (14, 32 * UNIT),
        ] {
            let runs = n >> log_block;
            for reach in [0usize, 6, runs, runs + 3] {
                let rule =
                    class_tiles(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
                let sealed = Arc::new(
                    SealedBlob::new(MemBlob::new())
                        .unwrap()
                        .on_the_calling_thread(),
                );
                let store = Store::<Fq2>::new(Box::new(sealed.clone()));
                let col = rows_v2(n, 400);
                let c = store.create_from(&laid(&col, log_block, window)).unwrap();
                store.flush().unwrap();
                let mut work = vec![Fq2::from(0u64); rule.gather_rows + rule.carry_rows];
                let s0 = sealed.stats();
                let mut got: Bands = Vec::new();
                for_each_window_layout(
                    &[(&store, c, tiles(log_block, window))],
                    window,
                    reach,
                    &mut work,
                    |s, b| got.push((s, b.to_vec())),
                )
                .unwrap();
                let s1 = sealed.stats();
                let tag = format!("block 2^{log_block} window {window} reach {reach}");
                assert_eq!(got, bands_of(&[&col], window, reach), "{tag}");
                assert_eq!(
                    store.tile_bands(),
                    (n / window) as u64,
                    "{tag}: read as tiles"
                );
                // The tail: the units of the last tile from the one that
                // holds the earliest of the column's last `reach` rows.
                let at = |i: usize| (i % runs) * rule.piece_rows + i / runs;
                let tail = (window - reach..window)
                    .map(at)
                    .min()
                    .map_or(0, |first| (window - first / UNIT * UNIT) / UNIT)
                    as u64;
                let chunks = (n / UNIT) as u64;
                assert_eq!(
                    s1.part_reads - s0.part_reads,
                    0,
                    "{tag}: no part of a chunk"
                );
                assert_eq!(
                    s1.whole_read - s0.whole_read,
                    chunks + tail,
                    "{tag}: every chunk read whole, the tail's twice"
                );
                assert_eq!(
                    s1.opened - s0.opened,
                    chunks + tail,
                    "{tag}: every chunk opened once, the tail's twice"
                );
                // The device's calls: two a span of up to sixteen chunks.
                let spans = |units: usize| units.div_ceil(16) as u64;
                let (w, h, windows) = (window / UNIT, rule.head_rows / UNIT, n / window);
                let expected = spans(tail as usize)
                    + spans(w + h)
                    + (windows as u64 - 2) * spans(w)
                    + spans(w - h);
                assert_eq!(
                    s1.device_reads - s0.device_reads,
                    2 * expected,
                    "{tag}: a window is one read of consecutive chunks"
                );
                // At a megabyte a tile and a head inside it: one span a
                // window, and the first window's tail and head.
                if window == 16 * UNIT && reach == 6 {
                    assert_eq!(expected, windows as u64 + 2, "{tag}");
                }
            }
        }
    });
}

/// A tiles column needs its carry and a gather in the work area, the pass's
/// window to be the tile, and a shape the rule allows: anything else is an
/// error before any read.
#[test]
fn a_tiles_pass_with_too_little_work_or_another_window_is_an_error() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    let (k, log_block, window, reach) = (17u32, 14u32, 1usize << 14, 7usize);
    let n = 1usize << k;
    let col = rows_v2(n, 9);
    let c = store.create_from(&laid(&col, log_block, window)).unwrap();
    let cols = [(&store, c, tiles(log_block, window))];
    let rows = need(n, log_block, window, reach);
    let want = bands_of(&[&col], window, reach);
    let pass = |rows: usize, window: usize| {
        let mut work = vec![Fq2::from(0u64); rows];
        let mut got: Bands = Vec::new();
        for_each_window_layout(&cols, window, reach, &mut work, |s, b| {
            got.push((s, b.to_vec()))
        })
        .map(|()| got)
    };
    assert_eq!(pass(rows, window).unwrap(), want, "room to the row");
    let before = store.tile_bands();
    assert!(pass(rows - 1, window).is_err(), "a row short");
    // A window that is not the tile: half of it, twice it.
    assert!(pass(1 << 20, window / 2).is_err());
    assert!(pass(1 << 20, 2 * window).is_err());
    // A tile the rule has no shape for at this column: pieces of a quarter
    // of a unit.
    let short = [(
        &store,
        c,
        ColLayout::Tiles {
            log_block: 12,
            log_tile: 14,
        },
    )];
    let mut work = vec![Fq2::from(0u64); 1 << 20];
    assert!(
        for_each_window_layout(&short, window, reach, &mut work, |_, _| panic!("no window"))
            .is_err()
    );
    assert_eq!(store.tile_bands(), before, "nothing was read");
}

/// The pipeline that reads the next window while the callback has this one
/// (`window_layout_pipeline` with `overlap`): the same bands.
#[test]
fn tile_bands_read_a_window_ahead_are_the_rows() {
    pool_of(3).install(|| {
        let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
        let (k, reach) = (18u32, 6usize);
        let n = 1usize << k;
        let col = rows_v2(n, 17);
        let nat = store.create_from(&col).unwrap();
        for (log_block, window) in [
            (13u32, 16 * UNIT),
            (14, 16 * UNIT),
            (16, 16 * UNIT),
            (14, 8 * UNIT),
        ] {
            let c = store.create_from(&laid(&col, log_block, window)).unwrap();
            let refs = [
                (&store, nat, ColLayout::Natural),
                (&store, c, tiles(log_block, window)),
            ];
            let mut work = vec![Fq2::from(0u64); need(n, log_block, window, reach)];
            let mut start = 0;
            pnp_store::pass::window_layout_pipeline(
                &refs,
                window,
                reach,
                &mut work,
                true,
                |offset, bands| {
                    assert_eq!(offset, start);
                    assert_eq!(bands[0], bands[1]);
                    for (i, row) in bands[0].iter().enumerate() {
                        assert_eq!(*row, col[(n + start + i - reach) % n]);
                    }
                    start += window;
                },
            )
            .unwrap();
            assert_eq!(start, n, "block 2^{log_block} window {window}");
            store.release(c);
        }
        assert!(store.tile_bands() > 0);
    });
}

/// A pass over a tiles column, a strips column and a natural one: each
/// under its own reader, one gather large enough for either.
#[test]
fn tiles_strips_and_a_column_in_order_in_one_pass_are_the_rows() {
    let store = Store::<Fq2>::new(Box::new(MemBlob::new()));
    // Eight runs of two units a window: both layouts have the shape.
    let (k, log_block, window, reach) = (17u32, 14u32, 1usize << 15, 7usize);
    let n = 1usize << k;
    let data: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 70 + i)).collect();
    let strips_layout = ColLayout::Strips { log_block };
    let mut in_strips = vec![Fq2::from(0u64); n];
    for (t, x) in data[1].iter().enumerate() {
        in_strips[strips_layout.pos(n, t)] = *x;
    }
    let cols = [
        (
            &store,
            store
                .create_from(&laid(&data[0], log_block, window))
                .unwrap(),
            tiles(log_block, window),
        ),
        (
            &store,
            store.create_from(&in_strips).unwrap(),
            strips_layout,
        ),
        (
            &store,
            store.create_from(&data[2]).unwrap(),
            ColLayout::Natural,
        ),
    ];
    let t = class_tiles(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
    let s = class_strips(n, 1 << log_block, window, reach, 1, usize::MAX, UNIT).unwrap();
    let rows = t.gather_rows.max(s.gather_rows) + t.carry_rows + s.carry_rows;
    let want = bands_of(
        &data.iter().map(|c| &c[..]).collect::<Vec<_>>(),
        window,
        reach,
    );
    let mut work = vec![Fq2::from(0u64); rows];
    let mut got: Bands = Vec::new();
    for_each_window_layout(&cols, window, reach, &mut work, |s, b| {
        got.push((s, b.to_vec()))
    })
    .unwrap();
    assert_eq!(got, want);
    assert_eq!(
        (store.tile_bands(), store.strip_bands()),
        ((n / window) as u64, (n / window) as u64)
    );
    let mut work = vec![Fq2::from(0u64); rows - 1];
    assert!(
        for_each_window_layout(&cols, window, reach, &mut work, |_, _| panic!("no window"))
            .is_err(),
        "a row short of the two carries and the larger gather"
    );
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

/// The shape of the side-by-side tests: `2^18` rows, the deployed reach.
const SIDE: (u32, usize) = (18, 6);

/// Five columns of `2^18` rows — tiles, natural, tiles, natural, tiles, so
/// that every group of a split has a tiles column — through the layout
/// pass on `blob` at `window`, the work area holding the three tiles
/// carries, the two natural ones and `gathers` gathers to the row: the
/// bands, the rows' own bands, how many bands the store says were read
/// beside others and how many from tiles, and the windows of the pass.
fn five(
    blob: Box<dyn Blob>,
    log_block: u32,
    window: usize,
    gathers: usize,
    seed: u64,
) -> (Bands, Bands, u64, u64, usize) {
    let (k, reach) = SIDE;
    let n = 1usize << k;
    let store = Store::<Fq2>::new(blob);
    let data: Vec<Vec<Fq2>> = (0..5).map(|i| rows_v2(n, seed + i)).collect();
    let mut cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = Vec::new();
    for (i, c) in data.iter().enumerate() {
        if i % 2 == 0 {
            cols.push((
                &store,
                store.create_from(&laid(c, log_block, window)).unwrap(),
                tiles(log_block, window),
            ));
        } else {
            cols.push((&store, store.create_from(c).unwrap(), ColLayout::Natural));
        }
    }
    let want = bands_of(
        &data.iter().map(|c| &c[..]).collect::<Vec<_>>(),
        window,
        reach,
    );
    store.flush().unwrap();
    let rule = class_tiles(n, 1 << log_block, window, reach, 3, usize::MAX, UNIT).unwrap();
    // The natural columns' carries, where this store's blob has a unit to
    // carry by (the pass's own rule).
    let unit = store.whole_rows();
    let h = reach.div_ceil(unit) * unit;
    let carried = unit > 1
        && h != reach
        && window < n
        && n.is_multiple_of(window)
        && window.is_multiple_of(unit)
        && 2 * h <= window;
    let natural = if carried { 2 * (reach + h) } else { 0 };
    let mut work =
        vec![Fq2::from(0u64); gathers * rule.gather_rows + 3 * rule.carry_rows + 2 * natural];
    let mut got: Bands = Vec::new();
    for_each_window_layout(&cols, window, reach, &mut work, |s, b| {
        got.push((s, b.to_vec()))
    })
    .unwrap();
    (
        got,
        want,
        store.side_bands(),
        store.tile_bands(),
        n / window,
    )
}

/// Where every store of the pass takes reads from any thread the bands of
/// a window are read side by side, each group of them through a gather of
/// its own — a tile and a head — and are the rows: on memory, on a sealed
/// blob with its tasks, under a tier; at 32 runs of half a unit, 16 of one
/// and four of four.
#[test]
fn tile_bands_read_side_by_side_are_the_rows() {
    pool_of(4).install(|| {
        for (log_block, window) in [(13u32, 16 * UNIT), (14, 16 * UNIT), (16, 16 * UNIT)] {
            let tag = format!("block 2^{log_block} window {window}");
            // One gather: the tiles columns share it, so the bands take turns.
            let (got, want, side, tiled, windows) =
                five(Box::new(MemBlob::new()), log_block, window, 1, 900);
            assert_eq!(got, want, "{tag}, one gather");
            assert_eq!(
                (side, tiled),
                (0, 3 * windows as u64),
                "{tag}, one gather: nothing beside anything, three columns from tiles"
            );
            for gathers in [2usize, 3, 4, 6] {
                let (got, want, side, tiled, windows) = five(
                    Box::new(MemBlob::new()),
                    log_block,
                    window,
                    gathers,
                    910 + gathers as u64,
                );
                assert_eq!(got, want, "{tag}, {gathers} gathers");
                assert_eq!(
                    (side, tiled),
                    (5 * windows as u64, 3 * windows as u64),
                    "{tag}, {gathers} gathers: every band of every window"
                );
            }
            let (got, want, side, _, windows) = five(
                Box::new(SealedBlob::new(MemBlob::new()).unwrap()),
                log_block,
                window,
                4,
                930,
            );
            assert_eq!(got, want, "{tag}, sealed");
            assert_eq!(side, 5 * windows as u64, "{tag}, sealed");
            let sealed = SealedBlob::new(MemBlob::new()).unwrap();
            let (got, want, side, _, windows) = five(
                Box::new(TieredBlob::new(sealed, 3 * (1u64 << 23) + 5 * CHUNK as u64).unwrap()),
                log_block,
                window,
                4,
                940,
            );
            assert_eq!(got, want, "{tag}, under a tier");
            assert_eq!(side, 5 * windows as u64, "{tag}, under a tier");
        }
    });
    // One thread, or a device bound to its calling thread: in turn.
    pool_of(1).install(|| {
        let (got, want, side, tiled, windows) =
            five(Box::new(MemBlob::new()), 13, 16 * UNIT, 4, 980);
        assert_eq!(got, want, "one thread");
        assert_eq!((side, tiled), (0, 3 * windows as u64), "one thread");
    });
    pool_of(4).install(|| {
        let bound = SealedBlob::new(MemBlob::new())
            .unwrap()
            .on_the_calling_thread();
        let (got, want, side, _, _) = five(Box::new(bound), 13, 16 * UNIT, 4, 990);
        assert_eq!(got, want, "bound to its thread");
        assert_eq!(side, 0, "bound to its thread");
    });
}

/// A read the device refuses fails the pass, whichever group and whichever
/// of a window's reads it was — the tail at the first window, a tile, the
/// head with it —, and the pass reads again when the device does.
#[test]
fn a_refused_read_fails_a_tiles_pass() {
    pool_of(4).install(|| {
        let (k, reach) = SIDE;
        let n = 1usize << k;
        for (log_block, window) in [(13u32, 16 * UNIT), (15, 16 * UNIT)] {
            let device = Arc::new(Anywhere { inner: MemBlob::new(), reads: AtomicUsize::new(0), refuse_from: AtomicUsize::new(usize::MAX) });
            let store = Store::<Fq2>::new(Box::new(device.clone()));
            let mut cols: Vec<(&Store<Fq2>, ColId, ColLayout)> = Vec::new();
            for i in 0..5u64 {
                let c = rows_v2(n, 990 + i);
                if i % 2 == 0 {
                    cols.push((&store, store.create_from(&laid(&c, log_block, window)).unwrap(), tiles(log_block, window)));
                } else {
                    cols.push((&store, store.create_from(&c).unwrap(), ColLayout::Natural));
                }
            }
            store.flush().unwrap();
            let rule = class_tiles(n, 1 << log_block, window, reach, 3, usize::MAX, UNIT).unwrap();
            let mut work = vec![Fq2::from(0u64); 4 * rule.gather_rows + 3 * rule.carry_rows];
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
            assert!(store.side_bands() > 0 && store.tile_bands() > 0, "window {window}: side by side, from tiles");
            // A tiles band is one device read a window and one more at
            // the first (the tail); a band of a column in order, not
            // carried here, is one a window and one more at either end
            // (the wrap).
            assert_eq!(reads, 3 * (windows + 1) + 2 * (windows + 2), "block 2^{log_block}: {reads} device reads");
            for refuse_from in [0, 1, 2, 7, reads / 3, reads / 2, reads - 2, reads - 1] {
                let (r, seen, _) = pass(refuse_from);
                assert!(r.is_err(), "window {window}: refused from read {refuse_from} of {reads}");
                assert!(seen < windows, "window {window}: refused from read {refuse_from}: the pass stopped ({seen} windows of {windows})");
            }
            let (r, seen, _) = pass(usize::MAX);
            r.unwrap();
            assert_eq!(seen, windows, "and reads again when the device does");
        }
    });
}
