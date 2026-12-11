//! A tile write's pieces written side by side (`Rows::write_pieces` on a
//! store column, `blocked::ColBlocks`): the same rows in the same places as
//! the pieces in turn — a piece of every part put together where there are
//! several — wherever the store's device takes calls from any thread; in
//! turn where it does not, and on a pool of one thread; a refused write
//! fails the call from whichever piece it was in; and the transforms that
//! write tiles — the block pass of `coeff_to_class_col_tiles`, a block's
//! rows of every tile or two blocks' — on the stores a proof writes: a
//! sealed blob with its tasks, a RAM tier over it, every worker at once,
//! each transform's destination the column the one before it wrote its
//! first pass into.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ff::Field;
use midnight_curves::Fq;
use pnp_domain::blocked::side_pieces;
use pnp_domain::{four_step_fits, ColBlocks, Domain, Rows};
use pnp_store::{Blob, ColId, ColLayout, MemBlob, SealedBlob, Store, TieredBlob, TIER_CHUNK};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// `side_pieces` is the process's count: one test of this file at a time.
static ONE: Mutex<()> = Mutex::new(());

fn one() -> std::sync::MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn pool_of(threads: usize) -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("a pool")
}

fn random(seed: u8, n: usize) -> Vec<Fq> {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    (0..n).map(|_| Fq::random(&mut rng)).collect()
}

/// Memory that takes calls from any thread, counts its writes, and refuses
/// them from the `refuse_from`-th on.
struct Anywhere {
    inner: MemBlob,
    writes: AtomicUsize,
    refuse_from: AtomicUsize,
}

impl Anywhere {
    fn new() -> Arc<Self> {
        Arc::new(Anywhere {
            inner: MemBlob::new(),
            writes: AtomicUsize::new(0),
            refuse_from: AtomicUsize::new(usize::MAX),
        })
    }
}

impl Blob for Anywhere {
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
        if self.writes.fetch_add(1, Ordering::Relaxed) >= self.refuse_from.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.inner.write_at(off, from)
    }
    fn any_thread(&self) -> bool {
        true
    }
}

/// Memory that does not say it takes calls from other threads (the trait's
/// default: a device bound to the thread that opened it).
struct Bound(MemBlob);

impl Blob for Bound {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.0.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.0.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.0.write_at(off, from)
    }
}

/// Tile writes at a few shapes: (first row, stride, rows a piece, parts,
/// pieces a part).
const SHAPES: &[(usize, usize, usize, usize, usize)] = &[
    // a pair of blocks of 2^9 rows into tiles of 2^9 at 32 runs: 2^5 pieces of 16 rows each, two together
    (6 << 4, 1 << 9, 1 << 4, 2, 32),
    // one block's rows of every tile
    (3 << 4, 1 << 9, 1 << 4, 1, 32),
    // three at a time, pieces of one row, an odd stride
    (11, 7, 1, 3, 100),
    // pieces that touch: the stride is the write
    (0, 96, 32, 3, 40),
    // two pieces: the least a write splits
    (1000, 5000, 2000, 2, 2),
    // a megabyte's worth of rows is not needed to show the order
    (5, 300, 128, 2, 31),
];

/// What a tile write leaves of a column that held `before`.
fn pieces_in_turn(
    before: &[Fq],
    first: usize,
    stride: usize,
    piece: usize,
    parts: &[Vec<Fq>],
) -> Vec<Fq> {
    let mut out = before.to_vec();
    for q in 0..parts[0].len() / piece {
        for (p, part) in parts.iter().enumerate() {
            let at = first + q * stride + p * piece;
            out[at..at + piece].copy_from_slice(&part[q * piece..(q + 1) * piece]);
        }
    }
    out
}

fn parts_of(seed: u8, parts: usize, rows: usize) -> Vec<Vec<Fq>> {
    (0..parts)
        .map(|p| random(seed.wrapping_add(p as u8), rows))
        .collect()
}

/// Wherever the device takes calls from any thread, a tile write's pieces go
/// out side by side — every one of them counted — and leave what the pieces
/// in turn leave, which is what a `Vec` (the trait's own write) is left with.
#[test]
fn a_tile_writes_pieces_side_by_side_are_the_pieces_in_turn() {
    let _one = one();
    let n = 1usize << 15;
    let before = random(1, n);
    let store = Store::<Fq>::new(Box::new(Anywhere::new()));
    assert!(store.reads_anywhere());
    for threads in [2, 3, 6] {
        pool_of(threads).install(|| {
            for (i, &(first, stride, piece, count, pieces)) in SHAPES.iter().enumerate() {
                let parts = parts_of(10 + i as u8, count, piece * pieces);
                let refs: Vec<&[Fq]> = parts.iter().map(|p| &p[..]).collect();
                let want = pieces_in_turn(&before, first, stride, piece, &parts);
                let mut plain = before.clone();
                plain.write_pieces(first, stride, piece, &refs).unwrap();
                assert_eq!(plain, want, "the trait's own write: first {first}, stride {stride}, {pieces} pieces of {piece}, {count} parts");
                let col = store.create_from(&before).unwrap();
                let counted = side_pieces();
                ColBlocks::new(&store, col, 9).write_pieces(first, stride, piece, &refs).unwrap();
                assert_eq!(store.to_vec(col).unwrap(), want, "{threads} threads, first {first}, stride {stride}, {pieces} pieces of {piece}, {count} parts");
                assert_eq!(side_pieces() - counted, pieces as u64, "every piece of the write beside others ({threads} threads, {pieces} pieces)");
                store.release(col);
            }
            // One piece is a write on the calling thread.
            let col = store.create_from(&before).unwrap();
            let counted = side_pieces();
            let parts = parts_of(90, 2, 512);
            ColBlocks::new(&store, col, 9).write_pieces(100, 1, 512, &[&parts[0], &parts[1]]).unwrap();
            assert_eq!(store.to_vec(col).unwrap(), pieces_in_turn(&before, 100, 1, 512, &parts));
            assert_eq!(side_pieces(), counted, "a write of one piece is a write on the calling thread");
            store.release(col);
        });
    }
}

/// A device that does not say it takes calls from other threads is written
/// on the thread that asks, a piece after another, and so is any device on a
/// pool of one thread: the same rows, none counted. A write of several
/// parts is one device call a piece — the parts put together first.
#[test]
fn the_pieces_take_turns_on_a_device_bound_to_its_thread_and_on_a_pool_of_one() {
    let _one = one();
    let n = 1usize << 15;
    let before = random(2, n);
    let bound = Store::<Fq>::new(Box::new(Bound(MemBlob::new())));
    let device = Anywhere::new();
    let free = Store::<Fq>::new(Box::new(device.clone()));
    assert!(!bound.reads_anywhere() && free.reads_anywhere());
    let counted = side_pieces();
    for (i, &(first, stride, piece, count, pieces)) in SHAPES.iter().enumerate() {
        let parts = parts_of(30 + i as u8, count, piece * pieces);
        let refs: Vec<&[Fq]> = parts.iter().map(|p| &p[..]).collect();
        let want = pieces_in_turn(&before, first, stride, piece, &parts);
        let (b, f) = (
            bound.create_from(&before).unwrap(),
            free.create_from(&before).unwrap(),
        );
        pool_of(6).install(|| {
            ColBlocks::new(&bound, b, 9)
                .write_pieces(first, stride, piece, &refs)
                .unwrap()
        });
        assert_eq!(bound.to_vec(b).unwrap(), want, "bound to its thread: first {first}, stride {stride}, {pieces} pieces of {piece}, {count} parts");
        let writes = device.writes.load(Ordering::Relaxed);
        pool_of(1).install(|| {
            ColBlocks::new(&free, f, 9)
                .write_pieces(first, stride, piece, &refs)
                .unwrap()
        });
        assert_eq!(free.to_vec(f).unwrap(), want, "a pool of one: first {first}, stride {stride}, {pieces} pieces of {piece}, {count} parts");
        assert_eq!(
            device.writes.load(Ordering::Relaxed) - writes,
            pieces,
            "a piece of every part is one write of the device ({count} parts, {pieces} pieces)"
        );
        bound.release(b);
        free.release(f);
    }
    assert_eq!(
        side_pieces(),
        counted,
        "no piece was written beside another"
    );
}

/// A write the device refuses fails the tile write, whichever piece it was
/// in: the first, the second, a middle one, the last. A device that does
/// not refuse is written again after.
#[test]
fn a_refused_write_fails_a_tile_write_whose_pieces_are_side_by_side() {
    let _one = one();
    let n = 1usize << 15;
    let before = random(3, n);
    let dev = Anywhere::new();
    let store = Store::<Fq>::new(Box::new(dev.clone()));
    let col = store.create_from(&before).unwrap();
    pool_of(6).install(|| {
        let (first, stride, piece, pieces) = (6usize << 4, 1usize << 9, 1usize << 4, 32usize);
        let parts = parts_of(50, 2, piece * pieces);
        let refs: Vec<&[Fq]> = parts.iter().map(|p| &p[..]).collect();
        let want = pieces_in_turn(&before, first, stride, piece, &parts);
        for refuse_from in [0, 1, pieces / 2, pieces - 1] {
            dev.writes.store(0, Ordering::Relaxed);
            dev.refuse_from.store(refuse_from, Ordering::Relaxed);
            let r = ColBlocks::new(&store, col, 9).write_pieces(first, stride, piece, &refs);
            assert!(
                r.is_err(),
                "the device refused its write {refuse_from} of {pieces}: the tile write must fail"
            );
            dev.refuse_from.store(usize::MAX, Ordering::Relaxed);
            ColBlocks::new(&store, col, 9)
                .write_pieces(first, stride, piece, &refs)
                .unwrap();
            assert_eq!(
                store.to_vec(col).unwrap(),
                want,
                "after a refusal the write goes through"
            );
        }
    });
}

/// The class transform in tiles of a column — the tiles a window pass would
/// take at each block, a block's pieces at a time and two blocks' — at 32,
/// 8 and 4 blocks a column, against the resident transform, on `store`:
/// each transform's destination the column the one before it wrote its
/// first pass into, as the proof's prover hands them over, the first a column
/// no row of which was written. Returns the pieces written side by side.
fn class_transforms_in_tiles(store: &Store<Fq>, k: u32, seed: u8) -> u64 {
    let domain = Domain::<Fq>::new(5, k);
    let n = domain.n();
    let input = random(seed, n);
    let before = side_pieces();
    for log_block in [k - 5, k - 3, k - 2] {
        assert!(four_step_fits(k, log_block));
        let log_nb = k - log_block;
        let src = store.create_from(&input).unwrap();
        // A tile of `N_b` half chunks (two blocks' pieces a write: whole
        // chunks), of `N_b` chunks, of two blocks (the strips' rows), and
        // one a 32nd of a chunk a piece — writes inside chunks.
        for (log_tile, group) in [
            (log_nb + 10, 2usize),
            (log_nb + 11, 1),
            (log_block + 1, 1),
            (log_nb + 6, 2),
        ] {
            if log_tile > k {
                continue;
            }
            let mut scratch = vec![Fq::ZERO; (group + 1) << log_block];
            let mut written: Option<ColId> = None;
            for s in 0..domain.extended_classes() {
                let mut want = vec![Fq::ONE; n];
                domain.coeff_to_class_into(&input, s, &mut want);
                let dst = written.take().unwrap_or_else(|| store.create(n).unwrap());
                let spare = store.create(n).unwrap();
                let layout = domain
                    .coeff_to_class_col_tiles(
                        (store, src),
                        s,
                        spare,
                        (store, dst),
                        log_block,
                        log_tile,
                        group,
                        &mut scratch,
                    )
                    .unwrap();
                assert_eq!(
                    layout,
                    ColLayout::Tiles {
                        log_block,
                        log_tile
                    }
                );
                let laid = store.to_vec(dst).unwrap();
                let got: Vec<Fq> = (0..n).map(|t| laid[layout.pos(n, t)]).collect();
                assert_eq!(got, want, "coeff_to_class_col_tiles, k={k}, class {s}, block 2^{log_block}, tile 2^{log_tile}, {group} at a time");
                store.release(dst);
                written = Some(spare);
            }
            store.release(written.expect("a transform ran"));
        }
        store.release(src);
    }
    side_pieces() - before
}

/// On the stores a proof writes — a sealed blob with its tasks, a RAM tier
/// over it, a write-through tier over it — the block pass writes its tiles
/// side by side and the transforms are the resident ones: every worker
/// hands whole chunks to the write-behind at once, the next transform's
/// first pass is read from what the same workers are still sealing, and a
/// destination is the column the transform before it left. Under a clock: a
/// write whose writers wait on each other does not come back.
#[test]
fn the_class_transforms_write_their_tiles_side_by_side_on_a_sealed_scratch_and_under_a_tier() {
    let _one = one();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        pool_of(8).install(|| {
            // Columns of four megabytes: 64 sealed chunks, 32 runs of two.
            let k = 17u32;
            let mut side = [0u64; 3];
            for round in 0..3u8 {
                for (kind, counted) in side.iter_mut().enumerate() {
                    let sealed = Arc::new(SealedBlob::new(MemBlob::new()).unwrap());
                    // The tier's cap inside the columns the transforms write
                    // — off a tier chunk and off a sealed one — so that
                    // pieces lie on both sides of it.
                    let cap = 3 * TIER_CHUNK as u64 / 2 + (round as u64 % 5) * 3 * 4096;
                    let blob: Box<dyn Blob> = match kind {
                        0 => Box::new(sealed.clone()),
                        1 => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                        _ => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
                    };
                    let store = Store::<Fq>::new(blob);
                    assert!(store.reads_anywhere(), "a sealed blob with its tasks takes calls from any thread, under a tier too");
                    *counted += class_transforms_in_tiles(&store, k, 40 + round);
                    store.flush().unwrap();
                    assert_eq!(store.bytes(), 0, "every column released");
                    if kind == 0 {
                        // Both of a sealed blob's write paths were taken:
                        // whole chunks to the write-behind, and — from the
                        // tiles whose pieces are less than a chunk two at a
                        // time — writes inside chunks. (A column is whole
                        // chunks: no other write here is a part of one.)
                        let stats = sealed.stats();
                        assert!(stats.part_writes > 0, "{stats:?}");
                    }
                }
            }
            assert!(side.iter().all(|&s| s > 0), "the tile writes were side by side on every store: {side:?}");
        });
        let _ = done.send(());
    });
    wait.recv_timeout(std::time::Duration::from_secs(240)).expect("the class transforms in tiles did not come back: a tile write's writers are waiting on each other");
}

/// On a sealed scratch a block pass that writes pieces of half a chunk two
/// blocks at a time writes whole chunks and nothing else: no chunk is
/// opened to be written into, none sealed twice. One block at a time the
/// same tiles are writes inside chunks.
#[test]
fn two_blocks_pieces_of_half_a_chunk_are_whole_chunks_on_a_sealed_scratch() {
    let _one = one();
    pool_of(4).install(|| {
        let k = 17u32;
        let domain = Domain::<Fq>::new(5, k);
        let n = domain.n();
        let input = random(60, n);
        // Eight blocks a column, tiles of eight half chunks.
        let (log_block, log_tile) = (k - 3, 3 + 10);
        let chunks = (n * 32 / pnp_store::CHUNK) as u64;
        for group in [2usize, 1] {
            let sealed = Arc::new(SealedBlob::new(MemBlob::new()).unwrap());
            let store = Store::<Fq>::new(Box::new(sealed.clone()));
            let src = store.create_from(&input).unwrap();
            let mut scratch = vec![Fq::ZERO; (group + 1) << log_block];
            // A destination every row of which was written before, as the
            // prover hands one over: no gap of it is filled.
            let (spare, dst) = (store.create(n).unwrap(), store.create_from(&input).unwrap());
            store.flush().unwrap();
            let s0 = sealed.stats();
            domain
                .coeff_to_class_col_tiles(
                    (&store, src),
                    1,
                    spare,
                    (&store, dst),
                    log_block,
                    log_tile,
                    group,
                    &mut scratch,
                )
                .unwrap();
            store.flush().unwrap();
            let s1 = sealed.stats();
            let mut want = vec![Fq::ONE; n];
            domain.coeff_to_class_into(&input, 1, &mut want);
            let layout = ColLayout::Tiles {
                log_block,
                log_tile,
            };
            let laid = store.to_vec(dst).unwrap();
            assert!(
                (0..n).all(|t| laid[layout.pos(n, t)] == want[t]),
                "{group} at a time"
            );
            let (parts, whole) = (
                s1.part_writes - s0.part_writes,
                s1.whole_written - s0.whole_written,
            );
            if group == 2 {
                // The first pass's column and the destination, each chunk once.
                assert_eq!(
                    (parts, whole),
                    (0, 2 * chunks),
                    "two at a time: whole chunks only"
                );
                assert_eq!(
                    s1.sealed - s0.sealed,
                    2 * chunks,
                    "two at a time: each chunk sealed once"
                );
            } else {
                assert_eq!(
                    (parts, whole),
                    (2 * chunks, chunks),
                    "one at a time: the first pass's column whole, the tiles a half chunk a write"
                );
            }
        }
    });
}

/// A sealed blob that keeps its device to the calling thread is written in
/// turn — the transforms are the same.
#[test]
fn a_sealed_scratch_bound_to_its_thread_is_written_in_turn() {
    let _one = one();
    pool_of(6).install(|| {
        let store = Store::<Fq>::new(Box::new(
            SealedBlob::new(MemBlob::new())
                .unwrap()
                .on_the_calling_thread(),
        ));
        assert!(!store.reads_anywhere());
        assert_eq!(
            class_transforms_in_tiles(&store, 15, 77),
            0,
            "no piece of a tile write beside another on a blob bound to its thread"
        );
    });
}

/// A column of one block has no tiles: the transform is the one that leaves
/// the column in order, the layout says so, and the spare is not written.
#[test]
fn a_column_of_one_block_is_left_in_order_and_its_spare_untouched() {
    let _one = one();
    let k = 12u32;
    let domain = Domain::<Fq>::new(5, k);
    let n = domain.n();
    let input = random(80, n);
    let store = Store::<Fq>::new(Box::new(Anywhere::new()));
    let src = store.create_from(&input).unwrap();
    let (spare, dst) = (store.create(n).unwrap(), store.create(n).unwrap());
    let mut scratch = vec![Fq::ZERO; 3 << k];
    let layout = domain
        .coeff_to_class_col_tiles(
            (&store, src),
            2,
            spare,
            (&store, dst),
            k,
            k,
            2,
            &mut scratch,
        )
        .unwrap();
    assert_eq!(layout, ColLayout::Natural);
    let mut want = vec![Fq::ONE; n];
    domain.coeff_to_class_into(&input, 2, &mut want);
    assert_eq!(store.to_vec(dst).unwrap(), want);
    assert_eq!(
        store.to_vec(spare).unwrap(),
        vec![Fq::ZERO; n],
        "the spare was not written"
    );
}

/// The four-step with tiles keeps its spare in block order: over sealed
/// stores (and plain ones, whose first pass writes its runs side by side)
/// whose strip runs are whole sealed chunks (2^16 rows, blocks of
/// 2^13: runs of 2 048 rows, 64 KiB), the output is the transform, the
/// spare (a store of its own) is written once with no gap fill - its rows'
/// bytes and not one more - and the block order was taken.
#[test]
fn a_block_ordered_spare_is_the_transform_with_no_zeros_written() {
    use pnp_domain::{
        fft, fft_four_step_tiles_from, four_step_block_major_runs, tile_row, Scalings,
    };
    let _one = one();
    let (log_n, log_block, log_tile) = (16u32, 13u32, 13u32);
    let n = 1usize << log_n;
    let omega = {
        use ff::PrimeField;
        Fq::ROOT_OF_UNITY.pow_vartime([1u64 << (Fq::S - log_n)])
    };
    let input = random(41, n);
    let mut want = input.clone();
    fft(&mut want, omega, log_n);
    // Sealed stores (a unit: the first pass's runs in turn) and plain ones
    // (no unit, no write-behind: side by side on the pool).
    for sealed in [true, false] {
        let make = || -> Store<Fq> {
            if sealed {
                Store::<Fq>::new(Box::new(SealedBlob::new(MemBlob::new()).unwrap()))
            } else {
                Store::<Fq>::new(Box::new(MemBlob::new()))
            }
        };
        let before = four_step_block_major_runs();
        let store = make();
        let spare_store = make();
        let src_col = store.create_from(&input).unwrap();
        let spare_col = spare_store.create(n).unwrap();
        let dst_col = store.create(n).unwrap();
        let mut scratch = vec![Fq::ZERO; 3 << log_block];
        pool_of(4).install(|| {
            let mut src = ColBlocks::new(&store, src_col, log_block);
            let mut spare = ColBlocks::new(&spare_store, spare_col, log_block);
            let mut dst = ColBlocks::new(&store, dst_col, log_block);
            fft_four_step_tiles_from(
                &mut src,
                &mut spare,
                &mut dst,
                log_n,
                omega,
                log_block,
                log_tile,
                2,
                &mut scratch,
                Scalings::default(),
            )
            .unwrap();
        });
        let mut laid = vec![Fq::ZERO; n];
        store.read(dst_col, 0, &mut laid).unwrap();
        let got: Vec<Fq> = (0..n)
            .map(|t| laid[tile_row(log_n, log_block, log_tile, t)])
            .collect();
        assert!(
            four_step_block_major_runs() > before,
            "sealed {sealed}: the block order was taken"
        );
        assert_eq!(got, want, "sealed {sealed}: the transform");
        assert_eq!(
            spare_store.io_bytes().1,
            (n * 32) as u64,
            "sealed {sealed}: the block order writes the spare once, no gap fill"
        );
    }
}
