//! A gather's runs read side by side (`Rows::read_runs` on a store column,
//! `blocked::ColBlocks`): the same rows as the runs in turn wherever the
//! store's device takes reads from any thread; in turn where it does not,
//! and on a pool of one thread; a refused read fails the gather from
//! whichever run it was in; and the transforms that gather — a column
//! written through a sealed blob's write-behind and its runs read back right
//! after, from every worker at once, under a RAM tier too — come back and
//! are the resident transforms.
//!
//! `tests/blocked.rs` holds every transform against its resident twin at
//! every block size on a `MemBlob` store, which takes reads from any
//! thread: those are gathers side by side as well. What is here is the gather
//! itself and the stores a proof really reads.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ff::Field;
use midnight_curves::Fq;
use pnp_domain::blocked::side_runs;
use pnp_domain::{four_step_fits, ColBlocks, Domain, Rows};
use pnp_store::{Blob, ColLayout, MemBlob, SealedBlob, Store, TieredBlob, TIER_CHUNK};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// `side_runs` is the process's count: one test of this file at a time.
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

/// Memory that takes reads from any thread, counts them, and refuses from
/// the `refuse_from`-th on.
struct Anywhere {
    inner: MemBlob,
    reads: AtomicUsize,
    refuse_from: AtomicUsize,
}

impl Anywhere {
    fn new() -> Arc<Self> {
        Arc::new(Anywhere {
            inner: MemBlob::new(),
            reads: AtomicUsize::new(0),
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

/// Memory that does not say it takes reads from other threads (the trait's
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

/// The gathers of the three passes at a few shapes, and some that are no
/// pass's: (first row, stride, rows a run, runs).
const SHAPES: &[(usize, usize, usize, usize)] = &[
    // pass 1 at 2^14 rows in blocks of 2^9: a strip's 2^5 rows of each of 32 blocks
    (3 << 5, 1 << 9, 1 << 5, 32),
    // pass 2: a block's 16 runs, two blocks apart
    (7 << 5, 2 << 9, 1 << 5, 16),
    // pass 3: an output block's 32 pieces of 16 rows, a run apart
    ((2 << 9) + 16, 1 << 5, 1 << 4, 32),
    // four blocks: runs of a megabyte's worth of rows are not needed to show the order
    (0, 1 << 12, 1 << 11, 4),
    // runs that touch, runs of one row, an odd stride
    (5, 64, 64, 9),
    (11, 7, 1, 100),
    (37, 301, 63, 31),
    // two runs: the least a gather splits
    (1000, 5000, 4000, 2),
];

fn runs_in_turn(data: &[Fq], first: usize, stride: usize, run: usize, runs: usize) -> Vec<Fq> {
    (0..runs)
        .flat_map(|i| {
            data[first + i * stride..first + i * stride + run]
                .iter()
                .copied()
        })
        .collect()
}

/// Wherever the device takes reads from any thread, a gather's runs are read
/// side by side — every one of them counted — and are the runs in turn.
#[test]
fn a_gathers_runs_side_by_side_are_the_runs_in_turn() {
    let _one = one();
    let n = 1usize << 14;
    let data = random(1, n);
    let store = Store::<Fq>::new(Box::new(Anywhere::new()));
    let col = store.create_from(&data).unwrap();
    assert!(store.reads_anywhere());
    for threads in [2, 3, 6] {
        pool_of(threads).install(|| {
            for &(first, stride, run, runs) in SHAPES {
                let before = side_runs();
                let mut got = vec![Fq::ZERO; run * runs];
                ColBlocks::new(&store, col, 9).read_runs(first, stride, run, &mut got).unwrap();
                assert_eq!(got, runs_in_turn(&data, first, stride, run, runs), "{threads} threads, first {first}, stride {stride}, {runs} runs of {run}");
                assert_eq!(side_runs() - before, runs as u64, "every run of the gather beside others ({threads} threads, {runs} runs of {run})");
            }
            // One run is a read.
            let before = side_runs();
            let mut got = vec![Fq::ZERO; 512];
            ColBlocks::new(&store, col, 9).read_runs(100, 1, 512, &mut got).unwrap();
            assert_eq!(got, &data[100..612]);
            assert_eq!(side_runs(), before, "a gather of one run is a read on the calling thread");
        });
    }
}

/// A device that does not say it takes reads from other threads is read on
/// the thread that asks, a run after another, and so is any device on a
/// pool of one thread: the same rows, none counted.
#[test]
fn the_runs_take_turns_on_a_device_bound_to_its_thread_and_on_a_pool_of_one() {
    let _one = one();
    let n = 1usize << 14;
    let data = random(2, n);
    let bound = Store::<Fq>::new(Box::new(Bound(MemBlob::new())));
    let free = Store::<Fq>::new(Box::new(Anywhere::new()));
    assert!(!bound.reads_anywhere() && free.reads_anywhere());
    let (b, f) = (
        bound.create_from(&data).unwrap(),
        free.create_from(&data).unwrap(),
    );
    let before = side_runs();
    pool_of(6).install(|| {
        for &(first, stride, run, runs) in SHAPES {
            let mut got = vec![Fq::ZERO; run * runs];
            ColBlocks::new(&bound, b, 9)
                .read_runs(first, stride, run, &mut got)
                .unwrap();
            assert_eq!(
                got,
                runs_in_turn(&data, first, stride, run, runs),
                "bound to its thread: first {first}, stride {stride}, {runs} runs of {run}"
            );
        }
    });
    pool_of(1).install(|| {
        for &(first, stride, run, runs) in SHAPES {
            let mut got = vec![Fq::ZERO; run * runs];
            ColBlocks::new(&free, f, 9)
                .read_runs(first, stride, run, &mut got)
                .unwrap();
            assert_eq!(
                got,
                runs_in_turn(&data, first, stride, run, runs),
                "a pool of one: first {first}, stride {stride}, {runs} runs of {run}"
            );
        }
    });
    assert_eq!(side_runs(), before, "no run was read beside another");
}

/// A read the device refuses fails the gather, whichever run it was in: the
/// first read, the second, a middle one, the last. A device that does not
/// refuse is read again after.
#[test]
fn a_refused_read_fails_a_gather_whose_runs_are_side_by_side() {
    let _one = one();
    let n = 1usize << 14;
    let data = random(3, n);
    let dev = Anywhere::new();
    let store = Store::<Fq>::new(Box::new(dev.clone()));
    let col = store.create_from(&data).unwrap();
    pool_of(6).install(|| {
        let (first, stride, run, runs) = (3usize << 5, 1usize << 9, 1usize << 5, 32usize);
        let want = runs_in_turn(&data, first, stride, run, runs);
        // What an unrefused gather asks of the device.
        dev.reads.store(0, Ordering::Relaxed);
        let mut got = vec![Fq::ZERO; run * runs];
        ColBlocks::new(&store, col, 9)
            .read_runs(first, stride, run, &mut got)
            .unwrap();
        assert_eq!(got, want);
        let asked = dev.reads.load(Ordering::Relaxed);
        assert!(asked >= runs, "a device read a run at least: {asked}");
        for refuse_from in [0, 1, asked / 2, asked - 1] {
            dev.reads.store(0, Ordering::Relaxed);
            dev.refuse_from.store(refuse_from, Ordering::Relaxed);
            let mut got = vec![Fq::ZERO; run * runs];
            let r = ColBlocks::new(&store, col, 9).read_runs(first, stride, run, &mut got);
            assert!(
                r.is_err(),
                "the device refused its read {refuse_from} of {asked}: the gather must fail"
            );
            dev.refuse_from.store(usize::MAX, Ordering::Relaxed);
            let mut got = vec![Fq::ZERO; run * runs];
            ColBlocks::new(&store, col, 9)
                .read_runs(first, stride, run, &mut got)
                .unwrap();
            assert_eq!(got, want, "after a refusal the gather reads again");
        }
    });
}

/// The class transforms of a column — the four-step's three passes and the
/// two that leave strips — at 32, 8 and 4 blocks a column, against the
/// resident transform, on `store`. Returns the runs read side by side.
fn class_transforms(store: &Store<Fq>, k: u32, seed: u8) -> u64 {
    let domain = Domain::<Fq>::new(5, k);
    let n = domain.n();
    let input = random(seed, n);
    let before = side_runs();
    for log_block in [k - 5, k - 3, k - 2] {
        assert!(four_step_fits(k, log_block));
        let mut scratch = vec![Fq::ZERO; 2 << log_block];
        let src = store.create_from(&input).unwrap();
        for s in 0..domain.extended_classes() {
            let mut want = vec![Fq::ONE; n];
            domain.coeff_to_class_into(&input, s, &mut want);
            let dst = store.create(n).unwrap();
            domain
                .coeff_to_class_col(store, src, s, dst, log_block, &mut scratch)
                .unwrap();
            assert_eq!(
                store.to_vec(dst).unwrap(),
                want,
                "coeff_to_class_col, k={k}, class {s}, block 2^{log_block}"
            );
            store.release(dst);
            let dst = store.create(n).unwrap();
            let layout = domain
                .coeff_to_class_col_strips((store, src), s, (store, dst), log_block, &mut scratch)
                .unwrap();
            assert_eq!(layout, ColLayout::Strips { log_block });
            let laid = store.to_vec(dst).unwrap();
            let got: Vec<Fq> = (0..n).map(|t| laid[layout.pos(n, t)]).collect();
            assert_eq!(
                got, want,
                "coeff_to_class_col_strips, k={k}, class {s}, block 2^{log_block}"
            );
            store.release(dst);
        }
        store.release(src);
    }
    side_runs() - before
}

/// On the stores a proof reads — a sealed blob with its tasks, a RAM tier
/// over it, a write-through tier over it — the transforms gather side by
/// side and are the resident ones: the block pass reads back what the
/// column pass handed to the write-behind a moment before, from every
/// worker at once, and the transpose what the block pass did. Under a
/// clock: a gather whose readers wait on each other does not come back (the
/// tier's chunk lock).
#[test]
fn the_class_transforms_gather_side_by_side_on_a_sealed_scratch_and_under_a_tier() {
    let _one = one();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        pool_of(8).install(|| {
            // Columns of half a megabyte: the source, the destination and
            // the four-step's spare are a megabyte and a half of the store.
            let k = 14u32;
            let mut side = [0u64; 3];
            for round in 0..8u8 {
                for (kind, counted) in side.iter_mut().enumerate() {
                    let sealed = Arc::new(SealedBlob::new(MemBlob::new()).unwrap());
                    // The tier's cap inside the columns the transforms write
                    // — off a tier chunk and off a sealed one in most rounds —
                    // so that runs lie on both sides of it.
                    let cap = TIER_CHUNK as u64 / 2 + (round as u64 % 5) * 3 * 4096;
                    let blob: Box<dyn Blob> = match kind {
                        0 => Box::new(sealed.clone()),
                        1 => Box::new(TieredBlob::new(sealed.clone(), cap).unwrap()),
                        _ => Box::new(TieredBlob::write_through(sealed.clone(), cap).unwrap()),
                    };
                    let store = Store::<Fq>::new(blob);
                    assert!(store.reads_anywhere(), "a sealed blob with its tasks takes reads from any thread, under a tier too");
                    *counted += class_transforms(&store, k, 40 + round);
                    store.flush().unwrap();
                }
            }
            assert!(side.iter().all(|&s| s > 0), "the gathers were side by side on every store: {side:?}");
        });
        let _ = done.send(());
    });
    wait.recv_timeout(std::time::Duration::from_secs(240))
        .expect(
            "the class transforms did not come back: a gather's readers are waiting on each other",
        );
}

/// A sealed blob that keeps its device to the calling thread is gathered in
/// turn — the transforms are the same.
#[test]
fn a_sealed_scratch_bound_to_its_thread_is_gathered_in_turn() {
    let _one = one();
    pool_of(6).install(|| {
        let store = Store::<Fq>::new(Box::new(
            SealedBlob::new(MemBlob::new())
                .unwrap()
                .on_the_calling_thread(),
        ));
        assert!(!store.reads_anywhere());
        assert_eq!(
            class_transforms(&store, 11, 77),
            0,
            "no run of a gather beside another on a blob bound to its thread"
        );
    });
}
