//! The primer's third state (`window::set_prime_auto`, `prime::Primer`):
//! the trial in class 0's window loop and the choice it leaves for the rest
//! of the proof. On a window pass driven as the numerator drives it, the
//! primes follow the trial's stretches window by window and then the
//! choice, and the bands, the device's reads and the sealed counters are
//! those of the primer off and on — natural columns and strips. On paged
//! proofs over devices whose reads move a stand-in clock (no test sleeps),
//! the trial chooses priming where primed reads are cheap and drops it
//! where primes are dear, each window of the trial reads in the state its
//! slot says (its time shows it), each store is switched exactly so, and
//! every proof is the resident proof byte for byte with the unprimed
//! proof's sealed counters — natural columns with the stores tried apart,
//! strips with a joint trial; a strips proof with fewer windows than the
//! trial primes nothing; a mask primes each class as its bits say; a loop
//! that fails or is cancelled inside the trial leaves neither store
//! priming and no record.
//! The switch and the clock are the process's, so the tests here take
//! turns.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use midnight_proofs::circuit::Value;
use midnight_proofs::transcript::{CircuitTranscript, Transcript};
use pnp_keygen::v2::{KeyHead, SrsSource};
use pnp_prover::prime::{Mode, NoTrial, Primer, StoreTrial, TRIAL_WINDOWS};
use pnp_store::{
    class_strips, for_each_window_layout, Blob, Budget, ColLayout, IoSplit, MemBlob, SealedBlob,
    SealedStats, Store, STRIP_UNIT_ROWS,
};
use pnp_workload::synthetic::{keygen_seeded, MyCircuit};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

type F = midnight_curves::Fq;

static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The stand-in clock, µs: it moves only when a [`Disk`] charges it.
static NOW_US: AtomicU64 = AtomicU64::new(0);

fn fake_now() -> f64 {
    NOW_US.load(Ordering::Relaxed) as f64 / 1e3 + 1.0
}

fn clock() {
    pnp_prover::window::set_clock(fake_now);
}

/// What the device was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(u64, usize),
    Prime(u64),
}

/// What a device read costs on the stand-in clock, µs: one right after a
/// prime of its offset (`warm`), any other (`cold`), and a prime.
#[derive(Clone, Copy, Debug)]
struct Cost {
    cold: u64,
    warm: u64,
    prime: u64,
}

/// Primed reads cheap: the read-ahead a file the page cache does not hold.
const WIN: Cost = Cost {
    cold: 1000,
    warm: 100,
    prime: 10,
};
/// Primes dear, reads the same either way.
const LOSS: Cost = Cost {
    cold: 100,
    warm: 100,
    prime: 1000,
};
/// No time at all.
const FREE: Cost = Cost {
    cold: 0,
    warm: 0,
    prime: 0,
};

/// Memory that logs its reads and primes and charges the clock for them;
/// it says it has a primer unless `primer` is false.
struct Disk {
    inner: MemBlob,
    cost: Cost,
    primer: bool,
    log: Mutex<Vec<Op>>,
    primed_at: Mutex<Option<u64>>,
}

impl Disk {
    fn new(cost: Cost) -> Self {
        Disk {
            inner: MemBlob::new(),
            cost,
            primer: true,
            log: Mutex::default(),
            primed_at: Mutex::default(),
        }
    }

    fn take(&self) -> Vec<Op> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Blob for Disk {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        let warm = self.primed_at.lock().unwrap().take() == Some(off);
        NOW_US.fetch_add(
            if warm { self.cost.warm } else { self.cost.cold },
            Ordering::Relaxed,
        );
        self.log.lock().unwrap().push(Op::Read(off, into.len()));
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn prime(&self, off: u64) {
        NOW_US.fetch_add(self.cost.prime, Ordering::Relaxed);
        *self.primed_at.lock().unwrap() = Some(off);
        self.log.lock().unwrap().push(Op::Prime(off));
    }
    fn has_primer(&self) -> bool {
        self.primer
    }
}

/// Every [`Switches`]' switches in the order they came, by its `id`.
static ORDER: Mutex<Vec<(usize, bool)>> = Mutex::new(Vec::new());

/// A blob that logs its primer's switches (also to [`ORDER`] under `id`)
/// and passes everything down; with `fail_at`, the `fail_at`-th switch on
/// (from 1) either refuses every read from then on or cancels the job.
struct Switches<B> {
    inner: B,
    id: usize,
    switched: Mutex<Vec<bool>>,
    fail_at: usize,
    refuse: AtomicBool,
    cancel: Option<pnp_accel_core::execution::CancelToken>,
}

impl<B> Switches<B> {
    fn new(inner: B, id: usize) -> Self {
        Switches {
            inner,
            id,
            switched: Mutex::default(),
            fail_at: 0,
            refuse: AtomicBool::new(false),
            cancel: None,
        }
    }

    fn switched(&self) -> Vec<bool> {
        self.switched.lock().unwrap().clone()
    }
}

impl<B: Blob> Blob for Switches<B> {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.inner.read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> std::io::Result<()> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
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
        self.inner.prime(off)
    }
    fn set_priming(&self, on: bool) -> bool {
        let mut s = self.switched.lock().unwrap();
        s.push(on);
        ORDER.lock().unwrap().push((self.id, on));
        if on && self.fail_at > 0 && s.iter().filter(|&&x| x).count() == self.fail_at {
            match &self.cancel {
                Some(t) => t.cancel(),
                None => self.refuse.store(true, Ordering::Relaxed),
            }
        }
        self.inner.set_priming(on)
    }
    fn has_primer(&self) -> bool {
        self.inner.has_primer()
    }
    fn io_split(&self) -> Option<IoSplit> {
        self.inner.io_split()
    }
    fn whole_bytes(&self) -> usize {
        self.inner.whole_bytes()
    }
}

/// The primer's switch for one proof, set and put back to off after.
struct Switch;

impl Switch {
    fn set(mode: Mode) -> Switch {
        match mode {
            Mode::Auto => pnp_prover::window::set_prime_auto(),
            Mode::Mask(m) => pnp_prover::window::set_prime_mask(u32::from(m)),
        }
        Switch
    }
}

impl Drop for Switch {
    fn drop(&mut self) {
        pnp_prover::window::set_prime_mask(0);
    }
}

fn rows(n: usize, seed: u64) -> Vec<F> {
    (0..n as u64)
        .map(|i| F::from(i.wrapping_mul(0x9E37_79B9).wrapping_add(seed)))
        .collect()
}

fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

/// A window pass's shape: `n` rows in windows of `window`, the scratch's
/// first column in the strips a transform of blocks of `2^log_block` rows
/// leaves (`Some`) or natural.
#[derive(Clone, Copy, Debug)]
struct Pass {
    n: usize,
    window: usize,
    strips: Option<u32>,
}

/// 64 windows each, the trial of both stores and more, at the numerator's
/// reach: natural columns of 2^17 rows in windows of 2^11, and 2^20 rows in
/// windows of 2^14 with a strips column of four runs a window.
const NATURAL: Pass = Pass {
    n: 1 << 17,
    window: 1 << 11,
    strips: None,
};
const STRIPS: Pass = Pass {
    n: 1 << 20,
    window: 1 << 14,
    strips: Some(18),
};
const REACH: usize = 7;

type Bands = Vec<Vec<Vec<F>>>;

/// One store's trial window by window: `P` primed and `U` unprimed lead
/// windows, `p` and `u` kept ones, `+` and `-` windows the layout makes
/// odd (`prime::StoreTrial::slots`).
const PATTERN: &str = "PppppUuuuuuuuuPpppp";

/// Whether a window of `slots` is primed.
fn primed(c: char) -> bool {
    matches!(c, 'P' | 'p' | '+')
}

/// `col` laid out as the four-step's passes 1 and 2 leave it.
fn laid(col: &[F], log_block: u32) -> Vec<F> {
    let layout = ColLayout::Strips { log_block };
    let mut out = vec![F::from(0u64); col.len()];
    for (t, x) in col.iter().enumerate() {
        out[layout.pos(col.len(), t)] = *x;
    }
    out
}

/// One window pass of `shape`, the stores switched before each window as
/// the numerator switches them, the trial fed `ms(state)` for each
/// window's reads. Per window: the bands, the state it read with, and each
/// device's log of it; and the sealed counters.
#[allow(clippy::type_complexity)]
fn pass(
    shape: Pass,
    mode: Mode,
    ms: impl Fn([bool; 2]) -> f64,
) -> (Bands, Vec<[bool; 2]>, [Vec<Vec<Op>>; 2], SealedStats) {
    let Pass { n, window, strips } = shape;
    // The scratch: two columns, sealed, on the calling thread, so its
    // reads alternate between columns and every window's break the
    // stream. The key index: one column, plain, which the store primes.
    let scratch_dev = Arc::new(Disk::new(FREE));
    let sealed = Arc::new(
        SealedBlob::new(scratch_dev.clone())
            .unwrap()
            .on_the_calling_thread(),
    );
    let scratch: Store<F> = Store::new(Box::new(sealed.clone()));
    let key_dev = Arc::new(Disk::new(FREE));
    let key: Store<F> = Store::new(Box::new(key_dev.clone()));
    let (a, a_layout) = match strips {
        Some(log_block) => (
            scratch.create_from(&laid(&rows(n, 1), log_block)).unwrap(),
            ColLayout::Strips { log_block },
        ),
        None => (
            scratch.create_from(&rows(n, 1)).unwrap(),
            ColLayout::Natural,
        ),
    };
    let b = scratch.create_from(&rows(n, 2)).unwrap();
    let c = key.create_from(&rows(n, 3)).unwrap();
    scratch.flush().unwrap();
    assert!(scratch.has_primer() && key.has_primer());
    let refs = [
        (&scratch, a, a_layout),
        (&scratch, b, ColLayout::Natural),
        (&key, c, ColLayout::Natural),
    ];
    // The work area: the strips' gather and carry, and the natural
    // columns' carries.
    let carry = 2 * (REACH + STRIP_UNIT_ROWS);
    let work = strips.map_or(0, |log_block| {
        let rule = class_strips(
            n,
            1 << log_block,
            window,
            REACH,
            1,
            usize::MAX,
            STRIP_UNIT_ROWS,
        )
        .expect("a shape with strips");
        rule.gather_rows + rule.carry_rows
    }) + 2 * carry;
    let mut work = vec![F::from(0u64); work];
    let period = strips.map_or(0, |log_block| (2usize << log_block) / window);
    let mut primer = Primer::new(mode, [true, true], n / window, period, true);
    scratch_dev.take();
    key_dev.take();
    let s0 = sealed.stats();
    let mut state = primer.state(0);
    let set = |s: [bool; 2]| {
        scratch.set_prime(s[0]);
        key.set_prime(s[1]);
    };
    set(state);
    let mut out = (Vec::new(), Vec::new(), [Vec::new(), Vec::new()]);
    for_each_window_layout(&refs, window, REACH, &mut work, |_, bands| {
        out.0.push(bands.to_vec());
        out.1.push(state);
        out.2[0].push(scratch_dev.take());
        out.2[1].push(key_dev.take());
        let next = primer.window_read(0, ms(state));
        if next != state {
            set(next);
            state = next;
        }
    })
    .unwrap();
    set([false; 2]);
    if strips.is_some() {
        assert!(scratch.strip_bands() > 0, "{shape:?}: no band from strips");
    }
    (out.0, out.1, out.2, counted(s0, sealed.stats()))
}

/// The sealed counters a primer must not move.
fn counted(a: SealedStats, b: SealedStats) -> SealedStats {
    SealedStats {
        whole_read: b.whole_read - a.whole_read,
        opened: b.opened - a.opened,
        part_reads: b.part_reads - a.part_reads,
        table_hits: b.table_hits - a.table_hits,
        device_reads: b.device_reads - a.device_reads,
        ..SealedStats::default()
    }
}

fn reads(log: &[Op]) -> Vec<Op> {
    log.iter()
        .copied()
        .filter(|op| matches!(op, Op::Read(..)))
        .collect()
}

#[test]
fn on_a_window_pass_the_primes_follow_the_trial_then_the_choice_and_the_bands_are_the_same() {
    let _turn = turn();
    on_a_pool(|| {
        for shape in [NATURAL, STRIPS] {
            let (want, _, off_logs, off_counts) = pass(shape, Mode::Mask(0), |_| 1.0);
            let windows = want.len();
            assert_eq!(windows, shape.n / shape.window);
            assert!(
                off_logs
                    .iter()
                    .flatten()
                    .flatten()
                    .all(|op| matches!(op, Op::Read(..))),
                "{shape:?}: a prime with the primer off"
            );
            let (on, _, on_logs, on_counts) = pass(shape, Mode::Mask(0xFF), |_| 1.0);
            assert_eq!(on, want, "{shape:?}: the bands, primed");
            assert_eq!(
                on_counts, off_counts,
                "{shape:?}: the sealed counters, primed"
            );
            // The mask's pass primes each store in every window whose reads
            // break the stream: every window but perhaps the last, whose
            // scratch reads may continue the window before's (the strips').
            let has_prime = |log: &Vec<Op>| log.iter().any(|op| matches!(op, Op::Prime(_)));
            let mask_primed: Vec<Vec<bool>> = on_logs
                .iter()
                .map(|logs| logs.iter().map(has_prime).collect())
                .collect();
            assert!(
                mask_primed
                    .iter()
                    .all(|p| p[..windows - 1].iter().all(|&x| x)),
                "{shape:?}: {mask_primed:?}"
            );
            // The scratch gains, the key index loses (synthetic band times).
            let ms =
                |s: [bool; 2]| (if s[0] { 30.0 } else { 90.0 }) + if s[1] { 12.0 } else { 10.0 };
            let (auto, states, logs, counts) = pass(shape, Mode::Auto, ms);
            assert_eq!(auto, want, "{shape:?}: the bands under the trial");
            assert_eq!(
                counts, off_counts,
                "{shape:?}: the sealed counters under the trial"
            );
            // The windows' states: the scratch's trial with the key index
            // primed, the key index's with the scratch primed, then the
            // choice. In strips of 32 windows (2^19 / 2^14) window 31 reads
            // its lookahead from the next strip: in a kept slot of the key
            // index's trial, it is left out and the slot takes window 32.
            let key_slots = if shape.strips.is_some() {
                "PppppUuuuuuu-uuPpppp"
            } else {
                PATTERN
            };
            let mut expect: Vec<[bool; 2]> = PATTERN.chars().map(|c| [primed(c), true]).collect();
            expect.extend(key_slots.chars().map(|c| [true, primed(c)]));
            expect.resize(windows, [true, false]);
            assert_eq!(states, expect, "{shape:?}");
            for (store, (logs, off_logs)) in logs.iter().zip(&off_logs).enumerate() {
                for (w, (log, off_log)) in logs.iter().zip(off_logs).enumerate() {
                    assert_eq!(
                        reads(log),
                        *off_log,
                        "{shape:?}, store {store}, window {w}: the device's reads"
                    );
                    // Primes where the state is on, wherever the mask's pass
                    // primed.
                    assert_eq!(
                        has_prime(log),
                        states[w][store] && mask_primed[store][w],
                        "{shape:?}, store {store}, window {w}: primes {log:?}"
                    );
                    // Every prime just before the read of its offset.
                    for (i, op) in log.iter().enumerate() {
                        if let Op::Prime(p) = *op {
                            assert!(
                                matches!(log.get(i + 1), Some(&Op::Read(o, _)) if o == p),
                                "{shape:?}, store {store}, window {w}, op {i}"
                            );
                        }
                    }
                }
            }
        }
    });
}

type Proof = Vec<u8>;

/// A proof's shape: `k`, the budget, whether the key index's device has a
/// primer, and whether the class columns are read from strips there.
#[derive(Clone, Copy, Debug)]
struct Shape {
    k: u32,
    budget: u64,
    key_primer: bool,
    strips: bool,
}

/// The strips proof at the budget `tiered_goldens.rs` takes the strips at:
/// 16 windows a class, fewer than one store's trial. The synthetic circuit
/// holds 11 bands, so its windows are wide against its transform blocks.
const SHORT: Shape = Shape {
    k: 18,
    budget: 30 << 20,
    key_primer: false,
    strips: true,
};
/// Strips with 32 windows a class (k=20 at 40 MiB): one trial's windows,
/// not two, so both stores are tried together.
const JOINT: Shape = Shape {
    k: 20,
    budget: 40 << 20,
    key_primer: true,
    strips: true,
};
/// The natural layout (k=18 at 7 MiB: 64 windows a class), both stores
/// tried. The window loop reads no key column here (an index without the
/// class forms), so the key index's trial sees no difference.
const BOTH: Shape = Shape {
    k: 18,
    budget: 7 << 20,
    key_primer: true,
    strips: false,
};

/// What a paged proof left.
struct Run {
    /// The proof, `None` when it failed.
    proof: Option<Proof>,
    /// Each store's primer switches, in order.
    switches: [Vec<bool>; 2],
    /// Both stores' switches as they came: 0 the scratch, 1 the key index.
    order: Vec<(usize, bool)>,
    sealed: SealedStats,
    record: Option<pnp_prover::prime::Record>,
    /// The scratch's live bytes after it.
    live: u64,
}

/// A paged proof of `shape` under `mode` over a scratch (sealed on the
/// calling thread, inside a pool) and a plain key index, both over
/// [`Disk`]s that cost `cost`; with `fail`, the scratch fails
/// (`Some((false, at))`) or cancels the job (`Some((true, at))`) at its
/// `at`-th switch on.
fn proof(shape: Shape, mode: Mode, cost: Cost, fail: Option<(bool, usize)>) -> Run {
    use pnp_accel_core::execution::{CancelToken, Cancelled, Executor};
    let (srs, pk) = keygen_seeded(shape.k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k: shape.k,
    };
    let srs = SrsSource::Resident(srs);
    let budget = Budget {
        resident_bytes: shape.budget,
        threads: rayon::current_num_threads(),
    };
    let key_blob = Arc::new(Switches::new(
        Disk {
            primer: shape.key_primer,
            ..Disk::new(cost)
        },
        1,
    ));
    let key_store: Store<F> = Store::new(Box::new(key_blob.clone()));
    let head = KeyHead::from_key(&pk, &key_store).expect("key into the index");
    let token = CancelToken::default();
    let sealed = Arc::new(
        SealedBlob::new(Arc::new(Disk::new(cost)))
            .unwrap()
            .on_the_calling_thread(),
    );
    let mut scratch_blob = Switches::new(sealed.clone(), 0);
    if let Some((cancel, at)) = fail {
        scratch_blob.fail_at = at;
        scratch_blob.cancel = cancel.then(|| token.clone());
    }
    let scratch_blob = Arc::new(scratch_blob);
    let scratch: Store<F> = Store::new(Box::new(scratch_blob.clone()));
    assert_eq!(
        (scratch.has_primer(), key_store.has_primer()),
        (true, shape.key_primer)
    );
    let _switch = Switch::set(mode);
    ORDER.lock().unwrap().clear();
    let paged = std::thread::scope(|t| {
        t.spawn(|| {
            on_a_pool(|| {
                let prove = || {
                    let mut tr = CircuitTranscript::<blake2b_simd::State>::init();
                    pnp_prover::v2::prove_paged(
                        &srs,
                        &head,
                        &key_store,
                        &scratch,
                        &budget,
                        &circuit,
                        0,
                        &[],
                        &mut tr,
                        &mut ChaCha8Rng::seed_from_u64(9),
                    )
                    .map(|()| tr.finalize())
                };
                match fail {
                    Some((true, _)) => {
                        let exec = Executor::new(2, pnp_accel_core::pool::PowerMode::Balanced)
                            .expect("a pool");
                        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            exec.run(&token, prove)
                        }));
                        let payload = r.expect_err("the proof was cancelled");
                        assert!(
                            payload.downcast_ref::<Cancelled>().is_some(),
                            "unwound by the cancel"
                        );
                        None
                    }
                    Some((false, _)) => {
                        assert!(
                            matches!(prove(), Err(pnp_prover::Error::Store(_))),
                            "the refused read fails the proof"
                        );
                        None
                    }
                    None => Some(prove().expect("paged proof")),
                }
            })
        })
        .join()
        .expect("the proof's thread")
    });
    assert!(
        !scratch.primes() && !key_store.primes(),
        "{shape:?}, {mode:?}: a store still primes after the proof"
    );
    if paged.is_some() {
        assert_eq!(
            scratch.strip_bands() > 0,
            shape.strips,
            "{shape:?}, {mode:?}: the class columns from strips"
        );
    }
    let order = std::mem::take(&mut *ORDER.lock().unwrap());
    Run {
        proof: paged,
        switches: [scratch_blob.switched(), key_blob.switched()],
        order,
        sealed: sealed.stats(),
        record: pnp_prover::prime::last(),
        live: scratch.bytes(),
    }
}

fn resident(k: u32) -> Proof {
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    pnp_workload::synthetic::prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    )
}

/// A tried store's switches through four classes: on at class 0's start,
/// off and on again for its trial's stretches; then, chosen on, off at
/// each class's end and on at the next's start; chosen off, off at the
/// trial's end and never again.
fn switches_for(chosen: bool) -> Vec<bool> {
    if chosen {
        [true, false, true, false]
            .into_iter()
            .chain([true, false].repeat(3))
            .collect()
    } else {
        vec![true, false, true, false]
    }
}

/// Each window of a store's trial read in the state its slot says: every
/// primed window apart from every unprimed one — faster when priming was
/// chosen, slower when not — the lead windows too, so a state applied a
/// window early or late shows. Left out: the windows the layout makes odd
/// (`+`, `-`) and, for a trial that starts the class, its first (which
/// reads the column's tail besides).
fn read_as_slotted(t: &StoreTrial, starts_the_class: bool, label: &str) {
    assert_eq!(t.ms.len(), t.slots.len(), "{label}");
    let alike: Vec<(char, f64)> = t
        .slots
        .chars()
        .zip(t.ms.iter().copied())
        .skip(usize::from(starts_the_class))
        .filter(|(c, _)| !matches!(c, '+' | '-'))
        .collect();
    let state = |on: bool| -> Vec<f64> {
        alike
            .iter()
            .filter(|(c, _)| primed(*c) == on)
            .map(|&(_, m)| m)
            .collect()
    };
    let (on, off) = (state(true), state(false));
    let max = |v: &[f64]| v.iter().cloned().fold(f64::MIN, f64::max);
    let min = |v: &[f64]| v.iter().cloned().fold(f64::MAX, f64::min);
    if t.chosen {
        assert!(max(&on) < min(&off), "{label}: {t:?}");
    } else {
        assert!(min(&on) > max(&off), "{label}: {t:?}");
    }
}

#[test]
fn a_strips_proof_too_short_for_the_trial_primes_nothing_and_is_the_resident_proof() {
    let _turn = turn();
    clock();
    let want = resident(SHORT.k);
    let off = proof(SHORT, Mode::Mask(0), WIN, None);
    assert!(
        off.proof.as_ref() == Some(&want),
        "the unprimed paged proof is not the resident one"
    );
    assert_eq!(off.switches, [Vec::<bool>::new(), Vec::new()]);
    assert_eq!(
        off.record.map(|r| r.json()).as_deref(),
        Some("{\"mode\":\"mask\",\"mask\":0}")
    );
    let auto = proof(SHORT, Mode::Auto, WIN, None);
    let record = auto.record.expect("the record");
    assert!(
        auto.proof.as_ref() == Some(&want),
        "the paged proof under auto is not the resident one"
    );
    assert_eq!(
        record.no_trial,
        Some(NoTrial::FewWindows),
        "{}",
        record.json()
    );
    assert!(record.windows < TRIAL_WINDOWS);
    assert!(
        record.stores.iter().all(|t| !t.tried && !t.chosen),
        "{record:?}"
    );
    assert_eq!(
        auto.switches,
        [Vec::<bool>::new(), Vec::new()],
        "a switch without a trial"
    );
    assert_eq!(auto.sealed, off.sealed, "the sealed counters");
    let on = proof(SHORT, Mode::Mask(0xFF), WIN, None);
    assert!(
        on.proof.as_ref() == Some(&want),
        "the primed paged proof is not the resident one"
    );
    assert_eq!(on.sealed, off.sealed, "the sealed counters, primed");
    assert_eq!(
        on.switches,
        [[true, false].repeat(4), [true, false].repeat(4)]
    );
}

#[test]
fn the_two_stores_decide_apart_in_one_proof_and_the_proof_is_the_resident_proof() {
    let _turn = turn();
    clock();
    let want = resident(BOTH.k);
    let off = proof(BOTH, Mode::Mask(0), WIN, None);
    assert!(
        off.proof.as_ref() == Some(&want),
        "the unprimed paged proof is not the resident one"
    );
    for (cost, chosen) in [(WIN, true), (LOSS, false)] {
        let run = proof(BOTH, Mode::Auto, cost, None);
        let record = run.record.expect("the trial's record");
        eprintln!("both, {cost:?}: {}", record.json());
        assert!(
            run.proof.as_ref() == Some(&want),
            "{cost:?}: the paged proof under the trial is not the resident one"
        );
        assert_eq!(run.sealed, off.sealed, "{cost:?}: the sealed counters");
        assert_eq!(
            (record.mode, record.no_trial),
            (Mode::Auto, None),
            "{cost:?}: {} windows a class",
            record.windows
        );
        // The scratch chooses by its cost; the key index, tried with the
        // scratch as it chose, sees none and keeps priming.
        let [s, k] = &record.stores;
        assert!(s.able && s.tried && s.chosen == chosen, "{cost:?}: {s:?}");
        assert_eq!(s.slots, PATTERN, "{cost:?}");
        read_as_slotted(s, true, &format!("both, {cost:?}, the scratch"));
        assert_eq!(
            run.switches[0],
            switches_for(chosen),
            "{cost:?}: the scratch's switches"
        );
        assert!(
            k.able && k.tried && k.chosen && k.ms.len() == TRIAL_WINDOWS,
            "{cost:?}: {k:?}"
        );
        assert!(
            (0..2).all(|h| (k.on_ms[h] - k.off_ms[h]).abs() < 1e-6),
            "{cost:?}: {k:?}"
        );
        assert_eq!(
            run.switches[1],
            switches_for(true),
            "{cost:?}: the key index's switches"
        );
    }
}

#[test]
fn a_window_loop_that_fails_or_is_cancelled_inside_the_trial_leaves_neither_store_priming_and_no_record(
) {
    let _turn = turn();
    clock();
    for cancel in [false, true] {
        // The scratch's second switch on starts its trial's last stretch.
        let run = proof(BOTH, Mode::Auto, WIN, Some((cancel, 2)));
        assert!(run.proof.is_none());
        assert_eq!(
            run.switches[0],
            [true, false, true, false],
            "cancel {cancel}: the scratch's switches"
        );
        assert_eq!(
            run.switches[1],
            [true, false],
            "cancel {cancel}: the key index's switches"
        );
        assert!(
            run.record.is_none(),
            "cancel {cancel}: a record of a trial that never ended: {:?}",
            run.record
        );
        if !cancel {
            assert_eq!(run.live, 0, "columns left live");
        }
    }
    // The next proof's trial starts from nothing.
    let run = proof(BOTH, Mode::Auto, WIN, None);
    assert!(run.proof.is_some());
    let record = run.record.expect("the trial's record");
    assert!(
        record
            .stores
            .iter()
            .all(|t| t.tried && t.chosen && t.ms.len() == TRIAL_WINDOWS),
        "{record:?}"
    );
}

#[test]
fn a_strips_proof_tries_both_stores_together_and_is_the_resident_proof() {
    let _turn = turn();
    clock();
    let want = resident(JOINT.k);
    let off = proof(JOINT, Mode::Mask(0), WIN, None);
    assert!(
        off.proof.as_ref() == Some(&want),
        "the unprimed paged proof is not the resident one"
    );
    for (cost, chosen) in [(WIN, true), (LOSS, false)] {
        let run = proof(JOINT, Mode::Auto, cost, None);
        let record = run.record.expect("the trial's record");
        eprintln!("joint, {cost:?}: {}", record.json());
        assert!(
            run.proof.as_ref() == Some(&want),
            "{cost:?}: the paged proof under the trial is not the resident one"
        );
        assert_eq!(run.sealed, off.sealed, "{cost:?}: the sealed counters");
        assert_eq!(
            (record.windows, record.no_trial, record.joint),
            (32, None, true),
            "{cost:?}: {}",
            record.json()
        );
        let [s, k] = &record.stores;
        assert_eq!(s, k, "{cost:?}: one trial for both");
        assert!(s.tried && s.chosen == chosen, "{cost:?}: {s:?}");
        // Strips of 16 windows (blocks of 2^18 rows, windows of 2^15):
        // window 15 reads its lookahead from the next strip, in a kept
        // primed slot.
        assert_eq!(s.slots, "PppppUuuuuuuuuP+pppp", "{cost:?}");
        read_as_slotted(s, true, &format!("joint, {cost:?}"));
        assert_eq!(
            run.switches,
            [switches_for(chosen), switches_for(chosen)],
            "{cost:?}: the switches"
        );
    }
}

#[test]
fn under_a_mask_each_class_primes_what_its_bits_say() {
    let _turn = turn();
    clock();
    let want = resident(BOTH.k);
    // 0xE4: class 0 neither, 1 the scratch, 2 the key index, 3 both.
    let run = proof(BOTH, Mode::Mask(0xE4), WIN, None);
    assert!(
        run.proof.as_ref() == Some(&want),
        "the paged proof under 0xE4 is not the resident one"
    );
    assert_eq!(
        run.record.map(|r| r.json()).as_deref(),
        Some("{\"mode\":\"mask\",\"mask\":228}")
    );
    assert_eq!(
        run.order,
        [
            (0, true),
            (0, false),
            (1, true),
            (1, false),
            (0, true),
            (1, true),
            (0, false),
            (1, false)
        ]
    );
}
