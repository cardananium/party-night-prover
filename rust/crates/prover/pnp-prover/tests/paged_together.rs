//! The paged prover's process-wide mechanisms in one proof: the products'
//! commitments streamed from their scans on a backend that leaves a block
//! in flight (`stream::set_blocks_in_flight`, `Budget::product_streams`),
//! the read-ahead primer's trial in numerator class 0 (`window::
//! set_prime_auto`, a scratch whose device primes), and the windows left
//! with the device (`window::Offer::Left`, `set_leave`). Each has its own
//! binary (`paged_product_streams.rs`, `window_prime_auto.rs`,
//! `window_tail.rs`), whose stand-ins this one copies; none installs the
//! others' state. Here all three run at once, at the least budget where the
//! rule streams a product, and the proof is the golden — the proof with all
//! three off too —, the streams the rule gives went out from their scans,
//! the windows of the trial were left with the device and none lost, the
//! trial ran to its choice, the scratch primes nothing after the proof and
//! holds nothing. The same proof with the windows waited for gives the same
//! trial window for window: the device's wait at a collect, which moves the
//! clock here, is not in the trial's band times.
//!
//! Its own binary: the backend slot, the question, the device, the clock
//! and the switches are the process's.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ff::Field;
use pnp_accel_core::{CpuBackend, MsmBackend, MsmBlocks, Point, PointAffine, Scalar};
use pnp_prover::prime::{Mode, Record, TRIAL_WINDOWS};
use pnp_prover::window::{self, Device, Offer, WOp, WindowCall, WindowProgram};
use pnp_store::{Blob, Budget, IoSplit, MemBlob, PhaseShape, SealedBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

type F = midnight_curves::Fq;

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/proofs.txt` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn golden(size: u32) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens/proofs.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        map.insert(
            (size.parse::<u32>().unwrap(), seed.parse::<u64>().unwrap()),
            hash.to_owned(),
        );
    }
    map[&(size, SEED)].clone()
}

// ---- the MSM backend (`paged_product_streams.rs`) ----------------------------

/// The CPU, recording the single-column streams whose column is written
/// while they are pulled (the products', streamed from their scans).
struct Recorder {
    cpu: CpuBackend,
    /// The proof's scratch, whose writes tell a produced stream apart.
    scratch: Mutex<Option<Arc<Store<F>>>>,
    /// Each produced stream's blocks, in order.
    produced: Mutex<Vec<usize>>,
}

impl MsmBackend for Recorder {
    fn name(&self) -> &'static str {
        "paged-together-recorder"
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.cpu.msm_g1(scalars, bases)
    }

    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> Point {
        let scratch = self.scratch.lock().unwrap().clone();
        let written = || scratch.as_ref().map_or(0, |s| s.io_bytes().1);
        let before = written();
        let mut acc = pnp_accel_core::identity();
        let mut order = None;
        let mut index = 0;
        while let Some(job) = blocks.next_block() {
            pnp_accel_core::msm_g1_block_into_on(&self.cpu, &mut acc, job.scalars, job.bases);
            if index == 0 && written() > before {
                let mut produced = self.produced.lock().unwrap();
                order = Some(produced.len());
                produced.push(0);
            }
            index += 1;
            if let Some(o) = order {
                self.produced.lock().unwrap()[o] = index;
            }
        }
        acc
    }
}

static RECORDER: std::sync::OnceLock<Recorder> = std::sync::OnceLock::new();

/// The answer the recorder's host gives to `stream::blocks_in_flight`.
static FLIES: AtomicBool = AtomicBool::new(false);

// ---- the clock and the scratch's device (`window_prime_auto.rs`) -------------

/// The stand-in clock, µs: it moves only when a [`Disk`] or the device
/// charges it.
static NOW_US: AtomicU64 = AtomicU64::new(0);

fn fake_now() -> f64 {
    NOW_US.load(Ordering::Relaxed) as f64 / 1e3 + 1.0
}

/// A device read right after a prime of its offset (warm), any other
/// (cold), and a prime, µs on the stand-in clock: primed reads cheap.
const COLD_US: u64 = 1000;
const WARM_US: u64 = 100;
const PRIME_US: u64 = 10;

/// What the device's wait for a window left costs at its collect, µs.
const COLLECT_US: u64 = 50_000;

/// Memory that charges the clock for its reads and primes, and says it has
/// a primer.
#[derive(Default)]
struct Disk {
    inner: MemBlob,
    primed_at: Mutex<Option<u64>>,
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
        NOW_US.fetch_add(if warm { WARM_US } else { COLD_US }, Ordering::Relaxed);
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn prime(&self, off: u64) {
        NOW_US.fetch_add(PRIME_US, Ordering::Relaxed);
        *self.primed_at.lock().unwrap() = Some(off);
    }
    fn has_primer(&self) -> bool {
        true
    }
}

/// A blob that logs its primer's switches and passes everything down.
struct Switches<B> {
    inner: B,
    switched: Mutex<Vec<bool>>,
}

impl<B: Blob> Blob for Switches<B> {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> std::io::Result<()> {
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
        self.switched.lock().unwrap().push(on);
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

fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    f()
}

// ---- the window device (`window_tail.rs`) ------------------------------------

/// A window left: copies of what it reads, and where its rows go.
struct Held {
    ops: Vec<WOp>,
    consts: Vec<[u8; 32]>,
    rotations: Vec<i32>,
    regs: usize,
    out_reg: u16,
    bands: Vec<Vec<[u8; 32]>>,
    locals: Vec<Vec<[u8; 32]>>,
    base: usize,
    n: usize,
    start: usize,
    rows: usize,
    out: usize,
    landed: Option<bool>,
    /// The thread that left it: the proof's.
    owner: std::thread::ThreadId,
}

#[derive(Default)]
struct State {
    left: Option<Held>,
    /// Offers, and with what `leave`, `(start, leave)` in order.
    offered: Vec<(usize, bool)>,
    collects: u64,
    /// Landings a transform made.
    drains: u64,
}

struct StandIn(Mutex<Option<State>>);

static STAND_IN: StandIn = StandIn(Mutex::new(None));

fn copy(ptr: *const u8, elements: usize) -> Vec<[u8; 32]> {
    // SAFETY: the window's contract: `elements` 32-byte elements at `ptr`.
    unsafe { std::slice::from_raw_parts(ptr as *const [u8; 32], elements) }.to_vec()
}

fn held(call: &WindowCall<'_>) -> Held {
    Held {
        ops: call.ops.to_vec(),
        consts: copy(call.consts, call.consts_len),
        rotations: call.rotations.to_vec(),
        regs: call.regs,
        out_reg: call.out_reg,
        bands: call.bands.iter().map(|&(p, len)| copy(p, len)).collect(),
        locals: call.locals.iter().map(|&p| copy(p, call.rows)).collect(),
        base: call.base,
        n: call.n,
        start: call.start,
        rows: call.rows,
        out: call.out as usize,
        landed: None,
        owner: std::thread::current().id(),
    }
}

/// The window's rows by the reference evaluator, from the copies, written
/// to its `out`.
fn eval(h: &Held) {
    let elements = |v: &[[u8; 32]]| -> Vec<F> {
        // SAFETY: bytes copied from elements of this field.
        v.iter()
            .map(|w| unsafe { std::ptr::read_unaligned(w.as_ptr() as *const F) })
            .collect()
    };
    let prog = WindowProgram {
        ops: h.ops.clone(),
        consts: elements(&h.consts),
        rotations: h.rotations.clone(),
        bands: h.bands.len(),
        regs: h.regs,
        out: h.out_reg,
    };
    let bands: Vec<Vec<F>> = h.bands.iter().map(|b| elements(b)).collect();
    let flat: Vec<&[F]> = bands.iter().map(|b| &b[..b.len().min(h.n)]).collect();
    let locals: Vec<Vec<F>> = h.locals.iter().map(|l| elements(l)).collect();
    let mut out = vec![F::ZERO; h.rows];
    window::eval_window(
        &prog,
        &flat,
        [&locals[0], &locals[1], &locals[2], &locals[3]],
        h.base,
        h.n,
        h.start,
        &mut out,
    );
    // SAFETY: the window's output, `rows` elements, which the prover keeps
    // until the window is collected.
    unsafe {
        std::ptr::copy_nonoverlapping(out.as_ptr() as *const u8, h.out as *mut u8, h.rows * 32)
    };
}

impl StandIn {
    fn state(&self) -> std::sync::MutexGuard<'_, Option<State>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the bridge does before a transform takes the ring: a class's
    /// last window, left, lands.
    fn drain(&self) {
        let mut guard = self.state();
        let Some(st) = guard.as_mut() else { return };
        // A transform on another thread (a keygen) is not the bridge of
        // the proof that left this window.
        if st
            .left
            .as_ref()
            .is_some_and(|h| h.owner != std::thread::current().id())
        {
            return;
        }
        if let Some(h) = st.left.as_mut() {
            assert_eq!(
                h.start + h.rows,
                h.n,
                "a transform landed a window inside the window loop"
            );
            if h.landed.is_none() {
                eval(h);
                h.landed = Some(true);
                st.drains += 1;
            }
        }
    }
}

impl Device for StandIn {
    fn window(&self, call: &WindowCall<'_>, leave: bool) -> Offer {
        let mut guard = self.state();
        let st = guard
            .as_mut()
            .expect("a window offered outside a proof of this binary");
        assert!(st.left.is_none(), "a window offered while another is left");
        st.offered.push((call.start, leave));
        let h = held(call);
        if !leave {
            eval(&h);
            return Offer::Done;
        }
        st.left = Some(h);
        Offer::Left
    }

    fn collect(&self) -> bool {
        // The wait for the device, on the clock the trial reads.
        NOW_US.fetch_add(COLLECT_US, Ordering::Relaxed);
        let mut guard = self.state();
        let st = guard
            .as_mut()
            .expect("a collect outside a proof of this binary");
        st.collects += 1;
        let h = st.left.take().expect("a collect with no window left");
        if h.landed.is_none() {
            eval(&h);
        }
        true
    }
}

// ---- the proofs ----------------------------------------------------------------

/// One proof at a time, and the process's slots installed once: the MSM
/// backend, the question of blocks in flight, the window device with the
/// transform hook that lands a window left, the clock.
fn setup() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let r = RECORDER.get_or_init(|| Recorder {
            cpu: CpuBackend::default(),
            scratch: Mutex::new(None),
            produced: Mutex::new(Vec::new()),
        });
        assert!(
            pnp_accel_core::set_backend(Box::new(r)).is_ok(),
            "the slot is this binary's"
        );
        assert!(
            pnp_prover::stream::set_blocks_in_flight(|| FLIES.load(Ordering::Relaxed)),
            "the question is this binary's"
        );
        assert!(
            window::install_device(Box::new(&STAND_IN)),
            "the device is this binary's"
        );
        assert!(pnp_domain::device::install(
            Box::new(|_, _, _, _, _| {
                STAND_IN.drain();
                false
            }),
            0
        ));
        assert!(window::set_clock(fake_now), "the clock is this binary's");
    });
    guard
}

/// Which of the three mechanisms a proof runs.
#[derive(Clone, Copy, Debug)]
struct Knobs {
    /// The backend leaves a block in flight: the rule streams the products.
    streams: bool,
    /// The primer's trial (`set_prime_auto`); off, mask 0.
    auto: bool,
    /// Windows may be left with the device.
    leave: bool,
}

/// What a paged proof left.
struct Run {
    digest: String,
    /// Each produced stream's blocks.
    produced: Vec<usize>,
    /// `stream::products_streamed()`'s growth.
    streamed: u32,
    /// `window::tail_stats()`'s growth: `(left, lost, redone)`.
    tail: (u64, u64, u64),
    offered: Vec<(usize, bool)>,
    collects: u64,
    drains: u64,
    record: Option<Record>,
    /// The scratch's primer switches, in order.
    switches: Vec<bool>,
    /// Whether the scratch still primes after the proof.
    primes: bool,
    /// The scratch's live bytes after it.
    live: u64,
}

fn prove(p: &pnp_workload::Prepared<24>, budget: &Budget, knobs: Knobs) -> Run {
    let r = RECORDER.get().expect("set up");
    FLIES.store(knobs.streams, Ordering::Relaxed);
    if knobs.auto {
        window::set_prime_auto();
    } else {
        window::set_prime_mask(0);
    }
    window::set_leave(knobs.leave);
    *STAND_IN.state() = Some(State::default());
    // The scratch sealed on the calling thread over a device that primes,
    // as `window_prime_auto.rs`'s, so the trial runs on it.
    let sealed = Arc::new(
        SealedBlob::new(Arc::new(Disk::default()))
            .unwrap()
            .on_the_calling_thread(),
    );
    let blob = Arc::new(Switches {
        inner: sealed,
        switched: Mutex::default(),
    });
    let scratch = Arc::new(Store::<F>::new(Box::new(blob.clone())));
    assert!(scratch.has_primer());
    *r.scratch.lock().unwrap() = Some(scratch.clone());
    r.produced.lock().unwrap().clear();
    let streamed = pnp_prover::stream::products_streamed();
    let tail = window::tail_stats();
    let bytes = std::thread::scope(|t| {
        t.spawn(|| {
            on_a_pool(|| {
                p.prove_paged_with_scratch_and_rng(
                    &scratch,
                    budget,
                    ChaCha8Rng::seed_from_u64(PROVER_SEED),
                )
            })
        })
        .join()
        .expect("the proof's thread")
    });
    *r.scratch.lock().unwrap() = None;
    let (left, lost, redone) = window::tail_stats();
    let st = STAND_IN.state().take().expect("the proof's device state");
    assert!(
        st.left.is_none(),
        "{knobs:?}: a window left after the proof"
    );
    window::set_leave(false);
    let switches = blob.switched.lock().unwrap().clone();
    Run {
        digest: hex(&Sha256::digest(&bytes)),
        produced: std::mem::take(&mut *r.produced.lock().unwrap()),
        streamed: pnp_prover::stream::products_streamed() - streamed,
        tail: (left - tail.0, lost - tail.1, redone - tail.2),
        offered: st.offered,
        collects: st.collects,
        drains: st.drains,
        record: pnp_prover::prime::last(),
        switches,
        primes: scratch.primes(),
        live: scratch.bytes(),
    }
}

/// The prover's counts for the rule, as `prove_paged` builds them:
/// `(shape, products, lookups)`.
fn shape(p: &pnp_workload::Prepared<24>) -> (PhaseShape, usize, usize) {
    let cs = &p.pk().circuit;
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = cs.num_fixed
        + cs.num_advice
        + cs.num_instance
        + cs.permutation_columns.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let shape = PhaseShape {
        bands,
        reach: plans.reach(cs.blinding_factors),
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        point_sets: 0,
    };
    (shape, products, cs.lookups.len())
}

/// A tried store's switches through `classes` classes: on at class 0's
/// start, off and on again for its trial's stretches; then, chosen on, off
/// at each class's end and on at the next's start; chosen off, off at the
/// trial's end and never again (`window_prime_auto.rs`).
fn switches_for(chosen: bool, classes: usize) -> Vec<bool> {
    if chosen {
        [true, false, true, false]
            .into_iter()
            .chain([true, false].repeat(classes - 1))
            .collect()
    } else {
        vec![true, false, true, false]
    }
}

#[test]
fn streams_the_primers_trial_and_windows_left_in_one_proof_are_the_golden() {
    let _g = setup();
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let want = golden(24);
    let n = 1usize << p.k;
    let (shape, products, lookups) = shape(&p);
    // The least budget, in 16 KiB steps, at which the rule streams a
    // product kind at one thread's chunk (`paged_product_streams.rs`).
    let budget = (1u64 << 20..64 << 20)
        .step_by(16 << 10)
        .map(|resident_bytes| Budget {
            resident_bytes,
            threads: 1,
        })
        .find(|b| b.product_streams(n, &shape) != (None, None))
        .expect("a budget where the rule is on");
    let (ps, ls) = budget.product_streams(n, &shape);
    let streamed = ps.map_or(0, |_| products) + ls.map_or(0, |_| lookups);
    let window = budget.window_rows(shape.bands, shape.reach).min(n);
    let windows = n / window;
    eprintln!(
        "k={} budget {}: the rule streams at {ps:?} / {ls:?} ({streamed} products), msm block {}, window {window}: {windows} windows a class",
        p.k,
        budget.resident_bytes,
        budget.msm_block_rows_for(n, 1)
    );
    assert!(streamed > 0);

    let off = prove(
        &p,
        &budget,
        Knobs {
            streams: false,
            auto: false,
            leave: false,
        },
    );
    assert_eq!(off.digest, want, "all three off");
    assert!(
        off.produced.is_empty() && off.streamed == 0,
        "{:?}",
        off.produced
    );
    assert_eq!(off.tail, (0, 0, 0));
    assert_eq!(
        off.record.as_ref().map(Record::json).as_deref(),
        Some("{\"mode\":\"mask\",\"mask\":0}")
    );
    assert!(off.switches.is_empty(), "{:?}", off.switches);
    assert_eq!(
        off.live, 0,
        "all three off: the proof left columns in scratch"
    );

    let on = prove(
        &p,
        &budget,
        Knobs {
            streams: true,
            auto: true,
            leave: true,
        },
    );
    assert_eq!(on.digest, want, "all three on");
    assert_eq!(on.digest, off.digest);
    // The streams the rule gives, each from its scan and counted once.
    assert_eq!(on.produced.len(), streamed, "{:?}", on.produced);
    assert!(
        on.produced.iter().all(|&blocks| blocks >= 2),
        "{:?}",
        on.produced
    );
    assert_eq!(
        on.streamed as usize, streamed,
        "products counted as streamed"
    );
    // Every window left and collected, none lost; every class's windows
    // offered once, in order.
    let (left, lost, redone) = on.tail;
    assert!(left > 0, "no window left");
    assert_eq!((lost, redone), (0, 0), "a window lost");
    assert_eq!(left, on.collects, "every window left is collected once");
    assert_eq!(on.offered.len() as u64, left);
    assert!(on.offered.iter().all(|&(_, leave)| leave));
    assert_eq!(on.offered.len() % windows, 0);
    let classes = on.offered.len() / windows;
    assert!(classes >= 2);
    assert_eq!(
        on.drains,
        classes as u64 - 1,
        "the class ends' windows landed by the next class's first transform"
    );
    // The trial, done in class 0's windows — each of them left.
    let record = on.record.clone().expect("the trial's record");
    eprintln!(
        "windows left {left}, transforms landed {}: {}",
        on.drains,
        record.json()
    );
    assert_eq!(
        (record.mode, record.no_trial, record.windows),
        (Mode::Auto, None, windows),
        "{}",
        record.json()
    );
    assert!(
        record.json().contains("\"trial\":\"done\""),
        "{}",
        record.json()
    );
    let [s, k] = &record.stores;
    assert!(s.able && s.tried && s.ms.len() >= TRIAL_WINDOWS, "{s:?}");
    // The key index is the paged entry's own memory: no primer.
    assert!(!k.able && !k.tried, "{k:?}");
    assert!(on.offered[..s.ms.len()]
        .iter()
        .enumerate()
        .all(|(w, &(start, leave))| start == w * window && leave));
    // Primed reads are cheap here: priming chosen, and switched off at
    // every class's end — a class finished late included.
    assert!(s.chosen, "{s:?}");
    assert_eq!(
        on.switches,
        switches_for(s.chosen, classes),
        "the scratch's switches"
    );
    assert!(!on.primes, "the scratch still primes after the proof");
    assert_eq!(
        on.live, 0,
        "all three on: the proof left columns in scratch"
    );

    // The same proof with every window waited for: the same bytes, and the
    // same trial window for window — the device's wait at a collect is not
    // in a window's band time.
    let waited = prove(
        &p,
        &budget,
        Knobs {
            streams: true,
            auto: true,
            leave: false,
        },
    );
    assert_eq!(waited.digest, want, "streams and the trial, no window left");
    assert_eq!(waited.tail, (0, 0, 0));
    assert_eq!(waited.produced.len(), streamed);
    // To the µs, as the record's JSON gives the times: the clock's
    // differences round apart in the last bits.
    assert_eq!(
        waited.record.as_ref().map(Record::json),
        Some(record.json()),
        "the trial with windows left read other band times"
    );
    assert_eq!(waited.switches, on.switches);
    assert_eq!(waited.live, 0);
}
