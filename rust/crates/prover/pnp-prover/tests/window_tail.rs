//! The numerator's windows left with the device (`pnp_prover::window::
//! Offer::Left`, `set_leave`): the window loop reads the next window's
//! bands while the device still holds the last one, collects it first in
//! the next callback, and finishes a class whose last window was left once
//! the next class's first transform has run. The proof must be the goldens'
//! byte for byte whatever the device does with a window left.
//!
//! The device here is a stand-in that does what the browser's bridge does
//! with the ring: it copies a window's bands and locals at the offer, and
//! computes the window from the copies (`eval_window`) only when it is
//! collected — or when a transform asks for the ring first: the transform
//! hook installed beside it lands a window left before it declines, as
//! `pnp-wasm`'s `Bridge::ntt` does, unless the test turns that off (the
//! class transforms on the CPU, where the class's finish collects its last
//! window itself). It refuses by pattern, scribbling the
//! window's rows first, so a lost window is computed again or the proof is
//! wrong. A mutant that computes from the pass's band buffers at the
//! collect instead of its copies must fail the goldens: the test sees the
//! bands the pass read over the left window's.
//!
//! Its own binary: the device is process-wide, and `paged_goldens` stays
//! without one. The tests share it, so they run one at a time.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use ff::Field;
use pnp_prover::window::{self, Device, Offer, WOp, WindowCall, WindowProgram};
use pnp_store::{Budget, FileBlob, MemBlob, SealedBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn goldens(file: &str) -> BTreeMap<(u32, u64), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        map.insert(
            (size.parse().unwrap(), seed.parse().unwrap()),
            hash.to_owned(),
        );
    }
    map
}

fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

/// What the stand-in does with the windows it is offered.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    /// Take every window; leave it when allowed.
    Leave,
    /// As `Leave`, and every `k`-th landing of a window left fails.
    FailEvery(u64),
    /// Decline every `k`-th offer (the CPU's), leave the rest.
    DeclineEvery(u64),
    /// As `Leave`, and the landing of every class's last window fails: it
    /// is taken back by the next class's first transform, and the class is
    /// finished — its lost window computed again — after it.
    FailLastOfClass,
    /// As `Leave`, but a window is computed at the landing from the pass's
    /// band buffers, not the copies taken at the offer (a class's last
    /// window from the copies: the pass has given its buffers back).
    Mutant,
    /// As `Leave`, and the `k`-th offer cancels the proof's token.
    CancelAt(u64),
}

/// The field the windows are in.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Line {
    V8,
    V7,
}

/// A window left: copies of what it reads, where the pass's buffers were,
/// and where its rows go.
struct Held {
    ops: Vec<WOp>,
    consts: Vec<[u8; 32]>,
    rotations: Vec<i32>,
    regs: usize,
    out_reg: u16,
    bands: Vec<Vec<[u8; 32]>>,
    originals: Vec<(usize, usize)>,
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

struct State {
    arm: Arm,
    line: Line,
    /// Whether a transform lands a window left (the transforms the device's)
    /// or not (the CPU's: the transform hook declines without a look).
    drain: bool,
    left: Option<Held>,
    /// Offers, and with what `leave`, `(start, leave)` in order.
    offered: Vec<(usize, bool)>,
    /// Landings of a window left (at a collect or a transform), collects,
    /// and landings a transform made.
    landings: u64,
    collects: u64,
    drains: u64,
    cancel: Option<pnp_accel::execution::CancelToken>,
}

struct StandIn(Mutex<State>);

static STAND_IN: StandIn = StandIn(Mutex::new(State {
    arm: Arm::Leave,
    line: Line::V8,
    drain: true,
    left: None,
    offered: Vec::new(),
    landings: 0,
    collects: 0,
    drains: 0,
    cancel: None,
}));

/// One test at a time: the device, its arm and `set_leave` are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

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
        originals: call
            .bands
            .iter()
            .map(|&(p, len)| (p as usize, len))
            .collect(),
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

/// The window's rows by the reference evaluator, written to its `out`.
fn eval<F: Field + Send + Sync>(h: &Held, from_originals: bool) {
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
    let bands: Vec<Vec<F>> = if from_originals {
        // SAFETY: the pass's band buffers, which it keeps through its
        // windows (read over, not freed) — the mutant reads them only
        // for a window that is not its class's last.
        h.originals
            .iter()
            .map(|&(p, len)| unsafe { std::slice::from_raw_parts(p as *const F, len) }.to_vec())
            .collect()
    } else {
        h.bands.iter().map(|b| elements(b)).collect()
    };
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
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Compute a window left into its rows, or fail it (its rows scribbled).
    fn land(st: &mut State, h: &Held) -> bool {
        st.landings += 1;
        let last_of_class = h.start + h.rows == h.n;
        let fail = match st.arm {
            Arm::FailEvery(k) => st.landings.is_multiple_of(k),
            Arm::FailLastOfClass => last_of_class,
            _ => false,
        };
        if fail {
            // SAFETY: as in `eval`.
            unsafe { std::ptr::write_bytes(h.out as *mut u8, 0x5a, h.rows * 32) };
            return false;
        }
        let originals = st.arm == Arm::Mutant && !last_of_class;
        match st.line {
            Line::V8 => eval::<midnight_curves::Fq>(h, originals),
            Line::V7 => eval::<midnight_curves_v1::Fq>(h, originals),
        }
        true
    }

    /// What the bridge does before a transform takes the ring. Only a
    /// class's last window may be left when one does: a transform inside
    /// the window loop is the invariant `Bridge::land_left_window` counts
    /// apart.
    fn drain(&self) {
        let mut st = self.state();
        if !st.drain {
            return;
        }
        // The hook is the process's: a transform on another test's thread
        // (a keygen, a resident proof made before its `setup`) is not the
        // bridge of the proof that left this window.
        if st
            .left
            .as_ref()
            .is_some_and(|h| h.owner != std::thread::current().id())
        {
            return;
        }
        if let Some(mut h) = st.left.take() {
            assert_eq!(
                h.start + h.rows,
                h.n,
                "a transform landed a window inside the window loop"
            );
            if h.landed.is_none() {
                h.landed = Some(Self::land(&mut st, &h));
                st.drains += 1;
            }
            st.left = Some(h);
        }
    }
}

impl Device for StandIn {
    fn window(&self, call: &WindowCall<'_>, leave: bool) -> Offer {
        let mut st = self.state();
        assert!(st.left.is_none(), "a window offered while another is left");
        st.offered.push((call.start, leave));
        let k = st.offered.len() as u64;
        if let (Arm::CancelAt(at), Some(token)) = (st.arm, &st.cancel) {
            if k == at {
                token.cancel();
            }
        }
        if let Arm::DeclineEvery(every) = st.arm {
            if k.is_multiple_of(every) {
                return Offer::Declined;
            }
        }
        let h = held(call);
        if !leave {
            match st.line {
                Line::V8 => eval::<midnight_curves::Fq>(&h, false),
                Line::V7 => eval::<midnight_curves_v1::Fq>(&h, false),
            }
            return Offer::Done;
        }
        st.left = Some(h);
        Offer::Left
    }

    fn collect(&self) -> bool {
        let mut st = self.state();
        st.collects += 1;
        let h = st.left.take().expect("a collect with no window left");
        match h.landed {
            Some(ok) => ok,
            None => Self::land(&mut st, &h),
        }
    }
}

/// The stand-in installed, with a transform hook that lands a window left
/// and then declines (the CPU transforms, as without a hook).
fn setup(arm: Arm, line: Line, leave: bool) -> std::sync::MutexGuard<'static, ()> {
    setup_drain(arm, line, leave, true)
}

/// As [`setup`]; with `drain` false the transform hook leaves a window
/// left alone, as the bridge's would never be asked (the class transforms
/// on the CPU).
fn setup_drain(
    arm: Arm,
    line: Line,
    leave: bool,
    drain: bool,
) -> std::sync::MutexGuard<'static, ()> {
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        assert!(window::install_device(Box::new(&STAND_IN)));
        assert!(pnp_domain::device::install(
            Box::new(|_, _, _, _, _| {
                STAND_IN.drain();
                false
            }),
            0
        ));
    });
    let mut st = STAND_IN.state();
    assert!(st.left.is_none(), "a window left by an earlier test");
    *st = State {
        arm,
        line,
        drain,
        left: None,
        offered: Vec::new(),
        landings: 0,
        collects: 0,
        drains: 0,
        cancel: None,
    };
    window::set_leave(leave);
    guard
}

/// The window counters' movement over a run: `(taken, declined, left,
/// lost, redone)`.
fn counters() -> [u64; 5] {
    let (taken, declined) = window::stats();
    let (left, lost, redone) = window::tail_stats();
    [taken, declined, left, lost, redone]
}

fn delta(before: [u64; 5]) -> [u64; 5] {
    let now = counters();
    std::array::from_fn(|i| now[i] - before[i])
}

/// The 0.8 line's numerator shape at `budget`: `(n, window)`.
fn shape_0_8<const N: usize>(p: &pnp_workload::Prepared<N>, budget: &Budget) -> (usize, usize) {
    let (cs, key) = (&p.pk().circuit, p.pk());
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let reach = plans.reach(cs.blinding_factors);
    let bands = key.fixed_values.len()
        + cs.num_advice
        + cs.num_instance
        + key.permutations.len()
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let n = 1usize << p.k;
    (n, budget.window_rows(bands, reach).min(n))
}

/// A sealed scratch on a file, as the hosts have it: the windows' reach is
/// carried from window to window there.
fn sealed_scratch() -> Store<midnight_curves::Fq> {
    let dir = std::env::var_os("PNP_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    Store::new(Box::new(
        SealedBlob::new(FileBlob::temp_in(dir).expect("a temp file")).expect("a session key"),
    ))
}

/// Every arm at budgets with several windows a class, with the class
/// transforms landing a window left (the device's) and not (the CPU's: each
/// class's last window collected by the class's finish): the goldens, and
/// the counters agree — every window left is collected or lost, every lost
/// one computed again.
#[test]
fn windows_left_with_the_device_prove_the_goldens() {
    let want = &goldens("proofs.txt")[&(24, SEED)];
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let n = 1usize << p.k;
    let mut failures = Vec::new();
    let budgets = [
        budget_for_block(n / 4),
        budget_for_block(1 << 10),
        Budget {
            resident_bytes: 32 << 20,
            threads: rayon::current_num_threads(),
        },
    ];
    let arms = [
        Arm::Leave,
        Arm::FailEvery(3),
        Arm::DeclineEvery(4),
        Arm::FailLastOfClass,
    ];
    for (drain, arm) in [true, false].into_iter().flat_map(|d| arms.map(|a| (d, a))) {
        for (i, budget) in budgets.iter().enumerate() {
            let (_, w) = shape_0_8(&p, budget);
            let _g = setup_drain(arm, Line::V8, true, drain);
            let before = counters();
            let sealed = i == 2;
            let scratch = if sealed {
                sealed_scratch()
            } else {
                Store::new(Box::new(MemBlob::new()))
            };
            let got = hex(&Sha256::digest(p.prove_paged_with_scratch_and_rng(
                &scratch,
                budget,
                ChaCha8Rng::seed_from_u64(PROVER_SEED),
            )));
            let [taken, declined, left, lost, redone] = delta(before);
            let st = STAND_IN.state();
            eprintln!(
                "{arm:?}{} window {w} of {n}{}: offers {} left {left} taken {taken} declined {declined} lost {lost} redone {redone}, transforms landed {}: {}",
                if drain { "" } else { " (transforms on the CPU)" },
                if sealed { " (sealed, carried)" } else { "" },
                st.offered.len(),
                st.drains,
                if &got == want { "== golden" } else { "!= golden" }
            );
            if &got != want {
                failures.push(format!("{arm:?} drain {drain} window {w}: {got}"));
            }
            assert!(w < n, "a budget with several windows a class");
            assert!(st.left.is_none(), "{arm:?}: a window left after the proof");
            // Every offer may leave but a lost window's second, which never is.
            let redo_offers = st.offered.iter().filter(|&&(_, leave)| !leave).count() as u64;
            assert_eq!(
                redo_offers, redone,
                "{arm:?}: only the windows computed again are offered without leave"
            );
            assert_eq!(
                left + declined + redone,
                st.offered.len() as u64,
                "{arm:?}: an offer is left, declined or a redo"
            );
            assert_eq!(
                left, st.collects,
                "{arm:?}: every window left is collected once"
            );
            assert_eq!(redone, lost, "{arm:?}: every window lost is computed again");
            assert_eq!(
                taken,
                left - lost + redone,
                "{arm:?}: a window left is taken or lost, a redo taken"
            );
            assert!(left > 0);
            if sealed {
                assert!(
                    scratch.carried_bands() > 0,
                    "the reach carried on the sealed scratch"
                );
            }
            match arm {
                Arm::FailEvery(_) | Arm::FailLastOfClass => {
                    assert!(lost > 0, "{arm:?}: no window was lost")
                }
                Arm::DeclineEvery(_) => assert!(declined > 0),
                _ => assert_eq!(lost, 0),
            }
            // Every class's windows offered once in the pass, a redo's again.
            let per_class = n.div_ceil(w);
            let pass_offers = st.offered.len() - redo_offers as usize;
            assert_eq!(
                pass_offers % per_class,
                0,
                "{arm:?}: a class's windows offered once each"
            );
            let classes = (pass_offers / per_class) as u64;
            assert!(classes >= 2);
            // The classes but the last: their last window, left, taken back by
            // the next class's first transform — or, without, collected at the
            // class's finish after it. The last class's is collected at once.
            if !drain {
                assert_eq!(
                    st.drains, 0,
                    "{arm:?}: a window landed by a transform on the CPU"
                );
            } else if arm != Arm::DeclineEvery(4) {
                assert_eq!(
                    st.drains,
                    classes - 1,
                    "{arm:?}: the class ends' windows landed by a transform"
                );
            }
            if arm == Arm::FailLastOfClass {
                // Every class's last window lost, and computed again.
                assert_eq!(lost, classes, "{arm:?}: drains {} lost {lost}", st.drains);
            }
            assert_eq!(scratch.bytes(), 0, "the proof left columns in scratch");
        }
    }
    assert!(
        failures.is_empty(),
        "windows left changed a proof:\n{}",
        failures.join("\n")
    );
}

/// The other witness size and the 0.7 line, with every window left.
#[test]
fn windows_left_prove_the_goldens_on_both_lines() {
    let p = pnp_workload::Prepared::<128>::seeded(SEED);
    let budget = budget_for_block(1 << 10);
    let _g = setup(Arm::FailEvery(5), Line::V8, true);
    let got = hex(&Sha256::digest(p.prove_paged_with_rng(
        &budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    )));
    assert_eq!(
        &got,
        &goldens("proofs.txt")[&(128, SEED)],
        "0.8 witness 128"
    );
    drop(_g);
    let p = pnp_relation::v1::Prepared::<24>::seeded(SEED);
    for budget in [
        budget_for_block(1 << 10),
        Budget {
            resident_bytes: 32 << 20,
            threads: rayon::current_num_threads(),
        },
    ] {
        let _g = setup(Arm::FailEvery(3), Line::V7, true);
        let before = counters();
        let got = hex(&Sha256::digest(p.prove_paged_with_rng(
            &budget,
            ChaCha8Rng::seed_from_u64(PROVER_SEED),
        )));
        let [_, _, left, lost, redone] = delta(before);
        assert!(left > 0 && lost > 0 && redone == lost);
        assert_eq!(
            &got,
            &goldens("proofs-v1.txt")[&(24, SEED)],
            "0.7 witness 24"
        );
    }
}

/// The negative control: computed from the pass's buffers at the collect,
/// a window left reads the next window's bands — and the proof is not the
/// golden. Without it the goldens above would not show that the copies
/// matter.
#[test]
fn a_device_that_reads_the_pass_buffers_late_fails_the_goldens() {
    let want = &goldens("proofs.txt")[&(24, SEED)];
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let budget = Budget {
        resident_bytes: 32 << 20,
        threads: rayon::current_num_threads(),
    };
    let _g = setup(Arm::Mutant, Line::V8, true);
    let got = hex(&Sha256::digest(p.prove_paged_with_rng(
        &budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    )));
    assert_ne!(
        &got, want,
        "the mutant proved the golden: the test does not see the bands read over a window left"
    );
}

/// With leaving off (the default) the device sees the calls it always
/// saw: one offer a window, in the pass's order, class after class, none
/// that may leave, no collect, no window taken back by a transform — and the
/// golden.
#[test]
fn with_leaving_off_the_device_sees_one_offer_a_window_and_nothing_else() {
    let want = &goldens("proofs.txt")[&(24, SEED)];
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let budget = budget_for_block(p_n(&p) / 4);
    let (n, w) = shape_0_8(&p, &budget);
    let _g = setup(Arm::Leave, Line::V8, false);
    let before = counters();
    let got = hex(&Sha256::digest(p.prove_paged_with_rng(
        &budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    )));
    let [taken, declined, left, lost, redone] = delta(before);
    let st = STAND_IN.state();
    assert_eq!(&got, want);
    assert_eq!((left, lost, redone, declined), (0, 0, 0, 0));
    assert_eq!((st.collects, st.landings, st.drains), (0, 0, 0));
    let per_class: Vec<usize> = (0..n).step_by(w).collect();
    assert!(per_class.len() > 1 && st.offered.len().is_multiple_of(per_class.len()));
    let classes = st.offered.len() / per_class.len();
    assert!(classes >= 2);
    let want_offers: Vec<(usize, bool)> = (0..classes)
        .flat_map(|_| per_class.iter().map(|&s| (s, false)))
        .collect();
    assert_eq!(st.offered, want_offers);
    assert_eq!(taken as usize, st.offered.len());
}

fn p_n<const N: usize>(p: &pnp_workload::Prepared<N>) -> usize {
    1 << p.k
}

/// The scratch's high-water with windows left: a class whose last window
/// is left keeps its columns until the next class's first transform has
/// run, beside that transform's column — one column more at most.
#[test]
fn a_class_left_unfinished_holds_one_column_more_at_most() {
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let n = p_n(&p);
    let budget = Budget {
        resident_bytes: 32 << 20,
        threads: rayon::current_num_threads(),
    };
    let mut high = [0u64; 2];
    for leave in [false, true] {
        let _g = setup(Arm::Leave, Line::V8, leave);
        let scratch = sealed_scratch();
        p.prove_paged_with_scratch_and_rng(
            &scratch,
            &budget,
            ChaCha8Rng::seed_from_u64(PROVER_SEED),
        );
        high[leave as usize] = scratch.high_water();
    }
    eprintln!(
        "scratch high-water: leaving off {} B, on {} B (a column {} B)",
        high[0],
        high[1],
        n * 32
    );
    assert!(high[1] <= high[0] + (n * 32) as u64, "{high:?}");
}

/// A cancel with a window left: the pass's checkpoint unwinds `Cancelled`,
/// and the prover's window output collects the window as it is dropped —
/// nothing is left with the device, and the next proof is the golden.
#[test]
fn a_cancel_with_a_window_left_collects_it_on_the_way_out() {
    use pnp_accel::execution::{CancelToken, Cancelled, Executor};
    let want = &goldens("proofs.txt")[&(24, SEED)];
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let budget = budget_for_block(p_n(&p) / 4);
    let exec = Executor::new(4, pnp_accel::pool::PowerMode::Performance).expect("a pool");
    let token = CancelToken::default();
    let _g = setup(Arm::CancelAt(5), Line::V8, true);
    STAND_IN.state().cancel = Some(token.clone());
    let before = counters();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exec.run(&token, || {
            p.prove_paged_with_rng(&budget, ChaCha8Rng::seed_from_u64(PROVER_SEED))
        })
    }));
    let payload = r.expect_err("the proof was cancelled");
    assert!(
        payload.downcast_ref::<Cancelled>().is_some(),
        "unwound with Cancelled"
    );
    let [_, _, left, _, _] = delta(before);
    {
        let st = STAND_IN.state();
        assert_eq!(st.offered.len(), 5, "no window offered after the cancel");
        assert!(
            st.left.is_none(),
            "the window left was collected on the way out"
        );
        assert_eq!(st.collects, left);
        assert_eq!(left, 5, "the cancelling window was left too");
    }
    drop(_g);
    let _g = setup(Arm::Leave, Line::V8, true);
    let got = hex(&Sha256::digest(p.prove_paged_with_rng(
        &budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    )));
    assert_eq!(&got, want);
}

/// The class columns in the four-step's strips (`pnp_store::class_strips`,
/// the synthetic circuit at k=18 on 30 MiB): windows left, and lost — in a
/// pass and at a class's end — prove the resident bytes; the strips taken.
#[test]
fn windows_left_over_class_strips_prove_the_resident_bytes() {
    use midnight_proofs::circuit::Value;
    use midnight_proofs::transcript::{CircuitTranscript, Transcript};
    use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
    type F = midnight_curves::Fq;

    let k = 18;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let resident = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    );
    let budget = Budget {
        resident_bytes: 30 << 20,
        threads: rayon::current_num_threads(),
    };
    let mut failures = Vec::new();
    for (arm, drain) in [Arm::Leave, Arm::FailEvery(3), Arm::FailLastOfClass]
        .into_iter()
        .flat_map(|a| [(a, true), (a, false)])
    {
        let _g = setup_drain(arm, Line::V8, true, drain);
        let before = counters();
        let scratch: Store<F> = sealed_scratch();
        let mut t = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v2::prove_paged_with_scratch(
            &srs,
            &pk,
            &scratch,
            &budget,
            &circuit,
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        )
        .expect("paged proof");
        let paged = t.finalize();
        let [_, _, left, lost, redone] = delta(before);
        let drains = STAND_IN.state().drains;
        eprintln!("strips {arm:?} drain {drain}: {} strip bands, left {left} lost {lost} redone {redone}, transforms landed {drains}: {}", scratch.strip_bands(), if paged == resident { "== resident" } else { "!= resident" });
        if paged != resident {
            failures.push(format!("{arm:?} drain {drain}"));
        }
        assert_eq!(
            drains == 0,
            !drain,
            "{arm:?}: windows landed by a transform only when it lands them"
        );
        assert!(
            scratch.strip_bands() > 0,
            "the class columns were not read from strips"
        );
        assert!(left > 0 && redone == lost);
        if arm != Arm::Leave {
            assert!(lost > 0);
        }
    }
    assert!(
        failures.is_empty(),
        "windows left over strips changed a proof: {}",
        failures.join(", ")
    );
}
