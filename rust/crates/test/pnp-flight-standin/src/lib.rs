//! A stand-in device for `pnp_domain::device`: the transform hook and its
//! flight, on `midnight_curves::Fq` — the browser's field — with the CPU
//! transform as the device. A test-only crate, a dev-dependency of
//! `pnp-domain` (`tests/device_flight.rs`, `tests/device_list_floor.rs`) and
//! of `pnp-prover` (`tests/paged_device_flight.rs`,
//! `tests/paged_list_floor.rs`).
//!
//! What it holds the code under test to: one transform in flight at a time;
//! every submit landed exactly once, on the thread that submitted it; the
//! elements in flight untouched until they land (a read of the next
//! transform into the wrong half shows here); a prepared twist the one the
//! next submit carries. It refuses submits and lands by a pattern the test
//! sets, so every fallback runs. Its own transforms go through
//! `pnp_domain::fft`, which offers them to the hook again: a thread-local
//! flag makes it decline them, so the code under test is never its own
//! reference. State is per thread (the tests run side by side; a pass's
//! transforms are offered on the thread that runs it).
//!
//! Batches (`Flight::batch_*`), when a test asks for a capacity of 2 or
//! more ([`begin_batched`]): one request open at a time and never beside a
//! transform in flight; every slot put once before the request runs; an
//! output taken only after a run that succeeded, each once; every opened
//! request closed exactly once. Opens, puts, runs and takes are refused by
//! pattern, each counted from 0 on this thread.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

use midnight_curves::Fq as F;

/// Which submits or lands (counted from 0 on this thread) are refused.
pub type Refuse = fn(u64) -> bool;

pub fn never(_: u64) -> bool {
    false
}

pub fn always(_: u64) -> bool {
    true
}

/// What this thread's transforms did.
#[derive(Default, Clone, Debug)]
pub struct Seen {
    /// Transforms the hook took in one call.
    pub sync: u64,
    /// Submits made, and the ones refused.
    pub submits: u64,
    pub submits_refused: u64,
    /// Lands made, and the ones refused.
    pub lands: u64,
    pub lands_refused: u64,
    /// Prepares made.
    pub prepares: u64,
    /// Batches asked for (opens), the ones refused at the open, and the
    /// ones closed.
    pub opens: u64,
    pub opens_refused: u64,
    pub closes: u64,
    /// Puts made (refused ones included), runs made and refused, takes
    /// made and refused.
    pub puts: u64,
    pub puts_refused: u64,
    pub runs: u64,
    pub runs_refused: u64,
    pub takes: u64,
    pub takes_refused: u64,
    /// Transforms the device made inside batches that ran.
    pub batch_cols: u64,
    /// The sizes of the batches that ran, in order.
    pub batch_sizes: Vec<usize>,
}

struct Held {
    at: usize,
    input: Vec<F>,
    log_n: u32,
    omega: F,
    twist: Option<[F; 2]>,
}

/// A batch open on this thread.
struct Open {
    count: usize,
    log_n: u32,
    omega: F,
    twist: Option<[F; 2]>,
    inputs: Vec<Option<Vec<F>>>,
    /// The outputs, once the request ran.
    outputs: Option<Vec<Vec<F>>>,
    /// A put, the run or a take was refused: nothing more may be asked of
    /// the request but its close.
    failed: bool,
    taken: Vec<bool>,
}

/// The batch patterns of a test: the capacity the device answers, and
/// which opens, puts, runs and takes it refuses.
#[derive(Clone, Copy)]
pub struct Batches {
    pub capacity: usize,
    pub refuse_open: Refuse,
    pub refuse_put: Refuse,
    pub refuse_run: Refuse,
    pub refuse_take: Refuse,
}

impl Batches {
    /// No batches: the device's request carries one transform.
    pub const NONE: Batches = Batches {
        capacity: 1,
        refuse_open: never,
        refuse_put: never,
        refuse_run: never,
        refuse_take: never,
    };
    /// Batches of up to `capacity`, nothing refused.
    pub const fn of(capacity: usize) -> Batches {
        Batches {
            capacity,
            ..Batches::NONE
        }
    }
}

struct State {
    refuse_submit: Refuse,
    refuse_land: Refuse,
    held: Option<Held>,
    prepared: Option<Option<[F; 2]>>,
    batches: Batches,
    open: Option<Open>,
    seen: Seen,
}

thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static INSIDE: Cell<bool> = const { Cell::new(false) };
    /// This thread's flight says it is not enabled ([`switch_off`]).
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static OFF: Cell<bool> = const { Cell::new(false) };
    static STATE: RefCell<State> = RefCell::new(State { refuse_submit: never, refuse_land: never, held: None, prepared: None, batches: Batches::NONE, open: None, seen: Seen::default() });
}

/// The device: the twist, then the DFT on `omega`, by the CPU.
fn device(a: &mut [F], log_n: u32, omega: F, twist: Option<[F; 2]>) {
    INSIDE.with(|i| i.set(true));
    if let Some([c, r]) = twist {
        let mut g = c;
        for v in a.iter_mut() {
            *v *= g;
            g *= r;
        }
    }
    pnp_domain::fft(a, omega, log_n);
    INSIDE.with(|i| i.set(false));
}

fn read_twist(twist: *const u8) -> Option<[F; 2]> {
    // SAFETY: the hook's contract: null, or two elements at `twist`.
    (!twist.is_null()).then(|| unsafe { *(twist as *const [F; 2]) })
}

struct Flight;

impl pnp_domain::device::Flight for Flight {
    fn enabled(&self) -> bool {
        !OFF.with(|o| o.get())
    }

    fn prepare(&self, count: usize, twist: *const u8) {
        assert!(count.is_power_of_two());
        let twist = read_twist(twist);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.seen.prepares += 1;
            s.prepared = Some(twist);
        });
    }

    fn submit(
        &self,
        elements: *const u8,
        count: usize,
        log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        if INSIDE.with(|i| i.get()) {
            return false;
        }
        assert_eq!(count, 1 << log_n, "a submit's count is its size");
        let twist = read_twist(twist);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            assert!(s.held.is_none(), "two transforms in flight");
            assert!(
                s.open.is_none(),
                "a transform submitted while a batch is open"
            );
            if let Some(p) = s.prepared.take() {
                assert_eq!(p, twist, "the twist prepared is not the one submitted");
            }
            let j = s.seen.submits;
            s.seen.submits += 1;
            if (s.refuse_submit)(j) {
                s.seen.submits_refused += 1;
                return false;
            }
            // SAFETY: the flight's contract: `count` elements at `elements`,
            // `omega` one element.
            let (input, omega) = unsafe {
                (
                    std::slice::from_raw_parts(elements as *const F, count).to_vec(),
                    *(omega as *const F),
                )
            };
            s.held = Some(Held {
                at: elements as usize,
                input,
                log_n,
                omega,
                twist,
            });
            true
        })
    }

    fn land(&self, elements: *mut u8, count: usize) -> bool {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            let h = s.held.take().expect("a land with nothing in flight");
            assert_eq!(
                (h.at, h.input.len()),
                (elements as usize, count),
                "a land of other elements than the ones submitted"
            );
            // SAFETY: the elements submitted, still the caller's.
            let a = unsafe { std::slice::from_raw_parts_mut(elements as *mut F, count) };
            assert!(
                a == &h.input[..],
                "the elements in flight were touched before they landed"
            );
            let j = s.seen.lands;
            s.seen.lands += 1;
            if (s.refuse_land)(j) {
                s.seen.lands_refused += 1;
                return false;
            }
            drop(s);
            device(a, h.log_n, h.omega, h.twist);
            true
        })
    }

    fn batch_capacity(&self, count: usize, _twist: *const u8) -> usize {
        if INSIDE.with(|i| i.get()) {
            return 1;
        }
        assert!(count.is_power_of_two());
        STATE.with(|s| s.borrow().batches.capacity)
    }

    fn batch_open(
        &self,
        slots: usize,
        count: usize,
        log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        assert!(
            !INSIDE.with(|i| i.get()),
            "the device's own transform opened a batch"
        );
        assert_eq!(count, 1 << log_n, "a batch's count is its transforms' size");
        let twist = read_twist(twist);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            assert!(
                s.held.is_none(),
                "a batch opened while a transform is in flight"
            );
            assert!(s.open.is_none(), "two batches open");
            assert!(
                slots >= 2,
                "a batch of {slots}: one transform is a request of its own"
            );
            assert!(
                slots <= s.batches.capacity,
                "a batch of {slots} past the capacity {}",
                s.batches.capacity
            );
            let j = s.seen.opens;
            s.seen.opens += 1;
            if (s.batches.refuse_open)(j) {
                s.seen.opens_refused += 1;
                return false;
            }
            // SAFETY: the flight's contract: `omega` one element.
            let omega = unsafe { *(omega as *const F) };
            s.open = Some(Open {
                count,
                log_n,
                omega,
                twist,
                inputs: vec![None; slots],
                outputs: None,
                failed: false,
                taken: vec![false; slots],
            });
            true
        })
    }

    fn batch_put(&self, slot: usize, elements: *const u8, count: usize) -> bool {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            let j = s.seen.puts;
            s.seen.puts += 1;
            let refused = (s.batches.refuse_put)(j);
            if refused {
                s.seen.puts_refused += 1;
            }
            let o = s.open.as_mut().expect("a put with no batch open");
            assert!(
                o.outputs.is_none() && !o.failed,
                "a put after the batch ran or was refused"
            );
            assert_eq!(count, o.count, "a put of another size than the batch's");
            assert!(o.inputs[slot].is_none(), "slot {slot} put twice");
            if refused {
                o.failed = true;
                return false;
            }
            // SAFETY: the flight's contract: `count` elements at `elements`.
            o.inputs[slot] =
                Some(unsafe { std::slice::from_raw_parts(elements as *const F, count) }.to_vec());
            true
        })
    }

    fn batch_run(&self) -> bool {
        let job = STATE.with(|s| {
            let mut s = s.borrow_mut();
            let j = s.seen.runs;
            s.seen.runs += 1;
            let refused = (s.batches.refuse_run)(j);
            if refused {
                s.seen.runs_refused += 1;
            }
            let o = s.open.as_mut().expect("a run with no batch open");
            assert!(
                o.outputs.is_none() && !o.failed,
                "a batch run twice, or after a refusal"
            );
            assert!(
                o.inputs.iter().all(Option::is_some),
                "a batch run with a slot not put"
            );
            if refused {
                o.failed = true;
                return None;
            }
            Some((
                o.inputs
                    .iter()
                    .map(|v| v.clone().unwrap())
                    .collect::<Vec<_>>(),
                o.log_n,
                o.omega,
                o.twist,
            ))
        });
        let Some((inputs, log_n, omega, twist)) = job else {
            return false;
        };
        let outputs: Vec<Vec<F>> = inputs
            .into_iter()
            .map(|mut a| {
                device(&mut a, log_n, omega, twist);
                a
            })
            .collect();
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.seen.batch_cols += outputs.len() as u64;
            s.seen.batch_sizes.push(outputs.len());
            s.open.as_mut().unwrap().outputs = Some(outputs);
        });
        true
    }

    fn batch_take(&self, slot: usize, elements: *mut u8, count: usize) -> bool {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            let j = s.seen.takes;
            s.seen.takes += 1;
            let refused = (s.batches.refuse_take)(j);
            if refused {
                s.seen.takes_refused += 1;
            }
            let o = s.open.as_mut().expect("a take with no batch open");
            assert!(!o.failed, "a take from a batch that was refused");
            assert!(o.outputs.is_some(), "a take before the batch ran");
            assert_eq!(count, o.count, "a take of another size than the batch's");
            assert!(!o.taken[slot], "slot {slot} taken twice");
            if refused {
                o.failed = true;
                return false;
            }
            o.taken[slot] = true;
            // SAFETY: the flight's contract: `count` elements at `elements`, the caller's.
            unsafe { std::slice::from_raw_parts_mut(elements as *mut F, count) }
                .copy_from_slice(&o.outputs.as_ref().unwrap()[slot]);
            true
        })
    }

    fn batch_close(&self) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.open.take().expect("a close with no batch open");
            s.seen.closes += 1;
        });
    }
}

/// The size from which the hook takes a transform on its own in this
/// process: 2 — every transform of 4 elements up — unless a test binary
/// says otherwise before its first `begin` ([`hook_from`]).
static HOOK_MIN: AtomicU32 = AtomicU32::new(2);

/// This process's hook takes single transforms from `2^min_log_n` elements
/// only: what a binary that tests the lists' floor
/// (`pnp_domain::device::set_list_floor`) says before its first `begin`,
/// every test of it the same.
pub fn hook_from(min_log_n: u32) {
    HOOK_MIN.store(min_log_n, Ordering::Relaxed);
}

/// Install the stand-in (once per process) for transforms of 4 elements
/// up, or of [`hook_from`]'s size up.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let hook: pnp_domain::device::Hook = Box::new(|elements, count, log_n, omega, twist| {
            if INSIDE.with(|i| i.get()) {
                return false;
            }
            // SAFETY: the hook's contract: `count` elements at `elements`,
            // `omega` one element, `twist` null or two.
            let (a, omega) = unsafe {
                (
                    std::slice::from_raw_parts_mut(elements as *mut F, count),
                    *(omega as *const F),
                )
            };
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                assert!(
                    s.held.is_none(),
                    "a transform in one call while another is in flight"
                );
                assert!(
                    s.open.is_none(),
                    "a transform in one call while a batch is open"
                );
                s.seen.sync += 1;
            });
            device(a, log_n, omega, read_twist(twist));
            true
        });
        assert!(pnp_domain::device::install(
            hook,
            HOOK_MIN.load(Ordering::Relaxed)
        ));
        assert!(pnp_domain::device::install_flight(Box::new(Flight)));
    });
}

/// Whether this thread has a transform in flight: what a store that logs
/// its calls asks, to see the reads and writes the flight overlaps.
pub fn holding() -> bool {
    STATE.with(|s| s.borrow().held.is_some())
}

/// Whether this thread has a batch open that has not come back from the
/// device: nothing of it may be written anywhere yet.
pub fn batch_unlanded() -> bool {
    STATE.with(|s| {
        s.borrow()
            .open
            .as_ref()
            .is_some_and(|o| o.outputs.is_none())
    })
}

/// This thread's flight answers `enabled()` with `!off` from here on (a
/// native host's A/B switch); kept across [`begin`], so a test sets it
/// around the transforms it means.
#[allow(dead_code)]
pub fn switch_off(off: bool) {
    OFF.with(|o| o.set(off));
}

/// Start a test on this thread: the refusal patterns, the counts at zero,
/// a device whose request carries one transform.
pub fn begin(refuse_submit: Refuse, refuse_land: Refuse) {
    begin_batched(Batches::NONE, refuse_submit, refuse_land);
}

/// [`begin`] with the device's batches as `batches` says.
pub fn begin_batched(batches: Batches, refuse_submit: Refuse, refuse_land: Refuse) {
    install();
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        assert!(
            s.held.is_none(),
            "a transform left in flight by the test before"
        );
        assert!(s.open.is_none(), "a batch left open by the test before");
        s.refuse_submit = refuse_submit;
        s.refuse_land = refuse_land;
        s.batches = batches;
        s.prepared = None;
        s.seen = Seen::default();
    });
}

/// What this thread's transforms did since `begin`; nothing in flight, and
/// every submit taken landed once; no batch open, and every batch opened
/// closed once.
pub fn end() -> Seen {
    STATE.with(|s| {
        let s = s.borrow();
        assert!(s.held.is_none(), "a transform left in flight");
        assert!(s.open.is_none(), "a batch left open");
        assert_eq!(
            s.seen.submits - s.seen.submits_refused,
            s.seen.lands,
            "every submit taken lands exactly once"
        );
        assert_eq!(
            s.seen.opens - s.seen.opens_refused,
            s.seen.closes,
            "every batch opened is closed exactly once"
        );
        s.seen.clone()
    })
}
