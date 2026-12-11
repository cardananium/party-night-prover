//! Runs a proof natively on one bounded pool, one job at a time, with
//! cooperative cancellation.
//!
//! Cancellation unwinds only inside a native context that was installed
//! explicitly. The API that embeds this crate must catch `Cancelled`. An
//! incomplete MSM is not returned.
//!
//! # Where the check runs
//!
//! Every pass of the paged store calls [`checkpoint`] once per block
//! (`pnp_store::pass`, after a block has been fully read or written back).
//! The prover and the GPU backends also call it at their phase boundaries.
//!
//! A block is at least 64 KiB of rows. The check is one `Acquire` load
//! natively and one host import on wasm32, and it runs tens to hundreds of
//! times a second. A cancel therefore takes effect within one block, plus the
//! MSM that is in flight.
//!
//! # wasm32
//!
//! This crate has no host code: its only dependency is blst. It is linked
//! into modules with three different sets of host glue: the raw `pnpw_host`
//! prover module, the wasm-bindgen GPU agent and the field benchmark.
//!
//! On wasm32, [`cancelled`] therefore does not name an import. It calls a
//! hook that the host module installs with [`set_cancel_check`]. `pnp-wasm`
//! registers a function that calls `pnpw_host.pnpw_cancelled()`. The other
//! modules register nothing and are not cancelled.
//!
//! There is no unwinding on this target. A cancelled checkpoint aborts the
//! instance (`unreachable`), and the host sees a `RuntimeError` from the
//! proving call. The loader tells a cancel from a crash by reading the cell
//! it keeps.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// A flag that cancels the work running under it.
///
/// Clones share one flag, so a clone kept on another thread can cancel a
/// call. The work stops at its next [`checkpoint`] after the token is set.
/// A set token stays set.
#[derive(Clone, Default, Debug)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Sets the token.
    ///
    /// The work under it stops at its next checkpoint.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    /// Whether the token has been set.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub struct Cancelled;

#[derive(Debug)]
pub struct ResourceExhausted;

// The embedding runtime supplies an allocation-free check. It is consulted
// only by workers inside Executor, never from GlobalAlloc or GPU wait cleanup.
static RESOURCE_CHECK: std::sync::RwLock<Option<fn() -> bool>> = std::sync::RwLock::new(None);
pub fn set_resource_check(check: Option<fn() -> bool>) {
    *RESOURCE_CHECK.write().unwrap_or_else(|e| e.into_inner()) = check;
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static CONTEXT: std::cell::RefCell<Option<(usize, CancelToken)>> = const { std::cell::RefCell::new(None) };
}

// The wasm32 host's answer to "has the page asked us to stop?". Installed by
// the module that owns the host imports (`pnp_wasm::cancel`), read by every
// instance that shares the linear memory — the static lives in that memory,
// and a spawned thread instance resolves the same function index — so a
// rayon worker's checkpoint asks its own instance's import and gets the
// page's one cell. Like `RESOURCE_CHECK`: a plain function pointer, no
// allocation, no host type in this crate.
#[cfg(target_arch = "wasm32")]
static CANCEL_CHECK: std::sync::RwLock<Option<fn() -> bool>> = std::sync::RwLock::new(None);

/// wasm32 only: the host module's cancel probe, consulted by every
/// [`checkpoint`]. `None` (the default) is "never cancelled", which is what
/// a module without a `pnpw_cancelled` import keeps. Idempotent; the
/// prover module calls it before every proof. A no-op natively, where the
/// token installed by [`Executor::run`] is the check.
pub fn set_cancel_check(check: Option<fn() -> bool>) {
    #[cfg(target_arch = "wasm32")]
    {
        *CANCEL_CHECK.write().unwrap_or_else(|e| e.into_inner()) = check;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = check;
    }
}

/// The calling thread's execution context — its job's thread limit and
/// cancel token — to carry into a thread spawned for part of the job's work
/// (the device's share of an MSM split with the CPU, `pnp_accel`'s `Split`),
/// so that its checkpoints answer the job's cancel, pause and resource check
/// as the job's own workers do. Empty outside a job, and always on wasm32.
#[derive(Clone, Default)]
pub struct Context(#[cfg(not(target_arch = "wasm32"))] Option<(usize, CancelToken)>);

/// The calling thread's [`Context`].
pub fn context() -> Context {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Context(CONTEXT.with(|c| c.borrow().clone()))
    }
    #[cfg(target_arch = "wasm32")]
    {
        Context()
    }
}

impl Context {
    /// Runs `f` on this thread inside the context, and puts back what the
    /// thread had - on an unwind too.
    pub fn enter<R>(&self, f: impl FnOnce() -> R) -> R {
        #[cfg(not(target_arch = "wasm32"))]
        {
            struct Restore(Option<(usize, CancelToken)>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let was = self.0.take();
                    CONTEXT.with(|c| *c.borrow_mut() = was);
                }
            }
            let _restore = Restore(CONTEXT.with(|c| c.replace(self.0.clone())));
            f()
        }
        #[cfg(target_arch = "wasm32")]
        {
            f()
        }
    }
}

pub fn thread_limit() -> Option<usize> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        CONTEXT.with(|c| c.borrow().as_ref().map(|(n, _)| *n))
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

pub fn cancelled() -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
        CONTEXT.with(|c| c.borrow().as_ref().is_some_and(|(_, t)| t.is_cancelled()))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let check = *CANCEL_CHECK.read().unwrap_or_else(|e| e.into_inner());
        check.is_some_and(|f| f())
    }
}

/// Only call at a boundary where unwinding releases owned CPU/GPU resources.
/// In particular, submitted GPU work must finish before its buffers are freed.
/// The store's passes call it once per block, after the block is written
/// back; never from inside a rayon closure that holds a GPU submission.
///
/// One submission may be in flight here: a numerator window left with the
/// device (`pnp_prover::window::Offer::Left`) while the window pass reads
/// the next window's bands. Its inputs are the device's own copies; the one
/// buffer of the prover's it still names is the window's output, whose owner
/// (`paged.rs`'s `WindowOut`) collects the window when an unwind drops it,
/// before the buffer is freed. A pause (native only) parks with it in
/// flight, the device's own business. On wasm32 a stop here
/// aborts the instance with the ring's lock held: the loader's window
/// imports give the ring back on the abort (`abandon`).
pub fn checkpoint() {
    if cancelled() {
        std::panic::resume_unwind(Box::new(Cancelled));
    }
    // A requested pause parks this thread here until `resume`
    // (or a cancel, which unwinds `Cancelled` from inside the park). Only a
    // thread inside a job parks — the pause is asked of the running job,
    // and `run` installs the context on every worker of its pool — so a
    // checkpoint reached outside one (a calibration, a test's MSM on
    // another pool) is neither stopped nor counted: the guard the resource
    // check below already uses.
    #[cfg(not(target_arch = "wasm32"))]
    if park::REQUESTED.load(Ordering::Acquire) && thread_limit().is_some() {
        park::park();
    }
    if thread_limit().is_some() {
        let check = *RESOURCE_CHECK.read().unwrap_or_else(|e| e.into_inner());
        if check.is_some_and(|f| !f()) {
            std::panic::resume_unwind(Box::new(ResourceExhausted));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct Executor {
    pool: rayon::ThreadPool,
    serial: std::sync::Mutex<()>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Executor {
    pub fn new(
        threads: usize,
        mode: crate::pool::PowerMode,
    ) -> Result<Self, rayon::ThreadPoolBuildError> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads.max(1))
            .thread_name(|i| format!("pnp-session-{i}"))
            .start_handler(move |_| {
                crate::pool::set_thread_qos(mode);
            })
            .build()?;
        Ok(Self {
            pool,
            serial: std::sync::Mutex::new(()),
        })
    }

    pub fn threads(&self) -> usize {
        self.pool.current_num_threads()
    }

    /// Serializes jobs on this executor, installs the same token on every
    /// worker (including nested Rayon work), and clears it even after unwind.
    /// The caller owns the token; a cancellation requested before start wins.
    pub fn run<T: Send>(&self, token: &CancelToken, work: impl FnOnce() -> T + Send) -> T {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        self.pool.broadcast(|_| {
            CONTEXT.with(|c| *c.borrow_mut() = Some((self.threads(), token.clone())))
        });
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pool.install(|| {
                checkpoint();
                let out = work();
                checkpoint();
                out
            })
        }));
        self.pool
            .broadcast(|_| CONTEXT.with(|c| *c.borrow_mut() = None));
        match outcome {
            Ok(out) => out,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}

// ---------------------------------------------------------------------------
// The pause half. Disjoint from the cancel half
// above: it adds one branch to [`checkpoint`] and nothing to the token.
//
// A pause is a park at the same checkpoint a cancel unwinds from: [`pause`]
// raises a flag, every thread that next reaches [`checkpoint`] waits on a
// condvar, [`resume`] releases them. Because the checkpoint is only ever
// called where nothing is in flight — after a block is written back, after
// a GPU submission has completed — the park holds no submission and frees
// nothing: the GPU rule cancel keeps is kept. What a pause does NOT do is
// shrink the process: the RAM tier, the prover's blocks and the key index
// stay resident (the hosts' READMEs say so, and the rig samples the RSS
// while parked).
//
// Accounting. `paused_ms` counts the time the proof was actually stopped:
// from the moment the FIRST thread parks to the resume, summed over the
// pauses of one job. The request itself is not the stop — between `pause`
// and the park the proof still runs (one block, or one MSM in flight) —
// so the request → park latency is kept apart (`pause_latency_ms`), and
// `pnp_context_prove`'s wall subtracts `paused_ms` alone. The progress
// snapshot is told the same way: `progress::paused()` as the first thread
// parks, `progress::resumed()` on the release, so its `ms_paused`, its
// PAUSED state and its two events agree with the stats.
//
// A cancel while parked: `pnp_cancel` sets the token and calls
// [`wake_parked`]; the park re-checks the token on every wake — and on a
// 50 ms timeout, for a token set by something that does not know to wake
// it (a deadline watchdog) — and unwinds `Cancelled` from inside the
// checkpoint, exactly as an unparked one would.
//
// The state is process-wide, like the runtime's active job: the executor
// serialises jobs, and the host clears it at each job's boundary
// ([`reset_pause`]) so a pause asked of one job never leaks into the next.
// wasm32 has no pause (a worker in a background tab keeps running) and the
// functions below are absent there.
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
mod park {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Condvar, Mutex,
    };
    use std::time::{Duration, Instant};

    /// The fast path [`super::checkpoint`] reads: one `Acquire` load.
    pub(super) static REQUESTED: AtomicBool = AtomicBool::new(false);
    /// Threads parked right now.
    static PARKED: AtomicUsize = AtomicUsize::new(0);
    static CV: Condvar = Condvar::new();
    static STATE: Mutex<State> = Mutex::new(State {
        paused: false,
        requested_at: None,
        first_park: None,
        accumulated: Duration::ZERO,
        latency: None,
        pauses: 0,
        parks: 0,
    });

    struct State {
        /// The flag, under the lock (the atomic is its shadow for the fast path).
        paused: bool,
        /// When the current pause was requested.
        requested_at: Option<Instant>,
        /// When the first thread parked for the current pause; `None` until one does.
        first_park: Option<Instant>,
        /// Parked time of the pauses already released.
        accumulated: Duration,
        /// Request → first park of the last pause that parked.
        latency: Option<Duration>,
        /// Pauses requested, and pauses that actually parked a thread.
        pauses: u64,
        parks: u64,
    }

    fn state() -> std::sync::MutexGuard<'static, State> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The park itself, from [`super::checkpoint`] on the thread that hit it.
    pub(super) fn park() {
        let mut s = state();
        if !s.paused {
            return;
        }
        let now = Instant::now();
        if s.first_park.is_none() {
            s.first_park = Some(now);
            s.latency = s.requested_at.map(|r| now.saturating_duration_since(r));
            s.parks += 1;
            // The proof is stopped from here: the snapshot's state, its
            // clock and the PAUSED event.
            crate::progress::paused();
        }
        PARKED.fetch_add(1, Ordering::AcqRel);
        while s.paused && !super::cancelled() {
            s = CV
                .wait_timeout(s, Duration::from_millis(50))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        PARKED.fetch_sub(1, Ordering::AcqRel);
        drop(s);
        if super::cancelled() {
            std::panic::resume_unwind(Box::new(super::Cancelled));
        }
    }

    pub(super) fn pause() -> bool {
        let mut s = state();
        if s.paused {
            return false;
        }
        s.paused = true;
        s.requested_at = Some(Instant::now());
        s.first_park = None;
        s.pauses += 1;
        REQUESTED.store(true, Ordering::Release);
        true
    }

    pub(super) fn resume() -> bool {
        let mut s = state();
        if !s.paused {
            return false;
        }
        s.paused = false;
        REQUESTED.store(false, Ordering::Release);
        let parked = s.first_park.take();
        if let Some(t) = parked {
            s.accumulated += t.elapsed();
        }
        s.requested_at = None;
        CV.notify_all();
        drop(s);
        if parked.is_some() {
            crate::progress::resumed();
        }
        true
    }

    pub(super) fn wake() {
        // Taking the lock orders the wake after a park's own check of the
        // token, so a thread between the check and the wait is not missed.
        let _s = state();
        CV.notify_all();
    }

    pub(super) fn reset() {
        let mut s = state();
        s.paused = false;
        REQUESTED.store(false, Ordering::Release);
        s.requested_at = None;
        s.first_park = None;
        s.accumulated = Duration::ZERO;
        s.latency = None;
        s.pauses = 0;
        s.parks = 0;
        CV.notify_all();
    }

    pub(super) fn is_paused() -> bool {
        REQUESTED.load(Ordering::Acquire)
    }

    pub(super) fn parked() -> usize {
        PARKED.load(Ordering::Acquire)
    }

    pub(super) fn paused_ms() -> u64 {
        let s = state();
        let live = s
            .first_park
            .filter(|_| s.paused)
            .map(|t| t.elapsed())
            .unwrap_or(Duration::ZERO);
        (s.accumulated + live).as_millis() as u64
    }

    pub(super) fn latency_ms() -> Option<u64> {
        state().latency.map(|d| d.as_millis() as u64)
    }

    pub(super) fn counts() -> (u64, u64) {
        let s = state();
        (s.pauses, s.parks)
    }
}

/// Ask the running job to park at its next [`checkpoint`]. Every
/// thread that reaches one waits until [`resume`]; a thread inside a block
/// or an MSM finishes it first (the request → park latency the rig
/// reports). Returns `true` when the job was not paused before; a second
/// call is a no-op. Does not touch the process's memory — the tier and the
/// blocks stay where they are. Natively only.
#[cfg(not(target_arch = "wasm32"))]
pub fn pause() -> bool {
    park::pause()
}

/// Release the parked threads. Returns `true` when a pause was pending
/// (parked or not yet parked); a call while running is a no-op.
#[cfg(not(target_arch = "wasm32"))]
pub fn resume() -> bool {
    park::resume()
}

/// Wake the parked threads without resuming: each re-reads the cancel
/// token and unwinds `Cancelled` if it is set, else parks again. The
/// runtime's `pnp_cancel` calls this after setting the token, so a cancel
/// while paused returns as fast as one while running.
#[cfg(not(target_arch = "wasm32"))]
pub fn wake_parked() {
    park::wake()
}

/// Clear the pause state at a job boundary: the flag, the clocks, the
/// counters. The host calls it as a job starts and as it ends (under the
/// lock that publishes the active job), so a pause can only ever apply to
/// the job it was asked of.
#[cfg(not(target_arch = "wasm32"))]
pub fn reset_pause() {
    park::reset()
}

/// A pause is requested (parked or about to be).
#[cfg(not(target_arch = "wasm32"))]
pub fn is_paused() -> bool {
    park::is_paused()
}

/// Threads parked at a checkpoint right now.
#[cfg(not(target_arch = "wasm32"))]
pub fn parked_threads() -> usize {
    park::parked()
}

/// Milliseconds the current (or last, until [`reset_pause`]) job spent
/// parked: from the first thread's park to the resume, summed over its
/// pauses, the pause in progress included. What `PnpPagedStats.ms_paused`
/// reports and what `prove_ms` leaves out.
#[cfg(not(target_arch = "wasm32"))]
pub fn paused_ms() -> u64 {
    park::paused_ms()
}

/// Request → first park of the last pause that parked a thread, in
/// milliseconds; `None` when no pause has parked one yet.
#[cfg(not(target_arch = "wasm32"))]
pub fn pause_latency_ms() -> Option<u64> {
    park::latency_ms()
}

/// `(pauses requested, pauses that parked a thread)` since the last reset.
#[cfg(not(target_arch = "wasm32"))]
pub fn pause_counts() -> (u64, u64) {
    park::counts()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod pause_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    // The pause state is process-wide; every test in this file that runs
    // work under an `Executor` takes turns on it (`tests` below too): a
    // checkpoint reached by another test's worker while a pause is
    // requested here would park that worker and be counted by
    // `parked_threads`.
    pub(super) static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A worker that checkpoints in a loop is parked by `pause`, released
    /// by `resume`, and the parked time is what `paused_ms` reports — from
    /// the park (not the request) to the release.
    #[test]
    fn pause_parks_at_the_checkpoint_and_resume_releases_with_the_time_accounted() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_pause();
        let e = Executor::new(2, crate::pool::PowerMode::Balanced).unwrap();
        let token = CancelToken::default();
        let ticks = std::sync::Arc::new(AtomicUsize::new(0));
        let t = ticks.clone();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                e.run(&token, || {
                    let start = Instant::now();
                    while start.elapsed() < Duration::from_millis(1500) {
                        checkpoint();
                        t.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                })
            });
            while ticks.load(Ordering::Relaxed) < 20 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(pause(), "the first request pauses");
            assert!(!pause(), "the second is a no-op");
            assert!(is_paused());
            let asked = Instant::now();
            while parked_threads() == 0 {
                assert!(
                    asked.elapsed() < Duration::from_secs(5),
                    "the worker never parked"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let before = ticks.load(Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(
                ticks.load(Ordering::Relaxed),
                before,
                "no progress while parked"
            );
            assert!(
                paused_ms() >= 190,
                "the pause in progress is counted: {}",
                paused_ms()
            );
            assert!(
                pause_latency_ms().is_some_and(|l| l < 100),
                "request → park was short: {:?}",
                pause_latency_ms()
            );
            assert!(resume(), "a pending pause was released");
            assert!(!resume(), "a second resume is a no-op");
            assert!(!is_paused());
            let released = Instant::now();
            while ticks.load(Ordering::Relaxed) == before {
                assert!(
                    released.elapsed() < Duration::from_secs(5),
                    "the worker never woke"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(parked_threads(), 0);
            worker.join().unwrap();
        });
        let paused = paused_ms();
        assert!(
            (200..400).contains(&paused),
            "paused_ms is the parked span: {paused}"
        );
        assert_eq!(pause_counts(), (1, 1));
        // The proof's own progress clock saw the same pause.
        reset_pause();
        assert_eq!(paused_ms(), 0);
    }

    /// A cancel while parked wakes the park and unwinds `Cancelled` from
    /// the checkpoint — through `wake_parked` at once, and through the
    /// park's own re-check within its timeout when nobody wakes it.
    #[test]
    fn cancel_while_paused_wakes_the_park_and_unwinds() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        for wake in [true, false] {
            reset_pause();
            let e = Executor::new(2, crate::pool::PowerMode::Balanced).unwrap();
            let token = CancelToken::default();
            let outcome = std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        e.run(&token, || loop {
                            checkpoint();
                            std::thread::sleep(Duration::from_millis(1));
                        })
                    }))
                });
                std::thread::sleep(Duration::from_millis(20));
                assert!(pause());
                let asked = Instant::now();
                while parked_threads() == 0 {
                    assert!(
                        asked.elapsed() < Duration::from_secs(5),
                        "the worker never parked"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                let cancelled_at = Instant::now();
                token.cancel();
                if wake {
                    wake_parked();
                }
                let outcome = worker.join().unwrap();
                let latency = cancelled_at.elapsed();
                assert!(
                    latency < Duration::from_millis(if wake { 100 } else { 500 }),
                    "cancel → return {latency:?} (wake {wake})"
                );
                outcome
            });
            assert!(outcome.unwrap_err().is::<Cancelled>());
            assert_eq!(parked_threads(), 0);
            assert!(
                is_paused(),
                "the flag is the host's to clear at the job boundary"
            );
            reset_pause();
            assert!(!is_paused());
        }
    }

    /// Several threads park for one pause; one pause, one park counted;
    /// all released together.
    #[test]
    fn every_thread_that_reaches_the_checkpoint_parks_and_all_are_released() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_pause();
        let e = Executor::new(4, crate::pool::PowerMode::Balanced).unwrap();
        let token = CancelToken::default();
        let done = std::sync::Arc::new(AtomicUsize::new(0));
        let d = done.clone();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                e.run(&token, || {
                    use rayon::prelude::*;
                    (0..4).into_par_iter().for_each(|_| {
                        let start = Instant::now();
                        while start.elapsed() < Duration::from_millis(600) {
                            checkpoint();
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        d.fetch_add(1, Ordering::Relaxed);
                    });
                })
            });
            std::thread::sleep(Duration::from_millis(30));
            assert!(pause());
            let asked = Instant::now();
            while parked_threads() < 4 {
                assert!(
                    asked.elapsed() < Duration::from_secs(5),
                    "only {} of 4 parked",
                    parked_threads()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(done.load(Ordering::Relaxed), 0);
            assert!(resume());
            worker.join().unwrap();
        });
        assert_eq!(done.load(Ordering::Relaxed), 4);
        assert_eq!(pause_counts(), (1, 1));
        assert!(paused_ms() >= 100);
        reset_pause();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rayon::prelude::*;

    #[test]
    fn context_reaches_parallel_stages_and_does_not_leak_between_jobs() {
        let _s = super::pause_tests::SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let e = Executor::new(2, crate::pool::PowerMode::Balanced).unwrap();
        let token = CancelToken::default();
        e.run(&token, || {
            (0..100).into_par_iter().for_each(|_| {
                assert_eq!(thread_limit(), Some(2));
                assert_eq!(crate::CpuBackend::default().effective_cap(), Some(2));
            })
        });
        token.cancel();
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.run(&token, || panic!("must not start"))
        }))
        .unwrap_err();
        assert!(err.is::<Cancelled>());
        assert_eq!(e.run(&CancelToken::default(), || 7), 7);
        assert!(!cancelled());
        assert_eq!(thread_limit(), None);
    }

    #[test]
    fn cancellation_reaches_running_parallel_work() {
        let _s = super::pause_tests::SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let e = Executor::new(2, crate::pool::PowerMode::Balanced).unwrap();
        let token = CancelToken::default();
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.run(&token, || {
                token.cancel();
                (0..8).into_par_iter().for_each(|_| checkpoint());
            })
        }))
        .unwrap_err();
        assert!(err.is::<Cancelled>());
        assert_eq!(e.run(&CancelToken::default(), thread_limit), Some(2));
    }
}
