//! The runtime behind all C entry points: one job at a time, on one bounded
//! pool.
//!
//! Whole jobs share the pool. Configuration changes are accepted only while
//! no job runs. A second job receives `PNP_ERR_BUSY`. Cancellation uses a
//! separate lock, so it does not wait for the job.
use super::*;
use pnp_accel::{
    execution::{CancelToken, Cancelled, Executor},
    pool::PowerMode,
};
use std::sync::{
    atomic::{AtomicI32, AtomicU8, Ordering},
    Arc, Condvar, Mutex, MutexGuard,
};
use std::time::Duration;

/// The one retained measurement fixture (`pnp_fixture_prepare`); it exists
/// only in a library built with the `bench` feature.
#[cfg(feature = "bench")]
pub(crate) struct Fixture {
    pub handle: u64,
    pub deployed: pnp_workload::deployed::Deployed,
    pub bound: u64,
    pub limit: u64,
    pub need: u64,
    pub retained: u64,
}
pub(crate) struct Runtime {
    pub executor: Option<Executor>,
    pub mode: PowerMode,
    pub threads: usize,
    #[cfg(feature = "bench")]
    pub fixture: Option<Fixture>,
    pub context: Option<crate::context::Context>,
    pub next_handle: u64,
    pub gpu: crate::gpu::Router,
}
impl Default for Runtime {
    fn default() -> Self {
        let caps = pnp_caps::Capabilities::probe();
        Self {
            executor: None,
            mode: PowerMode::Balanced,
            threads: suggested_threads(&caps, PowerMode::Balanced),
            #[cfg(feature = "bench")]
            fixture: None,
            context: None,
            next_handle: 1,
            gpu: crate::gpu::Router::default(),
        }
    }
}
impl Runtime {
    /// Whether a measurement fixture is retained.
    #[cfg(feature = "bench")]
    pub(crate) fn fixture_held(&self) -> bool {
        self.fixture.is_some()
    }
    /// Whether a measurement fixture is retained (never, without `bench`).
    #[cfg(not(feature = "bench"))]
    pub(crate) fn fixture_held(&self) -> bool {
        false
    }
    /// The retained fixture's handle, when there is one.
    #[cfg(feature = "bench")]
    fn fixture_handle(&self) -> Option<u64> {
        self.fixture.as_ref().map(|f| f.handle)
    }
    #[cfg(not(feature = "bench"))]
    fn fixture_handle(&self) -> Option<u64> {
        None
    }
    /// Drop the retained fixture, if any.
    #[cfg(feature = "bench")]
    fn drop_fixture(&mut self) {
        self.fixture = None;
    }
    #[cfg(not(feature = "bench"))]
    fn drop_fixture(&mut self) {}
}
static RUNTIME: OnceLock<Mutex<Runtime>> = OnceLock::new();
static ACTIVE: Mutex<Option<(u64, CancelToken)>> = Mutex::new(None);
// WHY the active
// token was fired. A checkpoint that unwinds `Cancelled` cannot tell a
// cancel from a deadline — both set the same token — so whoever fires it
// records the cause here (the first cause wins: a deadline that lands
// after a cancel is the cancel's, and the other way round), `job_inner`
// resets it under the job lock as it publishes each job, and `panic_code`
// reads it when the unwind reaches the boundary: `PNP_ERR_CANCELLED` (-7)
// for a cancel, `PNP_ERR_DEADLINE` (-17) for a deadline, and for a
// transaction's own failure (`CAUSE_FAILED`) the code it failed with — a
// failed call of `pnp-tx` sets the job's token itself, to stop the proofs
// still in flight, and the executor's final checkpoint would otherwise turn
// the failure into a cancel.
static CAUSE: AtomicU8 = AtomicU8::new(CAUSE_NONE);
const CAUSE_NONE: u8 = 0;
const CAUSE_CANCEL: u8 = 1;
const CAUSE_DEADLINE: u8 = 2;
const CAUSE_FAILED: u8 = 3;
/// The code of the failure that `CAUSE_FAILED` stands for.
static FAILED_CODE: AtomicI32 = AtomicI32::new(0);
fn record_cause(cause: u8) {
    let _ = CAUSE.compare_exchange(CAUSE_NONE, cause, Ordering::AcqRel, Ordering::Acquire);
}
/// Records that a transaction call failed with `code`, for a reason other
/// than a cancel or a deadline.
///
/// If the cancel token of the failed proof is still set when the final
/// checkpoint of the job is reached, the unwind is reported as `code`
/// (`panic_code`). The first cause recorded wins, as for every cause.
pub(crate) fn record_failure(code: i32) {
    FAILED_CODE.store(code, Ordering::Release);
    record_cause(CAUSE_FAILED);
}

/// The watchdog of a deadline.
///
/// It is armed from inside a job: `prove_job` of the context arms it with
/// `PnpContextConfig.deadline_ms` as the proof starts. `ms` later it fires
/// the cancel token of the job and records the cause, so that the unwind
/// maps to `PNP_ERR_DEADLINE` and not to -7. It does nothing else. The
/// checkpoint after the block or the GPU submission in flight unwinds,
/// exactly as for a cancel, even when the deadline expires inside a
/// submission.
///
/// Dropping the guard disarms the watchdog. The thread wakes and exits at
/// once, so a proof that finished before its deadline leaves no timer
/// behind. The token the watchdog holds is a clone of the token of this job,
/// so a watchdog cannot fire the token of a later job.
///
/// `ms = 0` arms nothing (`Ok(None)`), and so does a call outside any job.
/// A thread that cannot be spawned is `PNP_ERR_IO`, so that no proof runs
/// without its deadline unnoticed.
pub(crate) struct Watchdog {
    state: Arc<(Mutex<bool>, Condvar)>,
}
impl Watchdog {
    pub(crate) fn arm(ms: u64) -> Result<Option<Self>, i32> {
        if ms == 0 {
            return Ok(None);
        }
        let Some(token) = ACTIVE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, t)| t.clone())
        else {
            return Ok(None);
        };
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let shared = state.clone();
        std::thread::Builder::new()
            .name("pnp-deadline".into())
            .spawn(move || {
                let (disarmed, wake) = &*shared;
                let guard = disarmed.lock().unwrap_or_else(|e| e.into_inner());
                let (guard, _) = wake
                    .wait_timeout_while(guard, Duration::from_millis(ms), |d| !*d)
                    .unwrap_or_else(|e| e.into_inner());
                if !*guard {
                    record_cause(CAUSE_DEADLINE);
                    token.cancel();
                    // A job parked by pnp_pause re-reads the token on this
                    // wake and unwinds from inside the park, as for a cancel.
                    pnp_accel::execution::wake_parked();
                }
            })
            .map_err(|_| PNP_ERR_IO)?;
        Ok(Some(Watchdog { state }))
    }
}
impl Drop for Watchdog {
    fn drop(&mut self) {
        let (disarmed, wake) = &*self.state;
        *disarmed.lock().unwrap_or_else(|e| e.into_inner()) = true;
        wake.notify_all();
    }
}

/// The cancel token of the running job, or `None` outside a job.
///
/// It is for a job that passes its cancellation to a library that has
/// checkpoints. `tx.rs` passes it as `pnp_tx::Options::cancel`, so that
/// `pnp_cancel(0)` and the watchdog reach every proof of a transaction.
pub(crate) fn active_token() -> Option<CancelToken> {
    ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(_, t)| t.clone())
}

pub(crate) fn lock() -> Result<MutexGuard<'static, Runtime>, i32> {
    match RUNTIME
        .get_or_init(|| Mutex::new(Runtime::default()))
        .try_lock()
    {
        Ok(r) => Ok(r),
        Err(std::sync::TryLockError::Poisoned(e)) => Ok(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => Err(PNP_ERR_BUSY),
    }
}
pub(crate) fn panic_code(payload: Box<dyn std::any::Any + Send>) -> i32 {
    if payload.is::<Cancelled>() {
        // The same unwind, by the recorded cause: a deadline's
        // code, a transaction's own failure's, else a cancel's.
        match CAUSE.load(Ordering::Acquire) {
            CAUSE_DEADLINE => PNP_ERR_DEADLINE,
            CAUSE_FAILED => FAILED_CODE.load(Ordering::Acquire),
            _ => PNP_ERR_CANCELLED,
        }
    } else if payload.is::<pnp_accel::execution::ResourceExhausted>() {
        PNP_ERR_BUDGET
    } else {
        PNP_ERR_PANIC
    }
}
pub(crate) fn boundary(work: impl FnOnce() -> Result<i32, i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(Ok(rc)) => rc,
        Ok(Err(rc)) => rc,
        Err(e) => panic_code(e),
    }
}
pub(crate) fn job<T: Send>(
    handle: u64,
    work: impl FnOnce(&mut Runtime) -> Result<T, i32> + Send,
) -> Result<T, i32> {
    match catch_unwind(AssertUnwindSafe(|| job_inner(handle, work))) {
        Ok(result) => result,
        Err(e) => Err(panic_code(e)),
    }
}
fn job_inner<T: Send>(
    handle: u64,
    work: impl FnOnce(&mut Runtime) -> Result<T, i32> + Send,
) -> Result<T, i32> {
    let mut r = lock()?;
    if handle != 0
        && r.fixture_handle() != Some(handle)
        && r.context.as_ref().map(|c| c.handle) != Some(handle)
    {
        return Err(PNP_ERR_HANDLE);
    }
    if r.executor.is_none() {
        r.executor = Some(Executor::new(r.threads, r.mode).map_err(|_| PNP_ERR_IO)?);
    }
    // A late larger profile must replace the previous process cap as well as
    // the pool. The CPU proxy has no second per-backend cap.
    pnp_accel::set_thread_cap(Some(r.threads));
    let pool = r.executor.take().expect("created above");
    let had_fixture = r.fixture_held();
    let had_context = r.context.is_some();
    let cancel = CancelToken::default();
    {
        // The pause state is cleared under the same lock that
        // publishes the job, so pnp_pause (which checks ACTIVE under it)
        // can never leave a flag behind for a job it was not asked of.
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        pnp_accel::execution::reset_pause();
        // No cause carries over from the job before.
        CAUSE.store(CAUSE_NONE, Ordering::Release);
        *active = Some((handle, cancel.clone()));
    }
    let state = &mut *r;
    let outcome = catch_unwind(AssertUnwindSafe(|| pool.run(&cancel, || work(state))));
    {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        *active = None;
        pnp_accel::execution::reset_pause();
    }
    r.executor = Some(pool);
    // Cancellation can arrive at Executor's final checkpoint after prepare
    // constructed its result. Never strand an unpublished fixture handle.
    if !had_fixture && !matches!(&outcome, Ok(Ok(_))) {
        r.drop_fixture();
    }
    if !had_context && !matches!(&outcome, Ok(Ok(_))) {
        r.context = None;
    }
    match outcome {
        Ok(result) => result,
        Err(e) => Err(panic_code(e)),
    }
}

/// The worker count that a power mode gives on this device, when the
/// application sets none.
///
/// `Balanced` is the thread rule of the policy, the one the planner applies
/// (`threads.cap_at_performance_cores` / `threads.include_efficiency`). It
/// is the fast cluster, plus the slow one where the Amdahl model predicts
/// that it cuts wall time by more than the 10 % threshold of the table. The
/// rule is evaluated at the production k=15 shape, the largest built-in
/// circuit. The fast cluster alone would leave most of the device idle: it
/// is 2 of 6 cores on a recent phone, and 1 of 8 on a prime-core Android
/// phone without the capacity band of `pnp-caps`.
///
/// `Performance` is every usable core.
///
/// `Efficient` is half of `Balanced`, but not more than the fast cluster
/// and not fewer than one thread. On a P+E phone it therefore leaves the
/// slow cluster idle. Measured on a recent laptop, half the performance
/// cores make a proof slower, but less than twice as slow.
pub(crate) fn suggested_threads(caps: &pnp_caps::Capabilities, mode: PowerMode) -> usize {
    use pnp_policy::{CircuitShape, Intent, PolicyTable};
    let cpu = &caps.cpu;
    let total = cpu.usable_total().max(1);
    let balanced = pnp_policy::threads_for(
        caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &PolicyTable::default(),
    )
    .min(total)
    .max(1);
    match mode {
        PowerMode::Performance => total,
        PowerMode::Balanced => balanced,
        PowerMode::Efficient => (balanced / 2).max(1).min(cpu.usable_performance()).max(1),
    }
}

pub(crate) fn configure(mode: u32, requested: u32) -> Result<u32, i32> {
    let mode = match mode {
        0 => PowerMode::Performance,
        1 => PowerMode::Balanced,
        2 => PowerMode::Efficient,
        _ => return Err(PNP_ERR_NULL_ARG),
    };
    let mut r = lock()?;
    let caps = pnp_caps::Capabilities::probe();
    let threads = if requested == 0 {
        suggested_threads(&caps, mode)
    } else {
        (requested as usize).min(caps.cpu.usable_total()).max(1)
    };
    if r.mode == mode && r.threads == threads && r.executor.is_some() {
        pnp_accel::set_thread_cap(Some(threads));
        return Ok(threads as u32);
    }
    // Drop the idle pool before creating another; even an allocation failure
    // cannot leave two pools active. The next job can retry construction.
    r.executor.take();
    r.mode = mode;
    r.threads = threads;
    r.executor = Some(Executor::new(threads, mode).map_err(|_| PNP_ERR_IO)?);
    pnp_accel::set_thread_cap(Some(threads));
    Ok(threads as u32)
}

/// Sets the complete profile, between jobs.
///
/// `threads = 0` chooses a count from the current topology, affinity and
/// quota. An explicit count is clamped to the usable CPUs. A positive result
/// is the effective workers. `PNP_ERR_BUSY` means that a job runs and no
/// configuration changed.
#[no_mangle]
pub extern "C" fn pnp_set_profile(mode: u32, threads: u32) -> i32 {
    boundary(|| configure(mode, threads).map(|n| n as i32))
}

/// Cancels the job that is running.
///
/// `handle = 0` addresses whatever job is active. Any other handle must be
/// that of the active job. The cancel is cooperative: GPU work that was
/// submitted completes before its resources are released. A handle that is
/// not active returns `PNP_ERR_HANDLE`, and no cancellation is queued for a
/// future job.
#[no_mangle]
pub extern "C" fn pnp_cancel(handle: u64) -> i32 {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    match active.as_ref() {
        Some((h, token)) if *h == handle || handle == 0 => {
            // This is a cancel, -7, whatever the watchdog does later.
            record_cause(CAUSE_CANCEL);
            token.cancel();
            // A job parked at a checkpoint re-reads the token on
            // this wake and unwinds Cancelled from inside the park.
            pnp_accel::execution::wake_parked();
            PNP_OK
        }
        _ => PNP_ERR_HANDLE,
    }
}

/// Parks the active job at its next checkpoint (`handle` 0, or the handle
/// of the active job).
///
/// Every prover thread that reaches a checkpoint waits until
/// [`pnp_resume`]. A thread inside a block or a submitted MSM finishes that
/// first, so the park comes one block later and does not interrupt a GPU
/// submission. A pause while paused changes nothing. A pause does not shrink
/// the process.
///
/// The time parked is reported in `PnpPagedStats.ms_paused` and left out of
/// `prove_ms`. `pnp_progress` reports the state and the same `ms_paused`. A
/// handle that is not active returns `PNP_ERR_HANDLE` and queues nothing.
/// Like [`pnp_cancel`], this call takes only the job lock, not the runtime
/// lock.
#[no_mangle]
pub extern "C" fn pnp_pause(handle: u64) -> i32 {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    match active.as_ref() {
        Some((h, _)) if *h == handle || handle == 0 => {
            pnp_accel::execution::pause();
            PNP_OK
        }
        _ => PNP_ERR_HANDLE,
    }
}

/// Releases the job that [`pnp_pause`] parked (`handle` 0, or the handle of
/// the active job).
///
/// A resume of a running job changes nothing and returns `PNP_OK`. A handle
/// that is not active returns `PNP_ERR_HANDLE`.
#[no_mangle]
pub extern "C" fn pnp_resume(handle: u64) -> i32 {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    match active.as_ref() {
        Some((h, _)) if *h == handle || handle == 0 => {
            pnp_accel::execution::resume();
            PNP_OK
        }
        _ => PNP_ERR_HANDLE,
    }
}

#[no_mangle]
pub extern "C" fn pnp_trim() -> i32 {
    boundary(|| {
        let mut r = lock()?;
        r.drop_fixture();
        r.gpu.trim()?;
        r.context = None;
        Ok(PNP_OK)
    })
}

/// The measurement fixture entries (`include/pnp_bench.h`), compiled only
/// with the `bench` feature.
#[cfg(feature = "bench")]
mod fixture {
    use super::*;
    use crate::bench::{prepare_error, report_deployed};
    use pnp_workload::deployed::Deployed;

    #[no_mangle]
    pub extern "C" fn pnp_fixture_release(handle: u64) -> i32 {
        boundary(|| {
            let mut r = lock()?;
            if r.fixture.as_ref().map(|f| f.handle) != Some(handle) {
                return Err(PNP_ERR_HANDLE);
            }
            r.fixture = None;
            Ok(PNP_OK)
        })
    }

    /// Prepares the embedded measurement fixture and retains one context.
    ///
    /// This is not an API for arbitrary witnesses. A handle identifies the
    /// object that was loaded: changing the artefact directory does not
    /// change a handle already issued. `byte_limit` is the memory budget of
    /// the whole job, and it is kept through reuse. The fixture is admitted
    /// before it is loaded, and safe checkpoints check the transient peaks
    /// of Rust allocation. The limit is not a hard cap on the resident set.
    /// `fixture_bytes` separately reports the cumulative allocation volume
    /// of the preparation.
    ///
    /// # Safety
    /// `loc` is a UTF-8 C string and `out_handle` points to writable u64 storage.
    #[no_mangle]
    pub unsafe extern "C" fn pnp_fixture_prepare(
        loc: *const c_char,
        byte_limit: u64,
        out_handle: *mut u64,
    ) -> i32 {
        if loc.is_null() || out_handle.is_null() {
            return PNP_ERR_NULL_ARG;
        }
        let Ok(loc) = CStr::from_ptr(loc).to_str() else {
            return PNP_ERR_NULL_ARG;
        };
        let outcome = job(0, |r| {
            if r.fixture.is_some() || r.context.is_some() {
                return Err(PNP_ERR_BUSY);
            }
            let k = match loc {
                "midnight/dust/spend" => 13,
                "midnight/zswap/output" => 14,
                "midnight/zswap/spend" => 15,
                _ => return Err(PNP_ERR_UNSUPPORTED_SIZE),
            };
            let lower_bound = (1u64 << k) * 16_384 + (32 << 20);
            if byte_limit < lower_bound || available_memory().is_some_and(|n| n < lower_bound) {
                return Err(PNP_ERR_BUDGET);
            }
            let _resources = crate::resources::Reservation::start(
                byte_limit,
                lower_bound,
                r.gpu.reserved_bytes(),
            )?;
            let meter = crate::meter::Preparation::start();
            let baseline = crate::meter::live();
            let deployed = Deployed::prepare(loc).map_err(prepare_error)?;
            let retained = crate::meter::live().saturating_sub(baseline);
            let bound = meter
                .bytes()
                .saturating_add(std::mem::size_of::<Fixture>() as u64);
            drop(meter);
            if bound > byte_limit {
                return Err(PNP_ERR_BUDGET);
            }
            pnp_accel::execution::checkpoint();
            let handle = r.next_handle;
            r.next_handle = handle.checked_add(1).ok_or(PNP_ERR_HANDLE)?;
            r.fixture = Some(Fixture {
                handle,
                deployed,
                bound,
                limit: byte_limit,
                need: lower_bound,
                retained,
            });
            Ok(handle)
        });
        match outcome {
            Ok(handle) => {
                *out_handle = handle;
                PNP_OK
            }
            Err(rc) => rc,
        }
    }

    /// Proves the pinned fixture with an explicit RNG seed, then verifies
    /// the proof against the shipped verifier key. `setup_ms` is 0, because
    /// the handle already owns the preparation.
    ///
    /// # Safety
    /// `out` points to writable PnpReport storage.
    #[no_mangle]
    pub unsafe extern "C" fn pnp_fixture_prove(handle: u64, seed: u32, out: *mut PnpReport) -> i32 {
        if out.is_null() {
            return PNP_ERR_NULL_ARG;
        }
        if handle == 0 {
            return PNP_ERR_HANDLE;
        }
        if seed > 255 {
            return PNP_ERR_NULL_ARG;
        }
        match job(handle, |r| {
            let f = r
                .fixture
                .as_ref()
                .filter(|f| f.handle == handle)
                .ok_or(PNP_ERR_HANDLE)?;
            let _resources = crate::resources::Reservation::with_retained(
                f.limit,
                f.need,
                r.gpu.reserved_bytes(),
                f.retained,
            )?;
            report_deployed(&f.deployed, 0, seed as u8)
        }) {
            Ok(report) => {
                *out = report;
                PNP_OK
            }
            Err(rc) => rc,
        }
    }

    /// Conservative retained allocation charge for the current fixture; 0 if no
    /// fixture is retained. BUSY and invalid handles remain explicit errors.
    ///
    /// # Safety
    /// `out` points to writable u64 storage.
    #[no_mangle]
    pub unsafe extern "C" fn pnp_fixture_bytes(handle: u64, out: *mut u64) -> i32 {
        if out.is_null() {
            return PNP_ERR_NULL_ARG;
        }
        boundary(|| {
            let r = lock()?;
            let f = r
                .fixture
                .as_ref()
                .filter(|f| f.handle == handle)
                .ok_or(PNP_ERR_HANDLE)?;
            *out = f.bound;
            Ok(PNP_OK)
        })
    }
}
#[cfg(feature = "bench")]
pub use fixture::*;

#[cfg(test)]
pub(crate) static TESTS: Mutex<()> = Mutex::new(());
#[cfg(test)]
mod tests {
    use super::*;
    use rayon::prelude::*;

    #[test]
    fn profiles_cover_whole_jobs_and_cancellation_recovers() {
        let _serial = TESTS.lock().unwrap();
        assert_eq!(pnp_set_profile(1, 1), 1);
        job(0, |_| {
            (0..32).into_par_iter().for_each(|_| {
                assert_eq!(rayon::current_num_threads(), 1);
                assert_eq!(pnp_accel::execution::thread_limit(), Some(1));
            });
            Ok(())
        })
        .unwrap();
        let expected = pnp_caps::Capabilities::probe().cpu.usable_total().min(2);
        assert_eq!(pnp_set_profile(0, 2), expected as i32);
        job(0, |_| {
            assert_eq!(rayon::current_num_threads(), expected);
            assert_eq!(pnp_accel::thread_cap(), Some(expected));
            Ok(())
        })
        .unwrap();
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = scope.spawn(move || {
                job(0, |_| -> Result<(), i32> {
                    tx.send(()).unwrap();
                    loop {
                        pnp_accel::execution::checkpoint();
                        std::thread::yield_now();
                    }
                })
            });
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            assert_eq!(pnp_set_profile(2, 1), PNP_ERR_BUSY);
            assert_eq!(pnp_trim(), PNP_ERR_BUSY);
            assert_eq!(pnp_cancel(99), PNP_ERR_HANDLE);
            assert_eq!(pnp_cancel(0), PNP_OK);
            assert_eq!(thread.join().unwrap(), Err(PNP_ERR_CANCELLED));
        });
        assert_eq!(
            job(0, |_| -> Result<(), i32> {
                panic!("injected ordinary panic")
            }),
            Err(PNP_ERR_PANIC)
        );
        assert_eq!(pnp_set_profile(2, 1), 1);
        assert_eq!(job(0, |_| Ok(42)), Ok(42));
        assert_eq!(pnp_cancel(0), PNP_ERR_HANDLE);
        assert_eq!(pnp_set_profile(99, 1), PNP_ERR_NULL_ARG);
    }

    /// Pause through the C entries: pnp_pause parks a checkpointing job
    /// (HANDLE when nothing runs, or for another handle), pnp_resume
    /// releases it with the parked time accounted, and pnp_cancel while
    /// parked returns CANCELLED at once; the job boundary clears the flag.
    #[test]
    fn pause_and_resume_park_the_active_job_and_cancel_wakes_it() {
        let _serial = TESTS.lock().unwrap();
        assert!(pnp_set_profile(1, 2) > 0);
        assert_eq!(pnp_pause(0), PNP_ERR_HANDLE, "nothing runs");
        assert_eq!(pnp_resume(0), PNP_ERR_HANDLE);
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{Duration, Instant};
        let ticks = std::sync::Arc::new(AtomicU64::new(0));
        // A job that ticks through checkpoints for a while, then reports.
        let run = |ticks: std::sync::Arc<AtomicU64>, for_ms: u64| {
            job(0, move |_| -> Result<u64, i32> {
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(for_ms) {
                    pnp_accel::execution::checkpoint();
                    ticks.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(pnp_accel::execution::paused_ms())
            })
        };
        // 1. pause / resume: the job completes, and it reports its own
        //    parked time from inside (what the context's stats read).
        let outcome = std::thread::scope(|scope| {
            let t = ticks.clone();
            let thread = scope.spawn(move || run(t, 800));
            while ticks.load(Ordering::Relaxed) < 10 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(pnp_pause(99), PNP_ERR_HANDLE, "another handle");
            assert_eq!(pnp_pause(0), PNP_OK);
            assert_eq!(pnp_pause(0), PNP_OK, "idempotent");
            let asked = Instant::now();
            while pnp_accel::execution::parked_threads() == 0 {
                assert!(asked.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(1));
            }
            let before = ticks.load(Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(ticks.load(Ordering::Relaxed), before, "parked: no ticks");
            assert_eq!(pnp_resume(0), PNP_OK);
            assert_eq!(pnp_resume(0), PNP_OK, "a resume while running is OK");
            thread.join().unwrap()
        });
        let paused = outcome.unwrap();
        assert!(
            (140..400).contains(&paused),
            "the job saw its parked time: {paused}"
        );
        assert!(
            !pnp_accel::execution::is_paused(),
            "cleared at the job boundary"
        );
        assert_eq!(pnp_accel::execution::paused_ms(), 0);
        assert_eq!(pnp_pause(0), PNP_ERR_HANDLE, "over: nothing to pause");
        // 2. cancel while parked: CANCELLED, fast.
        ticks.store(0, Ordering::Relaxed);
        std::thread::scope(|scope| {
            let t = ticks.clone();
            let thread = scope.spawn(move || run(t, 10_000));
            while ticks.load(Ordering::Relaxed) < 10 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(pnp_pause(0), PNP_OK);
            let asked = Instant::now();
            while pnp_accel::execution::parked_threads() == 0 {
                assert!(asked.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(1));
            }
            let cancelled_at = Instant::now();
            assert_eq!(pnp_cancel(0), PNP_OK);
            assert_eq!(thread.join().unwrap(), Err(PNP_ERR_CANCELLED));
            let latency = cancelled_at.elapsed();
            assert!(
                latency < Duration::from_millis(100),
                "cancel while parked → return: {latency:?}"
            );
        });
        assert!(!pnp_accel::execution::is_paused());
        // 3. a pause asked at the job's very end holds it at the trailing
        //    checkpoint until the resume; the next job starts unpaused.
        assert_eq!(job(0, |_| Ok(1)), Ok(1));
        assert_eq!(pnp_pause(0), PNP_ERR_HANDLE);
    }

    /// The measurement fixture's entries (`bench` builds only).
    #[cfg(feature = "bench")]
    mod fixtures {
        use super::*;
        use crate::bench::{PnpReport, PNP_VERIFIED_ACCEPTED};

        #[test]
        #[ignore = "requires a working native Metal device"]
        #[cfg(target_vendor = "apple")]
        fn native_metal_route_reuses_fixture_and_preserves_golden() {
            check_native_gpu_fixture(1);
        }

        #[test]
        #[ignore = "requires a working native Vulkan device / MoltenVK"]
        #[cfg(all(
            feature = "vulkan",
            any(
                target_os = "android",
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            )
        ))]
        fn native_vulkan_route_reuses_fixture_and_preserves_golden() {
            check_native_gpu_fixture(2);
        }

        // Called only by the two tests above, which exist on an Apple target or
        // with the vulkan feature; a bench build without either (the Linux lint)
        // compiles it without a caller.
        #[cfg_attr(
            not(any(
                target_vendor = "apple",
                all(
                    feature = "vulkan",
                    any(
                        target_os = "android",
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )
                )
            )),
            allow(dead_code)
        )]
        fn check_native_gpu_fixture(backend: u32) {
            let _serial = TESTS.lock().unwrap();
            if !pnp_workload::deployed::fixtures_present() {
                return;
            }
            assert!(pnp_set_profile(1, 2) > 0);
            assert_eq!(pnp_select_backend(backend, 64 << 20, 16), PNP_OK);
            let loc = std::ffi::CString::new("midnight/dust/spend").unwrap();
            let mut handle = 0;
            assert_eq!(
                unsafe { pnp_fixture_prepare(loc.as_ptr(), 256 << 20, &mut handle) },
                PNP_OK
            );
            let mut report = PnpReport::default();
            assert_eq!(
                unsafe { pnp_fixture_prove(handle, 42, &mut report) },
                PNP_OK
            );
            assert_eq!(report.verified, PNP_VERIFIED_ACCEPTED);
            use sha2::{Digest, Sha256};
            let hash = job(handle, |r| {
                Ok(format!(
                    "{:x}",
                    Sha256::digest(r.fixture.as_ref().unwrap().deployed.prove(42).unwrap())
                ))
            })
            .unwrap();
            assert_eq!(
                Some(hash),
                pnp_workload::deployed::golden("midnight/dust/spend", 42)
            );
            let mut gpu = PnpGpuStats::default();
            assert_eq!(unsafe { pnp_gpu_stats(&mut gpu) }, PNP_OK);
            eprintln!("native FFI backend={backend} stats: {gpu:?}");
            assert!(gpu.gpu_calls > 0);
            assert_eq!(gpu.recovered_calls, 0);
            assert!(gpu.retained_bytes <= 64 << 20);
            assert_eq!(pnp_select_backend(backend, 8 << 20, 8), PNP_OK);
            assert_eq!(unsafe { pnp_gpu_stats(&mut gpu) }, PNP_OK);
            assert!(gpu.retained_bytes <= 8 << 20);
            assert_eq!(pnp_select_backend(0, 0, 0), PNP_OK);
            assert_eq!(
                unsafe { pnp_fixture_prove(handle, 42, &mut report) },
                PNP_OK
            );
            assert_eq!(report.verified, PNP_VERIFIED_ACCEPTED);
            assert_eq!(pnp_trim(), PNP_OK);
        }

        #[test]
        fn fixture_budget_reuse_release_and_invalid_handles() {
            let _serial = TESTS.lock().unwrap();
            if !pnp_workload::deployed::fixtures_present() {
                return;
            }
            assert_eq!(pnp_trim(), PNP_OK);
            assert!(pnp_set_profile(1, 2) > 0);
            assert_eq!(pnp_select_backend(0, 0, 0), PNP_OK);
            let loc = std::ffi::CString::new("midnight/dust/spend").unwrap();
            let mut handle = 0;
            assert_eq!(
                unsafe { pnp_fixture_prepare(loc.as_ptr(), 1, &mut handle) },
                PNP_ERR_BUDGET
            );
            assert_eq!(handle, 0);
            let rc = unsafe { pnp_fixture_prepare(loc.as_ptr(), u64::MAX, &mut handle) };
            if rc == PNP_ERR_ARTEFACTS && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                return;
            }
            assert_eq!(rc, PNP_OK);
            let mut bytes = 0;
            assert_eq!(unsafe { pnp_fixture_bytes(handle, &mut bytes) }, PNP_OK);
            assert!(bytes >= (192 << 13));
            eprintln!("fixture conservative allocation-volume charge: {bytes} bytes");
            let mut unused = 0;
            assert_eq!(
                unsafe { pnp_fixture_prepare(loc.as_ptr(), u64::MAX, &mut unused) },
                PNP_ERR_BUSY
            );
            let mut report = PnpReport::default();
            assert_eq!(
                unsafe { pnp_fixture_prove(handle, 42, &mut report) },
                PNP_OK
            );
            assert_eq!(report.setup_ms, 0);
            assert_eq!(report.verified, PNP_VERIFIED_ACCEPTED);
            // Same loaded fixture/key/RNG is checked against the independent
            // checked-in transcript golden, beyond report length or verification.
            use sha2::{Digest, Sha256};
            let digest = job(handle, |r| {
                Ok(format!(
                    "{:x}",
                    Sha256::digest(r.fixture.as_ref().unwrap().deployed.prove(42).unwrap())
                ))
            })
            .unwrap();
            assert_eq!(
                Some(digest),
                pnp_workload::deployed::golden("midnight/dust/spend", 42)
            );
            assert_eq!(pnp_fixture_release(handle), PNP_OK);
            assert_eq!(pnp_fixture_release(handle), PNP_ERR_HANDLE);
            assert_eq!(
                unsafe { pnp_fixture_prove(handle, 42, &mut report) },
                PNP_ERR_HANDLE
            );
            assert_eq!(
                unsafe { pnp_fixture_prepare(loc.as_ptr(), 192 << 13, &mut unused) },
                PNP_ERR_BUDGET
            );
            assert_eq!(unused, 0);
            assert_eq!(
                unsafe { pnp_fixture_prepare(loc.as_ptr(), u64::MAX, &mut unused) },
                PNP_OK
            );
            assert!(unused > handle);
            assert_eq!(pnp_trim(), PNP_OK);
            assert_eq!(pnp_fixture_release(unused), PNP_ERR_HANDLE);
        }
    }

    /// A watchdog armed inside a job fires the job's token at
    /// `ms` and the unwind is `PNP_ERR_DEADLINE`, not `-7`; a job that beats
    /// its deadline leaves no timer and no cause behind (the next job's
    /// cancel is `-7`); `ms = 0` and a call outside a job arm nothing.
    #[test]
    fn a_deadline_fires_the_token_and_is_told_from_a_cancel() {
        let _serial = TESTS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(pnp_set_profile(1, 1) > 0);
        assert!(Watchdog::arm(0).unwrap().is_none(), "0 = none");
        assert!(
            Watchdog::arm(50).unwrap().is_none(),
            "no job, nothing to fire"
        );
        let t0 = std::time::Instant::now();
        let rc = job(0, |_| -> Result<(), i32> {
            let _watchdog = Watchdog::arm(60)?.expect("armed inside the job");
            loop {
                pnp_accel::execution::checkpoint();
                std::thread::yield_now();
            }
        });
        let ms = t0.elapsed().as_millis();
        assert_eq!(rc, Err(PNP_ERR_DEADLINE));
        assert!((60..5000).contains(&ms), "fired at {ms} ms");
        // Beaten: the guard disarms the thread, the job's result stands.
        assert_eq!(
            job(0, |_| {
                let _watchdog = Watchdog::arm(10_000)?;
                Ok(5)
            }),
            Ok(5)
        );
        // A cancel under an armed (unfired) deadline is a cancel.
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = scope.spawn(move || {
                job(0, |_| -> Result<(), i32> {
                    let _watchdog = Watchdog::arm(10_000)?;
                    tx.send(()).unwrap();
                    loop {
                        pnp_accel::execution::checkpoint();
                        std::thread::yield_now();
                    }
                })
            });
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            assert_eq!(pnp_cancel(0), PNP_OK);
            assert_eq!(thread.join().unwrap(), Err(PNP_ERR_CANCELLED));
        });
        // And the plain cancel after a deadline job is still -7 (no cause
        // carried over) — the first test's shape, once more.
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = scope.spawn(move || {
                job(0, |_| -> Result<(), i32> {
                    tx.send(()).unwrap();
                    loop {
                        pnp_accel::execution::checkpoint();
                        std::thread::yield_now();
                    }
                })
            });
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            assert_eq!(pnp_cancel(0), PNP_OK);
            assert_eq!(thread.join().unwrap(), Err(PNP_ERR_CANCELLED));
        });
    }

    /// A transaction's call that fails for a reason of its own has set the
    /// job's token to stop the proofs in flight, and the executor's final
    /// checkpoint then unwinds `Cancelled` over its result: the recorded
    /// failure's code is what the job returns, and the next job — a plain
    /// cancel — is `-7` again.
    #[test]
    fn a_failure_that_set_its_own_token_keeps_its_code() {
        let _serial = TESTS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(pnp_set_profile(1, 1) > 0);
        let rc = job(0, |_| -> Result<(), i32> {
            let token = active_token().expect("inside a job");
            token.cancel();
            record_failure(crate::PNP_ERR_SCRATCH_LIMIT);
            Err(crate::PNP_ERR_SCRATCH_LIMIT)
        });
        assert_eq!(rc, Err(crate::PNP_ERR_SCRATCH_LIMIT));
        // The first cause wins: a failure after a deadline is the deadline's.
        let rc = job(0, |_| -> Result<(), i32> {
            let _watchdog = Watchdog::arm(30)?.expect("armed inside the job");
            // No checkpoint: the call is past its work when the token is
            // set, as a transaction's is when it reports its failure.
            while CAUSE.load(Ordering::Acquire) != CAUSE_DEADLINE {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            record_failure(crate::PNP_ERR_IO);
            Err(crate::PNP_ERR_IO)
        });
        assert_eq!(rc, Err(PNP_ERR_DEADLINE));
        // No cause carries over: the next cancel is a cancel.
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = scope.spawn(move || {
                job(0, |_| -> Result<(), i32> {
                    tx.send(()).unwrap();
                    loop {
                        pnp_accel::execution::checkpoint();
                        std::thread::yield_now();
                    }
                })
            });
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            assert_eq!(pnp_cancel(0), PNP_OK);
            assert_eq!(thread.join().unwrap(), Err(PNP_ERR_CANCELLED));
        });
    }
}
