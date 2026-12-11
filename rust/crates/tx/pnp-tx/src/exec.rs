//! Runs the proofs of a transaction on slots, off the calling thread.
//!
//! The future returned by `prove` does not run the proof on the calling
//! thread: it submits to the executor and awaits a oneshot. `join_all` in
//! `Transaction::prove` then drives the proofs concurrently.
//!
//! # One `pnp_accel::execution::Executor` per slot
//!
//! `Executor::run` is the one place where the cancel token reaches a proof.
//! It installs the token on every worker of its pool. `checkpoint()` reads
//! the token there, and parks there on a pause. `checkpoint()` is called once
//! per block by every store pass, and at every phase boundary.
//!
//! An executor also **serialises** its jobs (`Executor.serial`), so one
//! executor runs one proof at a time. A plain pool of OS threads over the
//! process-global rayon pool would install no token, and a proof on it could
//! not be cancelled or paused inside a block.
//!
//! There are therefore `c` slots. Each slot is an OS thread that owns an
//! `Executor` of `threads_per_slot` pool threads. It takes jobs from one
//! queue and runs them through `Executor::run` with **the one token** of the
//! transaction:
//!
//! * a cancel unwinds every proof in flight at its next checkpoint;
//! * a pause parks them all, because the pause state is process-wide;
//! * the jobs still in the queue are refused before they start.
//!
//! `threads_per_slot` comes from the plan (`plan.rs`).
//!
//! # The order: longest first
//!
//! The queue is not FIFO. Each job is submitted with its cost, which is the
//! plan's modelled time for that proof (`Assigned::wall_ms`). A free slot
//! takes the costliest job in the queue. Ties go in submission order, which
//! is the order of the walk, so the schedule is deterministic.
//!
//! The walk submits its proofs in a burst: the first poll of `join_all`
//! reaches the `prove` of every provider before any future is polled again.
//! The queue **holds** that burst until the walk first returns `Pending`
//! ([`Slots::release`], called by the driver in `transaction.rs`). Without
//! the hold, the first job submitted would be running on a slot before a
//! costlier one was queued, and the order would be FIFO after all. The first
//! proof of the walk is dust at `k = 13`, and the spend at `k = 15` is
//! submitted after it.
//!
//! Once released, the gate stays open. A job submitted later, in a second
//! phase of the walk, is ordered among the jobs in the queue at that moment.
//!
//! The order does not change the bytes. Every proof owns its RNG stream from
//! the split (`provider.rs`), and upstream's `join_all` assembles the proven
//! transaction in walk order.
//!
//! With `c = 2` on a shielded transfer, the model applied to the measured
//! times of the proofs predicts a shorter proving time than FIFO. This has
//! not been measured end to end.
//!
//! # The oneshot
//!
//! [`Submitted`] is the future the provider awaits: a slot the worker fills
//! and a waker it wakes. Under `pollster` the waker unparks the walk's
//! thread; under a poll loop with a no-op waker (`host::block_on` on
//! wasm32) the future is simply polled again. Nothing here is polled from a
//! pool thread, so a one-thread pool cannot deadlock on its own job.
//!
//! # The host interface
//!
//! [`Slots`] is the native `ProofSlots` (`host.rs`). The executors, the queue
//! and the threads exist only where `std::thread` does. A host without
//! threads (wasm32) implements `ProofSlots` by running the job inside
//! `submit` and returning [`Submitted::ready`]. The future of the provider is
//! then ready at its first poll, which is how the `join_all` of the walk
//! settles in one poll there.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use pnp_accel_core::execution::Cancelled;

use crate::{Kind, TxError};

#[cfg(not(target_arch = "wasm32"))]
pub use native::Slots;

/// The `TxError` an unwind's payload means: the executor's `Cancelled`,
/// the host's `ResourceExhausted`, or a panic's text.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn unwound(payload: Box<dyn std::any::Any + Send>) -> TxError {
    if payload.is::<Cancelled>() {
        return TxError::new(Kind::Cancelled, "cancelled");
    }
    if payload.is::<pnp_accel_core::execution::ResourceExhausted>() {
        return TxError::new(Kind::Budget, "the host's resource check refused the proof");
    }
    let text = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "the proof panicked".to_string());
    TxError::new(Kind::Io, format!("the proof panicked: {text}"))
}

/// The job's handle on its future: fills `Cancelled` if the job is dropped
/// without having filled a result (refused before it started).
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct Done<T>(Arc<Shared<T>>);

impl<T> Drop for Done<T> {
    fn drop(&mut self) {
        self.0.fill(Err(TxError::new(
            Kind::Cancelled,
            "cancelled before the proof started",
        )));
    }
}

struct State<T> {
    result: Option<Result<T, TxError>>,
    waker: Option<Waker>,
}

struct Shared<T> {
    state: Mutex<State<T>>,
}

impl<T> Shared<T> {
    fn new() -> Arc<Self> {
        Arc::new(Shared {
            state: Mutex::new(State {
                result: None,
                waker: None,
            }),
        })
    }

    /// The first fill wins; later ones (the `Done` guard's) are no-ops.
    fn fill(&self, result: Result<T, TxError>) {
        let waker = {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if s.result.is_some() {
                return;
            }
            s.result = Some(result);
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// A job's result, when the slot fills it.
pub struct Submitted<T> {
    shared: Arc<Shared<T>>,
}

impl<T> Submitted<T> {
    /// A future that is already resolved: what a host that ran the job
    /// inline (wasm32) hands back.
    pub fn ready(result: Result<T, TxError>) -> Submitted<T> {
        let shared = Shared::new();
        shared.fill(result);
        Submitted { shared }
    }
}

impl<T> Future for Submitted<T> {
    type Output = Result<T, TxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = s.result.take() {
            return Poll::Ready(r);
        }
        match &mut s.waker {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::{
        cmp::Ordering,
        collections::BinaryHeap,
        sync::{Arc, Condvar, Mutex},
    };

    use pnp_accel_core::{
        execution::{CancelToken, Executor},
        pool::PowerMode,
    };

    use super::{unwound, Done, Shared, Submitted};
    use crate::{context::Proved, host::ProofSlots, Kind, TxError};

    type Job = Box<dyn FnOnce() + Send + 'static>;

    /// A queued job and its place: the costliest first, then the earliest
    /// submitted (`BinaryHeap` is a max-heap: the greatest entry is the
    /// one with the greatest cost and, at equal cost, the least `seq`).
    struct Entry {
        cost_ms: u64,
        seq: u64,
        job: Job,
    }

    impl PartialEq for Entry {
        fn eq(&self, other: &Self) -> bool {
            self.cost_ms == other.cost_ms && self.seq == other.seq
        }
    }
    impl Eq for Entry {}
    impl PartialOrd for Entry {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Entry {
        fn cmp(&self, other: &Self) -> Ordering {
            self.cost_ms
                .cmp(&other.cost_ms)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }

    struct State {
        jobs: BinaryHeap<Entry>,
        /// The next submission's sequence number.
        seq: u64,
        /// Jobs are handed out only once the walk's burst is in
        /// (`Slots::release`).
        held: bool,
        /// `Slots::drop`: nothing more will come; refuse what is queued.
        closed: bool,
    }

    struct Queue {
        state: Mutex<State>,
        cv: Condvar,
    }

    /// `c` executors behind one queue and one cancel token: the native
    /// `ProofSlots`.
    pub struct Slots {
        queue: Arc<Queue>,
        token: CancelToken,
        workers: Vec<std::thread::JoinHandle<()>>,
        threads_per_slot: usize,
    }

    impl Slots {
        /// Spawn `count` slots of `threads_per_slot` pool threads each, every
        /// job run under `token`.
        pub fn new(
            count: usize,
            threads_per_slot: usize,
            mode: PowerMode,
            token: CancelToken,
        ) -> Result<Slots, TxError> {
            let queue = Arc::new(Queue {
                state: Mutex::new(State {
                    jobs: BinaryHeap::new(),
                    seq: 0,
                    held: true,
                    closed: false,
                }),
                cv: Condvar::new(),
            });
            let mut workers = Vec::with_capacity(count.max(1));
            for i in 0..count.max(1) {
                let executor = Executor::new(threads_per_slot.max(1), mode)
                    .map_err(|e| TxError::new(Kind::Io, format!("slot {i}: thread pool: {e}")))?;
                let queue = queue.clone();
                let token = token.clone();
                let handle = std::thread::Builder::new()
                    .name(format!("pnp-tx-slot-{i}"))
                    .spawn(move || worker(queue, executor, token))
                    .map_err(|e| TxError::new(Kind::Io, format!("slot {i}: thread: {e}")))?;
                workers.push(handle);
            }
            Ok(Slots {
                queue,
                token,
                workers,
                threads_per_slot,
            })
        }

        pub fn count(&self) -> usize {
            self.workers.len()
        }

        pub fn threads_per_slot(&self) -> usize {
            self.threads_per_slot
        }

        pub fn token(&self) -> &CancelToken {
            &self.token
        }

        /// Queue `work` at cost 0 (the end of the order at a tie, in
        /// submission order); the future resolves to its result,
        /// `Kind::Cancelled` when the token was set before or during it, or
        /// the job's panic text.
        pub fn submit<T: Send + 'static>(
            &self,
            work: impl FnOnce() -> Result<T, TxError> + Send + 'static,
        ) -> Submitted<T> {
            self.submit_at(work, 0)
        }

        /// Queue `work` at `cost_ms` (module doc: the costliest queued job
        /// runs first, ties in submission order).
        pub fn submit_at<T: Send + 'static>(
            &self,
            work: impl FnOnce() -> Result<T, TxError> + Send + 'static,
            cost_ms: u64,
        ) -> Submitted<T> {
            let shared = Shared::new();
            let done = Done(shared.clone());
            let job: Job = Box::new(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                let result = match outcome {
                    Ok(r) => r,
                    Err(payload) => Err(unwound(payload)),
                };
                done.0.fill(result);
                drop(done);
            });
            let mut q = self.queue.state.lock().unwrap_or_else(|p| p.into_inner());
            let seq = q.seq;
            q.seq += 1;
            q.jobs.push(Entry { cost_ms, seq, job });
            let held = q.held;
            drop(q);
            if !held {
                self.queue.cv.notify_one();
            }
            Submitted { shared }
        }

        /// Open the gate: the walk's burst is queued (it first returned
        /// `Pending`), so the slots may take jobs, costliest first. A
        /// no-op once open.
        pub fn release(&self) {
            let mut q = self.queue.state.lock().unwrap_or_else(|p| p.into_inner());
            if !q.held {
                return;
            }
            q.held = false;
            drop(q);
            self.queue.cv.notify_all();
        }
    }

    impl ProofSlots for Slots {
        fn submit(
            &self,
            job: Box<dyn FnOnce() -> Result<Proved, TxError> + Send + 'static>,
        ) -> Submitted<Proved> {
            Slots::submit(self, job)
        }
        fn submit_at(
            &self,
            job: Box<dyn FnOnce() -> Result<Proved, TxError> + Send + 'static>,
            cost_ms: u64,
        ) -> Submitted<Proved> {
            Slots::submit_at(self, job, cost_ms)
        }
        fn release(&self) {
            Slots::release(self)
        }
        fn count(&self) -> usize {
            Slots::count(self)
        }
        fn threads_per_slot(&self) -> usize {
            Slots::threads_per_slot(self)
        }
        fn token(&self) -> &CancelToken {
            Slots::token(self)
        }
    }

    impl Drop for Slots {
        fn drop(&mut self) {
            // Refuse what is still queued (the token is the reason), wake the
            // workers, join them. The gate is opened too, so a worker parked
            // on a held queue sees `closed`.
            {
                let mut q = self.queue.state.lock().unwrap_or_else(|p| p.into_inner());
                q.closed = true;
                q.held = false;
            }
            self.queue.cv.notify_all();
            for w in self.workers.drain(..) {
                let _ = w.join();
            }
        }
    }

    fn worker(queue: Arc<Queue>, executor: Executor, token: CancelToken) {
        loop {
            let job = {
                let mut q = queue.state.lock().unwrap_or_else(|p| p.into_inner());
                loop {
                    if q.closed {
                        // Drop the rest unrun under the lock: each `Done`
                        // fills its future with `Cancelled`.
                        q.jobs.clear();
                        break None;
                    }
                    if !q.held {
                        if let Some(e) = q.jobs.pop() {
                            break Some(e.job);
                        }
                    }
                    q = queue.cv.wait(q).unwrap_or_else(|p| p.into_inner());
                }
            };
            let Some(job) = job else { return };
            // A cancel already asked for: the job is refused without starting
            // — dropped unrun, which fills its future with `Cancelled` (`Done`).
            if token.is_cancelled() {
                drop(job);
                continue;
            }
            // `Executor::run` installs the token on its pool and resumes a
            // `Cancelled` unwind. The job catches its own work's unwind and fills
            // its future; an unwind out of `run` itself is the executor's entry
            // checkpoint (the token set between the check above and the run),
            // in which case the job was dropped unrun and `Done` filled it.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                executor.run(&token, job)
            }));
        }
    }
}
