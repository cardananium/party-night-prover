import Foundation
import Pnp

/// What the async API of `TransactionProver` stands on: one call of the
/// library's blocking transaction entries at a time in the process, first come
/// first served, each on a thread of its own, and a cancel that reaches the call
/// it was meant for and no other.
///
/// The library has one job at a time, and `pnp_cancel(0)`, `pnp_pause(0)` and
/// `pnp_progress(0, ...)` address "the active job" with no handle for a
/// transaction. Several async calls in flight (of one prover or of several) would
/// therefore be refused with `PNP_ERR_BUSY`, and a cancel meant for one would stop
/// whichever ran. The queue runs them one after another, and a cancel is sent
/// only while the call it belongs to holds the turn.
enum CallQueue {
    /// The stack of the thread a call runs on. The walk and the proofs' set-up
    /// run on it, and a secondary thread's default (512 KiB) is not what the
    /// threads the sync API is called from have.
    static let stackSize = 8 << 20

    /// How often the progress stream of a proof samples the library.
    static let progressInterval = Duration.milliseconds(250)

    /// How long a cancel that found no job to stop waits before it asks again
    /// (the call is still in the accelerator's probe or in its set-up).
    static let cancelRetry = DispatchTimeInterval.milliseconds(10)

    /// Runs `body` on its own thread when it is this call's turn.
    ///
    /// - `reachesJob`: the call is a job of the library (a proof), so a Task
    ///   cancel is sent on to it as `pnp_cancel(0)`. A check or an estimate is
    ///   not a job: a cancel is honoured while the call waits for its turn and
    ///   before its body starts, and not after.
    /// - `progress`: for a job, snapshots about every ``progressInterval`` while
    ///   it runs and one more when it has succeeded; finished when the call ends,
    ///   however it ends.
    ///
    /// A Task cancel throws `CancellationError`, from the queue, from the body's
    /// own check or from the library's `PNP_ERR_CANCELLED` once the Task is
    /// cancelled. `PNP_ERR_CANCELLED` with the Task not cancelled (the app called
    /// `cancel()`) is the library's `Failure`, as in the sync API. A proof that
    /// completes before the cancel reaches a checkpoint returns its result.
    static func run<T: Sendable>(
        reachesJob: Bool,
        progress: AsyncStream<PnpProgress>.Continuation?,
        _ body: @escaping @Sendable (JobControl) throws -> T
    ) async throws -> T {
        defer { progress?.finish() }
        try Task.checkCancellation()
        try await Gate.shared.enter()
        // The turn is ours until `leave()`.
        if Task.isCancelled {
            Gate.shared.leave()
            throw CancellationError()
        }
        let control = JobControl()
        let sampler = reachesJob ? progress.map(startSampling) : nil
        let outcome: Result<T, Error> = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Result<T, Error>, Never>) in
                let thread = Thread {
                    let result = Result { try body(control) }
                    control.finish()
                    continuation.resume(returning: result)
                }
                thread.name = "party-night-prover.transaction"
                thread.qualityOfService = .userInitiated
                thread.stackSize = stackSize
                thread.start()
            }
        } onCancel: {
            control.requestCancel(reachesJob: reachesJob)
        }
        sampler?.cancel()
        await sampler?.value
        // Read while the turn is still ours: the next call's job would answer
        // `pnp_progress(0, ...)` after it.
        let last: PnpProgress? = (reachesJob && progress != nil) ? finalSnapshot() : nil
        Gate.shared.leave()
        switch outcome {
        case .success(let value):
            if let last { progress?.yield(last) }
            return value
        case .failure(let error):
            if control.isCancelRequested, let failure = error as? NativeProver.Failure,
               failure.code == PNP_ERR_CANCELLED {
                throw CancellationError()
            }
            throw error
        }
    }

    /// The snapshot of the proof that just ended (`state` IDLE,
    /// `proofs_done == proofs_total`), the stream's last value.
    private static func finalSnapshot() -> PnpProgress {
        var snapshot = PnpProgress()
        _ = pnp_progress(0, &snapshot)
        return snapshot
    }

    /// Samples `pnp_progress(0, ...)` into `sink` until cancelled. A snapshot
    /// of a job that is not running (the probe and the set-up before the walk,
    /// or the last proof's after it) is the previous proof's, so only RUNNING
    /// and PAUSED ones are passed on. The ring of events is left to the app:
    /// reading it drains it.
    private static func startSampling(_ sink: AsyncStream<PnpProgress>.Continuation) -> Task<Void, Never> {
        Task.detached(priority: .utility) {
            while !Task.isCancelled {
                try? await Task.sleep(for: progressInterval)
                if Task.isCancelled { break }
                var snapshot = PnpProgress()
                if pnp_progress(0, &snapshot) == PNP_OK, snapshot.state != UInt64(PNP_PROGRESS_IDLE) {
                    sink.yield(snapshot)
                }
            }
        }
    }

    // MARK: The turn

    /// A first-come-first-served mutual exclusion over the process, whose
    /// waiters leave the queue when their Task is cancelled.
    final class Gate: @unchecked Sendable {
        static let shared = Gate()

        private final class Ticket: @unchecked Sendable {
            var continuation: CheckedContinuation<Void, Error>?
            var cancelled = false
        }

        private let lock = NSLock()
        private var busy = false
        private var waiting: [Ticket] = []

        /// Callers waiting for the turn (for the tests).
        var waitingCount: Int {
            lock.lock()
            defer { lock.unlock() }
            return waiting.count
        }

        func enter() async throws {
            let ticket = Ticket()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    lock.lock()
                    if ticket.cancelled {
                        lock.unlock()
                        continuation.resume(throwing: CancellationError())
                    } else if !busy {
                        busy = true
                        lock.unlock()
                        continuation.resume()
                    } else {
                        ticket.continuation = continuation
                        waiting.append(ticket)
                        lock.unlock()
                    }
                }
            } onCancel: {
                lock.lock()
                ticket.cancelled = true
                var leaving: CheckedContinuation<Void, Error>?
                if let index = waiting.firstIndex(where: { $0 === ticket }) {
                    waiting.remove(at: index)
                    leaving = ticket.continuation
                    ticket.continuation = nil
                }
                lock.unlock()
                leaving?.resume(throwing: CancellationError())
            }
        }

        /// Hands the turn to the longest waiter, or frees it.
        func leave() {
            lock.lock()
            var next: CheckedContinuation<Void, Error>?
            if !waiting.isEmpty {
                let ticket = waiting.removeFirst()
                next = ticket.continuation
                ticket.continuation = nil
            } else {
                busy = false
            }
            lock.unlock()
            next?.resume()
        }
    }
}

/// One call's end of the Task's cancel: whether it was asked, and the delivery
/// of `pnp_cancel(0)` while, and only while, the call is the one that runs.
final class JobControl: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelRequested = false
    private var delivered = false
    private var finished = false

    /// True once the Task was cancelled (after the call's turn began).
    var isCancelRequested: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelRequested
    }

    /// Throws `CancellationError` when the Task was cancelled, for a body to
    /// call before it starts a call that no cancel can reach.
    func throwIfCancelled() throws {
        if isCancelRequested { throw CancellationError() }
    }

    func requestCancel(reachesJob: Bool) {
        lock.lock()
        cancelRequested = true
        lock.unlock()
        if reachesJob { deliver() }
    }

    /// The call returned: no cancel may be sent for it any more, so none can
    /// reach the call that takes the turn next.
    func finish() {
        lock.lock()
        finished = true
        lock.unlock()
    }

    /// `pnp_cancel(0)`, under the lock `finish()` takes, so that it is sent
    /// only while the call has not returned. The library queues no cancel for a
    /// job that has not begun (`PNP_ERR_HANDLE`): the call is then still in the
    /// accelerator's probe or its set-up, and the cancel is asked again shortly.
    private func deliver() {
        lock.lock()
        if finished || delivered {
            lock.unlock()
            return
        }
        let rc = pnp_cancel(0)
        if rc == PNP_OK { delivered = true }
        lock.unlock()
        if rc != PNP_OK {
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + CallQueue.cancelRetry) { [self] in
                deliver()
            }
        }
    }
}
