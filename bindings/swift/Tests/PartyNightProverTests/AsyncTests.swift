import Foundation
import PartyNightProver
import XCTest
#if canImport(UIKit)
import UIKit
#endif

/// The async calls of `TransactionProver`: the same bytes as the blocking call,
/// cancellation by Task, the progress stream, one call at a time across provers,
/// and the pause in the background driven by lifecycle notifications posted by
/// hand (the tests run without an app that posts them).
final class AsyncTests: XCTestCase {
    private func prover(_ network: Network = .ledger9, gpu: GpuSelection = .processDefault,
                        deadlineMs: UInt64 = 0, pauseInBackground: Bool = true) throws -> TransactionProver {
        TransactionProver(network: network, artefactDir: try Support.artefacts(network),
                          scratchDir: Support.scratch, deadlineMs: deadlineMs, gpu: Support.gpu(gpu),
                          pauseInBackground: pauseInBackground)
    }

    private func ledger9Transfer() throws -> Data {
        try Support.fixture("ledger9-shielded-transfer.unproven")
    }

    // MARK: The same results as the blocking calls

    /// The embedded fixture at the goldens' seed, proved through the async call:
    /// the bytes are the golden's, and the blocking call's.
    func testAsyncFixtureIsTheGoldenAndTheSyncBytes() async throws {
        let prover = try prover(.testnet02, gpu: .cpu)
        let golden = Support.goldens[0]
        let asynchronous = try await proveFixture(prover, golden.name)
        XCTAssertEqual(Support.sha256(asynchronous), golden.sha256, "\(golden.name) seed 42, async")
        let blocking = try await onThread { try blockingFixture(prover, golden.name) }
        XCTAssertEqual(blocking, asynchronous)
    }

    /// The production entry: fresh randomness every call, so the bytes differ
    /// from the blocking call's and the size and the proof count agree.
    func testAsyncProveIsAProofOfTheSameTransaction() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        let asynchronous = try await prover.proveTransaction(tx)
        XCTAssertGreaterThan(asynchronous.count, tx.count)
        let progress = try prover.progress()
        XCTAssertEqual(progress.proofs_total, 4)
        XCTAssertEqual(progress.proofs_done, 4)
        let blocking = try await onThread { try blockingProve(prover, tx) }
        XCTAssertEqual(blocking.count, asynchronous.count)
        XCTAssertNotEqual(blocking, asynchronous)
    }

    func testAsyncCheckAndEstimate() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        let check = try await prover.checkTransaction(tx)
        XCTAssertEqual(check.proofs, 4)
        XCTAssertEqual(check.k_min, 13)
        XCTAssertEqual(check.k_max, 15)
        XCTAssertEqual(check.bytes_in, UInt64(tx.count))
        let estimate = try await prover.estimateTransaction(tx)
        XCTAssertEqual(estimate.proofs, 4)
        XCTAssertEqual(estimate.fits, 1)
        XCTAssertGreaterThanOrEqual(estimate.concurrency, 1)
    }

    /// A failing call throws the library's `Failure`, not a cancellation, and
    /// a deadline stays a deadline.
    func testFailuresAreTheLibrarysFailures() async throws {
        let prover = try prover()
        do {
            _ = try await prover.proveTransaction(Data([1, 2, 3]))
            XCTFail("garbage was proved")
        } catch let failure as TransactionProver.Failure {
            XCTAssertEqual(failure.code, PNP_ERR_FORMAT, "\(failure)")
        }
        do {
            _ = try await prover.checkTransaction(Data([1, 2, 3]))
            XCTFail("garbage was checked")
        } catch let failure as TransactionProver.Failure {
            XCTAssertEqual(failure.code, PNP_ERR_FORMAT, "\(failure)")
        }
        let tx = try ledger9Transfer()
        let hurried = try self.prover(deadlineMs: 1)
        do {
            _ = try await hurried.proveTransaction(tx)
            XCTFail("a 1 ms deadline was met")
        } catch let failure as TransactionProver.Failure {
            XCTAssertEqual(failure.code, PNP_ERR_DEADLINE, "\(failure)")
        }
    }

    // MARK: Progress

    func testTheProgressStreamYieldsAndEnds() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)  // warm: the accelerator's probe is not in the stream
        let (updates, sink) = AsyncStream.makeStream(of: PnpProgress.self)
        let collector = Task { () -> [PnpProgress] in
            var seen: [PnpProgress] = []
            for await snapshot in updates { seen.append(snapshot) }
            return seen
        }
        let proven = try await prover.proveTransaction(tx, progress: sink)
        XCTAssertGreaterThan(proven.count, tx.count)
        let seen = try await within(seconds: 30, "the stream did not end", collector)
        XCTAssertGreaterThanOrEqual(seen.count, 1)
        let last = try XCTUnwrap(seen.last)
        XCTAssertEqual(last.proofs_total, 4)
        XCTAssertEqual(last.proofs_done, 4)
        XCTAssertEqual(last.state, UInt64(PNP_PROGRESS_IDLE))
        var done: UInt64 = 0
        for snapshot in seen {
            XCTAssertGreaterThanOrEqual(snapshot.proofs_done, done, "proofs_done went back")
            done = snapshot.proofs_done
        }
        print("progress stream: \(seen.count) snapshots, proofs_done \(seen.map { String($0.proofs_done) }.joined(separator: " "))")
    }

    /// A call that fails ends its stream too, with no value: no proof ran.
    func testTheProgressStreamEndsWhenTheCallFails() async throws {
        let prover = try prover()
        let (updates, sink) = AsyncStream.makeStream(of: PnpProgress.self)
        let collector = Task { () -> Int in
            var count = 0
            for await _ in updates { count += 1 }
            return count
        }
        do {
            _ = try await prover.proveTransaction(Data([1, 2, 3]), progress: sink)
            XCTFail("garbage was proved")
        } catch let failure as TransactionProver.Failure {
            XCTAssertEqual(failure.code, PNP_ERR_FORMAT)
        }
        let count = try await within(seconds: 30, "the stream did not end", collector)
        XCTAssertEqual(count, 0)
    }

    // MARK: Cancelling

    /// Cancelling the Task stops the proof at its next checkpoint and the call
    /// throws `CancellationError`. Tried again when the proof finished before the
    /// cancel reached it. The library keeps no cancel for the next call.
    func testCancellingTheTaskCancelsTheProof() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        var cancelled = false
        for _ in 0..<3 where !cancelled {
            let (updates, sink) = AsyncStream.makeStream(of: PnpProgress.self)
            let collector = Task { for await _ in updates {} }
            let task = Task { try await prover.proveTransaction(tx, progress: sink) }
            try await waitUntilRunning(prover)
            task.cancel()
            switch await task.result {
            case .success:
                outcome = "finished before the cancel"
            case .failure(let error):
                XCTAssertTrue(error is CancellationError, "\(error)")
                cancelled = true
            }
            _ = try await within(seconds: 30, "the stream did not end", collector)
        }
        XCTAssertTrue(cancelled, "no cancel took effect in three tries: \(outcome)")
        // Nothing is left of the cancel: the next call proves.
        let again = try await prover.proveTransaction(tx)
        XCTAssertGreaterThan(again.count, tx.count)
    }

    /// A Task that is cancelled before it calls never reaches the library.
    func testACancelledTaskNeverStarts() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        let task = Task { () -> Data in
            while !Task.isCancelled { await Task.yield() }
            return try await prover.proveTransaction(tx)
        }
        task.cancel()
        switch await task.result {
        case .success: XCTFail("a cancelled Task proved")
        case .failure(let error): XCTAssertTrue(error is CancellationError, "\(error)")
        }
        let proven = try await prover.proveTransaction(tx)
        XCTAssertGreaterThan(proven.count, tx.count)
    }

    /// `cancel()` from the app stops the call as it stops the blocking one: the
    /// library's `PNP_ERR_CANCELLED`, since the Task was not cancelled.
    func testTheAppsCancelIsTheLibrarysFailure() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let task = Task { try await prover.proveTransaction(tx) }
            try await waitUntilRunning(prover)
            _ = try? prover.cancel()
            switch await task.result {
            case .success:
                outcome = "finished before the cancel"
            case .failure(let error):
                let failure = try XCTUnwrap(error as? TransactionProver.Failure, "\(error)")
                XCTAssertEqual(failure.code, PNP_ERR_CANCELLED)
                return
            }
        }
        XCTFail("no cancel took effect in three tries: \(outcome)")
    }

    // MARK: One call at a time

    /// Two provers and three kinds of call at once: none is refused as busy.
    func testConcurrentCallsAreSerialised() async throws {
        let tx = try ledger9Transfer()
        let first = try prover()
        let second = try prover()
        async let a = first.proveTransaction(tx)
        async let b = second.proveTransaction(tx)
        async let c = first.checkTransaction(tx)
        async let d = second.estimateTransaction(tx)
        let (proofA, proofB, check, estimate) = try await (a, b, c, d)
        XCTAssertGreaterThan(proofA.count, tx.count)
        XCTAssertGreaterThan(proofB.count, tx.count)
        XCTAssertEqual(check.proofs, 4)
        XCTAssertEqual(estimate.proofs, 4)
    }

    /// A call that waits for its turn and is cancelled leaves at once and does
    /// not stop the proof that runs: its `CancellationError` comes while the
    /// first proof goes on, and the first proof returns its bytes.
    func testCancellingAQueuedCallLeavesTheRunningProofAlone() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        let running = Task { try await prover.proveTransaction(tx) }
        try await waitUntilRunning(prover)
        let queued = Task { try await prover.proveTransaction(tx) }
        try await Task.sleep(for: .milliseconds(100))
        queued.cancel()
        switch await queued.result {
        case .success: XCTFail("a cancelled call proved")
        case .failure(let error): XCTAssertTrue(error is CancellationError, "\(error)")
        }
        let proven = try await running.value
        XCTAssertGreaterThan(proven.count, tx.count)
    }

    /// The cancel of the running proof does not reach the call behind it: that
    /// one proves. Tried again when the first proof finished before the cancel.
    func testCancellingTheRunningProofDoesNotReachTheNextCall() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let running = Task { try await prover.proveTransaction(tx) }
            try await waitUntilRunning(prover)
            let next = Task { try await prover.proveTransaction(tx) }
            try await Task.sleep(for: .milliseconds(100))
            running.cancel()
            let after = try await next.value
            XCTAssertGreaterThan(after.count, tx.count, "the call behind a cancelled proof did not prove")
            switch await running.result {
            case .success:
                outcome = "finished before the cancel"
            case .failure(let error):
                XCTAssertTrue(error is CancellationError, "\(error)")
                return
            }
        }
        XCTFail("no cancel took effect in three tries: \(outcome)")
    }

    // MARK: The pause in the background

    func testThePauseInTheBackgroundIsOnByDefault() throws {
        XCTAssertTrue(TransactionProver().pauseInBackground)
        XCTAssertFalse(TransactionProver(pauseInBackground: false).pauseInBackground)
    }

    #if canImport(UIKit)
    /// Entering the background parks the proof, becoming active releases it, and
    /// the proof completes. The progress stream reports the park.
    func testTheBackgroundParksAndTheForegroundReleases() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let (updates, sink) = AsyncStream.makeStream(of: PnpProgress.self)
            let streamSawPark = Flag()
            let collector = Task { () -> [PnpProgress] in
                var seen: [PnpProgress] = []
                for await snapshot in updates {
                    seen.append(snapshot)
                    if snapshot.state == UInt64(PNP_PROGRESS_PAUSED) { streamSawPark.set() }
                }
                return seen
            }
            let task = Task { try await prover.proveTransaction(tx, progress: sink) }
            try await waitUntilRunning(prover)
            post(UIApplication.didEnterBackgroundNotification)
            var parked = try await waitForState(prover, UInt64(PNP_PROGRESS_PAUSED), seconds: 10)
            if parked {
                // Stays parked while the app is in the background, long enough for the
                // stream's sampler (every 250 ms, at utility priority) to report it,
                // however slow the machine.
                try await Task.sleep(for: .milliseconds(800))
                let until = Date().addingTimeInterval(10)
                while !streamSawPark.isSet && Date() < until {
                    try await Task.sleep(for: .milliseconds(50))
                }
                parked = try prover.progress().state == UInt64(PNP_PROGRESS_PAUSED)
                XCTAssertTrue(parked, "the proof left its park in the background")
            }
            post(UIApplication.didBecomeActiveNotification)
            let proven = try await task.value
            XCTAssertGreaterThan(proven.count, tx.count)
            let seen = try await within(seconds: 30, "the stream did not end", collector)
            if parked {
                XCTAssertTrue(seen.contains { $0.state == UInt64(PNP_PROGRESS_PAUSED) },
                              "the stream never showed the park")
                XCTAssertEqual(try prover.progress().proofs_done, 4)
                return
            }
            outcome = "finished before it parked"
        }
        XCTFail("the proof never parked in three tries: \(outcome)")
    }

    /// With `pauseInBackground: false` the background changes nothing.
    func testTheBackgroundLeavesAProofAloneWhenTheOptionIsOff() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover(pauseInBackground: false)
        _ = try await prover.proveTransaction(tx)
        let task = Task { try await prover.proveTransaction(tx) }
        try await waitUntilRunning(prover)
        post(UIApplication.didEnterBackgroundNotification)
        for _ in 0..<10 {
            XCTAssertNotEqual(try prover.progress().state, UInt64(PNP_PROGRESS_PAUSED))
            try await Task.sleep(for: .milliseconds(50))
        }
        let proven = try await task.value
        XCTAssertGreaterThan(proven.count, tx.count)
        post(UIApplication.didBecomeActiveNotification)
    }

    /// A transition with no proof in flight does nothing, and a proof that
    /// begins after it is not parked (an app proving under a background task
    /// keeps its proof running).
    func testTheBackgroundWithNoProofInFlightDoesNothing() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        post(UIApplication.didEnterBackgroundNotification)
        let proven = try await prover.proveTransaction(tx)
        XCTAssertGreaterThan(proven.count, tx.count)
        post(UIApplication.didBecomeActiveNotification)
        let again = try await prover.proveTransaction(tx)
        XCTAssertGreaterThan(again.count, tx.count)
    }

    /// A proof the app parked itself is not released by the app becoming
    /// active: the app resumes it.
    func testAnAppsOwnPauseIsNotReleasedByTheForeground() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let task = Task { try await prover.proveTransaction(tx) }
            try await waitUntilRunning(prover)
            do { try prover.pause() } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_HANDLE {
                _ = try await task.value
                outcome = "finished before the pause"
                continue
            }
            guard try await waitForState(prover, UInt64(PNP_PROGRESS_PAUSED), seconds: 10) else {
                _ = try? prover.resume()
                _ = try await task.value
                outcome = "finished before it parked"
                continue
            }
            post(UIApplication.didEnterBackgroundNotification)
            post(UIApplication.didBecomeActiveNotification)
            try await Task.sleep(for: .milliseconds(500))
            let state = try prover.progress().state
            _ = try? prover.resume()
            XCTAssertEqual(state, UInt64(PNP_PROGRESS_PAUSED), "the foreground released the app's own pause")
            let proven = try await task.value
            XCTAssertGreaterThan(proven.count, tx.count)
            return
        }
        XCTFail("the proof never parked in three tries: \(outcome)")
    }

    /// A pause the app makes over a proof that the hook has already parked is the app's from then
    /// on: the app becoming active does not release it, and the app's `resume()` does.
    func testAnAppsPauseOverTheHooksParkIsNotReleasedByTheForeground() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let task = Task { try await prover.proveTransaction(tx) }
            try await waitUntilRunning(prover)
            post(UIApplication.didEnterBackgroundNotification)
            guard try await waitForState(prover, UInt64(PNP_PROGRESS_PAUSED), seconds: 10) else {
                post(UIApplication.didBecomeActiveNotification)
                _ = try await task.value
                outcome = "finished before the hook parked it"
                continue
            }
            do { try prover.pause() } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_HANDLE {
                post(UIApplication.didBecomeActiveNotification)
                _ = try await task.value
                outcome = "finished before the app's pause"
                continue
            }
            post(UIApplication.didBecomeActiveNotification)
            try await Task.sleep(for: .milliseconds(500))
            let state = try prover.progress().state
            _ = try? prover.resume()
            XCTAssertEqual(state, UInt64(PNP_PROGRESS_PAUSED), "the foreground released the pause the app took over")
            let proven = try await task.value
            XCTAssertGreaterThan(proven.count, tx.count)
            return
        }
        XCTFail("the proof never parked in three tries: \(outcome)")
    }

    /// An app's pause that comes before the proof has parked (the library's state is still RUNNING)
    /// is not parked over by the hook, and the foreground leaves it alone.
    func testAnAppsPauseBeforeTheBackgroundIsNotParkedOverByTheHook() async throws {
        let tx = try ledger9Transfer()
        let prover = try prover()
        _ = try await prover.proveTransaction(tx)
        var outcome = "never started"
        for _ in 0..<3 {
            let task = Task { try await prover.proveTransaction(tx) }
            try await waitUntilRunning(prover)
            do { try prover.pause() } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_HANDLE {
                _ = try await task.value
                outcome = "finished before the app's pause"
                continue
            }
            post(UIApplication.didEnterBackgroundNotification)
            post(UIApplication.didBecomeActiveNotification)
            try await Task.sleep(for: .milliseconds(500))
            let state = try prover.progress().state
            _ = try? prover.resume()
            XCTAssertNotEqual(state, UInt64(PNP_PROGRESS_RUNNING), "the proof ran on after the app paused it")
            let proven = try await task.value
            XCTAssertGreaterThan(proven.count, tx.count)
            return
        }
        XCTFail("the app's pause never took effect in three tries: \(outcome)")
    }

    private func post(_ name: Notification.Name) {
        NotificationCenter.default.post(name: name, object: nil)
    }
    #endif

    // MARK: Helpers

    /// Waits until a proof of the library runs its walk.
    private func waitUntilRunning(_ prover: TransactionProver) async throws {
        let until = Date().addingTimeInterval(60)
        while Date() < until {
            let p = try prover.progress()
            if p.state == UInt64(PNP_PROGRESS_RUNNING) && p.proofs_total > 0 { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTFail("the proof did not start within 60 s")
    }

    /// True when the progress snapshot showed `state` within `seconds`.
    private func waitForState(_ prover: TransactionProver, _ state: UInt64, seconds: Double) async throws -> Bool {
        let until = Date().addingTimeInterval(seconds)
        while Date() < until {
            if try prover.progress().state == state { return true }
            try await Task.sleep(for: .milliseconds(10))
        }
        return false
    }

    /// A flag set from one task and read from another.
    final class Flag: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        func set() { lock.lock(); value = true; lock.unlock() }
        var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    }

    struct TimedOut: Error, CustomStringConvertible {
        let description: String
    }

    /// `task`'s value, or a failure after `seconds`.
    private func within<T: Sendable>(seconds: Int, _ what: String, _ task: Task<T, Never>) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { await task.value }
            group.addTask {
                try await Task.sleep(for: .seconds(seconds))
                throw TimedOut(description: what)
            }
            defer { group.cancelAll() }
            return try await group.next()!
        }
    }

    /// A blocking call on a thread of its own, awaited.
    private func onThread<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            Thread.detachNewThread { continuation.resume(with: Result { try work() }) }
        }
    }

    private func proveFixture(_ prover: TransactionProver, _ name: String) async throws -> Data {
        do {
            return try await prover.proveFixture(name, seed: 42)
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_UNSUPPORTED_SIZE {
            try Support.unavailable("the library has no embedded fixtures: build it with scripts/build-xcframework.sh --bench")
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_ARTEFACTS {
            try Support.unavailable("the measurement library carries no fixture \(name): build it while the fixture cache holds them (ci/fetch-fixtures.sh)")
        }
    }
}

// The blocking calls, from synchronous functions: in an async context the same
// call resolves to the async version.
private func blockingProve(_ prover: TransactionProver, _ tx: Data) throws -> Data {
    try prover.proveTransaction(tx)
}

private func blockingFixture(_ prover: TransactionProver, _ name: String) throws -> Data {
    try prover.proveFixture(name, seed: 42)
}
