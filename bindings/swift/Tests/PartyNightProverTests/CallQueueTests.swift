import Foundation
@testable import PartyNightProver
import XCTest

/// The queue the async calls take their turn in, without a proof: first come
/// first served, and a Task that is cancelled while it waits leaves at once.
final class CallQueueTests: XCTestCase {
    private func waitForWaiters(_ gate: CallQueue.Gate, _ count: Int) async throws {
        let until = Date().addingTimeInterval(10)
        while gate.waitingCount < count {
            guard Date() < until else { return XCTFail("\(count) waiters never queued") }
            try await Task.sleep(for: .milliseconds(5))
        }
    }

    /// Callers are served in the order they queued.
    func testTheTurnGoesInTheOrderOfArrival() async throws {
        let gate = CallQueue.Gate()
        try await gate.enter()
        let order = Order()
        var tasks: [Task<Void, Error>] = []
        for index in 1...4 {
            tasks.append(Task {
                try await gate.enter()
                order.append(index)
                gate.leave()
            })
            try await waitForWaiters(gate, index)
        }
        gate.leave()
        for task in tasks { try await task.value }
        XCTAssertEqual(order.values, [1, 2, 3, 4])
        XCTAssertEqual(gate.waitingCount, 0)
    }

    /// A waiter whose Task is cancelled leaves the queue and throws, while the
    /// holder keeps the turn; the waiters behind it are not lost.
    func testACancelledWaiterLeavesAtOnce() async throws {
        let gate = CallQueue.Gate()
        try await gate.enter()
        let order = Order()
        let doomed = Task { try await gate.enter(); gate.leave() }
        try await waitForWaiters(gate, 1)
        let behind = Task {
            try await gate.enter()
            order.append(2)
            gate.leave()
        }
        try await waitForWaiters(gate, 2)
        doomed.cancel()
        switch await doomed.result {
        case .success: XCTFail("a cancelled waiter got the turn")
        case .failure(let error): XCTAssertTrue(error is CancellationError, "\(error)")
        }
        XCTAssertEqual(gate.waitingCount, 1)
        XCTAssertTrue(order.values.isEmpty, "the holder's turn was taken")
        gate.leave()
        try await behind.value
        XCTAssertEqual(order.values, [2])
        // Free again: a new caller does not wait.
        try await gate.enter()
        gate.leave()
    }

    /// A Task already cancelled does not take the turn.
    func testACancelledTaskDoesNotEnter() async throws {
        let gate = CallQueue.Gate()
        let task = Task { () -> Void in
            while !Task.isCancelled { await Task.yield() }
            try await gate.enter()
        }
        task.cancel()
        switch await task.result {
        case .success: XCTFail("a cancelled Task entered")
        case .failure(let error): XCTAssertTrue(error is CancellationError, "\(error)")
        }
        // The turn is free.
        try await gate.enter()
        gate.leave()
    }
}

private final class Order: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Int] = []
    func append(_ value: Int) {
        lock.lock()
        items.append(value)
        lock.unlock()
    }
    var values: [Int] {
        lock.lock()
        defer { lock.unlock() }
        return items
    }
}
