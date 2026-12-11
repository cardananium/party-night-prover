import Foundation
import Pnp

/// The `async` versions of the prover's blocking calls.
///
/// - **Off the cooperative pool.** Each call runs the library's blocking entry on
///   a thread of its own (user-initiated quality of service, an 8 MiB stack) and
///   suspends the Task meanwhile, so a proof of minutes holds no thread of Swift
///   Concurrency's pool and the main actor stays free.
/// - **One call at a time, first come first served.** The library runs one job
///   per process and addresses it only as "the active job" (handle 0): there is no
///   handle for a transaction. The async calls of every `TransactionProver` of
///   the process therefore wait for their turn in one queue. Two Tasks may call
///   at once and neither is refused as busy; a proof, a check and an estimate
///   wait for each other. A cancel is sent to the library only while the call it
///   belongs to holds the turn, so cancelling one call never stops another's
///   proof.
/// - **Cancelling.** Cancelling the Task cancels the call, and the call throws
///   `CancellationError`: while it waits for its turn, before it starts, and for a
///   proof while it runs (`pnp_cancel(0)`, at the proof's next checkpoint, so
///   not at once). A proof that finishes before it reaches a checkpoint returns
///   its result. A *check* and an *estimate* are not jobs of the library and
///   nothing can stop them once begun: a cancel reaches them only before they
///   start, and one that is running returns its result.
///   `Failure` with `PNP_ERR_CANCELLED` is what a call throws when the *app* cancelled
///   it with `cancel()` and the Task was not cancelled, as the blocking call does.
/// - **Do not mix.** A blocking call made on another thread while an async call
///   runs is refused with `PNP_ERR_BUSY`, or refuses the async call. Use one
///   style per process.
/// - **In an async context** the call `prover.proveTransaction(tx)` resolves to
///   the `async` version and needs `await`; the blocking one stays for
///   synchronous code.
extension TransactionProver {
    /// `proveTransaction` without blocking a thread of the caller's.
    ///
    /// - `progress`: a stream's continuation (`AsyncStream.makeStream(of:)`) that
    ///   receives a snapshot (`pnp_progress(0, ...)`) about every 250 ms while the
    ///   proofs run, one more with `proofs_done == proofs_total` when the call
    ///   succeeds, and is finished when the call ends, however it ends, so a
    ///   `for await` over the stream ends with it. `proofs_done` / `proofs_total`
    ///   count the transaction's proofs and `bytes_done` / `bytes_planned` the running
    ///   one's; `state` is `PNP_PROGRESS_PAUSED` while the proof is parked. The
    ///   accelerator's probe, which the first proof of a process runs, is not in
    ///   it. The stream reads snapshots only; the ring of events (`events()`) is
    ///   not drained.
    /// - Throws `CancellationError` when the Task is cancelled, and otherwise what
    ///   the blocking call throws (`Failure`). See the extension for the
    ///   cancel rules.
    public func proveTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                 keyFiles: [String: ProvingKeyFiles] = [:],
                                 progress: AsyncStream<PnpProgress>.Continuation? = nil) async throws -> Data {
        try await CallQueue.run(reachesJob: true, progress: progress) { control in
            try self.proveBlocking(tx, keys: keys, keyFiles: keyFiles, stopped: { control.isCancelRequested })
        }
    }

    /// `checkTransaction` without blocking a thread of the caller's. It waits for
    /// a proof of the process in flight, and a cancel reaches it only before it
    /// starts.
    public func checkTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                 keyFiles: [String: ProvingKeyFiles] = [:]) async throws -> PnpTxCheck {
        try await CallQueue.run(reachesJob: false, progress: nil) { control in
            try control.throwIfCancelled()
            return try self.checkTransaction(tx, keys: keys, keyFiles: keyFiles)
        }
    }

    /// `estimateTransaction` without blocking a thread of the caller's. The first
    /// call for a key installs its key index, which can take minutes for a large
    /// key, and a cancel cannot stop that. It waits for a proof of the process
    /// in flight, and a cancel reaches it only before it starts.
    public func estimateTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                    keyFiles: [String: ProvingKeyFiles] = [:]) async throws -> PnpTxEstimate {
        try await CallQueue.run(reachesJob: false, progress: nil) { control in
            try control.throwIfCancelled()
            return try self.estimateTransaction(tx, keys: keys, keyFiles: keyFiles)
        }
    }

    /// `proveFixture` without blocking a thread of the caller's: the same
    /// measurement entry, queued and cancelled as `proveTransaction`.
    public func proveFixture(_ name: String, seed: UInt64,
                             capacity: Int = 64 << 10 + Int(PNP_TX_PROOF_SLACK)) async throws -> Data {
        try await CallQueue.run(reachesJob: true, progress: nil) { control in
            try control.throwIfCancelled()
            return try self.proveFixture(name, seed: seed, capacity: capacity)
        }
    }
}
