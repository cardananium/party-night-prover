import Foundation
// The C library's module: its types (PnpTxCheck, PnpProgress, PnpGpuStatus, …)
// and codes (PNP_OK, PNP_ERR_*) are part of this package's API, so an app that
// imports PartyNightProver sees them without importing Pnp itself.
@_exported import Pnp

/// A caller-owned native context for one circuit (ZKIR 2.1 / proofs 0.7
/// artefacts): an experimental surface beside `TransactionProver`, which is
/// the supported one. Run prepare/prove off the main thread. The C runtime
/// serializes jobs; `cancel` can be called from another thread. Call close
/// when finished and handle BUSY by retrying after the active job finishes.
///
/// Two initialisers, one context type:
/// - `init(location:k:ir:proverKey:verifierKey:srs:memoryBytes:maxWitnessBytes:)`
///   is the resident context — key and SRS decoded into memory, the ABI's
///   version-1 behaviour, unchanged.
/// - `init(..., scratchDir:residentBudgetBytes:...)` is the paged context:
///   the key installed once as an index beside the `.prover` (or under
///   `scratchDir` when the artefact's directory is read-only, as an app
///   bundle is), the SRS read from its file per block, every proof streamed
///   through sealed temp files in `scratchDir` — the Caches directory — that
///   are gone when it returns. Nothing of size 2^k is held; the budget is
///   what the prover keeps resident. Prepare throws `PNP_ERR_BUDGET` when
///   the budget is below the floor its block sizes imply or the scratch
///   volume has no room; `scratchDir/pnp-context.journal` names the resource.
public final class NativeProver: Sendable {
    /// A call's failure: `code` is the C library's `PNP_ERR_*`.
    public struct Failure: Error, Sendable, CustomStringConvertible {
        public let code: Int32
        /// What the library said about it: `pnp_tx_last_error` for a
        /// transaction call (the location and the reason; never a witness),
        /// `pnp_artefacts_last_error` for a fetch (the file, the source and
        /// the reason). Nil for a context's. Read right after the call failed,
        /// from a text the library keeps once per process for each kind: a
        /// call of the same kind failing on another thread in between can
        /// replace it.
        public var what: String? = nil

        public init(code: Int32, what: String? = nil) {
            self.code = code
            self.what = what
        }

        /// The code's name in `pnp.h`, `PNP_ERR_FORMAT` for -12.
        public var name: String {
            switch code {
            case PNP_OK: return "PNP_OK"
            case PNP_ERR_UNSUPPORTED_SIZE: return "PNP_ERR_UNSUPPORTED_SIZE"
            case PNP_ERR_NULL_ARG: return "PNP_ERR_NULL_ARG"
            case PNP_ERR_PANIC: return "PNP_ERR_PANIC"
            case PNP_ERR_IO: return "PNP_ERR_IO"
            case PNP_ERR_ARTEFACTS: return "PNP_ERR_ARTEFACTS"
            case PNP_ERR_BACKEND_TAKEN: return "PNP_ERR_BACKEND_TAKEN"
            case PNP_ERR_CANCELLED: return "PNP_ERR_CANCELLED"
            case PNP_ERR_BUSY: return "PNP_ERR_BUSY"
            case PNP_ERR_HANDLE: return "PNP_ERR_HANDLE"
            case PNP_ERR_BUDGET: return "PNP_ERR_BUDGET"
            case PNP_ERR_UNSUPPORTED_BACKEND: return "PNP_ERR_UNSUPPORTED_BACKEND"
            case PNP_ERR_FORMAT: return "PNP_ERR_FORMAT"
            case PNP_ERR_WITNESS: return "PNP_ERR_WITNESS"
            case PNP_ERR_RANDOM: return "PNP_ERR_RANDOM"
            case PNP_ERR_BUFFER: return "PNP_ERR_BUFFER"
            case PNP_ERR_VERIFY: return "PNP_ERR_VERIFY"
            case PNP_ERR_DEADLINE: return "PNP_ERR_DEADLINE"
            case PNP_ERR_SCRATCH_LIMIT: return "PNP_ERR_SCRATCH_LIMIT"
            default: return "code \(code)"
            }
        }

        public var description: String {
            guard let what, !what.isEmpty else { return "\(name) (\(code))" }
            return "\(name) (\(code)): \(what)"
        }
    }
    public let handle: UInt64
    private let capacity: Int
    private let maxWitnessBytes: Int

    /// The resident context (ABI version 1's behaviour).
    public convenience init(location: String, k: UInt32, ir: URL, proverKey: URL,
                            verifierKey: URL, srs: URL, memoryBytes: UInt64,
                            maxWitnessBytes: UInt64 = 1 << 20) throws {
        try self.init(location: location, k: k, ir: ir, proverKey: proverKey,
                      verifierKey: verifierKey, srs: srs, memoryBytes: memoryBytes,
                      maxWitnessBytes: maxWitnessBytes, scratchDir: nil,
                      residentBudgetBytes: 0, scratchBudgetBytes: 0, threads: 0)
    }

    /// The paged context when `residentBudgetBytes` is non-zero (`scratchDir`
    /// then required), the resident one otherwise. `memoryBytes` is the
    /// whole-job memory budget and must cover the paged floor too; pass the
    /// budget when unsure. `threads` derives the budget's block sizes (0 =
    /// the runtime's profile); the pool is still `pnp_set_profile`'s.
    public init(location: String, k: UInt32, ir: URL, proverKey: URL,
                verifierKey: URL, srs: URL, memoryBytes: UInt64,
                maxWitnessBytes: UInt64 = 1 << 20, scratchDir: URL?,
                residentBudgetBytes: UInt64, scratchBudgetBytes: UInt64 = 0,
                threads: UInt32 = 0) throws {
        if residentBudgetBytes != 0 && scratchDir == nil {
            throw Failure(code: PNP_ERR_NULL_ARG)
        }
        var created: UInt64 = 0
        let scratchPath = scratchDir?.path ?? ""
        let rc = location.withCString { loc in
            ir.path.withCString { irPath in
                proverKey.path.withCString { pkPath in
                    verifierKey.path.withCString { vkPath in
                        srs.path.withCString { srsPath in
                            scratchPath.withCString { scratch in
                                var config = PnpContextConfig(
                                    abi_version: PNP_CONTEXT_ABI_V2, k: k,
                                    memory_bytes: memoryBytes, max_witness_bytes: maxWitnessBytes,
                                    key_location: loc, ir_path: irPath, prover_path: pkPath,
                                    verifier_path: vkPath, srs_path: srsPath,
                                    scratch_dir: residentBudgetBytes == 0 ? nil : scratch,
                                    resident_budget_bytes: residentBudgetBytes,
                                    scratch_budget_bytes: scratchBudgetBytes,
                                    threads: threads, reserved: 0,
                                    deadline_ms: 0)
                                return pnp_context_prepare(&config, &created)
                            }
                        }
                    }
                }
            }
        }
        guard rc == PNP_OK else { throw Failure(code: rc) }
        handle = created
        // ABI v1/v2 fix this capacity. A second metadata call could return BUSY
        // after successful prepare and strand a handle if cleanup were busy too.
        capacity = Int(PNP_CONTEXT_PROOF_CAPACITY)
        self.maxWitnessBytes = Int(maxWitnessBytes)
    }

    /// Takes a tagged ProofPreimage, returns raw proof bytes. RNG comes from OS.
    public func prove(_ witness: Data) throws -> Data {
        guard !witness.isEmpty, witness.count <= maxWitnessBytes else {
            throw Failure(code: PNP_ERR_BUDGET)
        }
        var proof = Data(count: capacity)
        var written = 0
        let rc = witness.withUnsafeBytes { input in
            proof.withUnsafeMutableBytes { output in
                pnp_context_prove(handle, input.bindMemory(to: UInt8.self).baseAddress,
                    input.count, output.bindMemory(to: UInt8.self).baseAddress,
                    output.count, &written)
            }
        }
        guard rc == PNP_OK else { throw Failure(code: rc) }
        proof.count = written
        return proof
    }

    /// The paged context's numbers — budget, admission floor, block sizes,
    /// the scratch store's high water / reserved / I/O bytes of the last
    /// proof, whether the key index was reused, prepare and prove walls.
    /// Zeros but `proofs` for a resident context.
    public func pagedStats() throws -> PnpPagedStats {
        var stats = PnpPagedStats()
        let rc = pnp_context_paged_stats(handle, &stats)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        return stats
    }

    /// The estimate with a band: what the proof this
    /// context would run will hold, move and take — the split prepare made,
    /// the model's floor, the volumes and the wall for the selected backend with
    /// `[wall_ms_lo, wall_ms_hi]` around it. Readable at any time after
    /// prepare; a resident context (A/B) reports zeros with
    /// `route == PNP_ROUTE_RESIDENT_PROVER`.
    public func estimate() throws -> PnpEstimate {
        var estimate = PnpEstimate()
        let rc = pnp_estimate(handle, &estimate)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        return estimate
    }

    /// The progress snapshot: the phase
    /// reached, the scratch bytes moved against the model's plan, the wall
    /// and the parked part of it, `state` IDLE / RUNNING / PAUSED. Written
    /// by the prover as it goes and readable from ANY thread without the
    /// runtime lock — poll it from the main thread while `prove` blocks
    /// another. `PNP_ERR_HANDLE` while a different job's proof runs; once
    /// over, the last proof's snapshot whatever the handle.
    public func progress() throws -> PnpProgress {
        var progress = PnpProgress()
        let rc = pnp_progress(handle, &progress)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        return progress
    }

    /// Drain the event ring, oldest first (`PNP_EVENT_*`: the route, a tier
    /// spill, the GPU refusing or falling back, each phase mark, a park and
    /// its release, a resume from a checkpoint). The ring keeps the last 64
    /// unread; `pnp_events_dropped()` counts what it lost. Same handle rule
    /// as `progress()`.
    public func events() throws -> [PnpEvent] {
        var ring = [PnpEvent](repeating: PnpEvent(), count: 64)
        let rc = ring.withUnsafeMutableBufferPointer { pnp_events(handle, $0.baseAddress, UInt32($0.count)) }
        guard rc >= 0 else { throw Failure(code: rc) }
        return Array(ring.prefix(Int(rc)))
    }

    /// Park the proof in flight at its next checkpoint:
    /// one block later in the store's passes, a phase boundary elsewhere,
    /// never inside a GPU submission. The process keeps its memory while
    /// parked — the tier, the blocks and the index stay resident — so a
    /// host that will be evicted for its size must `cancel()` instead.
    /// Takes the job lock only, so it may be called from any thread while
    /// `prove` blocks another. Idempotent; `PNP_ERR_HANDLE` when this
    /// context's proof is not the active job (a pause never applies to a
    /// future job).
    public func pause() throws {
        let rc = pnp_pause(handle)
        guard rc == PNP_OK else { throw Failure(code: rc) }
    }

    /// Release the parked proof; `PNP_OK` on a running one too. The parked
    /// time is `PnpPagedStats.ms_paused` / `PnpProgress.ms_paused`, and
    /// `prove_ms` leaves it out.
    public func resume() throws {
        let rc = pnp_resume(handle)
        guard rc == PNP_OK else { throw Failure(code: rc) }
    }

    public func cancel() throws {
        let rc = pnp_cancel(handle)
        guard rc == PNP_OK else { throw Failure(code: rc) }
    }

    public func close() throws {
        let rc = pnp_context_release(handle)
        guard rc == PNP_OK || rc == PNP_ERR_HANDLE else { throw Failure(code: rc) }
    }

    deinit { _ = pnp_context_release(handle) }
}

/// A last-failure text of the library (`pnp_tx_last_error`,
/// `pnp_artefacts_last_error`): `read(out, cap)` writes it NUL-terminated
/// into `cap` bytes, truncated, and returns its full length. Read into 512
/// bytes and, when the text is longer, read again into its length: a fetch's
/// text carries the whole error chain, and a cut one would lose its deepest
/// cause. A text that grew between the two reads (another thread's failure)
/// is returned as far as it fits.
func readLastError(_ read: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String {
    func into(_ capacity: Int) -> (text: String, length: Int) {
        var buffer = [UInt8](repeating: 0, count: capacity)
        let length = buffer.withUnsafeMutableBufferPointer { read($0.baseAddress, $0.count) }
        let text = String(decoding: buffer.prefix(min(length, capacity - 1)).prefix { $0 != 0 }, as: UTF8.self)
        return (text, length)
    }
    let first = into(512)
    guard first.length >= 512 else { return first.text }
    return into(first.length + 1).text
}
