import Foundation
import Pnp
#if canImport(PnpBench)
// The measurement entries (`pnp_bench.h`): present only when the library was
// built with pnp-ffi's `bench` feature; `proveFixture` below needs them.
import PnpBench
#endif

/// A dApp circuit's key material for `TransactionProver`: the `.bzkir`, the
/// `.prover` and the `.verifier` as the network publishes them (the framing
/// `pnp.h` describes under KEYS; React Native's `ProvingKeyMaterial`).
public struct ProvingKeyMaterial: Sendable {
    public let irSource: Data
    public let proverKey: Data
    public let verifierKey: Data

    public init(irSource: Data, proverKey: Data, verifierKey: Data) {
        self.irSource = irSource
        self.proverKey = proverKey
        self.verifierKey = verifierKey
    }
}

/// A dApp circuit's key as three files ("Keys as files" in `pnp.h`): the
/// `.bzkir`, the `.prover` and the `.verifier`, as file URLs. The `.prover`
/// is read where it lies — streamed into its key index, never whole in
/// memory — and nothing is written beside it: the index and the record of
/// the key's digest go under the prover's scratch directory (``TransactionProver/scratchDir``,
/// or ``TransactionProver/defaultScratchDir`` under Caches when that is nil), so no
/// gigabytes land in `Documents` (backed up, shown in Files) or the bundle.
/// Later calls reopen the index without hashing the key while the file
/// keeps its length and modification time. The form for a key too large to
/// hold as `Data` (a ZKIR 3 contract's `.prover` is 113 MB at k=17, 0.9 GB
/// at k=20, 3.6 GB at k=22). The files must not change while a call runs.
public struct ProvingKeyFiles: Sendable {
    public let irSource: URL
    public let proverKey: URL
    public let verifierKey: URL

    public init(irSource: URL, proverKey: URL, verifierKey: URL) {
        self.irSource = irSource
        self.proverKey = proverKey
        self.verifierKey = verifierKey
    }
}

/// The prover as a wallet sees it: an unproven transaction in, a
/// proven one out — the proof server in-process, over `pnp_prove_tx`. The
/// walk is the deployed ledger's own `Transaction::prove`; the provider
/// behind it keeps a paged context per built-in location warm across calls
/// (its key index beside the artefact, or under `scratchDir` when the
/// artefact directory is read-only, as an app bundle is), and runs as many
/// proofs at once as `memoryBytes` — the WHOLE transaction's memory budget; 0 =
/// the device's reading less the policy's reserve — admits at an equal
/// share each. The root RNG is the OS CSPRNG once per call; no seed
/// crosses the ABI for caller-supplied bytes.
///
/// `network` says which ledger the transactions belong to and so which
/// built-in keys prove them: ``Network/ledger9`` by default (artefact
/// generation 10), ``Network/testnet02`` for ledger 8 (legacy, for local
/// networks; generation 9). Fetch the same network's artefacts into
/// `artefactDir` first (`ArtefactFetch.fetch(network:into:)`).
///
/// Before it proves, the prover asks for the accelerator `gpu` names: by
/// default the process's choice, which the first proof of a process makes by
/// the device's probe (Metal or the CPU) unless the app chose with
/// `Gpu.select` (see ``GpuSelection``). The proof's bytes do not depend on the
/// answer.
///
/// One transaction at a time per runtime (`PNP_ERR_BUSY` otherwise), and it
/// is the runtime's active job at handle 0: `cancel()`, `pause()`,
/// `resume()`, `progress()` and `events()` address whatever job runs — this
/// transaction while `proveTransaction` blocks another thread. Run the
/// proving calls off the main thread, or use the `async` versions of
/// `proveTransaction`, `checkTransaction` and `estimateTransaction`
/// (`TransactionProver+Async.swift`): they run the call on a thread of their
/// own, queue behind one another so that they are never refused as busy, and
/// are cancelled with their Task.
///
/// By default (`pauseInBackground`) a proof in flight is parked when the app
/// enters the background and released when the app becomes active again.
public final class TransactionProver: Sendable {
    public typealias Failure = NativeProver.Failure

    /// The network of the transactions this prover proves; its `ledger` is
    /// `PnpTxConfig.ledger`.
    public let network: Network
    /// `PnpTxConfig.artefact_dir`: the cache holding the network's built-in
    /// keys (`zswap/<generation>/*`, `dust/<generation>/*`) and
    /// `bls_midnight_2p<k>`; nil = `pnp_set_artefact_dir`'s, else the user
    /// cache.
    public let artefactDir: URL?
    /// Sealed scratch, the journal, the key index when the artefact
    /// directory is read-only, and every key file's index and digest record
    /// (``ProvingKeyFiles``); nil = ``defaultScratchDir``, under Caches. An
    /// app with large keys sets it to a directory it keeps (Application
    /// Support, excluded from backups): iOS may purge Caches when storage
    /// runs low, and every index is then installed again.
    public let scratchDir: URL?
    public let memoryBytes: UInt64
    public let threads: UInt32
    /// A deadline over the whole call — the accelerator's probe when the call
    /// runs it, the check, a first key index install and the proofs, and a
    /// second proving when the output buffer was short: `PNP_ERR_DEADLINE`,
    /// distinct from a cancel's `PNP_ERR_CANCELLED`. The runtime's watchdog
    /// stops a proof at its next checkpoint; the probe (once per process, a
    /// bounded multi-scalar multiplication on each backend) is not interrupted, but its time
    /// counts, and a call whose probe used the deadline up fails before any
    /// proof starts. 0 = none.
    public let deadlineMs: UInt64
    /// `PnpTxConfig.scratch_limit_bytes`: the scratch the proofs may put on
    /// the device at once. A transaction whose proofs would put more is
    /// refused before the first begins, and a proof that outgrows its share
    /// fails: `PNP_ERR_SCRATCH_LIMIT`, distinct from `PNP_ERR_BUDGET` (the
    /// memory budget). 0 = none.
    public let scratchLimitBytes: UInt64
    /// What the prover asks of the accelerator before it proves.
    public let gpu: GpuSelection
    /// The accelerator's share of `memoryBytes`; 0 = the default (at most a
    /// quarter of the memory budget).
    public let gpuMemoryBytes: UInt64
    /// Whether a proof of this prover is paused when the app enters the
    /// background and resumed when the app becomes active again, as React
    /// Native's `autoPauseInBackground` does. On by default: iOS does not let an
    /// app submit GPU work from the background and soon suspends it, so parking
    /// the proof at its next checkpoint is the safer course. `false` leaves the
    /// proof running (for an app that proves under a background task).
    ///
    /// - It follows `UIApplication.didEnterBackgroundNotification` and
    ///   `didBecomeActiveNotification`, so it needs an app that posts them: in an
    ///   app extension, or where UIKit is not there, it does nothing.
    /// - A call that begins while the app is already in the background is not
    ///   paused. A proof the app parked itself (`pause()`) is released by the
    ///   app, not by this.
    /// - A pause keeps the memory (the RAM tier, the key index): the system may
    ///   still end a suspended app, and a proof does not survive it. See
    ///   "Pause and the background" in the Swift guide.
    /// - The deadline (`deadlineMs`) keeps running while the proof is parked.
    public let pauseInBackground: Bool

    /// The calls of this prover in flight, for the pause in the background.
    private let background: BackgroundPause?

    /// The ledger epoch of `network`.
    public var ledger: Ledger { network.ledger }

    public init(network: Network = .ledger9, artefactDir: URL? = nil, scratchDir: URL? = nil,
                memoryBytes: UInt64 = 0, threads: UInt32 = 0, deadlineMs: UInt64 = 0,
                scratchLimitBytes: UInt64 = 0, gpu: GpuSelection = .processDefault,
                gpuMemoryBytes: UInt64 = 0, pauseInBackground: Bool = true) {
        self.network = network
        self.artefactDir = artefactDir
        self.scratchDir = scratchDir
        self.memoryBytes = memoryBytes
        self.threads = threads
        self.deadlineMs = deadlineMs
        self.scratchLimitBytes = scratchLimitBytes
        self.gpu = gpu
        self.gpuMemoryBytes = gpuMemoryBytes
        self.pauseInBackground = pauseInBackground
        self.background = pauseInBackground ? BackgroundPause() : nil
    }

    /// Prove `tx` — `tagged_serialize` of the wallet's unproven transaction,
    /// of `network`'s ledger — with the built-in keys from the artefact cache
    /// and `keys` for the dApp's own circuits (a supplied key for a built-in
    /// location is refused by name, `PNP_ERR_FORMAT`; a location nothing
    /// resolves is `PNP_ERR_ARTEFACTS`). Returns the proven transaction,
    /// UNSEALED: the binding is the wallet's to seal, as after the proof
    /// server's `/prove-tx`. Every proof is self-verified against its verifier
    /// key before it is returned (`PNP_ERR_VERIFY` otherwise). The output
    /// buffer is `tx.count + PNP_TX_PROOF_SLACK`, which always holds a
    /// transaction over the built-in circuits; should a dApp's proofs need
    /// more, the call reports the length (`PNP_ERR_BUFFER`) and is made once
    /// more at it — a second proving, with fresh randomness. `keyFiles`
    /// gives a dApp's keys as files instead (``ProvingKeyFiles``, through
    /// `pnp_prove_tx_files`): a location is in `keys` or in `keyFiles`, not
    /// both (`PNP_ERR_FORMAT`).
    public func proveTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                 keyFiles: [String: ProvingKeyFiles] = [:]) throws -> Data {
        try proveBlocking(tx, keys: keys, keyFiles: keyFiles, stopped: nil)
    }

    /// `proveTransaction`'s body. `stopped`, when it says true before the
    /// accelerator's probe or before a proving begins, ends the call with
    /// `PNP_ERR_CANCELLED` without starting it: the async call's Task was
    /// cancelled, and the library cannot be told before its job exists.
    func proveBlocking(_ tx: Data, keys: [String: ProvingKeyMaterial], keyFiles: [String: ProvingKeyFiles],
                       stopped: (@Sendable () -> Bool)?) throws -> Data {
        guard !tx.isEmpty else { throw Failure(code: PNP_ERR_NULL_ARG) }
        let framed = try Self.frameKeys(keys)
        background?.begin()
        defer { background?.end() }
        let started = DispatchTime.now().uptimeNanoseconds
        var capacity = tx.count + Int(PNP_TX_PROOF_SLACK)
        for attempt in 0..<2 {
            if stopped?() == true { throw Failure(code: PNP_ERR_CANCELLED) }
            try selectAccelerator()
            if stopped?() == true { throw Failure(code: PNP_ERR_CANCELLED) }
            let deadline = try remainingDeadline(since: started, retrying: attempt > 0)
            var proven = Data(count: capacity)
            var written = 0
            let rc = try Self.withKeyFiles(keyFiles) { files, fileCount in
                withConfig(deadlineMs: deadline) { config in
                    tx.withUnsafeBytes { input in
                        framed.withUnsafeBytes { blob in
                            proven.withUnsafeMutableBytes { output in
                                pnp_prove_tx_files(config, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                                   blob.bindMemory(to: UInt8.self).baseAddress, blob.count,
                                                   files, fileCount,
                                                   output.bindMemory(to: UInt8.self).baseAddress, output.count, &written)
                            }
                        }
                    }
                }
            }
            if rc == PNP_ERR_BUFFER && written > capacity {
                capacity = written
                continue
            }
            guard rc == PNP_OK else { throw Failure(code: rc, what: Self.lastError()) }
            proven.count = written
            return proven
        }
        throw Failure(code: PNP_ERR_BUFFER, what: Self.lastError())
    }

    /// The walk without proving (`pnp_check_tx`): every preimage through its
    /// circuit's witness check, the proofs it needs counted — `proofs`,
    /// `k_max`, `k_min`, `external` (those whose key came from `keys`),
    /// `bytes_in`, `check_ms`. The errors of `proveTransaction` up to the
    /// walk; bytes of the other ledger are `PNP_ERR_FORMAT`. Runs outside a
    /// job: no cancel, no deadline. `keyFiles` as `proveTransaction`'s.
    public func checkTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                 keyFiles: [String: ProvingKeyFiles] = [:]) throws -> PnpTxCheck {
        guard !tx.isEmpty else { throw Failure(code: PNP_ERR_NULL_ARG) }
        let framed = try Self.frameKeys(keys)
        var check = PnpTxCheck()
        let rc = try Self.withKeyFiles(keyFiles) { files, fileCount in
            withConfig { config in
                tx.withUnsafeBytes { input in
                    framed.withUnsafeBytes { blob in
                        pnp_check_tx_files(config, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                           blob.bindMemory(to: UInt8.self).baseAddress, blob.count,
                                           files, fileCount, &check)
                    }
                }
            }
        }
        guard rc == PNP_OK else { throw Failure(code: rc, what: Self.lastError()) }
        return check
    }

    /// The estimate (`pnp_estimate_tx`): the check, the contexts warmed (a
    /// first-ever key index install happens here, ~1 s at k=15), then the
    /// prover's own plan — the admitted `concurrency` under `memoryBytes`,
    /// the modelled `peak_bytes`, `wall_ms` for the proofs one after another
    /// with `[wall_ms_lo, wall_ms_hi]` around it, and `scratch_bytes`, what
    /// `scratchLimitBytes` is compared with. The backend is the CPU's. A key in
    /// `keyFiles` has its index installed from its file, here, the first time.
    public func estimateTransaction(_ tx: Data, keys: [String: ProvingKeyMaterial] = [:],
                                    keyFiles: [String: ProvingKeyFiles] = [:]) throws -> PnpTxEstimate {
        guard !tx.isEmpty else { throw Failure(code: PNP_ERR_NULL_ARG) }
        let framed = try Self.frameKeys(keys)
        var estimate = PnpTxEstimate()
        let rc = try Self.withKeyFiles(keyFiles) { files, fileCount in
            withConfig { config in
                tx.withUnsafeBytes { input in
                    framed.withUnsafeBytes { blob in
                        pnp_estimate_tx_files(config, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                              blob.bindMemory(to: UInt8.self).baseAddress, blob.count,
                                              files, fileCount, &estimate)
                    }
                }
            }
        }
        guard rc == PNP_OK else { throw Failure(code: rc, what: Self.lastError()) }
        return estimate
    }

    /// The conformance fixture's twin (`pnp_fixture_prove_tx` of `pnp_bench.h`):
    /// one of the transaction fixtures the library EMBEDS — "shielded-transfer",
    /// "fallible-transfer", "claim-rewards", "empty-offer",
    /// "guaranteed-only" — proved at `seed`, the walk's root `StdRng` seeded
    /// as the conformance gate's, so the proven bytes hash to
    /// `goldens/tx.txt`'s line for that name and seed. The fixtures are ledger
    /// 8 transactions: call it on a prover of ``Network/testnet02``; a ledger 9
    /// prover gets `PNP_ERR_FORMAT`. A measurement entry: no bytes of the
    /// caller's cross it, and the production path stays `proveTransaction`.
    /// `PNP_ERR_UNSUPPORTED_SIZE` for a name not embedded, and for every name
    /// in a library built without the measurement entries (the released one:
    /// `#if canImport(PnpBench)` is false there). `capacity` is the buffer to
    /// prove into (the fixtures are under 5 KiB unproven; `PNP_TX_PROOF_SLACK`
    /// covers their proofs).
    public func proveFixture(_ name: String, seed: UInt64,
                             capacity: Int = 64 << 10 + Int(PNP_TX_PROOF_SLACK)) throws -> Data {
        #if canImport(PnpBench)
        background?.begin()
        defer { background?.end() }
        let started = DispatchTime.now().uptimeNanoseconds
        try selectAccelerator()
        let deadline = try remainingDeadline(since: started)
        var proven = Data(count: capacity)
        var written = 0
        let rc = withConfig(deadlineMs: deadline) { config in
            name.withCString { fixture in
                proven.withUnsafeMutableBytes { output in
                    pnp_fixture_prove_tx(config, fixture, seed, output.bindMemory(to: UInt8.self).baseAddress,
                                         output.count, &written)
                }
            }
        }
        guard rc == PNP_OK else { throw Failure(code: rc, what: Self.lastError()) }
        proven.count = written
        return proven
        #else
        _ = (name, seed, capacity)
        throw Failure(code: PNP_ERR_UNSUPPORTED_SIZE)
        #endif
    }

    /// What the accelerator policy last decided and the calls since
    /// (`pnp_gpu_status`; see ``Gpu``).
    public func gpuStatus() throws -> PnpGpuStatus {
        try Gpu.status()
    }

    /// Stop every proof in flight at its next checkpoint (`pnp_cancel(0)`:
    /// the active job, whichever it is). The blocked `proveTransaction`
    /// returns `PNP_ERR_CANCELLED`. Does not queue for a future call.
    public func cancel() throws {
        let rc = pnp_cancel(0)
        guard rc == PNP_OK else { throw Failure(code: rc) }
    }

    /// Park every proof in flight at its next checkpoint (`pnp_pause(0)`).
    /// The process keeps its memory while parked: a host that will be
    /// evicted for its size must `cancel()` instead.
    public func pause() throws {
        let rc = pnp_pause(0)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        // The pause is the app's from here on: the pause in the background neither parks over it nor releases it.
        background?.pausedByApp()
    }

    public func resume() throws {
        let rc = pnp_resume(0)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        background?.resumedByApp()
    }

    /// The snapshot over the whole transaction (`pnp_progress(0, …)`):
    /// `proofs_done` / `proofs_total` count the walk, the per-proof fields
    /// are the last-started proof's while several are in flight. From any
    /// thread, no runtime lock. The accelerator's probe, which the first
    /// proof of a process may run before the walk, is not in it.
    public func progress() throws -> PnpProgress {
        var progress = PnpProgress()
        let rc = pnp_progress(0, &progress)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        return progress
    }

    /// The ring, oldest first: `PNP_EVENT_TX_PROOF` marks the plan
    /// (`a = 0, b = total`) and each proof's end (`a = done`), around the
    /// per-proof events of a context.
    public func events() throws -> [PnpEvent] {
        var ring = [PnpEvent](repeating: PnpEvent(), count: 64)
        let rc = ring.withUnsafeMutableBufferPointer { pnp_events(0, $0.baseAddress, UInt32($0.count)) }
        guard rc >= 0 else { throw Failure(code: rc) }
        return Array(ring.prefix(Int(rc)))
    }

    /// The text of the last transaction failure — the location and the
    /// reason, never a witness. Empty after a success. The library keeps one
    /// such text for the process: a check or an estimate that fails on
    /// another thread between a failure and this read replaces it, so a
    /// `Failure.what` read beside concurrent calls may describe another
    /// call's failure. The `code` is always the call's own.
    public static func lastError() -> String {
        readLastError { pnp_tx_last_error($0, $1) }
    }

    /// The keys blob `pnp.h` describes: `u32 count`, then per key `u32 len +
    /// location`, `+ ir_source`, `+ prover_key`, `+ verifier_key`, every
    /// length little-endian; locations in sorted order so the blob is a
    /// function of its contents. An empty location or an empty part is
    /// `PNP_ERR_FORMAT` here, before the call.
    public static func frameKeys(_ keys: [String: ProvingKeyMaterial]) throws -> Data {
        var out = Data()
        func put(_ n: Int) {
            withUnsafeBytes(of: UInt32(n).littleEndian) { out.append(contentsOf: $0) }
        }
        func put(_ bytes: Data) throws {
            guard !bytes.isEmpty else { throw Failure(code: PNP_ERR_FORMAT) }
            put(bytes.count)
            out.append(bytes)
        }
        put(keys.count)
        for (location, material) in keys.sorted(by: { $0.key < $1.key }) {
            try put(Data(location.utf8))
            try put(material.irSource)
            try put(material.proverKey)
            try put(material.verifierKey)
        }
        return out
    }

    /// `keyFiles` as the `PnpTxKeyFile`s `pnp_*_tx_files` take, for the
    /// closure only (the C strings are freed after it), locations in sorted
    /// order; NULL and 0 for none. A URL that is not a file URL is
    /// `PNP_ERR_FORMAT` here, before the call.
    static func withKeyFiles<T>(_ keyFiles: [String: ProvingKeyFiles],
                                _ body: (UnsafePointer<PnpTxKeyFile>?, Int) -> T) throws -> T {
        if keyFiles.isEmpty { return body(nil, 0) }
        var strings: [UnsafeMutablePointer<CChar>] = []
        defer { strings.forEach { free($0) } }
        func dup(_ s: String) -> UnsafePointer<CChar> {
            let p = strdup(s)!
            strings.append(p)
            return UnsafePointer(p)
        }
        func path(_ url: URL, _ part: String, _ location: String) throws -> UnsafePointer<CChar> {
            guard url.isFileURL else {
                throw Failure(code: PNP_ERR_FORMAT, what: "\(location): \(part) is not a file URL: \(url)")
            }
            return url.withUnsafeFileSystemRepresentation { dup(String(cString: $0!)) }
        }
        var entries: [PnpTxKeyFile] = []
        for (location, files) in keyFiles.sorted(by: { $0.key < $1.key }) {
            let ir = try path(files.irSource, "irSource", location)
            let prover = try path(files.proverKey, "proverKey", location)
            let verifier = try path(files.verifierKey, "verifierKey", location)
            entries.append(PnpTxKeyFile(location: dup(location), ir_path: ir, prover_path: prover,
                                        verifier_path: verifier, flags: 0, reserved: 0))
        }
        return entries.withUnsafeBufferPointer { body($0.baseAddress, $0.count) }
    }

    /// What `gpu` asks of the accelerator, under this prover's memory budget,
    /// right before a proof.
    private func selectAccelerator() throws {
        try Gpu.beforeProof(gpu, memoryBytes: memoryBytes, gpuBytes: gpuMemoryBytes, threads: threads)
    }

    /// What is left of `deadlineMs` for the runtime's watchdog, counted from
    /// the call's start (`started`, `DispatchTime` nanoseconds), so the probe
    /// and a first proving are inside the one deadline; 0 = none. `retrying`:
    /// a first proving already ran, and its output did not fit the buffer.
    private func remainingDeadline(since started: UInt64, retrying: Bool = false) throws -> UInt64 {
        guard deadlineMs != 0 else { return 0 }
        let spentMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
        guard spentMs < deadlineMs else {
            let before = retrying
                ? "proving again into a larger buffer (the first proving's output did not fit)"
                : "the proofs began (the accelerator's probe and the call's setup)"
            throw Failure(code: PNP_ERR_DEADLINE,
                          what: "\(spentMs) ms of the \(deadlineMs) ms deadline were spent before \(before)")
        }
        return deadlineMs - spentMs
    }

    /// The config for one call: the strings live for the closure only, as
    /// `pnp.h` requires. Version 4 reads the whole struct: `scratch_key` nil
    /// is a fresh key per proof, `ledger` the network's epoch (always named:
    /// 0 would be ledger 8), `scratch_limit_bytes` 0 no ceiling.
    ///
    /// The scratch directory is always named: `scratchDir`, else
    /// ``defaultScratchDir`` (the library would otherwise keep a key file's
    /// index beside it, in the app's own directory).
    private func withConfig<T>(deadlineMs: UInt64? = nil, _ body: (UnsafePointer<PnpTxConfig>) -> T) -> T {
        Self.withOptionalCString(artefactDir?.path) { artefacts in
            Self.withOptionalCString((scratchDir ?? Self.defaultScratchDir).path) { scratch in
                var config = PnpTxConfig(abi_version: PNP_TX_ABI_V4, threads: threads,
                                         memory_bytes: memoryBytes, deadline_ms: deadlineMs ?? self.deadlineMs,
                                         artefact_dir: artefacts, scratch_dir: scratch, flags: 0,
                                         scratch_key: nil, ledger: network.ledger.abiValue, reserved: 0,
                                         scratch_limit_bytes: scratchLimitBytes)
                return withUnsafePointer(to: &config, body)
            }
        }
    }

    /// Where a prover whose `scratchDir` is nil keeps its scratch and its key
    /// files' indexes: `pnp-tx` under the app's Caches directory, named so
    /// that a key file's index never goes beside the file. Not the temporary
    /// directory, which iOS empties while the app is not running (every
    /// index would be installed again at the next launch); Caches is
    /// purged only when the device runs low on storage, and is not backed
    /// up. The library sweeps the indexes of keys no longer there from it.
    public static var defaultScratchDir: URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return caches.appendingPathComponent("pnp-tx", isDirectory: true)
    }

    private static func withOptionalCString<T>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
        guard let string else { return body(nil) }
        return string.withCString { body($0) }
    }
}
