import Foundation
import PartyNightProver

/// The code of docs/getting-started/swift.md, compiled with the tests so that the
/// guide cannot drift from the API. Never run: the guide's calls need a network, a
/// transaction and a dApp's keys.
enum GuideExamples {
    static func fetchAndProve(unprovenTx: Data, dAppKeys: [String: ProvingKeyMaterial],
                              showProgress: @escaping @Sendable (Double) -> Void) throws -> Data {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let artefacts = support.appendingPathComponent("zk-params")
        try FileManager.default.createDirectory(at: artefacts, withIntermediateDirectories: true)

        try ArtefactFetch.fetch(into: artefacts) { report in
            let fraction = Double(report.setDone) / Double(report.setTotal)
            DispatchQueue.main.async { showProgress(fraction) }
            return true
        }

        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let prover = TransactionProver(
            artefactDir: artefacts,
            scratchDir: caches.appendingPathComponent("pnp-tx"),
            memoryBytes: 0,
            deadlineMs: 120_000,
            scratchLimitBytes: 0
        )
        let check = try prover.checkTransaction(unprovenTx, keys: dAppKeys)
        _ = (check.proofs, check.k_min, check.k_max, check.external)
        let estimate = try prover.estimateTransaction(unprovenTx, keys: dAppKeys)
        _ = (estimate.fits, estimate.concurrency, estimate.peak_bytes, estimate.wall_ms, estimate.wall_ms_lo, estimate.wall_ms_hi)
        let proven: Data = try prover.proveTransaction(unprovenTx, keys: dAppKeys)

        let snapshot = try prover.progress()
        _ = (snapshot.proofs_done, snapshot.proofs_total, snapshot.bytes_done, snapshot.bytes_planned)
        _ = try prover.events()
        try prover.pause()
        try prover.resume()
        try prover.cancel()
        return proven
    }

    static func asyncCalls(prover: TransactionProver, unprovenTx: Data, dAppKeys: [String: ProvingKeyMaterial],
                           showProgress: @escaping @Sendable (Double) -> Void) async throws -> Data {
        let provenAwaited = try await prover.proveTransaction(unprovenTx, keys: dAppKeys)
        let check = try await prover.checkTransaction(unprovenTx, keys: dAppKeys)
        let estimate = try await prover.estimateTransaction(unprovenTx, keys: dAppKeys)
        _ = (provenAwaited, check.proofs, estimate.fits)

        let task = Task { try await prover.proveTransaction(unprovenTx, keys: dAppKeys) }
        // The user taps Cancel:
        task.cancel()
        do {
            _ = try await task.value
        } catch is CancellationError {
            // The proof was stopped.
        }

        let (updates, progress) = AsyncStream.makeStream(of: PnpProgress.self)
        Task {
            for await snapshot in updates where snapshot.proofs_total > 0 {
                showProgress(Double(snapshot.proofs_done) / Double(snapshot.proofs_total))
            }
        }
        return try await prover.proveTransaction(unprovenTx, keys: dAppKeys, progress: progress)
    }

    static func pauseInTheBackground(artefacts: URL) {
        let prover = TransactionProver(artefactDir: artefacts, pauseInBackground: false)
        _ = prover
    }

    static func ledger8(artefacts: URL, caches: URL) throws {
        try ArtefactFetch.fetch(network: .testnet02, into: artefacts)
        let legacy = TransactionProver(network: .testnet02, artefactDir: artefacts,
                                       scratchDir: caches.appendingPathComponent("pnp-tx"))
        _ = (legacy, Network(named: "testnet-02"), ArtefactFetch.deployedSet(network: .testnet02))
    }

    static func gpu(artefacts: URL, caches: URL, profiles: URL) throws {
        try Gpu.select(.cpu)
        let status = try Gpu.status()
        _ = (status.backend == UInt64(PNP_BACKEND_CPU) || status.backend == UInt64(PNP_BACKEND_METAL), status.reason)
        let perProver = TransactionProver(artefactDir: artefacts, scratchDir: caches.appendingPathComponent("pnp-tx"),
                                          gpu: .cpu)
        let leaveAlone = TransactionProver(artefactDir: artefacts, gpu: .unchanged)
        _ = (perProver, leaveAlone)
        try Gpu.setMetalLibraryDirectory(profiles)
    }

    static func dAppKeys(location: String, bzkir: Data, proverKey: Data, verifierKey: Data, artefacts: URL) throws
        -> [String: ProvingKeyMaterial] {
        let dAppKeys: [String: ProvingKeyMaterial] = [
            location: ProvingKeyMaterial(irSource: bzkir, proverKey: proverKey, verifierKey: verifierKey),
        ]
        try ArtefactFetch.fetchSrs(k: 17, into: artefacts)
        return dAppKeys
    }

    static func dAppKeyFiles(location: String, keys: URL, prover: TransactionProver, unprovenTx: Data) throws -> Data {
        let heavy = ProvingKeyFiles(irSource: keys.appendingPathComponent("heavy.bzkir"),
                                    proverKey: keys.appendingPathComponent("heavy.prover"),
                                    verifierKey: keys.appendingPathComponent("heavy.verifier"))
        let proven = try prover.proveTransaction(unprovenTx, keyFiles: [location: heavy])
        return proven
    }

    static func errors(_ error: Error) -> String? {
        guard let failure = error as? TransactionProver.Failure else { return nil }
        return "\(failure.code) \(failure.name) \(failure.what ?? "")"
    }
}
