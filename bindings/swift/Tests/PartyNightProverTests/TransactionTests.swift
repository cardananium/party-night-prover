import Foundation
import PartyNightProver
import XCTest
#if canImport(PnpBench)
import PnpBench
#endif

/// Transactions through the package, on the library it links: the ledger 9
/// path by default (check, estimate, a production proof the library
/// self-verifies), ledger 8 when named, and the byte gate — the embedded
/// conformance fixtures at the goldens' seed, with the accelerator off and at
/// the device's choice.
final class TransactionTests: XCTestCase {
    private func prover(_ network: Network = .ledger9, gpu: GpuSelection = .processDefault,
                        deadlineMs: UInt64 = 0) throws -> TransactionProver {
        TransactionProver(network: network, artefactDir: try Support.artefacts(network),
                          scratchDir: Support.scratch, deadlineMs: deadlineMs, gpu: Support.gpu(gpu))
    }

    // MARK: Ledger 9, the default

    func testLedger9FixtureIsTheRepositorysPin() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        XCTAssertEqual(Support.sha256(tx), Support.ledger9ShieldedTransferSha256)
        let manifest = try Support.repositoryFile("rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json")
        XCTAssertTrue(String(decoding: manifest, as: UTF8.self).contains(Support.ledger9ShieldedTransferSha256))
    }

    func testLedger9CheckAndEstimate() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = try prover()
        let check = try prover.checkTransaction(tx)
        XCTAssertEqual(check.proofs, 4)
        XCTAssertEqual(check.k_min, 13)
        XCTAssertEqual(check.k_max, 15)
        XCTAssertEqual(check.external, 0)
        XCTAssertEqual(check.bytes_in, UInt64(tx.count))
        let estimate = try prover.estimateTransaction(tx)
        XCTAssertEqual(estimate.proofs, 4)
        XCTAssertEqual(estimate.fits, 1)
        XCTAssertGreaterThanOrEqual(estimate.concurrency, 1)
        print("ledger 9 estimate: concurrency \(estimate.concurrency), peak \(estimate.peak_bytes >> 20) MiB of \(estimate.total_bytes >> 20) MiB, wall \(estimate.wall_ms) ms [\(estimate.wall_ms_lo), \(estimate.wall_ms_hi)]")
    }

    /// The production entry on ledger 9: OS randomness, so the bytes are new
    /// every call; every proof is checked against its verifier key inside the
    /// call. The proven transaction is written to PNP_TEST_OUTPUT_DIR when it
    /// is set, for the ledger's own state application outside the test.
    func testLedger9ProveTransaction() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = try prover()
        let started = Date()
        let proven = try prover.proveTransaction(tx)
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        XCTAssertGreaterThan(proven.count, tx.count)
        let progress = try prover.progress()
        XCTAssertEqual(progress.proofs_total, 4)
        XCTAssertEqual(progress.proofs_done, 4)
        let status = try prover.gpuStatus()
        XCTAssertLessThanOrEqual(status.mode, UInt64(GpuMode.gpu.rawValue))
        print("ledger 9 shielded-transfer: \(proven.count) B in \(ms) ms, sha256 \(Support.sha256(proven)); gpu backend \(status.backend) reason \(status.reason) (cpu \(status.cpu_ms) ms, gpu \(status.gpu_ms) ms at \(status.probe_points) points), calls gpu \(status.gpu_calls) cpu \(status.cpu_calls) recovered \(status.recovered_calls)")
        if let out = try Support.outputFile("ledger9-shielded-transfer.proven") {
            try proven.write(to: out)
            print("wrote \(out.path)")
        }
        // A second call on the same bytes: fresh randomness, different bytes, both accepted.
        let again = try prover.proveTransaction(tx)
        XCTAssertNotEqual(again, proven)
        XCTAssertEqual(again.count, proven.count)
    }

    /// Bytes of one ledger are refused by a prover of the other: the epoch
    /// reaches the library.
    func testTheLedgerDecidesTheFormat() throws {
        let nine = try Support.fixture("ledger9-shielded-transfer.unproven")
        let eight = try Support.fixture("ledger8-shielded-transfer.unproven")
        // The provers are made outside the assertions: making one fetches the
        // artefacts, and a skip thrown there must skip the test, not satisfy them.
        let eightProver = try prover(.testnet02)
        let nineProver = try prover(.ledger9)
        XCTAssertThrowsError(try eightProver.checkTransaction(nine)) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_FORMAT, "\(error)")
        }
        XCTAssertThrowsError(try nineProver.checkTransaction(eight)) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_FORMAT, "\(error)")
        }
    }

    func testGarbageIsAFormatError() throws {
        let prover = try prover()
        XCTAssertThrowsError(try prover.proveTransaction(Data([1, 2, 3]))) { error in
            let failure = error as? TransactionProver.Failure
            XCTAssertEqual(failure?.code, PNP_ERR_FORMAT, "\(error)")
            XCTAssertFalse(failure?.what?.isEmpty ?? true)
        }
    }

    /// Keys given as files (`pnp_check_tx_files`): refused by the keys
    /// blob's rules before any proving — a file that is not there is
    /// `PNP_ERR_ARTEFACTS` with its path in the text, a built-in location
    /// `PNP_ERR_FORMAT`, a URL that is not a file URL `PNP_ERR_FORMAT` before
    /// the call — and a transfer that names no dApp key walks with them as
    /// it walks without.
    func testKeyFilesAreRefusedByTheBlobsRules() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = try prover()
        let dir = Support.scratch.appendingPathComponent("key-files", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for (name, bytes) in [("c.bzkir", Data([1])), ("c.prover", Data([2, 2])), ("c.verifier", Data([3]))] {
            try bytes.write(to: dir.appendingPathComponent(name))
        }
        let files = ProvingKeyFiles(irSource: dir.appendingPathComponent("c.bzkir"),
                                    proverKey: dir.appendingPathComponent("c.prover"),
                                    verifierKey: dir.appendingPathComponent("c.verifier"))
        let missing = ProvingKeyFiles(irSource: files.irSource,
                                      proverKey: dir.appendingPathComponent("nowhere.prover"),
                                      verifierKey: files.verifierKey)
        XCTAssertThrowsError(try prover.checkTransaction(tx, keyFiles: ["app/c": missing])) { error in
            let failure = error as? TransactionProver.Failure
            XCTAssertEqual(failure?.code, PNP_ERR_ARTEFACTS, "\(error)")
            XCTAssertTrue(failure?.what?.contains("nowhere.prover") ?? false, "\(error)")
        }
        XCTAssertThrowsError(try prover.checkTransaction(tx, keyFiles: ["midnight/zswap/spend": files])) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_FORMAT, "\(error)")
        }
        let remote = ProvingKeyFiles(irSource: URL(string: "https://example.org/c.bzkir")!,
                                     proverKey: files.proverKey, verifierKey: files.verifierKey)
        XCTAssertThrowsError(try prover.checkTransaction(tx, keyFiles: ["app/c": remote])) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_FORMAT, "\(error)")
        }
        let check = try prover.checkTransaction(tx, keyFiles: ["app/c": files])
        XCTAssertEqual(check.proofs, 4)
        XCTAssertEqual(check.external, 0)
    }

    // MARK: Ledger 8, named

    func testLedger8Check() throws {
        let tx = try Support.fixture("ledger8-shielded-transfer.unproven")
        XCTAssertEqual(Support.sha256(tx), Support.ledger8ShieldedTransferSha256)
        if let pins = try? Support.repositoryFile("rust/crates/test/pnp-conformance/fixtures/tx/manifest.txt") {
            XCTAssertTrue(String(decoding: pins, as: UTF8.self).contains(Support.ledger8ShieldedTransferSha256))
        }
        let check = try prover(.testnet02).checkTransaction(tx)
        XCTAssertEqual(check.proofs, 4)
        XCTAssertEqual(check.k_min, 13)
        XCTAssertEqual(check.k_max, 15)
    }

    // MARK: The byte gate

    /// The embedded fixtures (ledger 8) at seed 42 hash to the goldens, with
    /// the accelerator at the device's choice.
    func testEmbeddedFixturesMatchTheGoldens() throws {
        let prover = try prover(.testnet02, gpu: .auto)
        for golden in Support.goldens {
            let proven = try proveFixture(prover, golden.name)
            let progress = try prover.progress()
            XCTAssertEqual(Int(progress.proofs_total), golden.proofs, golden.name)
            XCTAssertEqual(Support.sha256(proven), golden.sha256, "\(golden.name) seed 42")
            print("\(golden.name) seed 42: \(proven.count) B, sha256 \(Support.sha256(proven)) == golden")
        }
        let status = try prover.gpuStatus()
        print("gpu: mode \(status.mode) backend \(status.backend) reason \(status.reason), calls gpu \(status.gpu_calls) cpu \(status.cpu_calls) recovered \(status.recovered_calls)")
    }

    /// The same bytes with the accelerator off.
    func testGoldenWithTheAcceleratorOff() throws {
        let prover = try prover(.testnet02, gpu: .cpu)
        let proven = try proveFixture(prover, "shielded-transfer")
        XCTAssertEqual(Support.sha256(proven), Support.goldens[0].sha256)
        let status = try prover.gpuStatus()
        XCTAssertEqual(status.backend, UInt64(PNP_BACKEND_CPU))
        XCTAssertEqual(status.mode, UInt64(GpuMode.cpu.rawValue))
    }

    /// The fixtures are ledger 8 transactions: a ledger 9 prover refuses them.
    func testEmbeddedFixturesAreLedger8() throws {
        let prover = try prover(.ledger9)
        do {
            _ = try prover.proveFixture("empty-offer", seed: 42)
            XCTFail("a ledger 9 prover proved a ledger 8 fixture")
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_UNSUPPORTED_SIZE {
            try Support.unavailable("the library has no embedded fixtures: build it with scripts/build-xcframework.sh --bench")
        } catch let failure as TransactionProver.Failure {
            XCTAssertEqual(failure.code, PNP_ERR_FORMAT, "\(failure)")
        }
    }

    // MARK: The accelerator, the deadline and the controls

    /// An app's own choice stands: after `Gpu.select(.cpu)` a prover with the
    /// default selection and one with `.unchanged` prove on the CPU, and only
    /// an explicit mode replaces the choice.
    func testAnAppsSelectionStands() throws {
        try Support.needsAGpuToSelect()
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        defer { _ = try? Gpu.select(.auto) }
        try Gpu.select(.cpu)
        for selection in [GpuSelection.processDefault, .unchanged] {
            _ = try prover(gpu: selection).proveTransaction(tx)
            let status = try Gpu.status()
            XCTAssertEqual(status.mode, UInt64(GpuMode.cpu.rawValue), "\(selection)")
            XCTAssertEqual(status.backend, UInt64(PNP_BACKEND_CPU), "\(selection)")
        }
        _ = try prover(gpu: .auto).proveTransaction(tx)
        XCTAssertEqual(try Gpu.status().mode, UInt64(GpuMode.auto.rawValue))
    }

    /// The package carries the Metal libraries for iPhones, each with its
    /// source fingerprint and its own SHA-256 recorded beside it, and the
    /// compiler that built them (`build_metallibs.py --check` holds the
    /// fingerprints to the shader sources in the repository, `--verify` the
    /// bytes to a rebuild with that compiler).
    func testBundledMetalLibraries() throws {
        let directory = try XCTUnwrap(Gpu.bundledLibraryDirectory)
        let manifest = try String(contentsOf: directory.appendingPathComponent("SOURCES.sha256"), encoding: .utf8)
        var recorded: [String: (fingerprint: String, sha256: String)] = [:]
        for line in manifest.split(separator: "\n") where !line.hasPrefix("#") {
            let f = line.split(separator: " ", omittingEmptySubsequences: true)
            if f.count == 3 { recorded[String(f[2])] = (String(f[0]), String(f[1])) }
        }
        XCTAssertTrue(manifest.contains("# compiler: "), "SOURCES.sha256 names no compiler")
        XCTAssertEqual(Set(recorded.keys), ["ntt.pnpmetallib", "w4-s1-scan512.pnpmetallib", "w4-s1-scan1024.pnpmetallib",
                                            "w8-s1-scan512.pnpmetallib", "w8-s1-scan1024.pnpmetallib"])
        for (name, line) in recorded {
            let data = try Data(contentsOf: directory.appendingPathComponent(name))
            XCTAssertEqual(data.prefix(8), Data("PNPMTL01".utf8), name)
            XCTAssertEqual(data.dropFirst(8).prefix(32).map { String(format: "%02x", $0) }.joined(), line.fingerprint, name)
            XCTAssertEqual(Support.sha256(data), line.sha256, name)
        }
    }

    /// After a proof on Metal, the program the backend runs came from the
    /// package's libraries on a device: no fallback reason (`cache_fallback` 0;
    /// `cache_origin` 1 when loaded by this proof, 2 when an earlier proof of
    /// the process did). In the simulator the device's libraries are refused
    /// and the shaders compiled from source (`cache_fallback` 1). Reported, and
    /// held only on a device.
    func testMetalLibraryOrigin() throws {
        try Support.needsAGpuToSelect()
        #if canImport(PnpBench)
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        _ = try prover(gpu: .gpu).proveTransaction(tx)
        let status = try Gpu.status()
        var stats = PnpGpuStats()
        XCTAssertEqual(pnp_gpu_stats(&stats), PNP_OK)
        print("metal: backend \(status.backend) reason \(status.reason), library origin \(stats.cache_origin) (0 source, 1 bundled, 2 in-process), fallback \(stats.cache_fallback)")
        #if !targetEnvironment(simulator)
        if status.backend == UInt64(PNP_BACKEND_METAL) {
            XCTAssertNotEqual(stats.cache_origin, 0, "the shaders were compiled from source on a device")
            XCTAssertEqual(stats.cache_fallback, 0, "the bundled Metal libraries were refused on a device")
        }
        #endif
        _ = try Gpu.select(.auto)
        #else
        try Support.unavailable("the library has no measurement entries (pnp_gpu_stats): build it with --bench")
        #endif
    }

    /// The deadline covers the whole call: a 1 ms one cannot be met.
    func testDeadline() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = try prover(deadlineMs: 1)
        XCTAssertThrowsError(try prover.proveTransaction(tx)) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_DEADLINE, "\(error)")
        }
    }

    /// `pause`, `resume` and `cancel` from another thread while a proof runs.
    func testPauseResumeAndCancel() throws {
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = try prover()
        _ = try prover.proveTransaction(tx)  // warm: the contexts and the accelerator's choice

        // Paused, seen parked, resumed: the proof still completes.
        let paused = Running(prover, tx)
        try waitUntilRunning(prover)
        do {
            try prover.pause()
            // Released whatever happens below, so a failed check cannot leave
            // the proof parked and the test waiting on it.
            defer { _ = try? prover.resume() }
            let until = Date().addingTimeInterval(5)
            var state = try prover.progress().state
            while state != UInt64(PNP_PROGRESS_PAUSED) && Date() < until {
                Thread.sleep(forTimeInterval: 0.01)
                state = try prover.progress().state
            }
            XCTAssertEqual(state, UInt64(PNP_PROGRESS_PAUSED), "the proof never parked")
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_HANDLE {
            print("pause: the proof had finished before it could be parked")
        }
        XCTAssertGreaterThan(try paused.wait(timeout: 300).count, tx.count)

        // Cancelled: the call returns PNP_ERR_CANCELLED (tried again if the
        // proof finished before the cancel reached it).
        var outcome = "never started"
        for _ in 0..<3 {
            let running = Running(prover, tx)
            try waitUntilRunning(prover)
            _ = try? prover.cancel()
            do {
                _ = try running.wait(timeout: 300)
                outcome = "finished before the cancel"
            } catch let failure as TransactionProver.Failure {
                XCTAssertEqual(failure.code, PNP_ERR_CANCELLED, "\(failure)")
                return
            }
        }
        XCTFail("no cancel took effect in three tries: \(outcome)")
    }

    private func waitUntilRunning(_ prover: TransactionProver) throws {
        let until = Date().addingTimeInterval(30)
        while Date() < until {
            let p = try prover.progress()
            if p.state == UInt64(PNP_PROGRESS_RUNNING) && p.proofs_total > 0 { return }
            Thread.sleep(forTimeInterval: 0.005)
        }
        XCTFail("the proof did not start within 30 s")
    }

    /// The recorded digests are goldens/tx.txt's lines.
    func testRecordedDigestsAreTheGoldens() throws {
        let text = String(decoding: try Support.repositoryFile("rust/crates/test/pnp-conformance/goldens/tx.txt"),
                          as: UTF8.self)
        var lines: [String: (proofs: Int, sha256: String)] = [:]
        for line in text.split(separator: "\n") where !line.hasPrefix("#") {
            let f = line.split(separator: " ")
            if f.count >= 4, f[1] == "42", let proofs = Int(f[2]) { lines[String(f[0])] = (proofs, String(f[3])) }
        }
        for golden in Support.goldens {
            let line = try XCTUnwrap(lines[golden.name], golden.name)
            XCTAssertEqual(line.proofs, golden.proofs, golden.name)
            XCTAssertEqual(line.sha256, golden.sha256, golden.name)
        }
    }

    private func proveFixture(_ prover: TransactionProver, _ name: String) throws -> Data {
        do {
            return try prover.proveFixture(name, seed: 42)
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_UNSUPPORTED_SIZE {
            try Support.unavailable("the library has no embedded fixtures: build it with scripts/build-xcframework.sh --bench")
        } catch let failure as TransactionProver.Failure where failure.code == PNP_ERR_ARTEFACTS {
            try Support.unavailable("the measurement library carries no fixture \(name): build it while the fixture cache holds them (ci/fetch-fixtures.sh)")
        }
    }
}

/// A `proveTransaction` on a thread of its own, for the controls to reach.
private final class Running: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private var result: Result<Data, Error>?

    init(_ prover: TransactionProver, _ tx: Data) {
        Thread.detachNewThread { [self] in
            result = Result { try prover.proveTransaction(tx) }
            done.signal()
        }
    }

    struct TimedOut: Error, CustomStringConvertible {
        let seconds: Int
        var description: String { "the proof did not return within \(seconds) s" }
    }

    func wait(timeout seconds: Int) throws -> Data {
        guard done.wait(timeout: .now() + .seconds(seconds)) == .success else { throw TimedOut(seconds: seconds) }
        return try result!.get()
    }
}
