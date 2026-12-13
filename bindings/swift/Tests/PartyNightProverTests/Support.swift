import CryptoKit
import Foundation
import PartyNightProver
import XCTest

/// What the tests share: the environment they read, the artefact cache, the
/// bundled fixtures and the recorded digests.
///
/// The environment (with `xcodebuild test`, set each as `TEST_RUNNER_<name>`;
/// scripts/test-swift-package.sh does):
/// - `PNP_ARTEFACT_SOURCE`: where the artefacts come from — a directory laid
///   out like the networks' sources (in the simulator, a cache on the Mac's
///   disk), `bundle:<name>` for such a directory inside the host application's
///   bundle (on a device, the test host carries one), an `http(s)://` base, or
///   `network` for each network's own source; unset, each network's own
///   source too. A source over the network (`network`, an `http(s)://` base)
///   starts from an emptied artefact cache, so the run proves the transfer;
/// - `PNP_TEST_STRICT=1`: what a test cannot do (no artefacts, a library
///   without the measurement entries, a repository it cannot read) fails it
///   instead of skipping it — the gate's setting;
/// - `PNP_TEST_NETWORK=0`: `FetchTests`' live HTTPS check, which reaches both
///   networks' hosts over the internet, skips (the release workflow's
///   setting); an outage of both hosts is a skip either way, strict or not;
/// - `PNP_TEST_OUTPUT_DIR`: a directory the proven ledger 9 transaction is
///   written to, for a verification outside the test (the ledger's own state
///   application, `pnp-ledger9-fixtures`' `verify` example); a relative path is
///   under the app's home directory (on a device, the host app's container).
enum Support {
    static let environment = ProcessInfo.processInfo.environment
    static var strict: Bool { environment["PNP_TEST_STRICT"] == "1" }

    struct Required: Error, CustomStringConvertible {
        let reason: String
        var description: String { "required by PNP_TEST_STRICT=1: \(reason)" }
    }

    /// Skip, or fail under `PNP_TEST_STRICT=1`.
    /// `PNP_TEST_CPU_ONLY=1`: a simulator with no real GPU behind it. GitHub's
    /// macOS runners have a paravirtual one, on which the simulator's Metal
    /// host crashed while the shaders compiled (the nightly of 0.1.2). Every
    /// prover of the tests is then on the CPU, and the tests of the GPU's
    /// selection skip.
    static var cpuOnly: Bool { environment["PNP_TEST_CPU_ONLY"] == "1" }

    /// `selection`, or the CPU under `PNP_TEST_CPU_ONLY`.
    static func gpu(_ selection: GpuSelection) -> GpuSelection { cpuOnly ? .cpu : selection }

    /// Skips a test of the GPU's selection under `PNP_TEST_CPU_ONLY`.
    static func needsAGpuToSelect() throws {
        if cpuOnly { throw XCTSkip("PNP_TEST_CPU_ONLY: no GPU to select in this simulator") }
    }

    static func unavailable(_ reason: String) throws -> Never {
        if strict { throw Required(reason: reason) }
        throw XCTSkip(reason)
    }

    /// `name` in `PNP_TEST_OUTPUT_DIR`, the directory created; nil when unset.
    static func outputFile(_ name: String) throws -> URL? {
        guard let dir = environment["PNP_TEST_OUTPUT_DIR"], !dir.isEmpty else { return nil }
        let base = dir.hasPrefix("/") ? URL(fileURLWithPath: dir)
                                      : URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(dir)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base.appendingPathComponent(name)
    }

    // MARK: The repository, when the test can read it

    /// The repository root, from this file's path: readable on the Mac and in
    /// the simulator (which shares the Mac's file system), not on a device.
    static let repository: URL? = {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // PartyNightProverTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // swift
            .deletingLastPathComponent()  // bindings
            .deletingLastPathComponent()
        let marker = root.appendingPathComponent("rust/crates/host/pnp-ffi/include/pnp.h")
        return FileManager.default.isReadableFile(atPath: marker.path) ? root : nil
    }()

    static func repositoryFile(_ path: String) throws -> Data {
        guard let root = repository else {
            try unavailable("the repository is not readable from here (a device): \(path)")
        }
        return try Data(contentsOf: root.appendingPathComponent(path))
    }

    // MARK: Fixtures and digests

    /// A transaction fixture from the test bundle's `Fixtures`. The fixtures
    /// are Midnight-derived and not in the repository: `ci/fetch-fixtures.sh`
    /// makes them in the fixture cache and `scripts/test-swift-package.sh`
    /// copies the two the tests prove into `Fixtures` before it builds
    /// (`ledger9-shielded-transfer.unproven`, `ledger8-shielded-transfer.unproven`).
    /// Missing: a skip, or a failure under `PNP_TEST_STRICT=1`.
    static func fixture(_ name: String) throws -> Data {
        guard let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Fixtures") else {
            try unavailable("fixture \(name) is not in the test bundle (ci/fetch-fixtures.sh, then scripts/test-swift-package.sh copies it)")
        }
        return try Data(contentsOf: url)
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// `rust/crates/test/pnp-conformance/goldens/tx.txt` at seed 42, for the
    /// fixtures the library embeds: name, proofs, SHA-256 of the proven
    /// transaction. `GoldenTests.testRecordedDigestsAreTheGoldens` holds them
    /// to the file wherever the repository is readable.
    static let goldens: [(name: String, proofs: Int, sha256: String)] = [
        ("shielded-transfer", 4, "4e99b9b378b2bdc6014d151aed3f677752573c4d64461938557cfd3559e3e56f"),
        ("fallible-transfer", 5, "c9db04cebd1b81098cef11c9ac314a1a6e327e589d0da4e81adf6cb931ea0775"),
        ("claim-rewards", 0, "e926a07cde86ce087b7cc8eebb5f26a06cfcdf4054e8071a3af7451295bac30d"),
        ("empty-offer", 1, "453b6bfdda99e0befc876f498883f9a336f5846b3bc04f77b57d833dbd590aca"),
        ("guaranteed-only", 2, "05236328b8447c683d2f85db75c9591c4a9cb9d06297235814545eb6b7a9edfc"),
    ]

    /// The ledger 9 shielded transfer's pin in
    /// `rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json`.
    static let ledger9ShieldedTransferSha256 = "eb07fea77e6d5e5430cc7b0bc15d75b60640ec3e821629cff4621181565a3afd"

    /// The ledger 8 shielded transfer's pin in
    /// `rust/crates/test/pnp-conformance/fixtures/tx/manifest.txt`.
    static let ledger8ShieldedTransferSha256 = "4b9f1cd17cd865f703762c9c48b7a2deb41705489db33c529e472fed4f9d7232"

    // MARK: Artefacts

    /// The artefact cache of the tests: in Caches, so that a second run in the
    /// same simulator or on the same device finds the files verified in place.
    static let cache: URL = {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return caches.appendingPathComponent("pnp-swift-tests/zk-params", isDirectory: true)
    }()

    static let scratch: URL = {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let url = caches.appendingPathComponent("pnp-swift-tests/scratch", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }()

    private static let lock = NSLock()
    nonisolated(unsafe) private static var fetched: [String: Result<Void, Error>] = [:]
    nonisolated(unsafe) private static var emptied = false

    /// The network's deployed set in `cache`, fetched once per process.
    static func artefacts(_ network: Network) throws -> URL {
        lock.lock()
        defer { lock.unlock() }
        if fetched[network.name] == nil {
            var source = environment["PNP_ARTEFACT_SOURCE"].flatMap { $0.isEmpty ? nil : $0 }
            let overTheNetwork = source == "network" || source?.hasPrefix("http://") == true
                || source?.hasPrefix("https://") == true
            if source == "network" { source = nil }
            if overTheNetwork && !emptied {
                try? FileManager.default.removeItem(at: cache)
                emptied = true
            }
            if let name = source, name.hasPrefix("bundle:") {
                source = Bundle.main.url(forResource: String(name.dropFirst("bundle:".count)), withExtension: nil)?.path
                    ?? "\(Bundle.main.bundlePath)/\(name.dropFirst("bundle:".count)) (missing)"
            }
            let started = Date()
            fetched[network.name] = Result {
                try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
                try ArtefactFetch.fetch(network: network, into: cache, source: source)
            }
            let ms = Int(Date().timeIntervalSince(started) * 1000)
            print("artefacts \(network.name) from \(source ?? "the network's source"): \(ms) ms")
        }
        switch fetched[network.name]! {
        case .success:
            return cache
        case .failure(let error):
            try unavailable("the \(network.name) artefacts could not be fetched: \(error)")
        }
    }
}
