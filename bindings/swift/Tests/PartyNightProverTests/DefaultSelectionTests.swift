import Foundation
@testable import PartyNightProver
import XCTest

/// The default accelerator selection as an app meets it. The test starts from a
/// process that has chosen nothing (the package's own state reset through its
/// test hook, the C library's policy put at the CPU underneath), so it holds
/// whatever ran before it in the process.
final class DefaultSelectionTests: XCTestCase {
    func testTheFirstDefaultProofProbesAndLaterOnesKeepTheChoice() throws {
        try Support.needsAGpuToSelect()
        let tx = try Support.fixture("ledger9-shielded-transfer.unproven")
        let prover = TransactionProver(artefactDir: try Support.artefacts(.ledger9), scratchDir: Support.scratch)
        XCTAssertEqual(prover.gpu, .processDefault)
        defer { _ = try? Gpu.select(.auto) }

        var status = PnpGpuStatus()
        XCTAssertEqual(pnp_gpu_auto(GpuMode.cpu.rawValue, 0, 0, 0, &status), PNP_OK)
        Gpu.resetProcessChoiceForTesting()

        // The first default proof of a process asks the device's probe.
        _ = try prover.proveTransaction(tx)
        let after = try Gpu.status()
        print("default selection: mode \(after.mode) backend \(after.backend) reason \(after.reason), probe \(after.probe_points) points, cpu \(after.cpu_ms) ms, gpu \(after.gpu_ms) ms")
        XCTAssertEqual(after.mode, UInt64(GpuMode.auto.rawValue), "the first default proof did not probe")
        XCTAssertNotEqual(after.reason, 0)

        // A later one keeps the process's choice and does not select again: with
        // the C policy moved to the CPU underneath, it stays there.
        XCTAssertEqual(pnp_gpu_auto(GpuMode.cpu.rawValue, 0, 0, 0, &status), PNP_OK)
        _ = try prover.proveTransaction(tx)
        XCTAssertEqual(try Gpu.status().mode, UInt64(GpuMode.cpu.rawValue), "a later default proof selected again")
    }
}
