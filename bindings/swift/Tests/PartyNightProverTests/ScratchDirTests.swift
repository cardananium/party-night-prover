import Foundation
import XCTest
@testable import PartyNightProver

/// Where a prover with no `scratchDir` keeps its scratch and its key files' indexes.
final class ScratchDirTests: XCTestCase {
    /// Under Caches, which iOS purges only when storage runs low; never under the temporary
    /// directory, which it empties while the app is not running (every index would be
    /// installed again at the next launch).
    func testDefaultScratchDirIsUnderCachesNotTheTemporaryDirectory() {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let dir = TransactionProver.defaultScratchDir
        XCTAssertEqual(dir.lastPathComponent, "pnp-tx")
        XCTAssertEqual(dir.deletingLastPathComponent().standardizedFileURL.path, caches.standardizedFileURL.path)
        XCTAssertFalse(dir.standardizedFileURL.path.hasPrefix(FileManager.default.temporaryDirectory.standardizedFileURL.path))
    }
}
