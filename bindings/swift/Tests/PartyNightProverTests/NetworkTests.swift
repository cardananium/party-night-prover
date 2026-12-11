import Foundation
import PartyNightProver
import XCTest

/// The network and ledger options, without the prover: what each default is,
/// and that the deployed sets are the manifests'.
final class NetworkTests: XCTestCase {
    func testLedgerNineIsTheDefault() {
        XCTAssertEqual(TransactionProver().network, .ledger9)
        XCTAssertEqual(TransactionProver().ledger, .v9)
        XCTAssertEqual(ArtefactFetch.deployedSet(), Network.ledger9.deployedSet)
        XCTAssertEqual(Network.all.first, .ledger9)
    }

    func testLedgerEightIsReachedByName() {
        XCTAssertEqual(Network(named: "testnet-02"), .testnet02)
        XCTAssertEqual(Network.testnet02.ledger, .v8)
        XCTAssertEqual(TransactionProver(network: .testnet02).ledger, .v8)
        XCTAssertEqual(Network(named: "ledger-9"), .ledger9)
        XCTAssertNil(Network(named: "mainnet"))
        XCTAssertEqual(Network(ledger: .v8), .testnet02)
        XCTAssertEqual(Network(ledger: .v9), .ledger9)
    }

    func testTheLedgerCrossesTheAbiByName() {
        // 0 in PnpTxConfig.ledger would be ledger 8 for an older caller; the
        // package always names the epoch.
        XCTAssertEqual(Ledger.v9.abiValue, PNP_LEDGER_V9)
        XCTAssertEqual(Ledger.v8.abiValue, PNP_LEDGER_V8)
        XCTAssertNotEqual(Ledger.v9.abiValue, 0)
        XCTAssertEqual(Ledger.v9.artefactGeneration, 10)
        XCTAssertEqual(Ledger.v8.artefactGeneration, 9)
    }

    func testDeployedSetsFollowTheNetwork() {
        let nine = ArtefactFetch.deployedSet(network: .ledger9)
        let eight = ArtefactFetch.deployedSet(network: .testnet02)
        XCTAssertEqual(nine.count, 12)
        XCTAssertEqual(eight.count, 12)
        XCTAssertTrue(nine.contains("zswap/10/spend.prover"))
        XCTAssertTrue(nine.contains("dust/10/spend.bzkir"))
        XCTAssertFalse(nine.contains { $0.contains("/9/") })
        XCTAssertTrue(eight.contains("zswap/9/output.verifier"))
        XCTAssertFalse(eight.contains { $0.contains("/10/") })
        XCTAssertEqual(Array(nine.prefix(3)), ["bls_midnight_2p13", "bls_midnight_2p14", "bls_midnight_2p15"])
    }

    /// Each network's deployed set is what pnp-artefacts' manifest makes of it:
    /// the SRS of every proving location's k, ascending, then the prover,
    /// verifier and IR of each proving location in the manifest's order (as
    /// the JavaScript packages compute it).
    func testDeployedSetsAreTheManifests() throws {
        for network in Network.all {
            let data = try Support.repositoryFile("rust/crates/tx/pnp-artefacts/manifests/\(network.name).json")
            let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(manifest["network"] as? String, network.name)
            // "9" for ledger-9, "8.1.0" for testnet-02: the epoch is the major version.
            let ledger = (manifest["ledger"] as? String)?.split(separator: ".").first.map(String.init)
            XCTAssertEqual(ledger, String(network.ledger.rawValue))
            XCTAssertEqual(manifest["generation"] as? Int, network.ledger.artefactGeneration)
            let keys = try XCTUnwrap(manifest["keys"] as? [[String: Any]])
            let srs = try XCTUnwrap(manifest["srs"] as? [[String: Any]])
            let proving = keys.filter { $0["k"] is Int }
            var expected: [String] = []
            for k in Set(proving.compactMap { $0["k"] as? Int }).sorted() {
                if let entry = srs.first(where: { $0["k"] as? Int == k }), let path = entry["path"] as? String {
                    expected.append(path)
                }
            }
            for key in proving {
                let files = try XCTUnwrap(key["files"] as? [String: [String: Any]])
                for part in ["prover", "verifier", "bzkir"] {
                    expected.append(try XCTUnwrap(files[part]?["path"] as? String))
                }
            }
            XCTAssertEqual(network.deployedSet, expected, "\(network.name)")
        }
    }

    func testFrameKeys() throws {
        XCTAssertEqual(try TransactionProver.frameKeys([:]), Data([0, 0, 0, 0]))
        let one = ProvingKeyMaterial(irSource: Data([1]), proverKey: Data([2, 2]), verifierKey: Data([3]))
        let framed = try TransactionProver.frameKeys(["b": one, "a": one])
        // count, then per key (sorted) four length-prefixed parts.
        XCTAssertEqual(framed.prefix(4), Data([2, 0, 0, 0]))
        XCTAssertEqual(framed.count, 4 + 2 * (4 + 1 + 4 + 1 + 4 + 2 + 4 + 1))
        XCTAssertEqual(framed[framed.startIndex + 8], UInt8(ascii: "a"))
        let empty = ProvingKeyMaterial(irSource: Data(), proverKey: Data([2]), verifierKey: Data([3]))
        XCTAssertThrowsError(try TransactionProver.frameKeys(["x": empty])) { error in
            XCTAssertEqual((error as? TransactionProver.Failure)?.code, PNP_ERR_FORMAT)
        }
    }

    func testFailureNamesItsCode() {
        let failure = TransactionProver.Failure(code: PNP_ERR_FORMAT, what: "a reason")
        XCTAssertEqual(failure.name, "PNP_ERR_FORMAT")
        XCTAssertEqual(failure.description, "PNP_ERR_FORMAT (-12): a reason")
    }

    func testTheLibraryAnswers() throws {
        let version = String(cString: pnp_version())
        XCTAssertFalse(version.isEmpty)
        print("libpnp \(version)")
        // Before any selection the policy reports its default; never an error.
        let status = try Gpu.status()
        XCTAssertLessThanOrEqual(status.mode, 2)
    }
}
