import Foundation
@testable import PartyNightProver
import XCTest

/// The library's fetch beside the system's, on the same URL: the SRS of
/// k = 10 (`bls_midnight_2p10`, 196,996 bytes) from each network's own
/// source, once through `ArtefactFetch` (reqwest on rustls inside the
/// library) into an empty directory and once through URLSession, about
/// 0.8 MB in all. Both results are printed and, with `PNP_TEST_OUTPUT_DIR`,
/// written to `fetch-beside-urlsession.txt`. When the system reaches the
/// file and the library does not, the fault is the library's network setup,
/// not the phone's network (on the first device run it was: rustls had no
/// roots on iOS), and the test fails. When neither reaches either source,
/// the hosts are down or the machine has no network: there is nothing to
/// compare, and the test skips with that reason, under `PNP_TEST_STRICT=1`
/// too — an outage of the hosts is not a gap of the run. The test reaches
/// the two hosts over the internet; `PNP_TEST_NETWORK=0` leaves it out (the
/// release workflow does).
final class FetchTests: XCTestCase {
    /// Each network's own source: the `bucket` of its manifest in
    /// `rust/crates/tx/pnp-artefacts/manifests` (held to the files below
    /// wherever the repository is readable).
    static let sources: [(network: Network, base: String)] = [
        (.ledger9, "https://srs.midnight.network"),
        (.testnet02, "https://midnight-s3-fileshare-dev-eu-west-1.s3.eu-west-1.amazonaws.com"),
    ]
    static let k: UInt32 = 10
    static let file = "bls_midnight_2p10"
    static let bytes = 196_996

    func testTheSourcesAreTheManifests() throws {
        for (network, base) in Self.sources {
            let data = try Support.repositoryFile("rust/crates/tx/pnp-artefacts/manifests/\(network.name).json")
            let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(manifest["bucket"] as? String, base, network.name)
        }
    }

    func testTheFetchBesideURLSession() async throws {
        if Support.environment["PNP_TEST_NETWORK"] == "0" {
            throw XCTSkip("the live HTTPS check is off (PNP_TEST_NETWORK=0): it reaches "
                          + Self.sources.map(\.base).joined(separator: " and "))
        }
        var record: [String] = []
        var libraryOnlyFailed: [String] = []
        var reached = false
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        for (network, base) in Self.sources {
            let url = try XCTUnwrap(URL(string: "\(base)/\(Self.file)"))

            // The system: URLSession, an ephemeral session, no cache.
            var system = "URLSession: "
            var systemBytes: Data?
            let started = Date()
            do {
                var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 60)
                request.httpMethod = "GET"
                let (data, response) = try await session.data(for: request)
                let status = (response as? HTTPURLResponse)?.statusCode ?? -1
                system += "HTTP \(status), \(data.count) bytes"
                if status == 200 { systemBytes = data }
            } catch let error as URLError {
                let under = (error.userInfo[NSUnderlyingErrorKey] as? Error).map { " (\($0))" } ?? ""
                system += "URLError \(error.code.rawValue): \(error.localizedDescription)\(under)"
            } catch {
                system += "\(error)"
            }
            system += " in \(Int(Date().timeIntervalSince(started) * 1000)) ms"

            // The library: ArtefactFetch from the network's own source.
            let dir = Support.scratch.appendingPathComponent("fetch-\(network.name)-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: dir) }
            var library = "ArtefactFetch: "
            var libraryBytes: Data?
            let began = Date()
            do {
                try ArtefactFetch.fetchSrs(k: Self.k, network: network, into: dir)
                libraryBytes = try Data(contentsOf: dir.appendingPathComponent(Self.file))
                library += "\(libraryBytes?.count ?? 0) bytes, pinned"
            } catch {
                library += "\(error)"
            }
            library += " in \(Int(Date().timeIntervalSince(began) * 1000)) ms"

            let line = "\(network.name) \(url.absoluteString)\n  \(system)\n  \(library)"
            print(line)
            record.append(line)
            if systemBytes != nil || libraryBytes != nil { reached = true }
            if let system = systemBytes, let library = libraryBytes {
                XCTAssertEqual(library.count, Self.bytes, network.name)
                XCTAssertEqual(Support.sha256(system), Support.sha256(library), "\(network.name): the same bytes both ways")
            } else if systemBytes != nil {
                libraryOnlyFailed.append("\(network.name): \(library)")
            }
        }
        if let out = try Support.outputFile("fetch-beside-urlsession.txt") {
            try (record.joined(separator: "\n") + "\n").write(to: out, atomically: true, encoding: .utf8)
        }
        XCTAssertTrue(libraryOnlyFailed.isEmpty,
                      "the system reached the source and the library did not: \(libraryOnlyFailed.joined(separator: "; "))")
        if !reached {
            throw XCTSkip("neither URLSession nor the library reached either source, so there is nothing to "
                          + "compare: the hosts are down or this machine has no network (not a fault of the "
                          + "library). \(record.joined(separator: "; "))")
        }
    }

    /// A fetch's failure text carries the whole error chain, which can pass
    /// the 512 bytes `lastError()` reads first: here a long base URL (named
    /// twice in the text) on a port nobody listens on, no network needed.
    /// The text is read whole, down to the deepest cause.
    func testALongFailureIsReadWhole() throws {
        let base = "http://127.0.0.1:1/" + String(repeating: "x", count: 400)
        let dir = Support.scratch.appendingPathComponent("fetch-refused-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            try ArtefactFetch.fetchSrs(k: Self.k, network: .ledger9, into: dir, source: base)
            XCTFail("a port nobody listens on answered")
        } catch let failure as ArtefactFetch.Failure {
            let what = try XCTUnwrap(failure.what)
            XCTAssertEqual(failure.code, PNP_ERR_IO, what)
            XCTAssertGreaterThan(what.utf8.count, 512, what)
            XCTAssertTrue(what.lowercased().contains("refused"), "the deepest cause is in the text: \(what)")
            XCTAssertEqual(ArtefactFetch.lastError(), what)
        }
    }

    func testTheLastErrorIsReadAgainWhenLong() {
        // What the C side does: the text NUL-terminated into `cap` bytes,
        // truncated, and its full length returned.
        func reader(_ texts: [String]) -> (UnsafeMutablePointer<UInt8>?, Int) -> Int {
            var calls = 0
            return { out, cap in
                let bytes = Array(texts[min(calls, texts.count - 1)].utf8)
                calls += 1
                if let out, cap > 0 {
                    let n = min(bytes.count, cap - 1)
                    for i in 0..<n { out[i] = bytes[i] }
                    out[n] = 0
                }
                return bytes.count
            }
        }
        let short = String(repeating: "a", count: 511)
        XCTAssertEqual(readLastError(reader([short])), short)
        let long = String(repeating: "b", count: 1500) + ": the deepest cause"
        XCTAssertEqual(readLastError(reader([long])), long)
        // A text that grew between the two reads: as far as it fits, no third read.
        let longer = long + ": and another thread's"
        XCTAssertEqual(readLastError(reader([long, longer])), String(longer.prefix(long.utf8.count)))
        XCTAssertEqual(readLastError(reader([""])), "")
    }
}
