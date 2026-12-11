// The Swift package's sources (bindings/swift/Sources/PartyNightProver)
// exercised on the Mac, where a box without Xcode can still run them: the same
// source, the same C ABI, the host's libpnp.a (ios/swift-smoke.sh builds and
// runs it). The fixtures and goldens are ledger 8 transactions, so the prover
// and the fetch name ledger 8 (`.testnet02`); the package's default is ledger 9.
//
//   swift-smoke <artefact dir> <goldens/tx.txt> <fixtures/tx dir> [zk-params source dir for the fetch]
//
// What it holds:
//   1. every embedded transaction fixture through TransactionProver.proveFixture at its
//      seed hashes as goldens/tx.txt records (the golden through the Swift surface);
//   2. the shielded transfer's bytes through the production path — checkTransaction,
//      estimateTransaction, proveTransaction — with the snapshot and the ring read
//      after: four proofs, the plan and four tx_proof events, a digest that differs
//      from the golden's (fresh entropy) and from a second call's;
//   3. ArtefactFetch.fetch from a directory laid out like the bucket into a fresh cache:
//      the twelve files land, the bar reaches setTotal, a second fetch transfers none;
//   4. frameKeys: the framing's bytes, and an empty part refused before the call.
// Exit 0 when every line says ok.
import CryptoKit
import Foundation
import Pnp

func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

var failed = 0
func check(_ ok: Bool, _ what: String) {
    print("\(ok ? "ok  " : "FAIL") \(what)")
    if !ok { failed += 1 }
}

let args = CommandLine.arguments
guard args.count >= 4 else {
    FileHandle.standardError.write("usage: swift-smoke <artefact dir> <goldens/tx.txt> <fixtures/tx dir> [source dir]\n".data(using: .utf8)!)
    exit(2)
}
let artefacts = URL(fileURLWithPath: args[1])
let goldens = TxGoldenLines.parse(try String(contentsOfFile: args[2], encoding: .utf8))
let fixtures = URL(fileURLWithPath: args[3])
let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("pnp-swift-smoke-\(getpid())")
try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)

let prover = TransactionProver(network: .testnet02, artefactDir: artefacts, scratchDir: scratch, memoryBytes: 0, threads: 0,
                               deadlineMs: 0)

// 1. The goldens through the seeded twin (the five the library embeds).
for name in ["shielded-transfer", "fallible-transfer", "claim-rewards", "empty-offer", "guaranteed-only"] {
    guard let golden = goldens[name] else { check(false, "\(name): no golden line"); continue }
    let t0 = Date()
    do {
        let proven = try prover.proveFixture(name, seed: golden.seed)
        let got = sha256(proven)
        let snap = try prover.progress()
        check(got == golden.sha256, "\(name) seed \(golden.seed): \(proven.count) B, \(Int(Date().timeIntervalSince(t0) * 1000)) ms, sha256 \(got.prefix(16))… \(got == golden.sha256 ? "== golden" : "!= golden \(golden.sha256.prefix(16))…")")
        check(snap.proofs_done == golden.proofs && snap.proofs_total == golden.proofs, "\(name): the snapshot after says \(snap.proofs_done)/\(snap.proofs_total) proofs (golden \(golden.proofs))")
    } catch let f as NativeProver.Failure {
        check(false, "\(name): code \(f.code) \(f.what ?? "")")
    }
}

// 2. The production path over the shielded transfer's bytes.
let shielded = try Data(contentsOf: fixtures.appendingPathComponent("shielded-transfer.unproven"))
do {
    let c = try prover.checkTransaction(shielded)
    check(c.proofs == 4 && c.k_max == 15 && c.k_min == 13 && c.external == 0 && c.bytes_in == UInt64(shielded.count),
          "check: \(c.proofs) proofs, k \(c.k_min)…\(c.k_max), external \(c.external), bytes_in \(c.bytes_in), \(c.check_ms) ms")
    let e = try prover.estimateTransaction(shielded)
    check(e.proofs == 4 && e.k_max == 15 && e.wall_ms_lo <= e.wall_ms && e.wall_ms <= e.wall_ms_hi && e.wall_ms > 0 && e.concurrency >= 1,
          "estimate: \(e.proofs) proofs, concurrency \(e.concurrency), peak \(e.peak_bytes >> 20) MiB of \(e.total_bytes >> 20) MiB, wall \(e.wall_ms) ms [\(e.wall_ms_lo), \(e.wall_ms_hi)], fits \(e.fits)")
    _ = try prover.events()   // drain what the fixtures left
    let t0 = Date()
    let first = try prover.proveTransaction(shielded)
    let wall = Int(Date().timeIntervalSince(t0) * 1000)
    let snap = try prover.progress()
    let ring = try prover.events()
    let txEvents = ring.filter { $0.kind == UInt64(PNP_EVENT_TX_PROOF) }.map { ($0.a, $0.b) }
    check(snap.proofs_done == 4 && snap.proofs_total == 4 && snap.state == UInt64(PNP_PROGRESS_IDLE),
          "prove (OS entropy): \(first.count) B in \(wall) ms; snapshot \(snap.proofs_done)/\(snap.proofs_total), state \(snap.state)")
    check(txEvents.map { $0.0 } == [0, 1, 2, 3, 4] && txEvents.allSatisfy { $0.1 == 4 },
          "ring: tx_proof events \(txEvents) (the plan, then four)")
    let golden = goldens["shielded-transfer"]!.sha256
    check(sha256(first) != golden, "prove (OS entropy): sha256 \(sha256(first).prefix(16))… differs from the golden, as fresh entropy must")
    let second = try prover.proveTransaction(shielded)
    check(first != second && first.count == second.count, "a second call: \(second.count) B, different bytes, the same length")
} catch let f as NativeProver.Failure {
    check(false, "production path: code \(f.code) \(f.what ?? "")")
}

// 3. The fetch from a directory source into a fresh cache.
if args.count >= 5 {
    let cache = scratch.appendingPathComponent("cache")
    var last: ArtefactFetch.Progress?
    var reports = 0
    do {
        let t0 = Date()
        try ArtefactFetch.fetch(network: .testnet02, into: cache, source: args[4]) { r in reports += 1; last = r; return true }
        let present = ArtefactFetch.deployedSet(network: .testnet02).filter { FileManager.default.fileExists(atPath: cache.appendingPathComponent($0).path) }.count
        check(present == 12 && last.map { $0.setDone == $0.setTotal && $0.files == 12 } == true,
              "fetch from \(args[4]): \(present)/12 files in \(Int(Date().timeIntervalSince(t0) * 1000)) ms, \(reports) reports, set \(last?.setDone ?? 0)/\(last?.setTotal ?? 0)")
        reports = 0
        try ArtefactFetch.fetch(network: .testnet02, into: cache, source: args[4]) { r in reports += 1; last = r; return true }
        check(reports == 12 && last.map { $0.setDone == $0.setTotal } == true, "fetch again: \(reports) reports (one per file verified in place), nothing transferred")
        // A cancel from the callback: the first report stops it.
        let cache2 = scratch.appendingPathComponent("cache2")
        do {
            try ArtefactFetch.fetch(network: .testnet02, into: cache2, source: args[4]) { _ in false }
            check(false, "a callback returning false should cancel")
        } catch let f as NativeProver.Failure {
            check(f.code == PNP_ERR_CANCELLED, "a callback returning false: code \(f.code) (PNP_ERR_CANCELLED = \(PNP_ERR_CANCELLED))")
        }
    } catch let f as NativeProver.Failure {
        check(false, "fetch: code \(f.code) \(f.what ?? "")")
    }
}

// 4. The keys framing.
do {
    let framed = try TransactionProver.frameKeys(["b": ProvingKeyMaterial(irSource: Data([1]), proverKey: Data([2, 2]), verifierKey: Data([3, 3, 3])),
                                                 "a": ProvingKeyMaterial(irSource: Data([9]), proverKey: Data([8]), verifierKey: Data([7]))])
    let want: [UInt8] = [2, 0, 0, 0,
                         1, 0, 0, 0, 0x61, 1, 0, 0, 0, 9, 1, 0, 0, 0, 8, 1, 0, 0, 0, 7,
                         1, 0, 0, 0, 0x62, 1, 0, 0, 0, 1, 2, 0, 0, 0, 2, 2, 3, 0, 0, 0, 3, 3, 3]
    check(Array(framed) == want, "frameKeys: \(framed.count) B, sorted by location, little-endian lengths")
    check((try? TransactionProver.frameKeys([:])).map { Array($0) == [0, 0, 0, 0] } == true, "frameKeys([:]) is the 4-byte zero count")
    do {
        _ = try TransactionProver.frameKeys(["x": ProvingKeyMaterial(irSource: Data(), proverKey: Data([1]), verifierKey: Data([1]))])
        check(false, "an empty part must be refused")
    } catch let f as NativeProver.Failure {
        check(f.code == PNP_ERR_FORMAT, "frameKeys: an empty part is PNP_ERR_FORMAT before the call")
    }
    // A supplied key of bytes that are not key material (or, decoded, one
    // for a built-in location) is PNP_ERR_FORMAT, named in `what`.
    do {
        _ = try prover.checkTransaction(shielded, keys: ["midnight/zswap/spend": ProvingKeyMaterial(irSource: Data([1]), proverKey: Data([1]), verifierKey: Data([1]))])
        check(false, "a supplied key of three junk bytes must be refused")
    } catch let f as NativeProver.Failure {
        check(f.code == PNP_ERR_FORMAT && !(f.what ?? "").isEmpty, "a junk supplied key: code \(f.code) (PNP_ERR_FORMAT = \(PNP_ERR_FORMAT)), \"\(f.what ?? "")\"")
    }
}

try? FileManager.default.removeItem(at: scratch)
print(failed == 0 ? "\nall ok" : "\n\(failed) FAILED")
exit(failed == 0 ? 0 : 1)

/// `fixture seed proofs sha256 erased` (goldens/tx.txt); the harness has
/// the same parser in TransactionRunner.swift, which is an app target's
/// file and not compiled here.
enum TxGoldenLines {
    struct Line { let seed: UInt64; let proofs: UInt64; let sha256: String }
    static func parse(_ text: String) -> [String: Line] {
        var out: [String: Line] = [:]
        for line in text.split(separator: "\n") {
            let f = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard f.count >= 5, !f[0].hasPrefix("#"), let seed = UInt64(f[1]), let proofs = UInt64(f[2]) else { continue }
            out[f[0]] = Line(seed: seed, proofs: proofs, sha256: f[3])
        }
        return out
    }
}
