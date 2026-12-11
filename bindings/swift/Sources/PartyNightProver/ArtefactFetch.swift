import Foundation
import Pnp

/// The artefact fetch (`pnp_artefacts_fetch`): what an app runs before its
/// first transaction — the network's deployed set (the three proving
/// locations' `.prover` / `.verifier` / `.bzkir` and the SRS of their k:
/// twelve files, about 30 MB) from `source` into `cacheDir`, every file
/// verified against the manifest's pinned SHA-256 before it gets its name;
/// nothing transferred for a file already there under its pin, a `.part`
/// resumed, a wrong file under its final name refused by name and never
/// silently refetched. After the files, the key index of each proving
/// location is installed beside its `.prover`, so the first transaction does
/// not pay for it.
///
/// `network` defaults to ``Network/ledger9`` (generation 10, from
/// `srs.midnight.network`); ``Network/testnet02`` is ledger 8 (legacy, for
/// local networks). `source`: nil is the network's own source; `http(s)://…`
/// an HTTP base laid out the same way; anything else a directory laid out
/// like it (a bundle, a LAN mirror — or, in the simulator, a cache on the
/// Mac's own disk). Blocks for the whole transfer: call it off the main
/// thread. Not a job of the runtime — a transaction may run beside it and
/// `pnp_cancel(0)` does not reach it; `progress` returning `false` is its
/// cancel (`PNP_ERR_CANCELLED`, the part kept). The cache holds public
/// parameters only.
public enum ArtefactFetch {
    public typealias Failure = NativeProver.Failure

    /// One progress report of a fetch (`PnpArtefactsProgress`, its path copied
    /// out of the library's buffer, which lives only during the callback).
    public struct Progress: Sendable, Equatable {
        /// The bucket path of the file in flight (for a key index, the
        /// `.prover`'s path with `#index`).
        public let path: String
        /// Bytes of that file on disk so far, and its length.
        public let done: UInt64
        public let total: UInt64
        /// The same over the whole set: the one progress bar.
        public let setDone: UInt64
        public let setTotal: UInt64
        /// The step's 0-based index (the files, then one step per key index)
        /// and the count of steps.
        public let file: Int
        public let files: Int

        public init(path: String, done: UInt64, total: UInt64, setDone: UInt64, setTotal: UInt64,
                    file: Int, files: Int) {
            self.path = path
            self.done = done
            self.total = total
            self.setDone = setDone
            self.setTotal = setTotal
            self.file = file
            self.files = files
        }

        init(_ report: PnpArtefactsProgress) {
            self.init(path: report.path.map { String(cString: $0) } ?? "", done: report.done,
                      total: report.total, setDone: report.set_done, setTotal: report.set_total,
                      file: Int(report.file), files: Int(report.files))
        }
    }

    /// The deployed set's paths under the cache, for a host that wants to
    /// look before it fetches: ``Network/deployedSet`` of `network`.
    public static func deployedSet(network: Network = .ledger9) -> [String] {
        network.deployedSet
    }

    private final class Observer {
        let report: (Progress) -> Bool
        init(_ report: @escaping (Progress) -> Bool) { self.report = report }
    }

    /// Fetch the network's deployed set; `progress` is called on THIS thread
    /// every 1 MiB, at the end of every file and once per key index
    /// (`setDone` / `setTotal` is the one bar) and returns whether to go on.
    public static func fetch(network: Network = .ledger9, into cacheDir: URL, source: String? = nil,
                             progress: @escaping (Progress) -> Bool = { _ in true }) throws {
        try run(progress) { callback, user in
            network.name.withCString { net in
                cacheDir.path.withCString { dir in
                    withOptionalCString(source) { src in
                        pnp_artefacts_fetch(net, dir, src, callback, user)
                    }
                }
            }
        }
    }

    /// Fetch the SRS of one `k` (`bls_midnight_2p<k>`, pinned in the
    /// network's manifest for k = 3 to 25) — what a dApp circuit of another
    /// size than the built-in ones needs. The same cache, source, callback
    /// and cancel as `fetch`; `PNP_ERR_FORMAT` for a k the manifest does not
    /// pin.
    public static func fetchSrs(k: UInt32, network: Network = .ledger9, into cacheDir: URL,
                                source: String? = nil,
                                progress: @escaping (Progress) -> Bool = { _ in true }) throws {
        try run(progress) { callback, user in
            network.name.withCString { net in
                cacheDir.path.withCString { dir in
                    withOptionalCString(source) { src in
                        pnp_artefacts_fetch_srs(net, k, dir, src, callback, user)
                    }
                }
            }
        }
    }

    /// The text of the last fetch failure: the file, the source and the
    /// reason. Empty after a success. One text for the process, as
    /// `TransactionProver.lastError`'s: a fetch failing on another thread in
    /// between replaces it.
    public static func lastError() -> String {
        readLastError { pnp_artefacts_last_error($0, $1) }
    }

    private static func run(_ progress: @escaping (Progress) -> Bool,
                            _ call: (PnpArtefactsCallback, UnsafeMutableRawPointer) -> Int32) throws {
        let observer = Observer(progress)
        let rc = withExtendedLifetime(observer) {
            call({ user, report in
                guard let user, let report else { return 0 }
                let observer = Unmanaged<Observer>.fromOpaque(user).takeUnretainedValue()
                return observer.report(Progress(report.pointee)) ? 0 : 1
            }, Unmanaged.passUnretained(observer).toOpaque())
        }
        guard rc == PNP_OK else { throw Failure(code: rc, what: lastError()) }
    }

    private static func withOptionalCString<T>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
        guard let string, !string.isEmpty else { return body(nil) }
        return string.withCString { body($0) }
    }
}
