import Pnp

/// An epoch of Midnight's ledger: the format of the transactions a
/// `TransactionProver` proves (`PnpTxConfig.ledger`).
public enum Ledger: UInt32, Sendable, CaseIterable, CustomStringConvertible {
    /// Ledger 8, the epoch of the 8.1 proof-server line: legacy, for local
    /// networks. Its built-in keys are artefact generation 9 (`zswap/9`,
    /// `dust/9`).
    case v8 = 8
    /// Ledger 9, the default: the retained built-in circuits and ZKIR 3
    /// contract proofs in one transaction. Its built-in keys are artefact
    /// generation 10 (`zswap/10`, `dust/10`).
    case v9 = 9

    /// The value `PnpTxConfig.ledger` carries: `PNP_LEDGER_V8` or `PNP_LEDGER_V9`.
    public var abiValue: UInt32 {
        switch self {
        case .v8: return PNP_LEDGER_V8
        case .v9: return PNP_LEDGER_V9
        }
    }

    /// The artefact generation of the epoch's built-in keys: the directory
    /// under `zswap/` and `dust/` in the artefact cache.
    public var artefactGeneration: Int {
        switch self {
        case .v8: return 9
        case .v9: return 10
        }
    }

    public var description: String { "ledger \(rawValue)" }
}

/// A network the prover knows: the artefact manifest the fetch reads (its
/// files, their SHA-256 pins and the source they come from) and the ledger
/// epoch of its transactions. The chain ID stays in the transaction; the
/// network only chooses the format and the built-in keys.
///
/// Two are built in, the two manifests the C library carries:
/// - ``ledger9`` (`"ledger-9"`), the default of every call that takes a
///   network: ledger 9, its files from `srs.midnight.network`;
/// - ``testnet02`` (`"testnet-02"`): ledger 8, legacy, for local networks.
public struct Network: Sendable, Hashable, CustomStringConvertible {
    /// The manifest's name, as `pnp_artefacts_fetch` takes it.
    public let name: String
    /// The epoch of the network's transactions.
    public let ledger: Ledger

    private init(name: String, ledger: Ledger) {
        self.name = name
        self.ledger = ledger
    }

    /// Ledger 9: the default network.
    public static let ledger9 = Network(name: "ledger-9", ledger: .v9)
    /// Ledger 8 (`"testnet-02"`): legacy, for local networks.
    public static let testnet02 = Network(name: "testnet-02", ledger: .v8)
    /// Every network the library has a manifest for, the default first.
    public static let all: [Network] = [.ledger9, .testnet02]

    /// The network a manifest name stands for; nil for a name the library has
    /// no manifest for.
    public init?(named name: String) {
        guard let network = Network.all.first(where: { $0.name == name }) else { return nil }
        self = network
    }

    /// The network whose transactions are of `ledger`.
    public init(ledger: Ledger) {
        self = ledger == .v8 ? .testnet02 : .ledger9
    }

    /// The deployed set: the paths, under the artefact cache, of what a
    /// transaction over the built-in circuits needs — the SRS of each proving
    /// location's `k` (13, 14, 15), then the `.prover`, `.verifier` and
    /// `.bzkir` of zswap/spend, zswap/output and dust/spend under the
    /// network's artefact generation. Twelve files; `ArtefactFetch.fetch`
    /// fetches exactly these (and installs the three key indices).
    public var deployedSet: [String] {
        let g = ledger.artefactGeneration
        var paths = ["bls_midnight_2p13", "bls_midnight_2p14", "bls_midnight_2p15"]
        for circuit in ["zswap/\(g)/spend", "zswap/\(g)/output", "dust/\(g)/spend"] {
            paths += ["\(circuit).prover", "\(circuit).verifier", "\(circuit).bzkir"]
        }
        return paths
    }

    public var description: String { name }
}
