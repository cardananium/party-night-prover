package com.cardananium.prover

/**
 * An epoch of Midnight's ledger: the format of the transactions a [TransactionProver] proves
 * (`PnpTxConfig.ledger`).
 */
public enum class Ledger(
    /** The value `PnpTxConfig.ledger` carries: `PNP_LEDGER_V8` or `PNP_LEDGER_V9`. */
    public val abiValue: Int,
    /** The artefact generation of the epoch's built-in keys: the directory under `zswap/` and `dust/` in the artefact cache. */
    public val artefactGeneration: Int,
) {
    /** Ledger 8, the epoch of the 8.1 proof-server line: legacy, for local networks. Built-in keys: generation 9. */
    V8(8, 9),

    /** Ledger 9, the default: the retained built-in circuits and ZKIR 3 contract proofs in one transaction. Built-in keys: generation 10. */
    V9(9, 10);

    override fun toString(): String = "ledger $abiValue"
}

/**
 * A network the prover knows: the artefact manifest the fetch reads (its files, their SHA-256
 * pins and the source they come from) and the ledger epoch of its transactions. The chain ID
 * stays in the transaction; the network only chooses the format and the built-in keys.
 *
 * Two are built in, the two manifests the C library carries:
 * - [Ledger9] (`"ledger-9"`), the default of every call that takes a network: ledger 9, its
 *   files from `srs.midnight.network`;
 * - [Testnet02] (`"testnet-02"`): ledger 8, legacy, for local networks.
 */
public class Network private constructor(
    /** The manifest's name, as `pnp_artefacts_fetch` takes it. */
    public val name: String,
    /** The epoch of the network's transactions. */
    public val ledger: Ledger,
) {
    /**
     * The deployed set: the paths, under the artefact cache, of what a transaction over the
     * built-in circuits needs: the SRS of each proving location's `k` (13, 14, 15), then the
     * `.prover`, `.verifier` and `.bzkir` of zswap/spend, zswap/output and dust/spend under the
     * network's artefact generation. Twelve files; [ArtefactFetch.fetch] fetches exactly these
     * (and installs the three key indices).
     */
    public val deployedSet: List<String>
        get() {
            val g = ledger.artefactGeneration
            val paths = mutableListOf("bls_midnight_2p13", "bls_midnight_2p14", "bls_midnight_2p15")
            for (circuit in listOf("zswap/$g/spend", "zswap/$g/output", "dust/$g/spend")) {
                paths += listOf("$circuit.prover", "$circuit.verifier", "$circuit.bzkir")
            }
            return paths
        }

    override fun equals(other: Any?): Boolean = other is Network && other.name == name
    override fun hashCode(): Int = name.hashCode()
    override fun toString(): String = name

    public companion object {
        /** Ledger 9: the default network. */
        @JvmField
        public val Ledger9: Network = Network("ledger-9", Ledger.V9)

        /** Ledger 8 (`"testnet-02"`): legacy, for local networks. */
        @JvmField
        public val Testnet02: Network = Network("testnet-02", Ledger.V8)

        /** Every network the library has a manifest for, the default first. */
        @JvmField
        public val all: List<Network> = listOf(Ledger9, Testnet02)

        /** The network a manifest name stands for; null for a name the library has no manifest for. */
        @JvmStatic
        public fun named(name: String): Network? = all.firstOrNull { it.name == name }

        /** The network whose transactions are of [ledger]. */
        @JvmStatic
        public fun of(ledger: Ledger): Network = if (ledger == Ledger.V8) Testnet02 else Ledger9
    }
}
