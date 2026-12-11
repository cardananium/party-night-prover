package com.cardananium.prover

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The walk without proving (`pnp_check_tx`): every preimage through its circuit's witness
 * check, the proofs it needs counted.
 */
public class TxCheck(
    /** Proofs the walk yields; 0 for a ClaimRewards or an empty offer. */
    public val proofs: Long,
    /** The largest circuit's `k`; 0 when none. */
    public val kMax: Long,
    public val kMin: Long,
    /** Of [proofs], those whose key came from the call's `keys`. */
    public val external: Long,
    /** The length of the transaction. */
    public val bytesIn: Long,
    /** Wall time of the check. */
    public val checkMs: Long,
) {
    override fun toString(): String =
        "TxCheck(proofs=$proofs, k=$kMin..$kMax, external=$external, bytesIn=$bytesIn, checkMs=$checkMs)"

    internal companion object {
        fun fromWords(w: LongArray): TxCheck {
            require(w.size == 6) { "PnpTxCheck is 6 words, got ${w.size}" }
            return TxCheck(proofs = w[0], kMax = w[1], kMin = w[2], external = w[3], bytesIn = w[4], checkMs = w[5])
        }
    }
}

/**
 * The prover's plan for a transaction under the memory budget (`pnp_estimate_tx`). The plan
 * prices every proof on the CPU, whichever backend is selected.
 */
public class TxEstimate(
    public val proofs: Long,
    public val kMax: Long,
    public val threads: Long,
    /** `PNP_ESTIMATE_BACKEND_*`: the backend the plan priced. */
    public val backend: Long,
    /** The memory budget the estimate was made under. */
    public val totalBytes: Long,
    /** The modelled peak of the sequence under the plan. */
    public val peakBytes: Long,
    /** Proofs the plan runs at once. */
    public val concurrency: Long,
    /** Scratch I/O over every proof, RAM tier and disk. */
    public val ioBytes: Long,
    /** The part of [ioBytes] that reaches the disk. */
    public val diskIoBytes: Long,
    /** The proofs one after another. */
    public val wallMs: Long,
    public val wallMsLo: Long,
    public val wallMsHi: Long,
    public val bandLo: Double,
    public val bandHi: Double,
    /** True when some proof's band is carried over from another class. */
    public val bandAssumed: Boolean,
    /** True when the memory floor of every proof fits its share of the memory budget. */
    public val fits: Boolean,
    /** The scratch predicted on the device at once, which `scratchLimitBytes` is compared with; 0 when every proof's scratch stays in memory. */
    public val scratchBytes: Long,
) {
    override fun toString(): String =
        "TxEstimate(proofs=$proofs, fits=$fits, concurrency=$concurrency, peakBytes=$peakBytes, wallMs=$wallMs [$wallMsLo, $wallMsHi], scratchBytes=$scratchBytes)"

    internal companion object {
        fun fromWords(w: LongArray): TxEstimate {
            require(w.size == 17) { "PnpTxEstimate is 17 words, got ${w.size}" }
            return TxEstimate(
                proofs = w[0], kMax = w[1], threads = w[2], backend = w[3], totalBytes = w[4], peakBytes = w[5],
                concurrency = w[6], ioBytes = w[7], diskIoBytes = w[8], wallMs = w[9], wallMsLo = w[10],
                wallMsHi = w[11], bandLo = Double.fromBits(w[12]), bandHi = Double.fromBits(w[13]),
                bandAssumed = w[14] != 0L, fits = w[15] != 0L, scratchBytes = w[16],
            )
        }
    }
}

/**
 * A snapshot of the proof in flight (`PnpProgress`). Over a whole transaction, [proofsDone] and
 * [proofsTotal] count the walk; the per-proof fields are those of the proof that started last
 * while several are in flight.
 */
public class Progress(
    /** The largest phase index reached, 0 to [phases]. */
    public val phase: Long,
    public val phases: Long,
    /** Scratch bytes moved: reads and writes, RAM tier and disk. */
    public val bytesDone: Long,
    /** The model's expectation of [bytesDone]; 0 when none was set. */
    public val bytesPlanned: Long,
    public val blocksDone: Long,
    /** MSM blocks the GPU computed (filled in at return). */
    public val gpuBlocksDone: Long,
    /** Wall time since the proof's first phase mark, paused time included. */
    public val msElapsed: Long,
    /** Of [msElapsed], the time the proof was parked. */
    public val msPaused: Long,
    public val state: State,
    /** The context handle the proof runs under; 0 outside a context (a transaction). */
    public val job: Long,
    /** The phase's name, such as `advice.done`. */
    public val phaseName: String,
    /** Proofs of the running (or last) transaction completed; 0 outside one. */
    public val proofsDone: Long,
    /** Proofs that transaction's walk yields; 0 outside one. */
    public val proofsTotal: Long,
) {
    /** `PnpProgress.state`. */
    public enum class State(internal val code: Long) {
        /** No proof runs; the snapshot is the last proof's. */
        IDLE(0),
        RUNNING(1),

        /** Parked at a checkpoint (`pause()`, or the pause in the background). */
        PAUSED(2),

        /** A state this version does not know. */
        UNKNOWN(-1);

        internal companion object {
            fun of(code: Long): State = entries.firstOrNull { it.code == code } ?: UNKNOWN
        }
    }

    /** The fraction of the transaction's proofs that are done, 0.0 to 1.0; 0.0 before the plan is known. */
    public val fraction: Double get() = if (proofsTotal > 0) proofsDone.toDouble() / proofsTotal else 0.0

    override fun toString(): String =
        "Progress(proofs=$proofsDone/$proofsTotal, state=$state, phase=$phaseName, bytes=$bytesDone/$bytesPlanned)"

    internal companion object {
        fun fromWords(w: LongArray): Progress {
            require(w.size == 16) { "PnpProgress is 16 words, got ${w.size}" }
            val name = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 10..13) name.putLong(w[i])
            val bytes = name.array()
            val length = bytes.indexOf(0).let { if (it < 0) bytes.size else it }
            return Progress(
                phase = w[0], phases = w[1], bytesDone = w[2], bytesPlanned = w[3], blocksDone = w[4],
                gpuBlocksDone = w[5], msElapsed = w[6], msPaused = w[7], state = State.of(w[8]), job = w[9],
                phaseName = String(bytes, 0, length, Charsets.US_ASCII), proofsDone = w[14], proofsTotal = w[15],
            )
        }
    }
}

/** One event of the ring (`PnpEvent`); see `pnp.h` for what [a] and [b] mean per [kind]. */
public class ProverEvent(
    /** `PNP_EVENT_*`: [KIND_TX_PROOF] marks the plan (`a = 0`, `b = total`) and each proof's end (`a = done`). */
    public val kind: Long,
    public val a: Long,
    public val b: Long,
    /** Milliseconds since the proof's first mark. */
    public val ms: Long,
) {
    override fun toString(): String = "ProverEvent(kind=$kind, a=$a, b=$b, ms=$ms)"

    public companion object {
        public const val KIND_ROUTE: Long = 1
        public const val KIND_TIER_SPILLED: Long = 2
        public const val KIND_GPU_REFUSED: Long = 3
        public const val KIND_GPU_FALLBACK: Long = 4
        public const val KIND_PHASE: Long = 5
        public const val KIND_PAUSED: Long = 6
        public const val KIND_RESUMED: Long = 7
        public const val KIND_RESUMED_FROM_PHASE: Long = 8
        public const val KIND_TX_PROOF: Long = 9

        internal fun listOfWords(w: LongArray): List<ProverEvent> {
            require(w.size % 4 == 0) { "events come in four words, got ${w.size}" }
            return List(w.size / 4) { ProverEvent(w[4 * it], w[4 * it + 1], w[4 * it + 2], w[4 * it + 3]) }
        }
    }
}

/** What [TransactionProver.proveTransactionFlow] emits: snapshots while the proofs run, then the proven transaction. */
public sealed interface ProveUpdate {
    /** A snapshot, about every 250 ms while the proofs run. */
    public class Snapshot(public val progress: Progress) : ProveUpdate

    /** The proven, unsealed transaction; the last value of the flow. */
    public class Done(public val provenTx: ByteArray) : ProveUpdate
}
