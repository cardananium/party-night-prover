package com.cardananium.prover

/**
 * A failure of a prover call, with the C library's code: `PNP_ERR_*` of `pnp.h`, the same
 * codes the Swift package's `Failure` carries. Catch the subclass of the failure you handle:
 *
 * ```
 * try { prover.proveTransaction(tx) }
 * catch (e: ProverException.Budget) { // the memory budget is too small for this transaction
 *     }
 * catch (e: ProverException.Deadline) { // the deadline passed
 *     }
 * ```
 *
 * [what] is the library's text for a failed transaction or fetch: the location or the file and
 * the reason. It never holds a witness. The library keeps one such text for the process, so
 * when calls fail on several threads at once [what] may describe another call's failure;
 * [code] is always the call's own.
 *
 * A call that the coroutine's cancellation stopped throws `CancellationException`, not
 * [Cancelled]. [Cancelled] is what a call throws when the app stopped it with
 * `TransactionProver.cancel()` and the coroutine was not cancelled.
 */
public sealed class ProverException(
    /** The C library's `PNP_ERR_*` code (a negative number). */
    public val code: Int,
    /** What the library said about the failure; null when it said nothing. */
    public val what: String?,
) : RuntimeException() {

    /** The code's name in `pnp.h`, such as `PNP_ERR_FORMAT` for -12. */
    public val name: String get() = nameOf(code)

    override val message: String
        get() = if (what.isNullOrEmpty()) "$name ($code)" else "$name ($code): $what"

    /** `PNP_ERR_UNSUPPORTED_SIZE` (-1): a size or a name the library does not know, such as a fixture it does not embed. */
    public class UnsupportedSize(what: String? = null) : ProverException(UNSUPPORTED_SIZE, what)

    /** `PNP_ERR_NULL_ARG` (-2): a missing argument, such as an empty transaction. */
    public class NullArg(what: String? = null) : ProverException(NULL_ARG, what)

    /** `PNP_ERR_PANIC` (-3): the library caught a panic. */
    public class Panic(what: String? = null) : ProverException(PANIC, what)

    /** `PNP_ERR_IO` (-4): a file or a directory cannot be read or written, or the connection failed. */
    public class Io(what: String? = null) : ProverException(IO, what)

    /** `PNP_ERR_ARTEFACTS` (-5): a key or an SRS is not where it should be, or does not match its pin. */
    public class Artefacts(what: String? = null) : ProverException(ARTEFACTS, what)

    /** `PNP_ERR_BACKEND_TAKEN` (-6): another component installed an accelerator backend. */
    public class BackendTaken(what: String? = null) : ProverException(BACKEND_TAKEN, what)

    /** `PNP_ERR_CANCELLED` (-7): `cancel()` stopped the call, or a fetch's callback did. */
    public class Cancelled(what: String? = null) : ProverException(CANCELLED, what)

    /** `PNP_ERR_BUSY` (-8): the runtime runs another job. */
    public class Busy(what: String? = null) : ProverException(BUSY, what)

    /** `PNP_ERR_HANDLE` (-9): no job runs, so there is nothing to cancel, pause or resume. */
    public class Handle(what: String? = null) : ProverException(HANDLE, what)

    /** `PNP_ERR_BUDGET` (-10): the transaction does not fit the memory budget. */
    public class Budget(what: String? = null) : ProverException(BUDGET, what)

    /** `PNP_ERR_UNSUPPORTED_BACKEND` (-11): the library has no such accelerator. */
    public class UnsupportedBackend(what: String? = null) : ProverException(UNSUPPORTED_BACKEND, what)

    /** `PNP_ERR_FORMAT` (-12): bytes that are not a transaction (or of the other ledger), a torn key, a built-in location given a key. */
    public class Format(what: String? = null) : ProverException(FORMAT, what)

    /** `PNP_ERR_WITNESS` (-13): a preimage that its circuit rejects. */
    public class Witness(what: String? = null) : ProverException(WITNESS, what)

    /** `PNP_ERR_RANDOM` (-14): the operating system gave no randomness. */
    public class Random(what: String? = null) : ProverException(RANDOM, what)

    /** `PNP_ERR_BUFFER` (-15): the output buffer was too small twice. */
    public class Buffer(what: String? = null) : ProverException(BUFFER, what)

    /** `PNP_ERR_VERIFY` (-16): a proof that its verifier key rejects. */
    public class Verify(what: String? = null) : ProverException(VERIFY, what)

    /** `PNP_ERR_DEADLINE` (-17): the deadline passed, which is not a cancel. */
    public class Deadline(what: String? = null) : ProverException(DEADLINE, what)

    /** `PNP_ERR_SCRATCH_LIMIT` (-18): the proofs would put more scratch on the device than the scratch ceiling allows. */
    public class ScratchLimit(what: String? = null) : ProverException(SCRATCH_LIMIT, what)

    /** A code this version of the library does not name (a newer library under an older binding). */
    public class Unknown(code: Int, what: String? = null) : ProverException(code, what)

    public companion object {
        public const val UNSUPPORTED_SIZE: Int = -1
        public const val NULL_ARG: Int = -2
        public const val PANIC: Int = -3
        public const val IO: Int = -4
        public const val ARTEFACTS: Int = -5
        public const val BACKEND_TAKEN: Int = -6
        public const val CANCELLED: Int = -7
        public const val BUSY: Int = -8
        public const val HANDLE: Int = -9
        public const val BUDGET: Int = -10
        public const val UNSUPPORTED_BACKEND: Int = -11
        public const val FORMAT: Int = -12
        public const val WITNESS: Int = -13
        public const val RANDOM: Int = -14
        public const val BUFFER: Int = -15
        public const val VERIFY: Int = -16
        public const val DEADLINE: Int = -17
        public const val SCRATCH_LIMIT: Int = -18

        /** The exception for a `PNP_ERR_*` [code]. */
        @JvmStatic
        public fun of(code: Int, what: String? = null): ProverException = when (code) {
            UNSUPPORTED_SIZE -> UnsupportedSize(what)
            NULL_ARG -> NullArg(what)
            PANIC -> Panic(what)
            IO -> Io(what)
            ARTEFACTS -> Artefacts(what)
            BACKEND_TAKEN -> BackendTaken(what)
            CANCELLED -> Cancelled(what)
            BUSY -> Busy(what)
            HANDLE -> Handle(what)
            BUDGET -> Budget(what)
            UNSUPPORTED_BACKEND -> UnsupportedBackend(what)
            FORMAT -> Format(what)
            WITNESS -> Witness(what)
            RANDOM -> Random(what)
            BUFFER -> Buffer(what)
            VERIFY -> Verify(what)
            DEADLINE -> Deadline(what)
            SCRATCH_LIMIT -> ScratchLimit(what)
            else -> Unknown(code, what)
        }

        internal fun nameOf(code: Int): String = when (code) {
            0 -> "PNP_OK"
            UNSUPPORTED_SIZE -> "PNP_ERR_UNSUPPORTED_SIZE"
            NULL_ARG -> "PNP_ERR_NULL_ARG"
            PANIC -> "PNP_ERR_PANIC"
            IO -> "PNP_ERR_IO"
            ARTEFACTS -> "PNP_ERR_ARTEFACTS"
            BACKEND_TAKEN -> "PNP_ERR_BACKEND_TAKEN"
            CANCELLED -> "PNP_ERR_CANCELLED"
            BUSY -> "PNP_ERR_BUSY"
            HANDLE -> "PNP_ERR_HANDLE"
            BUDGET -> "PNP_ERR_BUDGET"
            UNSUPPORTED_BACKEND -> "PNP_ERR_UNSUPPORTED_BACKEND"
            FORMAT -> "PNP_ERR_FORMAT"
            WITNESS -> "PNP_ERR_WITNESS"
            RANDOM -> "PNP_ERR_RANDOM"
            BUFFER -> "PNP_ERR_BUFFER"
            VERIFY -> "PNP_ERR_VERIFY"
            DEADLINE -> "PNP_ERR_DEADLINE"
            SCRATCH_LIMIT -> "PNP_ERR_SCRATCH_LIMIT"
            else -> "code $code"
        }
    }
}
