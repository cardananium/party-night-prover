package com.cardananium.prover.internal

/**
 * The JNI surface of `libpnp_jni.so`, a C shim over the C ABI of `libpnp.so` (`pnp.h`). Nothing
 * here is public API: [com.cardananium.prover.TransactionProver] and its siblings are what an
 * app calls, and `src/main/cpp/pnp_jni.c` is the other half of every function below.
 *
 * Conventions of the crossing:
 * - A string is its UTF-8 bytes, without a NUL (the shim adds the terminator).
 * - A function that fails throws [NativeFailure], with the code of the C call; the public layer
 *   turns it into a `ProverException`.
 * - A struct comes back as a `LongArray` of its 64-bit words in declaration order, doubles as
 *   their bits (see `Progress.fromWords`, `TxEstimate.fromWords`, `GpuStatus.fromWords`).
 * - Control functions return the C code, because their callers (the cancel that is asked
 *   again, the pause that is released) decide on the code themselves.
 *
 * The functions are public members of an internal object so that the JNI names stay
 * `Java_com_cardananium_prover_internal_Native_<name>` and no Kotlin name mangling applies.
 */
internal object Native {
    init {
        System.loadLibrary("pnp")
        System.loadLibrary("pnp_jni")
    }

    @JvmStatic external fun version(): String

    // The config fields of PnpTxConfig, in the order of the shim: threads, memoryBytes, deadlineMs,
    // artefactDir, scratchDir, ledger, scratchLimitBytes. Then the transaction, the keys blob
    // (pnp.h, "Keys") and the key files blob (KeyBlobs.frameKeyFiles).

    /** `pnp_prove_tx_files`. Throws [NativeFailure] with value = the proven length for `PNP_ERR_BUFFER`. */
    @JvmStatic external fun proveTx(
        threads: Int, memoryBytes: Long, deadlineMs: Long, artefactDir: ByteArray?, scratchDir: ByteArray?,
        ledger: Int, scratchLimitBytes: Long, tx: ByteArray, keys: ByteArray?, keyFiles: ByteArray?,
        capacity: Int,
    ): ByteArray

    /** `pnp_check_tx_files`: [com.cardananium.prover.TxCheck]'s six words. */
    @JvmStatic external fun checkTx(
        threads: Int, memoryBytes: Long, deadlineMs: Long, artefactDir: ByteArray?, scratchDir: ByteArray?,
        ledger: Int, scratchLimitBytes: Long, tx: ByteArray, keys: ByteArray?, keyFiles: ByteArray?,
    ): LongArray

    /** `pnp_estimate_tx_files`: [com.cardananium.prover.TxEstimate]'s seventeen words. */
    @JvmStatic external fun estimateTx(
        threads: Int, memoryBytes: Long, deadlineMs: Long, artefactDir: ByteArray?, scratchDir: ByteArray?,
        ledger: Int, scratchLimitBytes: Long, tx: ByteArray, keys: ByteArray?, keyFiles: ByteArray?,
    ): LongArray

    /** `pnp_fixture_prove_tx` of a measurement build; `PNP_ERR_UNSUPPORTED_SIZE` in any other. */
    @JvmStatic external fun proveFixture(
        threads: Int, memoryBytes: Long, deadlineMs: Long, artefactDir: ByteArray?, scratchDir: ByteArray?,
        ledger: Int, scratchLimitBytes: Long, name: ByteArray, seed: Long, capacity: Int,
    ): ByteArray

    @JvmStatic external fun txLastError(): ByteArray
    @JvmStatic external fun artefactsLastError(): ByteArray

    /** `pnp_cancel(0)`, `pnp_pause(0)`, `pnp_resume(0)`: the C code. */
    @JvmStatic external fun cancel(): Int
    @JvmStatic external fun pause(): Int
    @JvmStatic external fun resume(): Int

    /** `pnp_progress(0, …)`: the sixteen words of `PnpProgress`. */
    @JvmStatic external fun progress(): LongArray

    /** `pnp_events(0, …)`: four words per event, oldest first. */
    @JvmStatic external fun events(capacity: Int): LongArray

    /** `pnp_gpu_auto`: the thirteen words of `PnpGpuStatus`. */
    @JvmStatic external fun gpuAuto(mode: Int, totalBytes: Long, gpuBytes: Long, threads: Int): LongArray

    /** `pnp_gpu_status`. */
    @JvmStatic external fun gpuStatus(): LongArray

    /** `pnp_set_vulkan_cache_file`: the C code. */
    @JvmStatic external fun setVulkanCacheFile(path: ByteArray): Int

    /** `pnp_artefacts_fetch`; `sink` is called on this thread and returns whether to go on. */
    @JvmStatic external fun artefactsFetch(network: ByteArray, cacheDir: ByteArray, source: ByteArray?, sink: FetchSink?)

    /** `pnp_artefacts_fetch_srs`. */
    @JvmStatic external fun artefactsFetchSrs(
        network: ByteArray, k: Int, cacheDir: ByteArray, source: ByteArray?, sink: FetchSink?,
    )
}

/**
 * What the shim throws when a C call returns an error code. [code] is the `PNP_ERR_*` value,
 * [what] the library's own text for it (the location or file and the reason, never a witness),
 * [value] the proven length of a `PNP_ERR_BUFFER`. Created by the shim, so the constructor
 * signature `(I[BJ)V` is part of the JNI contract.
 */
internal class NativeFailure(val code: Int, whatUtf8: ByteArray?, val value: Long) :
    RuntimeException(null, null, false, false) {
    val what: String? = whatUtf8?.toString(Charsets.UTF_8)?.takeIf { it.isNotEmpty() }

    override val message: String get() = "native failure $code" + (what?.let { ": $it" } ?: "")
}

/** The fetch's progress callback, called by the shim on the fetching thread: `true` to go on. */
internal fun interface FetchSink {
    fun report(path: ByteArray?, done: Long, total: Long, setDone: Long, setTotal: Long, file: Int, files: Int): Boolean
}
