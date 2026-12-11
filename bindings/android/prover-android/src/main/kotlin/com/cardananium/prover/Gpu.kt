package com.cardananium.prover

import com.cardananium.prover.internal.CallQueue
import com.cardananium.prover.internal.Native
import com.cardananium.prover.internal.NativeFailure
import java.io.File

/** An accelerator policy of `pnp_gpu_auto`. */
public enum class GpuMode(internal val code: Int) {
    /** Every multi-scalar multiplication on the CPU. */
    CPU(0),

    /**
     * The device's probe decides: on an Android phone, Vulkan when a bounded probe (the same
     * multi-scalar multiplication on the CPU and on the GPU, compared) finds the GPU correct and
     * faster, the CPU otherwise. A GPU that fails during a proof hands its work back to the CPU,
     * the proof's bytes unchanged, and later `AUTO` selections stay on the CPU (reason 8).
     */
    AUTO(1),

    /** The GPU whenever it is available and correct, without the speed comparison. */
    GPU(2),
}

/** The backend that a [GpuStatus] reports as selected (`PNP_BACKEND_*`). */
public enum class GpuBackend(internal val code: Long) {
    CPU(0),
    METAL(1),
    VULKAN(2),

    /** A backend this version does not know. */
    UNKNOWN(-1);

    internal companion object {
        fun of(code: Long): GpuBackend = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/** What the accelerator policy last decided and the calls since (`PnpGpuStatus`). */
public class GpuStatus(
    /** The [GpuMode] asked for (its code). */
    public val mode: Long,
    /** What is selected. */
    public val backend: GpuBackend,
    /**
     * Why: 0 disabled, 1 enabled, 2 not compiled, 3 insufficient memory, 4 initialization failed,
     * 5 CPU faster, 6 GPU refused, 7 incorrect answer, 8 GPU failed during proving.
     */
    public val reason: Long,
    /** The memory budget it was decided under, the accelerator's share of it and the threads. */
    public val totalBytes: Long,
    public val gpuBytes: Long,
    public val threads: Long,
    /** The probe: the points of its multi-scalar multiplication and the time each side took. */
    public val probePoints: Long,
    public val cpuMs: Double,
    public val gpuMs: Double,
    /** True when the verdict is an earlier probe's. */
    public val cached: Boolean,
    /** The calls since: multi-scalar multiplications on each side, and those the GPU failed and the CPU did. */
    public val gpuCalls: Long,
    public val cpuCalls: Long,
    public val recoveredCalls: Long,
) {
    override fun toString(): String =
        "GpuStatus(mode=$mode, backend=$backend, reason=$reason, cpuMs=$cpuMs, gpuMs=$gpuMs, calls gpu=$gpuCalls cpu=$cpuCalls recovered=$recoveredCalls)"

    internal companion object {
        fun fromWords(w: LongArray): GpuStatus {
            require(w.size == 13) { "PnpGpuStatus is 13 words, got ${w.size}" }
            return GpuStatus(
                mode = w[0], backend = GpuBackend.of(w[1]), reason = w[2], totalBytes = w[3], gpuBytes = w[4],
                threads = w[5], probePoints = w[6], cpuMs = Double.fromBits(w[7]), gpuMs = Double.fromBits(w[8]),
                cached = w[9] != 0L, gpuCalls = w[10], cpuCalls = w[11], recoveredCalls = w[12],
            )
        }
    }
}

/** What a [TransactionProver] does about the accelerator before it proves. */
public sealed interface GpuSelection {
    /**
     * The default: the process's choice. The first proof of a process asks the device's probe
     * ([GpuMode.AUTO]) unless the app has already chosen with [Gpu.select]; after that every
     * prover keeps whatever was chosen, and no proof probes again.
     */
    public data object ProcessDefault : GpuSelection

    /**
     * This mode, asked for before each of this prover's proofs. It replaces the process's choice,
     * the app's [Gpu.select] included, and two provers with different modes replace each other's.
     */
    public data class Mode(public val mode: GpuMode) : GpuSelection

    /** Nothing: the process's selection stays as it is (the CPU when nothing selected one). */
    public data object Unchanged : GpuSelection

    public companion object {
        /** `Mode(GpuMode.CPU)`: every proof of this prover on the CPU. */
        @JvmField
        public val Cpu: GpuSelection = Mode(GpuMode.CPU)

        /**
         * `Mode(GpuMode.AUTO)`: the probe's answer for this prover's memory budget, asked before
         * each proof. The policy keys its answer by the memory budget, and a memory budget of 0 is
         * what the device reads at the time, so under memory pressure a later proof can probe again;
         * [ProcessDefault] does not.
         */
        @JvmField
        public val Auto: GpuSelection = Mode(GpuMode.AUTO)

        /** `Mode(GpuMode.GPU)`. */
        @JvmField
        public val Gpu: GpuSelection = Mode(GpuMode.GPU)
    }
}

/** The native calls the accelerator policy makes; a seam for the JVM unit tests. */
internal interface GpuNatives {
    /** `pnp_gpu_auto`: [GpuStatus]'s words. Throws [NativeFailure]. */
    fun auto(mode: Int, totalBytes: Long, gpuBytes: Long, threads: Int): LongArray

    /** `pnp_set_vulkan_cache_file`: the C code. */
    fun setVulkanCacheFile(path: String): Int
}

internal object NativeGpu : GpuNatives {
    override fun auto(mode: Int, totalBytes: Long, gpuBytes: Long, threads: Int): LongArray =
        Native.gpuAuto(mode, totalBytes, gpuBytes, threads)

    override fun setVulkanCacheFile(path: String): Int = Native.setVulkanCacheFile(path.encodeToByteArray())
}

/**
 * The accelerator choice of the process, and what a prover does about it before a proof. All of
 * it is one lock: selection and probing happen only while no job runs, and the policy is
 * process-wide.
 */
internal class GpuPolicy(private val natives: GpuNatives) {
    private val lock = Any()

    /** The app chose with [select], or the process default has probed. */
    private var chosen = false

    /** The pipeline cache file was handed to the library (by the app or by default). */
    private var cacheFileSet = false

    /** An app's own choice of the cache file: kept over a prover's default. */
    private var cacheFileByApp = false

    fun select(mode: GpuMode, memoryBytes: Long, gpuBytes: Long, threads: Int, defaultCacheFile: File? = null): GpuStatus =
        synchronized(lock) {
            val status = selectLocked(mode, memoryBytes, gpuBytes, threads, defaultCacheFile)
            chosen = true
            status
        }

    fun setVulkanCacheFile(file: File) = synchronized(lock) {
        val rc = natives.setVulkanCacheFile(file.absoluteFile.path)
        if (rc != 0 && rc != ProverException.UNSUPPORTED_BACKEND) throw ProverException.of(rc, "setting the Vulkan pipeline cache file")
        cacheFileSet = true
        cacheFileByApp = true
    }

    /** Before a proof: what [selection] asks of the accelerator. Throws what `pnp_gpu_auto` answered when it refused. */
    fun beforeProof(selection: GpuSelection, memoryBytes: Long, gpuBytes: Long, threads: Int, defaultCacheFile: File?) =
        synchronized(lock) {
            when (selection) {
                GpuSelection.Unchanged -> Unit
                is GpuSelection.Mode -> selectLocked(selection.mode, memoryBytes, gpuBytes, threads, defaultCacheFile)
                GpuSelection.ProcessDefault -> if (!chosen) {
                    selectLocked(GpuMode.AUTO, memoryBytes, gpuBytes, threads, defaultCacheFile)
                    chosen = true
                }
            }
        }

    /** For the tests: forget that the process chose an accelerator, as a process that just started has not. */
    fun resetProcessChoiceForTesting() = synchronized(lock) { chosen = false }

    /** `pnp_gpu_auto`, the pipeline cache file handed over first. Called with [lock] held. */
    private fun selectLocked(mode: GpuMode, memoryBytes: Long, gpuBytes: Long, threads: Int, defaultCacheFile: File?): GpuStatus {
        if (!cacheFileSet && !cacheFileByApp && defaultCacheFile != null) {
            // Installed once it is: PNP_OK, or PNP_ERR_UNSUPPORTED_BACKEND where the library has
            // no Vulkan and nothing is ever cached. A busy runtime (PNP_ERR_BUSY) is asked again
            // at the next selection.
            val rc = natives.setVulkanCacheFile(defaultCacheFile.absoluteFile.path)
            cacheFileSet = rc == 0 || rc == ProverException.UNSUPPORTED_BACKEND
        }
        try {
            return GpuStatus.fromWords(natives.auto(mode.code, memoryBytes, gpuBytes, threads))
        } catch (failure: NativeFailure) {
            throw ProverException.of(failure.code, failure.what ?: "selecting the accelerator (pnp_gpu_auto, mode ${mode.code})")
        }
    }
}

/**
 * The accelerator, process-wide: its selection and its status.
 *
 * On Android the accelerator is Vulkan, which is experimental. The prover uses it only when a
 * *probe* on the device keeps it: the probe runs the same multi-scalar multiplication on the CPU
 * and on the GPU, and keeps the GPU only when its answer is correct and it is faster. The choice is
 * made once per process. The first proof runs the probe, and every later proof, of any prover,
 * keeps the result. The proof's bytes are the same either way.
 *
 * `GpuStatus.backend` is [GpuBackend.CPU] or [GpuBackend.VULKAN]; `GpuStatus.reason` says why.
 */
public object Gpu {
    internal val policy = GpuPolicy(NativeGpu)

    /** The last selection and the backend's counters (`pnp_gpu_status`). Throws [ProverException.Busy] while a proof owns the runtime. */
    @JvmStatic
    public fun status(): GpuStatus = try {
        GpuStatus.fromWords(Native.gpuStatus())
    } catch (failure: NativeFailure) {
        throw ProverException.of(failure.code, failure.what)
    }

    /**
     * Choose the accelerator for the process now (`pnp_gpu_auto`). [memoryBytes] is the whole
     * memory budget (0 = the device's reading less the policy's reserve), [gpuBytes] the
     * accelerator's share (0 = the default, at most a quarter of the memory budget), [threads]
     * the CPU pool the comparison runs against (0 = the runtime's). The first [GpuMode.AUTO] in
     * a process runs the probe, which takes seconds on a phone (and more the first time the
     * driver compiles its pipelines); later calls with the same arguments return its answer.
     * Provers with the default [GpuSelection.ProcessDefault] keep this choice.
     *
     * The call waits behind a transaction in flight, as the transaction calls wait for one
     * another, and cannot be stopped once it has begun. Call [setVulkanCacheFile] first to keep
     * the driver's pipelines between runs; a [TransactionProver] does so for its artefact
     * directory when the app has not.
     */
    @JvmStatic
    public suspend fun select(
        mode: GpuMode = GpuMode.AUTO,
        memoryBytes: Long = 0,
        gpuBytes: Long = 0,
        threads: Int = 0,
    ): GpuStatus = CallQueue.process.run(reachesJob = false, progress = null) { control ->
        control.throwIfCancelled()
        policy.select(mode, memoryBytes, gpuBytes, threads)
    }

    /**
     * The pipeline cache file of the Vulkan backend (`pnp_set_vulkan_cache_file`): the file is
     * the app's, validated against the GPU, the driver and the shaders before it is used, and a
     * sibling `<file>.w8` keeps the second MSM window's pipelines. Set it before the first
     * selection. Where the library has no Vulkan this does nothing.
     */
    @JvmStatic
    public fun setVulkanCacheFile(file: File) {
        policy.setVulkanCacheFile(file)
    }

    /** For the tests: forget that the process chose an accelerator. Not part of the API. */
    internal fun resetProcessChoiceForTesting() = policy.resetProcessChoiceForTesting()
}
