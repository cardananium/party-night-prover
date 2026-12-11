package com.cardananium.prover

import com.cardananium.prover.internal.NativeFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/** What a prover asks of the accelerator before a proof, over a fake library. */
class GpuPolicyTest {
    private class FakeNatives : GpuNatives {
        val autos = mutableListOf<List<Long>>()
        val cacheFiles = mutableListOf<String>()
        var cacheAnswer = 0
        var autoFailure: Int? = null

        override fun auto(mode: Int, totalBytes: Long, gpuBytes: Long, threads: Int): LongArray {
            autos += listOf(mode.toLong(), totalBytes, gpuBytes, threads.toLong())
            autoFailure?.let { throw NativeFailure(it, null, 0) }
            return LongArray(13).also { it[0] = mode.toLong() }
        }

        override fun setVulkanCacheFile(path: String): Int {
            cacheFiles += path
            return cacheAnswer
        }
    }

    private val natives = FakeNatives()
    private val policy = GpuPolicy(natives)
    private val cache = File("/a/zk-params/vulkan-pipelines.cache")

    @Test
    fun theProcessDefaultProbesAtTheFirstProofOnlyAndThenKeepsTheChoice() {
        repeat(3) { policy.beforeProof(GpuSelection.ProcessDefault, 100, 10, 4, cache) }
        assertEquals(listOf(listOf(1L, 100L, 10L, 4L)), natives.autos)
    }

    @Test
    fun anAppsSelectionStandsForTheDefaultAndForUnchanged() {
        policy.select(GpuMode.CPU, 0, 0, 0)
        policy.beforeProof(GpuSelection.ProcessDefault, 0, 0, 0, cache)
        policy.beforeProof(GpuSelection.Unchanged, 0, 0, 0, cache)
        assertEquals(1, natives.autos.size)
        assertEquals(0L, natives.autos[0][0])
    }

    @Test
    fun anExplicitModeIsAskedForBeforeEveryProofAndReplacesTheChoice() {
        policy.select(GpuMode.CPU, 0, 0, 0)
        repeat(2) { policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache) }
        assertEquals(listOf(0L, 1L, 1L), natives.autos.map { it[0] })
    }

    @Test
    fun theCacheFileIsHandedOverOnceBeforeTheFirstSelection() {
        policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        assertEquals(listOf(cache.path), natives.cacheFiles)
    }

    @Test
    fun anAppsOwnCacheFileIsKeptOverTheProversDefault() {
        policy.setVulkanCacheFile(File("/b/mine.cache"))
        policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        assertEquals(listOf("/b/mine.cache"), natives.cacheFiles)
    }

    @Test
    fun aLibraryWithoutVulkanIsNotAFailureAndABusyOneIsAskedAgain() {
        natives.cacheAnswer = ProverException.UNSUPPORTED_BACKEND
        policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        policy.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        assertEquals("asked once, then settled", 1, natives.cacheFiles.size)

        val busy = FakeNatives().apply { cacheAnswer = ProverException.BUSY }
        val second = GpuPolicy(busy)
        second.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        second.beforeProof(GpuSelection.Auto, 0, 0, 0, cache)
        assertEquals("a busy runtime is asked again at the next selection", 2, busy.cacheFiles.size)
    }

    @Test
    fun aRefusedSelectionIsTheLibrarysCodeWithAWhatAndTheProcessStaysUnchosen() {
        natives.autoFailure = ProverException.BACKEND_TAKEN
        try {
            policy.beforeProof(GpuSelection.ProcessDefault, 0, 0, 0, cache)
            fail()
        } catch (e: ProverException.BackendTaken) {
            assertTrue(e.what!!.contains("pnp_gpu_auto"))
        }
        natives.autoFailure = null
        policy.beforeProof(GpuSelection.ProcessDefault, 0, 0, 0, cache)
        assertEquals("the default asks again after a refusal", 2, natives.autos.size)
    }

    @Test
    fun forgettingTheChoiceLetsTheDefaultProbeAgain() {
        policy.beforeProof(GpuSelection.ProcessDefault, 0, 0, 0, cache)
        policy.resetProcessChoiceForTesting()
        policy.beforeProof(GpuSelection.ProcessDefault, 0, 0, 0, cache)
        assertEquals(2, natives.autos.size)
    }
}
