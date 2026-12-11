package com.cardananium.prover

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The accelerator through the API. Selecting and probing Vulkan takes minutes on an emulator, whose
 * Vulkan is a CPU rasteriser, and says nothing there: these tests run on a phone, with
 * `pnpGpu=1` (`-Pandroid.testInstrumentationRunnerArguments.pnpGpu=1`).
 */
class GpuTest {
    private fun requireGpu() {
        // Not `Support.unavailable`: these tests are opted into, so pnpStrict=1 does not require them.
        if (!Support.gpuTests) throw org.junit.AssumptionViolatedException("the accelerator's tests run on a phone: pass pnpGpu=1")
    }

    @Test
    fun theProbeChoosesAndEveryProverKeepsTheChoice(): Unit = runBlocking {
        requireGpu()
        val tx = Support.ledger9Transfer()
        val cache = java.io.File(Support.context.filesDir, "pnp-kotlin-tests-vulkan.cache")
        val cacheBefore = cache.length()
        Gpu.setVulkanCacheFile(cache)
        val started = System.nanoTime()
        val status = Gpu.select(GpuMode.AUTO)
        val ms = (System.nanoTime() - started) / 1_000_000
        // The first launch of the app on a phone compiles the driver's pipelines; the cache file keeps them.
        println("gpu: Gpu.select(AUTO) took $ms ms (cache file ${if (cacheBefore > 0) "was" else "was not"} there before, $cacheBefore B; now ${cache.length()} B): $status")
        android.util.Log.i("PnpPhone", "Gpu.select(AUTO) $ms ms; cache before=${cacheBefore} B; $status")
        assertTrue(status.backend == GpuBackend.CPU || status.backend == GpuBackend.VULKAN)
        val prover = Support.prover(gpu = GpuSelection.ProcessDefault)
        assertTrue(prover.proveTransaction(tx).size > tx.size)
        val after = Gpu.status()
        assertEquals("the process's choice stood", status.backend, after.backend)
        println("gpu after a proof: $after")
    }

    @Test
    fun anExplicitModeReplacesTheChoice(): Unit = runBlocking {
        requireGpu()
        val tx = Support.ledger9Transfer()
        val cpu = Support.prover(gpu = GpuSelection.Cpu)
        assertTrue(cpu.proveTransaction(tx).size > tx.size)
        assertEquals(GpuBackend.CPU, Gpu.status().backend)
        assertEquals(GpuMode.CPU.code.toLong(), Gpu.status().mode)
    }

    /**
     * The embedded fixtures at seed 42, with the accelerator asked for in each mode: the bytes are the
     * goldens' whatever backend the probe keeps or the library falls back from. Needs the measurement AAR.
     * The log says which backend ran and what the probe measured.
     */
    @Test
    fun theGoldensHoldWhicheverBackendProves(): Unit = runBlocking {
        requireGpu()
        val cache = java.io.File(Support.context.filesDir, "pnp-kotlin-tests-vulkan.cache")
        Gpu.setVulkanCacheFile(cache)
        for ((label, selection) in listOf("auto" to GpuSelection.Auto, "gpu" to GpuSelection.Gpu)) {
            val prover = Support.prover(Network.Testnet02, gpu = selection)
            for (golden in Support.goldens.take(2)) {
                val started = System.nanoTime()
                val proven = try {
                    prover.proveFixture(golden.name, 42)
                } catch (e: ProverException.UnsupportedSize) {
                    Support.unavailable("the library has no embedded fixtures: build with -Ppnp.bench=true")
                }
                val ms = (System.nanoTime() - started) / 1_000_000
                assertEquals("${golden.name} seed 42 in mode $label", golden.sha256, Support.sha256(proven))
                val status = Gpu.status()
                android.util.Log.i("PnpPhone", "mode $label ${golden.name} seed 42 == golden in $ms ms; backend ${status.backend} reason ${status.reason}; calls gpu ${status.gpuCalls} cpu ${status.cpuCalls} recovered ${status.recoveredCalls}")
            }
        }
    }
}
