package com.cardananium.prover

import android.content.Intent
import android.util.Log
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.AssumptionViolatedException
import org.junit.Test
import java.io.File

/**
 * What only a phone shows, driven by `scripts/` of a device session (a host with adb stages the
 * inputs and presses the keys). Opt-in: `pnpPhone=1`. Every measurement is logged under the tag
 * `PnpPhone`, one line each, for the host to collect.
 *
 * The inputs are in `<filesDir>/phone/`: `request.json`, `tx.unproven.bin` and `heavy.bzkir`,
 * `heavy.prover`, `heavy.verifier` (a large contract call and its key, as the comparison benchmark's
 * `inputs/heavy-k19` holds them), put there by the host.
 */
class PhoneTest {
    private fun log(message: String) {
        Log.i("PnpPhone", message)
    }

    private fun requirePhone() {
        if (Support.arguments.getString("pnpPhone") != "1") {
            throw AssumptionViolatedException("a phone session's test: pass pnpPhone=1")
        }
    }

    private val dir get() = File(Support.context.filesDir, "phone")

    /** The process's peak resident set and current one, KiB, from /proc. */
    private fun memory(): String {
        val status = File("/proc/self/status").readLines()
        fun field(name: String) = status.firstOrNull { it.startsWith("$name:") }?.substringAfter(':')?.trim()?.removeSuffix(" kB")
        return "VmHWM ${field("VmHWM")} KiB, VmRSS ${field("VmRSS")} KiB"
    }

    private fun size(file: File): Long = if (file.isFile) file.length() else file.listFiles()?.sumOf { size(it) } ?: 0

    private class Request(val location: String, val k: Int)

    private fun request(): Request {
        val call = JSONObject(File(dir, "request.json").readText()).getJSONArray("calls").getJSONObject(0)
        return Request(call.getString("keyLocation"), call.getInt("k"))
    }

    private fun keys(request: Request) = mapOf(
        request.location to ProvingKeyFiles(File(dir, "heavy.bzkir"), File(dir, "heavy.prover"), File(dir, "heavy.verifier")),
    )

    /** Where the key index of the large key is kept between runs, and between launches of the app. */
    private val keptScratch get() = File(Support.context.filesDir, "pnp-kept-scratch")

    private fun largeProver() = TransactionProver(
        Support.context, Network.Ledger9, Support.artefacts(Network.Ledger9), keptScratch, gpu = GpuSelection.Cpu,
        pauseInBackground = false,
    )

    /**
     * A large contract call (the `heavy` circuit, k = 19, a 453 MB `.prover`) with its key as files and
     * its key index under a scratch directory the app keeps: check and estimate (the first estimate
     * installs the key index, streamed from the file), then two proofs. The proven transactions are left
     * in `<filesDir>/phone/` for the host to read back with the ledger's own deserializer.
     */
    @Test
    fun largeKeyAsFiles(): Unit = runBlocking {
        requirePhone()
        val request = request()
        val tx = File(dir, "tx.unproven.bin").readBytes()
        val keys = keys(request)
        log("large key: ${request.location.take(40)}… k=${request.k}, tx ${tx.size} B, key ${size(File(dir, "heavy.prover"))} B; kept scratch ${if (keptScratch.exists()) "present" else "absent"}; ${memory()}")
        val prover = largeProver()
        var t = System.nanoTime()
        fun lap() = ((System.nanoTime() - t) / 1_000_000).also { t = System.nanoTime() }
        prover.fetchSrs(request.k)
        log("fetchSrs(${request.k}): ${lap()} ms")
        val check = prover.checkTransaction(tx, keys)
        log("check: ${lap()} ms: $check")
        val estimate = prover.estimateTransaction(tx, keys)
        log("estimate: ${lap()} ms (installs the key index the first time): $estimate; scratch ${size(keptScratch)} B in ${keptScratch.path.substringAfterLast("/")}")
        for (run in 0 until 2) {
            var last = -1L
            val started = System.nanoTime()
            val proven = prover.proveTransaction(tx, keys, progress = {
                if (it.proofsDone != last) {
                    last = it.proofsDone
                    log("  run $run: proofs ${it.proofsDone}/${it.proofsTotal} at ${(System.nanoTime() - started) / 1_000_000} ms (phase ${it.phaseName}, ${it.state})")
                }
            })
            val ms = (System.nanoTime() - started) / 1_000_000
            File(dir, "k${request.k}-run$run.proven").writeBytes(proven)
            // A contract call's proof replaces its witness: the proven transaction may be the smaller one.
            log("prove run $run: ${proven.size} B (unproven ${tx.size} B) in $ms ms; ${memory()}; scratch ${size(keptScratch)} B")
            assertTrue(proven.isNotEmpty())
        }
        log("status: ${prover.gpuStatus()}")
    }

    /**
     * A second launch of the app over the same kept scratch directory: the key index is reopened, not
     * installed. Check and estimate time it; `pnpProve=1` also proves once.
     */
    @Test
    fun largeKeyIndexIsKept(): Unit = runBlocking {
        requirePhone()
        val request = request()
        val tx = File(dir, "tx.unproven.bin").readBytes()
        val keys = keys(request)
        val kept = size(File(keptScratch, "pnp-key-index"))
        log("kept key index before this launch: $kept B")
        assertTrue("the first launch's key index is not there", kept > 0)
        val prover = largeProver()
        var t = System.nanoTime()
        fun lap() = ((System.nanoTime() - t) / 1_000_000).also { t = System.nanoTime() }
        prover.fetchSrs(request.k)
        lap()
        prover.checkTransaction(tx, keys)
        log("check: ${lap()} ms")
        val estimate = prover.estimateTransaction(tx, keys)
        log("estimate over the kept index: ${lap()} ms: $estimate")
        if (Support.arguments.getString("pnpProve") == "1") {
            val started = System.nanoTime()
            val proven = prover.proveTransaction(tx, keys)
            File(dir, "k${request.k}-reopened.proven").writeBytes(proven)
            log("prove over the kept index: ${proven.size} B in ${(System.nanoTime() - started) / 1_000_000} ms; ${memory()}")
        }
        assertEquals("the index was reopened, not made again", kept, size(File(keptScratch, "pnp-key-index")))
    }

    // ---- The background, with the real Home key ----

    private fun startActivity() {
        val intent = Intent(Support.context, TestActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        InstrumentationRegistry.getInstrumentation().startActivitySync(intent)
    }

    private fun processState(): Lifecycle.State {
        var state = Lifecycle.State.INITIALIZED
        InstrumentationRegistry.getInstrumentation().runOnMainSync { state = ProcessLifecycleOwner.get().lifecycle.currentState }
        return state
    }

    /**
     * The embedded fixture at seed 42, proved over and over by a prover that follows the process
     * lifecycle (the default), while the host presses Home and brings the app back with `am start`:
     * the proof in flight is parked and released, and every digest, the paused one included, is the
     * golden's. The host reads `PNP_PHONE_READY` from the log; the test ends after [rounds] proofs
     * (or when it has seen a park, a release and three proofs after it). It needs the measurement
     * AAR, as the golden test does.
     */
    @Test
    fun theHomeKeyParksAndTheActivityReleases(): Unit = runBlocking {
        requirePhone()
        val rounds = Support.arguments.getString("pnpRounds")?.toIntOrNull() ?: 40
        val golden = Support.goldens[0]
        startActivity()
        val prover = Support.prover(Network.Testnet02, gpu = GpuSelection.Cpu) // lifecycle = the process's
        try {
            prover.proveFixture(golden.name, 42)
        } catch (e: ProverException.UnsupportedSize) {
            Support.unavailable("the library has no embedded fixtures: build with -Ppnp.bench=true")
        }
        val t0 = System.nanoTime()
        fun at() = (System.nanoTime() - t0) / 1_000_000
        log("process lifecycle ${processState()}; ${rounds} rounds of ${golden.name} at seed 42, one proof each")
        // A sampler of the library's state, in the app's own process: what the host's keys did.
        val transitions = mutableListOf<String>()
        var parked = 0
        var released = 0
        val sampler = async(Dispatchers.Default) {
            var previous = Progress.State.IDLE
            while (true) {
                val state = runCatching { prover.progress().state }.getOrNull()
                if (state != null && state != previous) {
                    // Only what the Home key did: a park, and what follows it.
                    if (state == Progress.State.PAUSED || previous == Progress.State.PAUSED) {
                        transitions += "${at()} ms $previous->$state (process ${processState()})"
                        log("state $previous -> $state at ${at()} ms; process ${processState()}")
                    }
                    if (state == Progress.State.PAUSED) parked++
                    // Released: out of PAUSED, into RUNNING, or straight to IDLE when what was left of the proof was shorter than a sample.
                    if (previous == Progress.State.PAUSED && state != Progress.State.PAUSED) released++
                    previous = state
                }
                delay(20)
            }
        }
        log("PNP_PHONE_READY")
        var afterRelease = 0
        for (round in 0 until rounds) {
            val proven = prover.proveFixture(golden.name, 42)
            assertEquals("round $round at ${at()} ms (parked $parked, released $released)", golden.sha256, Support.sha256(proven))
            if (released > 0) afterRelease++
            if (released > 0 && afterRelease >= 3) break
        }
        sampler.cancel()
        log("transitions: ${transitions.joinToString("; ")}")
        log("parked $parked, released $released, proofs after the release $afterRelease; process ${processState()}")
        assertTrue("the proof was never parked: the host did not press Home in time", parked > 0)
        assertTrue("the proof was never released", released > 0)
    }

    /**
     * The fix this tests: the app pauses a proof that the pause in the background has parked, and the app
     * being started again must not release it. The host presses Home after `PNP_PHONE_READY`; once the
     * hook has parked the proof the test calls `pause()` itself and logs `PNP_PHONE_APP_PAUSED`; the host
     * then starts the activity, and the proof has to stay parked (the app's pause) until the test's own
     * `resume()`. Every digest of the fixture at seed 42, the parked proof's included, is the golden's.
     */
    @Test
    fun theAppsPauseOverTheHooksParkOutlivesTheForeground(): Unit = runBlocking {
        requirePhone()
        val golden = Support.goldens[0]
        startActivity()
        val prover = Support.prover(Network.Testnet02, gpu = GpuSelection.Cpu)
        try {
            prover.proveFixture(golden.name, 42)
        } catch (e: ProverException.UnsupportedSize) {
            Support.unavailable("the library has no embedded fixtures: build with -Ppnp.bench=true")
        }
        val digests = mutableListOf<String>()
        val stop = java.util.concurrent.atomic.AtomicBoolean(false)
        val worker = async(Dispatchers.Default) {
            while (!stop.get()) digests += Support.sha256(prover.proveFixture(golden.name, 42))
        }
        val t0 = System.nanoTime()
        fun at() = (System.nanoTime() - t0) / 1_000_000
        log("PNP_PHONE_READY")
        val until = System.nanoTime() + 90_000_000_000L
        var parked = false
        while (System.nanoTime() < until && !parked) {
            parked = prover.progress().state == Progress.State.PAUSED
            if (!parked) delay(20)
        }
        assertTrue("the hook never parked the proof: the host did not press Home in time", parked)
        log("hook parked the proof at ${at()} ms; process ${processState()}")
        prover.pause() // PNP_OK: already parked; the pause is the app's now
        log("PNP_PHONE_APP_PAUSED at ${at()} ms; process ${processState()}")
        val startedUntil = System.nanoTime() + 60_000_000_000L
        while (System.nanoTime() < startedUntil && !processState().isAtLeast(Lifecycle.State.STARTED)) delay(50)
        assertTrue("the host never started the activity again", processState().isAtLeast(Lifecycle.State.STARTED))
        delay(3_000)
        val state = prover.progress().state
        log("the process is ${processState()} again; the proof is $state at ${at()} ms")
        assertEquals("the foreground released the pause the app took over", Progress.State.PAUSED, state)
        prover.resume()
        log("the app resumed it at ${at()} ms")
        delay(4_000)
        stop.set(true)
        worker.await()
        log("${digests.size} proofs during the test, every digest checked")
        assertTrue(digests.size >= 2)
        digests.forEachIndexed { i, d -> assertEquals("proof $i", golden.sha256, d) }
    }
}
