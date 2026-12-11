package com.cardananium.prover

import android.app.Activity
import android.content.Context
import android.os.Bundle
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.AssumptionViolatedException
import java.io.File
import java.security.MessageDigest

/** A blank activity: the test of the pause in the background starts and finishes it to move the process lifecycle. */
class TestActivity : Activity()

/**
 * What the instrumented tests share: the arguments they read, the artefact cache, the fixtures
 * and the recorded digests.
 *
 * Instrumentation arguments (Gradle: `-Pandroid.testInstrumentationRunnerArguments.<name>=<value>`;
 * `scripts/ci/android-emulator-checks.sh` sets the first):
 * - `pnpStrict=1`: what a test cannot do (no fixtures, a library without the measurement entries)
 *   fails it instead of skipping it, as the Swift tests' `PNP_TEST_STRICT=1`;
 * - `pnpArtefactSource`: where the artefacts come from: `network` (the default, each network's own
 *   HTTPS source), an `http(s)://` base, or a directory on the device laid out like the networks'
 *   sources;
 * - `pnpGpu=1`: also run the tests that ask for the accelerator (Vulkan on a phone; on an emulator
 *   it is SwiftShader, which proves nothing about speed and takes minutes).
 */
object Support {
    val arguments: Bundle get() = InstrumentationRegistry.getArguments()

    /** The context of the app under test: the test APK, which carries the library. */
    val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    val strict: Boolean get() = arguments.getString("pnpStrict") == "1"
    val gpuTests: Boolean get() = arguments.getString("pnpGpu") == "1"

    /** Skip, or fail under `pnpStrict=1`. */
    fun unavailable(reason: String): Nothing {
        if (strict) throw AssertionError("required by pnpStrict=1: $reason")
        throw AssumptionViolatedException(reason)
    }

    // ---- Fixtures, from the test APK's assets (Gradle copies them from the fixture cache) ----

    fun fixture(name: String): ByteArray = try {
        InstrumentationRegistry.getInstrumentation().context.assets.open("fixtures/$name").use { it.readBytes() }
    } catch (_: java.io.IOException) {
        unavailable("fixture $name is not in the test APK (ci/fetch-fixtures.sh, then Gradle copies it from the fixture cache)")
    }

    /** A fixture as a file on the device, for the key files. */
    fun fixtureFile(name: String, into: File): File {
        val file = File(into, name.substringAfterLast('/'))
        if (!file.isFile) {
            into.mkdirs()
            file.writeBytes(fixture(name))
        }
        return file
    }

    fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * `rust/crates/test/pnp-conformance/goldens/tx.txt` at seed 42, for the fixtures the measurement
     * library embeds: name, proofs, SHA-256 of the proven transaction.
     */
    val goldens = listOf(
        Golden("shielded-transfer", 4, "4e99b9b378b2bdc6014d151aed3f677752573c4d64461938557cfd3559e3e56f"),
        Golden("fallible-transfer", 5, "c9db04cebd1b81098cef11c9ac314a1a6e327e589d0da4e81adf6cb931ea0775"),
        Golden("claim-rewards", 0, "e926a07cde86ce087b7cc8eebb5f26a06cfcdf4054e8071a3af7451295bac30d"),
        Golden("empty-offer", 1, "453b6bfdda99e0befc876f498883f9a336f5846b3bc04f77b57d833dbd590aca"),
        Golden("guaranteed-only", 2, "05236328b8447c683d2f85db75c9591c4a9cb9d06297235814545eb6b7a9edfc"),
    )

    class Golden(val name: String, val proofs: Int, val sha256: String)

    /** The ledger 9 shielded transfer's pin in `pnp-ledger9-fixtures/fixtures/manifest.json`. */
    const val LEDGER9_SHIELDED_TRANSFER_SHA256 = "eb07fea77e6d5e5430cc7b0bc15d75b60640ec3e821629cff4621181565a3afd"

    /** The ledger 8 shielded transfer's pin in `pnp-conformance/fixtures/tx/manifest.txt`. */
    const val LEDGER8_SHIELDED_TRANSFER_SHA256 = "4b9f1cd17cd865f703762c9c48b7a2deb41705489db33c529e472fed4f9d7232"

    // ---- Directories and artefacts ----

    private val root: File get() = File(context.noBackupFilesDir, "pnp-kotlin-tests")

    /** The artefact cache of the tests: in the app's files, so that a second run on the same install finds the files verified in place. */
    val cache: File get() = File(root, "zk-params")

    val scratch: File get() = File(root, "scratch").also { it.mkdirs() }

    private val fetched = HashMap<String, Result<Unit>>()

    /** The network's deployed set in [cache], fetched once per process. */
    @Synchronized
    fun artefacts(network: Network): File {
        val result = fetched.getOrPut(network.name) {
            val source = arguments.getString("pnpArtefactSource")?.takeIf { it.isNotEmpty() && it != "network" }
            val started = System.nanoTime()
            runCatching { runBlocking { ArtefactFetch.fetch(cache, network, source) } }.also {
                println("artefacts ${network.name} from ${source ?: "the network's source"}: ${(System.nanoTime() - started) / 1_000_000} ms")
            }
        }
        result.exceptionOrNull()?.let { unavailable("the ${network.name} artefacts could not be fetched: $it") }
        return cache
    }

    fun prover(
        network: Network = Network.Ledger9,
        gpu: GpuSelection = GpuSelection.Cpu,
        deadlineMs: Long = 0,
        pauseInBackground: Boolean = true,
        lifecycle: Lifecycle? = null,
        memoryBytes: Long = 0,
        scratchLimitBytes: Long = 0,
    ): TransactionProver = TransactionProver(
        context, network, artefacts(network), scratch, memoryBytes = memoryBytes, deadlineMs = deadlineMs,
        scratchLimitBytes = scratchLimitBytes, gpu = gpu, pauseInBackground = pauseInBackground, lifecycle = lifecycle,
    )

    fun ledger9Transfer(): ByteArray = fixture("ledger9-shielded-transfer.unproven")

    /** Waits until a proof of the library runs its walk. */
    fun waitUntilRunning(prover: TransactionProver, seconds: Long = 120) {
        val until = System.nanoTime() + seconds * 1_000_000_000
        while (System.nanoTime() < until) {
            val p = prover.progress()
            if (p.state == Progress.State.RUNNING && p.proofsTotal > 0) return
            Thread.sleep(5)
        }
        throw AssertionError("the proof did not start within $seconds s")
    }

    /** True when the progress snapshot showed [state] within [seconds]. */
    fun waitForState(prover: TransactionProver, state: Progress.State, seconds: Long): Boolean {
        val until = System.nanoTime() + seconds * 1_000_000_000
        while (System.nanoTime() < until) {
            if (prover.progress().state == state) return true
            Thread.sleep(10)
        }
        return false
    }
}
