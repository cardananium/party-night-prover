package com.cardananium.prover

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.Collections

/**
 * The artefact fetch on the device: from the network's own HTTPS source by default (the system's
 * CA certificates, the verification against the pinned SHA-256), or from the directory
 * `pnpArtefactSource` names.
 */
class FetchTest {
    private fun source(): String? =
        Support.arguments.getString("pnpArtefactSource")?.takeIf { it.isNotEmpty() && it != "network" }

    private fun fresh(name: String): File = File(Support.context.cacheDir, "pnp-fetch-$name").also {
        it.deleteRecursively()
    }

    /** One SRS is small and enough to see the whole path: connection, verification, the name, the report. */
    @Test
    fun anSrsIsFetchedVerifiedAndReported(): Unit = runBlocking {
        val dir = fresh("srs")
        val reports = Collections.synchronizedList(mutableListOf<ArtefactFetch.Progress>())
        ArtefactFetch.fetchSrs(11, dir, Network.Ledger9, source()) { reports += it }
        val file = File(dir, "bls_midnight_2p11")
        assertTrue("the file has its name", file.isFile)
        assertTrue(file.length() > 0)
        assertTrue("a report at the end of the file", reports.isNotEmpty())
        val last = reports.last()
        assertEquals("bls_midnight_2p11", last.path)
        assertEquals(last.total, last.done)
        assertEquals(last.setTotal, last.setDone)
        assertEquals(1.0, last.fraction, 0.0)
        // Called again: nothing is transferred for a file that is there under its pin, and it is reported once.
        reports.clear()
        ArtefactFetch.fetchSrs(11, dir, Network.Ledger9, source()) { reports += it }
        assertEquals(1, reports.size)
        dir.deleteRecursively()
    }

    @Test
    fun aKThatTheManifestDoesNotPinIsAFormatError(): Unit = runBlocking {
        try {
            ArtefactFetch.fetchSrs(30, fresh("k30"), Network.Ledger9, source())
            fail("k = 30 is not pinned")
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
            assertTrue(ArtefactFetch.lastError().isNotEmpty())
        }
    }

    @Test
    fun aSourceThatHasNotTheFilesIsAnErrorThatNamesTheFile(): Unit = runBlocking {
        val empty = fresh("empty-source").also { it.mkdirs() }
        try {
            ArtefactFetch.fetchSrs(11, fresh("from-empty"), Network.Ledger9, empty.path)
            fail("an empty source had the file")
        } catch (e: ProverException) {
            assertTrue("a file that the source does not have is Artefacts or Io: $e", e is ProverException.Artefacts || e is ProverException.Io)
            assertTrue("the text names the file: ${e.what}", e.what!!.contains("bls_midnight_2p11"))
        }
    }

    /** Cancelling the coroutine stops the fetch at the next chunk; what is there stays and the next call finishes it. */
    @Test
    fun cancellingTheCoroutineStopsTheFetchAndTheNextCallFinishes(): Unit = runBlocking {
        val dir = fresh("cancel")
        val started = java.util.concurrent.CountDownLatch(1)
        val call = async(Dispatchers.Default) {
            ArtefactFetch.fetchSrs(15, dir, Network.Ledger9, source()) { started.countDown() }
        }
        // Cancel as soon as the first report arrives (or the fetch is over: a fast disk reads 6 MB at once).
        started.await(60, java.util.concurrent.TimeUnit.SECONDS)
        call.cancel()
        try {
            call.await()
        } catch (_: CancellationException) {
        }
        ArtefactFetch.fetchSrs(15, dir, Network.Ledger9, source())
        assertTrue(File(dir, "bls_midnight_2p15").isFile)
        dir.deleteRecursively()
    }

    /** What the callback throws is what the call throws, and the fetch stops. */
    @Test
    fun aCallbackThatThrowsStopsTheFetchWithItsException(): Unit = runBlocking {
        val dir = fresh("throws")
        try {
            ArtefactFetch.fetchSrs(12, dir, Network.Ledger9, source()) { throw IllegalStateException("the app's callback") }
            fail("the callback's exception was lost")
        } catch (e: IllegalStateException) {
            assertEquals("the app's callback", e.message)
        }
        dir.deleteRecursively()
    }

    /** A prover fetches for its own network into its own directory. */
    @Test
    fun theProverFetchesForItsNetworkIntoItsDirectory(): Unit = runBlocking {
        val dir = fresh("prover")
        val prover = TransactionProver(Support.context, Network.Testnet02, dir, Support.scratch)
        prover.fetchSrs(11, source())
        assertTrue(File(dir, "bls_midnight_2p11").isFile)
        dir.deleteRecursively()
    }

    @Test
    fun theDefaultDirectoriesAreTheAppsAndNotTheCache() {
        val artefacts = TransactionProver.defaultArtefactDir(Support.context)
        val scratch = TransactionProver.defaultScratchDir(Support.context)
        assertEquals(File(Support.context.noBackupFilesDir, "zk-params"), artefacts)
        assertEquals(File(Support.context.cacheDir, "pnp-tx"), scratch)
        val prover = TransactionProver(Support.context)
        assertEquals(artefacts, prover.artefactDir)
        assertEquals(scratch, prover.scratchDir)
    }
}
