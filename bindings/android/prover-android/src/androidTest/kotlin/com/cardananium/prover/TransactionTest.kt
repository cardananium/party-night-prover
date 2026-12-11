package com.cardananium.prover

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * Transactions through the Kotlin API, on the library the AAR carries: the ledger 9 path by
 * default (check, estimate, a production proof the library self-verifies), ledger 8 when named,
 * a contract call with its key as files and as bytes, and the errors.
 */
class TransactionTest {
    @Test
    fun theLibraryAnswersItsVersion() {
        val version = TransactionProver.libraryVersion
        println("pnp_version() = $version")
        assertTrue(version, version.matches(Regex("[0-9]+\\.[0-9]+\\.[0-9]+.*")))
    }

    @Test
    fun ledger9FixtureIsTheRepositorysPin() {
        assertEquals(Support.LEDGER9_SHIELDED_TRANSFER_SHA256, Support.sha256(Support.ledger9Transfer()))
        assertEquals(Support.LEDGER8_SHIELDED_TRANSFER_SHA256, Support.sha256(Support.fixture("ledger8-shielded-transfer.unproven")))
    }

    @Test
    fun ledger9CheckAndEstimate(): Unit = runBlocking {
        val tx = Support.ledger9Transfer()
        val prover = Support.prover()
        val check = prover.checkTransaction(tx)
        assertEquals(4, check.proofs)
        assertEquals(13, check.kMin)
        assertEquals(15, check.kMax)
        assertEquals(0, check.external)
        assertEquals(tx.size.toLong(), check.bytesIn)
        val estimate = prover.estimateTransaction(tx)
        assertEquals(4, estimate.proofs)
        assertTrue(estimate.fits)
        assertTrue(estimate.concurrency >= 1)
        assertTrue(estimate.wallMsLo <= estimate.wallMs && estimate.wallMs <= estimate.wallMsHi)
        println("ledger 9 estimate: $estimate")
    }

    /**
     * The production entry on ledger 9: OS randomness, so the bytes are new every call; every proof
     * is checked against its verifier key inside the call.
     */
    @Test
    fun ledger9ProveTransaction(): Unit = runBlocking {
        val tx = Support.ledger9Transfer()
        val prover = Support.prover()
        val started = System.nanoTime()
        val proven = prover.proveTransaction(tx)
        println("ledger 9 shielded-transfer: ${proven.size} B in ${(System.nanoTime() - started) / 1_000_000} ms, sha256 ${Support.sha256(proven)}")
        assertTrue(proven.size > tx.size)
        val progress = prover.progress()
        assertEquals(4, progress.proofsTotal)
        assertEquals(4, progress.proofsDone)
        val status = prover.gpuStatus()
        assertEquals(GpuMode.CPU.code.toLong(), status.mode)
        assertEquals(GpuBackend.CPU, status.backend)
        // A second call on the same bytes: fresh randomness, different bytes, both accepted.
        val again = prover.proveTransaction(tx)
        assertNotEquals(proven.toList(), again.toList())
        assertEquals(proven.size, again.size)
    }

    @Test
    fun theEventsMarkThePlanAndEachProof(): Unit = runBlocking {
        val prover = Support.prover()
        prover.events() // drain
        prover.proveTransaction(Support.ledger9Transfer())
        val marks = prover.events().filter { it.kind == ProverEvent.KIND_TX_PROOF }
        println("tx proof events: $marks")
        // The ring keeps the last 64 events; the plan's mark may be past it, the last proof's is not.
        assertTrue(marks.isNotEmpty())
        assertEquals(4, marks.last().a)
        assertEquals(4, marks.last().b)
    }

    /** Bytes of one ledger are refused by a prover of the other: the epoch reaches the library. */
    @Test
    fun theLedgerDecidesTheFormat(): Unit = runBlocking {
        val nine = Support.ledger9Transfer()
        val eight = Support.fixture("ledger8-shielded-transfer.unproven")
        val eightProver = Support.prover(Network.Testnet02)
        val nineProver = Support.prover(Network.Ledger9)
        try {
            eightProver.checkTransaction(nine)
            fail("a ledger 8 prover checked a ledger 9 transaction")
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
        }
        try {
            nineProver.checkTransaction(eight)
            fail("a ledger 9 prover checked a ledger 8 transaction")
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
        }
        val check = eightProver.checkTransaction(eight)
        assertEquals(4, check.proofs)
    }

    @Test
    fun garbageIsAFormatErrorWithTheLibrarysText(): Unit = runBlocking {
        val prover = Support.prover()
        for (call in listOf<suspend () -> Unit>(
            { prover.proveTransaction(byteArrayOf(1, 2, 3)) },
            { prover.checkTransaction(byteArrayOf(1, 2, 3)) },
            { prover.estimateTransaction(byteArrayOf(1, 2, 3)) },
        )) {
            try {
                call()
                fail("garbage was accepted")
            } catch (e: ProverException.Format) {
                assertTrue("the library says what: $e", !e.what.isNullOrEmpty())
                assertEquals(e.what, TransactionProver.lastError())
            }
        }
    }

    @Test
    fun anEmptyTransactionIsRefusedBeforeTheLibrary(): Unit = runBlocking {
        try {
            Support.prover().proveTransaction(ByteArray(0))
            fail()
        } catch (e: ProverException.NullArg) {
            assertEquals(ProverException.NULL_ARG, e.code)
        }
    }

    /** The deadline covers the whole call: a 1 ms one cannot be met. */
    @Test
    fun theDeadlineIsADeadlineNotACancel(): Unit = runBlocking {
        try {
            Support.prover(deadlineMs = 1).proveTransaction(Support.ledger9Transfer())
            fail("a 1 ms deadline was met")
        } catch (e: ProverException.Deadline) {
            assertEquals(ProverException.DEADLINE, e.code)
        }
    }

    @Test
    fun aMemoryBudgetTheTransactionDoesNotFitIsRefusedByName(): Unit = runBlocking {
        try {
            Support.prover(memoryBytes = 8L shl 20).proveTransaction(Support.ledger9Transfer())
            fail("an 8 MiB budget was enough")
        } catch (e: ProverException.Budget) {
            assertTrue(!e.what.isNullOrEmpty())
        }
    }

    /**
     * A transaction of this size keeps its scratch in memory, so a ceiling that it fits changes nothing
     * and the estimate predicts none on the device. (The refusal of a proof that would put more scratch
     * on the device than the ceiling allows is the C library's, tested there; `ScratchLimit` is its code.)
     */
    @Test
    fun aScratchCeilingTheProofsMeetChangesNothing(): Unit = runBlocking {
        val tx = Support.ledger9Transfer()
        val prover = Support.prover(scratchLimitBytes = 64L shl 20)
        val estimate = prover.estimateTransaction(tx)
        assertTrue(estimate.fits)
        assertTrue("scratchBytes ${estimate.scratchBytes} is within the ceiling", estimate.scratchBytes <= 64L shl 20)
        assertTrue(prover.proveTransaction(tx).size > tx.size)
    }

    // ---- A contract call: the dApp's key as files and as bytes ----

    private val location = "count"

    private fun countKeyFiles(): ProvingKeyFiles {
        val dir = File(Support.scratch, "key-files")
        return ProvingKeyFiles(
            Support.fixtureFile("count.bzkir", dir), Support.fixtureFile("count.prover", dir),
            Support.fixtureFile("count.verifier", dir),
        )
    }

    private fun countKeyMaterial() = ProvingKeyMaterial(
        Support.fixture("count.bzkir"), Support.fixture("count.prover"), Support.fixture("count.verifier"),
    )

    private fun contractProver(): TransactionProver {
        val prover = Support.prover()
        runBlocking { prover.fetchSrs(11) } // the count circuit is k = 11
        return prover
    }

    @Test
    fun aContractCallsCheckAndEstimateWithItsKeyAsFiles(): Unit = runBlocking {
        val tx = Support.fixture("ledger9-contract-call.unproven")
        val prover = contractProver()
        val check = prover.checkTransaction(tx, mapOf(location to countKeyFiles()))
        assertTrue("a contract proof beside the built-in ones: $check", check.proofs >= 1)
        assertEquals("the contract's key came from the call", 1, check.external)
        assertEquals(11, check.kMin)
        val estimate = prover.estimateTransaction(tx, mapOf(location to countKeyFiles()))
        assertTrue(estimate.fits)
        println("contract call: $check; $estimate")
    }

    @Test
    fun aContractCallWithoutItsKeyIsRefusedByName(): Unit = runBlocking {
        try {
            contractProver().checkTransaction(Support.fixture("ledger9-contract-call.unproven"))
            fail("no key for the count circuit")
        } catch (e: ProverException.Artefacts) {
            assertTrue("the text names the location: ${e.what}", e.what!!.contains("count"))
        }
    }

    @Test
    fun aContractCallProvesWithItsKeyAsFilesAndAsBytes(): Unit = runBlocking {
        val tx = Support.fixture("ledger9-contract-call.unproven")
        val prover = contractProver()
        val files = prover.proveTransaction(tx, mapOf(location to countKeyFiles()))
        val bytes = prover.proveTransaction(tx, mapOf(location to countKeyMaterial()))
        assertTrue(files.size > tx.size)
        // Fresh randomness each call, the same shape: the key's form changes nothing in the proof.
        assertEquals(files.size, bytes.size)
        assertNotEquals(files.toList(), bytes.toList())
    }

    @Test
    fun keysAreRefusedByTheRulesOfTheBlobBeforeAnyProving(): Unit = runBlocking {
        val tx = Support.ledger9Transfer()
        val prover = Support.prover()
        val files = countKeyFiles()
        val dir = File(Support.scratch, "key-files")
        val missing = ProvingKeyFiles(files.irSource, File(dir, "nowhere.prover"), files.verifierKey)
        try {
            prover.checkTransaction(tx, mapOf("app/c" to missing))
            fail("a key file that is not there")
        } catch (e: ProverException.Artefacts) {
            assertTrue("the text names the file: ${e.what}", e.what!!.contains("nowhere.prover"))
        }
        try {
            prover.checkTransaction(tx, mapOf("midnight/zswap/spend" to files))
            fail("a key for a built-in location")
        } catch (e: ProverException.Format) {
            assertTrue(e.what!!.contains("midnight/zswap/spend"))
        }
        try {
            prover.checkTransaction(tx, mapOf("app/c" to ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(), byteArrayOf(3))))
            fail("an empty part")
        } catch (e: ProverException.Format) {
            assertTrue(e.what!!.contains("proverKey"))
        }
        // A transfer that names no dApp key walks with the keys as it walks without.
        val check = prover.checkTransaction(tx, mapOf("app/c" to files))
        assertEquals(4, check.proofs)
        assertEquals(0, check.external)
    }
}
