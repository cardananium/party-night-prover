package com.cardananium.prover

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** The decoders of the structs the shim returns as words: the layouts `pnp.h` and `pnp_jni.c` pin. */
class TypesTest {
    private fun nameWords(name: String): List<Long> {
        val b = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        b.put(name.toByteArray(Charsets.US_ASCII))
        b.rewind()
        return List(4) { b.long }
    }

    @Test
    fun progressIsTheSixteenWordsOfPnpProgress() {
        val words = longArrayOf(7, 14, 1000, 1200, 5, 2, 345, 45, 1, 0) + nameWords("advice.done").toLongArray() + longArrayOf(2, 4)
        val p = Progress.fromWords(words)
        assertEquals(7, p.phase)
        assertEquals(14, p.phases)
        assertEquals(1000, p.bytesDone)
        assertEquals(1200, p.bytesPlanned)
        assertEquals(5, p.blocksDone)
        assertEquals(2, p.gpuBlocksDone)
        assertEquals(345, p.msElapsed)
        assertEquals(45, p.msPaused)
        assertEquals(Progress.State.RUNNING, p.state)
        assertEquals(0, p.job)
        assertEquals("advice.done", p.phaseName)
        assertEquals(2, p.proofsDone)
        assertEquals(4, p.proofsTotal)
        assertEquals(0.5, p.fraction, 0.0)
    }

    @Test
    fun aFullNameFieldHasNoNul() {
        val full = "a".repeat(32)
        val p = Progress.fromWords(LongArray(10) + nameWords(full).toLongArray() + longArrayOf(0, 0))
        assertEquals(full, p.phaseName)
    }

    @Test
    fun theStatesAreTheHeadersAndAnUnknownOneIsNamedSo() {
        fun state(code: Long) = Progress.fromWords(longArrayOf(0, 0, 0, 0, 0, 0, 0, 0, code, 0) + LongArray(4) + longArrayOf(0, 0)).state
        assertEquals(Progress.State.IDLE, state(0))
        assertEquals(Progress.State.RUNNING, state(1))
        assertEquals(Progress.State.PAUSED, state(2))
        assertEquals(Progress.State.UNKNOWN, state(9))
    }

    @Test
    fun theFractionBeforeThePlanIsZero() {
        assertEquals(0.0, Progress.fromWords(LongArray(16)).fraction, 0.0)
    }

    @Test
    fun checkIsSixWords() {
        val c = TxCheck.fromWords(longArrayOf(4, 15, 13, 0, 3460, 12))
        assertEquals(4, c.proofs)
        assertEquals(15, c.kMax)
        assertEquals(13, c.kMin)
        assertEquals(0, c.external)
        assertEquals(3460, c.bytesIn)
        assertEquals(12, c.checkMs)
    }

    @Test
    fun estimateIsSeventeenWordsWithTwoDoubles() {
        val w = longArrayOf(
            4, 15, 4, 0, 1 shl 30, 500 shl 20, 2, 9000, 8000, 3000, 2500, 4000,
            1.25.toRawBits(), 1.75.toRawBits(), 1, 1, 123,
        )
        val e = TxEstimate.fromWords(w)
        assertEquals(4, e.proofs)
        assertEquals(2, e.concurrency)
        assertEquals(3000, e.wallMs)
        assertEquals(2500, e.wallMsLo)
        assertEquals(4000, e.wallMsHi)
        assertEquals(1.25, e.bandLo, 0.0)
        assertEquals(1.75, e.bandHi, 0.0)
        assertTrue(e.bandAssumed)
        assertTrue(e.fits)
        assertEquals(123, e.scratchBytes)
        assertFalse(TxEstimate.fromWords(w.copyOf().also { it[15] = 0 }).fits)
    }

    @Test
    fun gpuStatusIsThirteenWordsWithTwoDoubles() {
        val w = longArrayOf(1, 2, 1, 1 shl 30, 1 shl 28, 8, 4096, 12.5.toRawBits(), 3.25.toRawBits(), 1, 10, 20, 0)
        val s = GpuStatus.fromWords(w)
        assertEquals(1, s.mode)
        assertEquals(GpuBackend.VULKAN, s.backend)
        assertEquals(1, s.reason)
        assertEquals(12.5, s.cpuMs, 0.0)
        assertEquals(3.25, s.gpuMs, 0.0)
        assertTrue(s.cached)
        assertEquals(10, s.gpuCalls)
        assertEquals(20, s.cpuCalls)
        assertEquals(GpuBackend.CPU, GpuStatus.fromWords(w.copyOf().also { it[1] = 0 }).backend)
    }

    @Test
    fun eventsAreFourWordsEach() {
        val events = ProverEvent.listOfWords(longArrayOf(9, 0, 4, 1, 9, 1, 4, 250))
        assertEquals(2, events.size)
        assertEquals(ProverEvent.KIND_TX_PROOF, events[0].kind)
        assertEquals(4, events[0].b)
        assertEquals(1, events[1].a)
        assertEquals(250, events[1].ms)
        assertTrue(ProverEvent.listOfWords(LongArray(0)).isEmpty())
    }

    @Test
    fun theNetworksAreTheTwoManifestsAndTheirDeployedSets() {
        assertEquals("ledger-9", Network.Ledger9.name)
        assertEquals(Ledger.V9, Network.Ledger9.ledger)
        assertEquals("testnet-02", Network.Testnet02.name)
        assertEquals(Ledger.V8, Network.Testnet02.ledger)
        assertEquals(listOf(Network.Ledger9, Network.Testnet02), Network.all)
        assertEquals(Network.Testnet02, Network.named("testnet-02"))
        assertEquals(null, Network.named("mainnet"))
        assertEquals(Network.Testnet02, Network.of(Ledger.V8))
        assertEquals(Network.Ledger9, Network.of(Ledger.V9))
        assertEquals(9, Ledger.V9.abiValue)
        assertEquals(10, Ledger.V9.artefactGeneration)
        assertEquals(9, Ledger.V8.artefactGeneration)
        assertEquals(
            listOf(
                "bls_midnight_2p13", "bls_midnight_2p14", "bls_midnight_2p15",
                "zswap/10/spend.prover", "zswap/10/spend.verifier", "zswap/10/spend.bzkir",
                "zswap/10/output.prover", "zswap/10/output.verifier", "zswap/10/output.bzkir",
                "dust/10/spend.prover", "dust/10/spend.verifier", "dust/10/spend.bzkir",
            ),
            Network.Ledger9.deployedSet,
        )
        assertTrue(Network.Testnet02.deployedSet.all { !it.contains("/10/") })
        assertEquals(12, ArtefactFetch.deployedSet(Network.Testnet02).size)
    }
}
