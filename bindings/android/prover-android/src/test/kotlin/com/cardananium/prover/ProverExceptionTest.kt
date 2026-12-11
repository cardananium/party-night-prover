package com.cardananium.prover

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProverExceptionTest {
    /** Every code of `pnp.h`, with the name the header gives it. */
    private val codes = listOf(
        -1 to "PNP_ERR_UNSUPPORTED_SIZE", -2 to "PNP_ERR_NULL_ARG", -3 to "PNP_ERR_PANIC", -4 to "PNP_ERR_IO",
        -5 to "PNP_ERR_ARTEFACTS", -6 to "PNP_ERR_BACKEND_TAKEN", -7 to "PNP_ERR_CANCELLED", -8 to "PNP_ERR_BUSY",
        -9 to "PNP_ERR_HANDLE", -10 to "PNP_ERR_BUDGET", -11 to "PNP_ERR_UNSUPPORTED_BACKEND",
        -12 to "PNP_ERR_FORMAT", -13 to "PNP_ERR_WITNESS", -14 to "PNP_ERR_RANDOM", -15 to "PNP_ERR_BUFFER",
        -16 to "PNP_ERR_VERIFY", -17 to "PNP_ERR_DEADLINE", -18 to "PNP_ERR_SCRATCH_LIMIT",
    )

    @Test
    fun everyCodeHasItsClassAndItsHeaderName() {
        val classes = mutableSetOf<Class<*>>()
        for ((code, name) in codes) {
            val e = ProverException.of(code)
            assertEquals(code, e.code)
            assertEquals(name, e.name)
            assertEquals("$name ($code)", e.message)
            assertTrue("$code is not Unknown", e !is ProverException.Unknown)
            assertTrue("one class per code", classes.add(e.javaClass))
        }
    }

    @Test
    fun theCodesTheCallersHandleAreTheirOwnClasses() {
        assertTrue(ProverException.of(-7) is ProverException.Cancelled)
        assertTrue(ProverException.of(-17) is ProverException.Deadline)
        assertTrue(ProverException.of(-8) is ProverException.Busy)
        assertTrue(ProverException.of(-12) is ProverException.Format)
        assertTrue(ProverException.of(-5) is ProverException.Artefacts)
        assertTrue(ProverException.of(-10) is ProverException.Budget)
        assertTrue(ProverException.of(-18) is ProverException.ScratchLimit)
        assertTrue(ProverException.of(-16) is ProverException.Verify)
        assertTrue(ProverException.of(-13) is ProverException.Witness)
    }

    @Test
    fun theLibrarysTextIsCarriedAndShown() {
        val e = ProverException.of(-5, "zswap/10/spend.prover: no such file")
        assertEquals("zswap/10/spend.prover: no such file", e.what)
        assertEquals("PNP_ERR_ARTEFACTS (-5): zswap/10/spend.prover: no such file", e.message)
        assertNull(ProverException.of(-5).what)
        assertEquals("PNP_ERR_ARTEFACTS (-5)", ProverException.of(-5, "").message)
    }

    @Test
    fun aCodeOfANewerLibraryIsUnknownButKept() {
        val e = ProverException.of(-99, "later")
        assertTrue(e is ProverException.Unknown)
        assertEquals(-99, e.code)
        assertEquals("code -99 (-99): later", e.message)
    }

    @Test
    fun theConstantsAreTheHeadersValues() {
        assertEquals(-7, ProverException.CANCELLED)
        assertEquals(-15, ProverException.BUFFER)
        assertEquals(-17, ProverException.DEADLINE)
        assertEquals(-18, ProverException.SCRATCH_LIMIT)
    }
}
