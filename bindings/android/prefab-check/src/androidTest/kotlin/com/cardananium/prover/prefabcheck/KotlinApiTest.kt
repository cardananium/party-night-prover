package com.cardananium.prover.prefabcheck

import androidx.test.platform.app.InstrumentationRegistry
import com.cardananium.prover.Network
import com.cardananium.prover.ProverException
import com.cardananium.prover.TransactionProver
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The Kotlin API of the AAR as an app gets it: classes.jar and libpnp_jni.so from the AAR file, the
 * dependencies from its POM. The shim loads (JNI_OnLoad finds its classes), calls the library and
 * maps a code to its exception.
 */
class KotlinApiTest {
    @Test
    fun theKotlinApiLoadsItsJniLayerAndCallsTheLibrary() {
        val version = TransactionProver.libraryVersion
        assertEquals("the same libpnp.so the prefab package links", PrefabCheck.version(), version)
        assertTrue(version, version.matches(Regex("[0-9]+\\.[0-9]+\\.[0-9]+.*")))
    }

    /**
     * With `-Ppnp.prefabCheckMinified=true` the app is shrunk and obfuscated by R8, and its own rules keep
     * only the public entry points the tests call. The JNI layer must survive on the AAR's consumer rules
     * alone (the other tests prove it loads and answers), and the rest must really have been renamed: a
     * class that is still there under its name would mean R8 did nothing.
     */
    @Test
    fun aMinifiedBuildKeepsTheJniLayerAndRenamesTheRest() {
        val minified = InstrumentationRegistry.getArguments().getString("pnpMinified") == "1"
        assertTrue("the JNI layer's class is there under its name", classExists("com.cardananium.prover.internal.Native"))
        assertTrue(classExists("com.cardananium.prover.internal.NativeFailure"))
        assertTrue(classExists("com.cardananium.prover.internal.FetchSink"))
        if (minified) {
            assertFalse("R8 renamed an internal class that nothing keeps", classExists("com.cardananium.prover.internal.CallQueue"))
            assertFalse(classExists("com.cardananium.prover.internal.BackgroundPause"))
        }
        // The native methods answer under their names, and the shim's callbacks find their classes.
        assertEquals(TransactionProver.libraryVersion, PrefabCheck.version())
    }

    private fun classExists(name: String) = try {
        Class.forName(name, false, javaClass.classLoader)
        true
    } catch (_: ClassNotFoundException) {
        false
    }

    @Test
    fun aCodeOfTheLibraryIsItsException() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val prover = TransactionProver(context, Network.Ledger9, pauseInBackground = false)
        try {
            runBlocking { prover.checkTransaction(byteArrayOf(1, 2, 3)) }
            fail("garbage was accepted")
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
            assertTrue("the library's own text: ${e.what}", !e.what.isNullOrEmpty())
        }
    }
}
