package com.cardananium.prover

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** The two blobs the JNI shim reads: the keys blob of `pnp.h` and the key files blob of `pnp_jni.c`. */
class KeyBlobsTest {
    private fun le(n: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array()

    private fun part(bytes: ByteArray) = le(bytes.size) + bytes

    @Test
    fun theKeysBlobIsWhatPnpHDescribes() {
        val key = ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(2, 2), byteArrayOf(3, 3, 3))
        val blob = KeyBlobs.frameKeys(mapOf("app/c" to key))
        val expected = le(1) + part("app/c".toByteArray()) + part(byteArrayOf(1)) + part(byteArrayOf(2, 2)) +
            part(byteArrayOf(3, 3, 3))
        assertArrayEquals(expected, blob)
    }

    @Test
    fun locationsAreInSortedOrderWhateverTheMapsOrder() {
        val a = ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(1), byteArrayOf(1))
        val b = ProvingKeyMaterial(byteArrayOf(2), byteArrayOf(2), byteArrayOf(2))
        val forward = KeyBlobs.frameKeys(linkedMapOf("a" to a, "b" to b))
        val backward = KeyBlobs.frameKeys(linkedMapOf("b" to b, "a" to a))
        assertArrayEquals(forward, backward)
        assertEquals(2, ByteBuffer.wrap(forward).order(ByteOrder.LITTLE_ENDIAN).int)
        assertEquals('a'.code.toByte(), forward[8])
    }

    @Test
    fun locationsAreOrderedByTheirUtf8Bytes() {
        // U+FF5E (3 bytes, EF BD 9E) sorts after U+1F600 (4 bytes, F0 9F 98 80) in UTF-16, not in UTF-8.
        assertTrue(KeyBlobs.compareUtf8("～", "😀") < 0)
        assertTrue("～" > "😀")
        assertTrue(KeyBlobs.compareUtf8("a", "ab") < 0)
        assertEquals(0, KeyBlobs.compareUtf8("same", "same"))
    }

    @Test
    fun anEmptyPartOrLocationIsAFormatErrorBeforeTheCall() {
        val full = ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(2), byteArrayOf(3))
        val noVerifier = ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(2), byteArrayOf())
        for (keys in listOf(mapOf("app/c" to noVerifier), mapOf("" to full))) {
            try {
                KeyBlobs.frameKeys(keys)
                fail("framed $keys")
            } catch (e: ProverException.Format) {
                assertEquals(ProverException.FORMAT, e.code)
                assertTrue(e.message, e.what!!.isNotEmpty())
            }
        }
    }

    @Test
    fun keyMaterialOverTheCapIsRefusedByNameBeforeItIsCopied() {
        val big = ByteArray(33 shl 20)
        val small = byteArrayOf(1)
        try {
            KeyBlobs.frameKeys(mapOf("heavy" to ProvingKeyMaterial(big, big, small)))
            fail("framed 66 MiB")
        } catch (e: ProverException.Format) {
            assertTrue(e.what, e.what!!.contains("66.0 MiB") && e.what!!.contains("heavy") && e.what!!.contains("64 MiB"))
        }
        // At the cap exactly it is framed.
        val a = ByteArray(32 shl 20)
        val b = ByteArray((32 shl 20) - 1)
        val blob = KeyBlobs.frameKeys(mapOf("k" to ProvingKeyMaterial(a, b, small)))
        assertTrue(blob.size > 64 shl 20)
    }

    /** The reader of `parse_key_files` in `pnp_jni.c`, written again. */
    private fun parse(blob: ByteArray): List<List<String>> {
        val b = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        val out = mutableListOf<List<String>>()
        repeat(b.int) {
            assertEquals("flags", 0, b.int)
            out += List(4) {
                val n = b.int
                val bytes = ByteArray(n).also(b::get)
                assertEquals("the last byte is the NUL", 0.toByte(), bytes.last())
                assertTrue("no NUL before it", bytes.dropLast(1).none { it == 0.toByte() })
                String(bytes, 0, n - 1, Charsets.UTF_8)
            }
        }
        assertEquals("the blob is read to its end", 0, b.remaining())
        return out
    }

    @Test
    fun theKeyFilesBlobHasFourNulTerminatedStringsPerKeyInSortedOrder() {
        val files = ProvingKeyFiles(File("/k/c.bzkir"), File("/k/c.prover"), File("/k/c.verifier"))
        val other = ProvingKeyFiles(File("/k/😀.bzkir"), File("/k/d.prover"), File("/k/d.verifier"))
        val parsed = parse(KeyBlobs.frameKeyFiles(linkedMapOf("z/last" to files, "a/first" to other))!!)
        assertEquals(listOf("a/first", "/k/😀.bzkir", "/k/d.prover", "/k/d.verifier"), parsed[0])
        assertEquals(listOf("z/last", "/k/c.bzkir", "/k/c.prover", "/k/c.verifier"), parsed[1])
    }

    @Test
    fun noKeyFilesIsNoBlob() {
        assertNull(KeyBlobs.frameKeyFiles(emptyMap()))
    }

    @Test
    fun aRelativePathIsMadeAbsolute() {
        val files = ProvingKeyFiles(File("c.bzkir"), File("c.prover"), File("c.verifier"))
        val parsed = parse(KeyBlobs.frameKeyFiles(mapOf("app/c" to files))!!)
        assertTrue(parsed[0].drop(1).all { File(it).isAbsolute })
    }

    @Test
    fun anEmptyOrNulPathIsAFormatError() {
        val ok = File("/k/c")
        for (files in listOf(ProvingKeyFiles(File(""), ok, ok), ProvingKeyFiles(ok, File("/k/\u0000x"), ok))) {
            try {
                KeyBlobs.frameKeyFiles(mapOf("app/c" to files))
                fail("framed a bad path")
            } catch (e: ProverException.Format) {
                assertTrue(e.what!!.contains("app/c"))
            }
        }
    }

    @Test
    fun aCallsKeysAreDividedByForm() {
        val material = ProvingKeyMaterial(byteArrayOf(1), byteArrayOf(2), byteArrayOf(3))
        val files = ProvingKeyFiles(File("/a"), File("/b"), File("/c"))
        val (m, f) = KeyBlobs.split(mapOf("one" to material, "two" to files))
        assertEquals(setOf("one"), m.keys)
        assertEquals(setOf("two"), f.keys)
    }
}
