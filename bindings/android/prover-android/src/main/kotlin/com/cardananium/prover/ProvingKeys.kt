package com.cardananium.prover

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * A dApp circuit's proving key, given to a call for the location the transaction names it by.
 * The key of a built-in circuit comes from the artefact cache, and a key supplied for a
 * built-in location is refused by name (`ProverException.Format`); a location that nothing
 * resolves is `ProverException.Artefacts`.
 *
 * Two forms, which a call may mix for different locations:
 * - [ProvingKeyFiles]: three files on the device, read in place. The form for any key that is
 *   not small; a ZKIR 3 contract's `.prover` is 113 MB at `k = 17`, 0.9 GB at `k = 20` and
 *   3.6 GB at `k = 22`.
 * - [ProvingKeyMaterial]: the three files' bytes, for a key that is small. A call takes at
 *   most [ProvingKeyMaterial.MAX_INLINE_BYTES] of them.
 */
public sealed interface ProvingKey

/**
 * A dApp circuit's key as bytes: the `.bzkir`, the `.prover` and the `.verifier` as the
 * network publishes them (the framing `pnp.h` describes under KEYS; React Native's
 * `ProvingKeyMaterial`). The bytes cross to the native side once, as a copy that lives for the
 * call, so the key, the framed blob and that copy are in memory together: give a key of more
 * than a few MiB as [ProvingKeyFiles].
 */
public class ProvingKeyMaterial(
    public val irSource: ByteArray,
    public val proverKey: ByteArray,
    public val verifierKey: ByteArray,
) : ProvingKey {
    internal val totalBytes: Long get() = irSource.size.toLong() + proverKey.size + verifierKey.size

    public companion object {
        /**
         * The most key material one call takes as bytes: 64 MiB, the cap of React Native's
         * `MAX_INLINE_KEY_BYTES`. A key of about `k = 16` is 57 MB. A call over it is refused
         * with `ProverException.Format` before anything is copied.
         */
        public const val MAX_INLINE_BYTES: Long = 64L shl 20
    }
}

/**
 * A dApp circuit's key as three files (`PnpTxKeyFile` of `pnp.h`): the `.bzkir`, the `.prover`
 * and the `.verifier`. The `.prover` is read where it lies: streamed into its key index, never
 * whole in memory, and nothing is written beside it. The key index and the record of the key's
 * digest go under the prover's scratch directory (`TransactionProver.scratchDir`), so no
 * gigabytes land in the directory the key came from. Later calls reopen the index without
 * hashing the key while the file keeps its length and modification time.
 *
 * The files must not change while a call that uses them runs. The paths are made absolute
 * when the call is made.
 */
public class ProvingKeyFiles(
    public val irSource: File,
    public val proverKey: File,
    public val verifierKey: File,
) : ProvingKey

/** How keys reach the shim: the keys blob of `pnp.h` and the key files blob of `pnp_jni.c`. */
internal object KeyBlobs {
    /**
     * The keys blob `pnp.h` describes: `u32 count`, then per key `u32 len + location`,
     * `+ ir_source`, `+ prover_key`, `+ verifier_key`, every length little-endian; locations in
     * sorted order (by their UTF-8 bytes, as the Rust side orders them) so the blob is a
     * function of its contents. An empty location or an empty part is `PNP_ERR_FORMAT` here,
     * before the call.
     */
    fun frameKeys(keys: Map<String, ProvingKeyMaterial>): ByteArray {
        var total = 0L
        var largest: Pair<String, Long>? = null
        for ((location, m) in keys) {
            total += m.totalBytes
            if (largest == null || m.totalBytes > largest.second) largest = location to m.totalBytes
        }
        if (total > ProvingKeyMaterial.MAX_INLINE_BYTES) {
            throw ProverException.Format(
                "keys: %.1f MiB of key material as bytes is over the %d MiB a call takes; give %s as files (ProvingKeyFiles), which are read in place"
                    .format(java.util.Locale.ROOT, total / 1048576.0, ProvingKeyMaterial.MAX_INLINE_BYTES shr 20, largest?.first),
            )
        }
        val out = ByteArrayOutputStream(total.toInt() + 64 * keys.size + 4)
        out.putU32(keys.size)
        for ((location, material) in sortedByUtf8(keys)) {
            out.putPart(location.encodeToByteArray(), "the location", location)
            out.putPart(material.irSource, "irSource", location)
            out.putPart(material.proverKey, "proverKey", location)
            out.putPart(material.verifierKey, "verifierKey", location)
        }
        return out.toByteArray()
    }

    /**
     * The key files blob the shim reads: `u32 count`, then per key `u32 flags` (0) and four
     * strings (location, `.bzkir`, `.prover`, `.verifier`), each `u32 len` and that many UTF-8
     * bytes, the last of them a NUL. Null for no key files.
     */
    fun frameKeyFiles(keyFiles: Map<String, ProvingKeyFiles>): ByteArray? {
        if (keyFiles.isEmpty()) return null
        val out = ByteArrayOutputStream()
        out.putU32(keyFiles.size)
        for ((location, files) in sortedByUtf8(keyFiles)) {
            out.putU32(0)
            out.putCString(location, "the location", location)
            out.putCString(pathOf(files.irSource), "irSource", location)
            out.putCString(pathOf(files.proverKey), "proverKey", location)
            out.putCString(pathOf(files.verifierKey), "verifierKey", location)
        }
        return out.toByteArray()
    }

    /** The absolute path of [file]; an empty path stays empty, which [putCString] refuses (it would otherwise become the working directory). */
    private fun pathOf(file: File): String = if (file.path.isEmpty()) "" else file.absoluteFile.path

    /** Divides a call's keys into the two forms the native side takes. */
    fun split(keys: Map<String, ProvingKey>): Pair<Map<String, ProvingKeyMaterial>, Map<String, ProvingKeyFiles>> {
        val material = LinkedHashMap<String, ProvingKeyMaterial>()
        val files = LinkedHashMap<String, ProvingKeyFiles>()
        for ((location, key) in keys) {
            when (key) {
                is ProvingKeyMaterial -> material[location] = key
                is ProvingKeyFiles -> files[location] = key
            }
        }
        return material to files
    }

    private fun <V> sortedByUtf8(map: Map<String, V>): List<Pair<String, V>> =
        map.entries.map { it.key to it.value }.sortedWith { a, b -> compareUtf8(a.first, b.first) }

    internal fun compareUtf8(a: String, b: String): Int {
        val x = a.encodeToByteArray()
        val y = b.encodeToByteArray()
        for (i in 0 until minOf(x.size, y.size)) {
            val d = (x[i].toInt() and 0xff) - (y[i].toInt() and 0xff)
            if (d != 0) return d
        }
        return x.size - y.size
    }

    private fun ByteArrayOutputStream.putU32(n: Int) {
        write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array())
    }

    private fun ByteArrayOutputStream.putPart(bytes: ByteArray, part: String, location: String) {
        if (bytes.isEmpty()) throw ProverException.Format("$location: $part is empty")
        putU32(bytes.size)
        write(bytes)
    }

    private fun ByteArrayOutputStream.putCString(text: String, part: String, location: String) {
        if (text.isEmpty()) throw ProverException.Format("$location: $part is empty")
        if (text.indexOf('\u0000') >= 0) throw ProverException.Format("$location: $part holds a NUL")
        val bytes = text.encodeToByteArray()
        putU32(bytes.size + 1)
        write(bytes)
        write(0)
    }
}
