package com.cardananium.prover

import com.cardananium.prover.internal.FetchSink
import com.cardananium.prover.internal.Native
import com.cardananium.prover.internal.NativeFailure
import com.cardananium.prover.internal.ProverThreads
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The artefact fetch (`pnp_artefacts_fetch`): what an app runs before its first transaction. It
 * takes the network's deployed set (the three proving locations' `.prover`, `.verifier` and
 * `.bzkir` and the SRS of their `k`: twelve files, about 30 MB) from the network's source into
 * a cache directory, every file verified against the manifest's pinned SHA-256 before it gets
 * its name. Nothing is transferred for a file already there under its pin; a `.part` is
 * resumed; a wrong file under its final name is refused by name and never silently fetched
 * again. After the files, the key index of each proving location is installed beside its
 * `.prover`, so the first transaction does not pay for it.
 *
 * HTTPS needs no setup: the fetch verifies a server against the system's CA certificates, less
 * the ones the device's user switched off. User-added CAs and an app's network security
 * configuration are not applied. The app needs the `INTERNET` permission, which the AAR's
 * manifest declares.
 *
 * The functions suspend until the transfer is done and run on a thread of their own, never the
 * caller's. A fetch is not a job of the runtime: a transaction may run beside it, and
 * `TransactionProver.cancel()` does not reach it. Cancelling the coroutine is its cancel: the
 * fetch stops at the next chunk (every 1 MiB), the part is kept and the next call resumes it.
 * The cache holds public parameters only.
 */
public object ArtefactFetch {
    /** One progress report of a fetch (`PnpArtefactsProgress`). */
    public class Progress(
        /** The bucket path of the file in flight (for a key index, the `.prover`'s path with `#index`). */
        public val path: String,
        /** Bytes of that file on disk so far, and its length. */
        public val done: Long,
        public val total: Long,
        /** The same over the whole set: the one progress bar. */
        public val setDone: Long,
        public val setTotal: Long,
        /** The step's 0-based index (the files, then one step per key index) and the count of steps. */
        public val file: Int,
        public val files: Int,
    ) {
        /** [setDone] over [setTotal], 0.0 to 1.0. */
        public val fraction: Double get() = if (setTotal > 0) setDone.toDouble() / setTotal else 0.0

        override fun toString(): String = "Progress($path $done/$total, set $setDone/$setTotal, step ${file + 1}/$files)"
    }

    /** The deployed set's paths under the cache, for an app that wants to look before it fetches: [Network.deployedSet] of [network]. */
    @JvmStatic
    public fun deployedSet(network: Network = Network.Ledger9): List<String> = network.deployedSet

    /**
     * Fetch the network's deployed set into [into] (created when it is not there). [source]: null
     * is the network's own source; `http(s)://…` an HTTP base laid out the same way; anything else
     * a directory laid out like it (a bundle, a LAN mirror). [progress] is called about every
     * 1 MiB, at the end of every file and once per key index, in the context of the caller
     * (the main thread when the caller is on it); a slow callback sees the latest report, not
     * every one. [Progress.fraction] is the one bar.
     */
    @JvmStatic
    public suspend fun fetch(
        into: File,
        network: Network = Network.Ledger9,
        source: String? = null,
        progress: ((Progress) -> Unit)? = null,
    ) {
        into.mkdirs()
        run(progress, ProverThreads.fetches) { sink ->
            Native.artefactsFetch(
                network.name.encodeToByteArray(), into.absoluteFile.path.encodeToByteArray(),
                source?.takeIf { it.isNotEmpty() }?.encodeToByteArray(), sink,
            )
        }
    }

    /**
     * Fetch the SRS of one [k] (`bls_midnight_2p<k>`, pinned in the network's manifest for k = 3
     * to 25): what a dApp circuit of another size than the built-in ones needs. The same cache,
     * source, callback and cancel as [fetch]; `ProverException.Format` for a k the manifest does
     * not pin.
     */
    @JvmStatic
    public suspend fun fetchSrs(
        k: Int,
        into: File,
        network: Network = Network.Ledger9,
        source: String? = null,
        progress: ((Progress) -> Unit)? = null,
    ) {
        if (k < 0) throw ProverException.Format("k = $k")
        into.mkdirs()
        run(progress, ProverThreads.fetches) { sink ->
            Native.artefactsFetchSrs(
                network.name.encodeToByteArray(), k, into.absoluteFile.path.encodeToByteArray(),
                source?.takeIf { it.isNotEmpty() }?.encodeToByteArray(), sink,
            )
        }
    }

    /**
     * The text of the last fetch failure: the file, the source and the reason. Empty after a
     * success. One text for the process, as [TransactionProver.lastError]'s: a fetch failing on
     * another thread in between replaces it.
     */
    @JvmStatic
    public fun lastError(): String = Native.artefactsLastError().toString(Charsets.UTF_8)

    /**
     * [call] on the executor, with a sink that carries the reports to the caller's context and
     * says "stop" once the coroutine is cancelled. Waits for the call to end, so that a cancelled
     * fetch has stopped before the cancellation is thrown.
     */
    internal suspend fun run(
        progress: ((Progress) -> Unit)?,
        executor: Executor,
        call: (FetchSink) -> Unit,
    ) = coroutineScope {
        val stop = AtomicBoolean(false)
        val reports = Channel<Progress>(Channel.CONFLATED)
        val sink = FetchSink { path, done, total, setDone, setTotal, file, files ->
            if (stop.get()) {
                false
            } else {
                if (progress != null) {
                    reports.trySend(
                        Progress(path?.toString(Charsets.UTF_8) ?: "", done, total, setDone, setTotal, file, files),
                    )
                }
                true
            }
        }
        val consumer = if (progress != null) launch { for (report in reports) progress(report) } else null
        val done = CompletableDeferred<Result<Unit>>()
        executor.execute {
            done.complete(runCatching { call(sink) }.recoverCatching { throw failure(it) })
        }
        val result = try {
            done.await()
        } catch (cancelled: CancellationException) {
            stop.set(true)
            val result = withContext(NonCancellable) { done.await() }
            // The coroutine is cancelled, so the call ends with the cancellation, whether the fetch
            // stopped at a chunk or had just finished (what it fetched stays, and the next call
            // finds it verified in place). A failure of another kind is the more specific news.
            val failure = result.exceptionOrNull()
            if (failure == null || failure is ProverException.Cancelled) throw cancelled
            throw failure
        } finally {
            reports.close()
        }
        // The last report: a conflated channel keeps it, and the consumer ends after it.
        consumer?.join()
        result.getOrThrow()
    }

    private fun failure(error: Throwable): Throwable =
        if (error is NativeFailure) ProverException.of(error.code, error.what) else error
}
