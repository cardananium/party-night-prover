package com.cardananium.prover

import android.content.Context
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import com.cardananium.prover.internal.BackgroundPause
import com.cardananium.prover.internal.CallQueue
import com.cardananium.prover.internal.MainThread
import com.cardananium.prover.internal.Native
import com.cardananium.prover.internal.NativeControls
import com.cardananium.prover.internal.NativeFailure
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.channelFlow
import java.io.File

/**
 * The prover as a wallet sees it: an unproven transaction in, a proven one out, the proof server
 * in-process, over `pnp_prove_tx_files`. The walk is the deployed ledger's own
 * `Transaction::prove`; the provider behind it keeps a paged context per built-in location warm
 * across calls (its key index beside the artefact, or under [scratchDir] when the artefact
 * directory is read-only), and runs as many proofs at once as [memoryBytes], the *whole
 * transaction's* memory budget, admits at an equal share each. The root RNG is the OS CSPRNG
 * once per call: no seed crosses the ABI for caller-supplied bytes.
 *
 * [network] says which ledger the transactions belong to and so which built-in keys prove them:
 * [Network.Ledger9] by default (artefact generation 10), [Network.Testnet02] for ledger 8
 * (legacy, for local networks; generation 9). Fetch the same network's artefacts into
 * [artefactDir] first ([fetchArtefacts], or [ArtefactFetch.fetch]).
 *
 * Before it proves, the prover asks for the accelerator [gpu] names: by default the process's
 * choice, which the first proof of a process makes by the device's probe (Vulkan or the CPU)
 * unless the app chose with [Gpu.select]. The proof's bytes do not depend on the answer.
 *
 * ## Calls
 *
 * [proveTransaction], [checkTransaction] and [estimateTransaction] suspend. Each runs the
 * library's blocking entry on a thread of its own (8 MiB of stack, never the main thread or a
 * pool thread that other coroutines share) and queues behind the others of the process: the
 * library runs one job per process and addresses it only as "the active job", so the calls of
 * every prover wait for their turn in one first-come first-served queue. Two coroutines may call
 * at once and neither is refused as busy; a proof, a check and an estimate wait for each other.
 *
 * Cancelling the coroutine cancels the call, and the call throws `CancellationException`: while
 * it waits for its turn, before it starts, and for a proof while it runs (`pnp_cancel(0)`, at
 * the proof's next checkpoint, so the call returns a little after the cancel, when the proof
 * has stopped). A proof that finishes before it reaches a checkpoint is dropped with the
 * cancellation. A cancel is sent to the library only while the call it belongs to holds the
 * turn, so cancelling one call never stops another's proof. A *check* and an *estimate* are not
 * jobs of the library and nothing can stop them once begun: a cancel reaches them only before
 * they start, and one that is running is waited for, then ends with the cancellation.
 *
 * [cancel], [pause], [resume], [progress] and [events] address whatever job runs, from any thread.
 *
 * ## Pause in the background
 *
 * By default ([pauseInBackground]) a proof in flight is parked when the app goes to the
 * background and released when the app is started again, which Android also reports through
 * the process lifecycle. A pause keeps the memory and the proof's progress; it does not make a
 * backgrounded process safe. Android throttles, freezes or ends a process that has no foreground
 * component, so a proof that must outlast the screen belongs in a foreground service, with
 * `pauseInBackground = false`.
 *
 * @param context only for the default directories; it is not kept.
 * @param artefactDir `PnpTxConfig.artefact_dir`: the cache holding the network's built-in keys
 *   (the `zswap` and `dust` directories of the network's artefact generation) and `bls_midnight_2p<k>`, and their key
 *   indexes. Default: `zk-params` in the app's no-backup files directory, which the system does
 *   not purge and Auto Backup does not copy.
 * @param scratchDir The sealed scratch, the journal, the key index when the artefact directory is
 *   read-only, and every key file's index and digest record ([ProvingKeyFiles]). Default: `pnp-tx`
 *   in the app's cache directory, which the system may empty when the device runs low on storage
 *   (every key index is then installed again). An app with large keys passes a directory it
 *   keeps, such as one in `noBackupFilesDir`.
 * @param memoryBytes the memory budget of the whole transaction; 0 = what the device reports it
 *   can spare, less the policy's reserve.
 * @param threads the worker threads; 0 = the runtime's profile.
 * @param deadlineMs a deadline over the whole call (the accelerator's probe when the call runs
 *   it, the check, a first key index install and the proofs, and a second proving when the output
 *   buffer was short): [ProverException.Deadline], distinct from a cancel. The probe is not
 *   interrupted, but its time counts, and a call whose probe used the deadline up fails before any
 *   proof starts. 0 = none.
 * @param scratchLimitBytes the scratch ceiling, the most scratch the proofs may put on the device
 *   at once. A transaction whose proofs would put more is refused before the first begins, and a
 *   proof that outgrows its share fails: [ProverException.ScratchLimit]. 0 = none.
 * @param gpu what the prover asks of the accelerator before it proves.
 * @param gpuMemoryBytes the accelerator's share of [memoryBytes]; 0 = the default (at most a
 *   quarter of the memory budget).
 * @param pauseInBackground whether a proof is paused when the app goes to the background and
 *   resumed when it is started again. A call that begins while the app is already in the
 *   background is not paused, and a pause the app made itself ([pause]) is not resumed by this.
 *   The [deadlineMs] keeps running while the proof is parked.
 * @param lifecycle the lifecycle [pauseInBackground] follows; null = the process's
 *   (`ProcessLifecycleOwner`).
 */
public class TransactionProver @JvmOverloads constructor(
    context: Context,
    public val network: Network = Network.Ledger9,
    public val artefactDir: File = defaultArtefactDir(context),
    public val scratchDir: File = defaultScratchDir(context),
    public val memoryBytes: Long = 0,
    public val threads: Int = 0,
    public val deadlineMs: Long = 0,
    public val scratchLimitBytes: Long = 0,
    public val gpu: GpuSelection = GpuSelection.ProcessDefault,
    public val gpuMemoryBytes: Long = 0,
    public val pauseInBackground: Boolean = true,
    lifecycle: Lifecycle? = null,
) {
    init {
        require(memoryBytes >= 0 && deadlineMs >= 0 && scratchLimitBytes >= 0 && gpuMemoryBytes >= 0 && threads >= 0) {
            "memoryBytes, threads, deadlineMs, scratchLimitBytes and gpuMemoryBytes are not negative"
        }
    }

    /** The calls of this prover in flight, for the pause in the background. */
    private val background: BackgroundPause? = if (pauseInBackground) {
        BackgroundPause(
            lifecycle ?: ProcessLifecycleOwner.get().lifecycle, NativeControls, MainThread::post, MainThread::postDelayed,
        )
    } else {
        null
    }

    private val queue: CallQueue get() = CallQueue.process

    /** The ledger epoch of [network]. */
    public val ledger: Ledger get() = network.ledger

    // ---- The calls ----

    /**
     * Prove [tx], `tagged_serialize` of the wallet's unproven transaction of [network]'s ledger,
     * with the built-in keys from the artefact cache and [keys] for the dApp's own circuits (a
     * supplied key for a built-in location is refused by name, [ProverException.Format]; a
     * location nothing resolves is [ProverException.Artefacts]). Returns the proven transaction,
     * UNSEALED: the binding is the wallet's to seal, as after the proof server's `/prove-tx`.
     * Every proof is self-verified against its verifier key before it is returned
     * ([ProverException.Verify] otherwise).
     *
     * The output buffer is `tx.size + 1 MiB`, which always holds a transaction over the built-in
     * circuits; should a dApp's proofs need more, the library reports the length and the call is
     * made once more at it: a second proving, with fresh randomness.
     *
     * [keys] maps a key location to [ProvingKeyFiles] (any size, read in place) or
     * [ProvingKeyMaterial] (small keys, as bytes); a call may mix the two.
     *
     * [progress] receives a snapshot of the whole transaction about every 250 ms while the proofs
     * run, and one more, with `proofsDone == proofsTotal`, when the call succeeds, in the context
     * of the caller: on the main thread when the call is made from it, so the callback may touch
     * the UI. The accelerator's probe, which the first proof of a process may run, is not in it.
     *
     * @throws ProverException the library's failure.
     * @throws kotlinx.coroutines.CancellationException when the coroutine is cancelled.
     */
    public suspend fun proveTransaction(
        tx: ByteArray,
        keys: Map<String, ProvingKey> = emptyMap(),
        progress: ((Progress) -> Unit)? = null,
    ): ByteArray = queue.run(reachesJob = true, progress = progress) { control ->
        proveBlocking(tx, keys) { control.isCancelRequested }
    }

    /**
     * [proveTransaction] as a flow: the snapshots as [ProveUpdate.Snapshot], then the proven
     * transaction as [ProveUpdate.Done], the last value. Collecting starts the call and
     * cancelling the collection cancels it. A collector that cannot keep up sees the latest
     * snapshot, never a stale one before [ProveUpdate.Done].
     */
    public fun proveTransactionFlow(tx: ByteArray, keys: Map<String, ProvingKey> = emptyMap()): Flow<ProveUpdate> =
        channelFlow {
            val proven = proveTransaction(tx, keys) { trySend(ProveUpdate.Snapshot(it)) }
            send(ProveUpdate.Done(proven))
        }.buffer(Channel.CONFLATED)

    /**
     * The walk without proving (`pnp_check_tx`): every preimage through its circuit's witness
     * check, the proofs it needs counted. The errors of [proveTransaction] up to the walk; bytes of
     * the other ledger are [ProverException.Format]. It is not a job of the library: no cancel
     * reaches it once it has begun, and the deadline is not applied. It waits for a proof in flight.
     */
    public suspend fun checkTransaction(tx: ByteArray, keys: Map<String, ProvingKey> = emptyMap()): TxCheck =
        queue.run(reachesJob = false, progress = null) { control ->
            control.throwIfCancelled()
            requireTx(tx)
            val (material, files) = frame(keys)
            try {
                TxCheck.fromWords(
                    Native.checkTx(
                        threads, memoryBytes, deadlineMs, artefactBytes, scratchBytes, network.ledger.abiValue,
                        scratchLimitBytes, tx, material, files,
                    ),
                )
            } catch (failure: NativeFailure) {
                throw ProverException.of(failure.code, failure.what)
            }
        }

    /**
     * The estimate (`pnp_estimate_tx`): the check, the contexts warmed (a first-ever key index
     * install happens here, about 1 s at `k = 15`, and for a key given as files, streamed from the
     * file, minutes for a large one, which no cancel can stop), then the prover's own plan: the
     * admitted concurrency under [memoryBytes], the modelled peak, the time of the proofs one after
     * another with a band around it, and the scratch [scratchLimitBytes] is compared with. The
     * backend priced is the CPU's. It waits for a proof in flight.
     */
    public suspend fun estimateTransaction(tx: ByteArray, keys: Map<String, ProvingKey> = emptyMap()): TxEstimate =
        queue.run(reachesJob = false, progress = null) { control ->
            control.throwIfCancelled()
            requireTx(tx)
            val (material, files) = frame(keys)
            try {
                TxEstimate.fromWords(
                    Native.estimateTx(
                        threads, memoryBytes, deadlineMs, artefactBytes, scratchBytes, network.ledger.abiValue,
                        scratchLimitBytes, tx, material, files,
                    ),
                )
            } catch (failure: NativeFailure) {
                throw ProverException.of(failure.code, failure.what)
            }
        }

    /**
     * The conformance fixture's twin (`pnp_fixture_prove_tx` of `pnp_bench.h`): one of the
     * transaction fixtures a measurement build of the library EMBEDS ("shielded-transfer",
     * "fallible-transfer", "claim-rewards", "empty-offer", "guaranteed-only") proved at [seed],
     * the walk's root RNG seeded as the conformance gate's, so the proven bytes hash to the
     * recorded digest of that name and seed. The fixtures are ledger 8 transactions: call it on a
     * prover of [Network.Testnet02]; a ledger 9 prover gets [ProverException.Format]. A measurement
     * entry: no bytes of the caller's cross it, and the production path stays [proveTransaction].
     * [ProverException.UnsupportedSize] for a name not embedded, and for every name in a library
     * built without the measurement entries (the released one).
     */
    public suspend fun proveFixture(name: String, seed: Long, capacity: Int = (64 shl 10) + PROOF_SLACK): ByteArray =
        queue.run(reachesJob = true, progress = null) { control ->
            control.throwIfCancelled()
            background?.begin()
            try {
                val started = System.nanoTime()
                selectAccelerator()
                val deadline = remainingDeadline(started, retrying = false)
                try {
                    Native.proveFixture(
                        threads, memoryBytes, deadline, artefactBytes, scratchBytes, network.ledger.abiValue,
                        scratchLimitBytes, name.encodeToByteArray(), seed, capacity,
                    )
                } catch (failure: NativeFailure) {
                    throw ProverException.of(failure.code, failure.what)
                }
            } finally {
                background?.end()
            }
        }

    // ---- The artefacts, for this prover's network and directory ----

    /** [ArtefactFetch.fetch] of this prover's [network] into its [artefactDir]. */
    public suspend fun fetchArtefacts(source: String? = null, progress: ((ArtefactFetch.Progress) -> Unit)? = null) {
        ArtefactFetch.fetch(artefactDir, network, source, progress)
    }

    /** [ArtefactFetch.fetchSrs] of this prover's [network] into its [artefactDir]. */
    public suspend fun fetchSrs(k: Int, source: String? = null, progress: ((ArtefactFetch.Progress) -> Unit)? = null) {
        ArtefactFetch.fetchSrs(k, artefactDir, network, source, progress)
    }

    // ---- Controls, from any thread ----

    /** What the accelerator policy last decided and the calls since (`pnp_gpu_status`; see [Gpu]). */
    public fun gpuStatus(): GpuStatus = Gpu.status()

    /**
     * Stop every proof in flight at its next checkpoint (`pnp_cancel(0)`: the active job,
     * whichever it is). The call that proves it throws [ProverException.Cancelled]. Does not queue
     * for a future call. To stop a call, cancel its coroutine instead.
     */
    public fun cancel() {
        control(Native.cancel())
    }

    /**
     * Park every proof in flight at its next checkpoint (`pnp_pause(0)`). The process keeps its
     * memory while parked: an app that will be evicted for its size must [cancel] instead.
     * [ProverException.Handle] when no job has begun.
     */
    public fun pause() {
        control(Native.pause())
        // The pause is the app's from here on: the pause in the background neither parks over it nor releases it.
        background?.pausedByApp()
    }

    /** Release what [pause] parked. */
    public fun resume() {
        control(Native.resume())
        background?.resumedByApp()
    }

    /**
     * The snapshot over the whole transaction (`pnp_progress(0, …)`): `proofsDone` and `proofsTotal`
     * count the walk, the per-proof fields are the last-started proof's while several are in
     * flight. From any thread, no runtime lock. The accelerator's probe, which the first proof of
     * a process may run before the walk, is not in it.
     */
    public fun progress(): Progress = try {
        Progress.fromWords(Native.progress())
    } catch (failure: NativeFailure) {
        throw ProverException.of(failure.code, failure.what)
    }

    /**
     * The ring, oldest first (up to 64 events, and reading drains it): [ProverEvent.KIND_TX_PROOF]
     * marks the plan (`a = 0`, `b = total`) and each proof's end (`a = done`), around the per-proof
     * events of a context.
     */
    public fun events(): List<ProverEvent> = try {
        ProverEvent.listOfWords(Native.events(64))
    } catch (failure: NativeFailure) {
        throw ProverException.of(failure.code, failure.what)
    }

    // ---- The blocking body of the proof, on the queue's thread ----

    /**
     * [proveTransaction]'s body. [stopped], when it says true before the accelerator's probe or
     * before a proving begins, ends the call with [ProverException.Cancelled] without starting it:
     * the coroutine was cancelled, and the library cannot be told before its job exists.
     */
    private fun proveBlocking(tx: ByteArray, keys: Map<String, ProvingKey>, stopped: () -> Boolean): ByteArray {
        requireTx(tx)
        val (material, files) = frame(keys)
        background?.begin()
        try {
            val started = System.nanoTime()
            var capacity = tx.size + PROOF_SLACK
            for (attempt in 0..1) {
                if (stopped()) throw ProverException.Cancelled()
                selectAccelerator()
                if (stopped()) throw ProverException.Cancelled()
                val deadline = remainingDeadline(started, retrying = attempt > 0)
                try {
                    return Native.proveTx(
                        threads, memoryBytes, deadline, artefactBytes, scratchBytes, network.ledger.abiValue,
                        scratchLimitBytes, tx, material, files, capacity,
                    )
                } catch (failure: NativeFailure) {
                    if (failure.code == ProverException.BUFFER && failure.value > capacity && failure.value < Int.MAX_VALUE) {
                        capacity = failure.value.toInt()
                        continue
                    }
                    throw ProverException.of(failure.code, failure.what)
                }
            }
            throw ProverException.of(ProverException.BUFFER, lastError())
        } finally {
            background?.end()
        }
    }

    private val artefactBytes: ByteArray = artefactDir.absoluteFile.path.encodeToByteArray()
    private val scratchBytes: ByteArray = scratchDir.absoluteFile.path.encodeToByteArray()

    /** The Vulkan pipeline cache file a prover hands the library when the app has not: beside the artefacts. */
    private val vulkanCacheFile: File get() = File(artefactDir, "vulkan-pipelines.cache")

    /** What [gpu] asks of the accelerator, under this prover's memory budget, right before a proof. */
    private fun selectAccelerator() {
        Gpu.policy.beforeProof(gpu, memoryBytes, gpuMemoryBytes, threads, vulkanCacheFile)
    }

    /**
     * What is left of [deadlineMs] for the runtime's watchdog, counted from the call's start
     * ([started], `System.nanoTime`), so the probe and a first proving are inside the one deadline;
     * 0 = none. [retrying]: a first proving already ran, and its output did not fit the buffer.
     */
    private fun remainingDeadline(started: Long, retrying: Boolean): Long {
        if (deadlineMs == 0L) return 0
        val spentMs = (System.nanoTime() - started) / 1_000_000
        if (spentMs >= deadlineMs) {
            val before = if (retrying) {
                "proving again into a larger buffer (the first proving's output did not fit)"
            } else {
                "the proofs began (the accelerator's probe and the call's setup)"
            }
            throw ProverException.Deadline("$spentMs ms of the $deadlineMs ms deadline were spent before $before")
        }
        return deadlineMs - spentMs
    }

    private fun requireTx(tx: ByteArray) {
        if (tx.isEmpty()) throw ProverException.NullArg("an empty transaction")
    }

    private fun control(rc: Int) {
        if (rc != 0) throw ProverException.of(rc)
    }

    /** The keys of a call in the two forms the shim takes: the keys blob and the key files blob, framed on the queue's thread. */
    private fun frame(keys: Map<String, ProvingKey>): Pair<ByteArray?, ByteArray?> {
        if (keys.isEmpty()) return null to null
        val (material, files) = KeyBlobs.split(keys)
        return (if (material.isEmpty()) null else KeyBlobs.frameKeys(material)) to KeyBlobs.frameKeyFiles(files)
    }

    public companion object {
        /** `PNP_TX_PROOF_SLACK`: `tx.size` plus this always holds a transaction over the built-in circuits. */
        public const val PROOF_SLACK: Int = 1 shl 20

        /** The version of the C library (`pnp_version`). */
        @JvmStatic
        public val libraryVersion: String get() = Native.version()

        /**
         * Where an app without an opinion keeps the artefacts: `zk-params` in the app's no-backup
         * files directory, which the system does not purge as it purges the cache and Auto Backup
         * does not copy.
         */
        @JvmStatic
        public fun defaultArtefactDir(context: Context): File = File(context.applicationContext.noBackupFilesDir, "zk-params")

        /**
         * Where a prover whose `scratchDir` is not named keeps its scratch and its key files'
         * indexes: `pnp-tx` in the app's cache directory, named so that a key file's index never
         * goes beside the file. The system empties a cache directory when the device runs low on
         * storage; the scratch is per proof, so nothing is lost, but every key index is installed
         * again. A prover with large keys should get a directory the app keeps.
         */
        @JvmStatic
        public fun defaultScratchDir(context: Context): File = File(context.applicationContext.cacheDir, "pnp-tx")

        /**
         * The text of the last transaction failure: the location and the reason, never a witness.
         * Empty after a success. The library keeps one such text for the process: a check or an
         * estimate that fails on another thread between a failure and this read replaces it, so a
         * `ProverException.what` read beside concurrent calls may describe another call's failure.
         * The `code` is always the call's own.
         */
        @JvmStatic
        public fun lastError(): String = Native.txLastError().toString(Charsets.UTF_8)
    }
}
