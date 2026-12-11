// The code of docs/getting-started/kotlin.md, compiled with the unit tests so that the guide cannot
// drift from the API (website/scripts/snippets.mjs holds each block of the page to its region
// below). Never run: the guide's calls need a network, a transaction and a dApp's keys.
@file:Suppress("UNUSED_VARIABLE", "UNUSED_PARAMETER", "unused")

package com.cardananium.prover

// #region imports
import android.content.Context
import com.cardananium.prover.ArtefactFetch
import com.cardananium.prover.TransactionProver
// #endregion
import androidx.lifecycle.Lifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import java.io.File

object GuideExamples {
    suspend fun fetchAndProve(
        context: Context,
        unprovenTx: ByteArray,
        dAppKeys: Map<String, ProvingKey>,
        showProgress: (Double) -> Unit,
    ): ByteArray {
        // #region fetch
        val artefacts = TransactionProver.defaultArtefactDir(context)   // zk-params, in the app's no-backup files directory

        // A suspend function: it waits for the transfer on a thread of its own. The callback runs
        // in the caller's coroutine context (the main thread, when that is where this is called from).
        ArtefactFetch.fetch(into = artefacts) { report ->
            showProgress(report.fraction)   // report.path, report.setDone, report.setTotal, report.file, report.files
        }
        // #endregion

        // #region prove
        val prover = TransactionProver(
            context,
            artefactDir = artefacts,                          // what the fetch above filled
            scratchDir = File(context.cacheDir, "pnp-tx"),    // the proofs' sealed scratch files
            memoryBytes = 0,        // the transaction's memory budget; 0 = what the device reports it can spare
            deadlineMs = 120_000,   // 0 = none
            scratchLimitBytes = 0,  // the scratch ceiling, the most scratch on the device at once; 0 = none
        )

        // Call it from any coroutine, the main thread's included: the call suspends, and the work
        // runs on a thread of the prover's own.
        val proven: ByteArray = prover.proveTransaction(unprovenTx, keys = dAppKeys)
        // #endregion
        return proven
    }

    suspend fun checkAndEstimate(prover: TransactionProver, unprovenTx: ByteArray, dAppKeys: Map<String, ProvingKey>) {
        // #region check-estimate
        val check = prover.checkTransaction(unprovenTx, keys = dAppKeys)
        // check.proofs, check.kMin, check.kMax, check.external
        val estimate = prover.estimateTransaction(unprovenTx, keys = dAppKeys)
        // estimate.fits, estimate.concurrency, estimate.peakBytes, estimate.wallMs (with wallMsLo, wallMsHi)
        // #endregion
        val used = listOf(check.proofs, check.kMin, check.kMax, check.external, estimate.fits, estimate.concurrency,
            estimate.peakBytes, estimate.wallMs, estimate.wallMsLo, estimate.wallMsHi)
    }

    fun defaultDirectories(context: Context) {
        // #region directories
        val artefacts = TransactionProver.defaultArtefactDir(context)  // noBackupFilesDir/zk-params
        val scratch = TransactionProver.defaultScratchDir(context)     // cacheDir/pnp-tx
        // #endregion
    }

    fun keepTheScratch(context: Context) {
        // #region scratch-kept
        val prover = TransactionProver(
            context,
            scratchDir = File(context.noBackupFilesDir, "pnp-scratch"),   // kept by the app: the system does not empty it
        )
        // #endregion
    }

    fun cancelACoroutine(scope: CoroutineScope, prover: TransactionProver, unprovenTx: ByteArray, dAppKeys: Map<String, ProvingKey>) {
        // #region cancel
        val job = scope.launch {
            try {
                val proven = prover.proveTransaction(unprovenTx, keys = dAppKeys)
                // The proof finished and was not cancelled.
            } catch (e: CancellationException) {
                // The proof was stopped (or the call was cancelled before it began). Rethrow it,
                // as any coroutine does.
                throw e
            }
        }
        // The user taps Cancel:
        job.cancel()
        // #endregion
    }

    suspend fun progressCallback(prover: TransactionProver, unprovenTx: ByteArray, dAppKeys: Map<String, ProvingKey>, showProgress: (Double) -> Unit) {
        // #region progress
        val proven = prover.proveTransaction(unprovenTx, keys = dAppKeys, progress = { snapshot ->
            // Called about every 250 ms, in the context of the caller: on the main thread,
            // when the call is made from it.
            showProgress(snapshot.fraction)   // snapshot.proofsDone / snapshot.proofsTotal
        })
        // #endregion
    }

    suspend fun progressFlow(prover: TransactionProver, unprovenTx: ByteArray, dAppKeys: Map<String, ProvingKey>, showProgress: (Double) -> Unit) {
        // #region progress-flow
        prover.proveTransactionFlow(unprovenTx, keys = dAppKeys).collect { update ->
            when (update) {
                is ProveUpdate.Snapshot -> showProgress(update.progress.fraction)
                is ProveUpdate.Done -> save(update.provenTx)
            }
        }
        // #endregion
    }

    private fun save(proven: ByteArray) {}

    suspend fun largeKeys(prover: TransactionProver, unprovenTx: ByteArray, keys: File, location: String) {
        // #region keys-files
        val heavy = ProvingKeyFiles(
            irSource = File(keys, "heavy.bzkir"),
            proverKey = File(keys, "heavy.prover"),
            verifierKey = File(keys, "heavy.verifier"),
        )
        val proven = prover.proveTransaction(unprovenTx, keys = mapOf(location to heavy))
        // #endregion
    }

    fun controls(prover: TransactionProver) {
        // #region controls
        val snapshot = prover.progress()   // proofsDone / proofsTotal, and the running proof's bytesDone / bytesPlanned
        val events = prover.events()       // the plan, each proof's end, the phases
        prover.pause()                     // park every proof in flight at its next checkpoint
        prover.resume()
        prover.cancel()                    // the call that proves throws ProverException.Cancelled
        // #endregion
    }

    fun pauseInBackgroundOff(context: Context) {
        // #region pause-off
        val prover = TransactionProver(context, pauseInBackground = false)
        // #endregion
    }

    fun ownLifecycle(context: Context, lifecycle: Lifecycle) {
        // #region pause-lifecycle
        val prover = TransactionProver(context, lifecycle = lifecycle)   // follow this lifecycle, not the process's
        // #endregion
    }

    suspend fun gpu(context: Context) {
        // #region gpu
        Gpu.setVulkanCacheFile(File(context.cacheDir, "vulkan-pipelines.cache"))   // before the first selection
        Gpu.select(GpuMode.CPU)            // or GpuMode.AUTO (the probe now, not at the first proof) or GpuMode.GPU
        val status = Gpu.status()          // status.backend: GpuBackend.CPU or VULKAN; status.reason says why
        // #endregion
        // #region gpu-prover
        val prover = TransactionProver(context, gpu = GpuSelection.Auto)   // asked for before each of this prover's proofs
        // #endregion
    }

    suspend fun dAppKeys(prover: TransactionProver, location: String, bzkir: ByteArray, proverKey: ByteArray, verifierKey: ByteArray, artefacts: File) {
        // #region dapp-keys
        val dAppKeys: Map<String, ProvingKey> = mapOf(
            location to ProvingKeyMaterial(irSource = bzkir, proverKey = proverKey, verifierKey = verifierKey),
        )
        prover.fetchSrs(k = 17)   // the SRS of a circuit of another size than 13, 14 or 15
        // #endregion
    }

    suspend fun ledger8(context: Context, artefacts: File) {
        // #region ledger8
        ArtefactFetch.fetch(into = artefacts, network = Network.Testnet02)
        val legacy = TransactionProver(context, network = Network.Testnet02, artefactDir = artefacts)
        // #endregion
    }

    suspend fun errors(prover: TransactionProver, unprovenTx: ByteArray) {
        // #region errors
        try {
            prover.proveTransaction(unprovenTx)
        } catch (e: ProverException.Budget) {
            // The memory budget cannot hold the transaction's largest circuit; e.what names it.
        } catch (e: ProverException.Deadline) {
            // deadlineMs passed.
        } catch (e: ProverException) {
            // e.code is the C library's PNP_ERR_* code, e.name its name, e.what the library's text.
            println("${e.name}: ${e.what}")
        }
        // #endregion
    }
}
