package com.cardananium.prover.internal

import com.cardananium.prover.Progress
import com.cardananium.prover.ProverException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.util.concurrent.Executor

/**
 * What the suspending calls of the prover stand on: one call of the library's blocking
 * transaction entries at a time in the process, first come first served, each on a thread of
 * its own, and a cancel that reaches the call it was meant for and no other. The Kotlin
 * counterpart of the Swift package's `CallQueue`.
 *
 * The library has one job at a time, and `pnp_cancel(0)`, `pnp_pause(0)` and
 * `pnp_progress(0, …)` address "the active job" with no handle for a transaction. Several calls
 * in flight (of one prover or of several) would therefore be refused with `PNP_ERR_BUSY`, and a
 * cancel meant for one would stop whichever ran. The queue runs them one after another, and a
 * cancel is sent only while the call it belongs to holds the turn.
 */
internal class CallQueue(
    private val executor: Executor,
    private val controls: PnpControls,
    private val progressIntervalMs: Long = PROGRESS_INTERVAL_MS,
) {
    // kotlinx.coroutines' Mutex is fair: a waiter gets the lock in the order it asked, and a
    // waiter whose coroutine is cancelled leaves the queue at once.
    private val gate = Mutex()

    /** True while a call holds the turn (for the tests). */
    val isBusy: Boolean get() = gate.isLocked

    /**
     * Runs [body] on the queue's thread when it is this call's turn, and returns what it returns.
     *
     * - [reachesJob]: the call is a job of the library (a proof), so a cancel of the coroutine is
     *   sent on to it as `pnp_cancel(0)`. A check or an estimate is not a job: a cancel is honoured
     *   while the call waits for its turn and before its body starts, and not after.
     * - [progress]: for a job, snapshots about every [progressIntervalMs] while it runs and one
     *   more when it has succeeded, called in the context of the caller.
     *
     * The coroutine's cancellation throws `CancellationException`: from the queue, from the
     * body's own check ([JobControl.throwIfCancelled]) or from the library's `PNP_ERR_CANCELLED`
     * once the coroutine is cancelled. `PNP_ERR_CANCELLED` with the coroutine not cancelled (the
     * app called `cancel()`) is the library's [ProverException.Cancelled], as in the Swift package.
     * A proof that completes before the cancel reaches a checkpoint is dropped with the
     * cancellation, where the Swift package returns it: a cancelled coroutine has no result.
     */
    suspend fun <T> run(reachesJob: Boolean, progress: ((Progress) -> Unit)?, body: (JobControl) -> T): T {
        gate.lock()
        try {
            // lock() does not look at cancellation when it does not have to wait.
            currentCoroutineContext().ensureActive()
            val control = JobControl(controls, reachesJob)
            return coroutineScope {
                val sampler = if (reachesJob && progress != null) launch { sample(progress) } else null
                val value = try {
                    runOnThread(control, body)
                } finally {
                    if (sampler != null) withContext(NonCancellable) { sampler.cancelAndJoin() }
                }
                // Read while the turn is still ours: the next call's job would answer
                // `pnp_progress(0, …)` after it.
                if (reachesJob && progress != null) controls.progress()?.let(progress)
                value
            }
        } finally {
            gate.unlock()
        }
    }

    /**
     * [body] on the thread, waited for until it has ended, whatever the coroutine does: the turn
     * is handed on only after the library's call has returned.
     */
    private suspend fun <T> runOnThread(control: JobControl, body: (JobControl) -> T): T {
        val done = CompletableDeferred<Result<T>>()
        executor.execute {
            val result = runCatching { body(control) }
            control.finish()
            done.complete(result)
        }
        val result = try {
            done.await()
        } catch (cancelled: CancellationException) {
            control.requestCancel()
            val result = withContext(NonCancellable) {
                // The library queues no cancel for a job that has not begun (PNP_ERR_HANDLE): the
                // call is then still in the accelerator's probe or its set-up, so ask again shortly.
                while (control.reachesJob && !done.isCompleted && !control.deliver()) delay(CANCEL_RETRY_MS)
                done.await()
            }
            // The coroutine is cancelled, so the call ends with the cancellation: a proof that
            // finished before the cancel reached a checkpoint is dropped with it, as any result of
            // a cancelled coroutine is. A failure of another kind (a deadline that passed at the
            // same moment) is the more specific news and is thrown instead.
            val failure = result.exceptionOrNull()
            if (failure == null || failure is ProverException.Cancelled) throw cancelled
            throw failure
        }
        return result.getOrThrow()
    }

    /**
     * Samples `pnp_progress(0, …)` into [sink] until cancelled. A snapshot of a job that is not
     * running (the accelerator's probe and the set-up before the walk, or the last proof's after
     * it) is the previous proof's, so only RUNNING and PAUSED ones are passed on. The ring of
     * events is left to the app: reading it drains it.
     */
    private suspend fun sample(sink: (Progress) -> Unit) {
        while (true) {
            delay(progressIntervalMs)
            val snapshot = controls.progress() ?: continue
            if (snapshot.state != Progress.State.IDLE) sink(snapshot)
        }
    }

    companion object {
        /** How often the progress callback of a proof samples the library. */
        const val PROGRESS_INTERVAL_MS: Long = 250

        /** How long a cancel that found no job to stop waits before it asks again. */
        const val CANCEL_RETRY_MS: Long = 10

        /** The queue of the process: every [com.cardananium.prover.TransactionProver] is on it. */
        val process: CallQueue by lazy { CallQueue(ProverThreads.transactions, NativeControls) }
    }
}

/**
 * One call's end of the coroutine's cancel: whether it was asked, and the delivery of
 * `pnp_cancel(0)` while, and only while, the call is the one that runs.
 */
internal class JobControl(private val controls: PnpControls, val reachesJob: Boolean) {
    private val lock = Any()

    @Volatile
    private var cancelRequested = false
    private var delivered = false
    private var finished = false

    /** True once the coroutine was cancelled (after the call's turn began). */
    val isCancelRequested: Boolean get() = cancelRequested

    /** Throws `CancellationException` when the coroutine was cancelled, for a body to call before it starts something no cancel can reach. */
    fun throwIfCancelled() {
        if (cancelRequested) throw CancellationException("the call was cancelled before it started")
    }

    fun requestCancel() {
        cancelRequested = true
        if (reachesJob) deliver()
    }

    /** The call returned: no cancel may be sent for it any more, so none can reach the call that takes the turn next. */
    fun finish() {
        synchronized(lock) { finished = true }
    }

    /**
     * `pnp_cancel(0)`, under the lock [finish] takes, so that it is sent only while the call has
     * not returned. True when nothing is left to do: it was delivered, or the call is over.
     */
    fun deliver(): Boolean = synchronized(lock) {
        if (finished || delivered) return true
        if (controls.cancel() == 0) delivered = true
        delivered
    }
}
