package com.cardananium.prover.internal

import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import com.cardananium.prover.Progress

/**
 * The prover's pause in the background (`TransactionProver.pauseInBackground`), the counterpart
 * of React Native's `autoPauseInBackground` and of the Swift package's `BackgroundPause`: a
 * proof in flight is parked (`pnp_pause(0)`) when the app goes to the background, and released
 * (`pnp_resume(0)`) when the app is started again.
 *
 * "The app" is a [Lifecycle]: the process's (`ProcessLifecycleOwner`, whose ON_STOP comes about
 * 700 ms after the last activity has stopped and whose ON_START with the first activity that
 * starts) unless the app names another.
 *
 * - Only the proof of this prover counts: a transition with no call in flight does nothing, and
 *   a call that begins while the app is already in the background is not paused (a proof an app
 *   runs in a foreground service is its own to keep running).
 * - The observer is on the lifecycle only while a call is in flight, so a prover that is never
 *   closed holds nothing.
 * - A proof the app parked itself (`pause()`, told to [pausedByApp]) is not released by the app
 *   starting again: only a park made here is released here. An app's pause that comes after the
 *   park of this object takes it over, so the release does not undo it.
 * - The library parks nothing before a job exists: while the call is still in the accelerator's
 *   probe or its set-up `pnp_pause(0)` is refused with `PNP_ERR_HANDLE`, and the park is asked
 *   again shortly until the job is there, the call ends or the app is started again.
 *
 * The lifecycle's callbacks and the retries run on the main thread, where a lifecycle must be
 * observed from; [begin] and [end] are called from the thread of the call.
 */
internal class BackgroundPause(
    private val lifecycle: Lifecycle,
    private val controls: PnpControls,
    /** Runs a task on the thread the lifecycle is observed from (the main thread). */
    private val onMain: (Runnable) -> Unit,
    /** Runs a task on that thread after a delay in milliseconds. */
    private val later: (Long, Runnable) -> Unit,
) {
    private val lock = Any()

    /** Calls of the prover between [begin] and [end]. */
    private var proving = 0

    /** The app went to the background while a call was in flight and no park is in place yet. */
    private var wantPause = false

    /** The proof is parked by this object. */
    private var pausedByUs = false

    /**
     * The app parked the proof itself (`TransactionProver.pause()`): this object neither takes that
     * pause over nor releases it, whether it came before or after the park of this object. A pause of
     * this object that the app's covers becomes the app's.
     */
    private var byApp = false

    /** A retry of the park is scheduled. */
    private var retrying = false

    private val observer = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) = didBecomeActive()
        override fun onStop(owner: LifecycleOwner) = didEnterBackground()
    }

    /** A call of the prover begins. */
    fun begin() {
        val first = synchronized(lock) { ++proving == 1 }
        if (first) onMain { lifecycle.addObserver(observer) }
    }

    /** A call of the prover ended. The runtime clears a pause at the end of every job, so nothing is left to release. */
    fun end() {
        val last = synchronized(lock) {
            proving--
            (proving == 0).also {
                if (it) {
                    wantPause = false
                    pausedByUs = false
                    byApp = false
                }
            }
        }
        if (last) onMain { lifecycle.removeObserver(observer) }
    }

    /** The app's `pause()` succeeded: a park of this object that it covers is the app's from now on, and the app releases it. */
    fun pausedByApp() = synchronized(lock) {
        byApp = true
        pausedByUs = false
        wantPause = false
    }

    /** The app's `resume()` succeeded. */
    fun resumedByApp() = synchronized(lock) {
        byApp = false
        pausedByUs = false
        wantPause = false
    }

    /** True while this object holds a proof parked. */
    val isPaused: Boolean get() = synchronized(lock) { pausedByUs }

    private fun didEnterBackground() = synchronized(lock) {
        if (proving > 0 && !byApp) wantPause = true
        park()
    }

    private fun didBecomeActive() = synchronized(lock) {
        wantPause = false
        if (pausedByUs) {
            val rc = controls.resume()
            // PNP_ERR_HANDLE: the job ended meanwhile; there is nothing to release.
            if (rc == PNP_OK || rc == PNP_ERR_HANDLE) pausedByUs = false
        }
    }

    /** Parks the proof when the app is in the background and a call wants it; called with [lock] held. */
    private fun park() {
        if (!wantPause || pausedByUs || byApp || proving == 0) return
        if (controls.progress()?.state == Progress.State.PAUSED) {
            // The app parked it already, and releases it itself.
            wantPause = false
            return
        }
        if (controls.pause() == PNP_OK) {
            pausedByUs = true
            wantPause = false
        } else if (!retrying) {
            retrying = true
            later(RETRY_MS) {
                synchronized(lock) {
                    retrying = false
                    park()
                }
            }
        }
    }

    companion object {
        const val RETRY_MS: Long = 20
        private const val PNP_OK = 0
        private const val PNP_ERR_HANDLE = -9
    }
}
