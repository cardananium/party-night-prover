package com.cardananium.prover.internal

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import com.cardananium.prover.Progress
import com.cardananium.prover.ProverException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The pause in the background over a lifecycle that the test drives and a fake library. */
class BackgroundPauseTest {
    private class FakeControls : PnpControls {
        var pauses = 0
        var resumes = 0

        /** Answers of pnp_pause, in turn; the last one stays. */
        var pauseAnswers = mutableListOf(0)
        var resumeAnswer = 0
        var state = Progress.State.RUNNING

        override fun cancel() = 0
        override fun pause(): Int {
            pauses++
            return if (pauseAnswers.size > 1) pauseAnswers.removeAt(0) else pauseAnswers[0]
        }

        override fun resume(): Int {
            resumes++
            return resumeAnswer
        }

        override fun progress() = Progress(0, 14, 0, 0, 0, 0, 0, 0, state, 0, "", 0, 4)
    }

    private val owner = object : LifecycleOwner {
        val registry: LifecycleRegistry = LifecycleRegistry.createUnsafe(this)
        override val lifecycle: Lifecycle get() = registry
    }
    private val registry get() = owner.registry
    private val controls = FakeControls()
    private val scheduled = mutableListOf<Pair<Long, Runnable>>()
    private val pause = BackgroundPause(registry, controls, onMain = { it.run() }, later = { ms, task -> scheduled += ms to task })

    private fun foreground() {
        registry.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
        registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
        registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
    }

    private fun background() {
        registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
        registry.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
    }

    private fun active() {
        registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
        registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
    }

    @Test
    fun theBackgroundParksTheProofAndStartingAgainReleasesIt() {
        foreground()
        pause.begin()
        background()
        assertEquals(1, controls.pauses)
        assertTrue(pause.isPaused)
        active()
        assertEquals(1, controls.resumes)
        assertFalse(pause.isPaused)
        pause.end()
    }

    @Test
    fun theObserverIsOnTheLifecycleOnlyWhileACallIsInFlight() {
        foreground()
        assertEquals(0, registry.observerCount)
        pause.begin()
        assertEquals(1, registry.observerCount)
        pause.begin()
        assertEquals("two calls, one observer", 1, registry.observerCount)
        pause.end()
        assertEquals(1, registry.observerCount)
        pause.end()
        assertEquals(0, registry.observerCount)
        background()
        assertEquals("a transition with no call in flight does nothing", 0, controls.pauses)
    }

    @Test
    fun aCallThatBeginsInTheBackgroundIsNotParked() {
        foreground()
        background()
        pause.begin()
        assertEquals(0, controls.pauses)
        // Starting again and stopping again parks it: the transition is what counts.
        active()
        background()
        assertEquals(1, controls.pauses)
        pause.end()
    }

    @Test
    fun aProofTheAppParkedItselfIsNeitherParkedAgainNorReleased() {
        foreground()
        pause.begin()
        controls.state = Progress.State.PAUSED
        background()
        assertEquals("the app's own pause is left alone", 0, controls.pauses)
        assertFalse(pause.isPaused)
        active()
        assertEquals("the app resumes what it parked", 0, controls.resumes)
        pause.end()
    }

    @Test
    fun aParkTheLibraryRefusesIsAskedAgainUntilTheJobIsThere() {
        controls.pauseAnswers = mutableListOf(ProverException.HANDLE, ProverException.HANDLE, 0)
        foreground()
        pause.begin()
        background()
        assertEquals(1, controls.pauses)
        assertFalse(pause.isPaused)
        assertEquals("one retry at a time", 1, scheduled.size)
        assertEquals(BackgroundPause.RETRY_MS, scheduled[0].first)
        scheduled.removeAt(0).second.run()
        assertEquals(2, controls.pauses)
        assertEquals(1, scheduled.size)
        scheduled.removeAt(0).second.run()
        assertEquals(3, controls.pauses)
        assertTrue(pause.isPaused)
        assertTrue("no retry once it is parked", scheduled.isEmpty())
        pause.end()
    }

    @Test
    fun theRetryStopsWhenTheAppIsActiveAgainOrTheCallEnds() {
        controls.pauseAnswers = mutableListOf(ProverException.HANDLE)
        foreground()
        pause.begin()
        background()
        assertEquals(1, scheduled.size)
        active()
        scheduled.removeAt(0).second.run()
        assertEquals("the app is active again: nothing to park", 1, controls.pauses)
        assertTrue(scheduled.isEmpty())

        background()
        assertEquals(2, controls.pauses)
        pause.end()
        scheduled.removeAt(0).second.run()
        assertEquals("the call ended: nothing to park", 2, controls.pauses)
        assertTrue(scheduled.isEmpty())
    }

    @Test
    fun aReleaseForAJobThatEndedMeanwhileIsDone() {
        controls.resumeAnswer = ProverException.HANDLE
        foreground()
        pause.begin()
        background()
        assertTrue(pause.isPaused)
        active()
        assertFalse("PNP_ERR_HANDLE: the job ended, nothing is left to release", pause.isPaused)
        pause.end()
    }

    @Test
    fun theEndOfTheLastCallForgetsAPark() {
        foreground()
        pause.begin()
        background()
        assertTrue(pause.isPaused)
        pause.end()
        assertFalse(pause.isPaused)
        pause.begin()
        active()
        assertEquals("the runtime clears a pause at the end of every job: no release", 0, controls.resumes)
        pause.end()
    }

    @Test
    fun anAppsPauseOverAParkOfTheHookTakesItOverSoTheForegroundDoesNotRelease() {
        foreground()
        pause.begin()
        background()
        assertTrue(pause.isPaused)
        assertEquals(1, controls.pauses)
        // The app pauses a proof that the hook has parked: PNP_OK, already paused.
        pause.pausedByApp()
        assertFalse("the park is the app's now", pause.isPaused)
        active()
        assertEquals("the foreground left the app's pause alone", 0, controls.resumes)
        pause.end()
    }

    @Test
    fun anAppsPauseThatTheLibraryHasNotYetParkedIsNotParkedOverByTheBackground() {
        foreground()
        pause.begin()
        // pnp_pause returned PNP_OK, and the threads have not reached a checkpoint: the progress still says RUNNING.
        pause.pausedByApp()
        background()
        assertEquals("the hook did not park over the app's pause", 0, controls.pauses)
        active()
        assertEquals(0, controls.resumes)
        pause.end()
    }

    @Test
    fun theAppsResumeGivesTheProofBackToTheHook() {
        foreground()
        pause.begin()
        pause.pausedByApp()
        pause.resumedByApp()
        background()
        assertEquals("the app released it, so the next background parks it", 1, controls.pauses)
        assertTrue(pause.isPaused)
        active()
        assertEquals(1, controls.resumes)
        pause.end()
    }

    @Test
    fun anAppsResumeOfAParkOfTheHookIsTheAppsAndTheForegroundDoesNotReleaseAgain() {
        foreground()
        pause.begin()
        background()
        pause.resumedByApp()
        assertFalse(pause.isPaused)
        active()
        assertEquals("no second release", 0, controls.resumes)
        pause.end()
    }

    @Test
    fun theEndOfTheLastCallForgetsAnAppsPause() {
        foreground()
        pause.begin()
        pause.pausedByApp()
        pause.end()
        pause.begin()
        background()
        assertEquals("a pause of the app's does not outlive its job", 1, controls.pauses)
        pause.end()
    }
}
