package com.cardananium.prover

import android.content.Intent
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections

/**
 * The pause in the background, driven through a lifecycle: one the test owns (the transitions are
 * made by hand, as the Swift tests post the notifications), and the process's own, moved by
 * starting and finishing an activity.
 */
class BackgroundPauseTest {
    private val tx get() = Support.ledger9Transfer()

    private class TestOwner : LifecycleOwner {
        val registry: LifecycleRegistry = LifecycleRegistry.createUnsafe(this)
        override val lifecycle: Lifecycle get() = registry
        fun foreground() {
            registry.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        }

        fun background() {
            registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
        }

        fun active() {
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        }
    }

    private suspend fun waitUntilRunning(prover: TransactionProver) = withContext(Dispatchers.Default) {
        Support.waitUntilRunning(prover)
    }

    private suspend fun waitForState(prover: TransactionProver, state: Progress.State, seconds: Long) =
        withContext(Dispatchers.Default) { Support.waitForState(prover, state, seconds) }

    @Test
    fun thePauseInTheBackgroundIsOnByDefault() {
        val default = TransactionProver(Support.context)
        val off = TransactionProver(Support.context, pauseInBackground = false)
        assertTrue(default.pauseInBackground)
        assertFalse(off.pauseInBackground)
    }

    /** Entering the background parks the proof, starting again releases it, and the proof completes. The reports show the park. */
    @Test
    fun theBackgroundParksAndTheForegroundReleases(): Unit = runBlocking {
        val owner = TestOwner().also { it.foreground() }
        val prover = Support.prover(lifecycle = owner.lifecycle)
        prover.proveTransaction(tx) // warm
        var outcome = "never started"
        for (attempt in 0 until 3) {
            val seen = Collections.synchronizedList(mutableListOf<Progress>())
            val call = async(Dispatchers.Default) { prover.proveTransaction(tx, progress = { seen += it }) }
            waitUntilRunning(prover)
            owner.background()
            var parked = waitForState(prover, Progress.State.PAUSED, 10)
            if (parked) {
                // Stays parked while the app is in the background.
                delay(800)
                parked = prover.progress().state == Progress.State.PAUSED
                assertTrue("the proof left its park in the background", parked)
            }
            owner.active()
            val proven = call.await()
            assertTrue(proven.size > tx.size)
            if (parked) {
                assertTrue("the reports never showed the park", seen.any { it.state == Progress.State.PAUSED })
                assertEquals(4, prover.progress().proofsDone)
                return@runBlocking
            }
            outcome = "finished before it parked"
        }
        fail("the proof never parked in three tries: $outcome")
    }

    /** With `pauseInBackground = false` the background changes nothing. */
    @Test
    fun theBackgroundLeavesAProofAloneWhenTheOptionIsOff(): Unit = runBlocking {
        val owner = TestOwner().also { it.foreground() }
        val prover = Support.prover(pauseInBackground = false, lifecycle = owner.lifecycle)
        prover.proveTransaction(tx) // warm
        val call = async(Dispatchers.Default) { prover.proveTransaction(tx) }
        waitUntilRunning(prover)
        owner.background()
        repeat(10) {
            assertTrue(prover.progress().state != Progress.State.PAUSED)
            delay(50)
        }
        assertTrue(call.await().size > tx.size)
        owner.active()
    }

    /** A transition with no proof in flight does nothing, and a proof that begins after it is not parked. */
    @Test
    fun theBackgroundWithNoProofInFlightDoesNothing(): Unit = runBlocking {
        val owner = TestOwner().also { it.foreground() }
        val prover = Support.prover(lifecycle = owner.lifecycle)
        owner.background()
        assertTrue(prover.proveTransaction(tx).size > tx.size)
        owner.active()
        assertTrue(prover.proveTransaction(tx).size > tx.size)
    }

    /** A proof the app parked itself is not released by the app starting again: the app resumes it. */
    @Test
    fun anAppsOwnPauseIsNotReleasedByTheForeground(): Unit = runBlocking {
        val owner = TestOwner().also { it.foreground() }
        val prover = Support.prover(lifecycle = owner.lifecycle)
        prover.proveTransaction(tx) // warm
        var outcome = "never started"
        for (attempt in 0 until 3) {
            val call = async(Dispatchers.Default) { prover.proveTransaction(tx) }
            waitUntilRunning(prover)
            try {
                prover.pause()
            } catch (e: ProverException.Handle) {
                call.await()
                outcome = "finished before the pause"
                continue
            }
            if (!waitForState(prover, Progress.State.PAUSED, 10)) {
                runCatching { prover.resume() }
                call.await()
                outcome = "finished before it parked"
                continue
            }
            owner.background()
            owner.active()
            delay(500)
            val state = prover.progress().state
            runCatching { prover.resume() }
            assertEquals("the foreground released the app's own pause", Progress.State.PAUSED, state)
            assertTrue(call.await().size > tx.size)
            return@runBlocking
        }
        fail("the proof never parked in three tries: $outcome")
    }

    // ---- The process lifecycle, through an activity ----

    private fun startActivity() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val intent = Intent(Support.context, TestActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        instrumentation.startActivitySync(intent)
        instrumentation.waitForIdleSync()
    }

    private fun processState(): Lifecycle.State {
        var state = Lifecycle.State.INITIALIZED
        InstrumentationRegistry.getInstrumentation().runOnMainSync { state = ProcessLifecycleOwner.get().lifecycle.currentState }
        return state
    }

    private suspend fun waitForProcess(atLeastStarted: Boolean, seconds: Long): Boolean {
        val until = System.nanoTime() + seconds * 1_000_000_000
        while (System.nanoTime() < until) {
            if (processState().isAtLeast(Lifecycle.State.STARTED) == atLeastStarted) return true
            delay(50)
        }
        return false
    }

    /**
     * The default prover follows the process: the last activity going away parks the proof (about
     * 700 ms later, which is `ProcessLifecycleOwner`'s own delay), the first one starting again
     * releases it.
     */
    @Test
    fun theProcessLifecycleParksAndReleasesTheDefaultProver(): Unit = runBlocking {
        val prover = Support.prover() // lifecycle = null: ProcessLifecycleOwner
        prover.proveTransaction(tx) // warm
        var outcome = "never started"
        for (attempt in 0 until 3) {
            startActivity()
            assertTrue("the process never started", waitForProcess(true, 10))
            val call = async(Dispatchers.Default) { prover.proveTransaction(tx) }
            waitUntilRunning(prover)
            var finishedActivity: android.app.Activity? = null
            InstrumentationRegistry.getInstrumentation().runOnMainSync { }
            // Finish the activity that startActivitySync returned: the process goes to the background.
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            instrumentation.runOnMainSync {
                finishedActivity = currentActivity
                finishedActivity?.finish()
            }
            assertTrue("the process never stopped", waitForProcess(false, 10))
            val parked = waitForState(prover, Progress.State.PAUSED, 10)
            if (parked) {
                delay(500)
                assertEquals("the proof left its park in the background", Progress.State.PAUSED, prover.progress().state)
            }
            startActivity() // the process starts again: the proof is released
            val proven = call.await()
            assertTrue(proven.size > tx.size)
            instrumentation.runOnMainSync { currentActivity?.finish() }
            if (parked) {
                assertEquals(4, prover.progress().proofsDone)
                return@runBlocking
            }
            outcome = "finished before it parked"
        }
        fail("the proof never parked in three tries: $outcome")
    }

    private val currentActivity: android.app.Activity?
        get() = activityRef.get()

    private val activityRef = java.util.concurrent.atomic.AtomicReference<android.app.Activity?>()

    init {
        // Tracks the test activity so the test can finish it.
        (Support.context.applicationContext as android.app.Application).registerActivityLifecycleCallbacks(
            object : android.app.Application.ActivityLifecycleCallbacks {
                override fun onActivityCreated(activity: android.app.Activity, savedInstanceState: android.os.Bundle?) {
                    if (activity is TestActivity) activityRef.set(activity)
                }

                override fun onActivityStarted(activity: android.app.Activity) {}
                override fun onActivityResumed(activity: android.app.Activity) {}
                override fun onActivityPaused(activity: android.app.Activity) {}
                override fun onActivityStopped(activity: android.app.Activity) {}
                override fun onActivitySaveInstanceState(activity: android.app.Activity, outState: android.os.Bundle) {}
                override fun onActivityDestroyed(activity: android.app.Activity) {
                    if (activityRef.get() === activity) activityRef.set(null)
                }
            },
        )
    }
}
