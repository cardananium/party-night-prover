package com.cardananium.prover.internal

import com.cardananium.prover.Progress
import com.cardananium.prover.ProverException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * The call queue over a fake library: one call at a time and first come first served, a cancel
 * that reaches the call it was meant for and no other, and the progress snapshots.
 */
class CallQueueTest {
    private val executor = Executors.newSingleThreadExecutor()

    @After
    fun stop() {
        executor.shutdownNow()
    }

    /** A library whose job the test controls. */
    private class FakeControls : PnpControls {
        val cancels = AtomicInteger()
        val cancelDelivered = CountDownLatch(1)
        @Volatile var handleAnswersBeforeOk = 0
        @Volatile var snapshot: Progress? = null

        override fun cancel(): Int {
            cancels.incrementAndGet()
            if (handleAnswersBeforeOk > 0) {
                handleAnswersBeforeOk--
                return ProverException.HANDLE
            }
            cancelDelivered.countDown()
            return 0
        }

        override fun pause() = 0
        override fun resume() = 0
        override fun progress() = snapshot
    }

    private fun progress(done: Long, total: Long, state: Progress.State) = Progress(
        0, 14, 0, 0, 0, 0, 0, 0, state, 0, "", done, total,
    )

    private val timeout = 20_000L

    @Test
    fun callsRunOneAtATimeInTheOrderTheyAsked() = runBlocking {
        val queue = CallQueue(executor, FakeControls())
        val running = AtomicInteger()
        val most = AtomicInteger()
        val order = Collections.synchronizedList(mutableListOf<Int>())
        withTimeout(timeout) {
            val calls = (1..5).map { n ->
                async(start = CoroutineStart.UNDISPATCHED) {
                    queue.run(reachesJob = true, progress = null) {
                        most.updateAndGet { maxOf(it, running.incrementAndGet()) }
                        order += n
                        Thread.sleep(20)
                        running.decrementAndGet()
                        n * 10
                    }
                }
            }
            assertEquals(listOf(10, 20, 30, 40, 50), calls.map { it.await() })
        }
        assertEquals("two calls ran together", 1, most.get())
        assertEquals(listOf(1, 2, 3, 4, 5), order)
        assertFalse(queue.isBusy)
    }

    @Test
    fun aFailureIsTheCallsOwnAndTheNextCallStillRuns() = runBlocking {
        val queue = CallQueue(executor, FakeControls())
        withTimeout(timeout) {
            try {
                queue.run(reachesJob = true, progress = null) { throw ProverException.Format("bad") }
                fail()
            } catch (e: ProverException.Format) {
                assertEquals("bad", e.what)
            }
            assertEquals(7, queue.run(reachesJob = false, progress = null) { 7 })
        }
    }

    @Test
    fun cancellingTheCoroutineSendsOneCancelAndThrowsCancellation() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        withTimeout(timeout) {
            val call = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) {
                    started.countDown()
                    // The library's proof: runs until the cancel arrives, then reports it.
                    assertTrue(controls.cancelDelivered.await(10, TimeUnit.SECONDS))
                    throw ProverException.Cancelled()
                }
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            call.cancel()
            try {
                call.await()
                fail("a cancelled call returned")
            } catch (e: CancellationException) {
                // thrown as a cancellation, not as the library's failure
            }
            assertEquals(1, controls.cancels.get())
            // Nothing is left of the cancel: the next call runs, and no second cancel is sent.
            assertEquals(5, queue.run(reachesJob = true, progress = null) { 5 })
            assertEquals(1, controls.cancels.get())
        }
    }

    @Test
    fun aCancelThatFindsNoJobIsAskedAgain() = runBlocking {
        val controls = FakeControls().apply { handleAnswersBeforeOk = 3 }
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        withTimeout(timeout) {
            val call = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) {
                    started.countDown()
                    assertTrue(controls.cancelDelivered.await(10, TimeUnit.SECONDS))
                    throw ProverException.Cancelled()
                }
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            call.cancel()
            try {
                call.await()
                fail()
            } catch (_: CancellationException) {
            }
            assertEquals("three refusals, then the cancel", 4, controls.cancels.get())
        }
    }

    @Test
    fun aProofThatFinishesBeforeTheCancelReachesItIsDroppedWithTheCancellation() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val outcome = AtomicReference<Result<String>>()
        withTimeout(timeout) {
            val call = launch(start = CoroutineStart.UNDISPATCHED) {
                outcome.set(runCatching {
                    queue.run(reachesJob = true, progress = null) {
                        started.countDown()
                        proceed.await(10, TimeUnit.SECONDS)
                        "proven"
                    }
                })
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            call.cancel()
            proceed.countDown()
            call.join()
            assertTrue(outcome.get().exceptionOrNull() is CancellationException)
            assertFalse(queue.isBusy)
        }
    }

    @Test
    fun aFailureOfAnotherKindBeatsTheCancellation() = runBlocking {
        val queue = CallQueue(executor, FakeControls())
        val started = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val outcome = AtomicReference<Result<String>>()
        withTimeout(timeout) {
            val call = launch(start = CoroutineStart.UNDISPATCHED) {
                outcome.set(runCatching {
                    queue.run(reachesJob = true, progress = null) {
                        started.countDown()
                        proceed.await(10, TimeUnit.SECONDS)
                        throw ProverException.Deadline("passed")
                    }
                })
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            call.cancel()
            proceed.countDown()
            call.join()
            assertTrue(outcome.get().exceptionOrNull() is ProverException.Deadline)
        }
    }

    @Test
    fun theAppsOwnCancelIsTheLibrarysFailureNotACancellation() = runBlocking {
        val queue = CallQueue(executor, FakeControls())
        withTimeout(timeout) {
            try {
                queue.run(reachesJob = true, progress = null) { throw ProverException.Cancelled("by the app") }
                fail()
            } catch (e: ProverException.Cancelled) {
                assertEquals("by the app", e.what)
            }
        }
    }

    @Test
    fun cancellingACallInTheQueueLeavesTheRunningOneAlone() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val secondRan = AtomicInteger()
        withTimeout(timeout) {
            val first = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) {
                    started.countDown()
                    proceed.await(10, TimeUnit.SECONDS)
                    "first"
                }
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            val second = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) { secondRan.incrementAndGet() }
            }
            delay(50)
            second.cancel()
            try {
                second.await()
                fail()
            } catch (_: CancellationException) {
            }
            assertEquals("no cancel went to the library", 0, controls.cancels.get())
            proceed.countDown()
            assertEquals("first", first.await())
            assertEquals("the cancelled call never began", 0, secondRan.get())
        }
    }

    @Test
    fun theCancelOfTheRunningCallDoesNotReachTheOneBehindIt() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        withTimeout(timeout) {
            val first = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) {
                    started.countDown()
                    assertTrue(controls.cancelDelivered.await(10, TimeUnit.SECONDS))
                    throw ProverException.Cancelled()
                }
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            val next = async(start = CoroutineStart.UNDISPATCHED) {
                queue.run(reachesJob = true, progress = null) { "next proved" }
            }
            delay(50)
            first.cancel()
            assertEquals("next proved", next.await())
            assertEquals(1, controls.cancels.get())
        }
    }

    @Test
    fun aCheckOrAnEstimateIsNotReachedByACancelOnceItHasBegun() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls)
        val started = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val outcome = AtomicReference<Result<String>>()
        withTimeout(timeout) {
            val call = launch(start = CoroutineStart.UNDISPATCHED) {
                outcome.set(runCatching {
                    queue.run(reachesJob = false, progress = null) {
                        started.countDown()
                        proceed.await(10, TimeUnit.SECONDS)
                        "estimate"
                    }
                })
            }
            assertTrue(started.await(10, TimeUnit.SECONDS))
            call.cancel()
            delay(50)
            assertEquals("no cancel for a call that is not a job", 0, controls.cancels.get())
            assertTrue("the turn is held until the call has returned", queue.isBusy)
            proceed.countDown()
            call.join()
            assertTrue(outcome.get().exceptionOrNull() is CancellationException)
            assertFalse(queue.isBusy)
        }
    }

    @Test
    fun aCoroutineCancelledBeforeItsTurnNeverStarts() = runBlocking {
        val queue = CallQueue(executor, FakeControls())
        val ran = AtomicInteger()
        withTimeout(timeout) {
            val job = launch(start = CoroutineStart.UNDISPATCHED) {
                cancel()
                queue.run(reachesJob = true, progress = null) { ran.incrementAndGet() }
            }
            job.join()
            assertTrue(job.isCancelled)
            assertEquals(0, ran.get())
            assertFalse(queue.isBusy)
        }
    }

    @Test
    fun progressSnapshotsComeWhileItRunsAndOneMoreWhenItHasSucceeded() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls, progressIntervalMs = 5)
        val seen = Collections.synchronizedList(mutableListOf<Progress>())
        controls.snapshot = progress(1, 4, Progress.State.RUNNING)
        withTimeout(timeout) {
            val value = queue.run(reachesJob = true, progress = { seen += it }) {
                Thread.sleep(150)
                controls.snapshot = progress(4, 4, Progress.State.IDLE)
                "done"
            }
            assertEquals("done", value)
        }
        assertTrue("snapshots while it ran: ${seen.size}", seen.size >= 2)
        val last = seen.last()
        assertEquals(4, last.proofsDone)
        assertEquals(Progress.State.IDLE, last.state)
        assertTrue("only the last one is IDLE", seen.dropLast(1).all { it.state == Progress.State.RUNNING })
        val countAfter = seen.size
        delay(60)
        assertEquals("the stream stops with the call", countAfter, seen.size)
    }

    @Test
    fun aFailedCallYieldsNoFinalSnapshotAndTheSamplerStops() = runBlocking {
        val controls = FakeControls()
        val queue = CallQueue(executor, controls, progressIntervalMs = 5)
        val seen = Collections.synchronizedList(mutableListOf<Progress>())
        controls.snapshot = progress(0, 4, Progress.State.RUNNING)
        withTimeout(timeout) {
            try {
                queue.run(reachesJob = true, progress = { seen += it }) {
                    Thread.sleep(60)
                    controls.snapshot = progress(4, 4, Progress.State.IDLE)
                    throw ProverException.Witness("rejected")
                }
                fail()
            } catch (_: ProverException.Witness) {
            }
        }
        assertTrue(seen.all { it.state == Progress.State.RUNNING })
        val count = seen.size
        delay(40)
        assertEquals(count, seen.size)
    }
}
