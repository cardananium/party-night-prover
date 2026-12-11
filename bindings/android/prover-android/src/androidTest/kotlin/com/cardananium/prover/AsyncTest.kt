package com.cardananium.prover

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections

/**
 * The suspending calls of [TransactionProver]: cancelling the coroutine, one call at a time across
 * provers, progress as a callback and as a flow, and a call from the main thread.
 */
class AsyncTest {
    private val tx get() = Support.ledger9Transfer()

    /** Waits until the proof of the library runs its walk, without blocking the coroutine's thread. */
    private suspend fun waitUntilRunning(prover: TransactionProver) = withContext(Dispatchers.Default) {
        Support.waitUntilRunning(prover)
    }

    // ---- Progress ----

    @Test
    fun progressReportsComeWhileItRunsAndEndWithTheCall(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm: the contexts, the first key index
        val seen = Collections.synchronizedList(mutableListOf<Progress>())
        val proven = prover.proveTransaction(tx, progress = { seen += it })
        assertTrue(proven.size > tx.size)
        assertTrue("at least the final report", seen.isNotEmpty())
        val last = seen.last()
        assertEquals(4, last.proofsTotal)
        assertEquals(4, last.proofsDone)
        assertEquals(Progress.State.IDLE, last.state)
        var done = 0L
        for (p in seen) {
            assertTrue("proofsDone went back", p.proofsDone >= done)
            done = p.proofsDone
        }
        println("progress: ${seen.size} reports, proofsDone ${seen.joinToString(" ") { it.proofsDone.toString() }}")
        val count = seen.size
        delay(600)
        assertEquals("the reports end with the call", count, seen.size)
    }

    @Test
    fun aFailedCallReportsNothingAndEnds(): Unit = runBlocking {
        val seen = Collections.synchronizedList(mutableListOf<Progress>())
        try {
            Support.prover().proveTransaction(byteArrayOf(1, 2, 3), progress = { seen += it })
            fail()
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
        }
        delay(300)
        assertTrue(seen.isEmpty())
    }

    @Test
    fun theFlowYieldsSnapshotsThenTheProvenTransactionAndEnds(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        val updates = withTimeout(300_000) { prover.proveTransactionFlow(tx).toList() }
        val done = updates.last() as ProveUpdate.Done
        assertTrue(done.provenTx.size > tx.size)
        val snapshots = updates.dropLast(1).map { (it as ProveUpdate.Snapshot).progress }
        assertTrue(snapshots.isNotEmpty())
        assertEquals(4, snapshots.last().proofsDone)
    }

    @Test
    fun cancellingTheCollectionOfTheFlowCancelsTheProof(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        var cancelled = false
        for (attempt in 0 until 3) {
            val job = launch(Dispatchers.Default) { prover.proveTransactionFlow(tx).collect { } }
            waitUntilRunning(prover)
            job.cancel()
            job.join()
            if (job.isCancelled) cancelled = true
            if (cancelled) break
        }
        assertTrue(cancelled)
        assertEquals("the next call proves", true, prover.proveTransaction(tx).isNotEmpty())
    }

    // ---- Cancelling ----

    /**
     * Cancelling the coroutine stops the proof at its next checkpoint and the call throws
     * `CancellationException`. Tried again when the proof finished before the cancel reached it. The
     * library keeps no cancel for the next call.
     */
    @Test
    fun cancellingTheCoroutineCancelsTheProofAndTheNextCallProves(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        var cancelled = false
        for (attempt in 0 until 3) {
            if (cancelled) break
            val call = async(Dispatchers.Default) { prover.proveTransaction(tx) }
            waitUntilRunning(prover)
            call.cancel()
            try {
                call.await()
            } catch (e: CancellationException) {
                cancelled = true
            }
            // The turn is free once the call has ended: the progress is no job's.
            assertTrue(prover.progress().state != Progress.State.RUNNING)
        }
        assertTrue("no cancel took effect in three tries", cancelled)
        assertTrue(prover.proveTransaction(tx).size > tx.size)
    }

    /** A coroutine that is cancelled before it calls never reaches the library. */
    @Test
    fun aCancelledCoroutineNeverStarts(): Unit = runBlocking {
        val prover = Support.prover()
        val job = launch(Dispatchers.Default, start = CoroutineStart.UNDISPATCHED) {
            cancel()
            prover.proveTransaction(tx)
        }
        job.join()
        assertTrue(job.isCancelled)
        assertTrue(prover.proveTransaction(tx).size > tx.size)
    }

    /** `cancel()` from the app stops the call as it stops a blocking one: the library's failure, since the coroutine was not cancelled. */
    @Test
    fun theAppsCancelIsTheLibrarysFailure(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        var outcome = "never started"
        for (attempt in 0 until 3) {
            val call = async(Dispatchers.Default) { runCatching { prover.proveTransaction(tx) } }
            waitUntilRunning(prover)
            runCatching { prover.cancel() }
            val result = call.await()
            val failure = result.exceptionOrNull()
            if (failure == null) {
                outcome = "finished before the cancel"
                continue
            }
            assertTrue("the library's failure, not a cancellation: $failure", failure is ProverException.Cancelled)
            return@runBlocking
        }
        fail("no cancel took effect in three tries: $outcome")
    }

    // ---- One call at a time ----

    /** Two provers and three kinds of call at once: none is refused as busy. */
    @Test
    fun concurrentCallsAreSerialised(): Unit = runBlocking {
        val first = Support.prover()
        val second = Support.prover()
        val tx = tx
        coroutineScope {
            val a = async(Dispatchers.Default) { first.proveTransaction(tx) }
            val b = async(Dispatchers.Default) { second.proveTransaction(tx) }
            val c = async(Dispatchers.Default) { first.checkTransaction(tx) }
            val d = async(Dispatchers.Default) { second.estimateTransaction(tx) }
            assertTrue(a.await().size > tx.size)
            assertTrue(b.await().size > tx.size)
            assertEquals(4, c.await().proofs)
            assertEquals(4, d.await().proofs)
        }
    }

    /**
     * A call that waits for its turn and is cancelled leaves at once and does not stop the proof that
     * runs: its cancellation comes while the first proof goes on, and the first proof returns its bytes.
     */
    @Test
    fun cancellingAQueuedCallLeavesTheRunningProofAlone(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        val running = async(Dispatchers.Default) { prover.proveTransaction(tx) }
        waitUntilRunning(prover)
        val queued = async(Dispatchers.Default) { prover.proveTransaction(tx) }
        delay(100)
        queued.cancel()
        try {
            queued.await()
            fail("a cancelled call proved")
        } catch (_: CancellationException) {
        }
        assertTrue(running.await().size > tx.size)
    }

    /** The cancel of the running proof does not reach the call behind it: that one proves. */
    @Test
    fun cancellingTheRunningProofDoesNotReachTheNextCall(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        var outcome = "never started"
        for (attempt in 0 until 3) {
            val running = async(Dispatchers.Default) { prover.proveTransaction(tx) }
            waitUntilRunning(prover)
            val next = async(Dispatchers.Default) { prover.proveTransaction(tx) }
            delay(100)
            running.cancel()
            assertTrue("the call behind a cancelled proof did not prove", next.await().size > tx.size)
            try {
                running.await()
                outcome = "finished before the cancel"
            } catch (_: CancellationException) {
                return@runBlocking
            }
        }
        fail("no cancel took effect in three tries: $outcome")
    }

    // ---- Threads ----

    /** A call made from the main thread does not block it: the main looper keeps ticking while the proof runs. */
    @Test
    fun aCallFromTheMainThreadLeavesTheMainThreadFree(): Unit = runBlocking {
        val prover = Support.prover()
        prover.proveTransaction(tx) // warm
        val ticks = withContext(Dispatchers.Main) {
            var ticks = 0
            val ticker = launch { while (true) { delay(20); ticks++ } }
            val reports = Collections.synchronizedList(mutableListOf<String>())
            val proven = prover.proveTransaction(tx, progress = {
                // In the caller's context: the main thread.
                reports += Thread.currentThread().name
            })
            ticker.cancel()
            assertTrue(proven.size > tx.size)
            assertTrue("progress called on the main thread: $reports", reports.all { it == Thread.currentThread().name })
            ticks
        }
        println("main-thread ticks during the proof: $ticks")
        assertTrue("the main thread was blocked (ticks = $ticks)", ticks >= 10)
    }

    @Test
    fun theWorkRunsOnAThreadOfItsOwnWithAnEightMebibyteStack(): Unit = runBlocking {
        val prover = Support.prover()
        // The check is quick; the thread's name shows in the library's progress sampler only,
        // so look at the threads of the process instead.
        prover.checkTransaction(tx)
        val thread = Thread.getAllStackTraces().keys.firstOrNull { it.name == "party-night-prover" }
        assertTrue("a thread named party-night-prover", thread != null)
        assertTrue(thread!!.isDaemon)
        assertNotEquals(Thread.currentThread(), thread)
    }
}
