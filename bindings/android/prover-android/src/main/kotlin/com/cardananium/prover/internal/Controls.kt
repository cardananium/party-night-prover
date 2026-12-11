package com.cardananium.prover.internal

import android.os.Handler
import android.os.Looper
import android.os.Process
import com.cardananium.prover.Progress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory

/**
 * The library's controls over "the active job" (handle 0), as the call queue, the pause in the
 * background and the progress sampler use them. An interface so that the JVM unit tests can
 * stand a fake in for the library; [NativeControls] is the real one.
 */
internal interface PnpControls {
    /** `pnp_cancel(0)`: the C code. `PNP_ERR_HANDLE` while no job has begun. */
    fun cancel(): Int

    /** `pnp_pause(0)`: the C code. */
    fun pause(): Int

    /** `pnp_resume(0)`: the C code. */
    fun resume(): Int

    /** `pnp_progress(0, …)`; null when the library refused. */
    fun progress(): Progress?
}

internal object NativeControls : PnpControls {
    override fun cancel(): Int = Native.cancel()
    override fun pause(): Int = Native.pause()
    override fun resume(): Int = Native.resume()
    override fun progress(): Progress? = try {
        Progress.fromWords(Native.progress())
    } catch (_: NativeFailure) {
        null
    }
}

/**
 * The threads the blocking calls run on. A transaction's walk and the proofs' set-up run on
 * the calling thread, and a secondary thread's default stack is smaller than the ones the
 * sync API is called from elsewhere, so the threads have 8 MiB, as the Swift package's.
 * They are never Dispatchers.Main or Default: a proof takes minutes and would pin a thread
 * of a pool that every other coroutine shares.
 */
internal object ProverThreads {
    const val STACK_SIZE: Long = 8L shl 20

    fun factory(name: String): ThreadFactory = ThreadFactory { task ->
        Thread(null, {
            // A thread started from the UI thread would otherwise carry its priority along.
            Process.setThreadPriority(Process.THREAD_PRIORITY_DEFAULT)
            task.run()
        }, name, STACK_SIZE).apply { isDaemon = true }
    }

    /** The transaction calls and the accelerator's selection: one at a time, so one thread. */
    val transactions: ExecutorService by lazy { Executors.newSingleThreadExecutor(factory("party-night-prover")) }

    /** The artefact fetches, which may run beside a transaction. */
    val fetches: ExecutorService by lazy { Executors.newSingleThreadExecutor(factory("party-night-prover-fetch")) }
}

/** The main thread, where the process lifecycle's observers are added and removed. */
internal object MainThread {
    private val handler by lazy { Handler(Looper.getMainLooper()) }

    fun post(task: Runnable) {
        if (Looper.myLooper() == Looper.getMainLooper()) task.run() else handler.post(task)
    }

    fun postDelayed(delayMs: Long, task: Runnable) {
        handler.postDelayed(task, delayMs)
    }
}
