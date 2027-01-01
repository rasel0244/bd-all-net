package com.bdallnet.vpn.core

import com.bdallnet.vpn.core.SlowDnsProbe.TunnelCheck
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Two disposable HC clients. Never open competing probes on a live DnsttRunner. */
internal object HcProbeHedge {
    const val DELAY_MS = 3_000L
    class CleanupFailure : IllegalStateException("HC probe process did not terminate")

    fun run(
        parent: CancellationSignal?,
        delayMs: Long = DELAY_MS,
        hasSecond: Boolean = true,
        probe: (Int, CancellationSignal, (TunnelCheck) -> Unit) -> TunnelCheck
    ): TunnelCheck {
        parent?.throwIfCancelled()
        val signals = List(2) { CancellationSignal() }
        val winner = AtomicReference<TunnelCheck?>()
        val cleanupFailure = AtomicReference<CleanupFailure?>()
        val finished = LinkedBlockingQueue<Result<TunnelCheck>>()
        val cancel: () -> Unit = { signals.forEach { it.cancel() } }
        val workers = signals.mapIndexed { i, child ->
            Thread({
                // Claim the first proof before process/reader cleanup can reorder replies.
                val accept: (TunnelCheck) -> Unit = { check ->
                    if (check.ok && !child.isCancelled && winner.compareAndSet(null, check)) {
                        signals[1 - i].cancel()
                    }
                }
                val result = runCatching {
                    child.throwIfCancelled()
                    probe(i + 1, child, accept).also(accept)
                }
                (result.exceptionOrNull() as? CleanupFailure)?.let { cleanupFailure.set(it) }
                finished.offer(result)
            }, "hc-type-probe-${i + 1}").apply { isDaemon = true }
        }
        parent?.onCancel(cancel)
        var interrupted = false
        try {
            workers[0].start()
            if (!hasSecond) {
                val only = finished.take()
                parent?.throwIfCancelled()
                return winner.get() ?: only.getOrThrow()
            }
            val first = finished.poll(delayMs, TimeUnit.MILLISECONDS)
            parent?.throwIfCancelled()
            winner.get()?.let { return it }
            first?.getOrThrow()
            // A definitive failure still retries immediately, as before.
            workers[1].start()
            var last: TunnelCheck? = null
            repeat(if (first == null) 2 else 1) {
                val result = finished.take()
                parent?.throwIfCancelled()
                winner.get()?.let { return it }
                last = result.getOrThrow()
            }
            return checkNotNull(last)
        } catch (_: InterruptedException) {
            interrupted = true
            throw ConnectionCancelledException()
        } finally {
            cancel()
            // A future's cancellation alone does not wait for native child teardown.
            for (worker in workers) while (worker.isAlive) {
                try { worker.join() } catch (_: InterruptedException) { interrupted = true }
            }
            parent?.removeOnCancel(cancel)
            if (interrupted) {
                Thread.currentThread().interrupt()
                throw ConnectionCancelledException()
            }
            parent?.throwIfCancelled()
            // A proof must never hide a teardown failure on either worker.
            cleanupFailure.get()?.let { throw ConnectionCancelledException(it.message.orEmpty()) }
        }
    }
}
