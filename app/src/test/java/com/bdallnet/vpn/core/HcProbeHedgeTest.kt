package com.bdallnet.vpn.core

import com.bdallnet.vpn.core.SlowDnsProbe.TunnelCheck
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class HcProbeHedgeTest {
    private fun ok(n: Int) = TunnelCheck(true, 1, "proof-$n")

    @Test fun quickProofStartsOnlyOneClient() {
        val starts = AtomicInteger()
        val result = HcProbeHedge.run(null) { n, _, accept ->
            starts.incrementAndGet()
            ok(n).also(accept)
        }
        assertEquals(ok(1), result)
        assertEquals(1, starts.get())
    }

    @Test fun silentFirstClientIsCancelledAndDrainedAtThreeSeconds() {
        val released = CountDownLatch(1)
        val elapsed = CompletableFuture<Long>()
        val start = System.nanoTime()
        val result = HcProbeHedge.run(null) { n, child, accept ->
            if (n == 1) {
                val stop = CountDownLatch(1)
                child.onCancel { stop.countDown() }
                try {
                    check(stop.await(6, TimeUnit.SECONDS))
                    child.throwIfCancelled()
                    error("no cancellation")
                } finally { released.countDown() }
            }
            elapsed.complete(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start))
            ok(n).also(accept)
        }
        assertEquals(ok(2), result)
        assertTrue(elapsed.get() in 3000L..5000L)
        assertEquals(0L, released.count)
    }

    @Test fun firstProofWinsEvenWhenOtherClientFinishesCleanupFirst() {
        val ready = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val result = HcProbeHedge.run(null, 10) { n, child, accept ->
            if (n == 1) {
                check(ready.await(2, TimeUnit.SECONDS))
                accept(ok(1))
                check(stopped.await(2, TimeUnit.SECONDS))
            } else {
                val cancelled = CountDownLatch(1)
                child.onCancel { cancelled.countDown() }
                ready.countDown()
                check(cancelled.await(2, TimeUnit.SECONDS))
                stopped.countDown()
            }
            ok(n)
        }
        assertEquals(ok(1), result)
        assertEquals(0L, stopped.count)
    }

    @Test fun failuresDoNotWinOrLaunchAThirdClient() {
        val attempts = mutableListOf<Int>()
        val result = HcProbeHedge.run(null) { n, _, _ ->
            attempts += n
            TunnelCheck(false, 1, "no reply $n")
        }
        assertFalse(result.ok)
        assertEquals(listOf(1, 2), attempts)
    }

    @Test fun disconnectDrainsBothChildren() {
        val parent = CancellationSignal()
        val started = CountDownLatch(2)
        val cleaned = CountDownLatch(2)
        val task = CompletableFuture.supplyAsync {
            runCatching {
                HcProbeHedge.run(parent, 10) { _, child, _ ->
                    val cancelled = CountDownLatch(1)
                    child.onCancel { cancelled.countDown() }
                    started.countDown()
                    try {
                        check(cancelled.await(3, TimeUnit.SECONDS))
                        child.throwIfCancelled()
                        error("unexpected success")
                    } finally { cleaned.countDown() }
                }
            }.exceptionOrNull()
        }
        assertTrue(started.await(2, TimeUnit.SECONDS))
        parent.cancel()
        assertTrue(task.get(2, TimeUnit.SECONDS) is ConnectionCancelledException)
        assertEquals(0L, cleaned.count)
    }
}
