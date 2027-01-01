package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.core.DnsttRunner.BridgeGate
import com.bdallnet.vpn.net.Socks5Connector
import com.bdallnet.vpn.net.Duplex
import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.net.*
import java.util.concurrent.*

class CellularHcTest {
    @Test fun payloadRequiresCompleteExpectedBody() {
        val endpoint = DnsOverHttps.internetChecks.first()
        fun checkResponse(text: String) = DnsOverHttps.requireInternetBody(text.toByteArray(), endpoint)
        val good = "h=www.cloudflare.com\ntls=TLSv1.3\n"
        val head = "HTTP/1.1 200 OK\r\nContent-Length: ${good.length}\r\n\r\n"
        checkResponse(head + good)
        for (bad in listOf("SSH-2.0-test", "HTTP/1.1 204 No Content\r\n\r\n", head + good.dropLast(1), head + "x".repeat(good.length))) {
            assertThrows(IOException::class.java) { checkResponse(bad) }
        }
    }

    @Test fun tenAppStreamsLeaveTwoSlotsAndNeverExceedTwelve() {
        val all = BridgeGate()
        val apps = com.bdallnet.vpn.core.DnsttRunner.cellularAppGate()
        repeat(10) { apps.acquire(0); all.acquire(0) }
        assertThrows(IOException::class.java) { apps.acquire(0) }
        repeat(2) { all.acquire(0) }
        assertThrows(IOException::class.java) { all.acquire(0) }
        repeat(12) { all.release() }
        repeat(12) { all.acquire(0) }
    }

    @Test fun bridgeBurstReportsClassesRejectsAtTwelveAndFullyRecovers() {
        val gate = BridgeGate()
        val held = mutableListOf<BridgeGate.Lease>()
        repeat(10) { held += gate.acquireLease(0, "app-tcp") }
        repeat(2) { held += gate.acquireLease(0, "dns") }

        val full = gate.snapshot()
        assertEquals(12, full.active)
        assertEquals(10, full.byClass["app-tcp"])
        assertEquals(2, full.byClass["dns"])
        assertEquals(0, full.byClass["app-udp"] ?: 0)

        val rejected = (1..8).count {
            runCatching { gate.acquireLease(0, "app-tcp") }.isFailure
        }
        assertEquals(8, rejected)
        assertEquals(8L, gate.snapshot().rejected)

        held.forEach { it.release("fixture-drain") }
        val drained = gate.snapshot()
        assertEquals(0, drained.active)
        assertEquals(0L, drained.oldestAgeMs)

        repeat(12) { held += gate.acquireLease(0, "app-tcp") }
        assertEquals(12, gate.snapshot().active)
        held.forEach { it.release("fixture-final-drain") }
        assertEquals(0, gate.snapshot().active)
    }

    @Test fun bridgeBoundedWaiterIsAdmittedAfterReleaseWithoutLeaking() {
        val gate = BridgeGate()
        val held = (1..12).map { gate.acquireLease(0, "app-tcp") }
        val entered = CountDownLatch(1)
        val done = CompletableFuture<Long>()
        val queued = Thread {
            entered.countDown()
            val lease = gate.acquireLease(2_000, "dns")
            done.complete(System.currentTimeMillis() - lease.acquiredAtMs)
            lease.release("queued-test-complete")
        }
        queued.start()
        assertTrue(entered.await(1, TimeUnit.SECONDS))
        val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
        while (gate.snapshot().queued == 0 && System.nanoTime() < until) Thread.yield()
        assertEquals(1, gate.snapshot().queued)
        held.first().release("allow-dns-test")
        done.get(2, TimeUnit.SECONDS)
        held.drop(1).forEach { it.release("fixture-drain") }
        assertEquals(0, gate.snapshot().active)
        assertEquals(0, gate.snapshot().queued)
        assertEquals(0L, gate.snapshot().rejected)
    }

    @Test fun parallelMixedBurstDrainsAllTwelveSlotsWithoutLateRelease() {
        val gate = BridgeGate()
        val start = CountDownLatch(1)
        val finished = CountDownLatch(48)
        val admitted = java.util.concurrent.atomic.AtomicInteger()
        val maxActive = java.util.concurrent.atomic.AtomicInteger()
        val failures = java.util.concurrent.atomic.AtomicInteger()
        val workers = (0 until 48).map { index ->
            Thread {
                try {
                    start.await()
                    val kind = if (index % 6 == 0) "dns" else "app-tcp"
                    val lease = gate.acquireLease(1_500, kind)
                    admitted.incrementAndGet()
                    while (true) {
                        val prior = maxActive.get()
                        val current = gate.snapshot().active
                        if (current <= prior || maxActive.compareAndSet(prior, current)) break
                    }
                    Thread.sleep(8)
                    lease.release("parallel-load-complete")
                } catch (_: Throwable) {
                    failures.incrementAndGet()
                } finally {
                    finished.countDown()
                }
            }.apply { start() }
        }
        start.countDown()
        assertTrue("parallel fixture timed out", finished.await(4, TimeUnit.SECONDS))
        workers.forEach { it.join(100) }
        assertEquals(48, admitted.get())
        assertEquals(0, failures.get())
        assertTrue("must reach concurrency", maxActive.get() > 1)
        assertTrue("must never exceed total gate", maxActive.get() <= 12)
        assertEquals(0, gate.snapshot().active)
        assertEquals(0, gate.snapshot().queued)
        assertEquals(0L, gate.snapshot().rejected)
    }

    @Test fun connectorTcpAdmissionWaitIsIndependentAndCanExceedOperationBudget() {
        val gate = BridgeGate(1)
        val held = gate.acquireLease(0, "app-tcp")
        val loop = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 1, loop).use { server ->
            server.soTimeout = 4_000
            val connector = Socks5Connector("127.0.0.1", server.localPort, 1_000, gate)
            val started = CountDownLatch(1)
            val result = CompletableFuture<Throwable?>()
            val client = Thread {
                started.countDown()
                result.complete(runCatching {
                    connector.openTcp("example.org", 443, 1_000).close()
                }.exceptionOrNull())
            }
            client.start()
            assertTrue(started.await(1, TimeUnit.SECONDS))
            val queuedUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (gate.snapshot().queued == 0 && System.nanoTime() < queuedUntil) Thread.yield()
            assertEquals(1, gate.snapshot().queued)
            Thread.sleep(5_200)
            assertFalse("connect operation begins only after admission", result.isDone)
            held.release("release-after-long-admission")

            server.accept().use { peer ->
                peer.soTimeout = 1_500
                // Leave the SOCKS greeting unanswered; the original 1s
                // operation budget must still apply after the 5.2s queue wait.
                assertTrue(result.get(2, TimeUnit.SECONDS) is SocketTimeoutException)
            }
            connector.close()
            client.join(1_000)
            assertEquals(0, gate.snapshot().active)
            assertEquals(0, gate.snapshot().queued)
        }
    }

    @Test fun connectorCloseCancelsQueuedAdmissionAndReturnsCountsToZero() {
        val gate = BridgeGate(1)
        val held = gate.acquireLease(0, "app-tcp")
        val loop = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 1, loop).use { server ->
            val connector = Socks5Connector("127.0.0.1", server.localPort, 1_000, gate)
            val result = CompletableFuture<Throwable?>()
            val client = Thread {
                result.complete(runCatching { connector.openTcp("example.org", 443).close() }.exceptionOrNull())
            }
            client.start()
            val queuedUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
            while (gate.snapshot().queued == 0 && System.nanoTime() < queuedUntil) Thread.yield()
            assertEquals(1, gate.snapshot().queued)
            connector.close()
            val error = result.get(1, TimeUnit.SECONDS)
            assertTrue(error is IOException)
            assertTrue(error?.message.orEmpty().contains("cancel", ignoreCase = true))
            held.release("disconnect-test-release")
            client.join(1_000)
            assertEquals(0, gate.snapshot().active)
            assertEquals(0, gate.snapshot().queued)
            assertEquals(1L, gate.snapshot().rejected)
        }
    }

    @Test fun interruptedTestClassWaiterLeavesNoQueueEntryOrLease() {
        val gate = BridgeGate(10, 8_000)
        val held = (1..10).map { gate.acquireLease(0, "test") }
        val result = CompletableFuture<Throwable?>()
        val waiter = Thread {
            result.complete(runCatching { gate.acquire(8_000) }.exceptionOrNull())
        }
        waiter.start()
        val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
        while (gate.snapshot().queued == 0 && System.nanoTime() < until) Thread.yield()
        assertEquals(1, gate.snapshot().queued)
        waiter.interrupt()
        val error = result.get(1, TimeUnit.SECONDS)
        assertTrue(error is IOException)
        held.forEach { it.release("interrupt-test-drain") }
        waiter.join(1_000)
        assertEquals(0, gate.snapshot().active)
        assertEquals(0, gate.snapshot().queued)
    }

    @Test fun testLeaseTracksBytesAndLastProgressForReleaseDiagnostics() {
        val gate = BridgeGate(1)
        val lease = gate.acquireTestLease()
        lease.recordBytesUp(123)
        lease.recordBytesDown(456)
        val detail = lease.streamSnapshot()
        assertEquals("test", detail.trafficClass)
        assertEquals(123L, detail.bytesUp)
        assertEquals(456L, detail.bytesDown)
        assertTrue(detail.lastProgressAgeMs < 1_000L)
        lease.release("diagnostic-test")
        val snapshot = gate.snapshot()
        assertEquals(0, snapshot.active)
        assertEquals(0, snapshot.queued)
    }

    @Test fun forwardedDnsKeepsDnsClassDuringTcpAdmission() {
        val gate = BridgeGate(1)
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3_000
            Socks5Connector("127.0.0.1", server.localPort, 3_000, gate).use { connector ->
                val client = Thread {
                    runCatching { connector.openTcp("example.org", 443, 3_000, dns = true).close() }
                }
                client.start()
                server.accept().use {
                    assertEquals(mapOf("dns" to 1), gate.snapshot().byClass)
                }
                client.join(4_000)
                assertFalse(client.isAlive)
                assertEquals(0, gate.snapshot().active)
            }
        }
    }

    @Test fun successiveWaitersCanEvictPreviouslyUnselectedAppTcpHolder() {
        val gate = BridgeGate(3)
        val oldest = gate.acquireTestLease(0)
        val tcp = gate.acquireLease(0, "app-tcp")
        val dns = gate.acquireLease(0, "dns")
        val closed = java.util.concurrent.ConcurrentLinkedQueue<String>()
        for (lease in listOf(oldest, tcp, dns)) lease.onStallClose {
            closed.add(lease.trafficClass)
            lease.release("fixture-close")
        }
        Thread.sleep(50)
        tcp.recordBytesUp(1)
        Thread.sleep(3_050)
        assertTrue(closed.isEmpty())
        val first = gate.acquireLease(1_000, "app-tcp")
        assertEquals(listOf("test"), closed.toList())
        val second = gate.acquireLease(1_000, "app-tcp")
        assertEquals(listOf("test", "app-tcp"), closed.toList())
        assertEquals(0L, gate.snapshot().rejected)
        listOf(first, second, dns).forEach { it.release("fixture-drain") }
        assertEquals(0, gate.snapshot().active)
    }

    @Test fun stalledEvictionRequiresWaiterAndPreservesRecentAndDnsStreams() {
        val gate = BridgeGate(3)
        val stale = gate.acquireLease(0, "app-tcp")
        val recent = gate.acquireLease(0, "app-tcp")
        val dns = gate.acquireLease(0, "dns")
        val staleClosed = java.util.concurrent.atomic.AtomicBoolean(false)
        val recentClosed = java.util.concurrent.atomic.AtomicBoolean(false)
        val dnsClosed = java.util.concurrent.atomic.AtomicBoolean(false)
        stale.onStallClose { staleClosed.set(true); stale.release("stall-close-test") }
        recent.onStallClose { recentClosed.set(true); recent.release("unexpected-recent-close") }
        dns.onStallClose { dnsClosed.set(true); dns.release("unexpected-dns-close") }

        Thread.sleep(3_050)
        assertFalse("empty queue must not close a stale stream", staleClosed.get())
        recent.recordBytesDown(1)
        val admitted = CompletableFuture<BridgeGate.Lease>()
        val waiter = Thread {
            runCatching { gate.acquireLease(2_000, "test") }
                .onSuccess { admitted.complete(it) }
                .onFailure { admitted.completeExceptionally(it) }
        }
        waiter.start()
        val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
        while (gate.snapshot().queued == 0 && System.nanoTime() < until) Thread.yield()
        assertEquals(1, gate.snapshot().queued)
        val queuedLease = admitted.get(2, TimeUnit.SECONDS)
        assertTrue("stalled stream should close for a queued waiter", staleClosed.get())
        assertFalse("stream with recent byte progress must stay open", recentClosed.get())
        assertFalse("DNS-class stream must stay open", dnsClosed.get())
        assertEquals(1, gate.snapshot().byClass["dns"])
        queuedLease.release("waiter-test-complete")
        recent.release("fixture-drain")
        dns.release("fixture-drain")
        waiter.join(1_000)
        assertEquals(0, gate.snapshot().active)
        assertEquals(0, gate.snapshot().queued)
    }

    @Test fun pairedFourVsEightSecondAdmissionBurst() {
        data class Burst(
            val admitted: Int,
            val rejected: Int,
            val medianWaitMs: Long,
            val peakActive: Int,
            val peakQueued: Int,
            val after: BridgeGate.Snapshot
        )

        fun runBurst(waitMs: Long): Burst {
            val gate = BridgeGate(10, waitMs)
            val held = (1..10).map { gate.acquireLease(0, "test") }
            val start = CountDownLatch(1)
            val queued = CountDownLatch(22)
            val waits = java.util.Collections.synchronizedList(mutableListOf<Long>())
            val admitted = java.util.concurrent.atomic.AtomicInteger()
            val rejected = java.util.concurrent.atomic.AtomicInteger()
            val peakQueued = java.util.concurrent.atomic.AtomicInteger()
            val pool = java.util.concurrent.Executors.newFixedThreadPool(22)
            val tasks = (1..22).map { index ->
                CompletableFuture.runAsync({
                    start.await()
                    val before = gate.snapshot()
                    peakQueued.updateAndGet { maxOf(it, before.queued) }
                    queued.countDown()
                    val began = System.nanoTime()
                    try {
                        val lease = gate.acquireLease(
                            admissionWaitMs = waitMs,
                            trafficClass = "test",
                            maxAdmissionWaitMs = waitMs
                        )
                        waits += TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began)
                        admitted.incrementAndGet()
                        lease.release("paired-burst-release")
                    } catch (_: IOException) {
                        waits += TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began)
                        rejected.incrementAndGet()
                    }
                }, pool)
            }
            start.countDown()
            val peakActive = try {
                assertTrue("all 22 waiters should start", queued.await(2, TimeUnit.SECONDS))
                val untilQueued = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
                while (gate.snapshot().queued < 22 && System.nanoTime() < untilQueued) {
                    peakQueued.updateAndGet { maxOf(it, gate.snapshot().queued) }
                    Thread.yield()
                }
                peakQueued.updateAndGet { maxOf(it, gate.snapshot().queued) }
                Thread.sleep(5_200)
                gate.snapshot().active
            } finally {
                held.forEach { it.release("paired-burst-free-slots") }
            }
            CompletableFuture.allOf(*tasks.toTypedArray()).get(10, TimeUnit.SECONDS)
            pool.shutdown()
            assertTrue("burst executor should terminate", pool.awaitTermination(2, TimeUnit.SECONDS))
            val sorted = waits.sorted()
            val median = (sorted[(sorted.size - 1) / 2] + sorted[sorted.size / 2]) / 2
            return Burst(admitted.get(), rejected.get(), median, peakActive, peakQueued.get(), gate.snapshot())
        }

        val baseline = runBurst(4_000)
        val extended = runBurst(8_000)
        println(
            "BRIDGE_BURST baseline4s admitted=${baseline.admitted} rejected=${baseline.rejected} " +
                "medianWaitMs=${baseline.medianWaitMs} peakActive=${baseline.peakActive} " +
                "peakQueued=${baseline.peakQueued} finalActive=${baseline.after.active} finalQueued=${baseline.after.queued}"
        )
        println(
            "BRIDGE_BURST connector8s admitted=${extended.admitted} rejected=${extended.rejected} " +
                "medianWaitMs=${extended.medianWaitMs} peakActive=${extended.peakActive} " +
                "peakQueued=${extended.peakQueued} finalActive=${extended.after.active} finalQueued=${extended.after.queued}"
        )
        assertEquals(0, baseline.admitted)
        assertEquals(22, baseline.rejected)
        assertEquals(22, baseline.peakQueued)
        assertEquals(10, baseline.peakActive)
        assertEquals(0, baseline.after.active)
        assertEquals(0, baseline.after.queued)
        assertEquals(22, extended.admitted)
        assertEquals(0, extended.rejected)
        assertEquals(22, extended.peakQueued)
        assertEquals(10, extended.peakActive)
        assertTrue("waiters should be held for the fixture delay", extended.medianWaitMs >= 5_000L)
        assertEquals(0, extended.after.active)
        assertEquals(0, extended.after.queued)
    }

    @Test fun closeUnblocksUdpAndRestoresExactlyOneSlot() {
        val loop = InetAddress.getByName("127.0.0.1")
        val gate = BridgeGate(1)
        ServerSocket(0, 1, loop).use { server -> DatagramSocket(0, loop).use { udp ->
            server.soTimeout = 3000; udp.soTimeout = 3000
            val client = Socks5Connector("127.0.0.1", server.localPort, 3000, gate)
            val task = CompletableFuture.supplyAsync {
                runCatching { client.queryUdp("1.1.1.1", 53, ByteArray(20), 15000) }.exceptionOrNull()
            }
            try {
                server.accept().use { socket ->
                    socket.soTimeout = 3000
                    val input = DataInputStream(socket.getInputStream())
                    input.readFully(ByteArray(3)); socket.getOutputStream().write(byteArrayOf(5,0))
                    input.readFully(ByteArray(10))
                    socket.getOutputStream().write(byteArrayOf(5,0,0,1,127,0,0,1,(udp.localPort shr 8).toByte(),udp.localPort.toByte()))
                    udp.receive(DatagramPacket(ByteArray(100),100))
                    client.close(); client.close()
                    assertTrue(task.get(2, TimeUnit.SECONDS) is IOException)
                    assertEquals(-1, input.read())
                    gate.acquire(0)
                    assertThrows(IOException::class.java) { gate.acquire(0) }
                    assertThrows(IOException::class.java) { client.openTcp("localhost", 80) }
                }
            } finally { client.close() }
        } }
    }

    @Test fun tcpWinsWhenUdpIsSilent() {
        val forwarder = DnsForwarder(opener = { _, port, _ ->
            assertEquals(53, port)
            val sent = ByteArrayOutputStream()
            val reply = object : InputStream() {
                val bytes by lazy {
                    val q = sent.toByteArray().drop(2).toByteArray()
                    q[2] = 0x81.toByte(); q[3] = 0x80.toByte(); q[7] = 1
                    val answer = q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)
                    ByteArrayInputStream(byteArrayOf(0,answer.size.toByte()) + answer)
                }
                override fun read() = bytes.read()
            }
            Duplex(reply, sent) {}
        }, log = {}, timeoutMs = 2500, slowDnsUdpMode = true, cellularHc = true,
            cacheScope = "cell-test", udpQuery = { _,_,_,_ -> Thread.sleep(3000); throw SocketTimeoutException() })
        try {
            val answer = forwarder.probe("1.1.1.1")
            assertTrue(answer.detail, answer.ok)
            assertEquals("TCP", answer.protocol)
        } finally { forwarder.close() }
    }
}
