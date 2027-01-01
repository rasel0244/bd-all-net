package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.core.DnsttRunner.BridgeGate
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.Socks5Connector
import java.io.*
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class DnsRecoveryTest {
    private val scope = "recovery-${java.util.UUID.randomUUID()}"
    private val gate = BridgeGate(1)
    private val opens = CopyOnWriteArrayList<String>()
    private val errors = AtomicInteger()
    private enum class Reply { EOF, PARTIAL, SILENT, ANSWER, SERVFAIL }

    private fun forward(cellular: Boolean = true, reply: (String, Int) -> Reply) = DnsForwarder(
        opener = { host, _, _ ->
            if (gate.snapshot().active != 0) errors.incrementAndGet()
            val lease = gate.acquireLease(0)
            opens += host
            val mode = reply(host, opens.count { it == host })
            val sent = ByteArrayOutputStream()
            val closed = CountDownLatch(1)
            val input = object : InputStream() {
                val bytes by lazy {
                    val q = sent.toByteArray().copyOfRange(2, sent.size())
                    val a = q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)
                    a[2] = 0x81.toByte(); a[7] = 1
                    if (mode == Reply.SERVFAIL) a[3] = 2
                    ByteArrayInputStream(when (mode) {
                        Reply.EOF -> byteArrayOf()
                        Reply.PARTIAL -> byteArrayOf(0, 24, 0)
                        else -> byteArrayOf(0, a.size.toByte()) + a
                    })
                }
                override fun read(): Int {
                    if (mode == Reply.SILENT) { closed.await(5, TimeUnit.SECONDS); return -1 }
                    return bytes.read()
                }
            }
            Duplex(input, sent) { lease.release("test stream closed"); closed.countDown() }
        }, log = {}, timeoutMs = 28000, slowDnsUdpMode = true, cellularHc = cellular,
        cacheScope = scope, udpQuery = { _, _, _, _ -> throw IOException("UDP unavailable") }
    )

    private fun drained() {
        assertEquals(0, gate.snapshot().active)
        assertEquals(0, gate.snapshot().queued)
        assertEquals(0L, gate.snapshot().rejected)
        assertEquals(0, errors.get())
    }

    private fun seed() {
        val dns = forward { _, _ -> Reply.ANSWER }
        try { assertTrue(dns.probe("1.1.1.1", timeoutMs = 2500).ok) } finally { dns.close() }
        drained()
        opens.clear()
    }

    @Test fun eofAndTruncationRetryFreshBeforeOtherResolvers() {
        for (cellular in listOf(true, false)) {
            opens.clear()
            val dns = forward(cellular) { _, n -> when {
                n > 1 -> Reply.ANSWER
                cellular -> Reply.EOF
                else -> Reply.PARTIAL
            } }
            try {
                val answer = dns.probe("1.1.1.1", timeoutMs = 3000)
                assertTrue(answer.detail, answer.ok)
                assertEquals("TCP", answer.protocol)
                assertEquals(listOf("1.1.1.1", "1.1.1.1"), opens)
            } finally { dns.close() }
            drained()
        }
    }

    @Test fun timeoutReleasesLeaseBeforeReplacement() {
        seed()
        val dns = forward { _, n -> if (n == 1) Reply.SILENT else Reply.ANSWER }
        try {
            val answer = requireNotNull(dns.probeCachedSelection(2500))
            assertTrue(answer.detail, answer.ok)
            assertEquals(listOf("1.1.1.1", "1.1.1.1"), opens)
        } finally { dns.close() }
        drained()
    }

    @Test fun handshakeTimeoutDoesNotOverlapBridgeLeases() {
        seed()
        java.net.ServerSocket(0, 2, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3000
            Socks5Connector("127.0.0.1", server.localPort, 3000, gate).use { connector ->
                val dns = DnsForwarder(opener = connector::openTcp, log = {}, timeoutMs = 28000,
                    slowDnsUdpMode = true, cellularHc = true, cacheScope = scope,
                    udpQuery = { _, _, _, _ -> error("unexpected UDP") })
                try {
                    val proof = CompletableFuture.supplyAsync { dns.probeCachedSelection(2500) }
                    server.accept().use { first ->
                        first.soTimeout = 2000
                        val stream = DataInputStream(first.getInputStream())
                        stream.readFully(ByteArray(3))
                        assertEquals(-1, stream.read())
                    }
                    server.accept().use { second ->
                        second.soTimeout = 2000
                        val stream = DataInputStream(second.getInputStream())
                        stream.readFully(ByteArray(3))
                        assertEquals(1, gate.snapshot().active)
                        assertEquals(0, gate.snapshot().queued)
                    }
                    val result = requireNotNull(proof.get(2, TimeUnit.SECONDS))
                    assertFalse(result.ok)
                    assertEquals("1.1.1.1", result.exhaustedTcp)
                } finally { dns.close() }
            }
        }
        drained()
    }

    @Test fun unusableFreshResponseMovesToUdpAtSameAddress() {
        seed()
        val next = DnsForwarder(opener = { _, _, _ -> error("unexpected TCP") }, log = {},
            timeoutMs = 28000, slowDnsUdpMode = true, cellularHc = true, cacheScope = scope,
            udpQuery = { _, _, q, _ ->
                (q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)).also {
                    it[2] = 0x81.toByte(); it[7] = 1
                }
            })
        var cached = true
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val answer = PreTunDns(CancellationSignal(), connector) {
                if (cached) forward { _, n -> if (n == 1) Reply.EOF else Reply.SERVFAIL } else next
            }.verify(3000, {
                assertEquals("1.1.1.1", requireNotNull(it).exhaustedTcp)
                cached = false
            }) { it.probe("1.1.1.1", timeoutMs = 3000) }
            assertTrue(answer.detail, answer.ok)
            assertEquals("UDP", answer.protocol)
            assertEquals("1.1.1.1", answer.resolver)
            assertEquals(2, opens.size)
        }
        drained()
    }

    @Test fun preTunFailureMovesToAnotherTcpResolverAndOnlyCachesAnswer() {
        seed()
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val answer = PreTunDns(CancellationSignal(), connector) {
                forward { host, _ -> if (host == "1.1.1.1") Reply.EOF else Reply.ANSWER }
            }.verify(3000, { assertFalse(requireNotNull(it).ok) }) { it.probe("1.1.1.1", timeoutMs = 3500) }
            assertTrue(answer.detail, answer.ok)
            assertEquals("8.8.8.8", answer.resolver)
            assertEquals(listOf("1.1.1.1", "1.1.1.1", "8.8.8.8"), opens)
        }
        val live = forward { _, _ -> Reply.ANSWER }
        try { assertEquals("8.8.8.8", live.probeCachedSelection(2500)?.resolver) } finally { live.close() }
        assertEquals("8.8.8.8", opens.last())
        drained()
    }

    @Test fun activeFailureDoesNotRepeatExhaustedCandidateAfterReadLock() {
        val dns = forward { host, n -> if (host == "1.1.1.1" && n > 1) Reply.EOF else Reply.ANSWER }
        try {
            assertTrue(dns.probe("1.1.1.1", timeoutMs = 3000).ok)
            val answer = dns.probe("1.1.1.1", "another.example", 3000)
            assertTrue(answer.detail, answer.ok)
            assertEquals("8.8.8.8", answer.resolver)
            assertEquals(3, opens.count { it == "1.1.1.1" })
        } finally { dns.close() }
        drained()
    }

    @Test fun allFailuresAreBoundedAndNotCached() {
        val dns = forward { host, _ -> if (host == "8.8.8.8") Reply.SERVFAIL else Reply.EOF }
        try {
            val started = System.nanoTime()
            assertFalse(dns.probe("1.1.1.1", timeoutMs = 3000).ok)
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 3800)
            assertEquals(2, opens.count { it == "1.1.1.1" })
            assertEquals(1, opens.count { it == "8.8.8.8" })
            assertTrue(opens.groupingBy { it }.eachCount().values.all { it <= 2 })
        } finally { dns.close() }
        val fresh = forward { _, _ -> Reply.ANSWER }
        try { assertNull(fresh.probeCachedSelection(2500)) } finally { fresh.close() }
        drained()
    }

    @Test fun disconnectDuringFreshRetryStopsDiscovery() {
        val retry = CountDownLatch(1)
        val dns = forward { _, n -> if (n == 1) Reply.EOF else Reply.SILENT.also { retry.countDown() } }
        val task = CompletableFuture.supplyAsync { dns.probe("1.1.1.1", timeoutMs = 8000) }
        try { assertTrue(retry.await(2, TimeUnit.SECONDS)) } finally { dns.close() }
        assertFalse(task.get(2, TimeUnit.SECONDS).ok)
        assertEquals(2, opens.size)
        drained()
    }
}
