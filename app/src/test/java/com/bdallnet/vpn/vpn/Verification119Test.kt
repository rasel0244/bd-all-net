package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.core.DnsttRunner.BridgeGate
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.Socks5Connector
import java.net.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class Verification119Test {
    @Test fun emptyFastReplyCannotBeatWorkingResolver() {
        val count = java.util.concurrent.atomic.AtomicInteger()
        val f = DnsForwarder(opener = { _,_,_ -> error("no TCP") }, log = {},
            timeoutMs = 3000, slowDnsUdpMode = true, cellularHc = true,
            cacheScope = "sim-empty-first", udpQuery = { _,_,q,_ ->
                val reply = q.clone().also { it[2] = 0x81.toByte() }
                if (count.incrementAndGet() == 1) reply else {
                    reply[7] = 1
                    reply + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)
                }
            })
        try {
            val result = f.probe("1.1.1.1")
            assertTrue(result.detail, result.ok)
            assertTrue(count.get() >= 2)
        } finally { f.close() }
    }

    @Test fun wifiProbeNeedsMatchingCompleteAddress() {
        for (kind in listOf("valid", "wrong", "short", "truncated")) {
            val f = DnsForwarder(opener = { _,_,_ -> error("no TCP") }, log = {},
                timeoutMs = 2500, slowDnsUdpMode = true, cacheScope = "wifi-$kind",
                udpQuery = { _,_,q,_ ->
                    val a = q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)
                    a[2] = 0x81.toByte(); a[7] = 1
                    when (kind) {
                        "wrong" -> a[13] = 'x'.code.toByte()
                        "truncated" -> a[2] = 0x83.toByte()
                    }
                    if (kind == "short") a.copyOf(a.size - 1) else a
                })
            try { assertEquals(kind, kind == "valid", f.probe("1.1.1.1").ok) }
            finally { f.close() }
        }
    }

    private val scope = "pre-tun-${System.nanoTime()}"
    private val loop = InetAddress.getByName("127.0.0.1")
    private fun answer(q: ByteArray) = (q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)).also {
        it[2] = 0x81.toByte(); it[7] = 1
    }

    private fun udp(exchange: (String, Int, ByteArray, Int) -> ByteArray) = DnsForwarder(
        opener = { _, _, _ -> error("unexpected TCP") }, log = {}, timeoutMs = 28000,
        slowDnsUdpMode = true, cacheScope = scope, udpQuery = exchange)

    private fun seedUdp(): String {
        val seed = udp { _, _, q, _ -> answer(q) }
        try {
            val result = seed.probe("1.1.1.1", timeoutMs = 2500)
            assertTrue(result.detail, result.ok)
            return result.resolver
        } finally { seed.close() }
    }

    @Test fun cachedUdpIsVerifiedOnceAndOnlySelectionSurvives() {
        val resolver = seedUdp()
        val calls = mutableListOf<String>()
        val f = udp { host, port, q, timeout ->
            calls += "$host:$port/$timeout"
            answer(q)
        }
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val proof = PreTunDns(CancellationSignal(), connector) { f }.verify(2500, {
                assertTrue(requireNotNull(it).ok)
                assertFalse(f.hasActiveInnerResolver())
            }) { error("duplicate discovery") }
            assertEquals("UDP $resolver", "${proof.protocol} ${proof.resolver}")
            assertEquals(listOf("$resolver:53/1500"), calls)
            assertFalse(f.probe("1.1.1.1").ok)
            val live = udp { host, _, q, _ -> calls += host; answer(q) }
            try {
                assertFalse(live.hasActiveInnerResolver())
                assertTrue(live.probe("1.1.1.1").ok)
                assertEquals(listOf("$resolver:53/1500", resolver), calls)
            } finally { live.close() }
        }
    }

    @Test fun noCacheSkipsNetworkAndRunsPreTunDiscovery() = checkFallback(false)
    @Test fun cachedServfailLeavesWinnerForNormalPreTunRetry() = checkFallback(true)

    @Test fun disconnectAfterPositiveAnswerDiscardsResultBeforeTun() {
        seedUdp()
        val token = CancellationSignal()
        val pre = udp { _, _, q, _ -> answer(q) }
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val error = runCatching {
                PreTunDns(token, connector) { pre }.verify(2500, {
                    assertTrue(requireNotNull(it).ok)
                    assertFalse(pre.hasActiveInnerResolver())
                    token.cancel()
                }) { error("cancelled before discovery") }
            }.exceptionOrNull()
            assertTrue(error is ConnectionCancelledException)
        }
    }

    @Test fun missingCacheAndUnresolvedDiscoveryCannotPass() {
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val probes = mutableListOf<DnsForwarder>()
            val result = PreTunDns(CancellationSignal(), connector) {
                udp { _, _, q, _ -> answer(q).also { it[3] = 2 } }.also { probes += it }
            }.verify(2500, { assertNull(it) }) { it.probe("1.1.1.1", timeoutMs = 2500) }
            assertFalse(result.ok)
            assertEquals(2, probes.size)
            probes.forEach { assertEquals("DNS forwarder is closed", it.probe("1.1.1.1").detail) }
        }
    }

    @Test fun discoveryWinnerClosesLosingSocksHandshakeBeforeReturning() {
        val gate = BridgeGate(2)
        ServerSocket(0, 2, loop).use { server ->
            server.soTimeout = 3000
            Socks5Connector("127.0.0.1", server.localPort, 3000, gate).use { connector ->
                val greeted = java.util.concurrent.CountDownLatch(1)
                val task = CompletableFuture.supplyAsync {
                    PreTunDns(CancellationSignal(), connector) { transport ->
                        DnsForwarder(opener = transport::openTcp, log = {}, timeoutMs = 28000,
                            slowDnsUdpMode = true, cellularHc = true, cacheScope = scope,
                            udpQuery = { _, _, q, _ ->
                                check(greeted.await(2, TimeUnit.SECONDS))
                                answer(q)
                            })
                    }.verify(8000, { assertNull(it) }) { it.probe("1.1.1.1", timeoutMs = 8000) }
                }
                server.accept().use { peer ->
                    peer.soTimeout = 2000
                    DataInputStream(peer.getInputStream()).readFully(ByteArray(3))
                    assertEquals(1, gate.snapshot().active)
                    greeted.countDown()
                    val result = task.get(3, TimeUnit.SECONDS)
                    assertTrue(result.detail, result.ok)
                    assertEquals("UDP", result.protocol)
                    assertEquals(0, gate.snapshot().active)
                    assertEquals(0, gate.snapshot().queued)
                    assertEquals(-1, peer.getInputStream().read())
                }
            }
        }
    }

    private fun checkFallback(cached: Boolean) {
        val resolver = if (cached) seedUdp() else null
        val calls = java.util.Collections.synchronizedList(mutableListOf<String>())
        val pre = udp { host, _, q, _ -> calls += host; answer(q).also { it[3] = 2 } }
        Socks5Connector("127.0.0.1", 0).use { connector ->
            val fallback = udp { host, _, q, _ -> calls += host; answer(q) }
            val probes = listOf(pre, fallback).iterator()
            val result = PreTunDns(CancellationSignal(), connector) { probes.next() }.verify(2500, {
                if (cached) assertFalse(requireNotNull(it).ok) else assertNull(it)
                assertEquals(listOfNotNull(resolver), calls)
                assertFalse(pre.hasActiveInnerResolver())
                calls.clear()
            }) { it.probe("1.1.1.1", timeoutMs = 2500) }
            assertTrue(result.ok)
            assertTrue(calls.isNotEmpty())
            if (cached) assertEquals(listOf(resolver), calls)
            assertFalse(fallback.hasActiveInnerResolver())
            assertFalse(fallback.probe("1.1.1.1").ok)
        }
    }

    @Test fun disconnectDuringCachedUdpClosesSocksAndReleasesLease() {
        seedUdp()
        val token = CancellationSignal()
        val gate = BridgeGate(1)
        ServerSocket(0, 1, loop).use { server ->
            server.soTimeout = 3000
            Socks5Connector("127.0.0.1", server.localPort, 3000, gate).use { connector ->
                lateinit var pre: DnsForwarder
                val task = CompletableFuture.supplyAsync {
                    runCatching {
                        PreTunDns(token, connector) { udp(it::queryUdp).also { f -> pre = f } }
                            .verify(8000, {}) { error("cancelled discovery") }
                    }.exceptionOrNull()
                }
                server.accept().use { peer ->
                    peer.soTimeout = 1500
                    DataInputStream(peer.getInputStream()).readFully(ByteArray(3))
                    assertEquals(1, gate.snapshot().active)
                    token.cancel()
                    assertTrue(task.get(1, TimeUnit.SECONDS) is ConnectionCancelledException)
                    assertEquals(-1, peer.getInputStream().read())
                    assertEquals(0, gate.snapshot().active)
                    assertEquals(0, gate.snapshot().queued)
                    assertFalse(pre.hasActiveInnerResolver())
                }
            }
        }
    }

    @Test fun disconnectWhileDiscoveryIsQueuedReleasesOnlyItsOwnWaiters() {
        val gate = BridgeGate(1)
        val holder = gate.acquireTestLease()
        val token = CancellationSignal()
        try {
            Socks5Connector("127.0.0.1", 0, 3000, gate).use { connector ->
                val task = CompletableFuture.supplyAsync {
                    runCatching {
                        PreTunDns(token, connector) { udp(it::queryUdp) }
                            .verify(8000, { assertNull(it) }) { it.probe("1.1.1.1") }
                    }.exceptionOrNull()
                }
                val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
                while (gate.snapshot().queued == 0 && System.nanoTime() < until) Thread.yield()
                assertTrue(gate.snapshot().queued > 0)
                token.cancel()
                assertTrue(task.get(2, TimeUnit.SECONDS) is ConnectionCancelledException)
                assertEquals(0, gate.snapshot().queued)
                assertEquals(1, gate.snapshot().active)
            }
        } finally { holder.release("test done") }
        assertEquals(0, gate.snapshot().active)
    }

    @Test fun cachedCellularTcpClosesAndReleasesSlotBeforeFreshAppStream() {
        ServerSocket(0, 2, loop).use { server ->
            server.soTimeout = 4000
            fun tcp() = DnsForwarder(opener = { _, _, _ ->
                val socket = Socket(loop, server.localPort)
                Duplex(socket.getInputStream(), socket.getOutputStream()) { socket.close() }
            }, log = {}, timeoutMs = 8000, slowDnsUdpMode = true, cellularHc = true,
                cacheScope = scope, udpQuery = { _, _, _, _ -> error("UDP unavailable") })
            fun reply(peer: Socket) {
                val input = DataInputStream(peer.getInputStream())
                val q = ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
                val a = answer(q)
                DataOutputStream(peer.getOutputStream()).apply { writeShort(a.size); write(a); flush() }
            }
            val seed = tcp()
            try {
                val task = CompletableFuture.supplyAsync { seed.probe("1.1.1.1") }
                server.accept().use { peer ->
                    peer.soTimeout = 3000
                    reply(peer)
                    assertEquals("TCP", task.get(3, TimeUnit.SECONDS).protocol)
                }
            } finally { seed.close() }
            fun acceptTcp(peer: Socket): String {
                peer.soTimeout = 3000
                val input = DataInputStream(peer.getInputStream())
                val output = peer.getOutputStream()
                input.readFully(ByteArray(3))
                output.write(byteArrayOf(5, 0))
                val header = ByteArray(5).also { input.readFully(it) }
                assertEquals(1, header[1].toInt())
                val host = ByteArray(header[4].toInt()).also { input.readFully(it) }
                assertEquals(53, input.readUnsignedShort())
                output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 53))
                return String(host, Charsets.US_ASCII)
            }
            val gate = BridgeGate(1)
            Socks5Connector("127.0.0.1", server.localPort, 3000, gate).use { connector ->
                fun forward(open: (String, Int, Int) -> Duplex) = DnsForwarder(
                    opener = open, log = {}, timeoutMs = 28000, slowDnsUdpMode = true,
                    cellularHc = true, cacheScope = scope, udpQuery = { _, _, _, _ -> error("unexpected UDP") })
                lateinit var pre: DnsForwarder
                val task = CompletableFuture.supplyAsync {
                    PreTunDns(CancellationSignal(), connector) { forward(it::openTcp).also { f -> pre = f } }
                        .verify(8000, { assertTrue(requireNotNull(it).ok) }) { error("unexpected discovery") }
                }
                val resolver = server.accept().use { peer ->
                    val host = acceptTcp(peer)
                    assertEquals(1, gate.snapshot().active)
                    reply(peer)
                    val proof = task.get(3, TimeUnit.SECONDS)
                    assertTrue(proof.ok)
                    assertEquals("TCP $host", "${proof.protocol} ${proof.resolver}")
                    assertFalse(pre.hasActiveInnerResolver())
                    assertEquals(0, gate.snapshot().active)
                    assertEquals(0, gate.snapshot().queued)
                    assertEquals(-1, peer.getInputStream().read())
                    host
                }
                val live = forward(connector::openTcp)
                try {
                    assertNotSame(pre, live)
                    assertFalse(live.hasActiveInnerResolver())
                    val next = CompletableFuture.supplyAsync { live.probe("1.1.1.1", "www.google.com") }
                    server.accept().use { peer ->
                        assertEquals(resolver, acceptTcp(peer))
                        reply(peer)
                        assertTrue(next.get(3, TimeUnit.SECONDS).ok)
                        assertEquals(1, gate.snapshot().active)
                        live.close()
                        assertEquals(-1, peer.getInputStream().read())
                    }
                } finally { live.close() }
                assertEquals(0, gate.snapshot().active)
                assertEquals(0, gate.snapshot().queued)
            }
        }
    }

    @Test fun fragmentedGreetingCannotRestartSocksTimeout() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3000
            Socks5Connector("127.0.0.1", server.localPort, 1000).use { client ->
                val task = CompletableFuture.supplyAsync {
                    runCatching { client.openTcp("example.org", 443, 600).close() }.exceptionOrNull()
                }
                server.accept().use { peer ->
                    peer.soTimeout = 2000
                    DataInputStream(peer.getInputStream()).readFully(ByteArray(3))
                    Thread.sleep(350)
                    peer.getOutputStream().write(5)
                    assertTrue(task.get(500, java.util.concurrent.TimeUnit.MILLISECONDS) is SocketTimeoutException)
                }
            }
        }
    }
}
