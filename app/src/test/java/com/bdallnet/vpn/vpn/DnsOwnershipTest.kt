package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.Socks5Connector
import com.bdallnet.vpn.core.DnsttRunner.BridgeGate
import java.io.*
import java.net.*
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class DnsOwnershipTest {
    private val loop = InetAddress.getByName("127.0.0.1")
    private fun query(id: Int) = byteArrayOf(0,id.toByte(),1,0,0,1,0,0,0,0,0,0,
        1,(97+id).toByte(),3,99,111,109,0,0,1,0,1)
    private fun answer(q: ByteArray) = (q + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)).also {
        it[2] = 0x81.toByte(); it[7] = 1
    }

    @Test fun winnerAndParallelAppQueriesShareStreamEvenWhenOneWaiterCancels() {
        ServerSocket(0, 2, loop).use { server ->
            server.soTimeout = 4000
            val opens = AtomicInteger()
            val f = DnsForwarder(opener = { _,_,_ ->
                opens.incrementAndGet()
                val s = Socket(loop, server.localPort)
                Duplex(s.getInputStream(), s.getOutputStream()) { s.close() }
            }, log = {}, timeoutMs = 5000, slowDnsUdpMode = true, cellularHc = true,
                cacheScope = "pipeline", udpQuery = { _,_,_,_ -> Thread.sleep(5000); error("UDP silent") })
            try {
                val probe = CompletableFuture.supplyAsync { f.probe("1.1.1.1") }
                server.accept().use { s ->
                    s.soTimeout = 3500
                    val input = DataInputStream(s.getInputStream()); val out = DataOutputStream(s.getOutputStream())
                    fun receive() = ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
                    fun reply(q: ByteArray) { val a = answer(q); out.writeShort(a.size); out.write(a); out.flush() }
                    reply(receive()); assertTrue(probe.get(3,TimeUnit.SECONDS).ok)
                    val cancelled = Thread { f.probe("1.1.1.1", "timeout.example", 4000) }
                    cancelled.start(); val late = receive()
                    val replies = LinkedBlockingQueue<ByteArray>()
                    for (i in 1..3) f.handleQuery("1.1.1.1",query(i)) { replies.add(it) }
                    val pending = List(3) { receive() }
                    cancelled.interrupt(); cancelled.join(1000); assertFalse(cancelled.isAlive)
                    reply(late); pending.reversed().forEach { reply(it) }
                    val ids = mutableSetOf<Int>()
                    repeat(3) {
                        val a = requireNotNull(replies.poll(2,TimeUnit.SECONDS)); val id = a[1].toInt()
                        assertArrayEquals(answer(query(id)), a); ids.add(id)
                    }
                    assertEquals(setOf(1,2,3), ids); assertEquals(1, opens.get())
                    f.close(); f.close(); assertEquals(-1,input.read())
                }
            } finally { f.close() }
        }
    }

    @Test fun udpAcceptsDelayedDomainReplyOnlyFromNegotiatedRelayAndDnsPort() {
        ServerSocket(0,1,loop).use { server -> DatagramSocket(0,loop).use { relay ->
            server.soTimeout = 3000; relay.soTimeout = 3000
            val gate = BridgeGate(1)
            Socks5Connector("127.0.0.1", server.localPort, 3000, gate).use { client ->
                val q = query(1)
                val result = CompletableFuture.supplyAsync { client.queryUdp("1.1.1.1",53,q,3000) }
                server.accept().use { s ->
                    s.soTimeout = 3000
                    val input = DataInputStream(s.getInputStream()); val out = s.getOutputStream()
                    input.readFully(ByteArray(3)); out.write(byteArrayOf(5,0))
                    input.readFully(ByteArray(10)); out.write(byteArrayOf(5,0,0,1,0,0,0,0,
                        (relay.localPort shr 8).toByte(),relay.localPort.toByte()))
                    val packet = DatagramPacket(ByteArray(512),512); relay.receive(packet)
                    val head = byteArrayOf(0,0,0,3,7) + "1.1.1.1".toByteArray() + byteArrayOf(0,53)
                    fun send(sock: DatagramSocket, bytes: ByteArray) = sock.send(DatagramPacket(bytes,bytes.size,packet.socketAddress))
                    val bad = answer(q).also { it[it.lastIndex] = 99 }
                    DatagramSocket(0,loop).use { send(it,head + bad) }
                    send(relay, head.clone().also { it[it.lastIndex] = 54 } + bad)
                    send(relay, head + answer(query(2)))
                    Thread.sleep(350); assertFalse(result.isDone)
                    send(relay,head + answer(q)); assertArrayEquals(answer(q),result.get(2,TimeUnit.SECONDS))
                    assertEquals(-1,input.read()); gate.acquire(0); gate.release()
                }
            }
        } }
    }
}
