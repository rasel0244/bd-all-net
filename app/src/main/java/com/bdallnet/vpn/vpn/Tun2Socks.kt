package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.ProxyConnector
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * Minimal, dependency-free tun -> proxy data path.
 *
 * IPv4 TCP packets are terminated by a small in-process TCP stack and turned
 * into real streams through [connector] (Xray SOCKS5, an SSH direct-tcpip
 * channel, ...). UDP/53 is forwarded as DNS-over-TCP through the same tunnel.
 *
 * Every byte counted here comes from the kernel device; there is no synthetic
 * traffic or timing anywhere in this class.
 */
class Tun2Socks(
    tunFd: FileDescriptor,
    private val mtu: Int,
    private val connector: ProxyConnector,
    private val onUpload: (Long) -> Unit,
    private val onDownload: (Long) -> Unit,
    private val log: (String) -> Unit
) {

    private companion object {
        const val PROTO_TCP = 6
        const val PROTO_UDP = 17

        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10

        const val MSS = 1400
        const val SEQ_MASK = 0xFFFFFFFFL
    }

    private val tunIn = FileInputStream(tunFd)
    private val tunOut = FileOutputStream(tunFd)
    private val writeLock = Any()

    private val running = AtomicBoolean(false)
    private val sessions = ConcurrentHashMap<TcpKey, TcpSession>()
    private val ipId = AtomicInteger(Random.nextInt(1, 65000))

    @Volatile private var reader: Thread? = null
    @Volatile private var timer: Thread? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        reader = Thread({ readLoop() }, "tun-read").apply { isDaemon = true; start() }
        timer = Thread({ timerLoop() }, "tun-timer").apply { isDaemon = true; start() }
        log("Tunnel data path started (mtu=$mtu, mss=$MSS)")
    }

    fun stop() {
        running.set(false)
        sessions.values.forEach { runCatching { it.closeNow() } }
        sessions.clear()
        runCatching { tunIn.close() }
        runCatching { tunOut.close() }
    }

    // ------------------------------------------------------------------ input

    private fun readLoop() {
        val buffer = ByteArray(maxOf(mtu + 512, 4096))
        while (running.get()) {
            val n = try {
                tunIn.read(buffer)
            } catch (_: IOException) {
                break
            } catch (_: Throwable) {
                break
            }
            if (n <= 0) continue
            onUpload(n.toLong())
            try {
                handlePacket(buffer, n)
            } catch (t: Throwable) {
                log("packet error: ${t.message}")
            }
        }
        log("Tunnel read loop stopped")
    }

    private fun handlePacket(p: ByteArray, length: Int) {
        if (length < 20) return
        if (((p[0].toInt() shr 4) and 0x0F) != 4) return
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return
        val total = u16(p, 2)
        if (total < ihl || total > length) return
        val proto = p[9].toInt() and 0xFF
        val src = p.copyOfRange(12, 16)
        val dst = p.copyOfRange(16, 20)

        when (proto) {
            PROTO_TCP -> handleTcp(p, ihl, total, src, dst)
            PROTO_UDP -> handleUdp(p, ihl, total, src, dst)
        }
    }

    private fun handleTcp(
        p: ByteArray,
        ihl: Int,
        total: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        val seq = u32(p, ihl + 4)
        val ack = u32(p, ihl + 8)
        val dataOffset = ((p[ihl + 12].toInt() shr 4) and 0x0F) * 4
        if (dataOffset < 20) return
        val flags = p[ihl + 13].toInt() and 0xFF
        val window = u16(p, ihl + 14)
        val payloadStart = ihl + dataOffset
        if (payloadStart > total) return
        val payloadLen = total - payloadStart

        val key = TcpKey(ipInt(srcIp), srcPort, ipInt(dstIp), dstPort)
        val now = System.currentTimeMillis()

        if (flags and FLAG_RST != 0) {
            sessions.remove(key)?.closeNow()
            return
        }

        val existing = sessions[key]
        if (flags and FLAG_SYN != 0) {
            if (existing == null) {
                val session = TcpSession(key, srcIp, srcPort, dstIp, dstPort, seq, window)
                sessions[key] = session
                session.lastActive.set(now)
                session.sendSynAck()
                session.connectRemote(payloadLen, p, payloadStart)
            } else {
                existing.sendSynAck()
            }
            return
        }
        val session = existing ?: run {
            // Unknown flow: politely reset it so the app fails fast.
            writeTcp(srcIp, srcPort, dstIp, dstPort, ack, seq + payloadLen, FLAG_RST or FLAG_ACK, EMPTY)
            return
        }

        session.lastActive.set(now)
        if (flags and FLAG_ACK != 0) session.onAck(ack, window)
        if (payloadLen > 0) {
            session.onClientData(seq, p, payloadStart, payloadLen)
        }
        if (flags and FLAG_FIN != 0) {
            session.onClientFin((seq + payloadLen) and SEQ_MASK)
        }
    }

    private fun handleUdp(
        p: ByteArray,
        ihl: Int,
        total: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        val payloadLen = u16(p, ihl + 4) - 8
        val start = ihl + 8
        if (payloadLen <= 0 || start + payloadLen > total) return
        if (dstPort != 53) return

        val query = p.copyOfRange(start, start + payloadLen)
        val server = ipString(dstIp)

        Thread {
            var duplex: Duplex? = null
            try {
                duplex = connector.openTcp(server, 53)
                val out = duplex.output
                out.write((query.size shr 8) and 0xFF)
                out.write(query.size and 0xFF)
                out.write(query)
                out.flush()
                val input = duplex.input
                val hi = input.read()
                val lo = input.read()
                if (hi < 0 || lo < 0) return@Thread
                val len = (hi shl 8) or lo
                val resp = ByteArray(len)
                var off = 0
                while (off < len) {
                    val n = input.read(resp, off, len - off)
                    if (n < 0) return@Thread
                    off += n
                }
                sendUdp(resp, dstIp, dstPort, srcIp, srcPort)
            } catch (t: Throwable) {
                log("DNS lookup via $server failed: ${t.message}")
            } finally {
                runCatching { duplex?.close() }
            }
        }.apply { isDaemon = true }.start()
    }

    // ----------------------------------------------------------------- output

    private fun sendUdp(
        payload: ByteArray,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int
    ) {
        val len = 20 + 8 + payload.size
        val p = ByteArray(len)
        p[0] = 0x45
        p[2] = ((len shr 8) and 0xFF).toByte()
        p[3] = (len and 0xFF).toByte()
        val id = ipId.getAndIncrement() and 0xFFFF
        p[4] = ((id shr 8) and 0xFF).toByte()
        p[5] = (id and 0xFF).toByte()
        p[6] = 0x40
        p[8] = 64
        p[9] = PROTO_UDP.toByte()
        srcIp.copyInto(p, 12)
        dstIp.copyInto(p, 16)
        val ipSum = ipChecksum(p, 20)
        p[10] = ((ipSum shr 8) and 0xFF).toByte()
        p[11] = (ipSum and 0xFF).toByte()

        p[20] = ((srcPort shr 8) and 0xFF).toByte()
        p[21] = (srcPort and 0xFF).toByte()
        p[22] = ((dstPort shr 8) and 0xFF).toByte()
        p[23] = (dstPort and 0xFF).toByte()
        val udpLen = 8 + payload.size
        p[24] = ((udpLen shr 8) and 0xFF).toByte()
        p[25] = (udpLen and 0xFF).toByte()
        payload.copyInto(p, 28)

        val sum = udpChecksum(p, srcIp, dstIp, udpLen)
        p[26] = ((sum shr 8) and 0xFF).toByte()
        p[27] = (sum and 0xFF).toByte()

        writeToTun(p)
    }

    private fun writeTcp(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray
    ) {
        val len = 40 + payload.size
        val p = ByteArray(len)
        p[0] = 0x45
        p[2] = ((len shr 8) and 0xFF).toByte()
        p[3] = (len and 0xFF).toByte()
        val id = ipId.getAndIncrement() and 0xFFFF
        p[4] = ((id shr 8) and 0xFF).toByte()
        p[5] = (id and 0xFF).toByte()
        p[6] = 0x40
        p[8] = 64
        p[9] = PROTO_TCP.toByte()
        srcIp.copyInto(p, 12)
        dstIp.copyInto(p, 16)
        val ipSum = ipChecksum(p, 20)
        p[10] = ((ipSum shr 8) and 0xFF).toByte()
        p[11] = (ipSum and 0xFF).toByte()

        p[20] = ((srcPort shr 8) and 0xFF).toByte()
        p[21] = (srcPort and 0xFF).toByte()
        p[22] = ((dstPort shr 8) and 0xFF).toByte()
        p[23] = (dstPort and 0xFF).toByte()
        putU32(p, 24, seq)
        putU32(p, 28, ack)
        p[32] = 0x50
        p[33] = flags.toByte()
        p[34] = 0xFF.toByte()
        p[35] = 0xFF.toByte()
        payload.copyInto(p, 40)

        val sum = tcpChecksum(p, 20, 20 + payload.size)
        p[36] = ((sum shr 8) and 0xFF).toByte()
        p[37] = (sum and 0xFF).toByte()

        writeToTun(p)
    }

    private fun writeToTun(packet: ByteArray) {
        try {
            synchronized(writeLock) {
                tunOut.write(packet)
            }
            onDownload(packet.size.toLong())
        } catch (_: Throwable) {
            // tun closed
        }
    }

    // ---------------------------------------------------------------- session

    private class Sent(
        val seq: Long,
        val flags: Int,
        val payload: ByteArray,
        @Volatile var sentAt: Long,
        @Volatile var retries: Int
    ) {
        val end: Long get() = (seq + payload.size) and 0xFFFFFFFFL
    }

    private inner class TcpSession(
        val key: TcpKey,
        private val srcIp: ByteArray,
        private val srcPort: Int,
        private val dstIp: ByteArray,
        private val dstPort: Int,
        clientIsn: Long,
        clientWindow: Int
    ) {
        val ourIsn: Long = Random.nextLong() and 0xFFFFFFFFL
        var sndUna: Long = ourIsn
        var sndNxt: Long = (ourIsn + 1) and SEQ_MASK
        var rcvNxt: Long = (clientIsn + 1) and SEQ_MASK
        @Volatile var peerWindow: Int = clientWindow.coerceIn(1024, 65535)
        @Volatile var established = false
        @Volatile var closed = false
        @Volatile var finSent = false
        @Volatile var closingAt = 0L
        val lastActive = AtomicLong(System.currentTimeMillis())
        val unacked = ArrayDeque<Sent>()
        val outQueue = LinkedBlockingQueue<ByteArray>()
        val queuedBytes = AtomicInteger(0)
        @Volatile var stream: Duplex? = null
        private val pumpsStarted = AtomicBoolean(false)

        fun sendSynAck() {
            val s = Sent(ourIsn, FLAG_SYN or FLAG_ACK, EMPTY, System.currentTimeMillis(), 0)
            synchronized(unacked) {
                if (unacked.none { it.flags and FLAG_SYN != 0 }) unacked.addLast(s)
            }
            writeTcp(dstIp, dstPort, srcIp, srcPort, ourIsn, rcvNxt, FLAG_SYN or FLAG_ACK, EMPTY)
        }

        fun connectRemote(payloadLen: Int, packet: ByteArray, payloadStart: Int) {
            if (payloadLen > 0) {
                // Data on the SYN is unusual; fall back to ignoring it.
                log("TCP SYN with payload ignored")
            }
            val host = ipString(dstIp)
            Thread({
                try {
                    val duplex = connector.openTcp(host, dstPort)
                    if (closed) {
                        runCatching { duplex.close() }
                        return@Thread
                    }
                    stream = duplex
                    startPumps(duplex)
                } catch (t: Throwable) {
                    log("TCP $host:$dstPort failed: ${t.message}")
                    reset()
                }
            }, "tcp-connect").apply { isDaemon = true; start() }
        }

        private fun startPumps(duplex: Duplex) {
            if (!pumpsStarted.compareAndSet(false, true)) return

            Thread({
                val buffer = ByteArray(16384)
                try {
                    while (running.get() && !closed) {
                        val n = duplex.input.read(buffer)
                        if (n < 0) break
                        if (n == 0) continue
                        sendData(buffer.copyOf(n))
                    }
                } catch (_: Throwable) {
                    // remote closed
                }
                if (running.get() && !closed) sendFin()
            }, "tcp-rx").apply { isDaemon = true; start() }

            Thread({
                try {
                    while (running.get() && !closed) {
                        val chunk = outQueue.poll(400, TimeUnit.MILLISECONDS) ?: continue
                        duplex.output.write(chunk)
                        duplex.output.flush()
                        queuedBytes.addAndGet(-chunk.size)
                    }
                } catch (_: Throwable) {
                    reset()
                }
            }, "tcp-tx").apply { isDaemon = true; start() }
        }

        fun onAck(ack: Long, window: Int) {
            peerWindow = window.coerceIn(1024, 65535)
            synchronized(unacked) {
                while (unacked.isNotEmpty()) {
                    val first = unacked.peekFirst()
                    if (seqLE(first.end, ack)) unacked.removeFirst() else break
                }
                if (seqLE(sndUna, ack) && seqLE(ack, sndNxt)) sndUna = ack
            }
            if (!established && seqLE((ourIsn + 1) and SEQ_MASK, ack)) {
                established = true
                log("TCP connected ${ipString(dstIp)}:$dstPort")
            }
        }

        fun onClientData(seq: Long, p: ByteArray, start: Int, len: Int) {
            if (closed) return
            if (queuedBytes.get() > 512 * 1024) {
                // Do not acknowledge: the sender's window closes and we recover
                // once the proxy drains.
                return
            }
            if (seq != rcvNxt) {
                // Out of order or duplicate: acknowledge what we expect.
                sendAck()
                return
            }
            val copy = p.copyOfRange(start, start + len)
            if (outQueue.offer(copy)) queuedBytes.addAndGet(len)
            rcvNxt = (rcvNxt + len) and SEQ_MASK
            sendAck()
        }

        fun onClientFin(seq: Long) {
            if (closed) return
            if (seq == rcvNxt) rcvNxt = (rcvNxt + 1) and SEQ_MASK
            sendAck()
            sendFin()
            runCatching { stream?.close() }
            closingAt = System.currentTimeMillis()
            closed = true
        }

        fun sendAck() {
            if (closed) return
            writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_ACK, EMPTY)
        }

        fun sendData(data: ByteArray) {
            var offset = 0
            while (offset < data.size && running.get() && !closed) {
                var waited = 0
                while (inFlight() > maxOf(peerWindow, 32 * 1024) && running.get() && !closed) {
                    Thread.sleep(5)
                    waited += 5
                    if (waited > 30_000) return
                }
                val len = minOf(MSS, data.size - offset)
                val chunk = data.copyOfRange(offset, offset + len)
                val seq = sndNxt
                synchronized(unacked) {
                    unacked.addLast(Sent(seq, FLAG_ACK or FLAG_PSH, chunk, System.currentTimeMillis(), 0))
                }
                sndNxt = (sndNxt + len) and SEQ_MASK
                writeTcp(dstIp, dstPort, srcIp, srcPort, seq, rcvNxt, FLAG_ACK or FLAG_PSH, chunk)
                offset += len
                lastActive.set(System.currentTimeMillis())
            }
        }

        fun sendFin() {
            if (finSent || closed) {
                if (!finSent) {
                    finSent = true
                    closingAt = System.currentTimeMillis()
                    writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_FIN or FLAG_ACK, EMPTY)
                    sndNxt = (sndNxt + 1) and SEQ_MASK
                }
                return
            }
            finSent = true
            closingAt = System.currentTimeMillis()
            writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_FIN or FLAG_ACK, EMPTY)
            sndNxt = (sndNxt + 1) and SEQ_MASK
        }

        fun reset() {
            if (closed) return
            writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_RST or FLAG_ACK, EMPTY)
            closeNow()
        }

        fun closeNow() {
            closed = true
            runCatching { stream?.close() }
            stream = null
            sessions.remove(key)
        }

        fun retransmit(now: Long) {
            if (closed) return
            val resend = ArrayList<Sent>()
            synchronized(unacked) {
                for (s in unacked) {
                    if (now - s.sentAt >= 500) resend.add(s)
                }
            }
            for (s in resend) {
                if (s.retries >= 8) {
                    log("TCP ${ipString(dstIp)}:$dstPort retransmit limit reached")
                    reset()
                    return
                }
                s.retries += 1
                s.sentAt = now
                writeTcp(dstIp, dstPort, srcIp, srcPort, s.seq, rcvNxt, s.flags, s.payload)
            }
        }

        private fun inFlight(): Long = (sndNxt - sndUna) and SEQ_MASK
    }

    private fun timerLoop() {
        val cleanupEvery = 5_000L
        var lastCleanup = 0L
        while (running.get()) {
            Thread.sleep(200)
            val now = System.currentTimeMillis()
            for (session in sessions.values) {
                session.retransmit(now)
            }
            if (now - lastCleanup > cleanupEvery) {
                lastCleanup = now
                val iterator = sessions.entries.iterator()
                while (iterator.hasNext()) {
                    val entry = iterator.next()
                    val s = entry.value
                    val idle = now - s.lastActive.get()
                    if ((s.closed && now - s.closingAt > 3_000) || idle > 180_000) {
                        s.closeNow()
                        iterator.remove()
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ utils

    private data class TcpKey(val a: Int, val b: Int, val c: Int, val d: Int)

    private fun u16(p: ByteArray, off: Int): Int =
        ((p[off].toInt() and 0xFF) shl 8) or (p[off + 1].toInt() and 0xFF)

    private fun u32(p: ByteArray, off: Int): Long =
        ((p[off].toLong() and 0xFF) shl 24) or
            ((p[off + 1].toLong() and 0xFF) shl 16) or
            ((p[off + 2].toLong() and 0xFF) shl 8) or
            (p[off + 3].toLong() and 0xFF)

    private fun putU32(p: ByteArray, off: Int, value: Long) {
        p[off] = ((value shr 24) and 0xFF).toByte()
        p[off + 1] = ((value shr 16) and 0xFF).toByte()
        p[off + 2] = ((value shr 8) and 0xFF).toByte()
        p[off + 3] = (value and 0xFF).toByte()
    }

    private fun ipInt(ip: ByteArray): Int =
        ((ip[0].toInt() and 0xFF) shl 24) or
            ((ip[1].toInt() and 0xFF) shl 16) or
            ((ip[2].toInt() and 0xFF) shl 8) or
            (ip[3].toInt() and 0xFF)

    private fun ipString(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

    private fun seqLE(a: Long, b: Long): Boolean = ((b - a) and SEQ_MASK) < 0x80000000L

    private fun ipChecksum(p: ByteArray, headerLen: Int): Int {
        var sum = 0
        var i = 0
        while (i + 1 < headerLen) {
            sum += u16(p, i)
            i += 2
        }
        if (i < headerLen) sum += (p[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    private fun tcpChecksum(p: ByteArray, ipHeaderLen: Int, tcpLen: Int): Int {
        var sum = 0
        sum += u16(p, 12)
        sum += u16(p, 14)
        sum += u16(p, 16)
        sum += u16(p, 18)
        sum += PROTO_TCP
        sum += tcpLen
        var i = ipHeaderLen
        var remaining = tcpLen
        while (remaining > 1) {
            sum += u16(p, i)
            i += 2
            remaining -= 2
        }
        if (remaining == 1) sum += (p[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    private fun udpChecksum(p: ByteArray, srcIp: ByteArray, dstIp: ByteArray, udpLen: Int): Int {
        var sum = 0
        var i = 0
        while (i < 4) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            i += 2
        }
        i = 0
        while (i < 4) {
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += PROTO_UDP
        sum += udpLen
        var off = 20
        var remaining = udpLen
        while (remaining > 1) {
            sum += u16(p, off)
            off += 2
            remaining -= 2
        }
        if (remaining == 1) sum += (p[off].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val result = sum.inv() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }

    private val EMPTY = ByteArray(0)
}
