package com.bdallnet.vpn.vpn

import android.content.Context
import android.os.ParcelFileDescriptor
import com.bdallnet.vpn.core.SmartDnsResolver
import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.ProxyConnector
import com.bdallnet.vpn.net.UdpDnsConnector
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.ArrayDeque
import java.util.Collections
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
    private val tun: ParcelFileDescriptor,
    private val mtu: Int,
    private val connector: ProxyConnector,
    private val onUpload: (Long) -> Unit,
    private val onDownload: (Long) -> Unit,
    private val log: (String) -> Unit,
    dnsTimeoutMs: Long = 6_000L,
    private val smartDns: SmartDnsResolver? = null,
    private val slowDnsUdpDns: Boolean = false,
    dnsCacheScope: String = "default",
    private val slowDnsRttMs: Long = 0L,
    private val serverProvidedResolver: String? = null,
    private val appContext: Context? = null,
    private val cellularHc: Boolean = false
) {

    private companion object {
        const val PROTO_TCP = 6
        const val PROTO_UDP = 17

        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10

        const val SEQ_MASK = 0xFFFFFFFFL
        // Scale the advertised receive window for high-BDP mobile links while
        // keeping real memory bounded by the receive queue itself.
        const val OUR_WSCALE = 6            // 64 KiB * 64 = 4 MiB scaled window
        const val MAX_RECV_QUEUE = 1024 * 1024
        const val MAX_IN_FLIGHT = 4 * 1024 * 1024
        const val OOO_LIMIT = 256 * 1024
        // Initial download credit before ACK progress proves the local peer
        // is draining. It doubles on each ACK progress event (or grows by the
        // acknowledged bytes when larger) up to MAX_IN_FLIGHT / peer window,
        // so short transfers are not throttled while a large initial burst
        // cannot pile megabytes into the local TUN peer.
        const val INITIAL_SEND_ALLOWANCE = 256 * 1024
        // Recycle full-MSS receive segments after the transmit pump copies
        // them into its batch buffer; bounded so slow/idle flows retain no
        // meaningful memory.
        const val SEGMENT_POOL_LIMIT = 32

        /**
         * Order TCP sequence numbers with 32-bit wrap-around. A plain
         * TreeMap<Long, _> sorts 0x00000010 before 0xFFFFFFF0, which makes the
         * out-of-order buffer unable to drain after a sequence wrap during a
         * long sustained transfer.
         */
        private val SEQ_ORDER = Comparator<Long> { a, b ->
            val diff = (a - b) and SEQ_MASK
            when {
                diff == 0L -> 0
                diff < 0x80000000L -> 1
                else -> -1
            }
        }
    }

    private val mss = (mtu - 40).coerceIn(536, 1400)
    private val dnsForwarder: DnsForwarder by lazy {
        DnsForwarder(
            opener = { host, port, connectTimeoutMs -> openStream(host, port, connectTimeoutMs, dns = true) },
            cellularHc = cellularHc,
            log = log,
            timeoutMs = dnsTimeoutMs,
            smartDns = smartDns,
            slowDnsUdpMode = slowDnsUdpDns,
            cacheScope = dnsCacheScope,
            slowDnsRttMs = slowDnsRttMs,
            serverResolver = serverProvidedResolver,
            context = appContext,
            udpQuery = { host, port, query, timeoutMs ->
                val udp = connector as? UdpDnsConnector
                    ?: throw IOException("Active tunnel connector does not support UDP DNS")
                udp.queryUdp(host, port, query, timeoutMs)
            }
        )
    }

    private val tunIn = FileInputStream(tun.fileDescriptor)
    private val tunOut = FileOutputStream(tun.fileDescriptor)
    private val writeLock = Any()
    // Shared sizing template retained for the existing packet-buffer field.
    // Hot-path packet assembly uses the per-thread buffers below so headers
    // and checksums are built outside writeLock and the lock covers only the
    // TUN write itself. Each buffer is owned by one writer thread.
    private var txBuffer = ByteArray(maxOf(mtu + 128, 2048))
    @Volatile private var txBufferLocal: ThreadLocal<ByteArray>? = null

    private fun txThreadBuffer(): ThreadLocal<ByteArray> {
        txBufferLocal?.let { return it }
        val created = object : ThreadLocal<ByteArray>() {
            override fun initialValue(): ByteArray = ByteArray(maxOf(txBuffer.size, 2048))
        }
        txBufferLocal = created
        return created
    }

    private val running = AtomicBoolean(false)
    private val sessions = ConcurrentHashMap<TcpKey, TcpSession>()
    private val threads: MutableSet<Thread> =
        Collections.newSetFromMap(ConcurrentHashMap<Thread, Boolean>())
    private val openStreams: MutableSet<Duplex> =
        Collections.newSetFromMap(ConcurrentHashMap<Duplex, Boolean>())
    private val ipId = AtomicInteger(Random.nextInt(1, 65000))

    @Volatile private var reader: Thread? = null
    @Volatile private var timer: Thread? = null

    private val appSlots = if (cellularHc && slowDnsUdpDns)
        com.bdallnet.vpn.core.DnsttRunner.cellularAppGate()
    else null
    private val appSlotWaiters: MutableSet<Thread> =
        Collections.newSetFromMap(ConcurrentHashMap<Thread, Boolean>())
    private val appSlotWaitersLock = Any()
    private val ready = java.util.concurrent.CountDownLatch(if (cellularHc) 1 else 0)
    fun allowAppTraffic() = ready.countDown()
    private var stopped = false
    @Synchronized fun beginStop() {
        if (stopped) return
        stopped = true
        running.set(false)
        ready.countDown()
        synchronized(appSlotWaitersLock) { appSlotWaiters.forEach { it.interrupt() } }
        dnsForwarder.close()
    }

    @Volatile var onLoopExit: (() -> Unit)? = null
    private val loopExited = AtomicBoolean(false)
    private fun runLoop(block: () -> Unit) {
        try { block() } finally {
            loopExited.set(true)
            if (running.get()) onLoopExit?.invoke()
        }
    }

    @Synchronized fun start() {
        if (stopped || !running.compareAndSet(false, true)) return
        reader = spawn("tun-read") { runLoop { ready.await(); if (running.get()) readLoop() } }
        timer = spawn("tun-timer") { runLoop { timerLoop() } }
        log("Tunnel data path started (mtu=$mtu, mss=$mss, wscale=$OUR_WSCALE)")
    }

    /**
     * True while both the TUN read loop and timer loop are alive; either
     * thread exiting means traffic or TCP retransmission/timers have stopped.
     */
    fun isHealthy(): Boolean =
        running.get() && !loopExited.get() && reader?.isAlive == true && timer?.isAlive == true

    data class DnsVerification(
        val ok: Boolean,
        val detail: String,
        val latencyMs: Long = 0L,
        val resolver: String = "",
        val protocol: String = ""
    )

    /**
     * Verify the TUN DNS forwarding path end-to-end by issuing one real DNS A
     * lookup through the same [DnsForwarder] that serves TUN UDP/53 queries.
     * This catches local DNS failures (e.g. ERR_NAME_NOT_RESOLVED) even when
     * Xray's remote hostname resolution still lets HTTP probes pass.
     */
    fun verifyDns(
        timeoutMs: Long = 8_000L,
        domain: String = "connectivitycheck.gstatic.com",
        server: String = "1.1.1.1"
    ): DnsVerification {
        if (!running.get()) {
            return DnsVerification(false, "Tunnel data path is not running")
        }
        return try {
            val result = dnsForwarder.probe(server, domain, timeoutMs)
            DnsVerification(
                result.ok,
                result.detail,
                result.latencyMs,
                result.resolver,
                result.protocol
            )
        } catch (t: Throwable) {
            DnsVerification(
                false,
                "DNS verification error: ${t.message ?: t.javaClass.simpleName}"
            )
        }
    }

    /** Best-known/last-known inner resolver selected through the tunnel. */
    fun innerResolverSummary(): String = dnsForwarder.currentSelectionSummary()

    /** Start Smart Auto DNS measurements only after the tunnel is verified. */
    fun allowSmartBenchmark() {
        dnsForwarder.allowSmartBenchmark()
    }

    fun stop() {
        beginStop()
        onLoopExit = null
        timer?.interrupt()
        sessions.values.forEach { runCatching { it.closeNow() } }
        sessions.clear()
        val streams = openStreams.toList()
        openStreams.clear()
        streams.forEach { runCatching { it.close() } }
        // Closing the VPN descriptor tears down the system VPN interface and
        // unblocks the data path; never leave it open on disconnect.
        runCatching { tun.close() }
        val snapshot = threads.toList()
        val deadline = System.currentTimeMillis() + 2500
        for (t in snapshot) {
            if (t === Thread.currentThread()) continue
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            runCatching { t.join(remaining) }
            if (t.isAlive) runCatching { t.interrupt() }
        }
    }

    private fun spawn(name: String, block: () -> Unit): Thread? {
        if (!running.get()) return null
        val t = Thread({
            try {
                block()
            } finally {
                threads.remove(Thread.currentThread())
            }
        }, name).apply { isDaemon = true }
        threads.add(t)
        if (!running.get()) {
            threads.remove(t)
            return null
        }
        t.start()
        return t
    }

    private fun openStream(host: String, port: Int, connectTimeoutMs: Int = 0, dns: Boolean = false): Duplex {
        val slot = if (dns) null else appSlots
        val lease = if (slot != null) {
            val current = Thread.currentThread()
            synchronized(appSlotWaitersLock) {
                appSlotWaiters.add(current)
                if (!running.get()) current.interrupt()
            }
            try {
                slot.acquireTestLease(cancelled = { !running.get() })
            } finally {
                synchronized(appSlotWaitersLock) { appSlotWaiters.remove(current) }
            }
        } else null
        val raw = try {
            if (!running.get()) throw IOException("Tunnel is stopped")
            if (dns && connector is com.bdallnet.vpn.net.Socks5Connector && connectTimeoutMs > 0) {
                connector.openTcp(host, port, connectTimeoutMs, dns = true)
            } else if (connectTimeoutMs > 0) {
                connector.openTcp(host, port, connectTimeoutMs)
            } else connector.openTcp(host, port)
        } catch (t: Throwable) {
            lease?.release("connector-open-failed")
            throw t
        }
        lateinit var wrapper: Duplex
        val trackedInput = object : java.io.FilterInputStream(raw.input) {
            override fun read(): Int {
                val value = super.read()
                if (value >= 0) lease?.recordBytesDown(1)
                return value
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val count = super.read(b, off, len)
                if (count > 0) lease?.recordBytesDown(count)
                return count
            }
        }
        val trackedOutput = object : java.io.FilterOutputStream(raw.output) {
            override fun write(b: Int) {
                out.write(b)
                lease?.recordBytesUp(1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                out.write(b, off, len)
                if (len > 0) lease?.recordBytesUp(len)
            }
        }
        wrapper = Duplex(trackedInput, trackedOutput) {
            openStreams.remove(wrapper)
            runCatching { raw.close() }
            lease?.release("tun-stream-closed")
        }
        lease?.onStallClose { wrapper.close() }
        openStreams.add(wrapper)
        if (!running.get()) {
            openStreams.remove(wrapper)
            wrapper.close()
            throw IOException("Tunnel is stopped")
        }
        return wrapper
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
            if (n < 0) break
            if (n == 0) continue
            // Actual TUN interface counter: every IPv4 packet read from the
            // TUN device is upload traffic, exactly once at this boundary.
            // This covers all protocols passing through the VPN interface.
            onUpload(n.toLong())
            try {
                handlePacket(buffer, n)
            } catch (t: Throwable) {
                log("packet error: ${t.message}")
            }
        }
        log("Tunnel read loop stopped (shutdown=${!running.get()})")
    }

    private fun handlePacket(p: ByteArray, length: Int) {
        if (!running.get()) return
        if (length < 20) return
        if (((p[0].toInt() shr 4) and 0x0F) != 4) return
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return
        val total = u16(p, 2)
        if (total < ihl || total > length) return
        val proto = p[9].toInt() and 0xFF

        // Keep the read buffer reusable: only create address arrays when a
        // session is actually created or a UDP/ICMP packet needs them.
        when (proto) {
            PROTO_TCP -> handleTcp(p, ihl, total, 12, 16)
            PROTO_UDP -> handleUdp(p, ihl, total, 12, 16)
        }
    }

    private fun handleTcp(
        p: ByteArray,
        ihl: Int,
        total: Int,
        srcOff: Int,
        dstOff: Int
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

        val key = TcpKey(ipInt(p, srcOff), srcPort, ipInt(p, dstOff), dstPort)
        val now = System.currentTimeMillis()

        if (flags and FLAG_RST != 0) {
            sessions.remove(key)?.closeNow()
            return
        }

        val existing = sessions[key]
        if (flags and FLAG_SYN != 0) {
            if (existing == null) {
                // TCP options only matter while creating the session; parsing
                // them for every data packet would allocate per packet on the
                // hot path for all protocols.
                val clientOpts = parseTcpOptions(p, ihl + 20, ihl + dataOffset)
                val srcIp = p.copyOfRange(srcOff, srcOff + 4)
                val dstIp = p.copyOfRange(dstOff, dstOff + 4)
                val session = TcpSession(key, srcIp, srcPort, dstIp, dstPort, seq, window, clientOpts)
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
            val srcIp = p.copyOfRange(srcOff, srcOff + 4)
            val dstIp = p.copyOfRange(dstOff, dstOff + 4)
            writeTcp(srcIp, srcPort, dstIp, dstPort, ack, (seq + payloadLen) and SEQ_MASK, FLAG_RST or FLAG_ACK, EMPTY)
            return
        }

        session.lastActive.set(now)
        val pureAck = payloadLen == 0 &&
            (flags and (FLAG_SYN or FLAG_FIN)) == 0
        if (flags and FLAG_ACK != 0) session.onAck(ack, window, pureAck)
        val hasFin = flags and FLAG_FIN != 0
        if (hasFin) {
            // Coalesce data + FIN into one state update and one ACK instead of
            // emitting two back-to-back ACKs for the same packet.
            session.onClientSegment(seq, p, payloadStart, payloadLen, (seq + payloadLen) and SEQ_MASK)
        } else if (payloadLen > 0) {
            session.onClientData(seq, p, payloadStart, payloadLen)
        }
    }

    private fun handleUdp(
        p: ByteArray,
        ihl: Int,
        total: Int,
        srcOff: Int,
        dstOff: Int
    ) {
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        val payloadLen = u16(p, ihl + 4) - 8
        val start = ihl + 8
        if (payloadLen <= 0 || start + payloadLen > total) return
        val srcIp = p.copyOfRange(srcOff, srcOff + 4)
        val dstIp = p.copyOfRange(dstOff, dstOff + 4)

        if (dstPort != 53) {
            // No UDP relay is available: tell the sender immediately instead of
            // silently black-holing QUIC/HTTP3 so the app falls back to TCP.
            sendIcmpPortUnreachable(p, ihl, total, srcIp, dstIp)
            return
        }

        val query = p.copyOfRange(start, start + payloadLen)
        val server = ipString(dstIp)
        val maxDnsBytes = maxOf(512, minOf(1232, mtu - 28))
        dnsForwarder.handleQuery(server, query) { response ->
            if (!running.get()) return@handleQuery
            val wire = if (response.size > maxDnsBytes) {
                DnsForwarder.truncateResponse(response, maxDnsBytes)
            } else response
            if (wire.isNotEmpty()) {
                sendUdp(wire, dstIp, dstPort, srcIp, srcPort)
            }
        }
    }

    private fun sendIcmpPortUnreachable(original: ByteArray, ihl: Int, total: Int, srcIp: ByteArray, dstIp: ByteArray) {
        val quote = minOf(total, ihl + 8)
        if (quote < 20) return
        val icmpLen = 8 + quote
        val len = 20 + icmpLen
        val p = ByteArray(len)
        p[0] = 0x45
        p[2] = ((len shr 8) and 0xFF).toByte()
        p[3] = (len and 0xFF).toByte()
        val id = ipId.getAndIncrement() and 0xFFFF
        p[4] = ((id shr 8) and 0xFF).toByte()
        p[5] = (id and 0xFF).toByte()
        p[6] = 0x40
        p[8] = 64
        p[9] = 1 // ICMP
        dstIp.copyInto(p, 12)
        srcIp.copyInto(p, 16)
        val ipSum = ipChecksum(p, 20)
        p[10] = ((ipSum shr 8) and 0xFF).toByte()
        p[11] = (ipSum and 0xFF).toByte()
        // ICMP destination unreachable / port unreachable, quoting original IP header + 8 bytes.
        p[20] = 3
        p[21] = 3
        original.copyInto(p, 28, 0, quote)
        // Compute checksum over ICMP message (p[20..len)).
        var sum = 0
        var i = 20
        while (i + 1 < len) {
            sum += ((p[i].toInt() and 0xFF) shl 8) or (p[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < len) sum += (p[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val csum = sum.inv() and 0xFFFF
        p[22] = ((csum shr 8) and 0xFF).toByte()
        p[23] = (csum and 0xFF).toByte()
        writeToTun(p)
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

    private data class ClientTcpOptions(
        val mss: Int,
        val wsOffered: Boolean,
        val wscale: Int
    )

    private fun parseTcpOptions(p: ByteArray, start: Int, end: Int): ClientTcpOptions {
        var mss = 0
        var wsOffered = false
        var wscale = 0
        var i = start
        val limit = minOf(end, p.size)
        while (i < limit) {
            val kind = p[i].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) { i++; continue }
            if (i + 1 >= limit) break
            val len = p[i + 1].toInt() and 0xFF
            if (len < 2 || i + len > limit) break
            if (kind == 2 && len == 4) {
                val v = ((p[i + 2].toInt() and 0xFF) shl 8) or (p[i + 3].toInt() and 0xFF)
                if (v >= 536) mss = v
            } else if (kind == 3 && len == 3) {
                wsOffered = true
                wscale = (p[i + 2].toInt() and 0xFF).coerceIn(0, 14)
            }
            i += len
        }
        return ClientTcpOptions(mss, wsOffered, wscale)
    }

    private fun writeTcp(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
        window: Int = 0xFFFF,
        options: ByteArray? = null
    ) {
        val optLen = options?.size ?: 0
        val tcpHdrLen = 20 + optLen
        val len = 20 + tcpHdrLen + payload.size
        try {
            val tl = txThreadBuffer()
            var p = tl.get()!!
            if (len > p.size) {
                p = ByteArray(len)
                tl.set(p)
            }
            p[0] = 0x45
            p[1] = 0
            p[2] = ((len shr 8) and 0xFF).toByte()
            p[3] = (len and 0xFF).toByte()
            val id = ipId.getAndIncrement() and 0xFFFF
            p[4] = ((id shr 8) and 0xFF).toByte()
            p[5] = (id and 0xFF).toByte()
            p[6] = 0x40
            p[7] = 0
            p[8] = 64
            p[9] = PROTO_TCP.toByte()
            srcIp.copyInto(p, 12)
            dstIp.copyInto(p, 16)
            // Reused buffer: clear both checksum fields before computing
            // them so stale bytes from the previous packet are not summed.
            p[10] = 0
            p[11] = 0
            val ipSum = ipChecksum(p, 20)
            p[10] = ((ipSum shr 8) and 0xFF).toByte()
            p[11] = (ipSum and 0xFF).toByte()

            p[20] = ((srcPort shr 8) and 0xFF).toByte()
            p[21] = (srcPort and 0xFF).toByte()
            p[22] = ((dstPort shr 8) and 0xFF).toByte()
            p[23] = (dstPort and 0xFF).toByte()
            putU32(p, 24, seq)
            putU32(p, 28, ack)
            p[32] = ((tcpHdrLen / 4) shl 4).toByte()
            p[33] = flags.toByte()
            val win = window.coerceIn(0, 65535)
            p[34] = ((win shr 8) and 0xFF).toByte()
            p[35] = (win and 0xFF).toByte()
            p[38] = 0
            p[39] = 0
            p[36] = 0
            p[37] = 0
            if (options != null) options.copyInto(p, 40)
            if (payload.isNotEmpty()) payload.copyInto(p, 40 + optLen)

            val sum = tcpChecksum(p, 20, tcpHdrLen + payload.size)
            p[36] = ((sum shr 8) and 0xFF).toByte()
            p[37] = (sum and 0xFF).toByte()

            // Only the actual TUN write stays serialized; packet assembly is
            // independent per writer so concurrent ACKs/download segments do
            // not queue behind checksum/copy work under one global lock.
            synchronized(writeLock) {
                tunOut.write(p, 0, len)
            }
            // Actual TUN interface counter: every byte successfully written to
            // the TUN device is download traffic, exactly once at this boundary.
            onDownload(len.toLong())
        } catch (_: Throwable) {
            // tun closed
        }
    }

    private fun writeToTun(packet: ByteArray) {
        try {
            synchronized(writeLock) {
                tunOut.write(packet)
            }
            // Actual TUN interface counter: every byte successfully written to
            // the TUN device is download traffic, exactly once at this boundary
            // (headers/retransmits included as real interface bytes; no
            // payload/header double counting). Kept outside the write lock so
            // usage bookkeeping never stalls concurrent TUN writers.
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
        @Volatile var retries: Int,
        val options: ByteArray? = null
    ) {
        val end: Long get() = (seq + payload.size + if (flags and FLAG_SYN != 0 || flags and FLAG_FIN != 0) 1 else 0) and 0xFFFFFFFFL
    }

    private inner class TcpSession(
        val key: TcpKey,
        private val srcIp: ByteArray,
        private val srcPort: Int,
        private val dstIp: ByteArray,
        private val dstPort: Int,
        clientIsn: Long,
        clientWindow: Int,
        clientOpts: ClientTcpOptions
    ) {
        val ourIsn: Long = Random.nextLong() and 0xFFFFFFFFL
        @Volatile var sndUna: Long = ourIsn
        @Volatile var sndNxt: Long = (ourIsn + 1) and SEQ_MASK
        @Volatile var rcvNxt: Long = (clientIsn + 1) and SEQ_MASK
        private val peerShift: Int = if (clientOpts.wsOffered) clientOpts.wscale else 0
        private val ourShift: Int = if (clientOpts.wsOffered) OUR_WSCALE else 0
        private val segMss: Int = minOf(mss, if (clientOpts.mss > 0) clientOpts.mss else mss)
        @Volatile var peerWindow: Int = if (clientOpts.wsOffered) {
            (clientWindow.toLong() shl clientOpts.wscale).toInt()
        } else clientWindow
        @Volatile var established = false
        @Volatile var closed = false
        @Volatile var finSent = false
        @Volatile var closingAt = 0L
        val lastActive = AtomicLong(System.currentTimeMillis())
        val unacked = ArrayDeque<Sent>()
        val outQueue = LinkedBlockingQueue<ByteArray>()
        val queuedBytes = AtomicInteger(0)
        // Guarded by unacked. Starts at INITIAL_SEND_ALLOWANCE and grows on
        // ACK progress so sustained flows reach the full peer window.
        private var sendAllowance = 0L
        private val segmentPool = ArrayDeque<ByteArray>()
        @Volatile var stream: Duplex? = null
        @Volatile private var lastAdvertisedAvail = MAX_RECV_QUEUE
        private val pumpsStarted = AtomicBoolean(false)
        // Guards the out-of-order map, rcvNxt advancement and client FIN state.
        // The TUN reader and the transmit pump (retrying an out-of-order drain
        // after receive queue space opens) both touch these fields.
        private val recvLock = Any()
        private val ooo = java.util.TreeMap<Long, ByteArray>(SEQ_ORDER)
        @Volatile private var oooBytes = 0
        @Volatile private var clientFin = false
        private var pendingFinSeq = -1L
        private var srtt = 0L
        private var rttvar = 0L
        private var rto = 1000L
        private var dupAckCount = 0
        private var lastFastRetransmitSeq = -1L
        @Volatile private var lastProgressAt = 0L
        private val synOptions: ByteArray = buildList<Byte> {
            add(2); add(4); add(((mss shr 8) and 0xFF).toByte()); add((mss and 0xFF).toByte())
            if (clientOpts.wsOffered) {
                add(1); add(3); add(3); add(OUR_WSCALE.toByte())
            }
        }.toByteArray()

        private fun availableWindow(): Int =
            (MAX_RECV_QUEUE - queuedBytes.get() - oooBytes).coerceAtLeast(0)

        private fun receiveWindowField(): Int {
            val avail = availableWindow()
            lastAdvertisedAvail = avail
            return if (ourShift == 0) avail.coerceAtMost(65535) else (avail shr ourShift).coerceAtMost(65535)
        }

        private fun takeSegment(len: Int): ByteArray {
            if (len == segMss) {
                synchronized(segmentPool) {
                    val pooled: ByteArray? = segmentPool.pollFirst()
                    if (pooled != null) return pooled
                }
            }
            return ByteArray(len)
        }

        private fun recycleSegment(segment: ByteArray) {
            if (segment.size != segMss) return
            synchronized(segmentPool) {
                if (segmentPool.size < SEGMENT_POOL_LIMIT) segmentPool.addLast(segment)
            }
        }

        private fun initialSendAllowance(): Long =
            minOf(MAX_IN_FLIGHT.toLong(), maxOf(INITIAL_SEND_ALLOWANCE.toLong(), segMss.toLong() * 4))

        fun sendSynAck() {
            val opts = synOptions
            val s = Sent(ourIsn, FLAG_SYN or FLAG_ACK, EMPTY, System.currentTimeMillis(), 0, opts)
            synchronized(unacked) {
                if (unacked.none { it.flags and FLAG_SYN != 0 }) unacked.addLast(s)
            }
            writeTcp(dstIp, dstPort, srcIp, srcPort, ourIsn, rcvNxt, FLAG_SYN or FLAG_ACK, EMPTY,
                window = receiveWindowField(), options = opts)
        }

        fun connectRemote(payloadLen: Int, packet: ByteArray, payloadStart: Int) {
            if (payloadLen > 0) {
                // Data on the SYN is unusual; fall back to ignoring it.
                log("TCP SYN with payload ignored")
            }
            val host = ipString(dstIp)
            // The connect thread becomes the receive pump once the stream is
            // open, so each TCP session uses two long-lived threads instead of
            // three (one fewer thread creation and context switch per flow).
            spawn("tcp-rx-$host-$dstPort") {
                try {
                    val duplex = openStream(host, dstPort)
                    if (closed || !running.get()) {
                        runCatching { duplex.close() }
                        return@spawn
                    }
                    stream = duplex
                    startPumps(duplex)
                } catch (t: Throwable) {
                    if (running.get() && !closed) log("TCP $host:$dstPort failed: ${t.message}")
                    reset()
                }
            }
        }

        private fun startPumps(duplex: Duplex) {
            if (!pumpsStarted.compareAndSet(false, true)) return

            spawn("tcp-tx") {
                // Coalesce immediately queued client segments into one write.
                // A single segment still goes out immediately; under load this
                // cuts per-write/flush overhead through SOCKS5, SSH and SlowDNS
                // without retaining data or changing flow control.
                val writeBatch = ByteArray(16 * 1024)
                var carry: ByteArray? = null
                try {
                    while (running.get() && !closed) {
                        val first = carry ?: outQueue.poll(400, TimeUnit.MILLISECONDS)
                        carry = null
                        if (first == null) {
                            if (clientFin) {
                                runCatching { duplex.close() }
                                break
                            }
                            continue
                        }
                        var total = 0
                        var chunk: ByteArray? = first
                        while (chunk != null) {
                            if (chunk.size > writeBatch.size) {
                                // Defensive: never loop without progress.
                                if (total == 0) {
                                    duplex.output.write(chunk)
                                    duplex.output.flush()
                                    queuedBytes.getAndAdd(-chunk.size)
                                    total = -1
                                } else {
                                    carry = chunk
                                }
                                break
                            }
                            if (total + chunk.size > writeBatch.size) {
                                carry = chunk
                                break
                            }
                            chunk.copyInto(writeBatch, total)
                            total += chunk.size
                            recycleSegment(chunk)
                            if (total >= writeBatch.size) break
                            chunk = outQueue.poll() ?: break
                        }
                        if (total > 0) {
                            duplex.output.write(writeBatch, 0, total)
                            duplex.output.flush()
                            queuedBytes.getAndAdd(-total)
                        }
                        // If an in-order segment had to be rejected earlier
                        // because the receive queue was full, retry delivering
                        // buffered out-of-order bytes as soon as space opens.
                        onReceiveQueueDrained()
                        // Send window updates as the queue drains (not only when
                        // it crosses half capacity). With a slow tunnel a zero
                        // window that waits for half a megabyte to drain can
                        // stall uploads for many seconds. Advertise progress as
                        // soon as two segments of receive space open up, and
                        // immediately when reopening a zero window.
                        if (established && !closed) {
                            val availNow = availableWindow()
                            val announced = lastAdvertisedAvail
                            val reopen = announced < segMss && availNow >= segMss
                            val growth = availNow - announced >= maxOf(2 * segMss, 8192)
                            if (reopen || growth) sendAck()
                        }
                        if (clientFin && carry == null && outQueue.isEmpty() && queuedBytes.get() <= 0) {
                            runCatching { duplex.close() }
                            break
                        }
                    }
                } catch (_: Throwable) {
                    if (running.get() && !closed) reset()
                }
            }

            // Receive pump runs on the connecting thread (this session now has
            // exactly one rx/connect thread and one tx thread).
            val buffer = ByteArray(32768)
            try {
                while (running.get() && !closed) {
                    val n = duplex.input.read(buffer)
                    if (n < 0) break
                    if (n == 0) continue
                    sendData(buffer, n)
                }
            } catch (_: Throwable) {
                // remote closed or tunnel stopped
            }
            if (running.get() && !closed) sendFin()
        }

        private fun sampleRtt(ms: Long) {
            if (ms <= 0) return
            if (srtt == 0L) {
                srtt = ms
                rttvar = ms / 2
            } else {
                val diff = kotlin.math.abs(ms - srtt)
                rttvar = (3 * rttvar + diff) / 4
                srtt = (7 * srtt + ms) / 8
            }
            rto = (srtt + 4 * rttvar).coerceIn(500L, 10_000L)
        }

        fun onAck(ack: Long, window: Int, pureAck: Boolean = false) {
            val scaled = (window.toLong() shl peerShift).coerceAtMost(MAX_IN_FLIGHT.toLong())
            val scaledWindow = scaled.toInt()
            val previousWindow = peerWindow
            peerWindow = scaledWindow
            val now = System.currentTimeMillis()
            var fastResend: Sent? = null
            synchronized(unacked) {
                val previousUna = sndUna
                var rttSampleMs = 0L
                while (unacked.isNotEmpty()) {
                    val first = unacked.peekFirst() ?: break
                    if (seqLE(first.end, ack)) {
                        unacked.removeFirst()
                        if (first.retries == 0 && first.flags and FLAG_FIN == 0) {
                            // One RTT sample per ACK from the newest
                            // non-retransmitted segment it covers. Sampling
                            // every segment in a cumulative ACK weights old
                            // queued segments and inflates srtt/RTO under
                            // sustained traffic.
                            val ms = now - first.sentAt
                            if (ms > 0) rttSampleMs = ms
                        }
                    } else break
                }
                if (rttSampleMs > 0) sampleRtt(rttSampleMs)
                val ackAdvanced = seqLT(previousUna, ack) && seqLE(ack, sndNxt)
                if (seqLE(sndUna, ack) && seqLE(ack, sndNxt)) sndUna = ack
                if (ackAdvanced) {
                    dupAckCount = 0
                    lastFastRetransmitSeq = -1L
                    // Restart the retransmission timer for the next head
                    // segment when new data is acknowledged. Without this,
                    // older in-flight segments could already look "expired"
                    // on the very next timer tick and be retransmitted even
                    // though the connection is making progress.
                    lastProgressAt = now
                    // Grow the send allowance on ACK progress (at least
                    // doubling per progress event, or by acknowledged bytes
                    // when larger) so a large peer window ramps to the full
                    // window within a handful of ACKs while capping the
                    // initial local burst. Once at MAX_IN_FLIGHT this branch
                    // is a single comparison and adds no per-ACK overhead.
                    // No shrink-on-loss behavior is added.
                    if (sendAllowance < MAX_IN_FLIGHT) {
                        val currentAllowance =
                            if (sendAllowance <= 0L) initialSendAllowance() else sendAllowance
                        val ackedBytes = (ack - previousUna) and SEQ_MASK
                        val grown = maxOf(currentAllowance + ackedBytes, currentAllowance * 2)
                        sendAllowance = if (grown > MAX_IN_FLIGHT) MAX_IN_FLIGHT.toLong() else grown
                    }
                } else if (pureAck && ack == sndUna &&
                    previousWindow == scaledWindow && unacked.isNotEmpty()
                ) {
                    // Three duplicate ACKs mean the segment at sndUna was
                    // probably lost while later segments arrived. Resend it
                    // immediately instead of waiting for the RTO timer, which
                    // is 1s+ on high-latency mobile links.
                    dupAckCount++
                    if (dupAckCount >= 3) {
                        val first = unacked.peekFirst()
                        if (first != null && first.payload.isNotEmpty() &&
                            first.flags and FLAG_SYN == 0 &&
                            first.seq != lastFastRetransmitSeq
                        ) {
                            lastFastRetransmitSeq = first.seq
                            first.retries += 1
                            first.sentAt = now
                            lastProgressAt = now
                            fastResend = first
                        }
                        dupAckCount = 0
                    }
                }
                (unacked as java.lang.Object).notifyAll()
            }
            fastResend?.let { resend ->
                if (!closed) {
                    writeTcp(dstIp, dstPort, srcIp, srcPort, resend.seq, rcvNxt,
                        resend.flags, resend.payload,
                        window = receiveWindowField(), options = resend.options)
                }
            }
            if (!established && seqLE((ourIsn + 1) and SEQ_MASK, ack)) {
                established = true
                log("TCP connected ${ipString(dstIp)}:$dstPort")
            }
        }

        private fun enqueueOwned(data: ByteArray): Boolean {
            val len = data.size
            if (len <= 0) return true
            if (queuedBytes.get() + len > MAX_RECV_QUEUE) return false
            // Account for the bytes before offering so the transmit pump can
            // never dequeue the item and subtract its length before it was added.
            queuedBytes.addAndGet(len)
            if (!outQueue.offer(data)) {
                queuedBytes.addAndGet(-len)
                return false
            }
            rcvNxt = (rcvNxt + len) and SEQ_MASK
            return true
        }

        private fun deliver(data: ByteArray, start: Int, len: Int): Boolean {
            if (len <= 0) return true
            if (start == 0 && len == data.size) return enqueueOwned(data)
            // Check capacity before copying a slice so a rejected OOO drain
            // does not allocate a throwaway array.
            if (queuedBytes.get() + len > MAX_RECV_QUEUE) return false
            val copy = takeSegment(len)
            System.arraycopy(data, start, copy, 0, len)
            if (!enqueueOwned(copy)) {
                recycleSegment(copy)
                return false
            }
            return true
        }

        private fun drainOutOfOrderLocked(): Boolean {
            while (true) {
                val e = ooo.firstEntry() ?: return true
                val s = e.key
                val data = e.value
                val end = (s + data.size) and SEQ_MASK
                if (seqLE(end, rcvNxt)) {
                    ooo.pollFirstEntry()
                    oooBytes -= data.size
                    recycleSegment(data)
                    continue
                }
                if (s != rcvNxt) return true
                ooo.pollFirstEntry()
                oooBytes -= data.size
                if (seqLE(s, rcvNxt) && !seqLE(end, rcvNxt)) {
                    val skip = ((rcvNxt - s) and SEQ_MASK).toInt()
                    if (!deliver(data, skip, data.size - skip)) {
                        ooo[s] = data
                        oooBytes += data.size
                        return false
                    }
                    // A partial overlap was copied into a new pooled segment;
                    // the buffered original is no longer referenced.
                    if (skip > 0) recycleSegment(data)
                } else {
                    ooo[s] = data
                    oooBytes += data.size
                    return false
                }
            }
        }

        private fun maybeConsumePendingFinLocked() {
            if (!clientFin && pendingFinSeq >= 0L && pendingFinSeq == rcvNxt) {
                rcvNxt = (rcvNxt + 1) and SEQ_MASK
                pendingFinSeq = -1L
                clientFin = true
            }
        }

        /**
         * Retry an out-of-order drain after the transmit pump frees receive
         * queue space, and acknowledge any sequence/FIN progress that resulted.
         */
        fun onReceiveQueueDrained() {
            var ackNeeded = false
            synchronized(recvLock) {
                if (closed) return
                val before = rcvNxt
                if (ooo.isNotEmpty()) drainOutOfOrderLocked()
                maybeConsumePendingFinLocked()
                ackNeeded = rcvNxt != before
            }
            if (ackNeeded) sendAck()
        }

        private fun processClientDataLocked(seq: Long, p: ByteArray, start: Int, len: Int) {
            val end = (seq + len) and SEQ_MASK
            if (seqLE(end, rcvNxt)) {
                // Pure duplicate: acknowledge below.
                return
            }
            var segSeq = seq
            var segStart = start
            var segLen = len
            if (seq != rcvNxt) {
                if (seqLE(seq, rcvNxt)) {
                    // Partially overlapping retransmission: keep only the new
                    // bytes beyond rcvNxt instead of parking a stale segment in
                    // the out-of-order map where it can never be delivered.
                    val skip = ((rcvNxt - seq) and SEQ_MASK).toInt()
                    if (skip in 1 until segLen) {
                        segSeq = rcvNxt
                        segStart = start + skip
                        segLen -= skip
                    }
                }
            }
            if (segSeq != rcvNxt) {
                // Out-of-order segment: buffer it (bounded) and ask for the gap.
                if (seqLE(rcvNxt, segSeq) && oooBytes + segLen <= OOO_LIMIT &&
                    ooo.size < 128
                ) {
                    val segKey = java.lang.Long.valueOf(segSeq)
                    if (!ooo.containsKey(segKey)) {
                        val copy = takeSegment(segLen)
                        System.arraycopy(p, segStart, copy, 0, segLen)
                        ooo[segKey] = copy
                        oooBytes += segLen
                    }
                }
            } else if (queuedBytes.get() + segLen <= MAX_RECV_QUEUE) {
                // Check capacity before copying so a segment rejected by a
                // full receive queue allocates nothing; the sender will retry
                // once the window opens.
                val copy = takeSegment(segLen)
                System.arraycopy(p, segStart, copy, 0, segLen)
                if (enqueueOwned(copy)) {
                    if (ooo.isNotEmpty()) drainOutOfOrderLocked()
                    maybeConsumePendingFinLocked()
                } else {
                    recycleSegment(copy)
                }
                // Receive queue full: do not advance rcvNxt, sender will retry
                // after the window opens and the pump retries drain.
            }
        }

        private fun processClientFinLocked(seq: Long) {
            if (!clientFin) {
                if (seq == rcvNxt) {
                    rcvNxt = (rcvNxt + 1) and SEQ_MASK
                    pendingFinSeq = -1L
                    clientFin = true
                } else if (seqLE(rcvNxt, seq)) {
                    // FIN arrived before a missing segment. Remember it and
                    // only half-close once in-order data reaches this sequence,
                    // so buffered upload bytes are not dropped by closing early.
                    pendingFinSeq = seq
                }
            }
        }

        fun onClientData(seq: Long, p: ByteArray, start: Int, len: Int) {
            if (closed || len <= 0) return
            synchronized(recvLock) {
                if (closed) return
                processClientDataLocked(seq, p, start, len)
            }
            sendAck()
        }

        /** Process a TCP packet carrying both data and FIN with a single ACK. */
        fun onClientSegment(seq: Long, p: ByteArray, start: Int, len: Int, finSeq: Long) {
            if (closed) return
            synchronized(recvLock) {
                if (closed) return
                if (len > 0) processClientDataLocked(seq, p, start, len)
                processClientFinLocked(finSeq)
            }
            sendAck()
        }

        fun onClientFin(seq: Long) {
            if (closed) return
            synchronized(recvLock) {
                if (closed) return
                processClientFinLocked(seq)
            }
            sendAck()
        }

        fun sendAck() {
            if (closed) return
            writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_ACK, EMPTY,
                window = receiveWindowField())
        }

        fun sendData(data: ByteArray, dataLen: Int = data.size) {
            val limit = minOf(dataLen, data.size)
            var offset = 0
            while (offset < limit && running.get() && !closed) {
                var sendLen = 0
                var stalled = false
                synchronized(unacked) {
                    val stallStart = System.currentTimeMillis()
                    while (running.get() && !closed) {
                        val allowance = if (sendAllowance <= 0L) {
                            initialSendAllowance().also { sendAllowance = it }
                        } else sendAllowance
                        val win = minOf(peerWindow.toLong(), allowance, MAX_IN_FLIGHT.toLong())
                        val room = win - inFlight()
                        if (room > 0) {
                            sendLen = minOf(segMss.toLong(), room, (limit - offset).toLong()).toInt()
                            if (sendLen > 0) break
                        }
                        try {
                            (unacked as java.lang.Object).wait(100)
                        } catch (_: InterruptedException) {
                            return
                        }
                        if (System.currentTimeMillis() - stallStart > 60_000) {
                            stalled = true
                            break
                        }
                    }
                }
                if (stalled) {
                    // Never silently drop already-received bytes when the peer
                    // keeps its window closed for a minute; reset the flow so
                    // the application sees a clean failure and can reconnect.
                    log("TCP ${ipString(dstIp)}:$dstPort peer window stalled — resetting flow")
                    reset()
                    return
                }
                if (closed) return
                if (sendLen <= 0) continue
                val len = sendLen
                val chunk = data.copyOfRange(offset, offset + len)
                val seq: Long
                synchronized(unacked) {
                    seq = sndNxt
                    unacked.addLast(Sent(seq, FLAG_ACK or FLAG_PSH, chunk, System.currentTimeMillis(), 0))
                    sndNxt = (sndNxt + len) and SEQ_MASK
                }
                writeTcp(dstIp, dstPort, srcIp, srcPort, seq, rcvNxt, FLAG_ACK or FLAG_PSH, chunk,
                    window = receiveWindowField())
                offset += len
                lastActive.set(System.currentTimeMillis())
            }
        }

        fun sendFin() {
            if (finSent || closed) return
            finSent = true
            closingAt = System.currentTimeMillis()
            val seq = sndNxt
            synchronized(unacked) {
                unacked.addLast(Sent(seq, FLAG_FIN or FLAG_ACK, EMPTY, System.currentTimeMillis(), 0))
                sndNxt = (sndNxt + 1) and SEQ_MASK
            }
            writeTcp(dstIp, dstPort, srcIp, srcPort, seq, rcvNxt, FLAG_FIN or FLAG_ACK, EMPTY,
                window = receiveWindowField())
        }

        fun reset() {
            if (closed) return
            writeTcp(dstIp, dstPort, srcIp, srcPort, sndNxt, rcvNxt, FLAG_RST or FLAG_ACK, EMPTY,
                window = receiveWindowField())
            closeNow()
        }

        fun closeNow() {
            closed = true
            synchronized(unacked) {
                (unacked as java.lang.Object).notifyAll()
            }
            runCatching { stream?.close() }
            stream = null
            sessions.remove(key)
        }

        /**
         * Cheap lock-free filter for the periodic timer scan: a session with
         * no unacknowledged bytes (sndUna == sndNxt) cannot need a retransmit.
         * The authoritative check still happens under [unacked] in retransmit().
         */
        fun mayNeedRetransmit(): Boolean = !closed && sndUna != sndNxt

        fun retransmit(now: Long) {
            if (closed) return
            var resend: Sent? = null
            var limitReached = false
            synchronized(unacked) {
                // Timeout recovery resends only the oldest unacknowledged
                // segment. The previous loop resent every segment whose
                // individual timer had expired in the same tick, producing a
                // full-window retransmission burst after any high-latency
                // stall or brief loss on SlowDNS/VLESS and worsening
                // congestion. Once the head is acknowledged the next due
                // segment becomes the head on a later tick.
                val first = unacked.peekFirst() ?: return
                val timerBase = maxOf(first.sentAt, lastProgressAt)
                val effRto = minOf(rto shl minOf(first.retries, 4), 15_000L)
                if (now - timerBase < effRto) return
                if (first.retries >= 8) {
                    limitReached = true
                } else {
                    first.retries += 1
                    first.sentAt = now
                    resend = first
                }
            }
            if (limitReached) {
                log("TCP ${ipString(dstIp)}:$dstPort retransmit limit reached")
                reset()
                return
            }
            val s = resend ?: return
            if (closed) return
            val stillHead = synchronized(unacked) { unacked.peekFirst() === s }
            if (!stillHead) return
            writeTcp(dstIp, dstPort, srcIp, srcPort, s.seq, rcvNxt, s.flags, s.payload,
                window = receiveWindowField(), options = s.options)
        }

        private fun inFlight(): Long = (sndNxt - sndUna) and SEQ_MASK

        fun finished(): Boolean = finSent && synchronized(unacked) { unacked.isEmpty() }
    }

    private fun timerLoop() {
        val cleanupEvery = 5_000L
        var lastCleanup = 0L
        try {
            while (running.get()) {
                Thread.sleep(200)
                val now = System.currentTimeMillis()
                for (session in sessions.values) {
                    if (session.mayNeedRetransmit()) session.retransmit(now)
                }
                if (now - lastCleanup > cleanupEvery) {
                    lastCleanup = now
                    val iterator = sessions.entries.iterator()
                    while (iterator.hasNext()) {
                        val entry = iterator.next()
                        val s = entry.value
                        val idle = now - s.lastActive.get()
                        // Keep idle app connections alive longer so long-lived
                        // sockets (messaging, SSH, WebSocket) are not reset
                        // after a short quiet period on a healthy tunnel.
                        if (((s.closed || s.finished()) && now - s.closingAt > 3_000) || idle > 600_000) {
                            s.closeNow()
                            iterator.remove()
                        }
                    }
                }
            }
        } catch (_: InterruptedException) {
            // stopped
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

    private fun ipInt(p: ByteArray, off: Int): Int =
        ((p[off].toInt() and 0xFF) shl 24) or
            ((p[off + 1].toInt() and 0xFF) shl 16) or
            ((p[off + 2].toInt() and 0xFF) shl 8) or
            (p[off + 3].toInt() and 0xFF)

    private fun ipString(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

    private fun seqLE(a: Long, b: Long): Boolean = ((b - a) and SEQ_MASK) < 0x80000000L

    private fun seqLT(a: Long, b: Long): Boolean = a != b && seqLE(a, b)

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
