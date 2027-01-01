package com.bdallnet.vpn.net

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.SocketFactory
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** A bidirectional byte stream owned by one tunnelled TCP connection. */
class Duplex(
    val input: InputStream,
    val output: OutputStream,
    private val closer: () -> Unit
) : Closeable {
    private val closed = AtomicBoolean(false)

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            runCatching { closer() }
        }
    }
}

/** Turns a destination (host/port) into a stream through the real tunnel. */
interface ProxyConnector : Closeable {
    fun openTcp(host: String, port: Int): Duplex

    /**
     * Open a connection with a bounded connect/handshake budget. Connectors
     * that cannot bound a particular transport fall back to [openTcp].
     */
    fun openTcp(host: String, port: Int, timeoutMs: Int): Duplex = openTcp(host, port)
}

/**
 * Optional plain-UDP relay capability implemented by connectors that can ask
 * the tunnel to forward one UDP datagram (SOCKS5 UDP ASSOCIATE through Xray).
 */
interface UdpDnsConnector {
    fun queryUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray
}

/** SOCKS5 client for the local Xray inbound. */
class Socks5Connector(
    private val socksHost: String,
    private val socksPort: Int,
    private val connectTimeoutMs: Int = 15_000,
    /**
     * Caps concurrent connections when this connector talks to a SlowDNS
     * bridge ([DnsttRunner.BridgeGate]); null for ordinary servers. A slot is
     * taken before the SOCKS request and held until the stream closes.
     */
    private val bridgeGate: com.bdallnet.vpn.core.DnsttRunner.BridgeGate? = null
) : ProxyConnector, UdpDnsConnector {
    // Same Xray inbound and admission limits, independent socket/permit ownership.
    internal fun newProbeConnector() = Socks5Connector(socksHost, socksPort, connectTimeoutMs, bridgeGate)

    private val datagrams = Collections.newSetFromMap(ConcurrentHashMap<DatagramSocket, Boolean>())

    /**
     * Send one plain UDP datagram to host:port through the SOCKS5 UDP relay
     * (Xray socks-in with udp=true -> VLESS outbound). The TCP control socket
     * stays open for the duration of the exchange, as RFC 1928 requires.
     */
    override fun queryUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray {
        if (closed.get()) throw IOException("SOCKS5 connector is closed")
        // The UDP relay rides the same SlowDNS bridge as TCP streams, so it
        // takes a bridge slot for the duration of the exchange. Previously it
        // bypassed the gate entirely and could push the HC client's local
        // connection count over its cliff on its own.
        val budget = timeoutMs.coerceIn(500, 30_000)
        val deadline = System.nanoTime() + budget * 1_000_000L
        val control = Socket()
        val permit = try { bridgeGate?.let { acquirePermit(it, budget, "dns") } }
            catch (t: Throwable) { control.close(); throw t }
        sockets.add(control)
        var datagram: DatagramSocket? = null
        try {
            if (closed.get()) throw IOException("SOCKS5 connector is closed")
            control.tcpNoDelay = true
            control.connect(InetSocketAddress(socksHost, socksPort), remainingMs(deadline))
            val out = control.getOutputStream()
            val input = handshakeInput(control, deadline)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            readFully(input, greeting)
            if (greeting[0] != 0x05.toByte()) throw IOException("SOCKS5 UDP: bad version")
            if (greeting[1] != 0x00.toByte()) throw IOException("SOCKS5 UDP: authentication required")

            // UDP ASSOCIATE with unspecified DST (0.0.0.0:0).
            out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            val head = ByteArray(4)
            readFully(input, head)
            if (head[0] != 0x05.toByte()) throw IOException("SOCKS5 UDP: bad reply")
            if (head[1] != 0x00.toByte()) {
                throw IOException("SOCKS5 UDP: associate failed (code ${head[1].toInt()})")
            }
            val relayAddrBytes: ByteArray
            val relayHost: String
            when (head[3].toInt()) {
                0x01 -> {
                    relayAddrBytes = ByteArray(4)
                    readFully(input, relayAddrBytes)
                    relayHost = InetAddress.getByAddress(relayAddrBytes).hostAddress.orEmpty()
                }
                0x03 -> {
                    val len = input.read()
                    if (len < 0) throw IOException("SOCKS5 UDP: truncated relay address")
                    val name = ByteArray(len)
                    readFully(input, name)
                    relayHost = String(name, Charsets.US_ASCII)
                }
                0x04 -> {
                    relayAddrBytes = ByteArray(16)
                    readFully(input, relayAddrBytes)
                    relayHost = InetAddress.getByAddress(relayAddrBytes).hostAddress.orEmpty()
                }
                else -> throw IOException("SOCKS5 UDP: bad address type")
            }
            val relayPortBytes = ByteArray(2)
            readFully(input, relayPortBytes)
            val relayPort = ((relayPortBytes[0].toInt() and 0xFF) shl 8) or
                (relayPortBytes[1].toInt() and 0xFF)
            val relayAddress = if (
                relayHost.isBlank() || relayHost == "0.0.0.0" || relayHost == "::" ||
                relayHost == "0:0:0:0:0:0:0:0"
            ) socksHost else relayHost

            val packet = buildUdpRelayPacket(host, port, query)
            val relay = InetSocketAddress(relayAddress, relayPort)
            if (relayPort == 0 || relay.address?.isLoopbackAddress != true) throw IOException("Invalid local SOCKS5 UDP relay")
            val loopback = if (relay.address is java.net.Inet6Address) "::1" else "127.0.0.1"
            val dgram = DatagramSocket(0, InetAddress.getByName(loopback))
            datagram = dgram
            datagrams.add(dgram)
            if (closed.get()) throw IOException("SOCKS5 connector is closed")
            val remainingForSend = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
            if (remainingForSend <= 0) throw IOException("SOCKS5 UDP: timeout before send")
            dgram.connect(relay)
            dgram.send(DatagramPacket(packet, packet.size, relay))
            permit?.recordUp(query.size)
            val recvBuf = ByteArray(4096 + 262) // EDNS payload plus longest SOCKS header
            while (true) {
                val remaining = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                if (remaining <= 0) throw IOException("SOCKS5 UDP: timeout waiting for DNS reply")
                if (Thread.currentThread().isInterrupted) throw IOException("SOCKS5 DNS request cancelled")
                dgram.soTimeout = if (bridgeGate == null) remaining else minOf(remaining, 250)
                val respPacket = DatagramPacket(recvBuf, recvBuf.size)
                try { dgram.receive(respPacket) }
                catch (e: java.net.SocketTimeoutException) {
                    if (System.nanoTime() >= deadline) throw e
                    continue
                }
                val length = respPacket.length
                if (length < 10) continue
                val data = recvBuf
                if (data[0] != 0x00.toByte() || data[1] != 0x00.toByte()) continue
                if (data[2] != 0x00.toByte()) continue // fragmented UDP is unsupported
                var off = 4
                when (data[3].toInt() and 0xFF) {
                    0x01 -> off += 4
                    0x03 -> {
                        if (off >= length) continue
                        off += 1 + (data[off].toInt() and 0xFF)
                    }
                    0x04 -> off += 16
                    else -> continue
                }
                if (off + 2 > length || ((data[off].toInt() and 255) shl 8 or
                        (data[off + 1].toInt() and 255)) != port) continue
                off += 2
                if (off >= length) continue
                val payloadLen = length - off
                if (payloadLen < 12) continue
                val idHi = data[off].toInt() and 0xFF
                val idLo = data[off + 1].toInt() and 0xFF
                if (idHi != (query[0].toInt() and 0xFF) || idLo != (query[1].toInt() and 0xFF)) continue
                if ((data[off + 2].toInt() and 0x80) == 0) continue
                if ((data[off + 2].toInt() and 2) != 0) throw IOException("Truncated UDP DNS reply; retry TCP")
                permit?.recordDown(payloadLen)
                return data.copyOfRange(off, length)
            }
        } catch (t: Throwable) {
            throw if (t is IOException) t else IOException(t.message ?: "SOCKS5 UDP failure", t)
        } finally {
            datagram?.let { datagrams.remove(it); runCatching { it.close() } }
            sockets.remove(control)
            runCatching { control.close() }
            permit?.release("dns-complete-or-failed")
        }
    }

    private fun buildUdpRelayPacket(host: String, port: Int, query: ByteArray): ByteArray {
        val ipv4 = parseIpv4(host)
        val header: ByteArray = if (ipv4 != null) {
            byteArrayOf(0x00, 0x00, 0x00, 0x01, ipv4[0], ipv4[1], ipv4[2], ipv4[3])
        } else {
            val name = host.toByteArray(Charsets.US_ASCII)
            ByteArray(5 + name.size).also {
                it[0] = 0; it[1] = 0; it[2] = 0; it[3] = 0x03
                it[4] = name.size.toByte()
                name.copyInto(it, 5)
            }
        }
        val out = ByteArray(header.size + 2 + query.size)
        header.copyInto(out, 0)
        out[header.size] = ((port shr 8) and 0xFF).toByte()
        out[header.size + 1] = (port and 0xFF).toByte()
        query.copyInto(out, header.size + 2)
        return out
    }

    private fun parseIpv4(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val v = parts[i].toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    private val sockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val admissionWaiters = Collections.newSetFromMap(ConcurrentHashMap<Thread, Boolean>())
    private val admissionWaitersLock = Any()
    private val closed = AtomicBoolean(false)

    /**
     * One SlowDNS bridge permit. Releasing is idempotent (the stream close
     * path, the failure path and [close] may all race) and closing the
     * connector releases every permit still held, so a teardown can never
     * leave a slot permanently taken. A permit is released even by a plain
     * [Socket.close] (for example when the caller drops a raw stream), which
     * is why the socket is wrapped rather than only relying on [Duplex].
     */
    private inner class GatePermit(private val lease: com.bdallnet.vpn.core.DnsttRunner.BridgeGate.Lease) {
        private val released = AtomicBoolean(false)

        fun recordUp(count: Int) = lease.recordBytesUp(count)
        fun recordDown(count: Int) = lease.recordBytesDown(count)
        fun onStallClose(action: () -> Unit) = lease.onStallClose(action)

        fun release(reason: String) {
            if (released.compareAndSet(false, true)) {
                permits.remove(this)
                lease.release(reason)
            }
        }
    }

    private val permits: MutableSet<GatePermit> =
        Collections.newSetFromMap(ConcurrentHashMap<GatePermit, Boolean>())

    private fun acquirePermit(
        gate: com.bdallnet.vpn.core.DnsttRunner.BridgeGate,
        budget: Int,
        trafficClass: String,
        admissionWaitMs: Long = budget.toLong(),
        admissionWaitCapMs: Long = 4_000L
    ): GatePermit {
        val current = Thread.currentThread()
        synchronized(admissionWaitersLock) {
            admissionWaiters.add(current)
            if (closed.get()) current.interrupt()
        }
        val lease = try {
            gate.acquireLease(
                admissionWaitMs,
                trafficClass,
                cancelled = { closed.get() },
                maxAdmissionWaitMs = admissionWaitCapMs
            )
        } finally {
            synchronized(admissionWaitersLock) { admissionWaiters.remove(current) }
        }
        val permit = GatePermit(lease)
        permits.add(permit)
        if (closed.get()) {
            // The connector closed while this thread was waiting for a slot.
            // Release it again instead of leaking it, and fail the call.
            permit.release("connector-closed-during-admission")
            throw IOException("SOCKS5 connector is closed")
        }
        return permit
    }

    override fun openTcp(host: String, port: Int): Duplex =
        openTcp(host, port, connectTimeoutMs)

    override fun openTcp(host: String, port: Int, timeoutMs: Int): Duplex =
        openTcp(host, port, timeoutMs, dns = false)

    internal fun openTcp(host: String, port: Int, timeoutMs: Int, dns: Boolean): Duplex {
        if (closed.get()) throw IOException("SOCKS5 connector is closed")
        val budget = timeoutMs.coerceIn(500, 30_000)
        // Over a SlowDNS bridge the number of connections in flight is capped:
        // the HC client's listener dies after a ~50-connection burst, and one
        // SlowDNS stream is a scarce resource. The slot is held until this
        // stream closes so the cap reflects real concurrency.
        val gate = bridgeGate
        val socket = Socket()
        val permit = try {
            gate?.let {
                acquirePermit(
                    it, budget, if (dns) "dns" else "app-tcp",
                    admissionWaitMs = APP_TCP_ADMISSION_WAIT_MS,
                    admissionWaitCapMs = APP_TCP_ADMISSION_WAIT_MS
                )
            }
        }
            catch (t: Throwable) { socket.close(); throw t }
        // Preserve the exact operation budget, starting it after admission so
        // time spent fairly queued cannot consume TCP connect/handshake time.
        val deadline = System.nanoTime() + budget * 1_000_000L
        sockets.add(socket)
        if (closed.get()) {
            sockets.remove(socket)
            runCatching { socket.close() }
            permit?.release("connector-closed-before-connect")
            throw IOException("SOCKS5 connector is closed")
        }
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(socksHost, socksPort), remainingMs(deadline))
            val out = socket.getOutputStream()
            val input = handshakeInput(socket, deadline)

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            readFully(input, greeting)
            if (greeting[0] != 0x05.toByte()) throw IOException("SOCKS5: bad version")
            if (greeting[1] != 0x00.toByte()) throw IOException("SOCKS5: authentication required")

            val addr = host.toByteArray(Charsets.US_ASCII)
            // VER CMD RSV ATYP LEN + domain + PORT(2)
            val req = ByteArray(7 + addr.size)
            req[0] = 0x05
            req[1] = 0x01 // CONNECT
            req[2] = 0x00
            req[3] = 0x03 // domain
            req[4] = addr.size.toByte()
            addr.copyInto(req, 5)
            req[5 + addr.size] = ((port shr 8) and 0xFF).toByte()
            req[6 + addr.size] = (port and 0xFF).toByte()
            out.write(req)
            out.flush()

            val head = ByteArray(4)
            readFully(input, head)
            if (head[0] != 0x05.toByte()) throw IOException("SOCKS5: bad reply")
            if (head[1] != 0x00.toByte()) {
                throw IOException("SOCKS5: connect failed (code ${head[1].toInt()}) for $host:$port")
            }
            val skip = when (head[3].toInt()) {
                0x01 -> 4
                0x03 -> {
                    val len = input.read()
                    if (len < 0) throw IOException("SOCKS5: truncated reply")
                    len
                }
                0x04 -> 16
                else -> throw IOException("SOCKS5: bad address type")
            }
            val drop = ByteArray(skip + 2)
            readFully(input, drop)

            socket.soTimeout = 0
            if (closed.get()) throw IOException("SOCKS5 connector is closed")
            // DnsttRunner.BridgeGate slot is released with the stream through
            // the idempotent permit, so a double close cannot release twice.
            val streamInput = object : java.io.FilterInputStream(socket.getInputStream()) {
                override fun read(): Int {
                    val value = super.read()
                    if (value >= 0) permit?.recordDown(1)
                    return value
                }

                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    val count = super.read(b, off, len)
                    if (count > 0) permit?.recordDown(count)
                    return count
                }
            }
            val streamOutput = object : java.io.FilterOutputStream(out) {
                override fun write(b: Int) {
                    out.write(b)
                    permit?.recordUp(1)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    out.write(b, off, len)
                    if (len > 0) permit?.recordUp(len)
                }
            }
            val duplex = Duplex(streamInput, streamOutput) {
                sockets.remove(socket)
                runCatching { socket.close() }
                permit?.release("app-tcp-complete")
            }
            permit?.onStallClose { duplex.close() }
            return duplex
        } catch (t: Throwable) {
            sockets.remove(socket)
            runCatching { socket.close() }
            permit?.release("app-tcp-failed")
            if (closed.get()) throw IOException("SOCKS5 connector is closed")
            throw if (t is IOException) t else IOException(t.message ?: "SOCKS5 failure", t)
        }
    }

    private fun remainingMs(deadline: Long): Int {
        val left = deadline - System.nanoTime()
        if (left <= 0) throw java.net.SocketTimeoutException("SOCKS5 setup deadline exceeded")
        return ((left + 999_999L) / 1_000_000L).toInt()
    }

    // Bound socket connect and fragmented SOCKS handshake with one
    // post-admission operation budget.
    private fun handshakeInput(socket: Socket, deadline: Long) =
        object : java.io.FilterInputStream(socket.getInputStream()) {
            override fun read(): Int {
                socket.soTimeout = remainingMs(deadline)
                return super.read()
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                socket.soTimeout = remainingMs(deadline)
                return super.read(b, off, len)
            }
        }

    private fun readFully(input: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw IOException("SOCKS5: connection closed")
            off += n
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(admissionWaitersLock) { admissionWaiters.forEach { it.interrupt() } }
        datagrams.forEach { runCatching { it.close() } }
        sockets.forEach { runCatching { it.close() } }
        // Release every bridge permit still held by streams that were left
        // open when the connector was closed. Without this, a reconnect while
        // a handful of streams were still open permanently shrank the gate
        // (and after 12 such streams the next connect waited forever).
        permits.forEach { it.release("connector-shutdown") }
    }

    private companion object {
        const val APP_TCP_ADMISSION_WAIT_MS = 8_000L
    }
}

/**
 * Socket factory for the SSH transport. Every socket it creates is closed as
 * soon as the session's cancellation signal fires, so DISCONNECT during TCP
 * connect or SSH handshake unblocks immediately instead of waiting for the
 * connect timeout.
 */
private class CancellableSocketFactory(
    private val signal: CancellationSignal?,
    private val handshake: ((Socket) -> Unit)? = null
) : SocketFactory() {
    private val sockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())

    private val cancelCallback: () -> Unit = {
        val snapshot = sockets.toList()
        sockets.clear()
        snapshot.forEach { runCatching { it.close() } }
    }

    init {
        signal?.onCancel(cancelCallback)
    }

    private fun create(): Socket {
        val socket = object : Socket() {
            override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
                try {
                    super.connect(endpoint, timeout)
                    handshake?.invoke(this)
                } catch (e: Exception) {
                    runCatching { close() }
                    throw e
                }
            }

            override fun close() {
                sockets.remove(this)
                super.close()
            }
        }
        // Low-latency small packets and dead-peer detection on mobile links;
        // no protocol or server setting changes.
        runCatching { socket.tcpNoDelay = true }
        runCatching { socket.keepAlive = true }
        sockets.add(socket)
        if (signal?.isCancelled == true) {
            sockets.remove(socket)
            runCatching { socket.close() }
            throw ConnectionCancelledException()
        }
        return socket
    }

    override fun createSocket(): Socket = create()

    override fun createSocket(host: String?, port: Int): Socket =
        create().apply { connect(InetSocketAddress(host, port)) }

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int
    ): Socket = create().apply {
        bind(InetSocketAddress(localHost, localPort))
        connect(InetSocketAddress(host, port))
    }

    override fun createSocket(host: InetAddress?, port: Int): Socket =
        create().apply { connect(InetSocketAddress(host, port)) }

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int
    ): Socket = create().apply {
        bind(InetSocketAddress(localAddress, localPort))
        connect(InetSocketAddress(address, port))
    }
}

/** SSH tunnel: every tunneled connection becomes an SSH direct-tcpip channel. */
class SshConnector(private val client: SSHClient) : ProxyConnector {

    private val channels: MutableSet<Closeable> =
        Collections.newSetFromMap(ConcurrentHashMap<Closeable, Boolean>())
    private val closed = AtomicBoolean(false)

    override fun openTcp(host: String, port: Int): Duplex {
        if (closed.get()) throw IOException("SSH tunnel is closed")
        val channel = client.newDirectConnection(host, port)
        channel.setAutoExpand(true)
        channels.add(channel)
        if (closed.get()) {
            if (channels.remove(channel)) closeChannelAsync(channel)
            throw IOException("SSH tunnel is closed")
        }
        return Duplex(channel.inputStream, channel.outputStream) {
            channels.remove(channel)
            closeChannelAsync(channel)
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val snapshot = channels.toList()
        channels.clear()
        // sshj's Channel.close() waits up to the SSH connection timeout for
        // the peer's CHANNEL_CLOSE. Never run that wait on the tunnel timer,
        // DNS worker or teardown threads: close channels off-thread and let
        // disconnect() unblock them immediately.
        snapshot.forEach { closeChannelAsync(it) }
        runCatching { client.disconnect() }
        runCatching { client.close() }
    }

    companion object {
        private val closeCount = AtomicInteger(1)
        private val closePool = ThreadPoolExecutor(
            0,
            64,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            ThreadFactory { r ->
                Thread(r, "ssh-close-${closeCount.getAndIncrement()}").apply { isDaemon = true }
            }
        )

        private fun closeChannelAsync(channel: Closeable) {
            val task = Runnable { runCatching { channel.close() } }
            try {
                closePool.execute(task)
            } catch (_: RejectedExecutionException) {
                runCatching {
                    Thread(task, "ssh-close-${closeCount.getAndIncrement()}").apply {
                        isDaemon = true
                    }.start()
                }
            }
        }

        @JvmOverloads
        fun connect(
            host: String,
            port: Int,
            username: String,
            password: String,
            signal: CancellationSignal? = null,
            payload: String = "",
            proxy: String = "",
            proxyUser: String = "",
            proxyPassword: String = ""
        ): SSHClient {
            val relay = if (proxy.isBlank()) null else requireNotNull(SshHttp.proxyAddress(proxy)) { "Invalid HTTP proxy" }
            val client = SSHClient()
            client.addHostKeyVerifier(PromiscuousVerifier())
            client.connectTimeout = 20_000
            client.socketFactory = if (relay == null && payload.isBlank()) CancellableSocketFactory(signal)
                else CancellableSocketFactory(signal) {
                    SshHttp.negotiate(it, host, port, payload, if (relay == null) "" else proxyUser, proxyPassword)
                }
            signal?.throwIfCancelled()
            try {
                client.connect(relay?.first ?: host, relay?.second ?: port)
                signal?.throwIfCancelled()
                client.authPassword(username, password)
                signal?.throwIfCancelled()
                // Bound channel-open waits so a stalled tunnel cannot leave
                // connectivity probes or new user flows hanging forever.
                runCatching { client.connection.timeoutMs = 15_000 }
            } catch (t: Throwable) {
                runCatching { client.socket?.close() }
                runCatching { client.close() }
                if (t is ConnectionCancelledException) throw t
                if (signal?.isCancelled == true) throw ConnectionCancelledException()
                throw IllegalStateException("SSH authentication failed: ${t.message}", t)
            }
            return client
        }
    }
}

/** Plain outbound socket (used when the profile asks for no proxy). */
class DirectConnector : ProxyConnector {
    private val sockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val closed = AtomicBoolean(false)

    override fun openTcp(host: String, port: Int): Duplex =
        openTcp(host, port, 15_000)

    override fun openTcp(host: String, port: Int, timeoutMs: Int): Duplex {
        if (closed.get()) throw IOException("Direct connector is closed")
        val socket = Socket()
        sockets.add(socket)
        if (closed.get()) {
            sockets.remove(socket)
            runCatching { socket.close() }
            throw IOException("Direct connector is closed")
        }
        try {
            socket.tcpNoDelay = true
            socket.keepAlive = true
            socket.connect(InetSocketAddress(host, port), timeoutMs.coerceIn(500, 30_000))
            return Duplex(socket.getInputStream(), socket.getOutputStream()) {
                sockets.remove(socket)
                runCatching { socket.close() }
            }
        } catch (t: Throwable) {
            sockets.remove(socket)
            runCatching { socket.close() }
            throw IOException(t.message ?: "Direct connection failed", t)
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val snapshot = sockets.toList()
        sockets.clear()
        snapshot.forEach { runCatching { it.close() } }
    }
}

/** Describes how a [Profile] is turned into a [ProxyConnector]. */
fun Profile.describeEndpoint(): String = when (protocol) {
    Protocol.SLOWDNS -> "${dnsDomain.ifBlank { server }} (SlowDNS)"
    else -> "$server:$port"
}
