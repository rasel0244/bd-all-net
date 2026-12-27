package com.bdallnet.vpn.net

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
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

/** SOCKS5 client for the local Xray inbound. */
class Socks5Connector(
    private val socksHost: String,
    private val socksPort: Int,
    private val connectTimeoutMs: Int = 15_000
) : ProxyConnector {

    private val sockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val closed = AtomicBoolean(false)

    override fun openTcp(host: String, port: Int): Duplex =
        openTcp(host, port, connectTimeoutMs)

    override fun openTcp(host: String, port: Int, timeoutMs: Int): Duplex {
        if (closed.get()) throw IOException("SOCKS5 connector is closed")
        val budget = timeoutMs.coerceIn(500, 30_000)
        val socket = Socket()
        sockets.add(socket)
        if (closed.get()) {
            sockets.remove(socket)
            runCatching { socket.close() }
            throw IOException("SOCKS5 connector is closed")
        }
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(socksHost, socksPort), budget)
            // Bound the SOCKS greeting/reply handshake as well as the local
            // connect; long-lived streams clear the timeout after setup.
            socket.soTimeout = budget
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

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
            return Duplex(input, out) {
                sockets.remove(socket)
                runCatching { socket.close() }
            }
        } catch (t: Throwable) {
            sockets.remove(socket)
            runCatching { socket.close() }
            if (closed.get()) throw IOException("SOCKS5 connector is closed")
            throw if (t is IOException) t else IOException(t.message ?: "SOCKS5 failure", t)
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
        val snapshot = sockets.toList()
        sockets.clear()
        snapshot.forEach { runCatching { it.close() } }
    }
}

/**
 * Socket factory for the SSH transport. Every socket it creates is closed as
 * soon as the session's cancellation signal fires, so DISCONNECT during TCP
 * connect or SSH handshake unblocks immediately instead of waiting for the
 * connect timeout.
 */
private class CancellableSocketFactory(
    private val signal: CancellationSignal?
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

        fun connect(
            host: String,
            port: Int,
            username: String,
            password: String,
            signal: CancellationSignal? = null
        ): SSHClient {
            val client = SSHClient()
            client.addHostKeyVerifier(PromiscuousVerifier())
            client.connectTimeout = 20_000
            client.socketFactory = CancellableSocketFactory(signal)
            signal?.throwIfCancelled()
            try {
                client.connect(host, port)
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
