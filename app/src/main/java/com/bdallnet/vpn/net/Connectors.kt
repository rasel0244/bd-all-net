package com.bdallnet.vpn.net

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

/** A bidirectional byte stream owned by one tunnelled TCP connection. */
class Duplex(
    val input: InputStream,
    val output: OutputStream,
    private val closer: () -> Unit
) : Closeable {
    override fun close() {
        runCatching { closer() }
    }
}

/** Turns a destination (host/port) into a stream through the real tunnel. */
interface ProxyConnector : Closeable {
    fun openTcp(host: String, port: Int): Duplex
}

/** SOCKS5 client for the local Xray inbound. */
class Socks5Connector(
    private val socksHost: String,
    private val socksPort: Int,
    private val connectTimeoutMs: Int = 15_000
) : ProxyConnector {

    override fun openTcp(host: String, port: Int): Duplex {
        val socket = Socket()
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(socksHost, socksPort), connectTimeoutMs)
        socket.soTimeout = 30_000
        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            readFully(input, greeting)
            if (greeting[0] != 0x05.toByte()) throw IOException("SOCKS5: bad version")
            if (greeting[1] != 0x00.toByte()) throw IOException("SOCKS5: authentication required")

            val addr = host.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + addr.size + 2)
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
            return Duplex(input, out) { socket.close() }
        } catch (t: Throwable) {
            runCatching { socket.close() }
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

    override fun close() = Unit
}

/** SSH tunnel: every tunneled connection becomes an SSH direct-tcpip channel. */
class SshConnector(private val client: SSHClient) : ProxyConnector {

    override fun openTcp(host: String, port: Int): Duplex {
        val channel = client.newDirectConnection(host, port)
        channel.setAutoExpand(true)
        return Duplex(channel.inputStream, channel.outputStream) {
            runCatching { channel.close() }
        }
    }

    override fun close() {
        runCatching { client.disconnect() }
    }

    companion object {
        fun connect(host: String, port: Int, username: String, password: String): SSHClient {
            val client = SSHClient()
            client.addHostKeyVerifier(PromiscuousVerifier())
            client.connectTimeout = 20_000
            client.connect(host, port)
            try {
                client.authPassword(username, password)
            } catch (t: Throwable) {
                runCatching { client.disconnect() }
                throw IllegalStateException("SSH authentication failed: ${t.message}", t)
            }
            return client
        }
    }
}

/** Plain outbound socket (used when the profile asks for no proxy). */
class DirectConnector : ProxyConnector {
    override fun openTcp(host: String, port: Int): Duplex {
        val socket = Socket()
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(host, port), 15_000)
        return Duplex(socket.getInputStream(), socket.getOutputStream()) { socket.close() }
    }

    override fun close() = Unit
}

/** Describes how a [Profile] is turned into a [ProxyConnector]. */
fun Profile.describeEndpoint(): String = when (protocol) {
    Protocol.SLOWDNS -> "${dnsDomain.ifBlank { server }} (dnstt)"
    else -> "$server:$port"
}
