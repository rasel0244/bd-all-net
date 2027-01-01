package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.net.Duplex
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException

/**
 * Minimal DNS-over-HTTPS (RFC 8484) exchange over an already-opened tunneled
 * TCP stream. The stream is wrapped with [SSLEngine] so the same transport
 * works for every connector (Xray SOCKS5, SSH direct-tcpip, SlowDNS), and
 * every byte still travels through the active tunnel.
 */
internal object DnsOverHttps {
    data class Endpoint(val host: String, val path: String = "/dns-query") {
        val key: String get() = "doh://$host$path"
    }

    val ENDPOINTS = listOf(
        Endpoint("cloudflare-dns.com"),
        Endpoint("dns.google")
    )

    private const val MAX_RESPONSE_BYTES = 131_072

    private class DeadlineExceeded(message: String) : IOException(message)

    private val defaultTlsContext: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply { init(null, null, null) }
    }

    /**
     * Perform one HTTPS POST of [query] to [endpoint] over an already-opened
     * tunneled TCP stream. [budgetMs] bounds TLS handshake + HTTP exchange.
     * Returns the raw DNS wire response body after checking HTTP status and
     * completeness. The caller owns and closes [duplex].
     */
    fun exchange(
        duplex: Duplex,
        endpoint: Endpoint,
        query: ByteArray,
        budgetMs: Int,
        sslContext: SSLContext = defaultTlsContext
    ): ByteArray {
        val budget = budgetMs.coerceAtLeast(1)
        val deadline = System.nanoTime() + budget * 1_000_000L
        val engine = createEngine(sslContext, endpoint.host)
        val tls = TlsChannel(engine, duplex, deadline)
        val id = "${query[0].toInt() and 255}:${query[1].toInt() and 255}"
        var stage = "TLS handshake"
        fun event(message: String) = com.bdallnet.vpn.data.DiagnosticLog.event("DOH id=$id host=${endpoint.host} $message")
        try {
            event("TLS handshake begin; SNI=${endpoint.host}; hostname verification=HTTPS; ALPN=default; budgetMs=$budget")
            tls.handshake()
            event("TLS handshake complete; protocol=${engine.session.protocol}; cipher=${engine.session.cipherSuite}")
            stage = "HTTP request"
            val request = buildRequest(endpoint, query)
            tls.writeAll(request)
            event("HTTP POST sent; dnsBytes=${query.size}")
            stage = "HTTP response"
            val response = tls.readHttpResponse(MAX_RESPONSE_BYTES)
            val status = Regex("HTTP/[0-9.]+ [0-9]{3}").find(String(response, StandardCharsets.US_ASCII).substringBefore("\r\n"))?.value ?: "invalid status line"
            event("HTTP response received; bytes=${response.size}; status=$status")
            stage = "HTTP validation"
            val body = parseHttpBody(response)
            event("HTTP validation complete; dnsBytes=${body.size}")
            return body
        } catch (t: Throwable) {
            event("$stage failed: ${t.javaClass.name}: ${t.message}; cause=${t.cause?.javaClass?.name}: ${t.cause?.message}")
            throw t
        }
    }

    /** Reuse the verified TLS channel; all I/O stays on the supplied proxy stream. */
    val internetChecks = listOf(Endpoint("www.cloudflare.com", "/cdn-cgi/trace"), Endpoint("www.google.com", "/robots.txt"))

    fun verifyInternet(duplex: Duplex, endpoint: Endpoint, deadlineNs: Long) {
        val tls = TlsChannel(createEngine(defaultTlsContext, endpoint.host), duplex, deadlineNs)
        tls.handshake()
        tls.writeAll("GET ${endpoint.path} HTTP/1.1\r\nHost: ${endpoint.host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
        requireInternetBody(tls.readHttpResponse(65536), endpoint)
    }

    internal fun requireInternetBody(response: ByteArray, endpoint: Endpoint) {
        val body = parseHttpBody(response).toString(Charsets.UTF_8)
        val valid = when (endpoint) {
            internetChecks[0] -> body.lineSequence().any { it == "h=${endpoint.host}" } && body.contains("\ntls=TLS")
            internetChecks[1] -> body.startsWith("User-agent:") && body.contains("\nDisallow: /")
            else -> false
        }
        if (!valid) throw IOException("Unexpected HTTPS payload")
    }

    private fun createEngine(context: SSLContext, host: String): SSLEngine {
        val engine = context.createSSLEngine(host, 443)
        engine.useClientMode = true
        val params = engine.sslParameters
        // Verify the certificate matches the HTTPS endpoint host. The TCP
        // path is already inside the tunnel; this prevents a substituted
        // certificate from answering DNS queries.
        params.endpointIdentificationAlgorithm = "HTTPS"
        runCatching { params.serverNames = listOf(SNIHostName(host)) }
        engine.sslParameters = params
        engine.beginHandshake()
        return engine
    }

    private fun buildRequest(endpoint: Endpoint, query: ByteArray): ByteArray {
        val head = "POST ${endpoint.path} HTTP/1.1\r\n" +
            "Host: ${endpoint.host}\r\n" +
            "User-Agent: BDAllNet-DNS/1.0\r\n" +
            "Accept: application/dns-message\r\n" +
            "Content-Type: application/dns-message\r\n" +
            "Content-Length: ${query.size}\r\n" +
            "Connection: close\r\n\r\n"
        val headBytes = head.toByteArray(StandardCharsets.US_ASCII)
        val out = ByteArray(headBytes.size + query.size)
        headBytes.copyInto(out, 0)
        query.copyInto(out, headBytes.size)
        return out
    }

    private class TlsChannel(
        private val engine: SSLEngine,
        private val duplex: Duplex,
        private val deadlineNs: Long
    ) {
        private var peerNetBuf: ByteBuffer =
            ByteBuffer.allocate(maxOf(engine.session.packetBufferSize, 16_384) + 64)
        private val peerAppBuf: ByteBuffer =
            ByteBuffer.allocate(maxOf(engine.session.applicationBufferSize, 16_384) + 64)
        private var netOutBuf: ByteBuffer =
            ByteBuffer.allocate(maxOf(engine.session.packetBufferSize, 16_384) + 64)
        private var appOut = ByteArray(0)
        private var firstPeerBytes = false

        private fun remainingMs(): Long =
            TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())

        private fun checkDeadline() {
            if (remainingMs() <= 0L) throw DeadlineExceeded("DoH TLS exchange timed out")
        }

        private fun flushNetOut() {
            netOutBuf.flip()
            val out = duplex.output
            while (netOutBuf.hasRemaining()) {
                out.write(netOutBuf.array(), netOutBuf.arrayOffset() + netOutBuf.position(), netOutBuf.remaining())
                netOutBuf.position(netOutBuf.limit())
            }
            netOutBuf.clear()
            out.flush()
        }

        private fun wrapAndFlush(bytes: ByteArray = ByteArray(0), offset: Int = 0, len: Int = 0) {
            var pos = offset
            var left = len
            var spins = 0
            do {
                netOutBuf.clear()
                val src = if (left > 0) ByteBuffer.wrap(bytes, pos, left) else ByteBuffer.allocate(0)
                val result = engine.wrap(src, netOutBuf)
                flushNetOut()
                pos += result.bytesConsumed()
                left -= result.bytesConsumed()
                if (result.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                    // The session's packet buffer size should prevent this;
                    // grow defensively if a provider asks for more.
                    growNetOut()
                    if (++spins > 32) throw IOException("DoH TLS wrap overflow loop")
                    continue
                }
                if (result.status == SSLEngineResult.Status.CLOSED) {
                    throw IOException("DoH TLS channel closed while writing")
                }
                handleTasks()
                if (left > 0 && result.bytesConsumed() == 0) {
                    throw IOException(
                        "DoH TLS wrap made no progress (status=${result.status}, " +
                            "handshake=${result.handshakeStatus}, produced=${result.bytesProduced()})"
                    )
                }
                if (++spins > 256) throw IOException("DoH TLS wrap loop")
            } while (left > 0)
        }

        private fun growNetOut() {
            netOutBuf = ByteBuffer.allocate(maxOf(netOutBuf.capacity() * 2, 1024))
        }

        /**
         * Append at least one byte from the tunnel to [peerNetBuf], which
         * must be in write mode (position = data end, limit = capacity).
         * Returns false on EOF. Callers flip before unwrap and compact after.
         */
        private fun readMoreNet(): Boolean {
            if (!peerNetBuf.hasRemaining()) {
                val bigger = ByteBuffer.allocate(peerNetBuf.capacity() * 2)
                peerNetBuf.flip()
                bigger.put(peerNetBuf)
                peerNetBuf = bigger
            }
            var n: Int
            do {
                checkDeadline()
                n = duplex.input.read(
                    peerNetBuf.array(),
                    peerNetBuf.arrayOffset() + peerNetBuf.position(),
                    peerNetBuf.remaining()
                )
                if (n < 0) return false
            } while (n == 0)
            peerNetBuf.position(peerNetBuf.position() + n)
            if (!firstPeerBytes) {
                firstPeerBytes = true
                com.bdallnet.vpn.data.DiagnosticLog.event("DOH TLS peer bytes received; host=${engine.peerHost}; bytes=$n")
            }
            return true
        }

        private fun handleTasks() {
            var task = engine.delegatedTask
            while (task != null) {
                task.run()
                task = engine.delegatedTask
            }
        }

        fun handshake() {
            peerNetBuf.clear()
            var sentClientHello = false
            while (true) {
                checkDeadline()
                val status = engine.handshakeStatus
                when (status) {
                    SSLEngineResult.HandshakeStatus.FINISHED -> return
                    SSLEngineResult.HandshakeStatus.NEED_TASK -> handleTasks()
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        wrapAndFlush()
                        if (!sentClientHello) com.bdallnet.vpn.data.DiagnosticLog.event("DOH TLS ClientHello sent; host=${engine.peerHost}")
                        sentClientHello = true
                    }
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        if (!sentClientHello) {
                            wrapAndFlush()
                            sentClientHello = true
                            continue
                        }
                        if (peerNetBuf.position() == 0) {
                            if (!readMoreNet()) {
                                throw EOFException("DoH TLS peer closed during handshake")
                            }
                        }
                        peerNetBuf.flip()
                        peerAppBuf.clear()
                        val result = engine.unwrap(peerNetBuf, peerAppBuf)
                        peerNetBuf.compact()
                        when (result.status) {
                            SSLEngineResult.Status.OK -> {
                                // No application data is valid before handshake.
                                peerAppBuf.clear()
                                if (result.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED ||
                                    engine.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED
                                ) {
                                    return
                                }
                            }
                            SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                                // The peerNetBuf was compacted into write mode;
                                // it holds a partial TLS record, so read more
                                // bytes before unwrapping again.
                                if (!readMoreNet()) {
                                    throw EOFException("DoH TLS peer closed during handshake")
                                }
                            }
                            SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                                throw IOException("DoH TLS handshake application buffer overflow")
                            }
                            SSLEngineResult.Status.CLOSED -> throw IOException("DoH TLS handshake closed")
                        }
                    }
                    SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING -> return
                    null -> throw IOException("DoH TLS handshake state unavailable")
                }
            }
        }

        fun writeAll(bytes: ByteArray) {
            checkDeadline()
            wrapAndFlush(bytes, 0, bytes.size)
        }

        fun readHttpResponse(maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream(2048)
            var peerClosed = false
            while (true) {
                checkDeadline()
                // Drain any decrypted application bytes left from prior unwrap.
                if (appOut.isNotEmpty()) {
                    out.write(appOut)
                    appOut = ByteArray(0)
                    if (out.size() > maxBytes) throw IOException("DoH HTTP response too large")
                    if (httpResponseComplete(out.toByteArray())) break
                }
                if (peerClosed) break
                val status = engine.handshakeStatus
                if (status == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                    handleTasks()
                    continue
                }
                if (status == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                    wrapAndFlush()
                    continue
                }
                if (peerNetBuf.position() == 0) {
                    if (!readMoreNet()) {
                        peerClosed = true
                        continue
                    }
                }
                peerNetBuf.flip()
                peerAppBuf.clear()
                val result = engine.unwrap(peerNetBuf, peerAppBuf)
                peerNetBuf.compact()
                when (result.status) {
                    SSLEngineResult.Status.OK -> {
                        peerAppBuf.flip()
                        if (peerAppBuf.hasRemaining()) {
                            val chunk = ByteArray(peerAppBuf.remaining())
                            peerAppBuf.get(chunk)
                            appOut = if (appOut.isEmpty()) chunk else appOut + chunk
                        }
                    }
                    SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                        // peerNetBuf is compacted and holds a partial record;
                        // pull more bytes from the tunnel before unwrapping.
                        if (!readMoreNet()) peerClosed = true
                    }
                    SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                        throw IOException("DoH TLS application buffer overflow")
                    }
                    SSLEngineResult.Status.CLOSED -> {
                        peerClosed = true
                    }
                }
            }
            if (appOut.isNotEmpty()) {
                out.write(appOut)
                appOut = ByteArray(0)
            }
            if (out.size() > maxBytes) throw IOException("DoH HTTP response too large")
            if (out.size() == 0) throw IOException("DoH TLS response was empty")
            return out.toByteArray()
        }
    }

    private fun tryParseHeaders(bytes: ByteArray): Triple<Int, Map<String, String>, Int>? {
        var headerEnd = -1
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == '\r'.code.toByte() && bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() && bytes[i + 3] == '\n'.code.toByte()
            ) {
                headerEnd = i
                break
            }
        }
        if (headerEnd < 0) return null
        val head = String(bytes, 0, headerEnd, StandardCharsets.ISO_8859_1)
        val lines = head.split("\r\n")
        if (lines.isEmpty()) return null
        val statusParts = lines[0].split(' ')
        if (statusParts.size < 2 || !statusParts[0].startsWith("HTTP/")) return null
        val status = statusParts[1].toIntOrNull() ?: return null
        val headers = HashMap<String, String>()
        for (i in 1 until lines.size) {
            val colon = lines[i].indexOf(':')
            if (colon <= 0) continue
            val name = lines[i].substring(0, colon).trim().lowercase(Locale.ROOT)
            val value = lines[i].substring(colon + 1).trim()
            headers[name] = value
        }
        return Triple(status, headers, headerEnd + 4)
    }

    private fun decodeChunked(body: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (true) {
            var lineEnd = -1
            var i = pos
            while (i + 1 < body.size) {
                if (body[i] == '\r'.code.toByte() && body[i + 1] == '\n'.code.toByte()) {
                    lineEnd = i
                    break
                }
                i++
            }
            if (lineEnd < 0) return null
            val sizeLine = String(body, pos, lineEnd - pos, StandardCharsets.US_ASCII)
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
            pos = lineEnd + 2
            if (size == 0) {
                // Trailer section ends with CRLF (empty trailers = single CRLF).
                return if (pos <= body.size) out.toByteArray() else null
            }
            if (pos + size + 2 > body.size) return null
            out.write(body, pos, size)
            pos += size
            if (body[pos] != '\r'.code.toByte() || body[pos + 1] != '\n'.code.toByte()) return null
            pos += 2
        }
    }

    private fun httpResponseComplete(bytes: ByteArray): Boolean {
        val parsed = tryParseHeaders(bytes) ?: return false
        val (status, headers, bodyStart) = parsed
        if (status <= 0) return false
        if (headers["transfer-encoding"]?.lowercase(Locale.ROOT)?.contains("chunked") == true) {
            return decodeChunked(bytes.copyOfRange(bodyStart, bytes.size)) != null
        }
        val length = headers["content-length"]?.trim()?.toIntOrNull()
        if (length != null) return bytes.size - bodyStart >= length
        return false
    }

    private fun parseHttpBody(bytes: ByteArray): ByteArray {
        val parsed = tryParseHeaders(bytes)
            ?: throw IOException("DoH response has no complete HTTP headers")
        val (status, headers, bodyStart) = parsed
        if (status != 200) throw IOException("DoH HTTP status $status")
        val rawBody = bytes.copyOfRange(bodyStart, bytes.size)
        val body = if (headers["transfer-encoding"]?.lowercase(Locale.ROOT)?.contains("chunked") == true) {
            decodeChunked(rawBody) ?: throw IOException("DoH response has truncated chunked body")
        } else {
            val length = headers["content-length"]?.trim()?.toIntOrNull()
            if (length != null) {
                if (rawBody.size < length) throw IOException("DoH response body truncated ($rawBody.size < $length)")
                rawBody.copyOfRange(0, length)
            } else {
                rawBody
            }
        }
        if (body.size < 12) throw IOException("DoH response is not a DNS message")
        return body
    }
}
