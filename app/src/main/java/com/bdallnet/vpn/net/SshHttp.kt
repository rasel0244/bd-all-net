package com.bdallnet.vpn.net

import java.io.IOException
import java.net.Socket
import java.util.concurrent.TimeUnit

internal object SshHttp {
    fun proxyAddress(raw: String): Pair<String, Int>? {
        val address = raw.trim()
        val port = address.substringAfterLast(':', "").toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val host = address.substringBeforeLast(':')
        if (host.contains(':') && !(host.startsWith('[') && host.endsWith(']'))) return null
        if (!com.bdallnet.vpn.core.SlowDnsSupport.validAddress(host)) return null
        return host.removeSurrounding("[", "]") to port
    }

    fun negotiate(socket: Socket, host: String, port: Int, payload: String, user: String = "", password: String = "") {
        require(host.none { it.isWhitespace() || it.isISOControl() })
        val target = if (':' in host && !host.startsWith('[')) "[$host]:$port" else "$host:$port"
        val request = payload.ifBlank { "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port]" }
            .replace("[host_port]", target).replace("[host]", host).replace("[port]", port.toString())
            .replace("[crlf]", "\n", ignoreCase = true).replace("\\r\\n", "\n")
            .replace("\r\n", "\n").trimEnd('\n').replace("\n", "\r\n")
        require(request.length <= 16384 && "\r\n\r\n" !in request && '\u0000' !in request)
        val original = socket.soTimeout
        try {
            val auth = if (user.isBlank()) "" else {
                require(':' !in user && !request.contains("Proxy-Authorization:", true))
                val value = java.util.Base64.getEncoder().encodeToString("$user:$password".toByteArray())
                "\r\nProxy-Authorization: Basic $value"
            }
            socket.getOutputStream().apply { write("$request$auth\r\n\r\n".toByteArray()); flush() }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
            val input = socket.getInputStream()
            val header = StringBuilder()
            // Never buffer beyond the HTTP headers: the next byte can be SSH's banner.
            while (header.length < 16384) {
                val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
                if (left <= 0) throw IOException("SSH proxy timed out")
                socket.soTimeout = left.toInt()
                val b = input.read()
                if (b < 0) throw IOException("SSH proxy closed during handshake")
                header.append(b.toChar())
                if (header.endsWith("\r\n\r\n")) {
                    val status = header.toString().substringBefore("\r\n")
                    if (!Regex("HTTP/1\\.[01] (200|101)( .*|)").matches(status)) throw IOException("SSH proxy rejected request")
                    return
                }
            }
            throw IOException("SSH proxy headers too large")
        } finally { if (!socket.isClosed) socket.soTimeout = original }
    }
}
