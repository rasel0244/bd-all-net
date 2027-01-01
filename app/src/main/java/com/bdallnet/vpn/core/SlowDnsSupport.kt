package com.bdallnet.vpn.core

/** Shared helpers for the SlowDNS (dnstt) client and its connectivity probes. */
object SlowDnsSupport {
    fun validAddress(value: String): Boolean {
        val raw = value.removeSurrounding("[", "]")
        if (':' in raw) return raw.matches(Regex("[0-9a-fA-F:.]+")) &&
            runCatching { java.net.InetAddress.getByName(raw) }.isSuccess
        if (raw != value || raw.equals("auto", true) || raw.length !in 1..253) return false
        val labels = raw.removeSuffix(".").split('.')
        if (labels.all { label -> label.all { it.isDigit() } }) return labels.size == 4 &&
            labels.all { (it.toIntOrNull() ?: -1) in 0..255 }
        return labels.all { it.matches(Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")) }
    }

    fun validResolver(value: String): Boolean {
        if (validAddress(value)) return true
        val port = value.substringAfterLast(':', "").toIntOrNull() ?: return false
        val host = value.substringBeforeLast(':')
        return port in 1..65535 && (':' !in host || host.startsWith('[')) && validAddress(host)
    }

    /** dnstt expects 64 hex digits; accept a base64 key and convert it. */
    fun normalizePubkey(raw: String): String {
        val cleaned = raw.trim().replace(":", "").replace(" ", "")
        if (Regex("^[0-9a-fA-F]{64}$").matches(cleaned)) return cleaned.lowercase()
        return try {
            val bytes = android.util.Base64.decode(cleaned, android.util.Base64.DEFAULT)
            if (bytes.size == 32) bytes.joinToString("") { "%02x".format(it) } else cleaned
        } catch (_: Throwable) {
            cleaned
        }
    }

    /**
     * Normalize a resolver spec to host:port (default port 53). A comma
     * separated chain is normalized entry by entry; "auto" is ignored.
     */
    fun normalizeResolver(raw: String, fallbackServer: String): String {
        val value = raw.trim().ifBlank { fallbackServer.trim() }
        if (value.isBlank()) return value
        return value.split(',').mapNotNull { part ->
            val item = part.trim()
            if (item.isBlank() || item.equals("auto", ignoreCase = true)) null else normalizeSingleResolver(item)
        }.joinToString(",")
    }

    /** The individual host:port entries of a (possibly chained) resolver spec. */
    fun normalizeResolverChain(raw: String, fallbackServer: String): List<String> =
        normalizeResolver(raw, fallbackServer)
            .split(',')
            .map { it.trim() }
            .filter { it.isNotBlank() }

    private fun normalizeSingleResolver(value: String): String {
        if (value.startsWith("[")) {
            return if (value.contains("]:")) value else "$value:53"
        }
        val colons = value.count { it == ':' }
        return when {
            colons == 0 -> "$value:53"
            colons == 1 -> value
            else -> "[$value]:53" // bare IPv6 literal
        }
    }

    data class HostPort(val host: String, val port: Int)

    /** Parse host:port, host, [ipv6]:port or ipv6. Returns null for an empty host. */
    fun parseHostPort(spec: String): HostPort? {
        val value = spec.trim()
        if (value.isEmpty()) return null
        if (value.startsWith("[")) {
            val end = value.indexOf(']')
            if (end <= 1) return null
            val host = value.substring(1, end)
            val port = value.substring(end + 1).removePrefix(":").toIntOrNull()?.takeIf { it in 1..65535 } ?: 53
            return HostPort(host, port)
        }
        val first = value.indexOf(':')
        val last = value.lastIndexOf(':')
        if (first == -1) return HostPort(value, 53)
        if (first == last) {
            val host = value.substring(0, first)
            val port = value.substring(first + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: 53
            return if (host.isBlank()) null else HostPort(host, port)
        }
        return HostPort(value, 53) // bare IPv6
    }
}
