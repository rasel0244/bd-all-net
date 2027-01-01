package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol

/**
 * Generates the Xray-core config for one connect attempt.
 *
 * Pure Kotlin (no `org.json`) so the exact emitted JSON can be asserted by JVM
 * unit tests and dumped for validation against the bundled core binary.
 *
 * Two rules matter for the bundled core (Xray 26.12+):
 *  - `tlsSettings.allowInsecure` no longer exists. Emitting it makes the whole
 *    config fail to load, so it is never written.
 *  - relaxed TLS is expressed as `pinnedPeerCertSha256` (64 lower-case hex
 *    characters, one string) and optionally `verifyPeerCertByName`.
 */
object XrayConfigBuilder {

    /**
     * Inner VLESS/VMess sessions carried per transport connection when
     * multiplex is on. `settings.multiplex` is the key the bundled core
     * (Xray 26.12.22) actually honours: measured against the real core, 40
     * parallel streams over one outbound produced 15 transport connections
     * with this key and 200 without it (5x retry each), while the
     * `outbound.mux` form produced 200 as well. Keeping the number of
     * concurrent SlowDNS-bridge accepts far below the HC client's ~50
     * connection cliff is what makes the bridge stay alive.
     */
    const val MUX_MAX_INNER_CONNS = 8

    /**
     * How aggressively the mux transport notices a dead carrier link. When the
     * underlying bridge stream breaks, non-zero values make the core drop the
     * session after a few lost pings and build a new one, instead of parking
     * every new stream on the dead multiplexer and re-dialing per stream. The
     * diagnostic showed `EOF` storms that only cleared after a full client
     * restart, which is what a mux that never re-dials looks like.
     */
    const val MUX_MAX_IDLE_MINUTES = 2
    const val MUX_PING_INTERVAL_SECONDS = 10

    /**
     * Multiplex decision for one profile.
     *
     * Xray multiplex stays opt-in for ordinary profiles, but a SlowDNS
     * (dnstt/HC) bridge cannot safely carry Xray's default one-connection-per-
     * destination dialing: the bundled HC client stops serving once roughly 50
     * local connections are open at the same time (measured against the
     * shipped libhcslowdns.so: 40/45 stayed open, a 50-connection burst left
     * the listener permanently dead and every later connect was refused), and
     * that is exactly the "failed to dial to 127.0.0.1:10086 > EOF" storm.
     * Multiplex collapses an app's parallel streams onto a small number of
     * transport connections, so over a SlowDNS bridge it is on by default
     * unless the profile explicitly turned it off.
     */
    fun shouldUseMultiplex(profile: Profile): Boolean {
        if (profile.protocol != Protocol.VLESS && profile.protocol != Protocol.VMESS) return false
        if (profile.usesDnstt) return profile.multiplex ?: true
        return profile.resolvedMultiplex()
    }

    /** Server name used for TLS and the WebSocket Host header. */
    fun serverName(profile: Profile): String =
        profile.sni.trim().ifBlank { profile.server.trim() }

    fun wsHost(profile: Profile): String =
        profile.wsHost.trim().ifBlank { serverName(profile) }

    fun network(profile: Profile): String = if (profile.wsPath.isNotBlank()) "ws" else "tcp"

    fun usesTls(profile: Profile): Boolean = profile.security.equals("tls", true)

    /**
     * alpn list. Legacy profiles without an explicit ALPN field keep the
     * original behaviour: `http/1.1` only for WebSocket.
     */
    fun alpn(profile: Profile): List<String> {
        if (profile.alpn.isBlank()) {
            return if (profile.wsPath.isNotBlank()) listOf("http/1.1") else emptyList()
        }
        return profile.alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    }

    fun fingerprint(profile: Profile): String {
        val fp = profile.tlsFingerprint.trim().lowercase()
        return if (fp.isBlank() || fp == "none") "" else fp
    }

    enum class TlsMode { NONE, SYSTEM_CA, PINNED }

    data class TlsPlan(
        val mode: TlsMode,
        val serverName: String,
        val pin: String,
        val verifyByName: String,
        /** Profile asked to skip verification and no pin could be learned. */
        val degradedToSystemCa: Boolean
    )

    /**
     * Decide how TLS is set up. [pin] is a leaf SHA-256 captured for a profile
     * that requested relaxed verification; it is empty for normal profiles.
     */
    fun tlsPlan(profile: Profile, pin: String?): TlsPlan {
        val name = serverName(profile)
        if (!usesTls(profile)) {
            return TlsPlan(TlsMode.NONE, name, "", "", degradedToSystemCa = false)
        }
        val normalized = XrayTlsPolicy.pinnedPeerCertSha256(pin)
        if (profile.allowInsecure) {
            if (normalized.isNotEmpty()) {
                return TlsPlan(
                    mode = TlsMode.PINNED,
                    serverName = name,
                    pin = normalized,
                    verifyByName = XrayTlsPolicy.verifyPeerCertByName(name, normalized),
                    degradedToSystemCa = false
                )
            }
            return TlsPlan(
                mode = TlsMode.SYSTEM_CA,
                serverName = name,
                pin = "",
                verifyByName = "",
                degradedToSystemCa = true
            )
        }
        return TlsPlan(TlsMode.SYSTEM_CA, name, "", "", degradedToSystemCa = false)
    }

    /**
     * Mux settings in the form the bundled core actually honours. The idle and
     * ping keys make a broken mux transport fail fast enough to be replaced by
     * a fresh one instead of pinning every later stream to a dead session.
     */
    private fun muxSettings(): Json = Json.obj().apply {
        put("maxInnerConns", MUX_MAX_INNER_CONNS)
        put("maxIdleMinutes", MUX_MAX_IDLE_MINUTES)
        put("pingIntervalSeconds", MUX_PING_INTERVAL_SECONDS)
    }

    /**
     * Build the config JSON. [endpointHost]/[endpointPort] override the dial
     * address (local SlowDNS bridge) while TLS/SNI keeps the real server name.
     */
    fun build(
        profile: Profile,
        socksPort: Int,
        endpointHost: String? = null,
        endpointPort: Int? = null,
        multiplex: Boolean = false,
        pin: String? = null,
        logLevel: String = "info"
    ): String {
        val targetHost = profile.server.trim()
        val host = endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: targetHost
        val port = endpointPort ?: profile.port
        val plan = tlsPlan(profile, pin)

        val stream = Json.obj()
        stream.put("network", network(profile))
        when (plan.mode) {
            TlsMode.NONE -> stream.put("security", "none")
            TlsMode.SYSTEM_CA, TlsMode.PINNED -> {
                stream.put("security", "tls")
                val tls = Json.obj()
                tls.put("serverName", plan.serverName)
                val fp = fingerprint(profile)
                if (fp.isNotEmpty()) tls.put("fingerprint", fp)
                val alpn = alpn(profile)
                if (alpn.isNotEmpty()) tls.put("alpn", Json.array(alpn))
                if (plan.mode == TlsMode.PINNED) {
                    tls.put("pinnedPeerCertSha256", plan.pin)
                    if (plan.verifyByName.isNotEmpty()) {
                        tls.put("verifyPeerCertByName", plan.verifyByName)
                    }
                }
                stream.put("tlsSettings", tls)
            }
        }
        if (profile.wsPath.isNotBlank()) {
            stream.put("wsSettings", Json.obj().apply {
                put("path", profile.wsPath)
                put("host", wsHost(profile))
            })
        }
        // Keep long-lived tunnel sockets responsive on mobile networks and let
        // TCP keepalive actually fire: with a keepalive interval alone the
        // kernel idle default (7200 s) means probes never start during a
        // NAT rebinding, so a dead carrier path was only noticed by Xray's own
        // read timeout. All three keys are accepted by the bundled core.
        stream.put("sockopt", Json.obj().apply {
            put("tcpNoDelay", true)
            put("tcpKeepAliveInterval", 30)
            put("tcpKeepAliveIdle", 30)
        })

        val outbound = Json.obj()
        // Xray-core 26.12+ uses flat outbound settings (address/port at the top
        // of settings); the legacy vnext/servers arrays were removed.
        when (profile.protocol) {
            Protocol.VLESS -> {
                outbound.put("protocol", "vless")
                outbound.put("settings", Json.obj().apply {
                    put("address", host)
                    put("port", port)
                    put("id", profile.uuid.trim())
                    put("encryption", profile.vlessEncryption.trim().ifBlank { "none" })
                    put("flow", "")
                    if (multiplex) put("multiplex", muxSettings())
                })
            }
            Protocol.VMESS -> {
                outbound.put("protocol", "vmess")
                outbound.put("settings", Json.obj().apply {
                    put("address", host)
                    put("port", port)
                    put("id", profile.uuid.trim())
                    put("security", profile.vmessSecurity.ifBlank { "auto" })
                    if (multiplex) put("multiplex", muxSettings())
                })
            }
            Protocol.TROJAN -> {
                outbound.put("protocol", "trojan")
                outbound.put("settings", Json.obj().apply {
                    put("address", host)
                    put("port", port)
                    put("password", profile.password)
                })
            }
            else -> throw IllegalArgumentException(
                "${profile.protocol.label} is not handled by Xray"
            )
        }
        outbound.put("streamSettings", stream)
        outbound.put("tag", "proxy")

        val root = Json.obj()
        root.put("log", Json.obj().apply { put("loglevel", logLevel) })
        root.put("inbounds", Json.array(listOf(Json.obj().apply {
            put("tag", "socks-in")
            put("listen", "127.0.0.1")
            put("port", socksPort)
            put("protocol", "socks")
            put("settings", Json.obj().apply {
                put("auth", "noauth")
                // Plain UDP (inner DNS/53) must traverse the same outbound as
                // apps' TCP traffic.
                put("udp", true)
            })
        })))
        // Keep DNS frames out of the bulk upload mux queue. Both carriers
        // use the same HC bridge, credentials, TLS and multiplex settings.
        val separateDns = multiplex && profile.hcMode && profile.usesDnstt &&
            endpointHost == "127.0.0.1" &&
            (profile.protocol == Protocol.VLESS || profile.protocol == Protocol.VMESS)
        val outbounds = mutableListOf(outbound)
        if (separateDns) outbounds.add(outbound.withTag("dns-proxy"))
        root.put("outbounds", Json.array(outbounds))
        root.put("routing", Json.obj().apply {
            put("domainStrategy", "AsIs")
            put("rules", Json.array(listOf(Json.obj().apply {
                put("type", "field")
                put("port", "53")
                put("outboundTag", if (separateDns) "dns-proxy" else "proxy")
            })))
        })
        // Compact output: the core reads it once, and a smaller config means a
        // smaller write plus a byte-identical file that tests can assert on.
        return root.render(0)
    }

    /**
     * Minimal insertion-ordered JSON writer. Deliberately tiny and free of
     * Android/`org.json` so unit tests assert the real bytes the core receives.
     */
    internal class Json private constructor(private val isArray: Boolean) {
        private val entries = ArrayList<Pair<String, Any?>>()

        companion object {
            fun obj(): Json = Json(false)
            fun array(values: List<Any?>): Json = Json(true).also { j ->
                values.forEach { j.entries.add("" to it) }
            }
        }

        fun withTag(tag: String): Json = obj().also { copy ->
            for ((key, value) in entries) copy.put(key, if (key == "tag") tag else value)
        }

        fun put(key: String, value: Any?): Json {
            entries.add(key to value)
            return this
        }

        fun render(indent: Int = 0): String = StringBuilder().also { sb ->
            write(sb, indent, 0)
        }.toString()

        private fun write(sb: StringBuilder, indent: Int, depth: Int) {
            val pad = " ".repeat(indent * (depth + 1))
            val padEnd = " ".repeat(indent * depth)
            val nl = if (indent > 0) "\n" else ""
            if (isArray) {
                sb.append('[')
                entries.forEachIndexed { i, (_, v) ->
                    if (i > 0) sb.append(',')
                    sb.append(nl).append(pad)
                    writeValue(sb, v, indent, depth + 1)
                }
                if (entries.isNotEmpty()) sb.append(nl).append(padEnd)
                sb.append(']')
                return
            }
            sb.append('{')
            entries.forEachIndexed { i, (k, v) ->
                if (i > 0) sb.append(',')
                sb.append(nl).append(pad)
                sb.append(quote(k)).append(':')
                if (indent > 0) sb.append(' ')
                writeValue(sb, v, indent, depth + 1)
            }
            if (entries.isNotEmpty()) sb.append(nl).append(padEnd)
            sb.append('}')
        }

        private fun writeValue(sb: StringBuilder, value: Any?, indent: Int, depth: Int) {
            when (value) {
                null -> sb.append("null")
                is Json -> value.write(sb, indent, depth)
                is Boolean -> sb.append(value.toString())
                is Int, is Long -> sb.append(value.toString())
                is Double -> sb.append(value.toString())
                is String -> sb.append(quote(value))
                else -> sb.append(quote(value.toString()))
            }
        }

        private fun quote(s: String): String {
            val sb = StringBuilder(s.length + 2)
            sb.append('"')
            for (c in s) {
                when (c) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    else -> if (c < ' ') {
                        sb.append("\\u").append(String.format("%04x", c.code))
                    } else {
                        sb.append(c)
                    }
                }
            }
            sb.append('"')
            return sb.toString()
        }
    }
}
