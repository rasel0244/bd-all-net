package com.bdallnet.vpn.model

import org.json.JSONObject
import java.util.UUID

enum class Protocol(val label: String, val defaultPort: Int) {
    VLESS("VLESS", 443),
    VMESS("VMess", 443),
    TROJAN("Trojan", 443),
    SSH("SSH", 22),
    SLOWDNS("SlowDNS", 22);

    /** Cores that are started as a local SOCKS5 proxy. */
    val usesXray: Boolean get() = this == VLESS || this == VMESS || this == TROJAN

    /** Transports that authenticate against an SSH server. */
    val usesSsh: Boolean get() = this == SSH || this == SLOWDNS

    companion object {
        fun of(name: String?): Protocol =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: VLESS
    }
}

enum class ResolverMode(val label: String) {
    AUTO("Automatic"),
    MANUAL("Manual");

    companion object {
        fun of(name: String?): ResolverMode =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: AUTO
    }
}

enum class DnsType(
    val label: String,
    /** DNS QTYPE used for the real record probe, or null when unknown. */
    val qtype: Int?,
    /** True only for record types the bundled dnstt core can actually tunnel over. */
    val supported: Boolean
) {
    AUTO("Automatic", null, true),
    DNSTT("DNSTT", 16, true),
    TXT("TXT", 16, true),
    NULL("NULL", 10, false),
    ST("ST", null, false),
    FT("FT", null, false),
    RX("RX", null, false),
    VX("VX", null, false),
    A("A", 1, false),
    AAAA("AAAA", 28, false);

    companion object {
        fun of(name: String?): DnsType =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: AUTO
    }
}

data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val protocol: Protocol = Protocol.VLESS,
    val server: String = "",
    val port: Int = 443,
    /** VLESS / VMess user id. */
    val uuid: String = "",
    /** Trojan password, SSH password or SSH private key passphrase. */
    val password: String = "",
    /** SSH login. */
    val username: String = "",
    /** none | tls */
    val security: String = "tls",
    val sni: String = "",
    /** Empty means plain TCP (no WebSocket upgrade). */
    val wsPath: String = "",
    val wsHost: String = "",
    /** VMess legacy id; 0 for AEAD. */
    val alterId: Int = 0,
    /** SlowDNS (dnstt): tunnel domain, e.g. slowdns.example.com */
    val dnsDomain: String = "",
    /** SlowDNS: base64 or hex server public key printed by dnstt-server. */
    val publicKey: String = "",
    /** SlowDNS: automatic or manual resolver selection. */
    val resolverMode: ResolverMode = ResolverMode.AUTO,
    /** SlowDNS: manual DNS resolver, host[:port] (defaults to server:53). */
    val resolver: String = "",
    /** SlowDNS: automatic or manual DNS type selection. */
    val dnsType: DnsType = DnsType.AUTO,
    /** 0 = unlimited. */
    val expiresAt: Long = 0L,
    val remark: String = ""
) {
    val address: String get() = server.trim()

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("protocol", protocol.name)
        put("server", server)
        put("port", port)
        put("uuid", uuid)
        put("password", password)
        put("username", username)
        put("security", security)
        put("sni", sni)
        put("wsPath", wsPath)
        put("wsHost", wsHost)
        put("alterId", alterId)
        put("dnsDomain", dnsDomain)
        put("publicKey", publicKey)
        put("resolverMode", resolverMode.name)
        put("resolver", resolver)
        put("dnsType", dnsType.name)
        put("expiresAt", expiresAt)
        put("remark", remark)
    }

    companion object {
        fun fromJson(o: JSONObject): Profile {
            val resolver = o.optString("resolver")
            val modeRaw = o.optString("resolverMode")
            return Profile(
            id = o.optString("id", UUID.randomUUID().toString()),
            name = o.optString("name"),
            protocol = Protocol.of(o.optString("protocol")),
            server = o.optString("server"),
            port = o.optInt("port", 443),
            uuid = o.optString("uuid"),
            password = o.optString("password"),
            username = o.optString("username"),
            security = o.optString("security", "tls"),
            sni = o.optString("sni"),
            wsPath = o.optString("wsPath"),
            wsHost = o.optString("wsHost"),
            alterId = o.optInt("alterId", 0),
            dnsDomain = o.optString("dnsDomain"),
            publicKey = o.optString("publicKey"),
            resolverMode = if (modeRaw.isNotBlank()) ResolverMode.of(modeRaw)
                else if (resolver.isNotBlank()) ResolverMode.MANUAL else ResolverMode.AUTO,
            resolver = resolver,
            dnsType = DnsType.of(o.optString("dnsType")),
            expiresAt = o.optLong("expiresAt", 0L),
            remark = o.optString("remark")
        )
        }
    }
}
