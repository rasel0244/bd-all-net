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
        fun of(name: String?): Protocol {
            val raw = name?.trim().orEmpty()
            if (raw.equals("DNSTT", ignoreCase = true)) return SLOWDNS
            return entries.firstOrNull {
                it.name.equals(raw, ignoreCase = true) || it.label.equals(raw, ignoreCase = true)
            } ?: VLESS
        }
    }
}

enum class ResolverMode(val label: String) {
    AUTO("Automatic (AUTO)"),
    MANUAL("Manual DNS");

    companion object {
        fun of(name: String?): ResolverMode =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: AUTO
    }
}

enum class DnsType(
    val label: String,
    /** DNS QTYPE used for the real record probe, or null when unknown. */
    val qtype: Int?,
    /** True for record types the bundled dnstt-client can actually tunnel over. */
    val supported: Boolean,
    /** Alternate names accepted from imports, e.g. 1FTunnel's "1F" for SVCB. */
    val aliases: List<String> = emptyList()
) {
    AUTO("AUTO", null, true),
    /** HTTP Custom RX mode = HTTPS (QTYPE 65); bundled client takes -type HTTPS. */
    RX("RX", 65, true, listOf("HTTPS")),
    /** HTTP Custom FT = DNSKEY (QTYPE 48); supported by the HC client. */
    FT("FT", 48, false, listOf("DNSKEY")),
    /** HTTP Custom VX mode = SVCB (QTYPE 64); bundled client takes -type SVCB. */
    VX("VX", 64, true),
    ST("ST", null, false),
    TXT("TXT", 16, true),
    NULL("NULL", 10, true),
    NS("NS", 2, true),
    CNAME("CNAME", 5, true),
    MX("MX", 15, true),
    SRV("SRV", 33, true),
    A("A", 1, true),
    AAAA("AAAA", 28, true),
    /** 1FTunnel shows SVCB as "1F"; dnstt-client takes -type SVCB (QTYPE 64). */
    SVCB("1F (SVCB)", 64, true, listOf("1F")),
    /** Legacy persisted/imported value; tunneled as TXT. */
    DNSTT("DNSTT (legacy)", 16, true);

    /** True when the separate HTTP Custom HC client can tunnel this type. */
    val hcSupported: Boolean
        get() = this == AUTO || this == TXT || this == NULL || this == FT ||
            this == RX || this == VX || this == SVCB

    /** Argument passed to the separate HC client's -type flag. */
    val hcArg: String
        get() = when (this) {
            RX -> "RX"
            VX, SVCB -> "VX"
            FT -> "FT"
            NULL -> "NULL"
            else -> "TXT"
        }

    /** Argument passed to dnstt-client's -type flag. */
    val dnsttArg: String
        get() = when (this) {
            DNSTT -> "TXT"
            RX -> "HTTPS"
            VX -> "SVCB"
            else -> name
        }

    companion object {
        /**
         * Every DNS type shown in the editor, including the ones the bundled
         * dnstt-client cannot tunnel over. The unsupported entries are rendered
         * disabled with an explanation so the full reference list is visible
         * without ever claiming false support. The legacy DNSTT value stays
         * loadable/importable but is not offered for new profiles.
         */
        val menuEntries: List<DnsType> = entries.filter { it != DNSTT }

        /** Supported choices for validation and error text. */
        const val SUPPORTED_CHOICES = "AUTO, TXT, NULL, A, AAAA, NS, CNAME, MX, SRV, 1F (SVCB), RX or VX"

        /** Choices supported by the separate HTTP Custom HC client. */
        const val HC_CHOICES = "AUTO, TXT, NULL, FT, RX or VX"

        /** Strict lookup for imports; returns null for an unknown type. */
        fun parseExact(name: String?): DnsType? {
            val raw = name?.trim().orEmpty()
            if (raw.isEmpty()) return null
            return entries.firstOrNull { type ->
                type.name.equals(raw, ignoreCase = true) ||
                    type.label.equals(raw, ignoreCase = true) ||
                    type.aliases.any { it.equals(raw, ignoreCase = true) }
            }
        }

        fun of(name: String?): DnsType = parseExact(name) ?: AUTO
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
    /**
     * VLESS encryption value passed to Xray (`users[].encryption`).
     * "none" for standard VLESS (TLS or non-TLS); a server-supplied
     * `mlkem768x25519plus...` key when the server requires VLESS Encryption.
     */
    val vlessEncryption: String = "none",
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
    /** VMess cipher/security: auto, none, zero, aes-128-gcm or chacha20-poly1305. */
    val vmessSecurity: String = "auto",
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
    /**
     * Use the separate HTTP Custom SlowDNS HC client (proprietary HC release
     * authentication). Standard SlowDNS/dnstt profiles keep this false.
     */
    val hcMode: Boolean = false,
    /** SlowDNS HC: DNS/EDNS MTU advertised to the tunnel (HTTP Custom default 1232). */
    val mtu: Int = 1232,
    /** 0 = unlimited. */
    val expiresAt: Long = 0L,
    val remark: String = "",
    /**
     * True when the profile was imported from an encrypted `.bd` configuration
     * backup. Locked profiles stay usable for VPN connections but their
     * configuration details are hidden and view/edit/delete/copy/share/export
     * are blocked.
     */
    val locked: Boolean = false,
    /** Backup security mode that imported this locked profile (if known). */
    val lockMode: String = "",
    /** Original encrypted `.bd` file name, kept separate from the profile name. */
    val lockFileName: String = "",
    /** SHA-256 fingerprint of the encrypted `.bd` backup that imported this entry. */
    val lockBackupFingerprint: String = "",
    /**
     * Optional uTLS fingerprint for TLS ("chrome", "firefox", ...).
     * Blank or "none" keeps the default Go TLS fingerprint.
     */
    val tlsFingerprint: String = "",
    /**
     * Optional TLS ALPN list ("http/1.1", "h2" or "h2,http/1.1").
     * Blank preserves the legacy behavior (http/1.1 for WebSocket only).
     */
    val alpn: String = "",
    /** Allow invalid/self-signed TLS certificates. Off by default. */
    val allowInsecure: Boolean = false,
    /**
     * Explicit Xray multiplex setting for VLESS/VMess.
     * null means the profile predates the control; multiplex is OFF unless
     * the profile explicitly enables it.
     */
    val multiplex: Boolean? = null,
    /** Absent in older backups: preserve their original routing decision. */
    val slowDnsEnabled: Boolean? = null,
    val sshPayload: String = "",
    val sshProxy: String = "",
    val sshOptions: SshOptions = SshOptions()
) {
    val proxyOn: Boolean get() = sshOptions.enabled ?: sshProxy.isNotBlank()
    val slowDnsOn: Boolean get() = slowDnsEnabled ?: (protocol == Protocol.SLOWDNS ||
        (protocol.usesXray && dnsDomain.isNotBlank() && publicKey.isNotBlank()))

    fun toggleSlowDns(enabled: Boolean): Profile = copy(
        slowDnsEnabled = enabled,
        protocol = if (protocol.usesSsh) {
            if (enabled) Protocol.SLOWDNS else Protocol.SSH
        } else protocol,
        hcMode = hcMode || (enabled && slowDnsEnabled == null && !slowDnsOn &&
            dnsDomain.isBlank() && publicKey.isBlank() && dnsType == DnsType.AUTO)
    )

    fun selectProtocol(selection: Protocol): Profile = selectProtocol(selection, null)

    internal fun selectProtocol(selection: Protocol, restored: Profile?): Profile {
        val target = if (!selection.usesSsh) selection else if (slowDnsOn) Protocol.SLOWDNS else Protocol.SSH
        if (target == protocol) return this
        // Only profile metadata and the outer DNS transport belong to every tab.
        val fields = restored ?: Profile(id = id, protocol = target, port = target.defaultPort,
            security = if (target.usesSsh) "none" else "tls")
        return fields.copy(id = id, protocol = target, expiresAt = expiresAt, remark = remark,
            locked = locked, lockMode = lockMode, lockFileName = lockFileName,
            lockBackupFingerprint = lockBackupFingerprint,
            slowDnsEnabled = if (dnsDomain.isNotBlank() || protocol == Protocol.SLOWDNS) slowDnsOn else slowDnsEnabled,
            dnsDomain = dnsDomain, publicKey = publicKey, resolver = resolver, resolverMode = resolverMode,
            dnsType = dnsType, hcMode = hcMode, mtu = mtu)
    }

    fun withServer(link: Profile): Profile {
        if (link.protocol == Protocol.SSH) {
            val ssh = selectProtocol(Protocol.SSH)
            return ssh.copy(name = link.name.ifBlank { ssh.name }, server = link.server, port = link.port,
                username = link.username, password = link.password)
        }
        require(link.protocol.usesXray)
        val base = selectProtocol(link.protocol)
        return base.copy(name = link.name.ifBlank { base.name },
            server = link.server, port = link.port, uuid = if (link.protocol == Protocol.TROJAN) "" else link.uuid,
            password = if (link.protocol == Protocol.TROJAN) link.password else "",
            vlessEncryption = if (link.protocol == Protocol.VLESS) link.vlessEncryption else "none",
            security = link.security, sni = link.sni, wsHost = link.wsHost, wsPath = link.wsPath,
            alterId = link.alterId, vmessSecurity = link.vmessSecurity,
            tlsFingerprint = link.tlsFingerprint, alpn = link.alpn,
            allowInsecure = link.allowInsecure, multiplex = link.multiplex ?: base.multiplex)
    }
    val address: String get() = server.trim()

    /** Effective multiplex state for VLESS/VMess; OFF unless explicitly enabled. */
    fun resolvedMultiplex(): Boolean = multiplex ?: false

    /** Safe visible backup-file label for a locked entry (never a server name). */
    val lockedFileLabel: String
        get() = lockFileName.substringAfterLast('/').ifBlank { "locked-config.bd" }

    /**
     * Card title for a locked entry: the original profile name from the backup,
     * falling back to the backup filename only when the backup had no name.
     */
    val lockedDisplayTitle: String
        get() = name.trim().ifBlank { lockedFileLabel }

    val hasExpiry: Boolean get() = expiresAt > 0L

    val isExpired: Boolean
        get() = expiresAt > 0L && expiresAt <= System.currentTimeMillis()

    /** Whole days remaining; 0 when expired or when there is no expiry. */
    fun daysRemaining(now: Long = System.currentTimeMillis()): Long {
        if (expiresAt <= 0L) return 0L
        val diff = expiresAt - now
        if (diff <= 0L) return 0L
        return ((diff + DAY_MS - 1L) / DAY_MS).coerceAtLeast(1L)
    }

    /** Whole days since expiry; 0 when not expired or no expiry. */
    fun daysExpired(now: Long = System.currentTimeMillis()): Long {
        if (expiresAt <= 0L || expiresAt > now) return 0L
        return ((now - expiresAt + DAY_MS - 1L) / DAY_MS).coerceAtLeast(1L)
    }

    /**
     * True when this profile carries its traffic through a real DNSTT tunnel.
     * A tunnel needs both the nameserver (tunnel domain) and the server public
     * key; one without the other is rejected by validation.
     */
    val usesDnstt: Boolean
        get() = slowDnsOn && dnsDomain.isNotBlank() && publicKey.isNotBlank()

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("protocol", protocol.name)
        put("server", server)
        put("port", port)
        put("uuid", uuid)
        put("password", password)
        put("vlessEncryption", vlessEncryption)
        put("username", username)
        put("security", security)
        put("sni", sni)
        put("wsPath", wsPath)
        put("wsHost", wsHost)
        if (tlsFingerprint.isNotBlank()) put("tlsFingerprint", tlsFingerprint)
        if (alpn.isNotBlank()) put("alpn", alpn)
        if (allowInsecure) put("allowInsecure", true)
        multiplex?.let { put("multiplex", it) }
        put("alterId", alterId)
        put("vmessSecurity", vmessSecurity)
        put("dnsDomain", dnsDomain)
        slowDnsEnabled?.let { put("slowDnsEnabled", it) }
        if (sshPayload.isNotEmpty()) put("sshPayload", sshPayload)
        if (sshProxy.isNotEmpty()) put("sshProxy", sshProxy)
        sshOptions.enabled?.let { put("sshProxyEnabled", it) }
        if (sshOptions.username.isNotEmpty()) put("sshProxyUser", sshOptions.username)
        if (sshOptions.password.isNotEmpty()) put("sshProxyPassword", sshOptions.password)
        if (!sshOptions.payloadEnabled) put("sshPayloadEnabled", false)
        put("publicKey", publicKey)
        put("resolverMode", resolverMode.name)
        put("resolver", resolver)
        put("dnsType", dnsType.name)
        put("hcMode", hcMode)
        put("mtu", mtu)
        put("expiresAt", expiresAt)
        put("remark", remark)
        put("locked", locked)
        put("lockMode", lockMode)
        put("lockFileName", lockFileName)
        if (lockBackupFingerprint.isNotBlank()) {
            put("lockBackupFingerprint", lockBackupFingerprint)
        }
    }

    companion object {
        private const val DAY_MS = 24L * 60L * 60L * 1000L

        val TLS_FINGERPRINT_CHOICES: List<String> = listOf(
            "none", "chrome", "firefox", "safari", "ios", "android", "edge",
            "360", "qq", "random", "randomized"
        )

        val ALPN_CHOICES: List<String> = listOf("http/1.1", "h2", "h2,http/1.1")

        /** Lower-case fingerprint; blank stays blank (legacy default). */
        fun normalizeTlsFingerprint(raw: String?): String =
            raw?.trim()?.lowercase(java.util.Locale.ROOT).orEmpty()

        /** Canonical comma-separated ALPN list; blank stays blank (legacy default). */
        fun normalizeAlpn(raw: String?): String =
            raw.orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }.joinToString(",")

        fun tlsFingerprintSupported(raw: String?): Boolean {
            val value = normalizeTlsFingerprint(raw)
            return value.isEmpty() || value in TLS_FINGERPRINT_CHOICES
        }

        fun alpnSupported(raw: String?): Boolean {
            val value = normalizeAlpn(raw)
            if (value.isEmpty()) return true
            return value.split(',').all { it == "http/1.1" || it == "h2" }
        }

        fun parseOptionalBoolean(raw: Any?): Boolean? = when (raw) {
            is Boolean -> raw
            is String -> when (raw.trim().lowercase(java.util.Locale.ROOT)) {
                "true", "on", "1", "yes" -> true
                "false", "off", "0", "no" -> false
                else -> null
            }
            else -> null
        }

        fun fromJson(o: JSONObject): Profile {
            val resolver = o.optString("resolver")
            val modeRaw = o.optString("resolverMode")
            val multiplex = parseOptionalBoolean(o.opt("multiplex"))
            return Profile(
            id = o.optString("id", UUID.randomUUID().toString()),
            name = o.optString("name"),
            protocol = Protocol.of(o.optString("protocol")),
            server = o.optString("server"),
            port = o.optInt("port", 443),
            uuid = o.optString("uuid"),
            password = o.optString("password"),
            vlessEncryption = o.optString("vlessEncryption", "none").ifBlank { "none" },
            username = o.optString("username"),
            security = o.optString("security", "tls"),
            sni = o.optString("sni"),
            wsPath = o.optString("wsPath"),
            wsHost = o.optString("wsHost"),
            tlsFingerprint = normalizeTlsFingerprint(
                o.optString("tlsFingerprint").ifBlank { o.optString("fp") }
            ),
            alpn = normalizeAlpn(o.optString("alpn")),
            allowInsecure = o.optBoolean("allowInsecure", false) || o.optBoolean("insecure", false),
            multiplex = multiplex,
            slowDnsEnabled = parseOptionalBoolean(o.opt("slowDnsEnabled")),
            sshPayload = o.optString("sshPayload"),
            sshProxy = o.optString("sshProxy"),
            sshOptions = SshOptions(parseOptionalBoolean(o.opt("sshProxyEnabled")),
                o.optString("sshProxyUser"), o.optString("sshProxyPassword"), o.optBoolean("sshPayloadEnabled", true)),
            alterId = o.optInt("alterId", 0),
            vmessSecurity = o.optString("vmessSecurity", "auto").ifBlank { "auto" },
            dnsDomain = o.optString("dnsDomain"),
            publicKey = o.optString("publicKey"),
            resolverMode = if (modeRaw.isNotBlank()) ResolverMode.of(modeRaw)
                else if (resolver.isNotBlank()) ResolverMode.MANUAL else ResolverMode.AUTO,
            resolver = resolver,
            dnsType = DnsType.of(o.optString("dnsType")),
            hcMode = o.optBoolean("hcMode", false),
            mtu = o.optInt("mtu", 1232).let { if (it in 512..4096) it else 1232 },
            expiresAt = o.optLong("expiresAt", 0L),
            remark = o.optString("remark"),
            locked = o.optBoolean("locked", false),
            lockMode = o.optString("lockMode"),
            lockFileName = o.optString("lockFileName"),
            lockBackupFingerprint = o.optString("lockBackupFingerprint")
        )
        }
    }
}
