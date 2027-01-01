package com.bdallnet.vpn.data

import android.net.Uri
import android.util.Base64
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.model.ResolverMode
import org.json.JSONObject
import java.util.Locale

data class LinkImportResult(
    val profiles: List<Profile>,
    val skipped: List<String>
)

/**
 * Parses raw share links (`vless://`, `vmess://`, `trojan://`) and account
 * cards/subscription text that contain them.
 *
 * Supported transports match what the bundled Xray-core outbound supports in
 * this app: WebSocket and plain TCP, with TLS or no TLS. Links using xhttp,
 * gRPC or Reality are skipped with an explicit message instead of being
 * imported as a profile that cannot connect.
 *
 * SlowDNS metadata printed on the TRICKBUZZ account card (SlowDNS host,
 * Nameserver, Public Key) is attached to a VLESS link that targets the local
 * tunnel endpoint (127.0.0.1 / localhost), creating a SlowDNS-tunnelled VLESS
 * profile. Direct links are never given SlowDNS fields, so they keep
 * connecting directly.
 */
object LinkImporter {

    private const val MAX_INPUT_CHARS = 512 * 1024
    private const val MAX_PROFILES = 100

    internal val UUID_REGEX = Regex(
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    private val HEX64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val LINK_REGEX = Regex("(?:vless|vmess|trojan|ssh)://[^\\s<>\"']+", RegexOption.IGNORE_CASE)
    internal val VMESS_SECURITY = setOf("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305")

    private data class SlowDnsMeta(
        val host: String = "",
        val nameserver: String = "",
        val publicKey: String = "",
        val hcMode: Boolean = false,
        val mtu: Int = 1232,
        val dnsType: DnsType = DnsType.AUTO
    )

    fun parse(text: String): LinkImportResult = parse(text, false)

    // A missing mux flag leaves an editor draft's setting intact. Standalone
    // imports keep their existing explicit OFF default.
    fun parseForEditor(text: String): LinkImportResult = parse(text, true)

    private fun parse(text: String, editing: Boolean): LinkImportResult {
        if (text.length > MAX_INPUT_CHARS) {
            throw VdnsException("Pasted text is too large (limit ${MAX_INPUT_CHARS / 1024} KB).")
        }
        val cleaned = text.replace("\uFEFF", "").trim()
        if (cleaned.isEmpty()) {
            throw VdnsException("Paste a VLESS, VMess, Trojan or SSH link, account card or JSON config.")
        }
        if (cleaned.startsWith("{") || cleaned.startsWith("[")) {
            return parseJsonConfig(cleaned)
        }

        val meta = extractSlowDnsMeta(cleaned)
        val links = LINK_REGEX.findAll(cleaned)
            .map {
                val link = htmlUnescape(it.value).trimEnd('.', ',', ';', ')', '}')
                if (link.startsWith("ssh://", true) && link.substringAfter('@').startsWith('[')) link
                else link.trimEnd(']')
            }
            .distinct()
            .toList()
        if (links.isEmpty()) {
            throw VdnsException(
                "No VLESS, VMess, Trojan or SSH link found."
            )
        }
        if (links.size > MAX_PROFILES) {
            throw VdnsException("Too many links (limit $MAX_PROFILES).")
        }

        val profiles = mutableListOf<Profile>()
        val skipped = mutableListOf<String>()
        val usedNames = mutableMapOf<String, Int>()
        for (link in links) {
            try {
                val profile = parseLink(link, meta, editing) ?: continue
                val uniqueName = uniqueName(profile.name.ifBlank { profile.server }, usedNames)
                profiles += profile.copy(name = uniqueName)
            } catch (e: VdnsException) {
                skipped += "${link.substringBefore("://")} link: ${e.message}"
            }
        }
        if (profiles.isEmpty()) {
            throw VdnsException(
                "None of the ${links.size} link(s) could be imported: " + skipped.joinToString("; ")
            )
        }
        return LinkImportResult(profiles = profiles, skipped = skipped)
    }

    /**
     * Pasted V2Ray/Xray JSON configs use the same nested parser as `.vdns`
     * imports (outbounds[].settings.vnext/streamSettings/tlsSettings), so
     * fingerprint, ALPN, SNI and WebSocket fields are not lost on paste.
     */
    private fun parseJsonConfig(text: String): LinkImportResult {
        val profiles = try {
            VdnsImporter.parse(text.toByteArray(Charsets.UTF_8), "clipboard.json")
        } catch (e: VdnsException) {
            val message = e.message.orEmpty()
                .replace("The .vdns file", "The pasted JSON")
                .replace(".vdns file", "pasted JSON")
            throw VdnsException(message.ifBlank { "The pasted JSON config is not valid." })
        }
        return LinkImportResult(profiles = profiles, skipped = emptyList())
    }

    private fun uniqueName(base: String, used: MutableMap<String, Int>): String {
        val count = (used[base] ?: 0) + 1
        used[base] = count
        return if (count == 1) base else "$base #$count"
    }

    private fun parseLink(link: String, meta: SlowDnsMeta, editing: Boolean): Profile? {
        return when {
            link.startsWith("ssh://", true) -> parseSsh(link)
            link.startsWith("vless://", ignoreCase = true) -> parseVless(link, meta, editing)
            link.startsWith("trojan://", ignoreCase = true) -> parseTrojan(link, meta)
            link.startsWith("vmess://", ignoreCase = true) -> parseVmess(link, meta, editing)
            else -> throw VdnsException("unsupported link type")
        }
    }

    private fun parseSsh(link: String): Profile {
        val uri = try { java.net.URI(link) } catch (_: Exception) { throw VdnsException("Invalid SSH URI") }
        val host = uri.host?.removeSurrounding("[", "]") ?: throw VdnsException("Invalid SSH host")
        val login = uri.rawUserInfo.orEmpty()
        fun decode(s: String) = java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        val user = decode(login.substringBefore(':'))
        val password = decode(login.substringAfter(':', ""))
        val port = if (uri.port == -1) 22 else uri.port
        if (user.isBlank() || password.isBlank() || port !in 1..65535 || uri.rawAuthority.endsWith(':') ||
            user.any { it.isISOControl() } || password.any { it.isISOControl() }) {
            throw VdnsException("SSH links require a username, password, host and valid port (default 22).")
        }
        return Profile(name = uri.fragment.orEmpty().ifBlank { host }, protocol = Protocol.SSH,
            server = host, port = port, username = user, password = password, security = "none")
    }

    // ------------------------------------------------------------------ VLESS

    private fun parseVless(link: String, meta: SlowDnsMeta, editing: Boolean): Profile {
        val uri = Uri.parse(link)
        val mux = Profile.parseOptionalBoolean(uri.getQueryParameter("multiplex") ?: uri.getQueryParameter("mux"))
            ?: if (editing) null else false
        val uuid = uri.userInfo?.trim().orEmpty()
        if (!UUID_REGEX.matches(uuid)) throw VdnsException("invalid or missing VLESS UUID")
        val host = uri.host?.trim().orEmpty()
        if (host.isBlank()) throw VdnsException("missing server address")
        val port = uri.port.takeIf { it in 1..65535 } ?: 443

        val security = (uri.getQueryParameter("security") ?: "none").trim().lowercase(Locale.ROOT)
        val network = (uri.getQueryParameter("type") ?: "tcp").trim().lowercase(Locale.ROOT)
        val flow = uri.getQueryParameter("flow")?.trim().orEmpty()
        val encryption = uri.getQueryParameter("encryption")?.trim()?.ifBlank { "none" } ?: "none"
        val sni = uri.getQueryParameter("sni")?.trim().orEmpty()
        val wsHost = uri.getQueryParameter("host")?.trim().orEmpty()
        val path = uri.getQueryParameter("path")?.trim().orEmpty()
        val fingerprint = Profile.normalizeTlsFingerprint(
            uri.getQueryParameter("fp")?.ifBlank { null }
                ?: uri.getQueryParameter("fingerprint")
        )
        val alpn = Profile.normalizeAlpn(uri.getQueryParameter("alpn"))
        val allowInsecure = parseBoolFlag(
            uri.getQueryParameter("allowInsecure")
                ?: uri.getQueryParameter("allow_insecure")
                ?: uri.getQueryParameter("insecure")
        )
        val fragment = htmlUnescape(uri.fragment?.trim().orEmpty())

        if (!Profile.tlsFingerprintSupported(fingerprint)) {
            throw VdnsException("unsupported TLS fingerprint '$fingerprint'")
        }
        if (!Profile.alpnSupported(alpn)) {
            throw VdnsException("unsupported ALPN '$alpn' (supported: http/1.1, h2, h2,http/1.1)")
        }
        if (security == "reality") {
            throw VdnsException("Reality links are not supported by this build (use WS TLS or WS NonTLS)")
        }
        if (security != "tls" && security != "none") {
            throw VdnsException("unsupported VLESS security '$security' (supported: tls, none)")
        }
        val isLoopback = isLoopbackHost(host)
        if (network != "ws" && network != "tcp") {
            throw VdnsException("unsupported VLESS transport '$network' (supported: ws, tcp)")
        }
        if (network == "tcp" && flow.isNotBlank()) {
            throw VdnsException("VLESS TCP flow '$flow' is not supported by this build")
        }
        if (network == "ws" && path.isNotBlank() && !path.startsWith("/")) {
            throw VdnsException("WebSocket path must start with '/'")
        }
        vlessEncryptionProblem(encryption)?.let { throw VdnsException(it) }

        val wsPath = if (network == "ws") path.ifBlank { "/" } else ""
        val effectiveSni = if (security == "tls") sni.ifBlank { wsHost.ifBlank { host } } else sni
        val effectiveWsHost = if (network == "ws") wsHost.ifBlank { effectiveSni.ifBlank { host } } else ""

        // A link pointing at the local SlowDNS tunnel endpoint becomes a
        // SlowDNS-tunnelled VLESS profile when the account card provides the
        // tunnel credentials. Direct links never receive SlowDNS fields.
        if (isLoopback) {
            if (meta.publicKey.isBlank() || (meta.nameserver.isBlank() && meta.host.isBlank())) {
                throw VdnsException(
                    "SlowDNS link targets $host:$port but the paste has no Nameserver/Public Key. " +
                        "Paste the full account card including the SlowDNS fields."
                )
            }
            val tunnelServer = meta.host.ifBlank { meta.nameserver }
            return Profile(
                name = fragment.ifBlank { "VLESS SlowDNS" },
                protocol = Protocol.VLESS,
                server = tunnelServer,
                port = port,
                uuid = uuid.lowercase(Locale.ROOT),
                vlessEncryption = encryption,
                security = security,
                sni = effectiveSni,
                wsPath = wsPath,
                wsHost = effectiveWsHost,
                tlsFingerprint = fingerprint,
                alpn = alpn,
                allowInsecure = allowInsecure,
                multiplex = mux,
                dnsDomain = meta.nameserver.ifBlank { meta.host },
                publicKey = meta.publicKey.lowercase(Locale.ROOT),
                resolverMode = ResolverMode.AUTO,
                dnsType = meta.dnsType,
                hcMode = meta.hcMode,
                mtu = meta.mtu,
                remark = if (meta.hcMode) "Imported SlowDNS HC link" else "Imported SlowDNS link"
            )
        }

        return Profile(
            name = fragment.ifBlank { "$host:$port" },
            protocol = Protocol.VLESS,
            server = host,
            port = port,
            uuid = uuid.lowercase(Locale.ROOT),
            vlessEncryption = encryption,
            security = security,
            sni = effectiveSni,
            wsPath = wsPath,
            wsHost = effectiveWsHost,
            tlsFingerprint = fingerprint,
            alpn = alpn,
            allowInsecure = allowInsecure,
            multiplex = mux,
            remark = "Imported link"
        )
    }

    // ----------------------------------------------------------------- TROJAN

    private fun parseTrojan(link: String, meta: SlowDnsMeta): Profile {
        val uri = Uri.parse(link)
        val password = uri.userInfo.orEmpty()
        if (password.isBlank()) throw VdnsException("missing Trojan password")
        val host = uri.host?.trim().orEmpty()
        if (host.isBlank()) throw VdnsException("missing server address")
        val port = uri.port.takeIf { it in 1..65535 } ?: 443
        val security = (uri.getQueryParameter("security") ?: "tls").trim().lowercase(Locale.ROOT)
        if (security == "reality") throw VdnsException("Reality links are not supported by this build")
        if (security != "tls" && security != "none") {
            throw VdnsException("unsupported Trojan security '$security'")
        }
        val network = (uri.getQueryParameter("type") ?: "tcp").trim().lowercase(Locale.ROOT)
        if (network != "ws" && network != "tcp") {
            throw VdnsException("unsupported Trojan transport '$network' (supported: ws, tcp)")
        }
        val fingerprint = Profile.normalizeTlsFingerprint(uri.getQueryParameter("fp")?.ifBlank { null }
            ?: uri.getQueryParameter("fingerprint"))
        val alpn = Profile.normalizeAlpn(uri.getQueryParameter("alpn"))
        val allowInsecure = parseBoolFlag(uri.getQueryParameter("allowInsecure")
            ?: uri.getQueryParameter("allow_insecure") ?: uri.getQueryParameter("insecure"))
        if (!Profile.tlsFingerprintSupported(fingerprint)) throw VdnsException("unsupported Trojan fingerprint")
        if (!Profile.alpnSupported(alpn)) throw VdnsException("unsupported Trojan ALPN")
        val sni = uri.getQueryParameter("sni")?.trim().orEmpty()
        val wsHost = uri.getQueryParameter("host")?.trim().orEmpty()
        val path = uri.getQueryParameter("path")?.trim().orEmpty()
        val fragment = htmlUnescape(uri.fragment?.trim().orEmpty())
        val wsPath = if (network == "ws") path.ifBlank { "/" } else ""
        val effectiveSni = if (security == "tls") sni.ifBlank { wsHost.ifBlank { host } } else sni
        val effectiveWsHost = if (network == "ws") wsHost.ifBlank { sni.ifBlank { host } } else ""
        if (isLoopbackHost(host)) {
            if (meta.publicKey.isBlank() || (meta.nameserver.isBlank() && meta.host.isBlank())) {
                throw VdnsException(
                    "SlowDNS link targets $host:$port but the paste has no Nameserver/Public Key. " +
                        "Paste the full account card including the SlowDNS fields."
                )
            }
            return Profile(
                name = fragment.ifBlank { "Trojan SlowDNS" },
                protocol = Protocol.TROJAN,
                server = meta.host.ifBlank { meta.nameserver },
                port = port,
                password = password,
                tlsFingerprint = fingerprint, alpn = alpn, allowInsecure = allowInsecure,
                security = security,
                sni = effectiveSni,
                wsPath = wsPath,
                wsHost = effectiveWsHost,
                dnsDomain = meta.nameserver.ifBlank { meta.host },
                publicKey = meta.publicKey.lowercase(Locale.ROOT),
                resolverMode = ResolverMode.AUTO,
                dnsType = meta.dnsType,
                hcMode = meta.hcMode,
                mtu = meta.mtu,
                remark = if (meta.hcMode) "Imported SlowDNS HC link" else "Imported SlowDNS link"
            )
        }
        return Profile(
            name = fragment.ifBlank { "$host:$port" },
            protocol = Protocol.TROJAN,
            server = host,
            port = port,
            password = password,
            tlsFingerprint = fingerprint, alpn = alpn, allowInsecure = allowInsecure,
            security = security,
            sni = effectiveSni,
            wsPath = wsPath,
            wsHost = effectiveWsHost,
            remark = "Imported link"
        )
    }

    // ------------------------------------------------------------------ VMESS

    private fun parseVmess(link: String, meta: SlowDnsMeta, editing: Boolean): Profile {
        val encoded = link.substringAfter("://").substringBefore('#').trim()
        val decoded = try {
            val bytes = try {
                Base64.decode(encoded, Base64.DEFAULT)
            } catch (_: Throwable) {
                Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            }
            String(bytes, Charsets.UTF_8)
        } catch (_: Throwable) {
            throw VdnsException("invalid vmess:// link (expected base64 JSON)")
        }
        val json = try {
            JSONObject(decoded)
        } catch (_: Throwable) {
            throw VdnsException("invalid vmess:// JSON payload")
        }
        val mux = Profile.parseOptionalBoolean(json.opt("multiplex") ?: json.opt("mux"))
            ?: if (editing) null else false
        val host = json.optString("add").trim()
        if (host.isBlank()) throw VdnsException("missing server address")
        val port = json.optString("port").trim().toIntOrNull()?.takeIf { it in 1..65535 }
            ?: json.optInt("port", 0).takeIf { it in 1..65535 }
            ?: throw VdnsException("invalid server port")
        val uuid = json.optString("id").trim()
        if (!UUID_REGEX.matches(uuid)) throw VdnsException("invalid or missing VMess UUID")
        val network = json.optString("net", "tcp").trim().lowercase(Locale.ROOT).ifBlank { "tcp" }
        if (network != "ws" && network != "tcp") {
            throw VdnsException("unsupported VMess transport '$network' (supported: ws, tcp)")
        }
        val tls = json.optString("tls", "").trim().equals("tls", ignoreCase = true)
        val path = json.optString("path", "").trim()
        val wsHost = json.optString("host", "").trim()
        val sni = json.optString("sni", "").trim()
        val security = json.optString("scy", json.optString("security", "auto")).trim().lowercase(Locale.ROOT)
            .ifBlank { "auto" }
        if (security !in VMESS_SECURITY) throw VdnsException("unsupported VMess security '$security'")
        val alterId = json.optString("aid", json.optString("alterId", "0")).trim().ifBlank { "0" }.toIntOrNull()
            ?: throw VdnsException("invalid VMess Alter ID")
        if (alterId !in 0..65535) throw VdnsException("invalid alterId $alterId")
        val name = json.optString("ps", "").trim()
        val fingerprint = Profile.normalizeTlsFingerprint(
            json.optString("fp", "").ifBlank { json.optString("fingerprint", "") }
        )
        val alpn = Profile.normalizeAlpn(json.optString("alpn", ""))
        val allowInsecure = parseBoolFlag(
            json.optString("allowInsecure", "").ifBlank { json.optString("insecure", "") }
        )
        if (!Profile.tlsFingerprintSupported(fingerprint)) {
            throw VdnsException("unsupported TLS fingerprint '$fingerprint'")
        }
        if (!Profile.alpnSupported(alpn)) {
            throw VdnsException("unsupported ALPN '$alpn' (supported: http/1.1, h2, h2,http/1.1)")
        }
        val wsPath = if (network == "ws") path.ifBlank { "/" } else ""
        val effectiveSni = if (tls) sni.ifBlank { wsHost.ifBlank { host } } else sni
        val effectiveWsHost = if (network == "ws") wsHost.ifBlank { sni.ifBlank { host } } else ""
        if (isLoopbackHost(host)) {
            if (meta.publicKey.isBlank() || (meta.nameserver.isBlank() && meta.host.isBlank())) {
                throw VdnsException(
                    "SlowDNS link targets $host:$port but the paste has no Nameserver/Public Key. " +
                        "Paste the full account card including the SlowDNS fields."
                )
            }
            return Profile(
                name = name.ifBlank { "VMess SlowDNS" },
                protocol = Protocol.VMESS,
                server = meta.host.ifBlank { meta.nameserver },
                port = port,
                uuid = uuid.lowercase(Locale.ROOT),
                alterId = alterId,
                vmessSecurity = security,
                security = if (tls) "tls" else "none",
                sni = effectiveSni,
                wsPath = wsPath,
                wsHost = effectiveWsHost,
                tlsFingerprint = fingerprint,
                alpn = alpn,
                allowInsecure = allowInsecure,
                multiplex = mux,
                dnsDomain = meta.nameserver.ifBlank { meta.host },
                publicKey = meta.publicKey.lowercase(Locale.ROOT),
                resolverMode = ResolverMode.AUTO,
                dnsType = meta.dnsType,
                hcMode = meta.hcMode,
                mtu = meta.mtu,
                remark = if (meta.hcMode) "Imported SlowDNS HC link" else "Imported SlowDNS link"
            )
        }
        return Profile(
            name = name.ifBlank { "$host:$port" },
            protocol = Protocol.VMESS,
            server = host,
            port = port,
            uuid = uuid.lowercase(Locale.ROOT),
            alterId = alterId,
            vmessSecurity = security,
            security = if (tls) "tls" else "none",
            sni = effectiveSni,
            wsPath = wsPath,
            wsHost = effectiveWsHost,
            tlsFingerprint = fingerprint,
            alpn = alpn,
            allowInsecure = allowInsecure,
            multiplex = mux,
            remark = "Imported link"
        )
    }

    private fun parseBoolFlag(raw: String?): Boolean = when (raw?.trim()?.lowercase(Locale.ROOT)) {
        "1", "true", "yes", "on" -> true
        else -> false
    }

    /** Mirrors Xray's parseVLESSEncryption so bad keys fail before connect. */
    private fun vlessEncryptionProblem(raw: String): String? {
        val value = raw.trim()
        if (value.equals("none", ignoreCase = true)) return null
        val parts = value.split('.')
        if (parts.size < 4 || parts[0] != "mlkem768x25519plus") {
            return "unsupported VLESS encryption value (expected none or mlkem768x25519plus.<mode>.<rtt>.<key>)"
        }
        if (parts[1] !in setOf("native", "xorpub", "random")) {
            return "unsupported VLESS encryption mode '${parts[1]}'"
        }
        if (parts[2] !in setOf("0rtt", "1rtt")) {
            return "unsupported VLESS encryption rtt '${parts[2]}'"
        }
        for (segment in parts.drop(3)) {
            if (segment.length < 20) continue
            val bytes = try {
                Base64.decode(
                    segment,
                    Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
                )
            } catch (_: Throwable) {
                return "invalid VLESS encryption key segment (not base64url)"
            }
            if (bytes.size != 32 && bytes.size != 1184) {
                return "invalid VLESS encryption key segment (decoded ${bytes.size} bytes; expected 32). " +
                    "Copy the complete key from the server card."
            }
        }
        return null
    }

    // -------------------------------------------------------- account metadata

    private fun isLoopbackHost(host: String): Boolean {
        val h = host.trim().lowercase(Locale.ROOT).removePrefix("[").removeSuffix("]")
        return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0"
    }

    private fun extractSlowDnsMeta(text: String): SlowDnsMeta {
        val plain = htmlUnescape(text)
            .replace(Regex("(?is)<(script|style)[^>]*>.*?</\\1>"), " ")
            .replace(Regex("<[^>]+>"), " ")
            .replace('\u00A0', ' ')
            .replace(Regex("\\s+"), " ")

        fun valueAfter(label: String): String {
            val match = Regex(
                "(?i)(?:^|[\\s|])" + Regex.escape(label) + "\\s*[:：]\\s*([^\\s|]+)"
            ).find(plain)
            return match?.groupValues?.getOrNull(1)?.trim()?.trimEnd(',', ';') ?: ""
        }

        val hostLabel = listOf("SlowDNS Host", "SlowDNS", "SlowDNS Domain")
            .map { valueAfter(it) }
            .firstOrNull { it.isNotBlank() }
            .orEmpty()
        val host = hostLabel.trim().trimEnd('.').lowercase(Locale.ROOT)
        val nameserverLabel = listOf("Nameserver", "SlowDNS Nameserver", "NS")
            .map { valueAfter(it) }
            .firstOrNull { it.isNotBlank() }
            .orEmpty()
        val nameserver = nameserverLabel.trim().trimEnd('.').lowercase(Locale.ROOT)
        val keyRaw = listOf("Public Key", "SlowDNS Public Key")
            .map { valueAfter(it) }
            .firstOrNull { it.isNotBlank() }
            .orEmpty()
            .replace(":", "").replace(" ", "")
        val publicKey = if (HEX64_REGEX.matches(keyRaw)) keyRaw.lowercase(Locale.ROOT) else ""

        // HTTP Custom HC account cards print e.g.
        //   SlowDNS Mode : HC / AUTO (record-type auto, MTU 1232, UDP 53)
        //   Mode         : AUTO (record-type txt)
        //   MTU          : 1232
        val hcMode = Regex("(?i)\\bHC\\b").containsMatchIn(
            Regex("(?i)SlowDNS\\s+Mode\\s*[:：]\\s*([^\\n|]+)").find(plain)?.groupValues?.getOrNull(1).orEmpty()
        ) || Regex("(?i)\\brecord-type\\b").containsMatchIn(plain) ||
            Regex("(?i)\\bHTTP\\s+Custom\\b").containsMatchIn(plain) ||
            Regex("(?i)\\bSlowDNS\\s+HC\\b").containsMatchIn(plain)
        val mtu = Regex("(?i)\\bMTU\\s*[:：]?\\s*(\\d{3,4})\\b")
            .find(plain)?.groupValues?.getOrNull(1)?.toIntOrNull()
            ?.takeIf { it in 512..4096 } ?: 1232
        val recordType = Regex("(?i)\\brecord-type\\s*[:：]?\\s*([a-z0-9-]+)")
            .find(plain)?.groupValues?.getOrNull(1)
            ?.let { DnsType.parseExact(it) }
        return SlowDnsMeta(
            host = if (host.matches(Regex("^[a-z0-9.-]+\\.[a-z]{2,}$"))) host else "",
            nameserver = if (nameserver.matches(Regex("^[a-z0-9.-]+\\.[a-z]{2,}$"))) nameserver else "",
            publicKey = publicKey,
            hcMode = hcMode,
            mtu = mtu,
            dnsType = recordType ?: DnsType.AUTO
        )
    }

    private fun htmlUnescape(value: String): String {
        if (!value.contains('&')) return value
        return value
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&#x27;", "'")
            .replace("&nbsp;", " ")
    }
}
