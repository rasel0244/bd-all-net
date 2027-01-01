package com.bdallnet.vpn.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.bdallnet.vpn.core.SlowDnsSupport
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.model.ResolverMode
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A user-facing error raised while reading or validating a .vdns configuration. */
class VdnsException(message: String) : Exception(message)

data class VdnsImportOutcome(
    val added: List<Profile>,
    val duplicates: List<String>
)

/**
 * Imports `V2Ray DNS` `.vdns` configuration files.
 *
 * A `.vdns` file is either a JSON document or a `VDN1` encrypted container:
 * magic `VDN1` + 16-byte salt + 12-byte nonce + AES-256-GCM ciphertext
 * (associated data = magic; key = PBKDF2-HMAC-SHA256, 100000 rounds, 32 bytes).
 * The decrypted payload is a JSON array containing server profile objects.
 */
object VdnsImporter {

    private const val MAGIC_V1 = "VDN1"
    private const val MAGIC_V2 = "VDN2"
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val TAG_LEN = 16
    private const val PBKDF2_ITERATIONS = 100_000
    private const val KEY_LEN = 32
    private const val MAX_FILE_BYTES = 2 * 1024 * 1024
    private const val MAX_PROFILES = 100

    private val CONTAINER_PASSWORD = "V2RayDNS-Secret-AES256-2026!".toByteArray(Charsets.UTF_8)
    private val UUID_REGEX = Regex(
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    private val DOMAIN_REGEX = Regex(
        "^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
    )
    private val HEX64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val VMESS_SECURITY = setOf("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305")

    // ------------------------------------------------------------ file access

    fun fileName(context: Context, uri: Uri): String {
        val queried = runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index) else null
                } else null
            }
        }.getOrNull()
        val suffix = uri.lastPathSegment
            ?.substringAfterLast('/')
            ?.takeIf { it.lowercase(Locale.ROOT).endsWith(".vdns") }
        return queried?.takeIf { it.isNotBlank() } ?: suffix ?: "config.vdns"
    }

    /** Read the picked document and parse every profile it contains. */
    fun importFromUri(context: Context, uri: Uri): List<Profile> {
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "content" && scheme != "file") {
            throw VdnsException("Unsupported file source. Open a .vdns file from a file provider.")
        }
        val name = fileName(context, uri)
        if (!name.lowercase(Locale.ROOT).endsWith(".vdns")) {
            throw VdnsException("Please select a .vdns config file (selected: $name).")
        }
        val bytes = try {
            val input = context.contentResolver.openInputStream(uri)
                ?: throw VdnsException("Could not open the selected file.")
            input.use { readLimited(it, MAX_FILE_BYTES) }
        } catch (e: VdnsException) {
            throw e
        } catch (t: Throwable) {
            throw VdnsException("Could not read the selected file: ${t.message ?: "permission denied"}")
        }
        return parse(bytes, name)
    }

    private fun readLimited(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                throw VdnsException("The selected .vdns file is too large (limit 2 MB).")
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    // --------------------------------------------------------------- parsing

    fun parse(bytes: ByteArray, fileName: String): List<Profile> {
        if (bytes.isEmpty()) throw VdnsException("The selected .vdns file is empty.")
        val jsonBytes = decodeContainer(bytes)
        val text = jsonBytes.toString(Charsets.UTF_8).trim().removePrefix("\uFEFF")
        if (text.isEmpty()) throw VdnsException("The selected .vdns file is empty.")
        val root: Any = try {
            if (text.startsWith("[")) JSONArray(text) else JSONObject(text)
        } catch (t: Throwable) {
            throw VdnsException("The .vdns file does not contain valid configuration data.")
        }
        val objects = collectProfileObjects(root)
        if (objects.isEmpty()) throw VdnsException("No server configuration was found in this .vdns file.")
        if (objects.size > MAX_PROFILES) {
            throw VdnsException("The .vdns file contains too many configurations (limit $MAX_PROFILES).")
        }
        val profiles = mutableListOf<Profile>()
        objects.forEachIndexed { index, obj ->
            try {
                profiles += mapProfile(obj, fileName)
            } catch (e: VdnsException) {
                val prefix = if (objects.size > 1) "Config #${index + 1}: " else ""
                throw VdnsException("$prefix${e.message}")
            }
        }
        return profiles
    }

    private fun decodeContainer(bytes: ByteArray): ByteArray {
        if (looksLikeJson(bytes)) return bytes
        if (bytes.size < 4 + SALT_LEN + NONCE_LEN + TAG_LEN) {
            throw VdnsException("Not a valid .vdns file (the file is too short).")
        }
        val magic = String(bytes, 0, 4, Charsets.US_ASCII)
        if (magic != MAGIC_V1 && magic != MAGIC_V2) {
            throw VdnsException("Not a valid .vdns file (unrecognized format).")
        }
        val salt = bytes.copyOfRange(4, 4 + SALT_LEN)
        val nonce = bytes.copyOfRange(4 + SALT_LEN, 4 + SALT_LEN + NONCE_LEN)
        val ciphertext = bytes.copyOfRange(4 + SALT_LEN + NONCE_LEN, bytes.size)
        return try {
            val key = pbkdf2HmacSha256(CONTAINER_PASSWORD, salt, PBKDF2_ITERATIONS, KEY_LEN)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(bytes.copyOfRange(0, 4))
            cipher.doFinal(ciphertext)
        } catch (t: Throwable) {
            throw VdnsException("Could not decrypt this .vdns file. It may be damaged or use an unsupported version.")
        }
    }

    private fun looksLikeJson(bytes: ByteArray): Boolean {
        var i = 0
        if (bytes.size >= 3 && bytes[0] == 0xEF.toByte() && bytes[1] == 0xBB.toByte() && bytes[2] == 0xBF.toByte()) {
            i = 3
        }
        while (i < bytes.size && bytes[i].toInt().toChar().let { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) {
            i++
        }
        if (i >= bytes.size) return false
        val c = bytes[i].toInt().toChar()
        return c == '{' || c == '['
    }

    private fun collectProfileObjects(root: Any): List<JSONObject> {
        val result = mutableListOf<JSONObject>()
        fun supportedProtocol(name: String): Boolean = when (name.uppercase(Locale.ROOT)) {
            "VLESS", "VMESS", "TROJAN", "SSH", "SLOWDNS", "DNSTT" -> true
            else -> false
        }
        fun addOutbounds(array: JSONArray, strict: Boolean) {
            for (i in 0 until array.length()) {
                val item = array.opt(i) as? JSONObject ?: continue
                val protocol = item.str("protocol")
                if (protocol.isNotBlank()) {
                    if (supportedProtocol(protocol)) {
                        result += item
                    } else if (!strict) {
                        result += item
                    }
                } else {
                    item.optJSONArray("outbounds")?.let { addOutbounds(it, false) }
                }
            }
        }
        fun addArray(array: JSONArray) {
            for (i in 0 until array.length()) {
                val item = array.opt(i)
                when (item) {
                    is JSONObject -> {
                        if (item.str("protocol").isNotBlank()) {
                            result += item
                        } else if (item.str("_notice").isBlank() && item.has("name")) {
                            throw VdnsException("Entry #${i + 1} has no protocol.")
                        } else {
                            item.optJSONArray("outbounds")?.let { addOutbounds(it, true) }
                        }
                    }
                    null, JSONObject.NULL -> Unit
                    else -> throw VdnsException("Entry #${i + 1} is not a valid configuration object.")
                }
            }
        }
        when (root) {
            is JSONArray -> addArray(root)
            is JSONObject -> {
                val nested = root.optJSONArray("profiles") ?: root.optJSONArray("servers")
                val outbounds = root.optJSONArray("outbounds")
                if (nested != null) {
                    addArray(nested)
                } else if (outbounds != null) {
                    addOutbounds(outbounds, true)
                } else if (root.str("protocol").isNotBlank()) {
                    result += root
                }
            }
        }
        return result
    }

    private fun mapProfile(o: JSONObject, fileName: String): Profile {
        val rawProtocol = o.str("protocol").uppercase(Locale.ROOT)
        val protocol = when (rawProtocol) {
            "VLESS" -> Protocol.VLESS
            "VMESS" -> Protocol.VMESS
            "TROJAN" -> Protocol.TROJAN
            "SSH" -> Protocol.SSH
            "SLOWDNS", "DNSTT" -> Protocol.SLOWDNS
            "" -> throw VdnsException("missing protocol")
            else -> throw VdnsException("unsupported protocol '$rawProtocol'")
        }

        // Both the flat app .vdns shape (serverAddress/serverPort/uuid/tls/...)
        // and nested V2Ray/Xray JSON (outbounds[].settings.vnext/streamSettings
        // with tlsSettings/wsSettings) are accepted. Nested values are only
        // fallbacks; flat fields keep priority for backward compatibility.
        val stream = o.optJSONObject("streamSettings")
        val tlsSettings = o.optJSONObject("tlsSettings")
            ?: stream?.optJSONObject("tlsSettings")
        val wsSettings = o.optJSONObject("wsSettings")
            ?: stream?.optJSONObject("wsSettings")
        val wsHeaders = wsSettings?.optJSONObject("headers")
            ?: o.optJSONObject("headers")
            ?: o.optJSONObject("wsHeaders")
        val settings = o.optJSONObject("settings")
        val vnext = settings?.optJSONArray("vnext")?.optJSONObject(0)
            ?: o.optJSONArray("vnext")?.optJSONObject(0)
        val users = vnext?.optJSONArray("users")?.optJSONObject(0)
        val servers = settings?.optJSONArray("servers")?.optJSONObject(0)
            ?: o.optJSONArray("servers")?.optJSONObject(0)
        val isOutboundShape = stream != null || settings != null || vnext != null || servers != null

        val explicitName = firstNonBlank(
            o.str("name"),
            o.str("remarks"),
            o.str("remark"),
            o.str("ps"),
            o.str("tag").takeUnless {
                it.equals("proxy", ignoreCase = true) ||
                    it.equals("direct", ignoreCase = true) ||
                    it.equals("block", ignoreCase = true)
            }.orEmpty()
        )
        if (explicitName.isBlank() && !isOutboundShape) {
            throw VdnsException("missing profile name")
        }

        val server = firstNonBlank(
            o.str("serverAddress"),
            o.str("server"),
            o.str("address"),
            vnext?.str("address").orEmpty(),
            servers?.str("address").orEmpty(),
            settings?.str("address").orEmpty()
        )
        if (server.isBlank()) throw VdnsException("missing server address")
        if (server.any { it.isWhitespace() }) throw VdnsException("server address contains spaces")
        val name = explicitName.ifBlank { "${protocol.label} $server" }

        val port = when {
            o.has("serverPort") && !o.isNull("serverPort") ->
                o.int("serverPort", protocol.defaultPort)
            o.has("port") && !o.isNull("port") ->
                o.int("port", protocol.defaultPort)
            vnext != null && vnext.has("port") && !vnext.isNull("port") ->
                vnext.int("port", protocol.defaultPort)
            servers != null && servers.has("port") && !servers.isNull("port") ->
                servers.int("port", protocol.defaultPort)
            settings != null && settings.has("port") && !settings.isNull("port") ->
                settings.int("port", protocol.defaultPort)
            else -> protocol.defaultPort
        }
        if (port !in 1..65535) throw VdnsException("invalid server port $port")

        val uuid = firstNonBlank(
            o.str("uuid"),
            users?.str("id").orEmpty(),
            users?.str("uuid").orEmpty(),
            settings?.str("id").orEmpty(),
            servers?.str("id").orEmpty()
        )
        val username = firstNonBlank(
            o.str("username"),
            settings?.str("username").orEmpty()
        )
        val password = firstNonBlank(
            o.str("password"),
            settings?.str("password").orEmpty(),
            servers?.str("password").orEmpty(),
            users?.str("password").orEmpty()
        )
        when (protocol) {
            Protocol.VLESS, Protocol.VMESS -> {
                if (!UUID_REGEX.matches(uuid)) throw VdnsException("invalid or missing UUID")
            }
            Protocol.TROJAN -> {
                if (password.isBlank()) throw VdnsException("missing Trojan password")
            }
            Protocol.SSH -> {
                if (username.isBlank() || password.isBlank()) throw VdnsException("missing SSH username or password")
            }
            Protocol.SLOWDNS -> {
                if (username.isBlank() || password.isBlank()) throw VdnsException("missing SlowDNS SSH username or password")
            }
        }

        val alterId = if (protocol == Protocol.VMESS) {
            when {
                o.has("alterId") && !o.isNull("alterId") -> o.int("alterId", 0)
                users != null && users.has("alterId") && !users.isNull("alterId") ->
                    users.int("alterId", 0)
                else -> 0
            }
        } else 0
        if (alterId !in 0..65535) throw VdnsException("invalid alterId $alterId")

        val network = firstNonBlank(
            o.str("network"),
            stream?.str("network").orEmpty(),
            o.str("type")
        ).uppercase(Locale.ROOT).ifBlank { "TCP" }
        val explicitWsPath = firstNonBlank(
            o.str("wsPath"),
            wsSettings?.str("path").orEmpty(),
            o.str("path")
        )
        val explicitWsHost = firstNonBlank(
            o.str("wsHost"),
            wsSettings?.str("host").orEmpty(),
            wsHeaders?.str("Host").orEmpty(),
            wsHeaders?.str("host").orEmpty(),
            o.str("host")
        )
        var wsPath = ""
        if (protocol.usesXray) {
            when (network) {
                "WS" -> {
                    wsPath = explicitWsPath
                    if (wsPath.isBlank()) throw VdnsException("missing WebSocket path")
                    if (!wsPath.startsWith("/")) throw VdnsException("WebSocket path must start with '/'")
                }
                "TCP" -> wsPath = ""
                else -> throw VdnsException("unsupported network '$network' (supported: WS, TCP)")
            }
        }

        val flatTlsPresent = o.has("tls") && !o.isNull("tls")
        val securityFlat = o.str("security")
        val securityStream = stream?.str("security").orEmpty()
        val tls = when {
            flatTlsPresent -> o.bool("tls", false)
            securityStream.isNotBlank() -> securityStream.equals("tls", ignoreCase = true)
            protocol != Protocol.VMESS && securityFlat.equals("tls", ignoreCase = true) -> true
            tlsSettings != null && !securityFlat.equals("none", ignoreCase = true) -> true
            else -> false
        }
        val sni = firstNonBlank(
            o.str("sni"),
            o.str("serverName"),
            tlsSettings?.str("serverName").orEmpty(),
            tlsSettings?.str("sni").orEmpty()
        )
        if (protocol.usesXray && tls && sni.isBlank()) {
            throw VdnsException("TLS requires an SNI server name")
        }
        val fingerprint = Profile.normalizeTlsFingerprint(
            firstNonBlank(
                o.str("tlsFingerprint"),
                o.str("fp"),
                o.str("fingerprint"),
                tlsSettings?.str("fingerprint").orEmpty(),
                tlsSettings?.str("fp").orEmpty()
            )
        )
        if (!Profile.tlsFingerprintSupported(fingerprint)) {
            throw VdnsException("unsupported TLS fingerprint '$fingerprint'")
        }
        val alpn = Profile.normalizeAlpn(
            firstNonBlank(
                alpnValue(o, "alpn"),
                alpnValue(tlsSettings, "alpn")
            )
        )
        if (!Profile.alpnSupported(alpn)) {
            throw VdnsException("unsupported ALPN '$alpn' (supported: http/1.1, h2, h2,http/1.1)")
        }
        val allowInsecure = o.bool("allowInsecure", false) ||
            o.bool("insecure", false) ||
            (tlsSettings?.bool("allowInsecure", false) == true) ||
            (tlsSettings?.bool("insecure", false) == true)
        val muxObject = o.optJSONObject("mux") ?: settings?.optJSONObject("mux")
        val multiplex = when {
            o.has("multiplex") && !o.isNull("multiplex") ->
                Profile.parseOptionalBoolean(o.opt("multiplex"))
            muxObject != null && muxObject.has("enabled") && !muxObject.isNull("enabled") ->
                Profile.parseOptionalBoolean(muxObject.opt("enabled"))
            else -> null
        }
        val vmessSecurity = if (protocol == Protocol.VMESS) {
            val parsedSecurity = firstNonBlank(
                o.str("security"),
                users?.str("security").orEmpty(),
                settings?.str("security").orEmpty()
            ).lowercase(Locale.ROOT).ifBlank { "auto" }
            if (parsedSecurity !in VMESS_SECURITY) {
                throw VdnsException("unsupported VMess security '$parsedSecurity'")
            }
            parsedSecurity
        } else {
            "auto"
        }

        val nsDomain = o.str("nsDomain").trim().trimEnd('.').lowercase(Locale.ROOT)
        val publicKeyRaw = o.str("publicKey").trim().replace(":", "").replace(" ", "")
        val hasTunnel = nsDomain.isNotBlank() || publicKeyRaw.isNotBlank()
        if (nsDomain.isBlank() != publicKeyRaw.isBlank()) {
            throw VdnsException("tunnel domain (nsDomain) and publicKey must both be set")
        }
        if (protocol == Protocol.SLOWDNS && !hasTunnel) {
            throw VdnsException("missing SlowDNS tunnel domain or public key")
        }
        if (hasTunnel) {
            if (!DOMAIN_REGEX.matches(nsDomain)) {
                throw VdnsException("invalid tunnel domain '$nsDomain'")
            }
            if (!HEX64_REGEX.matches(publicKeyRaw)) {
                throw VdnsException("server public key must be 64 hex characters")
            }
        }
        val publicKey = publicKeyRaw.lowercase(Locale.ROOT)

        var resolverMode = ResolverMode.AUTO
        var resolver = ""
        var dnsType = DnsType.AUTO
        var hcMode = o.bool("hcMode", false) || o.bool("hc", false) ||
            o.str("backend").equals("hc", ignoreCase = true) ||
            o.str("slowdnsBackend").equals("hc", ignoreCase = true)
        var mtu = 1232
        if (hasTunnel) {
            val transport = o.str("dnsTransport").uppercase(Locale.ROOT)
            if (transport.isNotBlank() && transport != "UDP") {
                throw VdnsException("DNS transport '$transport' is not supported (only UDP)")
            }

            val rawResolvers = mutableListOf<String>()
            val resolversArray = o.optJSONArray("dnsResolvers")
            if (resolversArray != null) {
                for (i in 0 until resolversArray.length()) {
                    val raw = if (resolversArray.isNull(i)) "" else resolversArray.optString(i).trim()
                    if (raw.isNotBlank()) rawResolvers += raw
                }
            }
            val explicit = rawResolvers.filterNot { it.equals("auto", ignoreCase = true) }
            if (explicit.isNotEmpty()) {
                val normalized = explicit.map { spec ->
                    val hostPort = SlowDnsSupport.parseHostPort(spec)
                        ?: throw VdnsException("invalid DNS resolver '$spec'")
                    if (hostPort.host.isBlank()) throw VdnsException("invalid DNS resolver '$spec'")
                    SlowDnsSupport.normalizeResolver(spec, "")
                }.distinct()
                resolverMode = ResolverMode.MANUAL
                resolver = normalized.joinToString(",")
            }

            val recordRaw = o.str("recordType").uppercase(Locale.ROOT).ifBlank { "AUTO" }
            dnsType = DnsType.parseExact(recordRaw)
                ?: throw VdnsException("unknown DNS record type '$recordRaw'")

            val mtuRaw = o.int("mtu", 0)
            if (mtuRaw != 0 && mtuRaw !in 512..4096) {
                throw VdnsException("invalid MTU $mtuRaw (expected 512-4096)")
            }
            if (mtuRaw != 0) mtu = mtuRaw
            if (dnsType == DnsType.FT) hcMode = true
            val tunnelCount = o.int("tunnelCount", 1)
            if (tunnelCount !in 1..32) throw VdnsException("invalid tunnelCount $tunnelCount")
            if (tunnelCount > 1) {
                throw VdnsException("tunnelCount $tunnelCount is not supported by this app (only 1 tunnel)")
            }
        }

        val expiresAt = o.long("expiresAtMillis", 0L)
        if (expiresAt > 0L && expiresAt < System.currentTimeMillis()) {
            throw VdnsException("the configuration has expired")
        }

        val vlessEncryption = if (protocol == Protocol.VLESS) {
            firstNonBlank(
                o.str("encryption"),
                o.str("vlessEncryption"),
                users?.str("encryption").orEmpty(),
                settings?.str("encryption").orEmpty()
            ).ifBlank { "none" }
        } else "none"

        return Profile(
            name = name,
            protocol = protocol,
            server = server,
            port = port,
            uuid = if (protocol == Protocol.VLESS || protocol == Protocol.VMESS) uuid else "",
            password = password,
            vlessEncryption = vlessEncryption,
            username = username,
            security = if (tls) "tls" else "none",
            sni = sni,
            wsPath = wsPath,
            wsHost = explicitWsHost.ifBlank { sni },
            tlsFingerprint = fingerprint,
            alpn = alpn,
            allowInsecure = allowInsecure,
            multiplex = multiplex,
            alterId = alterId,
            vmessSecurity = vmessSecurity,
            dnsDomain = nsDomain,
            publicKey = publicKey,
            resolverMode = resolverMode,
            resolver = resolver,
            dnsType = dnsType,
            hcMode = hcMode,
            mtu = mtu,
            expiresAt = expiresAt,
            remark = "Imported from $fileName"
        )
    }

    private fun firstNonBlank(vararg values: String): String =
        values.firstOrNull { it.isNotBlank() }?.trim().orEmpty()

    private fun alpnValue(obj: JSONObject?, key: String): String {
        if (obj == null) return ""
        val value = obj.opt(key) ?: return ""
        if (value == JSONObject.NULL) return ""
        if (value is JSONArray) {
            val items = ArrayList<String>(value.length())
            for (i in 0 until value.length()) {
                val item = value.opt(i)
                if (item == null || item == JSONObject.NULL) continue
                val text = item.toString().trim()
                if (text.isNotEmpty()) items += text
            }
            return items.joinToString(",")
        }
        return value.toString().trim()
    }

    private fun JSONObject.str(key: String): String {
        val value = opt(key) ?: return ""
        if (value == JSONObject.NULL) return ""
        return value.toString().trim()
    }

    private fun JSONObject.int(key: String, default: Int): Int {
        val value = opt(key) ?: return default
        if (value == JSONObject.NULL) return default
        return when (value) {
            is Number -> value.toInt()
            is String -> value.trim().ifBlank { return default }.let {
                it.toIntOrNull() ?: throw VdnsException("invalid number for $key")
            }
            else -> throw VdnsException("invalid number for $key")
        }
    }

    private fun JSONObject.long(key: String, default: Long): Long {
        val value = opt(key) ?: return default
        if (value == JSONObject.NULL) return default
        return when (value) {
            is Number -> value.toLong()
            is String -> value.trim().ifBlank { return default }.let {
                it.toLongOrNull() ?: throw VdnsException("invalid number for $key")
            }
            else -> throw VdnsException("invalid number for $key")
        }
    }

    private fun JSONObject.bool(key: String, default: Boolean): Boolean {
        val value = opt(key) ?: return default
        if (value == JSONObject.NULL) return default
        return when (value) {
            is Boolean -> value
            is String -> when (value.trim().lowercase(Locale.ROOT)) {
                "true" -> true
                "false" -> false
                "" -> default
                else -> throw VdnsException("invalid boolean for $key")
            }
            else -> default
        }
    }

    // ---------------------------------------------------------- deduplication

    /** Identity ignores names, expiry and bookkeeping so re-imports are caught. */
    fun identityKey(profile: Profile): String = listOf(
        profile.slowDnsOn.toString(), profile.sshPayload, profile.sshProxy,
        profile.proxyOn.toString(), profile.sshOptions.username, profile.sshOptions.password, profile.sshOptions.payloadEnabled.toString(),
        profile.protocol.name,
        profile.server.trim().lowercase(Locale.ROOT),
        profile.port.toString(),
        profile.uuid.trim().lowercase(Locale.ROOT),
        profile.username.trim(),
        profile.password,
        profile.vlessEncryption.trim(),
        profile.security.trim().lowercase(Locale.ROOT),
        profile.sni.trim().lowercase(Locale.ROOT),
        profile.wsPath.trim(),
        profile.wsHost.trim().lowercase(Locale.ROOT),
        Profile.normalizeTlsFingerprint(profile.tlsFingerprint),
        Profile.normalizeAlpn(profile.alpn),
        profile.allowInsecure.toString(),
        profile.resolvedMultiplex().toString(),
        profile.alterId.toString(),
        profile.dnsDomain.trim().trimEnd('.').lowercase(Locale.ROOT),
        SlowDnsSupport.normalizePubkey(profile.publicKey).lowercase(Locale.ROOT),
        profile.resolverMode.name,
        profile.resolver.trim().lowercase(Locale.ROOT),
        profile.dnsType.name
    ).joinToString("\u0000")

    fun merge(parsed: List<Profile>, existing: List<Profile>): VdnsImportOutcome {
        val known = existing.mapTo(mutableSetOf()) { identityKey(it) }
        val added = mutableListOf<Profile>()
        val duplicates = mutableListOf<String>()
        for (profile in parsed) {
            if (known.add(identityKey(profile))) {
                added += profile
            } else {
                duplicates += profile.name.ifBlank { profile.server }
            }
        }
        return VdnsImportOutcome(added = added, duplicates = duplicates)
    }

    // ------------------------------------------------------------ crypto bits

    /**
     * PBKDF2-HMAC-SHA256 implemented with `Mac` so it works on every supported
     * API level (android.jar only guarantees PBKDF2WithHmacSHA256 from API 26).
     */
    private fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        keyLength: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val hLen = mac.macLength
        val blocks = (keyLength + hLen - 1) / hLen
        val result = ByteArray(keyLength)
        var offset = 0
        for (block in 1..blocks) {
            mac.reset()
            mac.update(salt)
            mac.update((block ushr 24).toByte())
            mac.update((block ushr 16).toByte())
            mac.update((block ushr 8).toByte())
            mac.update(block.toByte())
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 1 until iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }
            val take = minOf(hLen, keyLength - offset)
            System.arraycopy(t, 0, result, offset, take)
            offset += take
        }
        return result
    }
}
