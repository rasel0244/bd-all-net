package com.bdallnet.vpn.core

/**
 * TLS settings for the bundled Xray core (26.12+).
 *
 * Xray 26 removed `tlsSettings.allowInsecure`; emitting it makes the whole
 * config fail to load, which is what produced
 * "The feature allowInsecure has been removed ..." and killed every VLESS WS
 * TLS connect. The supported replacements are `pinnedPeerCertSha256` (pins the
 * server's leaf certificate by SHA-256) and `verifyPeerCertByName`.
 *
 * This object holds only pure decisions so they can be unit tested without
 * Android or a live server. The rule is: keep real certificate verification on
 * by default, and only ever pin an explicit certificate hash.
 */
object XrayTlsPolicy {
    const val UNSUPPORTED_INSECURE_MARKER = "XRAY_TLS_INSECURE_UNSUPPORTED"
    const val PIN_MARKER = "XRAY_TLS_PIN"
    const val VERIFY_MARKER = "XRAY_TLS_VERIFY"

    /** A pin is 32 bytes of SHA-256 as 64 lower-case hex characters. */
    fun normalizePin(raw: String?): String {
        val hex = raw.orEmpty().trim().lowercase()
        if (hex.length != 64) return ""
        return if (hex.all { it in '0'..'9' || it in 'a'..'f' }) hex else ""
    }

    fun isValidPin(raw: String?): Boolean = normalizePin(raw).isNotEmpty()

    /**
     * True when the profile asked for relaxed TLS but this core can no longer
     * skip verification. The caller must warn instead of emitting the removed
     * key, and must keep the secure default.
     */
    fun needsInsecureMigration(allowInsecure: Boolean, pin: String?): Boolean =
        allowInsecure && !isValidPin(pin)

    /**
     * Xray 26 validates `pinnedPeerCertSha256` as a hex string; arrays and
     * base64 are rejected. Returns "" when no usable pin exists so the caller
     * emits no key at all rather than an invalid one.
     */
    fun pinnedPeerCertSha256(pin: String?): String = normalizePin(pin)

    /**
     * Hostname constraint for a pinned profile.
     *
     * Measured against the bundled core: when `pinnedPeerCertSha256` is present
     * the handshake succeeds even if `verifyPeerCertByName` names a different
     * host, so the value is not enforced. Emitting it would therefore add no
     * security while risking a future core enforcing a name that a self-signed
     * certificate legitimately does not carry (CN/SAN often differs from the
     * SNI on these servers). The pin already authenticates one exact
     * certificate, which is strictly stronger than a name check, so the key is
     * never written. Kept as a named function so the decision is testable.
     */
    fun verifyPeerCertByName(serverName: String, pin: String?): String = ""

    /**
     * Cache key for a learned pin.
     *
     * Keyed on the *server identity* the certificate belongs to - the profile
     * server address, its port and the SNI - never on the address we dial. A
     * SlowDNS profile is dialled through a local bridge whose port is chosen
     * per connect, so keying on the dial address would re-probe the certificate
     * on every single connect.
     */
    fun pinCacheKey(server: String, port: Int, serverName: String): String =
        "${server.trim().lowercase()}|$port|${serverName.trim().lowercase()}"

    /** True when [host] is a loopback address, i.e. a local SlowDNS bridge. */
    fun isLoopbackEndpoint(host: String?): Boolean {
        val h = host.orEmpty().trim().removeSurrounding("[", "]").lowercase()
        if (h.isEmpty()) return false
        if (h == "localhost" || h == "::1" || h == "0:0:0:0:0:0:0:1") return true
        return h.startsWith("127.")
    }
}
