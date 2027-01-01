package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.DnsType

/**
 * Pure SlowDNS fast-cache selection rules. Kept free of Android imports so the
 * exact profile/type/fingerprint decisions can be verified by JVM unit tests.
 */
object SlowDnsCachePolicy {
    const val HIT_MARKER = "SLOWDNS_FAST_CACHE_HIT"
    const val MISS_MARKER = "SLOWDNS_FAST_CACHE_MISS"

    enum class HitKind { EXACT_FINGERPRINT, PROFILE_FALLBACK }

    data class Decision(
        val hit: Boolean,
        val kind: HitKind? = null,
        val missReason: String? = null,
        val missDetail: String = ""
    )

    /**
     * AUTO and RX are equivalent for a mobile SlowDNS profile: an RX profile
     * commonly selects RX (HTTPS/QTYPE65) while AUTO may select any supported
     * working record type. Both must reuse the saved real winner; explicit
     * non-RX record types remain strict.
     */
    fun profileDnsClass(type: DnsType): String = when (type) {
        DnsType.AUTO, DnsType.RX -> "AUTO_RX"
        else -> type.name
    }

    fun savedTypeAccepted(profileType: DnsType, savedType: DnsType): Boolean {
        if (savedType == DnsType.AUTO || savedType == DnsType.DNSTT) return false
        return when (profileType) {
            DnsType.AUTO -> true
            DnsType.RX -> savedType == DnsType.RX || savedType == DnsType.AUTO
            else -> savedType == profileType
        }
    }

    fun decide(
        profileType: DnsType,
        savedType: DnsType?,
        savedFingerprint: String,
        currentFingerprint: String,
        savedMtu: Int,
        savedAt: Long,
        now: Long,
        maxAgeMs: Long
    ): Decision {
        val type = savedType ?: return Decision(false, missReason = "dns-type-invalid")
        if (!savedTypeAccepted(profileType, type)) {
            return Decision(
                false,
                missReason = "wrong-dns-type",
                missDetail = "profileDnsType=${profileType.name} savedType=${type.name}"
            )
        }
        if (savedMtu <= 0) return Decision(false, missReason = "invalid-mtu")
        if (savedAt <= 0L) return Decision(false, missReason = "missing-saved-at")
        val age = now - savedAt
        if (age < 0L || age > maxAgeMs) {
            return Decision(
                false,
                missReason = "expired",
                missDetail = "ageMs=$age maxAgeMs=$maxAgeMs"
            )
        }
        // Stable carrier/resolver fingerprint match is the preferred hit.
        if (currentFingerprint.isNotBlank() &&
            savedFingerprint.isNotBlank() &&
            savedFingerprint == currentFingerprint
        ) {
            return Decision(true, HitKind.EXACT_FINGERPRINT)
        }
        // A changed or uncertain fingerprint means the active network (for
        // example Wi-Fi -> mobile data) changed. Never reuse the old saved
        // resolver/profile fallback; run fresh carrier-first discovery.
        return Decision(
            false,
            missReason = if (currentFingerprint.isBlank()) {
                "network-fingerprint-uncertain"
            } else {
                "network-fingerprint-mismatch"
            },
            missDetail = "savedFingerprintMismatch; fresh carrier DNS discovery required"
        )
    }
}
