package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.DnsType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SlowDnsCachePolicyTest {
    private val now = 1_800_000_000_000L
    private val maxAge = 7L * 24 * 60 * 60 * 1000

    @Test fun rxAndAutoShareProfileCacheClass() {
        assertEquals(SlowDnsCachePolicy.profileDnsClass(DnsType.RX), SlowDnsCachePolicy.profileDnsClass(DnsType.AUTO))
        assertEquals("AUTO_RX", SlowDnsCachePolicy.profileDnsClass(DnsType.RX))
        assertTrue(SlowDnsCachePolicy.profileDnsClass(DnsType.TXT) != SlowDnsCachePolicy.profileDnsClass(DnsType.RX))
    }

    @Test fun rxProfileSavedRxHitsSameFingerprint() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.RX,
            savedType = DnsType.RX,
            savedFingerprint = "sim:470/2/bd\ncell|1.1.1.1",
            currentFingerprint = "sim:470/2/bd\ncell|1.1.1.1",
            savedMtu = 1232,
            savedAt = now - 1_000L,
            now = now,
            maxAgeMs = maxAge
        )
        assertTrue(d.hit)
        assertEquals(SlowDnsCachePolicy.HitKind.EXACT_FINGERPRINT, d.kind)
    }

    @Test fun autoProfileAcceptsSavedRxWinner() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.AUTO,
            savedType = DnsType.RX,
            savedFingerprint = "same",
            currentFingerprint = "same",
            savedMtu = 1232,
            savedAt = now - 1_000L,
            now = now,
            maxAgeMs = maxAge
        )
        assertTrue(d.hit)
        assertEquals(SlowDnsCachePolicy.HitKind.EXACT_FINGERPRINT, d.kind)
    }

    @Test fun changedFingerprintNeverReusesOldResolver() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.RX,
            savedType = DnsType.RX,
            savedFingerprint = "old-wifi-carrier",
            currentFingerprint = "new-mobile-carrier",
            savedMtu = 1232,
            savedAt = now - 1_000L,
            now = now,
            maxAgeMs = maxAge
        )
        assertFalse(d.hit)
        assertEquals("network-fingerprint-mismatch", d.missReason)
    }

    @Test fun blankFingerprintAlsoMissesInsteadOfStaleFallback() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.AUTO,
            savedType = DnsType.RX,
            savedFingerprint = "old",
            currentFingerprint = "",
            savedMtu = 1232,
            savedAt = now - 1_000L,
            now = now,
            maxAgeMs = maxAge
        )
        assertFalse(d.hit)
        assertEquals("network-fingerprint-uncertain", d.missReason)
    }

    @Test fun publicFallbackOrderAndStaleWifiGuard() {
        assertEquals(
            listOf("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"),
            SlowDnsNetworkPolicy.PUBLIC_FALLBACKS
        )
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("WIFI", "cellular"))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", "cellular"))
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", "wifi"))
        assertFalse(SlowDnsNetworkPolicy.networkAllowedForPrimary("cellular", "wifi"))
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("cellular", "cellular"))
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("wifi", "cellular"))
    }

    @Test fun explicitNonRxProfileRemainsStrict() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.TXT,
            savedType = DnsType.RX,
            savedFingerprint = "same",
            currentFingerprint = "same",
            savedMtu = 1232,
            savedAt = now - 1_000L,
            now = now,
            maxAgeMs = maxAge
        )
        assertFalse(d.hit)
        assertEquals("wrong-dns-type", d.missReason)
    }

    @Test fun invalidMtuAndExpiryMiss() {
        assertFalse(
            SlowDnsCachePolicy.decide(
                DnsType.RX, DnsType.RX, "same", "same", 0, now - 1_000L, now, maxAge
            ).hit
        )
        val expired = SlowDnsCachePolicy.decide(
            DnsType.RX, DnsType.RX, "same", "same", 1232, now - maxAge - 1, now, maxAge
        )
        assertFalse(expired.hit)
        assertEquals("expired", expired.missReason)
        assertFalse(
            SlowDnsCachePolicy.decide(
                DnsType.RX, DnsType.RX, "same", "same", 1232, 0L, now, maxAge
            ).hit
        )
    }

    @Test fun cacheHitMarkerMatchesDiagnosticContract() {
        assertEquals("SLOWDNS_FAST_CACHE_HIT", SlowDnsCachePolicy.HIT_MARKER)
        assertNotNull(SlowDnsCachePolicy.MISS_MARKER)
    }

    /**
     * v1.1.8 cellular regression: a cellular handover into a fresh
     * `rmnet_data*` interface advertises the same carrier DNS, so the
     * fingerprint stays identical and the cache still hits. The hit alone is
     * therefore not proof that the carrier UDP path answers right now
     * (diagnostic 15:22:44Z: EXACT_FINGERPRINT hit, then the bridge died with
     * "Connection reset" and discovery never ran). A hit must keep the saved
     * selection available for a liveness re-check, never a silent bypass.
     */
    @Test fun cellularHandoverWithSameCarrierDnsStillReportsExactFingerprintHit() {
        val fingerprint = "sim:470/2/bd\ncell|58.145.191.174,8.8.8.8"
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.RX,
            savedType = DnsType.RX,
            savedFingerprint = fingerprint,
            currentFingerprint = fingerprint,
            savedMtu = 1232,
            savedAt = now - 79_855L,
            now = now,
            maxAgeMs = maxAge
        )
        assertTrue("handover keeps the SIM+carrier-DNS fingerprint stable", d.hit)
        assertEquals(SlowDnsCachePolicy.HitKind.EXACT_FINGERPRINT, d.kind)
    }

    @Test fun expiredSavedSelectionIsRejectedNotReusedAcrossHandover() {
        val d = SlowDnsCachePolicy.decide(
            profileType = DnsType.RX,
            savedType = DnsType.RX,
            savedFingerprint = "same",
            currentFingerprint = "same",
            savedMtu = 1232,
            savedAt = now - maxAge - 1L,
            now = now,
            maxAgeMs = maxAge
        )
        assertFalse(d.hit)
        assertEquals("expired", d.missReason)
    }
}
