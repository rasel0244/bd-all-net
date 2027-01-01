package com.bdallnet.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SlowDnsNetworkPolicyTest {

    @Test fun publicFallbackOrderIsGoogleThenCloudflare() {
        assertEquals(
            listOf("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"),
            SlowDnsNetworkPolicy.PUBLIC_FALLBACKS
        )
    }

    @Test fun autoTriesGoogleThenUnderlyingThenRemainingPublicResolvers() {
        val ordered = SlowDnsNetworkPolicy.autoResolverOrder(
            true,
            listOf("10.24.0.1", "10.24.0.2"),
            SlowDnsNetworkPolicy.PUBLIC_FALLBACKS
        )
        assertEquals(
            listOf("8.8.8.8", "10.24.0.1", "10.24.0.2", "8.8.4.4", "1.1.1.1", "1.0.0.1"),
            ordered
        )
        // Discovery advances to the carrier entry only when Google fails;
        // successful Google remains first and ends the existing loop.
        assertEquals("10.24.0.1", ordered[1])
    }

    @Test fun autoOrderDeduplicatesGoogleFromUnderlyingDns() {
        assertEquals(
            listOf("8.8.8.8", "10.24.0.1", "8.8.4.4", "1.1.1.1", "1.0.0.1"),
            SlowDnsNetworkPolicy.autoResolverOrder(
                true,
                listOf("8.8.8.8", "10.24.0.1"),
                SlowDnsNetworkPolicy.PUBLIC_FALLBACKS
            )
        )
    }

    @Test fun emptyGoogleFallbackKeepsUnderlyingOrder() {
        assertEquals(
            listOf("10.24.0.1"),
            SlowDnsNetworkPolicy.autoResolverOrder(true, listOf("10.24.0.1"), emptyList())
        )
    }

    @Test fun nonAutoOrderIsUnchanged() {
        assertEquals(
            listOf("10.24.0.1"),
            SlowDnsNetworkPolicy.autoResolverOrder(false, listOf("10.24.0.1"), listOf("8.8.8.8"))
        )
    }

    @Test fun savedWifiResolverIsNeverReusedOnCellular() {
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("WIFI", "cellular"))
    }

    @Test fun savedCarrierResolverIsNotTreatedAsCurrentOnWifi() {
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", "wifi"))
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", "ethernet"))
    }

    @Test fun savedSourceMatchingActiveTransportIsAllowed() {
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", "cellular"))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("WIFI", "wifi"))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("PUBLIC", "cellular"))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("NAMESERVER", "wifi"))
    }

    @Test fun cellularExcludesStaleWifiNetworks() {
        assertFalse(SlowDnsNetworkPolicy.networkAllowedForPrimary("cellular", "wifi"))
        assertFalse(SlowDnsNetworkPolicy.networkAllowedForPrimary("cellular", "ethernet"))
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("cellular", "cellular"))
    }

    @Test fun wifiKeepsCellularAsFallback() {
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("wifi", "wifi"))
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("wifi", "cellular"))
    }

    @Test fun unknownTransportDoesNotHideNetworks() {
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("", "wifi"))
        assertTrue(SlowDnsNetworkPolicy.networkAllowedForPrimary("other", "wifi"))
    }

    // ---- v1.1.4: bounded DNS probe budget -------------------------------

    @Test fun probeTimeoutCoversMeasuredWorkingCarrierRtt() {
        // The failing run answered 8.8.8.8 in 1409 ms, which the old 1200 ms
        // single-attempt probe reported as "timeout" and aborted the connect.
        assertTrue(SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS > 1409)
        assertEquals(2000, SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS)
        assertEquals(2, SlowDnsNetworkPolicy.DNS_PROBE_ATTEMPTS)
    }

    @Test fun probeRetriesOncePerResolverAndStaysBounded() {
        val worstPerResolver =
            SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS.toLong() * SlowDnsNetworkPolicy.DNS_PROBE_ATTEMPTS
        assertEquals(4000L, worstPerResolver)
        assertTrue(worstPerResolver <= SlowDnsNetworkPolicy.RESOLVER_PROBE_BUDGET_MS)
        assertTrue(SlowDnsNetworkPolicy.DISCOVERY_BUDGET_MS >= worstPerResolver)
        // The whole discovery phase must still finish well inside a minute.
        assertTrue(SlowDnsNetworkPolicy.DISCOVERY_BUDGET_MS <= 30_000L)
    }

    @Test fun livenessFallsBackToAThenTxt() {
        assertEquals(listOf(1, 16), SlowDnsNetworkPolicy.DNS_PROBE_QTYPES)
    }

    @Test fun unusableProbeAddressesAreRejected() {
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("127.0.0.1"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("127.0.0.1:53"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("0.0.0.0"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("::"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("::1"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("[::1]:53"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("fe80::1"))
        assertTrue(SlowDnsNetworkPolicy.isUnusableProbeAddress("fe80::1%wlan0"))
    }

    @Test fun cacheReuseUsesTrackedTransportNotFirstUnderlyingEntry() {
        // The underlying list can still start with a stale Wi-Fi link while
        // Android already routes over mobile data. The tracked transport must
        // win, otherwise a carrier winner is reused on Wi-Fi (or the reverse).
        assertEquals(
            "cellular",
            SlowDnsNetworkPolicy.primaryTransportForCache("cellular", "wifi")
        )
        assertEquals(
            "wifi",
            SlowDnsNetworkPolicy.primaryTransportForCache("wifi", "cellular")
        )
        // No tracked transport yet: fall back to the underlying list.
        assertEquals(
            "wifi",
            SlowDnsNetworkPolicy.primaryTransportForCache("", "wifi")
        )
        assertEquals(
            "cellular",
            SlowDnsNetworkPolicy.primaryTransportForCache("none", "cellular")
        )
    }

    @Test fun staleCarrierWinnerIsRejectedAfterHandOffToWifi() {
        val transport = SlowDnsNetworkPolicy.primaryTransportForCache("wifi", "cellular")
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", transport))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("WIFI", transport))
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("PUBLIC", transport))
    }

    @Test fun carrierWinnerIsKeptWhileStillOnCellular() {
        val transport = SlowDnsNetworkPolicy.primaryTransportForCache("cellular", "wifi")
        assertTrue(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("CARRIER", transport))
        assertFalse(SlowDnsNetworkPolicy.savedSourceAllowedOnTransport("WIFI", transport))
    }

    @Test fun transportTransitionIsOnlyReportedForARealHandOff() {
        assertEquals("wifi->cellular", SlowDnsNetworkPolicy.transportTransition("wifi", "cellular"))
        assertEquals("cellular->wifi", SlowDnsNetworkPolicy.transportTransition("cellular", "wifi"))
        // Cold start and unchanged transport are not transitions.
        assertNull(SlowDnsNetworkPolicy.transportTransition("", "cellular"))
        assertNull(SlowDnsNetworkPolicy.transportTransition("none", "cellular"))
        assertNull(SlowDnsNetworkPolicy.transportTransition("cellular", "cellular"))
        assertNull(SlowDnsNetworkPolicy.transportTransition("cellular", ""))
        assertNull(SlowDnsNetworkPolicy.transportTransition("cellular", "none"))
    }

    @Test fun realResolversAreUsable() {
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("8.8.8.8"))
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("8.8.8.8:53"))
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("1.1.1.1"))
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("192.168.0.1"))
        // Carrier-side private DNS must stay usable on the cellular link.
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("10.24.0.1"))
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("100.100.100.100"))
        assertFalse(SlowDnsNetworkPolicy.isUnusableProbeAddress("2001:4860:4860::8888"))
    }
}
