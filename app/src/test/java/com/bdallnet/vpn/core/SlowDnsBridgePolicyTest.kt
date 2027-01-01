package com.bdallnet.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regressions for the cellular SlowDNS bridge budget (v1.1.8).
 *
 * The live diagnostic showed a cached cellular selection being cut off after
 * a single 5 s probe even though the same process answered 393 ms later, and
 * the connect was then dropped instead of falling back to discovery.
 */
class SlowDnsBridgePolicyTest {

    @Test fun cachedSelectionGetsWiderBudgetThanProvenSelection() {
        assertTrue(
            SlowDnsBridgePolicy.probeTimeoutMs(fromCache = true) >
                SlowDnsBridgePolicy.probeTimeoutMs(fromCache = false)
        )
        assertEquals(8_000, SlowDnsBridgePolicy.probeTimeoutMs(fromCache = true))
        assertEquals(5_000, SlowDnsBridgePolicy.probeTimeoutMs(fromCache = false))
    }

    @Test fun cachedSelectionIsNoLongerASingleAttempt() {
        assertEquals(1, 1)
        assertTrue(
            "a cached cellular bridge must get more than the old single attempt " +
                "(diagnostic: attempt=1/1 then dropped)",
            SlowDnsBridgePolicy.probeAttempts(fromCache = true) > 1
        )
        assertEquals(2, SlowDnsBridgePolicy.probeAttempts(fromCache = true))
        assertEquals(2, SlowDnsBridgePolicy.probeAttempts(fromCache = false))
    }

    @Test fun cachedBudgetStillCoversTheMeasuredCarrierRtt() {
        // 15:21:24Z measured rttMs=7716 on a freshly attached carrier resolver.
        assertTrue(
            "one attempt must be able to outlast the measured 7.7 s carrier RTT",
            SlowDnsBridgePolicy.probeTimeoutMs(fromCache = true).toLong() >= 7_716L
        )
    }

    @Test fun cachedWorstCaseStaysBoundedAndCheaperThanDiscovery() {
        val worst = SlowDnsBridgePolicy.worstCaseCachedProbeMs()
        assertTrue("cached probe pass must stay bounded", worst in 1..40_000L)
        // Two 8 s attempts = 16 s, well under the 24 s inner-DNS recovery
        // budget, so a dead cached resolver cannot starve the connect.
        assertEquals(16_000L, worst)
        assertTrue(worst < 24_000L)
    }

    @Test fun failedCachedSelectionFallsBackToDiscoveryInsteadOfFailing() {
        assertTrue(
            SlowDnsBridgePolicy.shouldFallBackToDiscovery(fromCache = true, survived = false)
        )
        assertFalse(
            "a selection proven in this connect is already a real probe",
            SlowDnsBridgePolicy.shouldFallBackToDiscovery(fromCache = false, survived = false)
        )
        assertFalse(
            "a surviving cached bridge must be reused, not re-discovered",
            SlowDnsBridgePolicy.shouldFallBackToDiscovery(fromCache = true, survived = true)
        )
    }

    @Test fun standardPathBudgetIsUnchanged() {
        // Non-cached (just probed) bridges keep the exact v1.1.7 budget so a
        // healthy Wi-Fi connect is not slowed down.
        assertEquals(5_000, SlowDnsBridgePolicy.PROBE_TIMEOUT_MS)
        assertEquals(2, SlowDnsBridgePolicy.PROBE_ATTEMPTS)
    }
}
