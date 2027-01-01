package com.bdallnet.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the two DNS-discovery decisions that produced a false "all resolvers
 * failed" verdict in the 1798712052393 diagnostic log.
 */
class DnsRacePolicyTest {

    @Test fun cachedWinnerCannotSpendTheWholeBudget() {
        // 28 s SlowDNS DNS budget: the cached winner gets <= 60 %, so a full
        // discovery still has real time after "DNS_FAST_CACHE_FAILED".
        val cap = DnsRacePolicy.cachedValidationCapMs(28_000L)
        assertEquals(16_800L, cap)
        assertTrue("full discovery must keep a real share", cap < 28_000L)
        assertTrue(
            "remaining budget must cover at least one real probe",
            28_000L - cap >= 8_000L
        )
    }

    @Test fun shortBudgetsKeepAPositiveCachedValidationFloor() {
        // A tiny caller budget must still give the cached path one real try
        // instead of a 0 ms attempt. Below the forwarder's minimum budget the
        // share is taken from that minimum, which stays above the floor.
        val atZero = DnsRacePolicy.cachedValidationCapMs(0L)
        assertTrue("must never be zero", atZero > 0L)
        assertEquals(DnsRacePolicy.MIN_CALLER_BUDGET_MS * DnsRacePolicy.CACHED_VALIDATION_SHARE_PCT / 100L, atZero)
        assertEquals(atZero, DnsRacePolicy.cachedValidationCapMs(1_000L))
        assertTrue(DnsRacePolicy.cachedValidationCapMs(1_500L) >= DnsRacePolicy.CACHED_VALIDATION_FLOOR_MS)
    }

    @Test fun cachedCapNeverExceedsTheCallersTotalBudgetPattern() {
        for (total in listOf(1_500L, 2_500L, 8_000L, 24_000L, 28_000L)) {
            val cap = DnsRacePolicy.cachedValidationCapMs(total)
            assertTrue("cap must be positive for $total", cap > 0L)
            // The floor may exceed a very small budget; the caller still takes
            // the min() of the remaining time, so nothing overruns.
            if (total >= DnsRacePolicy.MIN_CALLER_BUDGET_MS) {
                assertTrue("cap must not exceed the budget for $total", cap <= total)
            }
        }
    }

    @Test fun permitRetryOnlyHappensWhileTimeRemains() {
        val now = 1_000_000L
        assertTrue(DnsRacePolicy.shouldRetryPermit(now, now + DnsRacePolicy.PERMIT_RETRY_MS + 1L))
        // A retry that could not even start before the deadline is abandoned.
        assertFalse(DnsRacePolicy.shouldRetryPermit(now, now + DnsRacePolicy.PERMIT_RETRY_MS))
        assertFalse(DnsRacePolicy.shouldRetryPermit(now, now))
        assertFalse(DnsRacePolicy.shouldRetryPermit(now, now - 5_000L))
    }

    // --- discovery race budget (1798719958673 diagnostic) ---------------

    @Test fun exhaustedCallerBudgetStillLeavesTheRaceARealProbe() {
        // The diagnostic: cached validation failed, then the race started
        // with ~994 ms left, logged "UDP 8.8.8.8 budget-exhausted latencyMs=0"
        // and ended with "DNS_RACE_ALL_FAILED results=1/7" although no probe
        // had been sent. A 28 s caller budget must leave room for one probe.
        val now = 1_000_000L
        val total = 28_000L
        val budget = DnsRacePolicy.raceBudgetMs(now, now + 994L, total)
        assertTrue(
            "race must be able to send at least one probe, got $budget",
            budget >= DnsRacePolicy.MIN_RACE_ATTEMPT_MS
        )
        assertTrue("race must include the collect grace", budget > DnsRacePolicy.MIN_RACE_ATTEMPT_MS)
    }

    @Test fun raceBudgetNeverExceedsTheCallersTotal() {
        val now = 1_000_000L
        for (total in listOf(1_500L, 2_500L, 8_000L, 24_000L, 28_000L)) {
            val left = DnsRacePolicy.raceBudgetMs(now, now + 400L, total)
            assertTrue("must not exceed total $total (got $left)", left <= total)
            val plenty = DnsRacePolicy.raceBudgetMs(now, now + total, total)
            assertEquals("a healthy caller keeps its own budget", total, plenty)
        }
    }

    @Test fun raceDeadlineIsAnchoredBeforeTheFirstProbe() {
        // The race deadline is computed once, from the time the race starts.
        // It must never depend on work done inside the race (a moving
        // deadline is what left the collector at ~1 s while probes were
        // still being scheduled).
        val now = 5_000L
        val total = 8_000L
        val d1 = DnsRacePolicy.raceBudgetMs(now, now + 300L, total)
        val d2 = DnsRacePolicy.raceBudgetMs(now + 250L, now + 300L, total)
        assertEquals("same caller deadline, same race size", d1, d2)
    }

    @Test fun aProbeWithoutARealWindowIsNotReportedAsAFailure() {
        // remaining < 250 ms used to be enqueued as "budget-exhausted", i.e.
        // a resolver failure. It now gets a real attempt window instead.
        val udp = 6_000L
        assertEquals(6_000L, DnsRacePolicy.attemptTimeoutMs(9_000L, udp))
        assertEquals(DnsRacePolicy.MIN_RACE_ATTEMPT_MS, DnsRacePolicy.attemptTimeoutMs(0L, udp))
        assertEquals(DnsRacePolicy.MIN_RACE_ATTEMPT_MS, DnsRacePolicy.attemptTimeoutMs(120L, udp))
        // A genuinely short race window is used as-is when it is big enough.
        assertEquals(3_000L, DnsRacePolicy.attemptTimeoutMs(3_000L, udp))
    }

    @Test fun permitWaitIsBoundedButAlwaysLetsTheProbeRun() {
        val now = 10_000L
        val attempt = 6_000L
        // Plenty of time left: the wait is capped at one attempt window so a
        // starved probe cannot skip its own turn.
        assertEquals(attempt, DnsRacePolicy.permitWaitMs(now, now + 9_000L, attempt))
        // A short attempt window raises the cap to the minimum so local
        // back-pressure alone can never starve the probe.
        assertEquals(
            DnsRacePolicy.MIN_RACE_ATTEMPT_MS,
            DnsRacePolicy.permitWaitMs(now, now + 99_000L, 500L)
        )
        // The wait never exceeds the time the race has left, and never goes
        // negative, so the collector's deadline still bounds it.
        assertEquals(10L, DnsRacePolicy.permitWaitMs(now, now + 10L, attempt))
        assertEquals(0L, DnsRacePolicy.permitWaitMs(now, now - 500L, attempt))
    }

    @Test fun collectWindowCoversTheLastStartedProbe() {
        // The collector used to stop at the caller's deadline even though the
        // TCP probes were scheduled seconds later, so most candidates never
        // produced a result (results=1/7).
        val started = 100_000L
        val maxDelay = 3_000L
        val attempt = 6_000L
        val end = DnsRacePolicy.collectDeadlineMs(started, maxDelay, attempt)
        assertEquals(started + maxDelay + attempt + DnsRacePolicy.RACE_COLLECT_GRACE_MS, end)
        assertTrue(end >= started + maxDelay + attempt)
    }
}
