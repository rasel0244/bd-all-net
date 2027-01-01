package com.bdallnet.vpn.core

/**
 * Pure budgeting rules for the SlowDNS inner-DNS parallel discovery race.
 *
 * Kept free of Android imports so the two decisions that made the diagnostic
 * log claim a resolver outage that never happened can be unit-tested:
 *
 * 1. A cached winner may only spend part of the caller's budget. Previously it
 *    could spend all of it, so "DNS_FAST_CACHE_FAILED ... next=full-discovery"
 *    was followed by "DNS_RACE_ALL_FAILED ... elapsedMs=2" with every other
 *    candidate still untried.
 * 2. Waiting for an in-flight concurrency permit is local back-pressure, never
 *    a DNS verdict. It used to be enqueued as
 *    "UDP 9.9.9.9=concurrency-wait-timeout" and ended the race immediately.
 */
object DnsRacePolicy {
    /** Share (percent) of the caller's budget a cached-winner validation may use. */
    const val CACHED_VALIDATION_SHARE_PCT = 60L

    /** Floor so a very short caller budget still gives the cached path one real try. */
    const val CACHED_VALIDATION_FLOOR_MS = 800L

    /** Minimum caller budget the forwarder honours, mirroring the resolver entry point. */
    const val MIN_CALLER_BUDGET_MS = 1_500L

    /** Delay before a probe that could not get a permit is requeued. */
    const val PERMIT_RETRY_MS = 250L

    /** Per-attempt timeout for validating a cached winner inside [totalMs]. */
    fun cachedValidationCapMs(totalMs: Long): Long {
        val budget = totalMs.coerceAtLeast(MIN_CALLER_BUDGET_MS)
        return (budget * CACHED_VALIDATION_SHARE_PCT / 100L)
            .coerceAtLeast(CACHED_VALIDATION_FLOOR_MS)
    }

    /**
     * True when a probe that just failed to acquire a permit should be requeued
     * rather than reported as a resolver failure. The deadline always wins: a
     * retry that cannot start before it is pointless.
     */
    fun shouldRetryPermit(nowMs: Long, deadlineMs: Long): Boolean =
        nowMs + PERMIT_RETRY_MS < deadlineMs

    /** Shortest per-probe window the discovery race will ever run with. */
    const val MIN_RACE_ATTEMPT_MS = 2_500L

    /** Extra time the race keeps collecting answers after the last probe starts. */
    const val RACE_COLLECT_GRACE_MS = 1_000L

    /**
     * Budget for one discovery race.
     *
     * The race inherits the caller's deadline, and on a SlowDNS handoff that
     * left it as little as one RTT of usefulness: the diagnostic showed
     * `DNS_DISCOVERY_START ...` immediately followed by
     * `DNS_UDP_CANDIDATE 8.8.8.8 budget-exhausted latencyMs=0` and
     * `DNS_RACE_ALL_FAILED ... results=1/7`, i.e. a resolver outage was
     * reported although no probe had been sent. A race therefore gets at
     * least [MIN_RACE_ATTEMPT_MS] plus enough room to collect the answer of
     * the last probe it starts ([RACE_COLLECT_GRACE_MS]), limited by the
     * caller's total budget so it can never run past it.
     */
    fun raceBudgetMs(nowMs: Long, callerDeadlineMs: Long, totalMs: Long): Long {
        val caller = (callerDeadlineMs - nowMs).coerceAtLeast(0L)
        val total = totalMs.coerceAtLeast(MIN_CALLER_BUDGET_MS)
        val floor = (MIN_RACE_ATTEMPT_MS + RACE_COLLECT_GRACE_MS).coerceAtMost(total)
        return caller.coerceAtLeast(floor).coerceAtMost(total)
    }

    /**
     * Timeout handed to one scheduled probe. A probe that cannot get at least
     * [MIN_RACE_ATTEMPT_MS] is not treated as a failure (that was the false
     * `budget-exhausted` verdict): it waits for the race's real deadline
     * instead. The per-protocol timeout only caps the shrunken case.
     */
    fun attemptTimeoutMs(remainingMs: Long, protocolTimeoutMs: Long): Long =
        if (remainingMs >= MIN_RACE_ATTEMPT_MS) {
            remainingMs.coerceAtMost(protocolTimeoutMs)
        } else {
            MIN_RACE_ATTEMPT_MS
        }

    /**
     * Window one probe may wait for a concurrency permit: bounded so a probe
     * cannot skip its turn, but always long enough for a real attempt.
     */
    fun permitWaitMs(nowMs: Long, deadlineMs: Long, attemptMs: Long): Long =
        (deadlineMs - nowMs).coerceIn(0L, attemptMs.coerceAtLeast(MIN_RACE_ATTEMPT_MS))

    /** Absolute end of the collection loop for a race that started at [startedMs]. */
    fun collectDeadlineMs(startedMs: Long, lastStartDelayMs: Long, attemptMs: Long): Long =
        startedMs + lastStartDelayMs + attemptMs + RACE_COLLECT_GRACE_MS
}
