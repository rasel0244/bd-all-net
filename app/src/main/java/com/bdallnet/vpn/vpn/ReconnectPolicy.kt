package com.bdallnet.vpn.vpn

/**
 * Pure timing/guard policy for background tunnel self-recovery.
 *
 * Kept free of Android imports so the exact retry/backoff/threshold decisions
 * can be verified on the host JVM as well as used by [BdVpnService].
 */
object ReconnectPolicy {
    /** Maximum automatic reconnect attempts in one failure streak. */
    const val MAX_AUTO_RECONNECT = 8

    /** Exponential backoff base after the immediate first retry. */
    const val RETRY_BASE_MS = 1_000L
    /** Backoff cap between automatic reconnect attempts. */
    const val RETRY_MAX_MS = 60_000L
    /** The first reconnect attempt after a genuine failure starts immediately. */
    const val FIRST_RETRY_DELAY_MS = 0L

    const val VERIFY_INTERVAL_MS = 15_000L
    const val VERIFY_TIMEOUT_MS = 12_000L
    /** Shorter probe budget while validating a network handoff/recovery. */
    const val FAST_VERIFY_TIMEOUT_MS = 7_000L
    /** Quick re-probe spacing during a network handoff/recovery. */
    const val FAST_RECHECK_MS = 1_500L
    /** Cheap in-process health check spacing while CONNECTED. */
    const val STRUCTURAL_CHECK_INTERVAL_MS = 1_000L
    const val NETWORK_VERIFY_DEBOUNCE_MS = 1_000L

    /** Normal periodic probe failure threshold (no network event). */
    const val VERIFY_FAILURES_BEFORE_RECONNECT = 3
    const val OFFLINE_GRACE_MS = 30_000L

    /** Faster confirmation when an underlying network event just happened. */
    const val FAST_FAILURES_BEFORE_RECONNECT = 2
    const val FAST_OFFLINE_GRACE_MS = 4_000L

    /** Bounded partial wake lock only while recovery is actively in progress. */
    const val RECOVERY_WAKE_LOCK_TIMEOUT_MS = 10 * 60_000L

    /**
     * Delay before automatic reconnect attempt [attempt] (1-based).
     * Attempt 1 is immediate; later attempts use 1s, 2s, 4s ... capped at 60s.
     */
    fun retryDelayMs(attempt: Int): Long {
        if (attempt <= 1) return FIRST_RETRY_DELAY_MS
        val shift = (attempt - 2).coerceIn(0, 6)
        return minOf(RETRY_BASE_MS shl shift, RETRY_MAX_MS)
    }

    /**
     * Whether failed real connectivity probes now justify restarting the
     * tunnel. A recent underlying-network event uses the fast threshold;
     * an otherwise healthy network uses the conservative threshold so a
     * single transient probe failure never tears down a working tunnel.
     */
    fun shouldReconnect(
        consecutiveFailures: Int,
        failingForMs: Long,
        networkEvent: Boolean
    ): Boolean {
        return if (networkEvent) {
            consecutiveFailures >= FAST_FAILURES_BEFORE_RECONNECT &&
                failingForMs >= FAST_OFFLINE_GRACE_MS
        } else {
            consecutiveFailures >= VERIFY_FAILURES_BEFORE_RECONNECT &&
                failingForMs >= OFFLINE_GRACE_MS
        }
    }

    /** One automatic reconnect at a time, only when the user still wants VPN on. */
    fun canScheduleAutoReconnect(
        manualDisconnect: Boolean,
        desiredConnected: Boolean,
        alreadyTriggered: Boolean,
        attemptsSoFar: Int
    ): Boolean {
        return !manualDisconnect && desiredConnected && !alreadyTriggered &&
            attemptsSoFar < MAX_AUTO_RECONNECT
    }

    /** Next 1-based attempt number, capped for display/logging. */
    fun nextAttemptNumber(attemptsSoFar: Int): Int =
        (attemptsSoFar + 1).coerceAtMost(MAX_AUTO_RECONNECT)

    /** True when another automatic connect attempt is allowed. */
    fun hasAttemptsRemaining(attemptsSoFar: Int): Boolean =
        attemptsSoFar < MAX_AUTO_RECONNECT

    /**
     * Decide whether a sticky service redelivery (null intent after process
     * death) may restore the tunnel. A manual disconnect or a missing profile
     * always wins over sticky state.
     */
    fun shouldRestoreAfterProcessRestart(
        desiredConnected: Boolean,
        manualDisconnect: Boolean,
        hasProfile: Boolean
    ): Boolean = desiredConnected && !manualDisconnect && hasProfile

    /**
     * While no real underlying network exists, retries must wait for the
     * network callback instead of burning the attempt budget.
     */
    fun shouldWaitForNetwork(hasUnderlyingNetwork: Boolean): Boolean =
        !hasUnderlyingNetwork

    /** After a verified successful connection the retry streak resets. */
    fun attemptsAfterVerifiedConnect(): Int = 0
}
