package com.bdallnet.vpn.core

/**
 * Pure bridge-probe budgeting rules for the SlowDNS HC/dnstt client.
 *
 * Kept free of Android and process imports so the exact retry/timeout
 * decisions that gate "is this bridge carrying traffic?" are verifiable by
 * JVM unit tests.
 *
 * Background (live diagnostic, cellular, 2026-12-31):
 *   • 15:21:24Z `SLOWDNS_ATTEMPT … rttMs=7716` — the first exchange through a
 *     freshly attached carrier resolver took 7.7 s.
 *   • 15:21:30Z `SLOWDNS_PROBE_FAILED … reason=Read timed out` at 5.0 s, then
 *     `SLOWDNS_READY … 393 ms` on the immediate next attempt on the same
 *     process.
 *   • 15:22:49Z a cached cellular selection was probed once for 5 s
 *     (`SLOWDNS_PROBE_FAILED … attempt=1/1`), the client was thrown away, and
 *     the connect was dropped.
 *
 * A cached selection is the only path that has not just been proven by a
 * tunnel probe inside this connect, and cellular is the slowest path, so it
 * is the one that needs the wider budget. Every value stays bounded.
 */
internal object SlowDnsBridgePolicy {
    /** Standard per-attempt bridge probe budget (Wi-Fi/known-good path). */
    const val PROBE_TIMEOUT_MS = 5_000

    /** Attempts when the bridge was just proven by a real resolver probe. */
    const val PROBE_ATTEMPTS = 2

    /**
     * Per-attempt budget for a cached selection, covering a full carrier RTT
     * (measured 0.6-7.7 s on site) plus the DNS exchange itself.
     */
    const val CACHED_PROBE_TIMEOUT_MS = 8_000

    /**
     * Attempts for a cached selection. Two attempts plus the confirm step
     * keep a genuinely dead resolver from costing more than a discovery pass
     * would have.
     */
    const val CACHED_PROBE_ATTEMPTS = 2

    /** Per-attempt budget used for [fromCache]. */
    fun probeTimeoutMs(fromCache: Boolean): Int =
        if (fromCache) CACHED_PROBE_TIMEOUT_MS else PROBE_TIMEOUT_MS

    /** Attempt count used for [fromCache]. */
    fun probeAttempts(fromCache: Boolean): Int =
        if (fromCache) CACHED_PROBE_ATTEMPTS else PROBE_ATTEMPTS

    /**
     * Total time a cached selection may spend proving itself before the
     * caller must switch to full discovery. Used to keep the fallback prompt.
     */
    fun worstCaseCachedProbeMs(): Long = CACHED_PROBE_ATTEMPTS.toLong() * CACHED_PROBE_TIMEOUT_MS

    /**
     * True when a failed cached probe should be followed by full discovery
     * rather than being reported to the user. A cached selection that never
     * carried a real probe is a cache miss in substance, and the user's
     * connect must not end on it.
     */
    fun shouldFallBackToDiscovery(fromCache: Boolean, survived: Boolean): Boolean =
        fromCache && !survived
}
