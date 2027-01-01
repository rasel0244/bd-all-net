package com.bdallnet.vpn.core

/**
 * Pure SlowDNS mobile-data resolver rules. Kept free of Android imports so the
 * fallback order, stale-Wi-Fi guards and the bounded DNS probe budget can be
 * verified by JVM unit tests.
 */
object SlowDnsNetworkPolicy {
    /** Fast fallback order when active carrier/SIM DNS fails. */
    val PUBLIC_FALLBACKS = listOf("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1")

    /** AUTO puts Google first; non-AUTO callers retain their existing order. */
    fun autoResolverOrder(
        auto: Boolean,
        underlyingResolvers: List<String>,
        publicResolvers: List<String>
    ): List<String> {
        if (!auto) return underlyingResolvers.distinct()
        val google = publicResolvers.firstOrNull() ?: return underlyingResolvers
        return (listOf(google) + underlyingResolvers + publicResolvers.drop(1)).distinct()
    }

    /**
     * UDP/53 probe plan. Mobile carrier paths lose UDP silently, so a single
     * 1.2 s datagram per resolver marked every resolver dead and blocked the
     * whole connect; the measured round trip of a working public resolver on
     * that run was 1.41 s. Each question now gets a 2 s ACK timeout with one
     * resend, so the worst case per resolver stays bounded.
     */
    const val DNS_PROBE_TIMEOUT_MS = 2000
    const val DNS_PROBE_ATTEMPTS = 2

    /** Query types tried for the resolver-liveness check, in order. */
    val DNS_PROBE_QTYPES = listOf(1, 16) // A, TXT

    /**
     * A saved Wi-Fi resolver must never be reused while the active underlying
     * network is cellular, and a saved carrier resolver must not be treated as
     * current on Wi-Fi. Public/nameserver/manual entries are transport neutral.
     */
    fun savedSourceAllowedOnTransport(sourceName: String, primaryTransport: String): Boolean {
        val source = sourceName.uppercase()
        val transport = primaryTransport.lowercase()
        if (source == "WIFI" && transport == "cellular") return false
        if (source == "CARRIER" && transport != "cellular") return false
        return true
    }

    /**
     * Transport to use when deciding whether a saved resolver may be reused.
     *
     * The tracked active transport is authoritative; the first entry of the
     * underlying list is only a fallback, because that list can still contain a
     * stale Wi-Fi link while Android is already routing over mobile data.
     */
    fun primaryTransportForCache(activeTransport: String, firstUnderlyingTransport: String): String {
        val active = activeTransport.trim().lowercase()
        if (active.isNotBlank() && active != "none") return active
        return firstUnderlyingTransport.trim().lowercase()
    }

    /**
     * Explicit Wi-Fi <-> mobile-data hand-off label, or null when the transport
     * did not actually change. A blank/unknown previous transport is not a
     * transition: it is a cold start.
     */
    fun transportTransition(previousTransport: String, currentTransport: String): String? {
        val from = previousTransport.trim().lowercase()
        val to = currentTransport.trim().lowercase()
        if (from.isBlank() || from == "none") return null
        if (to.isBlank() || to == "none") return null
        if (from == to) return null
        return "$from->$to"
    }

    /**
     * On cellular, exclude Wi-Fi networks/DNS from resolver candidates so a
     * stale Wi-Fi link that Android still reports cannot leak back in.
     */
    fun networkAllowedForPrimary(primaryTransport: String, candidateTransport: String): Boolean {
        if (primaryTransport.lowercase() != "cellular") return true
        return candidateTransport.lowercase() == "cellular"
    }

    /**
     * Addresses that can never carry a usable DNS probe from a bound socket:
     * loopback, the "any" address, IPv6 "any"/loopback and IPv6 link-local with
     * an interface scope (a scope id cannot be sent through a bound UDP socket).
     * Carrier-grade NAT (/10 shared address space) resolvers are deliberately
     * NOT rejected: mobile carriers commonly hand out DNS inside that range and
     * it is reachable on the cellular link.
     */
    fun isUnusableProbeAddress(address: String): Boolean {
        var host = address.trim()
        if (host.startsWith("[")) {
            host = host.substringAfter('[').substringBefore(']')
        } else if (host.count { it == ':' } == 1) {
            host = host.substringBefore(':') // host:port
        }
        val value = host.lowercase()
        if (value.isBlank()) return true
        if (value == "::" || value == "::1" || value == "0:0:0:0:0:0:0:1") return true
        if (value == "0.0.0.0" || value.startsWith("127.")) return true
        if (value.startsWith("fe80") || value.contains('%')) return true
        return false
    }

    /**
     * How long the resolver-liveness phase may run before the connect has to
     * fail with the collected per-resolver detail instead of waiting on more
     * silently dropped datagrams.
     */
    const val DISCOVERY_BUDGET_MS = 15000L

    /** Per-resolver liveness cap (2 s x 2 attempts + one alternate query type). */
    const val RESOLVER_PROBE_BUDGET_MS = 6000L
}
