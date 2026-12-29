package com.bdallnet.vpn.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.random.Random

/** Where an Automatic DNS resolver candidate came from. */
enum class ResolverSource(val label: String) {
    CARRIER("SIM/Carrier DNS"),
    WIFI("Wi-Fi DNS"),
    PUBLIC("Public DNS"),
    NAMESERVER("SlowDNS Nameserver"),
    MANUAL("Manual DNS")
}

data class ResolverCandidate(
    val address: String,
    val source: ResolverSource,
    val network: Network? = null,
    val networkLabel: String = "",
    val transport: String = "",
    val resolvedVia: String = ""
)

/**
 * Real connectivity checks for SlowDNS.
 *
 * Everything here sends actual DNS packets and (for tunnel checks) starts the
 * bundled dnstt-client and waits for the SSH banner from the far end of the
 * tunnel. Nothing is picked at random or from a cached "best" list.
 */
object SlowDnsProbe {

    data class DnsAnswer(
        val ok: Boolean,
        val rcode: Int,
        val answers: Int,
        val latencyMs: Long,
        val detail: String,
        /** A/AAAA records parsed from a NOERROR answer (used for bootstrap host lookup). */
        val records: List<String> = emptyList()
    )

    data class TunnelCheck(val ok: Boolean, val latencyMs: Long, val detail: String)

    data class Resolved(
        val resolver: String,
        val resolverSource: ResolverSource,
        val dnsType: DnsType,
        val latencyMs: Long,
        val detail: String,
        val typeLatencyMs: Long = 0L,
        val typeDetail: String = "",
        val failures: List<String> = emptyList(),
        val networkLabel: String = ""
    )

    /** One non-VPN Android network that can carry resolver probes. */
    private data class UnderlyingNetwork(
        val network: Network,
        val label: String,
        val transport: String,
        val source: ResolverSource,
        val validated: Boolean,
        val active: Boolean,
        val dnsServers: List<String>,
        val rank: Int
    )

    private data class SavedSelection(
        val resolver: String,
        val source: ResolverSource,
        val type: DnsType?,
        val fingerprint: String
    )

    private data class TypeSelection(
        val type: DnsType,
        val latencyMs: Long,
        val detail: String,
        val failures: List<String>
    )

    private class ProbeFailure(
        message: String,
        val failures: List<String> = emptyList()
    ) : IllegalStateException(message)

    private const val PREFS = "bd_slowdns_selection"
    private const val PREF_RESOLVER_PREFIX = "resolver_"
    private const val PREF_SOURCE_PREFIX = "source_"
    private const val PREF_TYPE_PREFIX = "type_"
    private const val PREF_FINGERPRINT_PREFIX = "fingerprint_"
    private const val PREF_SAVED_AT_PREFIX = "saved_at_"
    private const val DNS_QUERY_TIMEOUT_MS = 1500
    private const val RESOLVER_QUERY_ATTEMPTS = 2
    private const val TYPE_TUNNEL_TIMEOUT_MS = 5000
    // Measured on the live HC server (2026-12-26): healthy HC tunnel probes
    // completed in 2.1-7.8 s and transient failures cleared on a second try,
    // so a 5 s single-attempt probe discarded valid modes. HC probes get a
    // 10 s budget and one retry; non-HC probing is unchanged.
    private const val HC_TYPE_TUNNEL_TIMEOUT_MS = 10000
    private const val HC_PROBE_ATTEMPTS = 2
    private const val LEGACY_TUNNEL_TIMEOUT_MS = 6500

    /** Fallback bootstrap/resolver servers, probed individually in this order. */
    private val publicResolvers = listOf(
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9"
    )

    private val networkListeners = CopyOnWriteArraySet<(String) -> Unit>()
    private val monitorLock = Any()
    private var monitoringStarted = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val trackedNetworksLock = Any()
    /** Networks currently reported by our non-VPN NetworkCallback (Android 12+ allNetworks replacement). */
    private val trackedNetworks = LinkedHashSet<Network>()
    private var lastNetworkFingerprint: String? = null

    /** BdVpnService registers VpnService.protect(DatagramSocket) here. */
    @Volatile
    private var socketProtector: ((DatagramSocket) -> Boolean)? = null
    private val hostCacheLock = Any()
    private val hostCache = mutableMapOf<String, String>()

    fun setSocketProtector(protector: ((DatagramSocket) -> Boolean)?) {
        socketProtector = protector
    }

    /**
     * Record types tried by AUTO. The bundled dnstt-client accepts -type AUTO
     * as an alias for SVCB (it does not walk a fallback list itself), so AUTO
     * has to probe real tunnels here and then pass an explicit -type.
     *
     * TXT and NULL come first because stock dnstt servers answer them; the
     * extended types follow in the order 1FTunnel/dnstt forks commonly use.
     * SVCB covers the QTYPE 64 (VX) wire format and RX probes HTTPS (QTYPE 65).
     * FT/ST are deliberately absent: the bundled client rejects them.
     */
    private val AUTO_TYPE_CANDIDATES = listOf(
        DnsType.TXT,
        DnsType.NULL,
        DnsType.SVCB,
        DnsType.RX,
        DnsType.A,
        DnsType.AAAA,
        DnsType.NS,
        DnsType.CNAME,
        DnsType.MX,
        DnsType.SRV
    )

    /**
     * Record types the separate HTTP Custom HC client supports. HC servers
     * configured in AUTO mode accept these record types and answer in the
     * matching wire format. Order follows the live HC throughput measurements
     * (FT and RX ahead of TXT/NULL/VX); any type the server does not support
     * simply fails its real tunnel probe and the next candidate is tried.
     */
    private val HC_AUTO_TYPE_CANDIDATES = listOf(
        DnsType.FT,
        DnsType.RX,
        DnsType.TXT,
        DnsType.NULL,
        DnsType.VX
    )

    /**
     * HC AUTO compares these named modes with real tunnel probes and keeps the
     * one with the lowest measured end-to-end tunnel probe time. Each mode
     * gets the measured HC probe budget (10 s) and one retry on failure so a
     * single transient stall does not drop a working mode. TXT/NULL stay as
     * fallbacks when none of these three works. No speed value is invented:
     * a candidate is eligible only after its actual HC tunnel check succeeds.
     */
    private val HC_FAST_COMPARE_TYPES = listOf(
        DnsType.FT,
        DnsType.RX,
        DnsType.VX
    )

    // ------------------------------------------------------------ resolution

    /**
     * Resolve the effective resolver + DNS type for a SlowDNS profile.
     * AUTO modes run real probes; manual selections are validated/reported.
     */
    fun resolveForConnect(
        context: Context,
        profile: Profile,
        signal: CancellationSignal? = null
    ): Resolved {
        signal?.throwIfCancelled()
        val domain = profile.dnsDomain.trim()
        require(domain.isNotBlank()) { "SlowDNS tunnel domain is empty" }
        require(profile.publicKey.trim().isNotBlank()) { "SlowDNS server public key is empty" }

        // Liveness is checked with the selected record type when one is
        // chosen. For AUTO use a neutral A/TXT query so a resolver is not
        // rejected merely because it does not answer one extended QTYPE; the
        // real tunnel probe below still verifies the record type that is used.
        val probeQtype = when (profile.dnsType) {
            DnsType.AUTO -> if (profile.hcMode) 16 else 1
            else -> profile.dnsType.qtype ?: 16
        }
        val manualResolver = profile.resolverMode == ResolverMode.MANUAL && profile.resolver.trim().isNotBlank()
        val underlying = underlyingNetworks(context)
        if (manualResolver) {
            val chain = SlowDnsSupport.normalizeResolverChain(profile.resolver, profile.server)
            if (chain.isEmpty()) {
                throw IllegalStateException("Manual DNS resolver address is required.")
            }
            if (underlying.isEmpty()) {
                throw IllegalStateException(
                    "Manual DNS resolver cannot be tested: no underlying mobile data/Wi-Fi " +
                        "network is available (VPN/TUN-only or offline). Turn on mobile data/Wi-Fi " +
                        "and try again."
                )
            }
            LogStore.info("SlowDNS manual: underlying networks: ${describeUnderlyingNetworks(underlying)}")
            val resolverFailures = mutableListOf<String>()
            val primary = underlying.first()
            val allCandidates = chain.flatMap { spec ->
                signal?.throwIfCancelled()
                val rawCandidate = ResolverCandidate(
                    spec,
                    ResolverSource.MANUAL,
                    primary.network,
                    primary.label,
                    primary.transport
                )
                expandCandidate(context, rawCandidate, underlying, signal, resolverFailures)
            }
            if (allCandidates.isEmpty()) {
                throw IllegalStateException(
                    "Manual resolver could not be resolved/tested through the underlying " +
                        "mobile/Wi-Fi network. Tried ${resolverFailures.joinToString("; ")}."
                )
            }
            for ((index, candidate) in allCandidates.withIndex()) {
                signal?.throwIfCancelled()
                val address = candidate.address
                val where = describeCandidate(candidate)
                val answer = queryWithRetry(
                    address,
                    probeName(domain),
                    probeQtype,
                    DNS_QUERY_TIMEOUT_MS,
                    RESOLVER_QUERY_ATTEMPTS,
                    signal,
                    candidate.network,
                    candidate.networkLabel
                )
                LogStore.info(
                    "SlowDNS manual: [${index + 1}/${allCandidates.size}] $where DNS probe " +
                        if (answer.ok) "OK (${answer.latencyMs} ms, ${answer.detail})"
                        else "FAILED (${answer.detail})"
                )
                if (!answer.ok) {
                    resolverFailures += "$where: ${answer.detail}"
                    continue
                }
                val selection = try {
                    resolveType(context, profile, address, signal)
                } catch (t: Throwable) {
                    if (t is ConnectionCancelledException || signal?.isCancelled == true) {
                        throw ConnectionCancelledException()
                    }
                    val attempts = failureAttempts(t)
                    resolverFailures += attempts.map { "$where: $it" }
                    LogStore.warn("SlowDNS manual: resolver $where type check failed: ${t.message}")
                    continue
                }
                saveSelection(context, profile, address, ResolverSource.MANUAL, selection.type)
                LogStore.info(
                    "SlowDNS manual: selected resolver $where, DNS type ${selection.type.label} " +
                        "(${answer.latencyMs} ms DNS, ${selection.latencyMs} ms tunnel)"
                )
                return Resolved(
                    resolver = address,
                    resolverSource = ResolverSource.MANUAL,
                    dnsType = selection.type,
                    latencyMs = answer.latencyMs,
                    detail = answer.detail,
                    typeLatencyMs = selection.latencyMs,
                    typeDetail = selection.detail,
                    failures = resolverFailures + selection.failures,
                    networkLabel = candidate.networkLabel
                )
            }
            throw IllegalStateException(
                "Manual resolver did not pass a real DNS check through the underlying " +
                    "mobile/Wi-Fi network. Tried ${resolverFailures.joinToString("; ")}. " +
                    "Check the address or switch DNS Resolver to Automatic."
            )
        }

        // Automatic resolver selection: dynamic SIM/carrier and Wi-Fi DNS from
        // non-VPN LinkProperties first, then cached success, then the five
        // public fallbacks individually, then the profile nameserver hostname
        // resolved through a reachable bootstrap resolver. Every candidate must
        // pass a real DNS query AND a real tunnel check before it is selected.
        require(profile.resolverMode != ResolverMode.MANUAL) {
            "Manual resolver mode needs a resolver address"
        }
        if (underlying.isEmpty()) {
            throw IllegalStateException(
                "Automatic resolver detection failed: no underlying mobile data/Wi-Fi network " +
                    "is available (offline or VPN-only). Turn on mobile data/Wi-Fi and try again."
            )
        }
        LogStore.info("SlowDNS auto: underlying networks: ${describeUnderlyingNetworks(underlying)}")
        val resolverFailures = mutableListOf<String>()
        val allCandidates = candidates(context, profile, underlying).flatMap { rawCandidate ->
            signal?.throwIfCancelled()
            expandCandidate(context, rawCandidate, underlying, signal, resolverFailures)
        }
        if (allCandidates.isEmpty()) {
            throw IllegalStateException(
                "Automatic resolver detection failed: no usable resolver candidate through the " +
                    "underlying mobile/Wi-Fi network. Underlying networks: " +
                    "${describeUnderlyingNetworks(underlying)}. Details: " +
                    resolverFailures.joinToString("; ")
            )
        }
        for ((index, candidate) in allCandidates.withIndex()) {
            signal?.throwIfCancelled()
            val address = candidate.address
            val where = describeCandidate(candidate)
            val answer = queryWithRetry(
                address,
                probeName(domain),
                probeQtype,
                DNS_QUERY_TIMEOUT_MS,
                RESOLVER_QUERY_ATTEMPTS,
                signal,
                candidate.network,
                candidate.networkLabel
            )
            LogStore.info(
                "SlowDNS auto: [${index + 1}/${allCandidates.size}] $where DNS probe " +
                    if (answer.ok) "OK (${answer.latencyMs} ms, ${answer.detail})"
                    else "FAILED (${answer.detail})"
            )
            if (!answer.ok) {
                resolverFailures += "$where: ${answer.detail}"
                continue
            }
            try {
                val selection = resolveType(context, profile, address, signal)
                saveSelection(context, profile, address, candidate.source, selection.type)
                LogStore.info(
                    "SlowDNS auto: [${index + 1}/${allCandidates.size}] $where passed tunnel check " +
                        "with DNS type ${selection.type.label} in ${selection.latencyMs} ms"
                )
                return Resolved(
                    resolver = address,
                    resolverSource = candidate.source,
                    dnsType = selection.type,
                    latencyMs = answer.latencyMs,
                    detail = answer.detail,
                    typeLatencyMs = selection.latencyMs,
                    typeDetail = selection.detail,
                    failures = resolverFailures + selection.failures,
                    networkLabel = candidate.networkLabel
                )
            } catch (t: Throwable) {
                if (t is ConnectionCancelledException || signal?.isCancelled == true) {
                    throw ConnectionCancelledException()
                }
                val detail = t.message ?: t.javaClass.simpleName
                LogStore.warn(
                    "SlowDNS auto: [${index + 1}/${allCandidates.size}] $where failed: $detail"
                )
                resolverFailures += failureAttempts(t).map { "$where: $it" }
            }
        }
        throw IllegalStateException(
            "Automatic resolver detection failed: no reachable DNS resolver through the " +
                "underlying mobile/Wi-Fi network. Underlying networks: " +
                "${describeUnderlyingNetworks(underlying)}. Tried ${allCandidates.size} " +
                "resolver(s): ${resolverFailures.joinToString("; ")}"
        )
    }

    private fun describeCandidate(candidate: ResolverCandidate): String {
        val parts = mutableListOf(candidate.source.label)
        if (candidate.networkLabel.isNotBlank()) parts += candidate.networkLabel
        if (candidate.transport.isNotBlank()) parts += candidate.transport
        val extras = parts.joinToString(", ")
        val via = if (candidate.resolvedVia.isNotBlank()) " resolved via ${candidate.resolvedVia}" else ""
        return "${candidate.address} ($extras)$via"
    }

    private fun describeUnderlyingNetworks(networks: List<UnderlyingNetwork>): String {
        if (networks.isEmpty()) return "none"
        return networks.joinToString("; ") { net ->
            val dns = net.dnsServers.joinToString("/").ifBlank { "no DNS" }
            "${net.label}(${net.transport}${if (net.validated) ",validated" else ",unvalidated"}, DNS $dns)"
        }
    }

    /**
     * Resolve a resolver/nameserver hostname through a reachable bootstrap DNS
     * server on the underlying Android network. System DNS is never used here:
     * Android's default resolver can point into the VPN TUN and recurse back
     * into SlowDNS. Bootstrap candidates are IP literals only.
     */
    private fun expandCandidate(
        context: Context,
        candidate: ResolverCandidate,
        networks: List<UnderlyingNetwork>,
        signal: CancellationSignal?,
        failures: MutableList<String>
    ): List<ResolverCandidate> {
        val hp = SlowDnsSupport.parseHostPort(candidate.address)
        if (hp == null) {
            failures += "${candidate.address}: invalid resolver address"
            return emptyList()
        }
        val host = hp.host
        if (isIpLiteralHost(host)) {
            val endpoint = formatEndpoint(host, hp.port)
            // LinkProperties DNS belongs to its own underlying network. Public,
            // cached and manual resolvers may be reachable over any available
            // underlying mobile/Wi-Fi network, so try each one in rank order.
            val boundToNetwork = candidate.source == ResolverSource.CARRIER ||
                candidate.source == ResolverSource.WIFI
            if (boundToNetwork && candidate.network != null) {
                return listOf(candidate.copy(address = endpoint))
            }
            if (networks.isEmpty()) {
                return listOf(candidate.copy(address = endpoint))
            }
            return networks.map { net ->
                candidate.copy(
                    address = endpoint,
                    network = net.network,
                    networkLabel = net.label,
                    transport = net.transport
                )
            }
        }
        return resolveHostnameViaBootstrap(context, host, hp.port, networks, signal, candidate, failures)
    }

    private fun resolveHostnameViaBootstrap(
        context: Context,
        host: String,
        port: Int,
        networks: List<UnderlyingNetwork>,
        signal: CancellationSignal?,
        owner: ResolverCandidate,
        failures: MutableList<String>
    ): List<ResolverCandidate> {
        if (networks.isEmpty()) return emptyList()
        val primary = networks.first()
        val cacheKey = networkFingerprint(context) + "|" + host.lowercase()
        synchronized(hostCacheLock) { hostCache[cacheKey] }?.let { ip ->
            LogStore.info("SlowDNS bootstrap: $host resolved from cache -> $ip")
            return listOf(
                owner.copy(
                    address = formatEndpoint(ip, port),
                    source = owner.source,
                    network = primary.network,
                    networkLabel = primary.label,
                    transport = primary.transport,
                    resolvedVia = "cache ($ip)"
                )
            )
        }
        val localFailures = mutableListOf<String>()
        for (bootstrap in bootstrapCandidates(networks)) {
            signal?.throwIfCancelled()
            val a = queryWithRetry(
                bootstrap.address,
                host,
                1, // A
                DNS_QUERY_TIMEOUT_MS,
                RESOLVER_QUERY_ATTEMPTS,
                signal,
                bootstrap.network,
                bootstrap.networkLabel
            )
            LogStore.info(
                "SlowDNS bootstrap: $host A via ${describeCandidate(bootstrap)} -> ${a.detail}"
            )
            if (a.ok && a.rcode == 0) {
                val ip = a.records.firstOrNull { isIpv4Literal(it) } ?: a.records.firstOrNull()
                if (ip != null) {
                    synchronized(hostCacheLock) { hostCache[cacheKey] = ip }
                    LogStore.info("SlowDNS bootstrap: $host -> $ip (via ${bootstrap.address})")
                    return listOf(
                        owner.copy(
                            address = formatEndpoint(ip, port),
                            source = owner.source,
                            network = bootstrap.network,
                            networkLabel = bootstrap.networkLabel,
                            transport = bootstrap.transport,
                            resolvedVia = bootstrap.address
                        )
                    )
                }
                val aaaa = queryWithRetry(
                    bootstrap.address,
                    host,
                    28, // AAAA
                    DNS_QUERY_TIMEOUT_MS,
                    RESOLVER_QUERY_ATTEMPTS,
                    signal,
                    bootstrap.network,
                    bootstrap.networkLabel
                )
                LogStore.info(
                    "SlowDNS bootstrap: $host AAAA via ${describeCandidate(bootstrap)} -> ${aaaa.detail}"
                )
                if (aaaa.ok && aaaa.rcode == 0) {
                    val ip6 = aaaa.records.firstOrNull { it.contains(':') }
                    if (ip6 != null) {
                        synchronized(hostCacheLock) { hostCache[cacheKey] = ip6 }
                        LogStore.info("SlowDNS bootstrap: $host -> $ip6 (via ${bootstrap.address})")
                        return listOf(
                            owner.copy(
                                address = formatEndpoint(ip6, port),
                                source = owner.source,
                                network = bootstrap.network,
                                networkLabel = bootstrap.networkLabel,
                                transport = bootstrap.transport,
                                resolvedVia = bootstrap.address
                            )
                        )
                    }
                }
                localFailures += "${bootstrap.address}: no address record for $host (${a.detail})"
                continue
            }
            if (a.ok && a.rcode == 3) {
                localFailures += "${bootstrap.address}: NXDOMAIN for $host"
                continue
            }
            localFailures += "${bootstrap.address}: ${a.detail}"
        }
        val detail = "could not resolve $host via reachable bootstrap DNS (${localFailures.joinToString("; ")})"
        LogStore.warn("SlowDNS bootstrap: $detail")
        failures += "bootstrap ${owner.source.label}: $detail"
        return emptyList()
    }

    private fun bootstrapCandidates(networks: List<UnderlyingNetwork>): List<ResolverCandidate> {
        val result = LinkedHashMap<String, ResolverCandidate>()
        fun add(raw: String?, source: ResolverSource, net: UnderlyingNetwork?) {
            for (normalized in SlowDnsSupport.normalizeResolverChain(raw ?: "", "")) {
                if (isLoopbackResolver(normalized)) continue
                val hp = SlowDnsSupport.parseHostPort(normalized) ?: continue
                if (!isIpLiteralHost(hp.host)) continue
                val address = formatEndpoint(hp.host, hp.port)
                val key = "$address|${net?.label.orEmpty()}"
                if (!result.containsKey(key)) {
                    result[key] = ResolverCandidate(
                        address,
                        source,
                        net?.network,
                        net?.label ?: "",
                        net?.transport ?: ""
                    )
                }
            }
        }
        for (net in networks) {
            for (dns in net.dnsServers) add(dns, net.source, net)
        }
        for (net in networks) {
            for (public in publicResolvers) add(public, ResolverSource.PUBLIC, net)
        }
        return result.values.toList()
    }

    private fun isIpLiteralHost(host: String): Boolean {
        val value = host.trim().removePrefix("[").removeSuffix("]")
        if (value.isEmpty()) return false
        if (value.contains(':')) return true
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it.isDigit() } &&
                (part.toIntOrNull() ?: 256) in 0..255
        }
    }

    private fun isIpv4Literal(value: String): Boolean =
        isIpLiteralHost(value) && !value.contains(':')

    private fun formatEndpoint(host: String, port: Int): String =
        if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"

    private fun resolveType(
        context: Context,
        profile: Profile,
        resolver: String,
        signal: CancellationSignal? = null
    ): TypeSelection {
        signal?.throwIfCancelled()
        val selected = profile.dnsType
        val selectedSupported = if (profile.hcMode) selected.hcSupported else selected.supported
        if (selected != DnsType.AUTO && selected != DnsType.DNSTT && !selectedSupported) {
            throw ProbeFailure(
                if (profile.hcMode) {
                    "DNS type ${selected.label} is not supported by the HTTP Custom HC client. " +
                        "Choose ${DnsType.HC_CHOICES}."
                } else {
                    "DNS type ${selected.label} is not supported by the bundled dnstt-client. " +
                        "Choose ${DnsType.SUPPORTED_CHOICES}."
                },
                listOf("${selected.label}: unsupported record type")
            )
        }
        return when (selected) {
            DnsType.AUTO -> selectAutoType(context, profile, resolver, signal)
            DnsType.DNSTT -> {
                LogStore.info("DNSTT: using legacy DNS type DNSTT as TXT")
                val check = testTunnel(
                    context,
                    profile,
                    resolver,
                    LEGACY_TUNNEL_TIMEOUT_MS,
                    DnsType.TXT,
                    signal
                )
                if (!check.ok) {
                    throw ProbeFailure(
                        "DNS type TXT check failed via $resolver: ${check.detail}",
                        listOf("TXT: ${check.detail}")
                    )
                }
                TypeSelection(DnsType.TXT, check.latencyMs, check.detail, emptyList())
            }
            else -> {
                LogStore.info("DNSTT: using manual DNS type ${selected.label}")
                // Manual HC record types (FT/RX/VX/TXT/NULL) use the same
                // measured 10 s + one-retry HC probe budget as AUTO. The old
                // single 6.5 s attempt dropped healthy HC starts that took
                // longer than 6.5 s on degraded mobile paths (measured up to
                // 7.8 s on the live HC server), so selecting RX/VX/FT manually
                // could fail even though the mode worked. Standard dnstt
                // probing is unchanged.
                val check = if (profile.hcMode) {
                    probeHcType(context, profile, resolver, selected, signal)
                } else if (profile.protocol.usesXray) {
                    testXrayTunnel(context, profile, resolver, LEGACY_TUNNEL_TIMEOUT_MS, selected, signal)
                } else {
                    testTunnel(context, profile, resolver, LEGACY_TUNNEL_TIMEOUT_MS, selected, signal)
                }
                if (!check.ok) {
                    throw ProbeFailure(
                        "DNS type ${selected.label} check failed via $resolver: ${check.detail}",
                        listOf("${selected.label}: ${check.detail}")
                    )
                }
                LogStore.info(
                    "DNSTT: DNS type ${selected.label} tunnel check passed via $resolver " +
                        "in ${check.latencyMs} ms"
                )
                TypeSelection(selected, check.latencyMs, check.detail, emptyList())
            }
        }
    }

    /**
     * Probe each supported record type with a real dnstt session and return the
     * first one that carries data end-to-end. Unsupported proprietary types are
     * never tried. A previously detected type is tried first after a fresh
     * successful check; it is never trusted without that check.
     */
    private fun selectAutoType(
        context: Context,
        profile: Profile,
        resolver: String,
        signal: CancellationSignal? = null
    ): TypeSelection {
        val failures = mutableListOf<String>()
        val candidates = autoTypeCandidates(context, profile)
        if (profile.hcMode) {
            // Compare the named HC modes (FT/RX/VX) with a genuine end-to-end
            // throughput/latency/jitter/loss benchmark and select the fastest
            // stable one for this resolver/network. Selection is persisted per
            // network fingerprint with hysteresis (two meaningful wins needed
            // to switch). If the benchmark endpoint is unavailable, fall back
            // to the real tunnel-probe comparison below so working HC servers
            // are never broken.
            val bench = SlowDnsBenchmark.selectAutoMode(
                context,
                profile,
                resolver,
                HC_FAST_COMPARE_TYPES,
                signal
            ) { candidate ->
                probeHcType(context, profile, resolver, candidate, signal)
            }
            if (bench != null) {
                return TypeSelection(
                    bench.type,
                    bench.latencyMs,
                    bench.detail,
                    failures + bench.failures
                )
            }
            val measured = mutableListOf<TypeSelection>()
            val compared = LinkedHashSet<DnsType>()
            for (candidate in HC_FAST_COMPARE_TYPES) {
                signal?.throwIfCancelled()
                if (!candidate.hcSupported || candidate == DnsType.AUTO || candidate.qtype == null) {
                    failures += "${candidate.label}: unsupported by the HTTP Custom HC client"
                    continue
                }
                compared.add(candidate)
                val check = probeHcType(context, profile, resolver, candidate, signal)
                if (check.ok) {
                    LogStore.info(
                        "DNSTT auto: HC ${candidate.label} probe OK via $resolver " +
                            "in ${check.latencyMs} ms (${check.detail})"
                    )
                    measured += TypeSelection(candidate, check.latencyMs, check.detail, emptyList())
                } else {
                    LogStore.info(
                        "DNSTT auto: HC ${candidate.label} probe failed via $resolver " +
                            "(${check.detail})"
                    )
                    failures += "${candidate.label}: ${check.detail}"
                }
            }
            if (measured.isNotEmpty()) {
                val fastest = measured.minByOrNull { it.latencyMs } ?: measured.first()
                LogStore.info(
                    "DNSTT auto: selected ${fastest.type.label} via $resolver as fastest working HC mode " +
                        "(${measured.joinToString { "${it.type.label}=${it.latencyMs} ms" }})"
                )
                return TypeSelection(
                    fastest.type,
                    fastest.latencyMs,
                    fastest.detail + " (fastest of " +
                        measured.joinToString { "${it.type.label}=${it.latencyMs}ms" } + ")",
                    failures
                )
            }
            // None of FT/RX/VX worked: keep the existing first-working fallback
            // for TXT/NULL so working HC servers are never broken by the
            // benchmark probes.
            for (candidate in candidates) {
                if (candidate in compared) continue
                signal?.throwIfCancelled()
                if (!candidate.hcSupported || candidate == DnsType.AUTO || candidate.qtype == null) {
                    failures += "${candidate.label}: unsupported by the HTTP Custom HC client"
                    continue
                }
                val check = probeHcType(context, profile, resolver, candidate, signal)
                if (check.ok) {
                    LogStore.info(
                        "DNSTT auto: selected fallback ${candidate.label} via $resolver " +
                            "in ${check.latencyMs} ms (${check.detail})"
                    )
                    return TypeSelection(candidate, check.latencyMs, check.detail, failures)
                }
                LogStore.info(
                    "DNSTT auto: ${candidate.label} failed via $resolver; trying next " +
                        "(${check.detail})"
                )
                failures += "${candidate.label}: ${check.detail}"
            }
            throw ProbeFailure(
                "AUTO DNS type found no working supported record type via $resolver.",
                failures
            )
        }
        for (candidate in candidates) {
            signal?.throwIfCancelled()
            val candidateSupported = candidate.supported
            if (!candidateSupported || candidate == DnsType.AUTO || candidate.qtype == null) {
                failures += "${candidate.label}: unsupported by the bundled dnstt-client"
                continue
            }
            val check = if (profile.protocol.usesXray) {
                testXrayTunnel(context, profile, resolver, TYPE_TUNNEL_TIMEOUT_MS, candidate, signal)
            } else {
                testTunnel(context, profile, resolver, TYPE_TUNNEL_TIMEOUT_MS, candidate, signal)
            }
            if (check.ok) {
                LogStore.info(
                    "DNSTT auto: selected ${candidate.label} via $resolver " +
                        "in ${check.latencyMs} ms (${check.detail})"
                )
                return TypeSelection(candidate, check.latencyMs, check.detail, failures)
            }
            LogStore.info(
                "DNSTT auto: ${candidate.label} failed via $resolver; trying next " +
                    "(${check.detail})"
            )
            failures += "${candidate.label}: ${check.detail}"
        }
        throw ProbeFailure(
            "AUTO DNS type found no working supported record type via $resolver.",
            failures
        )
    }

    private fun failureAttempts(t: Throwable): List<String> {
        val base = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
        if (t is ProbeFailure && t.failures.isNotEmpty()) {
            return listOf(base) + t.failures
        }
        return listOf(base)
    }

    private fun parseSavedSource(raw: String?): ResolverSource? =
        raw?.trim()?.takeIf { it.isNotEmpty() }?.let { name ->
            ResolverSource.entries.firstOrNull { it.name.equals(name, ignoreCase = true) }
        }

    private fun readSavedSelection(context: Context, profile: Profile): SavedSelection? {
        return try {
            val prefs = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val resolver = prefs.getString(PREF_RESOLVER_PREFIX + profile.id, null)
                ?.trim()
                ?.takeIf { it.isNotBlank() && !isLoopbackResolver(it) }
                ?: return null
            val source = parseSavedSource(prefs.getString(PREF_SOURCE_PREFIX + profile.id, null))
                ?: ResolverSource.PUBLIC
            val type = DnsType.parseExact(prefs.getString(PREF_TYPE_PREFIX + profile.id, null))
                ?.takeIf {
                    val ok = if (profile.hcMode) it.hcSupported else it.supported
                    ok && it != DnsType.AUTO && it != DnsType.DNSTT
                }
            val fingerprint = prefs.getString(PREF_FINGERPRINT_PREFIX + profile.id, null).orEmpty()
            SavedSelection(resolver, source, type, fingerprint)
        } catch (_: Throwable) {
            null
        }
    }

    private fun savedType(context: Context, profile: Profile): DnsType? =
        DnsType.parseExact(readSelection(context, PREF_TYPE_PREFIX + profile.id))
            ?.takeIf {
                val ok = if (profile.hcMode) it.hcSupported else it.supported
                ok && it != DnsType.AUTO && it != DnsType.DNSTT
            }

    private fun readSelection(context: Context, key: String): String? = try {
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(key, null)
    } catch (_: Throwable) {
        null
    }

    /** Persist the resolver/type/source that just passed the real probes. */
    private fun saveSelection(
        context: Context,
        profile: Profile,
        resolver: String,
        source: ResolverSource,
        type: DnsType
    ) {
        runCatching {
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_RESOLVER_PREFIX + profile.id, resolver)
                .putString(PREF_SOURCE_PREFIX + profile.id, source.name)
                .putString(PREF_TYPE_PREFIX + profile.id, type.name)
                .putString(PREF_FINGERPRINT_PREFIX + profile.id, networkFingerprint(context))
                .putLong(PREF_SAVED_AT_PREFIX + profile.id, System.currentTimeMillis())
                .apply()
            LogStore.info(
                "SlowDNS: cached resolver $resolver [${source.label}] and DNS type ${type.label} " +
                    "for ${profile.name.ifBlank { profile.id }}"
            )
        }
    }

    private fun autoTypeCandidates(context: Context, profile: Profile): List<DnsType> {
        val result = LinkedHashSet<DnsType>()
        savedType(context, profile)?.let { result.add(it) }
        if (profile.hcMode) {
            HC_AUTO_TYPE_CANDIDATES
                .filter { it.hcSupported && it != DnsType.AUTO && it.qtype != null }
                .forEach { result.add(it) }
        } else {
            AUTO_TYPE_CANDIDATES
                .filter { it.supported && it != DnsType.AUTO && it.qtype != null }
                .forEach { result.add(it) }
        }
        return result.toList()
    }

    /**
     * Candidates in strict preference order: DNS from every non-VPN Android
     * underlying network (mobile data SIM/carrier first, then Wi-Fi/other
     * validated networks), then the cached successful resolver, then the five
     * public fallbacks individually, then the profile nameserver hostname
     * (resolved through a reachable bootstrap resolver, never system DNS).
     */
    private fun candidates(
        context: Context,
        profile: Profile,
        networks: List<UnderlyingNetwork>
    ): List<ResolverCandidate> {
        val result = LinkedHashMap<String, ResolverCandidate>()
        fun add(raw: String?, source: ResolverSource, net: UnderlyingNetwork?) {
            for (normalized in SlowDnsSupport.normalizeResolverChain(raw ?: "", "")) {
                if (isLoopbackResolver(normalized)) continue
                if (!result.containsKey(normalized)) {
                    result[normalized] = ResolverCandidate(
                        normalized,
                        source,
                        net?.network,
                        net?.label ?: "",
                        net?.transport ?: ""
                    )
                }
            }
        }
        // 1. Active non-VPN LinkProperties DNS: cellular SIM/carrier and Wi-Fi.
        for (net in networks) {
            for (dns in net.dnsServers) add(dns, net.source, net)
        }
        val primary = networks.firstOrNull()
        // 2. Previously successful cached resolver, but only while the
        // underlying SIM/Wi-Fi fingerprint is unchanged. A network change
        // invalidates the cache so fresh LinkProperties DNS is used first.
        val fingerprint = networkFingerprint(context)
        readSavedSelection(context, profile)
            ?.takeIf { it.fingerprint.isNotBlank() && it.fingerprint == fingerprint }
            ?.let { saved ->
                val source = if (saved.source == ResolverSource.MANUAL) ResolverSource.PUBLIC else saved.source
                add(saved.resolver, source, primary)
            }
        // 3. Public fallbacks, tested individually through underlying network.
        for (public in publicResolvers) add(public, ResolverSource.PUBLIC, primary)
        // 4. SlowDNS server/nameserver hostname last, resolved via bootstrap.
        if (profile.server.trim().isNotBlank()) {
            add(profile.server.trim(), ResolverSource.NAMESERVER, primary)
        }
        return result.values.toList()
    }

    private fun isLoopbackResolver(spec: String): Boolean {
        val host = SlowDnsSupport.parseHostPort(spec)?.host?.lowercase() ?: return false
        return host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1" ||
            host == "::" || host == "0.0.0.0" || host.startsWith("127.")
    }

    /**
     * Replacement for the deprecated ConnectivityManager.allNetworks on API 31+.
     * Uses the networks tracked by our non-VPN callback plus the active network;
     * falls back to the platform list on Android 9-11 and during the brief
     * window before the first callback arrives.
     */
    @Suppress("DEPRECATION")
    private fun currentNetworks(cm: ConnectivityManager): List<Network> {
        val active = runCatching { cm.activeNetwork }.getOrNull()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val tracked = synchronized(trackedNetworksLock) {
                if (trackedNetworks.isEmpty()) null else trackedNetworks.toList()
            }
            if (tracked != null) return (listOfNotNull(active) + tracked).distinct()
        }
        val legacy = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        return (listOfNotNull(active) + legacy).distinct()
    }

    /**
     * True when Android currently reports a real non-VPN internet network
     * (Wi-Fi, mobile data, Ethernet, ...). Used by background self-recovery to
     * distinguish "no underlying network" (wait for connectivity instead of
     * burning reconnect attempts) from a broken tunnel on a live network.
     */
    fun hasUnderlyingNetwork(context: Context): Boolean =
        underlyingNetworks(context).isNotEmpty()

    /**
     * Read non-VPN Android networks and their LinkProperties DNS servers.
     * VPN/TUN transports (including this app's own tun0) are always excluded so
     * resolver probes and bootstrap lookups can never loop back into the VPN.
     */
    private fun underlyingNetworks(context: Context): List<UnderlyingNetwork> {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val active = runCatching { cm.activeNetwork }.getOrNull()
            val all = currentNetworks(cm)
            val result = mutableListOf<UnderlyingNetwork>()
            for (network in (listOfNotNull(active) + all).distinct()) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val props = cm.getLinkProperties(network) ?: continue
                val cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                val ethernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                val transport = when {
                    cellular -> "cellular"
                    wifi -> "wifi"
                    ethernet -> "ethernet"
                    else -> "other"
                }
                val source = if (cellular) ResolverSource.CARRIER else ResolverSource.WIFI
                val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                val activeNonVpn = active != null && network == active
                val label = props.interfaceName?.takeIf { it.isNotBlank() }
                    ?: "net-${network.hashCode()}"
                val dns = props.dnsServers
                    .mapNotNull { it.hostAddress }
                    .filter { it.isNotBlank() && !isLoopbackResolver(it) }
                // When the VPN is active, activeNetwork is the VPN itself, so
                // prefer validated Wi-Fi then validated cellular as the real
                // underlying route. Without a VPN the active network wins.
                val rank = when {
                    activeNonVpn && validated -> 0
                    activeNonVpn -> 1
                    validated && cellular -> 2
                    validated && wifi -> 3
                    cellular -> 4
                    wifi -> 5
                    validated -> 6
                    else -> 7
                }
                result += UnderlyingNetwork(
                    network,
                    label,
                    transport,
                    source,
                    validated,
                    activeNonVpn,
                    dns,
                    rank
                )
            }
            result.sortedWith(compareBy<UnderlyingNetwork> { it.rank }.thenBy { it.label })
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /**
     * Ordinary DNS servers supplied by the current non-VPN Android networks
     * (SIM/carrier, Wi-Fi, Ethernet), with their source labels. Used by the
     * Smart Auto DNS selector for the tunnel DNS forwarder; it never touches
     * the SlowDNS tunnel resolver or server-side nameserver choice.
     */
    internal fun underlyingDnsServers(context: Context): List<ResolverCandidate> =
        underlyingNetworks(context).flatMap { net ->
            net.dnsServers.map { dns ->
                ResolverCandidate(
                    address = dns,
                    source = net.source,
                    network = net.network,
                    networkLabel = net.label,
                    transport = net.transport
                )
            }
        }

    /** Register a listener invoked when the underlying network or its DNS changes. */
    fun addNetworkListener(listener: (String) -> Unit) {
        networkListeners.add(listener)
    }

    fun removeNetworkListener(listener: (String) -> Unit) {
        networkListeners.remove(listener)
    }

    /**
     * Watch mobile data and Wi-Fi underlying network changes (LinkProperties,
     * DNS servers, default hand-offs, capability changes) and notify listeners
     * when the non-VPN fingerprint changes, so resolver detection is retried.
     */
    fun startNetworkMonitoring(context: Context) {
        synchronized(monitorLock) {
            if (monitoringStarted) return
            val app = context.applicationContext
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            synchronized(trackedNetworksLock) { trackedNetworks.clear() }
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    notifyNetworkChanged(app, "underlying network available")
                }

                override fun onLost(network: Network) {
                    synchronized(trackedNetworksLock) { trackedNetworks.remove(network) }
                    notifyNetworkChanged(app, "underlying network lost")
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    notifyNetworkChanged(app, "underlying link/DNS changed")
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    notifyNetworkChanged(app, "underlying capabilities changed")
                }
            }
            val registered = runCatching {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerNetworkCallback(request, callback)
                true
            }.getOrDefault(false)
            if (!registered) return
            networkCallback = callback
            lastNetworkFingerprint = networkFingerprint(app)
            monitoringStarted = true
        }
    }

    fun stopNetworkMonitoring(context: Context) {
        synchronized(monitorLock) {
            val cb = networkCallback
            networkCallback = null
            monitoringStarted = false
            lastNetworkFingerprint = null
            synchronized(trackedNetworksLock) { trackedNetworks.clear() }
            if (cb != null) {
                val cm = context.applicationContext
                    .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                runCatching { cm?.unregisterNetworkCallback(cb) }
            }
        }
        synchronized(hostCacheLock) { hostCache.clear() }
    }

    private fun notifyNetworkChanged(context: Context, reason: String) {
        val fingerprint = networkFingerprint(context)
        synchronized(monitorLock) {
            if (!monitoringStarted) return
            if (fingerprint == lastNetworkFingerprint) return
            lastNetworkFingerprint = fingerprint
        }
        synchronized(hostCacheLock) { hostCache.clear() }
        for (listener in networkListeners) {
            runCatching { listener(reason) }
                .onFailure { LogStore.warn("SlowDNS network listener error: ${it.message}") }
        }
    }

    /** Current non-VPN network fingerprint, used to scope persisted HC benchmark results. */
    internal fun currentNetworkFingerprint(context: Context): String = networkFingerprint(context)

    private fun networkFingerprint(context: Context): String {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return ""
            val parts = mutableListOf<String>()
            // Exclude VPN/TUN networks: our own tunnel must not look like a
            // carrier/Wi-Fi change and cause a reconnect loop.
            for (network in currentNetworks(cm).sortedBy { it.toString() }) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val props = cm.getLinkProperties(network)
                val dns = props?.dnsServers
                    ?.mapNotNull { it.hostAddress }
                    ?.sorted()
                    ?.joinToString(",")
                    ?: ""
                val transports = buildList {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("cell")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("wifi")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("eth")
                }.joinToString("+").ifBlank { "other" }
                // Validation state flips frequently on mobile networks and
                // does not change which DNS resolver is usable, so it is not
                // part of the resolver fingerprint. This prevents capability
                // updates from being mistaken for a SIM/Wi-Fi change.
                parts += "$network|${props?.interfaceName.orEmpty()}|$transports|$dns"
            }
            parts.sorted().joinToString("\n")
        } catch (_: Throwable) {
            ""
        }
    }

    private fun probeName(domain: String): String {
        val random = Random.nextInt(0, Int.MAX_VALUE).toString(16).padStart(8, '0')
        return "probe-$random.$domain"
    }

    // --------------------------------------------------------------- DNS probe

    /**
     * Send a real DNS query over UDP and validate the reply.
     *
     * When [network] is supplied the socket is bound to that non-VPN Android
     * network and protected from the VPN interface. Resolver hostnames are
     * never passed to the system resolver here: callers must expand them via
     * bootstrap DNS first so a probe cannot loop back into the active VPN.
     */
    fun query(
        resolver: String,
        name: String,
        qtype: Int,
        timeoutMs: Int = 1500,
        signal: CancellationSignal? = null,
        network: Network? = null,
        networkLabel: String = ""
    ): DnsAnswer {
        signal?.throwIfCancelled()
        val started = System.nanoTime()
        val hp = SlowDnsSupport.parseHostPort(resolver)
            ?: return DnsAnswer(false, -1, 0, 0, "invalid resolver address")
        if (!isIpLiteralHost(hp.host)) {
            return DnsAnswer(
                false, -1, 0, 0,
                "resolver hostname ${hp.host} needs bootstrap DNS (system resolver disabled)"
            )
        }
        var socket: DatagramSocket? = null
        var closeOnCancel: (() -> Unit)? = null
        try {
            val address = literalAddress(hp.host)
                ?: return DnsAnswer(false, -1, 0, 0, "invalid resolver IP ${hp.host}")
            val id = Random.nextInt(0, 65536)
            val packet = buildQuery(id, name, qtype)
            val s = DatagramSocket()
            socket = s
            // VpnService.protect removes the socket from our VPN routing table;
            // Network.bindSocket pins it to the selected underlying non-VPN
            // mobile/Wi-Fi network. Both are best-effort at this layer so a
            // missing VPN service does not break the standalone probe UI.
            val protectedOk = runCatching { socketProtector?.invoke(s) }.getOrNull()
            if (network != null) {
                try {
                    network.bindSocket(s)
                } catch (t: Throwable) {
                    return DnsAnswer(
                        false, -1, 0,
                        (System.nanoTime() - started) / 1_000_000L,
                        "bind to underlying network $networkLabel failed: ${t.message ?: t.javaClass.simpleName}"
                    )
                }
            }
            if (protectedOk == false) {
                LogStore.warn("SlowDNS: VpnService.protect returned false for DNS probe socket")
            }
            val closeSocket: () -> Unit = { runCatching { s.close() } }
            closeOnCancel = closeSocket
            signal?.onCancel(closeSocket)
            s.soTimeout = timeoutMs
            s.send(DatagramPacket(packet, packet.size, InetSocketAddress(address, hp.port)))
            val buffer = ByteArray(4096)
            val response = DatagramPacket(buffer, buffer.size)
            s.receive(response)
            val elapsed = (System.nanoTime() - started) / 1_000_000L
            if (response.length < 12) {
                return DnsAnswer(false, -1, 0, elapsed, "short DNS reply (${response.length} bytes)")
            }
            val rid = u16(buffer, 0)
            val flags = u16(buffer, 2)
            val rcode = flags and 0x0F
            val answers = u16(buffer, 6)
            val truncated = (flags shr 9) and 1
            if (rid != id) {
                return DnsAnswer(false, rcode, answers, elapsed, "DNS id mismatch")
            }
            val qr = (flags shr 15) and 1
            if (qr != 1) {
                return DnsAnswer(false, rcode, answers, elapsed, "not a DNS response")
            }
            val ok = rcode == 0 || rcode == 3 // NOERROR or NXDOMAIN = a live resolver answered
            val rcodeName = when (rcode) {
                0 -> "NOERROR"
                2 -> "SERVFAIL"
                3 -> "NXDOMAIN"
                5 -> "REFUSED"
                else -> "RCODE$rcode"
            }
            val records = if (ok && rcode == 0) parseAnswerAddresses(buffer, response.length) else emptyList()
            val detail = "$rcodeName, answers=$answers" + if (truncated == 1) ", truncated" else ""
            return DnsAnswer(ok, rcode, answers, elapsed, detail, records)
        } catch (_: SocketTimeoutException) {
            if (signal?.isCancelled == true) throw ConnectionCancelledException()
            val elapsed = (System.nanoTime() - started) / 1_000_000L
            return DnsAnswer(false, -1, 0, elapsed, "timeout after ${timeoutMs} ms")
        } catch (t: Throwable) {
            if (t is ConnectionCancelledException || signal?.isCancelled == true) {
                throw ConnectionCancelledException()
            }
            val elapsed = (System.nanoTime() - started) / 1_000_000L
            return DnsAnswer(false, -1, 0, elapsed, t.message ?: t.javaClass.simpleName)
        } finally {
            closeOnCancel?.let { signal?.removeOnCancel(it) }
            runCatching { socket?.close() }
        }
    }

    /** Parse IP literals without ever touching the system DNS resolver. */
    private fun literalAddress(host: String): InetAddress? {
        val value = host.trim().removePrefix("[").removeSuffix("]")
        if (value.isEmpty()) return null
        if (value.contains(':')) {
            return runCatching { InetAddress.getByName(value) }.getOrNull()
        }
        val parts = value.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in parts.indices) {
            val n = parts[i].toIntOrNull() ?: return null
            if (n !in 0..255) return null
            bytes[i] = n.toByte()
        }
        return runCatching { InetAddress.getByAddress(bytes) }.getOrNull()
    }

    /** Extract A/AAAA answer records while walking compressed DNS names. */
    private fun parseAnswerAddresses(buf: ByteArray, length: Int): List<String> {
        val result = LinkedHashSet<String>()
        try {
            if (length < 12) return emptyList()
            val qdCount = u16(buf, 4)
            val anCount = u16(buf, 6)
            var offset = 12
            fun skipName(start: Int): Int {
                var p = start
                var hops = 0
                while (p < length && hops < 128) {
                    val len = buf[p].toInt() and 0xFF
                    if (len == 0) return p + 1
                    if ((len and 0xC0) == 0xC0) return p + 2
                    p += 1 + len
                    hops++
                }
                return p
            }
            var i = 0
            while (i < qdCount && offset < length) {
                offset = skipName(offset)
                if (offset + 4 > length) return result.toList()
                offset += 4 // QTYPE + QCLASS
                i++
            }
            i = 0
            while (i < anCount && offset < length) {
                offset = skipName(offset)
                if (offset + 10 > length) break
                val type = u16(buf, offset)
                val cls = u16(buf, offset + 2)
                val rdlen = u16(buf, offset + 8)
                val dataOffset = offset + 10
                if (dataOffset + rdlen > length) break
                if (cls == 1 && type == 1 && rdlen == 4) {
                    val octets = (0 until 4).map { buf[dataOffset + it].toInt() and 0xFF }
                    result += octets.joinToString(".")
                } else if (cls == 1 && type == 28 && rdlen == 16) {
                    val raw = buf.copyOfRange(dataOffset, dataOffset + 16)
                    val ip = runCatching { InetAddress.getByAddress(raw).hostAddress }.getOrNull()
                    if (!ip.isNullOrBlank()) result += ip
                }
                offset = dataOffset + rdlen
                i++
            }
        } catch (_: Throwable) {
            // Malformed/truncated packet: return whatever was parsed safely.
        }
        return result.toList()
    }

    private fun queryWithRetry(
        resolver: String,
        name: String,
        qtype: Int,
        timeoutMs: Int,
        attempts: Int,
        signal: CancellationSignal? = null,
        network: Network? = null,
        networkLabel: String = ""
    ): DnsAnswer {
        var last = DnsAnswer(false, -1, 0, 0, "no attempt")
        for (attempt in 1..attempts.coerceAtLeast(1)) {
            signal?.throwIfCancelled()
            val answer = query(resolver, name, qtype, timeoutMs, signal, network, networkLabel)
            last = if (attempt > 1) {
                answer.copy(detail = "${answer.detail}, attempt $attempt")
            } else {
                answer
            }
            if (answer.ok) return last
        }
        return last
    }

    private fun buildQuery(id: Int, name: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, id)
        writeU16(out, 0x0100) // QR=0, RD=1
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 1) // ARCOUNT (OPT)
        for (label in name.trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.size in 1..63) { "invalid DNS label in $name" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        writeU16(out, qtype)
        writeU16(out, 1) // IN
        // EDNS(0) OPT with 1232-byte advertised payload (same as dnstt-client's
        // minimum-compatible size).
        out.write(0)
        writeU16(out, 41)
        writeU16(out, 1232)
        out.write(0); out.write(0); out.write(0); out.write(0) // TTL
        out.write(0); out.write(0) // RDLENGTH
        return out.toByteArray()
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value shr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun u16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    // ------------------------------------------------------------ tunnel check

    /**
     * Start the real dnstt-client through [resolver], connect to its local
     * endpoint and wait for an SSH banner coming back through the tunnel.
     * This is an end-to-end connectivity check: DNS resolver -> dnstt server
     * -> SSH target.
     */
    fun testTunnel(
        context: Context,
        profile: Profile,
        resolver: String,
        timeoutMs: Int = 6000,
        dnsType: DnsType = profile.dnsType,
        signal: CancellationSignal? = null
    ): TunnelCheck = probeTunnel(context, profile, resolver, timeoutMs, dnsType, expectXray = false, signal = signal)

    /**
     * Xray-over-DNSTT check: the demux routes the tunnel to HTTP/TLS, not
     * SSH, so verify the tunnel by completing a real TLS handshake (or reading
     * an HTTP response when TLS is disabled) through the local endpoint.
     */
    private fun testXrayTunnel(
        context: Context,
        profile: Profile,
        resolver: String,
        timeoutMs: Int,
        dnsType: DnsType,
        signal: CancellationSignal? = null
    ): TunnelCheck = probeTunnel(context, profile, resolver, timeoutMs, dnsType, expectXray = true, signal = signal)

    private fun probeTunnel(
        context: Context,
        profile: Profile,
        resolver: String,
        timeoutMs: Int,
        dnsType: DnsType,
        expectXray: Boolean,
        signal: CancellationSignal? = null
    ): TunnelCheck {
        signal?.throwIfCancelled()
        val started = System.currentTimeMillis()
        val hc = profile.hcMode
        val binary = (if (hc) NativeCores.hcSlowDnsPath(context) else NativeCores.dnsttPath(context))
            ?: return TunnelCheck(
                false, 0,
                if (hc) "HTTP Custom HC client is missing from this build"
                else "dnstt client is missing from this build"
            )
        val domain = profile.dnsDomain.trim()
        val key = SlowDnsSupport.normalizePubkey(profile.publicKey)
        if (domain.isBlank() || key.isBlank()) {
            return TunnelCheck(false, 0, "tunnel domain or public key is empty")
        }
        if (dnsType == DnsType.AUTO) {
            return TunnelCheck(false, 0, "AUTO must be resolved to an explicit DNS type before probing")
        }
        var process: Process? = null
        var reader: Thread? = null
        var socket: Socket? = null
        var cancelProcess: (() -> Unit)? = null
        val output = StringBuilder()
        try {
            val localPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            val args = if (hc) {
                listOf(
                    binary,
                    "-hc",
                    "-udp", resolver,
                    "-type", dnsType.hcArg,
                    "-mtu", profile.mtu.coerceIn(512, 1400).toString(),
                    "-pubkey", key,
                    domain,
                    "127.0.0.1:$localPort"
                )
            } else {
                listOf(
                    binary,
                    "-udp", resolver,
                    "-type", dnsType.dnsttArg,
                    "-pubkey", key,
                    domain,
                    "127.0.0.1:$localPort"
                )
            }
            val pb = ProcessBuilder(args)
                .redirectErrorStream(true)
                .directory(File(context.filesDir, "slowdns").apply { mkdirs() })
            val p = try {
                pb.start()
            } catch (t: Throwable) {
                return TunnelCheck(false, System.currentTimeMillis() - started, "could not start dnstt: ${t.message}")
            }
            process = p
            val destroyOnCancel: () -> Unit = { runCatching { p.destroy() } }
            cancelProcess = destroyOnCancel
            signal?.onCancel(destroyOnCancel)
            reader = Thread({
                try {
                    p.inputStream.bufferedReader().use { br ->
                        while (true) {
                            val line = br.readLine() ?: break
                            synchronized(output) {
                                if (output.length < 3000) output.appendLine(line)
                            }
                        }
                    }
                } catch (_: Throwable) {
                    // process ended or cancelled
                }
            }, "dnstt-probe-out").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + timeoutMs
            // Wait for the local endpoint to accept, then prove the far end of
            // the tunnel actually answers.
            while (System.currentTimeMillis() < deadline && p.isAlive) {
                signal?.throwIfCancelled()
                val s = Socket()
                socket = s
                val closeOnCancel: () -> Unit = { runCatching { s.close() } }
                signal?.onCancel(closeOnCancel)
                try {
                    s.connect(InetSocketAddress("127.0.0.1", localPort), 250)
                    val remaining = maxOf(250, (deadline - System.currentTimeMillis()).toInt())
                    s.soTimeout = remaining
                    if (expectXray) {
                        val proof = probeXrayThroughTunnel(s, profile, remaining)
                        if (proof != null) {
                            signal?.throwIfCancelled()
                            socket = s
                            return TunnelCheck(true, System.currentTimeMillis() - started, proof)
                        }
                        runCatching { s.close() }
                    } else {
                        // The HC server-side demux classifies a stream by its
                        // first client bytes before routing it to sshd. Send a
                        // client SSH banner first (sshd expects one anyway) so
                        // probing works through the HC demux as well as a
                        // standard dnstt server.
                        runCatching {
                            s.getOutputStream().write("SSH-2.0-BDAllNet-Probe\r\n".toByteArray(Charsets.US_ASCII))
                            s.getOutputStream().flush()
                        }
                        val buf = ByteArray(256)
                        val n = s.inputStream.read(buf)
                        if (n > 0) {
                            val text = String(buf, 0, n, Charsets.US_ASCII)
                            if (text.startsWith("SSH-")) {
                                signal?.throwIfCancelled()
                                socket = s
                                return TunnelCheck(
                                    true,
                                    System.currentTimeMillis() - started,
                                    text.trim()
                                )
                            }
                            s.close()
                            return TunnelCheck(
                                false,
                                System.currentTimeMillis() - started,
                                "unexpected banner: ${text.take(40).trim()}"
                            )
                        }
                        s.close()
                    }
                } catch (_: SocketTimeoutException) {
                    runCatching { s.close() }
                } catch (_: Throwable) {
                    runCatching { s.close() }
                } finally {
                    signal?.removeOnCancel(closeOnCancel)
                }
                if (System.currentTimeMillis() >= deadline) break
                Thread.sleep(120)
            }
            signal?.throwIfCancelled()
            val elapsed = System.currentTimeMillis() - started
            val detail = synchronized(output) { output.toString().trim() }
                .lineSequence().lastOrNull { it.isNotBlank() }?.take(140)
                ?: if (expectXray) {
                    "no Xray reply through tunnel within ${timeoutMs} ms"
                } else {
                    "no SSH banner through tunnel within ${timeoutMs} ms"
                }
            return TunnelCheck(false, elapsed, describeTunnelFailure(detail))
        } catch (t: Throwable) {
            if (t is ConnectionCancelledException || signal?.isCancelled == true) {
                throw ConnectionCancelledException()
            }
            return TunnelCheck(
                false,
                System.currentTimeMillis() - started,
                t.message ?: t.javaClass.simpleName
            )
        } finally {
            cancelProcess?.let { signal?.removeOnCancel(it) }
            runCatching { socket?.close() }
            val p = process
            if (p != null) {
                runCatching { p.destroy() }
                runCatching { if (!p.waitFor(400, TimeUnit.MILLISECONDS)) p.destroyForcibly() }
                runCatching { p.waitFor(400, TimeUnit.MILLISECONDS) }
                runCatching { p.inputStream.close() }
            }
            val r = reader
            if (r != null && r !== Thread.currentThread()) runCatching { r.join(500) }
        }
    }

    /**
     * Real HC tunnel check for one record type with the measured 10 s budget
     * and one retry on failure. Retries are skipped when the caller cancelled.
     */
    internal fun probeHcType(
        context: Context,
        profile: Profile,
        resolver: String,
        candidate: DnsType,
        signal: CancellationSignal?
    ): TunnelCheck {
        var attempt = 1
        while (true) {
            signal?.throwIfCancelled()
            val check = if (profile.protocol.usesXray) {
                testXrayTunnel(
                    context, profile, resolver, HC_TYPE_TUNNEL_TIMEOUT_MS, candidate, signal
                )
            } else {
                testTunnel(
                    context, profile, resolver, HC_TYPE_TUNNEL_TIMEOUT_MS, candidate, signal
                )
            }
            if (check.ok || attempt >= HC_PROBE_ATTEMPTS) return check
            LogStore.info(
                "DNSTT auto: HC ${candidate.label} probe attempt $attempt failed via $resolver " +
                    "(${check.detail}); retrying once"
            )
            attempt++
        }
    }

    /**
     * Send a real TLS ClientHello (or HTTP GET for security=none) through the
     * tunnel socket. Returns a short proof string on success, null otherwise.
     */
    /**
     * Give a concrete reason when the tunnel server rejects the standard
     * dnstt client. TRICKBUZZ HC servers require HTTP Custom's proprietary
     * release authentication (hcauth), which the bundled dnstt-client does not
     * implement; report that plainly instead of a generic timeout.
     */
    private fun describeTunnelFailure(detail: String): String {
        val lower = detail.lowercase()
        val hcMarkers = listOf(
            "hc release authentication",
            "hcauth",
            "hc-slowdns-proof",
            "noise handshake",
            "handshake failed",
            "authentication failed"
        )
        return if (hcMarkers.any { lower.contains(it) } ||
            (lower.contains("timeout") || lower.contains("timed out"))
        ) {
            "no tunnel reply: $detail. The server may require proprietary HC " +
                "(HTTP Custom) SlowDNS authentication, which the bundled standard " +
                "dnstt client cannot complete — use a standard dnstt/SlowDNS server " +
                "or a direct VLESS profile."
        } else {
            "no tunnel reply: $detail"
        }
    }

    private fun isIpLiteral(host: String): Boolean {
        val value = host.trim()
        if (value.isEmpty()) return false
        if (value.contains(':')) return true
        return value.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
    }

    private fun probeXrayThroughTunnel(socket: Socket, profile: Profile, timeoutMs: Int): String? {
        val host = profile.sni.trim().ifBlank {
            profile.server.trim().ifBlank { profile.dnsDomain.trim() }
        }
        val security = profile.security.trim().lowercase()
        if (security == "none") {
            return try {
                val request = "GET / HTTP/1.0\r\nHost: $host\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
                socket.getOutputStream().flush()
                val buf = ByteArray(128)
                val n = socket.getInputStream().read(buf)
                if (n > 0) {
                    val line = String(buf, 0, n, Charsets.US_ASCII).lineSequence().firstOrNull()
                        ?.take(80)?.trim().orEmpty()
                    "HTTP reply: $line"
                } else {
                    null
                }
            } catch (_: Throwable) {
                null
            }
        }
        if (host.isBlank()) return null
        var ssl: SSLSocket? = null
        return try {
            val trustAll = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
            ssl = ctx.socketFactory.createSocket(socket, host, 443, true) as SSLSocket
            ssl.soTimeout = maxOf(250, timeoutMs)
            ssl.sslParameters = ssl.sslParameters.apply {
                // RFC 6066 forbids IP literals in SNI; Java's SNIHostName
                // throws for them, which would make a working tunnel fail the
                // probe when no SNI hostname is configured.
                if (!isIpLiteral(host)) {
                    serverNames = listOf(SNIHostName(host))
                }
            }
            ssl.startHandshake()
            val session = ssl.session
            "TLS ${session.protocol} ${session.cipherSuite}"
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { ssl?.close() }
        }
    }
}
