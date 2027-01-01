package com.bdallnet.vpn.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import com.bdallnet.vpn.data.DiagnosticLog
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
import java.net.Inet6Address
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

    data class HcPath(val candidate: ResolverCandidate, val mtu: Int)
    data class TunnelCheck(val ok: Boolean, val latencyMs: Long, val detail: String, val path: HcPath? = null)

    private class ProbeGroup(
        val paths: HcProbePaths,
        val primary: ResolverCandidate,
        val remaining: List<ResolverCandidate>
    )

    data class Resolved(
        val resolver: String,
        val resolverSource: ResolverSource,
        val dnsType: DnsType,
        val latencyMs: Long,
        val detail: String,
        val typeLatencyMs: Long = 0L,
        val typeDetail: String = "",
        val failures: List<String> = emptyList(),
        val networkLabel: String = "",
        val mtu: Int = 0,
        /** True when this selection came from the short-lived fast-repeat cache. */
        val fromCache: Boolean = false,
        val hcNetwork: Network? = null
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
        val fingerprint: String,
        val mtu: Int = 0
    )

    private data class TypeSelection(
        val type: DnsType,
        val latencyMs: Long,
        val detail: String,
        val failures: List<String>,
        val mtu: Int = 0,
        val winner: ResolverCandidate? = null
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
    private const val PREF_MTU_PREFIX = "mtu_"
    private const val PREF_CONTEXT_PREFIX = "context_"
    /**
     * Repeat-connect cache is persisted per profile in SharedPreferences and
     * invalidated only on a real profile/network change (or a failed live
     * bridge validation). Seven days keeps quick reconnects warm across app
     * restarts without ever bypassing the real bridge probe.
     */
    private const val FAST_CACHE_MAX_AGE_MS = 7L * 24L * 60L * 60L * 1000L
    // UDP/53 on mobile data drops datagrams silently; the measured round trip
    // of a working public resolver on the broken run was 1.41 s, which the old
    // 1.2 s single-attempt probe reported as "timeout" and made the whole
    // connect fail. Each resolver question now gets a 2 s ACK timeout.
    private const val DNS_QUERY_TIMEOUT_MS = SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS
    private const val RESOLVER_QUERY_ATTEMPTS = SlowDnsNetworkPolicy.DNS_PROBE_ATTEMPTS
    /**
     * Hard cap for the resolver-liveness phase so a dead UDP/53 path can never
     * block the VPN connect indefinitely: once the budget is spent the connect
     * fails with the collected per-resolver detail instead of waiting on more
     * dead candidates.
     */
    private const val DNS_DISCOVERY_BUDGET_MS = SlowDnsNetworkPolicy.DISCOVERY_BUDGET_MS
    /**
     * Per-resolver liveness cap so one blackholed resolver cannot consume the
     * whole discovery budget.
     */
    private const val DNS_PROBE_RESOLVER_BUDGET_MS = SlowDnsNetworkPolicy.RESOLVER_PROBE_BUDGET_MS
    /** Bounded wait for Android to publish the active network and its carrier DNS. */
    private const val UNDERLYING_WAIT_MS = 2_500L
    private const val UNDERLYING_WAIT_STEP_MS = 250L
    private const val MAX_NETWORK_CHANGE_RESTARTS = 2
    private const val TYPE_TUNNEL_TIMEOUT_MS = 5000
    // Measured on the live HC server (2026-12-26): healthy HC tunnel probes
    // completed in 2.1-7.8 s and transient failures cleared on a second try,
    // so a 5 s single-attempt probe discarded valid modes. HC probes get a
    // 10 s budget and one retry; non-HC probing is unchanged.
    private const val HC_TYPE_TUNNEL_TIMEOUT_MS = 10000
    private const val HC_PROBE_ATTEMPTS = 2
    private const val LEGACY_TUNNEL_TIMEOUT_MS = 6500

    /**
     * HC EDNS MTU fallback order. 1232 is tried first because the live HC
     * server enforces >= 1232 (smaller values are answered with FORMERR);
     * the lower values remain as automatic fallbacks for servers configured
     * with a smaller minimum. Every attempt is logged as SLOWDNS_ATTEMPT.
     */
    private val AUTO_MTU_CANDIDATES = listOf(1232, 1000, 800, 512)

    /**
     * Public fallback bootstrap/resolver servers in the explicit mobile-data
     * fallback order: Google first, then Cloudflare. Carrier DNS is always
     * tried before these.
     */
    private val publicResolvers = SlowDnsNetworkPolicy.PUBLIC_FALLBACKS

    private val networkListeners = CopyOnWriteArraySet<(String) -> Unit>()
    private val monitorLock = Any()
    @Volatile private var monitoringStarted = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val trackedNetworksLock = Any()
    /** Networks currently reported by our non-VPN NetworkCallback (Android 12+ allNetworks replacement). */
    private val trackedNetworks = LinkedHashSet<Network>()
    private var lastNetworkFingerprint: String? = null
    /** Active non-VPN Android Network selected from ConnectivityManager callbacks. */
    @Volatile private var activeUnderlyingNetwork: Network? = null
    /** System default network reported by registerDefaultNetworkCallback (non-VPN aware). */
    @Volatile private var defaultNetwork: Network? = null
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var activeUnderlyingTransport: String = ""
    private var lastActiveNetworkSignature: String = ""
    /** Incremented whenever the active underlying network or its DNS changes. */
    @Volatile private var networkEpoch: Long = 0L
    /** In-flight SlowDNS probe signals cancelled when the active network changes. */
    private val activeProbeSignals = CopyOnWriteArraySet<CancellationSignal>()
    private val hcProbeSignals = CopyOnWriteArraySet<CancellationSignal>()
    @Volatile private var privateDnsWarned = false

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
        signal: CancellationSignal? = null,
        preferCached: Boolean = false
    ): Resolved {
        // Ensure the active-network tracker (and its immediate callbacks) is
        // registered in whichever process is resolving, so detection never
        // waits for a later network event.
        runCatching { startNetworkMonitoring(context) }
        var restarts = 0
        while (true) {
            signal?.throwIfCancelled()
            val epoch = networkEpoch
            val network = if (profile.hcMode) selectedNetwork() else null
            val probeSignal = CancellationSignal()
            val forwardCancel: (() -> Unit)? = if (signal != null) {
                { probeSignal.cancel() }
            } else {
                null
            }
            if (signal != null && forwardCancel != null) signal.onCancel(forwardCancel)
            activeProbeSignals.add(probeSignal)
            if (profile.hcMode) hcProbeSignals.add(probeSignal)
            try {
                val fingerprint = if (profile.hcMode) networkFingerprint(context) else null
                val result = resolveForConnectInternal(context, profile, probeSignal, preferCached)
                val current = if (profile.hcMode) networkFingerprint(context) else null
                val stale = networkEpoch != epoch || (profile.hcMode &&
                    (network != selectedNetwork() || current != fingerprint))
                if (stale && restarts < MAX_NETWORK_CHANGE_RESTARTS) {
                    restarts++
                    DiagnosticLog.stage(
                        "SLOWDNS_NETWORK_RESTART",
                        "reason=active-network-changed-during-resolution attempt=$restarts"
                    )
                    continue
                }
                if (profile.hcMode) check(!stale && network != null) { "HC network unavailable or changed during discovery" }
                // Never stamp a proof obtained on the previous Android network
                // with the new fingerprint, or refresh the age of a cache hit.
                probeSignal.throwIfCancelled()
                if (!result.fromCache && (current == null || current.isNotBlank())) {
                    saveSelection(context, profile, result.resolver, result.resolverSource, result.dnsType,
                        result.mtu, current ?: networkFingerprint(context))
                }
                probeSignal.throwIfCancelled()
                if (!profile.hcMode) return result
                return result.copy(hcNetwork = network)
            } catch (c: ConnectionCancelledException) {
                if (signal?.isCancelled == true) throw c
                if (networkEpoch != epoch && restarts < MAX_NETWORK_CHANGE_RESTARTS) {
                    restarts++
                    DiagnosticLog.stage(
                        "SLOWDNS_NETWORK_RESTART",
                        "reason=outdated-probe-cancelled-by-network-change attempt=$restarts"
                    )
                    continue
                }
                throw c
            } finally {
                activeProbeSignals.remove(probeSignal)
                hcProbeSignals.remove(probeSignal)
                if (signal != null && forwardCancel != null) signal.removeOnCancel(forwardCancel)
            }
        }
    }

    private fun resolveForConnectInternal(
        context: Context,
        profile: Profile,
        signal: CancellationSignal?,
        preferCached: Boolean
    ): Resolved {
        signal?.throwIfCancelled()
        val domain = profile.dnsDomain.trim()
        require(domain.isNotBlank()) { "SlowDNS tunnel domain is empty" }
        require(profile.publicKey.trim().isNotBlank()) { "SlowDNS server public key is empty" }
        warnPrivateDns(context)

        // Liveness is checked with the selected record type when one is
        // chosen. For AUTO use a neutral A/TXT query so a resolver is not
        // rejected merely because it does not answer one extended QTYPE; the
        // real tunnel probe below still verifies the record type that is used.
        val probeQtype = when (profile.dnsType) {
            DnsType.AUTO -> 1
            else -> profile.dnsType.qtype ?: 16
        }
        val manualResolver = profile.resolverMode == ResolverMode.MANUAL && profile.resolver.trim().isNotBlank()
        // A connect that starts within a few hundred ms of mobile data coming
        // up used to run its whole discovery against a half-initialised
        // network: the diagnostic log recorded
        // "SLOWDNS_UNDERLYING active=none networks=net-419(cellular,unvalidated,
        // DNS no DNS)" and then discovered nothing, because Android publishes
        // the default network and its carrier DNS a moment later. Wait a short,
        // bounded moment for the carrier's own DNS to appear before falling
        // back, so the first discovery after a hand-off already uses it.
        awaitUnderlyingNetwork(context, signal, requireCarrierDns = !manualResolver)
        val underlying = underlyingNetworks(context)
        val paths = HcProbePaths(profile.resolverMode)
        /** Manual-mode failures kept so the automatic fallback can report them. */
        var manualFailures: List<String> = emptyList()
        // Record what the active non-VPN network actually advertises so a
        // missing SIM/carrier DNS entry is visible in the log instead of only
        // surfacing as a later "timeout" on a public fallback.
        DiagnosticLog.stage(
            "SLOWDNS_UNDERLYING",
            "active=${activeUnderlyingTransport.ifBlank { "none" }} " +
                "networks=${describeUnderlyingNetworks(underlying)} " +
                "carrierDns=${underlying.filter { it.transport == "cellular" }
                    .flatMap { it.dnsServers }.distinct().joinToString(",").ifBlank { "none" }}"
        )
        if (activeUnderlyingTransport == "cellular" &&
            underlying.none { it.transport == "cellular" && it.dnsServers.isNotEmpty() }
        ) {
            // Some carriers do not publish DNS in LinkProperties until the
            // PDP context is fully up. Say so instead of silently pretending
            // SIM/carrier DNS was tried, so the fallback order stays honest.
            DiagnosticLog.stage(
                "SLOWDNS_CARRIER_DNS_MISSING",
                "transport=cellular advertised=none next=nameserver-then-public"
            )
        }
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
                if (!paths.eligible(address)) continue
                val where = describeCandidate(candidate)
                val answer = probeResolverLiveness(
                    address,
                    domain,
                    probeQtype,
                    signal,
                    candidate.network,
                    candidate.networkLabel,
                    candidate.transport
                )
                LogStore.info(
                    "SlowDNS manual: [${index + 1}/${allCandidates.size}] $where DNS probe " +
                        if (answer.ok) "OK (${answer.latencyMs} ms, ${answer.detail})"
                        else "FAILED (${answer.detail})"
                )
                if (!answer.ok) {
                    if (profile.hcMode && candidate.network == selectedNetwork()) paths.rejectLiveness(address)
                    resolverFailures += "$where: ${answer.detail}"
                    continue
                }
                val selection = try {
                    resolveType(context, profile, ProbeGroup(paths, candidate, allCandidates.drop(index + 1)), signal)
                } catch (t: Throwable) {
                    if (t is ConnectionCancelledException || signal?.isCancelled == true) {
                        throw ConnectionCancelledException()
                    }
                    val attempts = failureAttempts(t)
                    resolverFailures += attempts.map { "$where: $it" }
                    LogStore.warn("SlowDNS manual: resolver $where type check failed: ${t.message}")
                    continue
                }
                return resolvedProof(profile, candidate, answer, selection, resolverFailures)
            }
            LogStore.warn(
                "SlowDNS manual: resolver did not answer a real DNS check; falling back to " +
                    "automatic carrier-first discovery instead of blocking the connection"
            )
            DiagnosticLog.stage(
                "SLOWDNS_MANUAL_FALLBACK",
                "reason=manual-resolver-unreachable next=automatic-discovery " +
                    "tried=${resolverFailures.joinToString("; ")}"
            )
            manualFailures = resolverFailures.toList()
        }

        // AUTO discovery keeps Google first. HC alternatives use already
        // expanded endpoints and require a real end-to-end tunnel reply;
        // a control query alone can never make them the winner.
        // A manual address that does not answer real DNS falls through here on
        // purpose: a dead UDP/53 path must not block the connect forever.
        if (profile.resolverMode == ResolverMode.MANUAL && !manualResolver) {
            throw IllegalStateException("Manual resolver mode needs a resolver address")
        }
        if (underlying.isEmpty()) {
            throw IllegalStateException(
                "Automatic resolver detection failed: no underlying mobile data/Wi-Fi network " +
                    "is available (offline or VPN-only). Turn on mobile data/Wi-Fi and try again."
            )
        }
        if (preferCached) {
            fastCachedSelection(context, profile, underlying)?.let { cached ->
                if (!paths.eligible(cached.resolver)) return@let
                // A cache hit says the resolver worked on this selector's
                // fingerprint at some earlier time. It does NOT prove the
                // carrier path answers right now: the fingerprint is built
                // from the stable SIM identity plus the network's DNS list,
                // so a cellular handover into a fresh `rmnet_data*` interface
                // with the same carrier DNS keeps the same fingerprint while
                // the UDP path itself is still warming up. The tier-1 probes
                // skipped here are exactly what discovery does before it
                // trusts a resolver, so a cached entry is now held to the
                // same liveness test. A resolver that cannot answer its own
                // control query would only fail the bridge probe 5-10 s
                // later, with no discovery fallback left to try.
                val candidate = cachedCandidates(underlying, cached)
                val cachedAnswer = if (candidate == null) {
                    null
                } else {
                    probeResolverLiveness(
                        cached.resolver,
                        profile.dnsDomain.trim(),
                        probeQtype,
                        signal,
                        candidate.network,
                        candidate.networkLabel,
                        candidate.transport
                    )
                }
                if (cachedAnswer?.ok == true) {
                    DiagnosticLog.stage(
                        "SLOWDNS_FAST_CACHE",
                        "resolver=${cached.resolver} source=${cached.resolverSource.name} " +
                            "type=${cached.dnsType.name} mtu=${cached.mtu} " +
                            "reason=recent-valid-selection-same-network; verifying via real bridge probe"
                    )
                    LogStore.info(
                        "SlowDNS: fast cached resolver ${cached.resolver} [${cached.resolverSource.label}], " +
                            "DNS type ${cached.dnsType.label}, MTU ${cached.mtu}; real bridge validation required"
                    )
                    return cached
                }
                if (profile.hcMode && candidate != null && candidate.network == selectedNetwork()) {
                    paths.rejectLiveness(cached.resolver)
                }
                DiagnosticLog.stage(
                    "SLOWDNS_FAST_CACHE_REJECTED",
                    "resolver=${cached.resolver} source=${cached.resolverSource.name} " +
                        "reason=${cachedAnswer?.detail ?: "no-underlying-network-for-resolver"} " +
                        "next=full-discovery"
                )
                LogStore.warn(
                    "SlowDNS: cached resolver ${cached.resolver} did not answer a liveness probe " +
                        "on the current network (${cachedAnswer?.detail ?: "no network"}); " +
                        "running full discovery instead"
                )
            }
        }
        LogStore.info("SlowDNS auto: underlying networks: ${describeUnderlyingNetworks(underlying)}")
        DiagnosticLog.stage(
            "SLOWDNS_BINDING_CHECK",
            "protectAvailable=${socketProtector != null} " +
                "networks=${underlying.joinToString(",") { "${it.label}:${it.transport}" }} " +
                "exemptApp=com.bdallnet.vpn"
        )
        val resolverFailures = mutableListOf<String>()
        resolverFailures += manualFailures
        val allCandidates = candidates(context, profile, underlying).flatMap { rawCandidate ->
            signal?.throwIfCancelled()
            expandCandidate(context, rawCandidate, underlying, signal, resolverFailures)
        }.distinctBy { it.address }
        if (allCandidates.isEmpty()) {
            throw IllegalStateException(
                "Automatic resolver detection failed: no usable resolver candidate through the " +
                    "underlying mobile/Wi-Fi network. Underlying networks: " +
                    "${describeUnderlyingNetworks(underlying)}. Details: " +
                    resolverFailures.joinToString("; ")
            )
        }
        val discoveryStart = System.nanoTime()
        for ((index, candidate) in allCandidates.withIndex()) {
            signal?.throwIfCancelled()
            val address = candidate.address
            if (!paths.eligible(address)) continue
            val where = describeCandidate(candidate)
            if (budgetSpent(discoveryStart, DNS_DISCOVERY_BUDGET_MS)) {
                DiagnosticLog.stage(
                    "SLOWDNS_DISCOVERY_BUDGET",
                    "spentMs=$DNS_DISCOVERY_BUDGET_MS tried=${index}/${allCandidates.size} " +
                        "next=$where"
                )
                resolverFailures += "$where: skipped (DNS discovery budget " +
                    "${DNS_DISCOVERY_BUDGET_MS / 1000}s spent)"
                break
            }
            val answer = probeResolverLiveness(
                address,
                domain,
                probeQtype,
                signal,
                candidate.network,
                candidate.networkLabel,
                candidate.transport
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
                val group = ProbeGroup(paths, candidate, allCandidates.drop(index + 1))
                val selection = resolveType(context, profile, group, signal)
                return resolvedProof(profile, candidate, answer, selection, resolverFailures)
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

    private fun resolvedProof(
        profile: Profile, primary: ResolverCandidate, answer: DnsAnswer,
        selection: TypeSelection, failures: List<String>
    ): Resolved {
        val winner = selection.winner ?: primary
        val mtu = selection.mtu.takeIf { it > 0 } ?: profile.mtu
        LogStore.info("SlowDNS: ${describeCandidate(winner)} passed tunnel check with " +
            "DNS type ${selection.type.label}, MTU $mtu in ${selection.latencyMs} ms")
        // The alternate's real bridge proof is stronger than a control DNS
        // answer. Don't report the original resolver's NXDOMAIN or latency for it.
        val control = answer.takeIf { winner == primary }
        return Resolved(
            winner.address, winner.source, selection.type, control?.latencyMs ?: 0L,
            control?.detail ?: "verified by alternate tunnel reply", selection.latencyMs,
            selection.detail, failures + selection.failures, winner.networkLabel, mtu
        )
    }

    /**
     * Pick the underlying network a cached resolver belongs to, so its
     * liveness probe is bound to the same interface the bridge will use.
     * Carrier-sourced entries only match a cellular network and Wi-Fi entries
     * only a Wi-Fi network; anything else returns null and the cache entry is
     * rejected instead of probing over the wrong transport.
     */
    private fun cachedCandidates(
        underlying: List<UnderlyingNetwork>,
        cached: Resolved
    ): ResolverCandidate? {
        val wanted = when (cached.resolverSource) {
            ResolverSource.CARRIER -> "cellular"
            ResolverSource.WIFI -> "wifi"
            else -> ""
        }
        val match = underlying.firstOrNull { wanted.isBlank() || it.transport == wanted }
            ?: return null
        return ResolverCandidate(
            address = cached.resolver,
            source = cached.resolverSource,
            network = match.network,
            networkLabel = match.label,
            transport = match.transport
        )
    }

    /**
     * Return a recent resolver/type/MTU that already passed real DNS and
     * tunnel probes on this exact profile and underlying network. This only
     * skips the duplicate pre-connect probe; the caller must still start the
     * real tunnel and pass its live bridge-ready probe before marking the VPN
     * connected. Any cached failure falls back to full discovery.
     */
    private fun fastCachedSelection(
        context: Context,
        profile: Profile,
        underlying: List<UnderlyingNetwork>
    ): Resolved? {
        fun miss(reason: String, detail: String = ""): Resolved? {
            LogStore.info(
                "SlowDNS: fast cache miss ($reason)" +
                    if (detail.isBlank()) "" else " — $detail"
            )
            DiagnosticLog.stage(
                "SLOWDNS_FAST_CACHE_MISS",
                "reason=$reason profile=${profile.id}" +
                    if (detail.isBlank()) "" else " detail=$detail"
            )
            return null
        }
        val prefs = try {
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        } catch (t: Throwable) {
            return miss("prefs-unavailable", t.javaClass.simpleName)
        }
        val savedContext = prefs.getString(PREF_CONTEXT_PREFIX + profile.id, null)
            ?: return miss("not-saved")
        val expectedContext = profileCacheContext(profile)
        // Accept records written by test7 and earlier, where the context used
        // the raw profile type name instead of the normalized AUTO/RX class.
        val legacyContext = profileCacheContext(profile, profile.dnsType.name)
        if (savedContext != expectedContext && savedContext != legacyContext) {
            return miss("profile-context-mismatch", "profile=${profile.id}")
        }
        val saved = readSavedSelection(context, profile)
            ?: return miss("invalid-or-not-saved")
        // Decide reuse from the ACTIVE transport, not from whatever the
        // underlying list happens to list first: that list can still contain
        // stale Wi-Fi (or link-local/empty-DNS) entries while Android already
        // routes over mobile data, and a stale winner was then reused across a
        // Wi-Fi -> cellular round trip without a fresh carrier probe.
        val primaryTransport = SlowDnsNetworkPolicy.primaryTransportForCache(
            activeUnderlyingTransport,
            underlying.firstOrNull()?.transport.orEmpty()
        )
        if (!SlowDnsNetworkPolicy.savedSourceAllowedOnTransport(saved.source.name, primaryTransport)) {
            return miss(
                "stale-source-for-transport",
                "savedSource=${saved.source.name} activeTransport=${primaryTransport.ifBlank { "unknown" }} " +
                    "transportSource=${if (activeUnderlyingTransport.isNotBlank()) "tracked" else "underlying-list"}"
            )
        }
        val type = saved.type ?: return miss("dns-type-invalid")
        val savedAt = prefs.getLong(PREF_SAVED_AT_PREFIX + profile.id, 0L)
        val now = System.currentTimeMillis()
        val fingerprint = networkFingerprint(context)
        val decision = SlowDnsCachePolicy.decide(
            profileType = profile.dnsType,
            savedType = type,
            savedFingerprint = saved.fingerprint,
            currentFingerprint = fingerprint,
            savedMtu = saved.mtu,
            savedAt = savedAt,
            now = now,
            maxAgeMs = FAST_CACHE_MAX_AGE_MS
        )
        if (!decision.hit) {
            val detail = decision.missDetail.ifBlank {
                "savedAt=$savedAt now=$now savedType=${type.name} profileType=${profile.dnsType.name}"
            }
            return miss(decision.missReason ?: "cache-miss", detail)
        }
        val networkLabel = underlying.firstOrNull()?.label.orEmpty()
        val hitKind = decision.kind ?: SlowDnsCachePolicy.HitKind.PROFILE_FALLBACK
        val detail = when (hitKind) {
            SlowDnsCachePolicy.HitKind.EXACT_FINGERPRINT ->
                "same stable SIM/network fingerprint and DNS type class"
            SlowDnsCachePolicy.HitKind.PROFILE_FALLBACK ->
                "profile-level saved winner; ${decision.missDetail}; live validation required"
        }
        DiagnosticLog.stage(
            SlowDnsCachePolicy.HIT_MARKER,
            "resolver=${saved.resolver} source=${saved.source.name} " +
                "type=${type.name} profileType=${profile.dnsType.name} mtu=${saved.mtu} " +
                "profile=${profile.id} kind=${hitKind.name} " +
                "savedFingerprint=${saved.fingerprint.hashCode()} " +
                "currentFingerprint=${fingerprint.hashCode()} " +
                "ageMs=${now - savedAt} maxAgeMs=$FAST_CACHE_MAX_AGE_MS detail=$detail"
        )
        LogStore.info(
            "SlowDNS: fast cache hit for ${profile.name.ifBlank { profile.id }} " +
                "(${hitKind.name.lowercase()}): ${saved.resolver} [${saved.source.label}], " +
                "DNS type ${type.label}, MTU ${saved.mtu}; live bridge validation required"
        )
        return Resolved(
            resolver = saved.resolver,
            resolverSource = saved.source,
            dnsType = type,
            latencyMs = 0L,
            detail = "fast cached selection ($detail)",
            typeLatencyMs = 0L,
            typeDetail = "cached",
            networkLabel = networkLabel,
            mtu = saved.mtu,
            fromCache = true
        )
    }

    private fun profileCacheContext(
        profile: Profile,
        dnsTypeKey: String = SlowDnsCachePolicy.profileDnsClass(profile.dnsType)
    ): String = listOf(
        "v1",
        profile.id,
        profile.protocol.name,
        profile.server.trim(),
        profile.port.toString(),
        profile.dnsDomain.trim(),
        profile.publicKey.trim().hashCode().toString(),
        dnsTypeKey,
        profile.resolverMode.name,
        profile.resolver.trim(),
        profile.mtu.toString()
    ).joinToString("|")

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

    private fun mtuCandidates(context: Context, profile: Profile): List<Int> {
        if (!profile.hcMode) return listOf(profile.mtu.coerceIn(512, 1400))
        val fingerprint = networkFingerprint(context)
        val savedMtu = readSavedSelection(context, profile)
            ?.takeIf { it.fingerprint.isNotBlank() && it.fingerprint == fingerprint }
            ?.mtu
            ?.takeIf { it in 512..1400 }
        return buildList {
            add(profile.mtu.coerceIn(512, 1400))
            if (savedMtu != null) add(savedMtu)
            addAll(AUTO_MTU_CANDIDATES)
        }.distinct()
    }

    private fun resolveType(
        context: Context,
        profile: Profile,
        group: ProbeGroup,
        signal: CancellationSignal? = null
    ): TypeSelection {
        val resolver = group.primary.address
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
            DnsType.AUTO -> selectAutoType(context, profile, group, signal)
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
                logSlowDnsAttempt(resolver, DnsType.TXT, profile.mtu, check)
                if (!check.ok) {
                    throw ProbeFailure(
                        "DNS type TXT check failed via $resolver: ${check.detail}",
                        listOf("TXT: ${check.detail}")
                    )
                }
                TypeSelection(DnsType.TXT, check.latencyMs, check.detail, emptyList(), profile.mtu)
            }
            else -> {
                LogStore.info("DNSTT: using manual DNS type ${selected.label}")
                if (profile.hcMode) {
                    val failures = mutableListOf<String>()
                    var lastDetail = "no attempt"
                    val mtus = mtuCandidates(context, profile)
                    for ((index, mtu) in mtus.withIndex()) {
                        signal?.throwIfCancelled()
                        if (index > 0) {
                            DiagnosticLog.stage(
                                "SLOWDNS_MTU_FALLBACK",
                                "from=${mtus[0]} to=$mtu resolver=$resolver type=${selected.label} " +
                                    "reason=earlier MTU failed"
                            )
                        }
                        val check = probeHcType(context, profile, group, mtus.drop(index), selected, signal)
                        if (check.ok) {
                            return check.selection(selected, failures)
                        }
                        lastDetail = check.detail
                        failures += "${selected.label}@$mtu: ${check.detail}"
                    }
                    throw ProbeFailure(
                        "DNS type ${selected.label} check failed via $resolver for MTU " +
                            "${mtus.joinToString(",")}: $lastDetail",
                        failures
                    )
                }
                val check = if (profile.protocol.usesXray) {
                    testXrayTunnel(context, profile, resolver, LEGACY_TUNNEL_TIMEOUT_MS, selected, signal)
                } else {
                    testTunnel(context, profile, resolver, LEGACY_TUNNEL_TIMEOUT_MS, selected, signal)
                }
                logSlowDnsAttempt(resolver, selected, profile.mtu, check)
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
                TypeSelection(selected, check.latencyMs, check.detail, emptyList(), profile.mtu)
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
        group: ProbeGroup,
        signal: CancellationSignal? = null
    ): TypeSelection {
        val resolver = group.primary.address
        if (profile.hcMode) {
            val mtus = mtuCandidates(context, profile)
            val allFailures = mutableListOf<String>()
            for ((index, mtu) in mtus.withIndex()) {
                signal?.throwIfCancelled()
                if (index > 0) {
                    DiagnosticLog.stage(
                        "SLOWDNS_MTU_FALLBACK",
                        "from=${mtus[0]} to=$mtu resolver=$resolver reason=all types failed at earlier MTU"
                    )
                }
                try {
                    return selectAutoTypeHcAtMtu(
                        context,
                        profile.copy(mtu = mtu),
                        group, mtus.drop(index),
                        allowBenchmark = index == 0,
                        inheritedFailures = allFailures,
                        signal = signal
                    )
                } catch (t: ProbeFailure) {
                    allFailures += t.failures.ifEmpty {
                        listOf("MTU $mtu: ${t.message ?: "no working record type"}")
                    }
                    LogStore.warn(
                        "DNSTT auto: no HC record type worked via $resolver at MTU $mtu; " +
                            "trying next MTU"
                    )
                }
            }
            throw ProbeFailure(
                "AUTO DNS type found no working supported record type via $resolver for MTU " +
                    "${mtus.joinToString(",")}.",
                allFailures
            )
        }
        val failures = mutableListOf<String>()
        val candidates = autoTypeCandidates(context, profile)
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
            logSlowDnsAttempt(resolver, candidate, profile.mtu, check)
            if (check.ok) {
                LogStore.info(
                    "DNSTT auto: selected ${candidate.label} via $resolver " +
                        "in ${check.latencyMs} ms (${check.detail})"
                )
                return TypeSelection(candidate, check.latencyMs, check.detail, failures, profile.mtu)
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

    private fun selectAutoTypeHcAtMtu(
        context: Context,
        profile: Profile,
        group: ProbeGroup,
        mtus: List<Int>,
        allowBenchmark: Boolean,
        inheritedFailures: List<String>,
        signal: CancellationSignal? = null
    ): TypeSelection {
        val resolver = group.primary.address
        val failures = mutableListOf<String>()
        val candidates = autoTypeCandidates(context, profile)
        val mtu = profile.mtu.coerceIn(512, 1400)
        fun probe(type: DnsType) = probeHcType(context, profile, group, mtus, type, signal)
        fun TunnelCheck.alternate() = path != null && (path.candidate != group.primary || path.mtu != mtu)
        if (allowBenchmark) {
            // Compare the named HC modes (FT/RX/VX) with a genuine end-to-end
            // throughput/latency/jitter/loss benchmark and select the fastest
            // stable one for this resolver/network. Selection is persisted per
            // network fingerprint with hysteresis (two meaningful wins needed
            // to switch). If the benchmark endpoint is unavailable, fall back
            // to the real tunnel-probe comparison below so working HC servers
            // are never broken.
            var validated: TunnelCheck? = null
            val bench = SlowDnsBenchmark.selectAutoMode(
                context,
                profile,
                resolver,
                HC_FAST_COMPARE_TYPES,
                signal
            ) { candidate ->
                probe(candidate).also { validated = it }
            }
            if (bench != null) {
                // A cached mode can be revalidated by the alternate. The old
                // benchmark and its resolver do not describe that new path.
                validated?.takeIf { it.ok && it.alternate() }?.let { return it.selection(bench.type, inheritedFailures) }
                return TypeSelection(
                    bench.type,
                    bench.latencyMs,
                    bench.detail,
                    inheritedFailures + bench.failures,
                    mtu
                )
            }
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
            val check = probe(candidate)
            if (check.ok) {
                if (check.alternate()) {
                    // Don't displace an already working primary during AUTO's
                    // comparison of additional record types.
                    if (measured.isNotEmpty()) break
                    return check.selection(candidate, inheritedFailures + failures)
                }
                LogStore.info(
                    "DNSTT auto: HC ${candidate.label} probe OK via $resolver " +
                        "at MTU $mtu in ${check.latencyMs} ms (${check.detail})"
                )
                measured += TypeSelection(candidate, check.latencyMs, check.detail, emptyList(), mtu)
            } else {
                LogStore.info(
                    "DNSTT auto: HC ${candidate.label} probe failed via $resolver " +
                        "at MTU $mtu (${check.detail})"
                )
                failures += "${candidate.label}@$mtu: ${check.detail}"
            }
        }
        if (measured.isNotEmpty()) {
            val fastest = measured.minByOrNull { it.latencyMs } ?: measured.first()
            LogStore.info(
                "DNSTT auto: selected ${fastest.type.label} via $resolver as fastest working HC mode " +
                    "at MTU $mtu (${measured.joinToString { "${it.type.label}=${it.latencyMs} ms" }})"
            )
            return TypeSelection(
                fastest.type,
                fastest.latencyMs,
                fastest.detail + " (MTU $mtu, fastest of " +
                    measured.joinToString { "${it.type.label}=${it.latencyMs}ms" } + ")",
                inheritedFailures + failures,
                mtu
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
            val check = probe(candidate)
            if (check.ok) {
                return check.selection(candidate, inheritedFailures + failures)
            }
            LogStore.info(
                "DNSTT auto: ${candidate.label} failed via $resolver at MTU $mtu; trying next " +
                    "(${check.detail})"
            )
            failures += "${candidate.label}@$mtu: ${check.detail}"
        }
        throw ProbeFailure(
            "No HC record type passed via $resolver at MTU $mtu.",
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
            val mtu = prefs.getInt(PREF_MTU_PREFIX + profile.id, 0)
            SavedSelection(resolver, source, type, fingerprint, mtu)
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
        type: DnsType,
        mtu: Int,
        fingerprint: String
    ) {
        runCatching {
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_RESOLVER_PREFIX + profile.id, resolver)
                .putString(PREF_SOURCE_PREFIX + profile.id, source.name)
                .putString(PREF_TYPE_PREFIX + profile.id, type.name)
                .putString(PREF_FINGERPRINT_PREFIX + profile.id, fingerprint)
                .putInt(PREF_MTU_PREFIX + profile.id, mtu)
                .putString(PREF_CONTEXT_PREFIX + profile.id, profileCacheContext(profile))
                .putLong(PREF_SAVED_AT_PREFIX + profile.id, System.currentTimeMillis())
                .apply()
            LogStore.info(
                "SlowDNS: cached resolver $resolver [${source.label}], DNS type ${type.label}, " +
                    "MTU $mtu for ${profile.name.ifBlank { profile.id }} and this SIM/network"
            )
            DiagnosticLog.stage(
                "SLOWDNS_FAST_CACHE_SAVED",
                "resolver=$resolver type=${type.name} mtu=$mtu profile=${profile.id} " +
                    "fingerprint=${fingerprint.hashCode()} " +
                    "maxAgeMs=$FAST_CACHE_MAX_AGE_MS"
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
        val primary = networks.firstOrNull()
        val primaryTransport = primary?.transport.orEmpty()
        // AUTO prefers the proven Google UDP/53 path, retaining all
        // underlying-network resolvers immediately afterward as fallback.
        // Manual mode's explicit selection path is unchanged.
        val autoResolverOrder = profile.resolverMode == ResolverMode.AUTO
        val underlyingResolvers = networks.flatMap { it.dnsServers }
        if (autoResolverOrder) {
            val orderedEarly = SlowDnsNetworkPolicy.autoResolverOrder(true, underlyingResolvers, publicResolvers)
            for (resolver in orderedEarly) {
                val isGoogle = resolver == publicResolvers.firstOrNull()
                val net = if (isGoogle) primary else networks.firstOrNull { resolver in it.dnsServers } ?: primary
                add(resolver, if (isGoogle) ResolverSource.PUBLIC else net?.source ?: ResolverSource.CARRIER, net)
            }
        } else {
            for (net in networks) {
                for (dns in net.dnsServers) add(dns, net.source, net)
            }
        }
        // 2. Saved resolver only when it was measured on this exact active
        // network fingerprint AND its source matches the transport (never a
        // saved Wi-Fi resolver on cellular data). It still must pass the real
        // DNS + tunnel probe below.
        val fingerprint = networkFingerprint(context)
        readSavedSelection(context, profile)
            ?.takeIf { it.fingerprint.isNotBlank() && it.fingerprint == fingerprint }
            ?.takeIf {
                SlowDnsNetworkPolicy.savedSourceAllowedOnTransport(
                    it.source.name,
                    primaryTransport
                )
            }
            ?.let { saved ->
                val source = if (saved.source == ResolverSource.MANUAL) ResolverSource.PUBLIC else saved.source
                add(saved.resolver, source, primary)
            }
        // 3. SlowDNS server/nameserver hostname resolved via bootstrap. The
        // SlowDNS HC server listens on the server IP itself, so this direct
        // path skips recursive resolvers: measured on the live server it was
        // faster cold-start (1.39-1.43 s vs 1.50-1.96 s) and much lower
        // repeated-request latency (0.81-1.07 s vs 2.1-3.9 s) than public DNS.
        if (profile.server.trim().isNotBlank()) {
            add(profile.server.trim(), ResolverSource.NAMESERVER, primary)
        }
        // 4. Public fallbacks. In AUTO the first (8.8.8.8) was
        // already tried before carrier DNS; the remaining public servers keep
        // their established order here.
        for (public in if (autoResolverOrder) emptyList() else publicResolvers) {
            add(public, ResolverSource.PUBLIC, primary)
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

    private fun isNonVpnInternetCapabilities(caps: NetworkCapabilities): Boolean {
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return false
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return true
        // During a Wi-Fi -> mobile-data hand-off Android can briefly clear the
        // INTERNET capability while the link is already usable. Keep the real
        // interface in the candidate list so the connect does not fall back to
        // "no underlying network" in the middle of a switch.
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    private fun transportOf(caps: NetworkCapabilities): String = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> "other"
    }

    private fun classifyNetwork(cm: ConnectivityManager, network: Network): UnderlyingNetwork? {
        val caps = cm.getNetworkCapabilities(network) ?: return null
        if (!isNonVpnInternetCapabilities(caps)) return null
        val props = cm.getLinkProperties(network) ?: return null
        val transport = transportOf(caps)
        val source = if (transport == "cellular") ResolverSource.CARRIER else ResolverSource.WIFI
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val label = props.interfaceName?.takeIf { it.isNotBlank() } ?: "net-${network.hashCode()}"
        val dns = props.dnsServers
            .mapNotNull { it.hostAddress?.trim()?.takeIf { h -> h.isNotBlank() } }
            .filter { !isLoopbackResolver(it) }
            .filter { !SlowDnsNetworkPolicy.isUnusableProbeAddress(it) }
            .distinct()
        val rank = when {
            validated && transport == "wifi" -> 0
            validated && transport == "cellular" -> 1
            validated -> 2
            transport == "cellular" -> 3
            transport == "wifi" -> 4
            else -> 5
        }
        return UnderlyingNetwork(
            network = network,
            label = label,
            transport = transport,
            source = source,
            validated = validated,
            active = false,
            dnsServers = dns,
            rank = rank
        )
    }

    private fun allUnderlyingEntries(cm: ConnectivityManager): List<UnderlyingNetwork> {
        val active = runCatching { cm.activeNetwork }.getOrNull()
        return (listOfNotNull(active) + currentNetworks(cm))
            .distinct()
            .mapNotNull { classifyNetwork(cm, it) }
            .distinctBy { it.network }
    }

    /**
     * Select the actual active non-VPN underlying network. When our VPN is the
     * system default, cm.activeNetwork is the VPN itself, so use the network
     * tracked from ConnectivityManager callbacks and otherwise the validated
     * underlying network in rank order.
     */
    private fun chooseActiveEntry(
        cm: ConnectivityManager,
        entries: List<UnderlyingNetwork>
    ): UnderlyingNetwork? {
        if (entries.isEmpty()) return null
        val cmActive = runCatching { cm.activeNetwork }.getOrNull()
        entries.firstOrNull { it.network == cmActive }?.let { return it }
        defaultNetwork?.let { tracked ->
            entries.firstOrNull { it.network == tracked }?.let { return it }
        }
        activeUnderlyingNetwork?.let { tracked ->
            entries.firstOrNull { it.network == tracked }?.let { return it }
        }
        return entries.sortedWith(compareBy<UnderlyingNetwork> { it.rank }.thenBy { it.label }).first()
    }

    /**
     * Read the active non-VPN Android network and its LinkProperties DNS
     * servers. VPN/TUN transports are always excluded so probes cannot loop
     * back into the VPN. When mobile data is the active transport, stale
     * Wi-Fi networks are excluded so their DNS can never leak into a cellular
     * connection.
     */
    private fun underlyingNetworks(context: Context): List<UnderlyingNetwork> {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val entries = allUnderlyingEntries(cm)
            val activeEntry = chooseActiveEntry(cm, entries) ?: return emptyList()
            val primaryTransport = activeEntry.transport
            val activeHandle = activeEntry.network
            val filtered = entries.filter {
                SlowDnsNetworkPolicy.networkAllowedForPrimary(primaryTransport, it.transport)
            }
            filtered.map { entry ->
                val isActive = entry.network == activeHandle
                val rank = when {
                    isActive && entry.validated -> 0
                    isActive -> 1
                    entry.validated && entry.transport == "cellular" -> 2
                    entry.validated && entry.transport == "wifi" -> 3
                    entry.transport == "cellular" -> 4
                    entry.transport == "wifi" -> 5
                    entry.validated -> 6
                    else -> 7
                }
                entry.copy(active = isActive, rank = rank)
            }.sortedWith(compareBy<UnderlyingNetwork> { it.rank }.thenBy { it.label })
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /**
     * True when Android currently reports a real non-VPN internet network
     * (Wi-Fi, mobile data, Ethernet, ...). Used by background self-recovery to
     * distinguish "no underlying network" (wait for connectivity instead of
     * burning reconnect attempts) from a broken tunnel on a live network.
     */
    fun hasUnderlyingNetwork(context: Context): Boolean =
        underlyingNetworks(context).isNotEmpty()

    /** The exact Android Network selected for resolver probes and HC sockets. */
    fun selectedNetwork(): Network? = if (monitoringStarted) activeUnderlyingNetwork else null

    fun isCellular(network: Network?): Boolean = network != null &&
        network == selectedNetwork() && activeUnderlyingTransport == "cellular"

    internal fun protectHcSocket(socket: DatagramSocket) {
        check(socketProtector?.invoke(socket) != false) { "HC socket protection failed" }
    }


    /**
     * Recompute the active underlying network from ConnectivityManager state
     * after a callback, update the cache epoch immediately and cancel any
     * in-flight DNS probes that belong to the previous network.
     */
    private fun refreshActiveUnderlying(
        context: Context,
        preferred: Network? = null,
        allowSwitch: Boolean = false,
        reason: String,
        notify: Boolean
    ) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        val entries = allUnderlyingEntries(cm)
        if (entries.isEmpty()) {
            // A selected Network becomes unusable as soon as ConnectivityManager
            // reports that it is gone. Clear the object immediately so HC
            // sessions cannot continue using a stale bound descriptor while
            // Android is rebuilding the network list during handover. The
            // previous transport remains in the signature for diagnostics.
            if (lastActiveNetworkSignature.isNotBlank()) {
                activeUnderlyingNetwork = null
                activeUnderlyingTransport = ""
                DiagnosticLog.stage(
                    "SLOWDNS_ACTIVE_NETWORK_UNKNOWN",
                    "reason=$reason note=cleared-stale-network " +
                        "lastSignatureHash=${lastActiveNetworkSignature.hashCode()}"
                )
                updateActiveSignature(null, context, reason, notify)
            } else {
                activeUnderlyingNetwork = null
                activeUnderlyingTransport = ""
                updateActiveSignature(null, context, reason, notify)
            }
            return
        }
        val cmActive = runCatching { cm.activeNetwork }.getOrNull()
        val cmActiveEntry = entries.firstOrNull { it.network == cmActive }
        val currentEntry = activeUnderlyingNetwork?.let { cur -> entries.firstOrNull { it.network == cur } }
        val preferredEntry = preferred?.let { p -> entries.firstOrNull { it.network == p } }
        var chosen = cmActiveEntry
        if (chosen == null) {
            // A validated system default network is the transport Android is
            // actually routing traffic through (for example mobile data after
            // Wi-Fi lost internet but is still reported). Follow it even when
            // the previously chosen interface is still present, so a Wi-Fi ->
            // mobile-data hand-off is detected immediately instead of waiting
            // for the old link to disappear.
            val defaultEntry = defaultNetwork?.let { d -> entries.firstOrNull { it.network == d } }
            if (defaultEntry != null && defaultEntry.validated &&
                defaultEntry.network != currentEntry?.network
            ) {
                chosen = defaultEntry
            }
        }
        if (chosen == null && allowSwitch && preferredEntry != null &&
            preferredEntry.network != currentEntry?.network
        ) {
            val canSwitch = currentEntry == null ||
                (preferredEntry.validated &&
                    (!currentEntry.validated ||
                        (currentEntry.transport == "cellular" && preferredEntry.transport != "cellular")))
            if (canSwitch) chosen = preferredEntry
        }
        if (chosen == null) chosen = currentEntry
        if (chosen == null) {
            chosen = entries.sortedWith(compareBy<UnderlyingNetwork> { it.rank }.thenBy { it.label }).first()
        }
        activeUnderlyingNetwork = chosen.network
        activeUnderlyingTransport = chosen.transport
        updateActiveSignature(chosen, context, reason, notify)
    }

    private fun updateActiveSignature(
        active: UnderlyingNetwork?,
        context: Context,
        reason: String,
        notify: Boolean
    ) {
        val signature = if (active == null) {
            "none"
        } else {
            "${active.network.hashCode()}|${active.transport}|" +
                active.dnsServers.sorted().joinToString(",")
        }
        val changed = signature != lastActiveNetworkSignature
        // The previous signature carries the transport this app was actually
        // using until now ("<network>|<transport>|<dns>"), so a hand-off is
        // reported as from->to instead of looking like another cold start.
        val previousTransport = lastActiveNetworkSignature
            .split('|')
            .getOrNull(1)
            .orEmpty()
        lastActiveNetworkSignature = signature
        if (!changed) {
            if (notify) notifyNetworkChanged(context, reason)
            return
        }
        networkEpoch++
        synchronized(hostCacheLock) { hostCache.clear() }
        for (probe in activeProbeSignals) {
            runCatching { probe.cancel() }
        }
        val currentTransport = active?.transport ?: "none"
        val transition = SlowDnsNetworkPolicy.transportTransition(
            previousTransport,
            currentTransport
        ) ?: "none"
        DiagnosticLog.stage(
            "SLOWDNS_ACTIVE_NETWORK",
            "reason=$reason transport=$currentTransport " +
                "network=${active?.label ?: "none"} " +
                "transition=$transition " +
                "dns=${active?.dnsServers?.joinToString(",").orEmpty().ifBlank { "none" }} " +
                "epoch=$networkEpoch"
        )
        if (transition != "none") {
            // Make a Wi-Fi <-> mobile-data hand-off explicit: every resolver
            // decision saved for the previous transport must be re-derived for
            // the new one, and the log must show that it happened (the earlier
            // log only ever recorded "reason=initial" plus "underlying network
            // lost", so a hand-off looked like a cold start with a stale
            // resolver).
            DiagnosticLog.stage(
                "SLOWDNS_TRANSPORT_TRANSITION",
                "from=$previousTransport to=$currentTransport " +
                    "network=${active?.label ?: "none"} " +
                    "carrierDns=${active?.dnsServers?.joinToString(",").orEmpty().ifBlank { "none" }} " +
                    "note=resolver-cache-and-probes-reset-for-new-transport"
            )
        }
        if (notify) notifyNetworkChanged(context, reason)
    }

    /**
     * Ordinary DNS servers supplied by the active non-VPN Android network
     * (SIM/carrier or active Wi-Fi/Ethernet), with their source labels. Used
     * by the Smart Auto DNS selector for the tunnel DNS forwarder; it never
     * touches the SlowDNS tunnel resolver or server-side nameserver choice.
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
     * immediately when the active network or its DNS changes, so stale
     * resolver cache entries are cleared and probes are restarted.
     */
    fun startNetworkMonitoring(context: Context) {
        synchronized(monitorLock) {
            if (monitoringStarted) return
            val app = context.applicationContext
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            synchronized(trackedNetworksLock) { trackedNetworks.clear() }
            // Seed the active underlying network before callbacks arrive so the
            // first resolution never waits for a network update.
            refreshActiveUnderlying(
                app,
                preferred = null,
                allowSwitch = true,
                reason = "initial active network",
                notify = false
            )
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    refreshActiveUnderlying(
                        app,
                        preferred = network,
                        allowSwitch = activeUnderlyingNetwork == null,
                        reason = "underlying network available",
                        notify = true
                    )
                }

                override fun onLost(network: Network) {
                    synchronized(trackedNetworksLock) { trackedNetworks.remove(network) }
                    if (activeUnderlyingNetwork == network) activeUnderlyingNetwork = null
                    refreshActiveUnderlying(
                        app,
                        preferred = null,
                        allowSwitch = true,
                        reason = "underlying network lost",
                        notify = true
                    )
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    refreshActiveUnderlying(
                        app,
                        preferred = network,
                        allowSwitch = false,
                        reason = "underlying link/DNS changed",
                        notify = true
                    )
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    synchronized(trackedNetworksLock) { trackedNetworks.add(network) }
                    refreshActiveUnderlying(
                        app,
                        preferred = network,
                        allowSwitch = networkCapabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_VALIDATED
                        ),
                        reason = "underlying capabilities changed",
                        notify = true
                    )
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
            // Track the system default network too: with our VPN up the
            // default may be the VPN, but before/after tun establishment the
            // real mobile/Wi-Fi default is known immediately from this callback.
            val defaultCb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    defaultNetwork = network
                    refreshActiveUnderlying(
                        app,
                        preferred = network,
                        allowSwitch = true,
                        reason = "default network available",
                        notify = true
                    )
                }

                override fun onLost(network: Network) {
                    if (defaultNetwork == network) defaultNetwork = null
                    refreshActiveUnderlying(
                        app,
                        preferred = null,
                        allowSwitch = true,
                        reason = "default network lost",
                        notify = true
                    )
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    refreshActiveUnderlying(
                        app,
                        preferred = network,
                        allowSwitch = false,
                        reason = "default link/DNS changed",
                        notify = true
                    )
                }
            }
            val defaultRegistered = runCatching {
                cm.registerDefaultNetworkCallback(defaultCb)
                true
            }.getOrDefault(false)
            if (defaultRegistered) defaultNetworkCallback = defaultCb
            lastNetworkFingerprint = notificationKey(app)
            monitoringStarted = true
        }
    }

    fun stopNetworkMonitoring(context: Context) {
        synchronized(monitorLock) {
            val cb = networkCallback
            val defaultCb = defaultNetworkCallback
            networkCallback = null
            defaultNetworkCallback = null
            monitoringStarted = false
            lastNetworkFingerprint = null
            activeUnderlyingNetwork = null
            defaultNetwork = null
            activeUnderlyingTransport = ""
            lastActiveNetworkSignature = ""
            synchronized(trackedNetworksLock) { trackedNetworks.clear() }
            val cm = context.applicationContext
                .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cb != null) runCatching { cm?.unregisterNetworkCallback(cb) }
            if (defaultCb != null) runCatching { cm?.unregisterNetworkCallback(defaultCb) }
        }
        synchronized(hostCacheLock) { hostCache.clear() }
    }

    private fun notifyNetworkChanged(context: Context, reason: String) {
        val key = notificationKey(context)
        synchronized(monitorLock) {
            if (!monitoringStarted) return
            if (key == lastNetworkFingerprint) return
            lastNetworkFingerprint = key
        }
        synchronized(hostCacheLock) { hostCache.clear() }
        for (listener in networkListeners) {
            runCatching { listener(reason) }
                .onFailure { LogStore.warn("SlowDNS network listener error: ${it.message}") }
        }
    }

    /**
     * Bounded wait for the active underlying network (and, on cellular, for the
     * carrier-advertised DNS servers) to be published by Android.
     *
     * A hand-off from Wi-Fi to mobile data, or a cold start right after the
     * radio attaches, can run the resolver discovery while
     * ConnectivityManager still reports "no default network" or a cellular
     * network with an empty DNS list. The old code fell straight through to
     * public fallbacks, so the fresh carrier resolver the user does have was
     * never tried and the first connect after every hand-off was the slow,
     * flaky one. This never blocks a connect for long and never invents a
     * resolver: it only lets the real network state arrive.
     */
    private fun awaitUnderlyingNetwork(
        context: Context,
        signal: CancellationSignal?,
        requireCarrierDns: Boolean
    ) {
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + UNDERLYING_WAIT_MS
        while (System.currentTimeMillis() < deadline) {
            signal?.throwIfCancelled()
            val before = underlyingNetworks(context)
            val transport = activeUnderlyingTransport
            val ready = before.isNotEmpty() &&
                (!requireCarrierDns || transport != "cellular" ||
                    before.any { it.transport == "cellular" && it.dnsServers.isNotEmpty() })
            if (ready) {
                val waited = System.currentTimeMillis() - startedAt
                if (waited > 0L) {
                    DiagnosticLog.stage(
                        "SLOWDNS_UNDERLYING_READY",
                        "waitedMs=$waited transport=${transport.ifBlank { "unknown" }} " +
                            "networks=${describeUnderlyingNetworks(before)} " +
                            "note=carrier-dns-published-before-discovery"
                    )
                }
                return
            }
            runCatching {
                refreshActiveUnderlying(
                    context.applicationContext,
                    preferred = null,
                    allowSwitch = true,
                    reason = "waiting for underlying network DNS",
                    notify = true
                )
            }
            val sleep = minOf(UNDERLYING_WAIT_STEP_MS, deadline - System.currentTimeMillis())
            if (sleep <= 0L) break
            try {
                Thread.sleep(sleep)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
        DiagnosticLog.stage(
            "SLOWDNS_UNDERLYING_LATE",
            "waitedMs=${System.currentTimeMillis() - startedAt} " +
                "transport=${activeUnderlyingTransport.ifBlank { "none" }} " +
                "note=proceeding-with-public-fallbacks"
        )
    }

    private fun notificationKey(context: Context): String =
        networkFingerprint(context) + "|" +
            (activeUnderlyingNetwork?.hashCode() ?: 0) + "|" + activeUnderlyingTransport

    /** Current non-VPN network fingerprint, used to scope persisted HC benchmark results. */
    internal fun currentNetworkFingerprint(context: Context): String = networkFingerprint(context)

    /**
     * Stable fingerprint for the ACTIVE non-VPN network: transport type +
     * carrier/SIM identity where available + normalized active resolver set.
     * Volatile network handles/interface names are excluded so a reconnect on
     * the same carrier can keep its saved resolver, while Wi-Fi -> mobile data
     * (or any DNS/transport change) always changes the fingerprint. On mobile
     * data, stale Wi-Fi resolvers are not part of the underlying list.
     */
    private fun networkFingerprint(context: Context): String {
        return try {
            val simIdentity = runCatching {
                val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                if (tm == null) "" else {
                    val sim = tm.simOperator.orEmpty().trim().lowercase()
                    val networkOp = tm.networkOperator.orEmpty().trim().lowercase()
                    val simCountry = tm.simCountryIso.orEmpty().trim().lowercase()
                    if (sim.isBlank() && networkOp.isBlank() && simCountry.isBlank()) ""
                    else "sim:$sim/$networkOp/$simCountry"
                }
            }.getOrDefault("")
            val networkParts = underlyingNetworks(context).map { net ->
                val dns = net.dnsServers
                    .mapNotNull { normalizeFingerprintResolver(it) }
                    .distinct()
                    .sorted()
                    .joinToString(",")
                "${net.transport}|$dns"
            }.distinct().sorted()
            if (networkParts.isEmpty()) return ""
            if (simIdentity.isNotBlank()) {
                (listOf(simIdentity) + networkParts).joinToString("\n")
            } else {
                networkParts.joinToString("\n")
            }
        } catch (_: Throwable) {
            ""
        }
    }

    private fun normalizeFingerprintResolver(address: String?): String? {
        val raw = address?.trim()?.lowercase()?.removePrefix("[")?.removeSuffix("]") ?: return null
        if (raw.isBlank()) return null
        // Link-local IPv6 carries an interface scope that is not stable across
        // sessions and is not a usable recursive resolver identity.
        if (raw.startsWith("fe80") || raw.contains("%")) return null
        return raw
    }

    /**
     * Android Private DNS (DoT) changes how the system resolver behaves on
     * mobile/Wi-Fi while raw UDP probes still use the carrier/underlying
     * resolver directly. Report the state (and warn when a hostname is pinned)
     * so connection failures can be attributed correctly.
     */
    private fun logSlowDnsAttempt(
        resolver: String,
        type: DnsType,
        mtu: Int,
        check: TunnelCheck,
        attempt: Int = 1,
        attempts: Int = 1
    ) {
        DiagnosticLog.stage(
            "SLOWDNS_ATTEMPT",
            "resolver=$resolver type=${type.label} mtu=${mtu.coerceIn(512, 1400)} " +
                "attempt=$attempt/$attempts result=${if (check.ok) "ok" else "fail"} " +
                "rttMs=${check.latencyMs}" +
                if (check.ok) "" else " detail=${check.detail}"
        )
    }

    private fun warnPrivateDns(context: Context) {
        if (privateDnsWarned) return
        privateDnsWarned = true
        val mode = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_mode")
        }.getOrNull().orEmpty()
        val specifier = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_specifier")
        }.getOrNull().orEmpty()
        if (mode.equals("hostname", ignoreCase = true) && specifier.isNotBlank()) {
            DiagnosticLog.stage(
                "PRIVATE_DNS_WARNING",
                "mode=$mode specifier=$specifier note=Android Private DNS (DoT) is active; " +
                    "SlowDNS uses explicit UDP resolver probes and does not rely on system DNS"
            )
            LogStore.warn(
                "Android Private DNS is set to $specifier; SlowDNS uses direct UDP resolver " +
                    "queries (not system DNS), but app DNS through the tunnel may be affected."
            )
        } else {
            DiagnosticLog.stage(
                "PRIVATE_DNS_STATUS",
                "mode=${mode.ifBlank { "opportunistic/default" }}"
            )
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
        timeoutMs: Int = SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS,
        signal: CancellationSignal? = null,
        network: Network? = null,
        networkLabel: String = ""
    ): DnsAnswer {
        signal?.throwIfCancelled()
        val started = System.nanoTime()
        val hp = SlowDnsSupport.parseHostPort(resolver)
            ?: return DnsAnswer(false, -1, 0, 0, "invalid resolver address")
        if (SlowDnsNetworkPolicy.isUnusableProbeAddress(hp.host)) {
            return DnsAnswer(false, -1, 0, 0, "unusable probe address ${hp.host}")
        }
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
            val isV6 = address is Inet6Address
            // Create an unconnected socket for the matching family so a dual
            // stack default can never pick the wrong source address, then
            // protect() it from the VPN and pin it to the active non-VPN
            // Android Network before any datagram is sent.
            val s = DatagramSocket(null).apply {
                bind(InetSocketAddress(InetAddress.getByName(if (isV6) "::" else "0.0.0.0"), 0))
            }
            socket = s
            // VpnService.protect removes the socket from our VPN routing table;
            // Network.bindSocket pins it to the selected underlying non-VPN
            // mobile/Wi-Fi network. Both are best-effort at this layer so a
            // missing VPN service does not break the standalone probe UI.
            val protectedOk = runCatching { socketProtector?.invoke(s) }.getOrNull()
            val strict = signal != null && hcProbeSignals.contains(signal)
            val bindNetwork = network ?: activeUnderlyingNetwork
            if (strict) check(protectedOk != false && bindNetwork != null && bindNetwork == selectedNetwork()) {
                "No matching Android network for HC DNS probe"
            }
            val bindLabel = networkLabel.ifBlank {
                if (bindNetwork != null && bindNetwork == activeUnderlyingNetwork) {
                    activeUnderlyingTransport.ifBlank { "active" }
                } else ""
            }
            if (bindNetwork != null) {
                try {
                    bindNetwork.bindSocket(s)
                } catch (t: Throwable) {
                    val reason = t.message ?: t.javaClass.simpleName
                    if (strict || protectedOk == false) {
                        // Without protect() the default route may be our own
                        // VPN, which would loop the probe back into the tunnel.
                        return DnsAnswer(
                            false, -1, 0,
                            (System.nanoTime() - started) / 1_000_000L,
                            "bind to underlying network ${bindLabel.ifBlank { "active" }} failed: $reason"
                        )
                    }
                    // The socket is excluded from our VPN routing table, so the
                    // default route is the real underlying mobile/Wi-Fi path.
                    LogStore.warn(
                        "SlowDNS: could not bind DNS probe socket to ${bindLabel.ifBlank { "active" }} " +
                            "network ($reason); using protected default route"
                    )
                    DiagnosticLog.stage(
                        "SLOWDNS_BIND_FALLBACK",
                        "resolver=$resolver network=${bindLabel.ifBlank { "active" }} reason=$reason"
                    )
                }
            }
            if (protectedOk == false) {
                LogStore.warn("SlowDNS: VpnService.protect returned false for DNS probe socket")
            }
            DiagnosticLog.stage(
                "SLOWDNS_BINDING_CHECK",
                "resolver=$resolver local=${runCatching { s.localAddress?.hostAddress }.getOrNull() ?: "?"} " +
                    "network=${bindLabel.ifBlank { "default" }} bound=${bindNetwork != null} " +
                    "protected=${protectedOk != false}"
            )
            val closeSocket: () -> Unit = { runCatching { s.close() } }
            closeOnCancel = closeSocket
            signal?.onCancel(closeSocket)
            s.soTimeout = timeoutMs
            if (strict) check(bindNetwork == selectedNetwork()) { "HC network changed before DNS probe" }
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

    /**
     * Bounded resolver-liveness check used before any tunnel work.
     *
     * Mobile carrier paths silently drop UDP/53 datagrams, so one short
     * datagram per resolver is not proof that the resolver is dead. This tries
     * the preferred query type first, then A and TXT, each with a 2 s ACK
     * timeout and one resend, under a per-resolver deadline so a blackholed
     * resolver costs at most [SlowDnsNetworkPolicy.DNS_PROBE_TIMEOUT_MS] x
     * attempts x query types, never an open-ended wait.
     */
    private fun probeResolverLiveness(
        resolver: String,
        domain: String,
        preferredQtype: Int,
        signal: CancellationSignal?,
        network: Network?,
        networkLabel: String,
        transport: String
    ): DnsAnswer {
        val name = probeName(domain)
        val qtypes = LinkedHashSet<Int>().apply {
            add(preferredQtype)
            SlowDnsNetworkPolicy.DNS_PROBE_QTYPES.forEach { add(it) }
        }
        val deadline = System.nanoTime() + DNS_PROBE_RESOLVER_BUDGET_MS * 1_000_000L
        var last = DnsAnswer(false, -1, 0, 0, "no attempt")
        for (qtype in qtypes) {
            signal?.throwIfCancelled()
            val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
            if (remainingMs <= 0L) break
            val timeout = minOf(DNS_QUERY_TIMEOUT_MS.toLong(), remainingMs).toInt()
                .coerceAtLeast(400)
            // Never start a retry that cannot finish inside this resolver's
            // budget: the whole liveness phase stays bounded.
            val attempts = if (remainingMs >= timeout * 2L) RESOLVER_QUERY_ATTEMPTS else 1
            val answer = queryWithRetry(
                resolver,
                name,
                qtype,
                timeout,
                attempts,
                signal,
                network,
                networkLabel
            )
            last = answer
            DiagnosticLog.stage(
                "SLOWDNS_RESOLVER_PROBE",
                "resolver=$resolver network=${networkLabel.ifBlank { "active" }} " +
                    "transport=${transport.ifBlank { "unknown" }} qtype=$qtype " +
                    "result=${if (answer.ok) "ok" else "fail"} rttMs=${answer.latencyMs} " +
                    "detail=${answer.detail}" +
                    // This probe only proves the resolver answered on UDP/53.
                    // It says nothing about whether the DNS tunnel itself can
                    // carry a stream (a live resolver can still be unable to
                    // reach the authoritative tunnel server), so label it so a
                    // later bridge EOF is not read as contradicting this line.
                    if (answer.ok) " scope=liveness-only" else ""
            )
            if (answer.ok) return answer
        }
        return last
    }

    /** True when the monotonic budget starting at [startNanos] is spent. */
    private fun budgetSpent(startNanos: Long, budgetMs: Long): Boolean =
        (System.nanoTime() - startNanos) / 1_000_000L >= budgetMs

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
        signal: CancellationSignal? = null,
        onProof: ((TunnelCheck) -> Unit)? = null,
        probePorts: MutableSet<Int>? = null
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
        var broker: AndroidBoundUdpSocketBroker? = null
        val output = StringBuilder()
        try {
            // A native client binds after the temporary ServerSocket closes. Do
            // not let a slow-starting sibling claim the same ephemeral port.
            val localPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { first ->
                if (probePorts == null || probePorts.add(first.localPort)) first.localPort
                else ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            }
            val args = if (hc) {
                startNetworkMonitoring(context)
                val network = checkNotNull(selectedNetwork()) { "No underlying network for HC probe" }
                val host = requireNotNull(SlowDnsSupport.parseHostPort(resolver)).host
                require(isIpLiteralHost(host) && dnsType.hcSupported)
                broker = AndroidBoundUdpSocketBroker(network, host.contains(':'), "HC probe")
                listOf(
                    binary,
                    "-android-socket", broker.address,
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
            signal?.throwIfCancelled()
            val p = try {
                pb.start()
            } catch (t: Throwable) {
                return TunnelCheck(false, System.currentTimeMillis() - started, "could not start dnstt: ${t.message}")
            }
            process = p
            broker?.start(p)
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

            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
            // Wait for the local endpoint to accept, then prove the far end of
            // the tunnel actually answers.
            while (System.nanoTime() < deadline && p.isAlive) {
                signal?.throwIfCancelled()
                val s = Socket()
                socket = s
                val closeOnCancel: () -> Unit = { runCatching { s.close() } }
                signal?.onCancel(closeOnCancel)
                try {
                    s.connect(InetSocketAddress("127.0.0.1", localPort), 250)
                    val remaining = maxOf(250, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).toInt())
                    s.soTimeout = remaining
                    if (expectXray) {
                        // Publish a completed handshake before TLS close can
                        // delay this client behind the other attempt.
                        val proof = probeXrayThroughTunnel(s, profile, remaining) { detail ->
                            if (signal?.isCancelled != true) {
                                onProof?.invoke(TunnelCheck(true, System.currentTimeMillis() - started, detail))
                            }
                        }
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
                                ).also { onProof?.invoke(it) }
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
                signal?.throwIfCancelled()
                if (System.nanoTime() >= deadline) break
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
            broker?.close()
            runCatching { socket?.close() }
            val p = process
            if (p != null) {
                runCatching { p.destroy() }
                if (!runCatching { p.waitFor(400, TimeUnit.MILLISECONDS) }.getOrDefault(false)) {
                    runCatching { p.destroyForcibly() }
                }
                runCatching { p.waitFor(400, TimeUnit.MILLISECONDS) }
                if (onProof != null && p.isAlive) {
                    runCatching { p.destroyForcibly(); p.waitFor(400, TimeUnit.MILLISECONDS) }
                }
                runCatching { p.inputStream.close() }
                if (onProof != null) {
                    runCatching { p.outputStream.close() }
                    runCatching { p.errorStream.close() }
                }
            }
            val r = reader
            if (r != null && r !== Thread.currentThread()) runCatching { r.join(500) }
            if (onProof != null && p?.isAlive == true) throw HcProbeHedge.CleanupFailure()
        }
    }

    private fun TunnelCheck.selection(type: DnsType, failures: List<String>): TypeSelection {
        val proof = checkNotNull(path)
        return TypeSelection(type, latencyMs, detail, failures, proof.mtu, proof.candidate)
    }

    /** Race two distinct disposable paths, keeping both clients on the selected Android network. */
    private fun probeHcType(
        context: Context,
        profile: Profile,
        group: ProbeGroup,
        mtus: List<Int>,
        candidate: DnsType,
        signal: CancellationSignal?
    ): TunnelCheck {
        val ports = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()
        return group.paths.probe(group.primary, group.remaining, candidate, mtus, signal) { path, attempt, child, accept ->
            val resolver = path.candidate.address
            child.throwIfCancelled()
            if (path.candidate.network != selectedNetwork()) throw ConnectionCancelledException()
            DiagnosticLog.stage("SLOWDNS_PATH_START", "resolver=$resolver source=${path.candidate.source} " +
                "type=${candidate.label} mtu=${path.mtu} attempt=$attempt")
            val check = probeTunnel(
                context, profile.copy(mtu = path.mtu), resolver, HC_TYPE_TUNNEL_TIMEOUT_MS, candidate,
                expectXray = profile.protocol.usesXray, signal = child,
                onProof = accept, probePorts = ports
            )
            DiagnosticLog.stage(
                "SLOWDNS_ATTEMPT",
                "resolver=$resolver type=${candidate.label} " +
                    "mtu=${path.mtu} attempt=$attempt/$HC_PROBE_ATTEMPTS " +
                    "result=${if (check.ok) "ok" else "fail"} rttMs=${check.latencyMs}" +
                    if (check.ok) "" else " detail=${check.detail}"
            )
            check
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

    private fun probeXrayThroughTunnel(
        socket: Socket, profile: Profile, timeoutMs: Int, onReply: (String) -> Unit
    ): String? {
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
                    "HTTP reply: $line".also(onReply)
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
            "TLS ${session.protocol} ${session.cipherSuite}".also(onReply)
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { ssl?.close() }
        }
    }
}
