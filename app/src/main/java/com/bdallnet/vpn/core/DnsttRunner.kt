package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.TimeUnit

/**
 * Starts the dnstt client (SlowDNS). It listens on 127.0.0.1:<port> and
 * forwards the raw stream to the SSH server, which is exactly how a SlowDNS
 * tunnel is consumed.
 */
class DnsttRunner(private val context: Context) {

    private val stateLock = Any()
    private var process: Process? = null
    private var tail: ProcessTail? = null
    @Volatile private var stopped = false

    var localPort: Int = 0
        private set

    /** The real loopback endpoint the dnstt client is listening on. */
    val localEndpoint: String get() = if (localPort > 0) "127.0.0.1:$localPort" else ""

    fun start(
        profile: Profile,
        resolvedResolver: String? = null,
        resolvedType: DnsType? = null
    ): Int {
        val hc = profile.hcMode
        val binary = (if (hc) NativeCores.hcSlowDnsPath(context) else NativeCores.dnsttPath(context))
            ?: throw IllegalStateException(
                if (hc) "HTTP Custom HC client (libhcslowdns.so) is missing from this build"
                else "dnstt client is missing from this build"
            )
        if (stopped) throw IllegalStateException("SlowDNS tunnel start was cancelled")

        val domain = profile.dnsDomain.trim()
        require(domain.isNotBlank()) { "SlowDNS tunnel domain is empty" }
        val pubkey = profile.publicKey.trim()
        require(pubkey.isNotBlank()) { "SlowDNS server public key is empty" }

        val resolverSource = resolvedResolver?.trim().orEmpty()
            .ifBlank { profile.resolver.trim() }
            .takeUnless { it.equals("auto", ignoreCase = true) }
            ?: profile.server.trim()
        // dnstt-client's -udp accepts one endpoint. The service always passes
        // the single resolver that passed SlowDnsProbe, but if a chained manual
        // value reaches here directly, use its first normalized entry.
        val resolverArg = SlowDnsSupport.normalizeResolverChain(resolverSource, profile.server)
            .firstOrNull()
            .orEmpty()
        if (resolverArg.isBlank()) {
            throw IllegalStateException("SlowDNS DNS resolver is empty")
        }
        // The native client must only receive an IP literal: if it were given a
        // hostname it would use the Android system resolver while the VPN is up,
        // creating a DNS routing loop back into our own tunnel. Hostname
        // resolvers are expanded via bootstrap DNS in SlowDnsProbe first.
        val resolverHost = SlowDnsSupport.parseHostPort(resolverArg)?.host.orEmpty()
        if (!isLiteralAddress(resolverHost)) {
            throw IllegalStateException(
                "SlowDNS DNS resolver '$resolverArg' is not an IP address. " +
                    "Run Automatic resolver detection so hostnames are resolved via bootstrap DNS."
            )
        }
        val type = resolvedType ?: profile.dnsType
        if (type == DnsType.AUTO) {
            // The bundled client treats -type AUTO as an alias for SVCB; it is
            // not a fallback search. AUTO must be resolved by SlowDnsProbe first.
            throw IllegalStateException(
                "DNS type AUTO must be resolved to a working record type before starting dnstt-client"
            )
        }
        if (hc) {
            if (type != DnsType.AUTO && !type.hcSupported) {
                throw IllegalStateException(
                    "DNS type ${type.label} is not supported by the HTTP Custom HC client. " +
                        "Choose ${DnsType.HC_CHOICES}."
                )
            }
        } else if (type != DnsType.DNSTT && !type.supported) {
            throw IllegalStateException(
                "DNS type ${type.label} is not supported by the bundled dnstt-client. " +
                    "Choose ${DnsType.SUPPORTED_CHOICES}."
            )
        }
        val typeArg = if (hc) type.hcArg else type.dnsttArg

        val port = allocateLoopbackPort()
        val listen = "127.0.0.1:$port"
        val normalizedKey = SlowDnsSupport.normalizePubkey(pubkey)

        // Keep the advertised EDNS payload inside the range that survives
        // mobile UDP paths without IP fragmentation. The HC client accepts
        // this as its -mtu value; the standard dnstt client has no -mtu flag.
        val advertisedMtu = profile.mtu.coerceIn(512, 1400)
        val args = mutableListOf(binary)
        if (hc) {
            args += listOf(
                "-hc",
                "-udp", resolverArg,
                "-type", typeArg,
                "-mtu", advertisedMtu.toString(),
                "-pubkey", normalizedKey,
                domain,
                listen
            )
        } else {
            args += listOf(
                "-udp", resolverArg,
                "-type", typeArg,
                "-pubkey", normalizedKey,
                domain,
                listen
            )
        }

        LogStore.info(
            if (hc) {
                "HC-SlowDNS: hc-client via $resolverArg, domain $domain " +
                    "(type $typeArg, MTU $advertisedMtu, HC auth)"
            } else {
                "DNSTT: dnstt-client via $resolverArg, domain $domain (type $typeArg)"
            }
        )
        val pb = ProcessBuilder(args)
            .redirectErrorStream(true)
            .directory(File(context.filesDir, "slowdns").apply { mkdirs() })

        val p = try {
            pb.start()
        } catch (t: Throwable) {
            if (stopped) throw IllegalStateException("SlowDNS tunnel start was cancelled")
            throw IllegalStateException("Could not execute dnstt client: ${t.message}")
        }
        val tailRunner = ProcessTail(p, "dnstt") { line ->
            if (line.isNotBlank()) {
                LogStore.info("dnstt: ${line.trim()}")
                val lower = line.lowercase()
                if (!hc && (lower.contains("hc release authentication") || lower.contains("hcauth") ||
                    lower.contains("hc-slowdns-proof"))
                ) {
                    LogStore.error(
                        "SlowDNS: server requires proprietary HC (HTTP Custom) release " +
                            "authentication, which the bundled standard dnstt client cannot " +
                            "complete. Use a standard dnstt/SlowDNS server or direct VLESS."
                    )
                }
            }
        }
        synchronized(stateLock) {
            if (stopped) {
                runCatching { p.destroyForcibly() }
                throw IllegalStateException("SlowDNS tunnel start was cancelled")
            }
            process = p
            tail = tailRunner
        }
        tailRunner.start()

        val ready = waitForTcpPort(port, 15_000) { p.isAlive && !stopped }
        if (!ready) {
            val detail = tailRunner.tail().takeIf { it.isNotBlank() } ?: "no output"
            stop()
            if (stopped) throw IllegalStateException("SlowDNS tunnel start was cancelled")
            throw IllegalStateException("SlowDNS tunnel did not come up.\n$detail")
        }
        if (stopped) {
            stop()
            throw IllegalStateException("SlowDNS tunnel start was cancelled")
        }
        localPort = port
        LogStore.info("SlowDNS: local endpoint ready on $listen")
        return port
    }

    /** True while the real dnstt/HC client process is still running. */
    fun isAlive(): Boolean = synchronized(stateLock) {
        !stopped && process?.isAlive == true
    }

    fun stop() {
        val p: Process?
        val t: ProcessTail?
        synchronized(stateLock) {
            stopped = true
            p = process
            t = tail
            process = null
            tail = null
        }
        if (p != null) {
            runCatching { p.destroy() }
            runCatching {
                if (!p.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                    p.waitFor(1000, TimeUnit.MILLISECONDS)
                }
            }
        }
        t?.stop()
    }

    /**
     * Bind the conventional DNSTT loopback port (10086) when it is free, so
     * the endpoint is predictable and can be shown/verified. If something else
     * already owns it, fall back to an ephemeral loopback port — the endpoint
     * actually used is always the one handed to Xray/SSH, never a constant.
     */
    private fun allocateLoopbackPort(): Int {
        try {
            ServerSocket(PREFERRED_PORT, 1, InetAddress.getByName("127.0.0.1")).use {
                return it.localPort
            }
        } catch (_: Throwable) {
            // Port busy or restricted — fall through to an ephemeral port.
        }
        return ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }

    companion object {
        const val PREFERRED_PORT = 10086

        private fun isLiteralAddress(host: String): Boolean {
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
    }
}
