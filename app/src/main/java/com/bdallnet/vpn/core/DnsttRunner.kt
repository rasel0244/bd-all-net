package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.Profile
import java.io.File

/**
 * Starts the dnstt client (SlowDNS). It listens on 127.0.0.1:<port> and
 * forwards the raw stream to the SSH server, which is exactly how a SlowDNS
 * tunnel is consumed.
 */
class DnsttRunner(private val context: Context) {

    private var process: Process? = null
    private var tail: ProcessTail? = null

    var localPort: Int = 0
        private set

    fun start(profile: Profile, resolvedResolver: String? = null): Int {
        val binary = NativeCores.dnsttPath(context)
            ?: throw IllegalStateException("dnstt client is missing from this build (arm64-v8a)")

        val domain = profile.dnsDomain.trim()
        require(domain.isNotBlank()) { "SlowDNS tunnel domain is empty" }
        val pubkey = profile.publicKey.trim()
        require(pubkey.isNotBlank()) { "SlowDNS server public key is empty" }

        val resolverSource = resolvedResolver?.trim().orEmpty()
            .ifBlank { profile.resolver.trim().ifBlank { profile.server.trim() } }
        val resolverArg = SlowDnsSupport.normalizeResolver(resolverSource, profile.server)

        val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val listen = "127.0.0.1:$port"

        val args = mutableListOf(
            binary,
            "-udp", resolverArg,
            "-pubkey", SlowDnsSupport.normalizePubkey(pubkey),
            domain,
            listen
        )

        LogStore.info("SlowDNS: dnstt-client via $resolverArg, domain $domain (type ${profile.dnsType.label})")
        val pb = ProcessBuilder(args)
            .redirectErrorStream(true)
            .directory(File(context.filesDir, "slowdns").apply { mkdirs() })

        val p = try {
            pb.start()
        } catch (t: Throwable) {
            throw IllegalStateException("Could not execute dnstt client: ${t.message}")
        }
        process = p
        tail = ProcessTail(p, "dnstt") { line ->
            if (line.isNotBlank()) LogStore.info("dnstt: ${line.trim()}")
        }.also { it.start() }

        val ready = waitForTcpPort(port, 15_000) { p.isAlive }
        if (!ready) {
            val detail = tail?.tail()?.takeIf { it.isNotBlank() } ?: "no output"
            stop()
            throw IllegalStateException("SlowDNS tunnel did not come up.\n$detail")
        }
        localPort = port
        LogStore.info("SlowDNS: local endpoint ready on $listen")
        return port
    }

    fun stop() {
        runCatching { process?.destroy() }
        runCatching { process?.waitFor() }
        process = null
        tail = null
    }
}
