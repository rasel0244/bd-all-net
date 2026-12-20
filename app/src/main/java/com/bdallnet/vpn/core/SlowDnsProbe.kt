package com.bdallnet.vpn.core

import android.content.Context
import android.net.ConnectivityManager
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.ResolverMode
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
import java.util.concurrent.TimeUnit
import kotlin.random.Random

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
        val detail: String
    )

    data class TunnelCheck(val ok: Boolean, val latencyMs: Long, val detail: String)

    data class Resolved(
        val resolver: String,
        val dnsType: DnsType,
        val latencyMs: Long,
        val detail: String
    )

    private val publicResolvers = listOf(
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "8.8.4.4",
        "1.0.0.1",
        "208.67.222.222",
        "4.2.2.1"
    )

    // ------------------------------------------------------------ resolution

    /**
     * Resolve the effective resolver + DNS type for a SlowDNS profile.
     * AUTO modes run real probes; manual selections are validated/reported.
     */
    fun resolveForConnect(context: Context, profile: Profile): Resolved {
        val domain = profile.dnsDomain.trim()
        require(domain.isNotBlank()) { "SlowDNS tunnel domain is empty" }
        require(profile.publicKey.trim().isNotBlank()) { "SlowDNS server public key is empty" }

        val manualResolver = profile.resolverMode == ResolverMode.MANUAL && profile.resolver.trim().isNotBlank()
        if (manualResolver) {
            val chain = SlowDnsSupport.normalizeResolverChain(profile.resolver, profile.server)
            if (chain.isEmpty()) {
                throw IllegalStateException("Manual DNS resolver address is required.")
            }
            var chosen: String? = null
            var chosenAnswer: DnsAnswer? = null
            val failures = mutableListOf<String>()
            for (candidate in chain) {
                val answer = query(candidate, probeName(domain), 16, 1800)
                LogStore.info("SlowDNS: manual resolver check $candidate -> ${answer.detail}")
                if (answer.ok) {
                    chosen = candidate
                    chosenAnswer = answer
                    break
                }
                failures += "$candidate (${answer.detail})"
            }
            if (chosen == null || chosenAnswer == null) {
                throw IllegalStateException(
                    "Manual resolver ${failures.joinToString("; ")} did not answer a real DNS query. " +
                        "Check the address or switch DNS Resolver to Automatic."
                )
            }
            LogStore.info("SlowDNS: manual resolver $chosen")
            val type = resolveType(context, profile, chosen, tunnelAlreadyVerified = false)
            return Resolved(chosen, type, chosenAnswer.latencyMs, "manual resolver")
        }

        // Automatic resolver selection: real DNS probe + real dnstt tunnel
        // check (SSH banner through the tunnel) for every candidate.
        require(profile.resolverMode != ResolverMode.MANUAL) {
            "Manual resolver mode needs a resolver address"
        }
        var lastFailure = "no resolver candidates"
        var index = 0
        for (candidate in candidates(context, profile)) {
            index++
            val answer = query(candidate, probeName(domain), 16, 1500)
            LogStore.info(
                "SlowDNS auto: [$index] $candidate DNS probe " +
                    if (answer.ok) "OK (${answer.latencyMs} ms, ${answer.detail})"
                    else "FAILED (${answer.detail})"
            )
            if (!answer.ok) {
                lastFailure = "$candidate: ${answer.detail}"
                continue
            }
            if (profile.protocol.usesXray) {
                // Xray-over-SlowDNS: the demux routes the stream to HTTP/TLS,
                // not SSH, so validate the resolver with the real DNS reply
                // instead of expecting an SSH banner through the tunnel.
                val type = resolveType(context, profile, candidate, tunnelAlreadyVerified = true)
                LogStore.info(
                    "SlowDNS auto: [${index}] $candidate passed DNS probe in ${answer.latencyMs} ms " +
                        "(${answer.detail})"
                )
                return Resolved(candidate, type, answer.latencyMs, "DNS probe (${answer.detail})")
            }
            val tunnel = testTunnel(context, profile, candidate, 4500)
            if (tunnel.ok) {
                LogStore.info(
                    "SlowDNS auto: [${index}] $candidate passed real tunnel check " +
                        "in ${tunnel.latencyMs} ms (${tunnel.detail})"
                )
                val type = resolveType(context, profile, candidate, tunnelAlreadyVerified = true)
                return Resolved(candidate, type, tunnel.latencyMs, tunnel.detail)
            }
            LogStore.warn(
                "SlowDNS auto: [$index] $candidate failed tunnel check: ${tunnel.detail}"
            )
            lastFailure = "$candidate: ${tunnel.detail}"
        }
        throw IllegalStateException("Auto resolver found no working DNS resolver ($lastFailure)")
    }

    private fun resolveType(
        context: Context,
        profile: Profile,
        resolver: String,
        tunnelAlreadyVerified: Boolean
    ): DnsType {
        val domain = profile.dnsDomain.trim()
        return when (val selected = profile.dnsType) {
            DnsType.AUTO -> {
                if (profile.protocol.usesXray) {
                    // Xray-over-SlowDNS: the tunnel carries HTTP/TLS, so the
                    // SSH-banner probe does not apply; TXT is the usable type.
                    LogStore.info("SlowDNS auto: selected DNS type TXT for Xray-over-SlowDNS")
                    return DnsType.TXT
                }
                // Verify the TXT/DNSTT tunnel path through the chosen resolver.
                if (!tunnelAlreadyVerified) {
                    val check = testTunnel(context, profile, resolver, 6000)
                    if (!check.ok) {
                        throw IllegalStateException(
                            "Auto DNS type check failed via $resolver: ${check.detail}"
                        )
                    }
                    LogStore.info(
                        "SlowDNS auto: DNS type check passed via $resolver in ${check.latencyMs} ms"
                    )
                }
                LogStore.info("SlowDNS auto: selected DNS type TXT (DNSTT-compatible)")
                DnsType.TXT
            }
            DnsType.DNSTT, DnsType.TXT -> {
                LogStore.info("SlowDNS: using manual DNS type ${selected.label}")
                selected
            }
            else -> {
                // Real record-type probe (for the types that have a defined
                // DNS QTYPE). ST/FT/RX/VX are non-standard tunnel modes with
                // no standard DNS record type to probe.
                val qtype = selected.qtype
                if (qtype != null) {
                    val answer = query(resolver, probeName(domain), qtype, 1800)
                    LogStore.info(
                        "SlowDNS: DNS record type ${selected.label} probe via $resolver -> ${answer.detail}"
                    )
                    throw IllegalStateException(
                        "DNS type ${selected.label} is not supported by the bundled dnstt core " +
                            "(supports DNSTT/TXT). Real ${selected.label} probe via $resolver: " +
                            "${answer.detail}. Choose Automatic, DNSTT or TXT."
                    )
                } else {
                    LogStore.warn(
                        "SlowDNS: DNS type ${selected.label} has no standard DNS record probe"
                    )
                    throw IllegalStateException(
                        "DNS type ${selected.label} is not supported by the bundled dnstt core " +
                            "(supports DNSTT/TXT) and has no standard DNS record type to probe. " +
                            "Choose Automatic, DNSTT or TXT."
                    )
                }
            }
        }
    }

    private fun candidates(context: Context, profile: Profile): List<String> {
        val result = LinkedHashSet<String>()
        fun add(raw: String?) {
            for (normalized in SlowDnsSupport.normalizeResolverChain(raw ?: "", profile.server)) {
                if (!isLoopbackResolver(normalized)) result.add(normalized)
            }
        }
        if (profile.server.trim().isNotBlank()) add(profile.server)
        systemResolvers(context).forEach { add(it) }
        publicResolvers.forEach { add(it) }
        return result.toList()
    }

    private fun isLoopbackResolver(spec: String): Boolean {
        val host = SlowDnsSupport.parseHostPort(spec)?.host?.lowercase() ?: return false
        return host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1" || host.startsWith("127.")
    }

    private fun systemResolvers(context: Context): List<String> {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val network = cm.activeNetwork ?: return emptyList()
            val props = cm.getLinkProperties(network) ?: return emptyList()
            props.dnsServers.mapNotNull { it.hostAddress }.filter { it.isNotBlank() }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun probeName(domain: String): String {
        val random = Random.nextInt(0, Int.MAX_VALUE).toString(16).padStart(8, '0')
        return "probe-$random.$domain"
    }

    // --------------------------------------------------------------- DNS probe

    /** Send a real DNS query over UDP and validate the reply. */
    fun query(resolver: String, name: String, qtype: Int, timeoutMs: Int = 1500): DnsAnswer {
        val started = System.nanoTime()
        val hp = SlowDnsSupport.parseHostPort(resolver)
            ?: return DnsAnswer(false, -1, 0, 0, "invalid resolver address")
        var socket: DatagramSocket? = null
        try {
            val address = InetAddress.getByName(hp.host)
            val id = Random.nextInt(0, 65536)
            val packet = buildQuery(id, name, qtype)
            socket = DatagramSocket()
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(packet, packet.size, InetSocketAddress(address, hp.port)))
            val buffer = ByteArray(4096)
            val response = DatagramPacket(buffer, buffer.size)
            socket.receive(response)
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
            val detail = "$rcodeName, answers=$answers" + if (truncated == 1) ", truncated" else ""
            return DnsAnswer(ok, rcode, answers, elapsed, detail)
        } catch (_: SocketTimeoutException) {
            val elapsed = (System.nanoTime() - started) / 1_000_000L
            return DnsAnswer(false, -1, 0, elapsed, "timeout after ${timeoutMs} ms")
        } catch (t: Throwable) {
            val elapsed = (System.nanoTime() - started) / 1_000_000L
            return DnsAnswer(false, -1, 0, elapsed, t.message ?: t.javaClass.simpleName)
        } finally {
            runCatching { socket?.close() }
        }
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
        timeoutMs: Int = 6000
    ): TunnelCheck {
        val started = System.currentTimeMillis()
        val binary = NativeCores.dnsttPath(context)
            ?: return TunnelCheck(false, 0, "dnstt client is missing from this build")
        val domain = profile.dnsDomain.trim()
        val key = SlowDnsSupport.normalizePubkey(profile.publicKey)
        if (domain.isBlank() || key.isBlank()) {
            return TunnelCheck(false, 0, "tunnel domain or public key is empty")
        }
        var process: Process? = null
        var socket: Socket? = null
        val output = StringBuilder()
        try {
            val localPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            val args = listOf(
                binary,
                "-udp", resolver,
                "-pubkey", key,
                domain,
                "127.0.0.1:$localPort"
            )
            val pb = ProcessBuilder(args)
                .redirectErrorStream(true)
                .directory(File(context.filesDir, "slowdns").apply { mkdirs() })
            val p = try {
                pb.start()
            } catch (t: Throwable) {
                return TunnelCheck(false, System.currentTimeMillis() - started, "could not start dnstt: ${t.message}")
            }
            process = p
            val reader = Thread({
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
                    // process ended
                }
            }, "dnstt-probe-out").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + timeoutMs
            // Wait for the local endpoint to accept, then read the remote SSH
            // banner. The local listener opens immediately; the read blocks
            // until the real tunnel carries the banner back (or times out).
            var banner: String? = null
            while (System.currentTimeMillis() < deadline && p.isAlive) {
                val s = Socket()
                try {
                    s.connect(InetSocketAddress("127.0.0.1", localPort), 250)
                    s.soTimeout = maxOf(250, (deadline - System.currentTimeMillis()).toInt())
                    val buf = ByteArray(256)
                    val n = s.inputStream.read(buf)
                    if (n > 0) {
                        val text = String(buf, 0, n, Charsets.US_ASCII)
                        if (text.startsWith("SSH-")) {
                            banner = text.trim()
                            socket = s
                            break
                        }
                        s.close()
                        return TunnelCheck(
                            false,
                            System.currentTimeMillis() - started,
                            "unexpected banner: ${text.take(40).trim()}"
                        )
                    }
                    s.close()
                } catch (_: SocketTimeoutException) {
                    runCatching { s.close() }
                    if (System.currentTimeMillis() >= deadline) break
                    Thread.sleep(120)
                } catch (_: Throwable) {
                    runCatching { s.close() }
                    if (System.currentTimeMillis() >= deadline) break
                    Thread.sleep(120)
                }
            }
            val elapsed = System.currentTimeMillis() - started
            if (banner != null) {
                return TunnelCheck(true, elapsed, banner)
            }
            val detail = synchronized(output) { output.toString().trim() }
                .lineSequence().lastOrNull { it.isNotBlank() }?.take(140)
                ?: "no SSH banner through tunnel within ${timeoutMs} ms"
            return TunnelCheck(false, elapsed, "no tunnel banner: $detail")
        } catch (t: Throwable) {
            return TunnelCheck(
                false,
                System.currentTimeMillis() - started,
                t.message ?: t.javaClass.simpleName
            )
        } finally {
            runCatching { socket?.close() }
            val p = process
            if (p != null) {
                runCatching { p.destroy() }
                runCatching { if (!p.waitFor(400, TimeUnit.MILLISECONDS)) p.destroyForcibly() }
            }
        }
    }
}
