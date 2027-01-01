package com.bdallnet.vpn.core

import android.content.Context
import android.net.Network
import com.bdallnet.vpn.data.DiagnosticLog
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Starts the dnstt client (SlowDNS). It listens on 127.0.0.1:<port> and
 * forwards the raw stream to the SSH server, which is exactly how a SlowDNS
 * tunnel is consumed.
 */
class DnsttRunner(private val context: Context) {

    private val stateLock = Any()
    /** Serialises bridge probes so a resolver race cannot close another probe. */
    private val bridgeProbeLock = Any()
    private var process: Process? = null
    private var tail: ProcessTail? = null
    @Volatile private var stopped = false
    @Volatile private var socketBroker: AndroidBoundUdpSocketBroker? = null

    var localPort: Int = 0
        private set

    /** The real loopback endpoint the dnstt client is listening on. */
    val localEndpoint: String get() = if (localPort > 0) "127.0.0.1:$localPort" else ""

    fun start(
        profile: Profile,
        resolvedResolver: String? = null,
        resolvedType: DnsType? = null,
        resolvedMtu: Int? = null,
        network: Network? = null
    ): Int {
        val hc = profile.hcMode
        if (hc && network == null) {
            throw IllegalStateException("HC SlowDNS requires a selected Android Network")
        }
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
        val advertisedMtu = (resolvedMtu ?: profile.mtu).coerceIn(512, 1400)
        val args = mutableListOf(binary)
        val broker = if (hc) AndroidBoundUdpSocketBroker(
            network!!,
            resolverHost.contains(':'),
            "HC"
        ) else null
        if (hc) {
            args += listOf(
                "-android-socket", broker!!.address,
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
            broker?.close()
            if (stopped) throw IllegalStateException("SlowDNS tunnel start was cancelled")
            throw IllegalStateException("Could not execute dnstt client: ${t.message}")
        }
        // The earlier lookup cast the reflected "pid" result to Long, but
        // Process.pid() returns an int, so the cast always threw and every log
        // line carried pid=-1. That made "processAlive=true pid=-1" impossible
        // to interpret when a bridge went dead: there was no way to correlate
        // the local listener with the client process. Read it as a Number.
        val clientPid = processPid(p)
        DiagnosticLog.stage(
            "SLOWDNS_STARTED",
            "client=${if (hc) "hc" else "dnstt"} pid=$clientPid " +
                "domain=$domain resolver=$resolverArg type=$typeArg mtu=$advertisedMtu localPort=$port"
        )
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
        try {
            synchronized(stateLock) {
                check(!stopped) { "SlowDNS tunnel start was cancelled" }
                process = p
                tail = tailRunner
                socketBroker = broker
                tailRunner.start()
                broker?.start(p)
            }
            val ready = waitForTcpPort(port, 15_000) { p.isAlive && !stopped }
            synchronized(stateLock) {
                check(!stopped) { "SlowDNS tunnel start was cancelled" }
                check(ready && p.isAlive) { "SlowDNS tunnel did not come up.\n${tailRunner.tail()}" }
                check(!hc || network == SlowDnsProbe.selectedNetwork()) { "HC network changed during startup" }
                localPort = port
            }
        } catch (t: Throwable) {
            broker?.close()
            runCatching { p.destroyForcibly() }
            stop()
            throw t
        }
        LogStore.info("SlowDNS: local endpoint ready on $listen")
        DiagnosticLog.stage(
            "SLOWDNS_LOCAL_READY",
            "localPort=$port pid=$clientPid processAlive=${p.isAlive}"
        )
        return port
    }

    /**
     * Prove the dedicated client process can actually carry bytes through the
     * DNS tunnel before Xray (or SSH) starts using its local listener. A local
     * TCP accept only proves the process bound its socket: the DNS tunnel can
     * still be starting, or the server side can close the stream with EOF.
     * The server demux routes the SSH banner prefix to sshd for every SlowDNS
     * mode, so receiving an SSH banner proves resolver -> DNS tunnel -> demux
     * -> sshd end-to-end without touching the user's accounts.
     */
    fun awaitBridgeReady(
        timeoutMs: Int = BRIDGE_PROBE_TIMEOUT_MS,
        attempts: Int = BRIDGE_PROBE_ATTEMPTS
    ): Boolean {
        if (stopped || localPort <= 0) return false
        // One probe at a time. The HC client carries a single stream per DNS
        // exchange, so a second concurrent probe (the resolver race starts two)
        // closes the first one, and that close was reported as "bridge closed
        // with EOF" — which restarted a perfectly healthy client process.
        return synchronized(bridgeProbeLock) {
            if (stopped || localPort <= 0) return@synchronized false
            probeBridgeLive(timeoutMs, attempts)
        }
    }

    private fun probeBridgeLive(timeoutMs: Int, attempts: Int): Boolean {
        val total = attempts.coerceAtLeast(1)
        // Streams carried before this probe started; a successful banner must
        // correspond to new tunnel traffic, not to one that was already there.
        val baseline = tunnelDataStreamCount()
        var lastFailure = "not attempted"
        for (attempt in 1..total) {
            if (stopped || !isAlive()) {
                DiagnosticLog.stage(
                    "SLOWDNS_PROBE_FAILED",
                    "localPort=$localPort attempt=$attempt/$total reason=process-exited"
                )
                return false
            }
            val started = System.currentTimeMillis()
            var socket: Socket? = null
            try {
                socket = Socket()
                socket.tcpNoDelay = true
                socket.connect(
                    InetSocketAddress("127.0.0.1", localPort),
                    minOf(1_500, timeoutMs.coerceAtLeast(500))
                )
                socket.soTimeout = timeoutMs.coerceAtLeast(500)
                socket.getOutputStream().write(
                    "SSH-2.0-BDAllNet-BridgeProbe\r\n".toByteArray(Charsets.US_ASCII)
                )
                socket.getOutputStream().flush()
                val buf = ByteArray(256)
                val n = socket.getInputStream().read(buf)
                if (n > 0) {
                    val text = String(buf, 0, n, Charsets.US_ASCII)
                    if (text.startsWith("SSH-")) {
                        val elapsed = System.currentTimeMillis() - started
                        LogStore.info(
                            "SlowDNS: bridge ready on 127.0.0.1:$localPort — " +
                                "SSH banner through tunnel (${elapsed} ms)"
                        )
                        lastBridgeRttMs = elapsed
                        val carried = tunnelDataStreamCount() - baseline
                        DiagnosticLog.stage(
                            "SLOWDNS_READY",
                            "localPort=$localPort attempt=$attempt/$total " +
                                "elapsedMs=$elapsed proof=SSH-banner " +
                                "clientPid=${currentPid()} dataStreams=$carried " +
                                "direction=bidirectional"
                        )
                        return true
                    }
                    lastFailure = "unexpected bridge reply: ${text.take(40).trim()}"
                } else {
                    lastFailure = "bridge closed with EOF"
                }
            } catch (t: Throwable) {
                lastFailure = t.message ?: t.javaClass.simpleName
            } finally {
                runCatching { socket?.close() }
            }
            LogStore.warn(
                "SlowDNS: bridge readiness attempt $attempt/$total failed on " +
                    "127.0.0.1:$localPort: $lastFailure"
            )
            DiagnosticLog.stage(
                "SLOWDNS_PROBE_FAILED",
                "localPort=$localPort attempt=$attempt/$total reason=$lastFailure"
            )
            if (attempt < total) {
                if (stopped || !isAlive()) return false
                try {
                    Thread.sleep(350L * attempt)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
        }
        return false
    }

    /**
     * A single EOF on one loopback connection is not proof that the DNS tunnel
     * is dead: the tunnel carries one stream at a time over a long-latency DNS
     * path, so a concurrent probe/sibling connection can be closed while the
     * next one succeeds. Confirming with a second, delayed accept separates a
     * transient sibling close from a permanently dead bridge, and avoids
     * tearing down a working client process (each restart re-pays the whole
     * resolver probe).
     */
    fun confirmBridgeReady(
        attempts: Int = BRIDGE_CONFIRM_ATTEMPTS,
        timeoutMs: Int = BRIDGE_CONFIRM_TIMEOUT_MS
    ): Boolean {
        if (stopped || localPort <= 0) return false
        // Same single-probe rule as awaitBridgeReady: a confirmation running
        // while another probe holds the bridge closes that probe and turns a
        // successful one into a false "bridge closed with EOF".
        return synchronized(bridgeProbeLock) {
            if (stopped || localPort <= 0) return@synchronized false
            confirmBridgeLive(attempts, timeoutMs)
        }
    }

    private fun confirmBridgeLive(attempts: Int, timeoutMs: Int): Boolean {
        val total = attempts.coerceAtLeast(1)
        // Same proof rule as probeBridgeLive: the banner must correspond to new
        // tunnel streams carried since this confirmation started.
        val baseline = tunnelDataStreamCount()
        var lastFailure = "not attempted"
        for (attempt in 1..total) {
            if (stopped || !isAlive()) {
                DiagnosticLog.stage(
                    "SLOWDNS_BRIDGE_CONFIRM_FAILED",
                    "localPort=$localPort attempt=$attempt/$total reason=process-exited"
                )
                return false
            }
            var socket: Socket? = null
            val started = System.currentTimeMillis()
            try {
                socket = Socket()
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress("127.0.0.1", localPort), 1_500)
                socket.soTimeout = timeoutMs
                socket.getOutputStream().write(
                    "SSH-2.0-BDAllNet-BridgeConfirm\r\n".toByteArray(Charsets.US_ASCII)
                )
                socket.getOutputStream().flush()
                val buf = ByteArray(256)
                val n = socket.getInputStream().read(buf)
                if (n > 0 && String(buf, 0, n, Charsets.US_ASCII).startsWith("SSH-")) {
                    val elapsed = System.currentTimeMillis() - started
                    val carried = tunnelDataStreamCount() - baseline
                    lastBridgeRttMs = elapsed
                    DiagnosticLog.stage(
                        "SLOWDNS_BRIDGE_CONFIRMED",
                        "localPort=$localPort attempt=$attempt/$total " +
                            "elapsedMs=$elapsed proof=SSH-banner " +
                            "clientPid=${currentPid()} dataStreams=$carried " +
                            "direction=bidirectional"
                    )
                    return true
                }
                lastFailure = if (n > 0) "unexpected reply" else "bridge closed with EOF"
            } catch (t: Throwable) {
                lastFailure = t.message ?: t.javaClass.simpleName
            } finally {
                runCatching { socket?.close() }
            }
            DiagnosticLog.stage(
                "SLOWDNS_BRIDGE_CONFIRM_FAILED",
                "localPort=$localPort attempt=$attempt/$total reason=$lastFailure"
            )
            if (attempt < total) {
                try {
                    Thread.sleep(BRIDGE_CONFIRM_DELAY_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
        }
        return false
    }

    /**
     * Bridge readiness with one recovery pass.
     *
     * The diagnostic log showed a repeated pattern on the live server: a
     * successful `SLOWDNS_READY ... proof=SSH-banner`, then, once Xray started
     * dialing the same loopback port, `SLOWDNS_PROBE_FAILED ... bridge closed
     * with EOF` on every subsequent attempt while the client process stayed
     * alive. Each of those restarted the whole HC client and re-paid the
     * resolver probe. One EOF must not condemn a live process: after the
     * ordinary attempts fail, a delayed confirmation distinguishes "this one
     * connection was closed" from "the tunnel is really gone".
     *
     * A cached selection is held to the same rule. It used to run a single
     * 5 s probe, so one slow first exchange on a cellular carrier path
     * (`SLOWDNS_PROBE_FAILED reason=Read timed out` → no retry, no confirm)
     * abandoned the whole connection before the caller could even reach its
     * full-discovery fallback. [probeBridgeLive] now widens the budget for a
     * cached/high-RTT bridge, and this method still ends by disqualifying the
     * selection unless a fresh banner proves the tunnel carries traffic.
     */
    fun awaitBridgeReadyNow(fromCache: Boolean): Boolean {
        if (stopRequested()) return false
        if (awaitBridgeReady(
                timeoutMs = probeTimeoutMs(fromCache),
                attempts = SlowDnsBridgePolicy.probeAttempts(fromCache)
            )
        ) {
            return true
        }
        if (stopRequested() || !isAlive()) return false
        if (confirmBridgeReady(timeoutMs = probeTimeoutMs(fromCache))) {
            LogStore.info("SlowDNS: bridge recovered on 127.0.0.1:$localPort after a transient close")
            DiagnosticLog.stage(
                "SLOWDNS_BRIDGE_RECOVERED",
                "localPort=$localPort note=single-EOF-not-fatal"
            )
            return true
        }
        return false
    }

    /**
     * Per-attempt probe budget. A cached selection is the only case that has
     * not just been proven by a real tunnel probe in this connect, and on
     * cellular the first exchange through the carrier resolver is the slowest
     * one, so it gets the larger budget.
     */
    private fun probeTimeoutMs(fromCache: Boolean): Int =
        SlowDnsBridgePolicy.probeTimeoutMs(fromCache)

    /**
     * Proof that the client process is still exchanging DNS with the resolver,
     * as opposed to merely having its loopback socket open.
     *
     * A local accept only shows that the listener exists. The HC client logs
     * `begin stream` when it starts carrying one local stream and stays silent
     * for as long as the tunnel carries it, so a stream marker that appeared
     * since the previous data stream is a real round trip: resolver answered,
     * tunnel established. When the resolver never answers (`no tunnel reply`
     * probes), the process also stays silent — and that silence is what the
     * caller must not report as READY.
     */
    fun tunnelDataStreamCount(): Int = runCatching {
        val text = tail?.tail(120) ?: ""
        Regex("(?:begin|new) stream").findAll(text).count()
    }.getOrDefault(0)

    /** True when the client has carried at least one stream since [baseline]. */
    fun tunnelCarriedSince(baseline: Int): Boolean = tunnelDataStreamCount() > baseline

    /** Last non-blank client output line, for attributing a silent tunnel. */
    fun lastClientOutput(): String = runCatching {
        tail?.tail(1).orEmpty().trim()
    }.getOrDefault("")

    private fun stopRequested(): Boolean = stopped || localPort <= 0

    /** Pid of the currently running client process, or -1. */
    fun currentPid(): Long = synchronized(stateLock) { process?.let { processPid(it) } ?: -1L }

    /** Real pid of the client process, or -1 when the platform cannot report it. */
    private fun processPid(p: Process): Long = try {
        (p.javaClass.getMethod("pid").invoke(p) as? Number)?.toLong() ?: -1L
    } catch (_: Throwable) {
        -1L
    }

    /** True while the real dnstt/HC client process is still running. */
    fun isAlive(): Boolean = synchronized(stateLock) {
        !stopped && process?.isAlive == true
    }

    fun watchExit(callback: () -> Unit) = synchronized(stateLock) {
        tail?.onExit = callback
    }

    fun stop() {
        val p: Process?
        val t: ProcessTail?
        val b: AndroidBoundUdpSocketBroker?
        synchronized(stateLock) {
            stopped = true
            localPort = 0
            p = process
            t = tail
            b = socketBroker
            process = null
            tail = null
            socketBroker = null
        }
        b?.close()
        if (p != null) {
            runCatching { p.destroy() }
            try {
                if (!p.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                    p.waitFor(1000, TimeUnit.MILLISECONDS)
                }
            } catch (_: InterruptedException) {
                runCatching { p.destroyForcibly() }
                Thread.currentThread().interrupt()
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
        } catch (t: Throwable) {
            // Port busy (for example a stale client) or restricted — fall
            // through to an ephemeral loopback port. The actual bound port is
            // handed to Xray/SSH explicitly, never assumed to be 10086.
            LogStore.warn(
                "SlowDNS: preferred loopback port $PREFERRED_PORT unavailable " +
                    "(${t.javaClass.simpleName}); selecting an ephemeral port"
            )
            DiagnosticLog.stage(
                "SLOWDNS_PORT_FALLBACK",
                "preferred=$PREFERRED_PORT reason=${t.javaClass.simpleName}"
            )
        }
        return ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }

    /**
     * The bundled HTTP Custom HC client stops serving once a burst of ~50
     * concurrent local connections reaches its listener: measured against the
     * shipped libhcslowdns.so, 40 and 45 concurrent connects stayed open, a
     * 50-connection burst left the listener permanently dead, and every later
     * connect — even at 10 at a time — was refused. Xray dials one transport
     * connection per SOCKS request unless multiplex is on, so a browser's
     * parallel connections are exactly such a burst. [BridgeGate] caps how many
     * Xray-initiated connections may be in flight on this bridge at once, well
     * below that cliff. Multiplex (see XrayConfigBuilder.shouldUseMultiplex)
     * keeps the normal case at a handful of connections; the gate is the
     * backstop when multiplex is off or the server rejects mux.
     */
    class BridgeGate(
        private val maxConcurrent: Int = MAX_CONCURRENT_BRIDGE_CONNS,
        private val defaultTestAdmissionWaitMs: Long = DEFAULT_ADMISSION_WAIT_MS
    ) {
        data class Snapshot(
            val capacity: Int,
            val active: Int,
            val queued: Int,
            val rejected: Long,
            val byClass: Map<String, Int>,
            val oldestAgeMs: Long,
            val oldestClass: String
        )

        data class StreamSnapshot(
            val id: Long,
            val trafficClass: String,
            val ageMs: Long,
            val bytesUp: Long,
            val bytesDown: Long,
            val lastProgressAgeMs: Long
        )

        internal class StreamState(val trafficClass: String, val acquiredAtMs: Long) {
            val bytesUp = java.util.concurrent.atomic.AtomicLong()
            val bytesDown = java.util.concurrent.atomic.AtomicLong()
            val lastProgressAtMs = java.util.concurrent.atomic.AtomicLong(acquiredAtMs)
            val closeAction = java.util.concurrent.atomic.AtomicReference<(() -> Unit)?>(null)
            val evictionStarted = java.util.concurrent.atomic.AtomicBoolean(false)
            @Synchronized fun progress(up: Long, down: Long, now: Long) {
                if (up > 0L) bytesUp.addAndGet(up)
                if (down > 0L) bytesDown.addAndGet(down)
                if (up > 0L || down > 0L) lastProgressAtMs.set(now)
            }
        }

        private val permits = java.util.concurrent.Semaphore(maxConcurrent, true)
        private val active = java.util.concurrent.ConcurrentHashMap<Long, StreamState>()
        private val ids = java.util.concurrent.atomic.AtomicLong()
        private val rejected = java.util.concurrent.atomic.AtomicLong()
        private val waiters = java.util.concurrent.atomic.AtomicInteger()
        private val anonymousLeases = java.util.concurrent.ConcurrentLinkedQueue<Lease>()

        inner class Lease internal constructor(
            private val id: Long,
            val trafficClass: String,
            val acquiredAtMs: Long,
            private val state: StreamState
        ) {
            private val released = java.util.concurrent.atomic.AtomicBoolean(false)
            internal fun recordBytesUp(count: Int) = state.progress(count.toLong(), 0L, System.currentTimeMillis())
            internal fun recordBytesDown(count: Int) = state.progress(0L, count.toLong(), System.currentTimeMillis())
            fun onStallClose(action: () -> Unit) { state.closeAction.set(action) }
            fun streamSnapshot(nowMs: Long = System.currentTimeMillis()): StreamSnapshot = StreamSnapshot(
                id,
                trafficClass,
                (nowMs - acquiredAtMs).coerceAtLeast(0L),
                state.bytesUp.get(),
                state.bytesDown.get(),
                (nowMs - state.lastProgressAtMs.get()).coerceAtLeast(0L)
            )
            fun release(reason: String) {
                if (!released.compareAndSet(false, true)) return
                val now = System.currentTimeMillis()
                val ageMs = (now - acquiredAtMs).coerceAtLeast(0L)
                val progressAgeMs = (now - state.lastProgressAtMs.get()).coerceAtLeast(0L)
                synchronized(state) { active.remove(id) }
                permits.release()
                DiagnosticLog.stage(
                    "BRIDGE_STREAM_RELEASE",
                    "id=$id class=$trafficClass ageMs=$ageMs bytesUp=${state.bytesUp.get()} " +
                        "bytesDown=${state.bytesDown.get()} lastProgressAgeMs=$progressAgeMs " +
                        "releaseReason=$reason ${snapshot().asDetail()}"
                )
            }
        }

        /** Diagnostic snapshot; counts are approximate while admissions race. */
        fun snapshot(): Snapshot {
            val classes = active.values.groupingBy { it.trafficClass }.eachCount()
            val now = System.currentTimeMillis()
            val oldestEntry = active.values.minByOrNull { it.acquiredAtMs }
            val oldest = oldestEntry?.let { (now - it.acquiredAtMs).coerceAtLeast(0L) } ?: 0L
            return Snapshot(maxConcurrent, active.size, waiters.get(), rejected.get(), classes, oldest, oldestEntry?.trafficClass ?: "none")
        }

        private fun activeStreamDetails(now: Long): String = active.entries
            .sortedBy { it.key }
            .joinToString(prefix = " activeStreams=[", postfix = "]", separator = ";") { (id, state) ->
                "id=$id,class=${state.trafficClass},ageMs=${(now - state.acquiredAtMs).coerceAtLeast(0L)}," +
                    "bytesUp=${state.bytesUp.get()},bytesDown=${state.bytesDown.get()}," +
                    "lastProgressAgeMs=${(now - state.lastProgressAtMs.get()).coerceAtLeast(0L)}," +
                    "releaseReason=active"
            }

        private fun closeOldestStalledForWaiter(deadlineNs: Long, cancelled: () -> Boolean): Boolean {
            val queued = waiters.get()
            if (queued <= 0) return false
            val now = System.currentTimeMillis()
            val victim = active.entries
                .asSequence()
                .filter { it.value.trafficClass != "dns" }
                .mapNotNull { (id, state) ->
                    val age = (now - state.lastProgressAtMs.get()).coerceAtLeast(0L)
                    // Ranking must not claim runners-up: later waiters may need them.
                    if (age < 3_000L || state.closeAction.get() == null || state.evictionStarted.get()) null
                    else Triple(id, state, age)
                }
                .maxByOrNull { it.third }
                ?: return false
            val (id, state, age) = victim
            if (cancelled() || Thread.currentThread().isInterrupted) return false
            val close = synchronized(state) {
                if (active[id] !== state || now - state.lastProgressAtMs.get() != age ||
                    waiters.get() <= 0 || permits.availablePermits() > 0 ||
                    deadlineNs - System.nanoTime() <= 0L ||
                    !state.evictionStarted.compareAndSet(false, true)) return false
                checkNotNull(state.closeAction.get())
            }
            runCatching { close() }
            DiagnosticLog.stage(
                "BRIDGE_STREAM_STALL_CLOSE",
                "id=$id class=${state.trafficClass} ageMs=${(now - state.acquiredAtMs).coerceAtLeast(0L)} " +
                    "bytesUp=${state.bytesUp.get()} bytesDown=${state.bytesDown.get()} " +
                    "lastProgressAgeMs=$age queued=$queued"
            )
            return true
        }

        private fun Snapshot.asDetail(): String =
            byClass.getOrDefault("dns", 0).let { dnsCount ->
                val tcpCount = byClass.getOrDefault("app-tcp", 0)
                val udpCount = byClass.getOrDefault("app-udp", 0)
            "active=$active/$capacity queued=$queued rejected=$rejected " +
                "dns=$dnsCount appTcp=$tcpCount appUdp=$udpCount " +
                "oldestAgeMs=$oldestAgeMs oldestClass=$oldestClass"
            }

        /** Admit one stream, with bounded waiting and a diagnostic class. */
        fun acquireLease(
            admissionWaitMs: Long = DEFAULT_ADMISSION_WAIT_MS,
            trafficClass: String = "app-tcp",
            cancelled: () -> Boolean = { false },
            maxAdmissionWaitMs: Long = DEFAULT_ADMISSION_WAIT_MS
        ): Lease {
            val queuedAt = System.currentTimeMillis()
            val waitBudgetMs = admissionWaitMs.coerceIn(0L, maxAdmissionWaitMs.coerceAtLeast(0L))
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitBudgetMs)
            waiters.incrementAndGet()
            var acquired = false
            var interrupted = false
            try {
                if (!cancelled() && !Thread.currentThread().isInterrupted) {
                    val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitBudgetMs)
                    if (!cancelled() && !Thread.currentThread().isInterrupted) {
                        acquired = permits.tryAcquire()
                    }
                    while (!acquired && !cancelled() && !Thread.currentThread().isInterrupted) {
                        val remainingNs = deadlineNs - System.nanoTime()
                        if (remainingNs <= 0L) break
                        try {
                            acquired = permits.tryAcquire(
                                minOf(remainingNs, TimeUnit.MILLISECONDS.toNanos(100L)),
                                TimeUnit.NANOSECONDS
                            )
                        } catch (_: InterruptedException) {
                            interrupted = true
                            break
                        }
                        if (!acquired) closeOldestStalledForWaiter(deadlineNs, cancelled)
                    }
                }
            } finally {
                waiters.decrementAndGet()
                if (interrupted) Thread.currentThread().interrupt()
            }
            if (!acquired) {
                val reason = when {
                    cancelled() -> "cancelled"
                    interrupted || Thread.currentThread().isInterrupted -> "interrupted"
                    else -> "capacity-timeout"
                }
                val count = rejected.incrementAndGet()
                val now = System.currentTimeMillis()
                val snap = snapshot()
                DiagnosticLog.stage(
                    "BRIDGE_STREAM_REJECTED",
                    "class=$trafficClass reason=$reason ageMs=0 waitMs=${System.currentTimeMillis() - queuedAt} " +
                        "limitMs=$waitBudgetMs rejection=$count bytesUp=0 bytesDown=0 " +
                        "lastProgressAgeMs=na releaseReason=not-allocated ${snap.asDetail()}" +
                        activeStreamDetails(now)
                )
                val message = if (reason == "cancelled" || reason == "interrupted")
                    "SlowDNS bridge admission $reason" else "SlowDNS bridge busy: $maxConcurrent streams already in use"
                throw java.io.IOException(message)
            }
            val id = ids.incrementAndGet()
            val acquiredAt = System.currentTimeMillis()
            val state = StreamState(trafficClass, acquiredAt)
            val lease = Lease(id, trafficClass, acquiredAt, state)
            active[id] = state
            DiagnosticLog.stage(
                "BRIDGE_STREAM_ALLOC",
                "id=$id class=$trafficClass waitMs=${acquiredAt - queuedAt} ${snapshot().asDetail()}"
            )
            return lease
        }

        /** Compatibility for policy tests that model anonymous holders. */
        fun acquire(
            timeoutMs: Long = defaultTestAdmissionWaitMs,
            cancelled: () -> Boolean = { false }
        ) {
            anonymousLeases.add(acquireTestLease(timeoutMs, cancelled))
        }

        fun acquireTestLease(
            admissionWaitMs: Long = defaultTestAdmissionWaitMs,
            cancelled: () -> Boolean = { false }
        ): Lease =
            acquireLease(
                admissionWaitMs,
                "test",
                cancelled,
                defaultTestAdmissionWaitMs
            )
        fun release() { anonymousLeases.poll()?.release("anonymous-release") }
    }

    val bridgeGate: BridgeGate by lazy { BridgeGate() }

    companion object {
        const val PREFERRED_PORT = 10086
        /** Hard cap on simultaneous Xray connections through one SlowDNS bridge. */
        const val MAX_CONCURRENT_BRIDGE_CONNS = 12
        private const val DEFAULT_ADMISSION_WAIT_MS = 4_000L
        /** Leave capacity for inner DNS and verification during cellular app bursts. */
        internal fun cellularAppGate() = BridgeGate(
            MAX_CONCURRENT_BRIDGE_CONNS - 2,
            CELLULAR_TEST_ADMISSION_WAIT_MS
        )
        internal const val CELLULAR_TEST_ADMISSION_WAIT_MS = 8_000L
        /** Measured bridge-probe RTT from the latest successful SlowDNS start. */
        @Volatile var lastBridgeRttMs: Long = 0L
        /**
         * Probe budget and attempt count come from [SlowDnsBridgePolicy] so
         * the decision that gates "is this bridge carrying traffic?" is unit
         * tested. A cached selection gets a wider budget because the live
         * diagnostic recorded a cellular cached bridge whose first probe was
         * still waiting for the carrier path at 5 s (`Read timed out`) while
         * the very next attempt on the same process got the SSH banner in
         * 393 ms. Cutting a still-warming bridge discards it and re-pays the
         * whole resolver probe and client start.
         */
        private const val BRIDGE_PROBE_ATTEMPTS = SlowDnsBridgePolicy.PROBE_ATTEMPTS
        private const val BRIDGE_PROBE_TIMEOUT_MS = SlowDnsBridgePolicy.PROBE_TIMEOUT_MS
        /** Extra accepts used only to tell a transient sibling EOF from a dead bridge. */
        private const val BRIDGE_CONFIRM_ATTEMPTS = 2
        private const val BRIDGE_CONFIRM_TIMEOUT_MS = 6_000
        private const val BRIDGE_CONFIRM_DELAY_MS = 400L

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
