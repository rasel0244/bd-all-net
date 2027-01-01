package com.bdallnet.vpn.vpn

import android.content.Context
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.core.SmartDnsResolver
import com.bdallnet.vpn.net.Duplex
import java.io.EOFException
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.Locale
import kotlin.random.Random

/**
 * DNS-over-TCP forwarder for the VPN data path.
 *
 * Android sends UDP/53 queries to the VPN DNS servers. Opening a new tunnel
 * connection for every DNS query costs a full SOCKS/TCP/TLS handshake per
 * lookup (measured ~1.7 s per query on a 400 ms RTT link). This class keeps a
 * persistent, pipelined DNS-over-TCP connection per resolver through the real
 * tunnel, matches responses by an upstream transaction id, caches bounded-TTL
 * answers, and only reconnects when a connection actually fails.
 *
 * All traffic still flows through [opener] (the local Xray SOCKS5 inbound or
 * SSH direct-tcpip channel); there is no direct/leaking resolver path.
 */
internal class DnsForwarder @JvmOverloads constructor(
    private val opener: (String, Int, Int) -> Duplex,
    private val log: (String) -> Unit,
    private val timeoutMs: Long,
    private val smartDns: SmartDnsResolver? = null,
    private val dohEndpoints: List<DnsOverHttps.Endpoint> = DnsOverHttps.ENDPOINTS,
    private val dohExchange: (Duplex, DnsOverHttps.Endpoint, ByteArray, Int) -> ByteArray =
        { duplex, endpoint, query, budget ->
            DnsOverHttps.exchange(duplex, endpoint, query, budget)
        },
    /** SlowDNS+Xray: race UDP and TCP DNS inside the tunnel. */
    private val slowDnsUdpMode: Boolean = false,
    private val udpQuery: ((String, Int, ByteArray, Int) -> ByteArray)? = null,
    /** Non-secret scope (server host) for the per-server/network resolver cache. */
    private val cacheScope: String = "default",
    /** Measured SlowDNS bridge RTT in ms, used to choose adaptive DNS probe timeouts. */
    private val slowDnsRttMs: Long = 0L,
    /** VPN-server-provided resolver candidate (if it is an IP literal reachable through the tunnel). */
    private val serverResolver: String? = null,
    /** App context used only to persist the winning inner SlowDNS resolver/protocol cache. */
    private val context: Context? = null,
    private val cellularHc: Boolean = false
) {
    /** Result of a real DNS lookup through the same tunnel resolver path. */
    data class ProbeResult(
        val ok: Boolean,
        val detail: String,
        val latencyMs: Long = 0L,
        val resolver: String = "",
        val protocol: String = "",
        val exhaustedTcp: String? = null
    )

    private data class CacheEntry(val response: ByteArray, val expiresAt: Long)
    private data class Question(
        val name: String,
        val qtype: Int,
        val qclass: Int,
        val questionEnd: Int,
        val ednsTag: Int
    )

    private class Pending(val clientId: Int, val future: CompletableFuture<ByteArray>)

    private class SentQuery(val upstreamId: Int, val future: CompletableFuture<ByteArray>)

    /** One upstream lookup shared by identical concurrent client queries. */
    private class InFlight(val future: CompletableFuture<ByteArray> = CompletableFuture()) {
        val followers = AtomicInteger()
    }

    private inner class ResolverConn(val server: String, connectBudgetMs: Int) {
        val duplex: Duplex = openDuplexBounded(server, connectBudgetMs)
        private val outLock = Any()
        private val pending = ConcurrentHashMap<Int, Pending>()
        private val nextId = AtomicInteger(Random.nextInt(1, 0xFFFF))
        private val closed = java.util.concurrent.atomic.AtomicBoolean(false)
        private val closeReason = java.util.concurrent.atomic.AtomicReference("closed by forwarder")
        private val reader = Thread({ readLoop() }, "dns-tcp-$server").apply {
            isDaemon = true
        }

        private val started = AtomicBoolean()
        fun start() {
            if (started.compareAndSet(false, true)) reader.start()
        }

        // Admission and idle retirement must be atomic with respect to one another.
        @Synchronized fun retireIfIdle(reason: String) {
            if (pending.isEmpty()) close(reason)
        }

        // A concurrent replacement must wait for close() to finish releasing
        // the underlying lease, even if it observes the closed flag early.
        @Synchronized fun isClosed(): Boolean = closed.get()

        fun pendingCount(): Int = pending.size

        fun cancel(upstreamId: Int) {
            pending.remove(upstreamId)?.future?.completeExceptionally(IOException("DNS query timed out"))
        }

        fun send(query: ByteArray): SentQuery {
            if (closed.get()) throw IOException("DNS connection to $server is closed")
            val clientId = u16(query, 0)
            var upstreamId = nextId.getAndIncrement() and 0xFFFF
            var tries = 0
            while (upstreamId == 0 || pending.containsKey(upstreamId)) {
                upstreamId = nextId.getAndIncrement() and 0xFFFF
                if (++tries > 64) throw IOException("DNS connection has too many pending queries")
            }
            val future = CompletableFuture<ByteArray>()
            synchronized(this) {
                if (closed.get()) throw IOException("DNS connection to $server is closed")
                pending[upstreamId] = Pending(clientId, future)
            }
            if (closed.get()) {
                pending.remove(upstreamId)
                future.completeExceptionally(IOException("DNS connection to $server is closed"))
                return SentQuery(upstreamId, future)
            }
            try {
                // Build the length-prefixed frame directly and rewrite the two
                // transaction-ID bytes in place: one allocation/copy per query
                // instead of a query copy plus a second framed copy.
                val framed = ByteArray(2 + query.size)
                framed[0] = ((query.size shr 8) and 0xFF).toByte()
                framed[1] = (query.size and 0xFF).toByte()
                query.copyInto(framed, 2)
                framed[2] = ((upstreamId shr 8) and 0xFF).toByte()
                framed[3] = (upstreamId and 0xFF).toByte()
                synchronized(outLock) {
                    val out = duplex.output
                    out.write(framed)
                    out.flush()
                    start()
                }
            } catch (t: Throwable) {
                pending.remove(upstreamId)
                future.completeExceptionally(IOException("DNS write to $server failed: ${t.message}", t))
                close("write failed: ${errorSummary(t)}")
            }
            return SentQuery(upstreamId, future)
        }

        private fun readLoop() {
            var reason = "peer closed connection (EOF before DNS-over-TCP length)"
            var failure: Throwable? = null
            try {
                val input = duplex.input
                while (!closed.get()) {
                    val hi = input.read()
                    if (hi >= 0) log("DNS tcp:$server:53 received bytes=1 stage=length-high")
                    if (hi < 0) break
                    val lo = input.read()
                    if (lo >= 0) log("DNS tcp:$server:53 received bytes=1 stage=length-low")
                    if (lo < 0) {
                        reason = "peer closed connection (EOF inside DNS-over-TCP length)"
                        break
                    }
                    val len = (hi shl 8) or lo
                    if (len < 12 || len > 65535) throw IOException("invalid DNS-over-TCP length $len")
                    val response = ByteArray(len)
                    var off = 0
                    while (off < len) {
                        val n = input.read(response, off, len - off)
                        if (n > 0) log("DNS tcp:$server:53 received bytes=$n stage=body")
                        if (n < 0) throw EOFException("truncated DNS-over-TCP response")
                        off += n
                    }
                    val upstreamId = u16(response, 0)
                    val p = pending.remove(upstreamId) ?: continue
                    response[0] = ((p.clientId shr 8) and 0xFF).toByte()
                    response[1] = (p.clientId and 0xFF).toByte()
                    p.future.complete(response)
                }
            } catch (t: Throwable) {
                failure = t
                reason = "read failed: ${errorSummary(t)}"
            } finally {
                if (!closed.get()) {
                    log("DNS tcp:$server:53 connection ended at stage=read: $reason")
                    close(reason, failure ?: EOFException(reason))
                } else {
                    close()
                }
            }
        }

        @Synchronized fun close(reason: String? = null, cause: Throwable? = null) {
            if (!closed.compareAndSet(false, true)) return
            if (reason != null) closeReason.set(reason)
            log("DNS tcp:$server:53 closing: ${closeReason.get()}")
            runCatching { duplex.close() }
            connections.remove(server, this)
            val why = closeReason.get()
            val failed = IOException("DNS resolver $server closed the connection: $why", cause)
            val snapshot = pending.values.toList()
            pending.clear()
            for (p in snapshot) p.future.completeExceptionally(failed)
            runCatching { reader.interrupt() }
        }
    }

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inFlight = ConcurrentHashMap<String, InFlight>()
    private val connections = ConcurrentHashMap<String, ResolverConn>()
    private val oneShotTcp = ConcurrentHashMap.newKeySet<Duplex>()
    /**
     * One lock per resolver instead of a single global lock. Building a
     * [ResolverConn] performs the blocking resolver connect/handshake; holding
     * a global lock across that connect stalled DNS queries aimed at every
     * other resolver behind one slow/dead resolver. Per-server locking still
     * prevents duplicate connections to the same resolver.
     */
    private val connectionLocks = ConcurrentHashMap<String, Any>()
    private val closed = java.util.concurrent.atomic.AtomicBoolean(false)
    /**
     * Resolvers that recently timed out or closed are deprioritised for a
     * short window. Without this, every new lookup tries a dead primary
     * resolver first and pays its full connect timeout again before falling
     * back, adding seconds to every DNS lookup for the rest of the session.
     * Cooled-down resolvers are still retried periodically and remain the
     * last-resort candidates, so a cooldown can never cause a hard failure.
     */
    private val failedUntil = ConcurrentHashMap<String, Long>()
    @Volatile private var lastWorking: String? = null
    @Volatile private var lastNetworkFingerprint: String? = null
    private val smartNetworkLock = Any()
    /** Once a tunneled DoH endpoint works, try it first for a while to avoid re-paying port-53 timeouts. */
    @Volatile private var dohPreferredUntil = 0L
    @Volatile private var activeUdpResolver: String? = null
    @Volatile private var activeTcpResolver: String? = null
    @Volatile private var activeSelectionFromCache: Boolean = false
    @Volatile private var lastUdpFingerprint: String? = null
    @Volatile private var lastSelectedResolver: String = ""
    @Volatile private var lastSelectedProtocol: String = ""
    private data class InnerSelection(val resolver: String, val protocol: String, val savedAt: Long)

    /**
     * Invalidate every cached DNS decision the moment the active underlying
     * network changes, so a Wi-Fi resolver/fingerprint can never be reused on
     * mobile data (and vice versa).
     */
    private val networkChangeListener: (String) -> Unit = { reason ->
        resetForNetworkChange(reason)
    }

    init {
        runCatching { SlowDnsProbe.addNetworkListener(networkChangeListener) }
    }

    private fun resetForNetworkChange(reason: String) {
        cache.clear()
        failedUntil.clear()
        lastWorking = null
        dohPreferredUntil = 0L
        activeUdpResolver = null
        activeTcpResolver = null
        activeSelectionFromCache = false
        udpFailureStreak.set(0)
        lastUdpReprobeAt = 0L
        lastNetworkFingerprint = null
        lastUdpFingerprint = null
        connections.values.toList().forEach { runCatching { it.close("underlying network changed ($reason)") } }
        com.bdallnet.vpn.data.DiagnosticLog.stage(
            "DNS_NETWORK_CACHE_RESET",
            "reason=$reason note=inner-DNS-cache-and-connections-cleared"
        )
        log("DNS: $reason — cleared cached resolvers, DNS cache and tunnel DNS connections")
    }
    private data class RaceOutcome(
        val resolver: String,
        val protocol: String,
        val response: ByteArray? = null,
        val ok: Boolean = false,
        val error: String? = null,
        val latencyMs: Long = 0L
    )
    /**
     * Discovery/probe traffic is serialized so system DNS and verification
     * never run duplicate resolver probes. Once a SlowDNS resolver is selected,
     * ordinary lookups take the read lock and run in small bounded parallel
     * batches instead of head-of-line blocking every distinct domain behind
     * one global lock and one tunnel round trip per query.
     */
    private val slowDnsResolveLock = java.util.concurrent.locks.ReentrantReadWriteLock()
    private val slowDnsFastQueryPermits = java.util.concurrent.Semaphore(4)
    @Volatile private var lastUdpReprobeAt = 0L
    private val udpFailureStreak = AtomicInteger(0)
    private val udpSelectLock = Any()
    private val udpReprobeRunning = AtomicBoolean(false)
    private val udpReprobePool = Executors.newSingleThreadExecutor { r ->
        Thread(r, "dns-udp-reprobe").apply { isDaemon = true }
    }
    private val tcpDnsPool = ThreadPoolExecutor(
        0,
        16,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        object : ThreadFactory {
            private val count = AtomicInteger(1)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "dns-tcp-fallback-${count.getAndIncrement()}").apply { isDaemon = true }
        }
    )

    private val benchmarkRunning = AtomicBoolean(false)
    @Volatile private var smartBenchmarkAllowed = false
    @Volatile private var lastBenchmarkAt = 0L
    @Volatile private var lastBenchmarkFingerprint = ""
    /** SlowDNS tunnels carry higher round-trip latency; give probes more room there. */
    private val benchmarkConnectTimeoutMs = if (timeoutMs > 8_000L) 4_000 else 2_500
    private val benchmarkQueryTimeoutMs = if (timeoutMs > 8_000L) 4_000L else 2_500L
    private val benchmarkTaskTimeoutMs =
        benchmarkConnectTimeoutMs + 2L * (benchmarkConnectTimeoutMs + benchmarkQueryTimeoutMs) + 2_000L
    private val pool = ThreadPoolExecutor(
        1,
        64,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        object : ThreadFactory {
            private val count = AtomicInteger(1)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "dns-forward-${count.getAndIncrement()}").apply { isDaemon = true }
        }
    ).apply { allowCoreThreadTimeOut(true) }
    private val exchangePool = ThreadPoolExecutor(
        0,
        64,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        object : ThreadFactory {
            private val count = AtomicInteger(1)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "dns-doh-${count.getAndIncrement()}").apply { isDaemon = true }
        }
    )
    private val connectPool = ThreadPoolExecutor(
        1,
        64,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        object : ThreadFactory {
            private val count = AtomicInteger(1)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "dns-connect-${count.getAndIncrement()}").apply { isDaemon = true }
        }
    ).apply { allowCoreThreadTimeOut(true) }

    /**
     * Run the blocking resolver connect/handshake with a hard timeout.
     *
     * [ProxyConnector.openTcp] accepts a timeout, but some connectors cannot
     * interrupt their transport's own wait (SSH direct-tcpip blocks in sshj's
     * channel-open wait up to the SSH connection timeout). Calling the opener
     * directly let one slow candidate overrun the query deadline before the
     * candidate loop could try the next resolver, and a shutdown could not
     * cancel it. The connect runs on a dedicated pool and any connection that
     * arrives after the budget is closed immediately.
     */
    private fun openDuplexBounded(server: String, connectBudgetMs: Int): Duplex =
        openDuplexBounded(server, 53, connectBudgetMs)

    private fun openDuplexBounded(server: String, port: Int, connectBudgetMs: Int): Duplex {
        log("DNS connect destination=$server:$port budgetMs=$connectBudgetMs thread=${Thread.currentThread().name}")
        if (closed.get()) throw IOException("DNS forwarder is closed")
        val budget = connectBudgetMs.coerceAtLeast(1)
        val future = CompletableFuture<Duplex>()
        val opening = try {
            connectPool.submit {
                try {
                    val duplex = opener(server, port, budget)
                    if (!future.complete(duplex)) runCatching { duplex.close() }
                } catch (t: Throwable) {
                    future.completeExceptionally(t)
                }
            }
        } catch (t: Throwable) {
            throw IOException("DNS connect to $server could not be scheduled: ${t.message}", t)
        }
        fun abandon(): CompletableFuture<Unit> {
            val drained = future.handle { duplex, _ -> duplex?.close(); Unit }
            if (slowDnsUdpMode) opening.cancel(true) // also interrupt a queued bridge admission
            return drained
        }
        val deadline = System.nanoTime() + budget * 1_000_000L
        while (true) {
            if (closed.get()) {
                abandon()
                throw IOException("DNS forwarder is closed")
            }
            val remainingNs = deadline - System.nanoTime()
            if (remainingNs <= 0L) {
                val drained = abandon()
                if (slowDnsUdpMode) throw OpeningTimeout(server, drained)
                throw IOException("DNS connect to $server timed out after $budget ms")
            }
            val sliceMs = (remainingNs / 1_000_000L).coerceIn(1L, 100L)
            try {
                val duplex = future.get(sliceMs, TimeUnit.MILLISECONDS)
                if (closed.get()) {
                    runCatching { duplex.close() }
                    throw IOException("DNS forwarder is closed")
                }
                log("DNS connect succeeded destination=$server:$port")
                return duplex
            } catch (_: TimeoutException) {
                // Still connecting: loop to re-check the deadline and shutdown.
            } catch (t: ExecutionException) {
                val cause = t.cause ?: t
                throw IOException(cause.message ?: "DNS connect to $server failed", cause)
            } catch (t: InterruptedException) {
                abandon()
                Thread.currentThread().interrupt()
                throw IOException("DNS connect to $server interrupted", t)
            }
        }
    }

    fun handleQuery(server: String, query: ByteArray, respond: (ByteArray) -> Unit) {
        if (closed.get()) return
        if (query.size < 12) return
        // Build the cache key straight from the wire question. This avoids
        // allocating a Question, a label list and per-label Strings on every
        // cache hit; full parsing happens only on a miss.
        val key = cacheKeyFor(query)
        if (key != null) {
            val hit = cache[key]
            if (hit != null) {
                if (hit.expiresAt > System.currentTimeMillis()) {
                    val copy = hit.response.copyOf()
                    copy[0] = query[0]
                    copy[1] = query[1]
                    respond(copy)
                    return
                }
                cache.remove(key, hit)
            }
        }
        val flightKey = if (key != null) flightKeyFor(query) else null
        if (flightKey != null) {
            val mine = InFlight()
            val leader = inFlight.putIfAbsent(flightKey, mine)
            if (leader != null) {
                // Identical query already in flight: wait for that single
                // upstream exchange instead of sending another copy through
                // the tunnel, then hand this client its own transaction ID.
                // Bound retained callbacks, but don't occupy a forwarding thread
                // for each identical request while the leader waits on the wire.
                if (leader.followers.incrementAndGet() > 128) {
                    if (!closed.get()) respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
                    return
                }
                leader.future.whenComplete { answer, _ ->
                    if (closed.get()) return@whenComplete
                    if (answer != null) {
                        val copy = answer.copyOf()
                        copy[0] = query[0]
                        copy[1] = query[1]
                        respond(copy)
                    } else {
                        // A failed leader must not fan out into one new discovery per waiter.
                        respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
                    }
                }
                return
            }
            val leaderTask = Runnable {
                val answer = try {
                    resolve(server, query, prebuiltKey = key)
                } catch (t: Throwable) {
                    inFlight.remove(flightKey, mine)
                    mine.future.completeExceptionally(t)
                    if (!closed.get()) respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
                    return@Runnable
                }
                inFlight.remove(flightKey, mine)
                val reply = answer ?: servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
                mine.future.complete(reply)
                if (!closed.get()) respond(reply)
            }
            try {
                pool.execute(leaderTask)
            } catch (_: RejectedExecutionException) {
                inFlight.remove(flightKey, mine)
                mine.future.completeExceptionally(IOException("DNS worker pool rejected the query"))
                respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
            }
            return
        }
        val task = Runnable {
            val answer = resolve(server, query)
            if (answer != null && !closed.get()) respond(answer)
        }
        try {
            pool.execute(task)
        } catch (_: RejectedExecutionException) {
            respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
        }
    }

    /**
     * Exact wire bytes after the transaction ID. Identical concurrent queries
     * (including QNAME case and EDNS options) share one upstream lookup;
     * different casing or options stay separate so clients that validate the
     * echoed question or EDNS response are unaffected.
     */
    private fun flightKeyFor(query: ByteArray): String? {
        if (query.size < 12) return null
        return String(query, 2, query.size - 2, Charsets.ISO_8859_1)
    }

    /**
     * Run one fresh DNS A lookup through the exact resolver failover path used
     * for TUN UDP/53 queries (bypassing the cache). Used by tunnel
     * verification so a broken local DNS path cannot hide behind Xray's
     * remote hostname resolution and produce a false CONNECTED state.
     */
    fun probe(
        server: String,
        domain: String = "connectivitycheck.gstatic.com",
        timeoutMs: Long = this.timeoutMs
    ): ProbeResult {
        if (closed.get()) return ProbeResult(false, "DNS forwarder is closed")
        val clean = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (clean.isEmpty()) return ProbeResult(false, "DNS probe domain is empty")
        val started = System.currentTimeMillis()
        val query = buildQuery(clean)
        val response = try {
            resolve(server, query, timeoutMs, allowBenchmark = false, addressProbe = true)
        } catch (t: Throwable) {
            val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(1L)
            return ProbeResult(
                false,
                "DNS lookup for $clean threw ${t.message ?: t.javaClass.simpleName} after $elapsed ms",
                elapsed
            )
        }
        val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(1L)
        if (response == null) {
            return ProbeResult(false, "DNS lookup for $clean returned no response after $elapsed ms", elapsed)
        }
        if (response.size < 12) {
            return ProbeResult(false, "DNS lookup for $clean returned a short response", elapsed)
        }
        val rcode = response[3].toInt() and 0x0F
        if (!isValidAnswer(response) || !hasAddress(query, response)) {
            val answers = if (response.size >= 12) u16(response, 6) else 0
            val reason = when (rcode) {
                2 -> "SERVFAIL"
                3 -> "NXDOMAIN"
                5 -> "REFUSED"
                else -> "RCODE $rcode"
            }
            return ProbeResult(
                false,
                "DNS lookup for $clean failed through tunnel ($reason, answers=$answers) after $elapsed ms",
                elapsed
            )
        }
        return ProbeResult(
            true,
            "DNS lookup for $clean resolved through tunnel in $elapsed ms" +
                if (lastSelectedResolver.isNotBlank()) {
                    " via ${lastSelectedProtocol.ifBlank { "?" }} $lastSelectedResolver"
                } else "",
            elapsed,
            lastSelectedResolver,
            lastSelectedProtocol
        )
    }

    // Called only on a private, single-use verification forwarder.
    fun probeCachedSelection(timeoutMs: Long): ProbeResult? {
        val started = System.nanoTime()
        val query = buildQuery(UDP_PROBE_DOMAIN)
        val exhausted = HashSet<String>()
        val response = resolveUdpLocked(query, timeoutMs.coerceAtLeast(1500L),
            addressProbe = true, cacheOnly = true, tcpExcluded = exhausted)
        val resolver = activeTcpResolver ?: activeUdpResolver ?: return null
        val protocol = if (activeTcpResolver != null) "TCP" else "UDP"
        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started).coerceAtLeast(1)
        val ok = response != null && validProbe(query, response) && !closed.get() &&
            lastUdpFingerprint == (smartDns?.currentFingerprint() ?: "default")
        return ProbeResult(ok, "DNS lookup for $UDP_PROBE_DOMAIN " +
            "${if (ok) "resolved" else "failed"} through tunnel in $elapsed ms via $protocol $resolver",
            elapsed, resolver, protocol, if (ok) null else exhausted.singleOrNull())
    }

    // Pre-TUN discovery owns a new forwarder. Carry only the failed TCP address
    // across that boundary, for one query; UDP at the same address stays eligible.
    private var skipTcpOnce: String? = null
    internal fun skipExhaustedTcpOnce(resolver: String) { skipTcpOnce = resolver }

    private sealed class Attempt {
        data class Tcp(val address: String) : Attempt()
        data class Doh(val endpoint: DnsOverHttps.Endpoint) : Attempt()
    }

    private fun resolve(
        server: String,
        query: ByteArray,
        timeoutOverrideMs: Long? = null,
        prebuiltKey: String? = null,
        allowBenchmark: Boolean = true,
        addressProbe: Boolean = false
    ): ByteArray? {
        val total = (timeoutOverrideMs ?: timeoutMs).coerceAtLeast(1500L)
        if (slowDnsUdpMode) {
            // Plain UDP/TCP DNS through the tunnel, without DoH discovery.
            return resolveUdp(query, total, prebuiltKey, addressProbe)
        }
        val deadline = System.currentTimeMillis() + total
        refreshSmartDnsNetwork()
        val smart = smartDns
        if (allowBenchmark) maybeStartSmartBenchmark()
        // Smart Auto DNS ranks genuine resolver measurements per underlying
        // network. Its selected resolver is preferred for ordinary tunnel DNS;
        // ranked runners-up and the usual public fallbacks keep automatic
        // failover working if the selected resolver becomes slow or unreachable.
        // Underlying Wi-Fi/carrier DNS servers on private/LAN addresses are not
        // reachable through the remote tunnel outbound, so skip them there.
        val smartRanked = smart
            ?.preferredSelection()
            ?.ranked
            ?.map { it.address }
            ?.filter { isTunnelRoutableResolver(it) }
            ?.distinct()
            .orEmpty()
        val orderedTcp = ArrayList<String>(10)
        fun addTcp(address: String) {
            // Never send a private/LAN resolver address (Wi-Fi gateway, carrier
            // DNS, link-local/loopback) through the remote tunnel outbound: the
            // server routes private destinations to its blackhole, which closes
            // the stream. This applies to the client-requested address too, not
            // only to Smart Auto DNS candidates.
            if (address.isNotEmpty() && isTunnelRoutableResolver(address) && address !in orderedTcp) {
                orderedTcp += address
            }
        }
        smartRanked.forEach { addTcp(it) }
        // Then the resolver the client asked for, the last one that actually
        // answered, and the remaining public fallbacks.
        addTcp(server)
        lastWorking?.let { addTcp(it) }
        FALLBACK_RESOLVERS.forEach { addTcp(it) }
        val now = System.currentTimeMillis()
        fun healthy(address: String): Boolean = (failedUntil[address] ?: 0L) <= now
        // Bound the number of port-53 attempts per lookup so a total port-53
        // outage cannot spend the entire deadline and tunneled DoH still gets
        // a usable slice; cooled-down resolvers fill any remaining slots.
        val healthyTcp = orderedTcp.filter { healthy(it) }.take(MAX_TCP_ATTEMPTS)
        val cooledTcp = orderedTcp
            .filter { it !in healthyTcp }
            .take(MAX_TCP_ATTEMPTS - healthyTcp.size)

        val healthyDoh = dohEndpoints.filter { healthy(it.key) }
        val cooledDoh = dohEndpoints.filter { !healthy(it.key) }
        val preferDoh = now < dohPreferredUntil
        val attempts = ArrayList<Attempt>(healthyTcp.size + cooledTcp.size + dohEndpoints.size)
        if (preferDoh) healthyDoh.forEach { attempts += Attempt.Doh(it) }
        healthyTcp.forEach { attempts += Attempt.Tcp(it) }
        if (!preferDoh) healthyDoh.forEach { attempts += Attempt.Doh(it) }
        // Cooled-down port-53 resolvers are preferred over cooled-down DoH
        // endpoints so a recent DoH timeout is not re-paid before trying the
        // standard DNS transport again.
        cooledTcp.forEach { attempts += Attempt.Tcp(it) }
        cooledDoh.forEach { attempts += Attempt.Doh(it) }
        if (attempts.isEmpty()) {
            // No resolver candidates at all (defensive; fallbacks normally exist).
            return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
        }

        // Reserve a real slice for tunneled DoH when a healthy DoH endpoint is
        // configured. On exits that drop/close outbound TCP/53, port-53
        // attempts must never consume the whole budget: give them at most the
        // non-reserved phase, and strictly cap each attempt by that phase so
        // DoH always runs with enough time to complete its SOCKS connect, TLS
        // handshake and HTTP exchange. Once DoH is known to work (preferDoh),
        // it gets first call while still leaving a fallback slice for port-53.
        val tcpMinBudgetMs = minOf(if (total > 8_000L) 1_200L else 900L, (total / 6).coerceAtLeast(150L))
        val dohMinBudgetMs = minOf(if (total > 8_000L) 2_400L else 1_800L, (total / 3).coerceAtLeast(300L))
        fun minBudgetMs(attempt: Attempt): Long =
            if (attempt is Attempt.Doh) dohMinBudgetMs else tcpMinBudgetMs
        val dohReserveMs = if (dohEndpoints.isEmpty()) {
            0L
        } else {
            // 60% of the query deadline, but always leave up to 900 ms for a
            // healthy fast port-53 resolver when the total budget is small.
            val target = (total * 3) / 5
            val cap = (total - 900L).coerceAtLeast(0L)
            minOf(target, cap)
        }
        val tcpPhaseDeadline = deadline - dohReserveMs
        val healthyTcpSet = healthyTcp.toHashSet()
        val healthyDohSet = healthyDoh.map { it.key }.toHashSet()

        var lastError: Throwable? = null
        for (index in attempts.indices) {
            val attempt = attempts[index]
            if (closed.get()) return null
            val nowMs = System.currentTimeMillis()
            val remaining = deadline - nowMs
            if (remaining <= 0) break
            // A healthy port-53 attempt before any not-yet-tried DoH endpoint is
            // capped by the non-reserved TCP phase so a stalled port-53 resolver
            // can never starve the reserved (healthy or cooled) DoH slice. A
            // cooled port-53 attempt that only precedes cooled DoH endpoints is
            // a post-DoH fallback and is already inside the remaining budget;
            // it is still capped by the reserve phase when a healthy DoH endpoint
            // is still ahead of it.
            val tail = attempts.subList(index, attempts.size)
            val anyDohAhead = tail.any { it is Attempt.Doh }
            val healthyDohAhead = tail.any { it is Attempt.Doh && it.endpoint.key in healthyDohSet }
            val reserveCapped = attempt is Attempt.Tcp &&
                (if (attempt.address in healthyTcpSet) anyDohAhead else healthyDohAhead)
            if (reserveCapped && tcpPhaseDeadline - nowMs <= 0L) continue
            val budget = when {
                attempt is Attempt.Doh -> {
                    val leftDoh = tail.count { it is Attempt.Doh }
                    val slice = if (leftDoh > 1 || preferDoh) (remaining * 2) / 3 else remaining
                    slice.coerceAtLeast(minOf(minBudgetMs(attempt), remaining)).coerceAtMost(remaining)
                }
                reserveCapped -> {
                    val leftTcp = tail.takeWhile {
                        it is Attempt.Tcp && (it.address in healthyTcpSet) == (attempt.address in healthyTcpSet)
                    }.size
                    val available = tcpPhaseDeadline - nowMs
                    val share = available / leftTcp.coerceAtLeast(1)
                    share.coerceAtLeast(minOf(minBudgetMs(attempt), available))
                        .coerceAtMost(minOf(available, remaining))
                }
                else -> {
                    // Post-DoH port-53 fallbacks (or DoH-preferred mode): share
                    // what is left fairly.
                    val left = attempts.size - index
                    val fair = remaining / left.coerceAtLeast(1)
                    fair.coerceAtLeast(minOf(minBudgetMs(attempt), remaining))
                        .coerceAtMost(remaining)
                }
            }
            val attemptDeadline = System.currentTimeMillis() + budget
            when (attempt) {
                is Attempt.Tcp -> {
                    val candidate = attempt.address
                    val conn = try {
                        // Bound a new resolver connection/handshake by this
                        // attempt's budget so one dead resolver cannot hold a
                        // DNS worker past the query deadline.
                        connection(candidate, budget.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
                    } catch (t: Throwable) {
                        if (closed.get() || Thread.currentThread().isInterrupted) {
                            return null
                        }
                        lastError = t
                        log("DNS tcp:$candidate:53 failed at stage=connect: ${errorSummary(t)}")
                        // A resolver whose DNS-over-TCP connection cannot even be
                        // opened is deprioritised like a timeout instead of being
                        // retried first (and paying the full connect timeout) on
                        // every subsequent lookup during the cooldown window.
                        markFailure(candidate)
                        continue
                    }
                    val remainingAfterConnect = attemptDeadline - System.currentTimeMillis()
                    if (remainingAfterConnect <= 0) {
                        lastError = IOException("DNS resolver $candidate connect exhausted the attempt budget")
                        log("DNS tcp:$candidate:53 failed at stage=connect: attempt budget exhausted")
                        markFailure(candidate)
                        continue
                    }
                    val queryBudget = minOf(budget, remainingAfterConnect)
                    var sent: SentQuery? = null
                    try {
                        val s = conn.send(query)
                        sent = s
                        val response = s.future.get(queryBudget, TimeUnit.MILLISECONDS)
                        if (response.size >= 12) {
                            // RCODE is the low 4 bits of flags byte 3. Reading a
                            // 16-bit word at offset 3 and masking 0x0F actually read
                            // QDCOUNT's low nibble instead, so SERVFAIL/REFUSED
                            // failover below never triggered.
                            val rcode = response[3].toInt() and 0x0F
                            if (rcode == 2 || rcode == 5) {
                                // SERVFAIL/REFUSED from this resolver: try the next one
                                // instead of caching or returning a dead answer, and
                                // deprioritise it briefly so the next lookup does not
                                // hit the same failure first.
                                lastError = IOException("DNS resolver $candidate returned RCODE $rcode")
                                log("DNS tcp:$candidate:53 failed at stage=response: RCODE $rcode")
                                markFailure(candidate)
                                continue
                            }
                            // Preserve a matching NXDOMAIN so verification can
                            // immediately try its alternate hostname.
                            if (addressProbe && rcode == 3 && isUsableUdpResponse(response, query, true)) return response
                            if (addressProbe && !validProbe(query, response)) continue
                            failedUntil.remove(candidate)
                            lastWorking = candidate
                            storeCache(query, response, prebuiltKey)
                            return response
                        }
                    } catch (t: InterruptedException) {
                        // Shutdown or cancellation of this lookup must not tear
                        // down a connection shared with unrelated queries.
                        sent?.let { conn.cancel(it.upstreamId) }
                        Thread.currentThread().interrupt()
                        return null
                    } catch (t: TimeoutException) {
                        sent?.let { conn.cancel(it.upstreamId) }
                        lastError = t
                        log("DNS tcp:$candidate:53 failed at stage=response: timeout waiting for DNS reply (${errorSummary(t)})")
                        // A single slow query must not tear down a shared connection
                        // that other queries are still using. Only drop the connection
                        // when this was the sole in-flight query (it is probably stale),
                        // and briefly prefer other resolvers afterwards.
                        if (conn.pendingCount() == 0) {
                            conn.retireIfIdle("invalidated after response timeout")
                            markFailure(candidate)
                        }
                    } catch (t: Throwable) {
                        if (closed.get() || Thread.currentThread().isInterrupted) {
                            sent?.let { conn.cancel(it.upstreamId) }
                            return null
                        }
                        val cause = when (t) {
                            is ExecutionException -> t.cause ?: t
                            else -> t
                        }
                        lastError = cause
                        log("DNS tcp:$candidate:53 failed at stage=response: ${errorSummary(cause)}")
                        sent?.let { conn.cancel(it.upstreamId) }
                        conn.retireIfIdle("invalidated after ${errorSummary(cause)}")
                        markFailure(candidate)
                    }
                }
                is Attempt.Doh -> {
                    val endpoint = attempt.endpoint
                    val key = endpoint.key
                    var duplex: Duplex? = null
                    var stage = "connect"
                    try {
                        duplex = openDuplexBounded(
                            endpoint.host,
                            443,
                            budget.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                        )
                        val remainingAfterConnect = attemptDeadline - System.currentTimeMillis()
                        if (remainingAfterConnect <= 0) {
                            throw IOException("DoH connect to ${endpoint.host} exhausted the attempt budget")
                        }
                        stage = "tls-http exchange"
                        val stream = duplex
                        val exchangeFuture = CompletableFuture<ByteArray>()
                        try {
                            exchangePool.execute {
                                try {
                                    val response = dohExchange(
                                        stream,
                                        endpoint,
                                        query,
                                        remainingAfterConnect.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                                    )
                                    exchangeFuture.complete(response)
                                } catch (t: Throwable) {
                                    exchangeFuture.completeExceptionally(t)
                                }
                            }
                        } catch (t: Throwable) {
                            throw IOException("DoH exchange to ${endpoint.host} could not be scheduled", t)
                        }
                        val response = try {
                            exchangeFuture.get(remainingAfterConnect, TimeUnit.MILLISECONDS)
                        } catch (t: InterruptedException) {
                            runCatching { stream.close() }
                            exchangeFuture.cancel(true)
                            Thread.currentThread().interrupt()
                            return null
                        } catch (t: TimeoutException) {
                            // Closing the duplex unblocks a read stuck inside
                            // SSLEngine on a half-open tunnel stream.
                            runCatching { stream.close() }
                            exchangeFuture.cancel(true)
                            throw IOException("DoH exchange to ${endpoint.host} timed out")
                        } catch (t: ExecutionException) {
                            throw (t.cause ?: t)
                        }
                        stage = "response validation"
                        if (response.size < 12) {
                            throw IOException("DoH resolver ${endpoint.host} returned a short response")
                        }
                        if ((response[2].toInt() and 0x80) == 0) {
                            throw IOException("DoH resolver ${endpoint.host} returned a non-response message")
                        }
                        if (response[0] != query[0] || response[1] != query[1]) {
                            throw IOException("DoH resolver ${endpoint.host} returned a mismatched transaction ID")
                        }
                        val rcode = response[3].toInt() and 0x0F
                        if (rcode == 2 || rcode == 5) {
                            lastError = IOException("DoH resolver ${endpoint.host} returned RCODE $rcode")
                            log("DNS doh://${endpoint.host} failed at stage=response: RCODE $rcode")
                            markFailure(key)
                            continue
                        }
                        if (addressProbe && rcode == 3 && isUsableUdpResponse(response, query, true)) return response
                        if (addressProbe && !validProbe(query, response)) continue
                        failedUntil.remove(key)
                        if (!preferDoh) {
                            log("DNS tunneled DoH fallback succeeded via ${endpoint.host} (port 443)")
                        }
                        dohPreferredUntil = System.currentTimeMillis() + DOH_PREFERENCE_MS
                        storeCache(query, response, prebuiltKey)
                        return response
                    } catch (t: Throwable) {
                        if (closed.get() || Thread.currentThread().isInterrupted) {
                            return null
                        }
                        val cause = when (t) {
                            is ExecutionException -> t.cause ?: t
                            else -> t
                        }
                        lastError = cause
                        log("DNS doh://${endpoint.host} failed at stage=$stage: ${errorSummary(cause)}")
                        markFailure(key)
                        // A failed DoH attempt must not keep DoH ahead of the
                        // standard port-53 resolvers on subsequent lookups.
                        dohPreferredUntil = 0L
                    } finally {
                        duplex?.let { runCatching { it.close() } }
                    }
                }
            }
        }
        val qname = parseQuestion(query)?.name ?: "?"
        val last = lastError
        if (last != null) {
            log("DNS query for $qname failed on all resolvers: ${errorSummary(last)}")
        } else {
            log("DNS query for $qname failed: no resolver attempt completed within ${total} ms")
        }
        if (closed.get()) return null
        return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
    }

    private data class UdpProbeResult(
        val resolver: String,
        val ok: Boolean,
        val latencyMs: Long,
        val result: String,
        val detail: String
    )

    private fun adaptiveUdpTimeoutMs(budgetMs: Long): Int {
        val rtt = slowDnsRttMs.coerceAtLeast(0L)
        // SlowDNS itself adds the bridge RTT to every query. Give a candidate
        // roughly three round trips plus process/WS overhead, with a floor high
        // enough for a healthy SlowDNS path and a ceiling low enough that a
        // dead resolver cannot consume the whole DNS budget.
        val base = if (rtt > 0L) rtt * 3L + 500L else 1_800L
        return base.coerceIn(1_200L, 2_500L)
            .coerceAtMost(budgetMs.coerceAtLeast(800L))
            .toInt()
    }

    /** RTT-based per-candidate timeout for SlowDNS inner UDP DNS selection. */
    private fun innerUdpTimeoutMs(budgetMs: Long): Int {
        val rtt = slowDnsRttMs.coerceAtLeast(0L)
        val base = if (rtt > 0L) rtt * 4L + 1_500L else 2_500L
        return base.coerceIn(2_500L, 6_000L)
            .coerceAtMost(budgetMs.coerceAtLeast(800L))
            .toInt()
    }

    /** RTT-based per-candidate timeout for SlowDNS inner TCP DNS/53 selection. */
    private fun innerTcpTimeoutMs(budgetMs: Long): Int {
        if (cellularHc) return budgetMs.coerceIn(1L, 8_000L).toInt()
        val rtt = slowDnsRttMs.coerceAtLeast(0L)
        val base = if (rtt > 0L) rtt * 3L + 4_000L else 4_500L
        return base.coerceIn(4_500L, 8_000L)
            .coerceAtMost(budgetMs.coerceAtLeast(800L))
            .toInt()
    }

    private fun sha16(text: String): String = try {
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(24)
    } catch (_: Throwable) {
        Integer.toHexString(text.hashCode())
    }

    private fun innerPrefs() = try {
        context?.applicationContext?.getSharedPreferences(INNER_DNS_PREFS, Context.MODE_PRIVATE)
    } catch (_: Throwable) {
        null
    }

    /**
     * Load the last winning inner DNS resolver + protocol for this exact
     * profile/server scope and underlying-network fingerprint. The record is
     * persisted in SharedPreferences across app/service restarts and only
     * skipped on a real scope/network change, expiry, malformed record, or a
     * failed live validation query.
     */
    private fun loadInnerSelection(scope: String, network: String): InnerSelection? {
        val prefs = innerPrefs() ?: run {
            log("DNS inner fast cache miss (prefs-unavailable)")
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_FAST_CACHE_MISS",
                "reason=prefs-unavailable scope=${sha16(scope).take(8)} network=${sha16(network).take(8)}"
            )
            return null
        }
        val scopeHash = sha16(scope)
        val networkHash = sha16(network)
        val recordKey = "sel_${sha16("$scope|$network")}"
        val now = System.currentTimeMillis()

        fun hitLog(sel: InnerSelection, kind: String, detail: String, rawAgeMs: Long) {
            val age = (now - sel.savedAt).coerceAtLeast(0L)
            log(
                "DNS inner fast cache hit: ${sel.protocol} ${sel.resolver} " +
                    "($kind, age ${age / 1000L}s) for scope=$scopeHash network=$networkHash"
            )
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_FAST_CACHE_HIT",
                "resolver=${sel.resolver} protocol=${sel.protocol} ageMs=$age " +
                    "maxAgeMs=$INNER_CACHE_MAX_AGE_MS scope=${scopeHash.take(8)} " +
                    "network=${networkHash.take(8)} kind=$kind" +
                    if (detail.isBlank()) "" else " detail=$detail"
            )
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_FAST_CACHE_VALIDATE",
                "resolver=${sel.resolver} protocol=${sel.protocol} " +
                    "savedAgeMs=${rawAgeMs.coerceAtLeast(0L)} maxAgeMs=$INNER_CACHE_MAX_AGE_MS " +
                    "kind=$kind"
            )
        }

        fun parseExact(raw: String): InnerSelection? {
            val parts = raw.split('|')
            if (parts.size != 6 || parts[0] != "v1") return null
            val resolver = parts[1]
            val protocol = parts[2]
            val savedAt = parts[3].toLongOrNull() ?: 0L
            val savedScopeHash = parts[4]
            val savedNetworkHash = parts[5]
            if (savedScopeHash != scopeHash || savedNetworkHash != networkHash) return null
            if (protocol != "UDP" && protocol != "TCP") return null
            if (!isTunnelRoutableResolver(resolver)) return null
            if (savedAt <= 0L) return null
            val age = now - savedAt
            if (age < 0L || age > INNER_CACHE_MAX_AGE_MS) return null
            return InnerSelection(resolver, protocol, savedAt)
        }

        fun parseScopeLast(raw: String): InnerSelection? {
            val parts = raw.split('|')
            if (parts.size != 4 || parts[0] != "v1") return null
            val resolver = parts[1]
            val protocol = parts[2]
            val savedAt = parts[3].toLongOrNull() ?: 0L
            if (protocol != "UDP" && protocol != "TCP") return null
            if (!isTunnelRoutableResolver(resolver)) return null
            if (savedAt <= 0L) return null
            val age = now - savedAt
            if (age < 0L || age > INNER_CACHE_MAX_AGE_MS) return null
            return InnerSelection(resolver, protocol, savedAt)
        }

        var missReason = "not-saved"
        var missDetail = ""
        val raw = runCatching { prefs.getString(recordKey, null) }.getOrNull()
        if (raw != null) {
            val exact = parseExact(raw)
            if (exact != null) {
                hitLog(exact, "exact-network", "", now - exact.savedAt)
                return exact
            }
            missReason = "invalid-exact-record"
            missDetail = "recordKey=$recordKey"
        } else {
            val lastNetwork = runCatching { prefs.getString("lastnet_$scopeHash", null) }.getOrNull()
            if (lastNetwork != null && lastNetwork != networkHash) {
                missReason = "network-fingerprint-mismatch"
                missDetail = "savedNetwork=${lastNetwork.take(8)} currentNetwork=${networkHash.take(8)}"
            }
        }

        // Profile-level fallback: if the stable fingerprint is uncertain or
        // changed (reconnect/carrier metadata update), reuse the last winner
        // saved for this exact profile scope and validate it with one real
        // query. A failed validation falls through to full discovery.
        val lastRaw = runCatching { prefs.getString("lastsel_$scopeHash", null) }.getOrNull()
        if (lastRaw != null) {
            val fallback = parseScopeLast(lastRaw)
            if (fallback != null) {
                val detail = "$missReason; reusing profile-level saved winner"
                hitLog(fallback, "profile-fallback", detail, now - fallback.savedAt)
                return fallback
            }
            if (missReason == "not-saved") missReason = "invalid-profile-selection"
        }
        val suffix = if (missDetail.isBlank()) "" else " — $missDetail"
        log("DNS inner fast cache miss ($missReason)$suffix")
        com.bdallnet.vpn.data.DiagnosticLog.stage(
            "DNS_FAST_CACHE_MISS",
            "reason=$missReason scope=${scopeHash.take(8)} " +
                "network=${networkHash.take(8)}" +
                if (missDetail.isBlank()) "" else " detail=$missDetail"
        )
        return null
    }

    private fun persistInnerSelection(scope: String, network: String, resolver: String, protocol: String) {
        val now = System.currentTimeMillis()
        val scopeHash = sha16(scope)
        val networkHash = sha16(network)
        val recordKey = "sel_${sha16("$scope|$network")}"
        val prefs = innerPrefs()
        if (prefs != null) {
            runCatching {
                prefs.edit()
                    .putString(
                        recordKey,
                        "v1|$resolver|$protocol|$now|$scopeHash|$networkHash"
                    )
                    .putString("lastnet_$scopeHash", networkHash)
                    .putString("lastsel_$scopeHash", "v1|$resolver|$protocol|$now")
                    .apply()
            }
        }
        val cacheKey = "$scope|$network"
        INNER_SELECTION_CACHE[cacheKey] = InnerSelection(resolver, protocol, now)
        com.bdallnet.vpn.data.DiagnosticLog.stage(
            "DNS_FAST_CACHE_SAVED",
            "resolver=$resolver protocol=$protocol scope=${scopeHash.take(8)} " +
                "network=${networkHash.take(8)} maxAgeMs=$INNER_CACHE_MAX_AGE_MS"
        )
    }

    private fun invalidateInnerSelection(scope: String, network: String, resolver: String, protocol: String, reason: String) {
        val cacheKey = "$scope|$network"
        INNER_SELECTION_CACHE.remove(cacheKey)
        val recordKey = "sel_${sha16("$scope|$network")}"
        val scopeHash = sha16(scope)
        val lastKey = "lastsel_$scopeHash"
        innerPrefs()?.let { prefs ->
            runCatching {
                val editor = prefs.edit().remove(recordKey)
                val last = prefs.getString(lastKey, null)
                if (last != null && last.contains("|$resolver|$protocol|")) {
                    editor.remove(lastKey)
                }
                editor.apply()
            }
        }
        log("DNS inner cached path $protocol $resolver failed ($reason); next=full-discovery")
        com.bdallnet.vpn.data.DiagnosticLog.stage(
            "DNS_FAST_CACHE_FAILED",
            "resolver=$resolver protocol=$protocol reason=$reason next=full-discovery"
        )
    }

    private fun probeResultLabel(t: Throwable?): String {
        if (t == null) return "ok"
        val message = (t.message ?: "").lowercase(Locale.ROOT)
        return if (message.contains("timeout") || message.contains("timed out")) "timeout" else "error"
    }

    private fun resolverCandidates(): List<String> {
        val result = ArrayList<String>(UDP_DNS_RESOLVERS.size + 1)
        for (raw in serverResolver.orEmpty().split(',')) {
            val extra = normalizeResolverCandidate(raw) ?: continue
            if (extra !in UDP_DNS_RESOLVERS && extra !in result && isTunnelRoutableResolver(extra)) result += extra
        }
        for (resolver in UDP_DNS_RESOLVERS) {
            if (resolver !in result) result += resolver
        }
        return result
    }

    /**
     * Fewer, better-ordered discovery candidates: cached winner was already
     * tried first; at discovery time 1.1.1.1 leads, an explicitly configured
     * server resolver is kept next, then the remaining public resolvers.
     */
    private fun orderedDiscoveryCandidates(): List<String> {
        val result = ArrayList<String>(DISCOVERY_MAX_CANDIDATES)
        fun add(resolver: String?) {
            val clean = normalizeResolverCandidate(resolver) ?: return
            if (!isTunnelRoutableResolver(clean)) return
            if (clean !in result && result.size < DISCOVERY_MAX_CANDIDATES) result += clean
        }
        add("1.1.1.1")
        serverResolver.orEmpty().split(',').forEach { add(it) }
        for (resolver in UDP_DNS_RESOLVERS) add(resolver)
        return result
    }

    private fun normalizeResolverCandidate(raw: String?): String? {
        var value = raw?.trim().orEmpty()
        if (value.isEmpty() || value.equals("auto", ignoreCase = true)) return null
        value = value.substringAfter("://", value)
        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close > 1) value = value.substring(1, close)
        } else {
            val firstColon = value.indexOf(':')
            val lastColon = value.lastIndexOf(':')
            if (firstColon > 0 && firstColon == lastColon) value = value.substring(0, firstColon)
        }
        val host = value.trim()
        if (host.isEmpty()) return null
        val ipv4 = host.split('.')
        if (ipv4.size == 4 && ipv4.all { part ->
                part.isNotEmpty() && part.length <= 3 &&
                    part.toIntOrNull()?.let { it in 0..255 } == true
            }
        ) return host
        if (host.contains(':') && host.all { it.isDigit() || it in "abcdefABCDEF:" }) return host
        return null
    }

    private fun udpReprobeCandidates(cacheKey: String): List<String> = resolverCandidates()

    /**
     * SlowDNS+Xray tunnel DNS.
     *
     * 1. Use a selected plain-UDP resolver when it answers.
     * 2. Otherwise probe plain-UDP candidates with a wide stagger (never all
     *    six at once through the small SlowDNS tunnel), up to two rounds.
     * 3. If UDP remains dead, select the first working plain-TCP DNS/53
     *    resolver through the same tunnel and use it for app DNS. A single
     *    background worker periodically retries UDP and switches back on the
     *    first working candidate.
     * DoH is never used in this mode.
     */
    private fun resolveUdp(
        query: ByteArray,
        totalMs: Long,
        prebuiltKey: String? = null,
        addressProbe: Boolean = false
    ): ByteArray? {
        if (!slowDnsUdpMode) return resolveUdpLocked(query, totalMs, prebuiltKey)
        val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(totalMs)
        fun left() = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime())
        fun take(lock: java.util.concurrent.locks.Lock): Boolean {
            return try { lock.tryLock(left().coerceAtLeast(0), TimeUnit.MILLISECONDS) }
            catch (_: InterruptedException) { Thread.currentThread().interrupt(); false }
        }
        if (closed.get()) return null
        val exhausted = HashSet<String>()
        skipTcpOnce?.let { exhausted += it; skipTcpOnce = null }
        if (activeUdpResolver != null || activeTcpResolver != null) {
            val acquired = try {
                slowDnsFastQueryPermits.tryAcquire(250L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (acquired) {
                val read = slowDnsResolveLock.readLock()
                if (!take(read)) { slowDnsFastQueryPermits.release(); return null }
                try {
                    if (closed.get() || left() < 300) return null
                    if (activeUdpResolver != null || activeTcpResolver != null) {
                        val response = resolveUdpLocked(
                            query,
                            left(),
                            prebuiltKey,
                            selectedOnly = true, addressProbe = addressProbe, tcpExcluded = exhausted
                        )
                        if (response != null) return response
                    }
                } finally {
                    read.unlock()
                    slowDnsFastQueryPermits.release()
                }
            }
            if (closed.get()) return null
        }
        val write = slowDnsResolveLock.writeLock()
        if (!take(write)) return null
        try {
            if (closed.get() || left() < 300) return null
            return resolveUdpLocked(query, left(), prebuiltKey, selectedOnly = false,
                addressProbe = addressProbe, tcpExcluded = exhausted)
        } finally {
            write.unlock()
        }
    }

    private fun resolveUdpLocked(
        query: ByteArray,
        totalMs: Long,
        prebuiltKey: String? = null,
        selectedOnly: Boolean = false,
        addressProbe: Boolean = false,
        cacheOnly: Boolean = false,
        tcpExcluded: MutableSet<String> = HashSet()
    ): ByteArray? {
        // keep UDP and TCP exclusion separate: a resolver that ignores UDP may
        // still answer plain TCP DNS/53 through the same tunnel.
        val udp = udpQuery
        if (udp == null) {
            log("DNS UDP/TCP: no tunnel transport available in SlowDNS mode")
            return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
        }
        if (closed.get()) return null
        val network = smartDns?.currentFingerprint() ?: "default"
        if (lastUdpFingerprint != null && lastUdpFingerprint != network) {
            activeUdpResolver = null
            activeTcpResolver = null
            activeSelectionFromCache = false
            udpFailureStreak.set(0)
            lastUdpReprobeAt = 0L
            // A Wi-Fi -> mobile-data handoff must not reuse the previous
            // network's cached DNS answers or failure/cooldown state.
            cache.clear()
            failedUntil.clear()
            lastWorking = null
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_NETWORK_CACHE_RESET",
                "reason=udp-network-fingerprint-changed note=cache+selection+cooldown-cleared"
            )
        }
        lastUdpFingerprint = network
        val cacheKey = "$cacheScope|$network"
        val startedAll = System.currentTimeMillis()
        val deadline = startedAll + if (cellularHc) totalMs else totalMs.coerceAtLeast(1_500L)
        val udpExcluded = HashSet<String>()
        var lastReason = "no response"
        // A cached winner must be validated, but validating it used to be
        // allowed to spend the caller's ENTIRE budget (one SocketTimeout on the
        // cached resolver), which left the following parallel discovery with
        // nothing: "DNS_FAST_CACHE_FAILED ... next=full-discovery" was
        // immediately followed by "DNS_RACE_ALL_FAILED ... elapsedMs=2" while
        // every other candidate was still untried. Reserve a real share of the
        // budget for the race whenever the winner came from cache.
        val cachedValidationCapMs =
            com.bdallnet.vpn.core.DnsRacePolicy.cachedValidationCapMs(totalMs)

        if (activeUdpResolver == null && activeTcpResolver == null && tcpExcluded.isEmpty()) {
            val mem = INNER_SELECTION_CACHE[cacheKey]
            if (mem != null) {
                if (mem.protocol == "TCP") activeTcpResolver = mem.resolver
                else activeUdpResolver = mem.resolver
                activeSelectionFromCache = true
                val age = (System.currentTimeMillis() - mem.savedAt).coerceAtLeast(0L)
                log(
                    "DNS inner fast cache hit: ${mem.protocol} ${mem.resolver} (memory, age ${age / 1000L}s) " +
                        "for scope=${sha16(cacheScope).take(8)} network=${sha16(network).take(8)}"
                )
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_FAST_CACHE_HIT",
                    "resolver=${mem.resolver} protocol=${mem.protocol} ageMs=$age " +
                        "maxAgeMs=$INNER_CACHE_MAX_AGE_MS scope=${sha16(cacheScope).take(8)} " +
                        "network=${sha16(network).take(8)} source=memory"
                )
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_FAST_CACHE_VALIDATE",
                    "resolver=${mem.resolver} protocol=${mem.protocol} " +
                        "savedAgeMs=$age maxAgeMs=$INNER_CACHE_MAX_AGE_MS source=memory"
                )
            } else {
                val persisted = loadInnerSelection(cacheScope, network)
                if (persisted != null) {
                    if (persisted.protocol == "TCP") activeTcpResolver = persisted.resolver
                    else activeUdpResolver = persisted.resolver
                    activeSelectionFromCache = true
                    com.bdallnet.vpn.data.DiagnosticLog.stage(
                        "DNS_FAST_CACHE_VALIDATE",
                        "resolver=${persisted.resolver} protocol=${persisted.protocol} " +
                            "savedAgeMs=${System.currentTimeMillis() - persisted.savedAt} " +
                            "maxAgeMs=$INNER_CACHE_MAX_AGE_MS"
                    )
                    log(
                        "DNS inner fast cache: validating cached ${persisted.protocol} " +
                            "${persisted.resolver} with one real query"
                    )
                }
            }
        }

        // Fast path: cached memory/persisted winner validated by one real query.
        activeTcpResolver?.let { resolver ->
            val remaining = (deadline - System.currentTimeMillis()).toInt()
            if (remaining >= 300) {
                // Preserve the same discovery reserve for a previously live
                // TCP selection as for a cached selection after an EOF.
                val budget = minOf(remaining, innerTcpTimeoutMs(remaining.toLong()), cachedValidationCapMs.toInt())
                val fromCache = activeSelectionFromCache
                val started = System.currentTimeMillis()
                val response = try {
                    queryTcpDns(resolver, query, budget) { tcpExcluded += resolver }
                } catch (t: Throwable) {
                    lastReason = errorSummary(t)
                    log("DNS tcp:$resolver:53 failed at stage=response: $lastReason")
                    null
                }
                val elapsed = System.currentTimeMillis() - started
                if (response != null && usableAnswer(query, response, addressProbe)) {
                    log(
                        "DNS tcp:$resolver:53 answered in $elapsed ms" +
                            if (fromCache) " (cached winner validated)" else ""
                    )
                    activeSelectionFromCache = false
                    lastSelectedResolver = resolver
                    lastSelectedProtocol = "TCP"
                    if (fromCache) {
                        persistInnerSelection(cacheScope, network, resolver, "TCP")
                        com.bdallnet.vpn.data.DiagnosticLog.stage(
                            "DNS_FAST_CACHE_VALIDATED",
                            "resolver=$resolver protocol=TCP latencyMs=$elapsed"
                        )
                    }
                    maybeScheduleUdpReprobe()
                    storeCache(query, response, prebuiltKey)
                    return response
                }
                if (response != null) {
                    val rcode = if (response.size >= 12) response[3].toInt() and 0x0F else -1
                    lastReason = "invalid TCP response rcode=$rcode size=${response.size}"
                    log("DNS tcp:$resolver:53 failed at stage=validation: $lastReason")
                }
                if (closed.get() || Thread.currentThread().isInterrupted) return null
                if (resolver in tcpExcluded) connections[resolver]?.retireIfIdle("failed TCP DNS retry")
                if (cacheOnly) {
                    if (resolver in tcpExcluded) invalidateInnerSelection(cacheScope, network, resolver, "TCP", lastReason)
                    return null
                }
                synchronized(udpSelectLock) {
                    if (activeTcpResolver != resolver) return null
                    activeTcpResolver = null
                    activeSelectionFromCache = false
                    invalidateInnerSelection(cacheScope, network, resolver, "TCP", lastReason)
                }
                // A short cache-validation timeout cannot rule out a slow SIM path.
                if (!cellularHc || !fromCache) tcpExcluded += resolver
            }
        }
        activeUdpResolver?.let { resolver ->
            val remaining = (deadline - System.currentTimeMillis()).toInt()
            if (remaining >= 300) {
                val attemptTimeout = if (activeSelectionFromCache) {
                    minOf(
                        remaining,
                        innerUdpTimeoutMs(remaining.toLong()),
                        cachedValidationCapMs.toInt()
                    )
                } else {
                    remaining
                }
                val fromCache = activeSelectionFromCache
                val started = System.currentTimeMillis()
                val response = try {
                    udp(resolver, 53, query, if (cellularHc) minOf(attemptTimeout, innerUdpTimeoutMs(totalMs)) else attemptTimeout)
                } catch (t: Throwable) {
                    lastReason = errorSummary(t)
                    log("DNS udp:$resolver:53 failed at stage=response: $lastReason")
                    null
                }
                val elapsed = System.currentTimeMillis() - started
                if (response != null && usableAnswer(query, response, addressProbe)) {
                    udpFailureStreak.set(0)
                    failedUntil.remove(resolver)
                    lastWorking = resolver
                    log(
                        "DNS udp:$resolver:53 answered in $elapsed ms" +
                            if (fromCache) " (cached winner validated)" else ""
                    )
                    activeSelectionFromCache = false
                    lastSelectedResolver = resolver
                    lastSelectedProtocol = "UDP"
                    if (fromCache) {
                        persistInnerSelection(cacheScope, network, resolver, "UDP")
                        com.bdallnet.vpn.data.DiagnosticLog.stage(
                            "DNS_FAST_CACHE_VALIDATED",
                            "resolver=$resolver protocol=UDP latencyMs=$elapsed"
                        )
                    }
                    storeCache(query, response, prebuiltKey)
                    return response
                }
                if (cacheOnly) return null
                if (response != null) {
                    val rcode = if (response.size >= 12) response[3].toInt() and 0x0F else -1
                    lastReason = "invalid response rcode=$rcode size=${response.size}"
                    log("DNS udp:$resolver:53 failed at stage=validation: $lastReason")
                }
                if (closed.get() || Thread.currentThread().isInterrupted) return null
                synchronized(udpSelectLock) {
                    if (activeUdpResolver != resolver) return null
                    activeUdpResolver = null
                    activeSelectionFromCache = false
                    invalidateInnerSelection(cacheScope, network, resolver, "UDP", lastReason)
                }
                udpExcluded += resolver
                udpFailureStreak.set(udpFailureStreak.get() + 1)
            }
        }

        // Fast parallel lookups only try the already-selected resolver. If it
        // failed, release the read lock and let the caller do full serialized
        // discovery under the write lock (prevents probe storms).
        if (selectedOnly || cacheOnly) return null

        // Cold connect / cached-path failure: race the few best candidates over
        // UDP and plain TCP DNS/53 in parallel (1.1.1.1 first). TCP starts after
        // a short RTT-based delay, first valid real answer wins, losers cancel.
        val discoveryCandidates = orderedDiscoveryCandidates()
            .filter { it !in udpExcluded || it !in tcpExcluded }
        if (discoveryCandidates.isNotEmpty() && !closed.get()) {
            val raceStartedAt = System.currentTimeMillis()
            // The caller's deadline can be almost spent by the cached-winner
            // validation that just failed (the diagnostic showed ~1 s left,
            // a `budget-exhausted` candidate at latencyMs=0 and
            // `DNS_RACE_ALL_FAILED results=1/7`). The race therefore gets its
            // own budget: at least one full probe plus the grace to collect
            // it, never more than the caller's total budget.
            val raceDeadline = if (cellularHc || tcpExcluded.isNotEmpty()) deadline else raceStartedAt + com.bdallnet.vpn.core.DnsRacePolicy.raceBudgetMs(
                raceStartedAt,
                deadline,
                totalMs
            )
            val raceBudget = (raceDeadline - raceStartedAt).coerceAtLeast(0L)
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_DISCOVERY_START",
                "candidates=${discoveryCandidates.joinToString(",")} maxConcurrent=2 " +
                    "udpTimeoutMs=${innerUdpTimeoutMs(raceBudget)} " +
                    "tcpTimeoutMs=${innerTcpTimeoutMs(raceBudget)} rttMs=$slowDnsRttMs " +
                    "budgetMs=$raceBudget callerRemainingMs=${(deadline - raceStartedAt).coerceAtLeast(0L)}"
            )
            val winner = raceDiscover(
                udp = udp,
                candidates = discoveryCandidates,
                query = query,
                deadline = raceDeadline,
                addressProbe = addressProbe,
                udpExcluded = udpExcluded,
                tcpExcluded = tcpExcluded,
                onFailure = { lastReason = it }
            )
            if (winner != null && winner.response != null) {
                val response = winner.response
                if (winner.protocol == "UDP") {
                    activeUdpResolver = winner.resolver
                    activeTcpResolver = null
                    udpFailureStreak.set(0)
                    failedUntil.remove(winner.resolver)
                    lastWorking = winner.resolver
                    log("DNS udp:${winner.resolver}:53 selected in ${winner.latencyMs} ms (race winner)")
                } else {
                    activeTcpResolver = winner.resolver
                    activeUdpResolver = null
                    log("DNS tcp:${winner.resolver}:53 selected in ${winner.latencyMs} ms (race winner)")
                    maybeScheduleUdpReprobe()
                }
                activeSelectionFromCache = false
                lastSelectedResolver = winner.resolver
                lastSelectedProtocol = winner.protocol
                persistInnerSelection(cacheScope, network, winner.resolver, winner.protocol)
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_SELECTED",
                    "resolver=${winner.resolver} protocol=${winner.protocol} " +
                        "latencyMs=${winner.latencyMs} " +
                        "elapsedMs=${System.currentTimeMillis() - startedAll} " +
                        "rttMs=$slowDnsRttMs"
                )
                storeCache(query, response, prebuiltKey)
                return response
            }
            // The race only returns a hard failure when every candidate really
            // answered with an error. A teardown (disconnect/reconnect) closes
            // this forwarder mid-race and used to be reported as "all race
            // candidates timed out", which then gated CONNECTED on a DNS
            // failure that never happened. Cancellation is not a DNS verdict.
            if (closed.get()) {
                log(
                    "DNS: discovery aborted (forwarder closed) for " +
                        (parseQuestion(query)?.name ?: "?")
                )
                return null
            }
        }

        val qname = parseQuestion(query)?.name ?: "?"
        log("DNS UDP/TCP query for $qname failed on all candidates: $lastReason")
        return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
    }

    // Only the connectivity probe requires a positive A answer. App lookups
    // must still receive legitimate NXDOMAIN, NODATA and non-A responses.
    private fun usableAnswer(query: ByteArray, response: ByteArray, addressProbe: Boolean) =
        if (addressProbe) validProbe(query, response) else isUsableUdpResponse(response, query)

    private fun validProbe(query: ByteArray, response: ByteArray) =
        isValidAnswer(response) && hasAddress(query, response)

    private fun hasAddress(query: ByteArray, response: ByteArray): Boolean {
        if (!isUsableUdpResponse(response, query, strict = true)) return false
        var offset = parseQuestion(response)?.questionEnd ?: return false
        repeat(u16(response, 6)) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 10 > response.size) return false
            val size = u16(response, offset + 8)
            if (offset + 10 + size > response.size) return false
            if (u16(response, offset) == 1 && u16(response, offset + 2) == 1 && size == 4) return true
            offset += 10 + size
        }
        return false
    }

    private fun isUsableUdpResponse(response: ByteArray, query: ByteArray, strict: Boolean = cellularHc): Boolean {
        if (response.size < 12) return false
        if ((response[2].toInt() and 0x80) == 0) return false
        if (response[0] != query[0] || response[1] != query[1]) return false
        if (strict) {
            if (response[2].toInt() and 2 != 0 || u16(response, 4) != 1) return false
            val q = parseQuestion(query) ?: return false
            val a = parseQuestion(response) ?: return false
            if (q.name != a.name || q.qtype != a.qtype || q.qclass != a.qclass) return false
        }
        val rcode = response[3].toInt() and 0x0F
        return rcode != 2 && rcode != 5
    }

    /**
     * Race the best inner-DNS candidates over plain UDP/53 and plain TCP/53
     * through the same tunnel. The caller's real query is sent by every
     * candidate, so the first valid answer is both proof of the resolver and
     * the actual answer (no second round trip). TCP starts after a short
     * RTT-based delay instead of waiting for multiple full UDP rounds; the
     * first valid answer wins and all losing/scheduled probes are cancelled.
     */
    private fun raceDiscover(
        udp: (String, Int, ByteArray, Int) -> ByteArray,
        candidates: List<String>,
        query: ByteArray,
        deadline: Long,
        addressProbe: Boolean,
        udpExcluded: Set<String>,
        tcpExcluded: Set<String>,
        onFailure: (String) -> Unit
    ): RaceOutcome? {
        val rtt = slowDnsRttMs.coerceAtLeast(0L)
        // [deadline] is the race's own deadline (it already includes the
        // minimum race budget, see resolveUdpLocked). The previous code
        // clamped this budget UP to 1.5 s while still bounding the probes and
        // the collector by the caller's near-expired deadline, so it logged a
        // generous timeout and then reported "budget-exhausted / all race
        // candidates timed out" after sending nothing.
        val budget = (deadline - System.currentTimeMillis()).coerceAtLeast(0L)
        val raceStart = System.currentTimeMillis()
        // A race with no time at all cannot send anything. This is a caller
        // teardown, not a resolver outage: report the real cause and do not
        // claim the candidates failed.
        if (budget < 500L) {
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_DISCOVERY_ABORTED",
                "reason=caller-budget-exhausted candidates=${candidates.joinToString(",")} " +
                    "budgetMs=$budget note=no-probe-sent"
            )
            onFailure("inner DNS discovery budget exhausted before a probe could be sent")
            return null
        }
        val udpTimeout = innerUdpTimeoutMs(budget)
        val tcpTimeout = innerTcpTimeoutMs(budget)
        // Start every candidate inside the race budget. The old RTT-based
        // starts put 9.9.9.9's TCP probe at ~6 s while the collector gave up
        // after ~1 s, so most candidates never ran at all. One stagger step
        // stays well under a healthy SlowDNS RTT and every probe still has a
        // full attempt window.
        val permittedStartWindow = (budget - com.bdallnet.vpn.core.DnsRacePolicy.MIN_RACE_ATTEMPT_MS)
            .coerceAtLeast(0L)
        val perCandidateSteps = (candidates.size - 1).coerceAtLeast(1)
        val udpStagger = (permittedStartWindow / perCandidateSteps).coerceIn(350L, 900L)
        val tcpStartDelay = if (cellularHc) 0L else (udpStagger * 2L).coerceIn(800L, 2_000L)
        val tcpStagger = (permittedStartWindow / perCandidateSteps).coerceIn(600L, 1_100L)
        val queue = java.util.concurrent.LinkedBlockingQueue<RaceOutcome>()
        val cancelled = AtomicBoolean(false)
        val failures = java.util.Collections.synchronizedList(ArrayList<String>())
        val started = System.currentTimeMillis()
        // Never flood the SlowDNS tunnel with every candidate at once: at
        // most two real probes are in flight regardless of candidate count.
        val activePermits = java.util.concurrent.Semaphore(2, true)
        val scheduler = java.util.concurrent.ScheduledThreadPoolExecutor(
            8,
            object : ThreadFactory {
                private val count = AtomicInteger(1)
                override fun newThread(r: Runnable): Thread =
                    Thread(r, "dns-race-sched-${count.getAndIncrement()}").apply { isDaemon = true }
            }
        ).apply { removeOnCancelPolicy = true }
        val executor = ThreadPoolExecutor(
            0,
            32,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            object : ThreadFactory {
                private val count = AtomicInteger(1)
                override fun newThread(r: Runnable): Thread =
                    Thread(r, "dns-race-${count.getAndIncrement()}").apply { isDaemon = true }
            }
        )
        var totalTasks = 0
        for (resolver in candidates) {
            if (resolver !in udpExcluded) totalTasks++
            if (resolver !in tcpExcluded) totalTasks++
        }
        if (totalTasks == 0) {
            onFailure("all candidates already excluded")
            return null
        }

        fun launch(resolver: String, protocol: String, delayMs: Long) {
            try {
                scheduler.schedule({
                    if (cancelled.get() || closed.get()) return@schedule
                    try {
                        executor.execute {
                            if (cancelled.get() || closed.get()) return@execute
                            val permitWait = com.bdallnet.vpn.core.DnsRacePolicy.permitWaitMs(
                                System.currentTimeMillis(),
                                deadline,
                                if (protocol == "UDP") udpTimeout.toLong() else tcpTimeout.toLong()
                            )
                            val acquired = try {
                                activePermits.tryAcquire(
                                    permitWait,
                                    TimeUnit.MILLISECONDS
                                )
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                false
                            }
                            if (!acquired) {
                                // A permit wait is local back-pressure, not a
                                // DNS verdict. Reporting it as a resolver
                                // failure used to end the whole race in a few
                                // ms and mark DNS dead while nothing had even
                                // been sent yet. Re-queue instead: the probe
                                // only reports a real error once it can talk to
                                // the resolver, or the caller's deadline ends
                                // the race.
                                if (cancelled.get() || closed.get()) return@execute
                                val now = System.currentTimeMillis()
                                if (com.bdallnet.vpn.core.DnsRacePolicy.shouldRetryPermit(now, deadline)) {
                                    launch(
                                        resolver,
                                        protocol,
                                        com.bdallnet.vpn.core.DnsRacePolicy.PERMIT_RETRY_MS
                                    )
                                }
                                return@execute
                            }
                            try {
                                if (cancelled.get() || closed.get()) return@execute
                                val began = System.currentTimeMillis()
                                val remaining = (deadline - began).coerceAtLeast(0L)
                                // Never report a resolver failure for a probe
                                // that was never sent: a probe that cannot get
                                // a real window waits for the race deadline
                                // instead of being logged "budget-exhausted".
                                if (remaining < 500) return@execute
                                val timeout = com.bdallnet.vpn.core.DnsRacePolicy.attemptTimeoutMs(
                                    remaining,
                                    if (protocol == "UDP") udpTimeout.toLong() else tcpTimeout.toLong()
                                ).coerceAtMost(remaining).toInt()
                                try {
                                    val response = if (protocol == "UDP") {
                                        udp(resolver, 53, query, timeout)
                                    } else {
                                        queryTcpDns(resolver, query, timeout)
                                    }
                                    val latency = System.currentTimeMillis() - began
                                    if (!cancelled.get() && usableAnswer(query, response, addressProbe)) {
                                        queue.offer(RaceOutcome(resolver, protocol, response, true, null, latency))
                                    } else {
                                        val rcode = if (response.size >= 12) response[3].toInt() and 0x0F else -1
                                        val why = if (cancelled.get()) "cancelled"
                                        else "invalid answer rcode=$rcode size=${response.size}"
                                        queue.offer(RaceOutcome(resolver, protocol, error = why, latencyMs = latency))
                                    }
                                } catch (t: Throwable) {
                                    val latency = System.currentTimeMillis() - began
                                    val why = if (cancelled.get()) "cancelled"
                                    else "${probeResultLabel(t)}: ${errorSummary(t)}"
                                    queue.offer(RaceOutcome(resolver, protocol, error = why, latencyMs = latency))
                                }
                            } finally {
                                activePermits.release()
                            }
                        }
                    } catch (t: Throwable) {
                        queue.offer(
                            RaceOutcome(
                                resolver, protocol,
                                error = "rejected: ${errorSummary(t)}"
                            )
                        )
                    }
                }, delayMs, TimeUnit.MILLISECONDS)
            } catch (t: Throwable) {
                queue.offer(
                    RaceOutcome(
                        resolver, protocol,
                        error = "schedule-failed: ${errorSummary(t)}"
                    )
                )
            }
        }

        try {
            candidates.forEachIndexed { index, resolver ->
                if (resolver !in udpExcluded) launch(resolver, "UDP", index * udpStagger)
                if (resolver !in tcpExcluded) {
                    launch(resolver, "TCP", tcpStartDelay + index * tcpStagger)
                }
            }
            val maxDelay = maxOf(
                (candidates.size - 1).coerceAtLeast(0) * udpStagger,
                tcpStartDelay + (candidates.size - 1).coerceAtLeast(0) * tcpStagger
            )
            // Every started probe has until the race deadline to answer; the
            // collector is never cut off earlier than that. The per-probe
            // timeout already bounds each attempt, so no extra cap is added.
            val collectDeadline = com.bdallnet.vpn.core.DnsRacePolicy.collectDeadlineMs(
                started,
                maxDelay,
                maxOf(udpTimeout, tcpTimeout).toLong()
            ).coerceAtMost(deadline.coerceAtLeast(started))
                .coerceAtLeast(started)
            var winner: RaceOutcome? = null
            var received = 0
            while (received < totalTasks && !closed.get()) {
                val now = System.currentTimeMillis()
                if (now >= collectDeadline) break
                val result = try {
                    queue.poll(minOf(collectDeadline - now, 250L), TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                } ?: continue
                received++
                if (result.ok) {
                    winner = result
                    break
                }
                val failure = "${result.protocol} ${result.resolver}=${result.error}"
                failures += failure
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_${result.protocol}_CANDIDATE",
                    "resolver=${result.resolver} protocol=${result.protocol} result=error " +
                        "latencyMs=${result.latencyMs} detail=${result.error}"
                )
                log(
                    "DNS race: ${result.protocol} ${result.resolver} failed in " +
                        "${result.latencyMs} ms: ${result.error}"
                )
            }
            if (winner != null) {
                cancelled.set(true)
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_${winner.protocol}_SELECTED",
                    "resolver=${winner.resolver} protocol=${winner.protocol} " +
                        "latencyMs=${winner.latencyMs} " +
                        "elapsedMs=${System.currentTimeMillis() - started} " +
                        "resultsBeforeWin=${received - 1}/$totalTasks"
                )
                log(
                    "DNS race: ${winner.protocol} ${winner.resolver} won in " +
                        "${winner.latencyMs} ms (${received}/$totalTasks results)"
                )
                return winner
            }
            cancelled.set(true)
            // A closed forwarder (disconnect/reconnect/network reset) or a
            // caller-side deadline ends a race with no verdict at all. Report
            // that honestly instead of claiming every resolver failed.
            if (closed.get()) {
                com.bdallnet.vpn.data.DiagnosticLog.stage(
                    "DNS_DISCOVERY_ABORTED",
                    "reason=forwarder-closed candidates=${candidates.joinToString(",")} " +
                        "elapsedMs=${System.currentTimeMillis() - started} results=$received/$totalTasks"
                )
                onFailure("inner DNS discovery cancelled (forwarder closed)")
                return null
            }
            val summary = failures.joinToString("; ")
            com.bdallnet.vpn.data.DiagnosticLog.stage(
                "DNS_RACE_ALL_FAILED",
                "candidates=${candidates.joinToString(",")} " +
                    "elapsedMs=${System.currentTimeMillis() - started} " +
                    "results=$received/$totalTasks failures=$summary"
            )
            onFailure(summary.ifBlank { "all race candidates timed out" })
            return null
        } finally {
            cancelled.set(true)
            scheduler.shutdownNow()
            executor.shutdownNow()
        }
    }

    private class OpeningTimeout(server: String, val drained: CompletableFuture<Unit>) :
        SocketTimeoutException("TCP DNS $server connect timed out")

    private fun recoverableTcpFailure(error: Throwable): Boolean =
        generateSequence(error) { it.cause }.take(6).any {
            it is EOFException || it is SocketTimeoutException || it is TimeoutException ||
                it is IOException && it.message == "SOCKS5: connection closed"
        }

    // Both exchanges share the original candidate budget. Reserve time for the
    // replacement stream and leave the other race permit available throughout.
    private fun queryTcpDns(
        server: String, query: ByteArray, timeoutMs: Int, onRecovery: () -> Unit = {}
    ): ByteArray {
        val budget = timeoutMs.coerceIn(1, 30_000)
        val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budget.toLong())
        val first = minOf((budget / 2).coerceAtLeast(1),
            com.bdallnet.vpn.core.DnsRacePolicy.MIN_RACE_ATTEMPT_MS.toInt())
        try {
            return exchangeTcpDns(server, query, first)
        } catch (e: Exception) {
            if (closed.get() || Thread.currentThread().isInterrupted || !recoverableTcpFailure(e)) throw e
            onRecovery()
            if (e is OpeningTimeout) {
                // A timed-out SOCKS open may still own admission. Never overlap
                // it with a retry. If it cannot drain in time, fall through.
                try {
                    e.drained.get(minOf(end - System.nanoTime(), 100_000_000L), TimeUnit.NANOSECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw IOException("DNS transaction cancelled", e)
                } catch (_: TimeoutException) { throw e }
            }
            val remaining = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime()).toInt()
            if (remaining < 1) throw e
            log("DNS tcp:$server:53 retrying once on a fresh stream after ${errorSummary(e)}")
            return exchangeTcpDns(server, query, minOf(first, remaining))
        }
    }

    private fun exchangeTcpDns(server: String, query: ByteArray, budget: Int): ByteArray {
        if (closed.get() || Thread.currentThread().isInterrupted) throw IOException("DNS transaction cancelled")
        val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budget.toLong())
        if (cellularHc) {
            // Carry the winning TCP stream into app forwarding. Each caller owns
            // only its rewritten transaction ID, never the shared reader or Xray.
            val conn = connection(server, budget)
            if (System.nanoTime() >= end || Thread.currentThread().isInterrupted) {
                conn.retireIfIdle("discovery ended before send")
                throw SocketTimeoutException("DNS request expired before send")
            }
            val sent = conn.send(query)
            try {
                return sent.future.get(end - System.nanoTime(), TimeUnit.NANOSECONDS)
            } catch (e: InterruptedException) {
                conn.cancel(sent.upstreamId)
                conn.retireIfIdle("cancelled DNS candidate")
                Thread.currentThread().interrupt()
                throw IOException("DNS transaction cancelled", e)
            } catch (e: TimeoutException) {
                // A transport timeout retires this generation. Other pending IDs
                // are woken only after close releases the slot; they can share
                // the replacement. Interrupting one caller still cancels only its ID.
                val failure = SocketTimeoutException("TCP DNS $server timed out")
                conn.close("TCP DNS timeout", failure)
                throw failure
            }
        }
        val duplex = openDuplexBounded(server, 53, budget)
        oneShotTcp.add(duplex)
        val result = CompletableFuture<ByteArray>()
        try {
            if (closed.get()) throw IOException("DNS forwarder is closed")
            tcpDnsPool.execute {
                try {
                    val out = duplex.output
                    val input = duplex.input
                    val framed = ByteArray(2 + query.size)
                    framed[0] = ((query.size shr 8) and 0xFF).toByte()
                    framed[1] = (query.size and 0xFF).toByte()
                    query.copyInto(framed, 2)
                    out.write(framed)
                    out.flush()
                    val hi = input.read()
                    val lo = input.read()
                    if (hi < 0 || lo < 0) throw EOFException("TCP DNS closed before length")
                    val len = (hi shl 8) or lo
                    if (len < 12 || len > 65535) throw IOException("invalid TCP DNS response length $len")
                    val response = ByteArray(len)
                    var off = 0
                    while (off < len) {
                        val n = input.read(response, off, len - off)
                        if (n < 0) throw EOFException("truncated TCP DNS response")
                        off += n
                    }
                    if (response[0] != query[0] || response[1] != query[1]) {
                        throw IOException("TCP DNS transaction id mismatch")
                    }
                    if ((response[2].toInt() and 0x80) == 0) {
                        throw IOException("TCP DNS non-response message")
                    }
                    result.complete(response)
                } catch (t: Throwable) {
                    result.completeExceptionally(t)
                }
            }
            return result.get(end - System.nanoTime(), TimeUnit.NANOSECONDS)
        } catch (t: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("DNS transaction cancelled", t)
        } catch (t: Throwable) {
            val cause = if (t is ExecutionException) t.cause ?: t else t
            throw IOException("TCP DNS ${server}:53 failed: ${errorSummary(cause)}", cause)
        } finally {
            duplex.close()
            oneShotTcp.remove(duplex)
        }
    }

    private fun maybeScheduleUdpReprobe() {
        // SlowDNS tunnels are high-latency and low-bandwidth: a background UDP
        // reprobe would overlap the active tunnel DNS flow and add load.
        if (slowDnsUdpMode) return
        val udp = udpQuery ?: return
        val now = System.currentTimeMillis()
        if (now - lastUdpReprobeAt < UDP_REPROBE_INTERVAL_MS) return
        if (!udpReprobeRunning.compareAndSet(false, true)) return
        lastUdpReprobeAt = now
        val network = smartDns?.currentFingerprint() ?: "default"
        try {
            udpReprobePool.execute {
                try {
                    if (closed.get() || activeTcpResolver == null) return@execute
                    val candidates = udpReprobeCandidates("$cacheScope|$network")
                    val probeQuery = buildQuery(UDP_PROBE_DOMAIN)
                    val perTimeout = adaptiveUdpTimeoutMs(UDP_REPROBE_INTERVAL_MS)
                    val started = System.currentTimeMillis()
                    val deadline = started + UDP_REPROBE_BUDGET_MS
                    for (resolver in candidates) {
                        if (closed.get() || activeTcpResolver == null) return@execute
                        val remaining = (deadline - System.currentTimeMillis()).toInt()
                        if (remaining < 400) break
                        val timeout = minOf(perTimeout, remaining)
                        val began = System.currentTimeMillis()
                        var result = "ok"
                        var detail = "ok"
                        var ok = false
                        var resp: ByteArray? = null
                        try {
                            resp = udp(resolver, 53, probeQuery, timeout)
                            if (isValidAnswer(resp)) ok = true else { result = "error"; detail = "invalid answer" }
                        } catch (t: Throwable) {
                            result = probeResultLabel(t)
                            detail = errorSummary(t)
                        }
                        val latency = System.currentTimeMillis() - began
                        com.bdallnet.vpn.data.DiagnosticLog.stage(
                            "DNS_UDP_CANDIDATE",
                            "resolver=$resolver round=reprobe result=$result latencyMs=$latency" +
                                if (ok) "" else " detail=$detail"
                        )
                        if (ok) {
                            val cacheKey = "$cacheScope|$network"
                            activeUdpResolver = resolver
                            activeTcpResolver = null
                            INNER_SELECTION_CACHE[cacheKey] = InnerSelection(
                                resolver, "UDP", System.currentTimeMillis()
                            )
                            lastSelectedResolver = resolver
                            lastSelectedProtocol = "UDP"
                            udpFailureStreak.set(0)
                            com.bdallnet.vpn.data.DiagnosticLog.stage(
                                "DNS_UDP_SELECTED",
                                "resolver=$resolver latencyMs=$latency round=reprobe"
                            )
                            log("DNS UDP: restored $resolver in $latency ms; switching back from TCP DNS")
                            return@execute
                        }
                    }
                    log("DNS UDP: background re-probe found no working resolver; keeping TCP DNS")
                } catch (t: Throwable) {
                    log("DNS UDP: background re-probe failed: ${errorSummary(t)}")
                } finally {
                    udpReprobeRunning.set(false)
                }
            }
        } catch (_: RejectedExecutionException) {
            udpReprobeRunning.set(false)
        }
    }

    private fun refreshSmartDnsNetwork() {
        val smart = smartDns ?: return
        // Called once per DNS query, from different forwarding threads.
        // Unsynchronised, two queries could both observe the "previous" state:
        // one saw the old fingerprint and reset the shared connection pool
        // while the other was still using it, and the resulting local "closed"
        // error was logged as a resolver failure. Serialise the transition.
        val transition = synchronized(smartNetworkLock) {
            val fingerprint = smart.currentFingerprint()
            if (fingerprint == lastNetworkFingerprint) return
            val previous = lastNetworkFingerprint
            lastNetworkFingerprint = fingerprint
            previous
        }
        if (transition == null) return
        // A Wi-Fi/mobile handoff changes which resolver is reachable and fast.
        // Drop the previous network's failure state and last-working choice so
        // the next query starts cleanly with the new network's selection.
        failedUntil.clear()
        lastWorking = null
        dohPreferredUntil = 0L
        cache.clear()
        // Resolver streams are bound to the underlying route selected when
        // they were opened. Reuse across a Wi-Fi/cellular handoff can leave
        // every query on a stale stream, so close them and reconnect.
        connections.values.toList().forEach { runCatching { it.close("underlying network changed") } }
        log("Smart Auto DNS: network changed — resetting tunnel DNS state and connections")
    }

    /**
     * Smart Auto DNS benchmarks traverse the live tunnel. Do not let those
     * measurements start while the initial handshake/DNS verification is still
     * proving a fragile SlowDNS bridge: wait until the session is connected.
     */
    fun allowSmartBenchmark() {
        // SlowDNS mode uses the dedicated UDP resolver selection instead of
        // TCP/DoH Smart Auto DNS benchmarking.
        if (slowDnsUdpMode) return
        if (smartDns == null) return
        smartBenchmarkAllowed = true
        maybeStartSmartBenchmark()
    }

    private fun maybeStartSmartBenchmark() {
        if (slowDnsUdpMode) return
        val smart = smartDns ?: return
        if (!smartBenchmarkAllowed) return
        if (!smart.needsBenchmark()) return
        val fingerprint = smart.currentFingerprint()
        val now = System.currentTimeMillis()
        if (fingerprint == lastBenchmarkFingerprint &&
            now - lastBenchmarkAt < BENCHMARK_RETRY_COOLDOWN_MS
        ) {
            return
        }
        if (!benchmarkRunning.compareAndSet(false, true)) return
        lastBenchmarkFingerprint = fingerprint
        lastBenchmarkAt = now
        com.bdallnet.vpn.data.DiagnosticLog.stage(
            "SMART_DNS_BENCHMARK",
            "started after tunnel verification"
        )
        try {
            pool.execute {
                try {
                    runSmartBenchmark(smart, fingerprint)
                } catch (t: Throwable) {
                    log("Smart Auto DNS: benchmark failed: ${t.message ?: t.javaClass.simpleName}")
                } finally {
                    benchmarkRunning.set(false)
                }
            }
        } catch (_: RejectedExecutionException) {
            benchmarkRunning.set(false)
        }
    }

    private fun runSmartBenchmark(smart: SmartDnsResolver, fingerprint: String) {
        if (closed.get()) return
        // Private/LAN resolver addresses from the underlying Wi-Fi/SIM network
        // are not reachable from the remote tunnel exit; benchmarking them over
        // the tunnel only wastes time and connect slots.
        val candidates = smart.candidates().filter { isTunnelRoutableResolver(it.address) }
        if (candidates.isEmpty()) {
            log("Smart Auto DNS: no resolver candidates available on this network")
            return
        }
        log(
            "Smart Auto DNS: benchmarking ${candidates.size} resolver(s) for this network " +
                "with real DNS queries through the tunnel"
        )
        val parallel = if (timeoutMs > 8_000L) 2 else minOf(4, candidates.size)
        val executor = Executors.newFixedThreadPool(parallel) { r ->
            Thread(r, "smart-dns-bench").apply { isDaemon = true }
        }
        val measurements = ArrayList<SmartDnsResolver.Measurement>(candidates.size)
        try {
            val tasks = candidates.map { candidate ->
                Callable<SmartDnsResolver.Measurement> {
                    if (closed.get()) {
                        SmartDnsResolver.Measurement(
                            candidate.address, candidate.group, 0, 0, 0L, "cancelled"
                        )
                    } else {
                        benchmarkCandidate(candidate)
                    }
                }
            }
            val futures = tasks.map { executor.submit(it) }
            for (future in futures) {
                if (closed.get()) break
                val result = runCatching {
                    future.get(benchmarkTaskTimeoutMs, TimeUnit.MILLISECONDS)
                }.getOrNull()
                if (result != null) {
                    measurements += result
                } else {
                    future.cancel(true)
                }
            }
        } finally {
            executor.shutdownNow()
        }
        if (closed.get() || Thread.currentThread().isInterrupted) return
        if (smart.currentFingerprint() != fingerprint) {
            log("Smart Auto DNS: network changed during benchmarking — discarding stale results")
            return
        }
        smart.recordBenchmark(fingerprint, measurements)
    }

    private fun benchmarkCandidate(candidate: SmartDnsResolver.Candidate): SmartDnsResolver.Measurement {
        val address = candidate.address
        var conn: ResolverConn? = null
        var successes = 0
        var attempts = 0
        val latencies = ArrayList<Long>()
        var lastDetail = "no response"
        val domainCount = BENCHMARK_DOMAINS.size
        try {
            for (domain in BENCHMARK_DOMAINS) {
                if (closed.get() || Thread.currentThread().isInterrupted) break
                attempts++
                if (conn == null || conn.isClosed()) {
                    try {
                        conn = ResolverConn(address, benchmarkConnectTimeoutMs)
                        conn.start()
                    } catch (t: Throwable) {
                        conn = null
                        lastDetail = "connect failed: ${t.message ?: t.javaClass.simpleName}"
                        // An unreachable resolver cannot answer any query; do not
                        // spend another full connect timeout on the second domain.
                        break
                    }
                }
                try {
                    val query = buildQuery(domain)
                    val started = System.nanoTime()
                    val sent = conn.send(query)
                    val response = sent.future.get(benchmarkQueryTimeoutMs, TimeUnit.MILLISECONDS)
                    val elapsedMs = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
                    if (isValidAnswer(response)) {
                        successes++
                        latencies += elapsedMs
                        lastDetail = "ok in $elapsedMs ms"
                    } else {
                        val rcode = response.getOrNull(3)?.toInt()?.and(0x0F) ?: -1
                        lastDetail = "rcode $rcode, answers ${if (response.size >= 12) u16(response, 6) else 0}"
                    }
                } catch (t: Throwable) {
                    lastDetail = when (t) {
                        is TimeoutException -> "query timeout"
                        is ExecutionException -> t.cause?.message ?: "query failed"
                        else -> t.message ?: t.javaClass.simpleName
                    }
                    runCatching { conn?.close() }
                    conn = null
                }
            }
        } finally {
            runCatching { conn?.close() }
        }
        // A connect failure stops the loop after the first attempt; count the
        // remaining planned probes as failed attempts so reliability reflects
        // the whole measurement instead of a single aborted try.
        if (attempts < domainCount && successes == 0) attempts = domainCount
        val median = if (latencies.isEmpty()) {
            0L
        } else {
            val sorted = latencies.sorted()
            if (sorted.size % 2 == 1) {
                sorted[sorted.size / 2]
            } else {
                (sorted[sorted.size / 2 - 1] + sorted[sorted.size / 2]) / 2L
            }
        }
        log(
            "Smart Auto DNS: ${candidate.address} [${candidate.group}] " +
                "$successes/$attempts OK, median $median ms" +
                if (successes == 0) " ($lastDetail)" else ""
        )
        return SmartDnsResolver.Measurement(
            address = candidate.address,
            group = candidate.group,
            successes = successes,
            attempts = attempts,
            medianMs = median,
            detail = lastDetail
        )
    }

    private fun buildQuery(domain: String): ByteArray {
        val labels = domain.trim('.').split('.').filter { it.isNotEmpty() }
        var questionLen = 1 // root label
        for (label in labels) questionLen += 1 + label.length
        val out = ByteArray(12 + questionLen + 4)
        val id = Random.nextInt(0, 0x10000)
        out[0] = ((id shr 8) and 0xFF).toByte()
        out[1] = (id and 0xFF).toByte()
        out[2] = 0x01 // standard query, recursion desired
        out[3] = 0x00
        out[5] = 1 // QDCOUNT = 1
        var off = 12
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out[off++] = bytes.size.toByte()
            bytes.copyInto(out, off)
            off += bytes.size
        }
        out[off++] = 0
        out[off++] = 0; out[off++] = 1 // QTYPE A
        out[off++] = 0; out[off] = 1 // QCLASS IN
        return out
    }

    private fun isValidAnswer(response: ByteArray): Boolean {
        if (response.size < 12) return false
        if ((response[2].toInt() and 0x80) == 0) return false // QR must be set
        if ((response[3].toInt() and 0x0F) != 0) return false // NOERROR only
        return u16(response, 6) > 0 // at least one answer record
    }

    private fun connection(server: String, connectBudgetMs: Int): ResolverConn {
        connections[server]?.let { if (!it.isClosed()) return it }
        val lock = connectionLocks.computeIfAbsent(server) { Any() }
        synchronized(lock) {
            connections[server]?.let { if (!it.isClosed()) return it }
            if (closed.get()) throw IOException("DNS forwarder is closed")
            val created = ResolverConn(server, connectBudgetMs)
            if (closed.get()) {
                // close() may have run while the connect was in flight; do not
                // leak a connection created after the map was cleared.
                runCatching { created.close() }
                throw IOException("DNS forwarder is closed")
            }
            connections[server] = created
            if (closed.get()) {
                created.close("shutdown during DNS registration")
                throw IOException("DNS forwarder is closed")
            }
            if (!cellularHc) created.start()
            return created
        }
    }

    /** Exception class + message (and direct cause), preserving the original failure. */
    private fun errorSummary(t: Throwable): String {
        val root = (t as? ExecutionException)?.cause ?: t
        val cause = root.cause
        val base = "${root.javaClass.simpleName}: ${root.message ?: "(no message)"}"
        if (cause == null || cause === root) return base
        return "$base <- ${cause.javaClass.simpleName}: ${cause.message ?: "(no message)"}"
    }

    private fun markFailure(server: String) {
        failedUntil[server] = System.currentTimeMillis() + RESOLVER_FAILURE_COOLDOWN_MS
    }

    private fun storeCache(query: ByteArray, response: ByteArray, prebuiltKey: String? = null) {
        if ((u16(response, 2) and 0x0200) != 0) return // truncated
        val rcode = u16(response, 2) and 0x0F
        // Never cache transient server failures; NXDOMAIN/NODATA use short
        // negative caching below.
        if (rcode != 0 && rcode != 3) return
        val question = parseQuestion(query) ?: return
        val ttlSeconds = responseMinTtl(response, question.questionEnd)
        if (ttlSeconds <= 0) return
        val ttl = ttlSeconds.coerceIn(0L, 300L)
        val key = prebuiltKey ?: cacheKey(question)
        if (cache.size > 1024) {
            val now = System.currentTimeMillis()
            // ConcurrentHashMap iterators support remove(): prune expired
            // entries in place instead of allocating a key snapshot list.
            val iterator = cache.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.value.expiresAt <= now) iterator.remove()
            }
            if (cache.size > 1024) cache.clear()
        }
        cache[key] = CacheEntry(response.copyOf(), System.currentTimeMillis() + ttl * 1000L)
    }

    private fun cacheKey(q: Question): String =
        "${q.name.lowercase()}|${q.qtype}|${q.qclass}|${q.ednsTag}"

    /**
     * Equivalent to [parseQuestion] followed by [cacheKey], but builds the
     * lower-cased key directly with one StringBuilder and no Question/label
     * list allocation. Returns null exactly when [parseQuestion] would.
     */
    private fun cacheKeyFor(query: ByteArray): String? {
        if (query.size < 12) return null
        val qd = u16(query, 4)
        if (qd < 1) return null
        var off = 12
        val sb = StringBuilder(32)
        var first = true
        while (off < query.size) {
            val len = query[off].toInt() and 0xFF
            if (len == 0) {
                off += 1
                break
            }
            if (len > 63 || (len and 0xC0) != 0 || off + 1 + len > query.size) return null
            if (!first) sb.append('.')
            first = false
            val end = off + 1 + len
            var i = off + 1
            while (i < end) {
                val c = query[i].toInt() and 0xFF
                sb.append(
                    if (c in 65..90) (c + 32).toChar()
                    else if (c < 128) c.toChar()
                    else '\uFFFD'
                )
                i++
            }
            off = end
        }
        if (off + 4 > query.size) return null
        val qtype = u16(query, off)
        val qclass = u16(query, off + 2)
        val questionEnd = off + 4
        val tag = if (questionEnd < query.size && qd == 1) ednsTagOf(query, questionEnd) else 0
        sb.append('|').append(qtype).append('|').append(qclass).append('|').append(tag)
        return sb.toString()
    }

    /**
     * Key EDNS queries by their DNSSEC DO bit only. The trailing OPT record
     * (padding, UDP size, cookie) does not change the answer and must not
     * prevent cache hits between clients with different option padding.
     */
    private fun ednsTagOf(query: ByteArray, questionEnd: Int): Int {
        var off = questionEnd
        // Skip answer/authority/additional records after the question; only the
        // OPT RR in the additional section is relevant.
        val an = u16(query, 6)
        val ns = u16(query, 8)
        off = skipRecords(query, off, an)
        off = skipRecords(query, off, ns)
        if (off < 0) return 0
        val ar = u16(query, 10)
        for (i in 0 until ar) {
            val nameEnd = skipNameStatic(query, off)
            if (nameEnd < 0 || nameEnd + 10 > query.size) break
            val type = u16(query, nameEnd)
            val ttl = u32(query, nameEnd + 4)
            val rdlen = u16(query, nameEnd + 8)
            off = nameEnd + 10 + rdlen
            if (off > query.size) break
            if (type == 41) return (ttl and 0x8000L).toInt() or 1
        }
        return 0
    }

    private fun skipRecords(buf: ByteArray, start: Int, count: Int): Int {
        var off = start
        for (i in 0 until count) {
            val nameEnd = skipNameStatic(buf, off)
            if (nameEnd < 0 || nameEnd + 10 > buf.size) return -1
            val rdlen = u16(buf, nameEnd + 8)
            off = nameEnd + 10 + rdlen
            if (off > buf.size) return -1
        }
        return off
    }

    private fun parseQuestion(query: ByteArray): Question? {
        if (query.size < 12) return null
        val qd = u16(query, 4)
        if (qd < 1) return null
        var off = 12
        val sb = StringBuilder(32)
        var first = true
        while (off < query.size) {
            val len = query[off].toInt() and 0xFF
            if (len == 0) {
                off += 1
                break
            }
            if (len > 63 || (len and 0xC0) != 0 || off + 1 + len > query.size) return null
            if (!first) sb.append('.')
            first = false
            sb.append(String(query, off + 1, len, Charsets.US_ASCII))
            off += 1 + len
        }
        if (off + 4 > query.size) return null
        val qtype = u16(query, off)
        val qclass = u16(query, off + 2)
        val questionEnd = off + 4
        val tag = if (questionEnd < query.size && qd == 1) ednsTagOf(query, questionEnd) else 0
        return Question(sb.toString(), qtype, qclass, questionEnd, tag)
    }

    /** Minimum TTL across answer records; short negative caching otherwise. */
    private fun responseMinTtl(response: ByteArray, questionEnd: Int): Long {
        if (response.size < 12) return 10
        val rcode = u16(response, 2) and 0x0F
        val ancount = u16(response, 6)
        if (rcode != 0 || ancount == 0) return 15
        // (NXDOMAIN or empty NOERROR: short negative cache)
        var off = questionEnd
        var minTtl = 300L
        var seen = 0
        for (i in 0 until ancount) {
            off = skipName(response, off)
            if (off < 0 || off + 10 > response.size) break
            val ttl = u32(response, off + 4)
            val rdlen = u16(response, off + 8)
            off += 10
            if (off + rdlen > response.size) break
            off += rdlen
            if (ttl in 0..86400) minTtl = minOf(minTtl, ttl)
            seen++
        }
        return if (seen > 0) minTtl else 15
    }

    private fun skipName(buf: ByteArray, start: Int): Int {
        var off = start
        var end = -1
        var steps = 0
        while (off < buf.size && steps++ < 128) {
            val len = buf[off].toInt() and 0xFF
            if (len == 0) return if (end >= 0) end else off + 1
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= buf.size) return -1
                return if (end >= 0) end else off + 2
            }
            if ((len and 0xC0) != 0) return -1
            off += 1 + len
            if (off > buf.size) return -1
        }
        return -1
    }

    /** True once an inner SlowDNS+VLESS resolver has been selected. */
    fun hasActiveInnerResolver(): Boolean =
        activeUdpResolver != null || activeTcpResolver != null

    /** Best-known/last-known inner resolver for UI/log state, never a guess. */
    fun currentSelectionSummary(): String {
        activeTcpResolver?.let { return "TCP $it" }
        activeUdpResolver?.let { return "UDP $it" }
        if (lastSelectedResolver.isNotBlank()) {
            return "${lastSelectedProtocol.ifBlank { "?" }} $lastSelectedResolver (last)"
        }
        return "none yet"
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { SlowDnsProbe.removeNetworkListener(networkChangeListener) }
        pool.shutdownNow()
        exchangePool.shutdownNow()
        connectPool.shutdownNow()
        tcpDnsPool.shutdownNow()
        oneShotTcp.forEach { it.close() }
        udpReprobePool.shutdownNow()
        activeUdpResolver = null
        activeTcpResolver = null
        val snapshot = connections.values.toList()
        connections.clear()
        snapshot.forEach { runCatching { it.close("forwarder shutdown") } }
        val flights = inFlight.values.toList()
        inFlight.clear()
        val closedError = IOException("DNS forwarder is closed")
        flights.forEach { it.future.completeExceptionally(closedError) }
        cache.clear()
        failedUntil.clear()
        lastWorking = null
        dohPreferredUntil = 0L
        benchmarkRunning.set(false)
    }

    private fun isTunnelRoutableResolver(address: String): Boolean {
        val value = address.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
        if (value.isEmpty()) return false
        if (value == "localhost" || value.endsWith(".localhost") ||
            value.endsWith(".local") || value.endsWith(".lan")
        ) return false
        if (!value.contains('.') && !value.contains(':')) return false
        if (value.contains(':')) {
            if (value == "::" || value == "::1" || value == "0:0:0:0:0:0:0:1") return false
            val mapped = value.substringAfter("::ffff:", "")
            if (mapped.isNotEmpty() && mapped.contains('.')) return isTunnelRoutableResolver(mapped)
            val first = value.substringBefore(':').padStart(4, '0').take(4)
            val b0 = first.substring(0, 2).toIntOrNull(16) ?: return true
            val b1 = first.substring(2, 4).toIntOrNull(16) ?: return true
            if ((b0 and 0xFE) == 0xFC) return false // unique local fc00::/7
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return false // link-local fe80::/10
            if (b0 == 0xFF) return false // multicast
            return true
        }
        val parts = value.split('.')
        if (parts.size != 4) return true // hostname: resolved by the tunnel exit
        val nums = parts.map { it.toIntOrNull() ?: return true }
        if (nums.any { it !in 0..255 }) return true
        val a = nums[0]
        val b = nums[1]
        if (a == 0 || a == 10 || a == 127) return false
        if (a == 169 && b == 254) return false
        if (a == 172 && b in 16..31) return false
        if (a == 192 && b == 168) return false
        if (a == 100 && b in 64..127) return false // carrier-grade NAT
        if (a >= 224) return false
        return true
    }

    companion object {
        private const val RESOLVER_FAILURE_COOLDOWN_MS = 30_000L
        private const val DOH_PREFERENCE_MS = 10 * 60_000L
        private const val MAX_TCP_ATTEMPTS = 3
        private const val BENCHMARK_RETRY_COOLDOWN_MS = 60_000L
        private val BENCHMARK_DOMAINS = listOf("example.com", "www.google.com")
        private val FALLBACK_RESOLVERS = listOf("1.1.1.1", "9.9.9.9", "8.8.8.8")
        private const val UDP_PROBE_DOMAIN = "connectivitycheck.gstatic.com"
        private const val UDP_PROBE_ROUNDS = 2
        private const val UDP_REPROBE_INTERVAL_MS = 30_000L
        private const val UDP_REPROBE_BUDGET_MS = 10_000L
        private const val INNER_CACHE_MAX_AGE_MS = 7L * 24L * 60L * 60L * 1000L
        private const val DISCOVERY_MAX_CANDIDATES = 4
        private const val INNER_DNS_PREFS = "bd_inner_dns_cache"
        private val UDP_DNS_RESOLVERS = listOf(
            "1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "149.112.112.112", "8.8.4.4"
        )
        /**
         * Winning inner DNS resolver + protocol (UDP/TCP) per profile scope and
         * network fingerprint. Also persisted to SharedPreferences so repeat
         * connects across service/app restarts validate the same winner first.
         */
        private val INNER_SELECTION_CACHE = ConcurrentHashMap<String, InnerSelection>()

        fun servfail(query: ByteArray, questionEnd: Int): ByteArray {
            if (query.size < 12) return query
            val end = minOf(maxOf(questionEnd, 12), query.size)
            val out = query.copyOfRange(0, end)
            out[2] = (out[2].toInt() or 0x80).toByte() // QR = 1
            out[3] = ((out[3].toInt() and 0xF0) or 0x80 or 0x02).toByte() // RA, SERVFAIL
            out[6] = 0; out[7] = 0
            out[8] = 0; out[9] = 0
            out[10] = 0; out[11] = 0
            return out
        }

        /** Mark an oversized UDP DNS answer truncated so the client retries over TCP. */
        fun truncateResponse(response: ByteArray, maxBytes: Int): ByteArray {
            if (response.size <= maxBytes) return response
            if (response.size < 12) return ByteArray(0)
            val qd = u16(response, 4)
            var off = 12
            for (i in 0 until qd) {
                val next = skipNameStatic(response, off)
                if (next < 0 || next + 4 > response.size) {
                    off = -1
                    break
                }
                off = next + 4
            }
            val end = if (off in 12..minOf(response.size, maxBytes)) off else 12
            val out = response.copyOfRange(0, end)
            out[2] = (out[2].toInt() or 0x02).toByte() // TC
            out[6] = 0; out[7] = 0
            out[8] = 0; out[9] = 0
            out[10] = 0; out[11] = 0
            return out
        }

        private fun skipNameStatic(buf: ByteArray, start: Int): Int {
            var off = start
            var end = -1
            var steps = 0
            while (off < buf.size && steps++ < 128) {
                val len = buf[off].toInt() and 0xFF
                if (len == 0) return if (end >= 0) end else off + 1
                if ((len and 0xC0) == 0xC0) {
                    if (off + 1 >= buf.size) return -1
                    return if (end >= 0) end else off + 2
                }
                if ((len and 0xC0) != 0) return -1
                off += 1 + len
                if (off > buf.size) return -1
            }
            return -1
        }

        private fun u16(p: ByteArray, off: Int): Int =
            ((p[off].toInt() and 0xFF) shl 8) or (p[off + 1].toInt() and 0xFF)

        private fun u32(p: ByteArray, off: Int): Long =
            ((p[off].toLong() and 0xFF) shl 24) or
                ((p[off + 1].toLong() and 0xFF) shl 16) or
                ((p[off + 2].toLong() and 0xFF) shl 8) or
                (p[off + 3].toLong() and 0xFF)
    }
}
