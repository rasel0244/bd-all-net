package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.core.SmartDnsResolver
import com.bdallnet.vpn.net.Duplex
import java.io.IOException
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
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
        }
) {
    /** Result of a real DNS lookup through the same tunnel resolver path. */
    data class ProbeResult(val ok: Boolean, val detail: String, val latencyMs: Long = 0L)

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
    private class InFlight(val future: CompletableFuture<ByteArray> = CompletableFuture())

    private inner class ResolverConn(val server: String, connectBudgetMs: Int) {
        val duplex: Duplex = openDuplexBounded(server, connectBudgetMs)
        private val outLock = Any()
        private val pending = ConcurrentHashMap<Int, Pending>()
        private val nextId = AtomicInteger(Random.nextInt(1, 0xFFFF))
        private val closed = java.util.concurrent.atomic.AtomicBoolean(false)
        private val reader = Thread({ readLoop() }, "dns-tcp-$server").apply {
            isDaemon = true
        }

        fun start() {
            reader.start()
        }

        fun isClosed(): Boolean = closed.get()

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
            pending[upstreamId] = Pending(clientId, future)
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
                }
            } catch (t: Throwable) {
                pending.remove(upstreamId)
                future.completeExceptionally(IOException("DNS write to $server failed: ${t.message}", t))
                close()
            }
            return SentQuery(upstreamId, future)
        }

        private fun readLoop() {
            try {
                val input = duplex.input
                while (!closed.get()) {
                    val hi = input.read()
                    if (hi < 0) break
                    val lo = input.read()
                    if (lo < 0) break
                    val len = (hi shl 8) or lo
                    if (len < 12 || len > 65535) throw IOException("invalid DNS-over-TCP length $len")
                    val response = ByteArray(len)
                    var off = 0
                    while (off < len) {
                        val n = input.read(response, off, len - off)
                        if (n < 0) throw IOException("truncated DNS-over-TCP response")
                        off += n
                    }
                    val upstreamId = u16(response, 0)
                    val p = pending.remove(upstreamId) ?: continue
                    response[0] = ((p.clientId shr 8) and 0xFF).toByte()
                    response[1] = (p.clientId and 0xFF).toByte()
                    p.future.complete(response)
                }
            } catch (_: Throwable) {
                // Connection closed/failed; pending queries are completed below.
            } finally {
                close()
            }
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            connections.remove(server, this)
            runCatching { duplex.close() }
            val failed = IOException("DNS resolver $server closed the connection")
            val snapshot = pending.values.toList()
            pending.clear()
            for (p in snapshot) p.future.completeExceptionally(failed)
            runCatching { reader.interrupt() }
        }
    }

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inFlight = ConcurrentHashMap<String, InFlight>()
    private val connections = ConcurrentHashMap<String, ResolverConn>()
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
    /** Once a tunneled DoH endpoint works, try it first for a while to avoid re-paying port-53 timeouts. */
    @Volatile private var dohPreferredUntil = 0L
    private val benchmarkRunning = AtomicBoolean(false)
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
        if (closed.get()) throw IOException("DNS forwarder is closed")
        val budget = connectBudgetMs.coerceAtLeast(1)
        val future = CompletableFuture<Duplex>()
        try {
            connectPool.execute {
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
        val deadline = System.nanoTime() + budget * 1_000_000L
        while (true) {
            if (closed.get()) {
                future.thenAccept { runCatching { it.close() } }
                throw IOException("DNS forwarder is closed")
            }
            val remainingNs = deadline - System.nanoTime()
            if (remainingNs <= 0L) {
                future.thenAccept { runCatching { it.close() } }
                throw IOException("DNS connect to $server timed out after $budget ms")
            }
            val sliceMs = (remainingNs / 1_000_000L).coerceIn(1L, 100L)
            try {
                val duplex = future.get(sliceMs, TimeUnit.MILLISECONDS)
                if (closed.get()) {
                    runCatching { duplex.close() }
                    throw IOException("DNS forwarder is closed")
                }
                return duplex
            } catch (_: TimeoutException) {
                // Still connecting: loop to re-check the deadline and shutdown.
            } catch (t: ExecutionException) {
                val cause = t.cause ?: t
                throw IOException(cause.message ?: "DNS connect to $server failed", cause)
            } catch (t: InterruptedException) {
                future.thenAccept { runCatching { it.close() } }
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
                val waitTask = Runnable {
                    val answer = try {
                        leader.future.get(
                            timeoutMs.coerceAtLeast(1500L) + 1500L,
                            TimeUnit.MILLISECONDS
                        )
                    } catch (_: Throwable) {
                        null
                    }
                    if (closed.get()) return@Runnable
                    if (answer != null) {
                        val copy = answer.copyOf()
                        copy[0] = query[0]
                        copy[1] = query[1]
                        respond(copy)
                    } else {
                        val own = resolve(server, query, prebuiltKey = key)
                        if (own != null && !closed.get()) respond(own)
                    }
                }
                try {
                    pool.execute(waitTask)
                } catch (_: RejectedExecutionException) {
                    respond(servfail(query, parseQuestion(query)?.questionEnd ?: query.size))
                }
                return
            }
            val leaderTask = Runnable {
                val answer = try {
                    resolve(server, query, prebuiltKey = key)
                } catch (t: Throwable) {
                    inFlight.remove(flightKey, mine)
                    mine.future.completeExceptionally(t)
                    return@Runnable
                }
                inFlight.remove(flightKey, mine)
                if (answer == null) {
                    mine.future.completeExceptionally(IOException("DNS query returned no answer"))
                } else {
                    mine.future.complete(answer)
                    if (!closed.get()) respond(answer)
                }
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
            resolve(server, query, timeoutMs, allowBenchmark = false)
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
        if (!isValidAnswer(response)) {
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
            "DNS lookup for $clean resolved through tunnel in $elapsed ms",
            elapsed
        )
    }

    private sealed class Attempt {
        data class Tcp(val address: String) : Attempt()
        data class Doh(val endpoint: DnsOverHttps.Endpoint) : Attempt()
    }

    private fun resolve(
        server: String,
        query: ByteArray,
        timeoutOverrideMs: Long? = null,
        prebuiltKey: String? = null,
        allowBenchmark: Boolean = true
    ): ByteArray? {
        val total = (timeoutOverrideMs ?: timeoutMs).coerceAtLeast(1500L)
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
            if (address.isNotEmpty() && address !in orderedTcp) orderedTcp += address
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

        // Reserve a usable slice for every later attempt instead of letting a
        // dead/slow primary consume the whole query deadline. The healthy
        // port-53 phase gets the query budget minus a tunneled-DoH reserve, and
        // each port-53 candidate gets an equal share of that phase, so one
        // stalled resolver can only burn its own share. Once DoH is known to
        // work (preferDoh), it gets first call and the bulk of the budget while
        // still leaving a fallback slice for port-53 resolvers.
        val tcpMinBudgetMs = minOf(if (timeoutMs > 8_000L) 1_200L else 900L, (total / 6).coerceAtLeast(150L))
        val dohMinBudgetMs = minOf(if (timeoutMs > 8_000L) 2_400L else 1_800L, (total / 3).coerceAtLeast(300L))
        fun minBudgetMs(attempt: Attempt): Long =
            if (attempt is Attempt.Doh) dohMinBudgetMs else tcpMinBudgetMs
        val dohReserveMs = if (healthyDoh.isEmpty()) {
            0L
        } else {
            minOf(if (timeoutMs > 8_000L) 4_500L else 2_000L, total / 2)
        }
        val healthyTcpSet = healthyTcp.toHashSet()

        var lastError: Throwable? = null
        for (index in attempts.indices) {
            val attempt = attempts[index]
            if (closed.get()) return null
            val nowMs = System.currentTimeMillis()
            val remaining = deadline - nowMs
            if (remaining <= 0) break
            val budget = when {
                attempt is Attempt.Doh && preferDoh -> {
                    ((remaining * 2) / 3).coerceAtLeast(minBudgetMs(attempt)).coerceAtMost(remaining)
                }
                attempt is Attempt.Doh -> remaining
                attempt is Attempt.Tcp && !preferDoh && attempt.address in healthyTcpSet -> {
                    val leftTcp = attempts.subList(index, attempts.size)
                        .count { it is Attempt.Tcp && it.address in healthyTcpSet }
                    val tcpPhaseRemaining = (deadline - dohReserveMs) - nowMs
                    if (tcpPhaseRemaining > 0) {
                        (tcpPhaseRemaining / leftTcp.coerceAtLeast(1))
                            .coerceAtLeast(minBudgetMs(attempt))
                            .coerceAtMost(remaining)
                    } else {
                        remaining
                    }
                }
                else -> {
                    // Cooled-down port-53 candidates (after DoH) or port-53
                    // fallbacks when DoH is preferred: share what is left.
                    val left = if (attempt is Attempt.Tcp) {
                        attempts.subList(index, attempts.size).count { it is Attempt.Tcp }
                    } else {
                        attempts.size - index
                    }
                    (remaining / left.coerceAtLeast(1))
                        .coerceAtLeast(minBudgetMs(attempt))
                        .coerceAtMost(remaining)
                }
            }
            val attemptDeadline = System.currentTimeMillis() + budget
            val hasMore = index < attempts.size - 1
            when (attempt) {
                is Attempt.Tcp -> {
                    val candidate = attempt.address
                    val conn = try {
                        // Bound a new resolver connection/handshake by this
                        // attempt's budget so one dead resolver cannot hold a
                        // DNS worker past the query deadline.
                        connection(candidate, budget.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
                    } catch (t: Throwable) {
                        lastError = t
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
                            if ((rcode == 2 || rcode == 5) && hasMore) {
                                // SERVFAIL/REFUSED from this resolver: try the next one
                                // instead of caching or returning a dead answer, and
                                // deprioritise it briefly so the next lookup does not
                                // hit the same failure first.
                                lastError = IOException("DNS resolver $candidate returned RCODE $rcode")
                                markFailure(candidate)
                                continue
                            }
                            failedUntil.remove(candidate)
                            lastWorking = candidate
                            storeCache(query, response, prebuiltKey)
                            return response
                        }
                    } catch (t: TimeoutException) {
                        sent?.let { conn.cancel(it.upstreamId) }
                        lastError = t
                        // A single slow query must not tear down a shared connection
                        // that other queries are still using. Only drop the connection
                        // when this was the sole in-flight query (it is probably stale),
                        // and briefly prefer other resolvers afterwards.
                        if (conn.pendingCount() == 0) {
                            invalidate(candidate, conn)
                            markFailure(candidate)
                        }
                    } catch (t: Throwable) {
                        lastError = when (t) {
                            is ExecutionException -> t.cause ?: t
                            else -> t
                        }
                        invalidate(candidate, conn)
                        markFailure(candidate)
                    }
                }
                is Attempt.Doh -> {
                    val endpoint = attempt.endpoint
                    val key = endpoint.key
                    var duplex: Duplex? = null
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
                        } catch (t: TimeoutException) {
                            // Closing the duplex unblocks a read stuck inside
                            // SSLEngine on a half-open tunnel stream.
                            runCatching { stream.close() }
                            exchangeFuture.cancel(true)
                            throw IOException("DoH exchange to ${endpoint.host} timed out")
                        } catch (t: ExecutionException) {
                            throw (t.cause ?: t)
                        }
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
                        if ((rcode == 2 || rcode == 5) && hasMore) {
                            lastError = IOException("DoH resolver ${endpoint.host} returned RCODE $rcode")
                            markFailure(key)
                            continue
                        }
                        failedUntil.remove(key)
                        dohPreferredUntil = System.currentTimeMillis() + DOH_PREFERENCE_MS
                        storeCache(query, response, prebuiltKey)
                        return response
                    } catch (t: Throwable) {
                        lastError = t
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
        lastError?.let {
            log("DNS query for ${parseQuestion(query)?.name ?: "?"} failed on all resolvers: " +
                (it.message ?: it.javaClass.simpleName))
        }
        if (closed.get()) return null
        return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
    }

    private fun refreshSmartDnsNetwork() {
        val smart = smartDns ?: return
        val fingerprint = smart.currentFingerprint()
        if (fingerprint == lastNetworkFingerprint) return
        val previous = lastNetworkFingerprint
        lastNetworkFingerprint = fingerprint
        // A Wi-Fi/mobile handoff changes which resolver is reachable and fast.
        // Drop the previous network's failure state and last-working choice so
        // the next query starts cleanly with the new network's selection.
        if (previous != null) {
            failedUntil.clear()
            lastWorking = null
            dohPreferredUntil = 0L
            log("Smart Auto DNS: network changed — resetting tunnel DNS failure state")
        }
    }

    private fun maybeStartSmartBenchmark() {
        val smart = smartDns ?: return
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
            created.start()
            return created
        }
    }

    private fun invalidate(server: String, conn: ResolverConn) {
        connections.remove(server, conn)
        conn.close()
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

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        pool.shutdownNow()
        exchangePool.shutdownNow()
        connectPool.shutdownNow()
        val snapshot = connections.values.toList()
        connections.clear()
        snapshot.forEach { runCatching { it.close() } }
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
