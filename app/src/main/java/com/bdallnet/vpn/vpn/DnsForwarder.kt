package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.net.Duplex
import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
internal class DnsForwarder(
    private val opener: (String, Int, Int) -> Duplex,
    private val log: (String) -> Unit,
    private val timeoutMs: Long
) {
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

    private inner class ResolverConn(val server: String, connectBudgetMs: Int) {
        val duplex: Duplex = opener(server, 53, connectBudgetMs)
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
            val upstream = query.copyOf()
            upstream[0] = ((upstreamId shr 8) and 0xFF).toByte()
            upstream[1] = (upstreamId and 0xFF).toByte()
            val future = CompletableFuture<ByteArray>()
            pending[upstreamId] = Pending(clientId, future)
            if (closed.get()) {
                pending.remove(upstreamId)
                future.completeExceptionally(IOException("DNS connection to $server is closed"))
                return SentQuery(upstreamId, future)
            }
            try {
                val framed = ByteArray(2 + upstream.size)
                framed[0] = ((upstream.size shr 8) and 0xFF).toByte()
                framed[1] = (upstream.size and 0xFF).toByte()
                upstream.copyInto(framed, 2)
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
    private val connections = ConcurrentHashMap<String, ResolverConn>()
    private val connectionLock = Any()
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
    private val pool = ThreadPoolExecutor(
        0,
        64,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        object : ThreadFactory {
            private val count = AtomicInteger(1)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "dns-forward-${count.getAndIncrement()}").apply { isDaemon = true }
        }
    )

    fun handleQuery(server: String, query: ByteArray, respond: (ByteArray) -> Unit) {
        if (closed.get()) return
        if (query.size < 12) return
        val question = parseQuestion(query)
        if (question != null) {
            val key = cacheKey(question)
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
        val task = Runnable {
            val answer = resolve(server, query)
            if (answer != null && !closed.get()) respond(answer)
        }
        try {
            pool.execute(task)
        } catch (_: RejectedExecutionException) {
            respond(servfail(query, question?.questionEnd ?: query.size))
        }
    }

    private fun resolve(server: String, query: ByteArray): ByteArray? {
        val total = timeoutMs.coerceAtLeast(1500)
        val deadline = System.currentTimeMillis() + total
        // Prefer the resolver the client asked for. If that resolver is
        // blocked/slow through the tunnel, transparently fall back to other
        // well-known resolvers over the same tunnelled connection path so a
        // connected tunnel is not left without DNS (apps failing to resolve =
        // "connected but no internet").
        val candidates = ArrayList<String>(6)
        val now = System.currentTimeMillis()
        fun healthy(address: String): Boolean = (failedUntil[address] ?: 0L) <= now
        // Healthy resolvers first: the requested resolver, then the last one
        // that actually answered, then the remaining public fallbacks.
        if (healthy(server)) candidates += server
        lastWorking?.let { preferred ->
            if (preferred != server && healthy(preferred) && preferred !in candidates) {
                candidates += preferred
            }
        }
        for (alt in FALLBACK_RESOLVERS) {
            if (alt !in candidates && healthy(alt)) candidates += alt
        }
        // Last-resort pass keeps every option reachable even while cooling down.
        if (server !in candidates) candidates += server
        for (alt in FALLBACK_RESOLVERS) {
            if (alt !in candidates) candidates += alt
        }
        var lastError: Throwable? = null
        for ((index, candidate) in candidates.withIndex()) {
            if (closed.get()) return null
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            val hasMore = index < candidates.size - 1
            val budget = if (hasMore) {
                ((remaining * 2) / 3).coerceAtLeast(1200L).coerceAtMost(remaining)
            } else {
                remaining
            }
            val conn = try {
                // Bound a new resolver connection/handshake by the same
                // per-candidate budget as the query, so one dead resolver
                // cannot hold a DNS worker far past this query's deadline.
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
            val remainingAfterConnect = deadline - System.currentTimeMillis()
            if (remainingAfterConnect <= 0) {
                lastError = IOException("DNS resolver $candidate connect exhausted the query deadline")
                markFailure(candidate)
                break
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
                    storeCache(query, response)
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
        lastError?.let {
            log("DNS query for ${parseQuestion(query)?.name ?: "?"} failed on all resolvers: " +
                (it.message ?: it.javaClass.simpleName))
        }
        if (closed.get()) return null
        return servfail(query, parseQuestion(query)?.questionEnd ?: query.size)
    }

    private fun connection(server: String, connectBudgetMs: Int): ResolverConn {
        connections[server]?.let { if (!it.isClosed()) return it }
        synchronized(connectionLock) {
            connections[server]?.let { if (!it.isClosed()) return it }
            val created = ResolverConn(server, connectBudgetMs)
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

    private fun storeCache(query: ByteArray, response: ByteArray) {
        if ((u16(response, 2) and 0x0200) != 0) return // truncated
        val rcode = u16(response, 2) and 0x0F
        // Never cache transient server failures; NXDOMAIN/NODATA use short
        // negative caching below.
        if (rcode != 0 && rcode != 3) return
        val question = parseQuestion(query) ?: return
        val ttlSeconds = responseMinTtl(response, question.questionEnd)
        if (ttlSeconds <= 0) return
        val ttl = ttlSeconds.coerceIn(0L, 300L)
        val key = cacheKey(question)
        if (cache.size > 1024) {
            val now = System.currentTimeMillis()
            for (k in cache.keys.toList()) {
                val entry = cache[k] ?: continue
                if (entry.expiresAt <= now) cache.remove(k, entry)
            }
            if (cache.size > 1024) cache.clear()
        }
        cache[key] = CacheEntry(response.copyOf(), System.currentTimeMillis() + ttl * 1000L)
    }

    private fun cacheKey(q: Question): String =
        "${q.name.lowercase()}|${q.qtype}|${q.qclass}|${q.ednsTag}"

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
        val labels = ArrayList<String>()
        while (off < query.size) {
            val len = query[off].toInt() and 0xFF
            if (len == 0) {
                off += 1
                break
            }
            if (len > 63 || (len and 0xC0) != 0 || off + 1 + len > query.size) return null
            labels.add(String(query, off + 1, len, Charsets.US_ASCII))
            off += 1 + len
        }
        if (off + 4 > query.size) return null
        val qtype = u16(query, off)
        val qclass = u16(query, off + 2)
        val questionEnd = off + 4
        val tag = if (questionEnd < query.size && u16(query, 4) == 1) ednsTagOf(query, questionEnd) else 0
        return Question(labels.joinToString("."), qtype, qclass, questionEnd, tag)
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
        val snapshot = connections.values.toList()
        connections.clear()
        snapshot.forEach { runCatching { it.close() } }
        cache.clear()
        failedUntil.clear()
        lastWorking = null
    }

    companion object {
        private const val RESOLVER_FAILURE_COOLDOWN_MS = 30_000L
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
