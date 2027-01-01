package com.bdallnet.vpn.net

import java.io.IOException
import java.io.InputStream
import java.net.SocketTimeoutException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Real internet connectivity check carried through the active VPN tunnel.
 *
 * Requests are sent through the same [ProxyConnector] every other flow uses
 * (Xray SOCKS5, SSH direct-tcpip, ...), so a success is an end-to-end proof
 * that the tunnel can carry real traffic. Only the fixed list of Android /
 * Google / Cloudflare generate_204 endpoints is ever contacted, in order, with
 * automatic fallback to the next endpoint on failure.
 */
object ConnectivityChecker {

    data class Endpoint(
        val url: String,
        val host: String,
        val path: String,
        val expectedStatus: String,
        val accept: (Int) -> Boolean,
        val port: Int = 80,
        /** False means a plain TCP reachability probe to [host]:[port]. */
        val http: Boolean = true
    )

    private val GENERATE_204: (Int) -> Boolean = { it == 204 }
    private val CLOUDFLARE_ROOT: (Int) -> Boolean = { it in 200..399 }

    /** A single endpoint must not stall the whole fallback chain. */
    private const val PER_ENDPOINT_TIMEOUT_MS = 4_000L

    private val TCP_OK: (Int) -> Boolean = { it == 200 }

    private fun tcpEndpoint(host: String, port: Int = 443) = Endpoint(
        "tcp://$host:$port",
        host,
        "",
        "TCP $port",
        TCP_OK,
        port,
        http = false
    )

    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "connectivity-check").apply { isDaemon = true }
    }

    /**
     * Fixed priority order: Google generate_204 is always the primary check,
     * Cloudflare generate_204 is the immediate fallback when Google fails.
     * The remaining endpoints are secondary fallbacks for paths where port 80
     * or public DNS to those two hosts is temporarily unavailable; they never
     * take priority over the primary/fallback pair.
     */
    val endpoints: List<Endpoint> = listOf(
        // Primary: Google generate_204.
        Endpoint(
            "http://connectivitycheck.gstatic.com/generate_204",
            "connectivitycheck.gstatic.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        // Fallback: Cloudflare generate_204.
        Endpoint(
            "http://cp.cloudflare.com/generate_204",
            "cp.cloudflare.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        Endpoint(
            "http://www.gstatic.com/generate_204",
            "www.gstatic.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        // IP-literal and TCP fallbacks keep the check working when DNS or
        // outbound port 80 is temporarily blocked on the path to the server.
        tcpEndpoint("1.1.1.1"),
        Endpoint(
            "http://1.1.1.1/",
            "1.1.1.1",
            "/",
            "HTTP 2xx/3xx",
            CLOUDFLARE_ROOT
        ),
        Endpoint(
            "http://www.google.com/generate_204",
            "www.google.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        Endpoint(
            "http://clients3.google.com/generate_204",
            "clients3.google.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        tcpEndpoint("8.8.8.8"),
        Endpoint(
            "http://connectivitycheck.android.com/generate_204",
            "connectivitycheck.android.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        Endpoint(
            "http://play.googleapis.com/generate_204",
            "play.googleapis.com",
            "/generate_204",
            "HTTP 204",
            GENERATE_204
        ),
        tcpEndpoint("1.0.0.1"),
        Endpoint(
            "http://cp.cloudflare.com/",
            "cp.cloudflare.com",
            "/",
            "HTTP 2xx/3xx",
            CLOUDFLARE_ROOT
        )
    )

    data class Result(
        val online: Boolean,
        val endpoint: String = "",
        val statusCode: Int = 0,
        val latencyMs: Long = 0,
        val detail: String = "",
        val attempts: List<String> = emptyList(),
        /** Mean absolute difference between consecutive real probe RTTs. */
        val jitterMs: Long = 0,
        /** Failed real HTTP probes / attempted probes on the working endpoint. */
        val probeLossPct: Int = 0,
        /** Number of real probe attempts used for latency/jitter/loss. */
        val probes: Int = 1
    )

    private data class Attempt(
        val status: Int,
        val statusLine: String,
        val latencyMs: Long,
        val failure: String = ""
    )

    data class DnsCheck(val ok: Boolean, val detail: String)

    /**
     * End-to-end tunnel verification: the normal HTTP/TCP check through the
     * connector must succeed AND a real DNS lookup through the tunnel data
     * path must resolve. The HTTP probe alone can pass when Xray resolves a
     * hostname remotely while the local TUN DNS path is broken, which would
     * otherwise show a false CONNECTED state.
     */
    fun checkTunnel(
        connector: ProxyConnector,
        dnsTimeoutMs: Long,
        dnsProbe: (Long) -> DnsCheck,
        overallTimeoutMs: Long = 20_000,
        probes: Int = 3,
        dnsAttempts: Int = 3,
        isCancelled: () -> Boolean = { false }
    ): Result {
        val result = check(connector, overallTimeoutMs, probes, isCancelled)
        if (!result.online || isCancelled()) return result
        var lastDns = DnsCheck(false, "DNS verification was not attempted")
        val attempts = (dnsAttempts.coerceIn(1, 4))
        // DNS verification gets its own budget after the HTTP/TCP check (the
        // previous single-attempt path gave it the full dnsTimeoutMs too). Up
        // to two full attempts fit; fast failures may retry a third time. A
        // transient failure no longer tears down an otherwise working tunnel.
        val dnsDeadline = System.currentTimeMillis() +
            dnsTimeoutMs.coerceAtLeast(1_500L) * 2
        for (attempt in 0 until attempts) {
            if (isCancelled()) {
                return Result(
                    online = false,
                    detail = "Connectivity check cancelled",
                    attempts = result.attempts
                )
            }
            val remaining = dnsDeadline - System.currentTimeMillis()
            if (remaining < 500L) break
            val timeout = minOf(dnsTimeoutMs.coerceAtLeast(1_500L), remaining)
            lastDns = try {
                dnsProbe(timeout)
            } catch (t: Throwable) {
                DnsCheck(false, "DNS verification error: ${t.message ?: t.javaClass.simpleName}")
            }
            if (isCancelled()) {
                return Result(
                    online = false,
                    detail = "Connectivity check cancelled",
                    attempts = result.attempts
                )
            }
            if (lastDns.ok) return result
            if (attempt + 1 < attempts) {
                try {
                    Thread.sleep(150L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }
        return Result(
            online = false,
            latencyMs = result.latencyMs,
            detail = "DNS resolution failed through tunnel — ${lastDns.detail}",
            attempts = result.attempts + lastDns.detail
        )
    }

    /**
     * Try the configured endpoints in order until one answers with the
     * expected status. [overallTimeoutMs] bounds the total time spent across
     * endpoints; a slow endpoint is abandoned and the next one is tried.
     */
    fun check(
        connector: ProxyConnector,
        overallTimeoutMs: Long = 20_000,
        probes: Int = 3,
        isCancelled: () -> Boolean = { false },
        perEndpointTimeoutMs: Long = PER_ENDPOINT_TIMEOUT_MS
    ): Result {
        val started = System.currentTimeMillis()
        val deadline = started + overallTimeoutMs.coerceAtLeast(2_000)
        val attempts = ArrayList<String>(endpoints.size)
        for (endpoint in endpoints) {
            if (isCancelled()) {
                return Result(false, detail = "Connectivity check cancelled", attempts = attempts)
            }
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < 500) break
            val attemptTimeout = minOf(perEndpointTimeoutMs, remaining).coerceAtLeast(500)
            val attempt = runAttempt(connector, endpoint, attemptTimeout, isCancelled)
            if (isCancelled()) {
                return Result(false, detail = "Connectivity check cancelled", attempts = attempts)
            }
            if (attempt.status > 0 && endpoint.accept(attempt.status)) {
                // Take up to two more real probes to the same already-working
                // endpoint when time allows, so ping, jitter and probe loss are
                // measured rather than estimated. Never used as speed data.
                val latencies = ArrayList<Long>(3)
                latencies += attempt.latencyMs
                var totalProbes = 1
                var failedProbes = 0
                while (totalProbes < probes.coerceIn(1, 3) && !isCancelled()) {
                    val left = deadline - System.currentTimeMillis()
                    if (left < 1_500L) break
                    val extraTimeout = minOf(perEndpointTimeoutMs, left - 200L)
                        .coerceAtLeast(500L)
                    val extra = runAttempt(connector, endpoint, extraTimeout, isCancelled)
                    totalProbes++
                    if (extra.status > 0 && endpoint.accept(extra.status)) {
                        latencies += extra.latencyMs
                    } else {
                        failedProbes++
                    }
                }
                val average = latencies.average().toLong().coerceAtLeast(1L)
                var jitterSum = 0L
                for (i in 1 until latencies.size) {
                    jitterSum += kotlin.math.abs(latencies[i] - latencies[i - 1])
                }
                val jitter = if (latencies.size > 1) jitterSum / (latencies.size - 1) else 0L
                val lossPct = ((failedProbes.toLong() * 100L + totalProbes / 2L) / totalProbes).toInt()
                val baseDetail = if (endpoint.http) {
                    "HTTP ${attempt.status} from ${endpoint.host} in $average ms"
                } else {
                    "TCP ${endpoint.port} to ${endpoint.host} in $average ms"
                }
                val detail = baseDetail +
                    if (totalProbes > 1) {
                        " (jitter $jitter ms, probe loss $lossPct% of $totalProbes probes)"
                    } else ""
                return Result(
                    online = true,
                    endpoint = endpoint.url,
                    statusCode = if (endpoint.http) attempt.status else 0,
                    latencyMs = average,
                    detail = detail,
                    attempts = attempts + detail,
                    jitterMs = jitter,
                    probeLossPct = lossPct,
                    probes = totalProbes
                )
            }
            if (attempt.failure.isNotBlank()) {
                attempts += "${endpoint.url}: ${attempt.failure}"
            } else {
                attempts += "${endpoint.url}: unexpected status '${attempt.statusLine.take(80)}'"
            }
        }
        val elapsed = System.currentTimeMillis() - started
        val last = attempts.lastOrNull() ?: "no connectivity endpoint was attempted"
        return Result(
            online = false,
            latencyMs = elapsed,
            detail = "no endpoint responded correctly in $elapsed ms ($last)",
            attempts = attempts
        )
    }

    /** One bounded real HTTP request through the tunnel. */
    private fun runAttempt(
        connector: ProxyConnector,
        endpoint: Endpoint,
        attemptTimeout: Long,
        isCancelled: () -> Boolean
    ): Attempt {
        val abandoned = AtomicBoolean(false)
        val duplexRef = AtomicReference<Duplex?>()
        val future = pool.submit<Attempt> {
            var duplex: Duplex? = null
            val attemptStarted = System.nanoTime()
            try {
                duplex = connector.openTcp(endpoint.host, endpoint.port, attemptTimeout.toInt())
                duplexRef.set(duplex)
                if (abandoned.get() || isCancelled()) {
                    return@submit Attempt(0, "", 0, "cancelled")
                }
                if (!endpoint.http) {
                    val latency = ((System.nanoTime() - attemptStarted) / 1_000_000L)
                        .coerceAtLeast(1L)
                    return@submit Attempt(200, "TCP ${endpoint.port}", latency)
                }
                val out = duplex.output
                val request = buildString {
                    append("GET ")
                    append(endpoint.path)
                    append(" HTTP/1.1\r\nHost: ")
                    append(endpoint.host)
                    append("\r\nUser-Agent: BDAllNet-Connectivity/1.0\r\n")
                    append("Accept: */*\r\nConnection: close\r\n\r\n")
                }.toByteArray(Charsets.US_ASCII)
                out.write(request)
                out.flush()
                val statusLine = readLine(duplex.input, 4096)
                val status = parseStatus(statusLine)
                val latency = ((System.nanoTime() - attemptStarted) / 1_000_000L)
                    .coerceAtLeast(1L)
                if (status <= 0) {
                    Attempt(0, statusLine, latency, "unexpected reply '${statusLine.take(80)}'")
                } else {
                    Attempt(status, statusLine, latency)
                }
            } catch (t: Throwable) {
                val reason = when (t) {
                    is SocketTimeoutException -> "timeout"
                    is IOException -> t.message ?: "I/O error"
                    else -> t.message ?: t.javaClass.simpleName
                }
                Attempt(0, "", 0, reason)
            } finally {
                runCatching { duplex?.close() }
            }
        }
        return try {
            future.get(attemptTimeout + 150L, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            abandoned.set(true)
            future.cancel(true)
            runCatching { duplexRef.get()?.close() }
            Attempt(0, "", 0, "timeout")
        } catch (t: ExecutionException) {
            val cause = t.cause ?: t
            Attempt(0, "", 0, cause.message ?: cause.javaClass.simpleName)
        } catch (_: InterruptedException) {
            abandoned.set(true)
            future.cancel(true)
            runCatching { duplexRef.get()?.close() }
            Thread.currentThread().interrupt()
            Attempt(0, "", 0, "interrupted")
        }
    }

    private fun readLine(input: InputStream, limit: Int): String {
        val bytes = ArrayList<Byte>(minOf(limit, 256))
        while (bytes.size < limit) {
            val b = input.read()
            if (b < 0) break
            if (b == '\n'.code) break
            if (b == '\r'.code) continue
            bytes += b.toByte()
        }
        val arr = ByteArray(bytes.size) { bytes[it] }
        return String(arr, Charsets.US_ASCII).trim()
    }

    private fun parseStatus(line: String): Int {
        val parts = line.split(' ')
        if (parts.size < 2) return 0
        if (!parts[0].startsWith("HTTP/")) return 0
        return parts[1].toIntOrNull() ?: 0
    }
}
