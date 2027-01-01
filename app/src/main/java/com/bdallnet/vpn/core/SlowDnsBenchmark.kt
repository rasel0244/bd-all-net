package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import com.bdallnet.vpn.net.ProxyConnector
import com.bdallnet.vpn.net.Socks5Connector
import com.bdallnet.vpn.net.SshConnector
import org.json.JSONArray
import org.json.JSONObject
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs
import kotlin.math.max

/**
 * Genuine end-to-end SlowDNS HC record-mode benchmark.
 *
 * For each candidate mode (RX, VX, FT) this starts the real HC client with
 * `-type <mode>`, establishes the same far-end transport the profile uses
 * (SSH over the tunnel for SlowDNS profiles, temporary Xray SOCKS for
 * VLESS/VMess/Trojan profiles that use a DNSTT tunnel), then measures:
 *
 *  - download throughput: real HTTP GETs of [BENCH_DOWNLOAD_CHUNK_BYTES]
 *    from speed.cloudflare.com through the tunnelled stream, accumulated for
 *    at least [BENCH_DOWNLOAD_SAMPLE_MS] per sample (two samples) so sustained
 *    RX is measured instead of only a tiny burst;
 *  - upload throughput: real HTTP POST of [BENCH_UPLOAD_BYTES] to
 *    speed.cloudflare.com/__up through the tunnelled stream;
 *  - latency and jitter: repeated real HTTP requests to cp.cloudflare.com
 *    through new tunnelled streams;
 *  - probe/transaction loss: failed real tunnel HTTP attempts divided by all
 *    attempted tunnel HTTP operations for that mode.
 *
 * No speed values are estimated: a mode is eligible only when both its real
 * download and upload transfers completed. Selection is persisted per
 * profile + resolver + underlying network fingerprint and uses hysteresis:
 * a challenger must beat the active mode by a meaningful margin in two
 * separate benchmark evaluations at least [CHALLENGER_CONFIRM_MS] apart
 * before the saved mode is switched. A new network/resolver fingerprint
 * invalidates the old record so modes are evaluated again after changing
 * network conditions. A completely failed active mode is replaced at once.
 */
object SlowDnsBenchmark {

    private const val PREFS = "bd_slowdns_benchmark"
    private const val BENCH_VERSION = 1

    private const val BENCH_DOWNLOAD_CHUNK_BYTES = 128 * 1024
    private const val BENCH_DOWNLOAD_SAMPLE_MS = 5_000L
    private const val BENCH_DOWNLOAD_SAMPLES = 2
    private const val BENCH_UPLOAD_BYTES = 32 * 1024
    private const val BENCH_UPLOAD_SAMPLES = 2
    private const val BENCH_LATENCY_PROBES = 3
    private const val MODE_BUDGET_MS = 34_000L
    private const val BENCH_TOTAL_BUDGET_MS = 80_000L
    /** Full re-benchmark interval on an unchanged network. */
    private const val BENCH_TTL_MS = 6 * 60 * 60 * 1000L
    /** Minimum gap before a second evaluation may confirm a challenger. */
    private const val CHALLENGER_CONFIRM_MS = 10 * 60 * 1000L
    /** Meaningful sustained download improvement required to switch. */
    private const val SWITCH_DOWNLOAD_RATIO = 1.20

    private const val PROBE_HOST = "cp.cloudflare.com"
    private const val PROBE_PATH = "/generate_204"
    private const val SPEED_HOST = "speed.cloudflare.com"

    data class ModeResult(
        val type: DnsType,
        val ok: Boolean,
        val downloadBps: Long,
        val uploadBps: Long,
        val latencyMs: Long,
        val jitterMs: Long,
        val lossPct: Int,
        val detail: String
    )

    data class Selection(
        val type: DnsType,
        val latencyMs: Long,
        val detail: String,
        val failures: List<String>
    )

    private data class Record(
        val fingerprint: String,
        val evaluatedAt: Long,
        val selected: DnsType,
        val pending: DnsType?,
        val results: List<ModeResult>
    )

    private data class HttpHeader(val status: Int, val contentLength: Long?)

    private class ModeResources {
        val runner = AtomicReference<DnsttRunner?>()
        val xray = AtomicReference<XrayRunner?>()
        val ssh = AtomicReference<Closeable?>()
        val connector = AtomicReference<ProxyConnector?>()
    }

    /**
     * Select the fastest stable HC record mode for an AUTO profile.
     *
     * Returns null only when no FT/RX/VX mode completed a real upload and
     * download benchmark (for example when the speed endpoint is blocked);
     * the caller then keeps its existing probe-only selection path so a
     * working HC server is never broken by the benchmark.
     */
    fun selectAutoMode(
        context: Context,
        profile: Profile,
        resolver: String,
        candidates: List<DnsType>,
        signal: CancellationSignal?,
        validate: (DnsType) -> SlowDnsProbe.TunnelCheck
    ): Selection? {
        signal?.throwIfCancelled()
        val usable = candidates.filter {
            it.hcSupported && it != DnsType.AUTO && it.qtype != null
        }
        if (usable.isEmpty()) return null

        val fingerprint = fingerprint(context, profile, resolver)
        val now = System.currentTimeMillis()
        val saved = loadRecord(context, profile)
            ?.takeIf { it.fingerprint == fingerprint }
        val savedResult = saved?.results?.firstOrNull { it.type == saved.selected && it.ok }
        val pendingConfirmation = saved?.pending != null &&
            now - saved.evaluatedAt >= CHALLENGER_CONFIRM_MS
        if (saved != null && savedResult != null &&
            now - saved.evaluatedAt < BENCH_TTL_MS && !pendingConfirmation
        ) {
            signal?.throwIfCancelled()
            val check = validate(savedResult.type)
            if (check.ok) {
                val detail = "HC mode ${savedResult.type.label} kept for this network " +
                    "(cached benchmark: ${format(savedResult)}; revalidated in ${check.latencyMs} ms)"
                LogStore.info("DNSTT auto: $detail")
                return Selection(
                    savedResult.type,
                    check.latencyMs,
                    detail,
                    emptyList()
                )
            }
            LogStore.warn(
                "DNSTT auto: cached HC ${savedResult.type.label} failed revalidation " +
                    "(${check.detail}); running a fresh mode benchmark"
            )
        }

        val results = ArrayList<ModeResult>()
        val failures = ArrayList<String>()
        val benchmarkStartedAt = System.currentTimeMillis()
        for (type in usable) {
            signal?.throwIfCancelled()
            if (results.isNotEmpty() &&
                System.currentTimeMillis() - benchmarkStartedAt > BENCH_TOTAL_BUDGET_MS
            ) {
                failures += "${type.label}: skipped (overall benchmark budget reached)"
                LogStore.info(
                    "DNSTT auto: HC benchmark skipping ${type.label} after " +
                        "${BENCH_TOTAL_BUDGET_MS / 1000}s overall budget"
                )
                break
            }
            val result = benchmarkMode(context, profile, resolver, type, signal)
            results += result
            if (result.ok) {
                LogStore.info("DNSTT auto: HC benchmark ${type.label} -> ${format(result)}")
            } else {
                val failure = "${type.label}: ${result.detail}"
                failures += failure
                LogStore.info("DNSTT auto: HC benchmark ${type.label} failed: ${result.detail}")
            }
        }
        signal?.throwIfCancelled()

        val eligible = results.filter { it.ok && it.downloadBps > 0 && it.uploadBps > 0 }
        if (eligible.isEmpty()) {
            LogStore.warn(
                "DNSTT auto: throughput benchmark unavailable for every HC mode; " +
                    "falling back to real tunnel probes"
            )
            return null
        }
        val ranked = eligible.sortedByDescending { score(it) }
        val best = ranked.first()

        val recordMatchesSaved = saved != null && saved.fingerprint == fingerprint
        val current = if (recordMatchesSaved) {
            results.firstOrNull { it.type == saved?.selected && it.ok }
        } else null

        val selected: DnsType
        val pending: DnsType?
        val decision: String
        if (current == null) {
            selected = best.type
            pending = null
            decision = if (recordMatchesSaved) {
                "previous mode failed this benchmark; switched to ${best.type.label}"
            } else {
                "initial selection ${best.type.label}"
            }
        } else if (best.type == current.type) {
            selected = current.type
            pending = null
            decision = "kept ${current.type.label} (still fastest)"
        } else if (meaningfulImprovement(best, current)) {
            if (recordMatchesSaved && saved?.pending == best.type) {
                selected = best.type
                pending = null
                decision = "switched ${current.type.label}->${best.type.label} after two " +
                    "consecutive benchmark evaluations"
            } else {
                selected = current.type
                pending = best.type
                decision = "kept ${current.type.label}; ${best.type.label} improved by " +
                    ">= ${((SWITCH_DOWNLOAD_RATIO - 1.0) * 100).toInt()}% and needs a second " +
                    "confirmation before switching"
            }
        } else {
            selected = current.type
            pending = null
            decision = "kept ${current.type.label} (no sustained meaningful gain from ${best.type.label})"
        }

        val chosen = results.firstOrNull { it.type == selected } ?: best
        saveRecord(
            context,
            profile,
            Record(
                fingerprint = fingerprint,
                evaluatedAt = now,
                selected = selected,
                pending = pending,
                results = results
            )
        )
        val summary = results.joinToString(" | ") { format(it) }
        val detail = "HC benchmark: $summary; $decision"
        LogStore.info("DNSTT auto: $detail")
        return Selection(
            selected,
            chosen.latencyMs.coerceAtLeast(1L),
            detail,
            failures
        )
    }

    private fun fingerprint(context: Context, profile: Profile, resolver: String): String {
        val key = SlowDnsSupport.normalizePubkey(profile.publicKey)
        return listOf(
            "v$BENCH_VERSION",
            SlowDnsProbe.currentNetworkFingerprint(context),
            profile.id,
            profile.protocol.name,
            profile.server.trim(),
            profile.port.toString(),
            profile.dnsDomain.trim(),
            key,
            profile.mtu.toString(),
            resolver.trim()
        ).joinToString("|")
    }

    private fun benchmarkMode(
        context: Context,
        profile: Profile,
        resolver: String,
        type: DnsType,
        signal: CancellationSignal?
    ): ModeResult {
        signal?.throwIfCancelled()
        val resources = ModeResources()
        val child = CancellationSignal()
        // Cancel callbacks run synchronously on whatever thread cancels the
        // session (the connect timeout handler runs on the main thread), so
        // never block them while stopping native processes.
        val cancelChild: () -> Unit = { child.cancel() }
        signal?.onCancel(cancelChild)
        val executor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "hc-bench-${type.name}").apply { isDaemon = true }
        }
        val future = executor.submit<ModeResult> {
            var runner: DnsttRunner? = null
            var xray: XrayRunner? = null
            var ssh: Closeable? = null
            var connector: ProxyConnector? = null
            try {
                child.throwIfCancelled()
                val createdRunner = DnsttRunner(context)
                runner = createdRunner
                resources.runner.set(createdRunner)
                child.onCancel { stopAsync("dnstt") { createdRunner.stop() } }
                val port = createdRunner.start(profile, resolver, type, network = SlowDnsProbe.selectedNetwork())
                child.throwIfCancelled()

                val activeConnector: ProxyConnector
                if (profile.protocol == Protocol.SLOWDNS) {
                    val client = SshConnector.connect(
                        "127.0.0.1",
                        port,
                        profile.username,
                        profile.password,
                        child
                    )
                    ssh = client
                    resources.ssh.set(client)
                    child.onCancel { stopAsync("ssh") { runCatching { client.close() } } }
                    activeConnector = SshConnector(client)
                } else {
                    val localXray = XrayRunner(context)
                    xray = localXray
                    resources.xray.set(localXray)
                    child.onCancel { stopAsync("xray") { localXray.stop() } }
                    val multiplex = (profile.protocol == Protocol.VLESS ||
                        profile.protocol == Protocol.VMESS) && profile.resolvedMultiplex()
                    val socksPort = localXray.start(
                        profile,
                        endpointHost = "127.0.0.1",
                        endpointPort = port,
                        multiplex = multiplex
                    )
                    activeConnector = Socks5Connector("127.0.0.1", socksPort)
                }
                connector = activeConnector
                resources.connector.set(activeConnector)
                child.onCancel {
                    stopAsync("connector") { runCatching { activeConnector.close() } }
                }
                return@submit measureMode(activeConnector, type, child)
            } catch (t: Throwable) {
                val cancelled = child.isCancelled || signal?.isCancelled == true ||
                    t is ConnectionCancelledException
                if (cancelled) {
                    if (signal?.isCancelled == true) throw ConnectionCancelledException()
                    return@submit failed(type, "cancelled/timeout")
                }
                return@submit failed(type, t.message ?: t.javaClass.simpleName)
            } finally {
                runCatching { connector?.close() }
                runCatching { ssh?.close() }
                runCatching { xray?.stop() }
                runCatching { runner?.stop() }
            }
        }
        return try {
            future.get(MODE_BUDGET_MS, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            child.cancel()
            runCatching { future.cancel(true) }
            cleanup(resources)
            failed(type, "benchmark exceeded ${MODE_BUDGET_MS / 1000}s budget")
        } catch (t: Throwable) {
            if (signal?.isCancelled == true) throw ConnectionCancelledException()
            child.cancel()
            cleanup(resources)
            val cause = t.cause ?: t
            failed(type, cause.message ?: cause.javaClass.simpleName)
        } finally {
            signal?.removeOnCancel(cancelChild)
            executor.shutdownNow()
        }
    }

    private fun stopAsync(name: String, block: () -> Unit) {
        runCatching {
            Thread({ runCatching { block() } }, "hc-bench-$name-stop").apply {
                isDaemon = true
                start()
            }
        }
    }

    private fun cleanup(resources: ModeResources) {
        runCatching { resources.connector.get()?.close() }
        runCatching { resources.ssh.get()?.close() }
        runCatching { resources.xray.get()?.stop() }
        runCatching { resources.runner.get()?.stop() }
    }

    private fun measureMode(
        connector: ProxyConnector,
        type: DnsType,
        signal: CancellationSignal
    ): ModeResult {
        val latencies = ArrayList<Long>()
        var attempts = 0
        var failures = 0
        val errors = ArrayList<String>()

        repeat(BENCH_LATENCY_PROBES) {
            signal.throwIfCancelled()
            attempts++
            try {
                latencies += probeLatency(connector)
            } catch (t: Throwable) {
                if (signal.isCancelled || t is ConnectionCancelledException) {
                    throw ConnectionCancelledException()
                }
                failures++
                if (errors.size < 2) errors += (t.message ?: t.javaClass.simpleName)
            }
        }

        val downloadSamples = ArrayList<Long>()
        repeat(BENCH_DOWNLOAD_SAMPLES) {
            signal.throwIfCancelled()
            attempts++
            try {
                val (bytes, elapsedNs) = downloadSustainedSample(connector, signal)
                downloadSamples += (bytes * 1_000_000_000L) / elapsedNs.coerceAtLeast(1_000_000L)
            } catch (t: Throwable) {
                if (signal.isCancelled || t is ConnectionCancelledException) {
                    throw ConnectionCancelledException()
                }
                failures++
                errors += "download: ${t.message ?: t.javaClass.simpleName}"
            }
        }
        val downloadBps = if (downloadSamples.isNotEmpty()) {
            downloadSamples.average().toLong()
        } else 0L

        val uploadSamples = ArrayList<Long>()
        repeat(BENCH_UPLOAD_SAMPLES) {
            signal.throwIfCancelled()
            attempts++
            try {
                val (bytes, elapsedNs) = uploadOnce(connector, BENCH_UPLOAD_BYTES)
                uploadSamples += (bytes * 1_000_000_000L) / elapsedNs.coerceAtLeast(1_000_000L)
            } catch (t: Throwable) {
                if (signal.isCancelled || t is ConnectionCancelledException) {
                    throw ConnectionCancelledException()
                }
                failures++
                errors += "upload: ${t.message ?: t.javaClass.simpleName}"
            }
        }
        val uploadBps = if (uploadSamples.isNotEmpty()) {
            uploadSamples.average().toLong()
        } else 0L

        val latency = if (latencies.isNotEmpty()) latencies.average().toLong().coerceAtLeast(1L) else 0L
        var jitterSum = 0L
        for (i in 1 until latencies.size) {
            jitterSum += abs(latencies[i] - latencies[i - 1])
        }
        val jitter = if (latencies.size > 1) jitterSum / (latencies.size - 1) else 0L
        val lossPct = ((failures.toLong() * 100L + attempts / 2L) / attempts).toInt()
        val ok = downloadBps > 0 && uploadBps > 0
        val detail = if (ok) {
            "avg down ${fmtRate(downloadBps)}, avg up ${fmtRate(uploadBps)}, " +
                "latency $latency ms, jitter $jitter ms, loss $lossPct% " +
                "(${attempts - failures}/$attempts tunnel HTTP ops OK)"
        } else {
            "incomplete benchmark (down=${fmtRate(downloadBps)}, up=${fmtRate(uploadBps)}, " +
                "latency=$latency ms, loss=$lossPct%): ${errors.joinToString("; ").take(180)}"
        }
        return ModeResult(type, ok, downloadBps, uploadBps, latency, jitter, lossPct, detail)
    }

    private fun failed(type: DnsType, detail: String): ModeResult =
        ModeResult(type, false, 0L, 0L, 0L, 0L, 100, detail)

    private fun probeLatency(connector: ProxyConnector): Long {
        val started = System.nanoTime()
        val duplex = connector.openTcp(PROBE_HOST, 80, 8_000)
        try {
            val request = "GET $PROBE_PATH HTTP/1.1\r\nHost: $PROBE_HOST\r\n" +
                "User-Agent: BDAllNet-Benchmark/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            duplex.output.write(request.toByteArray(Charsets.US_ASCII))
            duplex.output.flush()
            val header = readHeader(duplex.input)
            if (header.status != 204 && header.status != 200) {
                throw IOException("probe HTTP ${header.status}")
            }
            return ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
        } finally {
            runCatching { duplex.close() }
        }
    }

    /**
     * Measure sustained tunnel RX for at least [BENCH_DOWNLOAD_SAMPLE_MS].
     * Each chunk is a normal closed HTTP GET (the speed endpoint generates a
     * fixed byte range) and the loop keeps the sample window long enough to
     * expose burst-to-sustained changes instead of timing only one small
     * transfer. Chunks are 64 KiB so the sample cannot overshoot the window
     * by much even on a slow mobile path (at 20 KB/s a single 128 KiB chunk
     * is about 6.4 s, and faster paths finish the 5 s window in several
     * chunks).
     */
    private fun downloadSustainedSample(
        connector: ProxyConnector,
        signal: CancellationSignal
    ): Pair<Long, Long> {
        val started = System.nanoTime()
        var total = 0L
        do {
            signal.throwIfCancelled()
            val (bytes, _) = downloadOnce(connector, BENCH_DOWNLOAD_CHUNK_BYTES)
            total += bytes
        } while ((System.nanoTime() - started) / 1_000_000L < BENCH_DOWNLOAD_SAMPLE_MS)
        val elapsed = (System.nanoTime() - started).coerceAtLeast(1_000_000L)
        return total to elapsed
    }

    private fun downloadOnce(
        connector: ProxyConnector,
        bytes: Int
    ): Pair<Long, Long> {
        val duplex = connector.openTcp(SPEED_HOST, 80, 8_000)
        try {
            val request = "GET /__down?bytes=$bytes HTTP/1.1\r\nHost: $SPEED_HOST\r\n" +
                "User-Agent: BDAllNet-Benchmark/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            val started = System.nanoTime()
            duplex.output.write(request.toByteArray(Charsets.US_ASCII))
            duplex.output.flush()
            val header = readHeader(duplex.input)
            if (header.status != 200) throw IOException("download HTTP ${header.status}")
            val target = (header.contentLength ?: bytes.toLong()).coerceIn(1L, bytes.toLong() * 2L)
            val buffer = ByteArray(8192)
            var total = 0L
            while (total < target) {
                val want = minOf(buffer.size.toLong(), target - total).toInt()
                val n = duplex.input.read(buffer, 0, want)
                if (n < 0) break
                if (n == 0) continue
                total += n
            }
            val elapsed = (System.nanoTime() - started).coerceAtLeast(1_000_000L)
            if (total < bytes * 9L / 10L) {
                throw IOException("short download $total/$bytes bytes")
            }
            return total to elapsed
        } finally {
            runCatching { duplex.close() }
        }
    }

    private fun uploadOnce(
        connector: ProxyConnector,
        bytes: Int
    ): Pair<Long, Long> {
        val duplex = connector.openTcp(SPEED_HOST, 80, 8_000)
        try {
            val headerRequest = "POST /__up HTTP/1.1\r\nHost: $SPEED_HOST\r\n" +
                "User-Agent: BDAllNet-Benchmark/1.0\r\nContent-Type: application/octet-stream\r\n" +
                "Content-Length: $bytes\r\nConnection: close\r\n\r\n"
            duplex.output.write(headerRequest.toByteArray(Charsets.US_ASCII))
            duplex.output.flush()
            val chunk = ByteArray(8192)
            val started = System.nanoTime()
            var sent = 0
            while (sent < bytes) {
                val n = minOf(chunk.size, bytes - sent)
                duplex.output.write(chunk, 0, n)
                sent += n
            }
            duplex.output.flush()
            val reply = readHeader(duplex.input)
            val elapsed = (System.nanoTime() - started).coerceAtLeast(1_000_000L)
            if (reply.status != 200) throw IOException("upload HTTP ${reply.status}")
            return bytes.toLong() to elapsed
        } finally {
            runCatching { duplex.close() }
        }
    }

    private fun readHeader(input: InputStream): HttpHeader {
        val builder = StringBuilder()
        while (builder.length < 8192) {
            val b = input.read()
            if (b < 0) break
            builder.append(b.toChar())
            if (builder.endsWith("\r\n\r\n")) break
        }
        if (builder.isEmpty()) throw IOException("empty HTTP response")
        val lines = builder.toString().split("\r\n")
        val statusLine = lines.firstOrNull().orEmpty()
        val parts = statusLine.split(' ')
        if (parts.size < 2 || !parts[0].startsWith("HTTP/")) {
            throw IOException("bad HTTP status line '${statusLine.take(60)}'")
        }
        val status = parts[1].toIntOrNull() ?: throw IOException("bad HTTP status code")
        var contentLength: Long? = null
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim()
            if (name.equals("Content-Length", ignoreCase = true)) {
                contentLength = line.substring(colon + 1).trim().toLongOrNull()
            }
        }
        return HttpHeader(status, contentLength)
    }

    private fun score(result: ModeResult): Double {
        val throughput = result.downloadBps * 0.7 + result.uploadBps * 0.3
        val lossFactor = (100 - result.lossPct.coerceIn(0, 100)) / 100.0
        val latencyFactor = 1.0 + result.latencyMs.coerceAtLeast(0L) / 5000.0
        return throughput * lossFactor / latencyFactor
    }

    private fun meaningfulImprovement(best: ModeResult, current: ModeResult): Boolean {
        if (best.downloadBps < (current.downloadBps * SWITCH_DOWNLOAD_RATIO).toLong()) return false
        if (best.uploadBps < (current.uploadBps * 0.85).toLong()) return false
        if (best.lossPct > current.lossPct + 5) return false
        if (best.latencyMs > max(current.latencyMs * 5 / 4, current.latencyMs + 750)) return false
        if (best.jitterMs > max(current.jitterMs * 2, current.jitterMs + 1000)) return false
        return true
    }

    private fun format(result: ModeResult): String =
        "${result.type.label}=" +
            if (result.ok) {
                "avg down ${fmtRate(result.downloadBps)}, avg up ${fmtRate(result.uploadBps)}, " +
                    "latency ${result.latencyMs} ms, jitter ${result.jitterMs} ms, " +
                    "loss ${result.lossPct}%"
            } else {
                "unavailable (${result.detail.take(80)})"
            }

    private fun fmtRate(bps: Long): String =
        String.format(java.util.Locale.US, "%.1f KB/s", bps / 1024.0)

    private fun loadRecord(context: Context, profile: Profile): Record? {
        return try {
            val raw = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString("bench_" + profile.id, null) ?: return null
            val obj = JSONObject(raw)
            val selected = DnsType.parseExact(obj.optString("selected")) ?: return null
            val pending = DnsType.parseExact(obj.optString("pending"))
            val array = obj.optJSONArray("results") ?: JSONArray()
            val results = ArrayList<ModeResult>()
            for (i in 0 until array.length()) {
                val item = array.optJSONObject(i) ?: continue
                val type = DnsType.parseExact(item.optString("type")) ?: continue
                results += ModeResult(
                    type = type,
                    ok = item.optBoolean("ok", false),
                    downloadBps = item.optLong("downloadBps", 0L),
                    uploadBps = item.optLong("uploadBps", 0L),
                    latencyMs = item.optLong("latencyMs", 0L),
                    jitterMs = item.optLong("jitterMs", 0L),
                    lossPct = item.optInt("lossPct", 100),
                    detail = item.optString("detail")
                )
            }
            Record(
                fingerprint = obj.optString("fingerprint"),
                evaluatedAt = obj.optLong("evaluatedAt", 0L),
                selected = selected,
                pending = pending,
                results = results
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun saveRecord(context: Context, profile: Profile, record: Record) {
        runCatching {
            val array = JSONArray()
            for (r in record.results) {
                array.put(JSONObject().apply {
                    put("type", r.type.name)
                    put("ok", r.ok)
                    put("downloadBps", r.downloadBps)
                    put("uploadBps", r.uploadBps)
                    put("latencyMs", r.latencyMs)
                    put("jitterMs", r.jitterMs)
                    put("lossPct", r.lossPct)
                    put("detail", r.detail)
                })
            }
            val obj = JSONObject().apply {
                put("fingerprint", record.fingerprint)
                put("evaluatedAt", record.evaluatedAt)
                put("selected", record.selected.name)
                if (record.pending != null) put("pending", record.pending.name)
                put("results", array)
            }
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString("bench_" + profile.id, obj.toString())
                .apply()
        }
    }
}
