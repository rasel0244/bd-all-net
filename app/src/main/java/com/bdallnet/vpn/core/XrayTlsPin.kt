package com.bdallnet.vpn.core

import android.annotation.SuppressLint
import android.content.Context
import com.bdallnet.vpn.data.DiagnosticLog
import com.bdallnet.vpn.model.Profile
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Resolves TLS handling for a profile whose legacy `allowInsecure` flag can no
 * longer be handed to the core.
 *
 * Order of preference (most secure first):
 *  1. if the server chain verifies against the platform's trust anchors the
 *     profile keeps ordinary verification - nothing is weakened at all;
 *  2. otherwise the leaf certificate SHA-256 is captured once and the profile
 *     is pinned to that exact certificate, which still authenticates the
 *     server instead of skipping verification.
 *
 * One TLS handshake is enough: it is performed without verification (so a
 * self-signed server can be inspected at all) and the presented chain is then
 * checked locally against the system trust anchors. Captures are bounded and
 * cached per endpoint+SNI, so only the first connect pays for it. A pin is
 * re-learned after [PIN_TTL_MS] or when the core rejects it, so certificate
 * rotation heals without user action.
 */
object XrayTlsPin {

    private const val PREFS = "xray_tls_pins"
    private const val CONNECT_TIMEOUT_MS = 2_500
    private const val HANDSHAKE_TIMEOUT_MS = 3_000
    /** Total budget for the probe; keeps connect latency bounded. */
    private const val TOTAL_BUDGET_MS = 5_000
    /**
     * A SlowDNS profile dials its local bridge, so every TLS flight inside the
     * handshake also travels the DNS tunnel. The bridge socket connects
     * instantly, but the handshake needs several tunnel round trips, so the
     * tunnel path gets its own (still bounded) budget.
     */
    private const val BRIDGE_HANDSHAKE_TIMEOUT_MS = 9_000
    private const val BRIDGE_TOTAL_BUDGET_MS = 12_000
    private const val PIN_TTL_MS = 24L * 60 * 60 * 1000
    private const val VERIFY_TTL_MS = 24L * 60 * 60 * 1000
    /**
     * A failed probe is remembered briefly so repeated connect attempts against
     * an unreachable or broken endpoint do not each pay the full probe budget.
     * Short enough that a fixed server recovers on its own.
     */
    private const val FAILURE_TTL_MS = 60L * 1000

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "xray-tls-pin").apply { isDaemon = true }
    }

    enum class Mode { VERIFIED, PINNED, UNAVAILABLE }

    data class Resolution(
        val mode: Mode,
        val pin: String = "",
        val detail: String = "",
        val elapsedMs: Long = 0L,
        val fromCache: Boolean = false
    ) {
        val hasPin: Boolean get() = mode == Mode.PINNED && pin.isNotEmpty()
    }

    private fun prefs(context: Context) = runCatching {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }.getOrNull()

    /**
     * Cached decision for this endpoint, or null when absent/stale. Staleness is
     * deliberate: a rotated certificate must be able to change the outcome.
     */
    private fun cached(context: Context, key: String): Resolution? {
        val p = prefs(context) ?: return null
        val mode = runCatching { p.getString("mode_$key", null) }.getOrNull() ?: return null
        val savedAt = runCatching { p.getLong("at_$key", 0L) }.getOrDefault(0L)
        if (savedAt <= 0L) return null
        val age = System.currentTimeMillis() - savedAt
        if (mode == "unavailable") {
            // Do not retry a failed probe on every connect attempt.
            return if (age in 0L..FAILURE_TTL_MS) {
                Resolution(
                    Mode.UNAVAILABLE,
                    detail = "recent probe failed, age ${age / 1000}s",
                    fromCache = true
                )
            } else null
        }
        val ttl = if (mode == "pinned") PIN_TTL_MS else VERIFY_TTL_MS
        if (age < 0L || age > ttl) return null
        return when (mode) {
            "verified" -> Resolution(
                Mode.VERIFIED,
                detail = "cached chain-trusted decision, age ${age / 1000}s",
                fromCache = true
            )
            "pinned" -> {
                val pin = XrayTlsPolicy.normalizePin(
                    runCatching { p.getString("pin_$key", null) }.getOrNull()
                )
                if (pin.isEmpty()) null
                else Resolution(
                    Mode.PINNED,
                    pin = pin,
                    detail = "cached pin, age ${age / 1000}s",
                    fromCache = true
                )
            }
            else -> null
        }
    }

    private fun store(context: Context, key: String, resolution: Resolution) {
        val p = prefs(context) ?: return
        val mode = when (resolution.mode) {
            Mode.PINNED -> "pinned"
            Mode.VERIFIED -> "verified"
            Mode.UNAVAILABLE -> "unavailable"
        }
        runCatching {
            p.edit()
                .putString("mode_$key", mode)
                .putString("pin_$key", resolution.pin)
                .putLong("at_$key", System.currentTimeMillis())
                .apply()
        }
    }

    /** Forget a cached decision so the next connect re-learns it. */
    fun invalidate(context: Context, profile: Profile, endpointHost: String?, endpointPort: Int?) {
        val host = endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: profile.server.trim()
        val port = endpointPort ?: profile.port
        val key = XrayTlsPolicy.pinCacheKey(host, port, XrayConfigBuilder.serverName(profile))
        val p = prefs(context) ?: return
        runCatching { p.edit().remove("mode_$key").remove("pin_$key").remove("at_$key").apply() }
        DiagnosticLog.stage("XRAY_TLS_PIN_INVALIDATED", "endpoint=${host.take(60)}:$port")
    }

    /**
     * Resolve TLS handling for one connect. [dialHost]/[dialPort] is the address
     * actually dialled (the local SlowDNS bridge when one is in use); the SNI
     * stays the real server name.
     */
    fun resolve(
        context: Context,
        profile: Profile,
        dialHost: String,
        dialPort: Int
    ): Resolution {
        if (!XrayConfigBuilder.usesTls(profile)) {
            return Resolution(Mode.UNAVAILABLE, detail = "profile does not use TLS")
        }
        val serverName = XrayConfigBuilder.serverName(profile)
        // Key on the certificate's own identity, not on the local bridge we may
        // be dialling through: a SlowDNS bridge picks a fresh loopback port per
        // connect, so keying on the dial address would re-probe every time.
        val key = XrayTlsPolicy.pinCacheKey(
            server = profile.server.trim(),
            port = profile.port,
            serverName = serverName
        )
        cached(context, key)?.let { return it }

        val started = System.currentTimeMillis()
        // A loopback endpoint is the local SlowDNS bridge: the socket connects
        // instantly but every TLS record has to travel the DNS tunnel, so give
        // that path a larger (still bounded) handshake budget.
        val viaBridge = XrayTlsPolicy.isLoopbackEndpoint(dialHost)
        val handshakeBudget = if (viaBridge) BRIDGE_HANDSHAKE_TIMEOUT_MS else HANDSHAKE_TIMEOUT_MS
        val totalBudget = if (viaBridge) BRIDGE_TOTAL_BUDGET_MS else TOTAL_BUDGET_MS
        val deadline = started + totalBudget
        val probe = probe(dialHost, dialPort, serverName, deadline, handshakeBudget)
        val elapsed = System.currentTimeMillis() - started
        if (probe.chain.isEmpty()) {
            val r = Resolution(
                Mode.UNAVAILABLE,
                detail = probe.failure.ifBlank { "no certificate presented" },
                elapsedMs = elapsed
            )
            store(context, key, r)
            log("XRAY_TLS_UNAVAILABLE", dialHost, dialPort, serverName, r)
            return r
        }
        val trusted = chainTrusted(probe.chain)
        if (trusted) {
            // Xray performs the full check itself (chain + hostname), so the
            // profile stays exactly as secure as a default one.
            val r = Resolution(
                Mode.VERIFIED,
                detail = "chain verifies against system trust anchors",
                elapsedMs = elapsed
            )
            store(context, key, r)
            log("XRAY_TLS_VERIFY", dialHost, dialPort, serverName, r)
            return r
        }
        val leaf = probe.chain.first() as? X509Certificate
        if (leaf == null) {
            val r = Resolution(Mode.UNAVAILABLE, detail = "leaf is not X.509", elapsedMs = elapsed)
            log("XRAY_TLS_UNAVAILABLE", dialHost, dialPort, serverName, r)
            return r
        }
        val pin = sha256Hex(leaf.encoded)
        if (!XrayTlsPolicy.isValidPin(pin)) {
            val r = Resolution(Mode.UNAVAILABLE, detail = "unexpected digest length", elapsedMs = elapsed)
            log("XRAY_TLS_UNAVAILABLE", dialHost, dialPort, serverName, r)
            return r
        }
        val subject = runCatching { leaf.subjectX500Principal.name }.getOrDefault("")
        val r = Resolution(
            Mode.PINNED,
            pin = pin,
            detail = "chain not trusted (${probe.failure.ifBlank { "untrusted anchor" }}); " +
                "leaf pinned subject=${subject.take(60)}",
            elapsedMs = elapsed
        )
        store(context, key, r)
        log("XRAY_TLS_PIN", dialHost, dialPort, serverName, r)
        return r
    }

    private fun log(
        marker: String,
        dialHost: String,
        dialPort: Int,
        serverName: String,
        resolution: Resolution
    ) {
        DiagnosticLog.stage(
            marker,
            "endpoint=$dialHost:$dialPort sni=${serverName.take(80)} " +
                "mode=${resolution.mode.name.lowercase()} " +
                "pinPrefix=${resolution.pin.take(12)} " +
                "elapsedMs=${resolution.elapsedMs} detail=${resolution.detail.take(160)}"
        )
    }

    private data class Probe(
        val chain: List<X509Certificate> = emptyList(),
        val failure: String = ""
    )

    /**
     * One bounded handshake with the configured SNI. Verification is disabled
     * for this single probe so an untrusted certificate can be inspected; the
     * chain is judged locally afterwards by [chainTrusted].
     */
    private fun probe(
        host: String,
        port: Int,
        serverName: String,
        deadline: Long,
        handshakeBudgetMs: Int
    ): Probe {
        var socket: Socket? = null
        return try {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<TrustManager>(CaptureTrust), null)
            val raw = Socket()
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(host, port), remaining(CONNECT_TIMEOUT_MS, deadline))
            raw.soTimeout = remaining(handshakeBudgetMs, deadline)
            socket = raw
            val ssl = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            ssl.useClientMode = true
            val params = ssl.sslParameters
            if (serverName.isNotBlank() && !isIpLiteral(serverName)) {
                params.serverNames = listOf(SNIHostName(serverName))
            }
            params.endpointIdentificationAlgorithm = null
            ssl.sslParameters = params
            ssl.soTimeout = remaining(handshakeBudgetMs, deadline)
            val task = executor.submit<Boolean> { ssl.startHandshake(); true }
            val done = runCatching {
                task.get(remaining(handshakeBudgetMs, deadline).toLong(), TimeUnit.MILLISECONDS)
            }.getOrDefault(false)
            if (!done) {
                runCatching { task.cancel(true) }
                return Probe(failure = "handshake timeout")
            }
            val chain = runCatching { ssl.session.peerCertificates }.getOrNull().orEmpty()
                .mapNotNull { it as? X509Certificate }
            Probe(chain = chain)
        } catch (t: Throwable) {
            val cause = generateSequence(t) { it.cause }.last()
            Probe(failure = "${cause.javaClass.simpleName}: ${cause.message.orEmpty().take(100)}")
        } finally {
            runCatching { (socket as? SSLSocket)?.close() }
            runCatching { socket?.close() }
        }
    }

    /**
     * Judge the presented chain against the platform trust anchors. A trusted
     * chain means the profile needs no pin at all; the core will still enforce
     * the hostname through `serverName`.
     */
    private fun chainTrusted(chain: List<X509Certificate>): Boolean {
        if (chain.isEmpty()) return false
        return try {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                ?: return false
            tm.checkServerTrusted(chain.toTypedArray(), chain.first().publicKey.algorithm)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun remaining(budgetMs: Int, deadline: Long): Int =
        minOf(budgetMs.toLong(), deadline - System.currentTimeMillis())
            .coerceAtLeast(200L)
            .toInt()

    /**
     * Accepts the presented chain so a self-signed certificate can be
     * *inspected*; it never decides whether the connection is allowed. The
     * captured chain is judged immediately by [chainTrusted] against the
     * platform trust anchors, and the result either keeps full verification or
     * pins that exact leaf certificate hash. No data is exchanged over this
     * socket and it is closed right after the handshake.
     *
     * `TrustAllX509TrustManager`/`CustomX509TrustManager` lint suppressions are
     * intentional for that reason.
     */
    @SuppressLint("TrustAllX509TrustManager", "CustomX509TrustManager")
    private object CaptureTrust : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4]).append(HEX[v and 0x0F])
        }
        return sb.toString().lowercase(Locale.ROOT)
    }

    private val HEX = "0123456789abcdef".toCharArray()

    private fun isIpLiteral(raw: String): Boolean {
        val host = raw.trim().removeSurrounding("[", "]")
        if (host.isEmpty()) return false
        if (host.contains(':')) return true
        return host.contains('.') && host.all { it.isDigit() || it == '.' }
    }

    /** Test/ops hook: drop every cached decision. */
    fun clearAll(context: Context) {
        runCatching { prefs(context)?.edit()?.clear()?.apply() }
    }
}
