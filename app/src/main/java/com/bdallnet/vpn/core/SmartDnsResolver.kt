package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import org.json.JSONArray
import org.json.JSONObject

/**
 * Smart Auto DNS selection for the ordinary VPN DNS forwarder.
 *
 * Candidates combine the active non-VPN Android networks' LinkProperties DNS
 * servers (SIM/carrier or Wi-Fi) with the Google, Cloudflare and Quad9 public
 * resolver groups. Every candidate is ranked from genuine DNS query results
 * made through the tunnel by [com.bdallnet.vpn.vpn.DnsForwarder]; nothing is
 * picked from a hard-coded preference or invented latency value.
 *
 * The selected resolver and ranked order are cached per underlying network
 * fingerprint so switching from Wi-Fi to mobile data (or back) reuses that
 * network's own genuine measurement. The SlowDNS tunnel domain, server
 * address, public key and server-side nameservers are never changed here.
 */
class SmartDnsResolver(
    context: Context,
    private val log: (String) -> Unit,
    private val onSelectionChanged: (Selection?) -> Unit
) {
    data class Candidate(
        val address: String,
        val group: String,
        val networkLabel: String = ""
    )

    data class Measurement(
        val address: String,
        val group: String,
        val successes: Int,
        val attempts: Int,
        val medianMs: Long,
        val detail: String
    )

    data class Ranked(
        val address: String,
        val group: String,
        val medianMs: Long,
        val successes: Int,
        val attempts: Int
    ) {
        val reliabilityPct: Int
            get() = if (attempts <= 0) 0 else ((successes * 100) + attempts / 2) / attempts
    }

    data class Selection(
        val address: String,
        val group: String,
        val medianMs: Long,
        val reliabilityPct: Int,
        val fingerprint: String,
        val measuredAt: Long,
        val ranked: List<Ranked>
    )

    private val appContext = context.applicationContext
    private val lock = Any()
    @Volatile private var memory: Selection? = null

    private val networkListener: (String) -> Unit = { reason ->
        synchronized(lock) { memory = null }
        LogStore.info(
            "Smart Auto DNS: $reason — cached selection cleared for this network change"
        )
        runCatching { onSelectionChanged(null) }
    }

    init {
        // Network monitoring itself is started once by BdVpnService.
        SlowDnsProbe.addNetworkListener(networkListener)
    }

    fun close() {
        runCatching { SlowDnsProbe.removeNetworkListener(networkListener) }
    }

    fun currentFingerprint(): String =
        SlowDnsProbe.currentNetworkFingerprint(appContext).ifBlank { "default" }

    /** Live candidates in this order: SIM/Wi-Fi DNS, Google, Cloudflare, Quad9. */
    fun candidates(): List<Candidate> {
        val result = LinkedHashMap<String, Candidate>()
        fun add(raw: String?, group: String, networkLabel: String = "") {
            val address = raw?.trim().orEmpty()
            if (address.isEmpty() || isLoopbackOrUnspecified(address)) return
            val key = address.lowercase()
            if (!result.containsKey(key)) {
                result[key] = Candidate(address, group, networkLabel)
            }
        }
        // Underlying SIM/carrier and Wi-Fi DNS from Android LinkProperties.
        for (server in SlowDnsProbe.underlyingDnsServers(appContext)) {
            add(server.address, server.source.label, server.networkLabel)
        }
        // Public resolver groups. Primary first, then secondary.
        add("8.8.8.8", "Google DNS")
        add("8.8.4.4", "Google DNS")
        add("1.1.1.1", "Cloudflare DNS")
        add("1.0.0.1", "Cloudflare DNS")
        add("9.9.9.9", "Quad9 DNS")
        add("149.112.112.112", "Quad9 DNS")
        return result.values.toList()
    }

    /** Cached selection for the current network, if it exists and is not too old. */
    fun preferredSelection(freshOnly: Boolean = false): Selection? {
        val fingerprint = currentFingerprint()
        if (fingerprint.isBlank()) return null
        val now = System.currentTimeMillis()
        val cached = synchronized(lock) {
            val current = memory
            if (current != null && current.fingerprint == fingerprint) {
                current
            } else {
                load(fingerprint)?.also { memory = it }
            }
        } ?: return null
        val age = (now - cached.measuredAt).coerceAtLeast(0L)
        if (freshOnly && age > CACHE_TTL_MS) return null
        if (age > CACHE_MAX_AGE_MS) return null
        return cached
    }

    fun needsBenchmark(): Boolean =
        preferredSelection(freshOnly = true) == null

    fun rankedAddresses(): List<String> =
        preferredSelection(freshOnly = false)?.ranked?.map { it.address }.orEmpty()

    /** Persist and publish a fresh genuine benchmark result for [fingerprint]. */
    fun recordBenchmark(
        fingerprint: String,
        measurements: List<Measurement>
    ): Selection? {
        val eligible = measurements.filter { it.successes > 0 && it.attempts > 0 }
        if (eligible.isEmpty()) {
            log(
                "Smart Auto DNS: no resolver answered genuine DNS probes through the tunnel " +
                    "(tried ${measurements.size} candidate(s)); keeping automatic fallback"
            )
            return null
        }
        // Consistently reliable resolvers (at least 2 successful real queries)
        // rank ahead of a single lucky reply; within a tier, reliability then
        // measured median latency decide. Less reliable responders stay in the
        // ranked list as automatic fallbacks when the selected resolver fails.
        val ranked = eligible.sortedWith(
            compareByDescending<Measurement> { it.successes >= 2 }
                .thenByDescending { it.successes.toDouble() / it.attempts.toDouble() }
                .thenBy { it.medianMs }
                .thenBy { groupPriority(it.group) }
                .thenBy { it.address }
        ).map {
            Ranked(it.address, it.group, it.medianMs, it.successes, it.attempts)
        }
        val best = ranked.first()
        val selection = Selection(
            address = best.address,
            group = best.group,
            medianMs = best.medianMs,
            reliabilityPct = best.reliabilityPct,
            fingerprint = fingerprint,
            measuredAt = System.currentTimeMillis(),
            ranked = ranked
        )
        save(fingerprint, selection)
        val current = currentFingerprint()
        if (current == fingerprint) {
            synchronized(lock) { memory = selection }
            runCatching { onSelectionChanged(selection) }
            log(
                "Smart Auto DNS: selected ${selection.address} [${selection.group}] " +
                    "${selection.reliabilityPct}% reliable, median ${selection.medianMs} ms " +
                    "(ranked: ${ranked.joinToString { "${it.address}@${it.medianMs}ms" }})"
            )
        } else {
            log(
                "Smart Auto DNS: cached ${selection.address} for the previous network " +
                    "after the underlying network changed during benchmarking"
            )
        }
        return selection
    }

    private fun save(fingerprint: String, selection: Selection) {
        runCatching {
            val ranked = JSONArray()
            for (item in selection.ranked) {
                ranked.put(JSONObject().apply {
                    put("address", item.address)
                    put("group", item.group)
                    put("medianMs", item.medianMs)
                    put("successes", item.successes)
                    put("attempts", item.attempts)
                })
            }
            val obj = JSONObject().apply {
                put("fingerprint", selection.fingerprint)
                put("address", selection.address)
                put("group", selection.group)
                put("medianMs", selection.medianMs)
                put("reliabilityPct", selection.reliabilityPct)
                put("measuredAt", selection.measuredAt)
                put("ranked", ranked)
            }
            appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(key(fingerprint), obj.toString())
                .apply()
        }
    }

    private fun load(fingerprint: String): Selection? {
        return try {
            val raw = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(key(fingerprint), null) ?: return null
            val obj = JSONObject(raw)
            if (obj.optString("fingerprint") != fingerprint) return null
            val arr = obj.optJSONArray("ranked") ?: JSONArray()
            val ranked = ArrayList<Ranked>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val address = item.optString("address").trim()
                if (address.isEmpty()) continue
                ranked += Ranked(
                    address = address,
                    group = item.optString("group", "DNS"),
                    medianMs = item.optLong("medianMs", 0L),
                    successes = item.optInt("successes", 1),
                    attempts = item.optInt("attempts", 1).coerceAtLeast(1)
                )
            }
            if (ranked.isEmpty()) return null
            Selection(
                address = obj.optString("address", ranked.first().address),
                group = obj.optString("group", ranked.first().group),
                medianMs = obj.optLong("medianMs", ranked.first().medianMs),
                reliabilityPct = obj.optInt("reliabilityPct", ranked.first().reliabilityPct),
                fingerprint = fingerprint,
                measuredAt = obj.optLong("measuredAt", 0L),
                ranked = ranked
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun key(fingerprint: String): String {
        // Stable, bounded key; the full fingerprint is verified inside the JSON.
        var hash = 0x811c9dc5.toInt()
        for (ch in fingerprint) {
            hash = (hash xor ch.code) * 0x01000193
        }
        return "network_" + Integer.toHexString(hash)
    }

    private fun groupPriority(group: String): Int = when {
        group.startsWith("SIM", ignoreCase = true) -> 0
        group.startsWith("Wi-Fi", ignoreCase = true) -> 1
        group.startsWith("Google", ignoreCase = true) -> 2
        group.startsWith("Cloudflare", ignoreCase = true) -> 3
        group.startsWith("Quad9", ignoreCase = true) -> 4
        else -> 5
    }

    private fun isLoopbackOrUnspecified(address: String): Boolean {
        val value = address.trim().removePrefix("[").removeSuffix("]").lowercase()
        if (value.isEmpty()) return true
        return value == "localhost" || value == "::1" || value == "::" ||
            value == "0:0:0:0:0:0:0:1" || value == "0.0.0.0" || value.startsWith("127.")
    }

    companion object {
        private const val PREFS = "bd_smart_dns"
        /** Full re-benchmark interval on an unchanged network. */
        private const val CACHE_TTL_MS = 30 * 60 * 1000L
        /** A stale per-network measurement may still guide fallback for this long. */
        private const val CACHE_MAX_AGE_MS = 6 * 60 * 60 * 1000L
    }
}
