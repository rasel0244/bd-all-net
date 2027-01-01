package com.bdallnet.vpn.core

import com.bdallnet.vpn.core.SlowDnsProbe.TunnelCheck
import com.bdallnet.vpn.core.SlowDnsProbe.HcPath as Path
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.net.CancellationSignal

/** One discovery on one Android network. Never shared across connects or network restarts. */
internal class HcProbePaths(private val mode: ResolverMode) {
    private data class Key(val address: String, val type: DnsType, val mtu: Int)

    private val failed = mutableSetOf<Key>()
    private val unreachable = mutableSetOf<String>()

    fun rejectLiveness(address: String) { unreachable += address }
    fun eligible(address: String) = address !in unreachable

    /** Discovery calls this serially. Only the two disposable clients run concurrently. */
    fun probe(
        primary: ResolverCandidate,
        remaining: List<ResolverCandidate>,
        type: DnsType,
        mtus: List<Int>,
        signal: CancellationSignal?,
        delayMs: Long = HcProbeHedge.DELAY_MS,
        start: (Path, Int, CancellationSignal, (TunnelCheck) -> Unit) -> TunnelCheck
    ): TunnelCheck {
        signal?.throwIfCancelled()
        val first = Path(primary, mtus.first())
        fun Path.key() = Key(candidate.address, type, mtu)
        if (first.key() in failed) return TunnelCheck(false, 0, "already tried in this discovery")

        // Use only the already expanded chain on the same network. A manual
        // primary may use its configured secondary, never an injected public DNS.
        val other = remaining.firstOrNull {
            it.address != primary.address && it.network == primary.network && eligible(it.address) &&
                !SlowDnsNetworkPolicy.isUnusableProbeAddress(it.address) &&
                (mode == ResolverMode.AUTO ||
                    (primary.source == ResolverSource.MANUAL && it.source == ResolverSource.MANUAL)) &&
                Key(it.address, type, first.mtu) !in failed
        }
        val second = if (other != null) Path(other, first.mtu) else {
            // Pull forward one existing fallback. Keep the original profile intact.
            val available = mtus.drop(1).filter { it != first.mtu && Key(primary.address, type, it) !in failed }
            (available.firstOrNull { it == 1000 } ?: available.firstOrNull())?.let { Path(primary, it) }
        }
        val result = HcProbeHedge.run(signal, delayMs, second != null) { attempt, child, accept ->
            val path = if (attempt == 1) first else checkNotNull(second)
            // Attach the path at the proof callback, before native teardown can
            // reorder the two returns. Never associate a failed path with a win.
            fun tagged(check: TunnelCheck) = if (check.ok) check.copy(path = path) else check
            tagged(start(path, attempt, child) { accept(tagged(it)) })
        }
        if (!result.ok) {
            failed += first.key()
            if (second != null) failed += second.key()
        }
        return result
    }
}
