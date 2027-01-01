package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import com.bdallnet.vpn.net.Duplex
import com.bdallnet.vpn.net.Socks5Connector
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/** Only the result and the normal resolver selection cache survive a check. */
internal class PreTunDns(
    private val token: CancellationSignal,
    private val tunnel: Socks5Connector,
    private val newForwarder: (Transport) -> DnsForwarder
) {
    // Discovery can return while another candidate is still opening a socket
    // or waiting for admission. Close its connector first, then drain those
    // calls before allowing establish(). Late workers see a closed connector.
    internal class Transport(private val sockets: Socks5Connector) {
        private val calls = ReentrantReadWriteLock()
        fun openTcp(host: String, port: Int, timeout: Int): Duplex = calls.read {
            sockets.openTcp(host, port, timeout)
        }
        fun queryUdp(host: String, port: Int, query: ByteArray, timeout: Int): ByteArray = calls.read {
            sockets.queryUdp(host, port, query, timeout)
        }
        fun drain() = calls.write { Unit }
    }

    private fun checkOnce(check: (DnsForwarder) -> DnsForwarder.ProbeResult?): DnsForwarder.ProbeResult? {
        token.throwIfCancelled()
        val result = tunnel.newProbeConnector().use { sockets ->
            val transport = Transport(sockets)
            val dns = newForwarder(transport)
            val cancel: () -> Unit = { sockets.close(); dns.close() }
            token.onCancel(cancel)
            try {
                token.throwIfCancelled()
                check(dns)
            } finally {
                token.removeOnCancel(cancel)
                dns.close()
                sockets.close()
                transport.drain()
            }
        }
        token.throwIfCancelled()
        return result
    }

    fun verify(
        initialMs: Long,
        onCached: (DnsForwarder.ProbeResult?) -> Unit,
        discover: (DnsForwarder) -> DnsForwarder.ProbeResult
    ): DnsForwarder.ProbeResult {
        val cached = try {
            checkOnce { it.probeCachedSelection(initialMs) }
        } catch (e: ConnectionCancelledException) {
            throw e
        } catch (e: Exception) {
            DnsForwarder.ProbeResult(false, "Cached DNS check failed: ${e.javaClass.simpleName}")
        }
        token.throwIfCancelled()
        onCached(cached)
        token.throwIfCancelled()
        if (cached?.ok == true) return cached
        return requireNotNull(checkOnce { dns ->
            cached?.exhaustedTcp?.let(dns::skipExhaustedTcpOnce)
            discover(dns)
        })
    }
}
