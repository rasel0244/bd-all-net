package com.bdallnet.vpn.core

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.Network
import android.os.ParcelFileDescriptor
import com.bdallnet.vpn.data.DiagnosticLog
import com.bdallnet.vpn.data.LogStore
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

/** Transfers a UDP socket bound to one Android Network to a native child. */
internal class AndroidBoundUdpSocketBroker(
    private val network: Network,
    private val ipv6: Boolean,
    private val ownerLabel: String
) {
    private val socketName = "bdallnet-hc-${java.util.UUID.randomUUID()}"
    private val server = LocalServerSocket(socketName)
    val address: String = "@$socketName"
    @Volatile private var closed = false
    @Volatile private var worker: Thread? = null
    @Volatile private var pendingClient: LocalSocket? = null

    @Volatile private var child: Process? = null
    private val changed: (String) -> Unit = {
        if (!closed && network != SlowDnsProbe.selectedNetwork()) {
            runCatching { child?.destroyForcibly() }
            close()
        }
    }

    @Synchronized fun start(process: Process) {
        check(!closed && child == null)
        child = process
        SlowDnsProbe.addNetworkListener(changed)
        changed("start")
        check(!closed) { "HC network changed before socket transfer" }
        worker = Thread({
            var client: LocalSocket? = null
            var udp: DatagramSocket? = null
            var descriptor: ParcelFileDescriptor? = null
            try {
                val poll = android.system.StructPollfd().apply {
                    fd = server.fileDescriptor
                    events = android.system.OsConstants.POLLIN.toShort()
                }
                check(android.system.Os.poll(arrayOf(poll), 5000) > 0) { "HC socket handoff timed out" }
                client = server.accept()
                pendingClient = client
                if (closed) return@Thread
                val peer = client.peerCredentials
                check(peer.uid == android.os.Process.myUid())
                val pid = runCatching { (Process::class.java.getMethod("pid").invoke(process) as Number).toInt() }.getOrNull()
                check(pid == null || pid == peer.pid) { "Unexpected HC socket peer" }
                client.soTimeout = 5_000
                udp = DatagramSocket(null)
                udp.bind(InetSocketAddress(InetAddress.getByName(if (ipv6) "::" else "0.0.0.0"), 0))
                SlowDnsProbe.protectHcSocket(udp)
                network.bindSocket(udp)
                descriptor = ParcelFileDescriptor.fromDatagramSocket(udp)
                check(!closed && network == SlowDnsProbe.selectedNetwork() && process.isAlive)
                client.setFileDescriptorsForSend(arrayOf(descriptor.fileDescriptor))
                client.outputStream.write(1)
                client.outputStream.flush()
                client.setFileDescriptorsForSend(null)
                if (client.inputStream.read() != 1) {
                    throw IllegalStateException("HC child did not acknowledge bound UDP socket")
                }
                check(!closed && network == SlowDnsProbe.selectedNetwork())
                DiagnosticLog.stage("HC_NETWORK_SOCKET_BOUND", "$ownerLabel network=${network.networkHandle} ipv6=$ipv6")
            } catch (t: Throwable) {
                if (!closed) {
                    runCatching { process.destroyForcibly() }
                    LogStore.error("$ownerLabel: could not bind UDP socket to selected Android Network: ${t.message}")
                    DiagnosticLog.stage("HC_NETWORK_SOCKET_FAILED", t.message ?: t.javaClass.simpleName)
                }
            } finally {
                runCatching { server.close() }
                pendingClient = null
                runCatching { client?.close() }
                runCatching { descriptor?.close() }
                runCatching { udp?.close() }
            }
        }, "hc-network-socket-broker").apply { isDaemon = true; start() }
    }

    @Synchronized fun close() {
        if (closed) return
        closed = true
        SlowDnsProbe.removeNetworkListener(changed)
        child = null
        runCatching { server.close() }
        runCatching { pendingClient?.close() }
        runCatching { worker?.interrupt() }
    }
}
