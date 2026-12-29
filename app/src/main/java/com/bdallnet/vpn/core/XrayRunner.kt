package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/** Starts the real Xray-core binary with a generated config. */
class XrayRunner(private val context: Context) {

    private val stateLock = Any()
    private var process: Process? = null
    private var tail: ProcessTail? = null
    @Volatile private var stopped = false

    var socksPort: Int = 0
        private set

    fun start(
        profile: Profile,
        endpointHost: String? = null,
        endpointPort: Int? = null,
        multiplex: Boolean = false
    ): Int {
        val binary = NativeCores.xrayPath(context)
            ?: throw IllegalStateException("Xray core is missing from this build")
        if (stopped) throw IllegalStateException("Xray core start was cancelled")

        val port = findFreePort()
        val configFile = File(context.filesDir, "xray-config.json")
        configFile.writeText(
            buildConfig(profile, port, endpointHost, endpointPort, multiplex).toString(2)
        )

        val pb = ProcessBuilder(binary, "run", "-c", configFile.absolutePath)
            .redirectErrorStream(true)
            .directory(context.filesDir)
        val env = pb.environment()
        env["XRAY_LOCATION_ASSET"] = File(context.filesDir, "assets").absolutePath

        LogStore.info("Xray: starting core on 127.0.0.1:$port (${profile.protocol.label})")
        val p = pb.start()
        val tailRunner = ProcessTail(p, "xray") { line ->
            if (line.isNotBlank()) LogStore.info("xray: ${line.trim()}")
        }
        synchronized(stateLock) {
            if (stopped) {
                runCatching { p.destroyForcibly() }
                throw IllegalStateException("Xray core start was cancelled")
            }
            process = p
            tail = tailRunner
        }
        tailRunner.start()

        // Xray exits quickly with a config/runtime error.
        val ready = waitForTcpPort(port, 15_000) { p.isAlive && !stopped }
        if (!ready) {
            val detail = tailRunner.tail().takeIf { it.isNotBlank() } ?: "no output"
            stop()
            if (stopped) throw IllegalStateException("Xray core start was cancelled")
            throw IllegalStateException("Xray core did not start.\n$detail")
        }
        if (stopped) {
            stop()
            throw IllegalStateException("Xray core start was cancelled")
        }
        socksPort = port
        LogStore.info("Xray: SOCKS5 inbound ready")
        return port
    }

    /** True while the real Xray process is still running (not stopped/closed). */
    fun isAlive(): Boolean = synchronized(stateLock) {
        !stopped && process?.isAlive == true
    }

    fun stop() {
        val p: Process?
        val t: ProcessTail?
        synchronized(stateLock) {
            stopped = true
            p = process
            t = tail
            process = null
            tail = null
        }
        if (p != null) {
            runCatching { p.destroy() }
            runCatching {
                if (!p.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                    p.waitFor(1000, TimeUnit.MILLISECONDS)
                }
            }
        }
        t?.stop()
    }

    private fun buildConfig(
        profile: Profile,
        socksPort: Int,
        endpointHost: String? = null,
        endpointPort: Int? = null,
        multiplex: Boolean = false
    ): JSONObject {
        val targetHost = profile.server.trim()
        val host = endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: targetHost
        val port = endpointPort ?: profile.port

        val streamSettings = JSONObject()
        streamSettings.put("network", if (profile.wsPath.isNotBlank()) "ws" else "tcp")
        if (profile.security.equals("tls", true)) {
            streamSettings.put("security", "tls")
            // The tunnel endpoint is 127.0.0.1, but TLS/SNI must still be the
            // real remote server name, never the loopback address.
            val serverName = profile.sni.trim().ifBlank { targetHost }
            streamSettings.put("tlsSettings", JSONObject().apply {
                put("serverName", serverName)
                val fingerprint = profile.tlsFingerprint.trim().lowercase()
                if (fingerprint.isNotBlank() && fingerprint != "none") {
                    put("fingerprint", fingerprint)
                }
                val alpnValues = if (profile.alpn.isBlank()) {
                    // Legacy profiles without an explicit ALPN field keep the
                    // original behavior: http/1.1 only for WebSocket.
                    if (profile.wsPath.isNotBlank()) listOf("http/1.1") else emptyList()
                } else {
                    profile.alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                }
                if (alpnValues.isNotEmpty()) {
                    put("alpn", JSONArray().apply { alpnValues.forEach { put(it) } })
                }
                if (profile.allowInsecure) {
                    put("allowInsecure", true)
                }
            })
        } else {
            streamSettings.put("security", "none")
        }
        if (profile.wsPath.isNotBlank()) {
            streamSettings.put("wsSettings", JSONObject().apply {
                put("path", profile.wsPath)
                put("host", profile.wsHost.trim().ifBlank { profile.sni.trim().ifBlank { targetHost } })
            })
        }
        // Keep long-lived tunnel sockets responsive and healthy on mobile
        // networks without changing the protocol or server configuration.
        streamSettings.put("sockopt", JSONObject().apply {
            put("tcpNoDelay", true)
            put("tcpKeepAliveInterval", 30)
        })

        val outbound = JSONObject()
        // Xray-core 26.12+ uses flat outbound settings ("address"/"port" at
        // the top of settings); the legacy vnext/servers arrays were removed.
        when (profile.protocol) {
            Protocol.VLESS -> {
                outbound.put("protocol", "vless")
                outbound.put("settings", JSONObject().apply {
                    put("address", host)
                    put("port", port)
                    put("id", profile.uuid.trim())
                    put("encryption", profile.vlessEncryption.trim().ifBlank { "none" })
                    put("flow", "")
                    if (multiplex) {
                        // Xray 26.12 multiplex pools logical streams over one
                        // physical connection. Measured on the live server:
                        // repeated request latency ~3.3s -> ~1.3s and 4-stream
                        // aggregate ~580 KB/s -> ~1.0 MB/s. Caller disables
                        // this and falls back if a server rejects mux.
                        put("multiplex", JSONObject().apply {
                            put("maxInnerConns", 8)
                        })
                    }
                })
            }
            Protocol.VMESS -> {
                outbound.put("protocol", "vmess")
                outbound.put("settings", JSONObject().apply {
                    put("address", host)
                    put("port", port)
                    put("id", profile.uuid.trim())
                    put("security", profile.vmessSecurity.ifBlank { "auto" })
                    if (multiplex) {
                        put("multiplex", JSONObject().apply {
                            put("maxInnerConns", 8)
                        })
                    }
                })
            }
            Protocol.TROJAN -> {
                outbound.put("protocol", "trojan")
                outbound.put("settings", JSONObject().apply {
                    put("address", host)
                    put("port", port)
                    put("password", profile.password)
                })
            }
            else -> throw IllegalArgumentException("${profile.protocol.label} is not handled by Xray")
        }
        outbound.put("streamSettings", streamSettings)
        outbound.put("tag", "proxy")

        return JSONObject().apply {
            put("log", JSONObject().put("loglevel", "warning"))
            put("inbounds", JSONArray().put(JSONObject().apply {
                put("tag", "socks-in")
                put("listen", "127.0.0.1")
                put("port", socksPort)
                put("protocol", "socks")
                put("settings", JSONObject().apply {
                    put("auth", "noauth")
                    put("udp", false)
                })
            }))
            put("outbounds", JSONArray().put(outbound))
        }
    }

    private fun findFreePort(): Int =
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
}
