package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Starts the real Xray-core binary with a generated config. */
class XrayRunner(private val context: Context) {

    private var process: Process? = null
    private var tail: ProcessTail? = null
    var socksPort: Int = 0
        private set

    fun start(profile: Profile, endpointHost: String? = null, endpointPort: Int? = null): Int {
        val binary = NativeCores.xrayPath(context)
            ?: throw IllegalStateException("Xray core is missing from this build (arm64-v8a)")

        val port = findFreePort()
        val configFile = File(context.filesDir, "xray-config.json")
        configFile.writeText(buildConfig(profile, port, endpointHost, endpointPort).toString(2))

        val pb = ProcessBuilder(binary, "run", "-c", configFile.absolutePath)
            .redirectErrorStream(true)
            .directory(context.filesDir)
        val env = pb.environment()
        env["XRAY_LOCATION_ASSET"] = File(context.filesDir, "assets").absolutePath

        LogStore.info("Xray: starting core on 127.0.0.1:$port (${profile.protocol.label})")
        val p = pb.start()
        process = p
        tail = ProcessTail(p, "xray") { line ->
            if (line.isNotBlank()) LogStore.info("xray: ${line.trim()}")
        }.also { it.start() }

        // Xray exits quickly with a config/runtime error.
        val ready = waitForTcpPort(port, 15_000) { p.isAlive }
        if (!ready) {
            val detail = tail?.tail()?.takeIf { it.isNotBlank() } ?: "no output"
            stop()
            throw IllegalStateException("Xray core did not start.\n$detail")
        }
        socksPort = port
        LogStore.info("Xray: SOCKS5 inbound ready")
        return port
    }

    fun stop() {
        runCatching { process?.destroy() }
        runCatching { process?.waitFor() }
        process = null
        tail = null
    }

    private fun buildConfig(
        profile: Profile,
        socksPort: Int,
        endpointHost: String? = null,
        endpointPort: Int? = null
    ): JSONObject {
        val host = endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: profile.server.trim()
        val port = endpointPort ?: profile.port

        val streamSettings = JSONObject()
        streamSettings.put("network", if (profile.wsPath.isNotBlank()) "ws" else "tcp")
        if (profile.security.equals("tls", true)) {
            streamSettings.put("security", "tls")
            streamSettings.put("tlsSettings", JSONObject().apply {
                put("serverName", profile.sni.ifBlank { host })
                if (profile.wsPath.isNotBlank()) {
                    put("alpn", JSONArray().put("http/1.1"))
                }
            })
        } else {
            streamSettings.put("security", "none")
        }
        if (profile.wsPath.isNotBlank()) {
            streamSettings.put("wsSettings", JSONObject().apply {
                put("path", profile.wsPath)
                put("host", profile.wsHost.ifBlank { profile.sni.ifBlank { host } })
            })
        }

        val outbound = JSONObject()
        when (profile.protocol) {
            Protocol.VLESS -> {
                outbound.put("protocol", "vless")
                outbound.put("settings", JSONObject().apply {
                    put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", host)
                        put("port", port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", profile.uuid.trim())
                            put("encryption", "none")
                            put("flow", "")
                        }))
                    }))
                })
            }
            Protocol.VMESS -> {
                outbound.put("protocol", "vmess")
                outbound.put("settings", JSONObject().apply {
                    put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", host)
                        put("port", port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", profile.uuid.trim())
                            put("alterId", profile.alterId)
                            put("security", "auto")
                        }))
                    }))
                })
            }
            Protocol.TROJAN -> {
                outbound.put("protocol", "trojan")
                outbound.put("settings", JSONObject().apply {
                    put("servers", JSONArray().put(JSONObject().apply {
                        put("address", host)
                        put("port", port)
                        put("password", profile.password)
                    }))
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
