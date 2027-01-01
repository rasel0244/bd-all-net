package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.DiagnosticLog
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.model.Profile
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
        val dialHost = endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: profile.server.trim()
        val dialPort = endpointPort ?: profile.port
        val tls = resolveTls(profile, dialHost, dialPort)
        val configJson = XrayConfigBuilder.build(
            profile = profile,
            socksPort = port,
            endpointHost = endpointHost,
            endpointPort = endpointPort,
            multiplex = multiplex,
            pin = tls.pin
        )
        configFile.writeText(configJson)
        val config = JSONObject(configJson)
        val routing = config.optJSONObject("routing")
        val outboundMode = when {
            profile.wsPath.isNotBlank() && profile.security.equals("tls", true) -> "ws+tls"
            profile.wsPath.isNotBlank() -> "ws+none"
            profile.security.equals("tls", true) -> "tcp+tls"
            else -> "tcp+none"
        }
        DiagnosticLog.stage(
            "XRAY_ROUTING",
            "outboundTag=proxy outbound=$outboundMode endpoint=${endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: profile.server}:${endpointPort ?: profile.port} " +
                "transportPort=${outboundPort(profile, endpointPort)} security=${profile.security.trim().lowercase().ifBlank { "none" }} " +
                "domainStrategy=${routing?.optString("domainStrategy").orEmpty()} " +
                "rules=port53->proxy sniffing=disabled udp=${true}"
        )

        val pb = ProcessBuilder(binary, "run", "-c", configFile.absolutePath)
            .redirectErrorStream(true)
            .directory(context.filesDir)
        val env = pb.environment()
        env["XRAY_LOCATION_ASSET"] = File(context.filesDir, "assets").absolutePath

        val endpoint = "${endpointHost?.trim()?.takeIf { it.isNotBlank() } ?: profile.server}:${endpointPort ?: profile.port}"
        DiagnosticLog.stage(
            "XRAY_STARTED",
            "protocol=${profile.protocol.label} localSocksPort=$port outbound=$endpoint " +
                "network=${if (profile.wsPath.isNotBlank()) "ws" else "tcp"} " +
                "tls=${profile.security.equals("tls", true)}"
        )
        LogStore.info(
            "Xray: starting core on 127.0.0.1:$port (${profile.protocol.label}) " +
                "outbound=$endpoint"
        )
        val p = pb.start()
        DiagnosticLog.stage(
            "XRAY_PROCESS_LAUNCHED",
            "pid=${processPid(p)} localSocksPort=$port"
        )
        val tailRunner = ProcessTail(p, "xray") { line ->
            DiagnosticLog.xray(line)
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
            if (tls.hasPin && looksLikeTlsRejection(detail)) {
                // The pinned certificate changed (renewal/rotation). Drop the
                // cached pin so the next attempt captures the new one instead
                // of failing forever.
                XrayTlsPin.invalidate(context, profile, endpointHost, endpointPort)
            }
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
        DiagnosticLog.stage(
            "XRAY_SOCKS_READY",
            "localSocksPort=$port pid=${processPid(p)}"
        )
        return port
    }

    /**
     * Real pid of the core process, or -1 when the platform cannot report it.
     * `Process.pid()` returns an int; casting that reflection result to Long
     * threw for every launch, so the diagnostic always printed pid=-1 and a
     * dead core could not be told apart from a live one.
     */
    private fun processPid(p: Process): Long = try {
        (p.javaClass.getMethod("pid").invoke(p) as? Number)?.toLong() ?: -1L
    } catch (_: Throwable) {
        -1L
    }

    /** True while the real Xray process is still running (not stopped/closed). */
    fun isAlive(): Boolean = synchronized(stateLock) {
        !stopped && process?.isAlive == true
    }

    fun watchExit(callback: () -> Unit) = synchronized(stateLock) {
        tail?.onExit = callback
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
            try {
                if (!p.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                    p.waitFor(1000, TimeUnit.MILLISECONDS)
                }
            } catch (_: InterruptedException) {
                runCatching { p.destroyForcibly() }
                Thread.currentThread().interrupt()
            }
        }
        t?.stop()
    }

    /**
     * Resolve how TLS is set up for this connect.
     *
     * `tlsSettings.allowInsecure` was removed from the bundled core, so a
     * profile that requested it is upgraded rather than degraded: if the
     * certificate verifies against the system CAs the profile simply gets real
     * verification, otherwise the leaf certificate is pinned. The pin is only
     * computed for such profiles, so a normal profile never pays for a probe.
     */
    private fun resolveTls(profile: Profile, dialHost: String, dialPort: Int): XrayTlsPin.Resolution {
        if (!XrayConfigBuilder.usesTls(profile)) {
            return XrayTlsPin.Resolution(XrayTlsPin.Mode.UNAVAILABLE, detail = "security=none")
        }
        if (!profile.allowInsecure) {
            DiagnosticLog.stage(
                "XRAY_TLS_MODE",
                "mode=system-ca reason=default profile=${profile.id}"
            )
            return XrayTlsPin.Resolution(XrayTlsPin.Mode.VERIFIED, detail = "system CA verification")
        }
        val resolution = XrayTlsPin.resolve(context, profile, dialHost, dialPort)
        when (resolution.mode) {
            XrayTlsPin.Mode.PINNED -> LogStore.info(
                "Xray: TLS pinned to this server's certificate " +
                    "(allow-insecure profile, verification kept)"
            )
            XrayTlsPin.Mode.VERIFIED -> LogStore.info(
                "Xray: server certificate verifies normally; secure TLS kept " +
                    "(allow-insecure profile)"
            )
            XrayTlsPin.Mode.UNAVAILABLE -> LogStore.warn(
                "Xray: relaxed TLS was requested but this core cannot skip " +
                    "verification. Falling back to secure verification: ${resolution.detail}"
            )
        }
        DiagnosticLog.stage(
            "XRAY_TLS_MODE",
            "mode=${if (resolution.mode == XrayTlsPin.Mode.PINNED) "pin" else "system-ca"} " +
                "allowInsecure=${profile.allowInsecure} pinPrefix=${resolution.pin.take(12)} " +
                "elapsedMs=${resolution.elapsedMs} cached=${resolution.fromCache} " +
                "detail=${resolution.detail.take(120)}"
        )
        return resolution
    }

    private fun outboundPort(profile: Profile, endpointPort: Int?): Int =
        endpointPort ?: profile.port

    /**
     * True when the core output indicates the peer certificate no longer
     * matches the stored pin, i.e. the certificate was rotated. Only then is the
     * cached pin discarded; any other failure keeps it for the next attempt.
     */
    private fun looksLikeTlsRejection(detail: String): Boolean {
        val text = detail.lowercase()
        // Only a genuine certificate/pin rejection means the pinned leaf
        // changed. A generic "handshake" or "tls:" mention also happens on a
        // plain network failure, and throwing away a good pin there would cost
        // an extra probe on the very next attempt.
        return listOf(
            "certificate",
            "pinnedpeercert",
            "x509",
            "unknowncertificateauthority",
            "bad_certificate"
        ).any { text.contains(it) }
    }

    private fun findFreePort(): Int =
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
}
