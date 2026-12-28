package com.bdallnet.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.bdallnet.vpn.MainActivity
import com.bdallnet.vpn.R
import com.bdallnet.vpn.core.DnsttRunner
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.core.SmartDnsResolver
import com.bdallnet.vpn.core.XrayRunner
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.data.UsageRepository
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import com.bdallnet.vpn.net.ConnectivityChecker
import com.bdallnet.vpn.net.ProxyConnector
import com.bdallnet.vpn.net.Socks5Connector
import com.bdallnet.vpn.net.SshConnector
import java.util.concurrent.atomic.AtomicLong

class BdVpnService : VpnService() {

    /** Official BD All Net logo shown as the notification large icon. */
    private val notificationLargeIcon by lazy {
        BitmapFactory.decodeResource(resources, R.drawable.ic_notification_large)
    }

    companion object {
        const val ACTION_CONNECT = "com.bdallnet.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "com.bdallnet.vpn.action.DISCONNECT"
        const val EXTRA_PROFILE = "profile_id"

        private const val CHANNEL_ID = "bd_vpn_status"
        private const val NOTIFICATION_ID = 1101
        private const val MTU = 1500
        private const val WORKER_JOIN_TIMEOUT_MS = 3000L
        private const val CONNECT_TIMEOUT_STANDARD_MS = 60_000L
        private const val CONNECT_TIMEOUT_SLOWDNS_MS = 180_000L
        private const val VERIFY_INTERVAL_MS = 15_000L
        private const val VERIFY_TIMEOUT_MS = 12_000L
        private const val INITIAL_VERIFY_TIMEOUT_STANDARD_MS = 20_000L
        private const val INITIAL_VERIFY_TIMEOUT_SLOWDNS_MS = 40_000L
        /** Consecutive failed probes required before the tunnel is restarted. */
        private const val VERIFY_FAILURES_BEFORE_RECONNECT = 3
        /** Minimum time an established tunnel stays up while probes are failing. */
        private const val OFFLINE_GRACE_MS = 30_000L
        /** Let a new underlying network settle before probing after a callback. */
        private const val NETWORK_VERIFY_DEBOUNCE_MS = 1_000L
        private const val MAX_AUTO_RECONNECT = 8
        private const val AUTO_RECONNECT_BASE_MS = 3_000L
        private const val AUTO_RECONNECT_MAX_MS = 60_000L
        private const val NETWORK_RECONNECT_COOLDOWN_MS = 12_000L
        /** Let a new underlying network settle before re-benchmarking HC modes. */
        private const val HC_NETWORK_REEVAL_DEBOUNCE_MS = 20_000L
        private const val HC_NETWORK_REEVAL_COOLDOWN_MS = 90_000L
        private const val DNS_TIMEOUT_STANDARD_MS = 6_000L
        private const val DNS_TIMEOUT_SLOWDNS_MS = 12_000L

        fun connect(context: Context, profileId: String) {
            val intent = Intent(context, BdVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_PROFILE, profileId)
            }
            runCatching { ContextCompat.startForegroundService(context, intent) }
                .onFailure {
                    LogStore.error("Could not start VPN service: ${it.message}")
                }
        }

        fun disconnect(context: Context) {
            val intent = Intent(context, BdVpnService::class.java)
                .setAction(ACTION_DISCONNECT)
            runCatching { ContextCompat.startForegroundService(context, intent) }
                .recoverCatching { context.startService(intent) }
                .onFailure {
                    LogStore.warn("Disconnect request failed: ${it.message}")
                }
        }
    }

    /**
     * One connection attempt, its resources and its cancellation token. Every
     * resource is attached before use so a DISCONNECT from any phase can close
     * it immediately and a late worker can never publish a new tunnel.
     */
    private class ConnectSession(
        val id: Long,
        val profile: Profile,
        val autoReconnect: Boolean
    ) {
        val token = CancellationSignal()
        private val lock = Any()

        @Volatile var cancelled = false
        @Volatile var worker: Thread? = null
        /** Cleared once the data path is started so initial verification is not killed as a connect timeout. */
        @Volatile var watchdogArmed = true
        /** Set by the watchdog so a cancelled connect is reported as a timeout. */
        @Volatile var failureMessage: String? = null

        private var ticker: Thread? = null
        private var verifier: Thread? = null
        private var tun: ParcelFileDescriptor? = null
        private var stack: Tun2Socks? = null
        private var connector: ProxyConnector? = null
        private var xray: XrayRunner? = null
        private var dnstt: DnsttRunner? = null
        private var smartDns: SmartDnsResolver? = null

        private val verificationLock = Object()
        private var verificationWakeRequested = false
        private var lastNetworkChangeReason: String? = null

        fun cancel() {
            synchronized(lock) {
                if (cancelled) return
                cancelled = true
            }
            token.cancel()
            synchronized(verificationLock) {
                verificationWakeRequested = true
                verificationLock.notifyAll()
            }
            runCatching { ticker?.interrupt() }
            runCatching { verifier?.interrupt() }
            val w = worker
            // A failing worker tears itself down; interrupting it here would
            // abort the bounded process waits inside the runners.
            if (w !== Thread.currentThread()) runCatching { w?.interrupt() }
        }

        /** Ask the running verifier to probe now instead of waiting for its timer. */
        fun requestVerificationNow(reason: String) {
            synchronized(verificationLock) {
                verificationWakeRequested = true
                lastNetworkChangeReason = reason
                verificationLock.notifyAll()
            }
        }

        /**
         * Wait up to [intervalMs] for the normal verification timer. Returns
         * null on timeout/cancellation, or the network-change reason when a
         * callback asked for an early check.
         */
        fun awaitNextVerification(intervalMs: Long): String? {
            val deadline = SystemClock.elapsedRealtime() + intervalMs
            synchronized(verificationLock) {
                while (!cancelled && !verificationWakeRequested) {
                    val remaining = deadline - SystemClock.elapsedRealtime()
                    if (remaining <= 0L) return null
                    try {
                        verificationLock.wait(remaining)
                    } catch (_: InterruptedException) {
                        if (cancelled) return null
                    }
                }
                if (cancelled) return null
                verificationWakeRequested = false
                val reason = lastNetworkChangeReason ?: "network changed"
                lastNetworkChangeReason = null
                return reason
            }
        }

        fun attachConnector(c: ProxyConnector): Boolean = synchronized(lock) {
            if (cancelled) false else {
                connector = c
                true
            }
        }

        fun attachTun(pfd: ParcelFileDescriptor): Boolean = synchronized(lock) {
            if (cancelled) false else {
                tun = pfd
                true
            }
        }

        fun attachStack(s: Tun2Socks): Boolean = synchronized(lock) {
            if (cancelled) false else {
                stack = s
                true
            }
        }

        fun attachXray(r: XrayRunner): Boolean = synchronized(lock) {
            if (cancelled) false else {
                xray = r
                true
            }
        }

        fun attachDnstt(r: DnsttRunner): Boolean = synchronized(lock) {
            if (cancelled) false else {
                dnstt = r
                true
            }
        }

        fun attachSmartDns(r: SmartDnsResolver): Boolean = synchronized(lock) {
            if (cancelled) false else {
                smartDns = r
                true
            }
        }

        fun attachTicker(t: Thread): Boolean = synchronized(lock) {
            if (cancelled) false else {
                ticker = t
                true
            }
        }

        fun attachVerifier(t: Thread): Boolean = synchronized(lock) {
            if (cancelled) false else {
                verifier = t
                true
            }
        }

        fun stackHealthy(): Boolean = synchronized(lock) { stack?.isHealthy() ?: true }

        /**
         * Returns a concrete reason when the established tunnel is genuinely
         * gone (TUN data path thread stopped, or the real Xray / SlowDNS
         * native client process exited), otherwise null. Merely failing one
         * internet probe is NOT a structural failure and is handled by the
         * verifier's grace period instead.
         */
        fun tunnelFailureReason(): String? = synchronized(lock) {
            if (cancelled) return null
            stack?.let { if (!it.isHealthy()) return "Tunnel data path stopped" }
            xray?.let { if (!it.isAlive()) return "Xray core stopped" }
            dnstt?.let { if (!it.isAlive()) return "SlowDNS client stopped" }
            null
        }

        fun teardownAndWait(joinTimeoutMs: Long = WORKER_JOIN_TIMEOUT_MS) {
            cancel()
            val resources: Resources = synchronized(lock) {
                val snapshot = Resources(connector, stack, tun, xray, dnstt, smartDns, ticker, verifier)
                connector = null
                stack = null
                tun = null
                xray = null
                dnstt = null
                smartDns = null
                ticker = null
                verifier = null
                snapshot
            }
            runCatching { resources.ticker?.interrupt() }
            runCatching { resources.verifier?.interrupt() }
            // Close active sockets/channels first so blocked readers return.
            resources.connector?.let { runCatching { it.close() } }
            if (resources.stack != null) {
                // Tun2Socks.stop() closes the VPN ParcelFileDescriptor itself.
                runCatching { resources.stack.stop() }
            }
            resources.smartDns?.let { runCatching { it.close() } }
            // Idempotent; guarantees the system VPN interface is released even
            // if the stack failed before it could close the descriptor.
            resources.tun?.let { runCatching { it.close() } }
            resources.xray?.let { runCatching { it.stop() } }
            resources.dnstt?.let { runCatching { it.stop() } }
            val w = worker
            if (joinTimeoutMs > 0 && w != null && w !== Thread.currentThread()) {
                runCatching { w.join(joinTimeoutMs) }
                if (w.isAlive) runCatching { w.interrupt() }
            }
        }

        private data class Resources(
            val connector: ProxyConnector?,
            val stack: Tun2Socks?,
            val tun: ParcelFileDescriptor?,
            val xray: XrayRunner?,
            val dnstt: DnsttRunner?,
            val smartDns: SmartDnsResolver?,
            val ticker: Thread?,
            val verifier: Thread?
        )
    }

    private val uploadBytes = AtomicLong(0)
    private val downloadBytes = AtomicLong(0)
    @Volatile private var xrayMultiplexDisabledKey: String? = null
    private val stateLock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var session: ConnectSession? = null
    private var pendingProfile: Profile? = null
    private var pendingProfileAuto = false
    private var pendingProfileDelayMs = 0L
    private var autoReconnectAttempts = 0
    private var autoReconnectTriggered = false
    private var lastNetworkReconnectAt = 0L
    private var lastHcReevalAt = 0L
    private var hcReevalGeneration = 0L
    private var reconnectGeneration = 0L
    private var destroyed = false
    private var nextSessionId = 0L

    private val resolverNetworkListener: (String) -> Unit = { reason ->
        onResolverNetworkChanged(reason)
    }

    override fun onCreate() {
        super.onCreate()
        UsageRepository.load()
        // DNS probe sockets are explicitly protected from our own VPN and then
        // bound to a non-VPN underlying mobile/Wi-Fi network in SlowDnsProbe.
        SlowDnsProbe.setSocketProtector { socket ->
            runCatching { protect(socket) }.getOrDefault(false)
        }
        SlowDnsProbe.addNetworkListener(resolverNetworkListener)
        SlowDnsProbe.startNetworkMonitoring(this)
    }

    /**
     * Underlying network changes are advisory, never a reason to tear down a
     * healthy tunnel. While CONNECTING, an automatic SlowDNS profile may need
     * to restart resolver detection; once CONNECTED the verifier probes the
     * existing tunnel first and only reconnects if real checks keep failing
     * through the grace period.
     */
    private fun onResolverNetworkChanged(reason: String) {
        val current: ConnectSession? = synchronized(stateLock) { session }
        val profile = current?.profile ?: return
        // Both first-class SlowDNS profiles and Xray profiles tunneled through
        // SlowDNS depend on the automatically detected resolver.
        val usesSlowDnsTunnel = profile.protocol == Protocol.SLOWDNS ||
            (profile.protocol.usesXray && profile.usesDnstt)
        val autoResolver = usesSlowDnsTunnel && profile.resolverMode == ResolverMode.AUTO
        val phase = VpnStatus.phase.value
        val now = System.currentTimeMillis()
        when (phase) {
            VpnPhase.CONNECTING -> {
                if (autoResolver && claimNetworkReconnect(now, NETWORK_RECONNECT_COOLDOWN_MS)) {
                    LogStore.info("SlowDNS: $reason — retrying automatic resolver detection")
                    scheduleAutoReconnect(
                        profile,
                        "SlowDNS: mobile network changed; re-detecting DNS resolver",
                        allowConnecting = true,
                        immediate = true
                    )
                }
            }
            VpnPhase.CONNECTED -> {
                // Do not disconnect here. A brief handoff or validation update
                // may leave the tunnel fully usable; waking the verifier gives
                // it a chance to prove connectivity before any reconnect.
                LogStore.info("Network change detected ($reason) — verifying tunnel before any reconnect")
                current.requestVerificationNow(reason)
                // For AUTO HC SlowDNS profiles the saved benchmark is scoped
                // to the underlying network fingerprint. After a genuine
                // network change and a stable-handoff debounce, run one
                // controlled reconnect so the fresh connect re-benchmarks
                // RX/VX/FT on the new network; repeated callbacks are coalesced.
                scheduleHcModeReevaluation(current, profile, reason)
            }
            else -> Unit
        }
    }

    private fun isHcAutoSlowDnsProfile(profile: Profile): Boolean {
        val slowDns = profile.protocol == Protocol.SLOWDNS ||
            (profile.protocol.usesXray && profile.usesDnstt)
        return slowDns && profile.hcMode && profile.dnsType == DnsType.AUTO
    }

    private fun scheduleHcModeReevaluation(
        current: ConnectSession,
        profile: Profile,
        reason: String
    ) {
        if (!isHcAutoSlowDnsProfile(profile)) return
        val generation = synchronized(stateLock) {
            if (destroyed) return
            val now = System.currentTimeMillis()
            if (now - lastHcReevalAt < HC_NETWORK_REEVAL_COOLDOWN_MS) return
            lastHcReevalAt = now
            ++hcReevalGeneration
        }
        mainHandler.postDelayed({
            var run = false
            synchronized(stateLock) {
                run = !destroyed && generation == hcReevalGeneration &&
                    session === current && !current.cancelled &&
                    VpnStatus.phase.value == VpnPhase.CONNECTED
            }
            if (run) {
                LogStore.info(
                    "SlowDNS HC AUTO: network changed ($reason) — re-evaluating " +
                        "RX/VX/FT modes on the new network"
                )
                scheduleAutoReconnect(
                    profile,
                    "SlowDNS HC AUTO: re-evaluating modes after network change"
                )
            }
        }, HC_NETWORK_REEVAL_DEBOUNCE_MS)
    }

    private fun claimNetworkReconnect(now: Long, cooldownMs: Long): Boolean {
        synchronized(stateLock) {
            if (now - lastNetworkReconnectAt < cooldownMs) return false
            lastNetworkReconnectAt = now
        }
        return true
    }

    /**
     * Android 14+ requires a foreground-service type; we declare and start the
     * VPN notification as `specialUse` (matching the manifest). Older releases
     * keep the two-argument call they support.
     */
    private fun startVpnForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                startVpnForeground(
                    buildNotification(
                        "Disconnecting…",
                        VpnStatus.serverName.value.ifBlank { "Closing tunnel" }
                    )
                )
                requestDisconnect("Disconnected")
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE)
                val profile = ProfileRepository.find(profileId)
                if (profile == null) {
                    LogStore.error("Profile not found")
                    startVpnForeground(
                        buildNotification("Disconnecting…", "Closing tunnel")
                    )
                    requestDisconnect(null)
                    return START_NOT_STICKY
                }
                val phase = VpnStatus.phase.value
                val title = when (phase) {
                    VpnPhase.CONNECTED -> "Connected"
                    VpnPhase.CONNECTING -> "Connecting…"
                    VpnPhase.DISCONNECTING -> "Disconnecting…"
                    else -> "Connecting…"
                }
                // A duplicate CONNECT must never relabel an active tunnel with
                // the other request's profile; only a fresh attempt uses it.
                val text = when (phase) {
                    VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.DISCONNECTING ->
                        VpnStatus.serverName.value.ifBlank { profile.name }
                    else -> profile.name
                }
                startVpnForeground(buildNotification(title, text))
                requestConnect(profile)
                return START_NOT_STICKY
            }
            else -> {
                endOrphanedService()
                return START_NOT_STICKY
            }
        }
    }

    private fun endOrphanedService() {
        val connected = synchronized(stateLock) {
            session != null && VpnStatus.phase.value == VpnPhase.CONNECTED
        }
        if (connected) {
            startVpnForeground(
                buildNotification("Connected", VpnStatus.serverName.value)
            )
        } else {
            stopForeground(STOP_FOREGROUND_REMOVE)
            cancelOngoingNotification()
            stopSelf()
        }
    }

    private fun requestConnect(profile: Profile) {
        synchronized(stateLock) {
            if (destroyed) return
            when (VpnStatus.phase.value) {
                VpnPhase.CONNECTING, VpnPhase.CONNECTED -> {
                    LogStore.warn("A VPN connection is already active or connecting — duplicate CONNECT ignored")
                    return
                }
                VpnPhase.DISCONNECTING -> {
                    pendingProfile = profile
                    pendingProfileAuto = false
                    pendingProfileDelayMs = 0L
                    LogStore.info("Connect requested while disconnecting — queued until stop completes")
                    return
                }
                VpnPhase.DISCONNECTED, VpnPhase.ERROR -> {
                    // A manual tap always starts fresh and cancels any pending
                    // automatic retry/backoff timer.
                    autoReconnectAttempts = 0
                    reconnectGeneration++
                    startSessionLocked(profile, auto = false)
                }
            }
        }
    }

    private fun startSessionLocked(profile: Profile, auto: Boolean = false) {
        reconnectGeneration++
        autoReconnectTriggered = false
        val id = ++nextSessionId
        val newSession = ConnectSession(id, profile, auto)
        clearResolverState()
        resetConnectivityState()
        session = newSession
        uploadBytes.set(0)
        downloadBytes.set(0)
        UsageRepository.ensureCurrentMonth()
        VpnStatus.phase.value = VpnPhase.CONNECTING
        VpnStatus.serverName.value = profile.name
        VpnStatus.protocolLabel.value = profile.protocol.label
        VpnStatus.lastError.value = null
        resetTrafficFlows()
        val timeoutMs = if (profile.protocol == Protocol.SLOWDNS || profile.usesDnstt) {
            CONNECT_TIMEOUT_SLOWDNS_MS
        } else {
            CONNECT_TIMEOUT_STANDARD_MS
        }
        mainHandler.postDelayed({ onConnectTimeout(newSession, timeoutMs) }, timeoutMs)
        val worker = Thread({ runConnect(newSession) }, "vpn-connect-$id").apply { isDaemon = true }
        newSession.worker = worker
        worker.start()
        LogStore.info(
            (if (auto) "Auto-reconnecting " else "Connecting ") +
                "${profile.name} [${profile.protocol.label}] " +
                "${profile.server}:${profile.port}"
        )
    }

    private fun onConnectTimeout(s: ConnectSession, timeoutMs: Long) {
        var notify = false
        synchronized(stateLock) {
            if (session === s && VpnStatus.phase.value == VpnPhase.CONNECTING &&
                s.watchdogArmed && !s.cancelled && s.failureMessage == null
            ) {
                s.failureMessage = "Connection timed out after ${timeoutMs / 1000}s"
                notify = true
            }
        }
        if (!notify) return
        val message = s.failureMessage ?: return
        LogStore.warn(message)
        // Cancellation callbacks may close sockets or stop native cores; keep
        // that work off the main thread so a connect timeout can never turn
        // into an ANR while the worker unwinds.
        Thread({
            s.token.cancel()
            if (s.worker !== Thread.currentThread()) runCatching { s.worker?.interrupt() }
        }, "vpn-timeout-cancel").apply { isDaemon = true }.start()
    }

    private fun runConnect(s: ConnectSession) {
        val profile = s.profile
        try {
            val built = establishConnector(s, profile)
            if (!s.attachConnector(built)) {
                runCatching { built.close() }
                throw ConnectionCancelledException()
            }
            s.token.throwIfCancelled()

            val iface = establishInterface()
                ?: throw IllegalStateException("Android did not grant the VPN interface")
            if (!s.attachTun(iface)) {
                runCatching { iface.close() }
                throw ConnectionCancelledException()
            }

            val slowDnsTunnel = profile.usesDnstt || profile.protocol == Protocol.SLOWDNS
            // Smart Auto DNS benchmarks ordinary tunnel DNS per underlying
            // mobile/Wi-Fi network in the background. It never changes the
            // SlowDNS tunnel endpoint or server-side nameserver, so the
            // SlowDNS resolver display remains owned by SlowDnsProbe.
            val smartDns = SmartDnsResolver(
                applicationContext,
                { LogStore.info(it) }
            ) { selection ->
                if (!slowDnsTunnel) {
                    if (selection == null) {
                        VpnStatus.resolver.value = ""
                        VpnStatus.resolverSource.value = ""
                    } else {
                        VpnStatus.resolver.value = selection.address
                        VpnStatus.resolverSource.value =
                            "Smart Auto DNS · ${selection.group} · ${selection.medianMs} ms"
                    }
                }
            }
            if (!s.attachSmartDns(smartDns)) {
                runCatching { smartDns.close() }
                throw ConnectionCancelledException()
            }
            if (!slowDnsTunnel) {
                smartDns.preferredSelection(false)?.let { selection ->
                    VpnStatus.resolver.value = selection.address
                    VpnStatus.resolverSource.value =
                        "Smart Auto DNS · ${selection.group} · ${selection.medianMs} ms"
                }
            }
            val dataPath = Tun2Socks(
                iface,
                MTU,
                built,
                {
                    uploadBytes.addAndGet(it)
                    UsageRepository.addTraffic(0L, it)
                },
                {
                    downloadBytes.addAndGet(it)
                    UsageRepository.addTraffic(it, 0L)
                },
                { LogStore.info(it) },
                dnsTimeoutMs = if (slowDnsTunnel) {
                    DNS_TIMEOUT_SLOWDNS_MS
                } else {
                    DNS_TIMEOUT_STANDARD_MS
                },
                smartDns = smartDns
            )
            if (!s.attachStack(dataPath)) {
                runCatching { dataPath.stop() }
                throw ConnectionCancelledException()
            }
            s.token.throwIfCancelled()
            dataPath.start()
            s.watchdogArmed = false

            // Do not publish CONNECTED until the tunnel has carried a real
            // HTTP request end-to-end. This is the same connector user traffic
            // uses, so a server that accepts SOCKS but cannot reach the
            // internet is reported as a failure instead of a false CONNECTED.
            VpnStatus.connectivity.value = ConnectivityState.CHECKING
            val initialTimeout = if (profile.usesDnstt || profile.protocol == Protocol.SLOWDNS) {
                INITIAL_VERIFY_TIMEOUT_SLOWDNS_MS
            } else {
                INITIAL_VERIFY_TIMEOUT_STANDARD_MS
            }
            val initial = ConnectivityChecker.check(built, initialTimeout, probes = 1) {
                s.cancelled || session !== s || VpnStatus.phase.value != VpnPhase.CONNECTING
            }
            s.token.throwIfCancelled()
            if (s.cancelled) throw ConnectionCancelledException()
            if (!initial.online) {
                VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                VpnStatus.connectivityDetail.value = initial.detail
                LogStore.warn("Tunnel started but internet verification failed: ${initial.detail}")
                if ((profile.protocol == Protocol.VLESS || profile.protocol == Protocol.VMESS) &&
                    useXrayMultiplex(profile)
                ) {
                    xrayMultiplexDisabledKey = profileKey(profile)
                    LogStore.warn("Xray multiplex failed verification — retrying this server without multiplex")
                    if (scheduleAutoReconnect(
                            profile,
                            "Internet verification failed — retrying without Xray multiplex",
                            allowConnecting = true,
                            immediate = true
                        )
                    ) {
                        return
                    }
                }
                throw IllegalStateException("No internet response through the tunnel: ${initial.detail}")
            }

            if (!dataPath.isHealthy() || s.cancelled) {
                throw IllegalStateException("Tunnel data path stopped before traffic could flow")
            }
            VpnStatus.connectivity.value = ConnectivityState.ONLINE
            VpnStatus.connectivityDetail.value = initial.detail
            VpnStatus.connectivityLatencyMs.value = initial.latencyMs
            VpnStatus.connectivityJitterMs.value = initial.jitterMs
            VpnStatus.connectivityProbeLossPct.value = initial.probeLossPct
            VpnStatus.connectivityProbes.value = initial.probes
            synchronized(stateLock) {
                if (session === s) autoReconnectAttempts = 0
            }

            var established = false
            var tickerThread: Thread? = null
            var verifierThread: Thread? = null
            synchronized(stateLock) {
                if (session === s && !s.cancelled) {
                    val tickerCandidate = buildTicker(s)
                    val verifierCandidate = buildVerifier(s, built)
                    if (s.attachTicker(tickerCandidate) && s.attachVerifier(verifierCandidate)) {
                        VpnStatus.sessionStart.value = System.currentTimeMillis()
                        VpnStatus.connectedAtElapsedMs.value = SystemClock.elapsedRealtime()
                        VpnStatus.phase.value = VpnPhase.CONNECTED
                        established = true
                        tickerThread = tickerCandidate
                        verifierThread = verifierCandidate
                    } else {
                        tickerCandidate.interrupt()
                        verifierCandidate.interrupt()
                    }
                }
            }
            if (!established) {
                throw ConnectionCancelledException()
            }
            tickerThread?.start()
            verifierThread?.start()
            synchronized(stateLock) {
                if (session === s && !s.cancelled && VpnStatus.phase.value == VpnPhase.CONNECTED) {
                    updateNotification("Connected", "${profile.name} • ${initial.latencyMs} ms")
                    LogStore.info(
                        "Tunnel established and internet verified through ${profile.name}: " +
                            "${initial.detail}"
                    )
                }
            }
        } catch (c: ConnectionCancelledException) {
            val timeoutMessage = s.failureMessage
            if (timeoutMessage != null) {
                failConnect(s, timeoutMessage)
            } else {
                LogStore.info("Connection attempt cancelled")
            }
        } catch (t: Throwable) {
            val timeoutMessage = s.failureMessage
            if (timeoutMessage != null) {
                failConnect(s, timeoutMessage)
                return
            }
            if (s.cancelled || s.token.isCancelled) {
                LogStore.info("Connection attempt cancelled")
                return
            }
            failConnect(s, t.message ?: t.javaClass.simpleName)
        }
    }

    /** Tear down a failed attempt and report it; only the active session can update UI. */
    private fun failConnect(s: ConnectSession, message: String) {
        LogStore.error("Connection failed: $message")
        // Keep session attached while cleaning up so a concurrent DISCONNECT
        // waits for the teardown to actually finish.
        runCatching { s.teardownAndWait(joinTimeoutMs = 0) }
        synchronized(stateLock) {
            if (session !== s) return
            session = null
            autoReconnectTriggered = false
            UsageRepository.flush()
            uploadBytes.set(0)
            downloadBytes.set(0)
            resetTrafficFlows()
            clearResolverState()
            resetConnectivityState()
            if (VpnStatus.phase.value == VpnPhase.CONNECTING) {
                VpnStatus.lastError.value = message
                VpnStatus.phase.value = VpnPhase.ERROR
                updateNotification("Connection failed", message)
            }
            // Only an automatic reconnect retries by itself; a manual connect
            // failure returns to ERROR so the user can correct the profile or
            // network without being trapped in a retry loop.
            if (s.autoReconnect && !destroyed && pendingProfile == null &&
                autoReconnectAttempts < MAX_AUTO_RECONNECT
            ) {
                autoReconnectAttempts += 1
                val delay = autoReconnectBackoff(autoReconnectAttempts)
                LogStore.warn(
                    "Auto-reconnect ${autoReconnectAttempts}/$MAX_AUTO_RECONNECT " +
                        "in ${delay / 1000}s after connection failure"
                )
                updateNotification("Reconnecting…", s.profile.name)
                scheduleDelayedStartLocked(s.profile, auto = true, delayMs = delay)
            }
        }
    }

    private fun autoReconnectBackoff(attempt: Int): Long {
        val shift = (attempt - 1).coerceIn(0, 5)
        return minOf(AUTO_RECONNECT_BASE_MS shl shift, AUTO_RECONNECT_MAX_MS)
    }

    /** Must be called with stateLock held. */
    private fun scheduleDelayedStartLocked(profile: Profile, auto: Boolean, delayMs: Long) {
        val generation = ++reconnectGeneration
        mainHandler.postDelayed({
            synchronized(stateLock) {
                if (destroyed || generation != reconnectGeneration || session != null) return@synchronized
                if (VpnStatus.phase.value != VpnPhase.DISCONNECTED &&
                    VpnStatus.phase.value != VpnPhase.ERROR
                ) return@synchronized
                updateNotification("Connecting…", profile.name)
                startSessionLocked(profile, auto = auto)
            }
        }, delayMs.coerceAtLeast(0L))
    }

    private fun scheduleAutoReconnect(
        profile: Profile,
        reason: String,
        allowConnecting: Boolean = false,
        immediate: Boolean = false
    ): Boolean {
        var attempt = 0
        var delay = 0L
        var giveUp = false
        var generation = 0L
        synchronized(stateLock) {
            if (destroyed) return false
            val phase = VpnStatus.phase.value
            val allowed = phase == VpnPhase.CONNECTED || (allowConnecting && phase == VpnPhase.CONNECTING)
            if (session == null || !allowed) return false
            // One automatic reconnect at a time: a second verifier/network
            // failure arriving during teardown must not consume another
            // attempt or restart the session twice.
            if (autoReconnectTriggered || pendingProfile != null && phase != VpnPhase.CONNECTING) return false
            autoReconnectTriggered = true
            generation = reconnectGeneration
            if (autoReconnectAttempts >= MAX_AUTO_RECONNECT) {
                giveUp = true
                attempt = autoReconnectAttempts
                delay = 0L
            } else {
                autoReconnectAttempts += 1
                attempt = autoReconnectAttempts
                delay = if (immediate) 0L else autoReconnectBackoff(attempt)
            }
        }
        if (giveUp) {
            LogStore.error(
                "Automatic reconnect stopped after $MAX_AUTO_RECONNECT attempts — tap connect to retry"
            )
            requestDisconnect(
                "Disconnected (automatic reconnect limit reached)",
                expectedGeneration = generation
            )
            return true
        }
        LogStore.warn(
            "Auto-reconnect $attempt/$MAX_AUTO_RECONNECT" +
                (if (delay > 0) " in ${delay / 1000}s" else "") + ": $reason"
        )
        requestDisconnect(
            if (delay > 0) "$reason — reconnecting in ${delay / 1000}s" else reason,
            resume = profile,
            auto = true,
            delayMs = delay,
            expectedGeneration = generation
        )
        return true
    }

    private fun establishConnector(s: ConnectSession, profile: Profile): ProxyConnector {
        return when {
            profile.protocol == Protocol.SSH -> {
                LogStore.info("SSH: authenticating as ${profile.username}")
                val client = SshConnector.connect(
                    profile.server,
                    profile.port,
                    profile.username,
                    profile.password,
                    s.token
                )
                if (s.token.isCancelled) {
                    runCatching { client.close() }
                    throw ConnectionCancelledException()
                }
                LogStore.info("SSH: session established")
                SshConnector(client)
            }
            profile.protocol == Protocol.SLOWDNS -> {
                LogStore.info(
                    "SlowDNS: checking resolver (${profile.resolverMode.label}) " +
                        "and DNS type (${profile.dnsType.label}) with real probes"
                )
                val resolved = SlowDnsProbe.resolveForConnect(this, profile, s.token)
                s.token.throwIfCancelled()
                VpnStatus.resolver.value = resolved.resolver
                VpnStatus.resolverSource.value = resolved.resolverSource.label
                LogStore.info(
                    "SlowDNS: selected resolver ${resolved.resolver} " +
                        "[${resolved.resolverSource.label}" +
                        (if (resolved.networkLabel.isNotBlank()) ", network ${resolved.networkLabel}" else "") +
                        "], DNS type ${resolved.dnsType.label} (${resolved.detail})"
                )
                val runner = DnsttRunner(this)
                if (!s.attachDnstt(runner)) throw ConnectionCancelledException()
                val localPort = runner.start(profile, resolved.resolver, resolved.dnsType)
                s.token.throwIfCancelled()
                LogStore.info(
                    "SlowDNS: DNS tunnel is up on ${runner.localEndpoint}; " +
                        "starting SSH over the DNS tunnel"
                )
                val client = SshConnector.connect(
                    "127.0.0.1",
                    localPort,
                    profile.username,
                    profile.password,
                    s.token
                )
                if (s.token.isCancelled) {
                    runCatching { client.close() }
                    throw ConnectionCancelledException()
                }
                LogStore.info("SlowDNS: SSH session established")
                SshConnector(client)
            }
            profile.protocol.usesXray && profile.usesDnstt -> {
                LogStore.info(
                    "SlowDNS: checking resolver (${profile.resolverMode.label}) " +
                        "and DNS type (${profile.dnsType.label}) with real probes"
                )
                val resolved = SlowDnsProbe.resolveForConnect(this, profile, s.token)
                s.token.throwIfCancelled()
                VpnStatus.resolver.value = resolved.resolver
                VpnStatus.resolverSource.value = resolved.resolverSource.label
                LogStore.info(
                    "SlowDNS: selected resolver ${resolved.resolver} " +
                        "[${resolved.resolverSource.label}" +
                        (if (resolved.networkLabel.isNotBlank()) ", network ${resolved.networkLabel}" else "") +
                        "], DNS type ${resolved.dnsType.label} (${resolved.detail})"
                )
                val tunnel = DnsttRunner(this)
                if (!s.attachDnstt(tunnel)) throw ConnectionCancelledException()
                val localPort = tunnel.start(profile, resolved.resolver, resolved.dnsType)
                s.token.throwIfCancelled()
                LogStore.info(
                    "SlowDNS: DNS tunnel is up on ${tunnel.localEndpoint}; " +
                        "starting ${profile.protocol.label} through it"
                )
                val runner = XrayRunner(this)
                if (!s.attachXray(runner)) throw ConnectionCancelledException()
                val socksPort = runner.start(
                    profile,
                    endpointHost = "127.0.0.1",
                    endpointPort = localPort,
                    multiplex = useXrayMultiplex(profile)
                )
                s.token.throwIfCancelled()
                Socks5Connector("127.0.0.1", socksPort)
            }
            else -> {
                val runner = XrayRunner(this)
                if (!s.attachXray(runner)) throw ConnectionCancelledException()
                val socksPort = runner.start(profile, multiplex = useXrayMultiplex(profile))
                s.token.throwIfCancelled()
                Socks5Connector("127.0.0.1", socksPort)
            }
        }
    }

    private fun buildTicker(s: ConnectSession): Thread = Thread({
        var lastUp = uploadBytes.get()
        var lastDown = downloadBytes.get()
        var lastAt = System.nanoTime()
        var usageFlushTicks = 0
        try {
            while (!s.cancelled && VpnStatus.phase.value == VpnPhase.CONNECTED) {
                Thread.sleep(1000)
                if (s.cancelled) break
                val now = System.nanoTime()
                val up = uploadBytes.get()
                val down = downloadBytes.get()
                val seconds = ((now - lastAt).coerceAtLeast(1_000_000L)) / 1_000_000_000.0
                if (s.cancelled) break
                VpnStatus.uploadBps.value = ((up - lastUp) / seconds).toLong().coerceAtLeast(0)
                VpnStatus.downloadBps.value = ((down - lastDown) / seconds).toLong().coerceAtLeast(0)
                VpnStatus.totalUp.value = up
                VpnStatus.totalDown.value = down
                UsageRepository.ensureCurrentMonth()
                // Refresh the live monthly totals every second, but only commit
                // to disk every 5 seconds: teardown/flush still persists the
                // final bytes, and this removes 4 of every 5 synchronous writes.
                usageFlushTicks++
                if (usageFlushTicks >= 5) {
                    usageFlushTicks = 0
                    UsageRepository.flush()
                } else {
                    UsageRepository.publish()
                }
                lastUp = up
                lastDown = down
                lastAt = now
            }
        } catch (_: InterruptedException) {
            // stopped
        }
    }, "vpn-ticker-${s.id}").apply { isDaemon = true }

    /**
     * Real post-connect connectivity probe. It runs repeated HTTP checks
     * through the established tunnel (same connector as user traffic), exposes
     * the measured result to the UI, and triggers a bounded automatic
     * reconnect when connectivity is genuinely lost twice in a row.
     */
    private fun buildVerifier(s: ConnectSession, connector: ProxyConnector): Thread =
        Thread({
            var consecutiveFailures = 0
            var firstFailureAt = 0L
            try {
                while (!s.cancelled && VpnStatus.phase.value == VpnPhase.CONNECTED) {
                    val networkReason = s.awaitNextVerification(VERIFY_INTERVAL_MS)
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    if (networkReason != null) {
                        LogStore.info(
                            "Network change detected ($networkReason) — probing tunnel before any reconnect"
                        )
                        // Give the new underlying route a moment to settle so a
                        // handoff does not look like a dead tunnel.
                        try {
                            Thread.sleep(NETWORK_VERIFY_DEBOUNCE_MS)
                        } catch (_: InterruptedException) {
                            if (s.cancelled) break
                        }
                        if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    }
                    val tunnelFailure = s.tunnelFailureReason()
                    if (tunnelFailure != null) {
                        LogStore.warn("$tunnelFailure while connected — reconnecting")
                        VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                        VpnStatus.connectivityDetail.value = tunnelFailure
                        VpnStatus.connectivityLatencyMs.value = 0
                        VpnStatus.connectivityJitterMs.value = 0
                        VpnStatus.connectivityProbeLossPct.value = 0
                        VpnStatus.connectivityProbes.value = 0
                        scheduleAutoReconnect(s.profile, tunnelFailure)
                        break
                    }
                    val previousState = VpnStatus.connectivity.value
                    // Keep the last genuine ONLINE state/metrics visible while a
                    // background probe is running; only show CHECKING while we
                    // have not yet established connectivity (or are recovering).
                    if (previousState == ConnectivityState.UNKNOWN ||
                        previousState == ConnectivityState.OFFLINE
                    ) {
                        VpnStatus.connectivity.value = ConnectivityState.CHECKING
                    }
                    val result = ConnectivityChecker.check(connector, VERIFY_TIMEOUT_MS) {
                        s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED
                    }
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    if (result.online) {
                        val hadFailures = consecutiveFailures > 0
                        consecutiveFailures = 0
                        firstFailureAt = 0L
                        VpnStatus.connectivity.value = ConnectivityState.ONLINE
                        VpnStatus.connectivityDetail.value = result.detail
                        VpnStatus.connectivityLatencyMs.value = result.latencyMs
                        VpnStatus.connectivityJitterMs.value = result.jitterMs
                        VpnStatus.connectivityProbeLossPct.value = result.probeLossPct
                        VpnStatus.connectivityProbes.value = result.probes
                        synchronized(stateLock) {
                            if (session === s) autoReconnectAttempts = 0
                        }
                        if (hadFailures || previousState != ConnectivityState.ONLINE) {
                            LogStore.info(
                                if (hadFailures) {
                                    "Connectivity recovered: ${result.detail}"
                                } else {
                                    "Connectivity verified: ${result.detail}"
                                }
                            )
                            updateNotification("Connected", "${s.profile.name} • ${result.latencyMs} ms")
                        }
                    } else {
                        val now = System.currentTimeMillis()
                        if (consecutiveFailures == 0) firstFailureAt = now
                        consecutiveFailures += 1
                        val failingForMs = (now - firstFailureAt).coerceAtLeast(0L)
                        LogStore.warn(
                            "Connectivity check failed " +
                                "($consecutiveFailures/$VERIFY_FAILURES_BEFORE_RECONNECT, " +
                                "${failingForMs / 1000}s): ${result.detail}"
                        )
                        val thresholdReached =
                            consecutiveFailures >= VERIFY_FAILURES_BEFORE_RECONNECT &&
                                failingForMs >= OFFLINE_GRACE_MS
                        if (thresholdReached) {
                            VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                            VpnStatus.connectivityDetail.value = result.detail
                            VpnStatus.connectivityLatencyMs.value = 0
                            VpnStatus.connectivityJitterMs.value = 0
                            VpnStatus.connectivityProbeLossPct.value = 0
                            VpnStatus.connectivityProbes.value = 0
                            var muxFallback = false
                            if ((s.profile.protocol == Protocol.VLESS ||
                                    s.profile.protocol == Protocol.VMESS) &&
                                useXrayMultiplex(s.profile)
                            ) {
                                xrayMultiplexDisabledKey = profileKey(s.profile)
                                muxFallback = true
                                LogStore.warn(
                                    "Xray multiplex failed repeated checks — retrying this server without multiplex"
                                )
                            }
                            val reason = if (muxFallback) {
                                "Internet connectivity lost — retrying without Xray multiplex"
                            } else {
                                "Internet connectivity lost"
                            }
                            if (scheduleAutoReconnect(s.profile, reason)) break
                            // Another reconnect is already in progress; keep
                            // probing instead of spinning at the threshold.
                            consecutiveFailures = VERIFY_FAILURES_BEFORE_RECONNECT - 1
                        } else {
                            // Grace period: keep the active tunnel and its last
                            // genuine state/metrics instead of flipping to a
                            // false OFFLINE on a single failed probe.
                            VpnStatus.connectivityDetail.value =
                                "Connectivity check failed ($consecutiveFailures/" +
                                    "$VERIFY_FAILURES_BEFORE_RECONNECT); retrying — ${result.detail}"
                        }
                    }
                }
            } catch (_: InterruptedException) {
                // stopped
            }
        }, "vpn-verify-${s.id}").apply { isDaemon = true }

    private fun profileKey(profile: Profile): String =
        "${profile.id}|${profile.server}|${profile.port}"

    /**
     * Xray 26.12 multiplex is enabled for VLESS/VMess only after real
     * measurements showed lower repeated-request latency and higher parallel
     * throughput. A server that rejects mux triggers the verifier fallback,
     * which disables it for that profile/server and reconnects.
     */
    private fun useXrayMultiplex(profile: Profile): Boolean =
        (profile.protocol == Protocol.VLESS || profile.protocol == Protocol.VMESS) &&
            xrayMultiplexDisabledKey != profileKey(profile)

    private fun establishInterface(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("BD All Net")
            .setMtu(MTU)
            .addAddress("10.111.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("9.9.9.9")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        runCatching { builder.allowFamily(android.system.OsConstants.AF_INET) }
        // The cores connect out themselves; never route them back into the tun.
        runCatching { builder.addDisallowedApplication(packageName) }
        builder.setBlocking(true)
        return builder.establish()
    }

    private fun requestDisconnect(
        reason: String?,
        resume: Profile? = null,
        auto: Boolean = false,
        delayMs: Long = 0L,
        expectedGeneration: Long? = null
    ) {
        val toTearDown: ConnectSession?
        val wasDisconnected: Boolean
        synchronized(stateLock) {
            val phase = VpnStatus.phase.value
            if (expectedGeneration != null) {
                // An automatic reconnect must not override a newer user
                // action or a different reconnect that already started.
                if (destroyed || reconnectGeneration != expectedGeneration) return
                if (phase != VpnPhase.CONNECTED && phase != VpnPhase.CONNECTING) return
            } else if (phase == VpnPhase.DISCONNECTING) {
                // Duplicate disconnect while teardown is already running.
                // An explicit user disconnect still cancels any queued resume
                // or automatic retry; an automatic duplicate does nothing.
                if (resume == null) {
                    reconnectGeneration++
                    autoReconnectAttempts = 0
                    autoReconnectTriggered = false
                    pendingProfile = null
                    pendingProfileAuto = false
                    pendingProfileDelayMs = 0L
                }
                return
            }
            // Any explicit disconnect cancels a pending delayed auto retry;
            // auto-reconnect passes resume + auto and schedules its own.
            reconnectGeneration++
            if (!auto && resume == null) {
                autoReconnectAttempts = 0
                autoReconnectTriggered = false
            }
            pendingProfile = resume
            pendingProfileAuto = auto
            pendingProfileDelayMs = if (resume != null) delayMs.coerceAtLeast(0L) else 0L
            when (phase) {
                VpnPhase.DISCONNECTED -> {
                    toTearDown = null
                    wasDisconnected = true
                }
                else -> {
                    toTearDown = session
                    session = null
                    wasDisconnected = false
                    VpnStatus.phase.value = VpnPhase.DISCONNECTING
                }
            }
        }

        if (wasDisconnected) {
            if (reason != null) LogStore.info(reason)
            finalizeDisconnected()
            return
        }

        if (reason != null) LogStore.info(reason)
        updateNotification(
            "Disconnecting…",
            VpnStatus.serverName.value.ifBlank { "Closing tunnel" }
        )
        Thread({
            // Cancellation and resource teardown run off the main thread;
            // teardownAndWait() cancels the session first so blocking
            // connects/probes/sockets unblock immediately.
            runCatching { toTearDown?.teardownAndWait() }
            mainHandler.post { finalizeDisconnected() }
        }, "vpn-teardown").apply { isDaemon = true }.start()
    }

    private fun finalizeDisconnected() {
        if (destroyed) return
        val next: Profile?
        val nextAuto: Boolean
        val nextDelay: Long
        synchronized(stateLock) {
            UsageRepository.flush()
            uploadBytes.set(0)
            downloadBytes.set(0)
            resetTrafficFlows()
            clearResolverState()
            resetConnectivityState()
            VpnStatus.lastError.value = null
            if (VpnStatus.phase.value == VpnPhase.DISCONNECTING) {
                VpnStatus.phase.value = VpnPhase.DISCONNECTED
            }
            next = pendingProfile
            nextAuto = pendingProfileAuto
            nextDelay = pendingProfileDelayMs
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectTriggered = false
            if (next != null && nextDelay > 0L) {
                updateNotification("Reconnecting…", next.name)
                scheduleDelayedStartLocked(next, auto = nextAuto, delayMs = nextDelay)
            }
        }
        if (next != null) {
            if (nextDelay > 0L) {
                LogStore.info("Automatic reconnect scheduled in ${nextDelay / 1000}s")
                return
            }
            LogStore.info("Starting queued connection after disconnect")
            updateNotification("Connecting…", next.name)
            synchronized(stateLock) {
                if (!destroyed && VpnStatus.phase.value == VpnPhase.DISCONNECTED) {
                    startSessionLocked(next, auto = nextAuto)
                }
            }
        } else {
            stopForeground(STOP_FOREGROUND_REMOVE)
            cancelOngoingNotification()
            stopSelf()
        }
    }

    private fun resetTrafficFlows() {
        VpnStatus.downloadBps.value = 0
        VpnStatus.uploadBps.value = 0
        VpnStatus.totalDown.value = 0
        VpnStatus.totalUp.value = 0
        VpnStatus.sessionStart.value = 0
        VpnStatus.connectedAtElapsedMs.value = 0
    }

    private fun clearResolverState() {
        VpnStatus.resolver.value = ""
        VpnStatus.resolverSource.value = ""
    }

    private fun resetConnectivityState() {
        VpnStatus.connectivity.value = ConnectivityState.UNKNOWN
        VpnStatus.connectivityDetail.value = ""
        VpnStatus.connectivityLatencyMs.value = 0
        VpnStatus.connectivityJitterMs.value = 0
        VpnStatus.connectivityProbeLossPct.value = 0
        VpnStatus.connectivityProbes.value = 0
    }

    private fun cancelOngoingNotification() {
        runCatching {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        }
    }

    private fun channel(): NotificationChannel? {
        val manager = getSystemService(NotificationManager::class.java) ?: return null
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return existing
        return NotificationChannel(
            CHANNEL_ID,
            "VPN status",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Shows the live BD All Net tunnel state"
            setShowBadge(false)
            manager.createNotificationChannel(this)
        }
    }

    private fun buildNotification(title: String, text: String): Notification {
        channel()
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, BdVpnService::class.java).setAction(ACTION_DISCONNECT)
        val stop = PendingIntent.getForegroundService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setLargeIcon(notificationLargeIcon)
            .setContentTitle("BD All Net — $title")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, "Disconnect", stop)
            .build()
    }

    private fun updateNotification(title: String, text: String) {
        runCatching {
            val manager = getSystemService(NotificationManager::class.java) ?: return
            manager.notify(NOTIFICATION_ID, buildNotification(title, text))
        }
    }

    override fun onRevoke() {
        LogStore.warn("VPN permission revoked by the system")
        requestDisconnect("Disconnected (revoked)")
    }

    override fun onDestroy() {
        runCatching { SlowDnsProbe.setSocketProtector(null) }
        runCatching { SlowDnsProbe.removeNetworkListener(resolverNetworkListener) }
        runCatching { SlowDnsProbe.stopNetworkMonitoring(this) }
        val current: ConnectSession?
        synchronized(stateLock) {
            destroyed = true
            reconnectGeneration++
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectAttempts = 0
            autoReconnectTriggered = false
            lastNetworkReconnectAt = 0L
            current = session
            session = null
        }
        current?.let { runCatching { it.teardownAndWait(joinTimeoutMs = 0) } }
        UsageRepository.flush()
        uploadBytes.set(0)
        downloadBytes.set(0)
        resetTrafficFlows()
        clearResolverState()
        resetConnectivityState()
        if (VpnStatus.phase.value != VpnPhase.ERROR) {
            VpnStatus.phase.value = VpnPhase.DISCONNECTED
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        cancelOngoingNotification()
        super.onDestroy()
    }
}
