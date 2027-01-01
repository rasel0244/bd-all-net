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
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.bdallnet.vpn.MainActivity
import com.bdallnet.vpn.R
import com.bdallnet.vpn.core.DnsttRunner
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.core.SmartDnsResolver
import com.bdallnet.vpn.core.XrayConfigBuilder
import com.bdallnet.vpn.core.XrayRunner
import com.bdallnet.vpn.data.DiagnosticLog
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.data.UsageRepository
import com.bdallnet.vpn.data.VpnSessionStore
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
        private const val VERIFY_INTERVAL_MS = ReconnectPolicy.VERIFY_INTERVAL_MS
        private const val VERIFY_TIMEOUT_MS = ReconnectPolicy.VERIFY_TIMEOUT_MS
        private const val FAST_VERIFY_TIMEOUT_MS = ReconnectPolicy.FAST_VERIFY_TIMEOUT_MS
        private const val FAST_RECHECK_MS = ReconnectPolicy.FAST_RECHECK_MS
        private const val STRUCTURAL_CHECK_INTERVAL_MS =
            ReconnectPolicy.STRUCTURAL_CHECK_INTERVAL_MS
        /** Consecutive failed probes required before the tunnel is restarted. */
        private const val VERIFY_FAILURES_BEFORE_RECONNECT =
            ReconnectPolicy.VERIFY_FAILURES_BEFORE_RECONNECT
        /** Minimum time an established tunnel stays up while probes are failing. */
        private const val OFFLINE_GRACE_MS = ReconnectPolicy.OFFLINE_GRACE_MS
        /** Let a new underlying network settle before probing after a callback. */
        private const val NETWORK_VERIFY_DEBOUNCE_MS = ReconnectPolicy.NETWORK_VERIFY_DEBOUNCE_MS
        private const val MAX_AUTO_RECONNECT = ReconnectPolicy.MAX_AUTO_RECONNECT
        private const val NETWORK_RECONNECT_COOLDOWN_MS = 12_000L
        private const val DNS_TIMEOUT_STANDARD_MS = 6_000L
        private const val DNS_TIMEOUT_SLOWDNS_MS = 28_000L
        /** Fresh SlowDNS client + Xray + real data-path preflight attempts before giving up. */
        private const val SLOWDNS_BRIDGE_ATTEMPTS = 3
        /**
         * Extra transport-preflight passes allowed while the DNS bridge client
         * is still alive. Xray dials several loopback streams at startup while
         * the DNS tunnel can only carry one exchange at a time, so a burst of
         * EOF dial errors must not discard a live client and re-pay the whole
         * resolver probe.
         */
        private const val SLOWDNS_TRANSPORT_RECOVERIES = 2
        private const val SLOWDNS_TRANSPORT_RETRY_DELAY_MS = 700L
        private const val SLOWDNS_XRAY_PREFLIGHT_TIMEOUT_MS = 10_000L
        /** First bounded wait for a real SlowDNS inner DNS answer before CONNECTED. */
        private const val INITIAL_SLOWDNS_INNER_DNS_MS = 2_500L
        /**
         * Follow-up SlowDNS inner DNS rounds. A real answer through the tunnel
         * measured 350-720 ms and cold discovery of a working resolver needs up
         * to ~7 s, so a single 2.5 s look is too short to distinguish "slow"
         * from "broken". CONNECTED is only published once one of these rounds
         * returns a real DNS answer for the probe name.
         */
        private const val SLOWDNS_INNER_DNS_ROUNDS = 3
        private const val SLOWDNS_INNER_DNS_RETRY_MS = 8_000L
        private const val SLOWDNS_INNER_DNS_TOTAL_MS = 24_000L
        /** Alternate real hostname so a cached negative answer cannot mask a dead resolver. */
        private const val SLOWDNS_INNER_DNS_PROBE_DOMAIN = "www.google.com"
        /** Lightweight real ping through the established tunnel for the home UI. */
        private const val PING_INTERVAL_MS = 5_000L
        private const val PING_TIMEOUT_MS = 4_000L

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
        val autoReconnect: Boolean,
        val tapElapsedMs: Long = SystemClock.elapsedRealtime()
    ) {
        val token = CancellationSignal()
        private val lock = Any()

        @Volatile var cancelled = false
        @Volatile var worker: Thread? = null
        var watchdog: Runnable? = null
        val failureHandled = java.util.concurrent.atomic.AtomicBoolean()
        var verifiedTransport: ConnectivityChecker.Result? = null
        var verifiedAtMs = 0L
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

        fun detachXray(r: XrayRunner) {
            synchronized(lock) { if (xray === r) xray = null }
        }

        fun attachDnstt(r: DnsttRunner): Boolean = synchronized(lock) {
            if (cancelled) false else {
                dnstt = r
                true
            }
        }

        fun detachDnstt(r: DnsttRunner) {
            synchronized(lock) { if (dnstt === r) dnstt = null }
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

        /** Real DNS lookup through the active TUN data-path forwarder. */
        fun verifyDns(
            timeoutMs: Long,
            domain: String = "connectivitycheck.gstatic.com"
        ): Tun2Socks.DnsVerification {
            val current = synchronized(lock) { if (cancelled) null else stack }
                ?: return Tun2Socks.DnsVerification(false, "Tunnel data path is not available").also {
                    DiagnosticLog.stage("DNS_FAILED", it.detail)
                }
            val result = current.verifyDns(timeoutMs = timeoutMs, domain = domain)
            DiagnosticLog.stage(
                if (result.ok) "DNS_OK" else "DNS_FAILED",
                result.detail
            )
            return result
        }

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

        fun watchExits(callback: () -> Unit) = synchronized(lock) {
            if (!cancelled) {
                stack?.onLoopExit = callback
                xray?.watchExit(callback)
                dnstt?.watchExit(callback)
            }
        }

        @Volatile var hcNetwork: android.net.Network? = null

        fun hcNetworkIsStale(network: android.net.Network?): Boolean = synchronized(lock) {
            if (cancelled) return false
            profile.hcMode && hcNetwork != null && hcNetwork != network
        }

        private val teardownLock = Any()
        private var teardownStarted = false
        fun teardownAndWait(reason: String, joinTimeoutMs: Long = WORKER_JOIN_TIMEOUT_MS) {
            synchronized(teardownLock) {
                if (teardownStarted) return
                teardownStarted = true
                runCatching { DiagnosticLog.stage("SESSION_TEARDOWN", "session=$id reason=$reason") }
                releaseResources(joinTimeoutMs)
            }
        }

        private fun releaseResources(joinTimeoutMs: Long) {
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
            resources.stack?.let { runCatching { it.beginStop() } }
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
    /**
     * Profile key that already had its one SlowDNS inner-DNS retry. Kept on the
     * service (not the session) so one profile cannot spend the whole
     * reconnect budget rebuilding a tunnel whose DNS leg never answers; a
     * successful connection or a manual connect clears it.
     */
    @Volatile private var slowDnsDnsRetriedKey: String? = null
    private val stateLock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var session: ConnectSession? = null
    private var pendingProfile: Profile? = null
    private var pendingProfileAuto = false
    private var pendingProfileDelayMs = 0L
    private var autoReconnectAttempts = 0
    private var autoReconnectTriggered = false
    /** Profile waiting for an underlying network before the next auto attempt. */
    private var awaitingNetworkProfile: Profile? = null
    /** Profile whose automatic retry is sitting in the backoff timer. */
    @Volatile private var scheduledRetryProfile: Profile? = null
    /** Explicit manual/system disconnect blocks every automatic recovery path. */
    @Volatile private var manualDisconnectRequested = false
    /** Short-lived partial wake lock held only while recovery is in progress. */
    @Volatile private var recoveryWakeLock: PowerManager.WakeLock? = null
    private var lastNetworkReconnectAt = 0L
    private var reconnectGeneration = 0L
    private var destroyed = false
    private var nextSessionId = 0L

    private val resolverNetworkListener: (String) -> Unit = { reason ->
        onResolverNetworkChanged(reason)
    }

    override fun onCreate() {
        super.onCreate()
        UsageRepository.load()
        ProfileRepository.load()
        // A fresh service instance starts with clean reconnect presentation.
        VpnStatus.resetReconnectState()
        manualDisconnectRequested = VpnSessionStore.isManualDisconnect(this) &&
            !VpnSessionStore.isDesiredConnected(this)
        // DNS probe sockets are explicitly protected from our own VPN and then
        // bound to a non-VPN underlying mobile/Wi-Fi network in SlowDnsProbe.
        SlowDnsProbe.setSocketProtector { socket ->
            runCatching { protect(socket) }.getOrDefault(false)
        }
        SlowDnsProbe.addNetworkListener(resolverNetworkListener)
        SlowDnsProbe.startNetworkMonitoring(this)
    }

    /**
     * Underlying network changes are advisory while the tunnel is healthy: the
     * verifier probes first and only reconnects when real checks fail. A full
     * network loss puts a CONNECTED tunnel into an honest wait-for-network
     * state instead of burning retry attempts. If an automatic reconnect was
     * waiting for connectivity, a returning network starts it immediately.
     */
    private fun trackHcNetwork(s: ConnectSession, resolved: SlowDnsProbe.Resolved) {
        val network = resolved.hcNetwork ?: return
        s.hcNetwork = network
        if (network != SlowDnsProbe.selectedNetwork()) {
            scheduleAutoReconnect(s.profile, "HC network changed after discovery", true, true, s)
            throw ConnectionCancelledException()
        }
    }

    private fun onResolverNetworkChanged(reason: String) {
        val hasUnderlying = SlowDnsProbe.hasUnderlyingNetwork(this)
        val selectedNetwork = SlowDnsProbe.selectedNetwork()
        val current: ConnectSession? = synchronized(stateLock) { session }
        val currentProfile = current?.profile
        if (currentProfile?.hcMode == true &&
            current.hcNetworkIsStale(selectedNetwork)
        ) {
            scheduleAutoReconnect(
                currentProfile,
                "HC SlowDNS underlying network changed; replacing the bound UDP socket",
                expectedSession = current,
                allowConnecting = true,
                immediate = true
            )
            return
        }
        if (hasUnderlying) {
            if (resumeAwaitingNetwork(reason)) return
            if (resumeScheduledReconnect(reason)) return
        }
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
                // HC resolution already restarts on epoch changes, and a changed
                // bound Network is handled above. Do not restart on metadata alone.
                if (!profile.hcMode && autoResolver && hasUnderlying &&
                    claimNetworkReconnect(now, NETWORK_RECONNECT_COOLDOWN_MS)
                ) {
                    LogStore.info("SlowDNS: $reason — retrying automatic resolver detection")
                    scheduleAutoReconnect(
                        profile,
                        "SlowDNS: mobile network changed; re-detecting DNS resolver",
                        expectedSession = current,
                        allowConnecting = true,
                        immediate = true
                    )
                }
            }
            VpnPhase.CONNECTED -> {
                // Do not disconnect here. A brief handoff or validation update
                // may leave the tunnel fully usable; waking the verifier gives
                // it a chance to prove connectivity before any reconnect.
                // Never tear down an established tunnel just to re-rank DNS or
                // HC record modes: the saved mode benchmark is scoped to the
                // network fingerprint, so a later natural reconnect (or a real
                // verifier failure) picks the new network's fresh benchmark.
                // Forcing a reconnect here interrupted healthy transfers on
                // every link/DNS callback.
                LogStore.info(
                    if (hasUnderlying) {
                        "Network change detected ($reason) — verifying tunnel before any reconnect"
                    } else {
                        "Underlying network lost ($reason) — waiting for network"
                    }
                )
                current.requestVerificationNow(if (hasUnderlying) reason else "underlying network lost")
            }
            else -> Unit
        }
    }

    /**
     * Skip the remaining exponential backoff when a returning/validated
     * underlying network arrives, but only while an automatic retry is
     * pending and the user still wants the VPN connected.
     */
    private fun resumeScheduledReconnect(reason: String): Boolean {
        var started = false
        synchronized(stateLock) {
            if (destroyed || manualDisconnectRequested) return@synchronized
            if (!VpnSessionStore.isDesiredConnected(this)) return@synchronized
            val waiting = scheduledRetryProfile ?: return@synchronized
            if (VpnStatus.phase.value != VpnPhase.RECONNECTING || session != null) {
                return@synchronized
            }
            if (!ReconnectPolicy.hasAttemptsRemaining(autoReconnectAttempts)) {
                scheduledRetryProfile = null
                return@synchronized
            }
            scheduledRetryProfile = null
            val nextAttempt = ReconnectPolicy.nextAttemptNumber(autoReconnectAttempts)
            reconnectGeneration++
            ensureRecoveryWakeLockLocked()
            VpnStatus.reconnecting.value = true
            VpnStatus.reconnectAttempt.value = nextAttempt
            VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
            VpnStatus.waitingForNetwork.value = false
            VpnStatus.reconnectMessage.value =
                "Reconnecting (attempt $nextAttempt/$MAX_AUTO_RECONNECT)…"
            LogStore.info(
                "Network available again ($reason) — retrying now instead of waiting " +
                    "(attempt $nextAttempt/$MAX_AUTO_RECONNECT)"
            )
            updateNotification("Reconnecting…", waiting.name)
            startSessionLocked(waiting, auto = true)
            started = true
        }
        return started
    }

    /**
     * Start the next automatic attempt immediately when a network returns
     * while the service is waiting in the RECONNECTING state. Must never run
     * after an explicit manual disconnect.
     */
    private fun resumeAwaitingNetwork(reason: String): Boolean {
        var started = false
        synchronized(stateLock) {
            if (destroyed || manualDisconnectRequested) return@synchronized
            if (!VpnSessionStore.isDesiredConnected(this)) return@synchronized
            val waiting = awaitingNetworkProfile ?: return@synchronized
            if (VpnStatus.phase.value != VpnPhase.RECONNECTING || session != null) {
                return@synchronized
            }
            if (!ReconnectPolicy.hasAttemptsRemaining(autoReconnectAttempts)) {
                awaitingNetworkProfile = null
                return@synchronized
            }
            awaitingNetworkProfile = null
            autoReconnectTriggered = false
            reconnectGeneration++
            ensureRecoveryWakeLockLocked()
            LogStore.info(
                "Network available again ($reason) — reconnecting immediately " +
                    "(attempt ${autoReconnectAttempts + 1}/$MAX_AUTO_RECONNECT)"
            )
            updateNotification("Reconnecting…", waiting.name)
            startSessionLocked(waiting, auto = true)
            started = true
        }
        return started
    }

    /** Must be called with stateLock held. */
    private fun ensureRecoveryWakeLockLocked() {
        if (manualDisconnectRequested) return
        ensureRecoveryWakeLock()
    }

    private fun ensureRecoveryWakeLock() {
        if (manualDisconnectRequested) return
        runCatching {
            val pm = getSystemService(PowerManager::class.java) ?: return
            val lock = recoveryWakeLock ?: pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "bdallnet:vpn-recovery"
            ).apply {
                setReferenceCounted(false)
            }.also { recoveryWakeLock = it }
            lock.acquire(ReconnectPolicy.RECOVERY_WAKE_LOCK_TIMEOUT_MS)
        }.onFailure {
            LogStore.warn("Could not acquire recovery wake lock: ${it.message}")
        }
    }

    private fun releaseRecoveryWakeLock() {
        runCatching {
            recoveryWakeLock?.let { if (it.isHeld) it.release() }
        }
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
                markManualDisconnect("Manual disconnect requested — automatic reconnect disabled")
                requestDisconnect("Disconnected")
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE)
                val profile = ProfileRepository.find(profileId)
                if (profile == null) {
                    LogStore.error("Profile not found")
                    blockedAutoReconnect("Profile not found")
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
                    VpnPhase.RECONNECTING -> "Reconnecting…"
                    VpnPhase.DISCONNECTING -> "Disconnecting…"
                    else -> "Connecting…"
                }
                // A duplicate CONNECT must never relabel an active tunnel with
                // the other request's profile; only a fresh attempt uses it.
                val text = when (phase) {
                    VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.DISCONNECTING,
                    VpnPhase.RECONNECTING ->
                        VpnStatus.serverName.value.ifBlank { profile.name }
                    else -> profile.name
                }
                startVpnForeground(buildNotification(title, text))
                // A user-initiated connect is a fresh start: let this profile
                // use its one SlowDNS inner-DNS retry again instead of
                // inheriting the decision from a previous session.
                slowDnsDnsRetriedKey = null
                requestConnect(profile)
                // START_STICKY lets Android recreate the VPN foreground service
                // if the process is killed in the background; the persisted
                // desiredConnected flag decides whether it reconnects.
                return START_STICKY
            }
            else -> {
                // A null/unknown intent after process death is Android's
                // START_STICKY redelivery: restore only if the user still
                // wants the VPN connected, never after a manual disconnect.
                return restoreOrEndService()
            }
        }
    }

    /** Explicit manual/system stop; blocks every automatic recovery path. */
    private fun markManualDisconnect(logMessage: String) {
        manualDisconnectRequested = true
        VpnSessionStore.markManualDisconnect(this)
        synchronized(stateLock) {
            awaitingNetworkProfile = null
            scheduledRetryProfile = null
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectAttempts = 0
            autoReconnectTriggered = false
            reconnectGeneration++
            VpnStatus.resetReconnectState()
        }
        releaseRecoveryWakeLock()
        LogStore.info(logMessage)
    }

    /** Stop automatic recovery without a manual tap (e.g. profile missing/limit). */
    private fun blockedAutoReconnect(logMessage: String) {
        manualDisconnectRequested = true
        VpnSessionStore.markAutoReconnectStopped(this)
        synchronized(stateLock) {
            awaitingNetworkProfile = null
            scheduledRetryProfile = null
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectAttempts = 0
            autoReconnectTriggered = false
            reconnectGeneration++
            VpnStatus.resetReconnectState()
        }
        releaseRecoveryWakeLock()
        LogStore.warn(logMessage)
    }

    private fun restoreOrEndService(): Int {
        val desired = VpnSessionStore.isDesiredConnected(this) &&
            !VpnSessionStore.isManualDisconnect(this)
        val currentSession: ConnectSession? = synchronized(stateLock) { session }
        if (!desired && currentSession == null) {
            endOrphanedService()
            return START_NOT_STICKY
        }
        if (currentSession != null) {
            val phase = VpnStatus.phase.value
            val title = when (phase) {
                VpnPhase.CONNECTED -> "Connected"
                VpnPhase.CONNECTING -> "Connecting…"
                VpnPhase.RECONNECTING -> "Reconnecting…"
                VpnPhase.DISCONNECTING -> "Disconnecting…"
                else -> "Connecting…"
            }
            startVpnForeground(
                buildNotification(title, VpnStatus.serverName.value.ifBlank { currentSession.profile.name })
            )
            return if (desired) START_STICKY else START_NOT_STICKY
        }
        val profileId = VpnSessionStore.lastProfileId(this)
        val profile = ProfileRepository.find(profileId)
        if (!desired || profile == null) {
            endOrphanedService()
            return START_NOT_STICKY
        }
        startVpnForeground(buildNotification("Reconnecting…", profile.name))
        val hasNetwork = SlowDnsProbe.hasUnderlyingNetwork(this)
        synchronized(stateLock) {
            if (destroyed) return START_NOT_STICKY
            manualDisconnectRequested = false
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectAttempts = 0
            autoReconnectTriggered = false
            awaitingNetworkProfile = null
            scheduledRetryProfile = null
            VpnStatus.phase.value = VpnPhase.RECONNECTING
            VpnStatus.serverName.value = profile.name
            VpnStatus.protocolLabel.value = profile.protocol.label
            VpnStatus.reconnecting.value = true
            VpnStatus.reconnectAttempt.value = 1
            VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
            VpnStatus.waitingForNetwork.value = !hasNetwork
            VpnStatus.reconnectMessage.value = if (hasNetwork) {
                "Reconnecting (attempt 1/$MAX_AUTO_RECONNECT)…"
            } else {
                "Waiting for network…"
            }
            if (!hasNetwork) {
                awaitingNetworkProfile = profile
                VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                VpnStatus.connectivityDetail.value = "No underlying network — waiting for network"
                LogStore.warn(
                    "Android restarted the VPN service while offline — " +
                        "waiting for network before reconnecting"
                )
            } else {
                ensureRecoveryWakeLockLocked()
                LogStore.warn(
                    "Android restarted the VPN service — auto-reconnecting " +
                        "${profile.name} (attempt 1/$MAX_AUTO_RECONNECT)"
                )
                updateNotification("Reconnecting…", profile.name)
                startSessionLocked(profile, auto = true)
            }
        }
        return START_STICKY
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
                VpnPhase.CONNECTING, VpnPhase.CONNECTED, VpnPhase.RECONNECTING -> {
                    LogStore.warn("A VPN connection is already active or connecting — duplicate CONNECT ignored")
                    return
                }
                VpnPhase.DISCONNECTING -> {
                    pendingProfile = profile
                    pendingProfileAuto = false
                    pendingProfileDelayMs = 0L
                    manualDisconnectRequested = false
                    VpnSessionStore.markUserConnected(this, profile.id)
                    LogStore.info("Connect requested while disconnecting — queued until stop completes")
                    return
                }
                VpnPhase.DISCONNECTED, VpnPhase.ERROR -> {
                    // A manual tap always starts fresh and cancels any pending
                    // automatic retry/backoff timer and wait-for-network state.
                    manualDisconnectRequested = false
                    VpnSessionStore.markUserConnected(this, profile.id)
                    autoReconnectAttempts = 0
                    autoReconnectTriggered = false
                    awaitingNetworkProfile = null
                    scheduledRetryProfile = null
                    reconnectGeneration++
                    VpnStatus.resetReconnectState()
                    startSessionLocked(profile, auto = false)
                }
            }
        }
    }

    /** Record a connect stage in Logs/diagnostics only (never debug text on Home). */
    private fun recordConnectStage(s: ConnectSession, stage: String, detail: String = "") {
        val elapsed = (SystemClock.elapsedRealtime() - s.tapElapsedMs).coerceAtLeast(0L)
        DiagnosticLog.stage(
            "CONNECT_STAGE",
            "stage=$stage elapsedMs=$elapsed" + if (detail.isBlank()) "" else " detail=$detail"
        )
    }

    /** Must be called with stateLock held. */
    private fun startSessionLocked(profile: Profile, auto: Boolean = false) {
        if (auto) {
            if (manualDisconnectRequested || !VpnSessionStore.isDesiredConnected(this)) {
                LogStore.info("Automatic reconnect suppressed — VPN was manually disconnected")
                VpnStatus.phase.value = VpnPhase.DISCONNECTED
                VpnStatus.resetReconnectState()
                releaseRecoveryWakeLock()
                return
            }
        }
        reconnectGeneration++
        autoReconnectTriggered = false
        awaitingNetworkProfile = null
        scheduledRetryProfile = null
        val id = ++nextSessionId
        if (auto) {
            autoReconnectAttempts += 1
            VpnStatus.reconnecting.value = true
            VpnStatus.reconnectAttempt.value = autoReconnectAttempts
            VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
            VpnStatus.waitingForNetwork.value = false
            VpnStatus.reconnectMessage.value =
                "Reconnecting (attempt $autoReconnectAttempts/$MAX_AUTO_RECONNECT)…"
            ensureRecoveryWakeLockLocked()
        } else {
            VpnStatus.resetReconnectState()
        }
        val newSession = ConnectSession(id, profile, auto)
        recordConnectStage(newSession, "TAP", "profile=${profile.name} protocol=${profile.protocol.label}")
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
        val watchdog = Runnable { onConnectTimeout(newSession, timeoutMs) }
        newSession.watchdog = watchdog
        mainHandler.postDelayed(watchdog, timeoutMs)
        val worker = Thread({ runConnect(newSession) }, "vpn-connect-$id").apply { isDaemon = true }
        newSession.worker = worker
        worker.start()
        val attemptSuffix = if (auto) {
            " (attempt $autoReconnectAttempts/$MAX_AUTO_RECONNECT)"
        } else ""
        LogStore.info(
            (if (auto) "Auto-reconnecting$attemptSuffix " else "Connecting ") +
                "${profile.name} [${profile.protocol.label}] " +
                "${profile.server}:${profile.port}"
        )
    }

    private fun onConnectTimeout(s: ConnectSession, timeoutMs: Long) {
        var notify = false
        synchronized(stateLock) {
            if (session === s && VpnStatus.phase.value == VpnPhase.CONNECTING &&
                !s.failureHandled.get() && !s.cancelled && s.failureMessage == null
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
            failConnect(s, message)
        }, "vpn-timeout-cancel").apply { isDaemon = true }.start()
    }

    private fun runConnect(s: ConnectSession) {
        val profile = s.profile
        try {
            val uuidSha = runCatching {
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(profile.uuid.trim().lowercase().toByteArray())
                    .joinToString("") { "%02x".format(it) }.take(16)
            }.getOrDefault("none")
            val pubkeySha = runCatching {
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(profile.publicKey.trim().lowercase().toByteArray())
                    .joinToString("") { "%02x".format(it) }.take(16)
            }.getOrDefault("none")
            DiagnosticLog.stage(
                "PROFILE_SELECTED",
                "name=\"${profile.name}\" protocol=${profile.protocol.label} " +
                    "server=${profile.server} port=${profile.port} security=${profile.security} " +
                    "wsPath=${profile.wsPath} uuidSha256=$uuidSha pubkeySha256=$pubkeySha " +
                    "expiresAt=${profile.expiresAt} daysLeftLocal=${profile.daysRemaining()} " +
                    "expirySource=local-profile-metadata"
            )
            val built = establishConnector(s, profile)
            if (!s.attachConnector(built)) {
                runCatching { built.close() }
                throw ConnectionCancelledException()
            }
            s.token.throwIfCancelled()

            val slowDnsTunnel = profile.usesDnstt || profile.protocol == Protocol.SLOWDNS
            val slowDnsUdpDns = profile.usesDnstt && profile.protocol.usesXray
            val cellularHc = SlowDnsProbe.isCellular(s.hcNetwork)
            val dnsCacheScope = "${profile.id}|${profile.server.trim().lowercase()}|" +
                "${profile.protocol.label}|${if (slowDnsTunnel) profile.dnsDomain.trim().lowercase() else ""}" +
                (if (cellularHc) "|cellular" else "")
            // Only an explicitly configured resolver is an inner candidate.
            // VpnStatus.resolver belongs to the outer SlowDNS carrier.
            val serverResolver = profile.resolver.trim().takeIf {
                slowDnsUdpDns && profile.resolverMode == ResolverMode.MANUAL &&
                    it.isNotBlank() && !it.equals("auto", ignoreCase = true)
            }
            val dnsTimeout = if (slowDnsTunnel) DNS_TIMEOUT_SLOWDNS_MS else DNS_TIMEOUT_STANDARD_MS
            val earlySmartDns = if (slowDnsUdpDns) createAndAttachSmartDns(s, slowDnsTunnel) else null
            val fingerprint = earlySmartDns?.currentFingerprint()
            fun startDataPath(): Tun2Socks {
                s.token.throwIfCancelled()
                val tunStarted = SystemClock.elapsedRealtime()
                val iface = establishInterface(s.hcNetwork.takeIf { cellularHc })
                    ?: throw IllegalStateException("Android did not grant the VPN interface")
                if (!s.attachTun(iface)) {
                    runCatching { iface.close() }
                    throw ConnectionCancelledException()
                }
                if (slowDnsUdpDns) recordConnectStage(s, "TUN_ESTABLISHED",
                    "durationMs=${SystemClock.elapsedRealtime() - tunStarted}")
                val smartDns = earlySmartDns ?: createAndAttachSmartDns(s, slowDnsTunnel)
                val stack = Tun2Socks(
                    iface, MTU, built,
                    {
                        uploadBytes.addAndGet(it)
                        UsageRepository.addTraffic(0L, it)
                    },
                    {
                        downloadBytes.addAndGet(it)
                        UsageRepository.addTraffic(it, 0L)
                    },
                    { LogStore.info(it) },
                    dnsTimeoutMs = dnsTimeout,
                    smartDns = smartDns,
                    slowDnsUdpDns = slowDnsUdpDns,
                    cellularHc = cellularHc,
                    dnsCacheScope = dnsCacheScope,
                    appContext = applicationContext,
                    slowDnsRttMs = if (slowDnsUdpDns) DnsttRunner.lastBridgeRttMs else 0L,
                    serverProvidedResolver = serverResolver
                )
                if (!s.attachStack(stack)) {
                    runCatching { stack.stop() }
                    throw ConnectionCancelledException()
                }
                s.token.throwIfCancelled()
                stack.start()
                return stack
            }

            // Other transports still verify through their running TUN as in bridgefix8.
            val runningStack = if (slowDnsUdpDns) null else startDataPath()

            // Do not publish CONNECTED until the tunnel has carried a real
            // HTTP request end-to-end. This is the same connector user traffic
            // uses, so a server that accepts SOCKS but cannot reach the
            // internet is reported as a failure instead of a false CONNECTED.
            VpnStatus.connectivity.value = ConnectivityState.CHECKING
            val preliminary: ConnectivityChecker.Result = if (slowDnsUdpDns) {
                check(s.verifiedTransport?.online == true && built is Socks5Connector) {
                    "Missing SlowDNS Xray payload preflight"
                }
                val initialDnsMs = if (cellularHc) SLOWDNS_INNER_DNS_RETRY_MS else INITIAL_SLOWDNS_INNER_DNS_MS
                val verification = PreTunDns(s.token, built) { transport ->
                    DnsForwarder(
                        opener = transport::openTcp, log = { LogStore.info(it) }, timeoutMs = dnsTimeout,
                        smartDns = earlySmartDns, slowDnsUdpMode = true, udpQuery = transport::queryUdp,
                        cacheScope = dnsCacheScope, slowDnsRttMs = DnsttRunner.lastBridgeRttMs,
                        serverResolver = serverResolver, context = applicationContext, cellularHc = cellularHc
                    )
                }
                val started = SystemClock.elapsedRealtime()
                var dnsStarted = started
                var round = 1
                var best = "none yet"
                val dns = verification.verify(initialDnsMs, onCached = { result ->
                    recordConnectStage(s, "DNS_PRE_TUN_VERIFY",
                        "result=${when { result == null -> "no-cache"; result.ok -> "pass"; else -> "fail" }} " +
                            "durationMs=${SystemClock.elapsedRealtime() - started} ${result?.detail.orEmpty()}")
                }) { forwarder ->
                    dnsStarted = SystemClock.elapsedRealtime()
                    var answer = forwarder.probe("1.1.1.1", timeoutMs = initialDnsMs)
                    while (!answer.ok && round < SLOWDNS_INNER_DNS_ROUNDS) {
                        s.token.throwIfCancelled()
                        val waited = SystemClock.elapsedRealtime() - dnsStarted
                        if (waited >= SLOWDNS_INNER_DNS_TOTAL_MS) break
                        best = forwarder.currentSelectionSummary()
                        LogStore.warn(
                            "SlowDNS inner DNS still resolving after $waited ms " +
                                "(${answer.detail}); retrying with a full discovery budget " +
                                "(best-known resolver: $best)"
                        )
                        DiagnosticLog.stage("DNS_PENDING",
                            "waitedMs=$waited round=$round/${SLOWDNS_INNER_DNS_ROUNDS} " +
                                "detail=${answer.detail} best=${best.take(80)}")
                        recordConnectStage(s, "DNS_PENDING", "waitedMs=$waited best=${best.take(60)}")
                        answer = forwarder.probe("1.1.1.1", domain = SLOWDNS_INNER_DNS_PROBE_DOMAIN,
                            timeoutMs = minOf(SLOWDNS_INNER_DNS_RETRY_MS, SLOWDNS_INNER_DNS_TOTAL_MS - waited))
                        round++
                    }
                    best = forwarder.currentSelectionSummary()
                    answer
                }
                s.token.throwIfCancelled()
                if (s.cancelled) throw ConnectionCancelledException()
                if (dns.ok) {
                    recordConnectStage(
                        s,
                        "DNS_SELECTED",
                        "resolver=${dns.resolver.ifBlank { "unknown" }} " +
                            "protocol=${dns.protocol.ifBlank { "unknown" }} " +
                            "queryMs=${dns.latencyMs} round=$round"
                    )
                    ConnectivityChecker.Result(
                        online = true,
                        detail = dns.detail,
                        latencyMs = dns.latencyMs
                    )
                } else {
                    // No tunnel DNS answer after a real, bounded attempt. The
                    // tunnel cannot carry app traffic without a resolver, so
                    // this attempt is a failure: the caller falls back to the
                    // next transport candidate / bridge attempt / fresh
                    // resolver discovery instead of showing a green CONNECTED
                    // the user cannot use.
                    val waited = SystemClock.elapsedRealtime() - dnsStarted
                    LogStore.warn(
                        "SlowDNS inner DNS did not answer after ${waited} ms across " +
                            "$round round(s) (${dns.detail}); treating this transport as " +
                            "unusable (best-known resolver: $best)"
                    )
                    DiagnosticLog.stage(
                        "DNS_UNRESOLVED",
                        "waitedMs=$waited rounds=$round detail=${dns.detail} " +
                            "best=${best.take(80)} note=connected-not-published"
                    )
                    recordConnectStage(
                        s,
                        "DNS_UNRESOLVED",
                        "waitedMs=$waited rounds=$round best=${best.take(60)}"
                    )
                    ConnectivityChecker.Result(
                        online = false,
                        detail = "inner DNS did not resolve through this tunnel after " +
                            "$waited ms across $round round(s): ${dns.detail} " +
                            "(best-known resolver: ${best.ifBlank { "none yet" }})",
                        latencyMs = 0L,
                        statusCode = 0
                    )
                }
            } else {
                checkDns(s, dnsTimeout)
            }
            s.token.throwIfCancelled()
            if (s.cancelled) throw ConnectionCancelledException()
            val initial = if (preliminary.online) {
                val recent = s.verifiedTransport?.takeIf {
                    slowDnsUdpDns && SystemClock.elapsedRealtime() - s.verifiedAtMs < VERIFY_INTERVAL_MS
                }
                recent?.copy(detail = "${recent.detail}; ${preliminary.detail}")
                    ?: checkPayload(s, built, preliminary)
            } else preliminary
            s.token.throwIfCancelled()
            if (!initial.online) {
                VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                VpnStatus.connectivityDetail.value = initial.detail
                LogStore.warn("Tunnel started but internet verification failed: ${initial.detail}")
                if (!slowDnsUdpDns &&
                    (profile.protocol == Protocol.VLESS || profile.protocol == Protocol.VMESS) &&
                    useXrayMultiplex(profile)
                ) {
                    xrayMultiplexDisabledKey = profileKey(profile)
                    LogStore.warn("Xray multiplex failed verification — retrying this server without multiplex")
                    if (scheduleAutoReconnect(
                            profile,
                            "Internet verification failed — retrying without Xray multiplex",
                            allowConnecting = true, expectedSession = s,
                            immediate = true
                        )
                    ) {
                        return
                    }
                }
                // A SlowDNS session whose inner DNS never answered is retried
                // once with a fresh resolver discovery instead of failing the
                // whole server. A partial preflight is insufficient.
                if (slowDnsUdpDns && slowDnsDnsRetriedKey != profileKey(profile)) {
                    slowDnsDnsRetriedKey = profileKey(profile)
                    DiagnosticLog.stage(
                        "SLOWDNS_DNS_RETRY",
                        "reason=verification-failed note=full-resolver-discovery"
                    )
                    LogStore.warn(
                        "SlowDNS verification failed; re-detecting the resolver and " +
                            "rebuilding the tunnel once before reporting a failure"
                    )
                    if (scheduleAutoReconnect(
                            profile,
                            "SlowDNS verification failed — re-detecting resolver",
                            allowConnecting = true,
                            immediate = true,
                            expectedSession = s
                        )
                    ) {
                        return
                    }
                }
                throw IllegalStateException("No internet response through the tunnel: ${initial.detail}")
            }

            check(!s.hcNetworkIsStale(SlowDnsProbe.selectedNetwork())) { "HC network changed during verification" }
            check(earlySmartDns?.currentFingerprint() == fingerprint) { "Network changed during DNS verification" }
            val dataPath = runningStack ?: startDataPath()
            s.token.throwIfCancelled()
            dataPath.allowAppTraffic()
            if (!dataPath.isHealthy() || s.cancelled) {
                throw IllegalStateException("Tunnel data path stopped before traffic could flow")
            }
            DiagnosticLog.stage(
                "TUNNEL_VERIFIED",
                "protocol=${profile.protocol.label} slowdns=${profile.usesDnstt || profile.protocol == Protocol.SLOWDNS} " +
                    "detail=${initial.detail}"
            )

            var established = false
            var tickerThread: Thread? = null
            var verifierThread: Thread? = null
            synchronized(stateLock) {
                if (session === s && !s.cancelled && s.failureMessage == null &&
                    VpnStatus.phase.value == VpnPhase.CONNECTING) {
                    val tickerCandidate = buildTicker(s)
                    val verifierCandidate = buildVerifier(s, built)
                    if (s.tunnelFailureReason() == null && s.attachTicker(tickerCandidate) && s.attachVerifier(verifierCandidate)) {
                        s.watchdog?.let { mainHandler.removeCallbacks(it) }
                        s.watchdog = null
                        VpnStatus.connectivity.value = ConnectivityState.ONLINE
                        VpnStatus.connectivityDetail.value = initial.detail
                        VpnStatus.connectivityLatencyMs.value = initial.latencyMs
                        VpnStatus.connectivityJitterMs.value = initial.jitterMs
                        VpnStatus.connectivityProbeLossPct.value = initial.probeLossPct
                        VpnStatus.connectivityProbes.value = initial.probes
                        VpnStatus.resetReconnectState()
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
            // The verifier can be blocked on a DNS or TLS read. Native exit and
            // TUN loop termination must not wait behind that work. Recheck after
            // registration to cover a death during the CONNECTED transition.
            val onExit = {
                val observed = SystemClock.elapsedRealtime()
                val tunnelFailure = s.tunnelFailureReason()
                if (tunnelFailure != null && scheduleAutoReconnect(
                        s.profile, tunnelFailure, immediate = true, expectedSession = s
                    )) {
                    DiagnosticLog.stage("TUNNEL_EXIT", "session=${s.id} observedElapsedMs=$observed reason=$tunnelFailure")
                }
            }
            s.watchExits(onExit)
            if (s.tunnelFailureReason() != null) { onExit(); return }
            runCatching { dataPath.allowSmartBenchmark() }
            // This profile proved a working end-to-end session: give it back
            // its one-shot SlowDNS DNS retry for any future reconnect.
            if (slowDnsDnsRetriedKey == profileKey(profile)) slowDnsDnsRetriedKey = null
            recordConnectStage(
                s,
                "CONNECTED",
                "resolver=${initial.detail.take(80)}"
            )
            tickerThread?.start()
            verifierThread?.start()
            synchronized(stateLock) {
                if (session === s && !s.cancelled && VpnStatus.phase.value == VpnPhase.CONNECTED) {
                    VpnStatus.reconnecting.value = false
                    VpnStatus.reconnectAttempt.value = 0
                    VpnStatus.reconnectMessage.value = ""
                    VpnStatus.waitingForNetwork.value = false
                    releaseRecoveryWakeLock()
                    updateNotification("Connected", "${profile.name} • ${initial.latencyMs} ms")
                    LogStore.info(
                        "Successfully Connected ✅ — internet verified through ${profile.name}: " +
                            "${initial.detail}"
                    )
                }
            }
        } catch (c: ConnectionCancelledException) {
            val orphaned = synchronized(stateLock) {
                session === s && !s.cancelled && !autoReconnectTriggered &&
                    VpnStatus.phase.value == VpnPhase.CONNECTING
            }
            if (orphaned) failConnect(s, s.failureMessage ?: "Connection interrupted during setup")
            else LogStore.info("Connection attempt cancelled")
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
        if (!s.failureHandled.compareAndSet(false, true)) return
        synchronized(stateLock) {
            s.watchdog?.let { mainHandler.removeCallbacks(it) }
            s.watchdog = null
        }
        LogStore.error("Connection failed: $message")
        // Keep session attached while cleaning up so a concurrent DISCONNECT
        // waits for the teardown to actually finish.
        runCatching { s.teardownAndWait("connect-failed", joinTimeoutMs = 0) }
        val hasNetwork = SlowDnsProbe.hasUnderlyingNetwork(this)
        var releaseWake = false
        var stopService = false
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
            val autoWanted = s.autoReconnect && !destroyed && pendingProfile == null &&
                !manualDisconnectRequested && VpnSessionStore.isDesiredConnected(this)
            if (autoWanted) {
                if (!hasNetwork) {
                    // The underlying network vanished during the attempt. Do
                    // not consume the retry budget or spin while offline: wait
                    // for the network callback to resume immediately.
                    if (autoReconnectAttempts > 0) autoReconnectAttempts -= 1
                    awaitingNetworkProfile = s.profile
                    VpnStatus.phase.value = VpnPhase.RECONNECTING
                    VpnStatus.reconnecting.value = true
                    VpnStatus.reconnectAttempt.value = autoReconnectAttempts + 1
                    VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
                    VpnStatus.waitingForNetwork.value = true
                    VpnStatus.reconnectMessage.value = "Waiting for network…"
                    VpnStatus.lastError.value = null
                    VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                    VpnStatus.connectivityDetail.value =
                        "No underlying network — waiting for network"
                    updateNotification("Reconnecting…", "Waiting for network")
                    LogStore.warn(
                        "No underlying network — waiting for network before retrying " +
                            "${s.profile.name}"
                    )
                    releaseWake = true
                } else if (ReconnectPolicy.hasAttemptsRemaining(autoReconnectAttempts)) {
                    val nextAttempt = ReconnectPolicy.nextAttemptNumber(autoReconnectAttempts)
                    val delay = autoReconnectBackoff(nextAttempt)
                    VpnStatus.phase.value = VpnPhase.RECONNECTING
                    VpnStatus.reconnecting.value = true
                    VpnStatus.reconnectAttempt.value = nextAttempt
                    VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
                    VpnStatus.waitingForNetwork.value = false
                    VpnStatus.reconnectMessage.value = if (delay > 0) {
                        "Reconnecting in ${delay / 1000}s " +
                            "(attempt $nextAttempt/$MAX_AUTO_RECONNECT)…"
                    } else {
                        "Reconnecting (attempt $nextAttempt/$MAX_AUTO_RECONNECT)…"
                    }
                    VpnStatus.lastError.value = null
                    updateNotification("Reconnecting…", s.profile.name)
                    LogStore.warn(
                        "Auto-reconnect attempt $nextAttempt/$MAX_AUTO_RECONNECT scheduled" +
                            (if (delay > 0) " in ${delay / 1000}s" else " immediately") +
                            " after connection failure"
                    )
                    scheduleDelayedStartLocked(s.profile, auto = true, delayMs = delay)
                    ensureRecoveryWakeLockLocked()
                } else {
                    manualDisconnectRequested = true
                    awaitingNetworkProfile = null
                    pendingProfile = null
                    pendingProfileAuto = false
                    pendingProfileDelayMs = 0L
                    VpnSessionStore.markAutoReconnectStopped(this)
                    VpnStatus.phase.value = VpnPhase.ERROR
                    VpnStatus.lastError.value =
                        "Automatic reconnect stopped after $MAX_AUTO_RECONNECT attempts — tap Connect to retry"
                    VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                    VpnStatus.reconnectAttempt.value = MAX_AUTO_RECONNECT
                    VpnStatus.reconnecting.value = false
                    VpnStatus.waitingForNetwork.value = false
                    VpnStatus.reconnectMessage.value = ""
                    updateNotification(
                        "Connection failed",
                        "Automatic reconnect stopped — tap Connect to retry"
                    )
                    LogStore.error(
                        "Automatic reconnect stopped after $MAX_AUTO_RECONNECT attempts — tap connect to retry"
                    )
                    releaseWake = true
                    stopService = true
                }
            } else if (VpnStatus.phase.value == VpnPhase.CONNECTING) {
                // Only an automatic reconnect retries by itself; a manual
                // connect failure returns to ERROR so the user can correct
                // the profile or network without a retry loop.
                VpnStatus.lastError.value = message
                VpnStatus.phase.value = VpnPhase.ERROR
                VpnStatus.resetReconnectState()
                updateNotification("Connection failed", message)
                stopService = false
            }
        }
        if (releaseWake) releaseRecoveryWakeLock()
        if (stopService) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            cancelOngoingNotification()
            stopSelf()
        }
    }

    private fun autoReconnectBackoff(attempt: Int): Long = ReconnectPolicy.retryDelayMs(attempt)

    /** Must be called with stateLock held. */
    private fun scheduleDelayedStartLocked(profile: Profile, auto: Boolean, delayMs: Long) {
        val generation = ++reconnectGeneration
        if (auto) scheduledRetryProfile = profile else scheduledRetryProfile = null
        mainHandler.postDelayed({
            synchronized(stateLock) {
                if (destroyed || generation != reconnectGeneration || session != null) return@synchronized
                if (auto && (manualDisconnectRequested ||
                        !VpnSessionStore.isDesiredConnected(this@BdVpnService))
                ) {
                    scheduledRetryProfile = null
                    return@synchronized
                }
                val phase = VpnStatus.phase.value
                if (phase != VpnPhase.DISCONNECTED &&
                    phase != VpnPhase.ERROR &&
                    phase != VpnPhase.RECONNECTING
                ) return@synchronized
                scheduledRetryProfile = null
                if (auto && !SlowDnsProbe.hasUnderlyingNetwork(this@BdVpnService)) {
                    // Backoff elapsed while still offline: wait for the
                    // network callback without spending another attempt.
                    awaitingNetworkProfile = profile
                    VpnStatus.phase.value = VpnPhase.RECONNECTING
                    VpnStatus.reconnecting.value = true
                    VpnStatus.reconnectAttempt.value =
                        ReconnectPolicy.nextAttemptNumber(autoReconnectAttempts)
                    VpnStatus.waitingForNetwork.value = true
                    VpnStatus.reconnectMessage.value = "Waiting for network…"
                    VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                    VpnStatus.connectivityDetail.value =
                        "No underlying network — waiting for network"
                    updateNotification("Reconnecting…", "Waiting for network")
                    releaseRecoveryWakeLock()
                    LogStore.warn(
                        "Still offline after retry delay — waiting for network before retrying"
                    )
                    return@synchronized
                }
                updateNotification(if (auto) "Reconnecting…" else "Connecting…", profile.name)
                startSessionLocked(profile, auto = auto)
            }
        }, delayMs.coerceAtLeast(0L))
    }

    private fun scheduleAutoReconnect(
        profile: Profile,
        reason: String,
        allowConnecting: Boolean = false,
        immediate: Boolean = false,
        expectedSession: ConnectSession? = null
    ): Boolean {
        var attempt = 0
        var delay = 0L
        var giveUp = false
        var generation = 0L
        val hasNetwork = SlowDnsProbe.hasUnderlyingNetwork(this)
        val desired = VpnSessionStore.isDesiredConnected(this)
        synchronized(stateLock) {
            if (destroyed || manualDisconnectRequested || !desired) return false
            val phase = VpnStatus.phase.value
            val allowed = phase == VpnPhase.CONNECTED || (allowConnecting && phase == VpnPhase.CONNECTING)
            if (session == null || !allowed || (expectedSession != null && session !== expectedSession)) return false
            // One automatic reconnect at a time: a second verifier/network
            // failure arriving during teardown must not consume another
            // attempt or restart the session twice.
            if (autoReconnectTriggered || (pendingProfile != null && phase != VpnPhase.CONNECTING) ||
                awaitingNetworkProfile != null
            ) return false
            if (!ReconnectPolicy.hasAttemptsRemaining(autoReconnectAttempts)) {
                giveUp = true
                attempt = autoReconnectAttempts
                generation = reconnectGeneration
                manualDisconnectRequested = true
                VpnSessionStore.markAutoReconnectStopped(this)
            } else {
                autoReconnectTriggered = true
                generation = reconnectGeneration
                attempt = ReconnectPolicy.nextAttemptNumber(autoReconnectAttempts)
                // A flapping core must respect the retry streak even if every
                // exit event requests immediate recovery.
                delay = if (!hasNetwork || (immediate && attempt == 1)) 0L else autoReconnectBackoff(attempt)
                VpnStatus.reconnecting.value = true
                VpnStatus.reconnectAttempt.value = attempt
                VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
                VpnStatus.waitingForNetwork.value = !hasNetwork
                VpnStatus.reconnectMessage.value = when {
                    !hasNetwork -> "Waiting for network…"
                    delay > 0 -> "Reconnecting in ${delay / 1000}s (attempt $attempt/$MAX_AUTO_RECONNECT)…"
                    else -> "Reconnecting (attempt $attempt/$MAX_AUTO_RECONNECT)…"
                }
                VpnStatus.lastError.value = null
            }
        }
        if (giveUp) {
            LogStore.error(
                "Automatic reconnect stopped after $MAX_AUTO_RECONNECT attempts — tap connect to retry"
            )
            releaseRecoveryWakeLock()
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
        ensureRecoveryWakeLock()
        requestDisconnect(
            when {
                !hasNetwork -> "$reason — waiting for network"
                delay > 0 -> "$reason — reconnecting in ${delay / 1000}s"
                else -> "$reason — reconnecting now"
            },
            resume = profile,
            auto = true,
            delayMs = delay,
            expectedGeneration = generation
        )
        return true
    }

    private fun establishConnector(s: ConnectSession, profile: Profile): ProxyConnector {
        require(!profile.slowDnsOn || profile.usesDnstt) { "SlowDNS requires Nameserver and Public Key" }
        require(!profile.protocol.usesSsh || (profile.protocol == Protocol.SLOWDNS) == profile.slowDnsOn) {
            "Inconsistent SSH transport settings"
        }
        return when {
            profile.protocol == Protocol.SSH -> {
                LogStore.info("SSH: authenticating as ${profile.username}")
                val client = SshConnector.connect(
                    profile.server,
                    profile.port,
                    profile.username,
                    profile.password,
                    s.token, profile.sshPayload.takeIf { profile.sshOptions.payloadEnabled }.orEmpty(),
                    profile.sshProxy.takeIf { profile.proxyOn }.orEmpty(),
                    profile.sshOptions.username, profile.sshOptions.password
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
                // A cached resolver is only trusted after one real bridge
                // probe. If that probe finds no tunnel reply, the cached
                // selection is disqualified and a fresh carrier-first
                // discovery runs. Reporting the failure straight to the user
                // (what this path used to do) ended the connect with no
                // attempt to find a working resolver, even when another
                // resolver reached the same server.
                var preferCached = true
                var resolved = SlowDnsProbe.resolveForConnect(this, profile, s.token, preferCached)
                var live: DnsttRunner? = null
                while (true) {
                    s.token.throwIfCancelled()
                    VpnStatus.resolver.value = resolved.resolver
                    VpnStatus.resolverSource.value = resolved.resolverSource.label
                    LogStore.info(
                        "SlowDNS: selected resolver ${resolved.resolver} " +
                            "[${resolved.resolverSource.label}" +
                            (if (resolved.networkLabel.isNotBlank()) ", network ${resolved.networkLabel}" else "") +
                            "], DNS type ${resolved.dnsType.label} MTU ${resolved.mtu} (${resolved.detail})"
                    )
                    trackHcNetwork(s, resolved)
                    val runner = DnsttRunner(this)
                    if (!s.attachDnstt(runner)) throw ConnectionCancelledException()
                    try {
                        val localPort = runner.start(
                            profile,
                            resolved.resolver,
                            resolved.dnsType,
                            resolved.mtu,
                            resolved.hcNetwork
                        )
                        s.token.throwIfCancelled()
                        LogStore.info(
                            "SlowDNS: DNS tunnel is up on ${runner.localEndpoint}; " +
                                "verifying bridge before starting SSH"
                        )
                        // A single loopback EOF is retried/confirmed before
                        // the client process is thrown away: the tunnel is
                        // single-stream and can close a sibling connection
                        // while the bridge is still alive.
                        if (!runner.awaitBridgeReadyNow(resolved.fromCache)) {
                            throw IllegalStateException(
                                "SlowDNS bridge on 127.0.0.1:$localPort did not carry a real tunnel probe"
                            )
                        }
                        live = runner
                    } catch (t: Throwable) {
                        runCatching { runner.stop() }
                        s.detachDnstt(runner)
                        if (t is ConnectionCancelledException) throw t
                        if (resolved.fromCache) {
                            LogStore.warn(
                                "SlowDNS: cached resolver ${resolved.resolver} did not carry a " +
                                    "real tunnel probe; running full discovery and retrying"
                            )
                            DiagnosticLog.stage(
                                "SLOWDNS_FAST_CACHE_FALLBACK",
                                "reason=live-bridge-validation-failed; next=full-discovery"
                            )
                            preferCached = false
                            resolved = SlowDnsProbe.resolveForConnect(this, profile, s.token, false)
                            continue
                        }
                        throw t
                    }
                    break
                }
                s.token.throwIfCancelled()
                val port = live?.localPort ?: 0
                LogStore.info(
                    "SlowDNS: DNS tunnel is up on 127.0.0.1:$port; " +
                        "starting SSH over the DNS tunnel"
                )
                val client = SshConnector.connect(
                    "127.0.0.1",
                    port,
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
                var preferFastCache = !(profile.hcMode && SlowDnsProbe.isCellular(SlowDnsProbe.selectedNetwork()) &&
                    slowDnsDnsRetriedKey == profileKey(profile))
                for (resolutionPass in 1..2) {
                val resolved = SlowDnsProbe.resolveForConnect(
                    this,
                    profile,
                    s.token,
                    preferCached = preferFastCache
                )
                s.token.throwIfCancelled()
                VpnStatus.resolver.value = resolved.resolver
                VpnStatus.resolverSource.value = resolved.resolverSource.label
                LogStore.info(
                    "SlowDNS: selected resolver ${resolved.resolver} " +
                        "[${resolved.resolverSource.label}" +
                        (if (resolved.networkLabel.isNotBlank()) ", network ${resolved.networkLabel}" else "") +
                        "], DNS type ${resolved.dnsType.label}, MTU ${resolved.mtu} (${resolved.detail})"
                )
                // A cached resolver gets one real bridge validation pass (its
                // widened budget and confirm step live in DnsttRunner); if it
                // fails, immediately run full carrier-first discovery instead
                // of repeating stale resolver timeouts for ~40 s.
                val attempts = if (resolved.fromCache) 1 else SLOWDNS_BRIDGE_ATTEMPTS
                var lastFailure = "SlowDNS bridge did not become ready"
                for (attempt in 1..attempts) {
                    s.token.throwIfCancelled()
                    if (s.cancelled) throw ConnectionCancelledException()
                    var tunnel: DnsttRunner? = null
                    var runner: XrayRunner? = null
                    var connector: Socks5Connector? = null
                    try {
                        trackHcNetwork(s, resolved)
                        tunnel = DnsttRunner(this)
                        if (!s.attachDnstt(tunnel)) throw ConnectionCancelledException()
                        val localPort = tunnel.start(
                            profile,
                            resolved.resolver,
                            resolved.dnsType,
                            resolved.mtu,
                            resolved.hcNetwork
                        )
                        s.token.throwIfCancelled()
                        LogStore.info(
                            "SlowDNS: local listener on ${tunnel.localEndpoint}; " +
                                "probing bridge (attempt $attempt/$attempts)"
                        )
                        if (!tunnel.awaitBridgeReadyNow(resolved.fromCache)) {
                            throw IllegalStateException(
                                "SlowDNS bridge on 127.0.0.1:$localPort failed a real tunnel probe"
                            )
                        }
                        recordConnectStage(
                            s,
                            "SLOWDNS_READY",
                            "resolver=${resolved.resolver} type=${resolved.dnsType.label} " +
                                "mtu=${resolved.mtu} bridgeRttMs=${DnsttRunner.lastBridgeRttMs}"
                        )
                        s.token.throwIfCancelled()
                        LogStore.info(
                            "SlowDNS: bridge verified on ${tunnel.localEndpoint}; " +
                                "starting ${profile.protocol.label} through it"
                        )
                        val transports = slowDnsTransportCandidates(profile)
                        var transportFailure: String? = null
                        // Xray opens several streams at once when it starts, and
                        // the DNS tunnel carries them one DNS exchange at a time.
                        // The diagnostic log recorded bursts of
                        // "failed to dial 127.0.0.1:10086 > EOF" (32-40 within a
                        // single second) while the HC client process was still
                        // alive, which previously threw away a working client
                        // and re-paid the whole resolver probe. Confirm the
                        // bridge once and retry the same transport list before
                        // declaring this bridge attempt dead.
                        var transportRecoveries = 0
                        while (true) {
                            for ((tIndex, candidate) in transports.withIndex()) {
                                s.token.throwIfCancelled()
                                if (s.cancelled) throw ConnectionCancelledException()
                                val tp = candidate.first
                                val selectionReason = candidate.second
                                val transportLabel = if (tp.wsPath.isNotBlank()) "ws" else "tcp"
                                DiagnosticLog.stage(
                                    "TRANSPORT_CANDIDATE",
                                    "attempt=$attempt/$attempts candidate=${tIndex + 1}/${transports.size} " +
                                        "transport=$transportLabel port=${tp.port} security=${tp.security} " +
                                        "wsPath=${tp.wsPath} reason=$selectionReason " +
                                        "bridgeLocalPort=$localPort bridgeReady=true"
                                )
                                var localRunner: XrayRunner? = null
                                var localConnector: Socks5Connector? = null
                                try {
                                    localRunner = XrayRunner(this)
                                    if (!s.attachXray(localRunner)) throw ConnectionCancelledException()
                                    val socksPort = localRunner.start(
                                        tp,
                                        endpointHost = "127.0.0.1",
                                        endpointPort = localPort,
                                        multiplex = useXrayMultiplex(tp)
                                    )
                                    s.token.throwIfCancelled()
                                    val activeConnector = Socks5Connector(
                                        "127.0.0.1",
                                        socksPort,
                                        SLOWDNS_XRAY_PREFLIGHT_TIMEOUT_MS.toInt(),
                                        bridgeGate = tunnel.bridgeGate
                                    )
                                    localConnector = activeConnector
                                    // A SOCKS CONNECT reply alone only proves the
                                    // local SOCKS inbound accepted the request.
                                    // Send a real HTTP request through VLESS and
                                    // require a real response so a stalled WS/TLS
                                    // handshake fails here and triggers the same-
                                    // account transport fallback below.
                                    val started = System.currentTimeMillis()
                                    val probeResult = checkPayload(
                                        s, activeConnector, ConnectivityChecker.Result(true, detail = transportLabel)
                                    )
                                    if (!probeResult.online) {
                                        throw IllegalStateException(
                                            "data-path preflight failed after " +
                                                "${System.currentTimeMillis() - started} ms: " +
                                                probeResult.detail
                                        )
                                    }
                                    s.token.throwIfCancelled()
                                    runner = localRunner
                                    connector = activeConnector
                                    s.verifiedTransport = probeResult
                                    s.verifiedAtMs = SystemClock.elapsedRealtime()
                                    localRunner = null
                                    localConnector = null
                                    DiagnosticLog.stage(
                                        "TRANSPORT_SELECTED",
                                        "attempt=$attempt/$attempts transport=$transportLabel " +
                                            "port=${tp.port} security=${tp.security} wsPath=${tp.wsPath} " +
                                            "selection=$selectionReason elapsedMs=${probeResult.latencyMs} " +
                                            "proof=${probeResult.detail}"
                                    )
                                    val preflightMs = System.currentTimeMillis() - started
                                    DiagnosticLog.stage(
                                        "XRAY_PAYLOAD_VERIFIED",
                                        "protocol=${tp.protocol.label} attempt=$attempt/$attempts " +
                                            "transport=$transportLabel port=${tp.port} " +
                                            "security=${tp.security} " +
                                            "elapsedMs=${SystemClock.elapsedRealtime() - s.tapElapsedMs} " +
                                            "preflightMs=$preflightMs " +
                                            "localSocksPort=$socksPort localSlowDnsPort=$localPort " +
                                            "proof=${probeResult.detail}"
                                    )
                                    recordConnectStage(
                                        s,
                                        "XRAY_PAYLOAD_VERIFIED",
                                        "transport=$transportLabel/${tp.port} preflightMs=$preflightMs " +
                                            "proof=HTTPS-body"
                                    )
                                    LogStore.info(
                                        "SlowDNS: ${tp.protocol.label} data path verified on " +
                                            "$transportLabel/${tp.port} attempt $attempt/$attempts " +
                                            "(${System.currentTimeMillis() - started} ms)"
                                    )
                                    return activeConnector
                                } catch (c: ConnectionCancelledException) {
                                    runCatching { localConnector?.close() }
                                    localRunner?.let { r ->
                                        runCatching { r.stop() }
                                        s.detachXray(r)
                                    }
                                    throw c
                                } catch (t: Throwable) {
                                    runCatching { localConnector?.close() }
                                    localRunner?.let { r ->
                                        runCatching { r.stop() }
                                        s.detachXray(r)
                                    }
                                    if (s.cancelled || s.token.isCancelled) {
                                        throw ConnectionCancelledException()
                                    }
                                    transportFailure = t.message ?: t.javaClass.simpleName
                                    LogStore.warn(
                                        "SlowDNS: ${profile.protocol.label} $transportLabel/${tp.port} " +
                                            "preflight failed on attempt $attempt/$attempts: $transportFailure"
                                    )
                                    DiagnosticLog.stage(
                                        "TRANSPORT_PREFLIGHT_FAILED",
                                        "attempt=$attempt/$attempts transport=$transportLabel " +
                                            "port=${tp.port} security=${tp.security} " +
                                            "reason=$transportFailure"
                                    )
                                }
                            }
                            // A live client process is not a live tunnel. Ask the
                            // client to carry a fresh probe stream and read a
                            // banner from it: only that proves resolver -> tunnel
                            // -> demux -> sshd round-tripped. Reusing a bridge
                            // that fails this check is what produced the repeated
                            // "failed to dial 127.0.0.1:10086 > EOF" storms.
                            val bridgeStillCarries = tunnel.isAlive() &&
                                tunnel.awaitBridgeReadyNow(fromCache = false)
                            if (transportRecoveries < SLOWDNS_TRANSPORT_RECOVERIES &&
                                !s.cancelled && !s.token.isCancelled &&
                                bridgeStillCarries
                            ) {
                                transportRecoveries++
                                DiagnosticLog.stage(
                                    "SLOWDNS_TRANSPORT_RETRY",
                                    "attempt=$attempt/$attempts recovery=$transportRecoveries/" +
                                        SLOWDNS_TRANSPORT_RECOVERIES +
                                        " reason=${transportFailure ?: "unknown"} " +
                                        "bridgeAlive=true verified=bidirectional"
                                )
                                LogStore.warn(
                                    "SlowDNS: transport preflight failed ($transportFailure) but the " +
                                        "bridge is still alive; retrying the transport list " +
                                        "($transportRecoveries/$SLOWDNS_TRANSPORT_RECOVERIES)"
                                )
                                Thread.sleep(SLOWDNS_TRANSPORT_RETRY_DELAY_MS * transportRecoveries)
                                continue
                            }
                            // Report why the bridge was abandoned so a failed
                            // attempt is never mistaken for a Xray-only fault.
                            if (!bridgeStillCarries) {
                                DiagnosticLog.stage(
                                    "SLOWDNS_BRIDGE_ABANDONED",
                                    "attempt=$attempt/$attempts reason=probe-found-no-tunnel-reply " +
                                        "clientPid=${tunnel.currentPid()} processAlive=${tunnel.isAlive()} " +
                                        "lastOutput=${tunnel.lastClientOutput().take(120)}"
                                )
                                LogStore.warn(
                                    "SlowDNS: bridge on 127.0.0.1:$localPort no longer carries a " +
                                        "probe stream; restarting the client"
                                )
                            }
                            throw IllegalStateException(
                                "no SlowDNS transport passed data-path preflight (" +
                                    (transportFailure ?: "unknown") + ")" +
                                    if (bridgeStillCarries) "" else " and the bridge stopped carrying traffic"
                            )
                        } // end transport recovery loop
                    } catch (c: ConnectionCancelledException) {
                        connector?.close()
                        runner?.let { r ->
                            runCatching { r.stop() }
                            s.detachXray(r)
                        }
                        tunnel?.let { r ->
                            runCatching { r.stop() }
                            s.detachDnstt(r)
                        }
                        throw c
                    } catch (t: Throwable) {
                        connector?.close()
                        runner?.let { r ->
                            runCatching { r.stop() }
                            s.detachXray(r)
                        }
                        tunnel?.let { r ->
                            runCatching { r.stop() }
                            s.detachDnstt(r)
                        }
                        if (s.cancelled || s.token.isCancelled) throw ConnectionCancelledException()
                        lastFailure = t.message ?: t.javaClass.simpleName
                        LogStore.warn(
                            "SlowDNS: ${profile.protocol.label} attempt $attempt/$attempts " +
                                "failed: $lastFailure"
                        )
                        DiagnosticLog.stage(
                            "SLOWDNS_XRAY_ATTEMPT_FAILED",
                            "attempt=$attempt/$attempts reason=$lastFailure"
                        )
                        if (attempt < attempts) {
                            val backoff = 500L * attempt
                            try {
                                Thread.sleep(backoff)
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                throw ConnectionCancelledException()
                            }
                        }
                    }
                }
                if (resolved.fromCache && resolutionPass == 1) {
                    LogStore.warn(
                        "SlowDNS: fast cached resolver/type failed live bridge validation; " +
                            "running full discovery and retrying"
                    )
                    DiagnosticLog.stage(
                        "SLOWDNS_FAST_CACHE_FALLBACK",
                        "reason=live-bridge-validation-failed; next=full-discovery"
                    )
                    preferFastCache = false
                    continue
                }
                throw IllegalStateException(
                    "SlowDNS ${profile.protocol.label} failed after $attempts attempts: $lastFailure"
                )
                }
                throw IllegalStateException(
                    "SlowDNS ${profile.protocol.label} failed after full discovery retry"
                )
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
            var nextProbeAt = SystemClock.elapsedRealtime() + VERIFY_INTERVAL_MS
            var nextPingAt = SystemClock.elapsedRealtime() + PING_INTERVAL_MS
            var fastModeUntil = 0L
            var waitingForNetworkLogged = false
            try {
                while (!s.cancelled && VpnStatus.phase.value == VpnPhase.CONNECTED) {
                    // Cheap structural checks run every second so a dead
                    // Xray/SlowDNS process or stopped TUN data-path is caught
                    // immediately rather than after a full probe interval.
                    val networkReason = s.awaitNextVerification(STRUCTURAL_CHECK_INTERVAL_MS)
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    if (networkReason != null) {
                        val hasNetwork = SlowDnsProbe.hasUnderlyingNetwork(this@BdVpnService)
                        if (!hasNetwork) {
                            if (!waitingForNetworkLogged) {
                                LogStore.warn(
                                    "Underlying network lost while connected — waiting for network " +
                                        "before any reconnect ($networkReason)"
                                )
                                updateNotification("Waiting for network", "No underlying network")
                                waitingForNetworkLogged = true
                            }
                            VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                            VpnStatus.connectivityDetail.value =
                                "No underlying network — waiting for network"
                            VpnStatus.connectivityLatencyMs.value = 0
                            VpnStatus.connectivityJitterMs.value = 0
                            VpnStatus.connectivityProbeLossPct.value = 0
                            VpnStatus.connectivityProbes.value = 0
                            VpnStatus.tunnelPingMs.value = 0L
                            continue
                        }
                        // Give a new/handoff route a brief settle window then
                        // probe quickly with the fast failure threshold.
                        LogStore.info(
                            "Network event ($networkReason) — probing tunnel quickly before any reconnect"
                        )
                        try {
                            Thread.sleep(NETWORK_VERIFY_DEBOUNCE_MS)
                        } catch (_: InterruptedException) {
                            if (s.cancelled) break
                        }
                        if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                        consecutiveFailures = 0
                        firstFailureAt = 0L
                        fastModeUntil = SystemClock.elapsedRealtime() + 60_000L
                        nextProbeAt = SystemClock.elapsedRealtime()
                        waitingForNetworkLogged = false
                    }
                    val tunnelFailure = s.tunnelFailureReason()
                    if (tunnelFailure != null) {
                        LogStore.warn("$tunnelFailure while connected — reconnecting immediately")
                        VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                        VpnStatus.connectivityDetail.value = tunnelFailure
                        VpnStatus.connectivityLatencyMs.value = 0
                        VpnStatus.connectivityJitterMs.value = 0
                        VpnStatus.connectivityProbeLossPct.value = 0
                        VpnStatus.connectivityProbes.value = 0
                        VpnStatus.tunnelPingMs.value = 0L
                        scheduleAutoReconnect(s.profile, tunnelFailure, immediate = true, expectedSession = s)
                        break
                    }
                    val now = SystemClock.elapsedRealtime()
                    val fullProbeDue = now >= nextProbeAt
                    val pingDue = now >= nextPingAt
                    if (!fullProbeDue && !pingDue) continue
                    if (!SlowDnsProbe.hasUnderlyingNetwork(this@BdVpnService)) {
                        // Do not spend retry attempts while Android reports no
                        // underlying network; the network callback wakes us.
                        if (!waitingForNetworkLogged) {
                            LogStore.warn(
                                "No underlying network while connected — waiting for network"
                            )
                            updateNotification("Waiting for network", "No underlying network")
                            waitingForNetworkLogged = true
                        }
                        VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                        VpnStatus.connectivityDetail.value =
                            "No underlying network — waiting for network"
                        VpnStatus.connectivityLatencyMs.value = 0
                        VpnStatus.connectivityJitterMs.value = 0
                        VpnStatus.connectivityProbeLossPct.value = 0
                        VpnStatus.connectivityProbes.value = 0
                        VpnStatus.tunnelPingMs.value = 0L
                        nextProbeAt = now + FAST_RECHECK_MS
                        continue
                    }
                    waitingForNetworkLogged = false
                    if (!fullProbeDue) {
                        // Lightweight real HTTP ping through the same tunnel
                        // connector; updates only the measured Ping value.
                        val ping = ConnectivityChecker.check(
                            connector = connector,
                            overallTimeoutMs = PING_TIMEOUT_MS,
                            probes = 1,
                            isCancelled = {
                                s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED
                            }
                        )
                        if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                        if (ping.online) {
                            VpnStatus.tunnelPingMs.value = ping.latencyMs
                        }
                        nextPingAt = SystemClock.elapsedRealtime() + PING_INTERVAL_MS
                        continue
                    }
                    val fastMode = now < fastModeUntil
                    val probeTimeout = if (fastMode) FAST_VERIFY_TIMEOUT_MS else VERIFY_TIMEOUT_MS
                    val previousState = VpnStatus.connectivity.value
                    // Keep the last genuine ONLINE state/metrics visible while a
                    // background probe is running; only show CHECKING while we
                    // have not yet established connectivity (or are recovering).
                    if (previousState == ConnectivityState.UNKNOWN ||
                        previousState == ConnectivityState.OFFLINE
                    ) {
                        VpnStatus.connectivity.value = ConnectivityState.CHECKING
                    }
                    val dnsTimeout = if (s.profile.usesDnstt ||
                        s.profile.protocol == Protocol.SLOWDNS
                    ) {
                        DNS_TIMEOUT_SLOWDNS_MS
                    } else {
                        DNS_TIMEOUT_STANDARD_MS
                    }
                    val checked = checkDns(s, minOf(dnsTimeout, probeTimeout))
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    val result = checkPayload(s, connector, checked)
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
                    if (!checked.online && result.statusCode == 200) {
                        // HTTPS via remote resolution still works. Keep active streams
                        // alive while the local forwarder searches for another resolver.
                        consecutiveFailures = 0
                        firstFailureAt = 0L
                        VpnStatus.connectivity.value = ConnectivityState.CHECKING
                        VpnStatus.connectivityDetail.value = "Tunnel active; DNS recovery pending"
                        DiagnosticLog.stage("DNS_RECOVERY", "session=${s.id} HTTPS verified; retaining tunnel")
                        nextProbeAt = SystemClock.elapsedRealtime() + VERIFY_INTERVAL_MS
                        continue
                    }
                    if (result.online) {
                        val hadFailures = consecutiveFailures > 0
                        consecutiveFailures = 0
                        firstFailureAt = 0L
                        fastModeUntil = 0L
                        VpnStatus.connectivity.value = ConnectivityState.ONLINE
                        VpnStatus.connectivityDetail.value = result.detail
                        VpnStatus.connectivityLatencyMs.value = result.latencyMs
                        VpnStatus.connectivityJitterMs.value = result.jitterMs
                        VpnStatus.connectivityProbeLossPct.value = result.probeLossPct
                        VpnStatus.connectivityProbes.value = result.probes
                        VpnStatus.tunnelPingMs.value = result.latencyMs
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
                        nextProbeAt = SystemClock.elapsedRealtime() + VERIFY_INTERVAL_MS
                        nextPingAt = SystemClock.elapsedRealtime() + PING_INTERVAL_MS
                    } else {
                        val failNow = SystemClock.elapsedRealtime()
                        if (consecutiveFailures == 0) firstFailureAt = failNow
                        consecutiveFailures += 1
                        val failingForMs = (failNow - firstFailureAt).coerceAtLeast(0L)
                        val networkEvent = failNow < fastModeUntil
                        val needed = if (networkEvent) {
                            ReconnectPolicy.FAST_FAILURES_BEFORE_RECONNECT
                        } else {
                            VERIFY_FAILURES_BEFORE_RECONNECT
                        }
                        LogStore.warn(
                            "Connectivity check failed " +
                                "($consecutiveFailures/$needed, " +
                                "${failingForMs / 1000}s): ${result.detail}"
                        )
                        val thresholdReached = ReconnectPolicy.shouldReconnect(
                            consecutiveFailures,
                            failingForMs,
                            networkEvent
                        )
                        if (thresholdReached) {
                            VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                            VpnStatus.connectivityDetail.value = result.detail
                            VpnStatus.connectivityLatencyMs.value = 0
                            VpnStatus.connectivityJitterMs.value = 0
                            VpnStatus.connectivityProbeLossPct.value = 0
                            VpnStatus.connectivityProbes.value = 0
                            VpnStatus.tunnelPingMs.value = 0L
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
                            val reconnectReason = if (!SlowDnsProbe.hasUnderlyingNetwork(this@BdVpnService)) {
                                "No underlying network"
                            } else reason
                            if (scheduleAutoReconnect(s.profile, reconnectReason, immediate = networkEvent, expectedSession = s)) {
                                break
                            }
                            // Another reconnect is already in progress; keep
                            // probing instead of spinning at the threshold.
                            consecutiveFailures = (needed - 1).coerceAtLeast(0)
                            nextProbeAt = failNow + if (networkEvent) {
                                FAST_RECHECK_MS
                            } else {
                                VERIFY_INTERVAL_MS
                            }
                        } else {
                            // Grace period: keep the active tunnel and its last
                            // genuine state/metrics instead of flipping to a
                            // false OFFLINE on a single failed probe.
                            VpnStatus.connectivityDetail.value =
                                "Connectivity check failed ($consecutiveFailures/$needed)" +
                                    "; retrying — ${result.detail}"
                            nextProbeAt = failNow + if (networkEvent) {
                                FAST_RECHECK_MS
                            } else {
                                VERIFY_INTERVAL_MS
                            }
                        }
                    }
                }
            } catch (_: InterruptedException) {
                // stopped
            }
        }, "vpn-verify-${s.id}").apply { isDaemon = true }

    private fun profileKey(profile: Profile): String =
        "${profile.id}|${profile.server}|${profile.port}"

    private fun createAndAttachSmartDns(
        s: ConnectSession,
        slowDnsTunnel: Boolean
    ): SmartDnsResolver {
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
        return smartDns
    }

    /**
     * Xray 26.12 multiplex is enabled for VLESS/VMess only after real
     * measurements showed lower repeated-request latency and higher parallel
     * throughput. A server that rejects mux triggers the verifier fallback,
     * which disables it for that profile/server and reconnects.
     */
    /**
     * Ordered transport candidates for SlowDNS+Xray. The account credentials
     * are unchanged; only port/security fields are changed so TLS and non-TLS
     * settings are never mixed. WS TLS 443 is preferred, then same-account WS
     * non-TLS 80 when the first preflight fails while the bridge is ready.
     */
    private fun slowDnsTransportCandidates(profile: Profile): List<Pair<Profile, String>> {
        if (profile.wsPath.isBlank()) return listOf(profile to "primary")
        val tls443 = if (profile.security.equals("tls", true)) {
            profile.copy(port = 443)
        } else {
            profile.copy(
                port = 443,
                security = "tls",
                sni = profile.sni.trim().ifBlank { profile.server.trim() },
                tlsFingerprint = "",
                alpn = "",
                allowInsecure = false
            )
        }
        val nonTls80 = profile.copy(
            port = 80,
            security = "none",
            sni = "",
            tlsFingerprint = "",
            alpn = "",
            allowInsecure = false
        )
        val result = ArrayList<Pair<Profile, String>>(2)
        val seen = HashSet<Profile>()
        if (seen.add(tls443)) result += tls443 to "ws-tls-443-first"
        if (seen.add(nonTls80)) result += nonTls80 to "ws-nontls-80-fallback"
        return result
    }

    private fun useXrayMultiplex(profile: Profile): Boolean {
        if (profile.protocol != Protocol.VLESS && profile.protocol != Protocol.VMESS) return false
        if (xrayMultiplexDisabledKey == profileKey(profile)) return false
        // SlowDNS bridge multiplex is on unless the profile explicitly turned
        // it off (see XrayConfigBuilder.shouldUseMultiplex); ordinary profiles
        // stay opt-in.
        return XrayConfigBuilder.shouldUseMultiplex(profile)
    }

    private fun checkDns(s: ConnectSession, timeout: Long): ConnectivityChecker.Result {
        var dns = s.verifyDns(timeoutMs = timeout)
        if (!dns.ok && !s.cancelled && dns.latencyMs < timeout / 2) {
            dns = s.verifyDns(timeoutMs = timeout - dns.latencyMs, domain = SLOWDNS_INNER_DNS_PROBE_DOMAIN)
        }
        return ConnectivityChecker.Result(dns.ok, detail = dns.detail, latencyMs = dns.latencyMs)
    }

    private fun checkPayload(
        s: ConnectSession, connector: ProxyConnector, preliminary: ConnectivityChecker.Result
    ): ConnectivityChecker.Result {
        for (endpoint in DnsOverHttps.internetChecks) try {
            s.token.throwIfCancelled()
            val budget = if (s.profile.usesDnstt || s.profile.protocol == Protocol.SLOWDNS) 12_000 else 6_000
            val start = System.nanoTime()
            val end = start + budget * 1_000_000L
            connector.openTcp(endpoint.host, 443, budget).use { stream ->
                val timer = java.util.Timer("hc-https-deadline", true)
                try {
                    timer.schedule(object : java.util.TimerTask() {
                        override fun run() = stream.close()
                    }, ((end - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L))
                    s.token.throwIfCancelled()
                    DnsOverHttps.verifyInternet(stream, endpoint, end)
                    if (System.nanoTime() >= end) throw java.net.SocketTimeoutException()
                    if (s.cancelled || s.hcNetworkIsStale(SlowDnsProbe.selectedNetwork())) {
                        return preliminary.copy(online = false, statusCode = 0, detail = "HC network changed during verification")
                    }
                    DiagnosticLog.stage("HTTPS_PAYLOAD", "verified ${endpoint.host} TLS and response body through tunnel")
                    return preliminary.copy(statusCode = 200, endpoint = endpoint.host,
                        latencyMs = (System.nanoTime() - start) / 1_000_000L,
                        detail = "HTTPS body verified via ${endpoint.host}; ${preliminary.detail}")
                } finally { timer.cancel() }
            }
        } catch (e: Exception) {
            if (s.cancelled || s.token.isCancelled) break
            DiagnosticLog.stage("HTTPS_FAILED", "${endpoint.host}: ${e.javaClass.simpleName}")
        }
        return preliminary.copy(online = false, statusCode = 0, detail = "Tunnel failed HTTPS payload verification")
    }

    private fun establishInterface(network: android.net.Network?): ParcelFileDescriptor? {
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
            .onSuccess { com.bdallnet.vpn.data.DiagnosticLog.event("VPN app exclusion succeeded for com.bdallnet.vpn") }
            .onFailure { com.bdallnet.vpn.data.DiagnosticLog.event("VPN app exclusion failed: ${it.javaClass.name}: ${it.message}") }
        if (network != null) builder.setUnderlyingNetworks(arrayOf(network))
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
                    toTearDown?.watchdog?.let { mainHandler.removeCallbacks(it) }
                    toTearDown?.watchdog = null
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
            runCatching { toTearDown?.teardownAndWait(if (auto) "auto-reconnect" else reason ?: "disconnect") }
            mainHandler.post { finalizeDisconnected() }
        }, "vpn-teardown").apply { isDaemon = true }.start()
    }

    private fun finalizeDisconnected() {
        if (destroyed) return
        var next: Profile? = null
        var nextAuto = false
        var nextDelay = 0L
        var cancelledAuto = false
        var waitingForNetwork = false
        synchronized(stateLock) {
            UsageRepository.flush()
            uploadBytes.set(0)
            downloadBytes.set(0)
            resetTrafficFlows()
            clearResolverState()
            val wasDisconnecting = VpnStatus.phase.value == VpnPhase.DISCONNECTING
            if (wasDisconnecting) {
                VpnStatus.phase.value = VpnPhase.DISCONNECTED
            }
            var queued: Profile? = pendingProfile
            val queuedAuto = pendingProfileAuto
            val queuedDelay = pendingProfileDelayMs
            if (queued != null && queuedAuto && (manualDisconnectRequested || destroyed ||
                    !VpnSessionStore.isDesiredConnected(this))
            ) {
                cancelledAuto = true
                queued = null
            }
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectTriggered = false
            if (queued == null) {
                VpnStatus.lastError.value = null
                VpnStatus.resetReconnectState()
            } else if (queuedAuto) {
                // Keep the RECONNECTING state visible during teardown and
                // backoff instead of flashing DISCONNECTED to the user.
                VpnStatus.phase.value = VpnPhase.RECONNECTING
                VpnStatus.reconnecting.value = true
                VpnStatus.lastError.value = null
                if (VpnStatus.reconnectAttempt.value <= 0) {
                    VpnStatus.reconnectAttempt.value =
                        ReconnectPolicy.nextAttemptNumber(autoReconnectAttempts)
                }
                VpnStatus.reconnectMaxAttempts.value = MAX_AUTO_RECONNECT
                if (queuedDelay > 0L) {
                    VpnStatus.reconnectMessage.value =
                        "Reconnecting in ${queuedDelay / 1000}s (attempt ${
                            VpnStatus.reconnectAttempt.value
                        }/$MAX_AUTO_RECONNECT)…"
                }
                if (!SlowDnsProbe.hasUnderlyingNetwork(this)) {
                    // The tunnel was torn down while offline; wait for the
                    // network callback instead of starting an attempt that
                    // cannot possibly verify.
                    awaitingNetworkProfile = queued
                    VpnStatus.waitingForNetwork.value = true
                    VpnStatus.reconnectMessage.value = "Waiting for network…"
                    VpnStatus.connectivity.value = ConnectivityState.OFFLINE
                    VpnStatus.connectivityDetail.value =
                        "No underlying network — waiting for network"
                    updateNotification("Reconnecting…", "Waiting for network")
                    waitingForNetwork = true
                } else if (queuedDelay > 0L) {
                    updateNotification("Reconnecting…", queued.name)
                    scheduleDelayedStartLocked(queued, auto = true, delayMs = queuedDelay)
                } else {
                    next = queued
                    nextAuto = true
                    nextDelay = 0L
                }
            } else {
                VpnStatus.lastError.value = null
                next = queued
                nextAuto = false
                nextDelay = queuedDelay
                if (queuedDelay > 0L) {
                    updateNotification("Connecting…", queued.name)
                    scheduleDelayedStartLocked(queued, auto = false, delayMs = queuedDelay)
                }
            }
        }
        if (cancelledAuto) {
            LogStore.info("Automatic reconnect cancelled — VPN was manually disconnected")
        }
        if (waitingForNetwork) {
            releaseRecoveryWakeLock()
            LogStore.warn("Automatic reconnect waiting for an underlying network")
            return
        }
        if (next == null && (scheduledRetryProfile != null ||
                VpnStatus.phase.value == VpnPhase.RECONNECTING)
        ) {
            // Backoff timer or wait-for-network state owns the service; keep
            // the foreground notification alive.
            ensureRecoveryWakeLock()
            return
        }
        if (next != null) {
            val target = next
            val targetAuto = nextAuto
            if (targetAuto && nextDelay > 0L) {
                LogStore.info("Automatic reconnect scheduled in ${nextDelay / 1000}s")
                ensureRecoveryWakeLock()
                return
            }
            LogStore.info("Starting queued connection after disconnect")
            updateNotification(
                if (targetAuto) "Reconnecting…" else "Connecting…",
                target.name
            )
            synchronized(stateLock) {
                if (!destroyed && (VpnStatus.phase.value == VpnPhase.DISCONNECTED ||
                        VpnStatus.phase.value == VpnPhase.RECONNECTING)
                ) {
                    startSessionLocked(target, auto = targetAuto)
                }
            }
        } else {
            releaseRecoveryWakeLock()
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
        VpnStatus.tunnelPingMs.value = 0L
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
        LogStore.warn("VPN permission revoked by the system — automatic reconnect disabled")
        markManualDisconnect("VPN permission revoked — automatic reconnect disabled")
        requestDisconnect("Disconnected (revoked)")
    }

    override fun onDestroy() {
        runCatching { SlowDnsProbe.setSocketProtector(null) }
        runCatching { SlowDnsProbe.removeNetworkListener(resolverNetworkListener) }
        runCatching { SlowDnsProbe.stopNetworkMonitoring(this) }
        val current: ConnectSession?
        releaseRecoveryWakeLock()
        synchronized(stateLock) {
            destroyed = true
            reconnectGeneration++
            awaitingNetworkProfile = null
            scheduledRetryProfile = null
            pendingProfile = null
            pendingProfileAuto = false
            pendingProfileDelayMs = 0L
            autoReconnectAttempts = 0
            autoReconnectTriggered = false
            lastNetworkReconnectAt = 0L
            current = session
            current?.watchdog?.let { mainHandler.removeCallbacks(it) }
            current?.watchdog = null
            session = null
        }
        current?.let { runCatching { it.teardownAndWait("service-destroyed", joinTimeoutMs = 0) } }
        UsageRepository.flush()
        uploadBytes.set(0)
        downloadBytes.set(0)
        resetTrafficFlows()
        clearResolverState()
        resetConnectivityState()
        if (VpnStatus.phase.value != VpnPhase.ERROR) {
            VpnStatus.phase.value = VpnPhase.DISCONNECTED
        }
        VpnStatus.resetReconnectState()
        stopForeground(STOP_FOREGROUND_REMOVE)
        cancelOngoingNotification()
        super.onDestroy()
    }
}
