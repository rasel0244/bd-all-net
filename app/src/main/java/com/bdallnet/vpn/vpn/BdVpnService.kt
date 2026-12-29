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
import com.bdallnet.vpn.core.XrayRunner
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
        private const val INITIAL_VERIFY_TIMEOUT_STANDARD_MS = 20_000L
        private const val INITIAL_VERIFY_TIMEOUT_SLOWDNS_MS = 40_000L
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

        /** Real DNS lookup through the active TUN data-path forwarder. */
        fun verifyDns(
            timeoutMs: Long,
            domain: String = "connectivitycheck.gstatic.com"
        ): Tun2Socks.DnsVerification {
            val current = synchronized(lock) { if (cancelled) null else stack }
                ?: return Tun2Socks.DnsVerification(false, "Tunnel data path is not available")
            return current.verifyDns(timeoutMs = timeoutMs, domain = domain)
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
    private fun onResolverNetworkChanged(reason: String) {
        val hasUnderlying = SlowDnsProbe.hasUnderlyingNetwork(this)
        if (hasUnderlying) {
            if (resumeAwaitingNetwork(reason)) return
            if (resumeScheduledReconnect(reason)) return
        }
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
                if (autoResolver && hasUnderlying &&
                    claimNetworkReconnect(now, NETWORK_RECONNECT_COOLDOWN_MS)
                ) {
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
            val dnsTimeout = if (slowDnsTunnel) {
                DNS_TIMEOUT_SLOWDNS_MS
            } else {
                DNS_TIMEOUT_STANDARD_MS
            }
            val initial = ConnectivityChecker.checkTunnel(
                connector = built,
                dnsTimeoutMs = dnsTimeout,
                dnsProbe = { timeout ->
                    val dns = dataPath.verifyDns(timeoutMs = timeout)
                    ConnectivityChecker.DnsCheck(dns.ok, dns.detail)
                },
                overallTimeoutMs = initialTimeout,
                probes = 1
            ) {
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
            VpnStatus.resetReconnectState()
            releaseRecoveryWakeLock()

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
        immediate: Boolean = false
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
            if (session == null || !allowed) return false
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
                delay = if (immediate || !hasNetwork) 0L else autoReconnectBackoff(attempt)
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
            var nextProbeAt = SystemClock.elapsedRealtime() + VERIFY_INTERVAL_MS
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
                        continue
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
                        scheduleAutoReconnect(s.profile, tunnelFailure, immediate = true)
                        break
                    }
                    val now = SystemClock.elapsedRealtime()
                    if (now < nextProbeAt) continue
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
                        nextProbeAt = now + FAST_RECHECK_MS
                        continue
                    }
                    waitingForNetworkLogged = false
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
                    val result = ConnectivityChecker.checkTunnel(
                        connector = connector,
                        dnsTimeoutMs = dnsTimeout,
                        dnsProbe = { timeout ->
                            val dns = s.verifyDns(timeoutMs = timeout)
                            ConnectivityChecker.DnsCheck(dns.ok, dns.detail)
                        },
                        overallTimeoutMs = probeTimeout
                    ) {
                        s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED
                    }
                    if (s.cancelled || VpnStatus.phase.value != VpnPhase.CONNECTED) break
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
                            if (scheduleAutoReconnect(s.profile, reconnectReason, immediate = networkEvent)) {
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

    /**
     * Xray 26.12 multiplex is enabled for VLESS/VMess only after real
     * measurements showed lower repeated-request latency and higher parallel
     * throughput. A server that rejects mux triggers the verifier fallback,
     * which disables it for that profile/server and reconnects.
     */
    private fun useXrayMultiplex(profile: Profile): Boolean {
        if (profile.protocol != Protocol.VLESS && profile.protocol != Protocol.VMESS) return false
        if (xrayMultiplexDisabledKey == profileKey(profile)) return false
        // Multiplex stays OFF unless this profile explicitly enabled it;
        // profiles saved before the control was added also resolve to OFF.
        return profile.resolvedMultiplex()
    }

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
        VpnStatus.resetReconnectState()
        stopForeground(STOP_FOREGROUND_REMOVE)
        cancelOngoingNotification()
        super.onDestroy()
    }
}
