package com.bdallnet.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.bdallnet.vpn.MainActivity
import com.bdallnet.vpn.R
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.net.ProxyConnector
import com.bdallnet.vpn.net.Socks5Connector
import com.bdallnet.vpn.net.SshConnector
import com.bdallnet.vpn.core.DnsttRunner
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.core.XrayRunner
import java.util.concurrent.atomic.AtomicLong

class BdVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.bdallnet.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "com.bdallnet.vpn.action.DISCONNECT"
        const val EXTRA_PROFILE = "profile_id"

        private const val CHANNEL_ID = "bd_vpn_status"
        private const val NOTIFICATION_ID = 1101
        private const val MTU = 1500

        fun connect(context: Context, profileId: String) {
            val intent = Intent(context, BdVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_PROFILE, profileId)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun disconnect(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, BdVpnService::class.java).setAction(ACTION_DISCONNECT)
                )
            }
        }
    }

    private val uploadBytes = AtomicLong(0)
    private val downloadBytes = AtomicLong(0)

    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var stack: Tun2Socks? = null
    @Volatile private var connector: ProxyConnector? = null
    @Volatile private var xray: XrayRunner? = null
    @Volatile private var dnstt: DnsttRunner? = null
    @Volatile private var worker: Thread? = null
    @Volatile private var ticker: Thread? = null
    @Volatile private var stopping = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel("Disconnected")
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE)
                val profile = ProfileRepository.find(profileId)
                if (profile == null) {
                    LogStore.error("Profile not found")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIFICATION_ID, buildNotification("Connecting…", profile.name))
                connectAsync(profile)
                return START_NOT_STICKY
            }
            else -> {
                if (VpnStatus.phase.value == VpnPhase.CONNECTED) {
                    startForeground(NOTIFICATION_ID, buildNotification("Connected", VpnStatus.serverName.value))
                } else {
                    stopSelf()
                }
                return START_NOT_STICKY
            }
        }
    }

    private fun connectAsync(profile: Profile) {
        if (worker?.isAlive == true) {
            LogStore.warn("A connection attempt is already running")
            return
        }
        stopping = false
        worker = Thread({
            try {
                VpnStatus.phase.value = VpnPhase.CONNECTING
                VpnStatus.serverName.value = profile.name
                VpnStatus.protocolLabel.value = profile.protocol.label
                VpnStatus.lastError.value = null
                uploadBytes.set(0)
                downloadBytes.set(0)
                LogStore.info(
                    "Connecting ${profile.name} [${profile.protocol.label}] " +
                        "${profile.server}:${profile.port}"
                )

                teardownCores()

                val built: ProxyConnector = when {
                    profile.protocol == Protocol.SSH -> {
                        LogStore.info("SSH: authenticating as ${profile.username}")
                        val client = SshConnector.connect(
                            profile.server, profile.port, profile.username, profile.password
                        )
                        LogStore.info("SSH: session established")
                        SshConnector(client)
                    }
                    profile.protocol == Protocol.SLOWDNS -> {
                        LogStore.info(
                            "SlowDNS: checking resolver (${profile.resolverMode.label}) " +
                                "and DNS type (${profile.dnsType.label}) with real probes"
                        )
                        val resolved = SlowDnsProbe.resolveForConnect(this, profile)
                        LogStore.info(
                            "SlowDNS: selected resolver ${resolved.resolver}, " +
                                "DNS type ${resolved.dnsType.label} (${resolved.detail})"
                        )
                        val runner = DnsttRunner(this)
                        val localPort = runner.start(profile, resolved.resolver)
                        dnstt = runner
                        LogStore.info("SlowDNS: starting SSH over the DNS tunnel")
                        val client = SshConnector.connect(
                            "127.0.0.1", localPort, profile.username, profile.password
                        )
                        LogStore.info("SlowDNS: SSH session established")
                        SshConnector(client)
                    }
                    profile.protocol.usesXray &&
                        profile.dnsDomain.isNotBlank() &&
                        profile.publicKey.isNotBlank() -> {
                        LogStore.info(
                            "SlowDNS: checking resolver (${profile.resolverMode.label}) " +
                                "and DNS type (${profile.dnsType.label}) with real probes"
                        )
                        val resolved = SlowDnsProbe.resolveForConnect(this, profile)
                        LogStore.info(
                            "SlowDNS: selected resolver ${resolved.resolver}, " +
                                "DNS type ${resolved.dnsType.label} (${resolved.detail})"
                        )
                        val tunnel = DnsttRunner(this)
                        val localPort = tunnel.start(profile, resolved.resolver)
                        dnstt = tunnel
                        LogStore.info("SlowDNS: starting ${profile.protocol.label} over the DNS tunnel")
                        val runner = XrayRunner(this)
                        val socksPort = runner.start(
                            profile,
                            endpointHost = "127.0.0.1",
                            endpointPort = localPort
                        )
                        xray = runner
                        Socks5Connector("127.0.0.1", socksPort)
                    }
                    else -> {
                        val runner = XrayRunner(this)
                        val socksPort = runner.start(profile)
                        xray = runner
                        Socks5Connector("127.0.0.1", socksPort)
                    }
                }
                connector = built

                val iface = establishInterface()
                    ?: throw IllegalStateException("Android did not grant the VPN interface")
                tun = iface

                val dataPath = Tun2Socks(
                    iface.fileDescriptor,
                    MTU,
                    built,
                    { uploadBytes.addAndGet(it) },
                    { downloadBytes.addAndGet(it) },
                    { LogStore.info(it) }
                )
                stack = dataPath
                dataPath.start()

                VpnStatus.sessionStart.value = System.currentTimeMillis()
                VpnStatus.phase.value = VpnPhase.CONNECTED
                startTicker()
                updateNotification("Connected", profile.name)
                LogStore.info("Tunnel established — traffic is flowing through ${profile.name}")
            } catch (t: Throwable) {
                val message = t.message ?: t.javaClass.simpleName
                LogStore.error("Connection failed: $message")
                VpnStatus.lastError.value = message
                VpnStatus.phase.value = VpnPhase.ERROR
                stopTunnel(null)
                VpnStatus.phase.value = VpnPhase.ERROR
                updateNotification("Connection failed", message)
            }
        }, "vpn-connect").apply { isDaemon = true }
        worker?.start()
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

    private fun startTicker() {
        ticker?.interrupt()
        ticker = Thread({
            var lastUp = uploadBytes.get()
            var lastDown = downloadBytes.get()
            var lastAt = System.currentTimeMillis()
            try {
                while (true) {
                    Thread.sleep(1000)
                    val now = System.currentTimeMillis()
                    val up = uploadBytes.get()
                    val down = downloadBytes.get()
                    val seconds = ((now - lastAt).coerceAtLeast(1)) / 1000.0
                    VpnStatus.uploadBps.value = ((up - lastUp) / seconds).toLong().coerceAtLeast(0)
                    VpnStatus.downloadBps.value = ((down - lastDown) / seconds).toLong().coerceAtLeast(0)
                    VpnStatus.totalUp.value = up
                    VpnStatus.totalDown.value = down
                    lastUp = up
                    lastDown = down
                    lastAt = now
                }
            } catch (_: InterruptedException) {
                // stopped
            }
        }, "vpn-ticker").apply { isDaemon = true }
        ticker?.start()
    }

    private fun teardownCores() {
        runCatching { stack?.stop() }
        stack = null
        runCatching { tun?.close() }
        tun = null
        runCatching { connector?.close() }
        connector = null
        runCatching { xray?.stop() }
        xray = null
        runCatching { dnstt?.stop() }
        dnstt = null
    }

    private fun stopTunnel(reason: String?) {
        if (stopping) return
        stopping = true
        ticker?.interrupt()
        ticker = null
        teardownCores()
        worker = null
        VpnStatus.downloadBps.value = 0
        VpnStatus.uploadBps.value = 0
        VpnStatus.totalUp.value = 0
        VpnStatus.totalDown.value = 0
        VpnStatus.sessionStart.value = 0
        if (VpnStatus.phase.value != VpnPhase.ERROR) {
            VpnStatus.phase.value = VpnPhase.DISCONNECTED
        }
        if (reason != null) LogStore.info(reason)
        runCatching {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun channel(): NotificationChannel? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return null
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
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, BdVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle("BD All Net — $title")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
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
        stopTunnel("Disconnected (revoked)")
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel(null)
        super.onDestroy()
    }
}
