package com.bdallnet.vpn.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.CalendarMonth
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.RocketLaunch
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.data.UsageRepository
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.util.Fmt
import com.bdallnet.vpn.vpn.ConnectivityState
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun HomeScreen(
    active: Profile?,
    phase: VpnPhase,
    onToggle: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenServers: () -> Unit,
    onOpenLogs: () -> Unit = {}
) {
    val download = VpnStatus.downloadBps.collectAsState()
    val upload = VpnStatus.uploadBps.collectAsState()
    val totalDown = VpnStatus.totalDown.collectAsState()
    val totalUp = VpnStatus.totalUp.collectAsState()
    val monthlyDown = UsageRepository.monthlyDown.collectAsState()
    val monthlyUp = UsageRepository.monthlyUp.collectAsState()
    val monthKey = UsageRepository.monthKey.collectAsState()
    val resetLabel = remember(monthKey.value) { UsageRepository.resetLabel() }
    val lastError = VpnStatus.lastError.collectAsState()
    val resolver = VpnStatus.resolver.collectAsState()
    val resolverSource = VpnStatus.resolverSource.collectAsState()
    val connectivity = VpnStatus.connectivity.collectAsState()
    val connectivityLatency = VpnStatus.connectivityLatencyMs.collectAsState()
    val connectivityJitter = VpnStatus.connectivityJitterMs.collectAsState()
    val connectivityLoss = VpnStatus.connectivityProbeLossPct.collectAsState()
    val connectivityProbes = VpnStatus.connectivityProbes.collectAsState()
    val connectedAtElapsedMs = VpnStatus.connectedAtElapsedMs.collectAsState()
    val reconnecting = VpnStatus.reconnecting.collectAsState()
    val reconnectAttempt = VpnStatus.reconnectAttempt.collectAsState()
    val reconnectMessage = VpnStatus.reconnectMessage.collectAsState()
    val tunnelPingMs = VpnStatus.tunnelPingMs.collectAsState()
    val waitingForNetwork = VpnStatus.waitingForNetwork.collectAsState()

    val connected = phase == VpnPhase.CONNECTED
    var connectedSeconds by remember { mutableLongStateOf(0L) }
    LaunchedEffect(phase, connectedAtElapsedMs.value) {
        val startedAt = connectedAtElapsedMs.value
        if (phase == VpnPhase.CONNECTED && startedAt > 0L) {
            while (true) {
                val elapsed = (android.os.SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(0L)
                connectedSeconds = elapsed / 1000L
                delay(1000L - (elapsed % 1000L))
            }
        } else {
            connectedSeconds = 0L
        }
    }
    val connecting = phase == VpnPhase.CONNECTING || phase == VpnPhase.RECONNECTING
    val busy = phase == VpnPhase.DISCONNECTING
    val titleText = when {
        phase == VpnPhase.CONNECTED && connectivity.value == ConnectivityState.OFFLINE &&
            waitingForNetwork.value -> "WAITING FOR NETWORK"
        phase == VpnPhase.CONNECTED && connectivity.value == ConnectivityState.OFFLINE ->
            "RECONNECTING"
        else -> when (phase) {
            VpnPhase.CONNECTED -> "CONNECTED"
            VpnPhase.CONNECTING -> "CONNECTING"
            VpnPhase.RECONNECTING -> "RECONNECTING"
            VpnPhase.DISCONNECTING -> "DISCONNECTING"
            VpnPhase.ERROR -> "CONNECTION FAILED"
            VpnPhase.DISCONNECTED -> "DISCONNECTED"
        }
    }
    val statusDetail = when (phase) {
        VpnPhase.CONNECTED -> when (connectivity.value) {
            ConnectivityState.ONLINE -> "Internet OK • Tap to disconnect"
            ConnectivityState.OFFLINE ->
                reconnectMessage.value.ifBlank { "No internet response — reconnecting automatically" }
            ConnectivityState.CHECKING -> "Verifying internet connection…"
            ConnectivityState.UNKNOWN -> "Verifying internet connection…"
        }
        VpnPhase.RECONNECTING -> reconnectMessage.value.ifBlank {
            if (reconnectAttempt.value > 0) {
                "Reconnecting (attempt ${reconnectAttempt.value}/${
                    VpnStatus.reconnectMaxAttempts.value
                })…"
            } else {
                "Reconnecting automatically…"
            }
        }
        VpnPhase.CONNECTING ->
            if (reconnecting.value && reconnectAttempt.value > 0) {
                reconnectMessage.value.ifBlank {
                    "Reconnecting (attempt ${reconnectAttempt.value}/${
                        VpnStatus.reconnectMaxAttempts.value
                    })…"
                }
            } else {
                "Please wait a moment"
            }
        VpnPhase.DISCONNECTING -> "Please wait a moment"
        VpnPhase.ERROR -> (lastError.value ?: "Tap to retry — open Logs for details")
        VpnPhase.DISCONNECTED -> "Tap to connect"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BdColors.Page)
            .verticalScroll(rememberScrollState())
    ) {
        AppHeader(
            title = "BD All Net",
            onMenu = onOpenSettings,
            onBell = onOpenLogs
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Spacer(Modifier.height(8.dp))
            Box(
                modifier = Modifier.fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                ConnectOrb(
                    connected = connected,
                    connecting = connecting,
                    busy = busy,
                    onToggle = onToggle
                )
            }
            Spacer(Modifier.height(18.dp))
            Text(
                text = titleText,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.9.sp,
                color = when {
                    titleText == "CONNECTED" -> BdColors.Teal
                    titleText == "DISCONNECTED" || titleText == "WAITING FOR NETWORK" ->
                        BdColors.InkSoft
                    phase == VpnPhase.ERROR -> BdColors.Danger
                    else -> BdColors.Ink
                },
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(5.dp))
            Text(
                text = statusDetail,
                fontSize = 12.5.sp,
                color = if (phase == VpnPhase.ERROR) BdColors.Danger else BdColors.InkSoft,
                textAlign = TextAlign.Center,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp)
            )

            if (connected || connecting) {
                Spacer(Modifier.height(8.dp))
                val pingValue = tunnelPingMs.value
                Text(
                    text = if (connected && pingValue > 0L) "Ping: $pingValue ms" else "Ping: --",
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (connected && pingValue > 0L) BdColors.Teal else BdColors.InkSoft,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (connected) {
                Spacer(Modifier.height(12.dp))
                ConnectedTimeCard(connectedSeconds)
            }

            Spacer(Modifier.height(20.dp))

            ActiveServerCard(
                active = active,
                resolver = resolver.value,
                resolverSource = resolverSource.value,
                onClick = onOpenServers
            )

            Spacer(Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                SpeedCard(
                    icon = Icons.Outlined.ArrowDownward,
                    bytesPerSecond = download.value,
                    total = totalDown.value,
                    label = "Download",
                    modifier = Modifier.weight(1f)
                )
                SpeedCard(
                    icon = Icons.Outlined.ArrowUpward,
                    bytesPerSecond = upload.value,
                    total = totalUp.value,
                    label = "Upload",
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(Modifier.height(14.dp))
            UsageCard(
                sessionDown = totalDown.value,
                sessionUp = totalUp.value,
                monthlyDown = monthlyDown.value,
                monthlyUp = monthlyUp.value,
                resetLabel = resetLabel
            )

            Spacer(Modifier.height(20.dp))
        }
    }
}

@Composable
private fun UsageCard(
    sessionDown: Long,
    sessionUp: Long,
    monthlyDown: Long,
    monthlyUp: Long,
    resetLabel: String
) {
    BdCard(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 13.dp),
        borderColor = BdColors.Teal.copy(alpha = 0.45f)
    ) {
        Column(Modifier.fillMaxWidth()) {
            UsageRow(
                icon = Icons.Outlined.Schedule,
                title = "Session Usage (This Connection)",
                download = sessionDown,
                upload = sessionUp,
                footer = null
            )
            Spacer(Modifier.height(11.dp))
            DividerLine()
            Spacer(Modifier.height(11.dp))
            UsageRow(
                icon = Icons.Outlined.CalendarMonth,
                title = "Monthly Usage (This Month)",
                download = monthlyDown,
                upload = monthlyUp,
                footer = "Resets on: $resetLabel"
            )
        }
    }
}

@Composable
private fun UsageRow(
    icon: ImageVector,
    title: String,
    download: Long,
    upload: Long,
    footer: String?
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        IconBubble(icon = icon, size = 38)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = title,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = Fmt.bytes(download + upload),
                    fontSize = 17.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Teal,
                    maxLines = 1
                )
            }
            Spacer(Modifier.height(3.dp))
            Text(
                text = "Download: ${Fmt.bytes(download)} • Upload: ${Fmt.bytes(upload)}",
                fontSize = 11.sp,
                color = BdColors.InkSoft,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (footer != null) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = footer,
                    fontSize = 10.5.sp,
                    color = BdColors.Muted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

private val ConnectPink = Color(0xFFF43F8E)
private val ConnectPinkBright = Color(0xFFFF72AD)
private val ConnectPinkDeep = Color(0xFFD81B72)
private val ConnectOrange = Color(0xFFFF8A12)
private val ConnectOrangeBright = Color(0xFFFFA94A)
private val ConnectOrangeDeep = Color(0xFFF06A00)
private val ConnectGreen = Color(0xFF16B889)
private val ConnectGreenBright = Color(0xFF3AD9AC)
private val ConnectGreenDeep = Color(0xFF0A8F69)

@Composable
private fun ConnectOrb(
    connected: Boolean,
    connecting: Boolean,
    busy: Boolean,
    onToggle: () -> Unit
) {
    val transition = rememberInfiniteTransition(label = "connect-orb")
    val ringRotation by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(1700, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "connect-ring-rotation"
    )
    val iconRotation by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(950, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "connect-icon-rotation"
    )
    val pulse by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(1900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "connect-orb-pulse"
    )

    val targetAccent = when {
        connected -> ConnectGreen
        connecting || busy -> ConnectOrange
        else -> ConnectPink
    }
    val targetBright = when {
        connected -> ConnectGreenBright
        connecting || busy -> ConnectOrangeBright
        else -> ConnectPinkBright
    }
    val targetDeep = when {
        connected -> ConnectGreenDeep
        connecting || busy -> ConnectOrangeDeep
        else -> ConnectPinkDeep
    }
    val accent by animateColorAsState(targetAccent, tween(480), label = "connect-accent")
    val accentBright by animateColorAsState(targetBright, tween(480), label = "connect-accent-bright")
    val accentDeep by animateColorAsState(targetDeep, tween(480), label = "connect-accent-deep")
    val pressScale by animateFloatAsState(
        targetValue = if (connecting) 0.97f else 1f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = "connect-inner-scale"
    )

    val label = when {
        connecting -> "CANCEL"
        connected || busy -> "DISCONNECT"
        else -> "CONNECT"
    }

    BoxWithConstraints(
        modifier = Modifier.fillMaxWidth(),
        contentAlignment = Alignment.Center
    ) {
        val outerSize = (maxWidth * 0.62f).coerceIn(148.dp, 214.dp)
        val innerSize = outerSize * 0.70f
        Box(
            modifier = Modifier
                .size(outerSize)
                .clip(CircleShape)
                .clickable(enabled = !busy, onClick = onToggle),
            contentAlignment = Alignment.Center
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val c = center
                val minDim = size.minDimension
                val innerR = minDim * 0.35f
                val ringPulse = 1f + pulse * 0.055f

                // Subtle accent glow behind the disc.
                val glowR = minDim * 0.50f
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            accent.copy(alpha = 0.24f + 0.08f * pulse),
                            accent.copy(alpha = 0f)
                        ),
                        center = c,
                        radius = glowR
                    ),
                    radius = glowR,
                    center = c
                )

                // Pulsing outer rings + rotating arcs.
                val outerRingR = innerR * 1.34f * ringPulse
                drawCircle(
                    color = accent.copy(alpha = 0.14f),
                    radius = outerRingR,
                    center = c,
                    style = Stroke(width = 1.2.dp.toPx())
                )
                val mainRingR = innerR * 1.17f * ringPulse
                drawCircle(
                    color = accent.copy(alpha = 0.26f),
                    radius = mainRingR,
                    center = c,
                    style = Stroke(width = 1.8.dp.toPx())
                )
                drawArc(
                    color = accent,
                    startAngle = ringRotation,
                    sweepAngle = 82f,
                    useCenter = false,
                    topLeft = Offset(c.x - mainRingR, c.y - mainRingR),
                    size = Size(mainRingR * 2f, mainRingR * 2f),
                    style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                )
                drawArc(
                    color = accentBright.copy(alpha = 0.78f),
                    startAngle = -ringRotation * 0.72f,
                    sweepAngle = 58f,
                    useCenter = false,
                    topLeft = Offset(c.x - outerRingR, c.y - outerRingR),
                    size = Size(outerRingR * 2f, outerRingR * 2f),
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                )
            }

            Box(
                modifier = Modifier
                    .size(innerSize)
                    .graphicsLayer {
                        scaleX = pressScale
                        scaleY = pressScale
                    }
                    .clip(CircleShape)
                    .background(Brush.linearGradient(listOf(accentBright, accent, accentDeep))),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    if (connecting) {
                        Canvas(
                            modifier = Modifier
                                .size(innerSize * 0.27f)
                                .rotate(iconRotation)
                        ) {
                            drawSyncGlyph(Color.White)
                        }
                    } else {
                        PowerGlyph(tint = Color.White, size = innerSize * 0.27f)
                    }
                    Spacer(Modifier.height(innerSize * 0.065f))
                    Text(
                        text = label,
                        color = Color.White,
                        fontSize = (innerSize.value * 0.108f).coerceIn(10.5f, 15f).sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.1.sp,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

@Composable
private fun PowerGlyph(tint: Color, size: Dp = 48.dp) {
    Canvas(Modifier.size(size)) {
        val stroke = this.size.width * 0.075f
        val pad = stroke / 2f
        val arcSize = Size(this.size.width - stroke, this.size.height - stroke)
        val topLeft = Offset(pad, pad)
        drawArc(
            color = tint,
            startAngle = -52f,
            sweepAngle = 284f,
            useCenter = false,
            topLeft = topLeft,
            size = arcSize,
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
        drawLine(
            color = tint,
            start = Offset(this.size.width / 2f, this.size.height * 0.06f),
            end = Offset(this.size.width / 2f, this.size.height * 0.46f),
            strokeWidth = stroke,
            cap = StrokeCap.Round
        )
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawSyncGlyph(tint: Color) {
    val w = size.width
    val stroke = w * 0.095f
    val radius = w * 0.33f
    val centerOffset = Offset(size.width / 2f, size.height / 2f)
    val arrowLen = w * 0.16f
    fun point(angleDeg: Float): Offset {
        val rad = Math.toRadians(angleDeg.toDouble())
        return Offset(
            centerOffset.x + radius * kotlin.math.cos(rad).toFloat(),
            centerOffset.y + radius * kotlin.math.sin(rad).toFloat()
        )
    }
    fun drawArrowArc(start: Float, sweep: Float) {
        drawArc(
            color = tint,
            startAngle = start,
            sweepAngle = sweep,
            useCenter = false,
            topLeft = Offset(centerOffset.x - radius, centerOffset.y - radius),
            size = Size(radius * 2f, radius * 2f),
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
        val end = start + sweep
        val tip = point(end)
        val tangent = Math.toRadians((end + 90f).toDouble())
        val backA = tangent + Math.toRadians(150.0)
        val backB = tangent - Math.toRadians(150.0)
        drawLine(
            color = tint,
            start = tip,
            end = Offset(
                tip.x + arrowLen * kotlin.math.cos(backA).toFloat(),
                tip.y + arrowLen * kotlin.math.sin(backA).toFloat()
            ),
            strokeWidth = stroke,
            cap = StrokeCap.Round
        )
        drawLine(
            color = tint,
            start = tip,
            end = Offset(
                tip.x + arrowLen * kotlin.math.cos(backB).toFloat(),
                tip.y + arrowLen * kotlin.math.sin(backB).toFloat()
            ),
            strokeWidth = stroke,
            cap = StrokeCap.Round
        )
    }
    drawArrowArc(-42f, 138f)
    drawArrowArc(138f, 138f)
}

@Composable
private fun ActiveServerCard(
    active: Profile?,
    resolver: String,
    resolverSource: String,
    onClick: () -> Unit
) {
    BdCard(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 13.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBubble(icon = Icons.Outlined.Public, size = 42)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = active?.let { profile ->
                        if (profile.locked) profile.lockedDisplayTitle
                        else profile.name.trim().ifBlank { profile.server.trim() }.ifBlank { "Unnamed server" }
                    } ?: "No server selected",
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(4.dp))
                if (active == null) {
                    Text(
                        text = "Tap to select server",
                        fontSize = 11.5.sp,
                        color = BdColors.InkSoft,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                } else {
                    val expired = active.hasExpiry && active.isExpired
                    val statusText = when {
                        !active.hasExpiry -> "ACTIVE • UNLIMITED"
                        expired -> "EXPIRED • 0 DAYS LEFT"
                        else -> {
                            val days = active.daysRemaining()
                            val unit = if (days == 1L) "DAY" else "DAYS"
                            "ACTIVE • $days $unit LEFT"
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        ExpiryPillBadge(text = statusText, expired = expired)
                        if (!active.locked) {
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = active.protocol.label,
                                fontSize = 10.5.sp,
                                color = BdColors.InkSoft,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
                if (active != null && !active.locked && resolver.isNotBlank() && resolverSource.isNotBlank()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "DNS: $resolver · $resolverSource",
                        fontSize = 10.5.sp,
                        color = BdColors.Muted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (active != null) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(if (active.usesDnstt) BdColors.Teal else BdColors.TealBright)
                )
                Spacer(Modifier.width(8.dp))
            }
            Icon(
                imageVector = Icons.Outlined.ChevronRight,
                contentDescription = "Open servers",
                tint = BdColors.InkSoft,
                modifier = Modifier.size(22.dp)
            )
        }
    }
}

@Composable
private fun ConnectedTimeCard(seconds: Long) {
    val hours = seconds / 3600L
    val minutes = (seconds % 3600L) / 60L
    val secs = seconds % 60L
    val formatted = String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, secs)
    val borderColor = Color(0xFFE05252)
    val cornerRadius = 12.dp
    Surface(
        shape = RoundedCornerShape(cornerRadius),
        color = Color.White,
        modifier = Modifier
            .padding(horizontal = 24.dp)
            .fillMaxWidth()
            .height(50.dp)
            .drawBehind {
                drawRoundRect(
                    color = borderColor,
                    cornerRadius = CornerRadius(cornerRadius.toPx(), cornerRadius.toPx()),
                    style = Stroke(
                        width = 1.5.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f)
                    )
                )
            }
    ) {
        Row(
            modifier = Modifier.fillMaxSize(),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Connected Time",
                color = BdColors.TealDeep,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1
            )
            Spacer(Modifier.width(14.dp))
            Text(
                text = formatted,
                color = Color(0xFF009B7A),
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.5.sp,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun ExpiryPillBadge(
    text: String,
    expired: Boolean
) {
    val gradient = if (expired) {
        Brush.horizontalGradient(listOf(BdColors.Danger, Color(0xFFE05A4B)))
    } else {
        Brush.horizontalGradient(listOf(Color(0xFF16A34A), BdColors.Teal))
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(gradient)
            .padding(horizontal = 9.dp, vertical = 3.dp)
    ) {
        Text(
            text = text,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            color = Color.White,
            letterSpacing = 0.4.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun SpeedCard(
    icon: ImageVector,
    bytesPerSecond: Long,
    total: Long,
    label: String,
    modifier: Modifier = Modifier
) {
    val (value, unit) = speedParts(bytesPerSecond)
    BdCard(
        modifier = modifier,
        contentPadding = PaddingValues(horizontal = 13.dp, vertical = 13.dp)
    ) {
        Column(Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(30.dp)
                        .clip(CircleShape)
                        .background(BdColors.TealSoft),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = BdColors.Teal,
                        modifier = Modifier.size(17.dp)
                    )
                }
                Spacer(Modifier.weight(1f))
                Text(
                    text = if (label == "Download") "↓" else "↑",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.TealBright
                )
            }
            Spacer(Modifier.height(9.dp))
            Row(verticalAlignment = Alignment.Bottom) {
                Text(
                    text = value,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.width(3.dp))
                Text(
                    text = unit,
                    fontSize = 10.5.sp,
                    color = BdColors.InkSoft,
                    modifier = Modifier.padding(bottom = 3.dp)
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = label,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = BdColors.Ink
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "Total ${Fmt.bytes(total)}",
                fontSize = 10.5.sp,
                color = BdColors.Muted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

private fun speedParts(bytesPerSecond: Long): Pair<String, String> {
    return when {
        bytesPerSecond < 1024 -> "$bytesPerSecond" to "B/s"
        bytesPerSecond < 1024 * 1024 ->
            String.format(Locale.US, "%.1f", bytesPerSecond / 1024.0) to "KB/s"
        bytesPerSecond < 1024L * 1024 * 1024 ->
            String.format(Locale.US, "%.2f", bytesPerSecond / (1024.0 * 1024)) to "MB/s"
        else ->
            String.format(Locale.US, "%.2f", bytesPerSecond / (1024.0 * 1024 * 1024)) to "GB/s"
    }
}
