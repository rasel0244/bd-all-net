package com.bdallnet.vpn.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.util.Fmt
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus
import androidx.compose.runtime.collectAsState

@Composable
fun HomeScreen(
    active: Profile?,
    phase: VpnPhase,
    onToggle: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenServers: () -> Unit
) {
    val download = VpnStatus.downloadBps.collectAsState()
    val upload = VpnStatus.uploadBps.collectAsState()
    val totalDown = VpnStatus.totalDown.collectAsState()
    val totalUp = VpnStatus.totalUp.collectAsState()
    val lastError = VpnStatus.lastError.collectAsState()

    val connected = phase == VpnPhase.CONNECTED
    val busy = phase == VpnPhase.CONNECTING || phase == VpnPhase.DISCONNECTING

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
    ) {
        AppHeader(title = "BD All Net", onSettings = onOpenSettings)

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
        ) {
            BdCard(
                modifier = Modifier.fillMaxWidth(),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 30.dp)
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    ConnectOrb(connected = connected, busy = busy, onToggle = onToggle)
                    Spacer(Modifier.height(24.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(if (connected) BdColors.Teal else BdColors.Ink.copy(alpha = 0.75f))
                        )
                        Spacer(Modifier.width(9.dp))
                        Text(
                            text = when (phase) {
                                VpnPhase.CONNECTED -> "Connected"
                                VpnPhase.CONNECTING -> "Connecting…"
                                VpnPhase.DISCONNECTING -> "Disconnecting…"
                                VpnPhase.ERROR -> "Connection failed"
                                VpnPhase.DISCONNECTED -> "Disconnected"
                            },
                            fontSize = 26.sp,
                            fontWeight = FontWeight.Bold,
                            color = BdColors.Ink
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = when (phase) {
                            VpnPhase.CONNECTED -> "Tap to stop secure tunnel"
                            VpnPhase.CONNECTING -> "Bringing up the tunnel…"
                            VpnPhase.DISCONNECTING -> "Closing the tunnel…"
                            VpnPhase.ERROR -> (lastError.value ?: "Check the Logs tab for details")
                            VpnPhase.DISCONNECTED -> "Tap to start secure tunnel"
                        },
                        fontSize = 14.5.sp,
                        color = BdColors.InkSoft,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            BdCard(
                modifier = Modifier.fillMaxWidth(),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 18.dp, vertical = 16.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SpeedColumn(
                        icon = Icons.Outlined.ArrowDownward,
                        speed = Fmt.speed(download.value),
                        total = Fmt.bytes(totalDown.value),
                        modifier = Modifier.weight(1f)
                    )
                    Box(
                        Modifier
                            .width(1.dp)
                            .height(46.dp)
                            .background(BdColors.Divider)
                    )
                    SpeedColumn(
                        icon = Icons.Outlined.ArrowUpward,
                        speed = Fmt.speed(upload.value),
                        total = Fmt.bytes(totalUp.value),
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            ActiveServerCard(active = active, onClick = onOpenServers)

            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun ConnectOrb(connected: Boolean, busy: Boolean, onToggle: () -> Unit) {
    val ringColor by animateColorAsState(
        targetValue = if (connected) BdColors.Teal.copy(alpha = 0.22f) else BdColors.TealSoft,
        label = "ring"
    )
    Box(
        modifier = Modifier
            .size(196.dp)
            .clip(CircleShape)
            .background(ringColor),
        contentAlignment = Alignment.Center
    ) {
        Box(
            modifier = Modifier
                .size(148.dp)
                .clip(CircleShape)
                .background(
                    Brush.linearGradient(
                        listOf(
                            if (connected) Color(0xFF12807F) else BdColors.Teal,
                            BdColors.TealDeep
                        )
                    )
                )
                .clickable(enabled = !busy, onClick = onToggle),
            contentAlignment = Alignment.Center
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(
                    imageVector = Icons.Outlined.PowerSettingsNew,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(38.dp)
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = when {
                        busy -> "WAIT…"
                        connected -> "DISCONNECT"
                        else -> "CONNECT"
                    },
                    color = Color.White,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.1.sp
                )
            }
        }
    }
}

@Composable
private fun SpeedColumn(icon: ImageVector, speed: String, total: String, modifier: Modifier = Modifier) {
    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        IconBubble(icon = icon, size = 42)
        Spacer(Modifier.width(12.dp))
        Column {
            Text(
                text = speed,
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                color = BdColors.Ink
            )
            Text(text = total, fontSize = 12.5.sp, color = BdColors.InkSoft)
        }
    }
}

@Composable
private fun ActiveServerCard(active: Profile?, onClick: () -> Unit) {
    BdCard(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 16.dp, vertical = 16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBubble(icon = Icons.Outlined.Dns, size = 50)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                SectionLabel("Active server")
                Spacer(Modifier.height(3.dp))
                Text(
                    text = active?.name?.takeIf { it.isNotBlank() } ?: "No server selected",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(7.dp))
                if (active == null) {
                    Chip("Tap to add a server")
                } else {
                    val days = Fmt.daysLeft(active.expiresAt)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Chip(active.protocol.label)
                        if (active.expiresAt > 0L) {
                            Chip(if (days > 0) "$days days left" else "Expired")
                        } else {
                            Chip("Unlimited")
                        }
                    }
                }
            }
            Icon(
                imageVector = Icons.Outlined.ChevronRight,
                contentDescription = null,
                tint = BdColors.InkSoft,
                modifier = Modifier.size(26.dp)
            )
        }
    }
}
