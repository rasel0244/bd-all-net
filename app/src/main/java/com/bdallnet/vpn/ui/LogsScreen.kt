package com.bdallnet.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.os.PersistableBundle
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.platform.LocalContext
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.data.LogLine
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.util.Fmt
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus

private val ConnectedGreen = Color(0xFF1B9C4B)
private val ConnectedGreenText = Color(0xFF167A3A)
private val ConnectedGreenTime = Color(0xFF4E7D5D)
private val ConnectedGreenCard = Color(0xFFE9F9EF)

/**
 * Repetitive/internal stream lifecycle lines emitted by the bundled DNSTT/HC
 * client (for example "begin stream 0a1b2c3d:12", "end stream ...", stream
 * copy/session chatter). These are hidden from the Logs screen only.
 */
private val StreamLifecycleNoise = Regex(
    "(?i)(" +
        "\\b(?:begin|end)\\s+stream\\b" +
        "|\\bstream\\s+[0-9a-f]{1,8}:\\d+\\s+copy\\s+(?:local|stream)\\b" +
        "|\\b(?:begin|end)\\s+session\\b" +
        ")"
)

private sealed interface LogEntry {
    val time: Long

    data class Text(val line: LogLine) : LogEntry {
        override val time: Long get() = line.time
    }

    data class Connected(override val time: Long) : LogEntry
    data class Disconnected(override val time: Long) : LogEntry
}

private const val CONNECTED_TEXT = "Successfully Connected ✅"
private const val DISCONNECTED_TEXT = "Disconnected"

private fun clipboardText(entries: List<LogEntry>): String = entries.joinToString("\n") { entry ->
    val message = when (entry) {
        is LogEntry.Text -> entry.line.message
        is LogEntry.Connected -> CONNECTED_TEXT
        is LogEntry.Disconnected -> DISCONNECTED_TEXT
    }
    "${Fmt.time(entry.time)} $message"
}

private fun isRedundantDisconnectText(line: LogLine): Boolean {
    if (line.level != LogLine.Level.INFO) return false
    val text = line.message.trim()
    return text.equals("Disconnected", ignoreCase = true) ||
        text.startsWith("Disconnected (", ignoreCase = true)
}

@Composable
fun LogsScreen() {
    val context = LocalContext.current
    val lines by LogStore.lines.collectAsState()
    val phase by VpnStatus.phase.collectAsState()
    val sessionStart by VpnStatus.sessionStart.collectAsState()
    val listState = rememberLazyListState()
    val timeline = remember { mutableStateListOf<LogEntry>() }
    var lastSeenLine by remember { mutableStateOf<LogLine?>(null) }
    var lastRuntimeKey by remember { mutableStateOf<String?>(null) }
    var previousPhase by remember { mutableStateOf<VpnPhase?>(null) }
    var handledSessionStart by remember { mutableStateOf<Long?>(null) }

    LaunchedEffect(phase, sessionStart, lines) {
        val newLines: List<LogLine>
        val priorLast = lastSeenLine
        if (lines.isEmpty()) {
            newLines = emptyList()
            lastSeenLine = null
        } else {
            val lastIndex = if (priorLast == null) -1 else lines.indexOfLast { it === priorLast }
            newLines = when {
                lastIndex >= 0 -> lines.subList(lastIndex + 1, lines.size)
                priorLast != null -> lines.filter { it.time > priorLast.time }
                else -> lines
            }
            lastSeenLine = lines.last()
        }

        fun appendUseful(candidates: List<LogLine>) {
            for (line in candidates) {
                if (line.message.isBlank()) continue
                if (StreamLifecycleNoise.containsMatchIn(line.message)) continue
                if (isRedundantDisconnectText(line)) continue
                val key = "${line.level}:${line.message}"
                if (key == lastRuntimeKey) continue
                lastRuntimeKey = key
                timeline.add(LogEntry.Text(line))
            }
        }

        val previous = previousPhase
        when (phase) {
            VpnPhase.CONNECTED -> {
                // Keep earlier useful logs, append the connected marker as the
                // final entry, and ignore any runtime logs produced afterwards.
                if (sessionStart > 0L && handledSessionStart != sessionStart) {
                    appendUseful(newLines.filter { it.time <= sessionStart })
                    timeline.add(LogEntry.Connected(sessionStart))
                    lastRuntimeKey = null
                    handledSessionStart = sessionStart
                }
            }
            VpnPhase.DISCONNECTING -> Unit
            VpnPhase.DISCONNECTED -> {
                if (previous != null && previous != VpnPhase.DISCONNECTED) {
                    // Drop connected/teardown chatter and append the marker.
                    if (timeline.lastOrNull() !is LogEntry.Disconnected) {
                        timeline.add(LogEntry.Disconnected(System.currentTimeMillis()))
                        lastRuntimeKey = null
                    }
                } else {
                    appendUseful(newLines)
                }
            }
            VpnPhase.CONNECTING, VpnPhase.RECONNECTING, VpnPhase.ERROR ->
                appendUseful(newLines)
        }
        // The UI holds its own history across reconnects, independently of LogStore.
        val excess = timeline.size - LogStore.MAX_LINES
        if (excess > 0) timeline.removeRange(0, excess)
        previousPhase = phase
    }

    LaunchedEffect(timeline.lastOrNull()) {
        if (timeline.isNotEmpty()) {
            listState.animateScrollToItem(timeline.size - 1)
        }
    }

    Column(Modifier.fillMaxSize()) {
        TextButton(enabled = timeline.isNotEmpty(), onClick = {
            val message = try {
                val clip = ClipData.newPlainText("Logs", clipboardText(timeline))
                // Hide the log preview on Android versions that support sensitive clips.
                clip.description.extras = PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
                checkNotNull(context.getSystemService(ClipboardManager::class.java)).setPrimaryClip(clip)
                "Logs copied"
            } catch (_: Exception) {
                "Could not copy logs"
            }
            Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
        }) { Text("Copy All") }
        AppHeader(
            title = "Logs",
            trailing = {
                IconButton(onClick = {
                    LogStore.clear()
                    timeline.clear()
                    lastSeenLine = null
                    lastRuntimeKey = null
                    handledSessionStart = if (phase == VpnPhase.CONNECTED && sessionStart > 0L) {
                        sessionStart
                    } else {
                        null
                    }
                }) {
                    Icon(
                        Icons.Outlined.DeleteOutline,
                        contentDescription = "Clear logs",
                        tint = BdColors.InkSoft
                    )
                }
            }
        )
        if (timeline.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    IconBubble(Icons.Outlined.Terminal, size = 62)
                    Spacer(Modifier.height(14.dp))
                    Text("No activity yet", fontSize = 17.sp, fontWeight = FontWeight.Bold, color = BdColors.Ink)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Core and tunnel messages appear here in real time",
                        fontSize = 13.sp,
                        color = BdColors.InkSoft
                    )
                }
            }
        } else {
            LazyColumn(
                state = listState,
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(timeline) { entry ->
                    when (entry) {
                        is LogEntry.Text -> LogRow(entry.line)
                        is LogEntry.Connected -> ConnectedLogCard(entry.time)
                        is LogEntry.Disconnected -> DisconnectedLogCard(entry.time)
                    }
                }
                item { Spacer(Modifier.height(12.dp)) }
            }
        }
    }
}

@Composable
private fun ConnectedLogCard(time: Long) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(ConnectedGreenCard)
            .padding(horizontal = 12.dp, vertical = 9.dp)
    ) {
        Box(
            Modifier
                .width(3.dp)
                .height(30.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(ConnectedGreen)
        )
        Spacer(Modifier.width(10.dp))
        Column {
            Text(
                text = Fmt.time(time),
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                color = ConnectedGreenTime
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = CONNECTED_TEXT,
                fontSize = 12.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = ConnectedGreenText
            )
        }
    }
}

@Composable
private fun DisconnectedLogCard(time: Long) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(BdColors.Card)
            .padding(horizontal = 12.dp, vertical = 9.dp)
    ) {
        Box(
            Modifier
                .width(3.dp)
                .height(30.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(BdColors.Teal)
        )
        Spacer(Modifier.width(10.dp))
        Column {
            Text(
                text = Fmt.time(time),
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                color = BdColors.Muted
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = DISCONNECTED_TEXT,
                fontSize = 12.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = BdColors.Ink
            )
        }
    }
}

@Composable
private fun LogRow(line: LogLine) {
    val tint = when (line.level) {
        LogLine.Level.INFO -> BdColors.Ink
        LogLine.Level.WARN -> Color(0xFF9A6B00)
        LogLine.Level.ERROR -> BdColors.Danger
    }
    val accent = when (line.level) {
        LogLine.Level.INFO -> BdColors.Teal
        LogLine.Level.WARN -> Color(0xFFC99700)
        LogLine.Level.ERROR -> BdColors.Danger
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(BdColors.Card)
            .padding(horizontal = 12.dp, vertical = 9.dp)
    ) {
        Box(
            Modifier
                .width(3.dp)
                .height(30.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(accent)
        )
        Spacer(Modifier.width(10.dp))
        Column {
            Text(
                text = Fmt.time(line.time),
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                color = BdColors.Muted
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = line.message,
                fontSize = 12.5.sp,
                fontFamily = FontFamily.Monospace,
                color = tint
            )
        }
    }
}
