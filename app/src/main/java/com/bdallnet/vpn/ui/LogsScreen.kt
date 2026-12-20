package com.bdallnet.vpn.ui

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
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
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

@Composable
fun LogsScreen() {
    val lines by LogStore.lines.collectAsState()
    val listState = rememberLazyListState()

    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) {
            listState.animateScrollToItem(lines.size - 1)
        }
    }

    Column(Modifier.fillMaxSize()) {
        AppHeader(
            title = "Logs",
            trailing = {
                IconButton(onClick = { LogStore.clear() }) {
                    Icon(
                        Icons.Outlined.DeleteOutline,
                        contentDescription = "Clear logs",
                        tint = BdColors.InkSoft
                    )
                }
            }
        )
        if (lines.isEmpty()) {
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
                items(lines) { line -> LogRow(line) }
                item { Spacer(Modifier.height(12.dp)) }
            }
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
