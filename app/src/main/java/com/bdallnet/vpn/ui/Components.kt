package com.bdallnet.vpn.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Menu
import androidx.compose.material.icons.outlined.NotificationsNone
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.ui.theme.BdColors

@Composable
fun AppHeader(
    title: String,
    subtitle: String? = null,
    onMenu: (() -> Unit)? = null,
    onBack: (() -> Unit)? = null,
    onBell: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    onSettings: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(BdColors.Page)
            .padding(start = if (onMenu != null || onBack != null) 8.dp else 18.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onBack != null) {
            IconButton(onClick = onBack) {
                Icon(
                    Icons.AutoMirrored.Outlined.ArrowBack,
                    contentDescription = "Back",
                    tint = BdColors.Ink,
                    modifier = Modifier.size(25.dp)
                )
            }
        } else if (onMenu != null) {
            IconButton(onClick = onMenu) {
                Icon(
                    Icons.Outlined.Menu,
                    contentDescription = "Menu",
                    tint = BdColors.Ink,
                    modifier = Modifier.size(27.dp)
                )
            }
        }
        Column(Modifier.weight(1f)) {
            val titleText = brandTitle(title)
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val availablePx = with(LocalDensity.current) { maxWidth.roundToPx() }
                val titleFontSize = fitTitleFontSize(
                    title = title,
                    text = titleText,
                    availablePx = availablePx,
                    measurer = rememberTextMeasurer(),
                    density = LocalDensity.current,
                    layoutDirection = LocalLayoutDirection.current
                )
                Text(
                    text = titleText,
                    color = BdColors.Ink,
                    fontSize = titleFontSize.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.2).sp,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Clip
                )
            }
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    color = BdColors.Teal,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }
        if (trailing != null) trailing()
        if (onSettings != null) {
            IconButton(onClick = onSettings) {
                Icon(
                    imageVector = Icons.Outlined.Settings,
                    contentDescription = "Settings",
                    tint = BdColors.Ink,
                    modifier = Modifier.size(25.dp)
                )
            }
        }
        if (onBell != null) {
            IconButton(onClick = onBell) {
                Icon(
                    imageVector = Icons.Outlined.NotificationsNone,
                    contentDescription = "Logs and notifications",
                    tint = BdColors.Ink,
                    modifier = Modifier.size(25.dp)
                )
            }
        }
    }
}

@Composable
fun BdCard(
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(18.dp),
    shape: RoundedCornerShape = RoundedCornerShape(22.dp),
    color: Color = BdColors.Card,
    borderColor: Color = BdColors.Stroke,
    content: @Composable () -> Unit
) {
    Surface(
        modifier = modifier,
        shape = shape,
        color = color,
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 1.dp
    ) {
        Box(Modifier.padding(contentPadding)) { content() }
    }
}

@Composable
fun IconBubble(
    icon: ImageVector,
    size: Int = 44,
    tint: Color = BdColors.Teal,
    background: Color = BdColors.TealSoft,
    contentDescription: String? = null
) {
    Box(
        modifier = Modifier
            .size(size.dp)
            .clip(CircleShape)
            .background(background),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, contentDescription, tint = tint, modifier = Modifier.size((size * 0.50f).dp))
    }
}

@Composable
fun Chip(
    text: String,
    modifier: Modifier = Modifier,
    selected: Boolean = true,
    onClick: (() -> Unit)? = null
) {
    val base = modifier
        .clip(RoundedCornerShape(50))
        .background(if (selected) BdColors.TealChip else BdColors.SoftPanel)
    val clickable = if (onClick != null) base.clickable(onClick = onClick) else base
    Box(
        modifier = clickable.padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        Text(
            text = text,
            color = if (selected) BdColors.TealDeep else BdColors.InkSoft,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(),
        color = BdColors.Teal,
        fontSize = 10.5.sp,
        letterSpacing = 1.2.sp,
        fontWeight = FontWeight.Bold,
        modifier = modifier
    )
}

private data class NavItem(val label: String, val icon: ImageVector)

@Composable
fun BdBottomBar(selected: Int, onSelect: (Int) -> Unit) {
    val items = listOf(
        NavItem("Home", Icons.Outlined.Home),
        NavItem("Servers", Icons.Outlined.Dns),
        NavItem("Logs", Icons.Outlined.Description),
        NavItem("Telegram", Icons.AutoMirrored.Outlined.Send)
    )
    Column(Modifier.background(BdColors.NavBg)) {
        Box(
            Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(BdColors.Divider)
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 4.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            items.forEachIndexed { index, item ->
                val isSelected = index == selected
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(16.dp))
                        .clickable { onSelect(index) }
                        .padding(vertical = 3.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .width(56.dp)
                            .height(30.dp)
                            .clip(RoundedCornerShape(50))
                            .background(if (isSelected) BdColors.NavPill else Color.Transparent),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = item.icon,
                            contentDescription = item.label,
                            tint = if (isSelected) BdColors.TealDeep else BdColors.InkSoft,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = item.label,
                        fontSize = 10.5.sp,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                        color = if (isSelected) BdColors.TealDeep else BdColors.InkSoft
                    )
                }
            }
        }
    }
}

@Composable
fun DividerLine(modifier: Modifier = Modifier) {
    Box(
        modifier
            .height(1.dp)
            .fillMaxWidth()
            .background(BdColors.Divider)
    )
}

/**
 * Official BD All Net wordmark colors for the top app-bar title only:
 * B green, D red, ALL black, NET red. All other titles keep their normal color.
 */
private fun brandTitle(title: String): AnnotatedString {
    if (title != "BD All Net") return AnnotatedString(title)
    val green = Color(0xFF036502)
    val red = Color(0xFFFD0200)
    val black = Color(0xFF000000)
    return buildAnnotatedString {
        withStyle(SpanStyle(color = green, fontWeight = FontWeight.Bold)) { append("B") }
        withStyle(SpanStyle(color = red, fontWeight = FontWeight.Bold)) { append("D") }
        append(" ")
        withStyle(SpanStyle(color = black, fontWeight = FontWeight.Bold)) { append("ALL") }
        append(" ")
        withStyle(SpanStyle(color = red, fontWeight = FontWeight.Bold)) { append("NET") }
    }
}

/**
 * Keeps the normal 21 sp title size when it fits and steps down only as far as
 * needed so the full "BD ALL NET" wordmark is always one visible line with no
 * ellipsis on narrow screens or large system font scales. All other titles keep
 * their original 21 sp size.
 */
private fun fitTitleFontSize(
    title: String,
    text: AnnotatedString,
    availablePx: Int,
    measurer: TextMeasurer,
    density: Density,
    layoutDirection: LayoutDirection
): Float {
    if (title != "BD All Net" || availablePx <= 0) return 21f
    var size = 21f
    while (size > 10f) {
        val style = TextStyle(
            fontSize = size.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.2).sp
        )
        val width = measurer.measure(
            text = text,
            style = style,
            overflow = TextOverflow.Clip,
            softWrap = false,
            maxLines = 1,
            layoutDirection = layoutDirection,
            density = density,
            constraints = Constraints(maxWidth = Constraints.Infinity)
        ).size.width
        if (width <= availablePx - 2) return size
        size -= 0.5f
    }
    return 10f
}
