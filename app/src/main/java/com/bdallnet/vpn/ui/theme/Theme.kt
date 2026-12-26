package com.bdallnet.vpn.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** BD All Net premium white + teal palette. */
object BdColors {
    val Teal = Color(0xFF0D7373)
    val TealDeep = Color(0xFF07585B)
    val TealBright = Color(0xFF119A98)
    val TealSoft = Color(0xFFE7F5F4)
    val TealChip = Color(0xFFDDF1EF)
    val Page = Color(0xFFF7FBFC)
    val Card = Color(0xFFFFFFFF)
    val Stroke = Color(0xFFE3EEF0)
    val Ink = Color(0xFF102F36)
    val InkSoft = Color(0xFF587279)
    val Muted = Color(0xFF8BA2A7)
    val NavPill = Color(0xFFDFF2F0)
    val NavBg = Color(0xFFFFFFFF)
    val Danger = Color(0xFFC0392B)
    val Divider = Color(0xFFE8F0F2)
    val SoftPanel = Color(0xFFF2F9F9)
    val Warning = Color(0xFFD99A13)
}

private val BdColorScheme = lightColorScheme(
    primary = BdColors.Teal,
    onPrimary = Color.White,
    primaryContainer = BdColors.TealSoft,
    onPrimaryContainer = BdColors.TealDeep,
    secondary = BdColors.Teal,
    onSecondary = Color.White,
    background = BdColors.Page,
    onBackground = BdColors.Ink,
    surface = BdColors.Card,
    onSurface = BdColors.Ink,
    surfaceVariant = BdColors.Page,
    onSurfaceVariant = BdColors.InkSoft,
    outline = BdColors.Stroke,
    error = BdColors.Danger
)

private val BdTypography = Typography(
    headlineLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 30.sp,
        letterSpacing = (-0.4).sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 22.sp,
        letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        letterSpacing = 0.8.sp
    )
)

private val BdShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp)
)

@Composable
fun BdTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = BdColorScheme,
        typography = BdTypography,
        shapes = BdShapes,
        content = content
    )
}
