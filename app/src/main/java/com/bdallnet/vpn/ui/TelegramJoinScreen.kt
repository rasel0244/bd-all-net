package com.bdallnet.vpn.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.R

// Welcome-screen palette (scoped to this screen so other screens are untouched).
private val WelcomeBackground = Color(0xFFF8FAFC) // clean soft-white
private val WelcomeTeal = Color(0xFF0D7373) // professional teal
private val WelcomeTealBright = Color(0xFF119A98)
private val WelcomeTealDeep = Color(0xFF07585B)
private val WelcomeTealSoft = Color(0xFFE7F5F4)
private val WelcomeNavy = Color(0xFF0B2545) // deep navy for important text
private val WelcomeSlate = Color(0xFF64748B) // slate gray for Bangla instructions
private val WelcomeSlateSoft = Color(0xFF94A3B8)
private val WelcomeDivider = Color(0xFFE2E8F0)

// Android's system sans-serif includes clean Noto Sans Bengali glyphs/fallback.
private val WelcomeFont = FontFamily.SansSerif

/**
 * One-time welcome screen shown before the app on first launch. It offers the
 * official Telegram channel link and remembers completion locally. It does
 * not verify Telegram membership.
 */
@Composable
fun TelegramJoinScreen(onContinue: () -> Unit) {
    val context = LocalContext.current
    var channelOpened by rememberSaveable { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(WelcomeBackground)
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(28.dp))

        // Trickbuzz RASEL channel logo inside a soft teal halo.
        Box(
            modifier = Modifier
                .size(134.dp)
                .clip(CircleShape)
                .background(WelcomeTealSoft.copy(alpha = 0.55f)),
            contentAlignment = Alignment.Center
        ) {
            Box(
                modifier = Modifier
                    .size(118.dp)
                    .clip(CircleShape)
                    .background(Color.White),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_trickbuzz_rasel_logo),
                    contentDescription = "Trickbuzz RASEL",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .size(104.dp)
                        .clip(CircleShape)
                )
            }
        }

        Spacer(Modifier.height(22.dp))
        Text(
            text = "BD All Net",
            fontFamily = WelcomeFont,
            fontSize = 30.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.2.sp,
            color = WelcomeNavy
        )
        Spacer(Modifier.height(12.dp))

        // Short teal accent bar + dot from the approved reference.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Box(
                modifier = Modifier
                    .width(36.dp)
                    .height(4.dp)
                    .clip(RoundedCornerShape(50))
                    .background(WelcomeTealBright)
            )
            Spacer(Modifier.width(5.dp))
            Box(
                modifier = Modifier
                    .size(5.dp)
                    .clip(CircleShape)
                    .background(WelcomeTealBright)
            )
        }

        Spacer(Modifier.height(30.dp))

        Surface(
            shape = RoundedCornerShape(38.dp),
            color = Color.Transparent,
            shadowElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 74.dp)
                .clickable {
                    channelOpened = true
                    runCatching {
                        context.startActivity(
                            Intent(Intent.ACTION_VIEW, Uri.parse(TELEGRAM_URL))
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                    }
                }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.linearGradient(
                            listOf(Color(0xFF0A8080), WelcomeTealDeep)
                        )
                    )
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(Color(0xFF17A2A0)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.Send,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(21.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .padding(horizontal = 12.dp)
                        .width(1.dp)
                        .height(38.dp)
                        .background(Color.White.copy(alpha = 0.28f))
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.Center
                ) {
                    Text(
                        text = "JOIN TELEGRAM CHANNEL",
                        color = Color.White,
                        fontFamily = WelcomeFont,
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.4.sp,
                        lineHeight = 19.sp
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = "প্রথমে আমাদের Telegram চ্যানেলে জয়েন করুন।",
                        color = Color.White.copy(alpha = 0.93f),
                        fontFamily = WelcomeFont,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        lineHeight = 17.sp
                    )
                }
                Icon(
                    imageVector = Icons.Outlined.ChevronRight,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier
                        .padding(start = 6.dp)
                        .size(26.dp)
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        val continueEnabled = channelOpened
        Surface(
            shape = RoundedCornerShape(38.dp),
            color = Color.White,
            border = BorderStroke(
                1.5.dp,
                if (continueEnabled) WelcomeTeal else WelcomeDivider
            ),
            shadowElevation = 3.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 74.dp)
                .clickable(enabled = continueEnabled, onClick = onContinue)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(
                            if (continueEnabled) WelcomeTealSoft else Color(0xFFF1F5F9)
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.ChevronRight,
                        contentDescription = null,
                        tint = if (continueEnabled) WelcomeTeal else WelcomeSlateSoft,
                        modifier = Modifier.size(24.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .padding(horizontal = 12.dp)
                        .width(1.dp)
                        .height(38.dp)
                        .background(WelcomeDivider)
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = 8.dp),
                    verticalArrangement = Arrangement.Center
                ) {
                    Text(
                        text = "CONTINUE TO APP",
                        color = if (continueEnabled) WelcomeTeal else WelcomeSlateSoft,
                        fontFamily = WelcomeFont,
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.4.sp,
                        lineHeight = 19.sp
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = "চ্যানেলে জয়েন করার পর এখানে চাপ দিন।",
                        color = if (continueEnabled) WelcomeSlate else WelcomeSlateSoft,
                        fontFamily = WelcomeFont,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Normal,
                        lineHeight = 17.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(26.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 2.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.Send,
                contentDescription = null,
                tint = WelcomeTealBright,
                modifier = Modifier
                    .padding(top = 3.dp)
                    .size(16.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = buildWelcomeInstruction(),
                fontFamily = WelcomeFont,
                fontSize = 13.5.sp,
                color = WelcomeSlate,
                lineHeight = 21.sp,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(Modifier.height(18.dp))
    }
}

private fun buildWelcomeInstruction(): AnnotatedString = buildAnnotatedString {
    append("চ্যানেলে জয়েন করার পর ")
    withStyle(SpanStyle(color = WelcomeTeal, fontWeight = FontWeight.SemiBold)) {
        append("Continue to App")
    }
    append(" বাটনে চাপ দিলে ")
    withStyle(SpanStyle(color = WelcomeNavy, fontWeight = FontWeight.SemiBold)) {
        append("BD All Net")
    }
    append(" অ্যাপটি খুলবে।")
}
